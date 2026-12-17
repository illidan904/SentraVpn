import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import { routeRequest } from '../routes.ts';
import { resetAllWorkerCachesForTests } from '../workerCache.ts';
import type { Env } from '../types.ts';

function createSqliteD1(): { db: D1Database; sqlite: DatabaseSync } {
  const sqlite = new DatabaseSync(':memory:');
  const schemaPath = path.resolve(import.meta.dirname, '../../schema.sql');
  const schemaSql = fs.readFileSync(schemaPath, 'utf8');
  for (const stmt of schemaSql.split(';').map((s) => s.trim()).filter(Boolean)) {
    sqlite.exec(stmt);
  }

  const db = {
    prepare(query: string) {
      let params: unknown[] = [];
      const stmtObj = {
        bind(...args: unknown[]) {
          params = args;
          return stmtObj;
        },
        async first<T = Record<string, unknown>>() {
          const row = sqlite.prepare(query).get(...(params as never[])) as T | undefined;
          return row ?? null;
        },
        async all<T = Record<string, unknown>>() {
          if (/^\s*SELECT/i.test(query)) {
            const rows = sqlite.prepare(query).all(...(params as never[])) as T[];
            return { success: true, results: rows, meta: { changes: 0 } };
          }
          const info = sqlite.prepare(query).run(...(params as never[]));
          return {
            success: true,
            results: [] as T[],
            meta: { last_row_id: Number(info.lastInsertRowid), changes: Number(info.changes) },
          };
        },
        async run() {
          const info = sqlite.prepare(query).run(...(params as never[]));
          return {
            success: true,
            meta: { last_row_id: Number(info.lastInsertRowid), changes: Number(info.changes) },
          };
        },
      };
      return stmtObj;
    },
    async batch<T = Record<string, unknown>>(stmts: Array<{ all: () => Promise<unknown> }>) {
      const results = [];
      for (const s of stmts) {
        results.push(await s.all());
      }
      return results as Array<D1Result<T>>;
    },
  } as unknown as D1Database;

  return { db, sqlite };
}

function seedUserSub(
  sqlite: DatabaseSync,
  opts: { connectCode: string; token: string; quotaBytes: number; usedBytes?: number; telegramId?: number }
) {
  const userInfo = sqlite
    .prepare(
      `INSERT INTO users (user_uuid, telegram_id, first_name, role, status)
       VALUES (?, ?, 'Tester', 'user', 'active')`
    )
    .run(`uuid-${opts.connectCode}`, opts.telegramId ?? 99887766);

  sqlite
    .prepare(
      `INSERT INTO subscriptions (
         user_id, tier, plan_tier, connect_code, token, status,
         upload_bytes, download_bytes, used_bytes, quota_bytes, traffic_limit_bytes,
         expires_at
       ) VALUES (?, 'Sentra Lite', 'free', ?, ?, 'active', 0, 0, ?, ?, ?, datetime('now', '+30 days'))`
    )
    .run(
      Number(userInfo.lastInsertRowid),
      opts.connectCode,
      opts.token,
      opts.usedBytes ?? 0,
      opts.quotaBytes,
      opts.quotaBytes
    );
}

test('POST /api/v1/telemetry/usage is idempotent per (session_id, seq) and updates used_bytes & bootstrap', async () => {
  resetAllWorkerCachesForTests();
  const { db, sqlite } = createSqliteD1();
  seedUserSub(sqlite, {
    connectCode: '12345678',
    token: 'tok-usage-test-1',
    quotaBytes: 10_000,
    usedBytes: 0,
  });

  const env = { DB: db } as unknown as Env;

  try {
    // 1. First sync (seq=1, delta=1500)
    const r1 = await routeRequest(
      new Request('https://sentra.test/api/v1/telemetry/usage', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          code: '12345678',
          session_id: 'sess-alpha-001',
          seq: 1,
          delta_bytes: 1500,
          platform: 'windows',
        }),
      }),
      env
    );
    assert.equal(r1.status, 200);
    const j1 = (await r1.json()) as Record<string, unknown>;
    assert.equal(j1.ok, true);
    assert.equal(j1.duplicate, false);
    assert.equal(j1.used_bytes, 1500);
    assert.equal(j1.quota_bytes, 10_000);
    assert.equal(j1.remaining_bytes, 8500);
    assert.equal(j1.quota_exceeded, false);

    // 2. Duplicate retry (same session_id + seq=1) must NOT double-count
    const rDup = await routeRequest(
      new Request('https://sentra.test/api/v1/telemetry/usage', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          code: '12345678',
          session_id: 'sess-alpha-001',
          seq: 1,
          delta_bytes: 1500,
          platform: 'windows',
        }),
      }),
      env
    );
    assert.equal(rDup.status, 200);
    const jDup = (await rDup.json()) as Record<string, unknown>;
    assert.equal(jDup.duplicate, true);
    assert.equal(jDup.used_bytes, 1500);
    assert.equal(jDup.remaining_bytes, 8500);

    // 3. Next sequence (seq=2, delta=2500) advances used_bytes to 4000
    const r2 = await routeRequest(
      new Request('https://sentra.test/api/v1/telemetry/usage', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          code: '12345678',
          session_id: 'sess-alpha-001',
          seq: 2,
          delta_bytes: 2500,
          platform: 'android',
        }),
      }),
      env
    );
    assert.equal(r2.status, 200);
    const j2 = (await r2.json()) as Record<string, unknown>;
    assert.equal(j2.duplicate, false);
    assert.equal(j2.used_bytes, 4000);
    assert.equal(j2.remaining_bytes, 6000);

    // 4. Unified bootstrap reflects live used_bytes & remaining_bytes immediately
    const bootRes = await routeRequest(
      new Request('https://sentra.test/api/v1/bootstrap', {
        headers: { 'X-Connect-Code': '12345678' },
      }),
      env
    );
    assert.equal(bootRes.status, 200);
    const bootJson = (await bootRes.json()) as {
      subscription: { used_bytes: number; quota_bytes: number; remaining_bytes: number; quota_exceeded: boolean };
      traffic: { total: { used_bytes: number; limit_bytes: number; remaining_bytes: number } };
    };
    assert.equal(bootJson.subscription.used_bytes, 4000);
    assert.equal(bootJson.subscription.quota_bytes, 10_000);
    assert.equal(bootJson.subscription.remaining_bytes, 6000);
    assert.equal(bootJson.subscription.quota_exceeded, false);
    assert.equal(bootJson.traffic.total.used_bytes, 4000);
  } finally {
    sqlite.close();
  }
});

test('POST /api/v1/telemetry/usage enforces 6 req/min rate limit and sends one-time Telegram quota-exceeded DM', async () => {
  resetAllWorkerCachesForTests();
  const { db, sqlite } = createSqliteD1();
  seedUserSub(sqlite, {
    connectCode: '87654321',
    token: 'tok-usage-test-2',
    quotaBytes: 5000,
    usedBytes: 0,
    telegramId: 555111222,
  });

  const telegramCalls: Array<{ url: string; body: Record<string, unknown> }> = [];
  const origFetch = globalThis.fetch;
  globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
    if (url.includes('api.telegram.org')) {
      telegramCalls.push({
        url,
        body: init?.body ? (JSON.parse(String(init.body)) as Record<string, unknown>) : {},
      });
      return new Response(JSON.stringify({ ok: true, result: { message_id: 101 } }), { status: 200 });
    }
    return origFetch(input, init);
  }) as typeof fetch;

  const env = {
    DB: db,
    TELEGRAM_BOT_TOKEN: '123456:TEST-TOKEN-FOR-UNIT-TEST',
  } as unknown as Env;

  try {
    // Request 1 crosses quota (6000 >= 5000) -> triggers quota_exceeded + 1 Telegram DM
    const overRes = await routeRequest(
      new Request('https://sentra.test/api/v1/telemetry/usage', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          code: '87654321',
          session_id: 'sess-beta-001',
          seq: 1,
          delta_bytes: 6000,
          platform: 'windows',
        }),
      }),
      env
    );
    assert.equal(overRes.status, 200);
    const overJson = (await overRes.json()) as Record<string, unknown>;
    assert.equal(overJson.quota_exceeded, true);
    assert.equal(overJson.remaining_bytes, 0);
    assert.equal(telegramCalls.length, 1);
    assert.ok(
      JSON.stringify(telegramCalls[0].body.reply_markup).includes('user_quick_renew'),
      'Telegram quota-exceeded DM must include user_quick_renew inline button'
    );

    // Requests 2..6 succeed without sending duplicate Telegram DMs
    for (let seq = 2; seq <= 6; seq++) {
      const r = await routeRequest(
        new Request('https://sentra.test/api/v1/telemetry/usage', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            code: '87654321',
            session_id: 'sess-beta-001',
            seq,
            delta_bytes: 100,
            platform: 'windows',
          }),
        }),
        env
      );
      assert.equal(r.status, 200);
    }
    assert.equal(telegramCalls.length, 1, 'Quota-exceeded Telegram DM must be sent only once');

    // Request 7 in same minute hits 6 req/min rate limit
    const limited = await routeRequest(
      new Request('https://sentra.test/api/v1/telemetry/usage', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          code: '87654321',
          session_id: 'sess-beta-001',
          seq: 7,
          delta_bytes: 100,
          platform: 'windows',
        }),
      }),
      env
    );
    assert.equal(limited.status, 429);
  } finally {
    globalThis.fetch = origFetch;
    sqlite.close();
  }
});
