import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import { setEdgeCacheOverrideForTests } from '../edgeCache.ts';
import {
  FREE_TOKEN_BURST_MAX_REQUESTS,
  FREE_TOKEN_BURST_RETRY_AFTER_SEC,
} from '../freeTierOptimization.ts';
import {
  buildStaticFreeShardUrls,
  computeFreeUserShardIndex,
  normalizeStaticEdgeBaseUrl,
  STATIC_FREE_SHARD_COUNT,
} from '../openBridge.ts';
import { routeRequest } from '../routes.ts';
import { handleTelegramWebhook } from '../telegramWebhook.ts';
import type { Env } from '../types.ts';
import { recordAndGetFreeActiveLoad, resetUpstashFallbackForTests } from '../upstash.ts';
import { resetAllWorkerCachesForTests } from '../workerCache.ts';

interface InstrumentedEnv {
  env: Env;
  sqlite: DatabaseSync;
  kvPuts: string[];
  d1WriteQueries: string[];
  d1SelectCount: () => number;
  resetCounters: () => void;
}

function createInstrumentedEnv(extraEnv?: Partial<Env>): InstrumentedEnv {
  const sqlite = new DatabaseSync(':memory:');
  const schemaPath = path.resolve(import.meta.dirname, '../../schema.sql');
  const schemaSql = fs.readFileSync(schemaPath, 'utf8');
  for (const stmt of schemaSql.split(';').map((s) => s.trim()).filter(Boolean)) {
    sqlite.exec(stmt);
  }

  const kvStore = new Map<string, string>();
  const kvPuts: string[] = [];
  const d1WriteQueries: string[] = [];
  let selectCount = 0;

  const kv = {
    async get(key: string) {
      return kvStore.get(key) ?? null;
    },
    async put(key: string, value: string) {
      kvPuts.push(key);
      kvStore.set(key, value);
    },
    async delete(key: string) {
      kvStore.delete(key);
    },
  } as unknown as KVNamespace;

  const recordSql = (query: string) => {
    const trimmed = query.trim();
    if (/^(INSERT|UPDATE|DELETE|REPLACE|CREATE|ALTER|DROP)\b/i.test(trimmed)) {
      d1WriteQueries.push(trimmed);
    } else if (/^SELECT\b/i.test(trimmed)) {
      selectCount += 1;
    }
  };

  const db = {
    prepare(query: string) {
      let params: unknown[] = [];
      const stmtObj = {
        bind(...args: unknown[]) {
          params = args;
          return stmtObj;
        },
        async first<T = Record<string, unknown>>() {
          recordSql(query);
          const row = sqlite.prepare(query).get(...(params as never[])) as T | undefined;
          return row ?? null;
        },
        async all<T = Record<string, unknown>>() {
          recordSql(query);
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
          recordSql(query);
          const info = sqlite.prepare(query).run(...(params as never[]));
          return {
            success: true,
            meta: { last_row_id: Number(info.lastInsertRowid), changes: Number(info.changes) },
          };
        },
      };
      return stmtObj;
    },
    async batch(stmts: Array<{ all: () => Promise<unknown> }>) {
      const results = [];
      for (const s of stmts) {
        results.push(await s.all());
      }
      return results;
    },
  } as unknown as D1Database;

  const env: Env = {
    DB: db,
    SENTRA_KV: kv,
    TELEGRAM_BOT_TOKEN: '123456:test-token',
    PUBLIC_BASE_URL: 'https://pol.cyberservice.sbs',
    ...extraEnv,
  };

  return {
    env,
    sqlite,
    kvPuts,
    d1WriteQueries,
    d1SelectCount: () => selectCount,
    resetCounters: () => {
      kvPuts.length = 0;
      d1WriteQueries.length = 0;
      selectCount = 0;
    },
  };
}

function seedUsersAndHealthyNodes(sqlite: DatabaseSync): {
  freeCode: string;
  paidCode: string;
} {
  const nowIso = new Date().toISOString();
  const futureIso = new Date(Date.now() + 30 * 86_400_000).toISOString();

  const freeUser = sqlite
    .prepare(
      `INSERT INTO users (user_uuid, telegram_id, username, first_name, role, status)
       VALUES (?, ?, ?, ?, 'user', 'active')`
    )
    .run('free-opt-uuid', 771001, 'free_opt', 'FreeOpt');
  sqlite
    .prepare(
      `INSERT INTO subscriptions (
         user_id, tier, plan_tier, plan_type, connect_code, token, status,
         used_bytes, quota_bytes, traffic_limit_bytes, max_concurrent_devices, expires_at
       ) VALUES (?, 'Sentra Lite', 'free', 'free', '44556677', 'tok_free_opt_1', 'active', 0, 10737418240, 10737418240, 3, '2020-01-01T00:00:00.000Z')`
    )
    .run(Number(freeUser.lastInsertRowid));

  const paidUser = sqlite
    .prepare(
      `INSERT INTO users (user_uuid, telegram_id, username, first_name, role, status)
       VALUES (?, ?, ?, ?, 'user', 'active')`
    )
    .run('paid-opt-uuid', 771002, 'paid_opt', 'PaidOpt');
  sqlite
    .prepare(
      `INSERT INTO subscriptions (
         user_id, tier, plan_tier, plan_type, connect_code, token, status,
         used_bytes, quota_bytes, traffic_limit_bytes, max_concurrent_devices, expires_at
       ) VALUES (?, 'Sentra Unified', 'pro', 'sentra_unified', '99887766', 'tok_paid_opt_1', 'active', 0, 53687091200, 53687091200, 3, ?)`
    )
    .run(Number(paidUser.lastInsertRowid), futureIso);

  for (let i = 1; i <= 3; i++) {
    sqlite
      .prepare(
        `INSERT INTO donated_outbounds (
           tag, protocol, server_address, server_port, config_json, raw_link,
           latency_ms, speed_mbps, assigned_tier, health_score, status, fail_count,
           is_official, country_code, country_name, allow_web, allow_download,
           allow_gaming, allow_static_ip, last_checked_at, created_at, updated_at
         ) VALUES (
           ?, 'vless', ?, 443, ?, ?,
           ?, 30, 'web_browsing', 95, 'active', 0,
           1, 'DE', 'Germany', 1, 1,
           0, 0, ?, ?, ?
         )`
      )
      .run(
        `de-opt-${i}`,
        `198.51.100.${10 + i}`,
        JSON.stringify({
          type: 'vless',
          tag: `de-opt-${i}`,
          server: `198.51.100.${10 + i}`,
          server_port: 443,
          uuid: `11111111-2222-3333-4444-55555555550${i}`,
          tls: { enabled: true, server_name: 'example.com' },
        }),
        `vless://11111111-2222-3333-4444-55555555550${i}@198.51.100.${10 + i}:443?security=tls&sni=example.com#DE-${i}`,
        40 + i * 5,
        nowIso,
        nowIso,
        nowIso
      );
  }

  return { freeCode: '44556677', paidCode: '99887766' };
}

test('Free /sub/:code emits Profile-Update-Interval: 6, weak ETag, 304 Not Modified, zero KV.put, and zero D1 writes', async () => {
  resetAllWorkerCachesForTests();
  const edgeStore = new Map<string, Response>();
  setEdgeCacheOverrideForTests({
    async match(request: RequestInfo | URL) {
      const key = typeof request === 'string' ? request : request instanceof URL ? request.toString() : request.url;
      const found = edgeStore.get(key);
      return found ? found.clone() : undefined;
    },
    async put(request: RequestInfo | URL, response: Response) {
      const key = typeof request === 'string' ? request : request instanceof URL ? request.toString() : request.url;
      edgeStore.set(key, response.clone());
    },
  });

  try {
    const inst = createInstrumentedEnv();
    const { freeCode } = seedUsersAndHealthyNodes(inst.sqlite);
    inst.resetCounters();

    const first = await routeRequest(
      new Request(`https://pol.cyberservice.sbs/sub/${freeCode}?format=singbox`),
      inst.env
    );
    assert.equal(first.status, 200);
    assert.equal(first.headers.get('Profile-Update-Interval'), '6');
    assert.equal(
      first.headers.get('Subscription-Userinfo'),
      'upload=0; download=0; total=0; expire=0'
    );
    const etag = first.headers.get('ETag');
    assert.ok(etag && etag.startsWith('W/"free-'), `expected deterministic weak ETag, got ${etag}`);
    assert.equal(inst.kvPuts.length, 0, `expected zero KV.put on Free /sub, saw: ${inst.kvPuts.join(',')}`);
    assert.equal(
      inst.d1WriteQueries.length,
      0,
      `expected zero D1 writes on Free /sub, saw: ${inst.d1WriteQueries.join(' ; ')}`
    );

    // Second request with matching If-None-Match returns 304 immediately with zero compilation & zero KV/D1 writes
    inst.resetCounters();
    const notModified = await routeRequest(
      new Request(`https://pol.cyberservice.sbs/sub/${freeCode}?format=singbox`, {
        headers: { 'If-None-Match': etag },
      }),
      inst.env
    );
    assert.equal(notModified.status, 304);
    assert.equal(notModified.headers.get('ETag'), etag);
    assert.equal(notModified.headers.get('Profile-Update-Interval'), '6');
    assert.equal(await notModified.text(), '');
    assert.equal(inst.kvPuts.length, 0);
    assert.equal(inst.d1WriteQueries.length, 0);

    // Third request without If-None-Match serves from Edge Cache (caches.default) HIT
    const edgeHit = await routeRequest(
      new Request(`https://pol.cyberservice.sbs/sub/${freeCode}?format=singbox`),
      inst.env
    );
    assert.equal(edgeHit.status, 200);
    assert.equal(edgeHit.headers.get('X-Sentra-Sub-Cache'), 'HIT');
    assert.equal(inst.kvPuts.length, 0);
    assert.equal(inst.d1WriteQueries.length, 0);
  } finally {
    setEdgeCacheOverrideForTests(null);
    resetAllWorkerCachesForTests();
  }
});

test('Upstash recordAndGetFreeActiveLoad deduplicates SADD/EXPIRE per isolate and caches SCARD for 60s', async () => {
  resetUpstashFallbackForTests();
  const commandsSent: string[][] = [];
  const originalFetch = globalThis.fetch;

  globalThis.fetch = (async (_input: string | URL | Request, init?: RequestInit) => {
    const parsed = JSON.parse(String(init?.body || '[]')) as string[][];
    for (const cmd of parsed) {
      commandsSent.push(cmd);
    }
    const results = parsed.map((cmd) => {
      if (cmd[0] === 'SCARD') return { result: 42 };
      return { result: 1 };
    });
    return new Response(JSON.stringify(results), {
      status: 200,
      headers: { 'Content-Type': 'application/json' },
    });
  }) as typeof fetch;

  try {
    const env = {
      DB: {} as D1Database,
      UPSTASH_REDIS_REST_URL: 'https://fake.upstash.io',
      UPSTASH_REDIS_REST_TOKEN: 'secret-token',
    } as Env;

    const baseNow = 1_770_000_000_000;
    const count1 = await recordAndGetFreeActiveLoad(env, 'tok_same_user', baseNow);
    assert.equal(count1.activeLoad, 42);
    assert.deepEqual(
      commandsSent.map((c) => c[0]),
      ['SADD', 'EXPIRE', 'SCARD']
    );

    // Same token within 60s -> ZERO Upstash commands
    const count2 = await recordAndGetFreeActiveLoad(env, 'tok_same_user', baseNow + 15_000);
    assert.equal(count2.activeLoad, 42);
    assert.equal(commandsSent.length, 3);

    // Different token within 60s -> only SADD (EXPIRE already sent for bucket, SCARD cache increments locally 42->43)
    const count3 = await recordAndGetFreeActiveLoad(env, 'tok_second_user', baseNow + 20_000);
    assert.equal(count3.activeLoad, 43);
    assert.deepEqual(
      commandsSent.map((c) => c[0]),
      ['SADD', 'EXPIRE', 'SCARD', 'SADD']
    );

    // Same token after 65s (SCARD TTL expired, same 15m bucket) -> only SCARD (no duplicate SADD/EXPIRE)
    const count4 = await recordAndGetFreeActiveLoad(env, 'tok_same_user', baseNow + 65_000);
    assert.equal(count4.activeLoad, 42);
    assert.deepEqual(
      commandsSent.map((c) => c[0]),
      ['SADD', 'EXPIRE', 'SCARD', 'SADD', 'SCARD']
    );
  } finally {
    globalThis.fetch = originalFetch;
    resetUpstashFallbackForTests();
  }
});

test('Free anti-leak burst guard throttles 9th request in 10m with HTTP 429 before D1, while Paid tier is never throttled', async () => {
  resetAllWorkerCachesForTests();
  const inst = createInstrumentedEnv();
  const { freeCode, paidCode } = seedUsersAndHealthyNodes(inst.sqlite);

  // 8 allowed requests for Free token
  for (let i = 0; i < FREE_TOKEN_BURST_MAX_REQUESTS; i++) {
    const resp = await routeRequest(
      new Request(`https://pol.cyberservice.sbs/sub/${freeCode}?format=v2ray`),
      inst.env
    );
    assert.equal(resp.status, 200, `Free request #${i + 1} should succeed`);
  }

  // 9th request MUST fail with 429 + Retry-After: 600 BEFORE hitting D1
  inst.resetCounters();
  const blocked = await routeRequest(
    new Request(`https://pol.cyberservice.sbs/sub/${freeCode}?format=v2ray`),
    inst.env
  );
  assert.equal(blocked.status, 429);
  assert.equal(blocked.headers.get('Retry-After'), String(FREE_TOKEN_BURST_RETRY_AFTER_SEC));
  assert.equal(
    inst.d1SelectCount(),
    0,
    'Free burst guard must short-circuit with 429 before querying D1'
  );

  // Paid subscription is NEVER throttled even past 8 requests
  for (let i = 0; i < FREE_TOKEN_BURST_MAX_REQUESTS + 2; i++) {
    const paidResp = await routeRequest(
      new Request(`https://pol.cyberservice.sbs/sub/${paidCode}?format=v2ray`),
      inst.env
    );
    assert.equal(paidResp.status, 200, `Paid request #${i + 1} must never be rate-limited`);
  }
});

test('Telegram free_connect_guide uses deterministic 20-shard Cloudflare Pages URLs when STATIC_EDGE_BASE_URL is configured', async () => {
  resetAllWorkerCachesForTests();
  const telegramUserId = 99441122;
  const expectedShard = computeFreeUserShardIndex(telegramUserId, STATIC_FREE_SHARD_COUNT);
  assert.ok(expectedShard >= 0 && expectedShard < STATIC_FREE_SHARD_COUNT);
  assert.equal(
    expectedShard,
    computeFreeUserShardIndex(telegramUserId, STATIC_FREE_SHARD_COUNT),
    'Shard assignment must be deterministic'
  );

  assert.equal(normalizeStaticEdgeBaseUrl('http://insecure.example.com'), null);
  assert.equal(normalizeStaticEdgeBaseUrl('https://user:pass@edge.sentravpn.sbs'), null);
  assert.equal(normalizeStaticEdgeBaseUrl('https://edge.sentravpn.sbs/'), 'https://edge.sentravpn.sbs');

  const expectedStatic = buildStaticFreeShardUrls('https://edge.sentravpn.sbs', telegramUserId);
  assert.ok(expectedStatic);
  assert.equal(expectedStatic.shard, expectedShard);
  assert.equal(
    expectedStatic.hiddifySubUrl,
    `https://edge.sentravpn.sbs/free/hiddify/s${expectedShard}.txt`
  );
  assert.equal(
    expectedStatic.singboxSubUrl,
    `https://edge.sentravpn.sbs/free/singbox/s${expectedShard}.json`
  );
  assert.equal(
    expectedStatic.hiddifyOpenUrl,
    `https://edge.sentravpn.sbs/open.html?app=hiddify&sub=${encodeURIComponent(expectedStatic.hiddifySubUrl)}&name=SentraVPN%20Free`
  );
  assert.equal(
    expectedStatic.singboxOpenUrl,
    `https://edge.sentravpn.sbs/open.html?app=singbox&sub=${encodeURIComponent(expectedStatic.singboxSubUrl)}&name=SentraVPN%20Free`
  );

  const inst = createInstrumentedEnv({
    STATIC_EDGE_BASE_URL: 'https://edge.sentravpn.sbs/',
  });
  const tgCalls: Array<{ method: string; body: Record<string, unknown> }> = [];
  const originalFetch = globalThis.fetch;

  globalThis.fetch = (async (input: string | URL | Request, init?: RequestInit) => {
    const url = String(input);
    const method = url.slice(url.lastIndexOf('/') + 1);
    const body = JSON.parse(String(init?.body || '{}')) as Record<string, unknown>;
    tgCalls.push({ method, body });
    return new Response(JSON.stringify({ ok: true, result: { message_id: 202 } }), {
      status: 200,
      headers: { 'Content-Type': 'application/json' },
    });
  }) as typeof fetch;

  try {
    const req = new Request('https://pol.cyberservice.sbs/api/v1/telegram/webhook', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        update_id: 79001,
        callback_query: {
          id: 'cb_static_edge_free',
          from: { id: telegramUserId, first_name: 'Aria', username: 'aria_free' },
          message: {
            message_id: 25,
            chat: { id: telegramUserId, type: 'private' },
            text: 'Main Menu',
          },
          data: 'free_connect_guide',
        },
      }),
    });

    const resp = await handleTelegramWebhook(req, inst.env);
    assert.equal(resp.status, 200);

    const viewCall = tgCalls.find((c) => c.method === 'editMessageText' || c.method === 'sendMessage');
    assert.ok(viewCall);

    const text = String(viewCall.body.text || '');
    assert.ok(text.includes(`<code>${expectedStatic.hiddifySubUrl}</code>`));
    assert.ok(text.includes(`<code>${expectedStatic.singboxSubUrl}</code>`));

    const rows = (
      viewCall.body.reply_markup as {
        inline_keyboard: Array<Array<{ text: string; url?: string; callback_data?: string }>>;
      }
    ).inline_keyboard;

    assert.equal(rows[0][0].url, expectedStatic.hiddifyOpenUrl);
    assert.equal(rows[0][1].url, expectedStatic.singboxOpenUrl);
  } finally {
    globalThis.fetch = originalFetch;
  }
});
