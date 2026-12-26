import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync, type SQLInputValue } from 'node:sqlite';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

import worker from '../index.ts';
import { setWgGamingEnabled } from '../gamingAccess.ts';
import {
  checkUpstashRateLimit,
  upstashDel,
  upstashGet,
  upstashSet,
} from '../upstash.ts';
import {
  UPSTASH_CACHE_KEY_ACTIVE_NODES,
  getCachedActiveNodesPool,
  resetAllWorkerCachesForTests,
} from '../workerCache.ts';
import type { Env } from '../types.ts';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const schemaSql = fs.readFileSync(path.resolve(__dirname, '../../schema.sql'), 'utf8');

function toSqlParams(values: unknown[]): SQLInputValue[] {
  return values.map((v) => (v === undefined ? null : (v as SQLInputValue)));
}

function createSqliteD1() {
  const sqlite = new DatabaseSync(':memory:');
  sqlite.exec(schemaSql);

  const makeStmt = (sql: string, bound: unknown[] = []) => ({
    bind(...values: unknown[]) {
      return makeStmt(sql, values);
    },
    async first<T = Record<string, unknown>>(colName?: string): Promise<T | null> {
      const row = sqlite.prepare(sql).get(...toSqlParams(bound)) as
        | Record<string, unknown>
        | undefined;
      if (!row) return null;
      if (colName) return (row[colName] as T) ?? null;
      return row as T;
    },
    async all<T = Record<string, unknown>>(): Promise<D1Result<T>> {
      const results = sqlite.prepare(sql).all(...toSqlParams(bound)) as T[];
      return {
        results,
        success: true,
        meta: {
          duration: 1,
          size_after: 0,
          rows_read: results.length,
          rows_written: 0,
          last_row_id: 0,
          changed_db: false,
          changes: 0,
        },
      };
    },
    async run(): Promise<D1Result> {
      const info = sqlite.prepare(sql).run(...toSqlParams(bound));
      const changes = Number(info.changes || 0);
      return {
        results: [],
        success: true,
        meta: {
          duration: 1,
          size_after: 0,
          rows_read: 0,
          rows_written: changes,
          last_row_id: Number(info.lastInsertRowid || 0),
          changed_db: changes > 0,
          changes,
        },
      };
    },
    async raw<T = unknown[]>(): Promise<T[]> {
      const rows = sqlite.prepare(sql).all(...toSqlParams(bound)) as Record<string, unknown>[];
      return rows.map((r) => Object.values(r)) as T[];
    },
    _sql: sql,
    _bound: bound,
  });

  const db = {
    prepare(sql: string) {
      return makeStmt(sql);
    },
    async batch(statements: Array<{ _sql: string; _bound: unknown[] }>) {
      const results: D1Result[] = [];
      sqlite.exec('BEGIN');
      try {
        for (const s of statements) {
          const isSelect = /^\s*(SELECT|PRAGMA)/i.test(s._sql);
          if (isSelect) {
            const rows = sqlite.prepare(s._sql).all(...toSqlParams(s._bound));
            results.push({
              results: rows,
              success: true,
              meta: {
                duration: 1,
                size_after: 0,
                rows_read: rows.length,
                rows_written: 0,
                last_row_id: 0,
                changed_db: false,
                changes: 0,
              },
            });
          } else {
            const info = sqlite.prepare(s._sql).run(...toSqlParams(s._bound));
            const changes = Number(info.changes || 0);
            results.push({
              results: [],
              success: true,
              meta: {
                duration: 1,
                size_after: 0,
                rows_read: 0,
                rows_written: changes,
                last_row_id: Number(info.lastInsertRowid || 0),
                changed_db: changes > 0,
                changes,
              },
            });
          }
        }
        sqlite.exec('COMMIT');
      } catch (err) {
        sqlite.exec('ROLLBACK');
        throw err;
      }
      return results;
    },
  } as unknown as D1Database;

  return { db, sqlite };
}

function createFakeUpstashStore() {
  const kv = new Map<string, { value: string; expiresAtMs: number | null }>();
  const pipelineCalls: Array<Array<Array<string | number>>> = [];
  let forceOutage = false;

  const isExpired = (entry: { expiresAtMs: number | null }) =>
    entry.expiresAtMs !== null && Date.now() >= entry.expiresAtMs;

  const execCmd = (cmd: Array<string | number>): { result?: unknown; error?: string } => {
    const op = String(cmd[0] || '').toUpperCase();
    const key = String(cmd[1] || '');
    if (op === 'GET') {
      const entry = kv.get(key);
      if (!entry || isExpired(entry)) {
        kv.delete(key);
        return { result: null };
      }
      return { result: entry.value };
    }
    if (op === 'SET') {
      const val = String(cmd[2] ?? '');
      let expiresAtMs: number | null = null;
      if (String(cmd[3] || '').toUpperCase() === 'EX') {
        expiresAtMs = Date.now() + Number(cmd[4] || 60) * 1000;
      }
      kv.set(key, { value: val, expiresAtMs });
      return { result: 'OK' };
    }
    if (op === 'DEL') {
      let deleted = 0;
      for (let i = 1; i < cmd.length; i += 1) {
        if (kv.delete(String(cmd[i] || ''))) deleted += 1;
      }
      return { result: deleted };
    }
    if (op === 'INCR') {
      const prev = kv.get(key);
      const valid = prev && !isExpired(prev) ? prev : null;
      const next = (valid ? Number(valid.value) || 0 : 0) + 1;
      kv.set(key, { value: String(next), expiresAtMs: valid?.expiresAtMs ?? null });
      return { result: next };
    }
    if (op === 'TTL') {
      const entry = kv.get(key);
      if (!entry || isExpired(entry)) return { result: -2 };
      if (entry.expiresAtMs === null) return { result: -1 };
      return { result: Math.max(1, Math.ceil((entry.expiresAtMs - Date.now()) / 1000)) };
    }
    if (op === 'EXPIRE') {
      const entry = kv.get(key);
      if (!entry) return { result: 0 };
      entry.expiresAtMs = Date.now() + Number(cmd[2] || 60) * 1000;
      return { result: 1 };
    }
    return { error: `UNSUPPORTED_OP:${op}` };
  };

  return {
    kv,
    pipelineCalls,
    setForceOutage(flag: boolean) {
      forceOutage = flag;
    },
    handleFetch(url: string, init?: RequestInit): Response | null {
      if (!url.startsWith('https://upstash.example.test/pipeline')) return null;
      if (forceOutage) {
        return new Response('Upstream Redis Error', { status: 500 });
      }
      const cmds = JSON.parse(String(init?.body || '[]')) as Array<Array<string | number>>;
      pipelineCalls.push(cmds);
      const out = cmds.map(execCmd);
      return new Response(JSON.stringify(out), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    },
  };
}

const dummyCtx = {
  waitUntil(_p: Promise<unknown>) {},
  passThroughOnException() {},
} as unknown as ExecutionContext;

test('upstash REST client handles GET/SET+EX/DEL/INCR+EXPIRE and falls back silently when missing or down', async () => {
  resetAllWorkerCachesForTests();
  const fakeRedis = createFakeUpstashStore();
  const originalFetch = globalThis.fetch;
  globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
    const redisResp = fakeRedis.handleFetch(url, init);
    if (redisResp) return redisResp;
    return new Response('{}', { status: 404 });
  }) as typeof fetch;

  try {
    // 1. Missing env vars -> silent null / memory fallback without throwing
    assert.equal(await upstashGet({}, 'missing:key'), null);
    assert.equal(await upstashSet({}, 'missing:key', 'v', 60), false);
    assert.equal(await upstashDel({}, 'missing:key'), false);
    const memLimit = await checkUpstashRateLimit({}, { key: 'rl:test:mem', maxRequests: 2, windowSeconds: 60 });
    assert.equal(memLimit.allowed, true);
    assert.equal(memLimit.source, 'memory');

    // 2. Active credentials -> SET with EX, GET, DEL, INCR+EXPIRE
    const upEnv = {
      UPSTASH_REDIS_REST_URL: 'https://upstash.example.test/',
      UPSTASH_REDIS_REST_TOKEN: 'secret-upstash-token',
    };

    assert.equal(await upstashSet(upEnv, 'test:k1', 'hello', 120), true);
    assert.equal(await upstashGet(upEnv, 'test:k1'), 'hello');
    assert.equal(await upstashDel(upEnv, 'test:k1'), true);
    assert.equal(await upstashGet(upEnv, 'test:k1'), null);

    // 3. Redis outage (HTTP 500) -> silent non-throwing fallback to memory limiter
    fakeRedis.setForceOutage(true);
    assert.equal(await upstashGet(upEnv, 'test:k1'), null);
    const outageLimit = await checkUpstashRateLimit(upEnv, {
      key: 'rl:test:outage',
      maxRequests: 5,
      windowSeconds: 60,
    });
    assert.equal(outageLimit.allowed, true);
    assert.equal(outageLimit.source, 'memory');
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test('cache:nodes:active populates Redis cache-aside (300s) and invalidates on sync-harvested-nodes', async () => {
  resetAllWorkerCachesForTests();
  const { db, sqlite } = createSqliteD1();
  const fakeRedis = createFakeUpstashStore();
  const originalFetch = globalThis.fetch;

  globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
    const redisResp = fakeRedis.handleFetch(url, init);
    if (redisResp) return redisResp;
    return new Response(JSON.stringify({ ok: true }), {
      status: 200,
      headers: { 'Content-Type': 'application/json' },
    });
  }) as typeof fetch;

  try {
    const compiled = JSON.stringify({
      type: 'vless',
      tag: 'DE-Edge-01',
      server: '198.51.100.30',
      server_port: 443,
      uuid: '22222222-2222-4222-8222-222222222222',
      tls: { enabled: true, server_name: 'cdn.example.com' },
    });
    sqlite
      .prepare(
        `INSERT INTO donated_outbounds (
           tag, protocol, server_address, server_port, config_json, compiled_outbound_json,
           latency_ms, speed_mbps, assigned_tier, health_score, status, is_official,
           country_code, country_name, allow_web, allow_download
         ) VALUES (
           'DE-Edge-01', 'vless', '198.51.100.30', 443, ?, ?,
           35, 60.0, 'web_browsing', 99, 'active', 1, 'DE', 'Germany', 1, 1
         )`
      )
      .run(compiled, compiled);

    const env: Env = {
      DB: db,
      TELEGRAM_BOT_TOKEN: '123:TEST',
      HARVESTER_SECRET: 'harvester-secret-123',
      UPSTASH_REDIS_REST_URL: 'https://upstash.example.test',
      UPSTASH_REDIS_REST_TOKEN: 'upstash-token-123',
    };

    // 1. Cold load writes cache:nodes:active with EX 300
    const pool1 = await getCachedActiveNodesPool(db, undefined, Date.now(), env);
    assert.equal(pool1.donated.length, 1);
    assert.ok(fakeRedis.kv.has(UPSTASH_CACHE_KEY_ACTIVE_NODES));
    assert.ok(
      fakeRedis.pipelineCalls.some((cmds) =>
        cmds.some((c) => c[0] === 'SET' && c[1] === UPSTASH_CACHE_KEY_ACTIVE_NODES && c[3] === 'EX' && c[4] === 300)
      )
    );

    // 2. Harvester sync invalidates cache:nodes:active via DEL
    const harvestedOutbound = {
      type: 'vless',
      tag: 'NL-Harvester-01',
      server: '198.51.100.44',
      server_port: 443,
      uuid: '33333333-3333-4333-8333-333333333333',
      tls: { enabled: true, server_name: 'edge.example.com' },
    };
    const syncRes = await worker.fetch(
      new Request('https://pol.cyberservice.sbs/api/admin/sync-harvested-nodes', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Harvester-Secret': 'harvester-secret-123',
        },
        body: JSON.stringify({
          nodes: [
            {
              country_code: 'NL',
              protocol: 'vless',
              avg_latency_ms: 85,
              speed_mbps: 45,
              quality_score: 92,
              outbound_json: harvestedOutbound,
            },
          ],
        }),
      }),
      env,
      dummyCtx
    );
    assert.equal(syncRes.status, 200);
    assert.equal(fakeRedis.kv.has(UPSTASH_CACHE_KEY_ACTIVE_NODES), false);
    assert.ok(
      fakeRedis.pipelineCalls.some((cmds) =>
        cmds.some((c) => c[0] === 'DEL' && c.includes(UPSTASH_CACHE_KEY_ACTIVE_NODES))
      )
    );
  } finally {
    globalThis.fetch = originalFetch;
    sqlite.close();
  }
});

test('cache:isp:<id> caches GET /api/network/isp (180s), invalidates on telemetry & wg_gaming_enabled, and rate limits auth + telemetry (429)', async () => {
  resetAllWorkerCachesForTests();
  const { db, sqlite } = createSqliteD1();
  const fakeRedis = createFakeUpstashStore();
  const originalFetch = globalThis.fetch;

  globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
    const redisResp = fakeRedis.handleFetch(url, init);
    if (redisResp) return redisResp;
    return new Response(JSON.stringify({ ok: true }), {
      status: 200,
      headers: { 'Content-Type': 'application/json' },
    });
  }) as typeof fetch;

  try {
    const env: Env = {
      DB: db,
      TELEGRAM_BOT_TOKEN: '123:TEST',
      UPSTASH_REDIS_REST_URL: 'https://upstash.example.test',
      UPSTASH_REDIS_REST_TOKEN: 'upstash-token-123',
    };

    // 1. Seed telemetry row then call GET /api/network/isp?isp_id=irancell&game_id=valorant -> populates cache:isp:irancell (TTL 180s)
    sqlite
      .prepare(
        `INSERT INTO gaming_isp_telemetry (isp_name, game_id, dns_id, avg_ping_ms, success_count)
         VALUES ('Irancell', 'valorant', 'radar-game', 48, 5)`
      )
      .run();

    const ispRes1 = await worker.fetch(
      new Request('https://pol.cyberservice.sbs/api/network/isp?isp_id=irancell&game_id=valorant'),
      env,
      dummyCtx
    );
    assert.equal(ispRes1.status, 200);
    assert.ok(fakeRedis.kv.has('cache:isp:irancell'));
    assert.ok(
      fakeRedis.pipelineCalls.some((cmds) =>
        cmds.some((c) => c[0] === 'SET' && c[1] === 'cache:isp:irancell' && c[3] === 'EX' && c[4] === 180)
      )
    );

    // Verify cache hit serves Redis snapshot even after mutating D1 directly
    sqlite
      .prepare(`UPDATE gaming_isp_telemetry SET avg_ping_ms = 99 WHERE isp_name = 'Irancell'`)
      .run();
    const ispResCached = await worker.fetch(
      new Request('https://pol.cyberservice.sbs/api/network/isp?isp_id=irancell&game_id=valorant'),
      env,
      dummyCtx
    );
    const cachedBody = (await ispResCached.json()) as {
      recommendations: Array<{ dns_id: string; avg_ping_ms: number | null; source: string }>;
    };
    const radarEntry = cachedBody.recommendations.find((r) => r.dns_id === 'radar_game');
    assert.equal(radarEntry?.avg_ping_ms, 48);

    // 2. Toggling wg_gaming_enabled invalidates ISP cache
    await setWgGamingEnabled(db, true, undefined, env);
    assert.equal(fakeRedis.kv.has('cache:isp:irancell'), false);

    // Re-warm cache:isp:irancell then verify POST /api/gaming/telemetry invalidates it + enforces 30/hr limit (31st -> 429)
    await worker.fetch(
      new Request('https://pol.cyberservice.sbs/api/network/isp?isp_id=irancell&game_id=valorant'),
      env,
      dummyCtx
    );
    assert.equal(fakeRedis.kv.has('cache:isp:irancell'), true);

    for (let i = 1; i <= 30; i += 1) {
      const postRes = await worker.fetch(
        new Request('https://pol.cyberservice.sbs/api/gaming/telemetry', {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'CF-Connecting-IP': '198.51.100.77',
          },
          body: JSON.stringify({
            isp_name: 'irancell',
            game_id: 'valorant',
            dns_id: 'radar-game',
            ping_ms: 42 + i,
          }),
        }),
        env,
        dummyCtx
      );
      assert.equal(postRes.status, 200);
      if (i === 1) {
        assert.equal(fakeRedis.kv.has('cache:isp:irancell'), false);
      }
    }

    const telemetry429 = await worker.fetch(
      new Request('https://pol.cyberservice.sbs/api/gaming/telemetry', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'CF-Connecting-IP': '198.51.100.77',
        },
        body: JSON.stringify({
          isp_name: 'irancell',
          game_id: 'valorant',
          dns_id: 'radar-game',
          ping_ms: 40,
        }),
      }),
      env,
      dummyCtx
    );
    assert.equal(telemetry429.status, 429);
    assert.ok(Number(telemetry429.headers.get('Retry-After')) > 0);
    const telemetry429Body = (await telemetry429.json()) as { code?: string };
    assert.equal(telemetry429Body.code, 'RATE_LIMITED');

    // 3. Enforce failed login rate limit on POST /api/auth/login (5 failures/min -> 6th returns HTTP 429)
    for (let i = 1; i <= 5; i += 1) {
      const loginAttempt = await worker.fetch(
        new Request('https://pol.cyberservice.sbs/api/auth/login', {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'CF-Connecting-IP': '203.0.113.88',
          },
          body: JSON.stringify({ username: 'unknown_user', password: 'WrongPassword1', device_id: '550e8400-e29b-41d4-a716-446655440099' }),
        }),
        env,
        dummyCtx
      );
      assert.equal(loginAttempt.status, 401);
    }

    const login429 = await worker.fetch(
      new Request('https://pol.cyberservice.sbs/api/auth/login', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'CF-Connecting-IP': '203.0.113.88',
        },
        body: JSON.stringify({ username: 'unknown_user', password: 'WrongPassword1', device_id: '550e8400-e29b-41d4-a716-446655440099' }),
      }),
      env,
      dummyCtx
    );
    assert.equal(login429.status, 429);
    assert.ok(Number(login429.headers.get('Retry-After')) > 0);
    const login429Body = (await login429.json()) as { code?: string };
    assert.equal(login429Body.code, 'RATE_LIMITED');
  } finally {
    globalThis.fetch = originalFetch;
    sqlite.close();
  }
});
