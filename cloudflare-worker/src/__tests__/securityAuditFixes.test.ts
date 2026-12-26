import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import workerDefault, { resolveAllowedOrigin } from '../index.ts';
import {
  AUTH_PBKDF2_ITERATIONS,
  hashPassword,
  resetAuthRateLimitsForTests,
  verifyPassword,
} from '../auth.ts';
import { routeRequest } from '../routes.ts';
import type { Env } from '../types.ts';
import { resetAllWorkerCachesForTests } from '../workerCache.ts';

function createInstrumentedD1(): {
  db: D1Database;
  sqlite: DatabaseSync;
  getSubLookupCount: () => number;
  resetCounts: () => void;
} {
  const sqlite = new DatabaseSync(':memory:');
  const schemaPath = path.resolve(import.meta.dirname, '../../schema.sql');
  const sql = fs.readFileSync(schemaPath, 'utf8');
  for (const stmt of sql.split(';').map((s) => s.trim()).filter(Boolean)) {
    sqlite.exec(stmt);
  }

  let subLookups = 0;

  const db = {
    prepare(query: string) {
      let params: unknown[] = [];
      const stmtObj = {
        bind(...args: unknown[]) {
          params = args;
          return stmtObj;
        },
        async first<T = Record<string, unknown>>() {
          if (/FROM\s+subscriptions/i.test(query) && /connect_code/i.test(query)) {
            subLookups += 1;
          }
          const row = sqlite.prepare(query).get(...(params as never[])) as T | undefined;
          return row ?? null;
        },
        async all<T = Record<string, unknown>>() {
          if (/FROM\s+subscriptions/i.test(query) && /connect_code/i.test(query)) {
            subLookups += 1;
          }
          const rows = sqlite.prepare(query).all(...(params as never[])) as T[];
          return { results: rows };
        },
        async run() {
          const info = sqlite.prepare(query).run(...(params as never[]));
          return {
            success: true,
            meta: { last_row_id: Number(info.lastInsertRowid) },
          };
        },
      };
      return stmtObj;
    },
  } as unknown as D1Database;

  return {
    db,
    sqlite,
    getSubLookupCount: () => subLookups,
    resetCounts: () => {
      subLookups = 0;
    },
  };
}

test('GET /api/v1/bootstrap rejects query-param codes and rate-limits repeated invalid codes via Upstash BEFORE D1 lookup', async () => {
  resetAllWorkerCachesForTests();
  resetAuthRateLimitsForTests();
  const { db, sqlite, getSubLookupCount, resetCounts } = createInstrumentedD1();
  const originalFetch = globalThis.fetch;

  // Simulated Upstash Redis store over REST /pipeline
  const redisCounts = new Map<string, number>();
  const upstashCommands: string[][] = [];

  globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const urlStr = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
    if (urlStr === 'https://upstash.test.local/pipeline') {
      const cmds = JSON.parse(String(init?.body || '[]')) as Array<Array<string | number>>;
      const results = cmds.map((cmd) => {
        const op = String(cmd[0]).toUpperCase();
        const key = String(cmd[1] ?? '');
        upstashCommands.push([op, key]);
        if (op === 'GET') {
          return { result: redisCounts.has(key) ? String(redisCounts.get(key)) : null };
        }
        if (op === 'TTL') {
          return { result: redisCounts.has(key) ? 300 : -2 };
        }
        if (op === 'INCR') {
          const next = (redisCounts.get(key) ?? 0) + 1;
          redisCounts.set(key, next);
          return { result: next };
        }
        if (op === 'EXPIRE') {
          return { result: 1 };
        }
        return { result: 'OK' };
      });
      return new Response(JSON.stringify(results), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    }
    return originalFetch(input, init);
  }) as typeof fetch;

  const env: Env = {
    DB: db,
    UPSTASH_REDIS_REST_URL: 'https://upstash.test.local',
    UPSTASH_REDIS_REST_TOKEN: 'upstash-test-token',
  };

  try {
    // 1. Query-param ?code= and ?connect_code= must be strictly rejected
    const q1 = await routeRequest(
      new Request('https://sentra-core.kziepr.workers.dev/api/v1/bootstrap?code=12345678', {
        method: 'GET',
        headers: { 'CF-Connecting-IP': '198.51.100.200' },
      }),
      env
    );
    assert.equal(q1.status, 400);
    const q1Body = (await q1.json()) as { code: string };
    assert.equal(q1Body.code, 'QUERY_CODE_NOT_ALLOWED');

    const q2 = await routeRequest(
      new Request('https://sentra-core.kziepr.workers.dev/api/v1/bootstrap?connect_code=12345678', {
        method: 'GET',
        headers: { 'CF-Connecting-IP': '198.51.100.200' },
      }),
      env
    );
    assert.equal(q2.status, 400);
    assert.equal(getSubLookupCount(), 0);

    // 2. Repeated invalid X-Connect-Code attempts from same IP trigger Upstash rate limit BEFORE D1 lookup
    for (let i = 0; i < 5; i += 1) {
      const badResp = await routeRequest(
        new Request('https://sentra-core.kziepr.workers.dev/api/v1/bootstrap', {
          method: 'GET',
          headers: {
            'CF-Connecting-IP': '198.51.100.201',
            'X-Connect-Code': `9999000${i}`,
          },
        }),
        env
      );
      assert.equal(badResp.status, 401);
    }

    assert.equal(getSubLookupCount(), 5);
    resetCounts();

    // 6th attempt (even with a valid-looking connect code) MUST return 429 BEFORE querying D1 subscriptions
    const blockedResp = await routeRequest(
      new Request('https://sentra-core.kziepr.workers.dev/api/v1/bootstrap', {
        method: 'GET',
        headers: {
          'CF-Connecting-IP': '198.51.100.201',
          'X-Connect-Code': '12345678',
        },
      }),
      env
    );
    assert.equal(blockedResp.status, 429);
    assert.ok(Number(blockedResp.headers.get('Retry-After')) >= 1);
    assert.equal(getSubLookupCount(), 0, 'Rate-limited bootstrap must NOT query D1 subscriptions');
    assert.ok(
      upstashCommands.some(([op, key]) => op === 'GET' && key === 'rl:auth:invalid_code:198.51.100.201')
    );
  } finally {
    globalThis.fetch = originalFetch;
    resetAuthRateLimitsForTests();
    resetAllWorkerCachesForTests();
    sqlite.close();
  }
});

test('CORS allowlist rejects arbitrary *.pages.dev origins while allowing exact production and CORS_ORIGIN domains', async () => {
  const env = {
    CORS_ORIGIN: 'https://panel.sentravpn.example, https://app.sentravpn.example',
    MINIAPP_URL: 'https://sentra.pages.dev',
  } as Env;

  const evilOrigins = [
    'https://evil.pages.dev',
    'https://attacker-preview.pages.dev',
    'https://preview-999.sentra.pages.dev',
    'https://sentra.pages.dev.evil.com',
  ];

  for (const origin of evilOrigins) {
    const req = new Request('https://sentra-core.kziepr.workers.dev/api/v1/bootstrap', {
      method: 'OPTIONS',
      headers: { Origin: origin },
    });
    assert.equal(resolveAllowedOrigin(req, env), null, `Must reject origin ${origin}`);

    const resp = await workerDefault.fetch(req, env, {} as ExecutionContext);
    assert.equal(resp.status, 204);
    assert.equal(resp.headers.get('Access-Control-Allow-Origin'), null);
  }

  const validOrigins = [
    'https://sentra.pages.dev',
    'https://sentravpn.pages.dev',
    'https://pol.cyberservice.sbs',
    'https://illidan904.github.io',
    'https://panel.sentravpn.example',
    'https://app.sentravpn.example',
    'tauri://localhost',
  ];

  for (const origin of validOrigins) {
    const req = new Request('https://sentra-core.kziepr.workers.dev/api/v1/bootstrap', {
      method: 'OPTIONS',
      headers: { Origin: origin },
    });
    assert.equal(resolveAllowedOrigin(req, env), origin, `Must allow origin ${origin}`);

    const resp = await workerDefault.fetch(req, env, {} as ExecutionContext);
    assert.equal(resp.status, 204);
    assert.equal(resp.headers.get('Access-Control-Allow-Origin'), origin);
  }
});

test('PBKDF2-SHA256 100k new hashes and legacy 15k hashes both verify cleanly during login', async () => {
  resetAllWorkerCachesForTests();
  resetAuthRateLimitsForTests();
  const { db, sqlite } = createInstrumentedD1();

  try {
    assert.equal(AUTH_PBKDF2_ITERATIONS, 100_000);

    // Build a real 15,000-iteration legacy hash
    const legacySalt = new Uint8Array([10, 20, 30, 40, 50, 60, 70, 80, 90, 100, 110, 120, 130, 140, 150, 160]);
    const legacyKey = await crypto.subtle.importKey(
      'raw',
      new TextEncoder().encode('LegacyUserPass8'),
      'PBKDF2',
      false,
      ['deriveBits']
    );
    const legacyBits = new Uint8Array(
      await crypto.subtle.deriveBits(
        { name: 'PBKDF2', salt: legacySalt, iterations: 15_000, hash: 'SHA-256' },
        legacyKey,
        256
      )
    );
    const toHex = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
    const legacyHash = `pbkdf2_sha256$15000$${toHex(legacySalt)}$${toHex(legacyBits)}`;

    sqlite
      .prepare(
        `INSERT INTO users (user_uuid, username, password_hash, first_name, role, status)
         VALUES ('legacy-uuid-1', 'legacy_user', ?, 'Legacy', 'user', 'active')`
      )
      .run(legacyHash);

    const newHash = await hashPassword('ModernUserPass8');
    assert.ok(newHash.startsWith('pbkdf2_sha256$100000$'));
    assert.equal(await verifyPassword('ModernUserPass8', newHash), true);
    assert.equal(await verifyPassword('LegacyUserPass8', legacyHash), true);

    sqlite
      .prepare(
        `INSERT INTO users (user_uuid, username, password_hash, first_name, role, status)
         VALUES ('modern-uuid-1', 'modern_user', ?, 'Modern', 'user', 'active')`
      )
      .run(newHash);

    const legacyRow = sqlite.prepare("SELECT id FROM users WHERE user_uuid = 'legacy-uuid-1'").get() as { id: number };
    const modernRow = sqlite.prepare("SELECT id FROM users WHERE user_uuid = 'modern-uuid-1'").get() as { id: number };
    sqlite
      .prepare(
        `INSERT INTO subscriptions (user_id, tier, plan_tier, connect_code, token, status, expires_at)
         VALUES (?, 'Sentra Pro', 'pro', '11110001', 'tok_legacy_pro_1', 'active', '2029-01-01T00:00:00Z'),
                (?, 'Sentra Pro', 'pro', '11110002', 'tok_modern_pro_1', 'active', '2029-01-01T00:00:00Z')`
      )
      .run(legacyRow.id, modernRow.id);

    const env = { DB: db } as Env;
    const ctx = {} as ExecutionContext;

    const legacyLogin = await routeRequest(
      new Request('https://sentra-core.kziepr.workers.dev/api/v1/auth/login', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'CF-Connecting-IP': '198.51.100.210',
        },
        body: JSON.stringify({ username: 'legacy_user', password: 'LegacyUserPass8' }),
      }),
      env,
      ctx
    );
    assert.equal(legacyLogin.status, 200);

    const modernLogin = await routeRequest(
      new Request('https://sentra-core.kziepr.workers.dev/api/v1/auth/login', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'CF-Connecting-IP': '198.51.100.211',
        },
        body: JSON.stringify({ username: 'modern_user', password: 'ModernUserPass8' }),
      }),
      env,
      ctx
    );
    assert.equal(modernLogin.status, 200);
  } finally {
    resetAuthRateLimitsForTests();
    resetAllWorkerCachesForTests();
    sqlite.close();
  }
});
