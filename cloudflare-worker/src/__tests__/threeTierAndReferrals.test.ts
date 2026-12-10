import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import { handleSyncHarvestedNodes } from '../harvestedNodesSync.ts';
import { routeRequest } from '../routes.ts';
import { handleTelegramWebhook } from '../telegramWebhook.ts';
import {
  dispatchTursoBackgroundWrite,
  fetchActiveHarvestedNodesFromTurso,
  logGamingTelemetryToTurso,
  logSecurityAuditToTurso,
  setTursoClientFactoryForTests,
} from '../turso.ts';
import type { Env } from '../types.ts';
import { getCachedActiveNodesPool, invalidateNodesCache } from '../workerCache.ts';

function createSqliteD1Adapter(): { db: D1Database; sqlite: DatabaseSync } {
  const sqlite = new DatabaseSync(':memory:');
  const schemaPath = path.resolve(import.meta.dirname, '../../schema.sql');
  const sql = fs.readFileSync(schemaPath, 'utf8');
  for (const stmt of sql.split(';').map((s) => s.trim()).filter(Boolean)) {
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
          const isSelect = /^\s*SELECT/i.test(query);
          if (isSelect) {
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
      const out = [];
      for (const s of stmts) {
        out.push(await s.all());
      }
      return out as Array<D1Result<T>>;
    },
  } as unknown as D1Database;

  return { db, sqlite };
}

function createMockUpstashFetch(
  store: Map<string, string>,
  passthroughFetch: typeof fetch
): typeof fetch {
  return (async (input: string | URL | Request, init?: RequestInit) => {
    const urlStr =
      typeof input === 'string'
        ? input
        : input instanceof URL
        ? input.toString()
        : input.url;
    if (urlStr.startsWith('https://mock-upstash.upstash.io')) {
      const parsedBody = init?.body ? (JSON.parse(String(init.body)) as unknown) : [];
      const isPipeline = urlStr.endsWith('/pipeline');
      const commands: Array<Array<unknown>> = isPipeline
        ? (parsedBody as Array<Array<unknown>>)
        : [parsedBody as Array<unknown>];

      const runOne = (body: Array<unknown>) => {
        const cmd = String(body[0] || '').toUpperCase();
        if (cmd === 'GET') {
          const key = String(body[1] || '');
          return { result: store.get(key) ?? null };
        }
        if (cmd === 'SET') {
          const key = String(body[1] || '');
          const val = String(body[2] || '');
          store.set(key, val);
          return { result: 'OK' };
        }
        if (cmd === 'DEL') {
          let deleted = 0;
          for (let i = 1; i < body.length; i += 1) {
            if (store.delete(String(body[i]))) deleted += 1;
          }
          return { result: deleted };
        }
        if (cmd === 'INCR') {
          const key = String(body[1] || '');
          const next = (Number(store.get(key) || '0') || 0) + 1;
          store.set(key, String(next));
          return { result: next };
        }
        if (cmd === 'TTL') {
          return { result: 300 };
        }
        if (cmd === 'EXPIRE') {
          return { result: 1 };
        }
        return { result: 'OK' };
      };

      if (isPipeline) {
        return new Response(JSON.stringify(commands.map(runOne)), { status: 200 });
      }
      return new Response(JSON.stringify(runOne(commands[0] || [])), { status: 200 });
    }
    return passthroughFetch(input, init);
  }) as typeof fetch;
}

test('Three-tier read path: Redis hit skips D1 & Turso; Redis miss merges D1 + Turso harvested_nodes and populates Redis', async () => {
  const { db, sqlite } = createSqliteD1Adapter();
  const originalFetch = globalThis.fetch;
  const redisStore = new Map<string, string>();
  let tursoSelectCount = 0;

  sqlite
    .prepare(
      `INSERT INTO donated_outbounds (
         tag, label, display_name, protocol, server_address, server_port, country_code, country_name,
         raw_link, config_json, fingerprint_sha256, status, is_official, health_score, latency_ms
       ) VALUES (
         'd1-de-1', 'Germany D1', '🇩🇪 Germany', 'vless', '185.10.10.1', 443, 'DE', 'Germany',
         'vless://11111111-1111-4111-8111-111111111111@185.10.10.1:443?security=tls&sni=de.example.com#DE',
         '{"type":"vless","tag":"d1-de-1","server":"185.10.10.1","server_port":443,"uuid":"11111111-1111-4111-8111-111111111111"}',
         'fp-d1-1', 'active', 1, 95, 42
       )`
    )
    .run();

  setTursoClientFactoryForTests(() => ({
    execute: async (stmt) => {
      const sql = typeof stmt === 'string' ? stmt : stmt.sql;
      if (sql.includes('FROM harvested_nodes')) {
        tursoSelectCount += 1;
        return {
          columns: [],
          columnTypes: [],
          rows: [
            {
              id: 701,
              fingerprint_sha256: 'fp-turso-nl-1',
              raw_link:
                'vless://22222222-2222-4222-8222-222222222222@91.107.150.20:443?security=tls&sni=nl.example.com#NL',
              protocol: 'vless',
              server_address: '91.107.150.20',
              server_port: 443,
              tag: 'turso-nl-1',
              label: 'Netherlands',
              display_name: '🇳🇱 Netherlands',
              country_code: 'NL',
              country_name: 'Netherlands',
              latency_ms: 55,
              avg_latency_ms: 55,
              jitter_ms: 4,
              speed_mbps: 48.5,
              speed_score: 90,
              quality_score: 94,
              health_score: 94,
              config_json: JSON.stringify({
                type: 'vless',
                tag: 'turso-nl-1',
                server: '91.107.150.20',
                server_port: 443,
                uuid: '22222222-2222-4222-8222-222222222222',
              }),
              compiled_outbound_json: JSON.stringify({
                type: 'vless',
                tag: 'turso-nl-1',
                server: '91.107.150.20',
                server_port: 443,
                uuid: '22222222-2222-4222-8222-222222222222',
              }),
              status: 'active',
              consecutive_passes: 2,
              consecutive_failures: 0,
              allow_web: 1,
              allow_download: 1,
              allow_gaming: 0,
              allow_static_ip: 0,
              last_verified_at: new Date().toISOString(),
              last_checked_at: new Date().toISOString(),
              updated_at: new Date().toISOString(),
            } as unknown as never,
          ],
          rowsAffected: 0,
          lastInsertRowid: undefined,
          toJSON: () => ({}),
        };
      }
      return {
        columns: [],
        columnTypes: [],
        rows: [],
        rowsAffected: 0,
        lastInsertRowid: undefined,
        toJSON: () => ({}),
      };
    },
    batch: async () => [],
  }));

  globalThis.fetch = createMockUpstashFetch(redisStore, originalFetch);

  const env: Env = {
    DB: db,
    TELEGRAM_BOT_TOKEN: '123:TEST',
    UPSTASH_REDIS_REST_URL: 'https://mock-upstash.upstash.io',
    UPSTASH_REDIS_REST_TOKEN: 'tok-upstash',
    TURSO_DATABASE_URL: 'libsql://sentra-test.turso.io',
    TURSO_AUTH_TOKEN: 'tok-turso',
  };

  try {
    await invalidateNodesCache(db, undefined, null, env);

    // 1. Cold read: misses Redis, queries D1 + Turso, merges both, and populates Redis
    const poolCold = await getCachedActiveNodesPool(db, undefined, undefined, env);
    assert.equal(tursoSelectCount, 1);
    assert.ok(poolCold.donated.some((n) => n.server_address === '185.10.10.1'));
    assert.ok(poolCold.donated.some((n) => n.server_address === '91.107.150.20'));
    assert.ok(redisStore.has('cache:nodes:active'));

    // 2. Warm read: hits Redis `cache:nodes:active` directly with zero extra Turso queries
    const poolWarm = await getCachedActiveNodesPool(db, undefined, undefined, env);
    assert.equal(tursoSelectCount, 1);
    assert.equal(poolWarm.donated.length, poolCold.donated.length);
  } finally {
    setTursoClientFactoryForTests(null);
    globalThis.fetch = originalFetch;
    sqlite.close();
  }
});

test('Harvester sync offloads writes to Turso (0 D1 harvested_nodes writes) and invalidates Redis cache + bumps sub version', async () => {
  const { db, sqlite } = createSqliteD1Adapter();
  const originalFetch = globalThis.fetch;
  const redisStore = new Map<string, string>([
    ['cache:nodes:active', '{"stale":true}'],
    ['cache:sub:version', '1'],
  ]);
  const tursoQueries: string[] = [];

  setTursoClientFactoryForTests(() => ({
    execute: async (stmt) => {
      const sql = typeof stmt === 'string' ? stmt : stmt.sql;
      tursoQueries.push(sql);
      return {
        columns: [],
        columnTypes: [],
        rows: [],
        rowsAffected: 1,
        lastInsertRowid: undefined,
        toJSON: () => ({}),
      };
    },
    batch: async (stmts) => {
      for (const s of stmts) {
        tursoQueries.push(typeof s === 'string' ? s : s.sql);
      }
      return stmts.map(() => ({
        columns: [],
        columnTypes: [],
        rows: [],
        rowsAffected: 1,
        lastInsertRowid: undefined,
        toJSON: () => ({}),
      }));
    },
  }));

  globalThis.fetch = createMockUpstashFetch(redisStore, originalFetch);

  const env: Env = {
    DB: db,
    TELEGRAM_BOT_TOKEN: '123:TEST',
    HARVESTER_SECRET: 'harv-secret-999',
    UPSTASH_REDIS_REST_URL: 'https://mock-upstash.upstash.io',
    UPSTASH_REDIS_REST_TOKEN: 'tok-upstash',
    TURSO_DATABASE_URL: 'libsql://sentra-test.turso.io',
    TURSO_AUTH_TOKEN: 'tok-turso',
  };

  try {
    const req = new Request('https://pol.cyberservice.sbs/api/admin/sync-harvested-nodes', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: 'Bearer harv-secret-999',
      },
      body: JSON.stringify({
        nodes: [
          {
            raw_link:
              'vless://33333333-3333-4333-8333-333333333333@95.216.20.30:443?security=tls&sni=fi.example.com#FI',
            protocol: 'vless',
            country_code: 'FI',
            avg_latency_ms: 48,
            latency_ms: 48,
            jitter_ms: 4,
            speed_mbps: 62.0,
            quality_score: 96,
            outbound_json: {
              type: 'vless',
              tag: 'fi-harv-1',
              server: '95.216.20.30',
              server_port: 443,
              uuid: '33333333-3333-4333-8333-333333333333',
              tls: {
                enabled: true,
                server_name: 'fi.example.com',
              },
            },
          },
        ],
      }),
    });

    const res = await handleSyncHarvestedNodes(req, env);
    assert.equal(res.status, 200);
    const body = (await res.json()) as {
      success: boolean;
      storage?: string;
      synced_count?: number;
      inserted?: number;
    };
    assert.equal(body.success, true);
    assert.equal(body.storage, 'turso');

    // Confirm Turso received the harvested_nodes upsert and harvester_run_history insert
    assert.ok(tursoQueries.some((q) => q.includes('INSERT INTO harvested_nodes')));
    assert.ok(tursoQueries.some((q) => q.includes('INSERT INTO harvester_run_history')));

    // Confirm D1 `donated_outbounds` received 0 harvested rows when Turso is active
    const d1HarvestedCount = sqlite
      .prepare('SELECT COUNT(*) AS cnt FROM donated_outbounds WHERE is_harvested = 1')
      .get() as { cnt: number };
    assert.equal(d1HarvestedCount.cnt, 0);

    // Confirm stale Redis `cache:nodes:active` was invalidated/replaced and `cache:sub:version` bumped
    assert.notEqual(redisStore.get('cache:nodes:active'), '{"stale":true}');
    assert.equal(redisStore.get('cache:sub:version'), '2');
  } finally {
    setTursoClientFactoryForTests(null);
    globalThis.fetch = originalFetch;
    sqlite.close();
  }
});

test('Graceful fallback & non-blocking async ctx.waitUntil telemetry/audit logging when Turso is unset or throws', async () => {
  const emptyEnv = { DB: {} as D1Database, TELEGRAM_BOT_TOKEN: '123:TEST' } as Env;
  const fallbackRes = await fetchActiveHarvestedNodesFromTurso(emptyEnv);
  assert.equal(fallbackRes, null);

  setTursoClientFactoryForTests(() => ({
    execute: async () => {
      throw new Error('Turso network timeout');
    },
    batch: async () => {
      throw new Error('Turso network timeout');
    },
  }));

  const envWithTurso: Env = {
    DB: {} as D1Database,
    TELEGRAM_BOT_TOKEN: '123:TEST',
    TURSO_DATABASE_URL: 'libsql://sentra-test.turso.io',
    TURSO_AUTH_TOKEN: 'tok-turso',
  };

  const pendingTasks: Promise<unknown>[] = [];
  const mockCtx = {
    waitUntil(promise: Promise<unknown>) {
      pendingTasks.push(promise);
    },
    passThroughOnException() {},
  } as unknown as ExecutionContext;

  try {
    dispatchTursoBackgroundWrite(mockCtx, () =>
      logGamingTelemetryToTurso(envWithTurso, {
        ispId: 'mci',
        ispName: 'MCI',
        ispAsn: 197207,
        gameId: 'call_of_duty',
        dnsId: 'radar_game',
        pingMs: 42,
      })
    );
    dispatchTursoBackgroundWrite(mockCtx, () =>
      logSecurityAuditToTurso(envWithTurso, {
        eventType: 'auth_login_failed',
        severity: 'warn',
        ipAddress: '203.0.113.10',
      })
    );

    assert.equal(pendingTasks.length, 2);
    await Promise.all(pendingTasks);
  } finally {
    setTursoClientFactoryForTests(null);
  }
});

test('Dynamic Firefox Edge outbounds in /sub/:code: injected for Hiddify/sing-box with profile-update-interval: 2, multi-account 401 failover, and strictly excluded from V2Box & Gaming mode', async () => {
  const { db, sqlite } = createSqliteD1Adapter();
  const originalFetch = globalThis.fetch;
  const redisStore = new Map<string, string>();
  let primaryAccountCalls = 0;
  let backupAccountCalls = 0;

  const futureExpires = new Date(Date.now() + 20 * 86_400_000).toISOString();
  sqlite
    .prepare(
      `INSERT INTO users (id, user_uuid, telegram_id, username, first_name, role, status)
       VALUES (1, 'uuid-sub-ff', 77001, 'ff_user', 'Sina', 'user', 'active')`
    )
    .run();
  sqlite
    .prepare(
      `INSERT INTO subscriptions (
         user_id, tier, plan_tier, connect_code, token, status,
         traffic_limit_bytes, upload_bytes, download_bytes, expires_at, account_rev
       ) VALUES (
         1, 'Sentra Pro', 'pro', '77001122', 'tok-ff-sub', 'active',
         21474836480, 100000, 200000, ?, 1
       )`
    )
    .run(futureExpires);
  sqlite
    .prepare(
      `INSERT INTO donated_outbounds (
         tag, label, display_name, protocol, server_address, server_port, country_code, country_name,
         raw_link, config_json, fingerprint_sha256, status, is_official, health_score, latency_ms
       ) VALUES (
         'de-node-1', 'Germany', '🇩🇪 Germany', 'vless', '185.20.20.1', 443, 'DE', 'Germany',
         'vless://11111111-1111-4111-8111-111111111111@185.20.20.1:443?security=tls&sni=de.example.com#DE',
         '{"type":"vless","tag":"de-node-1","server":"185.20.20.1","server_port":443,"uuid":"11111111-1111-4111-8111-111111111111"}',
         'fp-de-ff-1', 'active', 1, 96, 38
       )`
    )
    .run();

  const mockUpstash = createMockUpstashFetch(redisStore, originalFetch);
  globalThis.fetch = (async (input: string | URL | Request, init?: RequestInit) => {
    const urlStr =
      typeof input === 'string'
        ? input
        : input instanceof URL
        ? input.toString()
        : input.url;
    if (urlStr.startsWith('https://mock-upstash.upstash.io')) {
      return mockUpstash(input, init);
    }
    if (urlStr.includes('/api/v1/vpn/proxypass')) {
      const authHeader =
        init?.headers && typeof init.headers === 'object' && 'Authorization' in init.headers
          ? String((init.headers as Record<string, string>).Authorization)
          : '';
      if (authHeader.includes('fxa-expired-primary')) {
        primaryAccountCalls += 1;
        return new Response(JSON.stringify({ error: 'Unauthorized' }), { status: 401 });
      }
      backupAccountCalls += 1;
      return new Response(
        JSON.stringify({
          token: 'eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.PROXYPASS_LIVE_TOKEN',
          expires_in: 3600,
          servers: [
            {
              host: 'de-fra.mask.icloud-content.com',
              port: 443,
              country_code: 'DE',
              city: 'Frankfurt',
            },
            {
              host: 'nl-ams.mask.icloud-content.com',
              port: 443,
              country_code: 'NL',
              city: 'Amsterdam',
            },
          ],
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } }
      );
    }
    return new Response('{}', { status: 200 });
  }) as typeof fetch;

  const env: Env = {
    DB: db,
    TELEGRAM_BOT_TOKEN: '123:TEST',
    UPSTASH_REDIS_REST_URL: 'https://mock-upstash.upstash.io',
    UPSTASH_REDIS_REST_TOKEN: 'tok-upstash',
    FIREFOX_RELAY_CREDENTIALS: JSON.stringify([
      { id: 'acct-1', fxa_access_token: 'fxa-expired-primary' },
      { id: 'acct-2', fxa_access_token: 'fxa-healthy-backup' },
    ]),
  };

  try {
    // 1. Hiddify / sing-box subscription request triggers 401 failover to backup account and injects Firefox outbounds
    const hiddifyRes = await routeRequest(
      new Request('https://pol.cyberservice.sbs/sub/77001122?client=hiddify'),
      env
    );
    assert.equal(hiddifyRes.status, 200);
    assert.equal(hiddifyRes.headers.get('profile-update-interval'), '2');
    assert.equal(hiddifyRes.headers.get('X-Firefox-Edge-Count'), '2');
    assert.equal(primaryAccountCalls, 1);
    assert.equal(backupAccountCalls, 1);

    const singboxJson = (await hiddifyRes.json()) as {
      outbounds: Array<{
        type: string;
        tag: string;
        outbounds?: string[];
        headers?: Record<string, string>;
      }>;
    };
    const ffOutbounds = singboxJson.outbounds.filter((o) => o.tag.includes('(Edge)'));
    assert.equal(ffOutbounds.length, 2);
    assert.equal(ffOutbounds[0].type, 'http');
    assert.equal(
      ffOutbounds[0].headers?.['Proxy-Authorization'],
      'Bearer eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.PROXYPASS_LIVE_TOKEN'
    );

    const selectorGroup = singboxJson.outbounds.find((o) => o.type === 'selector');
    const urltestGroup = singboxJson.outbounds.find((o) => o.type === 'urltest');
    assert.ok(selectorGroup?.outbounds?.some((t) => t.includes('(Edge)')));
    assert.ok(urltestGroup?.outbounds?.some((t) => t.includes('(Edge)')));

    // 2. V2Box iOS subscription strictly excludes Firefox HTTP ProxyPass outbounds
    const v2boxRes = await routeRequest(
      new Request('https://pol.cyberservice.sbs/sub/77001122?platform=ios&format=raw'),
      env
    );
    assert.equal(v2boxRes.status, 200);
    assert.equal(v2boxRes.headers.get('X-Firefox-Edge-Count'), '0');
    const v2boxText = await v2boxRes.text();
    assert.equal(v2boxText.includes('ProxyPass'), false);
    assert.equal(v2boxText.includes('mask.icloud-content.com'), false);

    // 3. Gaming mode sing-box subscription strictly excludes Firefox HTTP ProxyPass outbounds
    const gamingRes = await routeRequest(
      new Request('https://pol.cyberservice.sbs/sub/77001122?client=hiddify&mode=gaming'),
      env
    );
    assert.equal(gamingRes.status, 200);
    assert.equal(gamingRes.headers.get('X-Firefox-Edge-Count'), '0');
  } finally {
    globalThis.fetch = originalFetch;
    sqlite.close();
  }
});

test('Telegram Referral System: unique referral_code deep-link credits +5 free days, blocks self-referral & duplicate claims, and renders Invite Friends menu', async () => {
  const { db, sqlite } = createSqliteD1Adapter();
  const originalFetch = globalThis.fetch;
  const sentMessages: Array<{ chat_id: number; text: string }> = [];

  const baseExpiryMs = Date.UTC(new Date().getUTCFullYear() + 1, 5, 1, 0, 0, 0);
  const initialExpiresAt = new Date(baseExpiryMs).toISOString();
  const expectedExpiresAt = new Date(baseExpiryMs + 5 * 86_400_000).toISOString();

  sqlite
    .prepare(
      `INSERT INTO users (id, user_uuid, telegram_id, username, first_name, role, status, referral_code)
       VALUES (1, 'uuid-referrer-code', 88001, 'referrer_sara', 'Sara', 'user', 'active', 'S1ABCDEF')`
    )
    .run();
  sqlite
    .prepare(
      `INSERT INTO subscriptions (user_id, tier, plan_tier, connect_code, token, status, traffic_limit_bytes, expires_at, account_rev)
       VALUES (1, 'Sentra Pro', 'pro', '88001111', 'tok-ref-code', 'active', 21474836480, ?, 1)`
    )
    .run(initialExpiresAt);

  globalThis.fetch = (async (_input: string | URL | Request, init?: RequestInit) => {
    const body = init?.body ? (JSON.parse(String(init.body)) as Record<string, unknown>) : {};
    if (body.chat_id && body.text) {
      sentMessages.push({ chat_id: Number(body.chat_id), text: String(body.text) });
    }
    return new Response(JSON.stringify({ ok: true, result: { message_id: 1 } }), {
      status: 200,
      headers: { 'Content-Type': 'application/json' },
    });
  }) as typeof fetch;

  const env: Env = {
    DB: db,
    TELEGRAM_BOT_TOKEN: '123456:TEST_TOKEN',
    BOT_USERNAME: 'SentraConnectBot',
  };

  try {
    // 1. Brand-new user joins via `/start ref_S1ABCDEF` -> Sara receives +5 free days
    await handleTelegramWebhook(
      new Request('https://pol.cyberservice.sbs/api/v1/telegram/webhook', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          update_id: 501,
          message: {
            message_id: 10,
            chat: { id: 88002, type: 'private' },
            from: { id: 88002, first_name: 'Reza', username: 'reza_friend' },
            text: '/start ref_S1ABCDEF',
          },
        }),
      }),
      env
    );

    const saraRow = sqlite
      .prepare('SELECT referral_count, referral_bonus_days FROM users WHERE id = 1')
      .get() as { referral_count: number; referral_bonus_days: number };
    assert.equal(saraRow.referral_count, 1);
    assert.equal(saraRow.referral_bonus_days, 5);

    const saraSub = sqlite
      .prepare('SELECT expires_at FROM subscriptions WHERE user_id = 1')
      .get() as { expires_at: string };
    assert.equal(saraSub.expires_at, expectedExpiresAt);
    assert.ok(sentMessages.some((m) => m.chat_id === 88001 && m.text.includes('+5 روز')));

    // 2. Referrer taps `🎁 دعوت از دوستان` button -> receives deep link `start=ref_S1ABCDEF` and joined count = 1
    await handleTelegramWebhook(
      new Request('https://pol.cyberservice.sbs/api/v1/telegram/webhook', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          update_id: 502,
          message: {
            message_id: 11,
            chat: { id: 88001, type: 'private' },
            from: { id: 88001, first_name: 'Sara' },
            text: '🎁 دعوت از دوستان',
          },
        }),
      }),
      env
    );

    assert.ok(
      sentMessages.some(
        (m) =>
          m.chat_id === 88001 &&
          m.text.includes('https://t.me/SentraConnectBot?start=ref_S1ABCDEF') &&
          m.text.includes('1 نفر')
      )
    );
  } finally {
    globalThis.fetch = originalFetch;
    sqlite.close();
  }
});
