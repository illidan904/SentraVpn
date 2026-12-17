import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { fileURLToPath } from 'node:url';
import {
  createDonatedPanel,
  createProvisionedAccount,
  GIB_BYTES,
} from '../donatedPanelStore.ts';
import {
  probeEdgeEndpointReachability,
  resetEdgeProbeStateForTests,
  setEdgeNodeProbeOverrideForTests,
} from '../edgeNodeProbe.ts';
import { encryptPanelCredentials } from '../panelVault.ts';
import { routeRequest } from '../routes.ts';
import {
  ADMIN_ONLY_ERROR_TEXT,
  resetTelegramPanelFlowStateForTests,
} from '../telegramPanelFlows.ts';
import { handleTelegramWebhook } from '../telegramWebhook.ts';
import type { Env } from '../types.ts';
import { UPSTASH_SUB_CACHE_VERSION_KEY } from '../upstash.ts';
import {
  resetAllWorkerCachesForTests,
  UPSTASH_CACHE_KEY_ACTIVE_NODES,
} from '../workerCache.ts';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const WORKER_ROOT = path.resolve(__dirname, '../..');
const SCHEMA_SQL = fs.readFileSync(path.join(WORKER_ROOT, 'schema.sql'), 'utf8');
const TEST_VAULT_KEY = 'unit-test-node-sync-vault-key-2026!';
const VALID_REALITY_PBK = 'c3ByaW5nX3Rlc3RfcHVibGljX2tleV8xMjM0NTY3ODkwMQ';

function createSqliteD1Adapter(): { db: D1Database; sqlite: DatabaseSync } {
  const sqlite = new DatabaseSync(':memory:');
  sqlite.exec(SCHEMA_SQL);

  const db = {
    prepare(query: string) {
      let bound: unknown[] = [];
      const stmtObj = {
        bind(...values: unknown[]) {
          bound = values;
          return stmtObj;
        },
        async first<T = Record<string, unknown>>() {
          const row = sqlite.prepare(query).get(...(bound as never[])) as T | undefined;
          return row ?? null;
        },
        async all<T = Record<string, unknown>>() {
          const rows = sqlite.prepare(query).all(...(bound as never[])) as T[];
          return { results: rows, success: true, meta: {} };
        },
        async run() {
          const res = sqlite.prepare(query).run(...(bound as never[]));
          return {
            results: [],
            success: true,
            meta: {
              last_row_id: Number(res.lastInsertRowid || 0),
              changes: Number(res.changes || 0),
            },
          };
        },
      };
      return stmtObj;
    },
    async batch(statements: Array<{ all?: () => Promise<unknown>; run?: () => Promise<unknown> }>) {
      const results = [];
      for (const s of statements) {
        if (typeof s.all === 'function') {
          results.push(await s.all());
        } else if (typeof s.run === 'function') {
          results.push(await s.run());
        }
      }
      return results;
    },
  } as unknown as D1Database;

  return { db, sqlite };
}

function createMemoryRedisStore() {
  const store = new Map<string, string>();
  let subVersion = 1;
  const delCalls: string[][] = [];
  const requests: Array<{ url: string; body?: string }> = [];

  const handleUpstashUrl = (url: string, init?: RequestInit): Response | null => {
    if (!url.startsWith('https://mock-upstash.example.com')) return null;
    const rawBody = typeof init?.body === 'string' ? init.body : undefined;
    requests.push({ url, body: rawBody });

    const parsed = new URL(url);
    const parts = parsed.pathname.split('/').filter(Boolean).map(decodeURIComponent);
    const cmd = (parts[0] || '').toUpperCase();

    if (cmd === 'GET') {
      const key = parts[1] || '';
      const val = key === UPSTASH_SUB_CACHE_VERSION_KEY ? String(subVersion) : store.get(key) ?? null;
      return new Response(JSON.stringify({ result: val }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    }

    if (cmd === 'SET') {
      const key = parts[1] || '';
      const val = parts[2] || '';
      store.set(key, val);
      return new Response(JSON.stringify({ result: 'OK' }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    }

    if (cmd === 'DEL') {
      const keys = parts.slice(1);
      delCalls.push(keys);
      let count = 0;
      for (const k of keys) {
        if (store.delete(k)) count += 1;
      }
      return new Response(JSON.stringify({ result: count }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    }

    if (cmd === 'INCR') {
      const key = parts[1] || '';
      if (key === UPSTASH_SUB_CACHE_VERSION_KEY) {
        subVersion += 1;
        return new Response(JSON.stringify({ result: subVersion }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      const next = Number(store.get(key) || '0') + 1;
      store.set(key, String(next));
      return new Response(JSON.stringify({ result: next }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    }

    if (cmd === 'EXPIRE') {
      return new Response(JSON.stringify({ result: 1 }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    }

    if (url.endsWith('/pipeline') && rawBody) {
      const ops = JSON.parse(rawBody) as string[][];
      const results = ops.map((op) => {
        const opCmd = String(op[0] || '').toUpperCase();
        const opKey = String(op[1] || '');
        if (opCmd === 'GET') {
          const val =
            opKey === UPSTASH_SUB_CACHE_VERSION_KEY ? String(subVersion) : store.get(opKey) ?? null;
          return { result: val };
        }
        if (opCmd === 'SET' && opKey) {
          store.set(opKey, String(op[2] ?? ''));
          return { result: 'OK' };
        }
        if (opCmd === 'DEL') {
          const keys = op.slice(1).map(String);
          delCalls.push(keys);
          let count = 0;
          for (const k of keys) {
            if (store.delete(k)) count += 1;
          }
          return { result: count };
        }
        if (opCmd === 'INCR') {
          if (opKey === UPSTASH_SUB_CACHE_VERSION_KEY) {
            subVersion += 1;
            return { result: subVersion };
          }
          const next = Number(store.get(opKey) || '0') + 1;
          store.set(opKey, String(next));
          return { result: next };
        }
        if (opCmd === 'TTL') {
          return { result: 60 };
        }
        return { result: 1 };
      });
      return new Response(JSON.stringify(results), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    }

    return new Response(JSON.stringify({ result: null }), { status: 200 });
  };

  return { store, getSubVersion: () => subVersion, delCalls, requests, handleUpstashUrl };
}

function seedActiveSubscriber(sqlite: DatabaseSync, connectCode = '12345678'): void {
  sqlite.exec(`
    INSERT INTO users (id, user_uuid, telegram_id, first_name, role)
    VALUES (100, 'user-uuid-100', 990001, 'TestAdmin', 'admin');
    INSERT INTO subscriptions (
      id, user_id, tier, plan_tier, plan_type, connect_code, token, status,
      used_bytes, traffic_limit_bytes, expires_at
    ) VALUES (
      100, 100, 'Sentra Pro', 'pro', 'pro', '${connectCode}', 'legacy-non8-sub-token-unused', 'active',
      1048576, 107374182400, datetime('now', '+30 days')
    );
  `);
}

function makeWebhookRequest(update: Record<string, unknown>): Request {
  return new Request('https://api.sentravpn.ir/api/v1/telegram/webhook', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(update),
  });
}

function createTestEnv(db: D1Database, overrides: Partial<Env> = {}): Env {
  return {
    DB: db,
    ADMIN_SECRET: 'super-secret-admin-key-2026',
    ADMIN_TG_IDS: '990001',
    ADMIN_TELEGRAM_ID: '990001',
    PANEL_VAULT_KEY: TEST_VAULT_KEY,
    TELEGRAM_BOT_TOKEN: '123456:TEST_BOT_SECRET_TOKEN',
    UPSTASH_REDIS_REST_URL: 'https://mock-upstash.example.com',
    UPSTASH_REDIS_REST_TOKEN: 'upstash-secret-token-2026',
    PUBLIC_BASE_URL: 'https://api.sentravpn.ir',
    ...overrides,
  } as Env;
}

function withMockedFetch<T>(
  handler: (url: string, init?: RequestInit) => Promise<Response>,
  fn: () => Promise<T>
): Promise<T> {
  const orig = globalThis.fetch;
  globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const u = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
    return await handler(u, init);
  }) as typeof fetch;
  return fn().finally(() => {
    globalThis.fetch = orig;
  });
}

test('Bot node ingestion flushes Redis + sub version and immediately serves /v1/nodes, /api/nodes, /nodes, and /sub/:code (Hiddify/SFI/Raw)', async () => {
  resetAllWorkerCachesForTests();
  resetTelegramPanelFlowStateForTests();
  resetEdgeProbeStateForTests();

  const { db, sqlite } = createSqliteD1Adapter();
  seedActiveSubscriber(sqlite, '87654321');
  const redis = createMemoryRedisStore();

  // Seed stale empty pool & stale empty Hiddify sub payload in Upstash Redis
  redis.store.set(
    UPSTASH_CACHE_KEY_ACTIVE_NODES,
    JSON.stringify({ donated: [], core: [], cachedAt: Date.now() })
  );
  redis.store.set('cache:sub:87654321:singbox_v1:v1:web_browsing:lite', JSON.stringify({ outbounds: [] }));
  const initialVersion = redis.getSubVersion();

  const sentTgMessages: string[] = [];
  const env = createTestEnv(db);

  await withMockedFetch(async (url, init) => {
    const r = redis.handleUpstashUrl(url, init);
    if (r) return r;
    if (url.startsWith('https://api.telegram.org/bot')) {
      if (init?.body && typeof init.body === 'string') {
        const parsed = JSON.parse(init.body) as { text?: string };
        if (parsed.text) sentTgMessages.push(parsed.text);
      }
      return new Response(JSON.stringify({ ok: true, result: { message_id: 1 } }), { status: 200 });
    }
    throw new Error(`Unexpected fetch URL: ${url}`);
  }, async () => {
    // 1. Admin clicks "All" allocation button
    await handleTelegramWebhook(
      makeWebhookRequest({
        update_id: 1,
        callback_query: {
          id: 'cb-1',
          from: { id: 990001, first_name: 'Admin' },
          message: { message_id: 10, chat: { id: 990001, type: 'private' } },
          data: 'adm_ob_alloc_all',
        },
      }),
      env
    );

    // 2. Admin submits valid VLESS Reality link
    const vlessUri = `vless://11111111-2222-3333-4444-555555555555@198.51.100.42:443?encryption=none&security=reality&sni=www.cloudflare.com&fp=chrome&pbk=${VALID_REALITY_PBK}&sid=ab12cd34&type=tcp#Germany%20Bot%20Node`;
    await handleTelegramWebhook(
      makeWebhookRequest({
        update_id: 2,
        message: {
          message_id: 11,
          chat: { id: 990001, type: 'private' },
          from: { id: 990001, first_name: 'Admin' },
          text: vlessUri,
        },
      }),
      env
    );

    // Cache invalidation should have removed cache:nodes:active & bumped cache:sub:version
    assert.equal(redis.store.has(UPSTASH_CACHE_KEY_ACTIVE_NODES), false);
    assert.ok(redis.getSubVersion() > initialVersion);
    assert.ok(
      sentTgMessages.some((m) => m.includes('اوتباند رسمی با موفقیت اضافه شد')),
      'Telegram webhook should confirm node insertion'
    );

    // 3. Verify /v1/nodes returns the new node immediately (not 5m stale)
    const v1Resp = await routeRequest(
      new Request('https://api.sentravpn.ir/v1/nodes', {
        headers: { Authorization: 'Bearer 87654321' },
      }),
      env
    );
    assert.equal(v1Resp.status, 200);
    const v1Json = (await v1Resp.json()) as {
      nodes: Array<{ server_address: string; uri: string | null }>;
    };
    assert.ok(v1Json.nodes.length >= 1, '/v1/nodes must include newly added node');
    assert.equal(v1Json.nodes[0].server_address, '198.51.100.42');
    assert.ok(v1Json.nodes[0].uri?.startsWith('vless://11111111-'));

    // 4. Verify /api/nodes and /nodes also serve the new node
    const apiNodesResp = await routeRequest(
      new Request('https://api.sentravpn.ir/api/nodes', {
        headers: { Authorization: 'Bearer 87654321' },
      }),
      env
    );
    assert.equal(apiNodesResp.status, 200);
    const apiNodesJson = (await apiNodesResp.json()) as {
      nodes: Array<{ server_address: string }>;
    };
    assert.ok(apiNodesJson.nodes.some((n) => n.server_address === '198.51.100.42'));

    const publicNodesResp = await routeRequest(
      new Request('https://api.sentravpn.ir/nodes'),
      env
    );
    assert.equal(publicNodesResp.status, 200);
    const publicNodesJson = (await publicNodesResp.json()) as {
      nodes: Array<{ protocol: string }>;
    };
    assert.ok(publicNodesJson.nodes.length >= 1, '/nodes must return newly added node');

    // 5. Verify /sub/:code returns non-empty outbounds for Hiddify, SFI, and Raw V2Box
    const hiddifyResp = await routeRequest(
      new Request('https://api.sentravpn.ir/sub/87654321', {
        headers: { 'User-Agent': 'HiddifyNext/2.5.7' },
      }),
      env
    );
    assert.equal(hiddifyResp.status, 200);
    assert.ok(hiddifyResp.headers.get('Subscription-Userinfo'));
    const hiddifyJson = (await hiddifyResp.json()) as {
      outbounds: Array<{ type: string; server?: string }>;
    };
    assert.ok(
      hiddifyJson.outbounds.some((o) => o.type === 'vless' && o.server === '198.51.100.42'),
      'Hiddify profile must include the newly added VLESS outbound'
    );

    const sfiResp = await routeRequest(
      new Request('https://api.sentravpn.ir/sub/87654321', {
        headers: { 'User-Agent': 'SFI/1.11.0' },
      }),
      env
    );
    assert.equal(sfiResp.status, 200);
    const sfiJson = (await sfiResp.json()) as {
      outbounds: Array<{ type: string; server?: string }>;
    };
    assert.ok(sfiJson.outbounds.some((o) => o.type === 'vless' && o.server === '198.51.100.42'));

    const rawResp = await routeRequest(
      new Request('https://api.sentravpn.ir/sub/87654321?format=raw', {
        headers: { 'User-Agent': 'V2Box/3.10' },
      }),
      env
    );
    assert.equal(rawResp.status, 200);
    const rawBody = await rawResp.text();
    assert.ok(rawBody.includes('vless://11111111-'));

    // 6. Verify legacy non-8-digit unauthenticated token still returns 403 PUBLIC_SUB_DISABLED
    const legacyResp = await routeRequest(
      new Request('https://api.sentravpn.ir/sub/legacy-token-disabled', {
        headers: { 'User-Agent': 'HiddifyNext/2.5.7' },
      }),
      env
    );
    assert.equal(legacyResp.status, 403);
    const legacyJson = (await legacyResp.json()) as { code?: string };
    assert.equal(legacyJson.code, 'PUBLIC_SUB_DISABLED');
  });
});

test('Zero active nodes with recent pending nodes runs SSRF-safe edge probe, logs warning, and promotes reachable node to active', async () => {
  resetAllWorkerCachesForTests();
  resetEdgeProbeStateForTests();

  const { db, sqlite } = createSqliteD1Adapter();
  seedActiveSubscriber(sqlite, '22334455');

  // Insert one SSRF-blocked pending host and one valid external recent pending node
  const ssrfConfig = JSON.stringify({
    type: 'vless',
    tag: 'Local Pending',
    server: '127.0.0.1',
    server_port: 443,
    uuid: 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee',
  });
  const goodConfig = JSON.stringify({
    type: 'vless',
    tag: 'Finland Pending #1',
    server: '203.0.113.55',
    server_port: 443,
    uuid: 'bbbbbbbb-cccc-dddd-eeee-ffffffffffff',
    tls: {
      enabled: true,
      server_name: 'cdn.example.net',
      utls: { enabled: true, fingerprint: 'chrome' },
      reality: { enabled: true, public_key: VALID_REALITY_PBK, short_id: '12ab34cd' },
    },
  });

  sqlite
    .prepare(
      `INSERT INTO donated_outbounds (
        tag, protocol, server_address, server_port, config_json, compiled_outbound_json,
        status, health_score, latency_ms, country_code, country_name,
        allow_web, allow_download, allow_gaming, allow_static_ip, created_at
      ) VALUES (?, 'vless', ?, 443, ?, ?, 'pending', 85, 90, 'FI', 'Finland 🇫🇮', 1, 1, 1, 0, CURRENT_TIMESTAMP)`
    )
    .run('Local Pending', '127.0.0.1', ssrfConfig, ssrfConfig);

  sqlite
    .prepare(
      `INSERT INTO donated_outbounds (
        tag, protocol, server_address, server_port, config_json, compiled_outbound_json,
        status, health_score, latency_ms, country_code, country_name,
        allow_web, allow_download, allow_gaming, allow_static_ip, created_at
      ) VALUES (?, 'vless', ?, 443, ?, ?, 'pending', 85, 90, 'FI', 'Finland 🇫🇮', 1, 1, 1, 0, CURRENT_TIMESTAMP)`
    )
    .run('Finland Pending #1', '203.0.113.55', goodConfig, goodConfig);

  // Confirm direct probe rejects SSRF targets BEFORE calling override
  let probeCalledHosts: string[] = [];
  setEdgeNodeProbeOverrideForTests(async (host, port) => {
    probeCalledHosts.push(`${host}:${port}`);
    return { reachable: host === '203.0.113.55', latencyMs: 38 };
  });

  const loopbackBlocked = await probeEdgeEndpointReachability('127.0.0.1', 443);
  assert.equal(loopbackBlocked.reachable, false);
  assert.equal(loopbackBlocked.reason, 'SSRF_BLOCKED_HOST');

  const metaBlocked = await probeEdgeEndpointReachability('169.254.169.254', 80);
  assert.equal(metaBlocked.reachable, false);
  assert.equal(metaBlocked.reason, 'SSRF_BLOCKED_HOST');
  assert.equal(probeCalledHosts.length, 0, 'SSRF hosts must be blocked before network probe');

  const warnings: string[] = [];
  const origWarn = console.warn;
  console.warn = (...args: unknown[]) => {
    warnings.push(args.map((a) => String(a)).join(' '));
  };

  try {
    const env = createTestEnv(db, {
      UPSTASH_REDIS_REST_URL: undefined,
      UPSTASH_REDIS_REST_TOKEN: undefined,
    });

    const resp = await routeRequest(
      new Request('https://api.sentravpn.ir/v1/nodes', {
        headers: { Authorization: 'Bearer 22334455' },
      }),
      env
    );
    assert.equal(resp.status, 200);
    const body = (await resp.json()) as { nodes: Array<{ server_address: string }> };

    assert.ok(
      warnings.some((w) => w.includes('[Sentra Zero Active Nodes]')),
      'Structured diagnostic warning must be emitted when active nodes count is 0'
    );
    assert.ok(probeCalledHosts.includes('203.0.113.55:443'));
    assert.equal(body.nodes.length, 1);
    assert.equal(body.nodes[0].server_address, '203.0.113.55');

    // Verify D1 row promoted to active & Hiddify /sub now returns it
    const rowStatus = sqlite
      .prepare("SELECT status FROM donated_outbounds WHERE server_address = '203.0.113.55'")
      .get() as { status: string };
    assert.equal(rowStatus.status, 'active');

    const subResp = await routeRequest(
      new Request('https://api.sentravpn.ir/sub/22334455', {
        headers: { 'User-Agent': 'HiddifyNext/2.5.7' },
      }),
      env
    );
    assert.equal(subResp.status, 200);
    const subJson = (await subResp.json()) as {
      outbounds: Array<{ type: string; server?: string }>;
    };
    assert.ok(subJson.outbounds.some((o) => o.type === 'vless' && o.server === '203.0.113.55'));
  } finally {
    console.warn = origWarn;
    setEdgeNodeProbeOverrideForTests(null);
  }
});

test('sp_ provisioned sub and /v1/nodes unify D1 donated_outbounds + core outbounds when panel remote_sub_url is empty', async () => {
  resetAllWorkerCachesForTests();
  resetEdgeProbeStateForTests();

  const { db, sqlite } = createSqliteD1Adapter();
  const env = createTestEnv(db, {
    UPSTASH_REDIS_REST_URL: undefined,
    UPSTASH_REDIS_REST_TOKEN: undefined,
  });

  // Insert an active core outbound (non-loopback)
  sqlite
    .prepare(
      `INSERT INTO outbounds (
         tag, protocol, mode_category, server_address, server_port,
         uuid, network_transport, tls_enabled, tls_sni, reality_public_key, reality_short_id,
         country_code, is_active
       ) VALUES ('NL Core #1', 'vless', 'web_browsing', '192.0.2.88', 443,
         'cccccccc-1111-2222-3333-444444444444', 'tcp', 1, 'cdn.cloudflare.com', ?, 'aa11bb22',
         'NL', 1)`
    )
    .run(VALID_REALITY_PBK);

  // Create active donated panel + provisioned sp_ account whose remote_sub_url returns empty body
  const encryptedCreds = await encryptPanelCredentials(
    { api_key: 'panel-secret-uuid-999' },
    TEST_VAULT_KEY
  );
  const panel = await createDonatedPanel(env, {
    panel_type: 'hiddify',
    base_url: 'https://panel.example.org/admin/secret',
    encrypted_credentials: encryptedCreds,
    donor_tg_id: 990001,
    detected_inbounds_json: JSON.stringify([{ tag: 'vless-in', protocol: 'vless' }]),
  });

  const acc = await createProvisionedAccount(env, {
    panel_id: panel.id,
    sentra_user_id: 'tg_777888',
    tier_slug: 'browsing',
    sub_token: 'sp_testtoken1234567890abcdef',
    remote_username_or_uuid: 'sentra_tg_777888',
    remote_sub_url: 'https://panel.example.org/sub/empty-remote-payload',
    quota_bytes: 50 * GIB_BYTES,
    expire_at: new Date(Date.now() + 30 * 86400_000).toISOString(),
  });

  await withMockedFetch(async (url) => {
    if (url === 'https://panel.example.org/sub/empty-remote-payload') {
      // Remote panel sub returns empty text (triggers repository fallback merge)
      return new Response('', { status: 200 });
    }
    throw new Error(`Unexpected fetch URL: ${url}`);
  }, async () => {
    const subResp = await routeRequest(
      new Request(`https://api.sentravpn.ir/sub/${acc.sub_token}`, {
        headers: { 'User-Agent': 'HiddifyNext/2.5.7' },
      }),
      env
    );
    assert.equal(subResp.status, 200);
    assert.ok(subResp.headers.get('Subscription-Userinfo')?.includes('total='));
    const subJson = (await subResp.json()) as {
      outbounds: Array<{ type: string; server?: string }>;
    };
    assert.ok(
      subJson.outbounds.some((o) => o.type === 'vless' && o.server === '192.0.2.88'),
      '/sub/sp_... must serve verified repository nodes when remote panel sub returns empty'
    );

    const nodesResp = await routeRequest(
      new Request('https://api.sentravpn.ir/v1/nodes', {
        headers: { Authorization: `Bearer ${acc.sub_token}` },
      }),
      env
    );
    assert.equal(nodesResp.status, 200);
    const nodesJson = (await nodesResp.json()) as {
      nodes: Array<{ server_address: string }>;
      uris: string[];
    };
    assert.ok(nodesJson.nodes.some((n) => n.server_address === '192.0.2.88'));
    assert.ok(nodesJson.uris.some((u) => u.includes('192.0.2.88')));
  });
});

test('/debug_nodes is strictly admin-only (0 Redis calls for non-admins) and leaks zero secrets to admins', async () => {
  resetAllWorkerCachesForTests();
  resetTelegramPanelFlowStateForTests();

  const { db, sqlite } = createSqliteD1Adapter();
  const redis = createMemoryRedisStore();
  const env = createTestEnv(db, {
    TURSO_DATABASE_URL: undefined,
    TURSO_AUTH_TOKEN: 'turso-super-secret-token-999',
  });

  // Seed one active donated outbound and one pending outbound
  const activeCfg = JSON.stringify({
    type: 'vless',
    tag: 'Germany Active #1',
    server: '198.51.100.77',
    server_port: 443,
    uuid: 'dddddddd-1111-2222-3333-444444444444',
    tls: {
      enabled: true,
      server_name: 'cdn.example.com',
      utls: { enabled: true, fingerprint: 'chrome' },
      reality: { enabled: true, public_key: VALID_REALITY_PBK, short_id: 'cc33dd44' },
    },
  });
  sqlite
    .prepare(
      `INSERT INTO donated_outbounds (
        tag, protocol, server_address, server_port, config_json, compiled_outbound_json,
        status, health_score, latency_ms, country_code, country_name,
        allow_web, allow_download, allow_gaming, allow_static_ip
      ) VALUES ('Germany Active #1', 'vless', '198.51.100.77', 443, ?, ?, 'active', 96, 70, 'DE', 'Germany 🇩🇪', 1, 1, 1, 0)`
    )
    .run(activeCfg, activeCfg);

  const sentMessages: Array<{ chatId: number; text: string }> = [];

  await withMockedFetch(async (url, init) => {
    const r = redis.handleUpstashUrl(url, init);
    if (r) return r;
    if (url.startsWith('https://api.telegram.org/bot')) {
      const payload = JSON.parse(String(init?.body || '{}')) as { chat_id?: number; text?: string };
      sentMessages.push({
        chatId: Number(payload.chat_id || 0),
        text: String(payload.text || ''),
      });
      return new Response(JSON.stringify({ ok: true, result: { message_id: 2 } }), { status: 200 });
    }
    throw new Error(`Unexpected fetch URL: ${url}`);
  }, async () => {
    // 1. Non-admin invokes /debug_nodes -> rejected with ZERO Redis calls
    await handleTelegramWebhook(
      makeWebhookRequest({
        update_id: 10,
        message: {
          message_id: 50,
          chat: { id: 555000, type: 'private' },
          from: { id: 555000, first_name: 'RegularUser' },
          text: '/debug_nodes',
        },
      }),
      env
    );

    assert.equal(redis.requests.length, 0, 'Non-admin /debug_nodes must make 0 Redis requests');
    assert.equal(sentMessages.length, 1);
    assert.equal(sentMessages[0].chatId, 555000);
    assert.equal(sentMessages[0].text, ADMIN_ONLY_ERROR_TEXT);

    // 2. Admin invokes /debug_nodes -> receives diagnostic breakdown with 0 secrets
    await handleTelegramWebhook(
      makeWebhookRequest({
        update_id: 11,
        message: {
          message_id: 51,
          chat: { id: 990001, type: 'private' },
          from: { id: 990001, first_name: 'Admin' },
          text: '/debug_nodes',
        },
      }),
      env
    );

    assert.equal(sentMessages.length, 2);
    const adminReply = sentMessages[1].text;
    assert.ok(adminReply.includes('/debug_nodes'));
    assert.ok(adminReply.includes('D1 (donated_outbounds)'));
    assert.ok(adminReply.includes('Turso (harvested_nodes)'));
    assert.ok(adminReply.includes('Upstash Redis'));
    assert.ok(adminReply.includes('Hiddify / sing-box'));
    assert.ok(adminReply.includes('Germany #1'));

    // Ensure ZERO secrets appear in /debug_nodes reply
    for (const secret of [
      env.ADMIN_SECRET,
      env.PANEL_VAULT_KEY,
      env.TELEGRAM_BOT_TOKEN,
      env.UPSTASH_REDIS_REST_TOKEN,
      env.TURSO_AUTH_TOKEN,
      'dddddddd-1111-2222-3333-444444444444',
    ]) {
      assert.equal(adminReply.includes(String(secret)), false, `Secret leaked in /debug_nodes output`);
    }
  });
});
