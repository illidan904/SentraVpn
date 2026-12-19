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
import {
  getOrLoadActiveNodesCache,
  getOrLoadCompiledPlanConfigCache,
  resetKvL1CachesForTests,
} from '../kvCache.ts';
import {
  setEdgeCacheOverrideForTests,
  withEdgeCache,
} from '../edgeCache.ts';
import {
  buildValidatedSubscriptionNodeDetailed,
  compileClashYamlSubscription,
  isValidProxyUri,
} from '../subscriptionFormatter.ts';
import {
  filterEligibleActiveDonatedNodesWithDiagnostics,
  resolveNodeStaleWindowMs,
  selectDiverseLowestLatencyNodes,
} from '../nodeFilters.ts';
import {
  compileClientSingboxConfig,
  compileIosTierExportConfig,
} from '../singboxCompiler.ts';
import {
  resetTursoClientForTests,
  setTursoClientFactoryForTests,
} from '../turso.ts';
import type { DonatedOutboundRow, Env } from '../types.ts';
import { computeNodePipelineFunnel } from '../unifiedNodes.ts';
import {
  getCachedSubPayloadRedis,
  setCachedSubPayloadRedis,
  UPSTASH_SUB_CACHE_VERSION_KEY,
} from '../upstash.ts';
import { clearSnapshotRamCacheForTests } from '../snapshot.ts';
import {
  getCachedActiveNodesPool,
  mergeD1AndTursoActiveNodes,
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

function createMemoryKv(): { kv: KVNamespace; map: Map<string, string> } {
  const map = new Map<string, string>();
  const kv = {
    async get(key: string, type?: string) {
      const val = map.get(key) ?? null;
      if (val === null) return null;
      return type === 'json' ? JSON.parse(val) : val;
    },
    async put(key: string, value: string) {
      map.set(key, String(value));
    },
    async delete(key: string) {
      map.delete(key);
    },
  } as unknown as KVNamespace;
  return { kv, map };
}

function createMemoryEdgeCache(): {
  cache: Cache;
  entries: Map<string, Response>;
  deletedKeys: string[];
} {
  const entries = new Map<string, Response>();
  const deletedKeys: string[] = [];
  const cache = {
    async match(req: Request | string) {
      const k = typeof req === 'string' ? req : req.url;
      const found = entries.get(k);
      return found ? found.clone() : undefined;
    },
    async put(req: Request | string, resp: Response) {
      const k = typeof req === 'string' ? req : req.url;
      entries.set(k, resp.clone());
    },
    async delete(req: Request | string) {
      const k = typeof req === 'string' ? req : req.url;
      deletedKeys.push(k);
      return entries.delete(k);
    },
  } as unknown as Cache;
  return { cache, entries, deletedKeys };
}

test('End-to-end funnel delivers connectable nodes from Turso (missing optional fields + legacy columns), D1 (empty quarantine_until), and donated panel', async () => {
  resetAllWorkerCachesForTests();
  resetKvL1CachesForTests();
  resetTursoClientForTests();
  resetEdgeProbeStateForTests();

  const { db, sqlite } = createSqliteD1Adapter();
  seedActiveSubscriber(sqlite, '33445566');

  // Seed D1 donated outbound with empty string quarantine_until (previously dropped by SQLite datetime('')!)
  const d1RealityOutbound = JSON.stringify({
    type: 'vless',
    tag: 'DE D1 Node',
    server: '198.51.100.10',
    server_port: 443,
    uuid: '11111111-aaaa-bbbb-cccc-000000000001',
    tls: {
      enabled: true,
      server_name: 'www.cloudflare.com',
      utls: { enabled: true, fingerprint: 'chrome' },
      reality: { enabled: true, public_key: VALID_REALITY_PBK, short_id: 'ab12' },
    },
  });
  sqlite
    .prepare(
      `INSERT INTO donated_outbounds (
         tag, protocol, server_address, server_port, config_json, compiled_outbound_json,
         status, quarantine_until, health_score, latency_ms, country_code, country_name,
         allow_web, allow_download, allow_gaming, allow_static_ip
       ) VALUES ('DE D1 Node', 'vless', '198.51.100.10', 443, ?, ?, 'active', '', 92, 65, 'DE', 'Germany 🇩🇪', 1, 1, 1, 0)`
    )
    .run(d1RealityOutbound, d1RealityOutbound);

  // Seed active donated panel node returning a valid VLESS Reality URI
  const encryptedCreds = await encryptPanelCredentials({ api_key: 'panel-key-123' }, TEST_VAULT_KEY);
  const panel = await createDonatedPanel(createTestEnv(db), {
    panel_type: 'hiddify',
    base_url: 'https://panel-funnel.example.org/admin/secret',
    encrypted_credentials: encryptedCreds,
    donor_tg_id: 990001,
    detected_inbounds_json: JSON.stringify([{ tag: 'vless-in', protocol: 'vless' }]),
  });
  await createProvisionedAccount(createTestEnv(db), {
    panel_id: panel.id,
    sentra_user_id: 'tg_funnel_1',
    tier_slug: 'browsing',
    sub_token: 'sp_funnel_panel_token_0001',
    remote_username_or_uuid: 'sentra_funnel_1',
    remote_sub_url: 'https://panel-funnel.example.org/sub/funnel-ok',
    quota_bytes: 50 * GIB_BYTES,
    expire_at: new Date(Date.now() + 30 * 86400_000).toISOString(),
  });

  // Mock Turso returning:
  // (a) valid VLESS Reality row missing display_name, assigned_tier, last_verified_at, last_checked_at
  // (b) legacy column-alias row with legacy ss://BASE64(method:pass@host:port)#Tag & uppercase status='ACTIVE'
  // (c) invalid row missing credentials (must be skipped cleanly, never emitted as uri: null)
  const legacySsUri = `ss://${Buffer.from('aes-256-gcm:secretpass@203.0.113.77:8388').toString('base64')}#LegacySS`;
  const tursoMissingOptionalOutbound = JSON.stringify({
    type: 'vless',
    server: '203.0.113.44',
    server_port: 443,
    uuid: '22222222-aaaa-bbbb-cccc-000000000002',
    tls: {
      enabled: true,
      server_name: 'cdn.cloudflare.com',
      reality: { enabled: true, public_key: VALID_REALITY_PBK, short_id: 'cd34' },
    },
  });

  const tursoRows = [
    {
      id: 1,
      protocol: 'vless',
      server_address: '203.0.113.44',
      server_port: 443,
      config_json: tursoMissingOptionalOutbound,
      compiled_outbound_json: tursoMissingOptionalOutbound,
      status: 'active',
      health_score: 88,
      latency_ms: 82,
      country_code: 'NL',
      country_name: 'Netherlands 🇳🇱',
    },
    {
      id: 2,
      name: 'Legacy Sweden SS',
      uri: legacySsUri,
      status: 'ACTIVE',
      ping: 110,
      country: 'SE',
    },
    {
      id: 3,
      tag: 'Broken No Creds',
      protocol: 'vless',
      server_address: '203.0.113.99',
      server_port: 443,
      config_json: JSON.stringify({ type: 'vless', server: '203.0.113.99', server_port: 443 }),
      status: 'active',
    },
  ];

  setTursoClientFactoryForTests(() => ({
    async execute(stmt) {
      const sql = typeof stmt === 'string' ? stmt : stmt.sql;
      if (/CREATE |ALTER |INSERT INTO telegram_sources|INSERT INTO usage_tiers/i.test(sql)) {
        return { rows: [], columns: [], columnTypes: [], rowsAffected: 0, lastInsertRowid: 0n } as never;
      }
      if (/FROM app_settings/i.test(sql)) {
        return { rows: [], columns: [], columnTypes: [], rowsAffected: 0, lastInsertRowid: 0n } as never;
      }
      if (/donated_panels|provisioned_accounts/i.test(sql)) {
        const args = (typeof stmt === 'string' ? [] : (stmt.args || [])) as never[];
        const prepared = sqlite.prepare(sql);
        if (/^\s*SELECT/i.test(sql)) {
          const rows = prepared.all(...args) as Record<string, unknown>[];
          return { rows, columns: [], columnTypes: [], rowsAffected: 0, lastInsertRowid: 0n } as never;
        }
        const info = prepared.run(...args);
        return {
          rows: [],
          columns: [],
          columnTypes: [],
          rowsAffected: Number(info.changes || 0),
          lastInsertRowid: BigInt(info.lastInsertRowid || 0),
        } as never;
      }
      if (!/harvested_nodes/i.test(sql)) {
        return { rows: [], columns: [], columnTypes: [], rowsAffected: 0, lastInsertRowid: 0n } as never;
      }
      if (/GROUP BY/i.test(sql)) {
        return {
          rows: [{ status: 'active', cnt: 3 }],
          columns: ['status', 'cnt'],
          columnTypes: [],
          rowsAffected: 0,
          lastInsertRowid: 0n,
        } as never;
      }
      return {
        rows: tursoRows,
        columns: [],
        columnTypes: [],
        rowsAffected: 0,
        lastInsertRowid: 0n,
      } as never;
    },
    close() {},
  }));

  const panelVlessUri = `vless://33333333-aaaa-bbbb-cccc-000000000003@192.0.2.55:443?encryption=none&security=reality&sni=www.cloudflare.com&pbk=${VALID_REALITY_PBK}&type=tcp#PanelNode`;
  const env = createTestEnv(db, {
    TURSO_DATABASE_URL: 'https://mock-turso.example.turso.io',
    TURSO_AUTH_TOKEN: 'turso-test-token',
    UPSTASH_REDIS_REST_URL: undefined,
    UPSTASH_REDIS_REST_TOKEN: undefined,
  });

  try {
    await withMockedFetch(async (url) => {
      if (url === 'https://panel-funnel.example.org/sub/funnel-ok') {
        return new Response(panelVlessUri, { status: 200 });
      }
      throw new Error(`Unexpected fetch URL: ${url}`);
    }, async () => {
      // 1. Windows / Android app JSON (`/v1/nodes`)
      const v1Resp = await routeRequest(
        new Request('https://api.sentravpn.ir/v1/nodes', {
          headers: { Authorization: 'Bearer 33445566' },
        }),
        env
      );
      assert.equal(v1Resp.status, 200);
      const v1Body = (await v1Resp.json()) as {
        nodes: Array<{ server_address: string; uri: string | null }>;
      };
      const servers = v1Body.nodes.map((n) => n.server_address);
      assert.ok(servers.includes('198.51.100.10'), 'D1 row with empty quarantine_until must be served');
      assert.ok(servers.includes('203.0.113.44'), 'Turso row missing optional fields must be served');
      assert.ok(servers.includes('203.0.113.77'), 'Turso legacy-column SS row must be served');
      assert.ok(servers.includes('192.0.2.55'), 'Donated panel node must be served');
      assert.equal(servers.includes('203.0.113.99'), false, 'Broken row missing creds must be skipped');
      for (const n of v1Body.nodes) {
        assert.ok(n.uri && isValidProxyUri(n.uri), `Every app node must have a valid connectable URI (got ${n.uri})`);
      }

      // 2. Hiddify / sing-box subscription (`/sub/:code`)
      const hiddifyResp = await routeRequest(
        new Request('https://api.sentravpn.ir/sub/33445566', {
          headers: { 'User-Agent': 'HiddifyNext/2.5.7' },
        }),
        env
      );
      assert.equal(hiddifyResp.status, 200);
      const hiddifyJson = (await hiddifyResp.json()) as {
        outbounds: Array<{ type: string; server?: string }>;
      };
      const concrete = hiddifyJson.outbounds.filter(
        (o) => !['selector', 'urltest', 'direct', 'block', 'dns'].includes(String(o.type))
      );
      assert.ok(concrete.length >= 3, 'Hiddify sing-box profile must contain real proxy outbounds');
      assert.ok(concrete.some((o) => o.server === '198.51.100.10'));
      assert.ok(concrete.some((o) => o.server === '203.0.113.44'));
      assert.ok(concrete.some((o) => o.server === '192.0.2.55'));

      // 3. Raw URI subscription (`/sub/:code?format=raw`)
      const rawResp = await routeRequest(
        new Request('https://api.sentravpn.ir/sub/33445566?format=raw', {
          headers: { 'User-Agent': 'V2Box/3.10' },
        }),
        env
      );
      assert.equal(rawResp.status, 200);
      const rawLines = (await rawResp.text()).split(/\r?\n/).filter(Boolean);
      assert.ok(rawLines.length >= 3);
      for (const line of rawLines) {
        assert.ok(isValidProxyUri(line), `Every raw sub URI must be valid: ${line}`);
      }
    });
  } finally {
    setTursoClientFactoryForTests(null);
    resetTursoClientForTests();
  }
});

test('Empty responses are NEVER cached in edgeCache, kvCache, workerCache, or upstash', async () => {
  resetAllWorkerCachesForTests();
  resetKvL1CachesForTests();
  resetEdgeProbeStateForTests();

  const { cache, entries, deletedKeys } = createMemoryEdgeCache();
  setEdgeCacheOverrideForTests(cache);

  try {
    // 1. edgeCache refuses to cache [], { nodes: [], count: 0 }, and fallback-only sing-box profiles
    const emptyArrResp = await withEdgeCache({
      cachePath: '/test/empty-arr',
      ttlSeconds: 60,
      origin: 'https://api.sentravpn.ir',
      producer: async () =>
        new Response('[]', { status: 200, headers: { 'Content-Type': 'application/json' } }),
    });
    assert.equal(emptyArrResp.headers.get('X-Sentra-Cache'), 'BYPASS-EMPTY');
    assert.ok((emptyArrResp.headers.get('Cache-Control') || '').includes('no-store'));
    assert.equal(entries.size, 0);

    const fallbackSingbox = JSON.stringify({
      outbounds: [
        { type: 'selector', tag: 'select', outbounds: ['auto', 'direct'] },
        { type: 'urltest', tag: 'auto', outbounds: ['direct'] },
        { type: 'direct', tag: 'direct' },
      ],
    });
    const fallbackResp = await withEdgeCache({
      cachePath: '/test/fallback-only',
      ttlSeconds: 60,
      origin: 'https://api.sentravpn.ir',
      producer: async () =>
        new Response(fallbackSingbox, {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        }),
    });
    assert.equal(fallbackResp.headers.get('X-Sentra-Cache'), 'BYPASS-EMPTY');
    assert.equal(entries.size, 0);

    // Poisoned empty cache entry gets purged on read and replaced with fresh producer response
    const poisonedKey = 'https://api.sentravpn.ir/test/poisoned';
    entries.set(
      poisonedKey,
      new Response(JSON.stringify({ nodes: [], count: 0 }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      })
    );
    const healed = await withEdgeCache({
      cachePath: '/test/poisoned',
      ttlSeconds: 60,
      origin: 'https://api.sentravpn.ir',
      producer: async () =>
        new Response(JSON.stringify({ nodes: [{ id: 'ok' }], count: 1 }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        }),
    });
    assert.ok(deletedKeys.includes(poisonedKey), 'Poisoned empty cache entry must be deleted');
    const healedJson = (await healed.json()) as { count: number };
    assert.equal(healedJson.count, 1);

    // 2. upstash refuses to cache or serve empty subscription payloads
    const { db } = createSqliteD1Adapter();
    const redis = createMemoryRedisStore();
    const env = createTestEnv(db);

    await withMockedFetch(async (url, init) => {
      const r = redis.handleUpstashUrl(url, init);
      if (r) return r;
      throw new Error(`Unexpected fetch URL: ${url}`);
    }, async () => {
      const storedEmpty = await setCachedSubPayloadRedis(env, '11223344:singbox:default', {
        body: fallbackSingbox,
        contentType: 'application/json',
        headers: { 'X-Sentra-Nodes-Count': '0' },
      });
      assert.equal(storedEmpty, false);

      // Poison Redis directly and verify getter rejects it
      const epoch = redis.getSubVersion();
      redis.store.set(
        `cache:sub:11223344:raw:default:v${epoch}`,
        JSON.stringify({ body: '[]', contentType: 'application/json', headers: {} })
      );
      const gotPoisoned = await getCachedSubPayloadRedis(env, '11223344:raw:default');
      assert.equal(gotPoisoned, null);

      // 3. workerCache bypasses empty Redis snapshot
      redis.store.set(
        UPSTASH_CACHE_KEY_ACTIVE_NODES,
        JSON.stringify({ donated: [], core: [], cachedAt: Date.now() })
      );
      const { kv, map } = createMemoryKv();
      const loadedPool = await getCachedActiveNodesPool(db, kv, Date.now(), env);
      assert.equal(loadedPool.donated.length, 0);

      // 4. kvCache never caches empty active pool or 0-node plan configs
      map.clear();
      resetKvL1CachesForTests();
      await getOrLoadActiveNodesCache(
        db,
        kv,
        async () => ({
          version: 'v-empty',
          donated: [],
          core: [],
          hasActiveGaming: false,
          locations: [],
        }),
        Date.now()
      );
      assert.equal(map.has('cache:active_nodes_v1'), false, 'kvCache must not store empty active nodes');

      const compiledRes = await getOrLoadCompiledPlanConfigCache(
        db,
        kv,
        'free',
        async () => ({
          poolVersion: 'v1',
          configJson: JSON.stringify({ outbounds: [{ type: 'direct', tag: 'direct' }] }),
          nodeCount: 0,
        }),
        Date.now()
      );
      assert.equal(compiledRes.snapshot.nodeCount, 0);
      assert.equal(map.size, 0, 'kvCache must not store 0-node compiled plan config');
    });
  } finally {
    setEdgeCacheOverrideForTests(undefined);
  }
});

test('/debug_nodes exposes all 7 funnel counters and exact rejection reasons when active pool is 0 while raw DB has rows', async () => {
  resetAllWorkerCachesForTests();
  resetTelegramPanelFlowStateForTests();
  resetEdgeProbeStateForTests();
  resetTursoClientForTests();

  const { db } = createSqliteD1Adapter();
  const staleIso = new Date(Date.now() - 120 * 60_000).toISOString();
  const oldCreatedIso = new Date(Date.now() - 5 * 3600_000).toISOString();

  setTursoClientFactoryForTests(() => ({
    async execute(stmt) {
      const sql = typeof stmt === 'string' ? stmt : stmt.sql;
      if (/CREATE |ALTER |INSERT /i.test(sql)) {
        return { rows: [], columns: [], columnTypes: [], rowsAffected: 0, lastInsertRowid: 0n } as never;
      }
      if (/FROM app_settings/i.test(sql)) {
        return { rows: [], columns: [], columnTypes: [], rowsAffected: 0, lastInsertRowid: 0n } as never;
      }
      if (/GROUP BY/i.test(sql)) {
        return {
          rows: [
            { status: 'active', cnt: 1 },
            { status: 'pending', cnt: 1 },
          ],
          columns: ['status', 'cnt'],
          columnTypes: [],
          rowsAffected: 0,
          lastInsertRowid: 0n,
        } as never;
      }
      if (/LOWER\(COALESCE\(NULLIF\(TRIM\(status\)/i.test(sql)) {
        return {
          rows: [
            {
              id: 2,
              tag: 'Stale Active Node',
              protocol: 'vless',
              server_address: '203.0.113.88',
              server_port: 443,
              config_json: JSON.stringify({ type: 'vless', server: '203.0.113.88', server_port: 443 }),
              status: 'active',
              last_verified_at: staleIso,
            },
          ],
          columns: [],
          columnTypes: [],
          rowsAffected: 0,
          lastInsertRowid: 0n,
        } as never;
      }
      return {
        rows: [
          {
            id: 1,
            tag: 'Old Pending Node',
            protocol: 'vless',
            server_address: '203.0.113.77',
            server_port: 443,
            config_json: JSON.stringify({ type: 'vless', server: '203.0.113.77', server_port: 443 }),
            status: 'pending',
            created_at: oldCreatedIso,
          },
          {
            id: 2,
            tag: 'Stale Active Node',
            protocol: 'vless',
            server_address: '203.0.113.88',
            server_port: 443,
            config_json: JSON.stringify({ type: 'vless', server: '203.0.113.88', server_port: 443 }),
            status: 'active',
            last_verified_at: staleIso,
          },
        ],
        columns: [],
        columnTypes: [],
        rowsAffected: 0,
        lastInsertRowid: 0n,
      } as never;
    },
    close() {},
  }));

  setEdgeNodeProbeOverrideForTests(async () => ({
    reachable: false,
    latencyMs: 0,
    reason: 'TLS_PROBE_FAILED',
  }));

  const env = createTestEnv(db, {
    TURSO_DATABASE_URL: 'https://mock-turso.example.turso.io',
    TURSO_AUTH_TOKEN: 'turso-secret-diagnostic-token',
    UPSTASH_REDIS_REST_URL: undefined,
    UPSTASH_REDIS_REST_TOKEN: undefined,
  });

  const sentMessages: string[] = [];
  try {
    await withMockedFetch(async (url, init) => {
      if (url.startsWith('https://api.telegram.org/bot')) {
        const payload = JSON.parse(String(init?.body || '{}')) as { text?: string };
        sentMessages.push(String(payload.text || ''));
        return new Response(JSON.stringify({ ok: true, result: { message_id: 99 } }), { status: 200 });
      }
      throw new Error(`Unexpected fetch URL: ${url}`);
    }, async () => {
      await handleTelegramWebhook(
        makeWebhookRequest({
          update_id: 50,
          message: {
            message_id: 99,
            chat: { id: 990001, type: 'private' },
            from: { id: 990001, first_name: 'Admin' },
            text: '/debug_nodes',
          },
        }),
        env
      );
    });

    assert.equal(sentMessages.length, 1);
    const reply = sentMessages[0];
    for (const key of [
      'raw_db_nodes',
      'after_harvester_toggle',
      'after_status_and_staleness_filter',
      'after_tier_and_category_filter',
      'after_formatter_validation',
      'final_served_to_app',
      'final_served_to_hiddify',
    ]) {
      assert.ok(reply.includes(key), `/debug_nodes must include funnel counter ${key}`);
    }
    assert.ok(reply.includes('status=pending(1)'), 'Must surface pending rejection reason');
    assert.ok(reply.includes('stale_timestamp&gt;90m(1)') || reply.includes('stale_timestamp>90m(1)'), 'Must surface stale timestamp rejection reason');
    assert.equal(reply.includes('turso-secret-diagnostic-token'), false, 'Must not leak Turso secret');
  } finally {
    setEdgeNodeProbeOverrideForTests(null);
    setTursoClientFactoryForTests(null);
    resetTursoClientForTests();
  }
});

test('URI-only rows (empty config_json) and uppercase ACTIVE status flow into sing-box, Hiddify, Clash, and selector', () => {
  const rawUri = `vless://11111111-2222-3333-4444-555555555555@198.51.100.42:443?encryption=none&security=reality&sni=www.cloudflare.com&fp=chrome&pbk=${VALID_REALITY_PBK}&sid=01020304&type=tcp#URI-Only-DE`;
  const row: DonatedOutboundRow = {
    id: 701,
    donor_user_id: null,
    tag: 'uri-only-de',
    label: 'URI Only DE',
    display_name: 'Germany URI',
    protocol: 'vless',
    server_address: '198.51.100.42',
    server_port: 443,
    config_json: '{}',
    compiled_outbound_json: '',
    validation_error: null,
    latency_ms: 48,
    speed_mbps: 20,
    speed_score: 80,
    jitter_ms: 2,
    assigned_tier: 'web_browsing',
    health_score: 95,
    status: 'ACTIVE' as DonatedOutboundRow['status'],
    fail_count: 0,
    raw_link: rawUri,
    rejection_reason: null,
    fingerprint_sha256: null,
    offline_since: null,
    is_official: 0,
    is_harvested: 1,
    country_code: 'DE',
    country_name: 'Germany',
    allow_web: 1,
    allow_download: 1,
    allow_gaming: 0,
    allow_static_ip: 0,
    gemini_ok: 0,
    trading_safe: 0,
    last_online_at: new Date().toISOString(),
    last_checked_at: new Date().toISOString(),
    allocation_mode: 'auto',
    bypass_conditions: 0,
  };

  // 1. selectDiverseLowestLatencyNodes preserves uppercase ACTIVE
  const diverse = selectDiverseLowestLatencyNodes([row], 10);
  assert.equal(diverse.length, 1);

  // 2. compileClientSingboxConfig falls back to raw_link & keeps uppercase ACTIVE
  const clientCfg = compileClientSingboxConfig([], [row], { platform: 'windows', mode: 'web_browsing' });
  const clientOutbounds = (clientCfg.outbounds || []) as Array<Record<string, unknown>>;
  const clientReal = clientOutbounds.filter((o) => o.type === 'vless' && o.server === '198.51.100.42');
  assert.equal(clientReal.length, 1, 'Client sing-box config must include URI-only uppercase ACTIVE node');

  // 3. compileIosTierExportConfig (Hiddify / sing-box /sub/:code) falls back to raw_link
  const iosExport = compileIosTierExportConfig([], [row], { tier: 'lite' });
  const iosOutbounds = (iosExport.config.outbounds || []) as Array<Record<string, unknown>>;
  const iosReal = iosOutbounds.filter((o) => o.type === 'vless' && o.server === '198.51.100.42');
  assert.equal(iosReal.length, 1, 'Hiddify/sing-box export must include URI-only node via raw_link fallback');
  assert.equal(iosExport.nodeCount, 1);

  // 4. buildValidatedSubscriptionNodeDetailed populates outbound so Clash YAML emits proxy entry
  const detailed = buildValidatedSubscriptionNodeDetailed(row, 'Germany URI');
  assert.ok(detailed.node, 'Validated node must be created');
  assert.ok(detailed.node?.outbound, 'Outbound must be parsed from raw_link when JSON is empty');
  const clashYaml = compileClashYamlSubscription([detailed.node!]);
  assert.ok(clashYaml.includes('198.51.100.42'), 'Clash YAML must include URI-only node');
});

test('Provisioned /v1/nodes returns BYPASS-EMPTY headers when 0 nodes are available', async () => {
  resetAllWorkerCachesForTests();
  resetKvL1CachesForTests();
  resetEdgeProbeStateForTests();
  setTursoClientFactoryForTests(null);
  resetTursoClientForTests();

  const { db, sqlite } = createSqliteD1Adapter();
  const env = createTestEnv(db, {
    UPSTASH_REDIS_REST_URL: undefined,
    UPSTASH_REDIS_REST_TOKEN: undefined,
    TURSO_DATABASE_URL: undefined,
    TURSO_AUTH_TOKEN: undefined,
  });

  // Remove any default rows so pool is genuinely empty
  sqlite.exec('DELETE FROM donated_outbounds; DELETE FROM outbounds;');

  const panel = await createDonatedPanel(env, {
    donor_tg_id: 990001,
    panel_type: 'hiddify',
    base_url: 'https://empty-panel.example.com/admin/empty',
    encrypted_credentials: await encryptPanelCredentials({ api_token: 'tok' }, TEST_VAULT_KEY),
    detected_inbounds_json: '[]',
  });
  const acc = await createProvisionedAccount(env, {
    panel_id: panel.id,
    sentra_user_id: 'u-empty-1',
    tier_slug: 'browsing',
    sub_token: 'sp_empty_test_token_1234',
    remote_username_or_uuid: 'rem-empty-1',
    remote_sub_url: 'https://empty-panel.example.com/sub/rem-empty-1',
    max_devices: 3,
    quota_bytes: 10 * GIB_BYTES,
    expire_at: new Date(Date.now() + 7 * 86_400_000).toISOString(),
  });

  setEdgeNodeProbeOverrideForTests(async () => ({
    reachable: false,
    latencyMs: 0,
    reason: 'OFFLINE',
  }));

  try {
    await withMockedFetch(async () => new Response('', { status: 200 }), async () => {
      const resp = await routeRequest(
        new Request(`https://api.sentravpn.ir/v1/nodes?token=${acc.sub_token}`),
        env
      );
      assert.equal(resp.status, 200);
      assert.equal(resp.headers.get('X-Sentra-Nodes-Count'), '0');
      assert.equal(resp.headers.get('X-Sentra-Cache'), 'BYPASS-EMPTY');
      assert.ok((resp.headers.get('Cache-Control') || '').includes('no-store'));
      const data = (await resp.json()) as { total: number; nodes: unknown[] };
      assert.equal(data.total, 0);
      assert.equal(data.nodes.length, 0);
    });
  } finally {
    setEdgeNodeProbeOverrideForTests(null);
  }
});

test('12 active D1 nodes across same/multiple countries are never collapsed to 2 by empty Turso or stale Upstash cache, and /debug_nodes self-heals & bumps sub_v', async () => {
  resetAllWorkerCachesForTests();
  resetKvL1CachesForTests();
  resetEdgeProbeStateForTests();
  setTursoClientFactoryForTests(null);
  resetTursoClientForTests();

  const { db, sqlite } = createSqliteD1Adapter();
  sqlite.exec('DELETE FROM donated_outbounds; DELETE FROM outbounds;');

  const nowIso = new Date().toISOString();
  const nodesSpec = [
    { id: 1, cc: 'NL', cname: 'Netherlands', ip: '198.51.100.1', port: 443, harvested: 0, uuid: '10000000-0000-4000-8000-000000000001' },
    { id: 2, cc: 'DE', cname: 'Germany', ip: '198.51.100.2', port: 443, harvested: 0, uuid: '10000000-0000-4000-8000-000000000002' },
    { id: 3, cc: 'NL', cname: 'Netherlands', ip: '198.51.100.3', port: 443, harvested: 1, uuid: '10000000-0000-4000-8000-000000000003' },
    { id: 4, cc: 'NL', cname: 'Netherlands', ip: '198.51.100.4', port: 443, harvested: 1, uuid: '10000000-0000-4000-8000-000000000004' },
    { id: 5, cc: 'NL', cname: 'Netherlands', ip: '198.51.100.5', port: 443, harvested: 1, uuid: '10000000-0000-4000-8000-000000000005' },
    { id: 6, cc: 'DE', cname: 'Germany', ip: '198.51.100.6', port: 443, harvested: 1, uuid: '10000000-0000-4000-8000-000000000006' },
    { id: 7, cc: 'DE', cname: 'Germany', ip: '198.51.100.7', port: 443, harvested: 1, uuid: '10000000-0000-4000-8000-000000000007' },
    { id: 8, cc: 'DE', cname: 'Germany', ip: '198.51.100.8', port: 443, harvested: 1, uuid: '10000000-0000-4000-8000-000000000008' },
    // Two distinct nodes behind the same CDN IP:port with different UUIDs
    { id: 9, cc: 'FI', cname: 'Finland', ip: '198.51.100.9', port: 443, harvested: 1, uuid: '10000000-0000-4000-8000-000000000009' },
    { id: 10, cc: 'FI', cname: 'Finland', ip: '198.51.100.9', port: 443, harvested: 1, uuid: '10000000-0000-4000-8000-000000000010' },
    { id: 11, cc: 'FI', cname: 'Finland', ip: '198.51.100.11', port: 443, harvested: 1, uuid: '10000000-0000-4000-8000-000000000011' },
    { id: 12, cc: 'FI', cname: 'Finland', ip: '198.51.100.12', port: 443, harvested: 1, uuid: '10000000-0000-4000-8000-000000000012' },
  ];

  const insertStmt = sqlite.prepare(
    `INSERT INTO donated_outbounds (
      id, tag, protocol, server_address, server_port, config_json, compiled_outbound_json,
      raw_link, latency_ms, health_score, status, is_official, is_harvested,
      country_code, country_name, assigned_tier, allow_web, allow_download, allow_gaming,
      allow_static_ip, last_verified_at, last_online_at, last_checked_at
    ) VALUES (?, ?, 'vless', ?, ?, ?, ?, ?, 40, 95, 'active', 0, ?, ?, ?, 'web_browsing', 1, 1, 0, 0, ?, ?, ?)`
  );
  for (const n of nodesSpec) {
    const obJson = JSON.stringify({
      type: 'vless',
      tag: `node-${n.id}`,
      server: n.ip,
      server_port: n.port,
      uuid: n.uuid,
      tls: {
        enabled: true,
        server_name: 'www.cloudflare.com',
        utls: { enabled: true, fingerprint: 'chrome' },
        reality: { enabled: true, public_key: VALID_REALITY_PBK, short_id: '01020304' },
      },
    });
    const rawLink = `vless://${n.uuid}@${n.ip}:${n.port}?encryption=none&security=reality&sni=www.cloudflare.com&fp=chrome&pbk=${VALID_REALITY_PBK}&sid=01020304&type=tcp#node-${n.id}`;
    insertStmt.run(
      n.id,
      `node-${n.id}`,
      n.ip,
      n.port,
      obJson,
      obJson,
      rawLink,
      n.harvested,
      n.cc,
      n.cname,
      nowIso,
      nowIso,
      nowIso
    );
  }

  // Mock Turso returning 0 rows (`[]`) just like the live incident
  setTursoClientFactoryForTests(() => ({
    execute: async () => ({
      rows: [],
      columns: [],
      columnTypes: [],
      rowsAffected: 0,
      lastInsertRowid: 0n,
    }) as never,
    close() {},
  }));

  // Mock Upstash Redis starting with a stale 2-node cache and sub_v=22
  const redisStore = new Map<string, string>();
  redisStore.set(
    UPSTASH_CACHE_KEY_ACTIVE_NODES,
    JSON.stringify({
      version: 'stale-v2',
      donated: [
        { id: 1, tag: 'nl-1', protocol: 'vless', server_address: '198.51.100.1', server_port: 443, status: 'active', config_json: '{}' },
        { id: 2, tag: 'de-1', protocol: 'vless', server_address: '198.51.100.2', server_port: 443, status: 'active', config_json: '{}' },
      ],
      core: [],
      hasActiveGaming: false,
      locations: [],
    })
  );
  redisStore.set(UPSTASH_SUB_CACHE_VERSION_KEY, '22');

  const env = createTestEnv(db, {
    TURSO_DATABASE_URL: 'https://mock-turso.example.turso.io',
    TURSO_AUTH_TOKEN: 'turso-tok',
    UPSTASH_REDIS_REST_URL: 'https://mock-upstash.example.upstash.io',
    UPSTASH_REDIS_REST_TOKEN: 'upstash-tok',
  });

  const sentMessages: string[] = [];
  try {
    await withMockedFetch(async (url, init) => {
      if (url.startsWith('https://mock-upstash.example.upstash.io')) {
        const parsedPath = new URL(url).pathname;
        if (parsedPath.startsWith('/get/')) {
          const key = decodeURIComponent(parsedPath.slice('/get/'.length));
          return new Response(JSON.stringify({ result: redisStore.get(key) ?? null }), { status: 200 });
        }
        const rawBody = init?.body ? JSON.parse(String(init.body)) : [];
        const commands: unknown[][] = Array.isArray(rawBody) && Array.isArray(rawBody[0])
          ? (rawBody as unknown[][])
          : [rawBody as unknown[]];
        const results = commands.map((cmdArr) => {
          const cmd = String(cmdArr[0] || '').toUpperCase();
          if (cmd === 'GET') {
            return { result: redisStore.get(String(cmdArr[1])) ?? null };
          }
          if (cmd === 'SET') {
            redisStore.set(String(cmdArr[1]), String(cmdArr[2]));
            return { result: 'OK' };
          }
          if (cmd === 'INCR') {
            const key = String(cmdArr[1]);
            const next = Number(redisStore.get(key) || '0') + 1;
            redisStore.set(key, String(next));
            return { result: next };
          }
          if (cmd === 'DEL') {
            for (let i = 1; i < cmdArr.length; i += 1) redisStore.delete(String(cmdArr[i]));
            return { result: 1 };
          }
          return { result: null };
        });
        return new Response(
          JSON.stringify(parsedPath.includes('pipeline') ? results : results[0] ?? { result: null }),
          { status: 200 }
        );
      }
      if (url.startsWith('https://api.telegram.org/bot')) {
        const payload = JSON.parse(String(init?.body || '{}')) as { text?: string };
        sentMessages.push(String(payload.text || ''));
        return new Response(JSON.stringify({ ok: true, result: { message_id: 101 } }), { status: 200 });
      }
      throw new Error(`Unexpected fetch URL: ${url}`);
    }, async () => {
      // 1. Force refresh via pool loader must keep ALL 12 D1 nodes even though Turso returned []
      const pool = await getCachedActiveNodesPool(env.DB, env.SENTRA_KV, Date.now(), env, {
        forceRefresh: true,
      });
      assert.equal(pool.donated.length, 12, 'Empty Turso must NOT wipe out active D1 harvested nodes');

      // 2. Verify Hiddify/sing-box export includes ALL 12 nodes with #1, #2, #3, #4 per country
      const hiddify = compileIosTierExportConfig(pool.core, pool.donated, { tier: 'lite' });
      assert.equal(hiddify.nodeCount, 12, 'Hiddify/sing-box export must serve all 12 active nodes');
      const tags = ((hiddify.config.outbounds || []) as Array<Record<string, unknown>>).map((o) =>
        String(o.tag || '')
      );
      assert.ok(tags.some((t) => t.includes('Netherlands #4')), 'Same-country NL nodes must be numbered up to #4');
      assert.ok(tags.some((t) => t.includes('Germany #4')), 'Same-country DE nodes must be numbered up to #4');
      assert.ok(tags.some((t) => t.includes('Finland #4')), 'Same-country FI nodes (including shared CDN host) must be numbered up to #4');

      // 3. Re-seed stale 2-node cache in Upstash Redis and verify /debug_nodes self-heals & prints all exact drop fields
      redisStore.set(
        UPSTASH_CACHE_KEY_ACTIVE_NODES,
        JSON.stringify({
          version: 'stale-v2',
          donated: [
            { id: 1, tag: 'nl-1', protocol: 'vless', server_address: '198.51.100.1', server_port: 443, status: 'active', config_json: '{}' },
            { id: 2, tag: 'de-1', protocol: 'vless', server_address: '198.51.100.2', server_port: 443, status: 'active', config_json: '{}' },
          ],
          core: [],
          hasActiveGaming: false,
          locations: [],
        })
      );
      redisStore.set(UPSTASH_SUB_CACHE_VERSION_KEY, '22');

      await handleTelegramWebhook(
        makeWebhookRequest({
          update_id: 101,
          message: {
            message_id: 101,
            chat: { id: 990001, type: 'private' },
            from: { id: 990001, first_name: 'Admin' },
            text: '/debug_nodes',
          },
        }),
        env
      );

      assert.equal(sentMessages.length, 1);
      const reply = sentMessages[0];
      for (const field of [
        'active_in_d1',
        'dropped_by_dedup_or_country_cap',
        'dropped_by_tier_or_category',
        'dropped_by_core_or_health_score',
        'dropped_by_singbox_parse_or_validation',
        'written_to_upstash',
      ]) {
        assert.ok(reply.includes(field), `/debug_nodes must print ${field}`);
      }
      const cachedAfter = JSON.parse(redisStore.get(UPSTASH_CACHE_KEY_ACTIVE_NODES) || '{}') as {
        donated?: unknown[];
      };
      assert.equal(cachedAfter.donated?.length, 12, 'Upstash Redis must be refreshed with all 12 active nodes');
      assert.equal(redisStore.get(UPSTASH_SUB_CACHE_VERSION_KEY), '23', 'sub_v must bump when active cached count changes');
    });
  } finally {
    setTursoClientFactoryForTests(null);
    resetTursoClientForTests();
  }
});

test('38 active D1 nodes survive stale (>90m) Turso rows, fallback keeps last-known-active nodes, and /debug_nodes aligns Turso header count', async () => {
  resetAllWorkerCachesForTests();
  resetTelegramPanelFlowStateForTests();
  resetEdgeProbeStateForTests();
  resetTursoClientForTests();

  const nowMs = Date.now();
  const freshIso = new Date(nowMs - 20 * 60_000).toISOString();
  const newerFreshIso = new Date(nowMs - 5 * 60_000).toISOString();
  const stale6hIso = new Date(nowMs - 6 * 3600_000).toISOString();
  const ancient96hIso = new Date(nowMs - 96 * 3600_000).toISOString();

  const { db, sqlite } = createSqliteD1Adapter();

  const insertStmt = sqlite.prepare(`
    INSERT INTO donated_outbounds (
      tag, label, display_name, protocol, server_address, server_port,
      config_json, compiled_outbound_json, raw_link, fingerprint_sha256,
      country_code, country_name, latency_ms, avg_latency_ms,
      speed_mbps, speed_score, quality_score, health_score,
      status, is_official, is_harvested,
      allow_web, allow_download, allow_gaming, allow_static_ip,
      last_verified_at, last_checked_at
    ) VALUES (?, ?, ?, 'vless', ?, 443, ?, ?, ?, ?, ?, ?, ?, ?, 20, 80, 90, 95, 'active', 0, 1, 1, 1, 0, 0, ?, ?)
  `);

  const d1RowsForMerge: DonatedOutboundRow[] = [];
  const staleTursoMatches: DonatedOutboundRow[] = [];

  for (let i = 1; i <= 38; i += 1) {
    const ip = `203.0.113.${i}`;
    const uuid = `aaaaaaaa-bbbb-4ccc-8ddd-${String(i).padStart(12, '0')}`;
    const fp = `fp-d1-38-${String(i).padStart(3, '0')}`;
    const outboundObj = {
      type: 'vless',
      tag: `d1-node-${i}`,
      server: ip,
      server_port: 443,
      uuid,
      tls: {
        enabled: true,
        server_name: 'www.cloudflare.com',
        utls: { enabled: true, fingerprint: 'chrome' },
        reality: { enabled: true, public_key: VALID_REALITY_PBK, short_id: '01020304' },
      },
    };
    const rawUri = `vless://${uuid}@${ip}:443?encryption=none&security=reality&sni=www.cloudflare.com&fp=chrome&pbk=${VALID_REALITY_PBK}&sid=01020304&type=tcp#D1-${i}`;
    const cc = i % 3 === 0 ? 'DE' : i % 3 === 1 ? 'NL' : 'FI';
    const cn = cc === 'DE' ? 'Germany' : cc === 'NL' ? 'Netherlands' : 'Finland';
    const verifiedAt = i <= 36 ? freshIso : stale6hIso;
    insertStmt.run(
      `d1-node-${i}`,
      `D1 Node ${i}`,
      `${cn} ${i}`,
      ip,
      JSON.stringify(outboundObj),
      JSON.stringify(outboundObj),
      rawUri,
      fp,
      cc,
      cn,
      40 + i,
      40 + i,
      verifiedAt,
      verifiedAt
    );

    const rowBase: DonatedOutboundRow = {
      id: i,
      donor_user_id: null,
      tag: `d1-node-${i}`,
      label: `D1 Node ${i}`,
      display_name: `${cn} ${i}`,
      protocol: 'vless',
      server_address: ip,
      server_port: 443,
      config_json: JSON.stringify(outboundObj),
      compiled_outbound_json: JSON.stringify(outboundObj),
      validation_error: null,
      latency_ms: 40 + i,
      avg_latency_ms: 40 + i,
      speed_mbps: 20,
      speed_score: 80,
      jitter_ms: 5,
      assigned_tier: 'web_browsing',
      quality_score: 90,
      health_score: 95,
      status: 'active',
      fail_count: 0,
      consecutive_failures: 0,
      consecutive_passes: 2,
      quarantine_until: null,
      score_history_json: null,
      client_fail_reports: 0,
      raw_link: rawUri,
      rejection_reason: null,
      fingerprint_sha256: fp,
      offline_since: null,
      is_official: 0,
      is_harvested: 1,
      country_code: cc,
      country_name: cn,
      allow_web: 1,
      allow_download: 1,
      allow_gaming: 0,
      allow_static_ip: 0,
      gemini_ok: 0,
      trading_safe: 0,
      last_online_at: verifiedAt,
      last_verified_at: verifiedAt,
      last_checked_at: verifiedAt,
      allocation_mode: 'all',
      bypass_conditions: 0,
    };
    d1RowsForMerge.push(rowBase);

    if (i <= 36) {
      staleTursoMatches.push({
        ...rowBase,
        id: 1_000_000 + i,
        tag: `turso-stale-${i}`,
        last_verified_at: stale6hIso,
        last_checked_at: stale6hIso,
        last_online_at: stale6hIso,
      });
    }
  }

  // 1. Direct merge verification: 36 stale Turso rows MUST NOT drop or replace active D1 nodes
  const mergeRes = mergeD1AndTursoActiveNodes(d1RowsForMerge, staleTursoMatches, {
    harvesterEnabled: true,
    nowMs,
    staleWindowMs: resolveNodeStaleWindowMs(undefined),
  });
  assert.equal(mergeRes.merged.length, 38, 'All 38 active D1 nodes must survive stale Turso matches');
  assert.equal(mergeRes.droppedByTursoOverride, 0, 'Stale Turso rows must never override active D1 nodes');
  assert.equal(mergeRes.keptD1OverStaleTurso, 36, 'All 36 D1 nodes must be kept over stale Turso rows');

  // When one Turso row IS fresh AND newer, only that one overrides its matching D1 node
  const freshOverrideTurso: DonatedOutboundRow[] = [
    ...staleTursoMatches.slice(1),
    {
      ...staleTursoMatches[0],
      tag: 'turso-newer-1',
      last_verified_at: newerFreshIso,
      last_checked_at: newerFreshIso,
      last_online_at: newerFreshIso,
    },
  ];
  const mergeOverrideRes = mergeD1AndTursoActiveNodes(d1RowsForMerge, freshOverrideTurso, {
    harvesterEnabled: true,
    nowMs,
    staleWindowMs: resolveNodeStaleWindowMs(undefined),
  });
  assert.equal(mergeOverrideRes.droppedByTursoOverride, 1, 'Only the strictly newer fresh Turso row may override D1');
  assert.equal(mergeOverrideRes.keptD1OverStaleTurso, 35);
  assert.ok(mergeOverrideRes.merged.some((r) => r.tag === 'turso-newer-1'));

  // 2. Two-tier staleness fallback: when only 2 fresh nodes exist and 12 are 6h old (plus 1 ancient 96h),
  // fallback rescues all 12 within 72h instead of collapsing to 2 nodes.
  const mixedAgeRows: DonatedOutboundRow[] = [
    { ...d1RowsForMerge[0], last_verified_at: freshIso, last_checked_at: freshIso, last_online_at: freshIso },
    { ...d1RowsForMerge[1], last_verified_at: freshIso, last_checked_at: freshIso, last_online_at: freshIso },
    ...d1RowsForMerge.slice(2, 14).map((r) => ({
      ...r,
      last_verified_at: stale6hIso,
      last_checked_at: stale6hIso,
      last_online_at: stale6hIso,
    })),
    {
      ...d1RowsForMerge[14],
      last_verified_at: ancient96hIso,
      last_checked_at: ancient96hIso,
      last_online_at: ancient96hIso,
    },
  ];
  const fallbackFilter = filterEligibleActiveDonatedNodesWithDiagnostics(mixedAgeRows, nowMs, {
    harvesterEnabled: true,
    staleWindowMs: resolveNodeStaleWindowMs(undefined),
    allowStaleFallback: true,
    minFreshNodes: 10,
  });
  assert.equal(fallbackFilter.diagnostics.stale_fallback_used, true, 'Fallback must activate when < 10 fresh nodes exist');
  assert.equal(fallbackFilter.diagnostics.stale_fallback_kept, 12, '12 nodes within 72h must be rescued');
  assert.equal(fallbackFilter.diagnostics.dropped_beyond_fallback_window, 1, '96h-old node must remain dropped');
  assert.equal(fallbackFilter.eligible.length, 14, '2 fresh + 12 last-known-active nodes must be served');

  // NODE_STALE_MINUTES=1440 (24h) expands the primary window directly with zero fallback needed
  assert.equal(resolveNodeStaleWindowMs({ NODE_STALE_MINUTES: '1440' }), 1440 * 60_000);
  const envWindowFilter = filterEligibleActiveDonatedNodesWithDiagnostics(mixedAgeRows, nowMs, {
    harvesterEnabled: true,
    staleWindowMs: resolveNodeStaleWindowMs({ NODE_STALE_MINUTES: '1440' }),
    allowStaleFallback: true,
    minFreshNodes: 10,
  });
  assert.equal(envWindowFilter.diagnostics.stale_fallback_used, false, '24h window keeps all 14 nodes as fresh');
  assert.equal(envWindowFilter.eligible.length, 14);

  // 3. End-to-end funnel & /debug_nodes Turso count alignment when GROUP BY returns empty/fails
  setTursoClientFactoryForTests(() => ({
    async execute(stmt) {
      const sql = typeof stmt === 'string' ? stmt : stmt.sql;
      if (/CREATE |ALTER |INSERT /i.test(sql)) {
        return { rows: [], columns: [], columnTypes: [], rowsAffected: 0, lastInsertRowid: 0n } as never;
      }
      if (/FROM app_settings/i.test(sql)) {
        return { rows: [], columns: [], columnTypes: [], rowsAffected: 0, lastInsertRowid: 0n } as never;
      }
      if (/GROUP BY/i.test(sql)) {
        throw new Error('simulated GROUP BY edge error');
      }
      return {
        rows: staleTursoMatches.map((r) => ({ ...r })),
        columns: [],
        columnTypes: [],
        rowsAffected: 0,
        lastInsertRowid: 0n,
      } as never;
    },
    close() {},
  }));

  const env = createTestEnv(db, {
    TURSO_DATABASE_URL: 'https://mock-turso.example.turso.io',
    TURSO_AUTH_TOKEN: 'turso-secret-token',
    UPSTASH_REDIS_REST_URL: undefined,
    UPSTASH_REDIS_REST_TOKEN: undefined,
  });

  const sentMessages: string[] = [];
  try {
    const funnel = await computeNodePipelineFunnel(env, { nowMs });
    assert.equal(funnel.active_in_d1, 38);
    assert.equal(funnel.dropped_by_turso_override, 0);
    assert.equal(funnel.kept_d1_over_stale_turso, 36);
    assert.equal(
      funnel.written_to_upstash,
      36,
      'All 36 fresh D1 nodes must survive stale Turso rows (2 stale 6h nodes excluded while >= 10 fresh exist)'
    );
    assert.equal(funnel.turso_stats.total, 36);
    assert.equal(funnel.turso_stats.active, 36);

    const funnel24h = await computeNodePipelineFunnel(
      { ...env, NODE_STALE_MINUTES: '1440' },
      { nowMs }
    );
    assert.equal(funnel24h.written_to_upstash, 38, 'With NODE_STALE_MINUTES=1440, all 38 active D1 nodes must be written to Upstash cache');

    await withMockedFetch(async (url, init) => {
      if (url.startsWith('https://api.telegram.org/bot')) {
        const payload = JSON.parse(String(init?.body || '{}')) as { text?: string };
        sentMessages.push(String(payload.text || ''));
        return new Response(JSON.stringify({ ok: true, result: { message_id: 202 } }), { status: 200 });
      }
      throw new Error(`Unexpected fetch URL: ${url}`);
    }, async () => {
      await handleTelegramWebhook(
        makeWebhookRequest({
          update_id: 202,
          message: {
            message_id: 202,
            chat: { id: 990001, type: 'private' },
            from: { id: 990001, first_name: 'Admin' },
            text: '/debug_nodes',
          },
        }),
        env
      );
    });

    assert.equal(sentMessages.length, 1);
    const reply = sentMessages[0];
    assert.ok(
      reply.includes('Turso (harvested_nodes):</b> کل: <b>36</b> | فعال: <b>36</b>'),
      'Header Turso count must align with funnel Turso count even when GROUP BY fails'
    );
    assert.ok(reply.includes('kept_d1_over_stale_turso'));
  } finally {
    setTursoClientFactoryForTests(null);
    resetTursoClientForTests();
  }
});

test('/debug_nodes escapes <, <=, >, & in HTML output and tgApi retries once without parse_mode on HTTP 400 entity parse error', async () => {
  resetAllWorkerCachesForTests();
  resetTelegramPanelFlowStateForTests();
  resetEdgeProbeStateForTests();
  resetTursoClientForTests();

  const nowMs = Date.now();
  const stale6hIso = new Date(nowMs - 6 * 3600_000).toISOString();
  const { db, sqlite } = createSqliteD1Adapter();

  // Seed 2 stale active harvested nodes (triggers stale_fallback_kept & fresh<=90m line)
  // plus special characters (<, <=, >, &) inside display_name/tag
  const insertStmt = sqlite.prepare(`
    INSERT INTO donated_outbounds (
      tag, label, display_name, protocol, server_address, server_port,
      config_json, compiled_outbound_json, raw_link, fingerprint_sha256,
      country_code, country_name, latency_ms, avg_latency_ms,
      speed_mbps, speed_score, quality_score, health_score,
      status, is_official, is_harvested,
      allow_web, allow_download, allow_gaming, allow_static_ip,
      last_verified_at, last_checked_at
    ) VALUES (?, ?, ?, 'vless', ?, 443, ?, ?, ?, ?, 'DE', 'Germany', 55, 55, 20, 80, 90, 95, 'active', 0, 1, 1, 1, 0, 0, ?, ?)
  `);

  for (let i = 1; i <= 2; i += 1) {
    const ip = `198.51.100.${10 + i}`;
    const uuid = `cccccccc-dddd-4eee-8fff-${String(i).padStart(12, '0')}`;
    const rawUri = `vless://${uuid}@${ip}:443?encryption=none&security=reality&sni=www.cloudflare.com&fp=chrome&pbk=${VALID_REALITY_PBK}&sid=01020304&type=tcp#Special-${i}`;
    const outboundObj = {
      type: 'vless',
      tag: `node<=${i}>&test`,
      server: ip,
      server_port: 443,
      uuid,
      tls: {
        enabled: true,
        server_name: 'www.cloudflare.com',
        utls: { enabled: true, fingerprint: 'chrome' },
        reality: { enabled: true, public_key: VALID_REALITY_PBK, short_id: '01020304' },
      },
    };
    insertStmt.run(
      `node<=${i}>&test`,
      `Node <${i}> & <=90m`,
      `DE <${i}> & <=90m`,
      ip,
      JSON.stringify(outboundObj),
      JSON.stringify(outboundObj),
      rawUri,
      `fp-html-esc-${i}`,
      stale6hIso,
      stale6hIso
    );
  }

  const env = createTestEnv(db, {
    TURSO_DATABASE_URL: undefined,
    TURSO_AUTH_TOKEN: undefined,
    UPSTASH_REDIS_REST_URL: undefined,
    UPSTASH_REDIS_REST_TOKEN: undefined,
  });

  // 1. Verify /debug_nodes HTML output has NO raw unescaped <, <=, >, or & outside valid Telegram tags
  const capturedPayloads: Array<{ text?: string; parse_mode?: string }> = [];
  await withMockedFetch(async (url, init) => {
    if (url.startsWith('https://api.telegram.org/bot')) {
      const payload = JSON.parse(String(init?.body || '{}')) as { text?: string; parse_mode?: string };
      capturedPayloads.push(payload);
      return new Response(JSON.stringify({ ok: true, result: { message_id: 301 } }), { status: 200 });
    }
    throw new Error(`Unexpected fetch URL: ${url}`);
  }, async () => {
    await handleTelegramWebhook(
      makeWebhookRequest({
        update_id: 301,
        message: {
          message_id: 301,
          chat: { id: 990001, type: 'private' },
          from: { id: 990001, first_name: 'Admin' },
          text: '/debug_nodes',
        },
      }),
      env
    );
  });

  assert.equal(capturedPayloads.length, 1);
  assert.equal(capturedPayloads[0].parse_mode, 'HTML');
  const htmlText = String(capturedPayloads[0].text || '');
  assert.ok(htmlText.includes('stale_fallback_kept'), 'Must render stale_fallback_kept line');
  assert.ok(htmlText.includes('fresh&lt;=90m'), 'Must escape fresh<=90m as fresh&lt;=90m');
  assert.equal(htmlText.includes('fresh<=90m'), false, 'Must not contain raw fresh<=90m');

  // Strip valid Telegram HTML tags & entities and assert zero stray <, >, or & remain
  const strippedTags = htmlText.replace(/<\/?(?:b|strong|i|em|u|ins|s|strike|del|code|pre|blockquote|tg-spoiler)\s*>/gi, '');
  assert.equal(/[<>]/.test(strippedTags), false, `Found unescaped < or > outside valid Telegram HTML tags: ${strippedTags}`);
  const strippedEntities = strippedTags.replace(/&(?:lt|gt|amp|quot);/g, '');
  assert.equal(strippedEntities.includes('&'), false, `Found unescaped & outside HTML entities: ${strippedEntities}`);

  // 2. Verify tgApi retries once WITHOUT parse_mode when Telegram returns HTTP 400 "can't parse entities"
  const retryAttempts: Array<{ parse_mode?: string; text?: string }> = [];
  await withMockedFetch(async (url, init) => {
    if (url.startsWith('https://api.telegram.org/bot')) {
      const payload = JSON.parse(String(init?.body || '{}')) as { parse_mode?: string; text?: string };
      retryAttempts.push(payload);
      if (retryAttempts.length === 1) {
        return new Response(
          JSON.stringify({
            ok: false,
            error_code: 400,
            description: 'Bad Request: can\'t parse entities: Unsupported start tag "=90m)" at byte offset 1220',
          }),
          { status: 400 }
        );
      }
      return new Response(JSON.stringify({ ok: true, result: { message_id: 302 } }), { status: 200 });
    }
    throw new Error(`Unexpected fetch URL: ${url}`);
  }, async () => {
    await handleTelegramWebhook(
      makeWebhookRequest({
        update_id: 302,
        message: {
          message_id: 302,
          chat: { id: 990001, type: 'private' },
          from: { id: 990001, first_name: 'Admin' },
          text: '/debug_nodes',
        },
      }),
      env
    );
  });

  assert.equal(retryAttempts.length, 2, 'Must retry exactly once without parse_mode (and not emit an error alert)');
  assert.equal(retryAttempts[0].parse_mode, 'HTML');
  assert.equal(retryAttempts[1].parse_mode, undefined, 'Retry payload must omit parse_mode');
  assert.equal(retryAttempts[1].text, retryAttempts[0].text);
});

test('Live HTTP responses (/nodes, /api/v1/nodes/snapshot, /v1/nodes, /sub/:code, /api/v1/bootstrap) match /debug_nodes, bust caches on sub_v bump, and avoid snapshot edge-cache collisions', async () => {
  resetAllWorkerCachesForTests();
  resetKvL1CachesForTests();
  resetTursoClientForTests();
  resetEdgeProbeStateForTests();
  clearSnapshotRamCacheForTests();

  const { db, sqlite } = createSqliteD1Adapter();
  clearSnapshotRamCacheForTests(db);
  seedActiveSubscriber(sqlite, '55667788');
  const { kv } = createMemoryKv();
  const { cache } = createMemoryEdgeCache();
  setEdgeCacheOverrideForTests(cache);
  const redis = createMemoryRedisStore();

  const insertNode = sqlite.prepare(`
    INSERT INTO donated_outbounds (
      tag, label, display_name, protocol, server_address, server_port,
      config_json, compiled_outbound_json, raw_link, fingerprint_sha256,
      country_code, country_name, latency_ms, avg_latency_ms,
      speed_mbps, speed_score, quality_score, health_score,
      status, is_official, is_harvested,
      allow_web, allow_download, allow_gaming, allow_static_ip,
      last_verified_at, last_checked_at
    ) VALUES (?, ?, ?, 'vless', ?, 443, ?, ?, ?, ?, 'DE', 'Germany', 55, 55, 25, 85, 92, 95, 'active', 0, 1, 1, 1, 0, 0, ?, ?)
  `);

  const stale6hIso = new Date(Date.now() - 6 * 3600_000).toISOString();
  const addNode = (i: number) => {
    const ip = `198.51.100.${50 + i}`;
    const uuid = `12345678-1111-4222-8333-${String(i).padStart(12, '0')}`;
    const rawUri = `vless://${uuid}@${ip}:443?encryption=none&security=reality&sni=www.cloudflare.com&fp=chrome&pbk=${VALID_REALITY_PBK}&sid=01020304&type=tcp#LiveNode-${i}`;
    const ob = JSON.stringify({
      type: 'vless',
      tag: `DE-Live-${i}`,
      server: ip,
      server_port: 443,
      uuid,
      tls: {
        enabled: true,
        server_name: 'www.cloudflare.com',
        utls: { enabled: true, fingerprint: 'chrome' },
        reality: { enabled: true, public_key: VALID_REALITY_PBK, short_id: '01020304' },
      },
    });
    insertNode.run(`DE-Live-${i}`, `DE Live ${i}`, `DE Live ${i}`, ip, ob, ob, rawUri, `fp-live-http-${i}`, stale6hIso, stale6hIso);
  };

  // Start with 2 stale active nodes (kept via 72h stale fallback)
  addNode(1);
  addNode(2);

  const env = createTestEnv(db, {
    SENTRA_KV: kv,
    TURSO_DATABASE_URL: undefined,
    TURSO_AUTH_TOKEN: undefined,
    UPSTASH_REDIS_REST_URL: 'https://mock-upstash.example.com',
    UPSTASH_REDIS_REST_TOKEN: 'mock-redis-token',
  });

  const telegramMessages: string[] = [];
  try {
    await withMockedFetch(async (url, init) => {
      const redisResp = redis.handleUpstashUrl(url, init);
      if (redisResp) return redisResp;
      if (url.startsWith('https://api.telegram.org/bot')) {
        const payload = JSON.parse(String(init?.body || '{}')) as { text?: string };
        telegramMessages.push(String(payload.text || ''));
        return new Response(JSON.stringify({ ok: true, result: { message_id: 901 } }), { status: 200 });
      }
      throw new Error(`Unexpected fetch URL: ${url}`);
    }, async () => {
      // 1. Call /api/v1/bootstrap FIRST and verify it sees stale fallback nodes (NOT 0!)
      const boot1 = await routeRequest(new Request('https://pol.cyberservice.sbs/api/v1/bootstrap'), env);
      assert.equal(boot1.status, 200);
      const boot1Json = (await boot1.json()) as { healthy_count: number };
      assert.equal(boot1Json.healthy_count, 2, 'Bootstrap must see the 2 stale-fallback active nodes');
      const boot1Etag = boot1.headers.get('ETag') || '';
      assert.ok(boot1Etag);

      // 2. Call /api/v1/nodes/snapshot AFTER /api/v1/bootstrap (previously collided & returned NodesSnapshot without `nodes`!)
      const snap1 = await routeRequest(new Request('https://pol.cyberservice.sbs/api/v1/nodes/snapshot'), env);
      assert.equal(snap1.status, 200);
      const snap1Json = (await snap1.json()) as { count: number; nodes?: unknown[]; sub_v?: string };
      assert.equal(Array.isArray(snap1Json.nodes), true, '/api/v1/nodes/snapshot must not collide with internal snapshot cache');
      assert.equal(snap1Json.count, 2);
      const snap1Etag = snap1.headers.get('ETag') || '';
      assert.equal(snap1.headers.get('X-Sentra-Sub-Version'), '1');

      // 3. Call /nodes (Edge-cached public app pool) and /v1/nodes (live app endpoint)
      const nodes1 = await routeRequest(new Request('https://pol.cyberservice.sbs/nodes'), env);
      assert.equal(nodes1.status, 200);
      assert.equal(((await nodes1.json()) as { count: number }).count, 2);

      const v1Nodes1 = await routeRequest(
        new Request('https://pol.cyberservice.sbs/v1/nodes', {
          headers: { Authorization: 'Bearer 55667788' },
        }),
        env
      );
      assert.equal(v1Nodes1.status, 200);
      assert.ok((v1Nodes1.headers.get('Cache-Control') || '').includes('no-store'));
      assert.equal(((await v1Nodes1.json()) as { nodes: unknown[] }).nodes.length, 2);

      // 4. Call /sub/:code with Hiddify UA (must return Cache-Control: no-store + Pragma: no-cache + real outbounds)
      const sub1 = await routeRequest(
        new Request('https://pol.cyberservice.sbs/sub/55667788', {
          headers: { 'User-Agent': 'HiddifyNext/2.5.7' },
        }),
        env
      );
      assert.equal(sub1.status, 200);
      assert.ok((sub1.headers.get('Cache-Control') || '').includes('no-store'));
      assert.equal(sub1.headers.get('Pragma'), 'no-cache');
      assert.equal(sub1.headers.get('X-Sentra-Sub-Version'), '1');
      const sub1Json = (await sub1.json()) as { outbounds: Array<{ type: string }> };
      const sub1Concrete = sub1Json.outbounds.filter(
        (o) => !['selector', 'urltest', 'direct', 'block', 'dns'].includes(o.type)
      );
      assert.equal(sub1Concrete.length, 2);

      // 5. Add 3 more nodes to D1 AND bump `cache:sub:version` (`sub_v`: 1 -> 2) externally
      //    WITHOUT manually calling `invalidateEdgeNodesCache` or deleting KV/RAM/Redis keys!
      addNode(3);
      addNode(4);
      addNode(5);
      await fetch(`https://mock-upstash.example.com/INCR/${UPSTASH_SUB_CACHE_VERSION_KEY}`, { method: 'POST' });

      // All endpoints must immediately bust stale caches and return 5 nodes with a new ETag!
      const snap2 = await routeRequest(
        new Request('https://pol.cyberservice.sbs/api/v1/nodes/snapshot', {
          headers: { 'If-None-Match': snap1Etag },
        }),
        env
      );
      assert.equal(snap2.status, 200, 'Old ETag must NOT return 304 after sub_v bumps');
      const bumpedSubV = snap2.headers.get('X-Sentra-Sub-Version') || '';
      assert.ok(Number(bumpedSubV) >= 2, `Expected bumped sub_v >= 2, got ${bumpedSubV}`);
      assert.equal(((await snap2.json()) as { count: number }).count, 5);
      assert.notEqual(snap2.headers.get('ETag'), snap1Etag);

      const nodes2 = await routeRequest(new Request('https://pol.cyberservice.sbs/nodes'), env);
      assert.equal(nodes2.status, 200);
      assert.equal(nodes2.headers.get('X-Sentra-Sub-Version'), bumpedSubV);
      assert.equal(((await nodes2.json()) as { count: number }).count, 5);

      const v1Nodes2 = await routeRequest(
        new Request('https://pol.cyberservice.sbs/v1/nodes', {
          headers: { Authorization: 'Bearer 55667788' },
        }),
        env
      );
      assert.equal(v1Nodes2.status, 200);
      assert.equal(v1Nodes2.headers.get('X-Sentra-Sub-Version'), bumpedSubV);
      assert.equal(((await v1Nodes2.json()) as { nodes: unknown[] }).nodes.length, 5);

      const sub2 = await routeRequest(
        new Request('https://pol.cyberservice.sbs/sub/55667788', {
          headers: { 'User-Agent': 'HiddifyNext/2.5.7' },
        }),
        env
      );
      assert.equal(sub2.status, 200);
      assert.equal(sub2.headers.get('X-Sentra-Sub-Version'), bumpedSubV);
      const sub2Json = (await sub2.json()) as { outbounds: Array<{ type: string }> };
      const sub2Concrete = sub2Json.outbounds.filter(
        (o) => !['selector', 'urltest', 'direct', 'block', 'dns'].includes(o.type)
      );
      assert.equal(sub2Concrete.length, 5);

      const boot2 = await routeRequest(
        new Request('https://pol.cyberservice.sbs/api/v1/bootstrap', {
          headers: { 'If-None-Match': boot1Etag },
        }),
        env
      );
      assert.equal(boot2.status, 200, 'Bootstrap ETag must bust after sub_v bumps');
      assert.equal(boot2.headers.get('X-Sentra-Sub-Version'), bumpedSubV);
      assert.equal(((await boot2.json()) as { healthy_count: number }).healthy_count, 5);

      // 6. Verify /debug_nodes runs live HTTP self-check, masks connect_code, matches counts, and escapes HTML
      await handleTelegramWebhook(
        makeWebhookRequest({
          update_id: 901,
          message: {
            message_id: 901,
            chat: { id: 990001, type: 'private' },
            from: { id: 990001, first_name: 'Admin' },
            text: '/debug_nodes',
          },
        }),
        env
      );
    });
  } finally {
    setEdgeCacheOverrideForTests(undefined);
    clearSnapshotRamCacheForTests(db);
  }

  assert.equal(telegramMessages.length, 1);
  const debugHtml = telegramMessages[0];
  assert.ok(debugHtml.includes('Live Self-Check'), 'Must include live HTTP self-check section');
  assert.ok(debugHtml.includes('GET /nodes (App)'), 'Must check GET /nodes');
  assert.ok(debugHtml.includes('GET /v1/nodes (55****88)'), 'Must check masked GET /v1/nodes');
  assert.ok(debugHtml.includes('GET /sub (Hiddify, no code)'), 'Must check GET /sub without code');
  assert.ok(debugHtml.includes('GET /sub/55****88 (Hiddify)'), 'Must check masked GET /sub/:code');
  assert.equal(debugHtml.includes('55667788'), false, 'Must NEVER leak unmasked connect_code in /debug_nodes');
  assert.ok(debugHtml.includes('nodes=<b>5</b>'), 'Live self-check must report 5 nodes matching funnel');
  assert.ok(debugHtml.includes('sub_v=3'), 'Live self-check must report current bumped sub_v');

  const strippedTags = debugHtml.replace(/<\/?(?:b|strong|i|em|u|ins|s|strike|del|code|pre|blockquote|tg-spoiler)\s*>/gi, '');
  assert.equal(/[<>]/.test(strippedTags), false, `Found unescaped < or > in /debug_nodes: ${strippedTags}`);
});



