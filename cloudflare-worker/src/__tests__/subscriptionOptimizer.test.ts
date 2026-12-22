import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import { routeRequest } from '../routes.ts';
import {
  IOS_SUBSCRIPTION_NODE_CAP,
  IOS_URLTEST_INTERVAL,
  IOS_URLTEST_TOLERANCE_MS,
  balanceNodesDeterministicallyForUser,
  detectIosSubscriptionClient,
  hashSubscriptionSeedShort,
  optimizeSingboxConfigForIos,
} from '../subscriptionOptimizer.ts';
import { resetAllWorkerCachesForTests } from '../workerCache.ts';
import type { DonatedOutboundRow, Env } from '../types.ts';

function createSqliteTestEnv(): { env: Env; sqlite: DatabaseSync } {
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

  const kvStore = new Map<string, string>();
  const kv = {
    async get(key: string, type?: string) {
      const val = kvStore.get(key);
      if (val === undefined) return null;
      return type === 'json' ? JSON.parse(val) : val;
    },
    async put(key: string, value: string) {
      kvStore.set(key, value);
    },
    async delete(key: string) {
      kvStore.delete(key);
    },
  } as unknown as KVNamespace;

  return {
    sqlite,
    env: {
      DB: db,
      SENTRA_KV: kv,
      ADMIN_API_SECRET: 'test-admin-secret',
      TELEGRAM_BOT_TOKEN: '123456:TESTTOKEN',
    } as unknown as Env,
  };
}

function makeHealthyVlessRow(index: number): DonatedOutboundRow {
  const countries = [
    { code: 'DE', name: 'Germany' },
    { code: 'NL', name: 'Netherlands' },
    { code: 'FI', name: 'Finland' },
    { code: 'FR', name: 'France' },
    { code: 'GB', name: 'United Kingdom' },
    { code: 'SE', name: 'Sweden' },
  ];
  const country = countries[index % countries.length];
  const octet3 = Math.floor(index / 20) + 1;
  const octet4 = (index % 20) + 10;
  const server = `198.51.${octet3}.${octet4}`;
  const uuid = `11111111-2222-4333-8444-${String(index + 1).padStart(12, '0')}`;
  const cfg = {
    type: 'vless',
    tag: `${country.code}-${index + 1}`,
    server,
    server_port: 443,
    uuid,
    flow: 'xtls-rprx-vision',
    multiplex: { enabled: true, protocol: 'h2mux' },
    tcp_fast_open: true,
    tls: {
      enabled: true,
      server_name: `edge-${index + 1}.example.com`,
      utls: { enabled: true, fingerprint: 'chrome' },
      reality: {
        enabled: true,
        public_key: `PubKey_${String(index + 1).padStart(16, '0')}`,
        short_id: 'a1b2',
      },
    },
  };

  return {
    id: index + 1,
    donor_user_id: (index % 5) + 1,
    tag: cfg.tag,
    protocol: 'vless',
    server_address: server,
    server_port: 443,
    config_json: JSON.stringify(cfg),
    compiled_outbound_json: JSON.stringify(cfg),
    validation_error: null,
    latency_ms: 45 + (index % 15) * 4,
    speed_mbps: 120,
    assigned_tier: 'web_browsing',
    health_score: 96 - (index % 6),
    status: 'active',
    fail_count: 0,
    consecutive_failures: 0,
    quarantine_until: null,
    score_history_json: null,
    client_fail_reports: 0,
    raw_link: `vless://${uuid}@${server}:443?security=reality&flow=xtls-rprx-vision&sni=edge-${index + 1}.example.com&pbk=PubKey_${String(index + 1).padStart(16, '0')}&sid=a1b2&fp=chrome#Node${index + 1}`,
    rejection_reason: null,
    fingerprint_sha256: `fp-${index + 1}`,
    offline_since: null,
    is_official: index % 4 === 0 ? 1 : 0,
    label: `panel-${(index % 4) + 1}`,
    display_name: `${country.name} #${index + 1}`,
    country_code: country.code,
    country_name: country.name,
    allow_web: 1,
    allow_download: 1,
    allow_gaming: 1,
    allow_static_ip: 0,
    gemini_ok: 1,
    trading_safe: 1,
    speed_score: 90,
    jitter_ms: 4,
    last_online_at: new Date().toISOString(),
    last_tested_at: new Date().toISOString(),
    created_at: new Date().toISOString(),
    updated_at: new Date().toISOString(),
  } as DonatedOutboundRow;
}

test('detectIosSubscriptionClient accurately distinguishes iOS clients from Android/Windows', () => {
  assert.equal(detectIosSubscriptionClient({ userAgent: 'Hiddify/2.5.7 (iOS; iPhone)' }), true);
  assert.equal(detectIosSubscriptionClient({ userAgent: 'HiddifyNext/2.0 Darwin/23.6.0' }), true);
  assert.equal(detectIosSubscriptionClient({ userAgent: 'SFI/1.11.0' }), true);
  assert.equal(detectIosSubscriptionClient({ userAgent: 'V2Box/3.10 CFNetwork/1498' }), true);
  assert.equal(detectIosSubscriptionClient({ userAgent: 'Streisand/1.6.10' }), true);
  assert.equal(detectIosSubscriptionClient({ userAgent: 'Shadowrocket/2.2.50' }), true);
  assert.equal(detectIosSubscriptionClient({ platform: 'ios', userAgent: 'CustomAgent/1.0' }), true);

  assert.equal(detectIosSubscriptionClient({ userAgent: 'HiddifyNext/2.5.7 (Android 14)' }), false);
  assert.equal(detectIosSubscriptionClient({ userAgent: 'Hiddify/2.5.7 (Windows NT 10.0; Win64)' }), false);
  assert.equal(detectIosSubscriptionClient({ userAgent: 'v2rayN/6.42 (Windows)' }), false);
  assert.equal(detectIosSubscriptionClient({ platform: 'windows', userAgent: 'Hiddify/2.5.7' }), false);
  assert.match(hashSubscriptionSeedShort('11223344'), /^[0-9a-f]{8}$/);
});

test('balanceNodesDeterministicallyForUser spreads top nodes across tokens while staying stable per token', () => {
  const pool = Array.from({ length: 40 }, (_, i) => makeHealthyVlessRow(i));

  const userAFirst = balanceNodesDeterministicallyForUser(pool, 'token_user_alpha');
  const userASecond = balanceNodesDeterministicallyForUser(pool, 'token_user_alpha');
  const userB = balanceNodesDeterministicallyForUser(pool, 'token_user_beta');

  assert.deepEqual(
    userAFirst.map((r) => r.id),
    userASecond.map((r) => r.id)
  );

  const top5A = userAFirst.slice(0, 5).map((r) => r.id);
  const top5B = userB.slice(0, 5).map((r) => r.id);
  assert.notDeepEqual(top5A, top5B);

  const topCountriesA = new Set(userAFirst.slice(0, 6).map((r) => r.country_code));
  assert.ok(topCountriesA.size >= 3, `Expected >= 3 countries in top 6, got ${topCountriesA.size}`);
});

test('optimizeSingboxConfigForIos caps outbounds <= 20, sets 5m/150ms urltest, removes multiplex, and disables TFO', () => {
  const concrete = Array.from({ length: 35 }, (_, i) => ({
    type: 'vless',
    tag: `Node-${i + 1}`,
    server: `198.51.100.${i + 1}`,
    server_port: 443,
    uuid: '11111111-2222-4333-8444-555555555555',
    multiplex: { enabled: true },
    tcp_fast_open: true,
  }));
  const tags = concrete.map((c) => c.tag);
  const baseCfg = {
    outbounds: [
      { type: 'selector', tag: 'SentraVPN', outbounds: ['Auto-Best', 'Sentra Game', ...tags, 'direct'], default: 'Auto-Best' },
      { type: 'urltest', tag: 'Auto-Best', outbounds: tags, interval: '3m', tolerance: 80 },
      { type: 'urltest', tag: 'Sentra Game', outbounds: tags, interval: '2m', tolerance: 15 },
      ...concrete,
      { type: 'direct', tag: 'direct' },
    ],
    route: {
      rule_set: [{ tag: 'heavy-geosite', type: 'remote' }],
      rules: [
        { domain_suffix: ['robrun.com'], outbound: 'Sentra Game' },
        { rule_set: 'heavy-geosite', outbound: 'direct' },
        { ip_is_private: true, outbound: 'direct' },
      ],
      final: 'SentraVPN',
    },
  };

  const { config, concreteNodeCount } = optimizeSingboxConfigForIos(baseCfg, { isGaming: false });
  assert.equal(concreteNodeCount, IOS_SUBSCRIPTION_NODE_CAP);
  assert.ok(concreteNodeCount <= 20);

  const outbounds = config.outbounds as Array<Record<string, any>>;
  const keptConcrete = outbounds.filter((o) => o.type === 'vless');
  assert.equal(keptConcrete.length, IOS_SUBSCRIPTION_NODE_CAP);
  for (const ob of keptConcrete) {
    assert.equal(ob.multiplex, undefined, 'multiplex must be stripped for iOS');
    assert.equal(ob.tcp_fast_open, false, 'tcp_fast_open must be false for iOS');
  }

  const urltests = outbounds.filter((o) => o.type === 'urltest');
  assert.equal(urltests.length, 1, 'non-gaming iOS profile must drop redundant Sentra Game urltest');
  assert.equal(urltests[0].interval, IOS_URLTEST_INTERVAL);
  assert.equal(urltests[0].tolerance, IOS_URLTEST_TOLERANCE_MS);
  assert.equal(urltests[0].outbounds.length, IOS_SUBSCRIPTION_NODE_CAP);

  assert.equal((config.route as Record<string, any>).rule_set, undefined);
  assert.equal(
    ((config.route as Record<string, any>).rules as Array<Record<string, any>>).some(
      (r) => r.outbound === 'Sentra Game'
    ),
    false
  );
});

test('GET /sub/:code delivers lean iOS Hiddify profile (<=20 nodes, 5m urltest), spreads load across tokens, and preserves full non-iOS profile', async () => {
  resetAllWorkerCachesForTests();
  const { env, sqlite } = createSqliteTestEnv();

  const expiresAt = new Date(Date.now() + 30 * 86400 * 1000).toISOString();
  sqlite.exec(`
    INSERT INTO users (id, user_uuid, telegram_id, username, first_name, role, status)
    VALUES
      (1, 'u-donor-1', 90001, 'donor_1', 'Donor1', 'user', 'active'),
      (2, 'u-donor-2', 90002, 'donor_2', 'Donor2', 'user', 'active'),
      (3, 'u-donor-3', 90003, 'donor_3', 'Donor3', 'user', 'active'),
      (4, 'u-donor-4', 90004, 'donor_4', 'Donor4', 'user', 'active'),
      (5, 'u-donor-5', 90005, 'donor_5', 'Donor5', 'user', 'active'),
      (101, 'u-ios-1', 90101, 'ios_user_a', 'Alice', 'user', 'active'),
      (102, 'u-ios-2', 90102, 'ios_user_b', 'Bob', 'user', 'active');
    INSERT INTO subscriptions (id, user_id, tier, plan_tier, connect_code, token, status, traffic_limit_bytes, expires_at)
    VALUES
      (201, 101, 'Sentra Lite', 'free', '11223344', 'sub_tok_user_alpha_001', 'active', 107374182400, '${expiresAt}'),
      (202, 102, 'Sentra Lite', 'free', '55667788', 'sub_tok_user_beta_002', 'active', 107374182400, '${expiresAt}');
  `);

  const insertStmt = sqlite.prepare(
    `INSERT INTO donated_outbounds (
      donor_user_id, tag, protocol, server_address, server_port, config_json, compiled_outbound_json,
      latency_ms, speed_mbps, assigned_tier, health_score, status, raw_link, is_official, label,
      display_name, country_code, country_name, allow_web, allow_download, allow_gaming, last_online_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'active', ?, ?, ?, ?, ?, ?, 1, 1, 1, datetime('now'))`
  );

  for (let i = 0; i < 32; i++) {
    const row = makeHealthyVlessRow(i);
    insertStmt.run(
      row.donor_user_id,
      row.tag,
      row.protocol,
      row.server_address,
      row.server_port,
      row.config_json,
      row.compiled_outbound_json ?? null,
      row.latency_ms,
      row.speed_mbps,
      row.assigned_tier,
      row.health_score,
      row.raw_link ?? null,
      row.is_official,
      row.label ?? null,
      row.display_name ?? null,
      row.country_code,
      row.country_name
    );
  }

  // 1. iOS Hiddify request for User A
  const iosRespA1 = await routeRequest(
    new Request('https://api.sentravpn.ir/sub/11223344', {
      headers: { 'User-Agent': 'Hiddify/2.5.7 (iOS; iPhone)' },
    }),
    env
  );
  assert.equal(iosRespA1.status, 200);
  assert.equal(iosRespA1.headers.get('X-Sentra-Client-Profile'), 'ios-lean');
  assert.equal(
    String(iosRespA1.headers.get('ETag') || '').includes('11223344'),
    false,
    'ETag must never expose raw connect code'
  );
  const iosJsonA1 = (await iosRespA1.json()) as { outbounds: Array<Record<string, any>> };
  const iosConcreteA1 = iosJsonA1.outbounds.filter((o) => o.type === 'vless');
  assert.ok(
    iosConcreteA1.length > 0 && iosConcreteA1.length <= 20,
    `Expected iOS concrete node count <= 20, got ${iosConcreteA1.length}`
  );
  for (const ob of iosConcreteA1) {
    assert.equal(ob.multiplex, undefined);
    assert.equal(ob.tcp_fast_open, false);
  }
  const iosUrltestA1 = iosJsonA1.outbounds.find((o) => o.type === 'urltest');
  assert.ok(iosUrltestA1);
  assert.equal(iosUrltestA1.interval, '5m');
  assert.equal(iosUrltestA1.tolerance, 150);

  // 2. Repeat request for User A -> identical deterministic server ordering
  const iosRespA2 = await routeRequest(
    new Request('https://api.sentravpn.ir/sub/11223344', {
      headers: { 'User-Agent': 'Hiddify/2.5.7 (iOS; iPhone)' },
    }),
    env
  );
  const iosJsonA2 = (await iosRespA2.json()) as { outbounds: Array<Record<string, any>> };
  const serversA1 = iosConcreteA1.map((o) => o.server);
  const serversA2 = iosJsonA2.outbounds.filter((o) => o.type === 'vless').map((o) => o.server);
  assert.deepEqual(serversA1, serversA2);

  // 3. iOS Hiddify request for User B -> different top-node ordering (load balanced)
  const iosRespB = await routeRequest(
    new Request('https://api.sentravpn.ir/sub/55667788', {
      headers: { 'User-Agent': 'Hiddify/2.5.7 (iOS; iPhone)' },
    }),
    env
  );
  assert.equal(iosRespB.status, 200);
  const iosJsonB = (await iosRespB.json()) as { outbounds: Array<Record<string, any>> };
  const serversB = iosJsonB.outbounds.filter((o) => o.type === 'vless').map((o) => o.server);
  assert.notDeepEqual(serversA1.slice(0, 5), serversB.slice(0, 5));

  // 4. Non-iOS Windows Hiddify request for the SAME code 11223344 -> full standard profile (> 20 nodes), no cache collision
  const winRespA = await routeRequest(
    new Request('https://api.sentravpn.ir/sub/11223344', {
      headers: { 'User-Agent': 'HiddifyNext/2.5.7 (Windows NT 10.0; Win64)' },
    }),
    env
  );
  assert.equal(winRespA.status, 200);
  assert.equal(winRespA.headers.get('X-Sentra-Client-Profile'), 'standard');
  const winJsonA = (await winRespA.json()) as { outbounds: Array<Record<string, any>> };
  const winConcreteA = winJsonA.outbounds.filter((o) => o.type === 'vless');
  assert.ok(
    winConcreteA.length >= 30,
    `Expected non-iOS Windows client to receive full pool (>=30), got ${winConcreteA.length}`
  );
});
