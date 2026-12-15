import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { fileURLToPath } from 'node:url';
import { routeRequest } from '../routes.ts';
import { compileClientSingboxConfig } from '../singboxCompiler.ts';
import {
  buildProxyUriFromSingboxOutbound,
  compileClashYamlSubscription,
  isValidProxyUri,
  negotiateSubscriptionFormat,
} from '../subscriptionFormatter.ts';
import { IRAN_ISP_PROFILES } from '../../../shared/iranIsps.js';
import { resetAllWorkerCachesForTests } from '../workerCache.ts';
import type { DonatedOutboundRow, Env } from '../types.ts';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const WORKER_ROOT = path.resolve(__dirname, '../..');
const SCHEMA_SQL = fs.readFileSync(path.join(WORKER_ROOT, 'schema.sql'), 'utf8');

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

function createTestEnv(db: D1Database, overrides: Partial<Env> = {}): Env {
  return {
    DB: db,
    ADMIN_SECRET: 'super-secret-admin-key-2026',
    QUALITY_SECRET: 'quality-secret-2026',
    ...overrides,
  } as Env;
}

function seedActiveUserAndNodes(sqlite: DatabaseSync): { connectCode: string; legacyToken: string } {
  const connectCode = '87654321';
  const legacyToken = 'tok_legacy_audit_user';

  sqlite
    .prepare(
      `INSERT INTO users (user_uuid, telegram_id, first_name, role, status)
       VALUES ('u-audit-1', 777001, 'AuditUser', 'user', 'active')`
    )
    .run();
  const user = sqlite.prepare("SELECT id FROM users WHERE user_uuid = 'u-audit-1'").get() as { id: number };
  sqlite
    .prepare(
      `INSERT INTO subscriptions (user_id, tier, plan_tier, token, connect_code, status, expires_at)
       VALUES (?, 'Sentra Pro', 'pro', ?, ?, 'active', '2029-01-01T00:00:00Z')`
    )
    .run(user.id, legacyToken, connectCode);

  const validRealityConfig = JSON.stringify({
    type: 'vless',
    tag: 'DE-Reality-01',
    server: '198.51.100.21',
    server_port: 443,
    uuid: '11111111-2222-3333-4444-555555555555',
    flow: 'xtls-rprx-vision',
    tls: {
      enabled: true,
      server_name: 'www.microsoft.com',
      utls: { enabled: true, fingerprint: 'chrome' },
      reality: { enabled: true, public_key: 'PubKeyReality1234567890', short_id: 'a1b2' },
    },
    transport: { type: 'ws', path: '/edge', headers: { Host: 'cdn.example.org' } },
  });

  const malformedRealityConfig = JSON.stringify({
    type: 'vless',
    tag: 'Broken-Node',
    server: '127.0.0.1',
    server_port: 0,
    uuid: '',
  });

  // Insert 1 healthy active node + 1 malformed dead node + 1 offline node
  sqlite
    .prepare(
      `INSERT INTO donated_outbounds (
        tag, label, protocol, server_address, server_port, config_json, raw_link,
        latency_ms, jitter_ms, speed_mbps, health_score, status, fail_count,
        is_official, country_code, country_name, allow_web, allow_download, allow_gaming,
        last_online_at, last_checked_at
      ) VALUES
        ('DE-Reality-01', 'DE Frankfurt #1', 'vless', '198.51.100.21', 443, ?, NULL,
         52, 4, 40, 98, 'active', 0, 1, 'DE', 'Germany', 1, 1, 1, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP),
        ('Broken-Node', 'Broken Loopback', 'vless', '127.0.0.1', 0, ?, 'vless://@127.0.0.1:0#bad',
         999, 99, 0, 10, 'active', 0, 0, 'XX', 'Unknown', 1, 0, 0, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP),
        ('Offline-Node', 'Offline Node', 'trojan', '198.51.100.22', 443, '{}', 'trojan://pw@198.51.100.22:443?sni=a.com#off',
         80, 5, 20, 90, 'inactive', 5, 1, 'NL', 'Netherlands', 1, 1, 1, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)`
    )
    .run(validRealityConfig, malformedRealityConfig);

  return { connectCode, legacyToken };
}

test('subscriptionFormatter reconstructs valid Reality URIs, rejects broken URIs, and negotiates formats', () => {
  const uri = buildProxyUriFromSingboxOutbound(
    {
      type: 'vless',
      tag: 'DE Frankfurt #1',
      server: '198.51.100.21',
      server_port: 443,
      uuid: '11111111-2222-3333-4444-555555555555',
      flow: 'xtls-rprx-vision',
      tls: {
        enabled: true,
        server_name: 'www.microsoft.com',
        utls: { enabled: true, fingerprint: 'chrome' },
        reality: { enabled: true, public_key: 'PubKeyReality1234567890', short_id: 'a1b2' },
      },
      transport: { type: 'ws', path: '/edge', headers: { Host: 'cdn.example.org' } },
    },
    'DE Frankfurt #1'
  );

  assert.ok(uri && isValidProxyUri(uri), `Expected valid reconstructed VLESS Reality URI, got: ${uri}`);
  assert.ok(uri.includes('security=reality'));
  assert.ok(uri.includes('pbk=PubKeyReality1234567890'));
  assert.ok(uri.includes('sid=a1b2'));
  assert.ok(uri.includes('fp=chrome'));
  assert.ok(uri.includes('sni=www.microsoft.com'));
  assert.ok(uri.includes('#DE%20Frankfurt%20%231'));

  assert.equal(isValidProxyUri('vless://@127.0.0.1:443?security=reality#bad'), false);
  assert.equal(isValidProxyUri('vless://uuid@198.51.100.21:443?security=reality&sni=a.com#no-pbk'), false);

  assert.equal(negotiateSubscriptionFormat({ format: 'clash', userAgent: '' }), 'clash');
  assert.equal(negotiateSubscriptionFormat({ format: 'singbox', userAgent: '' }), 'singbox');
  assert.equal(negotiateSubscriptionFormat({ userAgent: 'Clash.Meta/1.18' }), 'clash');
  assert.equal(negotiateSubscriptionFormat({ userAgent: 'HiddifyNext/2.0' }), 'singbox');
  assert.equal(negotiateSubscriptionFormat({ userAgent: 'V2Box/5.0' }), 'base64');

  const yaml = compileClashYamlSubscription([
    {
      tag: 'DE-Reality-01',
      protocol: 'vless',
      server: '198.51.100.21',
      port: 443,
      uri,
      countryCode: 'DE',
      outbound: {
        type: 'vless',
        tag: 'DE-Reality-01',
        server: '198.51.100.21',
        server_port: 443,
        uuid: '11111111-2222-3333-4444-555555555555',
        tls: {
          enabled: true,
          server_name: 'www.microsoft.com',
          utls: { enabled: true, fingerprint: 'chrome' },
          reality: { enabled: true, public_key: 'PubKeyReality1234567890', short_id: 'a1b2' },
        },
      },
    },
  ]);
  assert.ok(yaml.includes('proxies:'));
  assert.ok(yaml.includes('Sentra Game'));
  assert.ok(yaml.includes('DOMAIN-SUFFIX,robrun.com,Sentra Game'));
  assert.ok(yaml.includes('DOMAIN-SUFFIX,pathofexile.com,Sentra Game'));
  assert.ok(yaml.includes('DOMAIN-SUFFIX,pathofexile2.com,Sentra Game'));
  assert.ok(yaml.includes('DOMAIN-SUFFIX,ir,DIRECT'));
  assert.ok(yaml.includes('178.22.122.100'));
});

test('/sub/:code serves validated Base64, Clash YAML, and sing-box JSON while blocking legacy tokens', async () => {
  resetAllWorkerCachesForTests();
  const { db, sqlite } = createSqliteD1Adapter();
  try {
    const { connectCode, legacyToken } = seedActiveUserAndNodes(sqlite);
    const env = createTestEnv(db);

    // 1. Legacy non-8-digit token MUST remain blocked with 403 PUBLIC_SUB_DISABLED
    const legacyRes = await routeRequest(
      new Request(`https://api.sentravpn.ir/sub/${legacyToken}`),
      env
    );
    assert.equal(legacyRes.status, 403);
    const legacyBody = (await legacyRes.json()) as { code?: string; error?: string };
    assert.equal(legacyBody.code, 'PUBLIC_SUB_DISABLED');

    // 2. Default Base64 subscription returns only valid active nodes (filters broken & offline nodes)
    const b64Res = await routeRequest(
      new Request(`https://api.sentravpn.ir/sub/${connectCode}`, {
        headers: { 'User-Agent': 'V2Box/5.1' },
      }),
      env
    );
    assert.equal(b64Res.status, 200);
    const decoded = Buffer.from((await b64Res.text()).trim(), 'base64').toString('utf8');
    const lines = decoded.split(/\r?\n/).filter(Boolean);
    assert.equal(lines.length, 1, `Expected exactly 1 valid URI after filtering broken/offline nodes, got ${lines.length}`);
    assert.ok(lines[0].startsWith('vless://'));
    assert.ok(lines[0].includes('pbk=PubKeyReality1234567890'));

    // 3. Clash YAML format via ?format=clash
    const clashRes = await routeRequest(
      new Request(`https://api.sentravpn.ir/sub/${connectCode}?format=clash`),
      env
    );
    assert.equal(clashRes.status, 200);
    const clashText = await clashRes.text();
    assert.ok(clashText.includes('proxy-groups:'));
    assert.ok(clashText.includes('robrun.com'));
    assert.ok(clashText.includes('pathofexile2.com'));

    // 4. sing-box JSON format via ?format=singbox
    const sbRes = await routeRequest(
      new Request(`https://api.sentravpn.ir/sub/${connectCode}?format=singbox`),
      env
    );
    assert.equal(sbRes.status, 200);
    const sbJson = (await sbRes.json()) as {
      outbounds: Array<{ tag?: string; type?: string }>;
      route: { rules: Array<Record<string, unknown>> };
    };
    assert.ok(sbJson.outbounds.some((o) => o.tag === 'Sentra Game'));
    assert.ok(
      sbJson.route.rules.some(
        (r) =>
          r.outbound === 'Sentra Game' &&
          Array.isArray(r.domain_suffix) &&
          (r.domain_suffix as string[]).some((s) => s.replace(/^\./, '') === 'robrun.com')
      )
    );
  } finally {
    sqlite.close();
  }
});

test('compileClientSingboxConfig strips fakeip on Android, injects Smart DNS, and adds Robrun & Path of Exile 1/2 game routing', () => {
  const sampleNode: DonatedOutboundRow = {
    id: 1,
    donor_user_id: null,
    tag: 'DE-LowJitter-1',
    protocol: 'vless',
    server_address: '198.51.100.55',
    server_port: 443,
    config_json: JSON.stringify({
      type: 'vless',
      tag: 'DE-LowJitter-1',
      server: '198.51.100.55',
      server_port: 443,
      uuid: '11111111-2222-3333-4444-555555555555',
      tls: {
        enabled: true,
        server_name: 'www.microsoft.com',
        utls: { enabled: true, fingerprint: 'chrome' },
        reality: { enabled: true, public_key: 'PubKey123', short_id: 'ab' },
      },
    }),
    latency_ms: 48,
    speed_mbps: 50,
    assigned_tier: 'gaming',
    health_score: 99,
    status: 'active',
    fail_count: 0,
    raw_link: null,
    rejection_reason: null,
    fingerprint_sha256: 'fp-game-1',
    offline_since: null,
    is_official: 1,
    label: 'DE-LowJitter-1',
    country_code: 'DE',
    country_name: 'Germany',
    allow_web: 1,
    allow_download: 1,
    allow_gaming: 1,
    allow_static_ip: 0,
    gemini_ok: 1,
    trading_safe: 1,
    speed_score: 95,
    jitter_ms: 3,
    last_online_at: new Date().toISOString(),
    allocation_mode: 'both',
    last_checked_at: new Date().toISOString(),
  };

  const irancellProfile = IRAN_ISP_PROFILES.find((p) => p.id === 'irancell') || null;
  const androidCfg = compileClientSingboxConfig([], [sampleNode], {
    mode: 'web_browsing',
    platform: 'android',
    ispProfile: irancellProfile,
  });

  const androidDns = androidCfg.dns as { servers: Array<Record<string, unknown>>; final: string };
  assert.equal(
    androidDns.servers.some((s) => s.type === 'fakeip' || s.tag === 'dns-fakeip'),
    false,
    'Android config must never include fakeip DNS server'
  );
  const directDns = androidDns.servers.find((s) => s.tag === 'dns-direct');
  assert.ok(directDns);
  assert.equal(directDns.type, 'udp');
  assert.equal(directDns.server, '178.22.122.100'); // Irancell preferred low-ping domestic DNS

  const outbounds = androidCfg.outbounds as Array<Record<string, unknown>>;
  const gameOutbound = outbounds.find((o) => o.tag === 'Sentra Game');
  assert.ok(gameOutbound, 'Expected dedicated Sentra Game low-jitter outbound');
  assert.equal(gameOutbound.type, 'urltest');
  assert.equal(gameOutbound.tolerance, 15);

  const routeRules = (androidCfg.route as { rules: Array<Record<string, unknown>> }).rules;
  assert.ok(
    routeRules.some((r) => {
      if (r.outbound !== 'Sentra Game' || !Array.isArray(r.domain_suffix)) return false;
      const suffixes = (r.domain_suffix as string[]).map((s) => s.replace(/^\./, ''));
      return (
        suffixes.includes('robrun.com') &&
        suffixes.includes('pathofexile.com') &&
        suffixes.includes('pathofexile2.com')
      );
    }),
    'Expected Robrun & Path of Exile 1/2 domain rules routed to Sentra Game'
  );
});

test('GET /v1/intelligence serves Smart DNS, 20 ISPs, Robrun/PoE profiles and honors ETag 304', async () => {
  resetAllWorkerCachesForTests();
  const { db, sqlite } = createSqliteD1Adapter();
  try {
    const env = createTestEnv(db);

    const res1 = await routeRequest(new Request('https://api.sentravpn.ir/v1/intelligence'), env);
    assert.equal(res1.status, 200);
    const etag = res1.headers.get('ETag');
    assert.ok(etag && etag.length > 2, 'Expected ETag header on /v1/intelligence');

    const payload = (await res1.json()) as {
      version: string;
      iran_cidrs: string[];
      iran_isps: Array<{ id: string }>;
      smart_dns: { domestic: Array<{ address: string }>; global_encrypted: Array<{ address: string }> };
      game_profiles: Array<{ id: string }>;
    };
    assert.equal(payload.smart_dns.domestic.length, 6);
    assert.equal(payload.smart_dns.global_encrypted.length, 4);
    assert.equal(payload.iran_isps.length, 20);
    assert.ok(payload.iran_cidrs.length >= 40);
    const gameIds = payload.game_profiles.map((g) => g.id);
    assert.ok(gameIds.includes('robrun'));
    assert.ok(gameIds.includes('poe1'));
    assert.ok(gameIds.includes('poe2'));

    // Conditional If-None-Match returns 304 Not Modified
    const res304 = await routeRequest(
      new Request('https://api.sentravpn.ir/v1/intelligence', {
        headers: { 'If-None-Match': etag },
      }),
      env
    );
    assert.equal(res304.status, 304);
  } finally {
    sqlite.close();
  }
});

test('POST /admin/nodes/purge enforces constant-time admin auth and deletes all node rows', async () => {
  resetAllWorkerCachesForTests();
  const { db, sqlite } = createSqliteD1Adapter();
  try {
    seedActiveUserAndNodes(sqlite);
    const env = createTestEnv(db);

    const beforeCount = (
      sqlite.prepare('SELECT COUNT(*) AS cnt FROM donated_outbounds').get() as { cnt: number }
    ).cnt;
    assert.equal(beforeCount, 3);

    // 1. Unauthenticated request MUST fail with 401
    const unauthRes = await routeRequest(
      new Request('https://api.sentravpn.ir/admin/nodes/purge', {
        method: 'POST',
        headers: { Authorization: 'Bearer wrong-secret' },
      }),
      env
    );
    assert.equal(unauthRes.status, 401);

    // 2. Authorized request purges all node rows and returns { purged: true, deleted_rows: N }
    const purgeRes = await routeRequest(
      new Request('https://api.sentravpn.ir/admin/nodes/purge', {
        method: 'POST',
        headers: {
          Authorization: 'Bearer super-secret-admin-key-2026',
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ reason: 'audit_unit_test' }),
      }),
      env
    );
    assert.equal(purgeRes.status, 200);
    const purgeJson = (await purgeRes.json()) as { purged: boolean; deleted_rows: number };
    assert.equal(purgeJson.purged, true);
    assert.ok(purgeJson.deleted_rows >= 3);

    const afterCount = (
      sqlite.prepare('SELECT COUNT(*) AS cnt FROM donated_outbounds').get() as { cnt: number }
    ).cnt;
    assert.equal(afterCount, 0);
  } finally {
    sqlite.close();
  }
});
