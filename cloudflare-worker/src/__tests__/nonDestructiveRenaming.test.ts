import test from 'node:test';
import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

import worker from '../index.ts';
import {
  createUniqueTagAllocator,
  formatBrandedDisplayName,
  renameOutboundNonDestructively,
  renameUriNonDestructively,
} from '../nodeRenamer.ts';
import {
  compileClientSingboxConfig,
  compileIosSingboxProfile,
  compileIosTierExportConfig,
  compileV2RaySubscriptionBase64,
} from '../singboxCompiler.ts';
import { routeRequest } from '../routes.ts';
import { resetAllWorkerCachesForTests } from '../workerCache.ts';
import type { DonatedOutboundRow, Env, OutboundRow } from '../types.ts';
import {
  formatBrandedDisplayName as qeFormatBrandedDisplayName,
  rankAndSelectTopNodes,
  sanitizeOutboundObject,
} from '../../../scripts/quality-engine.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = dirname(__filename);
const SCHEMA_SQL = readFileSync(resolve(__dirname, '../../schema.sql'), 'utf8');

function createSqliteD1() {
  const sqlite = new DatabaseSync(':memory:');
  sqlite.exec(SCHEMA_SQL);

  const db = {
    prepare(sql: string) {
      const bound: unknown[] = [];
      const stmt = {
        bind(...params: unknown[]) {
          bound.length = 0;
          bound.push(...params);
          return stmt;
        },
        async first<T = Record<string, unknown>>() {
          const row = sqlite.prepare(sql).get(...(bound as never[])) as T | undefined;
          return row ?? null;
        },
        async all<T = Record<string, unknown>>() {
          const trimmed = sql.trim().toUpperCase();
          if (trimmed.startsWith('SELECT') || trimmed.startsWith('PRAGMA') || trimmed.startsWith('WITH')) {
            return { results: sqlite.prepare(sql).all(...(bound as never[])) as T[], success: true, meta: {} };
          }
          const info = sqlite.prepare(sql).run(...(bound as never[]));
          return {
            results: [] as T[],
            success: true,
            meta: { changes: Number(info.changes), last_row_id: Number(info.lastInsertRowid) },
          };
        },
        async run() {
          const info = sqlite.prepare(sql).run(...(bound as never[]));
          return {
            success: true,
            meta: { changes: Number(info.changes), last_row_id: Number(info.lastInsertRowid) },
          };
        },
      };
      return stmt;
    },
    async batch(statements: Array<{ all: () => Promise<unknown> }>) {
      const results: unknown[] = [];
      for (const s of statements) {
        results.push(await s.all());
      }
      return results;
    },
  } as unknown as D1Database;

  return { db, sqlite };
}

function makeDonatedRow(overrides: Partial<DonatedOutboundRow> & { id: number; config_json: string }): DonatedOutboundRow {
  return {
    donor_user_id: null,
    tag: `raw-tag-${overrides.id}`,
    protocol: 'vless',
    server_address: `203.0.113.${10 + overrides.id}`,
    server_port: 443,
    compiled_outbound_json: overrides.config_json,
    latency_ms: 45,
    speed_mbps: 120,
    assigned_tier: 'web_browsing',
    health_score: 98,
    status: 'active',
    fail_count: 0,
    raw_link: null,
    rejection_reason: null,
    fingerprint_sha256: `fp-${overrides.id}`,
    offline_since: null,
    is_official: 1,
    label: null,
    display_name: null,
    country_code: 'DE',
    country_name: 'Germany',
    allow_web: 1,
    allow_download: 1,
    allow_gaming: 0,
    allow_static_ip: 0,
    gemini_ok: 1,
    trading_safe: 1,
    speed_score: 95,
    jitter_ms: 4,
    last_online_at: new Date().toISOString(),
    allocation_mode: 'auto',
    bypass_conditions: 0,
    last_checked_at: new Date().toISOString(),
    ...overrides,
  };
}

test('renameUriNonDestructively keeps base URI 100% byte-for-byte untouched for vless/trojan/hy2/hysteria2/tuic/ss/wg', () => {
  // Deliberately non-canonical query order, raw percent encoding (%2F vs /), custom params, and existing ad fragment
  const cases: Array<{ raw: string; name: string }> = [
    {
      raw: 'vless://11111111-2222-4333-8444-555555555555@203.0.113.10:443?spx=%2Fcustom%2Fpath&fp=randomized&pbk=AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_12345&sid=a1b2c3d4&sni=cdn.example.org&security=reality&flow=xtls-rprx-vision&type=tcp&x_custom=Keep+Plus%20Raw#@SpamChannel%20DE',
      name: 'Sentra | Germany #1',
    },
    {
      raw: 'trojan://p%40ss+word@de.example.org:443?allowInsecure=0&sni=de.example.org&alpn=h2,http/1.1&type=ws&path=%2Fws%3Fed%3D2048#OldTrojan',
      name: 'Sentra | Germany #2',
    },
    {
      raw: 'hy2://mySecretPass@nl.example.org:8443?obfs=salamander&obfs-password=s%26p&sni=nl.example.org&upmbps=50&downmbps=200#AdHy2',
      name: 'Sentra | Netherlands #1',
    },
    {
      raw: 'hysteria2://pass123@nl2.example.org:8443?sni=nl2.example.org&insecure=0',
      name: 'Sentra | Netherlands #2',
    },
    {
      raw: 'tuic://11111111-2222-4333-8444-555555555555:tuicpass@fi.example.org:443?congestion_control=bbr&alpn=h3&udp_relay_mode=native&sni=fi.example.org#RawTuic',
      name: 'Sentra | Finland #1',
    },
    {
      raw: 'ss://YWVzLTI1Ni1nY206c2VjcmV0@198.51.100.20:8388?plugin=v2ray-plugin%3Bmode%3Dwebsocket#RawSS',
      name: 'Sentra | France #1',
    },
    {
      raw: 'wg://privateKeyBase64%3D%3D@198.51.100.30:51820?publickey=pubKey%2B123&address=10.66.0.2/32&mtu=1280#RawWG',
      name: 'Sentra | United States #1',
    },
  ];

  for (const tc of cases) {
    const renamed = renameUriNonDestructively(tc.raw, tc.name);
    const origHash = tc.raw.indexOf('#');
    const origBase = origHash === -1 ? tc.raw : tc.raw.slice(0, origHash);

    const newHash = renamed.indexOf('#');
    assert.ok(newHash > 0, `Expected # fragment in renamed URI: ${renamed}`);
    assert.equal(
      renamed.slice(0, newHash),
      origBase,
      `Base URI before # must remain 100% byte-for-byte identical for ${tc.raw}`
    );
    assert.equal(renamed.slice(newHash + 1), encodeURIComponent(tc.name));
    assert.equal(decodeURIComponent(renamed.slice(newHash + 1)), tc.name);
  }
});

test('renameUriNonDestructively updates ONLY "ps" in vmess:// JSON payload and leaves every other property untouched', () => {
  const originalPayload = {
    v: '2',
    ps: '🔥 @PromoVpnChannel | Old VMess',
    add: 'vmess.example.org',
    port: '443',
    id: '11111111-2222-4333-8444-555555555555',
    aid: '0',
    scy: 'chacha20-poly1305',
    net: 'ws',
    type: 'none',
    host: 'cdn.vmess.example.org',
    path: '/ws?ed=2048',
    tls: 'tls',
    sni: 'cdn.vmess.example.org',
    alpn: 'h2,http/1.1',
    fp: 'firefox',
    custom_vendor_flag: 'keep-me-intact',
  };
  const rawB64 = Buffer.from(JSON.stringify(originalPayload), 'utf8').toString('base64');
  const rawUri = `vmess://${rawB64}`;

  const renamed = renameUriNonDestructively(rawUri, 'Sentra | Netherlands #2');
  assert.ok(renamed.startsWith('vmess://'));
  const decodedAfter = JSON.parse(
    Buffer.from(renamed.slice('vmess://'.length), 'base64').toString('utf8')
  ) as Record<string, unknown>;

  assert.equal(decodedAfter.ps, 'Sentra | Netherlands #2');
  assert.deepEqual(decodedAfter, {
    ...originalPayload,
    ps: 'Sentra | Netherlands #2',
  });
});

test('renameOutboundNonDestructively clones raw outbound and overwrites ONLY tag without mutating or stripping internals', () => {
  const rawOutbound = {
    type: 'hysteria2',
    tag: '@SpamProvider-HY2',
    server: '203.0.113.88',
    server_port: 8443,
    password: 'super-secret-password',
    up_mbps: 60,
    down_mbps: 250,
    obfs: { type: 'salamander', password: 'obfs-password' },
    tls: {
      enabled: true,
      server_name: 'hy2.example.org',
      alpn: ['h3'],
      utls: { enabled: true, fingerprint: 'chrome' },
      reality: { enabled: true, public_key: 'PubKey1234567890', short_id: 'abcd' },
    },
    transport: {
      type: 'ws',
      path: '/edge',
      headers: { Host: 'hy2.example.org', 'X-Custom': 'preserved' },
      max_early_data: 2048,
      early_data_header_name: 'Sec-WebSocket-Protocol',
    },
    multiplex: {
      enabled: true,
      protocol: 'h2mux',
      max_connections: 4,
      brutal: { enabled: true, up_mbps: 50, down_mbps: 200 },
    },
    custom_extension: { keep: true },
  };
  const snapshotBefore = JSON.stringify(rawOutbound);

  const renamed = renameOutboundNonDestructively(rawOutbound, 'Sentra | Germany #1');
  assert.notEqual(renamed, rawOutbound, 'Must return a new cloned object');
  assert.equal(JSON.stringify(rawOutbound), snapshotBefore, 'Must not mutate original outbound object');
  assert.equal(renamed.tag, 'Sentra | Germany #1');
  assert.deepEqual(renamed, {
    ...rawOutbound,
    tag: 'Sentra | Germany #1',
  });
});

test('sing-box compilers preserve all outbound internals, enforce strict tag uniqueness, and align selector/urltest references', () => {
  const hy2Raw = {
    type: 'hysteria2',
    tag: 'raw-hy2-1',
    server: '203.0.113.71',
    server_port: 8443,
    password: 'hy2-password',
    up_mbps: 45,
    down_mbps: 180,
    obfs: { type: 'salamander', password: 'obfs-secret' },
    tls: { enabled: true, server_name: 'hy2-1.example.org', alpn: ['h3'] },
  };
  const vlessRaw = {
    type: 'vless',
    tag: 'raw-vless-2',
    server: '203.0.113.72',
    server_port: 443,
    uuid: '11111111-2222-4333-8444-555555555555',
    flow: 'xtls-rprx-vision',
    tls: {
      enabled: true,
      server_name: 'cdn.example.org',
      utls: { enabled: true, fingerprint: 'firefox' },
      reality: { enabled: true, public_key: 'RealPubKey_12345678901234567890123456789012', short_id: 'a1b2' },
    },
    multiplex: { enabled: true, protocol: 'smux', max_connections: 2 },
  };

  // Both nodes intentionally collide on identical display_name to verify strict tag deduplication
  const donated: DonatedOutboundRow[] = [
    makeDonatedRow({
      id: 1,
      protocol: 'hysteria2',
      display_name: 'Sentra | Germany #1',
      country_code: 'DE',
      country_name: 'Germany',
      config_json: JSON.stringify(hy2Raw),
    }),
    makeDonatedRow({
      id: 2,
      protocol: 'vless',
      display_name: 'Sentra | Germany #1',
      country_code: 'DE',
      country_name: 'Germany',
      config_json: JSON.stringify(vlessRaw),
    }),
  ];

  const assertValidUniqueProfile = (
    cfg: Record<string, unknown>,
    selectorTag: string,
    urltestTag: string
  ) => {
    const outbounds = cfg.outbounds as Array<Record<string, unknown>>;
    const allTags = outbounds.map((o) => String(o.tag));
    assert.equal(new Set(allTags).size, allTags.length, 'Every outbound tag must be strictly unique');

    const selector = outbounds.find((o) => o.type === 'selector' && o.tag === selectorTag);
    const urltest = outbounds.find((o) => o.type === 'urltest' && o.tag === urltestTag);
    assert.ok(selector && Array.isArray(selector.outbounds));
    assert.ok(urltest && Array.isArray(urltest.outbounds));

    const concrete = outbounds.filter(
      (o) => o.type !== 'selector' && o.type !== 'urltest' && o.type !== 'direct'
    );
    const concreteTags = concrete.map((o) => String(o.tag));
    assert.deepEqual(concreteTags, ['Sentra | Germany #1', 'Sentra | Germany #2']);
    assert.deepEqual(urltest.outbounds, concreteTags);
    assert.deepEqual(selector.outbounds, [urltestTag, ...concreteTags, 'direct']);

    // Verify all raw protocol/bandwidth/obfs/reality/multiplex fields survived untouched
    const hy2Out = concrete[0];
    assert.equal(hy2Out.up_mbps, 45);
    assert.equal(hy2Out.down_mbps, 180);
    assert.deepEqual(hy2Out.obfs, hy2Raw.obfs);
    assert.deepEqual(hy2Out.tls, hy2Raw.tls);

    const vlessOut = concrete[1];
    assert.equal(vlessOut.flow, 'xtls-rprx-vision');
    assert.deepEqual(vlessOut.tls, vlessRaw.tls);
    assert.deepEqual(vlessOut.multiplex, vlessRaw.multiplex);
  };

  const clientCfg = compileClientSingboxConfig([], donated, { mode: 'web_browsing' });
  assertValidUniqueProfile(clientCfg, 'Sentra Select', 'Sentra Auto');

  const iosProfile = compileIosSingboxProfile([], donated, { planTier: 'free' });
  assertValidUniqueProfile(iosProfile.config, 'SentraVPN', 'Sentra-Auto');

  const iosExport = compileIosTierExportConfig([], donated, { tier: 'lite' });
  assertValidUniqueProfile(iosExport.config, 'SentraVPN', 'Auto-Best');
});

test('compileV2RaySubscriptionBase64 applies non-destructive branded URI renaming without altering parameters', () => {
  const rawVless =
    'vless://11111111-2222-4333-8444-555555555555@203.0.113.50:443?security=reality&pbk=MyPubKey12345&sid=ff00&spx=%2Fraw&fp=chrome&type=tcp#@AdSpamDE';
  const rawVmessObj = {
    v: '2',
    ps: '@AdSpamNL',
    add: 'nl.example.org',
    port: '443',
    id: '22222222-3333-4444-8555-666666666666',
    aid: '0',
    net: 'ws',
    host: 'nl.example.org',
    path: '/v2?ed=2048',
    tls: 'tls',
    alpn: 'h2',
  };
  const rawVmess = `vmess://${Buffer.from(JSON.stringify(rawVmessObj), 'utf8').toString('base64')}`;

  const donated: DonatedOutboundRow[] = [
    makeDonatedRow({
      id: 10,
      country_code: 'DE',
      country_name: 'Germany',
      display_name: 'Sentra | Germany #1',
      raw_link: rawVless,
      config_json: '{}',
    }),
    makeDonatedRow({
      id: 11,
      country_code: 'NL',
      country_name: 'Netherlands',
      display_name: null,
      raw_link: rawVmess,
      config_json: '{}',
    }),
  ];

  const b64 = compileV2RaySubscriptionBase64(donated, [] as OutboundRow[]);
  const decodedLines = Buffer.from(b64, 'base64').toString('utf8').split('\n');
  assert.equal(decodedLines.length, 2);

  // VLESS line: byte-for-byte base before #, branded fragment after #
  const vlessOut = decodedLines[0];
  assert.equal(
    vlessOut.slice(0, vlessOut.indexOf('#')),
    rawVless.slice(0, rawVless.indexOf('#'))
  );
  assert.equal(decodeURIComponent(vlessOut.slice(vlessOut.indexOf('#') + 1)), 'Sentra | Germany #1');
  assert.equal(vlessOut.includes('@AdSpamDE'), false);

  // VMess line: only ps changed to Sentra | Netherlands #1
  const vmessOut = decodedLines[1];
  const parsedVmess = JSON.parse(
    Buffer.from(vmessOut.slice('vmess://'.length), 'base64').toString('utf8')
  ) as Record<string, unknown>;
  assert.deepEqual(parsedVmess, {
    ...rawVmessObj,
    ps: 'Sentra | Netherlands #1',
  });
});

test('Quality Engine rankAndSelectTopNodes preserves unmodified raw outbound & raw_link while setting branded display_name', () => {
  assert.equal(qeFormatBrandedDisplayName('DE', 1), 'Sentra | Germany #1');
  assert.equal(qeFormatBrandedDisplayName('NL', 2), 'Sentra | Netherlands #2');

  const rawUri =
    'hy2://secret123@203.0.113.99:8443?obfs=salamander&obfs-password=abc&upmbps=80&downmbps=300&sni=de.example.org#@ProviderTag';
  const rawOutbound = {
    type: 'hysteria2',
    tag: '@ProviderTag',
    server: '203.0.113.99',
    server_port: 8443,
    password: 'secret123',
    up_mbps: 80,
    down_mbps: 300,
    obfs: { type: 'salamander', password: 'abc' },
    tls: { enabled: true, server_name: 'de.example.org', alpn: ['h3'] },
  };

  const sanitized = sanitizeOutboundObject(rawOutbound);
  assert.ok(sanitized);
  assert.equal(sanitized.up_mbps, 80);
  assert.equal(sanitized.down_mbps, 300);
  assert.deepEqual(sanitized.obfs, rawOutbound.obfs);

  const ranked = rankAndSelectTopNodes(
    [
      {
        healthy: true,
        country_code: 'DE',
        latency_ms: 85,
        jitter_ms: 4,
        gemini_ok: true,
        outbound: rawOutbound,
        raw_link: rawUri,
      },
    ],
    { topPerCountry: 5, maxLatencyMs: 3500 }
  );

  assert.equal(ranked.length, 1);
  assert.equal(ranked[0].display_name, 'Sentra | Germany #1');
  assert.equal(ranked[0].clean_name, 'Germany #1');
  assert.equal(ranked[0].raw_link, rawUri, 'raw_link must remain 100% unmodified in Quality Engine output');
  assert.equal(
    ranked[0].outbound_json.tag,
    '@ProviderTag',
    'outbound_json.tag must remain unmodified until export time'
  );
  assert.equal(ranked[0].outbound_json.up_mbps, 80);
  assert.equal(ranked[0].outbound_json.down_mbps, 300);
});

test('End-to-end D1 sync stores unmodified raw config/URI + display_name, and export applies surgical branding', async () => {
  resetAllWorkerCachesForTests();
  const { db, sqlite } = createSqliteD1();
  const env = {
    DB: db,
    QUALITY_SECRET: 'sync-secret-rename-test',
    PUBLIC_BASE_URL: 'https://pol.cyberservice.sbs',
  } as unknown as Env;

  try {
    // Seed an active subscription for export testing
    sqlite
      .prepare(
        `INSERT INTO users (user_uuid, telegram_id, first_name, role, status)
         VALUES ('uuid-rename-1', 555999, 'Tester', 'user', 'active')`
      )
      .run();
    const user = sqlite.prepare('SELECT id FROM users WHERE telegram_id = 555999').get() as { id: number };
    sqlite
      .prepare(
        `INSERT INTO subscriptions (user_id, tier, plan_tier, connect_code, token, status, quota_bytes, traffic_limit_bytes, expires_at)
         VALUES (?, 'Sentra Lite', 'free', '44556677', 'tok-rename-1', 'active', 10737418240, 10737418240, datetime('now', '+30 days'))`
      )
      .run(user.id);

    const originalRawLink =
      'vless://11111111-2222-4333-8444-555555555555@203.0.113.120:443?spx=%2Fkeep&security=reality&pbk=AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_12345&sid=1122&sni=de.example.org&fp=chrome&flow=xtls-rprx-vision#@RawVendorTag';
    const originalRawOutbound = {
      type: 'vless',
      tag: '@RawVendorTag',
      server: '203.0.113.120',
      server_port: 443,
      uuid: '11111111-2222-4333-8444-555555555555',
      flow: 'xtls-rprx-vision',
      tls: {
        enabled: true,
        server_name: 'de.example.org',
        utls: { enabled: true, fingerprint: 'chrome' },
        reality: {
          enabled: true,
          public_key: 'AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_12345',
          short_id: '1122',
        },
      },
      custom_hint: 'preserve-across-sync-and-export',
    };

    const syncResp = await worker.fetch(
      new Request('https://pol.cyberservice.sbs/api/v1/internal/nodes/sync', {
        method: 'POST',
        headers: {
          Authorization: 'Bearer sync-secret-rename-test',
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          nodes: [
            {
              country_code: 'DE',
              clean_name: 'Germany #1',
              display_name: 'Sentra | Germany #1',
              latency_ms: 62,
              protocol: 'vless',
              outbound_json: originalRawOutbound,
              raw_link: originalRawLink,
            },
          ],
        }),
      }),
      env,
      {} as ExecutionContext
    );
    assert.equal(syncResp.status, 200);

    // 1. Verify D1 stores BOTH unmodified raw_link/config_json AND clean display_name
    const stored = sqlite
      .prepare('SELECT display_name, raw_link, config_json, compiled_outbound_json FROM donated_outbounds WHERE status = ?')
      .get('active') as {
      display_name: string;
      raw_link: string;
      config_json: string;
      compiled_outbound_json: string;
    };
    assert.equal(stored.display_name, 'Sentra | Germany #1');
    assert.equal(stored.raw_link, originalRawLink);
    assert.deepEqual(JSON.parse(stored.config_json), originalRawOutbound);
    assert.deepEqual(JSON.parse(stored.compiled_outbound_json), originalRawOutbound);

    // 2. Verify iOS / Hiddify JSON export applies surgical non-destructive tag rename only
    const exportResp = await routeRequest(
      new Request('https://pol.cyberservice.sbs/api/v1/ios/export?code=44556677&tier=lite'),
      env
    );
    assert.equal(exportResp.status, 200);
    const exportedCfg = (await exportResp.json()) as { outbounds: Array<Record<string, unknown>> };
    const nodeOut = exportedCfg.outbounds.find((o) => o.tag === 'Sentra | Germany #1');
    assert.ok(nodeOut, 'Expected branded Sentra | Germany #1 tag in export');
    assert.equal(nodeOut.custom_hint, 'preserve-across-sync-and-export');
    assert.deepEqual(nodeOut.tls, originalRawOutbound.tls);
    assert.equal(
      JSON.stringify(exportedCfg).includes('@RawVendorTag'),
      false,
      'Raw vendor tag must not leak into exported config'
    );
  } finally {
    resetAllWorkerCachesForTests();
    sqlite.close();
  }
});

test('createUniqueTagAllocator and formatBrandedDisplayName guarantee clean unique names', () => {
  assert.equal(formatBrandedDisplayName('DE', null, 1), 'Sentra | Germany #1');
  assert.equal(formatBrandedDisplayName('NL', null, 2), 'Sentra | Netherlands #2');

  const alloc = createUniqueTagAllocator(['SentraVPN', 'Auto-Best', 'direct']);
  assert.equal(alloc.reserveExact('Sentra | Germany #1'), 'Sentra | Germany #1');
  assert.equal(alloc.reserveExact('Sentra | Germany #1'), 'Sentra | Germany #2');
  assert.equal(alloc.reserveExact('Sentra | Germany #1'), 'Sentra | Germany #3');
  assert.equal(alloc.reserveExact('SentraVPN'), 'SentraVPN (2)');
});
