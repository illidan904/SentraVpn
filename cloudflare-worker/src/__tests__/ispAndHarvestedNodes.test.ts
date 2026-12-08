import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { fileURLToPath } from 'node:url';
import { IRAN_ISP_PROFILES, matchIranIsp } from '../../../shared/iranIsps.js';
import { routeRequest } from '../routes.ts';
import { clearSnapshotRamCacheForTests, getOrBuildNodesSnapshot } from '../snapshot.ts';
import { getCachedActiveNodesPool, invalidateNodesCache, resetAllWorkerCachesForTests } from '../workerCache.ts';
import { resetKvL1CachesForTests } from '../kvCache.ts';
import { filterEligibleActiveDonatedNodes } from '../nodeFilters.ts';
import type { DonatedOutboundRow, Env } from '../types.ts';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const WORKER_ROOT = path.resolve(__dirname, '../..');
const SCHEMA_SQL = fs.readFileSync(path.join(WORKER_ROOT, 'schema.sql'), 'utf8');

function createSqliteD1Adapter(initSql: string = SCHEMA_SQL): {
  db: D1Database;
  sqlite: DatabaseSync;
} {
  const sqlite = new DatabaseSync(':memory:');
  sqlite.exec(initSql);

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

function attachCf(req: Request, cf: { asn?: number; asOrganization?: string; country?: string }): Request {
  Object.defineProperty(req, 'cf', {
    value: cf,
    configurable: true,
  });
  return req;
}

test('Iranian ISP intelligence database detects all 10 operators by exact ASN & organization fallback', () => {
  assert.equal(IRAN_ISP_PROFILES.length, 10);

  const expectedByAsn: Array<[number, string]> = [
    [197207, 'mci'],
    [44244, 'irancell'],
    [57218, 'rightel'],
    [34369, 'shatel-mobile'],
    [50810, 'mobinnet'],
    [47330, 'mobinnet'],
    [58224, 'tci'],
    [43754, 'asiatech'],
    [211421, 'asiatech'],
    [31549, 'shatel'],
    [16322, 'parsonline'],
    [60976, 'parsonline'],
    [39501, 'sabanet'],
  ];

  for (const [asn, expectedId] of expectedByAsn) {
    const match = matchIranIsp({ asn });
    assert.equal(match.matchedBy, 'asn');
    assert.equal(match.profile?.id, expectedId, `ASN ${asn} should resolve to ${expectedId}`);
  }

  // Distinct Shatel Mobile vs Shatel Fixed org matching
  const shatelMobileOrg = matchIranIsp({ asOrganization: 'Aria Shatel Mobile Co. Ltd' });
  assert.equal(shatelMobileOrg.profile?.id, 'shatel-mobile');
  assert.equal(shatelMobileOrg.matchedBy, 'org');

  const shatelFixedOrg = matchIranIsp({ asOrganization: 'Aria Shatel Company Ltd.' });
  assert.equal(shatelFixedOrg.profile?.id, 'shatel');
  assert.equal(shatelFixedOrg.matchedBy, 'org');
});

test('GET /api/network/isp detects request.cf ASN & merges crowdsourced POST /api/gaming/telemetry averages', async () => {
  resetAllWorkerCachesForTests();
  const { db, sqlite } = createSqliteD1Adapter();
  try {
    const env = { DB: db } as Env;

    // 1. Validate bounds on POST /api/gaming/telemetry
    const badPing = await routeRequest(
      new Request('https://pol.cyberservice.sbs/api/gaming/telemetry', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'CF-Connecting-IP': '5.10.20.30' },
        body: JSON.stringify({ isp_name: 'mci', game_id: 'valorant', dns_id: 'radar_game', ping_ms: 9999 }),
      }),
      env
    );
    assert.equal(badPing.status, 400);

    // 2. Submit two pings -> rolling average stored cleanly in gaming_isp_telemetry
    const t1 = await routeRequest(
      new Request('https://pol.cyberservice.sbs/api/gaming/telemetry', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'CF-Connecting-IP': '5.10.20.30' },
        body: JSON.stringify({ isp_name: 'mci', game_id: 'valorant', dns_id: 'electro', ping_ms: 40 }),
      }),
      env
    );
    assert.equal(t1.status, 200);

    const t2 = await routeRequest(
      new Request('https://pol.cyberservice.sbs/api/gaming/telemetry', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'CF-Connecting-IP': '5.10.20.30' },
        body: JSON.stringify({ isp_name: 'MCI / Hamrah-e-Aval', game_id: 'valorant', dns_id: 'electro', ping_ms: 60 }),
      }),
      env
    );
    assert.equal(t2.status, 200);

    // 3. Query /api/network/isp with MCI AS197207
    const ispReq = attachCf(
      new Request('https://pol.cyberservice.sbs/api/network/isp?game_id=valorant'),
      { asn: 197207, asOrganization: 'Mobile Communication Company of Iran', country: 'IR' }
    );
    const ispRes = await routeRequest(ispReq, env);
    assert.equal(ispRes.status, 200);
    const data = (await ispRes.json()) as {
      success: boolean;
      id: string;
      type: string;
      asn: number;
      matched_by: string;
      tuning: { tlsFragment: boolean; tcpKeepAlive: string };
      recommended_dns_ids: string[];
      recommendations: Array<{ dns_id: string; avg_ping_ms: number | null; success_count: number; source: string }>;
      available_isps: unknown[];
    };

    assert.equal(data.success, true);
    assert.equal(data.id, 'mci');
    assert.equal(data.type, 'mobile');
    assert.equal(data.asn, 197207);
    assert.equal(data.matched_by, 'asn');
    assert.equal(data.tuning.tlsFragment, true);
    assert.equal(data.tuning.tcpKeepAlive, '10m');
    assert.equal(Array.isArray(data.recommended_dns_ids), true);
    assert.ok(data.recommended_dns_ids.length > 0);
    assert.equal(data.available_isps.length, 10);

    const electroRec = data.recommendations.find((r) => r.dns_id === 'electro');
    assert.ok(electroRec);
    assert.equal(electroRec.source, 'crowdsourced');
    assert.equal(electroRec.avg_ping_ms, 50);
    assert.equal(electroRec.success_count, 2);

    // 4. Query override ?isp_id=shatel-mobile overrides cf ASN
    const overrideRes = await routeRequest(
      attachCf(new Request('https://pol.cyberservice.sbs/api/network/isp?isp_id=shatel-mobile'), {
        asn: 197207,
        country: 'IR',
      }),
      env
    );
    assert.equal(overrideRes.status, 200);
    const overrideData = (await overrideRes.json()) as { id: string; matched_by: string; tuning: { tlsFragment: boolean } };
    assert.equal(overrideData.id, 'shatel-mobile');
    assert.equal(overrideData.matched_by, 'override');
    assert.equal(overrideData.tuning.tlsFragment, false);
  } finally {
    sqlite.close();
  }
});

test('/api/v1/client/config auto-tunes sing-box config per Iranian ISP (MCI fragment vs Shatel clean) & differentiates ETag', async () => {
  resetAllWorkerCachesForTests();
  const { db, sqlite } = createSqliteD1Adapter();
  try {
    sqlite
      .prepare(
        `INSERT INTO users (user_uuid, telegram_id, username, first_name, role, status)
         VALUES ('u-isp-1', NULL, 'ispuser', 'IspUser', 'user', 'active')`
      )
      .run();
    const uRow = sqlite.prepare("SELECT id FROM users WHERE user_uuid = 'u-isp-1'").get() as { id: number };
    sqlite
      .prepare(
        `INSERT INTO subscriptions (user_id, tier, plan_tier, connect_code, token, status, expires_at)
         VALUES (?, 'Sentra Lite', 'free', '55119922', 'tok_isp_1', 'active', '2027-12-31T00:00:00Z')`
      )
      .run(uRow.id);

    // Non-harvested official nodes (1 Hysteria2, 1 VLESS-Reality)
    sqlite
      .prepare(
        `INSERT INTO donated_outbounds (
           tag, protocol, server_address, server_port, config_json, compiled_outbound_json,
           status, fingerprint_sha256, is_official, country_code, country_name,
           allow_web, allow_download, latency_ms, health_score, display_name
         ) VALUES (
           'HY2-Test', 'hysteria2', '198.51.100.10', 443,
           '{"type":"hysteria2","tag":"HY2-Test","server":"198.51.100.10","server_port":443,"password":"pw1","tls":{"enabled":true,"server_name":"cdn.example.com"}}',
           '{"type":"hysteria2","tag":"HY2-Test","server":"198.51.100.10","server_port":443,"password":"pw1","tls":{"enabled":true,"server_name":"cdn.example.com"}}',
           'active', 'fp-hy2-isp', 1, 'DE', 'Germany 🇩🇪', 1, 1, 80, 95, 'Germany #1'
         ), (
           'VLESS-Reality-Test', 'vless', '198.51.100.11', 443,
           '{"type":"vless","tag":"VLESS-Reality-Test","server":"198.51.100.11","server_port":443,"uuid":"11111111-1111-4111-8111-111111111111","tls":{"enabled":true,"server_name":"www.microsoft.com","utls":{"enabled":true,"fingerprint":"chrome"},"reality":{"enabled":true,"public_key":"abc123def456ghi789jkl012mno345pqr","short_id":"1a2b"}}}',
           '{"type":"vless","tag":"VLESS-Reality-Test","server":"198.51.100.11","server_port":443,"uuid":"11111111-1111-4111-8111-111111111111","tls":{"enabled":true,"server_name":"www.microsoft.com","utls":{"enabled":true,"fingerprint":"chrome"},"reality":{"enabled":true,"public_key":"abc123def456ghi789jkl012mno345pqr","short_id":"1a2b"}}}',
           'active', 'fp-vless-isp', 1, 'FI', 'Finland 🇫🇮', 1, 1, 95, 92, 'Finland #1'
         )`
      )
      .run();

    const env = { DB: db } as Env;

    // 1. MCI request (AS197207) -> tls.fragment: true + tcp_keep_alive: '10m' + VLESS-Reality prioritized in urltest
    const mciReq = attachCf(
      new Request('https://pol.cyberservice.sbs/api/v1/client/config', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Sentra-Client': 'SentraVPN/1.0.0',
          'User-Agent': 'SentraVPN-Desktop/1.0.0',
        },
        body: JSON.stringify({ connect_code: '55119922', mode: 'web_browsing' }),
      }),
      { asn: 197207, asOrganization: 'MCI', country: 'IR' }
    );
    const mciRes = await routeRequest(mciReq, env);
    assert.equal(mciRes.status, 200);
    const mciEtag = mciRes.headers.get('ETag');
    const mciJson = (await mciRes.json()) as {
      isp_profile: { id: string; tuning: { tlsFragment: boolean } } | null;
      config: { outbounds: Array<Record<string, unknown>> };
    };

    assert.equal(mciJson.isp_profile?.id, 'mci');
    assert.equal(mciJson.isp_profile?.tuning.tlsFragment, true);

    const mciVless = mciJson.config.outbounds.find((o) => o.type === 'vless') as Record<string, unknown>;
    assert.equal(mciVless.tcp_keep_alive, '10m');
    assert.equal((mciVless.tls as Record<string, unknown>).fragment, true);
    assert.equal(typeof (mciVless.tls as Record<string, unknown>).fragment, 'boolean');

    const mciAuto = mciJson.config.outbounds.find((o) => o.type === 'urltest') as { outbounds: string[] };
    assert.equal(mciAuto.outbounds[0], 'Finland #1');

    // 2. Shatel Fixed request (AS31549) -> no tls.fragment + different ETag
    const shatelReq = attachCf(
      new Request('https://pol.cyberservice.sbs/api/v1/client/config', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Sentra-Client': 'SentraVPN/1.0.0',
          'User-Agent': 'SentraVPN-Desktop/1.0.0',
        },
        body: JSON.stringify({ connect_code: '55119922', mode: 'web_browsing' }),
      }),
      { asn: 31549, asOrganization: 'Aria Shatel', country: 'IR' }
    );
    const shatelRes = await routeRequest(shatelReq, env);
    assert.equal(shatelRes.status, 200);
    const shatelEtag = shatelRes.headers.get('ETag');
    assert.notEqual(shatelEtag, mciEtag);

    const shatelJson = (await shatelRes.json()) as {
      isp_profile: { id: string; tuning: { tlsFragment: boolean } } | null;
      config: { outbounds: Array<Record<string, unknown>> };
    };
    assert.equal(shatelJson.isp_profile?.id, 'shatel');
    assert.equal(shatelJson.isp_profile?.tuning.tlsFragment, false);

    const shatelVless = shatelJson.config.outbounds.find((o) => o.type === 'vless') as Record<string, unknown>;
    assert.equal((shatelVless.tls as Record<string, unknown>).fragment, undefined);
    assert.equal(shatelVless.tcp_keep_alive, '15m');

    // 3. Global non-Iranian request -> isp_profile is null + different ETag
    const globalReq = attachCf(
      new Request('https://pol.cyberservice.sbs/api/v1/client/config', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Sentra-Client': 'SentraVPN/1.0.0',
          'User-Agent': 'SentraVPN-Desktop/1.0.0',
        },
        body: JSON.stringify({ connect_code: '55119922', mode: 'web_browsing' }),
      }),
      { asn: 13335, asOrganization: 'Cloudflare', country: 'US' }
    );
    const globalRes = await routeRequest(globalReq, env);
    assert.equal(globalRes.status, 200);
    const globalJson = (await globalRes.json()) as { isp_profile: null | Record<string, unknown> };
    assert.equal(globalJson.isp_profile, null);
  } finally {
    sqlite.close();
  }
});

test('POST /api/admin/sync-harvested-nodes enforces auth, formats tags, tracks consecutive_passes, applies strict serving filter, and prunes stale nodes', async () => {
  resetAllWorkerCachesForTests();
  clearSnapshotRamCacheForTests();
  const { db, sqlite } = createSqliteD1Adapter();
  try {
    const env = { DB: db, HARVESTER_SECRET: 'harvest-test-secret-123' } as Env;
    const sampleOutbound = (ip: string) => ({
      type: 'vless',
      server: ip,
      server_port: 443,
      uuid: '11111111-1111-4111-8111-111111111111',
      tls: {
        enabled: true,
        server_name: 'www.microsoft.com',
        utls: { enabled: true, fingerprint: 'chrome' },
        reality: {
          enabled: true,
          public_key: 'abc123def456ghi789jkl012mno345pqr',
          short_id: '1a2b',
        },
      },
    });

    // 1. Missing/invalid auth -> 401
    const unauthRes = await routeRequest(
      new Request('https://pol.cyberservice.sbs/api/admin/sync-harvested-nodes', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ nodes: [] }),
      }),
      env
    );
    assert.equal(unauthRes.status, 401);

    // 2. First sync pushes 2 harvested nodes -> inserted with consecutive_passes = 1 & standardized tag
    const now1 = new Date().toISOString();
    const sync1 = await routeRequest(
      new Request('https://pol.cyberservice.sbs/api/admin/sync-harvested-nodes', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: 'Bearer harvest-test-secret-123',
        },
        body: JSON.stringify({
          checked_at: now1,
          nodes: [
            {
              country_code: 'DE',
              avg_latency_ms: 142,
              jitter_ms: 12,
              speed_mbps: 18.5,
              quality_score: 94,
              outbound_json: sampleOutbound('198.51.100.101'),
              verified_at: now1,
            },
            {
              country_code: 'FI',
              avg_latency_ms: 165,
              jitter_ms: 14,
              speed_mbps: 15.0,
              quality_score: 90,
              outbound_json: sampleOutbound('198.51.100.102'),
              verified_at: now1,
            },
          ],
        }),
      }),
      env
    );
    assert.equal(sync1.status, 200);
    const sync1Json = (await sync1.json()) as {
      inserted: number;
      updated: number;
      sample_tags: string[];
    };
    assert.equal(sync1Json.inserted, 2);
    assert.equal(sync1Json.updated, 0);
    assert.equal(sync1Json.sample_tags[0], '🇩🇪 DE · VLESS-Reality · 142ms');
    assert.equal(sync1Json.sample_tags[1], '🇫🇮 FI · VLESS-Reality · 165ms');

    // Because total eligible nodes < 5, the 1-pass fallback includes these 2 fresh harvested nodes!
    resetKvL1CachesForTests();
    const poolSmall = await getCachedActiveNodesPool(db);
    assert.equal(poolSmall.donated.length, 2);

    // 3. Seed 5 non-harvested official nodes -> verify strict filter hides 1-pass harvested nodes when total >= 5!
    for (let i = 1; i <= 5; i += 1) {
      sqlite
        .prepare(
          `INSERT INTO donated_outbounds (
             tag, protocol, server_address, server_port, config_json, compiled_outbound_json,
             status, fingerprint_sha256, is_official, is_harvested, country_code, country_name,
             allow_web, allow_download, latency_ms, health_score
           ) VALUES (?, 'vless', ?, 443, ?, ?, 'active', ?, 1, 0, 'NL', 'Netherlands 🇳🇱', 1, 1, 60, 98)`
        )
        .run(
          `Official-${i}`,
          `198.51.100.${200 + i}`,
          JSON.stringify(sampleOutbound(`198.51.100.${200 + i}`)),
          JSON.stringify(sampleOutbound(`198.51.100.${200 + i}`)),
          `fp-official-${i}`
        );
    }

    await invalidateNodesCache(db);
    resetAllWorkerCachesForTests();
    const poolWithOfficial = await getCachedActiveNodesPool(db);
    assert.equal(
      poolWithOfficial.donated.length,
      5,
      '1-pass harvested nodes must NOT be served when >= 5 total eligible nodes exist'
    );
    assert.equal(
      poolWithOfficial.donated.every((r) => Number(r.is_harvested || 0) === 0),
      true
    );

    // 4. Second harvester cycle re-verifies ONLY node .101 (so .101 reaches consecutive_passes = 2; .102 misses 1 cycle)
    const now2 = new Date(Date.now() + 60_000).toISOString();
    const sync2 = await routeRequest(
      new Request('https://pol.cyberservice.sbs/api/admin/sync-harvested-nodes', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Harvester-Secret': 'harvest-test-secret-123',
        },
        body: JSON.stringify({
          checked_at: now2,
          nodes: [
            {
              country_code: 'DE',
              avg_latency_ms: 138,
              jitter_ms: 9,
              speed_mbps: 20.0,
              quality_score: 96,
              outbound_json: sampleOutbound('198.51.100.101'),
              verified_at: now2,
            },
          ],
        }),
      }),
      env
    );
    assert.equal(sync2.status, 200);
    const sync2Json = (await sync2.json()) as {
      updated: number;
      missed_marked: number;
      pruned: number;
    };
    assert.equal(sync2Json.updated, 1);
    assert.equal(sync2Json.missed_marked, 1);
    assert.equal(sync2Json.pruned, 0);

    // Now node .101 has 2 consecutive passes -> promoted into active pool alongside 5 official nodes (6 total)!
    resetAllWorkerCachesForTests();
    clearSnapshotRamCacheForTests();
    const poolPromoted = await getCachedActiveNodesPool(db);
    assert.equal(poolPromoted.donated.length, 6);
    const promoted = poolPromoted.donated.find((r) => r.server_address === '198.51.100.101');
    assert.ok(promoted);
    assert.equal(promoted.consecutive_passes, 2);
    assert.equal(promoted.display_name, '🇩🇪 DE · VLESS-Reality · 138ms');

    // Snapshot also reflects 6 healthy donated nodes
    const snap = await getOrBuildNodesSnapshot(env);
    assert.equal(snap.snapshot.tiers.free.node_count, 6);

    // 5. Third cycle also omits .102 -> missed 2 consecutive cycles -> pruned to inactive!
    const now3 = new Date(Date.now() + 120_000).toISOString();
    const sync3 = await routeRequest(
      new Request('https://pol.cyberservice.sbs/api/admin/sync-harvested-nodes', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Harvester-Secret': 'harvest-test-secret-123',
        },
        body: JSON.stringify({
          checked_at: now3,
          nodes: [
            {
              country_code: 'DE',
              avg_latency_ms: 135,
              jitter_ms: 8,
              speed_mbps: 21.0,
              quality_score: 97,
              outbound_json: sampleOutbound('198.51.100.101'),
              verified_at: now3,
            },
          ],
        }),
      }),
      env
    );
    assert.equal(sync3.status, 200);
    const sync3Json = (await sync3.json()) as { pruned: number };
    assert.equal(sync3Json.pruned, 1);

    const prunedRow = sqlite
      .prepare("SELECT status, consecutive_passes FROM donated_outbounds WHERE server_address = '198.51.100.102'")
      .get() as { status: string; consecutive_passes: number };
    assert.equal(prunedRow.status, 'inactive');
    assert.equal(prunedRow.consecutive_passes, 0);

    // 6. Direct filter check: harvested nodes verified > 4h ago are filtered out immediately
    const fiveHoursAgo = new Date(Date.now() - 5 * 60 * 60 * 1000).toISOString();
    const filteredStale = filterEligibleActiveDonatedNodes([
      {
        id: 999,
        tag: 'Stale',
        protocol: 'vless',
        server_address: '198.51.100.250',
        server_port: 443,
        config_json: '{}',
        latency_ms: 50,
        speed_mbps: 10,
        assigned_tier: 'web_browsing',
        health_score: 99,
        status: 'active',
        fail_count: 0,
        is_harvested: 1,
        consecutive_passes: 5,
        last_verified_at: fiveHoursAgo,
        created_at: fiveHoursAgo,
      } as DonatedOutboundRow,
    ]);
    assert.equal(filteredStale.length, 0);
  } finally {
    sqlite.close();
  }
});
