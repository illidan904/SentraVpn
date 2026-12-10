import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { fileURLToPath } from 'node:url';
import {
  buildIosV2BoxSubscription,
  formatIosV2BoxUri,
  GLOBAL_SERVER_LABEL,
  resolveOfficialIosLocationLabel,
} from '../iosV2Box.ts';
import { routeRequest } from '../routes.ts';
import { resetAllWorkerCachesForTests } from '../workerCache.ts';
import type { Env } from '../types.ts';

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

test('Multi-user shared donated/outbound nodes: userA and userB both receive and connect concurrently while max_concurrent_devices enforces limits per subscription', async () => {
  resetAllWorkerCachesForTests();
  const { db, sqlite } = createSqliteD1Adapter();

  try {
    // Seed 2 distinct authenticated users with active subscriptions (max_concurrent_devices = 1 each)
    sqlite
      .prepare(
        `INSERT INTO users (user_uuid, telegram_id, username, first_name, role, status, panel_id, core_username, core_sub_url)
         VALUES ('user-a-uuid', 700001, 'userA', 'User A', 'user', 'active', 1, 'sentra_userA', 'https://panel-a.example.com/sub/userA'),
                ('user-b-uuid', 700002, 'userB', 'User B', 'user', 'active', NULL, NULL, NULL)`
      )
      .run();

    const userA = sqlite.prepare("SELECT id FROM users WHERE user_uuid = 'user-a-uuid'").get() as { id: number };
    const userB = sqlite.prepare("SELECT id FROM users WHERE user_uuid = 'user-b-uuid'").get() as { id: number };

    sqlite
      .prepare(
        `INSERT INTO subscriptions (user_id, tier, plan_tier, connect_code, token, status, expires_at, max_concurrent_devices, panel_id, core_username, core_sub_url)
         VALUES (?, 'Sentra Pro', 'pro', '11112222', 'tok_shared_user_a', 'active', '2029-01-01T00:00:00.000Z', 1, 1, 'sentra_userA', 'https://panel-a.example.com/sub/userA'),
                (?, 'Sentra Lite', 'free', '33334444', 'tok_shared_user_b', 'active', '2029-01-01T00:00:00.000Z', 1, NULL, NULL, NULL)`
      )
      .run(userA.id, userB.id);

    // Seed shared donated/outbound node with noisy raw URI + verified harvested node
    sqlite
      .prepare(
        `INSERT INTO donated_outbounds (
           tag, protocol, server_address, server_port, config_json, raw_link,
           status, fingerprint_sha256, is_official, country_code, country_name,
           allow_web, allow_download, latency_ms, health_score, assigned_tier
         ) VALUES (
           'DE-Shared-01', 'vless', '203.0.113.10', 443,
           '{"type":"vless","tag":"DE-Shared-01","server":"203.0.113.10","server_port":443,"uuid":"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa","tls":{"enabled":true,"server_name":"www.google.com","utls":{"enabled":true,"fingerprint":"chrome"}}}',
           'vless://aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa@203.0.113.10:443?security=reality&sni=www.google.com&fp=chrome&pbk=PubKey123&sid=abcd&type=tcp&fragment=%7B%22length%22%3A%2210-20%22%7D#@FreeProxyChannel_DE_Hetzer',
           'active', 'fp-shared-de-01', 1, 'DE', 'Germany 🇩🇪', 1, 1, 42, 96, 'web_browsing'
         )`
      )
      .run();

    sqlite
      .prepare(
        `INSERT INTO donated_outbounds (
           tag, protocol, server_address, server_port, config_json, raw_link,
           status, fingerprint_sha256, is_official, country_code, country_name,
           allow_web, allow_download, latency_ms, health_score, assigned_tier
         ) VALUES (
           'NL-Harv-01', 'trojan', '198.51.100.55', 443,
           '{"type":"trojan","tag":"NL-Harv-01","server":"198.51.100.55","server_port":443,"password":"secretpass","tls":{"enabled":true,"server_name":"nl.example.com"}}',
           'trojan://secretpass@198.51.100.55:443?security=tls&sni=nl.example.com&type=ws&path=%2Fws#barry-far-v2ray-Netherlands-VIP',
           'active', 'fp-harv-nl-01', 0, 'NL', 'Netherlands 🇳🇱', 1, 1, 58, 92, 'web_browsing'
         )`
      )
      .run();

    const env = { DB: db } as Env;
    const DEV_A_1 = 'win-1111111111111111';
    const DEV_A_2 = 'win-2222222222222222';
    const DEV_B_1 = 'and-3333333333333333';
    const clientHeaders = (token: string, connectCode: string, deviceId: string) => ({
      'Content-Type': 'application/json',
      'X-Sentra-Client': 'SentraVPN/1.0.16',
      'X-App-Version': '1.0.16',
      'X-Subscription-Token': token,
      'X-Connect-Code': connectCode,
      'X-Device-Id': deviceId,
    });

    // 1. Both userA and userB receive the exact same active donated node via /api/nodes and /api/profile
    const nodesAResp = await routeRequest(
      new Request('https://sentra-core.kziepr.workers.dev/api/nodes', {
        method: 'GET',
        headers: clientHeaders('tok_shared_user_a', '11112222', DEV_A_1),
      }),
      env
    );
    assert.equal(nodesAResp.status, 200);
    const nodesAJson = (await nodesAResp.json()) as {
      success: boolean;
      core_panel: { core_sub_url: string | null } | null;
      nodes: Array<{ id: string; tag: string }>;
    };
    assert.equal(nodesAJson.success, true);
    assert.equal(nodesAJson.core_panel?.core_sub_url, 'https://panel-a.example.com/sub/userA');
    assert.ok(nodesAJson.nodes.some((n) => n.tag === 'DE-Shared-01'));
    assert.ok(nodesAJson.nodes.some((n) => n.tag === 'NL-Harv-01'));

    const nodesBResp = await routeRequest(
      new Request('https://sentra-core.kziepr.workers.dev/api/profile', {
        method: 'GET',
        headers: clientHeaders('tok_shared_user_b', '33334444', DEV_B_1),
      }),
      env
    );
    assert.equal(nodesBResp.status, 200);
    const nodesBJson = (await nodesBResp.json()) as {
      success: boolean;
      nodes: Array<{ id: string; tag: string; source: string }>;
    };
    assert.equal(nodesBJson.success, true);
    assert.ok(nodesBJson.nodes.some((n) => n.tag === 'DE-Shared-01'));
    assert.ok(nodesBJson.nodes.some((n) => n.tag === 'NL-Harv-01'));

    // 2. Both userA and userB connect concurrently via /api/v1/client/connect & receive the shared donated node
    const connA = await routeRequest(
      new Request('https://sentra-core.kziepr.workers.dev/api/v1/client/connect', {
        method: 'POST',
        headers: clientHeaders('tok_shared_user_a', '11112222', DEV_A_1),
        body: JSON.stringify({ connect_code: '11112222', device_id: DEV_A_1 }),
      }),
      env
    );
    assert.equal(connA.status, 200);
    const connAJson = (await connA.json()) as { config: { outbounds: Array<{ server?: string }> } };
    assert.ok(connAJson.config.outbounds.some((o) => o.server === '203.0.113.10'));

    const connB = await routeRequest(
      new Request('https://sentra-core.kziepr.workers.dev/api/v1/client/connect', {
        method: 'POST',
        headers: clientHeaders('tok_shared_user_b', '33334444', DEV_B_1),
        body: JSON.stringify({ connect_code: '33334444', device_id: DEV_B_1 }),
      }),
      env
    );
    assert.equal(connB.status, 200);
    const connBJson = (await connB.json()) as { config: { outbounds: Array<{ server?: string }> } };
    assert.ok(connBJson.config.outbounds.some((o) => o.server === '203.0.113.10'));

    // 3. Per-subscription max_concurrent_devices (1) blocks userA's 2nd device without blocking userB
    const connADevice2 = await routeRequest(
      new Request('https://sentra-core.kziepr.workers.dev/api/nodes', {
        method: 'GET',
        headers: clientHeaders('tok_shared_user_a', '11112222', DEV_A_2),
      }),
      env
    );
    assert.equal(connADevice2.status, 403);
    const overflowJson = (await connADevice2.json()) as { code?: string };
    assert.equal(overflowJson.code, 'MAX_DEVICES_REACHED');

    // userB's registered device continues to work seamlessly
    const nodesBAgain = await routeRequest(
      new Request('https://sentra-core.kziepr.workers.dev/api/nodes', {
        method: 'GET',
        headers: clientHeaders('tok_shared_user_b', '33334444', DEV_B_1),
      }),
      env
    );
    assert.equal(nodesBAgain.status, 200);

    // 4. Both userA and userB receive V2Box-formatted iOS subscriptions containing the shared node
    const subIosA = await routeRequest(
      new Request('https://sentra-core.kziepr.workers.dev/sub/11112222?platform=ios&format=raw'),
      env
    );
    assert.equal(subIosA.status, 200);
    const subIosAText = await subIosA.text();
    assert.ok(subIosAText.includes('203.0.113.10'));
    assert.ok(subIosAText.includes(`#${encodeURIComponent('🇩🇪 Germany')}`));
    assert.equal(subIosAText.includes('FreeProxyChannel'), false);
    assert.equal(subIosAText.includes('fragment='), false);

    const subV2BoxB = await routeRequest(
      new Request('https://sentra-core.kziepr.workers.dev/sub/33334444?client=v2box'),
      env
    );
    assert.equal(subV2BoxB.status, 200);
    const decodedB = Buffer.from((await subV2BoxB.text()).trim(), 'base64').toString('utf8');
    assert.ok(decodedB.includes('203.0.113.10'));
    assert.ok(decodedB.includes(`#${encodeURIComponent('🇩🇪 Germany')}`));
    assert.ok(decodedB.includes(`#${encodeURIComponent('🇳🇱 Netherlands')}`));
    assert.equal(decodedB.includes('barry-far'), false);

    // 5. Non-iOS / non-V2Box /sub/:code remains blocked with 403 PUBLIC_SUB_DISABLED
    const plainSub = await routeRequest(
      new Request('https://sentra-core.kziepr.workers.dev/sub/11112222'),
      env
    );
    assert.equal(plainSub.status, 403);
  } finally {
    sqlite.close();
  }
});

test('formatIosV2BoxUri & buildIosV2BoxSubscription sanitize remarks to official locations, strip non-standard params, and number only duplicate locations', () => {
  const vlessIn =
    'vless://11111111-1111-4111-8111-111111111111@de1.example.com:443?security=reality&sni=www.cloudflare.com&fp=chrome&pbk=abc123&sid=01ef&type=tcp&spx=%2F&fragment=%7B%22packets%22%3A%22tlshello%22%7D&mux=true#@NoisyChannel_barry-far_DE_VIP';
  const vlessOut = formatIosV2BoxUri(vlessIn, '🇩🇪 Germany');
  assert.ok(vlessOut);
  assert.ok(vlessOut.includes('security=reality'));
  assert.ok(vlessOut.includes('sni=www.cloudflare.com'));
  assert.ok(vlessOut.includes('fp=chrome'));
  assert.ok(vlessOut.includes('pbk=abc123'));
  assert.ok(vlessOut.includes('sid=01ef'));
  assert.ok(vlessOut.includes('type=tcp'));
  assert.ok(vlessOut.includes('spx=%2F'));
  assert.equal(vlessOut.includes('fragment='), false);
  assert.equal(vlessOut.includes('mux='), false);
  assert.equal(vlessOut.includes('NoisyChannel'), false);
  assert.ok(vlessOut.endsWith(`#${encodeURIComponent('🇩🇪 Germany')}`));

  const hy2Out = formatIosV2BoxUri(
    'hy2://pass123@tr1.example.com:8443?sni=cdn.example.com&alpn=h3&insecure=0&singbox=%7B%22x%22%3A1%7D#epodonios-Turkey-Fast',
    '🇹🇷 Turkey'
  );
  assert.ok(hy2Out);
  assert.ok(hy2Out.includes('sni=cdn.example.com'));
  assert.ok(hy2Out.includes('alpn=h3'));
  assert.equal(hy2Out.includes('singbox='), false);
  assert.ok(hy2Out.endsWith(`#${encodeURIComponent('🇹🇷 Turkey')}`));

  const vmessJson = Buffer.from(
    JSON.stringify({
      v: '2',
      ps: '@PromoBot_Amsterdam_NL_Fast',
      add: 'nl.example.com',
      port: '443',
      id: '22222222-2222-4222-8222-222222222222',
      net: 'ws',
      tls: 'tls',
      fragment: { packets: '1-3' },
    }),
    'utf8'
  ).toString('base64');

  const sub = buildIosV2BoxSubscription([
    { uri: vlessIn, countryCode: 'DE' },
    {
      uri: 'trojan://pw@de2.example.com:443?security=tls&sni=de2.example.com#Frankfurt-Promo-Repo',
      countryCode: 'DE',
    },
    { uri: `vmess://${vmessJson}` },
    { uri: 'trojan://pw@mystery.example.com:443?security=tls#UnknownCustomNode_XYZ' },
  ]);

  assert.equal(sub.entries.length, 4);
  // Two Germany nodes -> numbered 1 and 2
  assert.equal(sub.entries[0].label, '🇩🇪 Germany 1');
  assert.equal(sub.entries[1].label, '🇩🇪 Germany 2');
  assert.ok(sub.entries[0].uri.endsWith(`#${encodeURIComponent('🇩🇪 Germany 1')}`));
  assert.ok(sub.entries[1].uri.endsWith(`#${encodeURIComponent('🇩🇪 Germany 2')}`));
  // Single Netherlands node (inferred from vmess ps) -> NO trailing number
  assert.equal(sub.entries[2].label, '🇳🇱 Netherlands');
  const decodedVmess = JSON.parse(
    Buffer.from(sub.entries[2].uri.slice('vmess://'.length), 'base64').toString('utf8')
  ) as Record<string, unknown>;
  assert.equal(decodedVmess.ps, '🇳🇱 Netherlands');
  assert.equal(decodedVmess.fragment, undefined);
  // Unknown location -> official fallback 🌐 Global Server
  assert.equal(sub.entries[3].label, GLOBAL_SERVER_LABEL);
  assert.ok(sub.entries[3].uri.endsWith(`#${encodeURIComponent(GLOBAL_SERVER_LABEL)}`));
  assert.equal(
    resolveOfficialIosLocationLabel({ fallbackName: 'Paris Fast @Channel' }).label,
    '🇫🇷 France'
  );
});
