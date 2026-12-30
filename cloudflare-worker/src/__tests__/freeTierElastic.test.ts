import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import { routeRequest } from '../routes.ts';
import {
  FREE_ELASTIC_ANCHOR_COUNT,
  IOS_SUBSCRIPTION_NODE_CAP,
  computeElasticFreeNodeCap,
  selectElasticFreeNodes,
} from '../subscriptionOptimizer.ts';
import {
  FREE_ACTIVE_BUCKET_WINDOW_MS,
  recordAndGetFreeActiveLoad,
  resetUpstashFallbackForTests,
} from '../upstash.ts';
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
    async batch(stmts: Array<{ all: () => Promise<unknown> }>) {
      const results = [];
      for (const s of stmts) {
        results.push(await s.all());
      }
      return results;
    },
  } as unknown as D1Database;

  const env: Env = {
    DB: db,
    ADMIN_SECRET: 'test-admin-secret-free-elastic',
  };

  return { env, sqlite };
}

function makeHealthyNode(index: number, overrides?: Partial<DonatedOutboundRow>): DonatedOutboundRow {
  const id = index + 1;
  return {
    id,
    donor_user_id: null,
    tag: `node-${id}`,
    protocol: 'vless',
    server_address: `198.51.100.${(index % 250) + 1}`,
    server_port: 443 + Math.floor(index / 250),
    config_json: JSON.stringify({
      type: 'vless',
      tag: `node-${id}`,
      server: `198.51.100.${(index % 250) + 1}`,
      server_port: 443 + Math.floor(index / 250),
      uuid: `11111111-1111-4111-8111-${String(id).padStart(12, '0')}`,
      tls: { enabled: true, server_name: 'cdn.cloudflare.com' },
    }),
    raw_link: `vless://11111111-1111-4111-8111-${String(id).padStart(12, '0')}@198.51.100.${(index % 250) + 1}:${443 + Math.floor(index / 250)}?security=tls&sni=cdn.cloudflare.com#Node${id}`,
    latency_ms: 80 + index * 2,
    speed_mbps: 100,
    assigned_tier: 'web_browsing',
    health_score: Math.max(20, 100 - Math.floor(index / 3)),
    status: 'active',
    fail_count: 0,
    is_official: index < 3 ? 1 : 0,
    country_code: ['DE', 'NL', 'FI', 'SE', 'GB'][index % 5],
    country_name: ['Germany', 'Netherlands', 'Finland', 'Sweden', 'UK'][index % 5],
    allow_web: 1,
    allow_download: 1,
    allow_gaming: 0,
    allow_static_ip: 0,
    last_checked_at: new Date().toISOString(),
    created_at: new Date().toISOString(),
    updated_at: new Date().toISOString(),
    ...overrides,
  };
}

function seedDonatedNodes(sqlite: DatabaseSync, count: number): void {
  const nowIso = new Date().toISOString();
  const insert = sqlite.prepare(
    `INSERT INTO donated_outbounds (
       tag, protocol, server_address, server_port, config_json, raw_link,
       latency_ms, speed_mbps, assigned_tier, health_score, status, fail_count,
       is_official, country_code, country_name, allow_web, allow_download,
       allow_gaming, allow_static_ip, last_checked_at, created_at, updated_at
     ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'active', 0, ?, ?, ?, 1, 1, 0, 0, ?, ?, ?)`
  );
  for (let i = 0; i < count; i++) {
    const node = makeHealthyNode(i);
    insert.run(
      node.tag,
      node.protocol,
      node.server_address,
      node.server_port,
      node.config_json,
      node.raw_link ?? null,
      node.latency_ms,
      node.speed_mbps,
      node.assigned_tier,
      node.health_score,
      node.is_official ?? 0,
      node.country_code ?? 'DE',
      node.country_name ?? 'Germany',
      nowIso,
      nowIso,
      nowIso
    );
  }
}

test('computeElasticFreeNodeCap scales across load tiers and enforces iOS memory cap', () => {
  assert.equal(computeElasticFreeNodeCap(0), 15);
  assert.equal(computeElasticFreeNodeCap(39), 15);
  assert.equal(computeElasticFreeNodeCap(40), 25);
  assert.equal(computeElasticFreeNodeCap(149), 25);
  assert.equal(computeElasticFreeNodeCap(150), 35);
  assert.equal(computeElasticFreeNodeCap(299), 35);
  assert.equal(computeElasticFreeNodeCap(300), 45);
  assert.equal(computeElasticFreeNodeCap(1000), 45);

  // iOS NEPacketTunnelProvider Jetsam safety cap
  assert.equal(computeElasticFreeNodeCap(10, { isIos: true }), 15);
  assert.equal(computeElasticFreeNodeCap(80, { isIos: true }), IOS_SUBSCRIPTION_NODE_CAP);
  assert.equal(computeElasticFreeNodeCap(250, { isIos: true }), IOS_SUBSCRIPTION_NODE_CAP);
  assert.equal(computeElasticFreeNodeCap(500, { isIos: true }), IOS_SUBSCRIPTION_NODE_CAP);
});

test('selectElasticFreeNodes deduplicates, preserves top-5 anchor, and spreads distinct slices under medium/high load', () => {
  const baseNodes = Array.from({ length: 80 }, (_, idx) => makeHealthyNode(idx));
  // Inject duplicates with identical protocol/server/port
  const poolWithDupes = [...baseNodes, makeHealthyNode(0), makeHealthyNode(5)];
  const expectedTop5 = baseNodes.slice(0, FREE_ELASTIC_ANCHOR_COUNT).map((n) => n.id);

  // Low load returns canonical top-N healthiest nodes
  const lowA = selectElasticFreeNodes(poolWithDupes, 'token-alpha', 1000, 15, 10);
  const lowB = selectElasticFreeNodes(poolWithDupes, 'token-beta', 1000, 15, 10);
  assert.equal(lowA.length, 15);
  assert.deepEqual(
    lowA.map((n) => n.id),
    baseNodes.slice(0, 15).map((n) => n.id)
  );
  assert.deepEqual(
    lowA.map((n) => n.id),
    lowB.map((n) => n.id)
  );

  // Medium/high load keeps top-5 anchor and spreads distinct rotated slices across users
  const medA1 = selectElasticFreeNodes(poolWithDupes, 'token-alpha', 1000, 25, 120);
  const medA2 = selectElasticFreeNodes(poolWithDupes, 'token-alpha', 1000, 25, 120);
  const medB = selectElasticFreeNodes(poolWithDupes, 'token-beta', 1000, 25, 120);
  const medC = selectElasticFreeNodes(poolWithDupes, 'token-gamma', 1000, 25, 120);

  assert.equal(medA1.length, 25);
  assert.equal(new Set(medA1.map((n) => `${n.protocol}|${n.server_address}|${n.server_port}`)).size, 25);
  assert.deepEqual(medA1.map((n) => n.id), medA2.map((n) => n.id), 'Same token + hour must be deterministic');

  for (const slice of [medA1, medB, medC]) {
    assert.deepEqual(
      slice.slice(0, FREE_ELASTIC_ANCHOR_COUNT).map((n) => n.id),
      expectedTop5,
      'Top-5 healthiest nodes must always be anchored'
    );
  }

  const tailSets = new Set(
    [medA1, medB, medC].map((s) => s.slice(FREE_ELASTIC_ANCHOR_COUNT).map((n) => n.id).join(','))
  );
  assert.ok(tailSets.size >= 2, 'Different user tokens must receive spread node slices under load');
});

test('recordAndGetFreeActiveLoad falls back to bounded RAM and isolates 15-minute buckets', async () => {
  resetUpstashFallbackForTests();
  const baseNow = 1_760_000_000_000;

  const r1 = await recordAndGetFreeActiveLoad(undefined, 'userhash01', baseNow);
  assert.equal(r1.source, 'memory');
  assert.equal(r1.activeLoad, 1);

  // Duplicate client in the same bucket does not double-count
  const r2 = await recordAndGetFreeActiveLoad(undefined, 'userhash01', baseNow + 60_000);
  assert.equal(r2.activeLoad, 1);

  const r3 = await recordAndGetFreeActiveLoad(undefined, 'userhash02', baseNow + 120_000);
  assert.equal(r3.activeLoad, 2);

  // Next 15-minute bucket starts fresh
  const nextBucket = await recordAndGetFreeActiveLoad(
    undefined,
    'userhash03',
    baseNow + FREE_ACTIVE_BUCKET_WINDOW_MS
  );
  assert.equal(nextBucket.activeLoad, 1);
  assert.notEqual(nextBucket.slot, r1.slot);
});

test('/sub/:code and heartbeat treat free tier as unlimited while keeping paid tier limits enforced', async () => {
  resetAllWorkerCachesForTests();
  resetUpstashFallbackForTests();
  const { env, sqlite } = createSqliteTestEnv();
  seedDonatedNodes(sqlite, 30);

  // 1. Seed a free user with massive usage, depleted legacy status, and expired date in the past
  sqlite
    .prepare(
      `INSERT INTO users (user_uuid, telegram_id, username, first_name, role, status)
       VALUES ('free-uuid-1', 100001, 'freeuser', 'Free User', 'user', 'active')`
    )
    .run();
  const freeUser = sqlite.prepare(`SELECT id FROM users WHERE user_uuid = 'free-uuid-1'`).get() as { id: number };
  const hugeBytes = 500 * 1024 * 1024 * 1024;
  sqlite
    .prepare(
      `INSERT INTO subscriptions (
         user_id, tier, plan_tier, plan_type, connect_code, token, status,
         upload_bytes, download_bytes, used_bytes, quota_bytes, traffic_limit_bytes,
         web_used_bytes, download_used_bytes, expires_at
       ) VALUES (?, 'Sentra Lite', 'free', 'free', '11223344', 'free-tok-11223344', 'depleted',
                 ?, ?, ?, ?, ?, ?, ?, '2020-01-01T00:00:00.000Z')`
    )
    .run(freeUser.id, hugeBytes, hugeBytes, hugeBytes * 2, 1024, 1024, hugeBytes, hugeBytes);

  // Free /sub/:code must return 200 with unlimited Subscription-Userinfo & elastic headers
  const freeSubRes = await routeRequest(
    new Request('https://sentra-core.kziepr.workers.dev/sub/11223344?format=v2ray', {
      headers: { 'User-Agent': 'v2rayN/6.50' },
    }),
    env
  );
  assert.equal(freeSubRes.status, 200);
  assert.equal(
    freeSubRes.headers.get('subscription-userinfo'),
    'upload=0; download=0; total=0; expire=0'
  );
  assert.ok(Number(freeSubRes.headers.get('X-Sentra-Free-Load')) >= 1);
  assert.equal(freeSubRes.headers.get('X-Sentra-Node-Cap'), '15');
  assert.ok(Number(freeSubRes.headers.get('X-Sentra-Nodes-Count')) > 0);

  // Free heartbeat must never return QUOTA_EXCEEDED
  const hbRes = await routeRequest(
    new Request('https://sentra-core.kziepr.workers.dev/api/v1/client/heartbeat', {
      method: 'POST',
      headers: {
        Authorization: 'Bearer free-tok-11223344',
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        mode: 'web_browsing',
        delta_upload_bytes: 1024 * 1024,
        delta_download_bytes: 1024 * 1024,
      }),
    }),
    env
  );
  assert.equal(hbRes.status, 200);
  const hbBody = (await hbRes.json()) as { action: string; remaining_bytes: number };
  assert.equal(hbBody.action, 'continue');
  assert.equal(hbBody.remaining_bytes, 0);

  // 2. Seed a paid user with past expiration -> must STILL fail with SUBSCRIPTION_EXPIRED
  sqlite
    .prepare(
      `INSERT INTO users (user_uuid, telegram_id, username, first_name, role, status)
       VALUES ('paid-exp-uuid', 100002, 'paidexp', 'Paid Exp', 'user', 'active')`
    )
    .run();
  const paidExpUser = sqlite.prepare(`SELECT id FROM users WHERE user_uuid = 'paid-exp-uuid'`).get() as { id: number };
  sqlite
    .prepare(
      `INSERT INTO subscriptions (
         user_id, tier, plan_tier, plan_type, connect_code, token, status,
         quota_bytes, expires_at
       ) VALUES (?, 'Sentra Pro', 'pro', 'pro', '22334455', 'paid-exp-tok', 'active', ?, '2020-01-01T00:00:00.000Z')`
    )
    .run(paidExpUser.id, 50 * 1024 * 1024 * 1024);

  const paidExpRes = await routeRequest(
    new Request('https://sentra-core.kziepr.workers.dev/sub/22334455?format=v2ray'),
    env
  );
  assert.equal(paidExpRes.status, 403);
  const paidExpJson = (await paidExpRes.json()) as { code: string };
  assert.equal(paidExpJson.code, 'SUBSCRIPTION_EXPIRED');

  // 3. Seed a paid user with exceeded quota -> must STILL fail with QUOTA_EXCEEDED
  sqlite
    .prepare(
      `INSERT INTO users (user_uuid, telegram_id, username, first_name, role, status)
       VALUES ('paid-q-uuid', 100003, 'paidq', 'Paid Quota', 'user', 'active')`
    )
    .run();
  const paidQUser = sqlite.prepare(`SELECT id FROM users WHERE user_uuid = 'paid-q-uuid'`).get() as { id: number };
  const paidLimit = 10 * 1024 * 1024 * 1024;
  sqlite
    .prepare(
      `INSERT INTO subscriptions (
         user_id, tier, plan_tier, plan_type, connect_code, token, status,
         upload_bytes, download_bytes, used_bytes, quota_bytes, expires_at
       ) VALUES (?, 'Sentra Pro', 'pro', 'pro', '33445566', 'paid-q-tok', 'active', ?, ?, ?, ?, '2099-01-01T00:00:00.000Z')`
    )
    .run(paidQUser.id, paidLimit, paidLimit, paidLimit * 2, paidLimit);

  const paidQRes = await routeRequest(
    new Request('https://sentra-core.kziepr.workers.dev/sub/33445566?format=v2ray'),
    env
  );
  assert.equal(paidQRes.status, 403);
  const paidQJson = (await paidQRes.json()) as { code: string };
  assert.equal(paidQJson.code, 'QUOTA_EXCEEDED');
});
