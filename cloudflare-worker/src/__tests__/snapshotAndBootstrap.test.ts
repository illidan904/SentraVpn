import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import {
  resetEdgeOriginForTests,
  setEdgeCacheOverrideForTests,
} from '../edgeCache.ts';
import { signTelegramInitDataForTests } from '../miniAppAuth.ts';
import { routeRequest } from '../routes.ts';
import {
  clearSnapshotRamCacheForTests,
  getOrBuildNodesSnapshot,
  KV_KEY_NODES_SNAPSHOT,
  rebuildNodesSnapshot,
} from '../snapshot.ts';
import {
  bumpSubscriptionAccountRev,
  ensureSchemaColumns,
} from '../supportSessions.ts';
import { resetAllWorkerCachesForTests } from '../workerCache.ts';
import type { Env } from '../types.ts';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const WORKER_ROOT = path.resolve(__dirname, '../..');
const SCHEMA_SQL = fs.readFileSync(path.join(WORKER_ROOT, 'schema.sql'), 'utf8');

class InstrumentedD1 {
  sqlite: DatabaseSync;
  readCount = 0;
  writeCount = 0;
  sqlLog: string[] = [];

  constructor(customSql?: string) {
    this.sqlite = new DatabaseSync(':memory:');
    this.sqlite.exec(customSql ?? SCHEMA_SQL);
  }

  resetCounters() {
    this.readCount = 0;
    this.writeCount = 0;
    this.sqlLog = [];
  }

  private record(sql: string) {
    this.sqlLog.push(sql);
    const trimmed = sql.trim().toUpperCase();
    if (trimmed.startsWith('SELECT') || trimmed.startsWith('PRAGMA')) {
      this.readCount += 1;
    } else {
      this.writeCount += 1;
    }
  }

  prepare(sql: string) {
    let params: unknown[] = [];
    const self = this;
    const stmt = {
      bind(...args: unknown[]) {
        params = args;
        return stmt;
      },
      async first<T = unknown>() {
        self.record(sql);
        const row = self.sqlite.prepare(sql).get(...(params as any[]));
        return (row ?? null) as T;
      },
      async all<T = unknown>() {
        self.record(sql);
        const trimmed = sql.trim().toUpperCase();
        if (trimmed.startsWith('SELECT') || trimmed.startsWith('PRAGMA')) {
          const rows = self.sqlite.prepare(sql).all(...(params as any[]));
          return { results: rows as T[], success: true, meta: {} };
        }
        const res = self.sqlite.prepare(sql).run(...(params as any[]));
        return {
          results: [] as T[],
          success: true,
          meta: {
            last_row_id: Number(res.lastInsertRowid ?? 0),
            changes: Number(res.changes ?? 0),
          },
        };
      },
      async run() {
        self.record(sql);
        const res = self.sqlite.prepare(sql).run(...(params as any[]));
        return {
          success: true,
          meta: {
            last_row_id: Number(res.lastInsertRowid ?? 0),
            changes: Number(res.changes ?? 0),
          },
        };
      },
    };
    return stmt;
  }

  async batch<T = unknown>(statements: Array<{ all: () => Promise<any> }>) {
    const out = [];
    for (const s of statements) {
      out.push(await s.all());
    }
    return out as D1Result<T>[];
  }
}

class MockKv {
  store = new Map<string, string>();
  getCount = 0;
  putCount = 0;
  deleteCount = 0;

  resetCounters() {
    this.getCount = 0;
    this.putCount = 0;
    this.deleteCount = 0;
  }

  async get(key: string, type?: string): Promise<unknown> {
    this.getCount += 1;
    const raw = this.store.get(key);
    if (raw === undefined) return null;
    if (type === 'json') return JSON.parse(raw);
    return raw;
  }

  async put(key: string, value: string): Promise<void> {
    this.putCount += 1;
    this.store.set(key, value);
  }

  async delete(key: string): Promise<void> {
    this.deleteCount += 1;
    this.store.delete(key);
  }
}

class InMemoryEdgeCache {
  entries = new Map<string, Response>();

  private keyOf(req: RequestInfo | URL): string {
    if (typeof req === 'string') return req;
    if (req instanceof URL) return req.toString();
    return req.url;
  }

  async match(req: RequestInfo | URL): Promise<Response | undefined> {
    const hit = this.entries.get(this.keyOf(req));
    return hit ? hit.clone() : undefined;
  }

  async put(req: RequestInfo | URL, resp: Response): Promise<void> {
    this.entries.set(this.keyOf(req), resp.clone());
  }

  async delete(req: RequestInfo | URL): Promise<boolean> {
    return this.entries.delete(this.keyOf(req));
  }
}

function seedFixture(sqlite: DatabaseSync) {
  sqlite
    .prepare(
      `INSERT INTO users (id, user_uuid, telegram_id, username, first_name, role, status)
       VALUES (1, 'u-sync-1', 551100, 'sync_user', 'Ali', 'user', 'active')`
    )
    .run();
  sqlite
    .prepare(
      `INSERT INTO subscriptions (
         id, user_id, tier, plan_tier, connect_code, token, status,
         traffic_limit_bytes, max_concurrent_devices, account_rev, expires_at
       ) VALUES (
         1, 1, 'Sentra Pro', 'pro', '44556677', 'tok-sync-001', 'active',
         214748364800, 3, 1, '2030-01-01T00:00:00Z'
       )`
    )
    .run();
  sqlite
    .prepare(
      `INSERT INTO donated_outbounds (
         id, tag, protocol, server_address, server_port, config_json,
         latency_ms, speed_mbps, speed_score, assigned_tier, health_score,
         status, fail_count, raw_link, fingerprint_sha256, is_official, label,
         country_code, country_name, allow_web, allow_download, allow_gaming, allow_static_ip,
         gemini_ok, trading_safe, allocation_mode
       ) VALUES (
         20, 'NL-SNAP-1', 'vless', '198.51.100.88', 443,
         '{"type":"vless","tag":"NL-SNAP-1","server":"198.51.100.88","server_port":443,"uuid":"22222222-2222-2222-2222-222222222222"}',
         42, 65.0, 92, 'web_browsing', 96,
         'active', 0, 'vless://22222222-2222-2222-2222-222222222222@198.51.100.88:443?security=tls#NL-SNAP-1',
         'fp-snap-20', 1, 'Netherlands Core', 'NL', 'Netherlands 🇳🇱', 1, 1, 1, 1, 1, 1, 'all'
       )`
    )
    .run();
}

test('NodesSnapshot cold-start D1 fallback -> KV/Edge/RAM hierarchy and rebuild invalidation', async () => {
  resetAllWorkerCachesForTests();
  resetEdgeOriginForTests();
  const d1 = new InstrumentedD1();
  const kv = new MockKv();
  const edge = new InMemoryEdgeCache();
  setEdgeCacheOverrideForTests(edge as unknown as Cache);
  seedFixture(d1.sqlite);

  const env: Env = {
    DB: d1 as unknown as D1Database,
    SENTRA_KV: kv as unknown as KVNamespace,
  };

  try {
    // 1. Cold start: builds from D1 once, writes KV (`SENTRA_NODES_SNAPSHOT`) + Edge + RAM
    const first = await getOrBuildNodesSnapshot(env, 'https://sentra-core.kziepr.workers.dev');
    assert.equal(first.source, 'd1-cold');
    assert.equal(first.snapshot.healthy_count, 1);
    assert.ok(first.snapshot.nodes_rev.length >= 6);
    assert.equal(first.snapshot.tiers.free.node_count, 1);
    assert.equal(first.snapshot.tiers.pro.node_count, 1);
    assert.equal(first.snapshot.tiers.special.node_count, 1);
    assert.equal(kv.store.has(KV_KEY_NODES_SNAPSHOT), true);

    // 2. Warm RAM hit: 0 D1 reads, 0 KV reads
    d1.resetCounters();
    kv.resetCounters();
    const fromRam = await getOrBuildNodesSnapshot(env, 'https://sentra-core.kziepr.workers.dev');
    assert.equal(fromRam.source, 'ram');
    assert.equal(fromRam.snapshot.nodes_rev, first.snapshot.nodes_rev);
    assert.equal(d1.readCount, 0);
    assert.equal(kv.getCount, 0);

    // 3. Clear RAM only -> Edge Cache HIT (0 D1 reads, 0 KV reads)
    clearSnapshotRamCacheForTests(env.DB);
    d1.resetCounters();
    kv.resetCounters();
    const fromEdge = await getOrBuildNodesSnapshot(env, 'https://sentra-core.kziepr.workers.dev');
    assert.equal(fromEdge.source, 'edge');
    assert.equal(fromEdge.snapshot.nodes_rev, first.snapshot.nodes_rev);
    assert.equal(d1.readCount, 0);
    assert.equal(kv.getCount, 0);

    // 4. Clear RAM + Edge -> KV HIT (0 D1 reads, 1 KV read)
    clearSnapshotRamCacheForTests(env.DB);
    edge.entries.clear();
    d1.resetCounters();
    kv.resetCounters();
    const fromKv = await getOrBuildNodesSnapshot(env, 'https://sentra-core.kziepr.workers.dev');
    assert.equal(fromKv.source, 'kv');
    assert.equal(fromKv.snapshot.nodes_rev, first.snapshot.nodes_rev);
    assert.equal(d1.readCount, 0);
    assert.equal(kv.getCount, 1);

    // 5. Explicit rebuild updates nodes_rev, writes KV, and invalidates Edge Cache
    const rebuilt = await rebuildNodesSnapshot(
      env,
      'https://sentra-core.kziepr.workers.dev',
      Date.now() + 5000
    );
    assert.notEqual(rebuilt.nodes_rev, first.snapshot.nodes_rev);
    assert.equal(kv.store.has(KV_KEY_NODES_SNAPSHOT), true);
  } finally {
    clearSnapshotRamCacheForTests(env.DB);
    setEdgeCacheOverrideForTests(undefined);
    d1.sqlite.close();
  }
});

test('GET /api/v1/bootstrap supports Telegram Mini App & Client auth with ETag/304 HIT-304, account_rev bump & health-report invalidation', async () => {
  resetAllWorkerCachesForTests();
  resetEdgeOriginForTests();
  const d1 = new InstrumentedD1();
  const kv = new MockKv();
  const edge = new InMemoryEdgeCache();
  setEdgeCacheOverrideForTests(edge as unknown as Cache);
  seedFixture(d1.sqlite);

  const botToken = '123456:TEST-BOT-TOKEN-FOR-SYNC';
  const env: Env = {
    DB: d1 as unknown as D1Database,
    SENTRA_KV: kv as unknown as KVNamespace,
    TELEGRAM_BOT_TOKEN: botToken,
    QUALITY_ENGINE_SECRET: 'qe-sync-secret',
    BOT_USERNAME: 'SentraVPNBot',
  };

  try {
    // A. Client Token Auth -> 200 OK with ETag & unified snapshot
    const c1 = await routeRequest(
      new Request('https://sentra-core.kziepr.workers.dev/api/v1/bootstrap', {
        method: 'GET',
        headers: { 'X-Subscription-Token': 'tok-sync-001' },
      }),
      env
    );
    assert.equal(c1.status, 200);
    const clientEtag = c1.headers.get('ETag');
    assert.ok(clientEtag && clientEtag.startsWith('W/"'));
    const c1Body = (await c1.json()) as any;
    assert.equal(c1Body.success, true);
    assert.equal(c1Body.auth_source, 'client_token');
    assert.equal(c1Body.subscription.plan_tier, 'pro');
    assert.equal(c1Body.sync.account_rev, 1);
    assert.equal(c1Body.nodes_snapshot.tier, 'pro');
    assert.equal(c1Body.nodes_snapshot.node_count, 1);

    // B. Repeat Client request with If-None-Match -> 304 Not Modified (HIT-304)
    const c2 = await routeRequest(
      new Request('https://sentra-core.kziepr.workers.dev/api/v1/bootstrap', {
        method: 'GET',
        headers: {
          'X-Subscription-Token': 'tok-sync-001',
          'If-None-Match': clientEtag!,
        },
      }),
      env
    );
    assert.equal(c2.status, 304);
    assert.equal(c2.headers.get('X-Sentra-Cache'), 'HIT-304');
    assert.equal(await c2.text(), '');

    // C. Connect Code Auth works identically
    const ccResp = await routeRequest(
      new Request('https://sentra-core.kziepr.workers.dev/api/v1/bootstrap', {
        method: 'GET',
        headers: { 'X-Connect-Code': '44556677' },
      }),
      env
    );
    assert.equal(ccResp.status, 200);
    const ccBody = (await ccResp.json()) as any;
    assert.equal(ccBody.auth_source, 'connect_code');
    assert.equal(ccBody.subscription.connect_code, '44556677');

    // D. Telegram Mini App initData Auth -> 200 OK -> 304 HIT-304
    const nowSec = Math.floor(Date.now() / 1000);
    const initData = await signTelegramInitDataForTests(
      {
        auth_date: String(nowSec),
        query_id: 'AAHdF6IQAAAAAN0XohDhrOrc',
        user: JSON.stringify({ id: 551100, first_name: 'Ali', username: 'ali_tg' }),
      },
      botToken
    );

    const m1 = await routeRequest(
      new Request('https://sentra-core.kziepr.workers.dev/api/v1/bootstrap', {
        method: 'GET',
        headers: { 'X-Telegram-Init-Data': initData },
      }),
      env
    );
    assert.equal(m1.status, 200);
    const miniEtag = m1.headers.get('ETag')!;
    assert.ok(miniEtag);
    const m1Body = (await m1.json()) as any;
    assert.equal(m1Body.auth_source, 'telegram_miniapp');
    assert.equal(m1Body.sync.account_rev, 1);

    const m2 = await routeRequest(
      new Request('https://sentra-core.kziepr.workers.dev/api/v1/bootstrap', {
        method: 'GET',
        headers: {
          'X-Telegram-Init-Data': initData,
          'If-None-Match': miniEtag,
        },
      }),
      env
    );
    assert.equal(m2.status, 304);
    assert.equal(m2.headers.get('X-Sentra-Cache'), 'HIT-304');

    // E. Updating credentials via Mini App bumps account_rev -> old ETag returns fresh 200 OK!
    const credResp = await routeRequest(
      new Request('https://sentra-core.kziepr.workers.dev/api/v1/miniapp/credentials', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Telegram-Init-Data': initData,
        },
        body: JSON.stringify({
          username: 'ali_synced_99',
          password: 'StrongPassword99!',
          confirm_password: 'StrongPassword99!',
        }),
      }),
      env
    );
    assert.equal(credResp.status, 200);
    const credBody = (await credResp.json()) as any;
    assert.equal(credBody.account_rev, 2);

    const m3 = await routeRequest(
      new Request('https://sentra-core.kziepr.workers.dev/api/v1/bootstrap', {
        method: 'GET',
        headers: {
          'X-Telegram-Init-Data': initData,
          'If-None-Match': miniEtag,
        },
      }),
      env
    );
    assert.equal(m3.status, 200);
    const miniEtag2 = m3.headers.get('ETag')!;
    assert.notEqual(miniEtag2, miniEtag);
    const m3Body = (await m3.json()) as any;
    assert.equal(m3Body.sync.account_rev, 2);
    assert.equal(m3Body.user.username, 'ali_synced_99');

    // F. QualityEngine health-report change rebuilds snapshot (new nodes_rev) -> old ETag returns fresh 200 OK!
    const hrResp = await routeRequest(
      new Request('https://sentra-core.kziepr.workers.dev/api/v1/nodes/health-report', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Quality-Secret': 'qe-sync-secret',
        },
        body: JSON.stringify({
          results: [
            {
              outbound_id: 20,
              latency_ms: 140,
              jitter_ms: 15,
              speed_mbps: 25,
              speed_score: 72,
              health_score: 74,
              gemini_ok: true,
              trading_safe: true,
              is_healthy: true,
              security_passed: true,
            },
          ],
        }),
      }),
      env
    );
    assert.equal(hrResp.status, 200);

    const m4 = await routeRequest(
      new Request('https://sentra-core.kziepr.workers.dev/api/v1/bootstrap', {
        method: 'GET',
        headers: {
          'X-Telegram-Init-Data': initData,
          'If-None-Match': miniEtag2,
        },
      }),
      env
    );
    assert.equal(m4.status, 200);
    const m4Body = (await m4.json()) as any;
    assert.notEqual(m4Body.sync.nodes_rev, m3Body.sync.nodes_rev);
  } finally {
    clearSnapshotRamCacheForTests(env.DB);
    setEdgeCacheOverrideForTests(undefined);
    d1.sqlite.close();
  }
});

test('Edge-cached GET /api/v1/client/locations & /api/v1/client/version return 304 HIT-304 on If-None-Match', async () => {
  resetAllWorkerCachesForTests();
  resetEdgeOriginForTests();
  const d1 = new InstrumentedD1();
  const kv = new MockKv();
  const edge = new InMemoryEdgeCache();
  setEdgeCacheOverrideForTests(edge as unknown as Cache);
  seedFixture(d1.sqlite);

  const env: Env = {
    DB: d1 as unknown as D1Database,
    SENTRA_KV: kv as unknown as KVNamespace,
  };

  try {
    const loc1 = await routeRequest(
      new Request('https://sentra-core.kziepr.workers.dev/api/v1/client/locations'),
      env
    );
    assert.equal(loc1.status, 200);
    assert.equal(loc1.headers.get('X-Sentra-Cache'), 'MISS');
    const locEtag = loc1.headers.get('ETag')!;
    assert.ok(locEtag);

    d1.resetCounters();
    const loc2 = await routeRequest(
      new Request('https://sentra-core.kziepr.workers.dev/api/v1/client/locations', {
        headers: { 'If-None-Match': locEtag },
      }),
      env
    );
    assert.equal(loc2.status, 304);
    assert.equal(loc2.headers.get('X-Sentra-Cache'), 'HIT-304');
    assert.equal(d1.readCount, 0);

    const ver1 = await routeRequest(
      new Request('https://sentra-core.kziepr.workers.dev/api/v1/client/version'),
      env
    );
    assert.equal(ver1.status, 200);
    const verEtag = ver1.headers.get('ETag')!;
    assert.ok(verEtag);

    d1.resetCounters();
    const ver2 = await routeRequest(
      new Request('https://sentra-core.kziepr.workers.dev/api/v1/client/version', {
        headers: { 'If-None-Match': verEtag },
      }),
      env
    );
    assert.equal(ver2.status, 304);
    assert.equal(ver2.headers.get('X-Sentra-Cache'), 'HIT-304');
    assert.equal(d1.readCount, 0);
  } finally {
    clearSnapshotRamCacheForTests(env.DB);
    setEdgeCacheOverrideForTests(undefined);
    d1.sqlite.close();
  }
});

test('Legacy subscriptions table without account_rev auto-heals via ensureSchemaColumns and bumpSubscriptionAccountRev', async () => {
  resetAllWorkerCachesForTests();
  const legacySql = SCHEMA_SQL.replace(/account_rev\s+INTEGER\s+NOT\s+NULL\s+DEFAULT\s+1,\s*/i, '');
  const d1 = new InstrumentedD1(legacySql);
  d1.sqlite
    .prepare(
      `INSERT INTO users (id, user_uuid, telegram_id, first_name, role, status)
       VALUES (1, 'u-legacy-1', 990011, 'Legacy', 'user', 'active')`
    )
    .run();
  d1.sqlite
    .prepare(
      `INSERT INTO subscriptions (id, user_id, tier, plan_tier, connect_code, token, status, traffic_limit_bytes, max_concurrent_devices, expires_at)
       VALUES (1, 1, 'Sentra Lite', 'free', '11223344', 'tok-legacy-1', 'active', 0, 2, '2030-01-01T00:00:00Z')`
    )
    .run();

  try {
    await ensureSchemaColumns(d1 as unknown as D1Database);
    const bumped = await bumpSubscriptionAccountRev(d1 as unknown as D1Database, 1);
    assert.equal(bumped, 2);

    const resp = await routeRequest(
      new Request('https://sentra-core.kziepr.workers.dev/api/v1/bootstrap', {
        headers: { 'X-Subscription-Token': 'tok-legacy-1' },
      }),
      { DB: d1 as unknown as D1Database }
    );
    assert.equal(resp.status, 200);
    const body = (await resp.json()) as any;
    assert.equal(body.sync.account_rev, 2);
  } finally {
    clearSnapshotRamCacheForTests(d1 as unknown as D1Database);
    d1.sqlite.close();
  }
});

test('GET /api/v1/bootstrap guest mode (no code/token) returns 200 with account: null, pub ETag, notice & 304 on If-None-Match', async () => {
  resetAllWorkerCachesForTests();
  resetEdgeOriginForTests();
  const d1 = new InstrumentedD1();
  const kv = new MockKv();
  const edge = new InMemoryEdgeCache();
  setEdgeCacheOverrideForTests(edge as unknown as Cache);
  seedFixture(d1.sqlite);

  d1.sqlite
    .prepare(
      `INSERT INTO app_release_files (platform, version, github_url)
       VALUES ('android', 'v2.9.0', 'https://github.com/illidan904/SentraVpn/releases/download/v2.9.0/SentraVPN-Android-Universal.apk')`
    )
    .run();
  await kv.put('SENTRA_SYSTEM_NOTICE', 'آپدیت جدید سرورها فعال شد');

  const env: Env = {
    DB: d1 as unknown as D1Database,
    SENTRA_KV: kv as unknown as KVNamespace,
  };

  try {
    // 1. Guest request with no code/token/initData returns 200 OK and account: null
    const guestResp1 = await routeRequest(
      new Request('https://sentra-core.kziepr.workers.dev/api/v1/bootstrap?platform=android', {
        method: 'GET',
      }),
      env
    );
    assert.equal(guestResp1.status, 200);
    const guestEtag = guestResp1.headers.get('ETag');
    assert.ok(guestEtag && guestEtag.startsWith('W/"pub-'), `Expected pub ETag, got ${guestEtag}`);

    const guestBody = (await guestResp1.json()) as any;
    assert.equal(guestBody.success, true);
    assert.equal(guestBody.auth_source, 'guest');
    assert.equal(guestBody.account, null);
    assert.equal(guestBody.healthy_count, 1);
    assert.ok(typeof guestBody.nodes_rev === 'string' && guestBody.nodes_rev.length >= 6);
    assert.equal(guestBody.notice, 'آپدیت جدید سرورها فعال شد');
    assert.equal(guestBody.latest_app.platform, 'android');
    assert.equal(guestBody.latest_app.version, 'v2.9.0');

    // 2. Re-sending with matching If-None-Match returns 304 Not Modified with 0 D1 reads
    d1.resetCounters();
    const guestResp2 = await routeRequest(
      new Request('https://sentra-core.kziepr.workers.dev/api/v1/bootstrap?platform=android', {
        method: 'GET',
        headers: { 'If-None-Match': guestEtag! },
      }),
      env
    );
    assert.equal(guestResp2.status, 304);
    assert.equal(guestResp2.headers.get('ETag'), guestEtag);
    assert.equal(guestResp2.headers.get('X-Sentra-Cache'), 'HIT-304');
    assert.equal(d1.readCount, 0, `Expected 0 D1 reads on guest 304, got ${d1.readCount}`);
    assert.equal(await guestResp2.text(), '');

    // 3. Query-param ?code= is rejected with 400; authenticated request with X-Connect-Code returns usr ETag
    const rejectedQueryCodeResp = await routeRequest(
      new Request('https://sentra-core.kziepr.workers.dev/api/v1/bootstrap?code=44556677&platform=android', {
        method: 'GET',
      }),
      env
    );
    assert.equal(rejectedQueryCodeResp.status, 400);

    const userResp = await routeRequest(
      new Request('https://sentra-core.kziepr.workers.dev/api/v1/bootstrap?platform=android', {
        method: 'GET',
        headers: { 'X-Connect-Code': '44556677' },
      }),
      env
    );
    assert.equal(userResp.status, 200);
    const userEtag = userResp.headers.get('ETag');
    assert.ok(userEtag && userEtag.startsWith('W/"usr-'), `Expected usr ETag, got ${userEtag}`);
    assert.notEqual(userEtag, guestEtag);
    const userBody = (await userResp.json()) as any;
    assert.equal(userBody.auth_source, 'connect_code');
    assert.ok(userBody.account);
    assert.equal(userBody.account.account_rev, 1);
    assert.equal(userBody.account.plan_tier, 'pro');
    assert.equal(userBody.account.is_active, true);
    assert.equal(userBody.notice, 'آپدیت جدید سرورها فعال شد');

    // 4. Repeat authenticated request with matching If-None-Match -> 304 Not Modified
    const userResp304 = await routeRequest(
      new Request('https://sentra-core.kziepr.workers.dev/api/v1/bootstrap?platform=android', {
        method: 'GET',
        headers: {
          'X-Connect-Code': '44556677',
          'If-None-Match': userEtag!,
        },
      }),
      env
    );
    assert.equal(userResp304.status, 304);
    assert.equal(userResp304.headers.get('X-Sentra-Cache'), 'HIT-304');
    assert.equal(await userResp304.text(), '');

    // 5. Upgrading the user's plan in D1 (as Telegram admin does) bumps account_rev,
    //    invalidates the previous ETag (no longer 304), and returns updated plan_tier
    d1.sqlite
      .prepare(
        `UPDATE subscriptions
         SET tier = 'Sentra Flow+', plan_tier = 'flow_plus',
             special_quota_bytes = 53687091200,
             account_rev = COALESCE(account_rev, 1) + 1,
             updated_at = CURRENT_TIMESTAMP
         WHERE id = 1`
      )
      .run();

    const upgradedResp = await routeRequest(
      new Request('https://sentra-core.kziepr.workers.dev/api/v1/bootstrap?platform=android', {
        method: 'GET',
        headers: {
          'X-Connect-Code': '44556677',
          'If-None-Match': userEtag!,
        },
      }),
      env
    );
    assert.equal(upgradedResp.status, 200);
    const upgradedEtag = upgradedResp.headers.get('ETag');
    assert.ok(upgradedEtag && upgradedEtag.startsWith('W/"usr-'));
    assert.notEqual(upgradedEtag, userEtag);
    const upgradedBody = (await upgradedResp.json()) as any;
    assert.equal(upgradedBody.account.account_rev, 2);
    assert.equal(upgradedBody.account.plan_tier, 'flow_plus');
    assert.equal(upgradedBody.subscription.plan_tier, 'flow_plus');
    assert.equal(upgradedBody.sync.account_rev, 2);
  } finally {
    clearSnapshotRamCacheForTests(env.DB);
    setEdgeCacheOverrideForTests(undefined);
    d1.sqlite.close();
  }
});

test('Snapshot and /api/v1/bootstrap standardize node names to {CountryName} #{rank} and hide raw donated remarks while preserving id and tag', async () => {
  resetAllWorkerCachesForTests();
  resetEdgeOriginForTests();
  const d1 = new InstrumentedD1();
  const kv = new MockKv();
  const edge = new InMemoryEdgeCache();
  setEdgeCacheOverrideForTests(edge as unknown as Cache);
  seedFixture(d1.sqlite);

  // Add two Germany donated nodes with spam/ad channel remarks
  d1.sqlite
    .prepare(
      `INSERT INTO donated_outbounds (
         id, tag, protocol, server_address, server_port, config_json,
         latency_ms, speed_mbps, speed_score, assigned_tier, health_score,
         status, fail_count, raw_link, fingerprint_sha256, is_official, label,
         country_code, country_name, allow_web, allow_download, allow_gaming, allow_static_ip,
         gemini_ok, trading_safe, allocation_mode
       ) VALUES
       (
         21, 'DE-RAW-LOW', 'vless', '198.51.100.89', 443,
         '{"type":"vless","tag":"DE-RAW-LOW","server":"198.51.100.89","server_port":443,"uuid":"33333333-3333-3333-3333-333333333333"}',
         65, 45.0, 80, 'web_browsing', 84,
         'active', 0, 'vless://33333333-3333-3333-3333-333333333333@198.51.100.89:443?security=tls#@AdChannel_DE_Low',
         'fp-snap-21', 0, '@AdChannel_DE_Low | t.me/spam', 'DE', 'Germany 🇩🇪', 1, 1, 0, 0, 1, 1, 'all'
       ),
       (
         22, 'DE-RAW-TOP', 'vless', '198.51.100.90', 443,
         '{"type":"vless","tag":"DE-RAW-TOP","server":"198.51.100.90","server_port":443,"uuid":"44444444-4444-4444-4444-444444444444"}',
         31, 80.0, 96, 'web_browsing', 98,
         'active', 0, 'vless://44444444-4444-4444-4444-444444444444@198.51.100.90:443?security=tls#@PromoVpn_Top',
         'fp-snap-22', 0, '🔥 @PromoVpn_Top Free', 'DE', 'Germany 🇩🇪', 1, 1, 0, 0, 1, 1, 'all'
       )`
    )
    .run();

  const env: Env = {
    DB: d1 as unknown as D1Database,
    SENTRA_KV: kv as unknown as KVNamespace,
  };

  try {
    const resp = await routeRequest(
      new Request('https://sentra-core.kziepr.workers.dev/api/v1/bootstrap', {
        method: 'GET',
        headers: { 'X-Subscription-Token': 'tok-sync-001' },
      }),
      env
    );
    assert.equal(resp.status, 200);
    const body = (await resp.json()) as any;
    const nodes: Array<{ id: string; tag: string; name: string }> = body.nodes_snapshot.nodes;

    const byId = new Map(nodes.map((n) => [n.id, n]));
    assert.equal(byId.get('donated_22')?.name, 'Germany #1');
    assert.equal(byId.get('donated_22')?.tag, 'DE-RAW-TOP');
    assert.equal(byId.get('donated_21')?.name, 'Germany #2');
    assert.equal(byId.get('donated_21')?.tag, 'DE-RAW-LOW');
    assert.equal(byId.get('donated_20')?.name, 'Netherlands #1');
    assert.equal(byId.get('donated_20')?.tag, 'NL-SNAP-1');

    // Ensure no raw ad/channel remark appears in any node name
    for (const n of nodes) {
      assert.ok(!n.name.includes('@'), `Raw channel handle leaked in node name: ${n.name}`);
      assert.ok(!n.name.includes('Netherlands Core'), `Raw donated label leaked: ${n.name}`);
    }
  } finally {
    clearSnapshotRamCacheForTests(env.DB);
    setEdgeCacheOverrideForTests(undefined);
    d1.sqlite.close();
  }
});



