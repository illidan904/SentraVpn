import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { DatabaseSync, type SQLInputValue } from 'node:sqlite';

import { routeRequest } from '../routes.ts';
import {
  resetEdgeOriginForTests,
  setEdgeCacheOverrideForTests,
} from '../edgeCache.ts';
import { resetAllWorkerCachesForTests } from '../workerCache.ts';
import type { Env } from '../types.ts';

function toSqlParams(values: unknown[]): SQLInputValue[] {
  return values.map((v) =>
    v === undefined ? null : (v as SQLInputValue)
  );
}

function createCountingSqliteD1(sqlite: DatabaseSync): {
  db: D1Database;
  getReadCount: () => number;
  resetReadCount: () => void;
} {
  let readCount = 0;

  const makeStmt = (sql: string, bound: unknown[] = []) => {
    const stmtObj = {
      bind(...values: unknown[]) {
        return makeStmt(sql, values);
      },
      async first<T = Record<string, unknown>>(colName?: string): Promise<T | null> {
        readCount += 1;
        const row = sqlite.prepare(sql).get(...toSqlParams(bound)) as Record<string, unknown> | undefined;
        if (!row) return null;
        if (colName) return (row[colName] as T) ?? null;
        return row as T;
      },
      async all<T = Record<string, unknown>>(): Promise<D1Result<T>> {
        readCount += 1;
        const results = sqlite.prepare(sql).all(...toSqlParams(bound)) as T[];
        return {
          results,
          success: true,
          meta: {
            duration: 1,
            size_after: 0,
            rows_read: results.length,
            rows_written: 0,
            last_row_id: 0,
            changed_db: false,
            changes: 0,
          },
        };
      },
      async run(): Promise<D1Result> {
        const info = sqlite.prepare(sql).run(...toSqlParams(bound));
        const changes = Number(info.changes || 0);
        return {
          results: [],
          success: true,
          meta: {
            duration: 1,
            size_after: 0,
            rows_read: 0,
            rows_written: changes,
            last_row_id: Number(info.lastInsertRowid || 0),
            changed_db: changes > 0,
            changes,
          },
        };
      },
      async raw<T = unknown[]>(): Promise<T[]> {
        readCount += 1;
        const rows = sqlite.prepare(sql).all(...toSqlParams(bound)) as Record<string, unknown>[];
        return rows.map((r) => Object.values(r)) as T[];
      },
      _sql: sql,
      _bound: bound,
    };
    return stmtObj;
  };

  const db = {
    prepare(sql: string) {
      return makeStmt(sql);
    },
    async batch(statements: Array<{ _sql: string; _bound: unknown[] }>) {
      const results: D1Result[] = [];
      for (const s of statements) {
        const trimmed = s._sql.trim().toUpperCase();
        if (trimmed.startsWith('SELECT') || trimmed.startsWith('PRAGMA')) {
          readCount += 1;
          const rows = sqlite.prepare(s._sql).all(...toSqlParams(s._bound));
          results.push({
            results: rows,
            success: true,
            meta: {
              duration: 1,
              size_after: 0,
              rows_read: rows.length,
              rows_written: 0,
              last_row_id: 0,
              changed_db: false,
              changes: 0,
            },
          });
        } else {
          const info = sqlite.prepare(s._sql).run(...toSqlParams(s._bound));
          const changes = Number(info.changes || 0);
          results.push({
            results: [],
            success: true,
            meta: {
              duration: 1,
              size_after: 0,
              rows_read: 0,
              rows_written: changes,
              last_row_id: Number(info.lastInsertRowid || 0),
              changed_db: changes > 0,
              changes,
            },
          });
        }
      }
      return results;
    },
    async exec(sql: string) {
      sqlite.exec(sql);
      return { count: 1, duration: 1 };
    },
    async dump() {
      return new ArrayBuffer(0);
    },
  } as unknown as D1Database;

  return {
    db,
    getReadCount: () => readCount,
    resetReadCount: () => {
      readCount = 0;
    },
  };
}

function createInMemoryEdgeCache(): {
  cache: Cache;
  store: Map<string, { status: number; headers: Array<[string, string]>; body: ArrayBuffer }>;
  deleteLog: string[];
} {
  const store = new Map<
    string,
    { status: number; headers: Array<[string, string]>; body: ArrayBuffer }
  >();
  const deleteLog: string[] = [];

  const keyOf = (req: RequestInfo | URL): string =>
    typeof req === 'string' ? req : req instanceof URL ? req.toString() : req.url;

  const cache = {
    async match(req: RequestInfo | URL): Promise<Response | undefined> {
      const entry = store.get(keyOf(req));
      if (!entry) return undefined;
      return new Response(entry.body.slice(0), {
        status: entry.status,
        headers: new Headers(entry.headers),
      });
    },
    async put(req: RequestInfo | URL, res: Response): Promise<void> {
      const body = await res.clone().arrayBuffer();
      const headers: Array<[string, string]> = [];
      res.headers.forEach((v, k) => headers.push([k, v]));
      store.set(keyOf(req), { status: res.status, headers, body });
    },
    async delete(req: RequestInfo | URL): Promise<boolean> {
      const k = keyOf(req);
      deleteLog.push(k);
      return store.delete(k);
    },
  } as unknown as Cache;

  return { cache, store, deleteLog };
}

function setupTestDb(): DatabaseSync {
  const sqlite = new DatabaseSync(':memory:');
  const schemaSql = fs.readFileSync(new URL('../../schema.sql', import.meta.url), 'utf-8');
  sqlite.exec(schemaSql);
  return sqlite;
}

test('Cloudflare Edge Cache serves /api/v1/nodes/active, /client/locations, /client/version, and /client/rule-sets with zero D1 reads on HIT and purges cleanly on mutation', async () => {
  const sqlite = setupTestDb();
  const { db, getReadCount, resetReadCount } = createCountingSqliteD1(sqlite);
  const { cache, deleteLog } = createInMemoryEdgeCache();

  setEdgeCacheOverrideForTests(cache);
  resetEdgeOriginForTests();
  resetAllWorkerCachesForTests();

  const env: Env = {
    DB: db,
    JWT_SECRET: 'edge-jwt-secret',
    QUALITY_ENGINE_SECRET: 'edge-qe-secret',
    TELEGRAM_BOT_TOKEN: '123:edge-token',
    ADMIN_TELEGRAM_ID: '999001',
  };

  try {
    // Seed 1 active node
    sqlite
      .prepare(
        `INSERT INTO donated_outbounds
           (tag, protocol, server_address, server_port, config_json, country_code, country_name, status, latency_ms, health_score, is_official, allow_web, allow_download, fingerprint_sha256)
         VALUES
           ('DE-Edge-1', 'vless', '1.2.3.4', 443, '{"type":"vless","tag":"DE-Edge-1","server":"1.2.3.4","server_port":443}', 'DE', 'آلمان 🇩🇪', 'active', 65, 95, 1, 1, 1, 'fp-edge-1')`
      )
      .run();

    // 1. Unauthenticated /api/v1/nodes/active MUST return 401 and never touch cache
    const unauthNodes = await routeRequest(
      new Request('https://sentra-core.kziepr.workers.dev/api/v1/nodes/active'),
      env
    );
    assert.equal(unauthNodes.status, 401);

    // 2. First authorized GET /api/v1/nodes/active -> MISS + Cache-Control: public, max-age=180
    resetReadCount();
    const nodesMiss = await routeRequest(
      new Request('https://sentra-core.kziepr.workers.dev/api/v1/nodes/active', {
        headers: { 'X-Quality-Secret': 'edge-qe-secret' },
      }),
      env
    );
    assert.equal(nodesMiss.status, 200);
    assert.equal(nodesMiss.headers.get('X-Sentra-Cache'), 'MISS');
    assert.equal(nodesMiss.headers.get('Cache-Control'), 'public, max-age=180');
    assert.ok(getReadCount() > 0);
    const nodesBody1 = (await nodesMiss.json()) as { count: number };
    assert.equal(nodesBody1.count, 1);

    // 3. Second authorized GET /api/v1/nodes/active -> HIT + ZERO D1 reads
    resetReadCount();
    const nodesHit = await routeRequest(
      new Request('https://sentra-core.kziepr.workers.dev/api/v1/nodes/active', {
        headers: { 'X-Quality-Secret': 'edge-qe-secret' },
      }),
      env
    );
    assert.equal(nodesHit.status, 200);
    assert.equal(nodesHit.headers.get('X-Sentra-Cache'), 'HIT');
    assert.equal(getReadCount(), 0, 'Edge Cache HIT must consume 0 D1 reads');

    // 4. GET /api/v1/client/locations -> MISS then HIT with 0 D1 reads & 180s TTL
    resetReadCount();
    const locMiss = await routeRequest(
      new Request('https://sentra-core.kziepr.workers.dev/api/v1/client/locations'),
      env
    );
    assert.equal(locMiss.status, 200);
    assert.equal(locMiss.headers.get('X-Sentra-Cache'), 'MISS');
    assert.equal(locMiss.headers.get('Cache-Control'), 'public, max-age=180');

    resetReadCount();
    const locHit = await routeRequest(
      new Request('https://sentra-core.kziepr.workers.dev/api/v1/client/locations'),
      env
    );
    assert.equal(locHit.status, 200);
    assert.equal(locHit.headers.get('X-Sentra-Cache'), 'HIT');
    assert.equal(getReadCount(), 0);

    // 5. POST /api/v1/nodes/health-report updates latency/status -> purges Edge Cache for nodes & locations
    const hrResp = await routeRequest(
      new Request('https://sentra-core.kziepr.workers.dev/api/v1/nodes/health-report', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Quality-Secret': 'edge-qe-secret',
        },
        body: JSON.stringify({
          results: [
            {
              outbound_id: 1,
              is_healthy: true,
              latency_ms: 42,
              health_score: 99,
            },
          ],
        }),
      }),
      env
    );
    assert.equal(hrResp.status, 200);
    assert.ok(
      deleteLog.some((u) => u.includes('/__edge_cache/v1/nodes/active')),
      'health-report must purge /api/v1/nodes/active edge cache'
    );
    assert.ok(
      deleteLog.some((u) => u.includes('/__edge_cache/v1/client/locations')),
      'health-report must purge /api/v1/client/locations edge cache'
    );

    const nodesAfterPurge = await routeRequest(
      new Request('https://sentra-core.kziepr.workers.dev/api/v1/nodes/active', {
        headers: { 'X-Quality-Secret': 'edge-qe-secret' },
      }),
      env
    );
    const afterPurgeBody = (await nodesAfterPurge.json()) as { count: number };
    assert.equal(
      nodesAfterPurge.headers.get('X-Sentra-Cache'),
      afterPurgeBody.count === 0 ? 'BYPASS-EMPTY' : 'MISS'
    );

    // 6. GET /api/v1/client/version -> MISS (600s), HIT (0 reads), then purged by POST /api/v1/releases/sync
    const verMiss = await routeRequest(
      new Request('https://sentra-core.kziepr.workers.dev/api/v1/client/version'),
      env
    );
    assert.equal(verMiss.status, 200);
    assert.equal(verMiss.headers.get('X-Sentra-Cache'), 'MISS');
    assert.equal(verMiss.headers.get('Cache-Control'), 'public, max-age=600');

    resetReadCount();
    const verHit = await routeRequest(
      new Request('https://sentra-core.kziepr.workers.dev/api/v1/client/version'),
      env
    );
    assert.equal(verHit.headers.get('X-Sentra-Cache'), 'HIT');
    assert.equal(getReadCount(), 0);

    const syncRes = await routeRequest(
      new Request('https://sentra-core.kziepr.workers.dev/api/v1/releases/sync', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Quality-Secret': 'edge-qe-secret',
        },
        body: JSON.stringify({
          platform: 'android',
          version: 'v3.1.0',
          github_url: 'https://github.com/illidan904/SentraVpn/releases/download/v3.1.0/SentraVPN-Android-Universal.apk',
          telegram_file_id: 'BQAC_EDGE_V310',
        }),
      }),
      env
    );
    assert.equal(syncRes.status, 200);

    const verFresh = await routeRequest(
      new Request('https://sentra-core.kziepr.workers.dev/api/v1/client/version'),
      env
    );
    assert.equal(verFresh.headers.get('X-Sentra-Cache'), 'MISS');
    const verBody = (await verFresh.json()) as {
      latest_version: string;
      releases: { android: { version: string; telegram_cached: boolean } };
    };
    assert.equal(verBody.latest_version, 'v3.1.0');
    assert.equal(verBody.releases.android.telegram_cached, true);

    // 7. GET /api/v1/client/rule-sets & /api/v1/client/rule-sets/iran-direct -> MISS then HIT (600s)
    const rsMiss = await routeRequest(
      new Request('https://sentra-core.kziepr.workers.dev/api/v1/client/rule-sets/iran-direct'),
      env
    );
    assert.equal(rsMiss.status, 200);
    assert.equal(rsMiss.headers.get('X-Sentra-Cache'), 'MISS');
    assert.equal(rsMiss.headers.get('Cache-Control'), 'public, max-age=600');
    const rsBody = (await rsMiss.json()) as { version: number; rules: unknown[] };
    assert.equal(rsBody.version, 3);
    assert.ok(Array.isArray(rsBody.rules) && rsBody.rules.length > 0);

    const rsHit = await routeRequest(
      new Request('https://sentra-core.kziepr.workers.dev/api/v1/client/rule-sets/iran-direct'),
      env
    );
    assert.equal(rsHit.headers.get('X-Sentra-Cache'), 'HIT');
  } finally {
    setEdgeCacheOverrideForTests(undefined);
    resetEdgeOriginForTests();
    sqlite.close();
  }
});

test('Telegram auto-captures APK/EXE/ZIP file_id from admin private chat, management group, and RELEASES_CHANNEL_ID channel_post, and delivers instantly to users (even if app_release_files table was initially absent)', async () => {
  const sqlite = setupTestDb();
  // Drop app_release_files to verify ensureSchemaColumns auto-creates it safely on production DBs!
  sqlite.exec('DROP TABLE IF EXISTS app_release_files;');

  const { db } = createCountingSqliteD1(sqlite);
  const { cache, deleteLog } = createInMemoryEdgeCache();
  setEdgeCacheOverrideForTests(cache);
  resetEdgeOriginForTests();
  resetAllWorkerCachesForTests();

  // Configure management group for group-upload test
  sqlite
    .prepare(
      `INSERT INTO system_settings (key, value) VALUES ('log_group_id', '-100777888'), ('topic_logs_id', '42')
       ON CONFLICT(key) DO UPDATE SET value = excluded.value`
    )
    .run();

  const env: Env = {
    DB: db,
    JWT_SECRET: 'tg-rel-jwt',
    QUALITY_ENGINE_SECRET: 'tg-rel-qe',
    TELEGRAM_BOT_TOKEN: '123:tg-rel-token',
    ADMIN_TELEGRAM_ID: '900001',
    RELEASES_CHANNEL_ID: '-100555444',
  };

  const sentCalls: Array<{ method: string; body: Record<string, unknown> }> = [];
  const originalFetch = globalThis.fetch;
  globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const urlStr = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
    if (urlStr.startsWith('https://api.telegram.org/')) {
      const method = urlStr.split('/').pop() || '';
      const body = init?.body ? (JSON.parse(String(init.body)) as Record<string, unknown>) : {};
      sentCalls.push({ method, body });
      return new Response(JSON.stringify({ ok: true, result: { message_id: sentCalls.length } }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    }
    return originalFetch(input, init);
  }) as typeof fetch;

  const postWebhook = async (update: Record<string, unknown>) => {
    sentCalls.length = 0;
    const res = await routeRequest(
      new Request('https://sentra-core.kziepr.workers.dev/api/v1/telegram/webhook', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(update),
      }),
      env
    );
    assert.equal(res.status, 200);
    return [...sentCalls];
  };

  const adminUser = { id: 900001, first_name: 'Admin' };
  const normalUser = { id: 900002, first_name: 'Sara' };

  try {
    // 1. Before any file_id is cached -> tapping user_dl_android returns GitHub Releases fallback (illidan904/SentraVpn) without sendDocument
    const fallbackCalls = await postWebhook({
      update_id: 1,
      callback_query: {
        id: 'cb_fb_1',
        from: normalUser,
        message: { message_id: 10, chat: { id: 900002, type: 'private' } },
        data: 'user_dl_android',
      },
    });
    assert.equal(
      fallbackCalls.some((c) => c.method === 'sendDocument'),
      false,
      'Must NOT call sendDocument when no telegram_file_id is cached'
    );
    const fbMsg = fallbackCalls.find((c) => c.method === 'sendMessage');
    assert.ok(fbMsg);
    assert.ok(
      JSON.stringify(fbMsg.body.reply_markup).includes(
        'https://github.com/illidan904/SentraVpn/releases/latest/download/SentraVPN-Android-Universal.apk'
      )
    );

    // 2. Admin forwards an APK directly in private chat (no menu state required!) -> auto-cached & confirmed
    const privApkCalls = await postWebhook({
      update_id: 2,
      message: {
        message_id: 20,
        chat: { id: 900001, type: 'private' },
        from: adminUser,
        caption: 'انتشار نسخه v2.4.0',
        document: {
          file_id: 'BQAC_PRIV_APK_240',
          file_unique_id: 'AQAD_240',
          file_name: 'SentraVPN-Android-Universal.apk',
        },
      },
    });
    const privReply = privApkCalls.find((c) => c.method === 'sendMessage');
    assert.ok(privReply && String(privReply.body.text || '').includes('✅ <b>فایل نسخه جدید در سرور تلگرام کش شد</b>'));
    assert.ok(deleteLog.some((u) => u.includes('/__edge_cache/v1/client/version')));

    const savedAndr = sqlite
      .prepare("SELECT version, telegram_file_id FROM app_release_files WHERE platform = 'android'")
      .get() as { version: string; telegram_file_id: string };
    assert.equal(savedAndr.version, 'v2.4.0');
    assert.equal(savedAndr.telegram_file_id, 'BQAC_PRIV_APK_240');

    // 3. User clicks Android download -> INSTANT sendDocument with telegram_file_id FIRST!
    const fastAndrCalls = await postWebhook({
      update_id: 3,
      callback_query: {
        id: 'cb_fast_andr',
        from: normalUser,
        message: { message_id: 11, chat: { id: 900002, type: 'private' } },
        data: 'user_dl_android',
      },
    });
    const docIdx = fastAndrCalls.findIndex((c) => c.method === 'sendDocument');
    assert.ok(docIdx >= 0, 'Must immediately call sendDocument with cached telegram_file_id');
    assert.equal(fastAndrCalls[docIdx].body.document, 'BQAC_PRIV_APK_240');
    assert.ok(String(fastAndrCalls[docIdx].body.caption || '').includes('v2.4.0'));
    assert.ok(String(fastAndrCalls[docIdx].body.caption || '').includes('راهنمای نصب'));

    // 4. Admin uploads Windows EXE in the management group logs topic -> auto-cached & confirmed in topic
    const grpExeCalls = await postWebhook({
      update_id: 4,
      message: {
        message_id: 30,
        message_thread_id: 42,
        chat: { id: -100777888, type: 'supergroup' },
        from: adminUser,
        document: {
          file_id: 'BQAC_GRP_WIN_241',
          file_unique_id: 'AQAD_WIN_241',
          file_name: 'SentraVPN-Windows-Setup-x64-v2.4.1.exe',
        },
      },
    });
    const grpReply = grpExeCalls.find((c) => c.method === 'sendMessage');
    assert.ok(grpReply && String(grpReply.body.text || '').includes('فایل نسخه جدید در سرور تلگرام کش شد'));
    assert.equal(grpReply.body.message_thread_id, 42);

    const savedWin1 = sqlite
      .prepare("SELECT version, telegram_file_id FROM app_release_files WHERE platform = 'windows'")
      .get() as { version: string; telegram_file_id: string };
    assert.equal(savedWin1.version, 'v2.4.1');
    assert.equal(savedWin1.telegram_file_id, 'BQAC_GRP_WIN_241');

    // 5. Channel post in RELEASES_CHANNEL_ID updates Windows file_id silently (no reply posted in channel)
    const chanCalls = await postWebhook({
      update_id: 5,
      channel_post: {
        message_id: 99,
        chat: { id: -100555444, type: 'channel' },
        caption: 'SentraVPN Windows Portable v2.5.0',
        document: {
          file_id: 'BQAC_CHAN_WIN_250',
          file_unique_id: 'AQAD_WIN_250',
          file_name: 'SentraVPN-Windows-Portable-x64.zip',
        },
      },
    });
    assert.equal(chanCalls.length, 0, 'Channel post auto-capture must not spam replies in the channel');
    const savedWin2 = sqlite
      .prepare("SELECT version, telegram_file_id FROM app_release_files WHERE platform = 'windows'")
      .get() as { version: string; telegram_file_id: string };
    assert.equal(savedWin2.version, 'v2.5.0');
    assert.equal(savedWin2.telegram_file_id, 'BQAC_CHAN_WIN_250');
  } finally {
    globalThis.fetch = originalFetch;
    setEdgeCacheOverrideForTests(undefined);
    resetEdgeOriginForTests();
    sqlite.close();
  }
});

test('GET /nodes & /api/v1/nodes/snapshot hit Cloudflare Edge Cache with 0 D1 reads, SWR 60/300, deterministic ETag/304, and 50-node diversity cap', async () => {
  const sqlite = setupTestDb();
  const { db, getReadCount, resetReadCount } = createCountingSqliteD1(sqlite);
  const { cache } = createInMemoryEdgeCache();

  setEdgeCacheOverrideForTests(cache);
  resetEdgeOriginForTests();
  resetAllWorkerCachesForTests();

  const env: Env = {
    DB: db,
    JWT_SECRET: 'pub-nodes-jwt-secret',
  };

  try {
    // Seed 72 active donated nodes across 4 countries and multiple protocols
    const countries = [
      { code: 'DE', name: 'آلمان 🇩🇪' },
      { code: 'NL', name: 'هلند 🇳🇱' },
      { code: 'FI', name: 'فنلاند 🇫🇮' },
      { code: 'US', name: 'آمریکا 🇺🇸' },
    ];
    const protocols = ['vless', 'trojan', 'shadowsocks', 'hysteria2', 'tuic'];
    const insertStmt = sqlite.prepare(
      `INSERT INTO donated_outbounds
         (tag, protocol, server_address, server_port, config_json, country_code, country_name, status, latency_ms, health_score, is_official, allow_web, allow_download, fingerprint_sha256)
       VALUES
         (?, ?, ?, ?, ?, ?, ?, 'active', ?, 95, 0, 1, 1, ?)`
    );

    for (let i = 0; i < 72; i += 1) {
      const country = countries[i % countries.length];
      const proto = protocols[i % protocols.length];
      const tag = `${country.code}-${proto}-${i + 1}`;
      const server = `198.51.100.${(i % 200) + 10}`;
      const baseCfg: Record<string, unknown> = {
        type: proto,
        tag,
        server,
        server_port: 443,
      };
      if (proto === 'vless') {
        baseCfg.uuid = `11111111-2222-3333-4444-${String(i).padStart(12, '0')}`;
      } else if (proto === 'shadowsocks') {
        baseCfg.method = 'aes-256-gcm';
        baseCfg.password = `ss-pass-${i}`;
      } else if (proto === 'tuic') {
        baseCfg.uuid = `11111111-2222-3333-4444-${String(i).padStart(12, '0')}`;
        baseCfg.password = `tuic-pass-${i}`;
      } else {
        baseCfg.password = `pw-${i}`;
      }
      const cfg = JSON.stringify(baseCfg);
      insertStmt.run(
        tag,
        proto,
        server,
        443,
        cfg,
        country.code,
        country.name,
        40 + i,
        `fp-pub-${i + 1}`
      );
    }

    // 1. First GET /nodes -> Edge Cache MISS, returns capped <= 50 diverse healthy nodes + SWR headers + ETag
    resetReadCount();
    const missRes = await routeRequest(
      new Request('https://sentra-core.kziepr.workers.dev/nodes'),
      env
    );
    assert.equal(missRes.status, 200);
    assert.equal(missRes.headers.get('X-Sentra-Cache'), 'MISS');
    assert.equal(
      missRes.headers.get('Cache-Control'),
      'public, max-age=60, stale-while-revalidate=300'
    );
    const etag1 = missRes.headers.get('ETag') || '';
    assert.ok(etag1.startsWith('"sn-'), `Expected deterministic fnv1a ETag, got ${etag1}`);
    assert.ok(getReadCount() > 0);

    const body1 = (await missRes.json()) as {
      success: boolean;
      count: number;
      max_cap: number;
      nodes: Array<{ country_code: string; protocol: string }>;
    };
    assert.equal(body1.success, true);
    assert.equal(body1.max_cap, 50);
    assert.equal(body1.count, 50);
    assert.equal(body1.nodes.length, 50);
    const distinctCountries = new Set(body1.nodes.map((n) => n.country_code));
    assert.equal(distinctCountries.size, 4, 'Diversity selector must represent all 4 countries');

    // 2. Second GET /nodes -> Edge Cache HIT with 0 D1 reads and identical ETag
    resetReadCount();
    const hitRes = await routeRequest(
      new Request('https://sentra-core.kziepr.workers.dev/nodes'),
      env
    );
    assert.equal(hitRes.status, 200);
    assert.equal(hitRes.headers.get('X-Sentra-Cache'), 'HIT');
    assert.equal(hitRes.headers.get('ETag'), etag1);
    assert.equal(getReadCount(), 0, 'GET /nodes Edge Cache HIT must perform ZERO D1 reads');

    // 3. Conditional GET /nodes with matching If-None-Match -> 304 Not Modified with 0 D1 reads
    resetReadCount();
    const notModRes = await routeRequest(
      new Request('https://sentra-core.kziepr.workers.dev/nodes', {
        headers: { 'If-None-Match': etag1 },
      }),
      env
    );
    assert.equal(notModRes.status, 304);
    assert.equal(notModRes.headers.get('X-Sentra-Cache'), 'HIT-304');
    assert.equal(getReadCount(), 0);

    // 4. Restricted client (`X-Supported-Protocols: vless,trojan`) filters out hy2/tuic/ss cleanly
    const filteredRes = await routeRequest(
      new Request('https://sentra-core.kziepr.workers.dev/api/v1/nodes/snapshot', {
        headers: {
          'X-Client-Version': '1.0.27',
          'X-Supported-Protocols': 'vless,trojan',
        },
      }),
      env
    );
    assert.equal(filteredRes.status, 200);
    const filteredBody = (await filteredRes.json()) as {
      nodes: Array<{ protocol: string }>;
    };
    assert.ok(filteredBody.nodes.length > 0);
    assert.ok(
      filteredBody.nodes.every((n) => n.protocol === 'vless' || n.protocol === 'trojan'),
      'Restricted client must only receive compatible protocols'
    );

    // 5. Legacy pre-1.0 client (`X-Client-Version: 0.9.5` with no X-Supported-Protocols) omits hy2/tuic
    const legacyRes = await routeRequest(
      new Request('https://sentra-core.kziepr.workers.dev/nodes', {
        headers: { 'X-Client-Version': '0.9.5' },
      }),
      env
    );
    assert.equal(legacyRes.status, 200);
    const legacyBody = (await legacyRes.json()) as {
      nodes: Array<{ protocol: string }>;
    };
    assert.ok(legacyBody.nodes.length > 0);
    assert.ok(
      legacyBody.nodes.every((n) => n.protocol !== 'hysteria2' && n.protocol !== 'tuic'),
      'Legacy 0.x clients without capability header must not receive hy2/tuic nodes'
    );
  } finally {
    setEdgeCacheOverrideForTests(undefined);
    resetEdgeOriginForTests();
    resetAllWorkerCachesForTests();
    sqlite.close();
  }
});

test('syncHarvestedNodesToTurso batches multi-row upserts in a single write transaction and hard-prunes 48h stale nodes', async () => {
  const {
    syncHarvestedNodesToTurso,
    setTursoClientFactoryForTests,
    resetTursoClientForTests,
  } = await import('../turso.ts');

  const executedSql: string[] = [];
  let writeBatchCalls = 0;
  let lastWriteBatchStmtCount = 0;
  const staleIso = new Date(Date.now() - 60 * 60 * 60 * 1000).toISOString();

  setTursoClientFactoryForTests(() => ({
    async execute(stmt) {
      const sql = typeof stmt === 'string' ? stmt : stmt.sql;
      executedSql.push(sql);
      if (sql.includes('FROM harvested_nodes')) {
        return {
          rows: [
            {
              id: 99,
              fingerprint_sha256: 'stale-fp-99',
              protocol: 'vless',
              server_address: '198.51.100.99',
              server_port: 443,
              status: 'inactive',
              consecutive_passes: 0,
              consecutive_failures: 10,
              last_verified_at: staleIso,
              last_checked_at: staleIso,
              updated_at: staleIso,
            },
          ] as unknown as Array<Record<string, unknown>>,
          rowsAffected: 0,
        };
      }
      return { rows: [], rowsAffected: 0 };
    },
    async batch(stmts) {
      const sqls = stmts.map((s) => (typeof s === 'string' ? s : s.sql));
      executedSql.push(...sqls);
      const isSchemaInit = sqls.some((sql) => sql.includes('CREATE TABLE'));
      if (!isSchemaInit) {
        writeBatchCalls += 1;
        lastWriteBatchStmtCount = stmts.length;
      }
      return [];
    },
  }) as unknown as ReturnType<NonNullable<Parameters<typeof setTursoClientFactoryForTests>[0]>>);

  try {
    const nowIso = new Date().toISOString();
    const nodes = Array.from({ length: 25 }, (_, i) => ({
      fingerprint_sha256: `fp-batch-${i}`,
      tag: `NL-${i}`,
      label: `NL-${i}`,
      display_name: `NL-${i}`,
      protocol: 'vless',
      server_address: `203.0.113.${i + 1}`,
      server_port: 443,
      config_json: '{}',
      compiled_outbound_json: '{}',
      raw_link: `vless://11111111-1111-1111-1111-111111111111@203.0.113.${i + 1}:443`,
      country_code: 'NL',
      country_name: 'هلند 🇳🇱',
      latency_ms: 80 + i,
      avg_latency_ms: 80 + i,
      jitter_ms: 5,
      speed_mbps: 10,
      speed_score: 90,
      quality_score: 90,
      health_score: 90,
      verified_at: nowIso,
    }));

    const summary = await syncHarvestedNodesToTurso(
      {
        TURSO_DATABASE_URL: 'libsql://sentra-test.turso.io',
        TURSO_AUTH_TOKEN: 'test-token',
      },
      nodes,
      {
        runner: 'test-runner',
        checkedAtIso: nowIso,
        nowMs: Date.now(),
        inputCount: 25,
        rejectedCount: 0,
      }
    );

    assert.equal(summary.ok, true);
    if (summary.ok) {
      assert.equal(summary.inserted, 25);
      assert.equal(summary.deletedStale, 1);
    }
    assert.equal(writeBatchCalls, 1, 'All chunked upserts + 48h delete + history must run in 1 write batch');
    assert.ok(lastWriteBatchStmtCount >= 4, 'Expected 2 chunked upsert statements + delete + run history');
    assert.ok(
      executedSql.some((s) => s.includes('DELETE FROM harvested_nodes')),
      'Expected hard 48h stale deletion SQL statement'
    );
  } finally {
    setTursoClientFactoryForTests(null);
    resetTursoClientForTests();
  }
});

