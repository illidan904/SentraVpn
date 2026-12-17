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
import { routeRequest } from '../routes.ts';
import {
  clearSnapshotRamCacheForTests,
  KV_KEY_NODES_SNAPSHOT,
  type NodesSnapshot,
} from '../snapshot.ts';
import { tgApi } from '../telegramWebhook.ts';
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

  constructor() {
    this.sqlite = new DatabaseSync(':memory:');
    this.sqlite.exec(SCHEMA_SQL);
  }

  resetCounters() {
    this.readCount = 0;
    this.writeCount = 0;
  }

  private record(sql: string) {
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

  async get(key: string, type?: string): Promise<unknown> {
    const raw = this.store.get(key);
    if (raw === undefined) return null;
    if (type === 'json') return JSON.parse(raw);
    return raw;
  }

  async put(key: string, value: string): Promise<void> {
    this.store.set(key, value);
  }

  async delete(key: string): Promise<void> {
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

function createTrackingCtx(): {
  ctx: ExecutionContext;
  flush: () => Promise<void>;
} {
  const pending: Promise<unknown>[] = [];
  const ctx = {
    waitUntil(promise: Promise<unknown>) {
      pending.push(Promise.resolve(promise));
    },
    passThroughOnException() {},
  } as unknown as ExecutionContext;
  return {
    ctx,
    flush: async () => {
      while (pending.length > 0) {
        const batch = pending.splice(0, pending.length);
        await Promise.all(batch);
      }
    },
  };
}

function seedTwoHealthyNodes(sqlite: DatabaseSync) {
  sqlite
    .prepare(
      `INSERT INTO donated_outbounds (
         id, tag, protocol, server_address, server_port, config_json,
         compiled_outbound_json, latency_ms, jitter_ms, speed_mbps, speed_score,
         assigned_tier, health_score, score_history_json, status, fail_count,
         consecutive_failures, client_fail_reports, raw_link, fingerprint_sha256,
         is_official, label, country_code, country_name,
         allow_web, allow_download, allow_gaming, allow_static_ip,
         gemini_ok, trading_safe, allocation_mode
       ) VALUES (
         101, 'DE-E2E-1', 'vless', '198.51.100.101', 443,
         '{"type":"vless","tag":"DE-E2E-1","server":"198.51.100.101","server_port":443,"uuid":"11111111-1111-1111-1111-111111111111"}',
         '{"type":"vless","tag":"DE-E2E-1","server":"198.51.100.101","server_port":443,"uuid":"11111111-1111-1111-1111-111111111111"}',
         45, 5, 80, 95,
         'web_browsing', 95, '[95]', 'active', 0,
         0, 0, 'vless://11111111-1111-1111-1111-111111111111@198.51.100.101:443#DE-E2E-1', 'fp-e2e-101',
         1, 'Germany Core', 'DE', 'آلمان 🇩🇪',
         1, 1, 1, 1,
         1, 1, 'all'
       ),
       (
         102, 'NL-E2E-2', 'vless', '198.51.100.102', 443,
         '{"type":"vless","tag":"NL-E2E-2","server":"198.51.100.102","server_port":443,"uuid":"22222222-2222-2222-2222-222222222222"}',
         '{"type":"vless","tag":"NL-E2E-2","server":"198.51.100.102","server_port":443,"uuid":"22222222-2222-2222-2222-222222222222"}',
         55, 6, 75, 90,
         'web_browsing', 90, '[90]', 'active', 0,
         0, 0, 'vless://22222222-2222-2222-2222-222222222222@198.51.100.102:443#NL-E2E-2', 'fp-e2e-102',
         1, 'Netherlands Core', 'NL', 'هلند 🇳🇱',
         1, 1, 1, 1,
         1, 1, 'all'
       )`
    )
    .run();
}

test('E2E Ecosystem Verification: Bootstrap Guest/Auth ETag/304, Bot account_rev upgrade, Phase 3 Circuit Breaker, Phase 2 Release Sync & Quiet Telegram 400', async () => {
  resetAllWorkerCachesForTests();
  resetEdgeOriginForTests();

  const d1 = new InstrumentedD1();
  const kv = new MockKv();
  const edge = new InMemoryEdgeCache();
  setEdgeCacheOverrideForTests(edge as unknown as Cache);
  seedTwoHealthyNodes(d1.sqlite);

  // Configure log group & logs topic in D1 so error alerts would be visible if ever triggered
  d1.sqlite
    .prepare(
      `INSERT INTO system_settings (key, value) VALUES
       ('log_group_id', '-100999888'),
       ('topic_logs_id', '77')
       ON CONFLICT(key) DO UPDATE SET value = excluded.value`
    )
    .run();
  await kv.put('SENTRA_SYSTEM_NOTICE', 'شبکه SentraVPN آماده سرویس‌دهی پایدار است.');

  const env: Env = {
    DB: d1 as unknown as D1Database,
    SENTRA_KV: kv as unknown as KVNamespace,
    TELEGRAM_BOT_TOKEN: '123456:E2E_BOT_TOKEN',
    ADMIN_TELEGRAM_ID: '900001',
    QUALITY_ENGINE_SECRET: 'e2e-qe-secret',
    JWT_SECRET: 'e2e-jwt-secret',
    BOT_USERNAME: 'SentraVPNBot',
  };

  const originalFetch = globalThis.fetch;
  const originalConsoleError = console.error;
  const tgCalls: Array<{ method: string; body: Record<string, unknown> }> = [];
  const consoleErrors: unknown[][] = [];
  let simulateNotModifiedOnEdit = false;

  console.error = (...args: unknown[]) => {
    consoleErrors.push(args);
  };

  globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const urlStr = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
    if (urlStr.startsWith('https://api.telegram.org/')) {
      const method = urlStr.split('/').pop() || '';
      const body = init?.body ? (JSON.parse(String(init.body)) as Record<string, unknown>) : {};
      tgCalls.push({ method, body });

      if (simulateNotModifiedOnEdit && (method === 'editMessageText' || method === 'editMessageReplyMarkup')) {
        return new Response(
          JSON.stringify({
            ok: false,
            error_code: 400,
            description: 'Bad Request: message is not modified: specified new message content and reply markup are exactly the same as a current content and reply markup of the message',
          }),
          { status: 400, headers: { 'Content-Type': 'application/json' } }
        );
      }

      return new Response(JSON.stringify({ ok: true, result: { message_id: tgCalls.length } }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    }
    return originalFetch(input, init);
  }) as typeof fetch;

  try {
    // =========================================================================
    // 1. Dual-Mode Bootstrap (Guest) & ETag / 304 Cache
    // =========================================================================
    const guestRes1 = await routeRequest(
      new Request('https://sentra-core.kziepr.workers.dev/api/v1/bootstrap?platform=android'),
      env
    );
    assert.equal(guestRes1.status, 200);
    const guestEtag = guestRes1.headers.get('ETag');
    assert.ok(guestEtag && guestEtag.startsWith('W/"pub-'), `Expected public ETag, got ${guestEtag}`);
    const guestJson = (await guestRes1.json()) as any;
    assert.equal(guestJson.success, true);
    assert.equal(guestJson.auth_source, 'guest');
    assert.equal(guestJson.account, null);
    assert.equal(guestJson.healthy_count, 2);
    assert.equal(guestJson.notice, 'شبکه SentraVPN آماده سرویس‌دهی پایدار است.');
    assert.equal(guestJson.latest_app.platform, 'android');

    d1.resetCounters();
    const guestRes304 = await routeRequest(
      new Request('https://sentra-core.kziepr.workers.dev/api/v1/bootstrap?platform=android', {
        headers: { 'If-None-Match': guestEtag! },
      }),
      env
    );
    assert.equal(guestRes304.status, 304);
    assert.equal(guestRes304.headers.get('X-Sentra-Cache'), 'HIT-304');
    assert.equal(d1.readCount, 0, 'Guest 304 must hit RAM/Edge snapshot with 0 D1 reads');
    assert.equal(await guestRes304.text(), '');

    // =========================================================================
    // 2. Live account_rev Sync via Telegram Bot User Registration + Admin Upgrade
    // =========================================================================
    const startTracker = createTrackingCtx();
    const startRes = await routeRequest(
      new Request('https://sentra-core.kziepr.workers.dev/api/v1/telegram/webhook', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          update_id: 7001,
          message: {
            message_id: 1,
            chat: { id: 551234, type: 'private' },
            from: { id: 551234, first_name: 'Nima', username: 'nima_e2e' },
            text: '/start',
          },
        }),
      }),
      env,
      startTracker.ctx
    );
    assert.equal(startRes.status, 200);
    await startTracker.flush();

    const createdSub = d1.sqlite
      .prepare(
        `SELECT s.id, s.connect_code, s.plan_tier, s.account_rev
         FROM subscriptions s
         JOIN users u ON u.id = s.user_id
         WHERE u.telegram_id = 551234
         LIMIT 1`
      )
      .get() as { id: number; connect_code: string; plan_tier: string; account_rev: number };
    assert.ok(createdSub && /^\d{8}$/.test(createdSub.connect_code));
    assert.equal(createdSub.plan_tier, 'free');
    assert.equal(createdSub.account_rev, 1);

    const authBoot1 = await routeRequest(
      new Request('https://sentra-core.kziepr.workers.dev/api/v1/bootstrap?platform=android', {
        headers: { 'X-Connect-Code': createdSub.connect_code },
      }),
      env
    );
    assert.equal(authBoot1.status, 200);
    const authEtag1 = authBoot1.headers.get('ETag')!;
    assert.ok(authEtag1.startsWith('W/"usr-'));
    const authJson1 = (await authBoot1.json()) as any;
    assert.equal(authJson1.account.account_rev, 1);
    assert.equal(authJson1.account.plan_tier, 'free');

    // Admin upgrades user to Pro via Telegram callback -> increments account_rev in D1
    const upgradeTracker = createTrackingCtx();
    const upgradeRes = await routeRequest(
      new Request('https://sentra-core.kziepr.workers.dev/api/v1/telegram/webhook', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          update_id: 7002,
          callback_query: {
            id: 'cb_adm_upgrade_pro',
            from: { id: 900001, first_name: 'Admin' },
            message: { message_id: 50, chat: { id: 900001, type: 'private' } },
            data: `adm_sub_tier_${createdSub.id}_pro`,
          },
        }),
      }),
      env,
      upgradeTracker.ctx
    );
    assert.equal(upgradeRes.status, 200);
    await upgradeTracker.flush();

    const authBoot2 = await routeRequest(
      new Request('https://sentra-core.kziepr.workers.dev/api/v1/bootstrap?platform=android', {
        headers: {
          'X-Connect-Code': createdSub.connect_code,
          'If-None-Match': authEtag1,
        },
      }),
      env
    );
    assert.equal(authBoot2.status, 200, 'Old ETag must invalidate immediately once account_rev increments');
    const authEtag2 = authBoot2.headers.get('ETag')!;
    assert.notEqual(authEtag2, authEtag1);
    const authJson2 = (await authBoot2.json()) as any;
    assert.equal(authJson2.account.account_rev, 2);
    assert.equal(authJson2.account.plan_tier, 'pro');
    assert.equal(authJson2.sync.account_rev, 2);

    // =========================================================================
    // 3. Phase 3 Circuit Breaker: 5 Client Reports -> Quarantine -> QualityEngine Recovery
    // =========================================================================
    for (let i = 1; i <= 5; i += 1) {
      const reportTracker = createTrackingCtx();
      const repRes = await routeRequest(
        new Request('https://sentra-core.kziepr.workers.dev/api/v1/telemetry/node-report', {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'X-Device-Id': `e2e-device-${i}`,
            'CF-Connecting-IP': `198.51.100.${10 + i}`,
          },
          body: JSON.stringify({
            node_id: 101,
            error_code: 'TLS_HANDSHAKE_TIMEOUT',
          }),
        }),
        env,
        reportTracker.ctx
      );
      assert.equal(repRes.status, 202);
      await reportTracker.flush();
    }

    const quarantinedRow = d1.sqlite
      .prepare('SELECT quarantine_until, client_fail_reports, consecutive_failures FROM donated_outbounds WHERE id = 101')
      .get() as {
      quarantine_until: string | null;
      client_fail_reports: number;
      consecutive_failures: number;
    };
    assert.ok(quarantinedRow.quarantine_until, 'Node 101 must receive quarantine_until after 5 unique client reports');
    assert.equal(quarantinedRow.client_fail_reports, 5);
    assert.ok(quarantinedRow.consecutive_failures >= 1);

    const snapshotAfterQuarantine = (await kv.get(KV_KEY_NODES_SNAPSHOT, 'json')) as NodesSnapshot;
    assert.equal(snapshotAfterQuarantine.healthy_count, 1);
    assert.equal(
      snapshotAfterQuarantine.tiers.pro.nodes.some((n) => n.db_id === 101),
      false,
      'Quarantined node 101 must be excluded from SENTRA_NODES_SNAPSHOT'
    );

    const bootDuringQuarantine = await routeRequest(
      new Request('https://sentra-core.kziepr.workers.dev/api/v1/bootstrap?platform=android'),
      env
    );
    assert.equal(bootDuringQuarantine.status, 200);
    const bootQJson = (await bootDuringQuarantine.json()) as any;
    assert.equal(bootQJson.healthy_count, 1);

    // QualityEngine confirms node 101 is healthy again -> clears quarantine_until & restores snapshot
    const qeRecoveryRes = await routeRequest(
      new Request('https://sentra-core.kziepr.workers.dev/api/v1/nodes/health-report', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Quality-Secret': 'e2e-qe-secret',
        },
        body: JSON.stringify({
          results: [
            {
              outbound_id: 101,
              is_healthy: true,
              security_passed: true,
              latency_ms: 38,
              jitter_ms: 4,
              speed_mbps: 92,
              speed_score: 96,
              health_score: 97,
              raw_score: 97,
              gemini_ok: true,
              trading_safe: true,
            },
          ],
        }),
      }),
      env
    );
    assert.equal(qeRecoveryRes.status, 200);

    const recoveredRow = d1.sqlite
      .prepare('SELECT quarantine_until, consecutive_failures, client_fail_reports FROM donated_outbounds WHERE id = 101')
      .get() as {
      quarantine_until: string | null;
      consecutive_failures: number;
      client_fail_reports: number;
    };
    assert.equal(recoveredRow.quarantine_until, null);
    assert.equal(recoveredRow.consecutive_failures, 0);
    assert.equal(recoveredRow.client_fail_reports, 0);

    const snapshotAfterRecovery = (await kv.get(KV_KEY_NODES_SNAPSHOT, 'json')) as NodesSnapshot;
    assert.equal(snapshotAfterRecovery.healthy_count, 2);
    assert.equal(snapshotAfterRecovery.tiers.pro.nodes.some((n) => n.db_id === 101), true);

    const bootAfterRecovery = await routeRequest(
      new Request('https://sentra-core.kziepr.workers.dev/api/v1/bootstrap?platform=android'),
      env
    );
    const bootRecJson = (await bootAfterRecovery.json()) as any;
    assert.equal(bootRecJson.healthy_count, 2);

    // =========================================================================
    // 4. Phase 2 Release Sync & 50 MB Telegram Cap
    // =========================================================================
    const androidSyncRes = await routeRequest(
      new Request('https://sentra-core.kziepr.workers.dev/api/v1/internal/releases/sync', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Quality-Secret': 'e2e-qe-secret',
        },
        body: JSON.stringify({
          platform: 'android',
          version: 'v3.4.0',
          github_url: 'https://github.com/illidan904/SentraVpn/releases/download/v3.4.0/SentraVPN-Android-Universal.apk',
          telegram_file_id: 'BQAC_E2E_ANDROID_V340',
        }),
      }),
      env
    );
    assert.equal(androidSyncRes.status, 200);

    // Windows build > 49 MB -> telegram_file_id: null (GitHub direct link only)
    const windowsSyncRes = await routeRequest(
      new Request('https://sentra-core.kziepr.workers.dev/api/v1/internal/releases/sync', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Quality-Secret': 'e2e-qe-secret',
        },
        body: JSON.stringify({
          platform: 'windows',
          version: 'v3.4.1',
          github_url: 'https://github.com/illidan904/SentraVpn/releases/download/v3.4.1/SentraVPN-Windows-Setup-x64.exe',
          telegram_file_id: null,
        }),
      }),
      env
    );
    assert.equal(windowsSyncRes.status, 200);

    const releaseRows = d1.sqlite
      .prepare('SELECT platform, version, github_url, telegram_file_id FROM app_release_files ORDER BY platform ASC')
      .all() as Array<{ platform: string; version: string; github_url: string; telegram_file_id: string | null }>;
    assert.equal(releaseRows.length, 2);
    assert.deepEqual(
      { ...releaseRows[0] },
      {
        platform: 'android',
        version: 'v3.4.0',
        github_url: 'https://github.com/illidan904/SentraVpn/releases/download/v3.4.0/SentraVPN-Android-Universal.apk',
        telegram_file_id: 'BQAC_E2E_ANDROID_V340',
      }
    );
    assert.deepEqual(
      { ...releaseRows[1] },
      {
        platform: 'windows',
        version: 'v3.4.1',
        github_url: 'https://github.com/illidan904/SentraVpn/releases/download/v3.4.1/SentraVPN-Windows-Setup-x64.exe',
        telegram_file_id: null,
      }
    );

    const bootWinRes = await routeRequest(
      new Request('https://sentra-core.kziepr.workers.dev/api/v1/bootstrap?platform=windows'),
      env
    );
    assert.equal(bootWinRes.status, 200);
    const bootWinJson = (await bootWinRes.json()) as any;
    assert.equal(bootWinJson.latest_app.platform, 'windows');
    assert.equal(bootWinJson.latest_app.version, 'v3.4.1');
    assert.equal(
      bootWinJson.latest_app.download_url,
      'https://github.com/illidan904/SentraVpn/releases/download/v3.4.1/SentraVPN-Windows-Setup-x64.exe'
    );

    const bootAndrRes = await routeRequest(
      new Request('https://sentra-core.kziepr.workers.dev/api/v1/bootstrap?platform=android'),
      env
    );
    const bootAndrJson = (await bootAndrRes.json()) as any;
    assert.equal(bootAndrJson.latest_app.version, 'v3.4.0');

    // Syncing a newer Android version > 49 MB (telegram_file_id: null) clears stale telegram_file_id
    const androidOversizeSync = await routeRequest(
      new Request('https://sentra-core.kziepr.workers.dev/api/v1/releases/sync', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Quality-Secret': 'e2e-qe-secret',
        },
        body: JSON.stringify({
          platform: 'android',
          version: 'v3.5.0',
          github_url: 'https://github.com/illidan904/SentraVpn/releases/download/v3.5.0/SentraVPN-Android-Universal.apk',
          telegram_file_id: null,
        }),
      }),
      env
    );
    assert.equal(androidOversizeSync.status, 200);
    const updatedAndrRow = d1.sqlite
      .prepare("SELECT version, telegram_file_id FROM app_release_files WHERE platform = 'android'")
      .get() as { version: string; telegram_file_id: string | null };
    assert.equal(updatedAndrRow.version, 'v3.5.0');
    assert.equal(updatedAndrRow.telegram_file_id, null);

    // =========================================================================
    // 5. Quiet Handling of Telegram `400 Bad Request: message is not modified`
    // =========================================================================
    tgCalls.length = 0;
    consoleErrors.length = 0;
    simulateNotModifiedOnEdit = true;

    const directEditResult = await tgApi(env, 'editMessageText', {
      chat_id: 551234,
      message_id: 99,
      text: 'Same content',
    });
    assert.equal(directEditResult, true);

    const cbNoOpTracker = createTrackingCtx();
    const cbNoOpRes = await routeRequest(
      new Request('https://sentra-core.kziepr.workers.dev/api/v1/telegram/webhook', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          update_id: 7003,
          callback_query: {
            id: 'cb_noop_same_view',
            from: { id: 551234, first_name: 'Nima', username: 'nima_e2e' },
            message: { message_id: 15, chat: { id: 551234, type: 'private' } },
            data: 'user_account',
          },
        }),
      }),
      env,
      cbNoOpTracker.ctx
    );
    assert.equal(cbNoOpRes.status, 200);
    await cbNoOpTracker.flush();

    assert.equal(
      tgCalls.some((c) => c.method === 'answerCallbackQuery' && c.body.callback_query_id === 'cb_noop_same_view'),
      true,
      'Callback query spinner must still be dismissed via answerCallbackQuery'
    );
    assert.equal(
      tgCalls.some(
        (c) =>
          c.method === 'sendMessage' &&
          Number(c.body.chat_id) === -100999888 &&
          Number(c.body.message_thread_id) === 77
      ),
      false,
      'Must NOT send an error alert to topic_logs_id for "message is not modified"'
    );
    assert.equal(consoleErrors.length, 0, 'Must NOT emit console.error for "message is not modified"');
  } finally {
    console.error = originalConsoleError;
    globalThis.fetch = originalFetch;
    clearSnapshotRamCacheForTests(env.DB);
    setEdgeCacheOverrideForTests(undefined);
    resetEdgeOriginForTests();
    resetAllWorkerCachesForTests();
    d1.sqlite.close();
  }
});
