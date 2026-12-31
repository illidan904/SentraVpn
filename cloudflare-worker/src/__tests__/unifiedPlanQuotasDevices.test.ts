import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { routeRequest } from '../routes.ts';
import { hashPassword } from '../auth.ts';
import {
  GAMING_WG_QUOTA_BYTES,
  STATIC_IP_QUOTA_BYTES,
  STRICT_MAX_DEVICES,
  isActiveUnifiedPaidSubscription,
  normalizePaidAppMode,
  resolveDualQuotaSnapshot,
  resolveStrictMaxDevices,
} from '../unifiedPlan.ts';
import type { Env } from '../types.ts';

function createSqliteD1Adapter(sqlite: DatabaseSync): D1Database {
  const wrapStmt = (sql: string, bindings: unknown[] = []) => ({
    bind(...args: unknown[]) {
      return wrapStmt(sql, args);
    },
    async first<T = Record<string, unknown>>(col?: string): Promise<T | null> {
      const stmt = sqlite.prepare(sql);
      const row = stmt.get(...(bindings as never[])) as Record<string, unknown> | undefined;
      if (!row) return null;
      if (col) return (row[col] as T) ?? null;
      return row as T;
    },
    async all<T = Record<string, unknown>>() {
      const stmt = sqlite.prepare(sql);
      const results = stmt.all(...(bindings as never[])) as T[];
      return { success: true, results, meta: { changes: 0 } };
    },
    async run() {
      const stmt = sqlite.prepare(sql);
      const info = stmt.run(...(bindings as never[]));
      return {
        success: true,
        results: [],
        meta: {
          changes: Number(info.changes ?? 0),
          last_row_id: Number(info.lastInsertRowid ?? 0),
        },
      };
    },
    raw: async () => [],
  });

  return {
    prepare(sql: string) {
      return wrapStmt(sql);
    },
    async batch(stmts: Array<{ run: () => Promise<unknown> }>) {
      const out = [];
      for (const s of stmts) out.push(await s.run());
      return out;
    },
    async exec(sql: string) {
      sqlite.exec(sql);
      return { count: 1, duration: 1 };
    },
    dump: async () => new ArrayBuffer(0),
  } as unknown as D1Database;
}

function createTestEnv() {
  const sqlite = new DatabaseSync(':memory:');
  const schemaPath = path.resolve(process.cwd(), 'schema.sql');
  sqlite.exec(fs.readFileSync(schemaPath, 'utf8'));
  const db = createSqliteD1Adapter(sqlite);
  const env: Env = {
    DB: db,
    PUBLIC_BASE_URL: 'https://api.sentra.test',
    BOT_USERNAME: 'sentraconnect_bot',
  };
  return { sqlite, db, env };
}

test('Unified plan helpers enforce 50GB/20GB buckets, <=3 device cap, and map browsing/download -> static_ip', () => {
  assert.equal(normalizePaidAppMode('web_browsing'), 'static_ip');
  assert.equal(normalizePaidAppMode('browsing'), 'static_ip');
  assert.equal(normalizePaidAppMode('download'), 'static_ip');
  assert.equal(normalizePaidAppMode('static_ip'), 'static_ip');
  assert.equal(normalizePaidAppMode('gaming_dns'), 'gaming_dns');
  assert.equal(normalizePaidAppMode('gaming_wireguard'), 'gaming_wireguard');

  assert.equal(resolveStrictMaxDevices(20), STRICT_MAX_DEVICES);
  assert.equal(resolveStrictMaxDevices(3), 3);
  assert.equal(resolveStrictMaxDevices(2), 2);
  assert.equal(resolveStrictMaxDevices(0), 3);

  const dual = resolveDualQuotaSnapshot({
    used_static_bytes: 5 * 1024 ** 3,
    quota_static_bytes: STATIC_IP_QUOTA_BYTES,
    used_gaming_bytes: 2 * 1024 ** 3,
    quota_gaming_bytes: GAMING_WG_QUOTA_BYTES,
  });
  assert.equal(dual.quota_static_bytes, 50 * 1024 ** 3);
  assert.equal(dual.quota_gaming_bytes, 20 * 1024 ** 3);
  assert.equal(dual.static_ip.depleted, false);
  assert.equal(dual.gaming_wireguard.depleted, false);
});

test('Strict 3-device limit blocks 4th login and self-heals legacy 20-of-3 overflow in /api/v1/auth/me & bootstrap', async () => {
  const { sqlite, env } = createTestEnv();
  try {
    const pwHash = await hashPassword('SentraPass123!');
    const futureIso = new Date(Date.now() + 30 * 86400 * 1000).toISOString();

    sqlite
      .prepare(
        `INSERT INTO users (id, user_uuid, username, password_hash, first_name, role, status)
         VALUES (10, 'u-unified-10', 'unified_user', ?, 'Unified', 'user', 'active')`
      )
      .run(pwHash);
    sqlite
      .prepare(
        `INSERT INTO subscriptions
         (id, user_id, tier, plan_tier, plan_type, connect_code, token, status, max_concurrent_devices, starts_at, expires_at)
         VALUES (10, 10, 'Sentra Pro', 'pro', 'pro', '88776655', 'sentra_unified_tok_10', 'active', 3, CURRENT_TIMESTAMP, ?)`
      )
      .run(futureIso);

    // Seed 20 historical active rows (reproducing the "20 از 3 دستگاه" bug) + 1 stale 45-day row
    for (let i = 1; i <= 20; i += 1) {
      const devId = `win-${String(i).padStart(20, '0')}`;
      sqlite
        .prepare(
          `INSERT INTO device_sessions
           (subscription_id, device_identifier, device_name, os, app_version, is_active, last_seen_at)
           VALUES (10, ?, ?, 'windows', '2.0.0', 1, datetime('now', ?))`
        )
        .run(devId, `PC #${i}`, `-${i} minutes`);
    }

    // GET /api/v1/auth/me MUST self-heal overflow and report strictly <= 3 active devices
    const meResp = await routeRequest(
      new Request('https://api.sentra.test/api/v1/auth/me', {
        headers: { Authorization: 'Bearer sentra_unified_tok_10' },
      }),
      env
    );
    assert.equal(meResp.status, 200);
    const meJson = (await meResp.json()) as any;
    assert.equal(meJson.success, true);
    assert.equal(meJson.wg_gaming_enabled, true);
    assert.equal(meJson.subscription.unified_tier, 'sentra_unified');
    assert.equal(meJson.subscription.quota_static_bytes, STATIC_IP_QUOTA_BYTES);
    assert.equal(meJson.subscription.quota_gaming_bytes, GAMING_WG_QUOTA_BYTES);
    assert.equal(meJson.subscription.max_concurrent_devices, 3);
    assert.equal(meJson.subscription.active_devices_count, 3);
    assert.equal(meJson.devices.length, 3);
    assert.deepEqual(meJson.supported_modes, ['static_ip', 'gaming_dns', 'gaming_wireguard']);

    // Attempting a 4th distinct hardware device login MUST be rejected with 403 MAX_DEVICES_REACHED
    const fourthLogin = await routeRequest(
      new Request('https://api.sentra.test/api/v1/auth/login', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Device-Id': 'and-99999999999999999999',
          'X-Device-Name': '4th Phone',
        },
        body: JSON.stringify({
          username: 'unified_user',
          password: 'SentraPass123!',
          os: 'android',
          app_version: '2.0.0',
        }),
      }),
      env
    );
    assert.equal(fourthLogin.status, 403);
    const fourthJson = (await fourthLogin.json()) as any;
    assert.equal(fourthJson.code, 'MAX_DEVICES_REACHED');
    assert.equal(fourthJson.max_concurrent_devices, 3);
    assert.equal(fourthJson.active_devices_count, 3);
  } finally {
    sqlite.close();
  }
});

test('Heartbeat tracks Static IP (50GB) and Gaming WireGuard (20GB) buckets independently & removes browsing/download modes', async () => {
  const { sqlite, env } = createTestEnv();
  try {
    const futureIso = new Date(Date.now() + 30 * 86400 * 1000).toISOString();
    sqlite
      .prepare(
        `INSERT INTO users (id, user_uuid, username, first_name, role, status)
         VALUES (20, 'u-quota-20', 'quota_user', 'Quota', 'user', 'active')`
      )
      .run();
    sqlite
      .prepare(
        `INSERT INTO subscriptions
         (id, user_id, tier, plan_tier, plan_type, connect_code, token, status,
          used_static_bytes, quota_static_bytes, used_gaming_bytes, quota_gaming_bytes,
          max_concurrent_devices, starts_at, expires_at)
         VALUES (20, 20, 'Sentra Pro', 'pro', 'pro', '55443322', 'sentra_quota_tok_20', 'active',
          0, ?, 0, ?, 3, CURRENT_TIMESTAMP, ?)`
      )
      .run(STATIC_IP_QUOTA_BYTES, GAMING_WG_QUOTA_BYTES, futureIso);

    // 1. Modes catalog must expose ONLY static_ip, gaming_dns, gaming_wireguard (no web_browsing/download)
    const modesResp = await routeRequest(
      new Request('https://api.sentra.test/api/v1/client/modes', {
        headers: { Authorization: 'Bearer sentra_quota_tok_20' },
      }),
      env
    );
    assert.equal(modesResp.status, 200);
    const modesJson = (await modesResp.json()) as any;
    const modeIds = (modesJson.modes as Array<{ id: string }>).map((m) => m.id);
    assert.deepEqual(modeIds, ['static_ip', 'gaming_dns', 'gaming_wireguard']);

    // 2. Heartbeat in gaming_wireguard increments ONLY used_gaming_bytes (not used_static_bytes)
    const wgHb = await routeRequest(
      new Request('https://api.sentra.test/api/v1/client/heartbeat', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: 'Bearer sentra_quota_tok_20',
        },
        body: JSON.stringify({
          mode: 'gaming_wireguard',
          delta_upload_bytes: 512 * 1024 * 1024,
          delta_download_bytes: 512 * 1024 * 1024,
        }),
      }),
      env
    );
    assert.equal(wgHb.status, 200);
    const wgJson = (await wgHb.json()) as any;
    assert.equal(wgJson.action, 'continue');
    assert.equal(wgJson.used_gaming_bytes, 1024 * 1024 * 1024);
    assert.equal(wgJson.used_static_bytes, 0);

    // 3. Legacy 'web_browsing' heartbeat maps gracefully to static_ip bucket
    const legacyHb = await routeRequest(
      new Request('https://api.sentra.test/api/v1/client/heartbeat', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: 'Bearer sentra_quota_tok_20',
        },
        body: JSON.stringify({
          mode: 'web_browsing',
          delta_upload_bytes: 100 * 1024 * 1024,
          delta_download_bytes: 100 * 1024 * 1024,
        }),
      }),
      env
    );
    assert.equal(legacyHb.status, 200);
    const legacyJson = (await legacyHb.json()) as any;
    assert.equal(legacyJson.mode, 'static_ip');
    assert.equal(legacyJson.used_static_bytes, 200 * 1024 * 1024);
    assert.equal(legacyJson.used_gaming_bytes, 1024 * 1024 * 1024);

    // 4. Exceeding 20GB gaming_wireguard triggers disconnect GAMING_QUOTA_EXCEEDED
    const exceedWg = await routeRequest(
      new Request('https://api.sentra.test/api/v1/client/heartbeat', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: 'Bearer sentra_quota_tok_20',
        },
        body: JSON.stringify({
          mode: 'gaming_wireguard',
          delta_upload_bytes: 0,
          delta_download_bytes: 20 * 1024 * 1024 * 1024,
        }),
      }),
      env
    );
    assert.equal(exceedWg.status, 200);
    const exceedWgJson = (await exceedWg.json()) as any;
    assert.equal(exceedWgJson.action, 'disconnect');
    assert.equal(exceedWgJson.code, 'GAMING_QUOTA_EXCEEDED');
  } finally {
    sqlite.close();
  }
});

test('Re-login with existing active device_id on 3/3 account succeeds (200), prunes stale/revoked rows, and rejects 4th device (403)', async () => {
  const { sqlite, env } = createTestEnv();
  try {
    const pwHash = await hashPassword('SentraPass123!');
    const futureIso = new Date(Date.now() + 30 * 86400 * 1000).toISOString();
    const qaDeviceId = '5e7a0000-0000-4000-8000-000000000001';

    sqlite
      .prepare(
        `INSERT INTO users (id, user_uuid, username, password_hash, first_name, role, status)
         VALUES (30, 'u-reuse-30', 'reuse_user', ?, 'Reuse', 'user', 'active')`
      )
      .run(pwHash);
    sqlite
      .prepare(
        `INSERT INTO subscriptions
         (id, user_id, tier, plan_tier, plan_type, connect_code, token, status, max_concurrent_devices, starts_at, expires_at)
         VALUES (30, 30, 'اشتراک جامع سنترا', 'sentra_unified', 'sentra_unified', '11223344', 'sentra_reuse_tok_30', 'active', 3, CURRENT_TIMESTAMP, ?)`
      )
      .run(futureIso);

    // Seed 3 active trusted devices (full 3/3) + 1 revoked + 1 stale (>30d) + 1 logged-out row
    sqlite
      .prepare(
        `INSERT INTO device_sessions
         (subscription_id, device_identifier, device_name, os, app_version, is_active, is_trusted, revoked_at, last_seen_at)
         VALUES
           (30, ?, 'QA Chromium', 'web', '0.0.40', 1, 1, NULL, datetime('now', '-3 minutes')),
           (30, 'win-aaaaaaaaaaaaaaaaaaaa', 'Desktop PC', 'windows', '0.0.40', 1, 1, NULL, datetime('now', '-2 minutes')),
           (30, 'and-bbbbbbbbbbbbbbbbbbbb', 'Android Phone', 'android', '0.0.40', 1, 1, NULL, datetime('now', '-1 minutes')),
           (30, 'win-cccccccccccccccccccc', 'Revoked Ghost', 'windows', '0.0.40', 1, 1, datetime('now', '-1 day'), datetime('now', '-1 day')),
           (30, 'win-dddddddddddddddddddd', 'Stale 45d PC', 'windows', '0.0.40', 1, 1, NULL, datetime('now', '-45 days')),
           (30, 'win-eeeeeeeeeeeeeeeeeeee', 'Logged Out PC', 'windows', '0.0.40', 0, 1, NULL, datetime('now', '-5 minutes'))`
      )
      .run(qaDeviceId);

    const doLogin = (deviceId: string, ip: string, extraHeaders: Record<string, string> = {}) =>
      routeRequest(
        new Request('https://api.sentra.test/api/v1/auth/login', {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'CF-Connecting-IP': ip,
            'X-Device-Id': deviceId,
            ...extraHeaders,
          },
          body: JSON.stringify({
            username: 'reuse_user',
            password: 'SentraPass123!',
            device_id: deviceId,
            platform: 'web',
            app_version: '0.0.40',
          }),
        }),
        { ...env, QA_BYPASS_SECRET: 'qa-test-secret-xyz' }
      );

    // 1. Re-logging in with already-active device_id on a 3/3 account MUST succeed (200) and stay at 3/3
    const reuseRes = await doLogin(qaDeviceId, '198.51.100.11');
    assert.equal(reuseRes.status, 200);
    const reuseJson = (await reuseRes.json()) as any;
    assert.equal(reuseJson.success, true);
    assert.equal(reuseJson.subscription.active_devices_count, 3);
    assert.equal(reuseJson.subscription.max_concurrent_devices, 3);

    // 2. Previously logged-out (is_active=0) device on a full 3/3 account MUST NOT bypass the 3-device limit
    const loggedOutRes = await doLogin('win-eeeeeeeeeeeeeeeeeeee', '198.51.100.12');
    assert.equal(loggedOutRes.status, 403);
    const loggedOutJson = (await loggedOutRes.json()) as any;
    assert.equal(loggedOutJson.code, 'MAX_DEVICES_REACHED');

    // 3. Genuinely new 4th device_id MUST be rejected with 403 MAX_DEVICES_REACHED
    const fourthRes = await doLogin('5e7a0000-0000-4000-8000-000000000099', '198.51.100.13');
    assert.equal(fourthRes.status, 403);
    const fourthJson = (await fourthRes.json()) as any;
    assert.equal(fourthJson.code, 'MAX_DEVICES_REACHED');

    // 4. Valid X-QA-Bypass-Secret evicts oldest slot while staying strictly <= 3 active devices
    const qaBypassRes = await doLogin('5e7a0000-0000-4000-8000-000000000077', '198.51.100.14', {
      'X-QA-Bypass-Secret': 'qa-test-secret-xyz',
    });
    assert.equal(qaBypassRes.status, 200);
    const qaBypassJson = (await qaBypassRes.json()) as any;
    assert.equal(qaBypassJson.subscription.active_devices_count, 3);
    assert.equal(qaBypassJson.subscription.max_concurrent_devices, 3);

    // 5. Aging one active device past 30 days frees its slot automatically for a new valid device
    sqlite
      .prepare(
        `UPDATE device_sessions
         SET last_seen_at = datetime('now', '-40 days')
         WHERE subscription_id = 30 AND device_identifier = 'and-bbbbbbbbbbbbbbbbbbbb'`
      )
      .run();
    const afterStaleRes = await doLogin('5e7a0000-0000-4000-8000-000000000088', '198.51.100.15');
    assert.equal(afterStaleRes.status, 200);
    const afterStaleJson = (await afterStaleRes.json()) as any;
    assert.equal(afterStaleJson.subscription.active_devices_count, 3);
  } finally {
    sqlite.close();
  }
});

test('All legacy paid tiers (pro, flow_plus, gaming_dns, sentra_unified) pass POST /api/v1/auth/login seamlessly', async () => {
  const { sqlite, env } = createTestEnv();
  try {
    const pwHash = await hashPassword('SentraPass123!');
    // SQLite space-separated timestamp format (without 'T' or 'Z')
    const futureSqlite = new Date(Date.now() + 20 * 86400 * 1000)
      .toISOString()
      .replace('T', ' ')
      .slice(0, 19);

    const legacyCases: Array<{
      id: number;
      username: string;
      tier: string;
      planTier: string;
      planType: string;
      code: string;
    }> = [
      { id: 41, username: 'legacy_pro', tier: 'Sentra Pro', planTier: 'pro', planType: 'pro', code: '41001122' },
      { id: 42, username: 'legacy_flow', tier: 'Sentra Flow+', planTier: 'flow_plus', planType: 'flow_plus', code: '42001122' },
      { id: 43, username: 'legacy_gaming', tier: 'Sentra Gaming', planTier: 'free', planType: 'gaming_dns', code: '43001122' },
      { id: 44, username: 'unified_paid', tier: 'اشتراک جامع سنترا', planTier: 'sentra_unified', planType: 'sentra_unified', code: '44001122' },
    ];

    // Also confirm direct paid-tier evaluation accepts literal plan_tier='gaming_dns'
    assert.equal(
      isActiveUnifiedPaidSubscription({
        tier: 'Sentra Lite',
        plan_tier: 'gaming_dns',
        plan_type: 'gaming_dns',
        status: 'active',
        expires_at: futureSqlite,
        gaming_dns_expires_at: null,
      }),
      true
    );

    for (const c of legacyCases) {
      sqlite
        .prepare(
          `INSERT INTO users (id, user_uuid, username, password_hash, first_name, role, status)
           VALUES (?, ?, ?, ?, ?, 'user', 'active')`
        )
        .run(c.id, `u-legacy-${c.id}`, c.username, pwHash, c.username);
      sqlite
        .prepare(
          `INSERT INTO subscriptions
           (id, user_id, tier, plan_tier, plan_type, connect_code, token, status, max_concurrent_devices, starts_at, expires_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, 'active', 3, CURRENT_TIMESTAMP, ?)`
        )
        .run(c.id, c.id, c.tier, c.planTier, c.planType, c.code, `tok_${c.username}`, futureSqlite);

      const res = await routeRequest(
        new Request('https://api.sentra.test/api/v1/auth/login', {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'CF-Connecting-IP': `198.51.100.${c.id}`,
          },
          body: JSON.stringify({
            username: c.username,
            password: 'SentraPass123!',
            device_id: `5e7a0000-0000-4000-8000-0000000000${c.id}`,
            platform: 'web',
            app_version: '0.0.40',
          }),
        }),
        env
      );
      assert.equal(res.status, 200, `Expected 200 for legacy tier ${c.planTier}`);
      const json = (await res.json()) as any;
      assert.equal(json.success, true);
      assert.equal(json.unified_tier, 'sentra_unified');
      assert.equal(json.wg_gaming_enabled, true);
    }
  } finally {
    sqlite.close();
  }
});

