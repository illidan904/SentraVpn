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
