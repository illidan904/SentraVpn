import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync, type SQLInputValue } from 'node:sqlite';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

import worker from '../index.ts';
import {
  cleanupStaleLegacyDevices,
  isLegacyAppVersion,
  isLegacyVersionOrDeviceId,
  isPersistentHardwareDeviceId,
  listSubscriptionDevices,
} from '../deviceSessions.ts';
import { signTelegramInitDataForTests } from '../miniAppAuth.ts';
import { resetAllWorkerCachesForTests } from '../workerCache.ts';
import type { Env } from '../types.ts';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const schemaSql = fs.readFileSync(path.resolve(__dirname, '../../schema.sql'), 'utf8');
const BOT_TOKEN = '123456789:TEST_BOT_TOKEN_FOR_DEVICE_SLOTS';
const QUALITY_SECRET = 'test-quality-secret-device-cleanup-999';

function toSqlParams(values: unknown[]): SQLInputValue[] {
  return values.map((v) => (v === undefined ? null : (v as SQLInputValue)));
}

function createSqliteD1() {
  const sqlite = new DatabaseSync(':memory:');
  sqlite.exec(schemaSql);

  const makeStmt = (sql: string, bound: unknown[] = []) => ({
    bind(...values: unknown[]) {
      return makeStmt(sql, values);
    },
    async first<T = Record<string, unknown>>(colName?: string): Promise<T | null> {
      const row = sqlite.prepare(sql).get(...toSqlParams(bound)) as
        | Record<string, unknown>
        | undefined;
      if (!row) return null;
      if (colName) return (row[colName] as T) ?? null;
      return row as T;
    },
    async all<T = Record<string, unknown>>(): Promise<D1Result<T>> {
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
      const rows = sqlite.prepare(sql).all(...toSqlParams(bound)) as Record<string, unknown>[];
      return rows.map((r) => Object.values(r)) as T[];
    },
    _sql: sql,
    _bound: bound,
  });

  const db = {
    prepare(sql: string) {
      return makeStmt(sql);
    },
    async batch(statements: Array<{ _sql: string; _bound: unknown[] }>) {
      const results: D1Result[] = [];
      sqlite.exec('BEGIN');
      try {
        for (const s of statements) {
          const isSelect = /^\s*(SELECT|PRAGMA)/i.test(s._sql);
          if (isSelect) {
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
        sqlite.exec('COMMIT');
      } catch (err) {
        sqlite.exec('ROLLBACK');
        throw err;
      }
      return results;
    },
  } as unknown as D1Database;

  return { db, sqlite };
}

function createEnv(db: D1Database): Env {
  return {
    DB: db,
    TELEGRAM_BOT_TOKEN: BOT_TOKEN,
    ADMIN_CHAT_ID: '900001',
    QUALITY_SECRET,
    BOT_USERNAME: 'SentraVPNBot',
    PUBLIC_BASE_URL: 'https://pol.cyberservice.sbs',
  };
}

const dummyCtx = {
  waitUntil(_p: Promise<unknown>) {},
  passThroughOnException() {},
} as unknown as ExecutionContext;

function seedActiveNodeAndUser(
  sqlite: DatabaseSync,
  opts: {
    userId: number;
    telegramId: number;
    role?: 'user' | 'admin';
    subId: number;
    connectCode: string;
    token: string;
    maxDevices?: number;
  }
) {
  sqlite
    .prepare(
      `INSERT INTO users (id, user_uuid, telegram_id, username, first_name, role, status)
       VALUES (?, ?, ?, ?, ?, ?, 'active')`
    )
    .run(
      opts.userId,
      `uuid-${opts.userId}`,
      opts.telegramId,
      `user_${opts.userId}`,
      `User ${opts.userId}`,
      opts.role || 'user'
    );

  sqlite
    .prepare(
      `INSERT INTO subscriptions (
         id, user_id, tier, plan_tier, connect_code, token, status,
         traffic_limit_bytes, max_concurrent_devices, expires_at
       ) VALUES (?, ?, 'Sentra Pro', 'pro', ?, ?, 'active', 107374182400, ?, '2028-01-01T00:00:00.000Z')`
    )
    .run(
      opts.subId,
      opts.userId,
      opts.connectCode,
      opts.token,
      opts.maxDevices ?? 3
    );

  const existingNode = sqlite.prepare('SELECT id FROM donated_outbounds LIMIT 1').get();
  if (!existingNode) {
    const compiled = JSON.stringify({
      type: 'vless',
      tag: 'DE-Main-01',
      server: '198.51.100.25',
      server_port: 443,
      uuid: '11111111-1111-4111-8111-111111111111',
      tls: { enabled: true, server_name: 'cdn.example.com' },
    });
    sqlite
      .prepare(
        `INSERT INTO donated_outbounds (
           tag, protocol, server_address, server_port, config_json, compiled_outbound_json,
           latency_ms, speed_mbps, assigned_tier, health_score, status, is_official,
           country_code, country_name, allow_web, allow_download, allocation_mode
         ) VALUES (
           'DE-Main-01', 'vless', '198.51.100.25', 443, ?, ?,
           45, 50.0, 'web_browsing', 98, 'active', 1,
           'DE', 'Germany', 1, 1, 'all'
         )`
      )
      .run(compiled, compiled);
  }
}

test('hardware ID classification & legacy detection helpers', () => {
  assert.equal(isPersistentHardwareDeviceId('win-0123456789abcdef0123456789abcdef'), true);
  assert.equal(isPersistentHardwareDeviceId('and-abcdef0123456789abcdef0123456789'), true);
  assert.equal(isPersistentHardwareDeviceId('sentra-pc-a1b2c3d4e5f6'), false);
  assert.equal(isPersistentHardwareDeviceId('web-550e8400-e29b-41d4-a716-446655440000'), false);

  assert.equal(isLegacyVersionOrDeviceId('1.0.15', 'sentra-pc-deadbeef'), true);
  assert.equal(isLegacyVersionOrDeviceId('1.0.16', 'sentra-pc-deadbeef'), true);
  assert.equal(isLegacyVersionOrDeviceId('1.0.16', 'win-0123456789abcdef0123456789abcdef'), false);

  // Pre-1.0 clean reset versions (0.0.40+) must NOT be misclassified as legacy clients
  assert.equal(isLegacyAppVersion('0.0.40'), false);
  assert.equal(isLegacyAppVersion('0.0.41'), false);
  assert.equal(isLegacyAppVersion('0.1.0'), false);
  assert.equal(isLegacyAppVersion('1.0.15'), true);
  assert.equal(isLegacyAppVersion('1.0.0'), true);
  assert.equal(isLegacyAppVersion('1.0.16'), false);

  assert.equal(isLegacyVersionOrDeviceId('0.0.40', 'web-session-abc'), false);
  assert.equal(isLegacyVersionOrDeviceId('0.0.40', 'client-session-xyz'), false);
  assert.equal(isLegacyVersionOrDeviceId('0.0.40', 'win-0123456789abcdef0123456789abcdef'), false);
  assert.equal(isLegacyVersionOrDeviceId('0.0.41', 'web-session-abc'), false);
  assert.equal(isLegacyVersionOrDeviceId('1.0.15', 'web-session-abc'), true);
  assert.equal(isLegacyVersionOrDeviceId('0.0.40', 'sentra-pc-deadbeef'), true);
});

test('same-machine hardware device_id deduplicates in-place and updates device_name & app_version', async () => {
  resetAllWorkerCachesForTests();
  const { db, sqlite } = createSqliteD1();
  const env = createEnv(db);
  seedActiveNodeAndUser(sqlite, {
    userId: 1,
    telegramId: 100101,
    subId: 1,
    connectCode: '48291034',
    token: 'sentra_tok_dedup_1',
    maxDevices: 2,
  });

  const hwId = 'win-11112222333344445555666677778888';

  // 1st connect on v1.0.16
  const req1 = new Request('https://pol.cyberservice.sbs/api/v1/client/config', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'X-Sentra-Client': 'SentraVPN/1.0.16',
      'X-Device-Id': hwId,
      'X-Device-Name': 'PARSA-LAPTOP',
      'X-App-Version': '1.0.16',
    },
    body: JSON.stringify({ connect_code: '48291034', mode: 'web_browsing' }),
  });
  const res1 = await worker.fetch(req1, env, dummyCtx);
  assert.equal(res1.status, 200);

  // 2nd connect from SAME physical machine after reinstall/upgrade to v1.0.17 with renamed PC
  const req2 = new Request('https://pol.cyberservice.sbs/api/v1/client/config', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'X-Sentra-Client': 'SentraVPN/1.0.17',
      'X-Device-Id': hwId,
      'X-Device-Name': 'PARSA-WORKSTATION',
      'X-App-Version': '1.0.17',
    },
    body: JSON.stringify({ connect_code: '48291034', mode: 'web_browsing' }),
  });
  const res2 = await worker.fetch(req2, env, dummyCtx);
  assert.equal(res2.status, 200);

  const devices = await listSubscriptionDevices(db, 1);
  assert.equal(devices.length, 1, 'Reconnecting with same hardware device_id must NOT create duplicate rows');
  assert.equal(devices[0]?.device_id, hwId);
  assert.equal(devices[0]?.device_name, 'PARSA-WORKSTATION');
  assert.equal(devices[0]?.app_version, '1.0.17');
  assert.equal(devices[0]?.os, 'windows');
});

test('auto-prunes stale legacy slots (<= 1.0.15) on upgrade and enforces limit for distinct hardware devices', async () => {
  resetAllWorkerCachesForTests();
  const { db, sqlite } = createSqliteD1();
  const env = createEnv(db);
  seedActiveNodeAndUser(sqlite, {
    userId: 2,
    telegramId: 100102,
    subId: 2,
    connectCode: '55112233',
    token: 'sentra_tok_prune_2',
    maxDevices: 2,
  });

  // Seed 2 legacy random device slots from v1.0.15 (filling max_concurrent_devices = 2)
  sqlite
    .prepare(
      `INSERT INTO device_sessions (subscription_id, device_identifier, device_name, os, client_version, app_version, is_active, last_seen_at)
       VALUES
         (2, 'sentra-pc-legacy-aaa', 'Windows PC', 'windows', '1.0.15', '1.0.15', 1, '2026-01-01 10:00:00'),
         (2, 'sentra-pc-legacy-bbb', 'Windows PC', 'windows', '1.0.14', '1.0.14', 1, '2026-01-02 10:00:00')`
    )
    .run();

  // Upgrading user connects with deterministic Windows hardware ID -> must auto-prune oldest legacy row and succeed!
  const hwWin = 'win-aaaa1111bbbb2222cccc3333dddd4444';
  const resUpgrade = await worker.fetch(
    new Request('https://pol.cyberservice.sbs/api/v1/client/config', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Sentra-Client': 'SentraVPN/1.0.16',
        'X-Device-Id': hwWin,
        'X-Device-Name': 'DESKTOP-MAIN',
        'X-App-Version': '1.0.16',
      },
      body: JSON.stringify({ connect_code: '55112233', mode: 'web_browsing' }),
    }),
    env,
    dummyCtx
  );
  assert.equal(resUpgrade.status, 200);

  // Second real device (Android hardware ID) connects -> prunes remaining legacy slot and succeeds!
  const hwAndroid = 'and-eeee5555ffff66667777888899990000';
  const resAndroid = await worker.fetch(
    new Request('https://pol.cyberservice.sbs/api/v1/client/config', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Sentra-Client': 'SentraVPN/1.0.16',
        'X-Device-Id': hwAndroid,
        'X-Device-Name': 'Samsung SM-S928B',
        'X-App-Version': '1.0.16',
      },
      body: JSON.stringify({ connect_code: '55112233', mode: 'web_browsing' }),
    }),
    env,
    dummyCtx
  );
  assert.equal(resAndroid.status, 200);

  // Third distinct hardware device exceeds max_concurrent_devices (2) with zero legacy rows left -> must return 403 MAX_DEVICES_REACHED
  const hwThird = 'win-99998888777766665555444433332222';
  const resThird = await worker.fetch(
    new Request('https://pol.cyberservice.sbs/api/v1/client/config', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Sentra-Client': 'SentraVPN/1.0.16',
        'X-Device-Id': hwThird,
        'X-Device-Name': 'OTHER-LAPTOP',
        'X-App-Version': '1.0.16',
      },
      body: JSON.stringify({ connect_code: '55112233', mode: 'web_browsing' }),
    }),
    env,
    dummyCtx
  );
  assert.equal(resThird.status, 403);
  const thirdBody = (await resThird.json()) as { code?: string; max_concurrent_devices?: number };
  assert.equal(thirdBody.code, 'MAX_DEVICES_REACHED');
  assert.equal(thirdBody.max_concurrent_devices, 2);
});

test('explicit legacy cleanup helper and internal endpoint prune stale legacy duplicates', async () => {
  resetAllWorkerCachesForTests();
  const { db, sqlite } = createSqliteD1();
  const env = createEnv(db);
  seedActiveNodeAndUser(sqlite, {
    userId: 3,
    telegramId: 100103,
    subId: 3,
    connectCode: '66223344',
    token: 'sentra_tok_cleanup_3',
    maxDevices: 3,
  });

  sqlite
    .prepare(
      `INSERT INTO device_sessions (subscription_id, device_identifier, device_name, os, client_version, app_version, is_active, last_seen_at)
       VALUES
         (3, 'sentra-pc-old-1', 'Windows PC', 'windows', '1.0.15', '1.0.15', 1, '2026-01-01 10:00:00'),
         (3, 'sentra-pc-old-2', 'Windows PC', 'windows', '1.0.15', '1.0.15', 1, '2026-01-02 10:00:00'),
         (3, 'win-abcdef0123456789abcdef0123456789', 'OFFICE-PC', 'windows', '1.0.16', '1.0.16', 1, '2026-01-03 10:00:00')`
    )
    .run();

  // Unauthorized internal cleanup rejected
  const unauthRes = await worker.fetch(
    new Request('https://pol.cyberservice.sbs/api/v1/internal/devices/cleanup-legacy', {
      method: 'POST',
    }),
    env,
    dummyCtx
  );
  assert.equal(unauthRes.status, 401);

  // Authorized internal cleanup removes both legacy rows, leaving the persistent hardware device intact
  const okRes = await worker.fetch(
    new Request('https://pol.cyberservice.sbs/api/v1/internal/devices/cleanup-legacy', {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${QUALITY_SECRET}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ subscription_id: 3 }),
    }),
    env,
    dummyCtx
  );
  assert.equal(okRes.status, 200);
  const body = (await okRes.json()) as { removed_count: number; affected_subscriptions: number };
  assert.equal(body.removed_count, 2);
  assert.equal(body.affected_subscriptions, 1);

  const remaining = await listSubscriptionDevices(db, 3);
  assert.equal(remaining.length, 1);
  assert.equal(remaining[0]?.device_id, 'win-abcdef0123456789abcdef0123456789');

  // Direct helper call on clean table removes 0
  const secondCleanup = await cleanupStaleLegacyDevices(db, 3);
  assert.equal(secondCleanup.removedCount, 0);
});

test('Mini App reset devices enforces 24h cooldown & ownership for regular users and allows unlimited resets for admins', async () => {
  resetAllWorkerCachesForTests();
  const { db, sqlite } = createSqliteD1();
  const env = createEnv(db);

  // Regular user (tg 200201) + Admin user (tg 900001 matches ADMIN_CHAT_ID)
  seedActiveNodeAndUser(sqlite, {
    userId: 10,
    telegramId: 200201,
    role: 'user',
    subId: 10,
    connectCode: '77118822',
    token: 'sentra_tok_user_10',
    maxDevices: 3,
  });
  seedActiveNodeAndUser(sqlite, {
    userId: 11,
    telegramId: 900001,
    role: 'admin',
    subId: 11,
    connectCode: '88229933',
    token: 'sentra_tok_admin_11',
    maxDevices: 3,
  });

  sqlite
    .prepare(
      `INSERT INTO device_sessions (subscription_id, device_identifier, device_name, os, client_version, app_version, is_active)
       VALUES
         (10, 'win-11111111111111111111111111111111', 'USER-PC', 'windows', '1.0.16', '1.0.16', 1),
         (11, 'and-22222222222222222222222222222222', 'ADMIN-PHONE', 'android', '1.0.16', '1.0.16', 1)`
    )
    .run();

  const nowSec = Math.floor(Date.now() / 1000);
  const userInitData = await signTelegramInitDataForTests(
    {
      auth_date: String(nowSec),
      user: JSON.stringify({ id: 200201, first_name: 'Regular', username: 'reg_user' }),
    },
    BOT_TOKEN
  );
  const adminInitData = await signTelegramInitDataForTests(
    {
      auth_date: String(nowSec),
      user: JSON.stringify({ id: 900001, first_name: 'Admin', username: 'sentra_admin' }),
    },
    BOT_TOKEN
  );

  // 0. Unauthenticated request rejected
  const unauthReset = await worker.fetch(
    new Request('https://pol.cyberservice.sbs/api/v1/miniapp/devices/reset', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({}),
    }),
    env,
    dummyCtx
  );
  assert.equal(unauthReset.status, 401);

  // 1. Mini App /me includes active devices & can_reset=true
  const meRes = await worker.fetch(
    new Request('https://pol.cyberservice.sbs/api/v1/miniapp/me', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Telegram-Init-Data': userInitData,
      },
      body: JSON.stringify({}),
    }),
    env,
    dummyCtx
  );
  assert.equal(meRes.status, 200);
  const meJson = (await meRes.json()) as {
    devices: { active_count: number; can_reset: boolean; items: Array<{ device_name: string }> };
  };
  assert.equal(meJson.devices.active_count, 1);
  assert.equal(meJson.devices.can_reset, true);
  assert.equal(meJson.devices.items[0]?.device_name, 'USER-PC');

  // 2. Regular user CANNOT reset admin's subscription (ownership enforcement)
  const crossReset = await worker.fetch(
    new Request('https://pol.cyberservice.sbs/api/v1/miniapp/devices/reset', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Telegram-Init-Data': userInitData,
      },
      body: JSON.stringify({ target_subscription_id: 11 }),
    }),
    env,
    dummyCtx
  );
  assert.equal(crossReset.status, 403);

  // 3. Regular user resets own devices -> succeeds (removed_count = 1)
  const firstReset = await worker.fetch(
    new Request('https://pol.cyberservice.sbs/api/v1/miniapp/devices/reset', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Telegram-Init-Data': userInitData,
      },
      body: JSON.stringify({}),
    }),
    env,
    dummyCtx
  );
  assert.equal(firstReset.status, 200);
  const firstJson = (await firstReset.json()) as {
    success: boolean;
    removed_count: number;
    can_reset: boolean;
  };
  assert.equal(firstJson.success, true);
  assert.equal(firstJson.removed_count, 1);
  assert.equal(firstJson.can_reset, false);
  assert.equal((await listSubscriptionDevices(db, 10)).length, 0);

  // 4. Regular user tries resetting again immediately -> blocked by 24h cooldown (429)
  const secondReset = await worker.fetch(
    new Request('https://pol.cyberservice.sbs/api/v1/miniapp/devices/reset', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Telegram-Init-Data': userInitData,
      },
      body: JSON.stringify({}),
    }),
    env,
    dummyCtx
  );
  assert.equal(secondReset.status, 429);
  const secondJson = (await secondReset.json()) as {
    code: string;
    cooldown_remaining_seconds: number;
  };
  assert.equal(secondJson.code, 'RESET_COOLDOWN_ACTIVE');
  assert.ok(secondJson.cooldown_remaining_seconds > 23 * 3600);

  // 5. Admin can reset their own subscription repeatedly with ZERO cooldown
  const adminReset1 = await worker.fetch(
    new Request('https://pol.cyberservice.sbs/api/v1/miniapp/devices/reset', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'CF-Connecting-IP': '203.0.113.20',
        'X-Telegram-Init-Data': adminInitData,
      },
      body: JSON.stringify({}),
    }),
    env,
    dummyCtx
  );
  assert.equal(adminReset1.status, 200);
  const adminJson1 = (await adminReset1.json()) as {
    removed_count: number;
    is_admin_bypass: boolean;
    can_reset: boolean;
  };
  assert.equal(adminJson1.removed_count, 1);
  assert.equal(adminJson1.is_admin_bypass, true);
  assert.equal(adminJson1.can_reset, true);

  const adminReset2 = await worker.fetch(
    new Request('https://pol.cyberservice.sbs/api/v1/miniapp/devices/reset', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'CF-Connecting-IP': '203.0.113.20',
        'X-Telegram-Init-Data': adminInitData,
      },
      body: JSON.stringify({}),
    }),
    env,
    dummyCtx
  );
  assert.equal(adminReset2.status, 200);

  // 6. Admin can also reset regular user's subscription even while regular user is on cooldown!
  sqlite
    .prepare(
      `INSERT INTO device_sessions (subscription_id, device_identifier, device_name, os, client_version, app_version, is_active)
       VALUES (10, 'and-33333333333333333333333333333333', 'USER-NEW-PHONE', 'android', '1.0.16', '1.0.16', 1)`
    )
    .run();

  const adminResetUser = await worker.fetch(
    new Request('https://pol.cyberservice.sbs/api/v1/miniapp/devices/reset', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'CF-Connecting-IP': '203.0.113.20',
        'X-Telegram-Init-Data': adminInitData,
      },
      body: JSON.stringify({ target_subscription_id: 10 }),
    }),
    env,
    dummyCtx
  );
  assert.equal(adminResetUser.status, 200);
  const adminResetUserJson = (await adminResetUser.json()) as { removed_count: number };
  assert.equal(adminResetUserJson.removed_count, 1);
  assert.equal((await listSubscriptionDevices(db, 10)).length, 0);
});

test('Telegram Bot user_reset_devices and adm_sub_reset_devices_ callbacks work with proper cooldown & admin bypass', async () => {
  resetAllWorkerCachesForTests();
  const { db, sqlite } = createSqliteD1();
  const env = createEnv(db);

  seedActiveNodeAndUser(sqlite, {
    userId: 20,
    telegramId: 300301,
    role: 'user',
    subId: 20,
    connectCode: '44556677',
    token: 'sentra_tok_tg_20',
    maxDevices: 3,
  });
  seedActiveNodeAndUser(sqlite, {
    userId: 21,
    telegramId: 900001,
    role: 'admin',
    subId: 21,
    connectCode: '44556688',
    token: 'sentra_tok_tg_21',
    maxDevices: 3,
  });

  sqlite
    .prepare(
      `INSERT INTO device_sessions (subscription_id, device_identifier, device_name, os, client_version, app_version, is_active)
       VALUES (20, 'win-44444444444444444444444444444444', 'TG-USER-PC', 'windows', '1.0.16', '1.0.16', 1)`
    )
    .run();

  const sentMessages: Array<{ url: string; body: Record<string, unknown> }> = [];
  const originalFetch = globalThis.fetch;
  globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const urlStr = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
    if (urlStr.startsWith('https://api.telegram.org/')) {
      let parsedBody: Record<string, unknown> = {};
      if (typeof init?.body === 'string') {
        try {
          parsedBody = JSON.parse(init.body) as Record<string, unknown>;
        } catch {
          parsedBody = {};
        }
      }
      sentMessages.push({ url: urlStr, body: parsedBody });
      return new Response(JSON.stringify({ ok: true, result: { message_id: 999 } }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    }
    return originalFetch(input, init);
  }) as typeof fetch;

  try {
    // 1. User clicks 🔄 بازنشانی دستگاه‌ها (user_reset_devices) -> clears device
    const res1 = await worker.fetch(
      new Request('https://pol.cyberservice.sbs/api/v1/telegram/webhook', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          update_id: 1,
          callback_query: {
            id: 'cb-1',
            from: { id: 300301, first_name: 'Ali' },
            message: { message_id: 10, chat: { id: 300301, type: 'private' } },
            data: 'user_reset_devices',
          },
        }),
      }),
      env,
      dummyCtx
    );
    assert.equal(res1.status, 200);
    assert.equal((await listSubscriptionDevices(db, 20)).length, 0);

    // 2. User clicks again immediately -> receives 24h cooldown message
    sentMessages.length = 0;
    const res2 = await worker.fetch(
      new Request('https://pol.cyberservice.sbs/api/v1/telegram/webhook', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          update_id: 2,
          callback_query: {
            id: 'cb-2',
            from: { id: 300301, first_name: 'Ali' },
            message: { message_id: 10, chat: { id: 300301, type: 'private' } },
            data: 'user_reset_devices',
          },
        }),
      }),
      env,
      dummyCtx
    );
    assert.equal(res2.status, 200);
    assert.ok(
      sentMessages.some((m) => String(m.body.text || '').includes('هر ۲۴ ساعت یک‌بار')),
      'Expected Telegram bot to inform regular user about 24h reset cooldown'
    );

    // 3. Re-add a device to sub 20, then Admin clicks adm_sub_reset_devices_20 -> clears immediately
    sqlite
      .prepare(
        `INSERT INTO device_sessions (subscription_id, device_identifier, device_name, os, client_version, app_version, is_active)
         VALUES (20, 'and-55555555555555555555555555555555', 'TG-USER-PHONE', 'android', '1.0.16', '1.0.16', 1)`
      )
      .run();

    sentMessages.length = 0;
    const res3 = await worker.fetch(
      new Request('https://pol.cyberservice.sbs/api/v1/telegram/webhook', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          update_id: 3,
          callback_query: {
            id: 'cb-3',
            from: { id: 900001, first_name: 'Admin' },
            message: { message_id: 20, chat: { id: 900001, type: 'private' } },
            data: 'adm_sub_reset_devices_20',
          },
        }),
      }),
      env,
      dummyCtx
    );
    assert.equal(res3.status, 200);
    assert.equal((await listSubscriptionDevices(db, 20)).length, 0);
    assert.ok(
      sentMessages.some((m) => String(m.body.text || '').includes('بدون محدودیت زمانی ادمین')),
      'Expected admin reset confirmation message'
    );
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test('POST /api/v1/client/devices/remove supports Bearer token, 8-digit Sentra Lite code, enforces ownership, and allows GitHub Pages CORS', async () => {
  resetAllWorkerCachesForTests();
  const { db, sqlite } = createSqliteD1();
  const env = createEnv(db);

  seedActiveNodeAndUser(sqlite, {
    userId: 30,
    telegramId: 400401,
    role: 'user',
    subId: 30,
    connectCode: '48291034',
    token: 'sentra_tok_owner_30',
    maxDevices: 3,
  });
  seedActiveNodeAndUser(sqlite, {
    userId: 31,
    telegramId: 400402,
    role: 'user',
    subId: 31,
    connectCode: '91827364',
    token: 'sentra_tok_other_31',
    maxDevices: 3,
  });

  sqlite
    .prepare(
      `INSERT INTO device_sessions (subscription_id, device_identifier, device_name, os, client_version, app_version, is_active)
       VALUES
         (30, 'win-owner-device-1', 'OWNER-PC-1', 'windows', '1.0.15', '1.0.15', 1),
         (30, 'and-owner-device-2', 'OWNER-PHONE-2', 'android', '1.0.16', '1.0.16', 1),
         (30, 'web-owner-device-3', 'Web Browser', 'web', '1.0.16', '1.0.16', 1),
         (31, 'win-other-user-99', 'OTHER-USER-PC', 'windows', '1.0.16', '1.0.16', 1)`
    )
    .run();

  // 1. CORS preflight from GitHub Pages (https://illidan904.github.io) succeeds
  const corsPreflight = await worker.fetch(
    new Request('https://pol.cyberservice.sbs/api/v1/client/devices/remove', {
      method: 'OPTIONS',
      headers: {
        Origin: 'https://illidan904.github.io',
        'Access-Control-Request-Method': 'POST',
        'Access-Control-Request-Headers': 'Content-Type, Authorization, X-Sentra-Client, X-Connect-Code',
      },
    }),
    env,
    dummyCtx
  );
  assert.equal(corsPreflight.status, 204);
  assert.equal(corsPreflight.headers.get('Access-Control-Allow-Origin'), 'https://illidan904.github.io');

  // 2. Missing credentials rejected with 401
  const missingCredsRes = await worker.fetch(
    new Request('https://pol.cyberservice.sbs/api/v1/client/devices/remove', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ device_id: 'win-owner-device-1' }),
    }),
    env,
    dummyCtx
  );
  assert.equal(missingCredsRes.status, 401);

  // 3. Sentra Lite (8-digit Persian subscription_code in body, no Bearer token) removes owned device
  const liteRemoveRes = await worker.fetch(
    new Request('https://pol.cyberservice.sbs/api/v1/client/devices/remove', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: 'https://illidan904.github.io',
      },
      body: JSON.stringify({
        subscription_code: '۴۸۲۹-۱۰۳۴',
        device_id: 'win-owner-device-1',
      }),
    }),
    env,
    dummyCtx
  );
  assert.equal(liteRemoveRes.status, 200);
  assert.equal(liteRemoveRes.headers.get('Access-Control-Allow-Origin'), 'https://illidan904.github.io');
  const liteJson = (await liteRemoveRes.json()) as {
    success: boolean;
    removed_device_id: string;
    active_count: number;
    max_concurrent_devices: number;
    devices: Array<{ device_id: string }>;
  };
  assert.equal(liteJson.success, true);
  assert.equal(liteJson.removed_device_id, 'win-owner-device-1');
  assert.equal(liteJson.active_count, 2);
  assert.equal(liteJson.devices.length, 2);
  assert.equal(
    liteJson.devices.some((d) => d.device_id === 'win-owner-device-1'),
    false
  );

  // 4. Cannot remove a device belonging to a DIFFERENT subscription (403 DEVICE_OWNERSHIP_MISMATCH)
  const crossRemoveRes = await worker.fetch(
    new Request('https://pol.cyberservice.sbs/api/v1/client/devices/remove', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: 'Bearer sentra_tok_owner_30',
      },
      body: JSON.stringify({
        subscription_code: '48291034',
        target_device_id: 'win-other-user-99',
      }),
    }),
    env,
    dummyCtx
  );
  assert.equal(crossRemoveRes.status, 403);
  const crossJson = (await crossRemoveRes.json()) as { success: boolean; code: string };
  assert.equal(crossJson.success, false);
  assert.equal(crossJson.code, 'DEVICE_OWNERSHIP_MISMATCH');
  assert.equal((await listSubscriptionDevices(db, 31)).length, 1);

  // 5. Authorization: Bearer <token> removes second owned device
  const bearerRemoveRes = await worker.fetch(
    new Request('https://pol.cyberservice.sbs/api/v1/client/devices/remove', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: 'Bearer sentra_tok_owner_30',
      },
      body: JSON.stringify({ device_id: 'and-owner-device-2' }),
    }),
    env,
    dummyCtx
  );
  assert.equal(bearerRemoveRes.status, 200);
  const bearerJson = (await bearerRemoveRes.json()) as {
    success: boolean;
    active_count: number;
    devices: Array<{ device_id: string }>;
  };
  assert.equal(bearerJson.active_count, 1);
  assert.deepEqual(
    bearerJson.devices.map((d) => d.device_id),
    ['web-owner-device-3']
  );

  // 6. Legacy v1.0.15 query ?token=... removes third owned device
  const legacyQueryRes = await worker.fetch(
    new Request('https://pol.cyberservice.sbs/api/v1/client/devices/remove?token=sentra_tok_owner_30', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ device_id: 'web-owner-device-3' }),
    }),
    env,
    dummyCtx
  );
  assert.equal(legacyQueryRes.status, 200);
  assert.equal((await listSubscriptionDevices(db, 30)).length, 0);

  // 7. Removing already-deleted / unknown device returns 404 DEVICE_NOT_FOUND
  const missingDevRes = await worker.fetch(
    new Request('https://pol.cyberservice.sbs/api/v1/client/devices/remove', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: 'Bearer sentra_tok_owner_30',
      },
      body: JSON.stringify({ device_id: 'web-owner-device-3' }),
    }),
    env,
    dummyCtx
  );
  assert.equal(missingDevRes.status, 404);
});

test('Auth routes emit structured error codes alongside localized messages', async () => {
  resetAllWorkerCachesForTests();
  const { db } = createSqliteD1();
  const env = createEnv(db);

  const badFormatRes = await worker.fetch(
    new Request('https://pol.cyberservice.sbs/api/v1/auth/code-login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ code: 'abc' }),
    }),
    env,
    dummyCtx
  );
  assert.equal(badFormatRes.status, 400);
  const badFormatJson = (await badFormatRes.json()) as { success: boolean; code: string };
  assert.equal(badFormatJson.success, false);
  assert.equal(badFormatJson.code, 'INVALID_CONNECT_CODE');

  const expiredCodeRes = await worker.fetch(
    new Request('https://pol.cyberservice.sbs/api/v1/auth/code-login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ code: '99998888' }),
    }),
    env,
    dummyCtx
  );
  assert.equal(expiredCodeRes.status, 401);
  const expiredJson = (await expiredCodeRes.json()) as { success: boolean; code: string };
  assert.equal(expiredJson.success, false);
  assert.equal(expiredJson.code, 'EXPIRED_CONNECT_CODE');

  const badLoginRes = await worker.fetch(
    new Request('https://pol.cyberservice.sbs/api/v1/auth/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: 'no_such_user', password: 'wrongpassword' }),
    }),
    env,
    dummyCtx
  );
  assert.equal(badLoginRes.status, 401);
  const badLoginJson = (await badLoginRes.json()) as { success: boolean; code: string };
  assert.equal(badLoginJson.success, false);
  assert.equal(badLoginJson.code, 'INVALID_CREDENTIALS');
});

test('POST /api/v1/auth/code-login bypasses Telegram 2FA only when valid X-QA-Bypass-Secret matches QA_BYPASS_SECRET', async () => {
  resetAllWorkerCachesForTests();
  const { db, sqlite } = createSqliteD1();
  const originalFetch = globalThis.fetch;
  globalThis.fetch = async () =>
    new Response(JSON.stringify({ ok: true, result: { message_id: 777 } }), {
      status: 200,
      headers: { 'Content-Type': 'application/json' },
    });

  try {
    sqlite
      .prepare(
        `INSERT INTO users (id, user_uuid, telegram_id, username, first_name, role, status)
         VALUES (101, 'qa-uuid-101', 99887766, 'qa_tester', 'QA', 'user', 'active'),
                (102, 'user-uuid-102', 55443322, 'normal_user', 'Normal', 'user', 'active')`
      )
      .run();
    sqlite
      .prepare(
        `INSERT INTO subscriptions (id, user_id, tier, plan_tier, connect_code, token, status, traffic_limit_bytes, max_concurrent_devices, starts_at, expires_at)
         VALUES (201, 101, 'Sentra Pro', 'pro', '80281109', 'sentra_qa_tok_101', 'active', 10737418240, 5, '2025-01-01T00:00:00Z', '2099-01-01T00:00:00Z'),
                (202, 102, 'Sentra Pro', 'pro', '11223344', 'sentra_usr_tok_102', 'active', 10737418240, 5, '2025-01-01T00:00:00Z', '2099-01-01T00:00:00Z')`
      )
      .run();

    const env: Env = {
      ...createEnv(db),
      QA_BYPASS_SECRET: 'super-secret-qa-bypass-header',
      SENTRA_TEST_CODE: '80281109',
    };

    // 1. CORS OPTIONS preflight permits X-QA-Bypass-Secret and all client compatibility headers from GitHub Pages origin
    const requiredLoginHeaders = [
      'Content-Type',
      'X-Sentra-Client',
      'X-Client-Version',
      'X-App-Version',
      'X-Supported-Protocols',
      'X-Device-Id',
      'X-Device-Name',
      'X-QA-Bypass-Secret',
    ];
    const preflight = await worker.fetch(
      new Request('https://pol.cyberservice.sbs/api/auth/login', {
        method: 'OPTIONS',
        headers: {
          Origin: 'https://illidan904.github.io',
          'Access-Control-Request-Method': 'POST',
          'Access-Control-Request-Headers': requiredLoginHeaders.join(', '),
        },
      }),
      env,
      dummyCtx
    );
    assert.equal(preflight.status, 204);
    assert.equal(
      preflight.headers.get('Access-Control-Allow-Origin'),
      'https://illidan904.github.io'
    );
    const allowedHeadersLower = new Set(
      (preflight.headers.get('Access-Control-Allow-Headers') || '')
        .split(',')
        .map((h) => h.trim().toLowerCase())
    );
    for (const reqHeader of requiredLoginHeaders) {
      assert.ok(
        allowedHeadersLower.has(reqHeader.toLowerCase()),
        `Expected Access-Control-Allow-Headers to allow ${reqHeader}`
      );
    }

    // 1b. End-to-end POST /api/auth/login with GitHub Pages Origin + compatibility headers + QA bypass succeeds
    const webQaLoginRes = await worker.fetch(
      new Request('https://pol.cyberservice.sbs/api/auth/login', {
        method: 'POST',
        headers: {
          Origin: 'https://illidan904.github.io',
          'Content-Type': 'application/json',
          'X-Sentra-Client': 'SentraVPN/1.0.27',
          'X-Client-Version': '1.0.27',
          'X-App-Version': '1.0.27',
          'X-Supported-Protocols': 'vless,vmess,trojan,ss,hy2,tuic',
          'X-Device-Id': 'pw-qa-browser-01',
          'X-Device-Name': 'Chromium QA',
          'X-QA-Bypass-Secret': 'super-secret-qa-bypass-header',
        },
        body: JSON.stringify({ connect_code: '80281109', code: '80281109' }),
      }),
      env,
      dummyCtx
    );
    assert.equal(webQaLoginRes.status, 200);
    assert.equal(
      webQaLoginRes.headers.get('Access-Control-Allow-Origin'),
      'https://illidan904.github.io'
    );
    const webQaLoginJson = (await webQaLoginRes.json()) as {
      success: boolean;
      requires_2fa: boolean;
      access_token?: string;
    };
    assert.equal(webQaLoginJson.success, true);
    assert.equal(webQaLoginJson.requires_2fa, false);
    assert.equal(webQaLoginJson.access_token, 'jwt_sentra_sentra_qa_tok_101');

    // 2. Without X-QA-Bypass-Secret, even SENTRA_TEST_CODE strictly requires Telegram 2FA
    const noHeaderRes = await worker.fetch(
      new Request('https://pol.cyberservice.sbs/api/v1/auth/code-login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-Device-Id': 'pw-qa-dev-01' },
        body: JSON.stringify({ code: '80281109' }),
      }),
      env,
      dummyCtx
    );
    assert.equal(noHeaderRes.status, 200);
    const noHeaderJson = (await noHeaderRes.json()) as { requires_2fa?: boolean; status?: string };
    assert.equal(noHeaderJson.requires_2fa, true);
    assert.equal(noHeaderJson.status, 'pending');

    // 3. With wrong X-QA-Bypass-Secret, Telegram 2FA is still strictly enforced
    const wrongHeaderRes = await worker.fetch(
      new Request('https://pol.cyberservice.sbs/api/v1/auth/code-login', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Device-Id': 'pw-qa-dev-01',
          'X-QA-Bypass-Secret': 'wrong-secret',
        },
        body: JSON.stringify({ code: '80281109' }),
      }),
      env,
      dummyCtx
    );
    const wrongHeaderJson = (await wrongHeaderRes.json()) as { requires_2fa?: boolean };
    assert.equal(wrongHeaderJson.requires_2fa, true);

    // 4. With valid X-QA-Bypass-Secret on a non-test code, Telegram 2FA is still strictly enforced
    const otherUserRes = await worker.fetch(
      new Request('https://pol.cyberservice.sbs/api/v1/auth/code-login', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Device-Id': 'pw-qa-dev-01',
          'X-QA-Bypass-Secret': 'super-secret-qa-bypass-header',
        },
        body: JSON.stringify({ code: '11223344' }),
      }),
      env,
      dummyCtx
    );
    const otherUserJson = (await otherUserRes.json()) as { requires_2fa?: boolean };
    assert.equal(otherUserJson.requires_2fa, true);

    // 5. Valid X-QA-Bypass-Secret + SENTRA_TEST_CODE issues session directly
    const bypassRes = await worker.fetch(
      new Request('https://pol.cyberservice.sbs/api/v1/auth/code-login', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Device-Id': 'pw-qa-dev-01',
          'X-QA-Bypass-Secret': 'super-secret-qa-bypass-header',
        },
        body: JSON.stringify({ code: '80281109' }),
      }),
      env,
      dummyCtx
    );
    assert.equal(bypassRes.status, 200);
    const bypassJson = (await bypassRes.json()) as {
      success: boolean;
      requires_2fa: boolean;
      access_token?: string;
      subscription?: { connect_code?: string };
    };
    assert.equal(bypassJson.success, true);
    assert.equal(bypassJson.requires_2fa, false);
    assert.equal(bypassJson.access_token, 'jwt_sentra_sentra_qa_tok_101');
    assert.equal(bypassJson.subscription?.connect_code, '80281109');
  } finally {
    globalThis.fetch = originalFetch;
    sqlite.close();
  }
});

test('POST /api/auth/login requires Telegram 2FA only once per web device_id and resets if revoked', async () => {
  resetAllWorkerCachesForTests();
  const { db, sqlite } = createSqliteD1();
  const originalFetch = globalThis.fetch;
  let telegramMessagesSent = 0;

  globalThis.fetch = (async (input: RequestInfo | URL) => {
    const urlStr = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
    if (urlStr.startsWith('https://api.telegram.org/')) {
      telegramMessagesSent += 1;
      return new Response(JSON.stringify({ ok: true, result: { message_id: 800 + telegramMessagesSent } }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    }
    return originalFetch(input);
  }) as typeof fetch;

  try {
    seedActiveNodeAndUser(sqlite, {
      userId: 501,
      telegramId: 77665544,
      role: 'user',
      subId: 501,
      connectCode: '31415926',
      token: 'sentra_tok_web_trusted_501',
      maxDevices: 3,
    });

    const env = createEnv(db);
    const webDevice1 = '550e8400-e29b-41d4-a716-446655440001';
    const webDevice2 = '550e8400-e29b-41d4-a716-446655440002';

    // 1. First login from untrusted webDevice1 must trigger Telegram 2FA
    const firstLoginRes = await worker.fetch(
      new Request('https://pol.cyberservice.sbs/api/auth/login', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'CF-Connecting-IP': '198.51.100.41',
        },
        body: JSON.stringify({
          code: '31415926',
          device_id: webDevice1,
          platform: 'web',
          user_agent: 'Mozilla/5.0 Chrome/126',
        }),
      }),
      env,
      dummyCtx
    );
    assert.equal(firstLoginRes.status, 200);
    const firstLoginJson = (await firstLoginRes.json()) as {
      requires_2fa?: boolean;
      status?: string;
      pending_login_id?: string;
    };
    assert.equal(firstLoginJson.requires_2fa, true);
    assert.equal(firstLoginJson.status, 'pending');
    assert.ok(firstLoginJson.pending_login_id);
    assert.equal(telegramMessagesSent, 1);

    // 2. Owner approves login request in Telegram webhook -> marks webDevice1 trusted
    const approveRes = await worker.fetch(
      new Request('https://pol.cyberservice.sbs/api/v1/telegram/webhook', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          update_id: 901,
          callback_query: {
            id: 'cb-approve-web-1',
            from: { id: 77665544, first_name: 'Owner' },
            message: { message_id: 801, chat: { id: 77665544, type: 'private' } },
            data: `approve_login:${firstLoginJson.pending_login_id}`,
          },
        }),
      }),
      env,
      dummyCtx
    );
    assert.equal(approveRes.status, 200);

    // 3. Client polls login-status -> gets approved session
    const statusRes = await worker.fetch(
      new Request(
        `https://pol.cyberservice.sbs/api/v1/auth/login-status?id=${encodeURIComponent(firstLoginJson.pending_login_id!)}`,
        {
          method: 'GET',
          headers: { 'X-Device-Id': webDevice1 },
        }
      ),
      env,
      dummyCtx
    );
    assert.equal(statusRes.status, 200);
    const statusJson = (await statusRes.json()) as {
      status?: string;
      requires_2fa?: boolean;
      access_token?: string;
    };
    assert.equal(statusJson.status, 'approved');
    assert.equal(statusJson.access_token, 'jwt_sentra_sentra_tok_web_trusted_501');

    // Verify DB persisted is_trusted=1, platform='web', and subscription_code
    const trustedRow = sqlite
      .prepare('SELECT is_trusted, platform, subscription_code FROM device_sessions WHERE subscription_id = 501 AND device_identifier = ?')
      .get(webDevice1) as { is_trusted: number; platform: string; subscription_code: string } | undefined;
    assert.equal(trustedRow?.is_trusted, 1);
    assert.equal(trustedRow?.platform, 'web');
    assert.equal(trustedRow?.subscription_code, '31415926');

    // 4. Subsequent login from same webDevice1 (after Sign Out) signs in immediately with zero Telegram prompt
    const messagesBeforeSecond = telegramMessagesSent;
    const repeatLoginRes = await worker.fetch(
      new Request('https://pol.cyberservice.sbs/api/auth/login', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'CF-Connecting-IP': '198.51.100.41',
        },
        body: JSON.stringify({
          code: '31415926',
          device_id: webDevice1,
          platform: 'web',
        }),
      }),
      env,
      dummyCtx
    );
    assert.equal(repeatLoginRes.status, 200);
    const repeatJson = (await repeatLoginRes.json()) as {
      success?: boolean;
      requires_2fa?: boolean;
      trusted_device?: boolean;
      access_token?: string;
    };
    assert.equal(repeatJson.success, true);
    assert.equal(repeatJson.requires_2fa, false);
    assert.equal(repeatJson.trusted_device, true);
    assert.equal(repeatJson.access_token, 'jwt_sentra_sentra_tok_web_trusted_501');
    assert.equal(telegramMessagesSent, messagesBeforeSecond, 'Trusted web device must not re-send Telegram 2FA');

    // 5. Different device (webDevice2) MUST still trigger Telegram 2FA
    const secondDeviceRes = await worker.fetch(
      new Request('https://pol.cyberservice.sbs/api/auth/login', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'CF-Connecting-IP': '198.51.100.42',
        },
        body: JSON.stringify({
          code: '31415926',
          device_id: webDevice2,
          platform: 'web',
        }),
      }),
      env,
      dummyCtx
    );
    assert.equal(secondDeviceRes.status, 200);
    const secondDeviceJson = (await secondDeviceRes.json()) as { requires_2fa?: boolean };
    assert.equal(secondDeviceJson.requires_2fa, true);

    // 6. Revoking webDevice1 clears trust so future login prompts Telegram 2FA again
    const revokeRes = await worker.fetch(
      new Request('https://pol.cyberservice.sbs/api/v1/client/devices/remove', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: 'Bearer sentra_tok_web_trusted_501',
        },
        body: JSON.stringify({
          subscription_code: '31415926',
          device_id: webDevice1,
        }),
      }),
      env,
      dummyCtx
    );
    assert.equal(revokeRes.status, 200);

    const postRevokeLoginRes = await worker.fetch(
      new Request('https://pol.cyberservice.sbs/api/auth/login', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'CF-Connecting-IP': '198.51.100.43',
        },
        body: JSON.stringify({
          code: '31415926',
          device_id: webDevice1,
          platform: 'web',
        }),
      }),
      env,
      dummyCtx
    );
    assert.equal(postRevokeLoginRes.status, 200);
    const postRevokeJson = (await postRevokeLoginRes.json()) as {
      requires_2fa?: boolean;
      trusted_device?: boolean;
    };
    assert.equal(postRevokeJson.requires_2fa, true);
    assert.notEqual(postRevokeJson.trusted_device, true);
  } finally {
    globalThis.fetch = originalFetch;
    sqlite.close();
  }
});
