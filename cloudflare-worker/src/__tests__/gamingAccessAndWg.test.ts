import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { fileURLToPath } from 'node:url';
import { routeRequest } from '../routes.ts';
import {
  addWgGamingNode,
  isWgGamingEnabled,
  setWgGamingEnabled,
  toggleWgGamingNodeActive,
} from '../gamingAccess.ts';
import { handleTelegramWebhook } from '../telegramWebhook.ts';
import { resetKvL1CachesForTests } from '../kvCache.ts';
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
        if (typeof s.all === 'function') results.push(await s.all());
        else if (typeof s.run === 'function') results.push(await s.run());
      }
      return results;
    },
  } as unknown as D1Database;

  return { db, sqlite };
}

function attachCf(req: Request, cf: { asn?: number; asOrganization?: string; country?: string }): Request {
  Object.defineProperty(req, 'cf', { value: cf, configurable: true });
  return req;
}

function seedUserAndSub(
  sqlite: DatabaseSync,
  opts: {
    userId: number;
    telegramId: string;
    token: string;
    planTier?: 'free' | 'pro' | 'flow_plus';
    planType?: 'free' | 'gaming_dns' | 'pro' | 'flow_plus';
    trialStartedAt?: number | null;
    gamingDnsExpiresAt?: number | null;
  }
) {
  sqlite
    .prepare('INSERT INTO users (id, user_uuid, telegram_id, username, first_name) VALUES (?, ?, ?, ?, ?)')
    .run(opts.userId, `uuid-${opts.userId}`, Number(opts.telegramId), `user_${opts.userId}`, `User ${opts.userId}`);
  sqlite
    .prepare(
      `INSERT INTO subscriptions
       (user_id, token, tier, plan_tier, plan_type, status, max_concurrent_devices,
        expires_at, gaming_trial_started_at, gaming_dns_expires_at)
       VALUES (?, ?, ?, ?, ?, 'active', 2, '2030-01-01 00:00:00', ?, ?)`
    )
    .run(
      opts.userId,
      opts.token,
      opts.planTier === 'pro' ? 'Sentra Pro' : 'Sentra Lite',
      opts.planTier || 'free',
      opts.planType || (opts.planTier || 'free'),
      opts.trialStartedAt ?? null,
      opts.gamingDnsExpiresAt ?? null
    );
}

test('POST /api/gaming/activate-session starts 24h free trial, blocks expired trial with 403 + 80,000 Toman, and allows paid gaming_dns & pro', async () => {
  resetAllWorkerCachesForTests();
  resetKvL1CachesForTests();
  const { db, sqlite } = createSqliteD1Adapter();
  try {
    const env = { DB: db } as Env;
    const nowSec = Math.floor(Date.now() / 1000);

    seedUserAndSub(sqlite, {
      userId: 101,
      telegramId: '10101',
      token: 'free_new_token_1111',
      planTier: 'free',
    });
    seedUserAndSub(sqlite, {
      userId: 102,
      telegramId: '10202',
      token: 'free_exp_token_2222',
      planTier: 'free',
      trialStartedAt: nowSec - 90_000, // > 24h ago
    });
    seedUserAndSub(sqlite, {
      userId: 103,
      telegramId: '10303',
      token: 'gdns_paid_token_333',
      planTier: 'free',
      planType: 'gaming_dns',
      trialStartedAt: nowSec - 200_000,
      gamingDnsExpiresAt: nowSec + 15 * 86400,
    });
    seedUserAndSub(sqlite, {
      userId: 104,
      telegramId: '10404',
      token: 'pro_user_token_4444',
      planTier: 'pro',
      planType: 'pro',
    });

    // 1. New free user -> stamps trial and allows
    const r1 = await routeRequest(
      new Request('https://api.sentra.test/api/gaming/activate-session', {
        method: 'POST',
        headers: { Authorization: 'Bearer free_new_token_1111' },
      }),
      env
    );
    assert.equal(r1.status, 200);
    const d1 = (await r1.json()) as any;
    assert.equal(d1.success, true);
    assert.equal(d1.gaming_access.allowed, true);
    assert.equal(d1.trial_just_started, true);
    assert.equal(d1.gaming_access.access_source, 'free_trial_active');
    assert.ok(d1.gaming_access.gaming_trial_started_at > 0);

    // 2. Expired free user -> 403 GAMING_TRIAL_EXPIRED with 80,000 Toman price
    const r2 = await routeRequest(
      new Request('https://api.sentra.test/api/gaming/activate-session', {
        method: 'POST',
        headers: { Authorization: 'Bearer free_exp_token_2222' },
      }),
      env
    );
    assert.equal(r2.status, 403);
    const d2 = (await r2.json()) as any;
    assert.equal(d2.error, 'GAMING_TRIAL_EXPIRED');
    assert.equal(d2.price_toman, 80000);

    // 3. Standalone Gaming DNS subscriber -> allowed
    const r3 = await routeRequest(
      new Request('https://api.sentra.test/api/gaming/activate-session', {
        method: 'POST',
        headers: { Authorization: 'Bearer gdns_paid_token_333' },
      }),
      env
    );
    assert.equal(r3.status, 200);
    const d3 = (await r3.json()) as any;
    assert.equal(d3.gaming_access.access_source, 'gaming_dns');

    // 4. Pro subscriber -> allowed
    const r4 = await routeRequest(
      new Request('https://api.sentra.test/api/gaming/activate-session', {
        method: 'POST',
        headers: { Authorization: 'Bearer pro_user_token_4444' },
      }),
      env
    );
    assert.equal(r4.status, 200);
    const d4 = (await r4.json()) as any;
    assert.equal(d4.gaming_access.access_source, 'pro');
  } finally {
    sqlite.close();
  }
});

test('GET /api/gaming/wg-nodes is strictly locked by default (0 configs exposed) and unlocks with carrier MTU (1280/1380) when toggled ON', async () => {
  resetAllWorkerCachesForTests();
  resetKvL1CachesForTests();
  const { db, sqlite } = createSqliteD1Adapter();
  try {
    const env = { DB: db } as Env;
    const nowSec = Math.floor(Date.now() / 1000);

    seedUserAndSub(sqlite, {
      userId: 201,
      telegramId: '20101',
      token: 'wg_pro_token_111111',
      planTier: 'pro',
    });
    seedUserAndSub(sqlite, {
      userId: 202,
      telegramId: '20202',
      token: 'wg_exp_token_222222',
      planTier: 'free',
      trialStartedAt: nowSec - 100_000,
    });

    const added = await addWgGamingNode(db, {
      name: 'WG Bahrain Valorant',
      region: 'BH',
      endpoint: '185.10.20.30:51820',
      public_key: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=',
      private_key_or_template: 'BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=',
      allowed_ips: '0.0.0.0/0, ::/0',
      mtu: 1320,
      supported_games: 'valorant,cs2',
    });
    assert.equal(added.ok, true);

    // 1. Default flag is now true (unlocked by default under unified paid plan),
    //    and explicitly locking it by admin must still return 403 WG_GAMING_LOCKED with zero nodes leaked
    assert.equal(await isWgGamingEnabled(db), true);
    await setWgGamingEnabled(db, false);
    assert.equal(await isWgGamingEnabled(db), false);
    const lockedResp = await routeRequest(
      attachCf(
        new Request('https://api.sentra.test/api/gaming/wg-nodes?game_id=valorant', {
          headers: { Authorization: 'Bearer wg_pro_token_111111' },
        }),
        { asn: 197207 }
      ),
      env
    );
    assert.equal(lockedResp.status, 403);
    const lockedData = (await lockedResp.json()) as any;
    assert.equal(lockedData.error, 'WG_GAMING_LOCKED');
    assert.equal(lockedData.wg_gaming_enabled, false);
    assert.deepEqual(lockedData.nodes, []);

    // 2. Toggle ON -> Pro user gets active nodes with carrier MTU (1280 for MCI mobile, 1380 for Shatel fixed)
    await setWgGamingEnabled(db, true);
    assert.equal(await isWgGamingEnabled(db), true);

    const mciResp = await routeRequest(
      attachCf(
        new Request('https://api.sentra.test/api/gaming/wg-nodes?game_id=valorant', {
          headers: { Authorization: 'Bearer wg_pro_token_111111' },
        }),
        { asn: 197207 }
      ),
      env
    );
    assert.equal(mciResp.status, 200);
    const mciData = (await mciResp.json()) as any;
    assert.equal(mciData.wg_gaming_enabled, true);
    assert.equal(mciData.nodes.length, 1);
    assert.equal(mciData.nodes[0].recommended_mtu, 1280);

    const shatelResp = await routeRequest(
      attachCf(
        new Request('https://api.sentra.test/api/gaming/wg-nodes?game_id=valorant', {
          headers: { Authorization: 'Bearer wg_pro_token_111111' },
        }),
        { asn: 31549 }
      ),
      env
    );
    assert.equal(shatelResp.status, 200);
    const shatelData = (await shatelResp.json()) as any;
    assert.equal(shatelData.nodes[0].recommended_mtu, 1380);

    // 3. Expired free user is still denied even when WG is unlocked
    const expResp = await routeRequest(
      new Request('https://api.sentra.test/api/gaming/wg-nodes?game_id=valorant', {
        headers: { Authorization: 'Bearer wg_exp_token_222222' },
      }),
      env
    );
    assert.equal(expResp.status, 403);
    const expData = (await expResp.json()) as any;
    assert.equal(expData.error, 'GAMING_TRIAL_EXPIRED');
    assert.deepEqual(expData.nodes, []);

    // 4. Toggle node inactive -> hidden from client list
    if (added.ok) {
      const toggled = await toggleWgGamingNodeActive(db, added.node.id);
      assert.equal(toggled.is_active, 0);
      const emptyResp = await routeRequest(
        new Request('https://api.sentra.test/api/gaming/wg-nodes?game_id=valorant', {
          headers: { Authorization: 'Bearer wg_pro_token_111111' },
        }),
        env
      );
      const emptyData = (await emptyResp.json()) as any;
      assert.equal(emptyData.nodes.length, 0);
    }
  } finally {
    sqlite.close();
  }
});

test('Telegram admin_toggle_wg_gaming toggles flag and approve_pay for gaming_dns extends ONLY gaming_dns_expires_at (not Pro VPN)', async () => {
  resetAllWorkerCachesForTests();
  resetKvL1CachesForTests();
  const { db, sqlite } = createSqliteD1Adapter();
  const originalFetch = globalThis.fetch;

  try {
    globalThis.fetch = (async () =>
      new Response(JSON.stringify({ ok: true, result: { message_id: 1 } }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      })) as typeof fetch;

    const env = {
      DB: db,
      TELEGRAM_BOT_TOKEN: '123456:TEST_TOKEN',
      ADMIN_TELEGRAM_ID: '999000',
    } as Env;

    seedUserAndSub(sqlite, {
      userId: 301,
      telegramId: '30101',
      token: 'tg_buyer_token_1111',
      planTier: 'free',
      planType: 'free',
    });

    // Seed pending 80,000 Toman gaming_dns receipt
    sqlite
      .prepare(
        `INSERT INTO payments (id, user_id, plan, amount, receipt_file_id, status)
         VALUES (77, 301, 'gaming_dns', 80000, 'file_receipt_77', 'pending')`
      )
      .run();

    // 1. Admin taps `admin_toggle_wg_gaming` -> toggles global flag (unlocked by default -> locked)
    assert.equal(await isWgGamingEnabled(db), true);
    const toggleRes = await handleTelegramWebhook(
      new Request('https://api.sentra.test/telegram/webhook', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          callback_query: {
            id: 'cb_wg_1',
            from: { id: 999000, first_name: 'Admin' },
            message: { message_id: 10, chat: { id: 999000, type: 'private' } },
            data: 'admin_toggle_wg_gaming',
          },
        }),
      }),
      env
    );
    assert.equal(toggleRes.status, 200);
    assert.equal(await isWgGamingEnabled(db), false);

    // 2. Admin approves payment #77 (gaming_dns)
    const approveRes = await handleTelegramWebhook(
      new Request('https://api.sentra.test/telegram/webhook', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          callback_query: {
            id: 'cb_pay_77',
            from: { id: 999000, first_name: 'Admin' },
            message: { message_id: 11, chat: { id: 999000, type: 'private' } },
            data: 'approve_pay:77',
          },
        }),
      }),
      env
    );
    assert.equal(approveRes.status, 200);

    const subAfter = sqlite
      .prepare(
        'SELECT plan_tier, plan_type, gaming_dns_expires_at FROM subscriptions WHERE user_id = 301'
      )
      .get() as { plan_tier: string; plan_type: string; gaming_dns_expires_at: number | null };
    const nowSec = Math.floor(Date.now() / 1000);

    // Must NOT unlock Pro VPN nodes, must extend gaming_dns_expires_at by ~30 days
    assert.equal(subAfter.plan_tier, 'free');
    assert.equal(subAfter.plan_type, 'gaming_dns');
    assert.ok(
      typeof subAfter.gaming_dns_expires_at === 'number' &&
        subAfter.gaming_dns_expires_at >= nowSec + 29 * 86400,
      'Expected gaming_dns_expires_at to be extended by 30 days'
    );
  } finally {
    globalThis.fetch = originalFetch;
    sqlite.close();
  }
});
