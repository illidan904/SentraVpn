import assert from 'node:assert/strict';
import fs from 'node:fs';
import test from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { routeRequest } from '../routes.ts';
import { clearSnapshotRamCacheForTests, getOrBuildNodesSnapshot } from '../snapshot.ts';
import type { Env } from '../types.ts';

function createSqliteD1(sqlite: DatabaseSync): D1Database {
  const wrap = (sql: string, params: unknown[] = []): D1PreparedStatement => {
    const stmt = {
      bind: (...nextParams: unknown[]) => wrap(sql, nextParams),
      first: async <T = unknown>() => {
        const prepared = sqlite.prepare(sql);
        const row = prepared.get(...(params as never[])) as T | undefined;
        return row ?? null;
      },
      all: async <T = unknown>() => {
        const prepared = sqlite.prepare(sql);
        const results = prepared.all(...(params as never[])) as T[];
        return { results, success: true, meta: {} };
      },
      run: async () => {
        const prepared = sqlite.prepare(sql);
        const info = prepared.run(...(params as never[]));
        return {
          success: true,
          meta: {
            changes: Number(info.changes ?? 0),
            last_row_id: Number(info.lastInsertRowid ?? 0),
          },
        };
      },
    };
    return stmt as unknown as D1PreparedStatement;
  };

  return {
    prepare: (sql: string) => wrap(sql),
    batch: async (stmts: D1PreparedStatement[]) => {
      const out = [];
      for (const s of stmts) {
        out.push(await s.all());
      }
      return out;
    },
  } as unknown as D1Database;
}

function setupDb(): DatabaseSync {
  const sqlite = new DatabaseSync(':memory:');
  const schema = fs.readFileSync(new URL('../../schema.sql', import.meta.url), 'utf-8');
  sqlite.exec(schema);
  return sqlite;
}

function createMemoryKv(): KVNamespace {
  const store = new Map<string, string>();
  return {
    get: async (key: string, type?: string) => {
      const raw = store.get(key);
      if (raw === undefined) return null;
      if (type === 'json') return JSON.parse(raw);
      return raw;
    },
    put: async (key: string, value: string) => {
      store.set(key, value);
    },
    delete: async (key: string) => {
      store.delete(key);
    },
  } as unknown as KVNamespace;
}

async function sendWebhook(env: Env, update: Record<string, unknown>): Promise<Response> {
  return routeRequest(
    new Request('https://sentra-core.kziepr.workers.dev/api/v1/telegram/webhook', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(update),
    }),
    env
  );
}

interface TgCall {
  method: string;
  body: Record<string, unknown>;
}

function mockTelegramFetch(calls: TgCall[]): () => void {
  const original = globalThis.fetch;
  globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const urlStr = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
    if (urlStr.startsWith('https://api.telegram.org/')) {
      const method = urlStr.split('/').pop() || '';
      const body = init?.body ? (JSON.parse(String(init.body)) as Record<string, unknown>) : {};
      calls.push({ method, body });
      return new Response(
        JSON.stringify({ ok: true, result: { message_id: calls.length + 100 } }),
        { status: 200, headers: { 'Content-Type': 'application/json' } }
      );
    }
    return original(input, init);
  }) as typeof fetch;
  return () => {
    globalThis.fetch = original;
  };
}

test('Feature 1: /set_donated_topic + auto-free donated outbound + group report & outbound_tier callbacks', async () => {
  const sqlite = setupDb();
  const db = createSqliteD1(sqlite);
  const kv = createMemoryKv();
  clearSnapshotRamCacheForTests(db);

  const env: Env = {
    DB: db,
    SENTRA_KV: kv,
    TELEGRAM_BOT_TOKEN: '123:test-token',
    ADMIN_CHAT_IDS: '90001',
  };

  const calls: TgCall[] = [];
  const restoreFetch = mockTelegramFetch(calls);

  try {
    // Non-super-admin cannot run /set_donated_topic
    await sendWebhook(env, {
      update_id: 1,
      message: {
        message_id: 10,
        message_thread_id: 55,
        chat: { id: -100777888, type: 'supergroup' },
        from: { id: 11111, first_name: 'Regular' },
        text: '/set_donated_topic',
      },
    });
    assert.ok(String(calls[0].body.text).includes('⛔ دسترسی غیرمجاز'));

    // Super-admin runs /set_donated_topic in group forum topic
    calls.length = 0;
    await sendWebhook(env, {
      update_id: 2,
      message: {
        message_id: 11,
        message_thread_id: 55,
        chat: { id: -100777888, type: 'supergroup' },
        from: { id: 90001, first_name: 'SuperAdmin' },
        text: '/set_donated_topic',
      },
    });
    assert.ok(String(calls[0].body.text).includes('اوتباندهای اهدایی'));
    assert.equal(calls[0].body.message_thread_id, 55);

    // Donor starts bot -> clicks donate single node -> submits VLESS config
    await sendWebhook(env, {
      update_id: 3,
      message: {
        message_id: 12,
        chat: { id: 22222, type: 'private' },
        from: { id: 22222, first_name: 'Sara', username: 'sara_dev' },
        text: '/start',
      },
    });
    await sendWebhook(env, {
      update_id: 4,
      callback_query: {
        id: 'cb-donate',
        from: { id: 22222, first_name: 'Sara', username: 'sara_dev' },
        message: { message_id: 13, chat: { id: 22222, type: 'private' } },
        data: 'user_donate_single_node',
      },
    });

    calls.length = 0;
    const vlessLink =
      'vless://11111111-2222-3333-4444-555555555555@198.51.100.10:443?security=tls&sni=example.com&type=ws#DE-Donated';
    await sendWebhook(env, {
      update_id: 5,
      message: {
        message_id: 14,
        chat: { id: 22222, type: 'private' },
        from: { id: 22222, first_name: 'Sara', username: 'sara_dev' },
        text: vlessLink,
      },
    });

    // Verify saved as active + free tier in D1
    const outboundRow = sqlite
      .prepare('SELECT id, status, assigned_tier, allow_web, allow_download, allow_static_ip FROM donated_outbounds LIMIT 1')
      .get() as {
      id: number;
      status: string;
      assigned_tier: string;
      allow_web: number;
      allow_download: number;
      allow_static_ip: number;
    };
    assert.equal(outboundRow.status, 'active');
    assert.equal(outboundRow.assigned_tier, 'web_browsing');
    assert.equal(outboundRow.allow_web, 1);
    assert.equal(outboundRow.allow_download, 1);
    assert.equal(outboundRow.allow_static_ip, 0);

    // Verify snapshot immediately contains it in Free tier
    const snapBefore = await getOrBuildNodesSnapshot(env);
    assert.ok(snapBefore.snapshot.tiers.free.nodes.some((n) => n.db_id === outboundRow.id));

    // Verify group report was sent to -100777888 thread 55 with donor info, connect_code, <code> link, and 4 buttons
    const groupSend = calls.find(
      (c) => c.method === 'sendMessage' && c.body.chat_id === -100777888
    );
    assert.ok(groupSend, 'Report must be posted to configured donated topic');
    assert.equal(groupSend.body.message_thread_id, 55);
    const reportText = String(groupSend.body.text);
    assert.ok(reportText.includes('Sara'));
    assert.ok(reportText.includes('@sara_dev'));
    assert.ok(reportText.includes('22222'));
    assert.ok(reportText.includes('<code>vless://'));
    const reportBtns = (
      groupSend.body.reply_markup as {
        inline_keyboard: Array<Array<{ text: string; callback_data: string }>>;
      }
    ).inline_keyboard.flat();
    assert.ok(reportBtns.some((b) => b.callback_data === `outbound_tier:${outboundRow.id}:free`));
    assert.ok(reportBtns.some((b) => b.callback_data === `outbound_tier:${outboundRow.id}:pro`));
    assert.ok(reportBtns.some((b) => b.callback_data === `outbound_tier:${outboundRow.id}:flow_plus`));
    assert.ok(reportBtns.some((b) => b.callback_data === `outbound_tier:${outboundRow.id}:delete`));

    // Unauthorized user clicking outbound_tier is rejected
    calls.length = 0;
    await sendWebhook(env, {
      update_id: 6,
      callback_query: {
        id: 'cb-unauth',
        from: { id: 22222, first_name: 'Sara' },
        message: { message_id: 500, message_thread_id: 55, chat: { id: -100777888, type: 'supergroup' } },
        data: `outbound_tier:${outboundRow.id}:pro`,
      },
    });
    assert.ok(calls.some((c) => c.method === 'sendMessage' && String(c.body.text).includes('⛔')));

    // Super admin clicks Pro -> DB updates, snapshot moves node out of free and into pro, group message edited
    calls.length = 0;
    await sendWebhook(env, {
      update_id: 7,
      callback_query: {
        id: 'cb-pro',
        from: { id: 90001, first_name: 'SuperAdmin' },
        message: { message_id: 500, message_thread_id: 55, chat: { id: -100777888, type: 'supergroup' } },
        data: `outbound_tier:${outboundRow.id}:pro`,
      },
    });
    const afterPro = sqlite
      .prepare('SELECT status, allow_web, allow_static_ip, allocation_mode FROM donated_outbounds WHERE id = ?')
      .get(outboundRow.id) as {
      status: string;
      allow_web: number;
      allow_static_ip: number;
      allocation_mode: string;
    };
    assert.equal(afterPro.status, 'active');
    assert.equal(afterPro.allow_web, 0);
    assert.equal(afterPro.allow_static_ip, 1);
    assert.equal(afterPro.allocation_mode, 'pro');

    const snapAfterPro = await getOrBuildNodesSnapshot(env);
    assert.equal(
      snapAfterPro.snapshot.tiers.free.nodes.some((n) => n.db_id === outboundRow.id),
      false
    );
    assert.equal(
      snapAfterPro.snapshot.tiers.pro.nodes.some((n) => n.db_id === outboundRow.id),
      true
    );
    const editCall = calls.find((c) => c.method === 'editMessageText');
    assert.ok(editCall, 'Group message must be edited after tier change');
    assert.ok(String(editCall.body.text).includes('Pro'));

    // Super admin clicks delete -> quarantined & removed from snapshot
    calls.length = 0;
    await sendWebhook(env, {
      update_id: 8,
      callback_query: {
        id: 'cb-del',
        from: { id: 90001, first_name: 'SuperAdmin' },
        message: { message_id: 500, message_thread_id: 55, chat: { id: -100777888, type: 'supergroup' } },
        data: `outbound_tier:${outboundRow.id}:delete`,
      },
    });
    const afterDel = sqlite
      .prepare('SELECT status FROM donated_outbounds WHERE id = ?')
      .get(outboundRow.id) as { status: string };
    assert.equal(afterDel.status, 'quarantined');
    const snapAfterDel = await getOrBuildNodesSnapshot(env);
    assert.equal(snapAfterDel.snapshot.healthy_count, 0);
  } finally {
    restoreFetch();
    sqlite.close();
  }
});

test('Feature 2: Multi-level bot_admins RBAC (add by ID & forward, toggle permissions, strict enforcement)', async () => {
  const sqlite = setupDb();
  const db = createSqliteD1(sqlite);
  const env: Env = {
    DB: db,
    TELEGRAM_BOT_TOKEN: '123:test-token',
    ADMIN_CHAT_IDS: '90001',
  };

  const calls: TgCall[] = [];
  const restoreFetch = mockTelegramFetch(calls);

  try {
    // Super admin opens /admin and sees 🛡 مدیریت ادمین‌ها
    await sendWebhook(env, {
      update_id: 101,
      message: {
        message_id: 1,
        chat: { id: 90001, type: 'private' },
        from: { id: 90001, first_name: 'Owner' },
        text: '/admin',
      },
    });
    const superBtns = (
      calls[0].body.reply_markup as { inline_keyboard: Array<Array<{ text: string; callback_data: string }>> }
    ).inline_keyboard.flat();
    assert.ok(superBtns.some((b) => b.callback_data === 'adm_admins'));

    // Super admin adds sub-admin 33333 by forwarding a message
    await sendWebhook(env, {
      update_id: 102,
      callback_query: {
        id: 'cb-add-adm',
        from: { id: 90001, first_name: 'Owner' },
        message: { message_id: 2, chat: { id: 90001, type: 'private' } },
        data: 'adm_admin_add',
      },
    });
    calls.length = 0;
    await sendWebhook(env, {
      update_id: 103,
      message: {
        message_id: 3,
        chat: { id: 90001, type: 'private' },
        from: { id: 90001, first_name: 'Owner' },
        forward_from: { id: 33333, first_name: 'Ali', last_name: 'Support' },
        text: 'Hello from Ali',
      },
    });
    assert.ok(String(calls[0].body.text).includes('33333'));
    assert.ok(String(calls[0].body.text).includes('Ali Support'));

    // Super admin grants ONLY `users` permission to 33333
    await sendWebhook(env, {
      update_id: 104,
      callback_query: {
        id: 'cb-perm-users',
        from: { id: 90001, first_name: 'Owner' },
        message: { message_id: 4, chat: { id: 90001, type: 'private' } },
        data: 'adm_admin_perm_33333_users',
      },
    });

    // Sub-admin 33333 runs /admin -> sees ONLY `users` buttons, NOT broadcast/licenses/admins/outbounds
    calls.length = 0;
    await sendWebhook(env, {
      update_id: 105,
      message: {
        message_id: 5,
        chat: { id: 33333, type: 'private' },
        from: { id: 33333, first_name: 'Ali' },
        text: '/admin',
      },
    });
    const subBtns = (
      calls[0].body.reply_markup as { inline_keyboard: Array<Array<{ text: string; callback_data: string }>> }
    ).inline_keyboard.flat();
    assert.ok(subBtns.some((b) => b.callback_data === 'adm_manage_subs'));
    assert.equal(subBtns.some((b) => b.callback_data === 'admin_broadcast'), false);
    assert.equal(subBtns.some((b) => b.callback_data === 'adm_admins'), false);
    assert.equal(subBtns.some((b) => b.callback_data === 'adm_licenses_menu'), false);

    // Server-side RBAC check: sub-admin spoofing `admin_broadcast` or `adm_admins` gets rejected!
    calls.length = 0;
    await sendWebhook(env, {
      update_id: 106,
      callback_query: {
        id: 'cb-spoof',
        from: { id: 33333, first_name: 'Ali' },
        message: { message_id: 6, chat: { id: 33333, type: 'private' } },
        data: 'admin_broadcast',
      },
    });
    assert.ok(calls.some((c) => c.method === 'sendMessage' && String(c.body.text).includes('⛔ دسترسی غیرمجاز')));

    calls.length = 0;
    await sendWebhook(env, {
      update_id: 107,
      callback_query: {
        id: 'cb-spoof-admins',
        from: { id: 33333, first_name: 'Ali' },
        message: { message_id: 7, chat: { id: 33333, type: 'private' } },
        data: 'adm_admins',
      },
    });
    assert.ok(calls.some((c) => c.method === 'sendMessage' && String(c.body.text).includes('⛔ دسترسی غیرمجاز')));
  } finally {
    restoreFetch();
    sqlite.close();
  }
});

test('Feature 3: User subscription management (connect_code search, grant Pro/Flow+/custom, Lite, revoke + account_rev + user notifications)', async () => {
  const sqlite = setupDb();
  const db = createSqliteD1(sqlite);
  const env: Env = {
    DB: db,
    TELEGRAM_BOT_TOKEN: '123:test-token',
    ADMIN_CHAT_IDS: '90001',
  };

  const calls: TgCall[] = [];
  const restoreFetch = mockTelegramFetch(calls);

  try {
    // Create a user via /start
    await sendWebhook(env, {
      update_id: 201,
      message: {
        message_id: 1,
        chat: { id: 44444, type: 'private' },
        from: { id: 44444, first_name: 'Reza', username: 'reza_vpn' },
        text: '/start',
      },
    });
    const subRow = sqlite
      .prepare('SELECT id, connect_code, account_rev FROM subscriptions ORDER BY id DESC LIMIT 1')
      .get() as { id: number; connect_code: string; account_rev: number };
    assert.ok(subRow.connect_code && subRow.connect_code.length === 8);

    // Super admin searches user by 8-digit connect_code
    await sendWebhook(env, {
      update_id: 202,
      callback_query: {
        id: 'cb-search',
        from: { id: 90001, first_name: 'Owner' },
        message: { message_id: 2, chat: { id: 90001, type: 'private' } },
        data: 'adm_sub_search',
      },
    });
    calls.length = 0;
    await sendWebhook(env, {
      update_id: 203,
      message: {
        message_id: 3,
        chat: { id: 90001, type: 'private' },
        from: { id: 90001, first_name: 'Owner' },
        text: subRow.connect_code,
      },
    });
    const detailText = String(calls[0].body.text);
    assert.ok(detailText.includes(subRow.connect_code));
    assert.ok(detailText.includes('Reza'));

    // Grant Pro (30d) -> bumps account_rev & notifies user 44444
    calls.length = 0;
    await sendWebhook(env, {
      update_id: 204,
      callback_query: {
        id: 'cb-pro',
        from: { id: 90001, first_name: 'Owner' },
        message: { message_id: 4, chat: { id: 90001, type: 'private' } },
        data: `adm_sub_grant_pro_${subRow.id}`,
      },
    });
    const afterPro = sqlite
      .prepare('SELECT plan_tier, status, account_rev FROM subscriptions WHERE id = ?')
      .get(subRow.id) as { plan_tier: string; status: string; account_rev: number };
    assert.equal(afterPro.plan_tier, 'pro');
    assert.equal(afterPro.account_rev, subRow.account_rev + 1);
    assert.ok(
      calls.some((c) => c.method === 'sendMessage' && c.body.chat_id === 44444 && String(c.body.text).includes('Sentra Pro')),
      'Target user must receive Telegram notification on Pro grant'
    );

    // Custom grant (+15 days, +50 GB)
    await sendWebhook(env, {
      update_id: 205,
      callback_query: {
        id: 'cb-custom',
        from: { id: 90001, first_name: 'Owner' },
        message: { message_id: 5, chat: { id: 90001, type: 'private' } },
        data: `adm_sub_custom_${subRow.id}`,
      },
    });
    calls.length = 0;
    await sendWebhook(env, {
      update_id: 206,
      message: {
        message_id: 6,
        chat: { id: 90001, type: 'private' },
        from: { id: 90001, first_name: 'Owner' },
        text: '15 50',
      },
    });
    const afterCustom = sqlite
      .prepare('SELECT account_rev FROM subscriptions WHERE id = ?')
      .get(subRow.id) as { account_rev: number };
    assert.equal(afterCustom.account_rev, afterPro.account_rev + 1);
    assert.ok(
      calls.some((c) => c.method === 'sendMessage' && c.body.chat_id === 44444 && String(c.body.text).includes('+15 روز'))
    );

    // Downgrade to Lite & Revoke
    calls.length = 0;
    await sendWebhook(env, {
      update_id: 207,
      callback_query: {
        id: 'cb-lite',
        from: { id: 90001, first_name: 'Owner' },
        message: { message_id: 7, chat: { id: 90001, type: 'private' } },
        data: `adm_sub_downgrade_${subRow.id}`,
      },
    });
    const afterLite = sqlite
      .prepare('SELECT plan_tier, account_rev FROM subscriptions WHERE id = ?')
      .get(subRow.id) as { plan_tier: string; account_rev: number };
    assert.equal(afterLite.plan_tier, 'free');
    assert.equal(afterLite.account_rev, afterCustom.account_rev + 1);

    calls.length = 0;
    await sendWebhook(env, {
      update_id: 208,
      callback_query: {
        id: 'cb-revoke',
        from: { id: 90001, first_name: 'Owner' },
        message: { message_id: 8, chat: { id: 90001, type: 'private' } },
        data: `adm_sub_revoke_${subRow.id}`,
      },
    });
    const afterRevoke = sqlite
      .prepare('SELECT status, account_rev FROM subscriptions WHERE id = ?')
      .get(subRow.id) as { status: string; account_rev: number };
    assert.equal(afterRevoke.status, 'disabled');
    assert.equal(afterRevoke.account_rev, afterLite.account_rev + 1);
    assert.ok(
      calls.some((c) => c.method === 'sendMessage' && c.body.chat_id === 44444 && String(c.body.text).includes('غیرفعال'))
    );
  } finally {
    restoreFetch();
    sqlite.close();
  }
});

test('Feature 4: Promo codes (create, apply, atomic used_count) and License keys (generate, direct send, /redeem & single-use guard)', async () => {
  const sqlite = setupDb();
  const db = createSqliteD1(sqlite);
  const env: Env = {
    DB: db,
    TELEGRAM_BOT_TOKEN: '123:test-token',
    ADMIN_CHAT_IDS: '90001',
  };

  const calls: TgCall[] = [];
  const restoreFetch = mockTelegramFetch(calls);

  try {
    // Register user 55555
    await sendWebhook(env, {
      update_id: 301,
      message: {
        message_id: 1,
        chat: { id: 55555, type: 'private' },
        from: { id: 55555, first_name: 'Nadia' },
        text: '/start',
      },
    });

    // 1. Admin creates promo code OFF30 | 30 | 1 | 7
    await sendWebhook(env, {
      update_id: 302,
      callback_query: {
        id: 'cb-cp',
        from: { id: 90001, first_name: 'Owner' },
        message: { message_id: 2, chat: { id: 90001, type: 'private' } },
        data: 'create_promo',
      },
    });
    calls.length = 0;
    await sendWebhook(env, {
      update_id: 303,
      message: {
        message_id: 3,
        chat: { id: 90001, type: 'private' },
        from: { id: 90001, first_name: 'Owner' },
        text: 'OFF30 | 30 | 1 | 7',
      },
    });
    assert.ok(String(calls[0].body.text).includes('OFF30'));

    // User applies OFF30 in upgrade flow
    await sendWebhook(env, {
      update_id: 304,
      callback_query: {
        id: 'cb-ap',
        from: { id: 55555, first_name: 'Nadia' },
        message: { message_id: 4, chat: { id: 55555, type: 'private' } },
        data: 'user_apply_promo',
      },
    });
    calls.length = 0;
    await sendWebhook(env, {
      update_id: 305,
      message: {
        message_id: 5,
        chat: { id: 55555, type: 'private' },
        from: { id: 55555, first_name: 'Nadia' },
        text: 'off30',
      },
    });
    // 120,000 * 0.7 = 84,000
    assert.ok(String(calls[0].body.text).includes('84,000'));
    const upgradeBtns = (
      calls[0].body.reply_markup as { inline_keyboard: Array<Array<{ text: string; callback_data: string }>> }
    ).inline_keyboard.flat();
    const proBtn = upgradeBtns.find(
      (b) => b.callback_data.startsWith('user_submit_receipt_1m:') || b.callback_data.startsWith('user_submit_receipt_pro:')
    );
    assert.ok(proBtn, 'Discounted Pro receipt button must include promo ID');

    // User clicks discounted Pro button -> used_count atomically becomes 1
    calls.length = 0;
    await sendWebhook(env, {
      update_id: 306,
      callback_query: {
        id: 'cb-use-promo',
        from: { id: 55555, first_name: 'Nadia' },
        message: { message_id: 6, chat: { id: 55555, type: 'private' } },
        data: proBtn.callback_data,
      },
    });
    const promoRow = sqlite.prepare("SELECT used_count FROM promo_codes WHERE code = 'OFF30'").get() as {
      used_count: number;
    };
    assert.equal(promoRow.used_count, 1);

    // Second attempt to apply OFF30 fails because max_uses = 1 is reached
    await sendWebhook(env, {
      update_id: 307,
      callback_query: {
        id: 'cb-ap2',
        from: { id: 55555, first_name: 'Nadia' },
        message: { message_id: 7, chat: { id: 55555, type: 'private' } },
        data: 'user_apply_promo',
      },
    });
    calls.length = 0;
    await sendWebhook(env, {
      update_id: 308,
      message: {
        message_id: 8,
        chat: { id: 55555, type: 'private' },
        from: { id: 55555, first_name: 'Nadia' },
        text: 'OFF30',
      },
    });
    assert.ok(String(calls[0].body.text).includes('ظرفیت'));

    // 2. Admin generates 2 Flow+ license keys (30 days)
    await sendWebhook(env, {
      update_id: 309,
      callback_query: {
        id: 'cb-lic-plan',
        from: { id: 90001, first_name: 'Owner' },
        message: { message_id: 9, chat: { id: 90001, type: 'private' } },
        data: 'adm_lic_plan_flow_plus',
      },
    });
    calls.length = 0;
    await sendWebhook(env, {
      update_id: 310,
      message: {
        message_id: 10,
        chat: { id: 90001, type: 'private' },
        from: { id: 90001, first_name: 'Owner' },
        text: '30 2',
      },
    });
    const licRows = sqlite
      .prepare('SELECT license_key, plan_tier, duration_days, status FROM license_keys ORDER BY id ASC')
      .all() as Array<{ license_key: string; plan_tier: string; duration_days: number; status: string }>;
    assert.equal(licRows.length, 2);
    assert.match(licRows[0].license_key, /^SENTRA-[A-Z0-9]{4}-[A-Z0-9]{4}$/);
    assert.equal(licRows[0].plan_tier, 'flow_plus');
    assert.equal(licRows[0].status, 'active');

    // Admin directly sends license key #1 to user 55555
    await sendWebhook(env, {
      update_id: 311,
      callback_query: {
        id: 'cb-send-lic',
        from: { id: 90001, first_name: 'Owner' },
        message: { message_id: 11, chat: { id: 90001, type: 'private' } },
        data: `adm_lic_send_${licRows[0].license_key}`,
      },
    });
    calls.length = 0;
    await sendWebhook(env, {
      update_id: 312,
      message: {
        message_id: 12,
        chat: { id: 90001, type: 'private' },
        from: { id: 90001, first_name: 'Owner' },
        text: '55555',
      },
    });
    assert.ok(
      calls.some(
        (c) =>
          c.method === 'sendMessage' &&
          c.body.chat_id === 55555 &&
          String(c.body.text).includes(licRows[0].license_key)
      )
    );

    // User redeems via /redeem <KEY>
    const subBefore = sqlite
      .prepare('SELECT account_rev FROM subscriptions ORDER BY id DESC LIMIT 1')
      .get() as { account_rev: number };
    calls.length = 0;
    await sendWebhook(env, {
      update_id: 313,
      message: {
        message_id: 13,
        chat: { id: 55555, type: 'private' },
        from: { id: 55555, first_name: 'Nadia' },
        text: `/redeem ${licRows[0].license_key}`,
      },
    });
    assert.ok(String(calls[0].body.text).includes('با موفقیت فعال شد'));

    const subAfter = sqlite
      .prepare('SELECT plan_tier, status, account_rev FROM subscriptions ORDER BY id DESC LIMIT 1')
      .get() as { plan_tier: string; status: string; account_rev: number };
    assert.equal(subAfter.plan_tier, 'flow_plus');
    assert.equal(subAfter.status, 'active');
    assert.equal(subAfter.account_rev, subBefore.account_rev + 1);

    // Duplicate redemption of same key must fail
    calls.length = 0;
    await sendWebhook(env, {
      update_id: 314,
      message: {
        message_id: 14,
        chat: { id: 55555, type: 'private' },
        from: { id: 55555, first_name: 'Nadia' },
        text: `/redeem ${licRows[0].license_key}`,
      },
    });
    assert.ok(String(calls[0].body.text).includes('قبلاً استفاده شده'));
  } finally {
    restoreFetch();
    sqlite.close();
  }
});
