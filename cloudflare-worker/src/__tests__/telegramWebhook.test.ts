import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import { handleTelegramWebhook, tgApi } from '../telegramWebhook.ts';
import { saveTopicRoute } from '../telegramTopics.ts';
import type { Env } from '../types.ts';

function createSqliteD1Adapter(): { db: D1Database; sqlite: DatabaseSync } {
  const sqlite = new DatabaseSync(':memory:');
  const schemaPath = path.resolve(import.meta.dirname, '../../schema.sql');
  const sql = fs.readFileSync(schemaPath, 'utf8');
  for (const stmt of sql.split(';').map((s) => s.trim()).filter(Boolean)) {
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
          const rows = sqlite.prepare(query).all(...(params as never[])) as T[];
          return { results: rows };
        },
        async run() {
          const info = sqlite.prepare(query).run(...(params as never[]));
          return {
            success: true,
            meta: { last_row_id: Number(info.lastInsertRowid) },
          };
        },
      };
      return stmtObj;
    },
  } as unknown as D1Database;

  return { db, sqlite };
}

test('/start inserts user + subscription against real schema.sql and awaits sendMessage before 200 OK', async () => {
  const { db, sqlite } = createSqliteD1Adapter();
  const originalFetch = globalThis.fetch;
  let fetchCompletedBeforeResponse = false;
  const sentCalls: Array<{ url: string; body: Record<string, unknown> }> = [];

  globalThis.fetch = (async (input: string | URL | Request, init?: RequestInit) => {
    await new Promise((r) => setTimeout(r, 15));
    const url = String(input);
    const body = JSON.parse(String(init?.body || '{}')) as Record<string, unknown>;
    sentCalls.push({ url, body });
    fetchCompletedBeforeResponse = true;
    return new Response(JSON.stringify({ ok: true, result: { message_id: 1 } }), {
      status: 200,
      headers: { 'Content-Type': 'application/json' },
    });
  }) as typeof fetch;

  try {
    const req = new Request('https://sentra-core.kziepr.workers.dev/api/v1/telegram/webhook', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        update_id: 101,
        message: {
          message_id: 1,
          chat: { id: 9001, type: 'private' },
          from: { id: 9001, first_name: 'Ali', username: 'ali_sentra' },
          text: '/start',
        },
      }),
    });

    const resp = await handleTelegramWebhook(req, {
      DB: db,
      TELEGRAM_BOT_TOKEN: '123456:TEST_TOKEN',
    } as Env);

    assert.equal(resp.status, 200);
    assert.equal(fetchCompletedBeforeResponse, true);
    assert.equal(sentCalls.length, 2);
    assert.ok(sentCalls[0].url.includes('/sendMessage'));
    assert.equal(sentCalls[0].body.chat_id, 9001);
    assert.equal((sentCalls[0].body.reply_markup as Record<string, unknown>).remove_keyboard, true);
    assert.ok(sentCalls[1].url.includes('/sendMessage'));
    assert.equal(sentCalls[1].body.chat_id, 9001);
    assert.ok(Array.isArray((sentCalls[1].body.reply_markup as { inline_keyboard?: unknown }).inline_keyboard));

    const userRow = sqlite
      .prepare('SELECT id, telegram_id, username, role, status FROM users WHERE telegram_id = ?')
      .get(9001) as { id: number; telegram_id: number; username: string; role: string; status: string };
    assert.ok(userRow);
    assert.equal(userRow.username, 'ali_sentra');
    assert.equal(userRow.status, 'active');

    const subRow = sqlite
      .prepare('SELECT user_id, tier, status, traffic_limit_bytes FROM subscriptions WHERE user_id = ?')
      .get(userRow.id) as { user_id: number; tier: string; status: string; traffic_limit_bytes: number };
    assert.ok(subRow);
    assert.equal(subRow.tier, 'Sentra Lite');
    assert.equal(subRow.status, 'active');
  } finally {
    globalThis.fetch = originalFetch;
    sqlite.close();
  }
});

test('logs MISSING TELEGRAM_BOT_TOKEN when bot token is empty', async () => {
  const { db, sqlite } = createSqliteD1Adapter();
  const originalError = console.error;
  const logged: unknown[][] = [];
  console.error = (...args: unknown[]) => logged.push(args);

  try {
    const req = new Request('https://sentra-core.kziepr.workers.dev/api/v1/telegram/webhook', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        update_id: 102,
        message: {
          message_id: 2,
          chat: { id: 9002, type: 'private' },
          from: { id: 9002, first_name: 'Sara' },
          text: '/start',
        },
      }),
    });

    const resp = await handleTelegramWebhook(req, { DB: db } as Env);
    assert.equal(resp.status, 200);
    assert.ok(
      logged.some((args) => args.some((a) => String(a).includes('MISSING TELEGRAM_BOT_TOKEN'))),
      'Expected MISSING TELEGRAM_BOT_TOKEN to be logged'
    );
  } finally {
    console.error = originalError;
    sqlite.close();
  }
});

test('logs full Telegram API error when ok: false and sends fallback error reply on D1 failure', async () => {
  const originalFetch = globalThis.fetch;
  const originalError = console.error;
  const logged: unknown[][] = [];
  const sentTexts: string[] = [];

  console.error = (...args: unknown[]) => logged.push(args);
  globalThis.fetch = (async (_input: string | URL | Request, init?: RequestInit) => {
    const body = JSON.parse(String(init?.body || '{}')) as { text?: string };
    sentTexts.push(body.text || '');
    return new Response(
      JSON.stringify({ ok: false, error_code: 400, description: 'Bad Request: chat not found' }),
      { status: 400, headers: { 'Content-Type': 'application/json' } }
    );
  }) as typeof fetch;

  const brokenDb = {
    prepare() {
      return {
        bind() {
          return this;
        },
        async first() {
          throw new Error('D1_ERROR: no such table: users');
        },
        async run() {
          throw new Error('D1_ERROR: no such table: users');
        },
      };
    },
  } as unknown as D1Database;

  try {
    const req = new Request('https://sentra-core.kziepr.workers.dev/api/v1/telegram/webhook', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        update_id: 103,
        message: {
          message_id: 3,
          chat: { id: 9003, type: 'private' },
          from: { id: 9003, first_name: 'Reza' },
          text: '/start',
        },
      }),
    });

    const resp = await handleTelegramWebhook(req, {
      DB: brokenDb,
      TELEGRAM_BOT_TOKEN: '123456:TEST_TOKEN',
    } as Env);

    assert.equal(resp.status, 200);
    assert.equal(sentTexts.length, 1);
    assert.ok(sentTexts[0].includes('خطایی در اتصال به دیتابیس'));
    assert.ok(
      logged.some((args) =>
        args.some((a) => (a instanceof Error ? a.message : JSON.stringify(a)).includes('D1_ERROR'))
      ),
      'Expected D1 error to be logged'
    );
    assert.ok(
      logged.some((args) =>
        args.some((a) =>
          (a instanceof Error ? a.message : JSON.stringify(a)).includes('Bad Request: chat not found')
        )
      ),
      'Expected Telegram API ok:false description to be logged'
    );
  } finally {
    globalThis.fetch = originalFetch;
    console.error = originalError;
  }
});

test('DB role="admin" shows 🛠 پنل مدیریت in /start and opens /admin panel with nodes, subscriptions, and stats', async () => {
  const { db, sqlite } = createSqliteD1Adapter();
  const originalFetch = globalThis.fetch;
  const sentCalls: Array<{ url: string; body: Record<string, unknown> }> = [];

  globalThis.fetch = (async (input: string | URL | Request, init?: RequestInit) => {
    const url = String(input);
    const body = JSON.parse(String(init?.body || '{}')) as Record<string, unknown>;
    sentCalls.push({ url, body });
    return new Response(JSON.stringify({ ok: true, result: { message_id: 50 } }), {
      status: 200,
      headers: { 'Content-Type': 'application/json' },
    });
  }) as typeof fetch;

  try {
    // Seed an existing admin user in DB without setting any ADMIN_* env var
    sqlite
      .prepare(
        `INSERT INTO users (user_uuid, telegram_id, username, first_name, role, status, outbound_reward_banned)
         VALUES ('uuid-db-admin', 777001, 'dbadmin', 'AdminUser', 'admin', 'active', 0)`
      )
      .run();

    const sendUpdate = async (update: Record<string, unknown>, envOverrides: Partial<Env> = {}) => {
      const req = new Request('https://sentra-core.kziepr.workers.dev/api/v1/telegram/webhook', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(update),
      });
      return await handleTelegramWebhook(req, {
        DB: db,
        TELEGRAM_BOT_TOKEN: '123456:TEST_TOKEN',
        ...envOverrides,
      } as Env);
    };

    // 1. /start as DB admin -> clears legacy ReplyKeyboard then sends single Inline menu including '🛠 ورود به پنل مدیریت'
    const startResp = await sendUpdate({
      update_id: 201,
      message: {
        message_id: 10,
        chat: { id: 777001, type: 'private' },
        from: { id: 777001, first_name: 'AdminUser', username: 'dbadmin' },
        text: '/start',
      },
    });
    assert.equal(startResp.status, 200);
    const cleanupMarkup = sentCalls[0].body.reply_markup as Record<string, unknown>;
    assert.equal(cleanupMarkup.remove_keyboard, true, 'Expected /start welcome message to clear legacy Reply Keyboard');
    assert.equal(cleanupMarkup.inline_keyboard, undefined, 'Telegram forbids combining remove_keyboard and inline_keyboard');
    assert.equal(cleanupMarkup.keyboard, undefined, 'Must never attach persistent Reply Keyboard');

    const startMenuMarkup = sentCalls[1].body.reply_markup as {
      inline_keyboard: Array<Array<{ text: string; callback_data: string }>>;
      keyboard?: unknown;
    };
    assert.equal(startMenuMarkup.keyboard, undefined, 'Main menu must be Inline Keyboard only');
    const flatInline = startMenuMarkup.inline_keyboard.flat();
    assert.ok(
      flatInline.some((b) => b.callback_data === 'adm_panel_home' && b.text.includes('پنل مدیریت')),
      'Expected 🛠 ورود به پنل مدیریت in inline main menu for DB admin'
    );

    // 2. Legacy text '🛠 پنل مدیریت' still routes to admin panel with Add Node, Subscriptions, Stats
    await sendUpdate({
      update_id: 202,
      message: {
        message_id: 11,
        chat: { id: 777001, type: 'private' },
        from: { id: 777001, first_name: 'AdminUser', username: 'dbadmin' },
        text: '🛠 پنل مدیریت',
      },
    });
    const panelMsg = sentCalls[2].body;
    assert.ok(String(panelMsg.text).includes('پنل مدیریت'));
    const inlineData = (
      panelMsg.reply_markup as { inline_keyboard: Array<Array<{ callback_data: string }>> }
    ).inline_keyboard
      .flat()
      .map((b) => b.callback_data);
    assert.ok(inlineData.includes('adm_add_node'));
    assert.ok(inlineData.includes('adm_manage_subs'));
    assert.ok(inlineData.includes('adm_stats'));

    // 3. /admin also opens admin panel
    await sendUpdate({
      update_id: 203,
      message: {
        message_id: 12,
        chat: { id: 777001, type: 'private' },
        from: { id: 777001, first_name: 'AdminUser', username: 'dbadmin' },
        text: '/admin',
      },
    });
    assert.ok(String(sentCalls[3].body.text).includes('پنل مدیریت'));

    // 4. Stats callback returns live stats
    await sendUpdate({
      update_id: 204,
      callback_query: {
        id: 'cb_stats',
        from: { id: 777001, first_name: 'AdminUser' },
        message: { message_id: 50, chat: { id: 777001, type: 'private' } },
        data: 'adm_stats',
      },
    });
    const statsCall = sentCalls.find((c) => c.url.includes('/editMessageText'));
    assert.ok(statsCall && String(statsCall.body.text).includes('آمار زنده'));

    // 5. Manage subscriptions callback lists subscriptions
    await sendUpdate({
      update_id: 205,
      callback_query: {
        id: 'cb_subs',
        from: { id: 777001, first_name: 'AdminUser' },
        message: { message_id: 50, chat: { id: 777001, type: 'private' } },
        data: 'adm_manage_subs',
      },
    });
    const subsCall = sentCalls.filter((c) => c.url.includes('/editMessageText')).at(-1);
    assert.ok(subsCall && String(subsCall.body.text).includes('مدیریت سابسکریپشن‌ها'));
  } finally {
    globalThis.fetch = originalFetch;
    sqlite.close();
  }
});

test('env.ADMIN_TELEGRAM_ID grants admin menu and non-admin users are denied /admin', async () => {
  const { db, sqlite } = createSqliteD1Adapter();
  const originalFetch = globalThis.fetch;
  const sentCalls: Array<{ url: string; body: Record<string, unknown> }> = [];

  globalThis.fetch = (async (input: string | URL | Request, init?: RequestInit) => {
    const url = String(input);
    const body = JSON.parse(String(init?.body || '{}')) as Record<string, unknown>;
    sentCalls.push({ url, body });
    return new Response(JSON.stringify({ ok: true, result: { message_id: 60 } }), {
      status: 200,
      headers: { 'Content-Type': 'application/json' },
    });
  }) as typeof fetch;

  try {
    const env = {
      DB: db,
      TELEGRAM_BOT_TOKEN: '123456:TEST_TOKEN',
      ADMIN_TELEGRAM_ID: '888001',
    } as Env;

    // 1. Admin via env.ADMIN_TELEGRAM_ID runs /start
    await handleTelegramWebhook(
      new Request('https://sentra-core.kziepr.workers.dev/api/v1/telegram/webhook', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          update_id: 301,
          message: {
            message_id: 20,
            chat: { id: 888001, type: 'private' },
            from: { id: 888001, first_name: 'EnvAdmin' },
            text: '/start',
          },
        }),
      }),
      env
    );
    assert.equal((sentCalls[0].body.reply_markup as Record<string, unknown>).remove_keyboard, true);
    const adminInlineButtons = (
      sentCalls[1].body.reply_markup as { inline_keyboard: Array<Array<{ text: string; callback_data: string }>> }
    ).inline_keyboard.flat();
    assert.ok(adminInlineButtons.some((b) => b.callback_data === 'adm_panel_home'));

    const envAdminRow = sqlite
      .prepare('SELECT role FROM users WHERE telegram_id = ?')
      .get(888001) as { role: string };
    assert.equal(envAdminRow.role, 'admin');

    // 2. Non-admin runs /start -> removes legacy keyboard & sends inline menu without admin button
    await handleTelegramWebhook(
      new Request('https://sentra-core.kziepr.workers.dev/api/v1/telegram/webhook', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          update_id: 302,
          message: {
            message_id: 21,
            chat: { id: 888002, type: 'private' },
            from: { id: 888002, first_name: 'RegularUser' },
            text: '/start',
          },
        }),
      }),
      env
    );
    assert.equal((sentCalls[2].body.reply_markup as Record<string, unknown>).remove_keyboard, true);
    const userInlineButtons = (
      sentCalls[3].body.reply_markup as { inline_keyboard: Array<Array<{ text: string; callback_data: string }>> }
    ).inline_keyboard.flat();
    assert.ok(!userInlineButtons.some((b) => b.callback_data === 'adm_panel_home'));

    // 3. Non-admin tries /admin -> access denied
    await handleTelegramWebhook(
      new Request('https://sentra-core.kziepr.workers.dev/api/v1/telegram/webhook', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          update_id: 303,
          message: {
            message_id: 22,
            chat: { id: 888002, type: 'private' },
            from: { id: 888002, first_name: 'RegularUser' },
            text: '/admin',
          },
        }),
      }),
      env
    );
    assert.ok(String(sentCalls[4].body.text).includes('⛔ دسترسی غیرمجاز'));
  } finally {
    globalThis.fetch = originalFetch;
    sqlite.close();
  }
});

test('User panel reply buttons, inline callbacks, and multi-step telegram_states FSM work end-to-end', async () => {
  const { db, sqlite } = createSqliteD1Adapter();
  const originalFetch = globalThis.fetch;
  const calls: Array<{ method: string; body: Record<string, unknown> }> = [];

  globalThis.fetch = (async (input: string | URL | Request, init?: RequestInit) => {
    const url = String(input);
    if (url.startsWith('https://api.github.com/')) {
      return new Response(
        JSON.stringify({
          tag_name: 'v1.0.14',
          published_at: '2026-12-01T09:00:00Z',
          html_url: 'https://github.com/illidan904/SentraVpn/releases/tag/v1.0.14',
          body: 'Release notes',
          assets: [
            {
              name: 'SentraVPN-Android-arm64-v8a.apk',
              browser_download_url:
                'https://github.com/illidan904/SentraVpn/releases/download/v1.0.14/SentraVPN-Android-arm64-v8a.apk',
              size: 44_040_192,
            },
            {
              name: 'SentraVPN-Windows-Setup-x64.exe',
              browser_download_url:
                'https://github.com/illidan904/SentraVpn/releases/download/v1.0.14/SentraVPN-Windows-Setup-x64.exe',
              size: 19_922_944,
            },
          ],
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } }
      );
    }
    const method = url.split('/').pop() || '';
    const body = JSON.parse(String(init?.body || '{}')) as Record<string, unknown>;
    calls.push({ method, body });
    return new Response(JSON.stringify({ ok: true, result: { message_id: 70 } }), {
      status: 200,
      headers: { 'Content-Type': 'application/json' },
    });
  }) as typeof fetch;

  const env = {
    DB: db,
    TELEGRAM_BOT_TOKEN: '123456:TEST_TOKEN',
    PUBLIC_BASE_URL: 'https://sentra-core.kziepr.workers.dev',
    PRO_SUBSCRIPTION_PRICE: '180000',
  } as Env;

  const sendUpdate = async (update: Record<string, unknown>) => {
    const before = calls.length;
    const req = new Request('https://sentra-core.kziepr.workers.dev/api/v1/telegram/webhook', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(update),
    });
    const resp = await handleTelegramWebhook(req, env);
    assert.equal(resp.status, 200);
    return calls.slice(before);
  };

  try {
    const user = { id: 555001, first_name: 'Nima', username: 'nima_u' };

    // 1. /start
    await sendUpdate({
      update_id: 401,
      message: { message_id: 1, chat: { id: 555001, type: 'private' }, from: user, text: '/start' },
    });

    // 2. Unlinked user tapping Account sees ONLY the 2 unified auth inline buttons
    const unlinkedAccountCalls = await sendUpdate({
      update_id: 402,
      message: { message_id: 2, chat: { id: 555001, type: 'private' }, from: user, text: '👤 حساب کاربری' },
    });
    const unlinkedMarkup = unlinkedAccountCalls[0].body.reply_markup as {
      inline_keyboard: Array<Array<{ text: string; callback_data: string }>>;
    };
    const unlinkedButtons = unlinkedMarkup.inline_keyboard.flat();
    assert.equal(unlinkedButtons.length, 2);
    assert.equal(unlinkedButtons[0].callback_data, 'auth_register_new');
    assert.equal(unlinkedButtons[1].callback_data, 'auth_login_app');

    // Mark user as registered with unified credentials, then Account shows 8-digit code & zero /sub/ links
    sqlite
      .prepare('UPDATE users SET password_hash = ? WHERE telegram_id = ?')
      .run('pbkdf2_sha256$15000$00112233445566778899aabbccddeeff$00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff', 555001);

    const accountCalls = await sendUpdate({
      update_id: 4021,
      message: { message_id: 21, chat: { id: 555001, type: 'private' }, from: user, text: '👤 حساب کاربری' },
    });
    assert.ok(String(accountCalls[0].body.text).includes('کد اتصال ۸ رقمی'));
    assert.ok(String(accountCalls[0].body.text).includes('باقیمانده'));
    assert.equal(String(accountCalls[0].body.text).includes('/sub/'), false);

    // Deprecated button text gently redirects to account view (never sends /sub/ links)
    const subCalls = await sendUpdate({
      update_id: 403,
      message: { message_id: 3, chat: { id: 555001, type: 'private' }, from: user, text: '🔑 دریافت کانفیگ و کد اتصال' },
    });
    assert.equal(String(subCalls[0].body.text).includes('/sub/'), false);
    assert.ok(String(subCalls[0].body.text).includes('کد اتصال ۸ رقمی'));

    const guideCalls = await sendUpdate({
      update_id: 404,
      message: { message_id: 4, chat: { id: 555001, type: 'private' }, from: user, text: '📖 راهنمای اتصال' },
    });
    assert.ok(String(guideCalls[0].body.text).includes('راهنمای اتصال'));

    const dlCalls = await sendUpdate({
      update_id: 405,
      message: { message_id: 5, chat: { id: 555001, type: 'private' }, from: user, text: '📥 دانلود اپلیکیشن' },
    });
    assert.ok(String(dlCalls[0].body.text).includes('دانلود اپلیکیشن رسمی SentraVPN'));

    // 3. Inline callback: answerCallbackQuery MUST be called first
    const cbGuide = await sendUpdate({
      update_id: 406,
      callback_query: {
        id: 'cb_guide_android',
        from: user,
        message: { message_id: 70, chat: { id: 555001, type: 'private' } },
        data: 'user_guide_android',
      },
    });
    assert.equal(cbGuide[0].method, 'answerCallbackQuery');
    assert.equal(cbGuide[0].body.callback_query_id, 'cb_guide_android');
    assert.equal(cbGuide[1].method, 'editMessageText');
    assert.ok(String(cbGuide[1].body.text).includes('راهنمای اتصال در اندروید'));

    // 4. Support ticket multi-step FSM -> inserts into support_tickets
    const cbTicket = await sendUpdate({
      update_id: 407,
      callback_query: {
        id: 'cb_tkt_new',
        from: user,
        message: { message_id: 70, chat: { id: 555001, type: 'private' } },
        data: 'user_ticket_new_connection',
      },
    });
    assert.equal(cbTicket[0].method, 'answerCallbackQuery');
    assert.ok(String(cbTicket[1].body.text).includes('ثبت تیکت پشتیبانی'));

    const ticketReply = await sendUpdate({
      update_id: 408,
      message: {
        message_id: 6,
        chat: { id: 555001, type: 'private' },
        from: user,
        text: 'سرعت دانلود روی اینترنت همراه اول پایین است',
      },
    });
    assert.ok(String(ticketReply[0].body.text).includes('TKT-'));
    const ticketRow = sqlite
      .prepare('SELECT ticket_number, category, status FROM support_tickets LIMIT 1')
      .get() as { ticket_number: string; category: string; status: string };
    assert.ok(ticketRow);
    assert.equal(ticketRow.category, 'connection');
    assert.equal(ticketRow.status, 'open');

    // 5. Payment receipt multi-step FSM (photo upload) -> inserts into donations with 120,000 Toman Pro price
    const cbReceipt = await sendUpdate({
      update_id: 409,
      callback_query: {
        id: 'cb_rcpt_pro',
        from: user,
        message: { message_id: 70, chat: { id: 555001, type: 'private' } },
        data: 'user_submit_receipt_pro',
      },
    });
    assert.equal(cbReceipt[0].method, 'answerCallbackQuery');
    assert.ok(String(cbReceipt[1].body.text).includes('120,000'));

    const receiptReply = await sendUpdate({
      update_id: 410,
      message: {
        message_id: 7,
        chat: { id: 555001, type: 'private' },
        from: user,
        photo: [{ file_id: 'AgAC_RECEIPT_123', file_unique_id: 'AQAD_UNIQ_123' }],
      },
    });
    assert.ok(String(receiptReply[0].body.text).includes('#DON-'));
    const donationRow = sqlite
      .prepare('SELECT amount, receipt_file_id, status FROM donations LIMIT 1')
      .get() as { amount: number; receipt_file_id: string; status: string };
    assert.ok(donationRow);
    assert.equal(donationRow.amount, 120000);
    assert.equal(donationRow.receipt_file_id, 'AgAC_RECEIPT_123');
    assert.equal(donationRow.status, 'pending');

    // 6. Active FSM state is automatically cleared if user clicks a main menu button instead
    await sendUpdate({
      update_id: 411,
      callback_query: {
        id: 'cb_donate',
        from: user,
        message: { message_id: 70, chat: { id: 555001, type: 'private' } },
        data: 'user_donate_single_node',
      },
    });
    const escapeFsmCalls = await sendUpdate({
      update_id: 412,
      message: {
        message_id: 8,
        chat: { id: 555001, type: 'private' },
        from: user,
        text: '🎫 پشتیبانی',
      },
    });
    assert.ok(String(escapeFsmCalls[0].body.text).includes('پشتیبانی Sentra Platform'));
    const remainingState = sqlite
      .prepare('SELECT * FROM telegram_states WHERE telegram_id = ?')
      .get(555001);
    assert.equal(remainingState, undefined);
  } finally {
    globalThis.fetch = originalFetch;
    sqlite.close();
  }
});

test('callback_query always awaits answerCallbackQuery first and sends clear fallback error on D1 failure', async () => {
  const originalFetch = globalThis.fetch;
  const originalError = console.error;
  const methods: string[] = [];
  const sentTexts: string[] = [];
  const logged: unknown[][] = [];

  console.error = (...args: unknown[]) => logged.push(args);
  globalThis.fetch = (async (input: string | URL | Request, init?: RequestInit) => {
    const method = String(input).split('/').pop() || '';
    methods.push(method);
    const body = JSON.parse(String(init?.body || '{}')) as { text?: string };
    if (body.text) sentTexts.push(body.text);
    return new Response(JSON.stringify({ ok: true, result: true }), {
      status: 200,
      headers: { 'Content-Type': 'application/json' },
    });
  }) as typeof fetch;

  const brokenDb = {
    prepare() {
      return {
        bind() {
          return this;
        },
        async first() {
          throw new Error('D1_SQL_FAILURE');
        },
        async all() {
          throw new Error('D1_SQL_FAILURE');
        },
        async run() {
          throw new Error('D1_SQL_FAILURE');
        },
      };
    },
  } as unknown as D1Database;

  try {
    const req = new Request('https://sentra-core.kziepr.workers.dev/api/v1/telegram/webhook', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        update_id: 501,
        callback_query: {
          id: 'cb_broken_db',
          from: { id: 555999, first_name: 'BrokenDbUser' },
          message: { message_id: 90, chat: { id: 555999, type: 'private' } },
          data: 'user_account',
        },
      }),
    });

    const resp = await handleTelegramWebhook(req, {
      DB: brokenDb,
      TELEGRAM_BOT_TOKEN: '123456:TEST_TOKEN',
    } as Env);

    assert.equal(resp.status, 200);
    assert.equal(methods[0], 'answerCallbackQuery', 'answerCallbackQuery must run before D1 queries');
    assert.ok(sentTexts.some((t) => t.includes('خطایی در پردازش')));
    assert.ok(
      logged.some((args) => args.some((a) => JSON.stringify(a).includes('D1_SQL_FAILURE'))),
      'Expected D1 error to be logged with console.error'
    );
  } finally {
    globalThis.fetch = originalFetch;
    console.error = originalError;
  }
});

test('Admin panel guard, official node ingestion, subscription sources CRUD, pending approvals, and error reporting', async () => {
  const { db, sqlite } = createSqliteD1Adapter();
  const originalFetch = globalThis.fetch;
  const calls: Array<{ url: string; method: string; body: Record<string, unknown> }> = [];

  globalThis.fetch = (async (input: string | URL | Request, init?: RequestInit) => {
    const url = String(input);
    if (url.startsWith('https://example.com/')) {
      return new Response(
        'vless://11111111-1111-4111-8111-111111111111@sub-node.example.com:443?security=tls&type=ws#SubNodeDE',
        { status: 200, headers: { 'Content-Type': 'text/plain' } }
      );
    }
    const method = url.split('/').pop() || '';
    const body = JSON.parse(String(init?.body || '{}')) as Record<string, unknown>;
    calls.push({ url, method, body });
    return new Response(JSON.stringify({ ok: true, result: { message_id: 120 } }), {
      status: 200,
      headers: { 'Content-Type': 'application/json' },
    });
  }) as typeof fetch;

  const env = {
    DB: db,
    TELEGRAM_BOT_TOKEN: '123456:TEST_TOKEN',
    ADMIN_TELEGRAM_ID: '999001',
    PUBLIC_BASE_URL: 'https://sentra-core.kziepr.workers.dev',
  } as Env;

  const sendUpdate = async (update: Record<string, unknown>, customEnv: Env = env) => {
    const before = calls.length;
    const req = new Request('https://sentra-core.kziepr.workers.dev/api/v1/telegram/webhook', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(update),
    });
    const resp = await handleTelegramWebhook(req, customEnv);
    assert.equal(resp.status, 200);
    return calls.slice(before);
  };

  try {
    const adminUser = { id: 999001, first_name: 'RootAdmin', username: 'root_admin' };
    const regularUser = { id: 999002, first_name: 'NormalUser', username: 'normal_user' };

    // Seed both users via /start
    await sendUpdate({
      update_id: 601,
      message: { message_id: 1, chat: { id: 999001, type: 'private' }, from: adminUser, text: '/start' },
    });
    await sendUpdate({
      update_id: 602,
      message: { message_id: 2, chat: { id: 999002, type: 'private' }, from: regularUser, text: '/start' },
    });

    // 1. Non-admin guard on /admin, adm_stats, and admin_panel_home callbacks
    const deniedCmd = await sendUpdate({
      update_id: 603,
      message: { message_id: 3, chat: { id: 999002, type: 'private' }, from: regularUser, text: '/admin' },
    });
    assert.ok(String(deniedCmd[0].body.text).includes('⛔ دسترسی غیرمجاز'));

    const deniedCb1 = await sendUpdate({
      update_id: 604,
      callback_query: {
        id: 'cb_deny_1',
        from: regularUser,
        message: { message_id: 120, chat: { id: 999002, type: 'private' } },
        data: 'adm_stats',
      },
    });
    assert.equal(deniedCb1[0].method, 'answerCallbackQuery');
    assert.ok(deniedCb1.some((c) => String(c.body.text || '').includes('⛔ دسترسی غیرمجاز')));

    const deniedCb2 = await sendUpdate({
      update_id: 605,
      callback_query: {
        id: 'cb_deny_2',
        from: regularUser,
        message: { message_id: 120, chat: { id: 999002, type: 'private' } },
        data: 'admin_panel_home',
      },
    });
    assert.equal(deniedCb2[0].method, 'answerCallbackQuery');
    assert.ok(deniedCb2.some((c) => String(c.body.text || '').includes('⛔ دسترسی غیرمجاز')));

    // 2. Official node ingestion (is_official = 1, status = 'active', fingerprint_sha256)
    await sendUpdate({
      update_id: 606,
      callback_query: {
        id: 'cb_add_node',
        from: adminUser,
        message: { message_id: 120, chat: { id: 999001, type: 'private' } },
        data: 'adm_add_node',
      },
    });
    await sendUpdate({
      update_id: 607,
      callback_query: {
        id: 'cb_alloc_free',
        from: adminUser,
        message: { message_id: 120, chat: { id: 999001, type: 'private' } },
        data: 'adm_ob_alloc_free_only',
      },
    });
    const addOfficialReply = await sendUpdate({
      update_id: 608,
      message: {
        message_id: 10,
        chat: { id: 999001, type: 'private' },
        from: adminUser,
        text: 'vless://22222222-2222-4222-8222-222222222222@official.example.com:443?security=tls&type=ws#OfficialDE',
      },
    });
    assert.ok(addOfficialReply.some((c) => String(c.body.text || '').includes('با موفقیت اضافه شد')));
    const officialNode = sqlite
      .prepare(
        'SELECT protocol, status, is_official, fingerprint_sha256 FROM donated_outbounds WHERE server_address = ?'
      )
      .get('official.example.com') as {
      protocol: string;
      status: string;
      is_official: number;
      fingerprint_sha256: string;
    };
    assert.ok(officialNode);
    assert.equal(officialNode.protocol, 'vless');
    assert.equal(officialNode.status, 'active');
    assert.equal(officialNode.is_official, 1);
    assert.equal(officialNode.fingerprint_sha256.length, 64);

    // 3. Subscription sources CRUD (list -> add -> select category -> submit URL -> delete)
    await sendUpdate({
      update_id: 609,
      callback_query: {
        id: 'cb_sub_sources',
        from: adminUser,
        message: { message_id: 120, chat: { id: 999001, type: 'private' } },
        data: 'adm_sub_sources',
      },
    });
    await sendUpdate({
      update_id: 610,
      callback_query: {
        id: 'cb_subsrc_add',
        from: adminUser,
        message: { message_id: 120, chat: { id: 999001, type: 'private' } },
        data: 'adm_subsrc_add',
      },
    });
    await sendUpdate({
      update_id: 611,
      callback_query: {
        id: 'cb_subsrc_cat',
        from: adminUser,
        message: { message_id: 120, chat: { id: 999001, type: 'private' } },
        data: 'adm_subsrc_cat_gaming',
      },
    });
    const addSubSrcReply = await sendUpdate({
      update_id: 612,
      message: {
        message_id: 11,
        chat: { id: 999001, type: 'private' },
        from: adminUser,
        text: 'https://example.com/sub-gaming.txt',
      },
    });
    assert.ok(addSubSrcReply.some((c) => String(c.body.text || '').includes('منبع سابسکریپشن')));
    const subSourceRow = sqlite
      .prepare('SELECT id, sub_url, category FROM subscription_sources WHERE sub_url = ?')
      .get('https://example.com/sub-gaming.txt') as { id: number; sub_url: string; category: string };
    assert.ok(subSourceRow);
    assert.equal(subSourceRow.category, 'gaming');

    const delSubSrcReply = await sendUpdate({
      update_id: 613,
      callback_query: {
        id: 'cb_subsrc_del',
        from: adminUser,
        message: { message_id: 120, chat: { id: 999001, type: 'private' } },
        data: `adm_subsrc_del_${subSourceRow.id}`,
      },
    });
    assert.equal(delSubSrcReply[0].method, 'answerCallbackQuery');
    const deletedSubSource = sqlite
      .prepare('SELECT id FROM subscription_sources WHERE id = ?')
      .get(subSourceRow.id);
    assert.equal(deletedSubSource, undefined);

    // 4. Pending donated outbounds approval & rejection with donor notification
    const regularUserRow = sqlite
      .prepare('SELECT id FROM users WHERE telegram_id = ?')
      .get(999002) as { id: number };

    // User selects single-node donation via FSM -> auto-activated in free tier (`status = 'active'`)
    await sendUpdate({
      update_id: 614,
      callback_query: {
        id: 'cb_user_donate_ob',
        from: regularUser,
        message: { message_id: 120, chat: { id: 999002, type: 'private' } },
        data: 'user_donate_single_node',
      },
    });
    await sendUpdate({
      update_id: 615,
      message: {
        message_id: 12,
        chat: { id: 999002, type: 'private' },
        from: regularUser,
        text: 'vless://33333333-3333-4333-8333-333333333333@donor-ok.example.com:443?security=tls&type=ws#DonorOK',
      },
    });
    const pendingNode1 = sqlite
      .prepare('SELECT id, status, is_official FROM donated_outbounds WHERE server_address = ?')
      .get('donor-ok.example.com') as { id: number; status: string; is_official: number };
    assert.ok(pendingNode1);
    assert.equal(pendingNode1.status, 'active');
    assert.equal(pendingNode1.is_official, 0);

    // Seed a second pending donated node to test rejection
    sqlite
      .prepare(
        `INSERT INTO donated_outbounds (
           donor_user_id, tag, protocol, server_address, server_port, config_json,
           status, fingerprint_sha256, is_official, label
         ) VALUES (?, 'DonorReject', 'vless', 'donor-rej.example.com', 443, '{}', 'pending', 'fp_reject_test', 0, 'DonorReject')`
      )
      .run(regularUserRow.id);
    const pendingNode2 = sqlite
      .prepare('SELECT id FROM donated_outbounds WHERE server_address = ?')
      .get('donor-rej.example.com') as { id: number };

    const listPendingNodes = await sendUpdate({
      update_id: 616,
      callback_query: {
        id: 'cb_pending_nodes',
        from: adminUser,
        message: { message_id: 120, chat: { id: 999001, type: 'private' } },
        data: 'adm_pending_nodes',
      },
    });
    assert.ok(listPendingNodes.some((c) => String(c.body.text || '').includes('اوتباندهای اهدایی')));

    const approveNodeCalls = await sendUpdate({
      update_id: 617,
      callback_query: {
        id: 'cb_approve_node',
        from: adminUser,
        message: { message_id: 120, chat: { id: 999001, type: 'private' } },
        data: `adm_node_approve_${pendingNode1.id}`,
      },
    });
    assert.equal(
      (
        sqlite
          .prepare('SELECT status FROM donated_outbounds WHERE id = ?')
          .get(pendingNode1.id) as { status: string }
      ).status,
      'active'
    );
    assert.ok(
      approveNodeCalls.some(
        (c) => c.method === 'sendMessage' && c.body.chat_id === 999002 && String(c.body.text).includes('تأیید')
      ),
      'Expected donor approval notification'
    );

    const rejectNodeCalls = await sendUpdate({
      update_id: 618,
      callback_query: {
        id: 'cb_reject_node',
        from: adminUser,
        message: { message_id: 120, chat: { id: 999001, type: 'private' } },
        data: `adm_node_reject_${pendingNode2.id}`,
      },
    });
    assert.equal(
      (
        sqlite
          .prepare('SELECT status FROM donated_outbounds WHERE id = ?')
          .get(pendingNode2.id) as { status: string }
      ).status,
      'rejected'
    );
    assert.ok(
      rejectNodeCalls.some(
        (c) => c.method === 'sendMessage' && c.body.chat_id === 999002 && String(c.body.text).includes('رد شد')
      ),
      'Expected donor rejection notification'
    );

    // 5. Pending financial donations approval (upgrades subscription + notifies user) & rejection
    sqlite
      .prepare(
        `INSERT INTO donations (user_id, amount, receipt_file_id, file_unique_id, status)
         VALUES (?, 120000, 'file_approve_1', 'uniq_approve_1', 'pending')`
      )
      .run(regularUserRow.id);
    const donApprove = sqlite
      .prepare('SELECT id FROM donations WHERE file_unique_id = ?')
      .get('uniq_approve_1') as { id: number };

    sqlite
      .prepare(
        `INSERT INTO donations (user_id, amount, receipt_file_id, file_unique_id, status)
         VALUES (?, 180000, 'file_reject_2', 'uniq_reject_2', 'pending')`
      )
      .run(regularUserRow.id);
    const donReject = sqlite
      .prepare('SELECT id FROM donations WHERE file_unique_id = ?')
      .get('uniq_reject_2') as { id: number };

    const listPendingDonations = await sendUpdate({
      update_id: 619,
      callback_query: {
        id: 'cb_pending_don',
        from: adminUser,
        message: { message_id: 120, chat: { id: 999001, type: 'private' } },
        data: 'adm_pending_donations',
      },
    });
    assert.ok(listPendingDonations.some((c) => String(c.body.text || '').includes('فیش‌های مالی')));

    const approveDonCalls = await sendUpdate({
      update_id: 620,
      callback_query: {
        id: 'cb_don_approve',
        from: adminUser,
        message: { message_id: 120, chat: { id: 999001, type: 'private' } },
        data: `adm_don_approve_${donApprove.id}`,
      },
    });
    const donApprovedRow = sqlite
      .prepare('SELECT status, subscription_granted FROM donations WHERE id = ?')
      .get(donApprove.id) as { status: string; subscription_granted: number };
    assert.equal(donApprovedRow.status, 'approved');
    assert.equal(donApprovedRow.subscription_granted, 1);

    const upgradedSub = sqlite
      .prepare('SELECT tier, status FROM subscriptions WHERE user_id = ?')
      .get(regularUserRow.id) as { tier: string; status: string };
    assert.equal(upgradedSub.tier, 'Sentra Pro');
    assert.equal(upgradedSub.status, 'active');
    assert.ok(
      approveDonCalls.some(
        (c) => c.method === 'sendMessage' && c.body.chat_id === 999002 && String(c.body.text).includes('Sentra Pro')
      ),
      'Expected user subscription upgrade notification'
    );

    const rejectDonCalls = await sendUpdate({
      update_id: 621,
      callback_query: {
        id: 'cb_don_reject',
        from: adminUser,
        message: { message_id: 120, chat: { id: 999001, type: 'private' } },
        data: `adm_don_reject_${donReject.id}`,
      },
    });
    assert.equal(
      (
        sqlite
          .prepare('SELECT status FROM donations WHERE id = ?')
          .get(donReject.id) as { status: string }
      ).status,
      'rejected'
    );
    assert.ok(
      rejectDonCalls.some(
        (c) => c.method === 'sendMessage' && c.body.chat_id === 999002 && String(c.body.text).includes('رد شد')
      ),
      'Expected user donation rejection notification'
    );

    // 6. Admin detailed SQL error reporting on D1 failure
    const originalError = console.error;
    console.error = () => {};
    try {
      const brokenDb = {
        prepare() {
          return {
            bind() {
              return this;
            },
            async first() {
              throw new Error('SQLITE_CORRUPT_ADMIN_TEST');
            },
            async all() {
              throw new Error('SQLITE_CORRUPT_ADMIN_TEST');
            },
            async run() {
              throw new Error('SQLITE_CORRUPT_ADMIN_TEST');
            },
          };
        },
      } as unknown as D1Database;

      const adminErrCalls = await sendUpdate(
        {
          update_id: 622,
          callback_query: {
            id: 'cb_admin_err',
            from: adminUser,
            message: { message_id: 120, chat: { id: 999001, type: 'private' } },
            data: 'adm_stats',
          },
        },
        { ...env, DB: brokenDb }
      );
      assert.ok(
        adminErrCalls.some(
          (c) =>
            String(c.body.text || '').includes('خطای پنل مدیریت') &&
            String(c.body.text || '').includes('SQLITE_CORRUPT_ADMIN_TEST')
        ),
        'Expected detailed admin SQL error message'
      );
    } finally {
      console.error = originalError;
    }
  } finally {
    globalThis.fetch = originalFetch;
    sqlite.close();
  }
});

test('editMessageText and editMessageReplyMarkup ignore "message is not modified" without error alerts while answerCallbackQuery still runs', async () => {
  const { db, sqlite } = createSqliteD1Adapter();
  const originalFetch = globalThis.fetch;
  const originalError = console.error;
  const calls: Array<{ method: string; body: Record<string, unknown> }> = [];
  const loggedErrors: unknown[][] = [];

  console.error = (...args: unknown[]) => {
    loggedErrors.push(args);
  };

  globalThis.fetch = (async (input: string | URL | Request, init?: RequestInit) => {
    const method = String(input).split('/').pop() || '';
    const body = JSON.parse(String(init?.body || '{}')) as Record<string, unknown>;
    calls.push({ method, body });

    if (method === 'editMessageText' || method === 'editMessageReplyMarkup') {
      return new Response(
        JSON.stringify({
          ok: false,
          error_code: 400,
          description: 'Bad Request: message is not modified: specified new message content and reply markup are exactly the same',
        }),
        { status: 400, headers: { 'Content-Type': 'application/json' } }
      );
    }

    return new Response(JSON.stringify({ ok: true, result: { message_id: 222 } }), {
      status: 200,
      headers: { 'Content-Type': 'application/json' },
    });
  }) as typeof fetch;

  try {
    await saveTopicRoute(db, 'logs', -100999888, 55);
    const env = {
      DB: db,
      TELEGRAM_BOT_TOKEN: '123456:TEST_TOKEN',
      ADMIN_TELEGRAM_ID: '777001',
    } as Env;

    // Seed user via /start
    const startResp = await handleTelegramWebhook(
      new Request('https://sentra-core.kziepr.workers.dev/api/v1/telegram/webhook', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          update_id: 801,
          message: {
            message_id: 10,
            chat: { id: 777001, type: 'private' },
            from: { id: 777001, first_name: 'Tester', username: 'not_modified_tester' },
            text: '/start',
          },
        }),
      }),
      env
    );
    assert.equal(startResp.status, 200);

    calls.length = 0;
    loggedErrors.length = 0;

    // Trigger inline button callback that calls editMessageText and receives 400 "message is not modified"
    const cbResp = await handleTelegramWebhook(
      new Request('https://sentra-core.kziepr.workers.dev/api/v1/telegram/webhook', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          update_id: 802,
          callback_query: {
            id: 'cb_not_modified_1',
            from: { id: 777001, first_name: 'Tester', username: 'not_modified_tester' },
            message: { message_id: 222, chat: { id: 777001, type: 'private' } },
            data: 'user_menu_home',
          },
        }),
      }),
      env
    );
    assert.equal(cbResp.status, 200);

    // 1. answerCallbackQuery must still be invoked so the loading spinner stops
    assert.ok(
      calls.some(
        (c) => c.method === 'answerCallbackQuery' && c.body.callback_query_id === 'cb_not_modified_1'
      ),
      'Expected answerCallbackQuery to be called'
    );
    assert.ok(
      calls.some((c) => c.method === 'editMessageText'),
      'Expected editMessageText to be attempted'
    );
    // 2. No duplicate fallback sendMessage or error log alert to topic_logs_id (-100999888)
    assert.equal(
      calls.some((c) => c.method === 'sendMessage'),
      false,
      'Expected no fallback sendMessage or Telegram log alert on message is not modified'
    );
    assert.equal(loggedErrors.length, 0, 'Expected no console.error output');

    // 3. Verify editMessageReplyMarkup directly also resolves as true without logging or alerting
    const replyMarkupOk = await tgApi(env, 'editMessageReplyMarkup', {
      chat_id: 777001,
      message_id: 222,
      reply_markup: { inline_keyboard: [] },
    });
    assert.equal(replyMarkupOk, true);
    assert.equal(
      calls.some((c) => c.method === 'sendMessage'),
      false,
      'Expected no error alert sent for editMessageReplyMarkup not modified'
    );
    assert.equal(loggedErrors.length, 0);
  } finally {
    globalThis.fetch = originalFetch;
    console.error = originalError;
    sqlite.close();
  }
});

test('bot unifies menu to single Inline Keyboard, clears legacy Reply Keyboard on /start and /menu, and routes legacy button text cleanly', async () => {
  const { db, sqlite } = createSqliteD1Adapter();
  const originalFetch = globalThis.fetch;
  const sentCalls: Array<{ method: string; body: Record<string, unknown> }> = [];

  globalThis.fetch = (async (input: string | URL | Request, init?: RequestInit) => {
    const url = String(input);
    const method = url.split('/').pop() || '';
    const body = JSON.parse(String(init?.body || '{}')) as Record<string, unknown>;
    sentCalls.push({ method, body });
    return new Response(JSON.stringify({ ok: true, result: { message_id: 300 + sentCalls.length } }), {
      status: 200,
      headers: { 'Content-Type': 'application/json' },
    });
  }) as typeof fetch;

  try {
    const env = {
      DB: db,
      TELEGRAM_BOT_TOKEN: '123456:TEST_TOKEN',
      ADMIN_TELEGRAM_ID: '990001',
    } as Env;

    const send = async (update: Record<string, unknown>) =>
      await handleTelegramWebhook(
        new Request('https://sentra-core.kziepr.workers.dev/api/v1/telegram/webhook', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(update),
        }),
        env
      );

    const regularUser = { id: 990002, first_name: 'Sara', username: 'sara_u' };

    // 1. /start sends remove_keyboard cleanup FIRST, then single inline_keyboard menu (never ReplyKeyboardMarkup)
    await send({
      update_id: 901,
      message: { message_id: 1, chat: { id: 990002, type: 'private' }, from: regularUser, text: '/start' },
    });
    assert.equal(sentCalls.length, 2);
    const firstMarkup = sentCalls[0].body.reply_markup as Record<string, unknown>;
    assert.equal(firstMarkup.remove_keyboard, true);
    assert.equal(firstMarkup.inline_keyboard, undefined);
    assert.equal(firstMarkup.keyboard, undefined);

    const secondMarkup = sentCalls[1].body.reply_markup as {
      inline_keyboard: Array<Array<{ text: string; callback_data: string }>>;
      keyboard?: unknown;
    };
    assert.equal(secondMarkup.keyboard, undefined);
    assert.ok(Array.isArray(secondMarkup.inline_keyboard) && secondMarkup.inline_keyboard.length > 0);
    assert.ok(String(sentCalls[1].body.text).includes('منوی اصلی SentraVPN'));
    const freeButtons = secondMarkup.inline_keyboard.flat();
    assert.ok(freeButtons.some((b) => b.callback_data === 'free_connect_guide'));
    assert.ok(freeButtons.some((b) => b.callback_data === 'ios_connect_guide'));
    assert.equal(freeButtons.some((b) => b.callback_data === 'adm_panel_home'), false);

    // 2. /menu also clears legacy Reply Keyboard and renders the single Inline main menu
    sentCalls.length = 0;
    await send({
      update_id: 902,
      message: { message_id: 2, chat: { id: 990002, type: 'private' }, from: regularUser, text: '/menu' },
    });
    assert.equal(sentCalls.length, 2);
    assert.equal((sentCalls[0].body.reply_markup as Record<string, unknown>).remove_keyboard, true);
    assert.equal((sentCalls[1].body.reply_markup as Record<string, unknown>).keyboard, undefined);
    assert.ok(Array.isArray((sentCalls[1].body.reply_markup as { inline_keyboard?: unknown }).inline_keyboard));

    // 3. Legacy Reply Keyboard text ('🔙 بازگشت') and ('🤝 اهدای اوتباند / سابلینک') route cleanly without emitting ReplyKeyboardMarkup
    sentCalls.length = 0;
    await send({
      update_id: 903,
      message: { message_id: 3, chat: { id: 990002, type: 'private' }, from: regularUser, text: '🔙 بازگشت' },
    });
    assert.equal((sentCalls[0].body.reply_markup as Record<string, unknown>).remove_keyboard, true);
    assert.ok(Array.isArray((sentCalls[1].body.reply_markup as { inline_keyboard?: unknown }).inline_keyboard));

    sentCalls.length = 0;
    await send({
      update_id: 904,
      message: {
        message_id: 4,
        chat: { id: 990002, type: 'private' },
        from: regularUser,
        text: '🤝 اهدای اوتباند / سابلینک',
      },
    });
    assert.equal(sentCalls.length, 1);
    const donateMarkup = sentCalls[0].body.reply_markup as {
      inline_keyboard: Array<Array<{ text: string; callback_data: string }>>;
      keyboard?: unknown;
    };
    assert.equal(donateMarkup.keyboard, undefined);
    assert.ok(donateMarkup.inline_keyboard.flat().some((b) => b.callback_data === 'user_menu_home'));

    // 4. Verify zero outgoing messages in the entire flow ever attach persistent `keyboard:`
    const adminUser = { id: 990001, first_name: 'Admin' };
    sentCalls.length = 0;
    await send({
      update_id: 905,
      message: { message_id: 5, chat: { id: 990001, type: 'private' }, from: adminUser, text: '/start' },
    });
    for (const c of sentCalls) {
      const rm = c.body.reply_markup as Record<string, unknown> | undefined;
      assert.equal(rm?.keyboard, undefined, 'No bot message may attach ReplyKeyboardMarkup');
    }
    const adminFlat = (
      sentCalls[1].body.reply_markup as { inline_keyboard: Array<Array<{ callback_data: string }>> }
    ).inline_keyboard.flat();
    assert.ok(adminFlat.some((b) => b.callback_data === 'adm_panel_home'));
  } finally {
    globalThis.fetch = originalFetch;
    sqlite.close();
  }
});

test('redesigned /start welcome, exact main menu inline row order, 8-digit code restricted to Account, and no /sub/ URL in Free Connect', async () => {
  const { db, sqlite } = createSqliteD1Adapter();
  const originalFetch = globalThis.fetch;
  const sentCalls: Array<{ method: string; body: Record<string, unknown> }> = [];

  globalThis.fetch = (async (input: string | URL | Request, init?: RequestInit) => {
    const url = String(input);
    const method = url.split('/').pop() || '';
    const body = JSON.parse(String(init?.body || '{}')) as Record<string, unknown>;
    sentCalls.push({ method, body });
    return new Response(JSON.stringify({ ok: true, result: { message_id: 500 + sentCalls.length } }), {
      status: 200,
      headers: { 'Content-Type': 'application/json' },
    });
  }) as typeof fetch;

  try {
    const env = {
      DB: db,
      TELEGRAM_BOT_TOKEN: '123456:TEST_TOKEN',
      ADMIN_TELEGRAM_ID: '991001',
      PUBLIC_BASE_URL: 'https://edge-secret.cyberservice.sbs',
    } as Env;

    const send = async (update: Record<string, unknown>) =>
      await handleTelegramWebhook(
        new Request('https://sentra-core.kziepr.workers.dev/api/v1/telegram/webhook', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(update),
        }),
        env
      );

    const userWithHtmlName = { id: 991002, first_name: 'Ali <Pro> & Co', username: 'ali_menu_test' };

    // 1. /start renders polished escaped Persian welcome, shows Free plan status, hides 8-digit code, and enforces exact inline row order
    await send({
      update_id: 1001,
      message: { message_id: 1, chat: { id: 991002, type: 'private' }, from: userWithHtmlName, text: '/start' },
    });

    const subRow = sqlite
      .prepare('SELECT id, connect_code FROM subscriptions ORDER BY id DESC LIMIT 1')
      .get() as { id: number; connect_code: string };
    assert.match(subRow.connect_code, /^\d{8}$/);

    assert.equal(sentCalls.length, 2);
    const welcomeText = String(sentCalls[0].body.text || '');
    const menuText = String(sentCalls[1].body.text || '');

    // Escaped user name and plan status shown; 8-digit connect_code strictly hidden from /start
    assert.ok(welcomeText.includes('Ali &lt;Pro&gt; &amp; Co'));
    assert.equal(welcomeText.includes('<Pro>'), false);
    assert.ok(welcomeText.includes('رایگان (Free)'));
    assert.equal(welcomeText.includes(subRow.connect_code), false, '/start welcome must NOT expose 8-digit code');

    assert.ok(menuText.includes('Ali &lt;Pro&gt; &amp; Co'));
    assert.ok(menuText.includes('رایگان (Free)'));
    assert.equal(menuText.includes(subRow.connect_code), false, '/start main menu must NOT expose 8-digit code');

    const rows = (
      sentCalls[1].body.reply_markup as {
        inline_keyboard: Array<Array<{ text: string; callback_data?: string }>>;
      }
    ).inline_keyboard;

    // Exact 5 rows for non-admin users
    assert.equal(rows.length, 5);
    assert.deepEqual(
      rows[0].map((b) => [b.text, b.callback_data]),
      [['👤 حساب کاربری', 'user_account']],
      'Row 1 must contain ONLY full-width 👤 حساب کاربری'
    );
    assert.deepEqual(
      rows[1].map((b) => [b.text, b.callback_data]),
      [
        ['🆓 اتصال رایگان', 'free_connect_guide'],
        ['💎 ارتقای اشتراک', 'user_upgrade'],
      ],
      'Row 2 must pair 🆓 اتصال رایگان with 💎 ارتقای اشتراک'
    );
    assert.deepEqual(
      rows[2].map((b) => [b.text, b.callback_data]),
      [
        ['🤝 اهدای اوتباند / سابلینک', 'user_donate_outbound'],
        ['🍎 اتصال آیفون (ویژه اشتراکی)', 'ios_connect_guide'],
      ],
      'Row 3 must pair 🤝 اهدای اوتباند / سابلینک with 🍎 اتصال آیفون (ویژه اشتراکی)'
    );
    assert.deepEqual(
      rows[3].map((b) => [b.text, b.callback_data]),
      [
        ['📥 دانلود اپلیکیشن', 'user_download_app'],
        ['📖 راهنمای اتصال', 'user_guide'],
      ],
      'Row 4 must pair 📥 دانلود اپلیکیشن with 📖 راهنمای اتصال'
    );
    assert.deepEqual(
      rows[4].map((b) => [b.text, b.callback_data]),
      [
        ['🎁 دعوت از دوستان', 'user_referral_menu'],
        ['🎫 پشتیبانی و تیکت', 'user_support'],
      ],
      'Row 5 must pair 🎁 دعوت از دوستان with 🎫 پشتیبانی و تیکت'
    );

    // 2. 🆓 اتصال رایگان must NOT expose raw /sub/ URL, worker domain, or 8-digit code
    sentCalls.length = 0;
    await send({
      update_id: 1002,
      callback_query: {
        id: 'cb_free_clean',
        from: userWithHtmlName,
        message: { message_id: 502, chat: { id: 991002, type: 'private' } },
        data: 'free_connect_guide',
      },
    });
    const freeViewCall = sentCalls.find((c) => c.method === 'editMessageText' || c.method === 'sendMessage');
    assert.ok(freeViewCall);
    const freeText = String(freeViewCall.body.text || '');
    const freeMarkupJson = JSON.stringify(freeViewCall.body.reply_markup || {});
    assert.equal(freeText.includes('/sub/'), false, 'Free section text must NOT contain raw /sub/ URL');
    assert.equal(freeMarkupJson.includes('/sub/'), false, 'Free section buttons must NOT contain raw /sub/ URL');
    assert.equal(freeText.includes('cyberservice.sbs'), false, 'Free section must NOT leak worker domain');
    assert.equal(freeMarkupJson.includes('cyberservice.sbs'), false, 'Free section buttons must NOT leak worker domain');
    assert.equal(freeText.includes(subRow.connect_code), false, 'Free section must NOT display 8-digit code');
    assert.equal(freeMarkupJson.includes(subRow.connect_code), false, 'Free section buttons must NOT embed 8-digit code');
    assert.ok(freeMarkupJson.includes('ios_export_file:lite'), 'Free section must offer safe offline JSON export');

    // 3. 👤 حساب کاربری DOES display the 8-digit connect_code
    sqlite
      .prepare("UPDATE users SET password_hash = 'pbkdf2_sha256$100000$aa$bb' WHERE telegram_id = 991002")
      .run();
    sentCalls.length = 0;
    await send({
      update_id: 1003,
      callback_query: {
        id: 'cb_acct_code',
        from: userWithHtmlName,
        message: { message_id: 502, chat: { id: 991002, type: 'private' } },
        data: 'user_account',
      },
    });
    const acctCall = sentCalls.find((c) => c.method === 'editMessageText' || c.method === 'sendMessage');
    assert.ok(acctCall);
    assert.ok(
      String(acctCall.body.text || '').includes(subRow.connect_code),
      'Account section MUST display the user 8-digit connect_code'
    );

    // 4. Paid user sees اشتراک فعال (Paid) and Admin sees Row 6 full-width 🛠 ورود به پنل مدیریت
    sqlite
      .prepare("UPDATE subscriptions SET tier = 'Sentra Pro', plan_tier = 'pro', status = 'active', expires_at = '2099-01-01T00:00:00Z' WHERE id = ?")
      .run(subRow.id);
    sentCalls.length = 0;
    await send({
      update_id: 1004,
      message: { message_id: 2, chat: { id: 991002, type: 'private' }, from: userWithHtmlName, text: '/start' },
    });
    assert.ok(String(sentCalls[0].body.text || '').includes('اشتراک فعال (Paid)'));
    assert.ok(String(sentCalls[1].body.text || '').includes('اشتراک فعال (Paid)'));
    assert.equal(String(sentCalls[0].body.text || '').includes(subRow.connect_code), false);

    sentCalls.length = 0;
    await send({
      update_id: 1005,
      message: {
        message_id: 3,
        chat: { id: 991001, type: 'private' },
        from: { id: 991001, first_name: 'Admin' },
        text: '/start',
      },
    });
    const adminRows = (
      sentCalls[1].body.reply_markup as {
        inline_keyboard: Array<Array<{ text: string; callback_data?: string }>>;
      }
    ).inline_keyboard;
    assert.equal(adminRows.length, 6);
    assert.deepEqual(
      adminRows[5].map((b) => [b.text, b.callback_data]),
      [['🛠 ورود به پنل مدیریت', 'adm_panel_home']],
      'Row 6 for admins must be full-width 🛠 ورود به پنل مدیریت'
    );
  } finally {
    globalThis.fetch = originalFetch;
    sqlite.close();
  }
});
