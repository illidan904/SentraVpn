import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import worker from '../index.ts';
import { handleTelegramWebhook } from '../telegramWebhook.ts';
import type { Env } from '../types.ts';

function createD1WithMigrations(): { db: D1Database; sqlite: DatabaseSync } {
  const sqlite = new DatabaseSync(':memory:');
  const schemaPath = path.resolve(import.meta.dirname, '../../schema.sql');
  const sql = fs.readFileSync(schemaPath, 'utf8');
  for (const stmt of sql.split(';').map((s) => s.trim()).filter(Boolean)) {
    sqlite.exec(stmt);
  }
  const migration009Path = path.resolve(
    import.meta.dirname,
    '../../migrations/009_payments.sql'
  );
  const m009 = fs.readFileSync(migration009Path, 'utf8');
  for (const stmt of m009.split(';').map((s) => s.trim()).filter(Boolean)) {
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
            meta: {
              last_row_id: Number(info.lastInsertRowid),
              changes: Number(info.changes),
            },
          };
        },
      };
      return stmtObj;
    },
    async batch(stmts: Array<{ run: () => Promise<unknown> }>) {
      const results = [];
      for (const s of stmts) {
        results.push(await s.run());
      }
      return results;
    },
  } as unknown as D1Database;

  return { db, sqlite };
}

test('GET /api/v1/client/config returns server-driven schema_version 2 with Android mixed inbound & runtime_params', async () => {
  const { db, sqlite } = createD1WithMigrations();
  try {
    sqlite
      .prepare(
        `INSERT INTO users (user_uuid, telegram_id, first_name, role, status) VALUES ('uuid-ota-android-1', 700101, 'Ali', 'user', 'active')`
      )
      .run();
    const user = sqlite
      .prepare('SELECT id FROM users WHERE telegram_id = 700101')
      .get() as { id: number };
    const futureIso = new Date(Date.now() + 20 * 24 * 60 * 60 * 1000).toISOString();
    sqlite
      .prepare(
        `INSERT INTO subscriptions (user_id, token, connect_code, tier, plan_tier, status, traffic_limit_bytes, used_bytes, expires_at)
         VALUES (?, 'tok_ota_android_1', '12345678', 'Sentra Pro', 'pro', 'active', 214748364800, 0, ?)`
      )
      .run(user.id, futureIso);

    sqlite
      .prepare(
        `INSERT INTO outbounds (tag, protocol, mode_category, server_address, server_port, uuid, network_transport, tls_enabled, tls_sni, min_tier, country_code, is_active, weight)
         VALUES ('DE-Core-1', 'vless', 'web_browsing', 'de.example.com', 443, '11111111-1111-1111-1111-111111111111', 'ws', 1, 'de.example.com', 'Sentra Lite', 'DE', 1, 100)`
      )
      .run();

    const env: Env = {
      DB: db,
      PUBLIC_BASE_URL: 'https://pol.cyberservice.sbs',
    };

    const req = new Request(
      'https://pol.cyberservice.sbs/api/v1/client/config?code=12345678&platform=android&mode=web_browsing&app_version=1.0.15',
      {
        method: 'GET',
        headers: {
          'User-Agent': 'SentraClient/1.0.15 (Android)',
          'X-Sentra-Client': 'SentraVPN/1.0.15',
        },
      }
    );
    const res = await worker.fetch(req, env, {} as ExecutionContext);
    assert.equal(res.status, 200);

    const body = (await res.json()) as {
      schema_version: number;
      config_hash: string;
      platform: string;
      app_version: string;
      runtime_params: {
        mixed_port: number;
        mtu: number;
        tun2socks_loglevel: string;
        clash_api_port: number;
        telemetry_interval_sec: number;
      };
      singbox_config: {
        inbounds: Array<Record<string, unknown>>;
        route: Record<string, unknown>;
        dns: Record<string, unknown>;
      };
      config: Record<string, unknown>;
    };

    assert.equal(body.schema_version, 2);
    assert.equal(body.platform, 'android');
    assert.equal(body.app_version, '1.0.15');
    assert.ok(typeof body.config_hash === 'string' && body.config_hash.length >= 8);
    assert.equal(body.runtime_params.mixed_port, 20808);
    assert.equal(body.runtime_params.mtu, 1400);
    assert.equal(body.runtime_params.tun2socks_loglevel, 'warn');
    assert.equal(body.runtime_params.clash_api_port, 9090);
    assert.equal(body.runtime_params.telemetry_interval_sec, 60);

    // Android config must use mixed inbound on 127.0.0.1:20808 and zero Netlink/TUN fields
    assert.equal(body.singbox_config.inbounds.length, 1);
    assert.equal(body.singbox_config.inbounds[0].type, 'mixed');
    assert.equal(body.singbox_config.inbounds[0].listen, '127.0.0.1');
    assert.equal(body.singbox_config.inbounds[0].listen_port, 20808);
    assert.equal(body.singbox_config.route.auto_detect_interface, undefined);
    assert.equal(body.singbox_config.route.default_interface, undefined);

    // No deprecated geosite/geoip fields anywhere in compiled config
    const rawJson = JSON.stringify(body.singbox_config);
    assert.ok(!rawJson.includes('"geosite"'));
    assert.ok(!rawJson.includes('"geoip"'));
    assert.ok(rawJson.includes('".ir"'));
    assert.ok(body.config);
  } finally {
    sqlite.close();
  }
});

test('POST /api/v1/client/config normalizes Persian/Arabic connect codes and tolerates legacy v1.0.15 sentra_* token in body.code', async () => {
  const { db, sqlite } = createD1WithMigrations();
  try {
    sqlite
      .prepare(
        `INSERT INTO users (user_uuid, telegram_id, first_name, role, status) VALUES ('uuid-ota-win-1', 700102, 'Sara', 'user', 'active')`
      )
      .run();
    const user = sqlite
      .prepare('SELECT id FROM users WHERE telegram_id = 700102')
      .get() as { id: number };
    const futureIso = new Date(Date.now() + 20 * 24 * 60 * 60 * 1000).toISOString();
    sqlite
      .prepare(
        `INSERT INTO subscriptions (user_id, token, connect_code, tier, plan_tier, status, traffic_limit_bytes, used_bytes, expires_at)
         VALUES (?, 'sentra_legacy_win_token_001', '12345678', 'Sentra Pro', 'pro', 'active', 5368709120, 0, ?)`
      )
      .run(user.id, futureIso);

    sqlite
      .prepare(
        `INSERT INTO outbounds (tag, protocol, mode_category, server_address, server_port, uuid, network_transport, tls_enabled, tls_sni, min_tier, country_code, is_active, weight)
         VALUES ('NL-Core-1', 'vless', 'web_browsing', 'nl.example.com', 443, '22222222-2222-2222-2222-222222222222', 'ws', 1, 'nl.example.com', 'Sentra Lite', 'NL', 1, 100)`
      )
      .run();

    const env: Env = {
      DB: db,
      PUBLIC_BASE_URL: 'https://pol.cyberservice.sbs',
    };

    // 1. Legacy v1.0.15 Windows client sends subscription token in BOTH `token` and `code`
    const legacyReq = new Request('https://pol.cyberservice.sbs/api/v1/client/config', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Subscription-Token': 'sentra_legacy_win_token_001',
        'X-Sentra-Client': 'SentraVPN/1.0.15',
      },
      body: JSON.stringify({
        token: 'sentra_legacy_win_token_001',
        code: 'sentra_legacy_win_token_001',
        platform: 'windows',
        mode: 'web_browsing',
      }),
    });
    const legacyRes = await worker.fetch(legacyReq, env, {} as ExecutionContext);
    assert.equal(legacyRes.status, 200);

    // 2. Persian digits + dashes in `code` are normalized cleanly to 12345678
    const persianReq = new Request('https://pol.cyberservice.sbs/api/v1/client/config', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Sentra-Client': 'SentraVPN/1.0.15',
      },
      body: JSON.stringify({
        code: ' ۱۲۳۴-۵۶۷۸ ',
        platform: 'windows',
        mode: 'web_browsing',
      }),
    });
    const persianRes = await worker.fetch(persianReq, env, {} as ExecutionContext);
    assert.equal(persianRes.status, 200);
  } finally {
    sqlite.close();
  }
});

test('GET /api/v1/app/version returns SemVer, min_required_version, changelog_fa and pol.cyberservice.sbs downloads', async () => {
  const { db, sqlite } = createD1WithMigrations();
  const originalFetch = globalThis.fetch;
  globalThis.fetch = (async () =>
    new Response(
      JSON.stringify({
        tag_name: 'v1.0.15',
        html_url: 'https://github.com/illidan904/SentraVpn/releases/tag/v1.0.15',
        body: 'بهبود پایداری اندروید و سیستم آپدیت خودکار',
        assets: [],
      }),
      { status: 200, headers: { 'Content-Type': 'application/json' } }
    )) as typeof fetch;

  try {
    const env: Env = {
      DB: db,
      PUBLIC_BASE_URL: 'https://pol.cyberservice.sbs',
    };
    const req = new Request('https://pol.cyberservice.sbs/api/v1/app/version', { method: 'GET' });
    const res = await worker.fetch(req, env, {} as ExecutionContext);
    assert.equal(res.status, 200);

    const data = (await res.json()) as {
      version: string;
      min_required_version: string;
      changelog_fa: string;
      downloads: { android: string; windows: string };
      updater: { windows_manifest_url: string };
    };

    assert.match(data.version, /^\d+\.\d+\.\d+$/);
    assert.match(data.min_required_version, /^\d+\.\d+\.\d+$/);
    assert.ok(data.changelog_fa.length > 0);
    assert.equal(data.downloads.android, 'https://pol.cyberservice.sbs/api/v1/download/android');
    assert.equal(data.downloads.windows, 'https://pol.cyberservice.sbs/api/v1/download/windows');
    assert.equal(
      data.updater.windows_manifest_url,
      'https://pol.cyberservice.sbs/api/v1/app/updater/windows.json'
    );
  } finally {
    globalThis.fetch = originalFetch;
    sqlite.close();
  }
});

test('Telegram card-to-card payment flow: displays ADMIN_CARD_NUMBER, forwards photo to admin, approves/rejects atomically with RBAC', async () => {
  const { db, sqlite } = createD1WithMigrations();
  const originalFetch = globalThis.fetch;
  const tgCalls: Array<{ method: string; body: Record<string, unknown> }> = [];

  globalThis.fetch = (async (input: string | URL | Request, init?: RequestInit) => {
    const url = String(input);
    const method = url.split('/').pop() || '';
    const body = JSON.parse(String(init?.body || '{}')) as Record<string, unknown>;
    tgCalls.push({ method, body });
    return new Response(JSON.stringify({ ok: true, result: { message_id: 500 } }), {
      status: 200,
      headers: { 'Content-Type': 'application/json' },
    });
  }) as typeof fetch;

  const env: Env = {
    DB: db,
    TELEGRAM_BOT_TOKEN: 'TEST_TOKEN',
    ADMIN_TELEGRAM_IDS: '990001',
    ADMIN_CARD_NUMBER: '6037997512345678',
    ADMIN_CARD_HOLDER: 'پارسا سنترا',
    PUBLIC_BASE_URL: 'https://pol.cyberservice.sbs',
  };

  const sendUpdate = async (update: Record<string, unknown>) => {
    tgCalls.length = 0;
    const req = new Request('https://pol.cyberservice.sbs/api/v1/telegram/webhook', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(update),
    });
    const res = await handleTelegramWebhook(req, env);
    assert.equal(res.status, 200);
    return [...tgCalls];
  };

  const buyer = { id: 770011, first_name: 'Reza', username: 'reza_test' };
  const admin = { id: 990001, first_name: 'SuperAdmin' };
  const attacker = { id: 770099, first_name: 'Attacker' };

  try {
    // 1. User selects Sentra Pro -> bot displays formatted ADMIN_CARD_NUMBER & holder
    const selectProCalls = await sendUpdate({
      update_id: 1001,
      callback_query: {
        id: 'cb_select_pro',
        from: buyer,
        message: { message_id: 10, chat: { id: 770011, type: 'private' } },
        data: 'user_submit_receipt_pro',
      },
    });
    const cardPrompt = selectProCalls.find((c) => c.method === 'sendMessage');
    assert.ok(cardPrompt);
    assert.ok(String(cardPrompt.body.text).includes('6037-9975-1234-5678'));
    assert.ok(String(cardPrompt.body.text).includes('پارسا سنترا'));
    assert.ok(String(cardPrompt.body.text).includes('120,000'));

    // 2. User submits receipt photo -> stored in `payments` AND forwarded via sendPhoto to admin with approve_pay/reject_pay
    const photoCalls = await sendUpdate({
      update_id: 1002,
      message: {
        message_id: 11,
        chat: { id: 770011, type: 'private' },
        from: buyer,
        photo: [{ file_id: 'AgAC_PAY_PRO_1', file_unique_id: 'UNIQ_PAY_PRO_1' }],
      },
    });

    const payRow = sqlite
      .prepare('SELECT id, user_id, plan, amount, receipt_file_id, status FROM payments LIMIT 1')
      .get() as {
      id: number;
      user_id: number;
      plan: string;
      amount: number;
      receipt_file_id: string;
      status: string;
    };
    assert.ok(payRow);
    assert.equal(payRow.plan, 'pro');
    assert.equal(payRow.amount, 120000);
    assert.equal(payRow.receipt_file_id, 'AgAC_PAY_PRO_1');
    assert.equal(payRow.status, 'pending');

    // User gets confirmation first, then admin receives sendPhoto with inline approve/reject buttons
    assert.equal(photoCalls[0].method, 'sendMessage');
    assert.equal(photoCalls[0].body.chat_id, 770011);
    const adminPhotoCall = photoCalls.find(
      (c) => c.method === 'sendPhoto' && c.body.chat_id === 990001
    );
    assert.ok(adminPhotoCall, 'Expected receipt photo forwarded to admin via sendPhoto');
    assert.equal(adminPhotoCall.body.photo, 'AgAC_PAY_PRO_1');
    const markupStr = JSON.stringify(adminPhotoCall.body.reply_markup);
    assert.ok(markupStr.includes(`approve_pay:${payRow.id}`));
    assert.ok(markupStr.includes(`reject_pay:${payRow.id}`));

    // 3. Unauthorized non-admin attempting approve_pay is strictly rejected
    const unauthCalls = await sendUpdate({
      update_id: 1003,
      callback_query: {
        id: 'cb_unauth_approve',
        from: attacker,
        message: {
          message_id: 500,
          chat: { id: 770099, type: 'private' },
          photo: [{ file_id: 'AgAC_PAY_PRO_1', file_unique_id: 'UNIQ_PAY_PRO_1' }],
          caption: 'Receipt',
        },
        data: `approve_pay:${payRow.id}`,
      },
    });
    assert.ok(unauthCalls.some((c) => String(c.body.text || '').includes('دسترسی غیرمجاز')));
    const stillPending = sqlite
      .prepare('SELECT status FROM payments WHERE id = ?')
      .get(payRow.id) as { status: string };
    assert.equal(stillPending.status, 'pending');

    // 4. Super Admin approves -> payment approved, subscription upgraded to Pro, user notified, admin caption updated
    const approveCalls = await sendUpdate({
      update_id: 1004,
      callback_query: {
        id: 'cb_admin_approve',
        from: admin,
        message: {
          message_id: 500,
          chat: { id: 990001, type: 'private' },
          photo: [{ file_id: 'AgAC_PAY_PRO_1', file_unique_id: 'UNIQ_PAY_PRO_1' }],
          caption: 'رسید پرداخت کارت‌به‌کارت جدید',
        },
        data: `approve_pay:${payRow.id}`,
      },
    });
    const approvedPay = sqlite
      .prepare('SELECT status, reviewed_by FROM payments WHERE id = ?')
      .get(payRow.id) as { status: string; reviewed_by: number };
    assert.equal(approvedPay.status, 'approved');
    assert.equal(approvedPay.reviewed_by, 990001);

    const upgradedSub = sqlite
      .prepare('SELECT plan_tier, tier, status, account_rev FROM subscriptions WHERE user_id = ?')
      .get(payRow.user_id) as {
      plan_tier: string;
      tier: string;
      status: string;
      account_rev: number;
    };
    assert.equal(upgradedSub.plan_tier, 'pro');
    assert.equal(upgradedSub.tier, 'Sentra Pro');
    assert.equal(upgradedSub.status, 'active');
    assert.ok(upgradedSub.account_rev >= 2);

    assert.ok(
      approveCalls.some(
        (c) =>
          c.method === 'sendMessage' &&
          c.body.chat_id === 770011 &&
          (String(c.body.text).includes('اشتراک جامع سنترا') || String(c.body.text).includes('Sentra Pro'))
      )
    );
    const captionEdit = approveCalls.find((c) => c.method === 'editMessageCaption');
    assert.ok(captionEdit, 'Expected editMessageCaption to update admin receipt photo');
    assert.ok(String(captionEdit.body.caption).includes('تایید و فعال‌سازی شد'));

    // 5. Second click on approve_pay is idempotently blocked (no double upgrade)
    const doubleClickCalls = await sendUpdate({
      update_id: 1005,
      callback_query: {
        id: 'cb_admin_approve_dup',
        from: admin,
        message: { message_id: 500, chat: { id: 990001, type: 'private' } },
        data: `approve_pay:${payRow.id}`,
      },
    });
    assert.ok(doubleClickCalls.some((c) => String(c.body.text || '').includes('قبلاً')));

    // 6. Reject flow for Flow+ notifies user with retry button
    await sendUpdate({
      update_id: 1006,
      callback_query: {
        id: 'cb_select_flow',
        from: buyer,
        message: { message_id: 12, chat: { id: 770011, type: 'private' } },
        data: 'user_submit_receipt_flow',
      },
    });
    await sendUpdate({
      update_id: 1007,
      message: {
        message_id: 13,
        chat: { id: 770011, type: 'private' },
        from: buyer,
        photo: [{ file_id: 'AgAC_PAY_FLOW_2', file_unique_id: 'UNIQ_PAY_FLOW_2' }],
      },
    });
    const flowPay = sqlite
      .prepare('SELECT id, plan, status FROM payments ORDER BY id DESC LIMIT 1')
      .get() as { id: number; plan: string; status: string };
    assert.equal(flowPay.plan, 'flow_plus');
    assert.equal(flowPay.status, 'pending');

    const rejectCalls = await sendUpdate({
      update_id: 1008,
      callback_query: {
        id: 'cb_admin_reject',
        from: admin,
        message: {
          message_id: 501,
          chat: { id: 990001, type: 'private' },
          photo: [{ file_id: 'AgAC_PAY_FLOW_2', file_unique_id: 'UNIQ_PAY_FLOW_2' }],
          caption: 'رسید Flow+',
        },
        data: `reject_pay:${flowPay.id}`,
      },
    });
    const rejectedPay = sqlite
      .prepare('SELECT status FROM payments WHERE id = ?')
      .get(flowPay.id) as { status: string };
    assert.equal(rejectedPay.status, 'rejected');

    const userRejectMsg = rejectCalls.find(
      (c) => c.method === 'sendMessage' && c.body.chat_id === 770011
    );
    assert.ok(userRejectMsg);
    assert.ok(String(userRejectMsg.body.text).includes('رد شد'));
    assert.ok(
      JSON.stringify(userRejectMsg.body.reply_markup).includes('user_submit_receipt_3m') ||
        JSON.stringify(userRejectMsg.body.reply_markup).includes('user_submit_receipt_flow')
    );
  } finally {
    globalThis.fetch = originalFetch;
    sqlite.close();
  }
});
