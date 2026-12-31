import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { DatabaseSync, type SQLInputValue } from 'node:sqlite';

import workerDefault, { resolveAllowedOrigin } from '../index.ts';
import { routeRequest } from '../routes.ts';
import { signTelegramInitDataForTests, verifyTelegramInitData } from '../miniAppAuth.ts';
import { resetAllWorkerCachesForTests } from '../workerCache.ts';
import type { Env } from '../types.ts';

function toSqlParams(values: unknown[]): SQLInputValue[] {
  return values.map((v) => (v === undefined ? null : (v as SQLInputValue)));
}

function createSqliteD1(sqlite: DatabaseSync): D1Database {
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

  return {
    prepare(sql: string) {
      return makeStmt(sql);
    },
    async batch(statements: Array<{ _sql: string; _bound: unknown[] }>) {
      const results: D1Result[] = [];
      for (const s of statements) {
        const trimmed = s._sql.trim().toUpperCase();
        if (trimmed.startsWith('SELECT') || trimmed.startsWith('PRAGMA')) {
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
}

function setupDb(): DatabaseSync {
  const sqlite = new DatabaseSync(':memory:');
  sqlite.exec(fs.readFileSync(new URL('../../schema.sql', import.meta.url), 'utf-8'));
  return sqlite;
}

test('verifyTelegramInitData validates authentic HMAC-SHA256 signatures and rejects tampered or expired initData', async () => {
  const botToken = '123456:ABC-DEF-telegram-test-token';
  const nowSec = Math.floor(Date.now() / 1000);
  const userJson = JSON.stringify({
    id: 7771234,
    first_name: 'Parsa',
    last_name: 'Dev',
    username: 'parsadev',
  });

  const validInitData = await signTelegramInitDataForTests(
    {
      auth_date: String(nowSec - 10),
      query_id: 'AAHdF6IQAAAAAN0XohDhrOrc',
      user: userJson,
    },
    botToken
  );

  const okRes = await verifyTelegramInitData(validInitData, botToken, nowSec);
  assert.equal(okRes.ok, true);
  if (okRes.ok) {
    assert.equal(okRes.data.user.id, 7771234);
    assert.equal(okRes.data.user.first_name, 'Parsa');
  }

  // Tampered user id must fail HMAC check
  const tampered = validInitData.replace('7771234', '7779999');
  const tamperedRes = await verifyTelegramInitData(tampered, botToken, nowSec);
  assert.equal(tamperedRes.ok, false);

  // Wrong bot token must fail
  const wrongTokenRes = await verifyTelegramInitData(validInitData, '999999:wrong-token', nowSec);
  assert.equal(wrongTokenRes.ok, false);

  // Expired auth_date (>24h old) must fail
  const expiredInitData = await signTelegramInitDataForTests(
    {
      auth_date: String(nowSec - 90_000),
      user: userJson,
    },
    botToken
  );
  const expiredRes = await verifyTelegramInitData(expiredInitData, botToken, nowSec);
  assert.equal(expiredRes.ok, false);
});

test('POST /api/v1/miniapp/me auto-provisions new user + 8-digit connect_code, returns live nodes + CORS for *.pages.dev, and POST /api/v1/miniapp/credentials updates unified login', async () => {
  const sqlite = setupDb();
  const db = createSqliteD1(sqlite);
  resetAllWorkerCachesForTests();

  const botToken = '555666:miniapp-secret-token';
  const env: Env = {
    DB: db,
    TELEGRAM_BOT_TOKEN: botToken,
    BOT_USERNAME: 'SentraVPNBot',
    MINIAPP_URL: 'https://sentravpn.pages.dev',
  };

  try {
    // Seed 2 healthy active nodes
    sqlite
      .prepare(
        `INSERT INTO donated_outbounds
           (tag, protocol, server_address, server_port, config_json, country_code, country_name, status, latency_ms, health_score, is_official, allow_web, allow_download, fingerprint_sha256)
         VALUES
           ('DE-1', 'vless', '1.1.1.1', 443, '{"type":"vless","tag":"DE-1","server":"1.1.1.1","server_port":443}', 'DE', 'آلمان 🇩🇪', 'active', 50, 96, 1, 1, 1, 'fp-m1'),
           ('NL-1', 'vless', '2.2.2.2', 443, '{"type":"vless","tag":"NL-1","server":"2.2.2.2","server_port":443}', 'NL', 'هلند 🇳🇱', 'active', 60, 94, 1, 1, 1, 'fp-m2')`
      )
      .run();

    // 1. Strict CORS check for explicit allowlist & rejection of arbitrary *.pages.dev origins
    const allowedReq = new Request('https://sentra-core.kziepr.workers.dev/api/v1/miniapp/me', {
      method: 'OPTIONS',
      headers: { Origin: 'https://sentravpn.pages.dev' },
    });
    assert.equal(resolveAllowedOrigin(allowedReq, env), 'https://sentravpn.pages.dev');

    const arbitraryPreviewReq = new Request('https://sentra-core.kziepr.workers.dev/api/v1/miniapp/me', {
      method: 'OPTIONS',
      headers: { Origin: 'https://preview-123.sentravpn.pages.dev' },
    });
    assert.equal(resolveAllowedOrigin(arbitraryPreviewReq, env), null);

    const evilPagesReq = new Request('https://sentra-core.kziepr.workers.dev/api/v1/miniapp/me', {
      method: 'OPTIONS',
      headers: { Origin: 'https://evil.pages.dev' },
    });
    assert.equal(resolveAllowedOrigin(evilPagesReq, env), null);

    const spoofReq = new Request('https://sentra-core.kziepr.workers.dev/api/v1/miniapp/me', {
      method: 'OPTIONS',
      headers: { Origin: 'https://evilpages.dev' },
    });
    assert.equal(resolveAllowedOrigin(spoofReq, env), null);

    const optResp = await workerDefault.fetch(
      allowedReq,
      env,
      {} as ExecutionContext
    );
    assert.equal(optResp.status, 204);
    assert.equal(
      optResp.headers.get('Access-Control-Allow-Origin'),
      'https://sentravpn.pages.dev'
    );
    assert.ok(
      (optResp.headers.get('Access-Control-Allow-Headers') || '').includes('X-Telegram-Init-Data')
    );

    // 2. Reject invalid initData with 401
    const unauthResp = await workerDefault.fetch(
      new Request('https://sentra-core.kziepr.workers.dev/api/v1/miniapp/me', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Origin: 'https://sentravpn.pages.dev',
        },
        body: JSON.stringify({ initData: 'user=%7B%22id%22%3A1%7D&hash=deadbeef' }),
      }),
      env,
      {} as ExecutionContext
    );
    assert.equal(unauthResp.status, 401);
    assert.equal(unauthResp.headers.get('Access-Control-Allow-Origin'), 'https://sentravpn.pages.dev');

    // 3. Valid initData auto-creates user & 8-digit connect_code
    const initData = await signTelegramInitDataForTests(
      {
        auth_date: String(Math.floor(Date.now() / 1000)),
        user: JSON.stringify({
          id: 424242,
          first_name: 'Nima',
          last_name: 'K',
          username: 'nima_tg',
        }),
      },
      botToken
    );

    const meResp = await workerDefault.fetch(
      new Request('https://sentra-core.kziepr.workers.dev/api/v1/miniapp/me', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Origin: 'https://sentravpn.pages.dev',
          'X-Telegram-Init-Data': initData,
        },
        body: JSON.stringify({}),
      }),
      env,
      {} as ExecutionContext
    );
    assert.equal(meResp.status, 200);
    assert.equal(meResp.headers.get('Access-Control-Allow-Origin'), 'https://sentravpn.pages.dev');

    const meBody = (await meResp.json()) as Record<string, any>;
    assert.equal(meBody.success, true);
    assert.equal(meBody.is_new_user, true);
    assert.equal(meBody.user.telegram_id, 424242);
    assert.match(String(meBody.subscription.connect_code), /^\d{8}$/);
    assert.equal(meBody.subscription.plan_label, 'Free');
    assert.equal(meBody.servers.online_nodes, 2);
    assert.equal(meBody.servers.countries_count, 2);
    assert.ok(meBody.downloads.android_apk.includes('SentraVPN-Android-Universal.apk'));
    assert.ok(meBody.referral.invite_link.includes('ref_424242'));

    // 4. Update unified credentials via POST /api/v1/miniapp/credentials
    const credsResp = await routeRequest(
      new Request('https://sentra-core.kziepr.workers.dev/api/v1/miniapp/credentials', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Telegram-Init-Data': initData,
        },
        body: JSON.stringify({
          username: 'nima_app',
          password: 'SuperSecretPassword123',
          confirm_password: 'SuperSecretPassword123',
        }),
      }),
      env
    );
    assert.equal(credsResp.status, 200);
    const credsBody = (await credsResp.json()) as Record<string, any>;
    assert.equal(credsBody.success, true);
    assert.equal(credsBody.username, 'nima_app');

    // Verify password is stored hashed (never plaintext) and reflected in /miniapp/me
    const dbUser = sqlite
      .prepare('SELECT username, password_hash FROM users WHERE telegram_id = ?')
      .get(424242) as { username: string; password_hash: string };
    assert.equal(dbUser.username, 'nima_app');
    assert.ok(dbUser.password_hash.startsWith('pbkdf2_sha256$'));
    assert.ok(!dbUser.password_hash.includes('SuperSecretPassword123'));
  } finally {
    sqlite.close();
  }
});

test('Telegram Bot omits removed Mini App graphic panel button from main menu and account view', async () => {
  const sqlite = setupDb();
  const db = createSqliteD1(sqlite);

  const env: Env = {
    DB: db,
    TELEGRAM_BOT_TOKEN: '123:tg-miniapp-btn-token',
    MINIAPP_URL: 'https://custom-sentra.pages.dev',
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

  try {
    // 1. /start clears legacy ReplyKeyboard and renders single Inline main menu without removed Mini App graphic panel button
    const startRes = await routeRequest(
      new Request('https://sentra-core.kziepr.workers.dev/api/v1/telegram/webhook', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          update_id: 901,
          message: {
            message_id: 1,
            chat: { id: 600123, type: 'private' },
            from: { id: 600123, first_name: 'Mina' },
            text: '/start',
          },
        }),
      }),
      env
    );
    assert.equal(startRes.status, 200);
    assert.equal(
      (sentCalls[0].body.reply_markup as Record<string, unknown>).remove_keyboard,
      true,
      '/start welcome must clear legacy ReplyKeyboard'
    );
    const startRows = (
      sentCalls[1].body.reply_markup as {
        inline_keyboard: Array<Array<{ text: string; web_app?: { url: string }; callback_data?: string }>>;
        keyboard?: unknown;
      }
    ).inline_keyboard;
    assert.equal((sentCalls[1].body.reply_markup as Record<string, unknown>).keyboard, undefined);
    const startInlineButtons = startRows.flat();
    const miniAppMainBtn = startInlineButtons.find(
      (b) => b.web_app?.url || b.text.includes('پنل گرافیکی')
    );
    assert.equal(miniAppMainBtn, undefined, 'Main inline menu must not contain graphic panel button');
    assert.equal(startRows[0][0].text, '👤 حساب کاربری', 'Row 1 must include 👤 حساب کاربری');
    assert.equal(
      startInlineButtons.some((b) => b.text.includes('فعال‌سازی کد لایسنس')),
      false,
      'Main inline menu must NOT include standalone license redemption button'
    );
    assert.ok(
      startInlineButtons.some((b) => b.text === '🤝 اهدای اوتباند / سابلینک'),
      'Main inline menu must use اهدای اوتباند / سابلینک wording'
    );

    // 2. Account view inline keyboard must NOT contain graphic panel button and must show full account details
    sqlite
      .prepare("UPDATE users SET username = 'mina_u', password_hash = 'pbkdf2_sha256$15000$a$b' WHERE telegram_id = 600123")
      .run();

    sentCalls.length = 0;
    const acctRes = await routeRequest(
      new Request('https://sentra-core.kziepr.workers.dev/api/v1/telegram/webhook', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          update_id: 902,
          message: {
            message_id: 2,
            chat: { id: 600123, type: 'private' },
            from: { id: 600123, first_name: 'Mina' },
            text: '👤 حساب کاربری',
          },
        }),
      }),
      env
    );
    assert.equal(acctRes.status, 200);
    const acctText = String(sentCalls[0].body.text || '');
    assert.ok(acctText.includes('👤 <b>حساب کاربری'), 'Account view must show header');
    assert.ok(acctText.includes('600123'), 'Account view must include numeric Telegram ID');
    assert.ok(acctText.includes('کد اتصال'), 'Account view must include 8-digit connect code');
    assert.ok(acctText.includes('اعتبار'), 'Account view must include validity info');
    assert.ok(acctText.includes('نامحدود'), 'Account view must show unlimited quota for free tier');
    const acctInlineFlat = (
      sentCalls[0].body.reply_markup as {
        inline_keyboard: Array<Array<{ text: string; web_app?: { url: string } }>>;
      }
    ).inline_keyboard.flat();
    assert.equal(
      acctInlineFlat.find((b) => b.web_app?.url || b.text.includes('پنل گرافیکی')),
      undefined,
      'Account view must not contain graphic panel button'
    );

    // 3. Upgrade Subscription view MUST contain 🔑 فعال‌سازی کد لایسنس (user_redeem_license)
    sentCalls.length = 0;
    const upgradeRes = await routeRequest(
      new Request('https://sentra-core.kziepr.workers.dev/api/v1/telegram/webhook', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          update_id: 903,
          message: {
            message_id: 3,
            chat: { id: 600123, type: 'private' },
            from: { id: 600123, first_name: 'Mina' },
            text: '💎 ارتقای اشتراک',
          },
        }),
      }),
      env
    );
    assert.equal(upgradeRes.status, 200);
    const upgradeInlineFlat = (
      sentCalls[0].body.reply_markup as {
        inline_keyboard: Array<Array<{ text: string; callback_data?: string }>>;
      }
    ).inline_keyboard.flat();
    const licenseInsideUpgrade = upgradeInlineFlat.find(
      (b) => b.callback_data === 'user_redeem_license'
    );
    assert.ok(licenseInsideUpgrade, 'Upgrade view must contain user_redeem_license inline button');
    assert.ok(
      licenseInsideUpgrade.text.includes('فعال‌سازی کد لایسنس'),
      'License button inside Upgrade must read فعال‌سازی کد لایسنس'
    );

    // 4. Static miniapp/index.html & sentra-client Hero + Upgrade Modal safety checks
    const miniappHtml = fs.readFileSync(
      new URL('../../../miniapp/index.html', import.meta.url),
      'utf-8'
    );
    assert.ok(miniappHtml.includes('dir="rtl"'));
    assert.ok(!miniappHtml.includes('innerHTML'), 'Mini App must avoid innerHTML for XSS safety');
    assert.ok(miniappHtml.includes('id="upgrade-modal"'), 'Mini App must have Upgrade Modal');
    assert.ok(miniappHtml.includes('id="input-license-key"'), 'Mini App must put license input inside Upgrade Modal');
    assert.ok(miniappHtml.includes('id="account-hero-title"'), 'Mini App must render Account Hero Card');

    const clientHome = fs.readFileSync(
      new URL('../../../sentra-client/src/components/HomeView.tsx', import.meta.url),
      'utf-8'
    );
    const clientSettings = fs.readFileSync(
      new URL('../../../sentra-client/src/components/SettingsView.tsx', import.meta.url),
      'utf-8'
    );
    const clientUpgradeModal = fs.readFileSync(
      new URL('../../../sentra-client/src/components/UpgradeModal.tsx', import.meta.url),
      'utf-8'
    );
    const clientTranslations = fs.readFileSync(
      new URL('../../../sentra-client/src/i18n/translations.ts', import.meta.url),
      'utf-8'
    );
    assert.ok(clientHome.includes('data-testid="dual-quota-meters"'), 'Client HomeView must render dual Static/Gaming quota meters');
    assert.ok(clientSettings.includes('data-testid="settings-account-card"'), 'Client SettingsView must render Account Settings card');
    assert.ok(clientSettings.includes('data-testid="account-connect-code"'), 'Client SettingsView must house the 8-digit Connect Code');
    assert.ok(clientUpgradeModal.includes('data-testid="upgrade-license-input"'), 'Client UpgradeModal must contain license input');
    assert.ok(clientTranslations.includes('اهدای اوتباند / سابلینک'), 'Client translations must use اهدای اوتباند / سابلینک');
    assert.equal(clientTranslations.includes('اهدای نود'), false, 'Client translations must not say اهدای نود');
  } finally {
    globalThis.fetch = originalFetch;
    sqlite.close();
  }
});

test('POST /api/v1/license/redeem authenticates Mini App & Client sessions, upgrades plan atomically, and rejects invalid/duplicate keys', async () => {
  const sqlite = setupDb();
  const db = createSqliteD1(sqlite);
  resetAllWorkerCachesForTests();

  const botToken = '777888:license-redeem-test-token';
  const env: Env = {
    DB: db,
    TELEGRAM_BOT_TOKEN: botToken,
    BOT_USERNAME: 'SentraVPNBot',
  };

  try {
    sqlite
      .prepare(
        `INSERT INTO users (id, user_uuid, telegram_id, first_name, username, role)
         VALUES (101, 'uuid-lic-101', 919191, 'Sara', 'sara_user', 'user')`
      )
      .run();
    sqlite
      .prepare(
        `INSERT INTO subscriptions (user_id, token, connect_code, tier, plan_tier, status, expires_at, quota_bytes, used_bytes, account_rev)
         VALUES (101, 'tok-lic-client-101', '87654321', 'Sentra Lite', 'free', 'active', '2099-01-01T00:00:00Z', 5368709120, 0, 1)`
      )
      .run();
    sqlite
      .prepare(
        `INSERT INTO license_keys (license_key, plan_tier, duration_days, status)
         VALUES
           ('SENTRA-PRO1-2026', 'pro', 30, 'active'),
           ('SENTRA-FLOW-2026', 'flow_plus', 30, 'active')`
      )
      .run();

    // 1. Unauthenticated request must fail 401
    const unauthRes = await routeRequest(
      new Request('https://sentra-core.kziepr.workers.dev/api/v1/license/redeem', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ license_key: 'SENTRA-PRO1-2026' }),
      }),
      env
    );
    assert.equal(unauthRes.status, 401);

    // 2. Client token auth redeems SENTRA-PRO1-2026 and upgrades subscription to Pro
    const clientRedeem = await routeRequest(
      new Request('https://sentra-core.kziepr.workers.dev/api/v1/license/redeem', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Subscription-Token': 'tok-lic-client-101',
        },
        body: JSON.stringify({ license_key: 'SENTRA-PRO1-2026' }),
      }),
      env
    );
    assert.equal(clientRedeem.status, 200);
    const clientBody = (await clientRedeem.json()) as Record<string, any>;
    assert.equal(clientBody.success, true);
    assert.equal(clientBody.plan_tier, 'pro');
    assert.equal(clientBody.duration_days, 30);

    // 3. Reusing the same key must fail 400 (atomic single-use)
    const dupRes = await routeRequest(
      new Request('https://sentra-core.kziepr.workers.dev/api/v1/license/redeem', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Subscription-Token': 'tok-lic-client-101',
        },
        body: JSON.stringify({ license_key: 'SENTRA-PRO1-2026' }),
      }),
      env
    );
    assert.equal(dupRes.status, 400);

    // 4. Mini App initData auth redeems SENTRA-FLOW-2026
    const initData = await signTelegramInitDataForTests(
      {
        auth_date: String(Math.floor(Date.now() / 1000)),
        user: JSON.stringify({
          id: 919191,
          first_name: 'Sara',
          username: 'sara_tg',
        }),
      },
      botToken
    );
    const tmaRedeem = await routeRequest(
      new Request('https://sentra-core.kziepr.workers.dev/api/v1/license/redeem', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Telegram-Init-Data': initData,
        },
        body: JSON.stringify({ license_key: 'SENTRA-FLOW-2026' }),
      }),
      env
    );
    assert.equal(tmaRedeem.status, 200);
    const tmaBody = (await tmaRedeem.json()) as Record<string, any>;
    assert.equal(tmaBody.success, true);
    assert.equal(tmaBody.plan_tier, 'flow_plus');
  } finally {
    sqlite.close();
  }
});
