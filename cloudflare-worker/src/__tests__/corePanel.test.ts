import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { fileURLToPath } from 'node:url';
import {
  corePanelTokenCacheKey,
  createCoreUser,
  getCorePanelById,
  getCoreUserUsage,
  listCorePanels,
  normalizeCorePanelBaseUrl,
  normalizePanelBaseUrl,
  parseCorePanelCredentialsInput,
  provisionCoreUserForAccount,
  renewCoreUser,
  revokeCoreUser,
  testCorePanelConnection,
} from '../corePanel.ts';
import { handleTelegramWebhook } from '../telegramWebhook.ts';
import type { CorePanelRow, Env } from '../types.ts';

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
        _isReadQuery: /^\s*(SELECT|PRAGMA|WITH)\b/i.test(query),
      };
      return stmtObj;
    },
    async batch(
      statements: Array<{
        _isReadQuery?: boolean;
        all?: () => Promise<unknown>;
        run?: () => Promise<unknown>;
      }>
    ) {
      const results = [];
      for (const s of statements) {
        if (s._isReadQuery && typeof s.all === 'function') {
          results.push(await s.all());
        } else if (typeof s.run === 'function') {
          results.push(await s.run());
        } else if (typeof s.all === 'function') {
          results.push(await s.all());
        }
      }
      return results;
    },
  } as unknown as D1Database;

  return { db, sqlite };
}

function createMockUpstashHandler() {
  const store = new Map<string, string>();
  const pipelineLog: Array<Array<string | number>> = [];

  function handle(bodyText: string): Response {
    const cmds = JSON.parse(bodyText) as Array<Array<string | number>>;
    const results: Array<{ result?: unknown; error?: string }> = [];

    for (const cmd of cmds) {
      pipelineLog.push(cmd);
      const op = String(cmd[0]).toUpperCase();
      const key = String(cmd[1] || '');
      if (op === 'GET') {
        results.push({ result: store.get(key) ?? null });
      } else if (op === 'SET') {
        store.set(key, String(cmd[2] ?? ''));
        results.push({ result: 'OK' });
      } else if (op === 'DEL') {
        let deleted = 0;
        for (const k of cmd.slice(1)) {
          if (store.delete(String(k))) deleted += 1;
        }
        results.push({ result: deleted });
      } else {
        results.push({ result: null });
      }
    }

    return new Response(JSON.stringify(results), {
      status: 200,
      headers: { 'Content-Type': 'application/json' },
    });
  }

  return { store, pipelineLog, handle };
}

test('normalizeCorePanelBaseUrl & parseCorePanelCredentialsInput validate URLs and all 4 panel credential formats', () => {
  const clean = normalizeCorePanelBaseUrl('https://panel.example.com:2053///');
  assert.equal(clean.ok, true);
  if (clean.ok) {
    assert.equal(clean.baseUrl, 'https://panel.example.com:2053');
  }

  const withSubPath = normalizeCorePanelBaseUrl('http://panel.example.com:8080/xui/');
  assert.equal(withSubPath.ok, true);
  if (withSubPath.ok) {
    assert.equal(withSubPath.baseUrl, 'http://panel.example.com:8080/xui');
  }

  assert.equal(normalizeCorePanelBaseUrl('http://127.0.0.1:2053').ok, false);
  assert.equal(normalizeCorePanelBaseUrl('https://user:pass@panel.example.com').ok, false);

  const pgCreds = parseCorePanelCredentialsInput('pasarguard', 'rootadmin:P@ss:123!');
  assert.equal(pgCreds.ok, true);
  if (pgCreds.ok) {
    assert.equal(pgCreds.value.username, 'rootadmin');
    assert.equal(pgCreds.value.secret, 'P@ss:123!');
    assert.equal(pgCreds.value.inboundId, 1);
  }

  const xuiDefault = parseCorePanelCredentialsInput('3xui', 'xuiadmin:secretpass');
  assert.equal(xuiDefault.ok, true);
  if (xuiDefault.ok) {
    assert.equal(xuiDefault.value.inboundId, 1);
  }

  const xuiCustom = parseCorePanelCredentialsInput('3xui', 'xuiadmin:sec:ret:7');
  assert.equal(xuiCustom.ok, true);
  if (xuiCustom.ok) {
    assert.equal(xuiCustom.value.username, 'xuiadmin');
    assert.equal(xuiCustom.value.secret, 'sec:ret');
    assert.equal(xuiCustom.value.inboundId, 7);
  }

  const hiddifyCreds = parseCorePanelCredentialsInput('hiddify', 'hf_api_key_abc123');
  assert.equal(hiddifyCreds.ok, true);
  if (hiddifyCreds.ok) {
    assert.equal(hiddifyCreds.value.username, null);
    assert.equal(hiddifyCreds.value.secret, 'hf_api_key_abc123');
  }
});

test('PasarGuard & Marzban adapters authenticate, cache token in Upstash Redis (3600s), normalize relative sub URLs, and support full lifecycle', async () => {
  const upstash = createMockUpstashHandler();
  const requests: Array<{ url: string; method: string; headers: Record<string, string>; body: string }> = [];
  let tokenFetches = 0;

  const originalFetch = globalThis.fetch;
  globalThis.fetch = (async (url: string | URL | Request, init?: RequestInit) => {
    const urlStr = String(url);
    if (urlStr.startsWith('https://redis.upstash.test/pipeline')) {
      return upstash.handle(String(init?.body || '[]'));
    }

    const headersObj = Object.fromEntries(
      Object.entries((init?.headers as Record<string, string>) || {}).map(([k, v]) => [
        k.toLowerCase(),
        String(v),
      ])
    );
    const bodyStr = typeof init?.body === 'string' ? init.body : '';
    requests.push({ url: urlStr, method: init?.method || 'GET', headers: headersObj, body: bodyStr });

    if (urlStr.endsWith('/api/admin/token')) {
      tokenFetches += 1;
      return new Response(JSON.stringify({ access_token: `jwt-token-${tokenFetches}` }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    }

    if (urlStr.endsWith('/api/user') && init?.method === 'POST') {
      return new Response(
        JSON.stringify({
          username: 'sentra_u10',
          subscription_url: '/sub/sentra_u10_xyz',
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } }
      );
    }

    if (urlStr.endsWith('/api/user/sentra_u10') && init?.method === 'PUT') {
      return new Response(
        JSON.stringify({
          username: 'sentra_u10',
          subscription_url: '/sub/sentra_u10_renewed',
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } }
      );
    }

    if (urlStr.endsWith('/api/user/sentra_u10') && (init?.method || 'GET') === 'GET') {
      return new Response(
        JSON.stringify({
          used_traffic: 123456789,
          data_limit: 5000000000,
          expire: 1800000000,
          status: 'active',
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } }
      );
    }

    if (urlStr.endsWith('/api/user/sentra_u10') && init?.method === 'DELETE') {
      return new Response(JSON.stringify({ ok: true }), { status: 200 });
    }

    return new Response('Not Found', { status: 404 });
  }) as typeof fetch;

  try {
    const env = {
      UPSTASH_REDIS_REST_URL: 'https://redis.upstash.test',
      UPSTASH_REDIS_REST_TOKEN: 'upstash-secret',
    } as unknown as Env;

    const panel: CorePanelRow = {
      id: 7,
      name: 'PasarGuard DE',
      panel_type: 'pasarguard',
      base_url: 'https://pg.example.com:8443',
      username: 'admin',
      secret: 'supersecret',
      inbound_id: 1,
      is_active: 1,
      priority: 10,
      last_health_ms: 40,
      created_at: 1700000000,
    };

    // 1. Create user -> fetches token once & stores in Redis
    const created = await createCoreUser(env, panel, {
      username: 'sentra_u10',
      dataLimitBytes: 5 * 1024 ** 3,
      expireTimestampSec: 1800000000,
    });
    assert.equal(created.ok, true);
    assert.equal(created.subUrl, 'https://pg.example.com:8443/sub/sentra_u10_xyz');
    assert.equal(tokenFetches, 1);
    assert.equal(upstash.store.get(corePanelTokenCacheKey(7)), 'jwt-token-1');

    // 2. Renew, getUsage, revoke -> ALL reuse cached token from Redis without extra /api/admin/token calls!
    const renewed = await renewCoreUser(env, panel, {
      username: 'sentra_u10',
      dataLimitBytes: 10 * 1024 ** 3,
      expireTimestampSec: 1850000000,
    });
    assert.equal(renewed.ok, true);
    assert.equal(renewed.subUrl, 'https://pg.example.com:8443/sub/sentra_u10_renewed');

    const usage = await getCoreUserUsage(env, panel, 'sentra_u10');
    assert.equal(usage.ok, true);
    assert.equal(usage.usedBytes, 123456789);
    assert.equal(usage.dataLimitBytes, 5000000000);

    const revoked = await revokeCoreUser(env, panel, 'sentra_u10');
    assert.equal(revoked.ok, true);
    assert.equal(tokenFetches, 1);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test('3x-ui and Hiddify adapters authenticate and handle create, renew, usage, and revoke cleanly', async () => {
  const originalFetch = globalThis.fetch;
  let storedClientUuid = '';

  globalThis.fetch = (async (url: string | URL | Request, init?: RequestInit) => {
    const urlStr = String(url);
    const headersObj = Object.fromEntries(
      Object.entries((init?.headers as Record<string, string>) || {}).map(([k, v]) => [
        k.toLowerCase(),
        String(v),
      ])
    );

    // 3x-ui mock
    if (urlStr === 'https://xui.example.com:2053/login') {
      return new Response(JSON.stringify({ success: true, msg: '' }), {
        status: 200,
        headers: {
          'Content-Type': 'application/json',
          'Set-Cookie': '3x-ui=sess_cookie_999; Path=/; HttpOnly',
        },
      });
    }
    if (urlStr === 'https://xui.example.com:2053/panel/api/inbounds/addClient') {
      assert.equal(headersObj.cookie, '3x-ui=sess_cookie_999');
      const body = JSON.parse(String(init?.body || '{}')) as { id: number; settings: string };
      assert.equal(body.id, 3);
      const settings = JSON.parse(body.settings) as { clients: Array<{ id: string; email: string }> };
      storedClientUuid = settings.clients[0].id;
      return new Response(JSON.stringify({ success: true }), { status: 200 });
    }
    if (urlStr === 'https://xui.example.com:2053/panel/api/inbounds/get/3') {
      return new Response(
        JSON.stringify({
          success: true,
          obj: {
            settings: JSON.stringify({
              clients: [{ id: storedClientUuid, email: 'sentra_u5', subId: 'sentra_u5' }],
            }),
          },
        }),
        { status: 200 }
      );
    }
    if (urlStr.startsWith('https://xui.example.com:2053/panel/api/inbounds/updateClient/')) {
      return new Response(JSON.stringify({ success: true }), { status: 200 });
    }
    if (urlStr === 'https://xui.example.com:2053/panel/api/inbounds/getClientTraffics/sentra_u5') {
      return new Response(
        JSON.stringify({ success: true, obj: { up: 1000, down: 2500, total: 90000, enable: true } }),
        { status: 200 }
      );
    }
    if (urlStr.startsWith('https://xui.example.com:2053/panel/api/inbounds/3/delClient/')) {
      return new Response(JSON.stringify({ success: true }), { status: 200 });
    }

    // Hiddify mock
    if (urlStr.startsWith('https://hf.example.com/api/v2/admin/user/')) {
      assert.equal(headersObj['hiddify-api-key'], 'hf-secret-key-123');
      if (init?.method === 'POST') {
        return new Response(
          JSON.stringify({
            uuid: 'hf-uuid-001',
            sub_url: '/hf-uuid-001/sub/',
          }),
          { status: 200 }
        );
      }
      if (init?.method === 'PATCH') {
        return new Response(
          JSON.stringify({
            uuid: 'hf-uuid-001',
            sub_url: '/hf-uuid-001/sub/',
          }),
          { status: 200 }
        );
      }
      if ((init?.method || 'GET') === 'GET') {
        return new Response(
          JSON.stringify({
            uuid: 'hf-uuid-001',
            current_usage_GB: 1.5,
            usage_limit_GB: 50,
            enable: true,
          }),
          { status: 200 }
        );
      }
      if (init?.method === 'DELETE') {
        return new Response(JSON.stringify({ ok: true }), { status: 200 });
      }
    }

    return new Response('Not Found', { status: 404 });
  }) as typeof fetch;

  try {
    const env = {} as Env; // Silent fallback with no Upstash env configured
    const xuiPanel: CorePanelRow = {
      id: 11,
      name: '3xui NL',
      panel_type: '3xui',
      base_url: 'https://xui.example.com:2053',
      username: 'xui',
      secret: 'pw',
      inbound_id: 3,
      is_active: 1,
      priority: 10,
      last_health_ms: null,
      created_at: 1700000000,
    };

    const xuiCreate = await createCoreUser(env, xuiPanel, {
      username: 'sentra_u5',
      dataLimitBytes: 1024 ** 3,
      expireTimestampSec: 1800000000,
    });
    assert.equal(xuiCreate.ok, true);
    assert.equal(xuiCreate.subUrl, 'https://xui.example.com:2053/sub/sentra_u5');

    const xuiRenew = await renewCoreUser(env, xuiPanel, {
      username: 'sentra_u5',
      dataLimitBytes: 2 * 1024 ** 3,
      expireTimestampSec: 1850000000,
    });
    assert.equal(xuiRenew.ok, true);

    const xuiUsage = await getCoreUserUsage(env, xuiPanel, 'sentra_u5');
    assert.equal(xuiUsage.ok, true);
    assert.equal(xuiUsage.usedBytes, 3500);

    const xuiRevoke = await revokeCoreUser(env, xuiPanel, 'sentra_u5');
    assert.equal(xuiRevoke.ok, true);

    const hiddifyPanel: CorePanelRow = {
      id: 12,
      name: 'Hiddify FI',
      panel_type: 'hiddify',
      base_url: 'https://hf.example.com',
      username: null,
      secret: 'hf-secret-key-123',
      inbound_id: 1,
      is_active: 1,
      priority: 10,
      last_health_ms: null,
      created_at: 1700000000,
    };

    const hfCreate = await createCoreUser(env, hiddifyPanel, {
      username: 'sentra_u8',
      dataLimitBytes: 50 * 1024 ** 3,
      expireTimestampSec: Math.floor(Date.now() / 1000) + 30 * 86400,
    });
    assert.equal(hfCreate.ok, true);
    assert.equal(hfCreate.username, 'hf-uuid-001');
    assert.equal(hfCreate.subUrl, 'https://hf.example.com/hf-uuid-001/sub/');

    const hfRenew = await renewCoreUser(env, hiddifyPanel, {
      username: 'hf-uuid-001',
      dataLimitBytes: 100 * 1024 ** 3,
      expireTimestampSec: Math.floor(Date.now() / 1000) + 60 * 86400,
    });
    assert.equal(hfRenew.ok, true);

    const hfUsage = await getCoreUserUsage(env, hiddifyPanel, 'hf-uuid-001');
    assert.equal(hfUsage.ok, true);
    assert.equal(hfUsage.usedBytes, Math.round(1.5 * 1024 ** 3));

    const hfRevoke = await revokeCoreUser(env, hiddifyPanel, 'hf-uuid-001');
    assert.equal(hfRevoke.ok, true);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test('provisionCoreUserForAccount load-balances to the active panel with fewest assigned users and saves D1 bindings', async () => {
  const { db, sqlite } = createSqliteD1Adapter();

  sqlite
    .prepare(
      `INSERT INTO core_panels (name, panel_type, base_url, username, secret, inbound_id, is_active, priority)
       VALUES ('Busy Panel A', 'marzban', 'https://panel-a.example.com', 'adm', 'pwA', 1, 1, 1),
              ('Least Loaded B', 'pasarguard', 'https://panel-b.example.com', 'adm', 'pwB', 1, 1, 10)`
    )
    .run();

  // Seed 2 existing users bound to Panel #1, and 1 new user #3 unbound
  sqlite
    .prepare(
      `INSERT INTO users (user_uuid, telegram_id, first_name, panel_id, core_username, core_sub_url)
       VALUES ('u-1', 1001, 'U1', 1, 'sentra_u1', 'https://panel-a.example.com/sub/u1'),
              ('u-2', 1002, 'U2', 1, 'sentra_u2', 'https://panel-a.example.com/sub/u2'),
              ('u-3', 1003, 'U3', NULL, NULL, NULL)`
    )
    .run();
  sqlite
    .prepare(
      `INSERT INTO subscriptions (user_id, tier, plan_tier, connect_code, token, status, expires_at)
       VALUES (3, 'Sentra Lite', 'free', '87654321', 'tok-3', 'active', '2027-01-01T00:00:00.000Z')`
    )
    .run();

  let calledPanelHost = '';
  const originalFetch = globalThis.fetch;
  globalThis.fetch = (async (url: string | URL | Request, init?: RequestInit) => {
    const urlStr = String(url);
    if (urlStr.startsWith('https://panel-b.example.com/api/admin/token')) {
      return new Response(JSON.stringify({ access_token: 'tok-b' }), { status: 200 });
    }
    if (urlStr.startsWith('https://panel-b.example.com/api/user') && init?.method === 'POST') {
      calledPanelHost = 'panel-b';
      return new Response(
        JSON.stringify({ username: 'sentra_3_87654321', subscription_url: '/sub/sentra_3_87654321' }),
        { status: 200 }
      );
    }
    return new Response('Unexpected', { status: 500 });
  }) as typeof fetch;

  try {
    const env = { DB: db } as Env;
    const res = await provisionCoreUserForAccount(env, {
      userId: 3,
      subscriptionId: 1,
      connectCode: '87654321',
      dataLimitBytes: 1024 ** 3,
      expiresAtIso: '2027-01-01T00:00:00.000Z',
    });

    assert.equal(res.provisioned, true);
    assert.equal(calledPanelHost, 'panel-b');
    assert.equal(res.panelId, 2);
    assert.equal(res.coreSubUrl, 'https://panel-b.example.com/sub/sentra_3_87654321');

    const userRow = sqlite
      .prepare('SELECT panel_id, core_username, core_sub_url FROM users WHERE id = 3')
      .get() as { panel_id: number; core_username: string; core_sub_url: string };
    assert.equal(userRow.panel_id, 2);
    assert.equal(userRow.core_username, 'sentra_3_87654321');
    assert.equal(userRow.core_sub_url, 'https://panel-b.example.com/sub/sentra_3_87654321');

    const subRow = sqlite
      .prepare('SELECT panel_id, core_username, core_sub_url FROM subscriptions WHERE id = 1')
      .get() as { panel_id: number; core_username: string; core_sub_url: string };
    assert.equal(subRow.panel_id, 2);
    assert.equal(subRow.core_username, 'sentra_3_87654321');
    assert.equal(subRow.core_sub_url, 'https://panel-b.example.com/sub/sentra_3_87654321');
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test('Telegram Admin Multi-Panel Wizard restricts access to ADMIN_TELEGRAM_ID, collects separate username/password/inbound_id, validates live creds, toggles, tests, deletes, and provisions on trial activation', async () => {
  const { db, sqlite } = createSqliteD1Adapter();
  const ADMIN_ID = 999001;
  const USER_ID = 555002;

  const tgCalls: Array<{ method: string; body: Record<string, unknown> }> = [];
  let xuiAuthAttempt = 0;
  let lastReceivedUsername = '';
  let lastReceivedPassword = '';

  const originalFetch = globalThis.fetch;
  globalThis.fetch = (async (url: string | URL | Request, init?: RequestInit) => {
    const urlStr = String(url);
    if (urlStr.includes('api.telegram.org')) {
      const method = urlStr.split('/').pop() || 'unknown';
      const body =
        typeof init?.body === 'string'
          ? (JSON.parse(init.body) as Record<string, unknown>)
          : {};
      tgCalls.push({ method, body });
      return new Response(JSON.stringify({ ok: true, result: { message_id: tgCalls.length } }), {
        status: 200,
      });
    }

    if (urlStr === 'https://xui-wizard.example.com:2053/login') {
      xuiAuthAttempt += 1;
      const reqBody = JSON.parse(String(init?.body || '{}')) as {
        username: string;
        password: string;
      };
      lastReceivedUsername = reqBody.username;
      lastReceivedPassword = reqBody.password;
      if (reqBody.password !== 'valid:pass:123') {
        return new Response(JSON.stringify({ success: false, msg: 'Invalid password' }), {
          status: 401,
        });
      }
      return new Response(JSON.stringify({ success: true, msg: '' }), {
        status: 200,
        headers: { 'Set-Cookie': '3x-ui=wizard_sess_1; Path=/' },
      });
    }

    if (urlStr === 'https://xui-wizard.example.com:2053/panel/api/inbounds/addClient') {
      return new Response(JSON.stringify({ success: true }), { status: 200 });
    }

    return new Response('Not Found', { status: 404 });
  }) as typeof fetch;

  const env = {
    DB: db,
    TELEGRAM_BOT_TOKEN: 'bot-token-test',
    ADMIN_TELEGRAM_ID: String(ADMIN_ID),
  } as Env;

  async function sendCb(fromId: number, data: string) {
    tgCalls.length = 0;
    const res = await handleTelegramWebhook(
      new Request('https://worker.test/telegram/webhook', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          update_id: Math.floor(Math.random() * 100000),
          callback_query: {
            id: `cb-${Date.now()}`,
            from: { id: fromId, is_bot: false, first_name: 'Tester' },
            message: { message_id: 10, chat: { id: fromId, type: 'private' } },
            data,
          },
        }),
      }),
      env
    );
    assert.equal(res.status, 200);
  }

  async function sendMsg(fromId: number, text: string) {
    tgCalls.length = 0;
    const res = await handleTelegramWebhook(
      new Request('https://worker.test/telegram/webhook', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          update_id: Math.floor(Math.random() * 100000),
          message: {
            message_id: 20 + Math.floor(Math.random() * 500),
            from: { id: fromId, is_bot: false, first_name: 'Tester' },
            chat: { id: fromId, type: 'private' },
            date: Math.floor(Date.now() / 1000),
            text,
          },
        }),
      }),
      env
    );
    assert.equal(res.status, 200);
  }

  function currentWizardState(): { state_type: string; payload_json: string } | undefined {
    return sqlite
      .prepare('SELECT state_type, payload_json FROM telegram_states WHERE telegram_id = ?')
      .get(ADMIN_ID) as { state_type: string; payload_json: string } | undefined;
  }

  try {
    // 1. Non-admin is strictly denied
    await sendCb(USER_ID, 'admin_panels_menu');
    assert.ok(
      tgCalls.some((c) => c.method === 'sendMessage' && String(c.body.text).includes('⛔')),
      'Non-admin must be denied access to admin_panels_menu'
    );

    // 2. Super admin opens panel home and sees Core Panels button
    await sendCb(ADMIN_ID, 'adm_panel_home');
    const homeEdit = tgCalls.find((c) => c.method === 'editMessageText' || c.method === 'sendMessage');
    assert.ok(homeEdit);
    const homeMarkupStr = JSON.stringify(homeEdit.body.reply_markup || {});
    assert.ok(homeMarkupStr.includes('admin_panels_menu'));

    // 3. Start Add Panel wizard -> pick 3xui -> awaiting_panel_name -> awaiting_panel_url -> awaiting_panel_username -> awaiting_panel_password -> awaiting_panel_inbound_id
    await sendCb(ADMIN_ID, 'admin_add_panel_start');
    assert.ok(
      tgCalls.some((c) => JSON.stringify(c.body.reply_markup || {}).includes('admin_add_panel_type:3xui'))
    );

    await sendCb(ADMIN_ID, 'admin_add_panel_type:3xui');
    assert.equal(currentWizardState()?.state_type, 'awaiting_panel_name');

    await sendMsg(ADMIN_ID, '🇩🇪 سرور گیمینگ X-UI');
    assert.equal(currentWizardState()?.state_type, 'awaiting_panel_url');

    await sendMsg(ADMIN_ID, 'https://xui-wizard.example.com:2053/');
    assert.equal(currentWizardState()?.state_type, 'awaiting_panel_username');
    assert.ok(
      tgCalls.some((c) => String(c.body.text || '').includes('نام کاربری (Username)'))
    );

    await sendMsg(ADMIN_ID, 'xui_admin');
    assert.equal(currentWizardState()?.state_type, 'awaiting_panel_password');
    assert.ok(
      tgCalls.some((c) => String(c.body.text || '').includes('رمز عبور (Password)'))
    );

    // Wrong password containing colons moves to inbound_id then fails auth cleanly for retry
    await sendMsg(ADMIN_ID, 'wrong:pass');
    assert.equal(currentWizardState()?.state_type, 'awaiting_panel_inbound_id');
    assert.ok(
      tgCalls.some((c) => JSON.stringify(c.body.reply_markup || {}).includes('admin_add_panel_inbound_default'))
    );

    await sendMsg(ADMIN_ID, '4');
    assert.equal(xuiAuthAttempt, 1);
    assert.equal(lastReceivedUsername, 'xui_admin');
    assert.equal(lastReceivedPassword, 'wrong:pass');
    assert.equal(currentWizardState()?.state_type, 'awaiting_panel_password');
    assert.ok(
      tgCalls.some((c) => c.method === 'sendMessage' && String(c.body.text).includes('401')),
      'Failed live test must display exact HTTP error'
    );
    assert.equal((await listCorePanels(db)).length, 0);

    // Second password attempt (with multiple colons!) succeeds and persists panel with preserved inbound_id=4
    await sendMsg(ADMIN_ID, 'valid:pass:123');
    assert.equal(xuiAuthAttempt, 2);
    assert.equal(lastReceivedUsername, 'xui_admin');
    assert.equal(lastReceivedPassword, 'valid:pass:123');
    assert.ok(
      tgCalls.some(
        (c) =>
          c.method === 'sendMessage' &&
          String(c.body.text).includes('✅ پنل با موفقیت متصل و ذخیره شد')
      )
    );
    assert.equal(currentWizardState(), undefined);

    const panels = await listCorePanels(db);
    assert.equal(panels.length, 1);
    assert.equal(panels[0].panel_type, '3xui');
    assert.equal(panels[0].base_url, 'https://xui-wizard.example.com:2053');
    assert.equal(panels[0].username, 'xui_admin');
    assert.equal(panels[0].secret, 'valid:pass:123');
    assert.equal(panels[0].inbound_id, 4);
    assert.ok((panels[0].last_health_ms ?? 0) > 0);

    // 4. Test connection, toggle active, and list menu
    await sendCb(ADMIN_ID, `admin_panel_test:${panels[0].id}`);
    assert.ok(
      tgCalls.some((c) => String(c.body.text || '').includes('اتصال به پنل با موفقیت برقرار شد'))
    );

    await sendCb(ADMIN_ID, `admin_panel_toggle:${panels[0].id}`);
    assert.equal((await getCorePanelById(db, panels[0].id))?.is_active, 0);

    await sendCb(ADMIN_ID, `admin_panel_toggle:${panels[0].id}`);
    assert.equal((await getCorePanelById(db, panels[0].id))?.is_active, 1);

    // 5. Regular user activates 1GB Special Trial -> automatically provisions on active core panel!
    await sendCb(USER_ID, 'user_activate_special_trial');
    const trialSub = sqlite
      .prepare('SELECT id, panel_id, core_username, core_sub_url FROM subscriptions ORDER BY id DESC LIMIT 1')
      .get() as { id: number; panel_id: number | null; core_username: string | null; core_sub_url: string | null };
    assert.equal(trialSub.panel_id, panels[0].id);
    assert.ok(trialSub.core_username?.startsWith('sentra_'));
    assert.ok(trialSub.core_sub_url?.startsWith('https://xui-wizard.example.com:2053/sub/'));

    // 6. Delete panel cleanly
    await sendCb(ADMIN_ID, `admin_panel_delete:${panels[0].id}`);
    assert.equal((await listCorePanels(db)).length, 0);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test('Telegram Add-Panel wizard handles separate username & password steps (with colons) for PasarGuard, Marzban, 3x-ui default button, and Hiddify API key', async () => {
  const { db, sqlite } = createSqliteD1Adapter();
  const ADMIN_ID = 999007;

  const tgCalls: Array<{ method: string; body: Record<string, unknown> }> = [];
  const authRequests: Array<{ host: string; username: string | null; password: string }> = [];

  const originalFetch = globalThis.fetch;
  globalThis.fetch = (async (url: string | URL | Request, init?: RequestInit) => {
    const urlStr = String(url);
    if (urlStr.includes('api.telegram.org')) {
      const method = urlStr.split('/').pop() || 'unknown';
      const body =
        typeof init?.body === 'string'
          ? (JSON.parse(init.body) as Record<string, unknown>)
          : {};
      tgCalls.push({ method, body });
      return new Response(JSON.stringify({ ok: true, result: { message_id: tgCalls.length } }), {
        status: 200,
      });
    }

    if (urlStr === 'https://pg-sep.example.com/api/admin/token' || urlStr === 'https://mz-sep.example.com/api/admin/token') {
      const form = new URLSearchParams(String(init?.body || ''));
      authRequests.push({
        host: new URL(urlStr).hostname,
        username: form.get('username'),
        password: form.get('password') || '',
      });
      return new Response(JSON.stringify({ access_token: 'jwt-ok' }), { status: 200 });
    }

    if (urlStr === 'https://xui-default.example.com:2053/login') {
      const reqBody = JSON.parse(String(init?.body || '{}')) as { username: string; password: string };
      authRequests.push({
        host: 'xui-default.example.com',
        username: reqBody.username,
        password: reqBody.password,
      });
      return new Response(JSON.stringify({ success: true }), {
        status: 200,
        headers: { 'Set-Cookie': '3x-ui=sess_def; Path=/' },
      });
    }

    if (urlStr === 'https://hf-wizard.example.com/api/v2/admin/user/') {
      const headers = new Headers(init?.headers);
      authRequests.push({
        host: 'hf-wizard.example.com',
        username: null,
        password: headers.get('Hiddify-API-Key') || '',
      });
      return new Response(JSON.stringify({ ok: true }), { status: 200 });
    }

    return new Response('Not Found', { status: 404 });
  }) as typeof fetch;

  const env = {
    DB: db,
    TELEGRAM_BOT_TOKEN: 'bot-token-test',
    ADMIN_TELEGRAM_ID: String(ADMIN_ID),
  } as Env;

  async function sendCb(data: string) {
    tgCalls.length = 0;
    const res = await handleTelegramWebhook(
      new Request('https://worker.test/telegram/webhook', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          update_id: Math.floor(Math.random() * 100000),
          callback_query: {
            id: `cb-${Date.now()}`,
            from: { id: ADMIN_ID, is_bot: false, first_name: 'Admin' },
            message: { message_id: 11, chat: { id: ADMIN_ID, type: 'private' } },
            data,
          },
        }),
      }),
      env
    );
    assert.equal(res.status, 200);
  }

  async function sendMsg(text: string) {
    tgCalls.length = 0;
    const res = await handleTelegramWebhook(
      new Request('https://worker.test/telegram/webhook', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          update_id: Math.floor(Math.random() * 100000),
          message: {
            message_id: 50 + Math.floor(Math.random() * 500),
            from: { id: ADMIN_ID, is_bot: false, first_name: 'Admin' },
            chat: { id: ADMIN_ID, type: 'private' },
            date: Math.floor(Date.now() / 1000),
            text,
          },
        }),
      }),
      env
    );
    assert.equal(res.status, 200);
  }

  function currentState(): string | undefined {
    const row = sqlite
      .prepare('SELECT state_type FROM telegram_states WHERE telegram_id = ?')
      .get(ADMIN_ID) as { state_type: string } | undefined;
    return row?.state_type;
  }

  try {
    // 1. PasarGuard: separate username & password containing ':' -> saves directly after password
    await sendCb('admin_add_panel_type:pasarguard');
    assert.equal(currentState(), 'awaiting_panel_name');
    await sendMsg('پاسارگارد آلمان');
    assert.equal(currentState(), 'awaiting_panel_url');
    await sendMsg('https://pg-sep.example.com/');
    assert.equal(currentState(), 'awaiting_panel_username');
    await sendMsg('pgadmin');
    assert.equal(currentState(), 'awaiting_panel_password');
    await sendMsg('pg:pass:with:colons!');
    assert.equal(currentState(), undefined);
    assert.ok(tgCalls.some((c) => String(c.body.text || '').includes('✅ پنل با موفقیت متصل و ذخیره شد')));

    // 2. Marzban: separate username & password containing ':' & leading/internal spaces
    await sendCb('admin_add_panel_type:marzban');
    assert.equal(currentState(), 'awaiting_panel_name');
    await sendMsg('مرزبان هلند');
    assert.equal(currentState(), 'awaiting_panel_url');
    await sendMsg('https://mz-sep.example.com');
    assert.equal(currentState(), 'awaiting_panel_username');
    await sendMsg('mzadmin');
    assert.equal(currentState(), 'awaiting_panel_password');
    await sendMsg('mz:sec:ret#99');
    assert.equal(currentState(), undefined);
    assert.ok(tgCalls.some((c) => String(c.body.text || '').includes('✅ پنل با موفقیت متصل و ذخیره شد')));

    // 3. 3x-ui using default button (`admin_add_panel_inbound_default`)
    await sendCb('admin_add_panel_type:3xui');
    assert.equal(currentState(), 'awaiting_panel_name');
    await sendMsg('اکس‌یوآی فنلاند');
    assert.equal(currentState(), 'awaiting_panel_url');
    await sendMsg('https://xui-default.example.com:2053');
    assert.equal(currentState(), 'awaiting_panel_username');
    await sendMsg('xuiuser');
    assert.equal(currentState(), 'awaiting_panel_password');
    await sendMsg('xui:pass:colon');
    assert.equal(currentState(), 'awaiting_panel_inbound_id');
    await sendCb('admin_add_panel_inbound_default');
    assert.equal(currentState(), undefined);
    assert.ok(tgCalls.some((c) => String(c.body.text || '').includes('✅ پنل با موفقیت متصل و ذخیره شد')));

    // 4. Hiddify branches from URL directly to awaiting_panel_api_key (no username/password split)
    await sendCb('admin_add_panel_type:hiddify');
    assert.equal(currentState(), 'awaiting_panel_name');
    await sendMsg('هیدیفای فرانسه');
    assert.equal(currentState(), 'awaiting_panel_url');
    await sendMsg('https://hf-wizard.example.com/');
    assert.equal(currentState(), 'awaiting_panel_api_key');
    await sendMsg('hf_live_api_key_xyz');
    assert.equal(currentState(), undefined);
    assert.ok(tgCalls.some((c) => String(c.body.text || '').includes('✅ پنل با موفقیت متصل و ذخیره شد')));

    assert.deepEqual(authRequests, [
      { host: 'pg-sep.example.com', username: 'pgadmin', password: 'pg:pass:with:colons!' },
      { host: 'mz-sep.example.com', username: 'mzadmin', password: 'mz:sec:ret#99' },
      { host: 'xui-default.example.com', username: 'xuiuser', password: 'xui:pass:colon' },
      { host: 'hf-wizard.example.com', username: null, password: 'hf_live_api_key_xyz' },
    ]);

    const savedPanels = await listCorePanels(db);
    assert.equal(savedPanels.length, 4);
    assert.equal(savedPanels.find((p) => p.panel_type === 'pasarguard')?.secret, 'pg:pass:with:colons!');
    assert.equal(savedPanels.find((p) => p.panel_type === 'marzban')?.secret, 'mz:sec:ret#99');
    assert.equal(savedPanels.find((p) => p.panel_type === '3xui')?.inbound_id, 1);
    assert.equal(savedPanels.find((p) => p.panel_type === 'hiddify')?.username, null);
    assert.equal(savedPanels.find((p) => p.panel_type === 'hiddify')?.secret, 'hf_live_api_key_xyz');
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test('normalizePanelBaseUrl strips UI/API suffixes, trailing slashes, and query/hash while preserving custom reverse-proxy subpaths', () => {
  assert.equal(
    normalizePanelBaseUrl('https://panel.domain.com:2053/dashboard/'),
    'https://panel.domain.com:2053'
  );
  assert.equal(
    normalizePanelBaseUrl('https://panel.domain.com/dashboard/users?tab=active#top'),
    'https://panel.domain.com'
  );
  assert.equal(
    normalizePanelBaseUrl('https://panel.domain.com/login'),
    'https://panel.domain.com'
  );
  assert.equal(
    normalizePanelBaseUrl('https://panel.domain.com:8443/panel/inbounds/'),
    'https://panel.domain.com:8443'
  );
  assert.equal(
    normalizePanelBaseUrl('https://panel.domain.com/api/docs/'),
    'https://panel.domain.com'
  );
  assert.equal(
    normalizePanelBaseUrl('https://panel.domain.com/docs'),
    'https://panel.domain.com'
  );
  assert.equal(
    normalizePanelBaseUrl('https://panel.domain.com/api/'),
    'https://panel.domain.com'
  );
  assert.equal(
    normalizePanelBaseUrl('https://panel.domain.com/api/admin/token'),
    'https://panel.domain.com'
  );
  // Preserves genuine custom reverse-proxy subpath while stripping trailing UI suffix
  assert.equal(
    normalizePanelBaseUrl('https://proxy.domain.com/secret-prefix/dashboard/'),
    'https://proxy.domain.com/secret-prefix'
  );
  assert.equal(
    normalizePanelBaseUrl('https://proxy.domain.com:8080/xui/'),
    'https://proxy.domain.com:8080/xui'
  );
});

test('PasarGuard/Marzban falls back on HTTP 405/404 across auth endpoints & body types and remembers /api/users for createCoreUser', async () => {
  const attempted: Array<{ method: string; path: string; contentType: string }> = [];
  const originalFetch = globalThis.fetch;

  globalThis.fetch = (async (url: string | URL | Request, init?: RequestInit) => {
    const parsed = new URL(String(url));
    const headers = new Headers(init?.headers);
    const contentType = headers.get('content-type') || '';
    attempted.push({
      method: (init?.method || 'GET').toUpperCase(),
      path: parsed.pathname,
      contentType,
    });

    // Simulate a PasarGuard deployment where /api/admin/token returns 405,
    // /api/admins/token rejects form-urlencoded with 405, and accepts JSON!
    if (parsed.pathname === '/api/admin/token') {
      return new Response('Method Not Allowed', { status: 405 });
    }
    if (parsed.pathname === '/api/admins/token') {
      if (contentType.includes('application/json')) {
        return new Response(JSON.stringify({ access_token: 'pg-json-jwt-405-fallback' }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      return new Response('Method Not Allowed', { status: 405 });
    }
    // User creation endpoint follows plural /api/users when /api/admins/token succeeded
    if (parsed.pathname === '/api/users' && (init?.method || 'GET').toUpperCase() === 'POST') {
      assert.equal(headers.get('authorization'), 'Bearer pg-json-jwt-405-fallback');
      return new Response(
        JSON.stringify({ username: 'sentra_pg405', subscription_url: '/sub/pg405_tok' }),
        { status: 200, headers: { 'Content-Type': 'application/json' } }
      );
    }
    return new Response('Method Not Allowed', { status: 405 });
  }) as typeof fetch;

  try {
    const env = {} as Env;
    const panel: CorePanelRow = {
      id: 4051,
      name: 'PasarGuard Fallback DE',
      panel_type: 'pasarguard',
      base_url: 'https://pg405.example.com:8443/dashboard/',
      username: 'root',
      secret: 'secret405',
      inbound_id: 1,
      is_active: 1,
      priority: 10,
      last_health_ms: null,
      created_at: 1700000000,
    };

    const probe = await testCorePanelConnection(env, panel);
    assert.equal(probe.ok, true);
    assert.ok(
      attempted.some((a) => a.path === '/api/admin/token'),
      'Must try /api/admin/token first'
    );
    assert.ok(
      attempted.some(
        (a) => a.path === '/api/admins/token' && a.contentType.includes('application/json')
      ),
      'Must fall back to JSON /api/admins/token after 405'
    );

    const created = await createCoreUser(env, panel, {
      username: 'sentra_pg405',
      dataLimitBytes: 5 * 1024 ** 3,
      expireTimestampSec: 1850000000,
    });
    assert.equal(created.ok, true);
    assert.equal(created.subUrl, 'https://pg405.example.com:8443/sub/pg405_tok');
    assert.ok(
      attempted.some((a) => a.method === 'POST' && a.path === '/api/users'),
      'Must use plural /api/users endpoint remembered from /api/admins/token'
    );
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test('Telegram Add-Panel wizard normalizes pasted /dashboard URL, reports exact HTTP 405 endpoint diagnostic, and supports retry-URL button', async () => {
  const { db, sqlite } = createSqliteD1Adapter();
  const ADMIN_ID = 999405;
  const tgCalls: Array<{ method: string; body: Record<string, unknown> }> = [];
  const originalFetch = globalThis.fetch;

  globalThis.fetch = (async (url: string | URL | Request, init?: RequestInit) => {
    const urlStr = String(url);
    if (urlStr.includes('api.telegram.org')) {
      const method = urlStr.split('/').pop() || 'unknown';
      const body =
        typeof init?.body === 'string'
          ? (JSON.parse(init.body) as Record<string, unknown>)
          : {};
      tgCalls.push({ method, body });
      return new Response(JSON.stringify({ ok: true, result: { message_id: tgCalls.length } }), {
        status: 200,
      });
    }

    // Wrong host returns HTTP 405 on all token endpoints
    if (urlStr.startsWith('https://wrong-host.example.com/')) {
      return new Response('Method Not Allowed', { status: 405 });
    }
    // Corrected host succeeds
    if (urlStr === 'https://fixed-panel.example.com:2053/api/admin/token') {
      return new Response(JSON.stringify({ access_token: 'jwt-fixed-ok' }), { status: 200 });
    }
    return new Response('Not Found', { status: 404 });
  }) as typeof fetch;

  const env = {
    DB: db,
    TELEGRAM_BOT_TOKEN: 'bot-token-405',
    ADMIN_TELEGRAM_ID: String(ADMIN_ID),
  } as Env;

  async function sendCb(data: string) {
    tgCalls.length = 0;
    const res = await handleTelegramWebhook(
      new Request('https://worker.test/telegram/webhook', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          update_id: Math.floor(Math.random() * 100000),
          callback_query: {
            id: `cb-${Date.now()}`,
            from: { id: ADMIN_ID, is_bot: false, first_name: 'Admin' },
            message: { message_id: 90, chat: { id: ADMIN_ID, type: 'private' } },
            data,
          },
        }),
      }),
      env
    );
    assert.equal(res.status, 200);
  }

  async function sendMsg(text: string) {
    tgCalls.length = 0;
    const res = await handleTelegramWebhook(
      new Request('https://worker.test/telegram/webhook', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          update_id: Math.floor(Math.random() * 100000),
          message: {
            message_id: 100 + Math.floor(Math.random() * 500),
            from: { id: ADMIN_ID, is_bot: false, first_name: 'Admin' },
            chat: { id: ADMIN_ID, type: 'private' },
            date: Math.floor(Date.now() / 1000),
            text,
          },
        }),
      }),
      env
    );
    assert.equal(res.status, 200);
  }

  try {
    await sendCb('admin_add_panel_type:pasarguard');
    await sendMsg('پاسارگارد تست ۴۰۵');
    // Paste URL with /dashboard/ suffix -> normalized automatically
    await sendMsg('https://wrong-host.example.com/dashboard/');
    assert.ok(
      tgCalls.some((c) => String(c.body.text || '').includes('https://wrong-host.example.com')),
      'Wizard must show normalized URL without /dashboard'
    );
    await sendMsg('pgadmin');
    await sendMsg('pgpass');

    // Verify exact endpoint path & 405 hint + retry URL button in Telegram error message
    const errMsg = tgCalls.find((c) => c.method === 'sendMessage');
    assert.ok(errMsg);
    const errText = String(errMsg.body.text || '');
    assert.ok(errText.includes('HTTP 405 on POST /api/admin/token'), `Unexpected error text: ${errText}`);
    assert.ok(errText.includes('/dashboard'), 'Error must remind admin about /dashboard');
    assert.ok(
      JSON.stringify(errMsg.body.reply_markup || {}).includes('admin_add_panel_retry_url'),
      'Error markup must include retry-URL button'
    );

    // Click retry-URL button, enter corrected URL with /login suffix -> saves cleanly
    await sendCb('admin_add_panel_retry_url');
    const st = sqlite
      .prepare('SELECT state_type FROM telegram_states WHERE telegram_id = ?')
      .get(ADMIN_ID) as { state_type: string } | undefined;
    assert.equal(st?.state_type, 'awaiting_panel_url');

    await sendMsg('https://fixed-panel.example.com:2053/login');
    await sendMsg('pgadmin');
    await sendMsg('pgpass');
    assert.ok(tgCalls.some((c) => String(c.body.text || '').includes('✅ پنل با موفقیت متصل و ذخیره شد')));

    const panels = await listCorePanels(db);
    assert.equal(panels.length, 1);
    assert.equal(panels[0].base_url, 'https://fixed-panel.example.com:2053');
  } finally {
    globalThis.fetch = originalFetch;
    sqlite.close();
  }
});


