import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import { routeRequest } from '../routes.ts';
import { handleTelegramWebhook } from '../telegramWebhook.ts';
import { resetAllWorkerCachesForTests } from '../workerCache.ts';
import type { Env } from '../types.ts';

function createSqliteTestEnv(extraEnv?: Partial<Env>): { env: Env; sqlite: DatabaseSync } {
  const sqlite = new DatabaseSync(':memory:');
  const schemaPath = path.resolve(import.meta.dirname, '../../schema.sql');
  const schemaSql = fs.readFileSync(schemaPath, 'utf8');
  for (const stmt of schemaSql.split(';').map((s) => s.trim()).filter(Boolean)) {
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
          if (/^\s*SELECT/i.test(query)) {
            const rows = sqlite.prepare(query).all(...(params as never[])) as T[];
            return { success: true, results: rows, meta: { changes: 0 } };
          }
          const info = sqlite.prepare(query).run(...(params as never[]));
          return {
            success: true,
            results: [] as T[],
            meta: { last_row_id: Number(info.lastInsertRowid), changes: Number(info.changes) },
          };
        },
        async run() {
          const info = sqlite.prepare(query).run(...(params as never[]));
          return {
            success: true,
            meta: { last_row_id: Number(info.lastInsertRowid), changes: Number(info.changes) },
          };
        },
      };
      return stmtObj;
    },
    async batch(stmts: Array<{ all: () => Promise<unknown> }>) {
      const results = [];
      for (const s of stmts) {
        results.push(await s.all());
      }
      return results;
    },
  } as unknown as D1Database;

  const env: Env = {
    DB: db,
    TELEGRAM_BOT_TOKEN: '123456:test-token',
    PUBLIC_BASE_URL: 'https://pol.cyberservice.sbs',
    ...extraEnv,
  };

  return { env, sqlite };
}

function seedFreeUserAndNode(sqlite: DatabaseSync, connectCode: string): void {
  const nowIso = new Date().toISOString();
  const userInfo = sqlite
    .prepare(
      `INSERT INTO users (user_uuid, telegram_id, username, first_name, role, status)
       VALUES (?, ?, ?, ?, 'user', 'active')`
    )
    .run('free-bridge-uuid', 881001, 'free_bridge', 'Free');
  const userId = Number(userInfo.lastInsertRowid);

  sqlite
    .prepare(
      `INSERT INTO subscriptions (
         user_id, tier, plan_tier, plan_type, connect_code, token, status,
         used_bytes, quota_bytes, traffic_limit_bytes, max_concurrent_devices, expires_at
       ) VALUES (?, 'Sentra Lite', 'free', 'free', ?, ?, 'active', 123456, 10737418240, 10737418240, 3, '2020-01-01T00:00:00.000Z')`
    )
    .run(userId, connectCode, 'tok_free_bridge_1');

  sqlite
    .prepare(
      `INSERT INTO donated_outbounds (
         tag, protocol, server_address, server_port, config_json, raw_link,
         latency_ms, speed_mbps, assigned_tier, health_score, status, fail_count,
         is_official, country_code, country_name, allow_web, allow_download,
         allow_gaming, allow_static_ip, last_checked_at, created_at, updated_at
       ) VALUES (
         'de-free-1', 'vless', '198.51.100.10', 443, ?, ?,
         48, 25, 'web_browsing', 92, 'active', 0,
         1, 'DE', 'Germany', 1, 1,
         0, 0, ?, ?, ?
       )`
    )
    .run(
      JSON.stringify({
        type: 'vless',
        tag: 'de-free-1',
        server: '198.51.100.10',
        server_port: 443,
        uuid: '11111111-2222-3333-4444-555555555555',
        tls: { enabled: true, server_name: 'example.com' },
      }),
      'vless://11111111-2222-3333-4444-555555555555@198.51.100.10:443?security=tls&sni=example.com#DE',
      nowIso,
      nowIso,
      nowIso
    );
}

test('GET /open/hiddify/:token returns RTL HTML redirecting to hiddify://import deep link', async () => {
  const { env } = createSqliteTestEnv();
  const resp = await routeRequest(
    new Request('https://api.example.com/open/hiddify/48291037'),
    env
  );

  assert.equal(resp.status, 200);
  assert.equal(resp.headers.get('Content-Type'), 'text/html; charset=utf-8');
  assert.equal(resp.headers.get('Cache-Control'), 'no-store');
  assert.equal(resp.headers.get('X-Content-Type-Options'), 'nosniff');
  assert.equal(resp.headers.get('Referrer-Policy'), 'no-referrer');

  const html = await resp.text();
  const expectedSubUrl = 'https://api.example.com/sub/48291037';
  const expectedDeepLink = `hiddify://import/${expectedSubUrl}#SentraVPN%20Free`;
  assert.ok(html.includes(expectedDeepLink));
  assert.ok(html.includes('window.location.replace(deepLink)'));
  assert.ok(html.includes('باز کردن در Hiddify'));
  assert.ok(html.includes('کپی لینک اشتراک خودآپدیت'));
});

test('GET /open/singbox/:token returns RTL HTML redirecting to sing-box://import-remote-profile deep link', async () => {
  const { env } = createSqliteTestEnv();
  const resp = await routeRequest(
    new Request('https://api.example.com/open/singbox/48291037'),
    env
  );

  assert.equal(resp.status, 200);
  assert.equal(resp.headers.get('Content-Type'), 'text/html; charset=utf-8');
  assert.equal(resp.headers.get('Cache-Control'), 'no-store');

  const html = await resp.text();
  const expectedSubUrl = 'https://api.example.com/sub/48291037?format=singbox';
  const expectedDeepLink = `sing-box://import-remote-profile?url=${encodeURIComponent(expectedSubUrl)}#SentraVPN%20Free`;
  assert.ok(html.includes(expectedDeepLink));
  assert.ok(html.includes('window.location.replace(deepLink)'));
  assert.ok(html.includes('باز کردن در sing-box'));
});

test('GET /open/:app/:token rejects unknown apps and invalid or unsafe tokens with 400', async () => {
  const { env } = createSqliteTestEnv();

  const badApp = await routeRequest(
    new Request('https://api.example.com/open/unknown/48291037'),
    env
  );
  assert.equal(badApp.status, 400);

  const shortToken = await routeRequest(
    new Request('https://api.example.com/open/hiddify/123'),
    env
  );
  assert.equal(shortToken.status, 400);

  const xssToken = await routeRequest(
    new Request('https://api.example.com/open/singbox/foo%3Cscript%3Ealert(1)%3C%2Fscript%3E'),
    env
  );
  assert.equal(xssToken.status, 400);
});

test('Free-tier /sub/:code returns unlimited & 6-hour auto-update headers for Hiddify and sing-box', async () => {
  resetAllWorkerCachesForTests();
  const { env, sqlite } = createSqliteTestEnv();
  seedFreeUserAndNode(sqlite, '55667788');

  const expectedTitle = `base64:${btoa('SentraVPN Free')}`;
  const urls = [
    'https://pol.cyberservice.sbs/sub/55667788?client=hiddify',
    'https://pol.cyberservice.sbs/sub/55667788?format=singbox',
    'https://pol.cyberservice.sbs/api/v1/sub/55667788?client=hiddify',
  ];

  for (const targetUrl of urls) {
    const resp = await routeRequest(new Request(targetUrl), env);
    assert.equal(resp.status, 200, targetUrl);
    assert.equal(resp.headers.get('Profile-Update-Interval'), '6', targetUrl);
    assert.equal(
      resp.headers.get('Subscription-Userinfo'),
      'upload=0; download=0; total=0; expire=0',
      targetUrl
    );
    assert.equal(resp.headers.get('Profile-Title'), expectedTitle, targetUrl);
    assert.equal(
      resp.headers.get('Profile-Web-Page-Url'),
      'https://t.me/sentraconnect_bot',
      targetUrl
    );

    const json = (await resp.json()) as { outbounds?: unknown[] };
    assert.ok(Array.isArray(json.outbounds) && json.outbounds.length > 0, targetUrl);
  }
});

test('Telegram free_connect_guide displays auto-updating sublink and exact one-tap Hiddify/sing-box row layout', async () => {
  const { env, sqlite } = createSqliteTestEnv();
  const tgCalls: Array<{ method: string; body: Record<string, unknown> }> = [];
  const originalFetch = globalThis.fetch;

  globalThis.fetch = (async (input: string | URL | Request, init?: RequestInit) => {
    const url = String(input);
    const method = url.slice(url.lastIndexOf('/') + 1);
    const body = JSON.parse(String(init?.body || '{}')) as Record<string, unknown>;
    tgCalls.push({ method, body });
    return new Response(JSON.stringify({ ok: true, result: { message_id: 101 } }), {
      status: 200,
      headers: { 'Content-Type': 'application/json' },
    });
  }) as typeof fetch;

  try {
    const req = new Request('https://pol.cyberservice.sbs/api/v1/telegram/webhook', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        update_id: 71001,
        callback_query: {
          id: 'cb_free_sub_links',
          from: { id: 882233, first_name: 'Nima', username: 'nima_free' },
          message: {
            message_id: 15,
            chat: { id: 882233, type: 'private' },
            text: 'Main Menu',
          },
          data: 'free_connect_guide',
        },
      }),
    });

    const resp = await handleTelegramWebhook(req, env);
    assert.equal(resp.status, 200);

    const subRow = sqlite
      .prepare('SELECT connect_code FROM subscriptions ORDER BY id DESC LIMIT 1')
      .get() as { connect_code: string };
    assert.match(subRow.connect_code, /^\d{8}$/);

    const viewCall = tgCalls.find((c) => c.method === 'editMessageText' || c.method === 'sendMessage');
    assert.ok(viewCall);

    const text = String(viewCall.body.text || '');
    assert.ok(text.includes(`<code>https://pol.cyberservice.sbs/sub/${subRow.connect_code}</code>`));

    const rows = (
      viewCall.body.reply_markup as {
        inline_keyboard: Array<Array<{ text: string; url?: string; callback_data?: string }>>;
      }
    ).inline_keyboard;

    assert.equal(rows.length, 5);
    assert.equal(rows[0][0].url, `https://pol.cyberservice.sbs/open/hiddify/${subRow.connect_code}`);
    assert.equal(rows[0][1].url, `https://pol.cyberservice.sbs/open/singbox/${subRow.connect_code}`);
    assert.equal(rows[1][0].callback_data, 'ios_export_file:lite');
    assert.equal(rows[2][0].url, 'https://apps.apple.com/app/hiddify-proxy-vpn/id6596777532');
    assert.equal(rows[2][1].url, 'https://apps.apple.com/app/sing-box-vt/id6673731168');
    assert.equal(rows[3][0].callback_data, 'user_upgrade');
    assert.equal(rows[4][0].callback_data, 'user_menu_home');
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test('edge-static/open.html enforces frozen exact ALLOWED_HOSTS, strict path regex, textContent-only DOM, and /open rejects malformed encoding', async () => {
  const openHtmlPath = path.resolve(import.meta.dirname, '../../../edge-static/open.html');
  const html = fs.readFileSync(openHtmlPath, 'utf8');
  assert.ok(html.includes('Object.freeze(new Set(ALLOWED_HOST_LIST))'));
  assert.ok(html.includes('ALLOWED_PATH_RE'));
  assert.ok(html.includes("parsed.protocol !== 'https:'"));
  assert.ok(html.includes("return 'https://' + canonicalHost + canonicalPath;"));
  assert.equal(html.includes('innerHTML'), false);
  assert.equal(html.includes('outerHTML'), false);
  assert.equal(html.includes('document.write'), false);

  const { env } = createSqliteTestEnv();
  const malformed = await routeRequest(
    new Request('https://api.example.com/open/hiddify/%E0%A4%A'),
    env
  );
  assert.equal(malformed.status, 400);
});

