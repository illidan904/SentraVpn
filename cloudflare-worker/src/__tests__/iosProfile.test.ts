import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import { routeRequest } from '../routes.ts';
import { handleTelegramWebhook } from '../telegramWebhook.ts';
import { resetAllWorkerCachesForTests } from '../workerCache.ts';
import type { Env } from '../types.ts';

function createSqliteD1(): { db: D1Database; sqlite: DatabaseSync } {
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
    async batch<T = Record<string, unknown>>(stmts: Array<{ all: () => Promise<unknown> }>) {
      const results = [];
      for (const s of stmts) {
        results.push(await s.all());
      }
      return results as Array<D1Result<T>>;
    },
  } as unknown as D1Database;

  return { db, sqlite };
}

function seedSubscription(
  sqlite: DatabaseSync,
  opts: {
    connectCode: string;
    token: string;
    telegramId: number;
    userStatus?: 'active' | 'banned';
    subStatus?: 'active' | 'expired' | 'depleted' | 'disabled';
    expiresSql?: string;
    quotaBytes?: number;
    usedBytes?: number;
    tier?: string;
    planTier?: string;
  }
) {
  const userInfo = sqlite
    .prepare(
      `INSERT INTO users (user_uuid, telegram_id, first_name, role, status)
       VALUES (?, ?, 'iOS Tester', 'user', ?)`
    )
    .run(`uuid-${opts.connectCode}`, opts.telegramId, opts.userStatus ?? 'active');

  const expiresExpr = opts.expiresSql ?? "datetime('now', '+30 days')";
  const quota = opts.quotaBytes ?? 10 * 1024 * 1024 * 1024;
  sqlite
    .prepare(
      `INSERT INTO subscriptions (
         user_id, tier, plan_tier, connect_code, token, status,
         upload_bytes, download_bytes, used_bytes, quota_bytes, traffic_limit_bytes,
         expires_at
       ) VALUES (?, ?, ?, ?, ?, ?, 0, 0, ?, ?, ?, ${expiresExpr})`
    )
    .run(
      Number(userInfo.lastInsertRowid),
      opts.tier ?? 'Sentra Lite',
      opts.planTier ?? 'free',
      opts.connectCode,
      opts.token,
      opts.subStatus ?? 'active',
      opts.usedBytes ?? 0,
      quota,
      quota
    );
}

function seedDonatedNode(
  sqlite: DatabaseSync,
  opts: {
    idSuffix: string;
    countryCode: string;
    countryName: string;
    rawLabel: string;
    healthScore: number;
    latencyMs: number;
    outbound: Record<string, unknown>;
  }
) {
  const json = JSON.stringify(opts.outbound);
  sqlite
    .prepare(
      `INSERT INTO donated_outbounds (
         label, tag, protocol, country_code, country_name, server_address, server_port,
         config_json, compiled_outbound_json, status, assigned_tier,
         allow_web, allow_download, allow_static_ip, allow_gaming,
         health_score, latency_ms
       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'active', 'web_browsing', 1, 1, 0, 0, ?, ?)`
    )
    .run(
      opts.rawLabel,
      `raw-${opts.idSuffix}`,
      String(opts.outbound.type || 'vless'),
      opts.countryCode,
      opts.countryName,
      String(opts.outbound.server || '1.1.1.1'),
      Number(opts.outbound.server_port || 443),
      json,
      json,
      opts.healthScore,
      opts.latencyMs
    );
}

test('GET /api/v1/ios/profile returns valid sing-box iOS JSON with clean Top-5-per-country tags, preserved protocols, TUN inbound, and IR direct rules', async () => {
  resetAllWorkerCachesForTests();
  const { db, sqlite } = createSqliteD1();

  seedSubscription(sqlite, {
    connectCode: '24681357',
    token: 'tok-ios-valid',
    telegramId: 777001,
    quotaBytes: 20 * 1024 * 1024 * 1024,
    usedBytes: 512 * 1024 * 1024,
  });

  // Insert 7 German donated nodes with promotional channel names — compiler must cap at Top 5 and strip raw labels
  for (let i = 1; i <= 7; i += 1) {
    const isWs = i === 1;
    seedDonatedNode(sqlite, {
      idSuffix: `de-${i}`,
      countryCode: 'DE',
      countryName: 'Germany',
      rawLabel: `🔥 @PromoVpnChannel DE-VIP-${i}`,
      healthScore: 100 - i,
      latencyMs: 35 + i * 5,
      outbound: isWs
        ? {
            type: 'vless',
            tag: `PromoChannel-DE-${i}`,
            server: `de${i}.example.org`,
            server_port: 443,
            uuid: '11111111-2222-4333-8444-555555555555',
            tls: {
              enabled: true,
              server_name: 'cdn.example.org',
              utls: { enabled: true, fingerprint: 'chrome' },
            },
            transport: {
              type: 'ws',
              path: '/ws-edge',
              headers: { Host: 'cdn.example.org' },
            },
          }
        : {
            type: 'vless',
            tag: `PromoChannel-DE-${i}`,
            server: `de${i}.example.org`,
            server_port: 443,
            uuid: '11111111-2222-4333-8444-555555555555',
            flow: 'xtls-rprx-vision',
            tls: {
              enabled: true,
              server_name: 'www.microsoft.com',
              utls: { enabled: true, fingerprint: 'ios' },
              reality: {
                enabled: true,
                public_key: 'test_public_key_value_12345',
                short_id: 'abcd1234',
              },
            },
          },
    });
  }

  // Insert 2 Netherlands nodes (one Hysteria2)
  seedDonatedNode(sqlite, {
    idSuffix: 'nl-1',
    countryCode: 'NL',
    countryName: 'Netherlands',
    rawLabel: '@AdBot NL Fast',
    healthScore: 95,
    latencyMs: 42,
    outbound: {
      type: 'hysteria2',
      tag: 'AdBot-NL-Hy2',
      server: 'nl1.example.org',
      server_port: 8443,
      password: 'hy2-secret-password',
      tls: {
        enabled: true,
        server_name: 'nl1.example.org',
      },
    },
  });

  const env = {
    DB: db,
    PUBLIC_BASE_URL: 'https://sentra-core.kziepr.workers.dev',
  } as unknown as Env;

  try {
    const resp = await routeRequest(
      new Request('https://sentra-core.kziepr.workers.dev/api/v1/ios/profile?code=24681357', {
        method: 'GET',
      }),
      env
    );

    assert.equal(resp.status, 200);
    assert.equal(resp.headers.get('Profile-Title'), 'SentraVPN');
    assert.equal(resp.headers.get('Profile-Update-Interval'), '6');
    assert.ok((resp.headers.get('Subscription-Userinfo') || '').includes('total='));

    const rawText = await resp.text();
    assert.equal(rawText.includes('PromoVpnChannel'), false);
    assert.equal(rawText.includes('@AdBot'), false);
    assert.equal(rawText.includes('geosite'), false);
    assert.equal(rawText.includes('geoip'), false);

    const cfg = JSON.parse(rawText) as {
      inbounds: Array<Record<string, unknown>>;
      outbounds: Array<Record<string, unknown>>;
      route: { rules: Array<Record<string, unknown>> };
    };

    // TUN inbound check
    const tun = cfg.inbounds.find((ib) => ib.type === 'tun');
    assert.ok(tun);
    assert.equal(tun.inet4_address, '172.19.0.1/30');
    assert.equal(tun.auto_route, true);
    assert.equal(tun.strict_route, true);

    // Selector & URLTest outbounds check
    const selector = cfg.outbounds.find((ob) => ob.type === 'selector' && ob.tag === 'SentraVPN');
    assert.ok(selector);
    assert.equal(selector.default, 'Sentra-Auto');

    const urltest = cfg.outbounds.find((ob) => ob.type === 'urltest' && ob.tag === 'Sentra-Auto');
    assert.ok(urltest);
    assert.equal(urltest.url, 'https://www.gstatic.com/generate_204');
    assert.equal(urltest.interval, '2m');

    // Top 5 Germany cap + clean standardized tags + protocol preservation without mux
    const deNodes = cfg.outbounds.filter(
      (ob) => typeof ob.tag === 'string' && /^Germany #\d+$/.test(ob.tag)
    );
    assert.equal(deNodes.length, 5);
    assert.deepEqual(
      deNodes.map((n) => n.tag),
      ['Germany #1', 'Germany #2', 'Germany #3', 'Germany #4', 'Germany #5']
    );
    assert.equal((deNodes[0].transport as Record<string, unknown>)?.type, 'ws');
    assert.equal(deNodes[0].multiplex, undefined);
    assert.equal(deNodes[1].flow, 'xtls-rprx-vision');
    assert.equal(deNodes[1].multiplex, undefined);

    const nlNode = cfg.outbounds.find((ob) => ob.tag === 'Netherlands #1');
    assert.ok(nlNode);
    assert.equal(nlNode.type, 'hysteria2');
    assert.equal(nlNode.multiplex, undefined);

    // Direct Iranian domain bypass check
    const irRule = cfg.route.rules.find(
      (r) => Array.isArray(r.domain_suffix) && r.outbound === 'direct'
    );
    assert.ok(irRule);
    const suffixes = irRule.domain_suffix as string[];
    for (const expected of ['.ir', '.shaparak.ir', '.bmi.ir', '.bankmellat.ir', '.digikala.com', '.snapp.ir', '.divar.ir']) {
      assert.ok(suffixes.includes(expected), `Missing Iranian bypass suffix: ${expected}`);
    }
  } finally {
    resetAllWorkerCachesForTests();
    sqlite.close();
  }
});

test('GET /api/v1/ios/profile enforces 400/403 for invalid, expired, disabled, and quota-exceeded accounts', async () => {
  resetAllWorkerCachesForTests();
  const { db, sqlite } = createSqliteD1();

  seedSubscription(sqlite, {
    connectCode: '11112222',
    token: 'tok-expired',
    telegramId: 777101,
    expiresSql: "datetime('now', '-2 days')",
  });
  seedSubscription(sqlite, {
    connectCode: '33334444',
    token: 'tok-disabled',
    telegramId: 777102,
    subStatus: 'disabled',
  });
  seedSubscription(sqlite, {
    connectCode: '55556666',
    token: 'tok-quota',
    telegramId: 777103,
    quotaBytes: 1000,
    usedBytes: 1200,
  });

  const env = { DB: db } as unknown as Env;

  try {
    const badFormat = await routeRequest(
      new Request('https://sentra-core.kziepr.workers.dev/api/v1/ios/profile?code=abc'),
      env
    );
    assert.equal(badFormat.status, 400);

    const unknownCode = await routeRequest(
      new Request('https://sentra-core.kziepr.workers.dev/api/v1/ios/profile?code=99999999'),
      env
    );
    assert.equal(unknownCode.status, 403);

    const expiredResp = await routeRequest(
      new Request('https://sentra-core.kziepr.workers.dev/api/v1/ios/profile?code=11112222'),
      env
    );
    assert.equal(expiredResp.status, 403);

    const disabledResp = await routeRequest(
      new Request('https://sentra-core.kziepr.workers.dev/api/v1/ios/profile?code=33334444'),
      env
    );
    assert.equal(disabledResp.status, 403);

    const quotaResp = await routeRequest(
      new Request('https://sentra-core.kziepr.workers.dev/api/v1/ios/profile?code=55556666'),
      env
    );
    assert.equal(quotaResp.status, 403);
  } finally {
    resetAllWorkerCachesForTests();
    sqlite.close();
  }
});

test('GET /ios/connect renders responsive deep-link installer HTML and sanitizes invalid codes', async () => {
  const { db, sqlite } = createSqliteD1();
  const env = {
    DB: db,
    PUBLIC_BASE_URL: 'https://sentra-core.kziepr.workers.dev',
  } as unknown as Env;

  try {
    const okResp = await routeRequest(
      new Request('https://sentra-core.kziepr.workers.dev/ios/connect?code=12345678'),
      env
    );
    assert.equal(okResp.status, 200);
    assert.ok((okResp.headers.get('Content-Type') || '').includes('text/html'));
    const html = await okResp.text();
    assert.ok(
      html.includes(
        'sing-box://import-remote-profile?url=https://sentra-core.kziepr.workers.dev/api/v1/ios/profile?code=12345678#SentraVPN'
      )
    );
    assert.ok(html.includes('https://apps.apple.com/app/sing-box-vt/id6673731168'));
    assert.ok(html.includes('🚀 افزودن خودکار به برنامه sing-box'));

    const xssAttempt = await routeRequest(
      new Request('https://sentra-core.kziepr.workers.dev/ios/connect?code=<script>alert(1)</script>'),
      env
    );
    assert.equal(xssAttempt.status, 400);
    const errHtml = await xssAttempt.text();
    assert.equal(errHtml.includes('<script>alert(1)</script>'), false);
  } finally {
    sqlite.close();
  }
});

test('Telegram bot main menu & ios_connect_guide callback create Sentra Lite + 8-digit code and render 2-step iOS App Store & profile URLs', async () => {
  const { db, sqlite } = createSqliteD1();
  const originalFetch = globalThis.fetch;
  const tgCalls: Array<{ method: string; body: Record<string, unknown> }> = [];

  globalThis.fetch = (async (input: string | URL | Request, init?: RequestInit) => {
    const urlStr = String(input);
    const method = urlStr.split('/').pop() || '';
    const body = JSON.parse(String(init?.body || '{}')) as Record<string, unknown>;
    tgCalls.push({ method, body });
    return new Response(JSON.stringify({ ok: true, result: { message_id: 77 } }), {
      status: 200,
      headers: { 'Content-Type': 'application/json' },
    });
  }) as typeof fetch;

  const env = {
    DB: db,
    TELEGRAM_BOT_TOKEN: '123456:TEST_TOKEN',
    PUBLIC_BASE_URL: 'https://sentra-core.kziepr.workers.dev',
  } as unknown as Env;

  try {
    const tgUser = { id: 888999, first_name: 'Sara', username: 'sara_ios' };

    // 1. Tap inline callback ios_connect_guide directly as new user -> auto-provisions Sentra Lite + 8-digit code
    const cbResp = await handleTelegramWebhook(
      new Request('https://sentra-core.kziepr.workers.dev/api/v1/telegram/webhook', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          update_id: 901,
          callback_query: {
            id: 'cb_ios_guide',
            from: tgUser,
            message: { message_id: 10, chat: { id: 888999, type: 'private' } },
            data: 'ios_connect_guide',
          },
        }),
      }),
      env
    );
    assert.equal(cbResp.status, 200);

    const subRow = sqlite
      .prepare(
        `SELECT s.connect_code, s.tier
         FROM subscriptions s
         JOIN users u ON u.id = s.user_id
         WHERE u.telegram_id = ?`
      )
      .get(888999) as { connect_code: string; tier: string } | undefined;
    assert.ok(subRow);
    assert.equal(subRow.tier, 'Sentra Lite');
    assert.match(subRow.connect_code, /^\d{8}$/);

    const viewCall = tgCalls.find((c) => c.method === 'editMessageText' || c.method === 'sendMessage');
    assert.ok(viewCall);
    assert.equal(String(viewCall.body.text).includes('vless://'), false);
    const markup = viewCall.body.reply_markup as {
      inline_keyboard: Array<Array<{ text: string; url?: string; callback_data?: string }>>;
    };
    const buttons = markup.inline_keyboard.flat();
    const appStoreBtn = buttons.find((b) =>
      b.text.includes('نصب برنامه sing-box از App Store')
    );
    const profileBtn = buttons.find((b) =>
      b.text.includes('نصب خودکار پروفایل SentraVPN')
    );
    assert.ok(appStoreBtn);
    assert.equal(appStoreBtn.url, 'https://apps.apple.com/app/sing-box-vt/id6673731168');
    assert.ok(profileBtn);
    assert.equal(
      profileBtn.url,
      `https://sentra-core.kziepr.workers.dev/ios/connect?code=${subRow.connect_code}`
    );

    // 2. Verify main menu inline view includes 🍎 اتصال آیفون (iOS) button
    tgCalls.length = 0;
    const menuResp = await handleTelegramWebhook(
      new Request('https://sentra-core.kziepr.workers.dev/api/v1/telegram/webhook', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          update_id: 902,
          callback_query: {
            id: 'cb_home',
            from: tgUser,
            message: { message_id: 10, chat: { id: 888999, type: 'private' } },
            data: 'user_menu_home',
          },
        }),
      }),
      env
    );
    assert.equal(menuResp.status, 200);
    const homeCall = tgCalls.find((c) => c.method === 'editMessageText' || c.method === 'sendMessage');
    assert.ok(homeCall);
    const homeButtons = (
      homeCall.body.reply_markup as {
        inline_keyboard: Array<Array<{ text: string; callback_data?: string }>>;
      }
    ).inline_keyboard.flat();
    assert.ok(homeButtons.some((b) => b.callback_data === 'ios_connect_guide' && b.text.includes('آیفون')));
  } finally {
    globalThis.fetch = originalFetch;
    sqlite.close();
  }
});

test('miniapp/index.html renders iOS sing-box card with App Store link and import-remote-profile builder', () => {
  const miniAppPath = path.resolve(import.meta.dirname, '../../../miniapp/index.html');
  const html = fs.readFileSync(miniAppPath, 'utf8');
  assert.ok(html.includes('نسخه آیفون (iOS)'));
  assert.ok(html.includes('https://apps.apple.com/app/sing-box-vt/id6673731168'));
  assert.ok(html.includes('sing-box://import-remote-profile?url='));
  assert.ok(html.includes('https://sentra-core.kziepr.workers.dev/api/v1/ios/profile?code='));
});
