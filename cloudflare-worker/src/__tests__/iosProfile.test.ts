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
    PUBLIC_BASE_URL: 'https://pol.cyberservice.sbs',
  } as unknown as Env;

  try {
    const resp = await routeRequest(
      new Request('https://pol.cyberservice.sbs/api/v1/ios/profile?code=24681357', {
        method: 'GET',
      }),
      env
    );

    assert.equal(resp.status, 200);
    assert.equal(resp.headers.get('Content-Type'), 'application/json; charset=utf-8');
    assert.equal(resp.headers.get('Cache-Control'), 'no-store, no-cache, must-revalidate');
    assert.equal(resp.headers.get('Content-Disposition'), null);
    assert.equal(resp.headers.get('profile-update-interval'), '2');
    const expectedLiteTitle = `base64:${btoa('SentraVPN - Lite')}`;
    assert.equal(resp.headers.get('profile-title'), expectedLiteTitle);
    const userInfo = resp.headers.get('subscription-userinfo') || '';
    assert.equal(userInfo, 'upload=0; download=0; total=0; expire=0');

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
    assert.equal(urltest.interval, '3m');
    assert.equal(urltest.tolerance, 80);
    assert.equal(urltest.interrupt_exist_connections, false);

    // Top 5 Germany cap + clean branded tags + protocol preservation without mux
    const deNodes = cfg.outbounds.filter(
      (ob) => typeof ob.tag === 'string' && /^Sentra \| Germany #\d+$/.test(ob.tag)
    );
    assert.equal(deNodes.length, 5);
    assert.deepEqual(
      deNodes.map((n) => n.tag),
      [
        'Sentra | Germany #1',
        'Sentra | Germany #2',
        'Sentra | Germany #3',
        'Sentra | Germany #4',
        'Sentra | Germany #5',
      ]
    );
    assert.equal((deNodes[0].transport as Record<string, unknown>)?.type, 'ws');
    assert.equal(deNodes[0].multiplex, undefined);
    assert.equal(deNodes[1].flow, 'xtls-rprx-vision');
    assert.equal(deNodes[1].multiplex, undefined);

    const nlNode = cfg.outbounds.find((ob) => ob.tag === 'Sentra | Netherlands #1');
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
    tier: 'Sentra Pro',
    planTier: 'pro',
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
    tier: 'Sentra Pro',
    planTier: 'pro',
    quotaBytes: 1000,
    usedBytes: 1200,
  });

  const env = { DB: db } as unknown as Env;

  try {
    const badFormat = await routeRequest(
      new Request('https://pol.cyberservice.sbs/api/v1/ios/profile?code=abc'),
      env
    );
    assert.equal(badFormat.status, 400);

    const unknownCode = await routeRequest(
      new Request('https://pol.cyberservice.sbs/api/v1/ios/profile?code=99999999'),
      env
    );
    assert.equal(unknownCode.status, 403);

    const expiredResp = await routeRequest(
      new Request('https://pol.cyberservice.sbs/api/v1/ios/profile?code=11112222'),
      env
    );
    assert.equal(expiredResp.status, 403);

    const disabledResp = await routeRequest(
      new Request('https://pol.cyberservice.sbs/api/v1/ios/profile?code=33334444'),
      env
    );
    assert.equal(disabledResp.status, 403);

    const quotaResp = await routeRequest(
      new Request('https://pol.cyberservice.sbs/api/v1/ios/profile?code=55556666'),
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
    PUBLIC_BASE_URL: 'https://pol.cyberservice.sbs',
  } as unknown as Env;

  try {
    const okResp = await routeRequest(
      new Request('https://pol.cyberservice.sbs/ios/connect?code=12345678'),
      env
    );
    assert.equal(okResp.status, 200);
    assert.ok((okResp.headers.get('Content-Type') || '').includes('text/html'));
    const html = await okResp.text();
    assert.ok(
      html.includes(
        'sing-box://import-remote-profile?url=https://pol.cyberservice.sbs/api/v1/ios/profile?code=12345678#SentraVPN'
      )
    );
    assert.ok(html.includes('https://apps.apple.com/app/sing-box-vt/id6673731168'));
    assert.ok(html.includes('🚀 افزودن خودکار به برنامه sing-box'));

    const xssAttempt = await routeRequest(
      new Request('https://pol.cyberservice.sbs/ios/connect?code=<script>alert(1)</script>'),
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
    PUBLIC_BASE_URL: 'https://pol.cyberservice.sbs',
  } as unknown as Env;

  try {
    const tgUser = { id: 888999, first_name: 'Sara', username: 'sara_ios' };

    // 1. Tap inline callback ios_connect_guide directly as new user -> auto-provisions Sentra Lite + 8-digit code
    const cbResp = await handleTelegramWebhook(
      new Request('https://pol.cyberservice.sbs/api/v1/telegram/webhook', {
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
    const freeGuideBtn = buttons.find((b) => b.callback_data === 'free_connect_guide');
    assert.ok(freeGuideBtn, 'Free users should be redirected to free Hiddify/sing-box guide');
    assert.ok(buttons.some((b) => b.callback_data === 'user_upgrade'));

    // 1b. Clicking free_connect_guide shows Hiddify & sing-box App Store install links
    tgCalls.length = 0;
    const freeResp = await handleTelegramWebhook(
      new Request('https://pol.cyberservice.sbs/api/v1/telegram/webhook', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          update_id: 9015,
          callback_query: {
            id: 'cb_free_guide',
            from: tgUser,
            message: { message_id: 10, chat: { id: 888999, type: 'private' } },
            data: 'free_connect_guide',
          },
        }),
      }),
      env
    );
    assert.equal(freeResp.status, 200);
    const freeCall = tgCalls.find((c) => c.method === 'editMessageText' || c.method === 'sendMessage');
    assert.ok(freeCall);
    const freeButtons = (
      freeCall.body.reply_markup as {
        inline_keyboard: Array<Array<{ text: string; url?: string; callback_data?: string }>>;
      }
    ).inline_keyboard.flat();
    assert.ok(
      freeButtons.some((b) => b.url === 'https://apps.apple.com/app/hiddify-proxy-vpn/id6596777532'),
      'Free guide should include Hiddify App Store link'
    );
    assert.ok(
      freeButtons.some((b) => b.url === 'https://apps.apple.com/app/sing-box-vt/id6673731168'),
      'Free guide should include sing-box App Store link'
    );

    // 2. Verify main menu inline view includes 🍎 اتصال آیفون (iOS) button
    tgCalls.length = 0;
    const menuResp = await handleTelegramWebhook(
      new Request('https://pol.cyberservice.sbs/api/v1/telegram/webhook', {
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

test('miniapp/index.html renders iOS Hiddify + sing-box auto-updating cards, backup downloads, and App Store links safely', () => {
  const miniAppPath = path.resolve(import.meta.dirname, '../../../miniapp/index.html');
  const html = fs.readFileSync(miniAppPath, 'utf8');
  assert.equal(html.includes('innerHTML'), false);
  assert.ok(html.includes('نسخه آیفون (iOS)'));
  assert.ok(html.includes('https://apps.apple.com/app/sing-box-vt/id6673731168'));
  assert.ok(html.includes('https://apps.apple.com/app/hiddify-proxy-vpn/id6596777532'));
  assert.ok(html.includes('https://pol.cyberservice.sbs'));
  assert.ok(html.includes('sing-box://import-remote-profile?url='));
  assert.ok(html.includes('hiddify://import/'));
  assert.ok(html.includes('/api/v1/ios/export?code='));
  assert.ok(html.includes('&download=1'));
  assert.ok(html.indexOf('btn-ios-hiddify-import') < html.indexOf('btn-ios-download-lite'));
  assert.ok(html.indexOf('btn-ios-import') < html.indexOf('btn-ios-download-lite'));
});

test('GET /api/v1/ios/export enforces plan-tier access, emits full Quality-Engine repository with Auto-Best + SentraVPN, and sets 2h subscription headers', async () => {
  resetAllWorkerCachesForTests();
  const { db, sqlite } = createSqliteD1();

  // Seed Lite, Pro, and Flow+ subscriptions + an expired sub + an unlimited Pro sub
  seedSubscription(sqlite, {
    connectCode: '10000001',
    token: 'tok-lite',
    telegramId: 9001,
    tier: 'Sentra Lite',
    planTier: 'free',
    quotaBytes: 10 * 1024 * 1024 * 1024,
    usedBytes: 1024 * 1024 * 250,
  });
  seedSubscription(sqlite, {
    connectCode: '20000002',
    token: 'tok-pro',
    telegramId: 9002,
    tier: 'Sentra Pro',
    planTier: 'pro',
    quotaBytes: 50 * 1024 * 1024 * 1024,
    usedBytes: 1024 * 1024 * 900,
  });
  seedSubscription(sqlite, {
    connectCode: '30000003',
    token: 'tok-flow',
    telegramId: 9003,
    tier: 'Sentra Flow+',
    planTier: 'flow_plus',
    quotaBytes: 0,
    usedBytes: 2048,
  });

  // Seed 7 healthy German Lite nodes (NO 5-node cap on export) + 1 unhealthy node (health_score = 0) + 1 Pro static node + 1 Flow+ gaming node
  for (let i = 1; i <= 7; i += 1) {
    seedDonatedNode(sqlite, {
      idSuffix: `export-de-${i}`,
      countryCode: 'DE',
      countryName: 'Germany',
      rawLabel: `@SpamPromo DE-${i}`,
      healthScore: 100 - i,
      latencyMs: 30 + i * 3,
      outbound: {
        type: 'vless',
        tag: `Spam-${i}`,
        server: `de-exp-${i}.example.org`,
        server_port: 443,
        uuid: '11111111-2222-4333-8444-555555555555',
        flow: 'xtls-rprx-vision',
        tls: {
          enabled: true,
          server_name: 'www.microsoft.com',
          utls: { enabled: true, fingerprint: 'chrome' },
          reality: { enabled: true, public_key: 'pbk_test_1234', short_id: 'abcd' },
        },
      },
    });
  }

  // Unhealthy node with health_score = 0 must be excluded
  seedDonatedNode(sqlite, {
    idSuffix: 'export-de-dead',
    countryCode: 'DE',
    countryName: 'Germany',
    rawLabel: 'Dead Node',
    healthScore: 0,
    latencyMs: 999,
    outbound: {
      type: 'trojan',
      tag: 'Dead-DE',
      server: 'dead-de.example.org',
      server_port: 443,
      password: 'dead-password',
      tls: { enabled: true, server_name: 'dead-de.example.org' },
    },
  });

  // Pro-only Static IP node
  sqlite
    .prepare(
      `INSERT INTO donated_outbounds (
         label, tag, protocol, country_code, country_name, server_address, server_port,
         config_json, compiled_outbound_json, status, assigned_tier,
         allow_web, allow_download, allow_static_ip, allow_gaming,
         health_score, latency_ms
       ) VALUES (?, ?, 'vless', 'FR', 'France', 'fr-static.example.org', 443, ?, ?, 'active', 'static_ip', 0, 0, 1, 0, 96, 55)`
    )
    .run(
      '@Promo Static FR',
      'raw-fr-static',
      JSON.stringify({
        type: 'vless',
        tag: 'FR-Static',
        server: 'fr-static.example.org',
        server_port: 443,
        uuid: '22222222-3333-4444-8555-666666666666',
        tls: { enabled: true, server_name: 'fr-static.example.org' },
        transport: { type: 'ws', path: '/pro-ws', headers: { Host: 'fr-static.example.org' } },
      }),
      JSON.stringify({
        type: 'vless',
        tag: 'FR-Static',
        server: 'fr-static.example.org',
        server_port: 443,
        uuid: '22222222-3333-4444-8555-666666666666',
        tls: { enabled: true, server_name: 'fr-static.example.org' },
        transport: { type: 'ws', path: '/pro-ws', headers: { Host: 'fr-static.example.org' } },
      })
    );

  // Flow+-only Gaming node
  sqlite
    .prepare(
      `INSERT INTO donated_outbounds (
         label, tag, protocol, country_code, country_name, server_address, server_port,
         config_json, compiled_outbound_json, status, assigned_tier,
         allow_web, allow_download, allow_static_ip, allow_gaming,
         health_score, latency_ms
       ) VALUES (?, ?, 'hysteria2', 'FI', 'Finland', 'fi-game.example.org', 8443, ?, ?, 'active', 'gaming', 0, 0, 0, 1, 98, 28)`
    )
    .run(
      '@Promo Game FI',
      'raw-fi-game',
      JSON.stringify({
        type: 'hysteria2',
        tag: 'FI-Game',
        server: 'fi-game.example.org',
        server_port: 8443,
        password: 'game-password',
        tls: { enabled: true, server_name: 'fi-game.example.org' },
      }),
      JSON.stringify({
        type: 'hysteria2',
        tag: 'FI-Game',
        server: 'fi-game.example.org',
        server_port: 8443,
        password: 'game-password',
        tls: { enabled: true, server_name: 'fi-game.example.org' },
      })
    );

  const env = { DB: db, PUBLIC_BASE_URL: 'https://pol.cyberservice.sbs' } as unknown as Env;

  try {
    // 1. Validation: bad code / bad tier -> 400
    assert.equal(
      (await routeRequest(new Request('https://pol.cyberservice.sbs/api/v1/ios/export?code=abc&tier=lite'), env)).status,
      400
    );
    assert.equal(
      (await routeRequest(new Request('https://pol.cyberservice.sbs/api/v1/ios/export?code=10000001&tier=vip'), env)).status,
      400
    );

    // 2. Plan-tier hierarchy enforcement (403 on higher tiers for free; unified pro/flow_plus parity)
    assert.equal(
      (await routeRequest(new Request('https://pol.cyberservice.sbs/api/v1/ios/export?code=10000001&tier=pro'), env)).status,
      403
    );
    assert.equal(
      (await routeRequest(new Request('https://pol.cyberservice.sbs/api/v1/ios/export?code=10000001&tier=flow_plus'), env)).status,
      403
    );
    assert.equal(
      (await routeRequest(new Request('https://pol.cyberservice.sbs/api/v1/ios/export?code=20000002&tier=flow_plus'), env)).status,
      200
    );

    // 3. Auto-update JSON request (no download=1): headers & full healthy repository for Lite (all 7 Germany nodes, NO France/Finland/Dead)
    const liteResp = await routeRequest(
      new Request('https://pol.cyberservice.sbs/api/v1/ios/export?code=10000001&tier=lite'),
      env
    );
    assert.equal(liteResp.status, 200);
    assert.equal(liteResp.headers.get('Content-Type'), 'application/json; charset=utf-8');
    assert.equal(liteResp.headers.get('Content-Disposition'), null);
    assert.equal(liteResp.headers.get('Cache-Control'), 'no-store, no-cache, must-revalidate');
    assert.equal(liteResp.headers.get('profile-update-interval'), '2');
    assert.equal(liteResp.headers.get('profile-title'), `base64:${btoa('SentraVPN - Lite')}`);
    assert.equal(
      liteResp.headers.get('subscription-userinfo') || '',
      'upload=0; download=0; total=0; expire=0'
    );

    const liteRaw = await liteResp.text();
    assert.equal(liteRaw.includes('geosite'), false);
    assert.equal(liteRaw.includes('geoip'), false);
    assert.equal(liteRaw.includes('@SpamPromo'), false);
    assert.equal(liteRaw.includes('dead-de.example.org'), false);

    const liteCfg = JSON.parse(liteRaw) as {
      inbounds: Array<Record<string, unknown>>;
      outbounds: Array<Record<string, unknown>>;
      route: { final: string; rules: Array<Record<string, unknown>> };
    };
    assert.equal(liteCfg.outbounds[0].type, 'urltest');
    assert.equal(liteCfg.outbounds[0].tag, 'Auto-Best');
    assert.equal(liteCfg.outbounds[1].type, 'selector');
    assert.equal(liteCfg.outbounds[1].tag, 'SentraVPN');
    assert.equal(liteCfg.outbounds[1].default, 'Auto-Best');
    assert.equal(liteCfg.route.final, 'SentraVPN');

    const deExportNodes = liteCfg.outbounds.filter(
      (ob) => typeof ob.tag === 'string' && /^Sentra \| Germany #\d+$/.test(ob.tag)
    );
    assert.equal(deExportNodes.length, 7, 'Must export ALL 7 healthy Quality-Engine nodes without 5-node cap');
    assert.equal(deExportNodes[0].flow, 'xtls-rprx-vision');
    assert.equal(deExportNodes[0].multiplex, undefined);
    assert.equal(liteCfg.outbounds.some((ob) => ob.tag === 'Sentra | France #1'), false);
    assert.equal(liteCfg.outbounds.some((ob) => ob.tag === 'Sentra | Finland #1'), false);

    // 4. Pro export with download=1 -> Content-Disposition attachment + includes France Pro node, excludes Finland gaming node
    const proDlResp = await routeRequest(
      new Request('https://pol.cyberservice.sbs/api/v1/ios/export?code=20000002&tier=pro&download=1'),
      env
    );
    assert.equal(proDlResp.status, 200);
    assert.equal(proDlResp.headers.get('Content-Disposition'), 'attachment; filename="SentraVPN-Pro.json"');
    assert.equal(proDlResp.headers.get('profile-update-interval'), '2');
    assert.equal(proDlResp.headers.get('profile-title'), `base64:${btoa('SentraVPN - Pro')}`);
    const proCfg = (await proDlResp.json()) as { outbounds: Array<Record<string, unknown>> };
    const frNode = proCfg.outbounds.find((ob) => ob.tag === 'Sentra | France #1');
    assert.ok(frNode);
    assert.equal((frNode.transport as Record<string, unknown>)?.type, 'ws');
    assert.equal(proCfg.outbounds.some((ob) => ob.tag === 'Sentra | Finland #1'), false);

    // 5. Flow+ export with download=1 & unlimited quota -> FlowPlus filename, total=0, includes Finland gaming node
    const flowDlResp = await routeRequest(
      new Request('https://pol.cyberservice.sbs/api/v1/ios/export?code=30000003&tier=flow_plus&download=1'),
      env
    );
    assert.equal(flowDlResp.status, 200);
    assert.equal(flowDlResp.headers.get('Content-Disposition'), 'attachment; filename="SentraVPN-FlowPlus.json"');
    assert.equal(flowDlResp.headers.get('profile-title'), `base64:${btoa('SentraVPN - Flow+')}`);
    const flowUserInfo = flowDlResp.headers.get('subscription-userinfo') || '';
    assert.match(flowUserInfo, /^upload=0; download=2048; total=\d+; expire=\d+$/);
    const flowCfg = (await flowDlResp.json()) as { outbounds: Array<Record<string, unknown>> };
    const fiNode = flowCfg.outbounds.find((ob) => ob.tag === 'Sentra | Finland #1');
    assert.ok(fiNode);
    assert.equal(fiNode.type, 'hysteria2');
  } finally {
    resetAllWorkerCachesForTests();
    sqlite.close();
  }
});

test('/ios/connect renders Hiddify & sing-box self-updating tier links, defaults PUBLIC_BASE_URL to pol.cyberservice.sbs, and supports app=singbox bridge', async () => {
  const { db, sqlite } = createSqliteD1();
  const env = { DB: db } as unknown as Env;

  try {
    const resp = await routeRequest(
      new Request('https://pol.cyberservice.sbs/ios/connect?code=12345678&tier=lite&app=singbox'),
      env
    );
    assert.equal(resp.status, 200);
    const html = await resp.text();
    assert.ok(html.includes('https://apps.apple.com/app/hiddify-proxy-vpn/id6596777532'));
    assert.ok(
      html.includes('hiddify://import/https://pol.cyberservice.sbs/api/v1/ios/export?code=12345678&amp;tier=lite#SentraVPN') ||
        html.includes('hiddify://import/https://pol.cyberservice.sbs/api/v1/ios/export?code=12345678&tier=lite#SentraVPN')
    );
    assert.ok(
      html.includes('sing-box://import-remote-profile?url=https://pol.cyberservice.sbs/api/v1/ios/export?code=12345678&amp;tier=lite#SentraVPN') ||
        html.includes('sing-box://import-remote-profile?url=https://pol.cyberservice.sbs/api/v1/ios/export?code=12345678&tier=lite#SentraVPN')
    );
    assert.ok(html.includes('download=1'));
  } finally {
    sqlite.close();
  }
});

test('Telegram bot iOS menu includes auto-update links & per-tier file buttons, guards higher tiers, and sends JSON via sendDocument FormData', async () => {
  resetAllWorkerCachesForTests();
  const { db, sqlite } = createSqliteD1();
  const originalFetch = globalThis.fetch;

  const tgCalls: Array<{
    method: string;
    body: Record<string, unknown> | null;
    isFormData: boolean;
    filename: string | null;
    caption: string | null;
    docText: string | null;
  }> = [];

  globalThis.fetch = (async (input: string | URL | Request, init?: RequestInit) => {
    const urlStr = String(input);
    const method = urlStr.split('/').pop() || '';
    if (init?.body instanceof FormData) {
      const form = init.body;
      const docEntry = form.get('document');
      const filename = docEntry instanceof File ? docEntry.name : null;
      const docText = docEntry instanceof Blob ? await docEntry.text() : null;
      const caption = typeof form.get('caption') === 'string' ? String(form.get('caption')) : null;
      tgCalls.push({ method, body: null, isFormData: true, filename, caption, docText });
    } else {
      const body = JSON.parse(String(init?.body || '{}')) as Record<string, unknown>;
      tgCalls.push({ method, body, isFormData: false, filename: null, caption: null, docText: null });
    }
    return new Response(JSON.stringify({ ok: true, result: { message_id: 99 } }), {
      status: 200,
      headers: { 'Content-Type': 'application/json' },
    });
  }) as typeof fetch;

  seedDonatedNode(sqlite, {
    idSuffix: 'tg-doc-1',
    countryCode: 'NL',
    countryName: 'Netherlands',
    rawLabel: '@PromoTg NL',
    healthScore: 99,
    latencyMs: 32,
    outbound: {
      type: 'vless',
      tag: 'NL-Tg',
      server: 'nl-tg.example.org',
      server_port: 443,
      uuid: '11111111-2222-4333-8444-555555555555',
      tls: { enabled: true, server_name: 'nl-tg.example.org' },
    },
  });

  const env = {
    DB: db,
    TELEGRAM_BOT_TOKEN: '123456:TEST_TOKEN',
    PUBLIC_BASE_URL: 'https://pol.cyberservice.sbs',
  } as unknown as Env;

  try {
    const tgUser = { id: 991122, first_name: 'Nima', username: 'nima_ios' };

    // 1. Open ios_connect_guide -> verify Hiddify App Store + auto-update + 3 per-tier file buttons
    await handleTelegramWebhook(
      new Request('https://pol.cyberservice.sbs/api/v1/telegram/webhook', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          update_id: 910,
          callback_query: {
            id: 'cb_guide',
            from: tgUser,
            message: { message_id: 11, chat: { id: 991122, type: 'private' } },
            data: 'ios_connect_guide',
          },
        }),
      }),
      env
    );

    const guideCall = tgCalls.find((c) => c.method === 'editMessageText' || c.method === 'sendMessage');
    assert.ok(guideCall?.body);
    const guideButtons = (
      guideCall.body.reply_markup as {
        inline_keyboard: Array<Array<{ text: string; url?: string; callback_data?: string }>>;
      }
    ).inline_keyboard.flat();
    // 1. Free user clicking ios_connect_guide sees upgrade prompt + redirect to free_connect_guide
    assert.ok(guideButtons.some((b) => b.callback_data === 'user_upgrade'));
    assert.ok(guideButtons.some((b) => b.callback_data === 'free_connect_guide'));

    // 1b. Clicking free_connect_guide shows Hiddify/sing-box App Store links
    tgCalls.length = 0;
    await handleTelegramWebhook(
      new Request('https://pol.cyberservice.sbs/api/v1/telegram/webhook', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          update_id: 9105,
          callback_query: {
            id: 'cb_free_guide_2',
            from: tgUser,
            message: { message_id: 11, chat: { id: 991122, type: 'private' } },
            data: 'free_connect_guide',
          },
        }),
      }),
      env
    );
    const freeGuideCall = tgCalls.find((c) => c.method === 'editMessageText' || c.method === 'sendMessage');
    assert.ok(freeGuideCall?.body);
    const freeGuideButtons = (
      freeGuideCall.body.reply_markup as {
        inline_keyboard: Array<Array<{ text: string; url?: string; callback_data?: string }>>;
      }
    ).inline_keyboard.flat();
    assert.ok(freeGuideButtons.some((b) => b.url === 'https://apps.apple.com/app/hiddify-proxy-vpn/id6596777532'));
    assert.ok(freeGuideButtons.some((b) => b.url === 'https://apps.apple.com/app/sing-box-vt/id6673731168'));

    // 2. Free user clicks ios_export_file:pro -> denied with Upgrade prompt + NO sendDocument
    tgCalls.length = 0;
    await handleTelegramWebhook(
      new Request('https://pol.cyberservice.sbs/api/v1/telegram/webhook', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          update_id: 911,
          callback_query: {
            id: 'cb_pro_denied',
            from: tgUser,
            message: { message_id: 11, chat: { id: 991122, type: 'private' } },
            data: 'ios_export_file:pro',
          },
        }),
      }),
      env
    );
    assert.equal(tgCalls.some((c) => c.method === 'sendDocument'), false);
    const upgradePrompt = tgCalls.find((c) => c.method === 'sendMessage');
    assert.ok(upgradePrompt?.body);
    const upgradeBtns = (
      upgradePrompt.body.reply_markup as {
        inline_keyboard: Array<Array<{ text: string; callback_data?: string }>>;
      }
    ).inline_keyboard.flat();
    assert.ok(upgradeBtns.some((b) => b.callback_data === 'user_upgrade'));

    // 3. Free user clicks ios_export_file:lite -> sends SentraVPN-Lite.json via sendDocument FormData
    tgCalls.length = 0;
    await handleTelegramWebhook(
      new Request('https://pol.cyberservice.sbs/api/v1/telegram/webhook', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          update_id: 912,
          callback_query: {
            id: 'cb_lite_ok',
            from: tgUser,
            message: { message_id: 11, chat: { id: 991122, type: 'private' } },
            data: 'ios_export_file:lite',
          },
        }),
      }),
      env
    );
    const docCall = tgCalls.find((c) => c.method === 'sendDocument');
    assert.ok(docCall);
    assert.equal(docCall.isFormData, true);
    assert.equal(docCall.filename, 'SentraVPN-Lite.json');
    assert.ok(docCall.caption?.includes('https://apps.apple.com/app/hiddify-proxy-vpn/id6596777532'));
    assert.ok(docCall.caption?.includes('https://apps.apple.com/app/sing-box-vt/id6673731168'));
    assert.equal(docCall.caption?.includes('vless://'), false);
    assert.ok(docCall.docText);
    const parsedDoc = JSON.parse(docCall.docText) as { outbounds: Array<Record<string, unknown>> };
    assert.ok(parsedDoc.outbounds.some((ob) => ob.tag === 'Auto-Best' && ob.type === 'urltest'));
    assert.ok(parsedDoc.outbounds.some((ob) => ob.tag === 'SentraVPN' && ob.type === 'selector'));
    assert.ok(parsedDoc.outbounds.some((ob) => ob.tag === 'Sentra | Netherlands #1'));
  } finally {
    globalThis.fetch = originalFetch;
    resetAllWorkerCachesForTests();
    sqlite.close();
  }
});
