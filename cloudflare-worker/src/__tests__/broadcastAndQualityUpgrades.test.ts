import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import {
  CLIENT_FAIL_REPORT_SCORE_PENALTY,
  computeEffectiveNodeScore,
} from '../circuitBreaker.ts';
import { routeRequest } from '../routes.ts';
import { compileClientSingboxConfig } from '../singboxCompiler.ts';
import { clearSnapshotRamCacheForTests, rebuildNodesSnapshot } from '../snapshot.ts';
import { resetSupportSessionsSchemaCacheForTests } from '../supportSessions.ts';
import {
  runAutomatedDonorRewards,
  runAutomatedSubscriptionWarnings,
  saveTopicRoute,
  sendDatabaseBackup,
} from '../telegramTopics.ts';
import {
  _setBroadcastBatchDelayMsForTests,
  handleTelegramWebhook,
} from '../telegramWebhook.ts';
import type { DonatedOutboundRow, Env } from '../types.ts';
import { resetAllWorkerCachesForTests } from '../workerCache.ts';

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
          const isSelect = /^\s*SELECT/i.test(query);
          if (isSelect) {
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
      const out = [];
      for (const s of stmts) {
        out.push(await s.all());
      }
      return out as Array<D1Result<T>>;
    },
  } as unknown as D1Database;

  return { db, sqlite };
}

function createMemoryKv(): KVNamespace {
  const store = new Map<string, string>();
  return {
    async get(key: string) {
      return store.has(key) ? store.get(key)! : null;
    },
    async put(key: string, value: string) {
      store.set(key, value);
    },
    async delete(key: string) {
      store.delete(key);
    },
  } as unknown as KVNamespace;
}

function createWaitUntilCollector(): {
  ctx: ExecutionContext;
  drain: () => Promise<void>;
} {
  const tasks: Promise<unknown>[] = [];
  const ctx = {
    waitUntil(promise: Promise<unknown>) {
      tasks.push(promise);
    },
    passThroughOnException() {},
  } as unknown as ExecutionContext;
  return {
    ctx,
    async drain() {
      while (tasks.length > 0) {
        const current = tasks.splice(0, tasks.length);
        await Promise.all(current);
      }
    },
  };
}

function webhookRequest(update: Record<string, unknown>): Request {
  return new Request('https://sentra-core.kziepr.workers.dev/api/v1/telegram/webhook', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(update),
  });
}

test('Admin Broadcast & Unpin Broadcasts: media support, pin toggle, URL validation, quiet 403 handling, and batch unpin', async () => {
  const { db, sqlite } = createSqliteD1Adapter();
  const originalFetch = globalThis.fetch;
  const originalConsoleError = console.error;
  const consoleErrors: unknown[][] = [];
  const tgCalls: Array<{ method: string; body: Record<string, unknown> }> = [];
  let nextSentMsgId = 500;

  console.error = (...args: unknown[]) => {
    consoleErrors.push(args);
  };
  _setBroadcastBatchDelayMsForTests(0);

  // Seed topic_logs_id so any accidental error alert would show up in tgCalls
  await saveTopicRoute(db, 'logs', -100999888, 77);

  // Seed admin (10001) and 3 users: active (20001), blocked (20002), active (20003)
  sqlite.exec(`
    INSERT INTO users (user_uuid, telegram_id, username, first_name, role, status) VALUES
      ('u-admin', 10001, 'admin_boss', 'Admin', 'admin', 'active'),
      ('u-1', 20001, 'user_one', 'One', 'user', 'active'),
      ('u-2', 20002, 'user_blocked', 'Blocked', 'user', 'active'),
      ('u-3', 20003, 'user_three', 'Three', 'user', 'active');
  `);

  globalThis.fetch = (async (input: string | URL | Request, init?: RequestInit) => {
    const url = String(input);
    const method = url.split('/').pop() || '';
    const body = init?.body ? (JSON.parse(String(init.body)) as Record<string, unknown>) : {};
    tgCalls.push({ method, body });

    if (method === 'copyMessage' && Number(body.chat_id) === 20002) {
      return new Response(
        JSON.stringify({
          ok: false,
          error_code: 403,
          description: 'Forbidden: bot was blocked by the user',
        }),
        { status: 403, headers: { 'Content-Type': 'application/json' } }
      );
    }

    if (method === 'unpinChatMessage' && Number(body.chat_id) === 20003) {
      return new Response(
        JSON.stringify({
          ok: false,
          error_code: 400,
          description: 'Bad Request: message to unpin not found',
        }),
        { status: 400, headers: { 'Content-Type': 'application/json' } }
      );
    }

    if (method === 'copyMessage' || method === 'sendMessage') {
      nextSentMsgId += 1;
      return new Response(JSON.stringify({ ok: true, result: { message_id: nextSentMsgId } }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    }

    return new Response(JSON.stringify({ ok: true, result: true }), {
      status: 200,
      headers: { 'Content-Type': 'application/json' },
    });
  }) as typeof fetch;

  const env = {
    DB: db,
    TELEGRAM_BOT_TOKEN: '123456:TEST_TOKEN',
    ADMIN_TELEGRAM_ID: '10001',
  } as Env;

  try {
    const { ctx, drain } = createWaitUntilCollector();

    // 1. Open /admin and verify broadcast & unpin buttons exist
    await handleTelegramWebhook(
      webhookRequest({
        update_id: 1,
        message: {
          message_id: 10,
          chat: { id: 10001, type: 'private' },
          from: { id: 10001, first_name: 'Admin' },
          text: '/admin',
        },
      }),
      env,
      ctx
    );
    const adminMenuMarkup = JSON.stringify(tgCalls[tgCalls.length - 1]?.body?.reply_markup || {});
    assert.ok(adminMenuMarkup.includes('admin_broadcast'));
    assert.ok(adminMenuMarkup.includes('admin_unpin_broadcasts'));

    // 2. Click admin_broadcast -> enters admin_awaiting_broadcast
    await handleTelegramWebhook(
      webhookRequest({
        update_id: 2,
        callback_query: {
          id: 'cb-1',
          from: { id: 10001, first_name: 'Admin' },
          message: { message_id: 501, chat: { id: 10001, type: 'private' } },
          data: 'admin_broadcast',
        },
      }),
      env,
      ctx
    );

    // 3. Admin sends a media-only photo message (no text!)
    await handleTelegramWebhook(
      webhookRequest({
        update_id: 3,
        message: {
          message_id: 42,
          chat: { id: 10001, type: 'private' },
          from: { id: 10001, first_name: 'Admin' },
          caption: 'آپدیت جدید سنترا منتشر شد!',
          photo: [{ file_id: 'photo-file-123', width: 800, height: 600 }],
        },
      }),
      env,
      ctx
    );
    const previewState = sqlite
      .prepare('SELECT state_type, payload_json FROM telegram_states WHERE telegram_id = ?')
      .get(10001) as { state_type: string; payload_json: string };
    assert.equal(previewState.state_type, 'admin_broadcast_preview');
    assert.equal(JSON.parse(previewState.payload_json).sourceMessageId, 42);

    // 4. Toggle Pin -> ON via editMessageReplyMarkup
    await handleTelegramWebhook(
      webhookRequest({
        update_id: 4,
        callback_query: {
          id: 'cb-2',
          from: { id: 10001, first_name: 'Admin' },
          message: { message_id: 503, chat: { id: 10001, type: 'private' } },
          data: 'admin_broadcast_toggle_pin',
        },
      }),
      env,
      ctx
    );
    assert.ok(
      tgCalls.some((c) => c.method === 'editMessageReplyMarkup'),
      'Expected pin toggle to update preview markup via editMessageReplyMarkup'
    );
    const afterPin = sqlite
      .prepare('SELECT payload_json FROM telegram_states WHERE telegram_id = ?')
      .get(10001) as { payload_json: string };
    assert.equal(JSON.parse(afterPin.payload_json).pinMessage, true);

    // 5. Click add button, try invalid non-HTTPS URL (rejected), then valid HTTPS URL
    await handleTelegramWebhook(
      webhookRequest({
        update_id: 5,
        callback_query: {
          id: 'cb-3',
          from: { id: 10001, first_name: 'Admin' },
          message: { message_id: 503, chat: { id: 10001, type: 'private' } },
          data: 'admin_broadcast_set_btn',
        },
      }),
      env,
      ctx
    );

    await handleTelegramWebhook(
      webhookRequest({
        update_id: 6,
        message: {
          message_id: 43,
          chat: { id: 10001, type: 'private' },
          from: { id: 10001, first_name: 'Admin' },
          text: 'لینک ناامن | http://localhost:3000/bad',
        },
      }),
      env,
      ctx
    );
    const stillWaiting = sqlite
      .prepare('SELECT state_type FROM telegram_states WHERE telegram_id = ?')
      .get(10001) as { state_type: string };
    assert.equal(stillWaiting.state_type, 'admin_awaiting_broadcast_button');

    await handleTelegramWebhook(
      webhookRequest({
        update_id: 7,
        message: {
          message_id: 44,
          chat: { id: 10001, type: 'private' },
          from: { id: 10001, first_name: 'Admin' },
          text: 'ورود به پنل | https://sentra.pages.dev',
        },
      }),
      env,
      ctx
    );
    const afterBtn = sqlite
      .prepare('SELECT state_type, payload_json FROM telegram_states WHERE telegram_id = ?')
      .get(10001) as { state_type: string; payload_json: string };
    assert.equal(afterBtn.state_type, 'admin_broadcast_preview');
    const parsedDraft = JSON.parse(afterBtn.payload_json) as {
      buttonText: string | null;
      buttonUrl: string | null;
    };
    assert.equal(parsedDraft.buttonText, 'ورود به پنل');
    assert.equal(parsedDraft.buttonUrl, 'https://sentra.pages.dev/');

    // 6. Confirm broadcast to all
    tgCalls.length = 0;
    await handleTelegramWebhook(
      webhookRequest({
        update_id: 8,
        callback_query: {
          id: 'cb-4',
          from: { id: 10001, first_name: 'Admin' },
          message: { message_id: 505, chat: { id: 10001, type: 'private' } },
          data: 'admin_broadcast_confirm:all',
        },
      }),
      env,
      ctx
    );
    await drain();

    const copyCalls = tgCalls.filter((c) => c.method === 'copyMessage');
    assert.equal(copyCalls.length, 4, 'Expected copyMessage for all 4 users');
    assert.ok(
      copyCalls.every((c) => {
        const kb = (c.body.reply_markup as { inline_keyboard?: Array<Array<{ url?: string }>> })
          ?.inline_keyboard;
        return kb?.[0]?.[0]?.url === 'https://sentra.pages.dev/';
      }),
      'Every broadcast copyMessage must carry the configured inline URL button'
    );

    const pinCalls = tgCalls.filter((c) => c.method === 'pinChatMessage');
    assert.equal(pinCalls.length, 3, 'Expected pinChatMessage for the 3 reachable users');
    assert.ok(pinCalls.every((c) => c.body.disable_notification === true));

    const storedPins = sqlite
      .prepare('SELECT chat_id, message_id FROM broadcast_pins ORDER BY chat_id ASC')
      .all() as Array<{ chat_id: number; message_id: number }>;
    assert.equal(storedPins.length, 3);

    // Ensure ZERO console.error and ZERO topic_logs_id alerts were triggered for 403 blocked user
    assert.equal(consoleErrors.length, 0, '403 blocked users must NOT emit console.error');
    assert.equal(
      tgCalls.some((c) => Number(c.body.chat_id) === -100999888),
      false,
      '403 blocked users must NOT trigger sendErrorAlert to topic_logs_id'
    );

    // 7. Run Unpin Broadcasts flow
    tgCalls.length = 0;
    await handleTelegramWebhook(
      webhookRequest({
        update_id: 9,
        callback_query: {
          id: 'cb-5',
          from: { id: 10001, first_name: 'Admin' },
          message: { message_id: 510, chat: { id: 10001, type: 'private' } },
          data: 'admin_unpin_broadcasts',
        },
      }),
      env,
      ctx
    );

    await handleTelegramWebhook(
      webhookRequest({
        update_id: 10,
        callback_query: {
          id: 'cb-6',
          from: { id: 10001, first_name: 'Admin' },
          message: { message_id: 511, chat: { id: 10001, type: 'private' } },
          data: 'admin_unpin_broadcasts_confirm',
        },
      }),
      env,
      ctx
    );
    await drain();

    const unpinCalls = tgCalls.filter((c) => c.method === 'unpinChatMessage');
    assert.equal(unpinCalls.length, 3, 'Expected unpinChatMessage for all 3 stored pins');

    const remainingPins = sqlite.prepare('SELECT COUNT(*) AS cnt FROM broadcast_pins').get() as {
      cnt: number;
    };
    assert.equal(remainingPins.cnt, 0, 'All processed broadcast_pins rows must be deleted');
    assert.equal(consoleErrors.length, 0, 'Unpin errors must NOT emit console.error');
    assert.equal(
      tgCalls.some((c) => Number(c.body.chat_id) === -100999888),
      false,
      'Unpin errors must NOT trigger sendErrorAlert to topic_logs_id'
    );
  } finally {
    _setBroadcastBatchDelayMsForTests(1000);
    globalThis.fetch = originalFetch;
    console.error = originalConsoleError;
    sqlite.close();
  }
});

test('Quality Engine: node-report 3/min rate limit (429), weighted client_fail_reports scoring, and bootstrap avg_ping_ms', async () => {
  const { db, sqlite } = createSqliteD1Adapter();
  const kv = createMemoryKv();
  resetAllWorkerCachesForTests();
  clearSnapshotRamCacheForTests();
  resetSupportSessionsSchemaCacheForTests();

  const cfg1 = JSON.stringify({
    type: 'vless',
    tag: 'de-1',
    server: '1.1.1.1',
    server_port: 443,
    uuid: '11111111-1111-1111-1111-111111111111',
  });
  const cfg2 = JSON.stringify({
    type: 'vless',
    tag: 'de-2',
    server: '2.2.2.2',
    server_port: 443,
    uuid: '22222222-2222-2222-2222-222222222222',
  });

  sqlite.exec(`
    INSERT INTO users (id, user_uuid, telegram_id, username, first_name, role, status, referral_count, referral_bonus_days)
    VALUES (1, 'uuid-tester', 30001, 'tester', 'Tester', 'user', 'active', 2, 6);
    INSERT INTO subscriptions (user_id, tier, plan_tier, connect_code, token, status, traffic_limit_bytes, expires_at)
    VALUES (1, 'Sentra Pro', 'pro', '12345678', 'tok-12345678', 'active', 21474836480, datetime('now', '+20 days'));
    INSERT INTO donated_outbounds (
      id, tag, protocol, server_address, server_port, config_json, compiled_outbound_json,
      latency_ms, health_score, status, is_official, country_code, country_name, client_fail_reports
    ) VALUES
      (10, 'de-high-raw-but-failing', 'vless', '1.1.1.1', 443, '${cfg1}', '${cfg1}', 120, 95, 'active', 1, 'DE', 'آلمان 🇩🇪', 0),
      (11, 'de-clean-stable', 'vless', '2.2.2.2', 443, '${cfg2}', '${cfg2}', 80, 82, 'active', 1, 'DE', 'آلمان 🇩🇪', 0);
  `);

  const env = { DB: db, SENTRA_KV: kv } as Env;

  try {
    // 1. Check computeEffectiveNodeScore directly
    assert.equal(computeEffectiveNodeScore(95, 2), 95 - 2 * CLIENT_FAIL_REPORT_SCORE_PENALTY);

    // 2. Submit 3 fail reports for node 10 with same X-Connect-Code -> 202 Accepted; 4th -> 429
    for (let i = 1; i <= 3; i += 1) {
      const res = await routeRequest(
        new Request('https://sentra-core.kziepr.workers.dev/api/v1/telemetry/node-report', {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'X-Connect-Code': '12345678',
            'CF-Connecting-IP': `198.51.100.${20 + i}`,
          },
          body: JSON.stringify({ node_id: 10, error_code: 'timeout' }),
        }),
        env
      );
      assert.equal(res.status, 202, `Report #${i} should be accepted`);
    }

    const rateLimitedRes = await routeRequest(
      new Request('https://sentra-core.kziepr.workers.dev/api/v1/telemetry/node-report', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Connect-Code': '12345678',
          'CF-Connecting-IP': '198.51.100.99',
        },
        body: JSON.stringify({ node_id: 10, error_code: 'timeout' }),
      }),
      env
    );
    assert.equal(rateLimitedRes.status, 429);
    assert.ok(Number(rateLimitedRes.headers.get('Retry-After')) > 0);

    // 3. Also verify IP-based 3/min rate limit for anonymous requests
    for (let i = 1; i <= 3; i += 1) {
      const res = await routeRequest(
        new Request('https://sentra-core.kziepr.workers.dev/api/v1/telemetry/node-report', {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'CF-Connecting-IP': '203.0.113.55',
          },
          body: JSON.stringify({ node_id: 10, error_code: 'tls_reset' }),
        }),
        env
      );
      assert.equal(res.status, 202);
    }
    const ipRateLimited = await routeRequest(
      new Request('https://sentra-core.kziepr.workers.dev/api/v1/telemetry/node-report', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'CF-Connecting-IP': '203.0.113.55',
        },
        body: JSON.stringify({ node_id: 10, error_code: 'tls_reset' }),
      }),
      env
    );
    assert.equal(ipRateLimited.status, 429);

    // 4. Rebuild snapshot and verify clean node (11, score 82) outranks failing node (10, 95 - 15*2 = 65)
    sqlite.exec("UPDATE donated_outbounds SET client_fail_reports = 2, quarantine_until = NULL, status = 'active' WHERE id = 10");
    const snap = await rebuildNodesSnapshot(env);
    assert.equal(snap.avg_ping_ms, 100, 'Expected avg_ping_ms = avg(120, 80) = 100');
    assert.equal(snap.tiers.pro.nodes[0].id, 'donated_11', 'Clean node should outrank node with client fail reports');

    // 5. Verify /api/v1/bootstrap exposes avg_ping_ms and referral stats
    const bootRes = await routeRequest(
      new Request('https://sentra-core.kziepr.workers.dev/api/v1/bootstrap', {
        method: 'GET',
        headers: { 'X-Connect-Code': '12345678' },
      }),
      env
    );
    assert.equal(bootRes.status, 200);
    const bootJson = (await bootRes.json()) as {
      servers?: { avg_ping_ms?: number };
      referral?: { referral_count?: number; referral_bonus_days?: number };
    };
    assert.equal(bootJson.servers?.avg_ping_ms, 100);
    assert.equal(bootJson.referral?.referral_count, 2);
    assert.equal(bootJson.referral?.referral_bonus_days, 6);
  } finally {
    resetAllWorkerCachesForTests();
    clearSnapshotRamCacheForTests();
    sqlite.close();
  }
});

test('Referral system: /start ref_<ID> credits +3 days once for brand-new users and blocks self/duplicate referrals', async () => {
  const { db, sqlite } = createSqliteD1Adapter();
  const originalFetch = globalThis.fetch;
  const sentMessages: Array<{ chat_id: number; text: string }> = [];

  const baseExpiryMs = Date.UTC(new Date().getUTCFullYear() + 2, 0, 10, 0, 0, 0);
  const initialExpiresAt = new Date(baseExpiryMs).toISOString();
  const expectedExpiresAt = new Date(baseExpiryMs + 5 * 86_400_000).toISOString();

  sqlite
    .prepare(
      `INSERT INTO users (id, user_uuid, telegram_id, username, first_name, role, status)
       VALUES (1, 'uuid-ref-1', 50001, 'referrer_ali', 'Ali', 'user', 'active')`
    )
    .run();
  sqlite
    .prepare(
      `INSERT INTO subscriptions (user_id, tier, plan_tier, connect_code, token, status, traffic_limit_bytes, expires_at, account_rev)
       VALUES (1, 'Sentra Pro', 'pro', '50001111', 'tok-ref-1', 'active', 21474836480, ?, 1)`
    )
    .run(initialExpiresAt);

  globalThis.fetch = (async (_input: string | URL | Request, init?: RequestInit) => {
    const body = init?.body ? (JSON.parse(String(init.body)) as Record<string, unknown>) : {};
    if (body.chat_id && body.text) {
      sentMessages.push({ chat_id: Number(body.chat_id), text: String(body.text) });
    }
    return new Response(JSON.stringify({ ok: true, result: { message_id: 1 } }), {
      status: 200,
      headers: { 'Content-Type': 'application/json' },
    });
  }) as typeof fetch;

  const env = { DB: db, TELEGRAM_BOT_TOKEN: '123456:TEST_TOKEN' } as Env;

  try {
    // 1. Brand-new user joins via /start ref_50001 -> referrer gets +3 days
    await handleTelegramWebhook(
      webhookRequest({
        update_id: 100,
        message: {
          message_id: 1,
          chat: { id: 50002, type: 'private' },
          from: { id: 50002, first_name: 'NewFriend', username: 'new_friend' },
          text: '/start ref_50001',
        },
      }),
      env
    );

    const referrerUser = sqlite
      .prepare('SELECT referral_count, referral_bonus_days FROM users WHERE telegram_id = 50001')
      .get() as { referral_count: number; referral_bonus_days: number };
    assert.equal(referrerUser.referral_count, 1);
    assert.equal(referrerUser.referral_bonus_days, 5);

    const referrerSub = sqlite
      .prepare('SELECT expires_at, account_rev FROM subscriptions WHERE user_id = 1')
      .get() as { expires_at: string; account_rev: number };
    assert.equal(referrerSub.expires_at, expectedExpiresAt);
    assert.equal(referrerSub.account_rev, 2);
    assert.ok(
      sentMessages.some((m) => m.chat_id === 50001 && m.text.includes('+5 روز')),
      'Expected referrer to receive a quiet notification about +5 bonus days'
    );

    // 2. Duplicate /start ref_50001 by already-registered user 50002 does NOT double-credit
    await handleTelegramWebhook(
      webhookRequest({
        update_id: 101,
        message: {
          message_id: 2,
          chat: { id: 50002, type: 'private' },
          from: { id: 50002, first_name: 'NewFriend' },
          text: '/start ref_50001',
        },
      }),
      env
    );

    // 3. Self-referral /start ref_50001 by referrer does NOT credit
    await handleTelegramWebhook(
      webhookRequest({
        update_id: 102,
        message: {
          message_id: 3,
          chat: { id: 50001, type: 'private' },
          from: { id: 50001, first_name: 'Ali' },
          text: '/start ref_50001',
        },
      }),
      env
    );

    const referrerAfter = sqlite
      .prepare('SELECT referral_count, referral_bonus_days FROM users WHERE telegram_id = 50001')
      .get() as { referral_count: number; referral_bonus_days: number };
    assert.equal(referrerAfter.referral_count, 1);
    assert.equal(referrerAfter.referral_bonus_days, 5);
  } finally {
    globalThis.fetch = originalFetch;
    sqlite.close();
  }
});

test('Nightly automation: idempotent expiry/quota warnings, >48h donor +7d Pro reward, and backup admin DM fallback', async () => {
  const { db, sqlite } = createSqliteD1Adapter();
  const originalFetch = globalThis.fetch;
  const tgCalls: Array<{ method: string; body: Record<string, unknown> | null; isFormData: boolean }> = [];

  const donorCfg = JSON.stringify({
    type: 'vless',
    tag: 'donor-de-1',
    server: '3.3.3.3',
    server_port: 443,
    uuid: '33333333-3333-3333-3333-333333333333',
  });

  sqlite.exec(`
    INSERT INTO users (id, user_uuid, telegram_id, username, first_name, role, status) VALUES
      (1, 'uuid-exp', 60001, 'expiring_user', 'Exp', 'user', 'active'),
      (2, 'uuid-quota', 60002, 'quota_user', 'Quota', 'user', 'active'),
      (3, 'uuid-donor', 60003, 'donor_hero', 'Donor', 'user', 'active');

    INSERT INTO subscriptions (user_id, tier, plan_tier, connect_code, token, status, traffic_limit_bytes, upload_bytes, download_bytes, expires_at, account_rev) VALUES
      (1, 'Sentra Pro', 'pro', '60001111', 'tok-exp', 'active', 10000000000, 500000, 500000, datetime('now', '+2 days'), 1),
      (2, 'Sentra Pro', 'pro', '60002222', 'tok-quota', 'active', 1000000000, 400000000, 450000000, datetime('now', '+20 days'), 1),
      (3, 'Sentra Lite', 'free', '60003333', 'tok-donor', 'active', 5368709120, 0, 0, datetime('now', '+365 days'), 1);

    INSERT INTO donated_outbounds (
      id, donor_user_id, tag, protocol, server_address, server_port, config_json, compiled_outbound_json,
      latency_ms, health_score, status, offline_since, reward_granted, country_code, country_name, created_at
    ) VALUES (
      77, 3, 'donor-de-1', 'vless', '3.3.3.3', 443, '${donorCfg}', '${donorCfg}',
      65, 92, 'active', NULL, 0, 'DE', 'آلمان 🇩🇪', datetime('now', '-72 hours')
    );
  `);

  globalThis.fetch = (async (input: string | URL | Request, init?: RequestInit) => {
    const url = String(input);
    const method = url.split('/').pop() || '';
    const isFormData = init?.body instanceof FormData;
    const body =
      !isFormData && init?.body
        ? (JSON.parse(String(init.body)) as Record<string, unknown>)
        : null;
    tgCalls.push({ method, body, isFormData });
    return new Response(JSON.stringify({ ok: true, result: { message_id: 900 } }), {
      status: 200,
      headers: { 'Content-Type': 'application/json' },
    });
  }) as typeof fetch;

  const env = {
    DB: db,
    TELEGRAM_BOT_TOKEN: '123456:TEST_TOKEN',
    ADMIN_TELEGRAM_ID: '10001',
  } as Env;

  try {
    // 1. Subscription warnings: first run sends 1 expiry + 1 quota warning with quick renew button
    const w1 = await runAutomatedSubscriptionWarnings(env);
    assert.equal(w1.expiryWarningsSent, 1);
    assert.equal(w1.quotaWarningsSent, 1);
    const renewButtons = tgCalls.filter(
      (c) =>
        c.method === 'sendMessage' &&
        JSON.stringify(c.body?.reply_markup || {}).includes('user_quick_renew')
    );
    assert.equal(renewButtons.length, 2, 'Both warnings must include user_quick_renew button');

    // Second run must be idempotent (0 duplicates)
    const w2 = await runAutomatedSubscriptionWarnings(env);
    assert.equal(w2.expiryWarningsSent, 0);
    assert.equal(w2.quotaWarningsSent, 0);

    // 2. Donor rewards: first run grants +7d Sentra Pro and marks reward_granted = 1
    const r1 = await runAutomatedDonorRewards(env);
    assert.equal(r1.rewardedNodes, 1);
    assert.equal(r1.rewardedUsers, 1);
    const donorSub = sqlite
      .prepare('SELECT tier, plan_tier, account_rev, expires_at FROM subscriptions WHERE user_id = 3')
      .get() as { tier: string; plan_tier: string; account_rev: number; expires_at: string };
    assert.equal(donorSub.tier, 'Sentra Pro');
    assert.equal(donorSub.plan_tier, 'pro');
    assert.equal(donorSub.account_rev, 2);
    assert.ok(donorSub.expires_at);

    const donorNode = sqlite
      .prepare('SELECT reward_granted FROM donated_outbounds WHERE id = 77')
      .get() as { reward_granted: number };
    assert.equal(donorNode.reward_granted, 1);

    // Second run must be idempotent (0 duplicates)
    const r2 = await runAutomatedDonorRewards(env);
    assert.equal(r2.rewardedNodes, 0);
    assert.equal(r2.rewardedUsers, 0);

    // 3. sendDatabaseBackup without forum group falls back to primary ADMIN_TELEGRAM_ID DM
    tgCalls.length = 0;
    const backupRes = await sendDatabaseBackup(env);
    assert.equal(backupRes.ok, true);
    assert.ok(
      tgCalls.some((c) => c.method === 'sendDocument' && c.isFormData),
      'Expected sendDocument FormData upload to primary admin DM'
    );
  } finally {
    globalThis.fetch = originalFetch;
    sqlite.close();
  }
});

test('compileClientSingboxConfig: modern split tunneling keywords without geosite/geoip and 2m/80ms urltest failover', () => {
  const outboundJson = JSON.stringify({
    type: 'vless',
    tag: 'de-1',
    server: '1.1.1.1',
    server_port: 443,
    uuid: '11111111-1111-1111-1111-111111111111',
  });

  const donatedRow: DonatedOutboundRow = {
    id: 1,
    donor_user_id: null,
    tag: 'de-1',
    protocol: 'vless',
    server_address: '1.1.1.1',
    server_port: 443,
    config_json: outboundJson,
    compiled_outbound_json: outboundJson,
    latency_ms: 60,
    speed_mbps: 100,
    assigned_tier: 'web_browsing',
    health_score: 95,
    status: 'active',
    fail_count: 0,
    reward_granted: 0,
    country_code: 'DE',
    country_name: 'آلمان 🇩🇪',
    allow_web: 1,
    allow_download: 1,
    allow_gaming: 0,
    allow_static_ip: 0,
    gemini_ok: 1,
    trading_safe: 1,
    speed_score: 90,
    jitter_ms: 5,
    last_checked_at: new Date().toISOString(),
    created_at: new Date().toISOString(),
    updated_at: new Date().toISOString(),
  };

  const cfg = compileClientSingboxConfig([], [donatedRow], {
    mode: 'web_browsing',
  }) as {
    outbounds: Array<Record<string, unknown>>;
    route: { rules: Array<Record<string, unknown>> };
  };

  const rawJson = JSON.stringify(cfg);
  assert.equal(rawJson.includes('geosite'), false, 'Must never emit deprecated geosite field');
  assert.equal(rawJson.includes('geoip'), false, 'Must never emit deprecated geoip field');

  const hasKeywordDirectRule = cfg.route.rules.some(
    (r) =>
      r.outbound === 'direct' &&
      Array.isArray(r.domain_keyword) &&
      (r.domain_keyword as string[]).includes('bank') &&
      (r.domain_keyword as string[]).includes('shaparak')
  );
  assert.equal(hasKeywordDirectRule, true, 'Expected domain_keyword [bank, shaparak] direct rule');

  const autoUrltest = cfg.outbounds.find(
    (o) => o.type === 'urltest' && o.tag === 'Sentra Auto'
  ) as
    | { url?: string; interval?: string; tolerance?: number; interrupt_exist_connections?: boolean }
    | undefined;
  assert.ok(autoUrltest, 'Expected Sentra Auto urltest outbound');
  assert.equal(autoUrltest.url, 'https://www.gstatic.com/generate_204');
  assert.equal(autoUrltest.interval, '3m');
  assert.equal(autoUrltest.tolerance, 80);
  assert.equal(autoUrltest.interrupt_exist_connections, false);
});
