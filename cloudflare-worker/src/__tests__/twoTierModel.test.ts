import assert from 'node:assert/strict';
import test from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { hashPassword, validateUnifiedPassword, verifyPassword } from '../auth.ts';
import {
  CODE_LOGIN_DISABLED_CODE,
  SUBSCRIPTION_REQUIRED_CODE,
  buildWireguardGamingConf,
  isActivePaidSubscription,
  listActiveOpenVpnConfigs,
  resolveOpenVpnFileContent,
} from '../paidAccess.ts';
import { routeRequest } from '../routes.ts';
import { handleTelegramWebhook } from '../telegramWebhook.ts';
import { resetAuthRateLimitsForTests } from '../auth.ts';
import { resetAllWorkerCachesForTests } from '../workerCache.ts';
import type { D1Database, Env, ExecutionContext } from '../types.ts';
import fs from 'node:fs';
import path from 'node:path';

function createSqliteD1(): { db: D1Database; sqlite: DatabaseSync } {
  const sqlite = new DatabaseSync(':memory:');
  const schemaSql = fs.readFileSync(path.resolve(import.meta.dirname, '../../schema.sql'), 'utf8');
  sqlite.exec(schemaSql);

  const adaptStmt = (sql: string, args: unknown[] = []) => {
    const cleanArgs = args.map((a) => (a === undefined ? null : a));
    return {
      bind(...params: unknown[]) {
        return adaptStmt(sql, params);
      },
      async first<T = Record<string, unknown>>() {
        const stmt = sqlite.prepare(sql);
        return (stmt.get(...(cleanArgs as any[])) ?? null) as T | null;
      },
      async all<T = Record<string, unknown>>() {
        const stmt = sqlite.prepare(sql);
        const results = stmt.all(...(cleanArgs as any[])) as T[];
        return { results, success: true };
      },
      async run() {
        const stmt = sqlite.prepare(sql);
        const info = stmt.run(...(cleanArgs as any[]));
        return {
          success: true,
          meta: {
            last_row_id: Number(info.lastInsertRowid ?? 0),
            changes: Number(info.changes ?? 0),
          },
        };
      },
    };
  };

  const db: D1Database = {
    prepare(sql: string) {
      return adaptStmt(sql);
    },
    async batch(stmts: Array<{ run: () => Promise<unknown> }>) {
      const results = [];
      for (const s of stmts) {
        results.push(await s.run());
      }
      return results;
    },
    async exec(sql: string) {
      sqlite.exec(sql);
      return { count: 1, duration: 0 };
    },
  } as unknown as D1Database;

  return { db, sqlite };
}

test('validateUnifiedPassword enforces strong password policy (8-128, letter+digit OR >=16 passphrase, no weak/whitespace)', () => {
  assert.equal(validateUnifiedPassword('        ').ok, false);
  assert.equal(validateUnifiedPassword('short1').ok, false);
  assert.equal(validateUnifiedPassword('12345678').ok, false);
  assert.equal(validateUnifiedPassword('password').ok, false);
  assert.equal(validateUnifiedPassword('qwerty123').ok, false);
  assert.equal(validateUnifiedPassword('sentravpn').ok, false);
  assert.equal(validateUnifiedPassword('onlyletters').ok, false);
  assert.equal(validateUnifiedPassword('1234567890').ok, false);
  assert.equal(validateUnifiedPassword('SentraPass1').ok, true);
  assert.equal(validateUnifiedPassword('correcthorsebatterystaple').ok, true);
});

test('isActivePaidSubscription accepts active pro and legacy flow_plus only', () => {
  const future = new Date(Date.now() + 10 * 86400_000).toISOString();
  const past = new Date(Date.now() - 10 * 86400_000).toISOString();

  assert.equal(isActivePaidSubscription({ status: 'active', plan_tier: 'pro', tier: 'Sentra Pro', expires_at: future }), true);
  assert.equal(isActivePaidSubscription({ status: 'active', plan_tier: 'flow_plus', tier: 'Sentra Flow+', expires_at: future }), true);
  assert.equal(isActivePaidSubscription({ status: 'active', plan_tier: 'free', tier: 'Sentra Lite', expires_at: future }), false);
  assert.equal(isActivePaidSubscription({ status: 'active', plan_tier: 'pro', tier: 'Sentra Pro', expires_at: past }), false);
  assert.equal(isActivePaidSubscription({ status: 'suspended', plan_tier: 'pro', tier: 'Sentra Pro', expires_at: future }), false);
  assert.equal(isActivePaidSubscription(null), false);
});

test('2-tier backend gates: free users get 403 SUBSCRIPTION_REQUIRED; code-login returns 410 CODE_LOGIN_DISABLED; paid users get full access', async () => {
  resetAllWorkerCachesForTests();
  resetAuthRateLimitsForTests();
  const { db, sqlite } = createSqliteD1();
  const env = { DB: db, PUBLIC_BASE_URL: 'https://pol.cyberservice.sbs' } as unknown as Env;
  const ctx = {} as ExecutionContext;

  try {
    const pwHash = await hashPassword('StrongPass99');
    const future = new Date(Date.now() + 30 * 86400_000).toISOString();

    sqlite
      .prepare(
        `INSERT INTO users (user_uuid, username, password_hash, first_name, role, status)
         VALUES ('u-free-1', 'free_user', ?, 'Free', 'user', 'active'),
                ('u-paid-1', 'paid_user', ?, 'Paid', 'user', 'active'),
                ('u-flow-1', 'flow_user', ?, 'Flow', 'user', 'active')`
      )
      .run(pwHash, pwHash, pwHash);

    const freeId = (sqlite.prepare("SELECT id FROM users WHERE user_uuid='u-free-1'").get() as { id: number }).id;
    const paidId = (sqlite.prepare("SELECT id FROM users WHERE user_uuid='u-paid-1'").get() as { id: number }).id;
    const flowId = (sqlite.prepare("SELECT id FROM users WHERE user_uuid='u-flow-1'").get() as { id: number }).id;

    sqlite
      .prepare(
        `INSERT INTO subscriptions (user_id, tier, plan_tier, connect_code, token, status, expires_at)
         VALUES (?, 'Sentra Lite', 'free', '11112222', 'tok_free_tier', 'active', ?),
                (?, 'Sentra Pro', 'pro', '33334444', 'tok_paid_tier', 'active', ?),
                (?, 'Sentra Flow+', 'flow_plus', '55556666', 'tok_flow_tier', 'active', ?)`
      )
      .run(freeId, future, paidId, future, flowId, future);

    sqlite
      .prepare(
        `INSERT INTO donated_outbounds (
           tag, protocol, server_address, server_port, config_json,
           status, fingerprint_sha256, is_official, country_code, country_name,
           allow_web, allow_download, allow_gaming, allow_static_ip, latency_ms, health_score
         ) VALUES (
           'DE-Paid-01', 'vless', '198.51.100.20', 443,
           '{"type":"vless","tag":"DE-Paid-01","server":"198.51.100.20","server_port":443,"uuid":"11111111-1111-4111-8111-111111111111"}',
           'active', 'fp-paid-de-1', 1, 'DE', 'Germany', 1, 1, 1, 1, 45, 97
         )`
      )
      .run();

    // 1. Free user blocked on login, register, bootstrap, connect, and /v1/nodes
    const freeLogin = await routeRequest(
      new Request('https://pol.cyberservice.sbs/api/v1/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'CF-Connecting-IP': '203.0.113.1' },
        body: JSON.stringify({ username: 'free_user', password: 'StrongPass99' }),
      }),
      env,
      ctx
    );
    assert.equal(freeLogin.status, 403);
    assert.equal(((await freeLogin.json()) as { code?: string }).code, SUBSCRIPTION_REQUIRED_CODE);

    const publicReg = await routeRequest(
      new Request('https://pol.cyberservice.sbs/api/v1/auth/register', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username: 'new_unpaid', password: 'StrongPass99', confirmPassword: 'StrongPass99' }),
      }),
      env,
      ctx
    );
    assert.equal(publicReg.status, 403);
    assert.equal(((await publicReg.json()) as { code?: string }).code, SUBSCRIPTION_REQUIRED_CODE);

    for (const [pathName, method, headers] of [
      ['/api/v1/client/bootstrap', 'GET', { 'X-Subscription-Token': 'tok_free_tier' }],
      ['/api/v1/client/connect', 'POST', { 'X-Subscription-Token': 'tok_free_tier', 'X-Sentra-Client': 'SentraVPN/0.0.40', 'Content-Type': 'application/json' }],
      ['/v1/nodes', 'GET', { 'X-Subscription-Token': 'tok_free_tier' }],
    ] as const) {
      const res = await routeRequest(
        new Request(`https://pol.cyberservice.sbs${pathName}`, {
          method,
          headers: headers as Record<string, string>,
          body: method === 'POST' ? JSON.stringify({ mode: 'web_browsing' }) : undefined,
        }),
        env,
        ctx
      );
      assert.equal(res.status, 403, `Expected 403 for free user on ${pathName}`);
      assert.equal(((await res.json()) as { code?: string }).code, SUBSCRIPTION_REQUIRED_CODE);
    }

    // 2. Deprecated 8-digit code login returns 410 Gone on all routes
    for (const endpoint of ['/api/v1/auth/code-login', '/api/v1/auth/exchange-code', '/api/v1/auth/login']) {
      const res = await routeRequest(
        new Request(`https://pol.cyberservice.sbs${endpoint}`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'CF-Connecting-IP': '203.0.113.2' },
          body: JSON.stringify({ code: '33334444' }),
        }),
        env,
        ctx
      );
      assert.equal(res.status, 410, `Expected 410 for code login on ${endpoint}`);
      assert.equal(((await res.json()) as { code?: string }).code, CODE_LOGIN_DISABLED_CODE);
    }

    // 3. Paid pro & legacy flow_plus users log in and access bootstrap cleanly
    for (const uname of ['paid_user', 'flow_user']) {
      const loginRes = await routeRequest(
        new Request('https://pol.cyberservice.sbs/api/v1/auth/login', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'CF-Connecting-IP': '203.0.113.3' },
          body: JSON.stringify({ username: uname, password: 'StrongPass99' }),
        }),
        env,
        ctx
      );
      assert.equal(loginRes.status, 200, `Expected 200 for ${uname}`);
    }

    const paidBootstrap = await routeRequest(
      new Request('https://pol.cyberservice.sbs/api/v1/client/bootstrap', {
        headers: { 'X-Subscription-Token': 'tok_paid_tier', 'X-Device-Id': 'win-paid-01' },
      }),
      env,
      ctx
    );
    assert.equal(paidBootstrap.status, 200);
  } finally {
    resetAuthRateLimitsForTests();
    sqlite.close();
  }
});

test('Telegram bot 3-step paid credential FSM deletes password messages, stores PBKDF2 hash, rejects duplicates/weak/mismatch', async () => {
  resetAllWorkerCachesForTests();
  const { db, sqlite } = createSqliteD1();
  const originalFetch = globalThis.fetch;
  const tgCalls: Array<{ method: string; body: Record<string, unknown> }> = [];

  globalThis.fetch = (async (input: string | URL | Request, init?: RequestInit) => {
    const method = String(input).split('/').pop() || '';
    const body =
      init?.body instanceof FormData
        ? { _formData: true }
        : (JSON.parse(String(init?.body || '{}')) as Record<string, unknown>);
    tgCalls.push({ method, body });
    return new Response(JSON.stringify({ ok: true, result: { message_id: tgCalls.length + 50 } }), {
      status: 200,
      headers: { 'Content-Type': 'application/json' },
    });
  }) as typeof fetch;

  const env = {
    DB: db,
    TELEGRAM_BOT_TOKEN: '123456:TEST_TOKEN',
    PUBLIC_BASE_URL: 'https://pol.cyberservice.sbs',
  } as unknown as Env;

  const sendUpdate = async (update: Record<string, unknown>) => {
    const start = tgCalls.length;
    const res = await handleTelegramWebhook(
      new Request('https://pol.cyberservice.sbs/api/v1/telegram/webhook', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(update),
      }),
      env
    );
    assert.equal(res.status, 200);
    return tgCalls.slice(start);
  };

  try {
    const future = new Date(Date.now() + 30 * 86400_000).toISOString();
    sqlite
      .prepare(
        `INSERT INTO users (user_uuid, telegram_id, username, first_name, role, status)
         VALUES ('existing-u', 990001, 'taken_name', 'Taken', 'user', 'active'),
                ('paid-tg-u', 990002, NULL, 'PaidTG', 'user', 'active')`
      )
      .run();
    const paidTgUserId = (sqlite.prepare("SELECT id FROM users WHERE telegram_id = 990002").get() as { id: number }).id;
    sqlite
      .prepare(
        `INSERT INTO subscriptions (user_id, tier, plan_tier, connect_code, token, status, expires_at)
         VALUES (?, 'Sentra Pro', 'pro', '44556677', 'tok_tg_paid_1', 'active', ?)`
      )
      .run(paidTgUserId, future);

    const tgUser = { id: 990002, first_name: 'PaidTG' };

    // Start credential setup
    await sendUpdate({
      update_id: 1,
      callback_query: {
        id: 'cb_cred',
        from: tgUser,
        message: { message_id: 10, chat: { id: 990002, type: 'private' } },
        data: 'user_setup_credentials',
      },
    });

    // Reject duplicate username
    const dupRes = await sendUpdate({
      update_id: 2,
      message: { message_id: 11, chat: { id: 990002, type: 'private' }, from: tgUser, text: 'taken_name' },
    });
    assert.ok(dupRes.some((c) => String(c.body.text || '').includes('قبلاً')));

    // Valid username
    await sendUpdate({
      update_id: 3,
      message: { message_id: 12, chat: { id: 990002, type: 'private' }, from: tgUser, text: 'my_paid_user' },
    });

    // Weak password rejected AND deleted
    const weakRes = await sendUpdate({
      update_id: 4,
      message: { message_id: 13, chat: { id: 990002, type: 'private' }, from: tgUser, text: '12345678' },
    });
    assert.ok(weakRes.some((c) => c.method === 'deleteMessage' && c.body.message_id === 13));

    // Strong password accepted AND deleted, never stored in plaintext in telegram_states
    const pwRes = await sendUpdate({
      update_id: 5,
      message: { message_id: 14, chat: { id: 990002, type: 'private' }, from: tgUser, text: 'SuperSecret9' },
    });
    assert.ok(pwRes.some((c) => c.method === 'deleteMessage' && c.body.message_id === 14));
    const stateRow = sqlite
      .prepare('SELECT state_type, payload_json FROM telegram_states WHERE telegram_id = ?')
      .get(990002) as { state_type: string; payload_json: string } | undefined;
    assert.equal(stateRow?.state_type, 'paid_cred_confirm');
    assert.equal(stateRow?.payload_json.includes('SuperSecret9'), false);

    // Mismatched confirmation rejected AND deleted
    const mismatchRes = await sendUpdate({
      update_id: 6,
      message: { message_id: 15, chat: { id: 990002, type: 'private' }, from: tgUser, text: 'WrongConfirm9' },
    });
    assert.ok(mismatchRes.some((c) => c.method === 'deleteMessage' && c.body.message_id === 15));

    // Matching confirmation saves PBKDF2 hash and clears state
    const okRes = await sendUpdate({
      update_id: 7,
      message: { message_id: 16, chat: { id: 990002, type: 'private' }, from: tgUser, text: 'SuperSecret9' },
    });
    assert.ok(okRes.some((c) => c.method === 'deleteMessage' && c.body.message_id === 16));

    const updatedUser = sqlite
      .prepare('SELECT username, password_hash FROM users WHERE telegram_id = ?')
      .get(990002) as { username: string; password_hash: string };
    assert.equal(updatedUser.username, 'my_paid_user');
    assert.ok(updatedUser.password_hash.startsWith('pbkdf2_sha256$'));
    assert.equal(await verifyPassword('SuperSecret9', updatedUser.password_hash), true);
  } finally {
    globalThis.fetch = originalFetch;
    sqlite.close();
  }
});

test('Paid iOS WireGuard .conf & OpenVPN .ovpn export helpers work cleanly', async () => {
  const conf = buildWireguardGamingConf({
    name: 'Germany Gaming',
    endpoint: '198.51.100.30:51820',
    public_key: 'PUBKEYBASE64==',
    private_key: 'PRIVKEYBASE64==',
    address: '10.7.0.2/32',
    mtu: 1280,
  });
  assert.ok(conf && conf.includes('[Interface]') && conf.includes('[Peer]') && conf.includes('198.51.100.30:51820'));

  const rawOvpn = 'client\ndev tun\nproto udp\nremote 198.51.100.40 1194\n';
  assert.equal(resolveOpenVpnFileContent(rawOvpn), rawOvpn);
  const b64Ovpn = `openvpn://${btoa(rawOvpn)}`;
  assert.equal(resolveOpenVpnFileContent(b64Ovpn), rawOvpn);

  const { db, sqlite } = createSqliteD1();
  try {
    assert.equal((await listActiveOpenVpnConfigs(db)).length, 0);
  } finally {
    sqlite.close();
  }
});
