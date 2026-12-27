import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import { hashPassword, resetAuthRateLimitsForTests, verifyPassword } from '../auth.ts';
import { SUBSCRIPTION_REQUIRED_CODE } from '../paidAccess.ts';
import {
  PASSWORD_RESET_COOLDOWN_SEC,
  PASSWORD_RESET_OTP_TTL_SEC,
  generateFourDigitOtp,
  resetPasswordResetStateForTests,
} from '../passwordReset.ts';
import { routeRequest } from '../routes.ts';
import type { Env } from '../types.ts';
import { resetUpstashFallbackForTests } from '../upstash.ts';
import { resetAllWorkerCachesForTests } from '../workerCache.ts';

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

interface CapturedTelegramCall {
  chat_id: number;
  text: string;
  parse_mode?: string;
}

function mockTelegramFetch(calls: CapturedTelegramCall[]): () => void {
  const originalFetch = globalThis.fetch;
  globalThis.fetch = (async (input: string | URL | Request, init?: RequestInit) => {
    const url = String(input);
    if (url.includes('api.telegram.org/bot')) {
      const parsed = JSON.parse(String(init?.body || '{}')) as CapturedTelegramCall;
      calls.push(parsed);
      return new Response(JSON.stringify({ ok: true, result: { message_id: calls.length + 100 } }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    }
    return new Response(JSON.stringify({ ok: false }), { status: 404 });
  }) as typeof fetch;
  return () => {
    globalThis.fetch = originalFetch;
  };
}

function extractOtpFromTelegramHtml(text: string): string {
  const match = /<code>(\d{4})<\/code>/.exec(text);
  assert.ok(match, `Expected 4-digit OTP inside <code>...</code>, got: ${text}`);
  return match[1]!;
}

async function seedPaidAndFreeUsers(sqlite: DatabaseSync) {
  const oldHash = await hashPassword('OldStrongPass1');
  const future = new Date(Date.now() + 30 * 86400_000).toISOString();
  const past = new Date(Date.now() - 2 * 86400_000).toISOString();

  sqlite
    .prepare(
      `INSERT INTO users (user_uuid, telegram_id, username, password_hash, first_name, role, status)
       VALUES ('u-paid-reset', 777001, 'paid_reset_user', ?, 'Paid', 'user', 'active'),
              ('u-free-reset', 777002, 'free_reset_user', ?, 'Free', 'user', 'active'),
              ('u-exp-reset',  777003, 'exp_reset_user',  ?, 'Expired', 'user', 'active')`
    )
    .run(oldHash, oldHash, oldHash);

  const paidId = (sqlite.prepare("SELECT id FROM users WHERE user_uuid='u-paid-reset'").get() as { id: number }).id;
  const freeId = (sqlite.prepare("SELECT id FROM users WHERE user_uuid='u-free-reset'").get() as { id: number }).id;
  const expId = (sqlite.prepare("SELECT id FROM users WHERE user_uuid='u-exp-reset'").get() as { id: number }).id;

  sqlite
    .prepare(
      `INSERT INTO subscriptions (user_id, tier, plan_tier, connect_code, token, status, account_rev, expires_at)
       VALUES (?, 'Sentra Pro',  'pro',  '88442211', 'tok_paid_reset', 'active', 3, ?),
              (?, 'Sentra Lite', 'free', '11223344', 'tok_free_reset', 'active', 1, ?),
              (?, 'Sentra Pro',  'pro',  '99887766', 'tok_exp_reset',  'active', 1, ?)`
    )
    .run(paidId, future, freeId, future, expId, past);

  return { paidId, freeId, expId };
}

test('generateFourDigitOtp always produces 4-digit codes in range 1000..9999', () => {
  for (let i = 0; i < 200; i += 1) {
    const code = generateFourDigitOtp();
    assert.match(code, /^\d{4}$/);
    const num = Number(code);
    assert.ok(num >= 1000 && num <= 9999, `OTP out of range: ${code}`);
  }
});

test('password-reset/request sends 4-digit OTP to Telegram, stores hashed OTP only, and enforces 60s cooldown', async () => {
  resetAllWorkerCachesForTests();
  resetAuthRateLimitsForTests();
  resetUpstashFallbackForTests();
  resetPasswordResetStateForTests();

  const { db, sqlite } = createSqliteD1();
  const tgCalls: CapturedTelegramCall[] = [];
  const restoreFetch = mockTelegramFetch(tgCalls);
  const env = {
    DB: db,
    TELEGRAM_BOT_TOKEN: '123456:test-bot-token',
    PUBLIC_BASE_URL: 'https://pol.cyberservice.sbs',
  } as unknown as Env;
  const ctx = {} as ExecutionContext;

  try {
    const { paidId } = await seedPaidAndFreeUsers(sqlite);

    // Accepts spaced/dashed 8-digit code cleanly
    const res1 = await routeRequest(
      new Request('https://pol.cyberservice.sbs/api/v1/auth/password-reset/request', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'CF-Connecting-IP': '198.51.100.10' },
        body: JSON.stringify({ connect_code: '8844-2211' }),
      }),
      env,
      ctx
    );
    assert.equal(res1.status, 200);
    const body1 = (await res1.json()) as {
      success: boolean;
      expires_in_sec: number;
      cooldown_sec: number;
    };
    assert.equal(body1.success, true);
    assert.equal(body1.expires_in_sec, PASSWORD_RESET_OTP_TTL_SEC);
    assert.equal(body1.cooldown_sec, PASSWORD_RESET_COOLDOWN_SEC);

    // Telegram received 4-digit OTP inside <code>...</code>
    assert.equal(tgCalls.length, 1);
    assert.equal(tgCalls[0]!.chat_id, 777001);
    assert.equal(tgCalls[0]!.parse_mode, 'HTML');
    const otp = extractOtpFromTelegramHtml(tgCalls[0]!.text);

    // DB stores hashed OTP (not plaintext) + future expiry
    const userRow = sqlite
      .prepare('SELECT auth_code, auth_code_expires_at FROM users WHERE id = ?')
      .get(paidId) as { auth_code: string; auth_code_expires_at: string };
    assert.match(userRow.auth_code, /^otp_v1:[0-9a-f]{64}:0$/);
    assert.equal(userRow.auth_code.includes(otp), false);
    assert.ok(Date.parse(userRow.auth_code_expires_at) > Date.now() + 240_000);

    // Immediate resend is blocked by 60-second cooldown
    const res2 = await routeRequest(
      new Request('https://pol.cyberservice.sbs/api/v1/auth/password-reset/request', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'CF-Connecting-IP': '198.51.100.11' },
        body: JSON.stringify({ connect_code: '88442211' }),
      }),
      env,
      ctx
    );
    assert.equal(res2.status, 429);
    const body2 = (await res2.json()) as { code?: string; retry_after_seconds?: number };
    assert.equal(body2.code, 'COOLDOWN_ACTIVE');
    assert.ok((body2.retry_after_seconds ?? 0) > 0 && (body2.retry_after_seconds ?? 0) <= 60);
    assert.equal(tgCalls.length, 1, 'Cooldown must prevent sending a duplicate Telegram OTP');
  } finally {
    restoreFetch();
    resetPasswordResetStateForTests();
    resetAuthRateLimitsForTests();
    sqlite.close();
  }
});

test('password-reset/confirm increments wrong OTP attempts and wipes auth_code after 5 wrong tries', async () => {
  resetAllWorkerCachesForTests();
  resetAuthRateLimitsForTests();
  resetUpstashFallbackForTests();
  resetPasswordResetStateForTests();

  const { db, sqlite } = createSqliteD1();
  const tgCalls: CapturedTelegramCall[] = [];
  const restoreFetch = mockTelegramFetch(tgCalls);
  const env = {
    DB: db,
    TELEGRAM_BOT_TOKEN: '123456:test-bot-token',
  } as unknown as Env;
  const ctx = {} as ExecutionContext;

  try {
    const { paidId } = await seedPaidAndFreeUsers(sqlite);

    const reqRes = await routeRequest(
      new Request('https://pol.cyberservice.sbs/api/v1/auth/password-reset/request', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'CF-Connecting-IP': '198.51.100.20' },
        body: JSON.stringify({ connect_code: '88442211' }),
      }),
      env,
      ctx
    );
    assert.equal(reqRes.status, 200);
    const realOtp = extractOtpFromTelegramHtml(tgCalls[0]!.text);
    const wrongOtp = realOtp === '9999' ? '1111' : '9999';

    // First 4 wrong attempts increment counter and keep auth_code active
    for (let attempt = 1; attempt <= 4; attempt += 1) {
      const res = await routeRequest(
        new Request('https://pol.cyberservice.sbs/api/v1/auth/password-reset/confirm', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'CF-Connecting-IP': '198.51.100.21' },
          body: JSON.stringify({
            connect_code: '88442211',
            otp_code: wrongOtp,
            new_password: 'NewStrongPassword9',
            confirm_password: 'NewStrongPassword9',
          }),
        }),
        env,
        ctx
      );
      assert.equal(res.status, 401);
      const data = (await res.json()) as { code?: string; remaining_attempts?: number };
      assert.equal(data.code, 'OTP_INVALID');
      assert.equal(data.remaining_attempts, 5 - attempt);

      const row = sqlite
        .prepare('SELECT auth_code FROM users WHERE id = ?')
        .get(paidId) as { auth_code: string };
      assert.ok(row.auth_code.endsWith(`:${attempt}`));
    }

    // 5th wrong attempt wipes auth_code immediately
    const fifthRes = await routeRequest(
      new Request('https://pol.cyberservice.sbs/api/v1/auth/password-reset/confirm', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'CF-Connecting-IP': '198.51.100.21' },
        body: JSON.stringify({
          connect_code: '88442211',
          otp_code: wrongOtp,
          new_password: 'NewStrongPassword9',
          confirm_password: 'NewStrongPassword9',
        }),
      }),
      env,
      ctx
    );
    assert.equal(fifthRes.status, 401);
    assert.equal(((await fifthRes.json()) as { code?: string }).code, 'OTP_MAX_ATTEMPTS');

    const wipedRow = sqlite
      .prepare('SELECT auth_code, auth_code_expires_at FROM users WHERE id = ?')
      .get(paidId) as { auth_code: string | null; auth_code_expires_at: string | null };
    assert.equal(wipedRow.auth_code, null);
    assert.equal(wipedRow.auth_code_expires_at, null);

    // Even using the real OTP from a fresh IP now fails because the code was wiped
    const retryReal = await routeRequest(
      new Request('https://pol.cyberservice.sbs/api/v1/auth/password-reset/confirm', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'CF-Connecting-IP': '198.51.100.22' },
        body: JSON.stringify({
          connect_code: '88442211',
          otp_code: realOtp,
          new_password: 'NewStrongPassword9',
          confirm_password: 'NewStrongPassword9',
        }),
      }),
      env,
      ctx
    );
    assert.equal(retryReal.status, 400);
    assert.equal(((await retryReal.json()) as { code?: string }).code, 'OTP_NOT_FOUND');
  } finally {
    restoreFetch();
    resetPasswordResetStateForTests();
    resetAuthRateLimitsForTests();
    sqlite.close();
  }
});

test('password-reset/confirm rejects expired OTP (>5 min) cleanly and clears auth_code', async () => {
  resetAllWorkerCachesForTests();
  resetAuthRateLimitsForTests();
  resetUpstashFallbackForTests();
  resetPasswordResetStateForTests();

  const { db, sqlite } = createSqliteD1();
  const tgCalls: CapturedTelegramCall[] = [];
  const restoreFetch = mockTelegramFetch(tgCalls);
  const env = {
    DB: db,
    TELEGRAM_BOT_TOKEN: '123456:test-bot-token',
  } as unknown as Env;
  const ctx = {} as ExecutionContext;

  try {
    const { paidId } = await seedPaidAndFreeUsers(sqlite);

    const reqRes = await routeRequest(
      new Request('https://pol.cyberservice.sbs/api/v1/auth/password-reset/request', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'CF-Connecting-IP': '198.51.100.30' },
        body: JSON.stringify({ connect_code: '88442211' }),
      }),
      env,
      ctx
    );
    assert.equal(reqRes.status, 200);
    const otp = extractOtpFromTelegramHtml(tgCalls[0]!.text);

    // Backdate auth_code_expires_at beyond 5 minutes in the past
    const expiredIso = new Date(Date.now() - 60_000).toISOString();
    sqlite
      .prepare('UPDATE users SET auth_code_expires_at = ? WHERE id = ?')
      .run(expiredIso, paidId);

    const confirmRes = await routeRequest(
      new Request('https://pol.cyberservice.sbs/api/v1/auth/password-reset/confirm', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'CF-Connecting-IP': '198.51.100.31' },
        body: JSON.stringify({
          connect_code: '88442211',
          otp_code: otp,
          new_password: 'FreshPassword2026',
          confirm_password: 'FreshPassword2026',
        }),
      }),
      env,
      ctx
    );
    assert.equal(confirmRes.status, 400);
    assert.equal(((await confirmRes.json()) as { code?: string }).code, 'OTP_EXPIRED');

    const cleared = sqlite
      .prepare('SELECT auth_code, auth_code_expires_at FROM users WHERE id = ?')
      .get(paidId) as { auth_code: string | null; auth_code_expires_at: string | null };
    assert.equal(cleared.auth_code, null);
    assert.equal(cleared.auth_code_expires_at, null);
  } finally {
    restoreFetch();
    resetPasswordResetStateForTests();
    resetAuthRateLimitsForTests();
    sqlite.close();
  }
});

test('password-reset/confirm updates password_hash, clears auth_code, bumps account_rev, notifies Telegram, and unlocks login with new password', async () => {
  resetAllWorkerCachesForTests();
  resetAuthRateLimitsForTests();
  resetUpstashFallbackForTests();
  resetPasswordResetStateForTests();

  const { db, sqlite } = createSqliteD1();
  const tgCalls: CapturedTelegramCall[] = [];
  const restoreFetch = mockTelegramFetch(tgCalls);
  const env = {
    DB: db,
    TELEGRAM_BOT_TOKEN: '123456:test-bot-token',
    PUBLIC_BASE_URL: 'https://pol.cyberservice.sbs',
  } as unknown as Env;
  const ctx = {} as ExecutionContext;

  try {
    const { paidId } = await seedPaidAndFreeUsers(sqlite);

    const reqRes = await routeRequest(
      new Request('https://pol.cyberservice.sbs/api/v1/auth/password-reset/request', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'CF-Connecting-IP': '198.51.100.40' },
        body: JSON.stringify({ connect_code: '88442211' }),
      }),
      env,
      ctx
    );
    assert.equal(reqRes.status, 200);
    const otp = extractOtpFromTelegramHtml(tgCalls[0]!.text);

    // Mismatched passwords rejected without burning OTP
    const mismatchRes = await routeRequest(
      new Request('https://pol.cyberservice.sbs/api/v1/auth/password-reset/confirm', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'CF-Connecting-IP': '198.51.100.41' },
        body: JSON.stringify({
          connect_code: '88442211',
          otp_code: otp,
          new_password: 'NewStrongPass42',
          confirm_password: 'DifferentPass42',
        }),
      }),
      env,
      ctx
    );
    assert.equal(mismatchRes.status, 400);
    assert.equal(((await mismatchRes.json()) as { code?: string }).code, 'PASSWORD_MISMATCH');

    // Valid OTP + matching strong password succeeds
    const confirmRes = await routeRequest(
      new Request('https://pol.cyberservice.sbs/api/v1/auth/password-reset/confirm', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'CF-Connecting-IP': '198.51.100.41' },
        body: JSON.stringify({
          connect_code: '88442211',
          otp_code: otp,
          new_password: 'NewStrongPass42',
          confirm_password: 'NewStrongPass42',
        }),
      }),
      env,
      ctx
    );
    assert.equal(confirmRes.status, 200);
    const confirmBody = (await confirmRes.json()) as { success: boolean; username: string | null };
    assert.equal(confirmBody.success, true);
    assert.equal(confirmBody.username, 'paid_reset_user');

    // Verify DB state: password updated, OTP cleared, account_rev incremented
    const userAfter = sqlite
      .prepare('SELECT password_hash, auth_code, auth_code_expires_at FROM users WHERE id = ?')
      .get(paidId) as {
      password_hash: string;
      auth_code: string | null;
      auth_code_expires_at: string | null;
    };
    assert.equal(userAfter.auth_code, null);
    assert.equal(userAfter.auth_code_expires_at, null);
    assert.equal(await verifyPassword('NewStrongPass42', userAfter.password_hash), true);
    assert.equal(await verifyPassword('OldStrongPass1', userAfter.password_hash), false);

    const subAfter = sqlite
      .prepare('SELECT account_rev FROM subscriptions WHERE user_id = ?')
      .get(paidId) as { account_rev: number };
    assert.equal(subAfter.account_rev, 4);

    // Telegram received confirmation DM
    assert.equal(tgCalls.length, 2);
    assert.equal(tgCalls[1]!.chat_id, 777001);
    assert.ok(tgCalls[1]!.text.includes('رمز عبور حساب SentraVPN شما با موفقیت تغییر یافت'));

    // Subsequent login with old password fails, login with new password succeeds
    const oldLogin = await routeRequest(
      new Request('https://pol.cyberservice.sbs/api/v1/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'CF-Connecting-IP': '198.51.100.42' },
        body: JSON.stringify({ username: 'paid_reset_user', password: 'OldStrongPass1' }),
      }),
      env,
      ctx
    );
    assert.equal(oldLogin.status, 401);

    const newLogin = await routeRequest(
      new Request('https://pol.cyberservice.sbs/api/v1/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'CF-Connecting-IP': '198.51.100.42' },
        body: JSON.stringify({ username: 'paid_reset_user', password: 'NewStrongPass42' }),
      }),
      env,
      ctx
    );
    assert.equal(newLogin.status, 200);
  } finally {
    restoreFetch();
    resetPasswordResetStateForTests();
    resetAuthRateLimitsForTests();
    sqlite.close();
  }
});

test('password-reset rejects free and expired subscriptions with 403 SUBSCRIPTION_REQUIRED', async () => {
  resetAllWorkerCachesForTests();
  resetAuthRateLimitsForTests();
  resetUpstashFallbackForTests();
  resetPasswordResetStateForTests();

  const { db, sqlite } = createSqliteD1();
  const tgCalls: CapturedTelegramCall[] = [];
  const restoreFetch = mockTelegramFetch(tgCalls);
  const env = {
    DB: db,
    TELEGRAM_BOT_TOKEN: '123456:test-bot-token',
  } as unknown as Env;
  const ctx = {} as ExecutionContext;

  try {
    await seedPaidAndFreeUsers(sqlite);

    for (const connectCode of ['11223344', '99887766']) {
      const reqRes = await routeRequest(
        new Request('https://pol.cyberservice.sbs/api/v1/auth/password-reset/request', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'CF-Connecting-IP': '198.51.100.50' },
          body: JSON.stringify({ connect_code: connectCode }),
        }),
        env,
        ctx
      );
      assert.equal(reqRes.status, 403, `Expected 403 for ${connectCode}`);
      assert.equal(((await reqRes.json()) as { code?: string }).code, SUBSCRIPTION_REQUIRED_CODE);

      const confRes = await routeRequest(
        new Request('https://pol.cyberservice.sbs/api/v1/auth/password-reset/confirm', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'CF-Connecting-IP': '198.51.100.51' },
          body: JSON.stringify({
            connect_code: connectCode,
            otp_code: '1234',
            new_password: 'NewStrongPass42',
            confirm_password: 'NewStrongPass42',
          }),
        }),
        env,
        ctx
      );
      assert.equal(confRes.status, 403, `Expected 403 on confirm for ${connectCode}`);
      assert.equal(((await confRes.json()) as { code?: string }).code, SUBSCRIPTION_REQUIRED_CODE);
    }

    assert.equal(tgCalls.length, 0, 'No Telegram OTP should be sent for unpaid or expired users');
  } finally {
    restoreFetch();
    resetPasswordResetStateForTests();
    resetAuthRateLimitsForTests();
    sqlite.close();
  }
});
