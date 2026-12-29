/**
 * Password Reset Flow (8-Digit Connect Code -> 4-Digit Telegram OTP -> Reset Password)
 *
 * Security design:
 * - Reuses existing `users.auth_code` and `users.auth_code_expires_at` columns (zero D1 migration).
 * - Cryptographically random 4-digit OTP (1000-9999) via rejection sampling on `crypto.getRandomValues`.
 * - Stores only a salted/scoped SHA-256 hash in `users.auth_code` (`otp_v1:<sha256_hex>:<attempts>`),
 *   verified in constant time (`constantTimeEquals`).
 * - Enforces per-IP brute-force rate limiting (`checkAuthFailureRateLimit` + Upstash),
 *   60-second resend cooldown per `connect_code`, 5-minute OTP expiry, and max 5 failed attempts
 *   (wiping `auth_code = NULL` immediately on the 5th mismatch).
 * - Restricted strictly to active paid subscribers (`isActivePaidSubscription`) with a linked Telegram ID.
 */

import {
  checkAuthFailureRateLimit,
  clearAuthFailures,
  hashPassword,
  recordAuthFailure,
  validateUnifiedPassword,
} from './auth.ts';
import {
  SUBSCRIPTION_REQUIRED_CODE,
  SUBSCRIPTION_REQUIRED_MESSAGE_FA,
  isActivePaidSubscription,
} from './paidAccess.ts';
import { constantTimeEquals, isValidEightDigitConnectCode, sha256Hex } from './security.ts';
import { sanitizeTelegramPayload } from './telegramUtf8.ts';
import {
  checkUpstashRateLimit,
  upstashDel,
  upstashGet,
  upstashSet,
} from './upstash.ts';
import type { Env, PlanTier } from './types.ts';

export const PASSWORD_RESET_OTP_TTL_SEC = 300; // 5 minutes
export const PASSWORD_RESET_COOLDOWN_SEC = 60; // 60 seconds
export const PASSWORD_RESET_MAX_ATTEMPTS = 5;

const OTP_RECORD_RE = /^otp_v1:([0-9a-f]{64}):(\d+)$/;
const MAX_COOLDOWN_MAP_ENTRIES = 2_000;
const OTP_MAX_ATTEMPTS_MESSAGE =
  'تعداد تلاش‌های اشتباه به حداکثر رسید. کد تأیید باطل شد؛ لطفاً کد جدید دریافت کنید.';

/**
 * Isolate-local resend cooldown map (used alongside Upstash Redis & D1 expiry timestamp
 * so cooldown works reliably both in multi-isolate production and in single-isolate tests).
 */
const resendCooldownMemory = new Map<string, number>();

export function resetPasswordResetStateForTests(): void {
  resendCooldownMemory.clear();
}

const NO_STORE_JSON_HEADERS = {
  'Content-Type': 'application/json; charset=utf-8',
  'Cache-Control': 'no-store, no-cache, must-revalidate',
} as const;

function jsonResp(
  body: unknown,
  status = 200,
  headers?: Record<string, string>
): Response {
  return Response.json(body, {
    status,
    headers: headers ? { ...NO_STORE_JSON_HEADERS, ...headers } : NO_STORE_JSON_HEADERS,
  });
}

function errorResp(
  status: number,
  message: string,
  code: string,
  extra: Record<string, unknown> = {},
  extraHeaders: Record<string, string> = {}
): Response {
  return jsonResp(
    {
      success: false,
      error: message,
      message,
      code,
      ...extra,
    },
    status,
    extraHeaders
  );
}

function rateLimitedResp(
  message: string,
  retryAfterSec: number,
  code = 'RATE_LIMITED'
): Response {
  return errorResp(
    429,
    message,
    code,
    { retry_after_seconds: retryAfterSec },
    { 'Retry-After': String(retryAfterSec) }
  );
}

function parseTelegramChatId(raw: unknown): number | null {
  const id = Number(raw);
  return Number.isSafeInteger(id) && id > 0 ? id : null;
}

/**
 * Normalizes Persian (`۰-۹`) and Arabic (`٠-٩`) digits to ASCII `0-9`.
 */
export function normalizeDigits(raw: unknown): string {
  return String(raw ?? '')
    .replace(/[\u06F0-\u06F9]/g, (ch) => String(ch.charCodeAt(0) - 0x06f0))
    .replace(/[\u0660-\u0669]/g, (ch) => String(ch.charCodeAt(0) - 0x0660));
}

/**
 * Strips spaces, dashes, and formatting characters and normalizes digits for an 8-digit connect code.
 */
export function normalizeResetConnectCode(raw: unknown): string {
  return normalizeDigits(raw).replace(/[\s\-_]+/g, '').trim();
}

/**
 * Strips whitespace/dashes and normalizes digits for a 4-digit OTP code.
 */
export function normalizeResetOtpCode(raw: unknown): string {
  return normalizeDigits(raw).replace(/[\s\-]+/g, '').trim();
}

/**
 * Cryptographically uniform random 4-digit OTP in range `1000..9999` (rejection sampling avoids modulo bias).
 */
export function generateFourDigitOtp(): string {
  const range = 9000; // 1000..9999 inclusive
  const maxUnbiased = Math.floor(65536 / range) * range; // 63000
  const buf = new Uint16Array(1);
  while (true) {
    crypto.getRandomValues(buf);
    const val = buf[0]!;
    if (val < maxUnbiased) {
      return String(1000 + (val % range));
    }
  }
}

export async function computeOtpHash(params: {
  userId: number;
  connectCode: string;
  expiresAtIso: string;
  otpCode: string;
}): Promise<string> {
  return sha256Hex(
    `otp_v1:${params.userId}:${params.connectCode}:${params.expiresAtIso}:${params.otpCode}`
  );
}

export function formatStoredOtpRecord(hashHex: string, attempts: number): string {
  return `otp_v1:${hashHex}:${Math.max(0, Math.floor(attempts))}`;
}

export function parseStoredOtpRecord(
  raw: string | null | undefined
): { hashHex: string; attempts: number } | null {
  if (!raw) return null;
  const match = OTP_RECORD_RE.exec(raw.trim());
  if (!match) return null;
  const attempts = Number.parseInt(match[2]!, 10);
  if (!Number.isFinite(attempts) || attempts < 0) return null;
  return { hashHex: match[1]!, attempts };
}

function parseUtcTimestampMs(raw: string | null | undefined): number {
  const s = String(raw || '').trim();
  if (!s) return Number.NaN;
  if (/^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$/.test(s)) {
    return Date.parse(s.replace(' ', 'T') + 'Z');
  }
  return Date.parse(s);
}

async function getResendCooldownRemainingSec(
  env: Env,
  connectCode: string,
  existingAuthCode: string | null,
  existingExpiresAt: string | null,
  nowMs: number
): Promise<number> {
  const memUntil = resendCooldownMemory.get(connectCode);
  if (memUntil && memUntil > nowMs) {
    return Math.max(1, Math.ceil((memUntil - nowMs) / 1000));
  }
  if (memUntil && memUntil <= nowMs) {
    resendCooldownMemory.delete(connectCode);
  }

  const redisVal = await upstashGet(env, `pwreset:cd:${connectCode}`);
  if (redisVal) {
    const untilMs = Number(redisVal);
    if (Number.isFinite(untilMs) && untilMs > nowMs) {
      return Math.max(1, Math.ceil((untilMs - nowMs) / 1000));
    }
  }

  // Fallback derived from D1 `auth_code_expires_at` so cooldown holds across Worker isolates
  if (parseStoredOtpRecord(existingAuthCode) && existingExpiresAt) {
    const expiresMs = parseUtcTimestampMs(existingExpiresAt);
    if (Number.isFinite(expiresMs) && expiresMs > nowMs) {
      const issuedMs = expiresMs - PASSWORD_RESET_OTP_TTL_SEC * 1000;
      const cooldownUntil = issuedMs + PASSWORD_RESET_COOLDOWN_SEC * 1000;
      if (cooldownUntil > nowMs) {
        return Math.max(1, Math.ceil((cooldownUntil - nowMs) / 1000));
      }
    }
  }

  return 0;
}

async function setResendCooldown(env: Env, connectCode: string, nowMs: number): Promise<void> {
  const untilMs = nowMs + PASSWORD_RESET_COOLDOWN_SEC * 1000;
  if (resendCooldownMemory.size >= MAX_COOLDOWN_MAP_ENTRIES && !resendCooldownMemory.has(connectCode)) {
    const oldest = resendCooldownMemory.keys().next().value;
    if (oldest !== undefined) resendCooldownMemory.delete(oldest);
  }
  resendCooldownMemory.set(connectCode, untilMs);
  await upstashSet(env, `pwreset:cd:${connectCode}`, String(untilMs), PASSWORD_RESET_COOLDOWN_SEC);
}

async function clearResendCooldown(env: Env, connectCode: string): Promise<void> {
  resendCooldownMemory.delete(connectCode);
  await upstashDel(env, `pwreset:cd:${connectCode}`);
}

async function postTelegramMessage(
  endpoint: string,
  payload: Record<string, unknown>
): Promise<{ ok: boolean; status: number }> {
  const resp = await fetch(endpoint, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(sanitizeTelegramPayload(payload, 'sendMessage')),
  });
  if (!resp.ok) {
    return { ok: false, status: resp.status };
  }
  const parsed = (await resp.json().catch(() => null)) as { ok?: boolean } | null;
  return { ok: parsed?.ok === true, status: resp.status };
}

/**
 * Sends a Telegram DM with HTML parse_mode and automatic plain-text fallback on Telegram HTTP 400 parse errors.
 */
async function sendTelegramPasswordResetMessage(
  env: Env,
  chatId: number,
  htmlText: string,
  plainFallbackText: string
): Promise<{ ok: boolean; reason?: 'not_configured' | 'delivery_failed' }> {
  const botToken = (env.TELEGRAM_BOT_TOKEN || '').trim();
  if (!botToken) {
    return { ok: false, reason: 'not_configured' };
  }
  if (!parseTelegramChatId(chatId)) {
    return { ok: false, reason: 'delivery_failed' };
  }

  const endpoint = `https://api.telegram.org/bot${botToken}/sendMessage`;
  try {
    const primary = await postTelegramMessage(endpoint, {
      chat_id: chatId,
      text: htmlText,
      parse_mode: 'HTML',
      disable_web_page_preview: true,
    });
    if (primary.ok) return { ok: true };

    if (primary.status === 400) {
      const fallback = await postTelegramMessage(endpoint, {
        chat_id: chatId,
        text: plainFallbackText,
        disable_web_page_preview: true,
      });
      if (fallback.ok) return { ok: true };
    }

    return { ok: false, reason: 'delivery_failed' };
  } catch {
    return { ok: false, reason: 'delivery_failed' };
  }
}

interface ResetLookupRow {
  sub_id: number;
  tier: string;
  plan_tier: PlanTier | null;
  sub_status: 'active' | 'expired' | 'depleted' | 'disabled';
  expires_at: string;
  connect_code: string;
  account_rev: number | null;
  user_id: number;
  telegram_id: number | null;
  username: string | null;
  user_status: 'active' | 'suspended' | 'banned';
  auth_code: string | null;
  auth_code_expires_at: string | null;
}

async function clearStoredOtp(db: D1Database, userId: number): Promise<void> {
  await db
    .prepare(
      'UPDATE users SET auth_code = NULL, auth_code_expires_at = NULL, updated_at = CURRENT_TIMESTAMP WHERE id = ?'
    )
    .bind(userId)
    .run();
}

async function lookupPaidUserByConnectCode(
  db: D1Database,
  connectCode: string
): Promise<ResetLookupRow | null> {
  return db
    .prepare(
      `SELECT
         s.id AS sub_id,
         s.tier,
         s.plan_tier,
         s.status AS sub_status,
         s.expires_at,
         s.connect_code,
         s.account_rev,
         u.id AS user_id,
         u.telegram_id,
         u.username,
         u.status AS user_status,
         u.auth_code,
         u.auth_code_expires_at
       FROM subscriptions s
       INNER JOIN users u ON u.id = s.user_id
       WHERE s.connect_code = ?
       ORDER BY s.id DESC
       LIMIT 1`
    )
    .bind(connectCode)
    .first<ResetLookupRow>();
}

async function enforceResetRateLimits(
  env: Env,
  clientIp: string,
  nowMs: number,
  options: { keyPrefix: string; maxRequests: number; upstashMessage: string }
): Promise<Response | null> {
  const upstashRate = await checkUpstashRateLimit(env, {
    key: `${options.keyPrefix}:${clientIp}`,
    maxRequests: options.maxRequests,
    windowSeconds: 300,
    nowMs,
  });
  if (!upstashRate.allowed) {
    return rateLimitedResp(options.upstashMessage, upstashRate.retryAfterSec);
  }

  const ipRate = checkAuthFailureRateLimit(clientIp, nowMs);
  if (!ipRate.allowed) {
    return rateLimitedResp(
      'تعداد تلاش‌های ناموفق بیش از حد مجاز است. لطفاً یک دقیقه دیگر دوباره تلاش کنید.',
      ipRate.retryAfterSec
    );
  }

  return null;
}

async function parseResetBodyAndConnectCode(
  request: Request,
  clientIp: string,
  nowMs: number
): Promise<
  | { ok: true; body: Record<string, unknown>; connectCode: string }
  | { ok: false; response: Response }
> {
  let body: Record<string, unknown>;
  try {
    body = (await request.json()) as Record<string, unknown>;
  } catch {
    recordAuthFailure(clientIp, nowMs);
    return { ok: false, response: errorResp(400, 'بدنه درخواست معتبر نیست.', 'INVALID_BODY') };
  }

  const connectCode = normalizeResetConnectCode(body.connect_code);
  if (!isValidEightDigitConnectCode(connectCode)) {
    recordAuthFailure(clientIp, nowMs);
    return {
      ok: false,
      response: errorResp(400, 'کد اتصال باید دقیقاً ۸ رقم عددی باشد.', 'INVALID_CONNECT_CODE'),
    };
  }

  return { ok: true, body, connectCode };
}

async function resolveEligiblePaidResetUser(
  db: D1Database,
  connectCode: string,
  clientIp: string,
  nowMs: number
): Promise<{ ok: true; row: ResetLookupRow } | { ok: false; response: Response }> {
  const row = await lookupPaidUserByConnectCode(db, connectCode);
  if (!row) {
    recordAuthFailure(clientIp, nowMs);
    return {
      ok: false,
      response: errorResp(404, 'حساب کاربری با این کد ۸ رقمی یافت نشد.', 'SUBSCRIPTION_NOT_FOUND'),
    };
  }

  if (row.user_status !== 'active') {
    return {
      ok: false,
      response: errorResp(403, 'حساب کاربری شما تعلیق شده است.', 'ACCOUNT_SUSPENDED'),
    };
  }

  const isPaid = isActivePaidSubscription(
    {
      tier: row.tier,
      plan_tier: row.plan_tier,
      status: row.sub_status,
      expires_at: row.expires_at,
    },
    nowMs
  );
  if (!isPaid) {
    return {
      ok: false,
      response: errorResp(403, SUBSCRIPTION_REQUIRED_MESSAGE_FA, SUBSCRIPTION_REQUIRED_CODE),
    };
  }

  return { ok: true, row };
}

/**
 * POST /api/v1/auth/password-reset/request
 */
export async function handlePasswordResetRequest(
  request: Request,
  env: Env,
  clientIp: string
): Promise<Response> {
  const nowMs = Date.now();

  const rateLimited = await enforceResetRateLimits(env, clientIp, nowMs, {
    keyPrefix: 'rl:auth:pwreset:req',
    maxRequests: 10,
    upstashMessage:
      'تعداد درخواست‌های بازیابی رمز عبور بیش از حد مجاز است. لطفاً چند دقیقه دیگر تلاش کنید.',
  });
  if (rateLimited) return rateLimited;

  const parsedInput = await parseResetBodyAndConnectCode(request, clientIp, nowMs);
  if (!parsedInput.ok) return parsedInput.response;
  const { connectCode } = parsedInput;

  const eligible = await resolveEligiblePaidResetUser(env.DB, connectCode, clientIp, nowMs);
  if (!eligible.ok) return eligible.response;
  const { row } = eligible;

  const telegramId = parseTelegramChatId(row.telegram_id);
  if (!telegramId) {
    return errorResp(
      400,
      'حساب تلگرامی به این اشتراک متصل نیست. لطفاً از طریق پشتیبانی اقدام کنید.',
      'TELEGRAM_NOT_LINKED'
    );
  }

  const cooldownRemaining = await getResendCooldownRemainingSec(
    env,
    connectCode,
    row.auth_code,
    row.auth_code_expires_at,
    nowMs
  );
  if (cooldownRemaining > 0) {
    return rateLimitedResp(
      `کد تأیید اخیراً ارسال شده است. لطفاً ${cooldownRemaining} ثانیه دیگر دوباره تلاش کنید.`,
      cooldownRemaining,
      'COOLDOWN_ACTIVE'
    );
  }

  const otpCode = generateFourDigitOtp();
  const expiresAtIso = new Date(nowMs + PASSWORD_RESET_OTP_TTL_SEC * 1000).toISOString();
  const otpHash = await computeOtpHash({
    userId: row.user_id,
    connectCode,
    expiresAtIso,
    otpCode,
  });
  const storedRecord = formatStoredOtpRecord(otpHash, 0);

  await env.DB.prepare(
    'UPDATE users SET auth_code = ?, auth_code_expires_at = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?'
  )
    .bind(storedRecord, expiresAtIso, row.user_id)
    .run();

  const htmlMessage =
    `🔐 <b>کد تأیید تغییر رمز عبور SentraVPN</b>\n\n` +
    `کد تأیید ۴ رقمی شما:\n` +
    `<code>${otpCode}</code>\n\n` +
    `⏳ این کد تا <b>۵ دقیقه</b> معتبر است.\n` +
    `⚠️ لطفاً این کد را در اختیار هیچ‌کس قرار ندهید. اگر شما این درخواست را ثبت نکرده‌اید، این پیام را نادیده بگیرید.`;

  const plainMessage =
    `کد تأیید تغییر رمز عبور SentraVPN\n\n` +
    `کد تأیید ۴ رقمی شما: ${otpCode}\n\n` +
    `این کد تا ۵ دقیقه معتبر است. لطفاً این کد را در اختیار هیچ‌کس قرار ندهید.`;

  const delivery = await sendTelegramPasswordResetMessage(env, telegramId, htmlMessage, plainMessage);
  if (!delivery.ok) {
    // Roll back stored OTP so user isn't locked out by an undelivered message
    await clearStoredOtp(env.DB, row.user_id);

    if (delivery.reason === 'not_configured') {
      return errorResp(
        503,
        'ارسال پیام تلگرام در حال حاضر در دسترس نیست. لطفاً بعداً تلاش کنید.',
        'TELEGRAM_NOT_CONFIGURED'
      );
    }
    return errorResp(
      502,
      'ارسال کد به تلگرام با خطا مواجه شد. لطفاً مطمئن شوید ربات را مسدود (Block) نکرده‌اید و دوباره تلاش کنید.',
      'TELEGRAM_DELIVERY_FAILED'
    );
  }

  await setResendCooldown(env, connectCode, nowMs);

  return jsonResp({
    success: true,
    expires_in_sec: PASSWORD_RESET_OTP_TTL_SEC,
    cooldown_sec: PASSWORD_RESET_COOLDOWN_SEC,
  });
}

/**
 * POST /api/v1/auth/password-reset/confirm
 */
export async function handlePasswordResetConfirm(
  request: Request,
  env: Env,
  ctx: ExecutionContext | undefined,
  clientIp: string
): Promise<Response> {
  const nowMs = Date.now();

  const rateLimited = await enforceResetRateLimits(env, clientIp, nowMs, {
    keyPrefix: 'rl:auth:pwreset:confirm',
    maxRequests: 20,
    upstashMessage:
      'تعداد تلاش‌های تأیید کد بیش از حد مجاز است. لطفاً چند دقیقه دیگر تلاش کنید.',
  });
  if (rateLimited) return rateLimited;

  const parsedInput = await parseResetBodyAndConnectCode(request, clientIp, nowMs);
  if (!parsedInput.ok) return parsedInput.response;
  const { body, connectCode } = parsedInput;

  const otpCode = normalizeResetOtpCode(body.otp_code);
  if (!/^\d{4}$/.test(otpCode)) {
    recordAuthFailure(clientIp, nowMs);
    return errorResp(400, 'کد تأیید باید دقیقاً ۴ رقم عددی باشد.', 'INVALID_OTP_FORMAT');
  }

  const newPassword = typeof body.new_password === 'string' ? body.new_password : '';
  const confirmPassword = typeof body.confirm_password === 'string' ? body.confirm_password : '';
  if (newPassword !== confirmPassword) {
    return errorResp(400, 'رمز عبور جدید و تکرار آن مطابقت ندارند.', 'PASSWORD_MISMATCH');
  }

  const pwCheck = validateUnifiedPassword(newPassword);
  if (!pwCheck.ok) {
    return errorResp(400, pwCheck.error, 'WEAK_PASSWORD');
  }

  const eligible = await resolveEligiblePaidResetUser(env.DB, connectCode, clientIp, nowMs);
  if (!eligible.ok) return eligible.response;
  const { row } = eligible;

  const parsedRecord = parseStoredOtpRecord(row.auth_code);
  if (!parsedRecord || !row.auth_code_expires_at) {
    recordAuthFailure(clientIp, nowMs);
    return errorResp(
      400,
      'کد تأیید فعالی برای این حساب وجود ندارد. لطفاً ابتدا کد جدید دریافت کنید.',
      'OTP_NOT_FOUND'
    );
  }

  const expiresAtMs = parseUtcTimestampMs(row.auth_code_expires_at);
  if (!Number.isFinite(expiresAtMs) || expiresAtMs <= nowMs) {
    await clearStoredOtp(env.DB, row.user_id);
    return errorResp(
      400,
      'کد تأیید منقضی شده است. لطفاً دوباره کد جدید دریافت کنید.',
      'OTP_EXPIRED'
    );
  }

  if (parsedRecord.attempts >= PASSWORD_RESET_MAX_ATTEMPTS) {
    await clearStoredOtp(env.DB, row.user_id);
    recordAuthFailure(clientIp, nowMs);
    return errorResp(401, OTP_MAX_ATTEMPTS_MESSAGE, 'OTP_MAX_ATTEMPTS');
  }

  const computedHash = await computeOtpHash({
    userId: row.user_id,
    connectCode,
    expiresAtIso: row.auth_code_expires_at,
    otpCode,
  });

  const matched = await constantTimeEquals(computedHash, parsedRecord.hashHex);
  if (!matched) {
    recordAuthFailure(clientIp, nowMs);
    const nextAttempts = parsedRecord.attempts + 1;
    if (nextAttempts >= PASSWORD_RESET_MAX_ATTEMPTS) {
      await clearStoredOtp(env.DB, row.user_id);
      return errorResp(401, OTP_MAX_ATTEMPTS_MESSAGE, 'OTP_MAX_ATTEMPTS', {
        remaining_attempts: 0,
      });
    }

    const updatedRecord = formatStoredOtpRecord(parsedRecord.hashHex, nextAttempts);
    await env.DB.prepare(
      'UPDATE users SET auth_code = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?'
    )
      .bind(updatedRecord, row.user_id)
      .run();

    const remaining = PASSWORD_RESET_MAX_ATTEMPTS - nextAttempts;
    return errorResp(
      401,
      `کد تأیید اشتباه است. (${remaining} تلاش باقی‌مانده)`,
      'OTP_INVALID',
      { remaining_attempts: remaining }
    );
  }

  // OTP verified: hash new password and atomically update password + clear OTP + bump account_rev
  const passwordHash = await hashPassword(pwCheck.password);
  await env.DB.batch([
    env.DB.prepare(
      'UPDATE users SET password_hash = ?, auth_code = NULL, auth_code_expires_at = NULL, updated_at = CURRENT_TIMESTAMP WHERE id = ?'
    ).bind(passwordHash, row.user_id),
    env.DB.prepare(
      'UPDATE subscriptions SET account_rev = COALESCE(account_rev, 1) + 1, updated_at = CURRENT_TIMESTAMP WHERE id = ?'
    ).bind(row.sub_id),
  ]);

  clearAuthFailures(clientIp);
  await clearResendCooldown(env, connectCode);

  const telegramId = parseTelegramChatId(row.telegram_id);
  if (telegramId) {
    const confirmText = '✅ رمز عبور حساب SentraVPN شما با موفقیت تغییر یافت.';
    const notifyTask = sendTelegramPasswordResetMessage(env, telegramId, confirmText, confirmText);
    if (ctx && typeof ctx.waitUntil === 'function') {
      ctx.waitUntil(notifyTask);
    } else {
      await notifyTask;
    }
  }

  return jsonResp({
    success: true,
    username: row.username || null,
  });
}
