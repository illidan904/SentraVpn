import { ensureSchemaColumns } from './supportSessions.ts';
import { escapeTelegramHtml } from './telegramTopics.ts';
import { safeTruncate, sanitizeUtf8 } from './telegramUtf8.ts';
import type { Env, UserRow } from './types.ts';

export const ADMIN_PERMISSIONS = ['users', 'outbounds', 'licenses', 'broadcast'] as const;
export type AdminPermission = (typeof ADMIN_PERMISSIONS)[number];

export const ADMIN_PERMISSION_LABELS: Record<AdminPermission, string> = {
  users: '👥 مدیریت کاربران (دادن/گرفتن اشتراک)',
  outbounds: '🌐 مدیریت اوتباندهای اهدایی',
  licenses: '🎟 ساخت کد تخفیف و لایسنس',
  broadcast: '📢 ارسال پیام همگانی',
};

export interface AdminAccess {
  isAdmin: boolean;
  isSuperAdmin: boolean;
  permissions: readonly AdminPermission[] | readonly ['*'];
}

export interface BotAdminRow {
  telegram_id: number;
  name: string;
  permissions: string;
  added_by: number | null;
  created_at: string;
  updated_at?: string;
}

export interface PromoCodeRow {
  id: number;
  code: string;
  discount_percent: number;
  max_uses: number;
  used_count: number;
  expires_at: string;
  created_by: number | null;
  created_at: string;
}

export interface LicenseKeyRow {
  id: number;
  license_key: string;
  plan_tier: 'pro' | 'flow_plus';
  duration_days: number;
  status: 'active' | 'redeemed' | 'revoked';
  redeemed_by_user_id: number | null;
  redeemed_at: string | null;
  created_by: number | null;
  created_at: string;
}

export type DonatedOutboundTierAction = 'free' | 'pro' | 'flow_plus' | 'delete';

const GIB_BYTES = 1024 * 1024 * 1024;
const PRO_SPECIAL_QUOTA_BYTES = 30 * GIB_BYTES;
const FLOW_PLUS_SPECIAL_QUOTA_BYTES = 50 * GIB_BYTES;
const LICENSE_ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';

export function getSuperAdminTelegramIds(env: Env): number[] {
  const raw = [
    ...(env.ADMIN_TG_IDS ? env.ADMIN_TG_IDS.split(',') : []),
    ...(env.ADMIN_CHAT_IDS ? env.ADMIN_CHAT_IDS.split(',') : []),
    ...(env.ADMIN_TELEGRAM_ID ? env.ADMIN_TELEGRAM_ID.split(',') : []),
    ...(env.ADMIN_CHAT_ID ? env.ADMIN_CHAT_ID.split(',') : []),
    ...(env.ADMIN_TELEGRAM_IDS ? env.ADMIN_TELEGRAM_IDS.split(',') : []),
  ]
    .map((s) => Number(s.trim()))
    .filter((n) => Number.isSafeInteger(n) && n > 0);
  return Array.from(new Set(raw));
}

export function isEnvSuperAdmin(env: Env, telegramId: number): boolean {
  if (!Number.isSafeInteger(telegramId) || telegramId <= 0) return false;
  return getSuperAdminTelegramIds(env).includes(telegramId);
}

export function parseAdminPermissionsJson(raw: string | null | undefined): AdminPermission[] {
  if (!raw) return [];
  try {
    const parsed = JSON.parse(raw);
    if (!Array.isArray(parsed)) return [];
    const valid = new Set<AdminPermission>();
    for (const item of parsed) {
      if (typeof item === 'string' && (ADMIN_PERMISSIONS as readonly string[]).includes(item)) {
        valid.add(item as AdminPermission);
      }
    }
    return Array.from(valid);
  } catch {
    return [];
  }
}

export async function resolveAdminAccess(
  env: Env,
  telegramId: number,
  existingUser?: UserRow | null
): Promise<AdminAccess> {
  if (isEnvSuperAdmin(env, telegramId)) {
    return { isAdmin: true, isSuperAdmin: true, permissions: ['*'] };
  }

  try {
    await ensureSchemaColumns(env.DB);
    const botAdmin = await env.DB.prepare(
      'SELECT telegram_id, permissions FROM bot_admins WHERE telegram_id = ? LIMIT 1'
    )
      .bind(telegramId)
      .first<{ telegram_id: number; permissions: string }>();

    if (botAdmin) {
      return {
        isAdmin: true,
        isSuperAdmin: false,
        permissions: parseAdminPermissionsJson(botAdmin.permissions),
      };
    }
  } catch {
    // Fallback to users.role check if bot_admins cannot be queried
  }

  if (existingUser) {
    if (existingUser.role === 'admin') {
      return { isAdmin: true, isSuperAdmin: true, permissions: ['*'] };
    }
    return { isAdmin: false, isSuperAdmin: false, permissions: [] };
  }

  try {
    const row = await env.DB.prepare('SELECT role FROM users WHERE telegram_id = ? LIMIT 1')
      .bind(telegramId)
      .first<{ role: string }>();
    if (row?.role === 'admin') {
      return { isAdmin: true, isSuperAdmin: true, permissions: ['*'] };
    }
  } catch {
    // ignore
  }

  return { isAdmin: false, isSuperAdmin: false, permissions: [] };
}

export function hasAdminPermission(
  access: AdminAccess,
  permission: AdminPermission
): boolean {
  if (!access.isAdmin) return false;
  if (access.isSuperAdmin) return true;
  if ((access.permissions as readonly string[]).includes('*')) return true;
  return (access.permissions as readonly string[]).includes(permission);
}

export async function listBotAdmins(
  db: D1Database
): Promise<Array<{ telegram_id: number; name: string; permissions: AdminPermission[]; added_by: number | null; created_at: string }>> {
  await ensureSchemaColumns(db);
  const res = await db
    .prepare(
      'SELECT telegram_id, name, permissions, added_by, created_at FROM bot_admins ORDER BY created_at DESC LIMIT 50'
    )
    .all<BotAdminRow>();
  return (res.results || []).map((row) => ({
    telegram_id: Number(row.telegram_id),
    name: row.name || `Admin ${row.telegram_id}`,
    permissions: parseAdminPermissionsJson(row.permissions),
    added_by: row.added_by ?? null,
    created_at: row.created_at,
  }));
}

export async function getBotAdmin(
  db: D1Database,
  telegramId: number
): Promise<{ telegram_id: number; name: string; permissions: AdminPermission[]; added_by: number | null; created_at: string } | null> {
  await ensureSchemaColumns(db);
  const row = await db
    .prepare(
      'SELECT telegram_id, name, permissions, added_by, created_at FROM bot_admins WHERE telegram_id = ? LIMIT 1'
    )
    .bind(telegramId)
    .first<BotAdminRow>();
  if (!row) return null;
  return {
    telegram_id: Number(row.telegram_id),
    name: row.name || `Admin ${row.telegram_id}`,
    permissions: parseAdminPermissionsJson(row.permissions),
    added_by: row.added_by ?? null,
    created_at: row.created_at,
  };
}

export async function upsertBotAdmin(
  db: D1Database,
  telegramId: number,
  name: string,
  addedBy: number,
  initialPermissions: AdminPermission[] = []
): Promise<{ telegram_id: number; name: string; permissions: AdminPermission[] }> {
  await ensureSchemaColumns(db);
  const safeName = safeTruncate(name.trim(), 80).trim() || `Admin ${telegramId}`;
  const existing = await getBotAdmin(db, telegramId);
  const perms = existing ? existing.permissions : Array.from(new Set(initialPermissions));

  await db
    .prepare(
      `INSERT INTO bot_admins (telegram_id, name, permissions, added_by, created_at, updated_at)
       VALUES (?, ?, ?, ?, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)
       ON CONFLICT(telegram_id) DO UPDATE SET
         name = excluded.name,
         updated_at = CURRENT_TIMESTAMP`
    )
    .bind(telegramId, safeName, JSON.stringify(perms), addedBy)
    .run();

  return { telegram_id: telegramId, name: safeName, permissions: perms };
}

export async function toggleBotAdminPermission(
  db: D1Database,
  telegramId: number,
  permission: AdminPermission
): Promise<{ telegram_id: number; name: string; permissions: AdminPermission[] } | null> {
  await ensureSchemaColumns(db);
  const existing = await getBotAdmin(db, telegramId);
  if (!existing) return null;

  const set = new Set<AdminPermission>(existing.permissions);
  if (set.has(permission)) {
    set.delete(permission);
  } else {
    set.add(permission);
  }
  const nextPerms = Array.from(set);

  await db
    .prepare(
      'UPDATE bot_admins SET permissions = ?, updated_at = CURRENT_TIMESTAMP WHERE telegram_id = ?'
    )
    .bind(JSON.stringify(nextPerms), telegramId)
    .run();

  return {
    telegram_id: existing.telegram_id,
    name: existing.name,
    permissions: nextPerms,
  };
}

export async function removeBotAdmin(db: D1Database, telegramId: number): Promise<boolean> {
  await ensureSchemaColumns(db);
  const res = await db
    .prepare('DELETE FROM bot_admins WHERE telegram_id = ?')
    .bind(telegramId)
    .run();
  return (res.meta?.changes ?? 0) > 0;
}

// ==============================================================================
// Donated Outbounds Group Report & Tier Management
// ==============================================================================

export interface DonatedOutboundGroupReportParams {
  outboundId: number;
  donorName: string;
  donorUsername: string | null;
  donorTelegramId: number;
  donorConnectCode: string | null;
  protocol: string;
  serverAddress: string;
  serverPort: number;
  countryName: string;
  rawLink: string;
  tierStatusLabel: string;
}

export function buildDonatedOutboundGroupReport(
  params: DonatedOutboundGroupReportParams
): { text: string; replyMarkup: Record<string, unknown> } {
  const donorHandle = params.donorUsername
    ? `@${escapeTelegramHtml(params.donorUsername)}`
    : 'ندارد';
  const connectCode = params.donorConnectCode
    ? `<code>${escapeTelegramHtml(params.donorConnectCode)}</code>`
    : '<code>نامشخص</code>';
  const safeRawLink = escapeTelegramHtml(safeTruncate(params.rawLink, 1400));

  const text =
    `🎁 <b>اوتباند اهدایی جدید (#${params.outboundId})</b>\n\n` +
    `📌 <b>وضعیت فعلی:</b> ${escapeTelegramHtml(sanitizeUtf8(params.tierStatusLabel))}\n\n` +
    `👤 <b>مشخصات اهداکننده:</b>\n` +
    `   • نام: <b>${escapeTelegramHtml(sanitizeUtf8(params.donorName))}</b>\n` +
    `   • یوزرنیم: ${donorHandle}\n` +
    `   • شناسه عددی: <code>${params.donorTelegramId}</code>\n` +
    `   • کد اتصال ۸ رقمی: ${connectCode}\n\n` +
    `🌐 <b>مشخصات فنی نود:</b>\n` +
    `   • پروتکل: <code>${escapeTelegramHtml(sanitizeUtf8(params.protocol.toUpperCase()))}</code>\n` +
    `   • آدرس: <code>${escapeTelegramHtml(sanitizeUtf8(params.serverAddress))}:${params.serverPort}</code>\n` +
    `   • کشور: <b>${escapeTelegramHtml(sanitizeUtf8(params.countryName))}</b>\n\n` +
    `🔗 <b>لینک خام کانفیگ (برای کپی و تست):</b>\n` +
    `<code>${safeRawLink}</code>`;

  return {
    text,
    replyMarkup: {
      inline_keyboard: [
        [
          { text: '🆓 رایگان (پیشفرض)', callback_data: `outbound_tier:${params.outboundId}:free` },
          { text: '💎 ویژه (Pro)', callback_data: `outbound_tier:${params.outboundId}:pro` },
        ],
        [
          {
            text: '🚀 پلاس / دانلود (Flow+)',
            callback_data: `outbound_tier:${params.outboundId}:flow_plus`,
          },
          { text: '🗑 حذف / قرنطینه', callback_data: `outbound_tier:${params.outboundId}:delete` },
        ],
      ],
    },
  };
}

export async function applyDonatedOutboundTierAction(
  db: D1Database,
  outboundId: number,
  action: DonatedOutboundTierAction
): Promise<{
  ok: boolean;
  tierStatusLabel: string;
  outbound?: {
    id: number;
    donor_user_id: number | null;
    protocol: string;
    server_address: string;
    server_port: number;
    country_name: string | null;
    raw_link: string | null;
    tag: string;
  };
}> {
  await ensureSchemaColumns(db);
  const existing = await db
    .prepare(
      `SELECT id, donor_user_id, protocol, server_address, server_port, country_name, raw_link, tag
       FROM donated_outbounds WHERE id = ? LIMIT 1`
    )
    .bind(outboundId)
    .first<{
      id: number;
      donor_user_id: number | null;
      protocol: string;
      server_address: string;
      server_port: number;
      country_name: string | null;
      raw_link: string | null;
      tag: string;
    }>();

  if (!existing) {
    return { ok: false, tierStatusLabel: 'یافت نشد' };
  }

  let tierStatusLabel = '🆓 فعال در بخش رایگان (Free)';

  if (action === 'free') {
    tierStatusLabel = '🆓 فعال در بخش رایگان (Free)';
    await db
      .prepare(
        `UPDATE donated_outbounds
         SET status = 'active',
             assigned_tier = 'web_browsing',
             allocation_mode = 'free_only',
             allow_web = 1,
             allow_download = 1,
             allow_gaming = 0,
             allow_static_ip = 0,
             quarantine_until = NULL,
             updated_at = CURRENT_TIMESTAMP
         WHERE id = ?`
      )
      .bind(outboundId)
      .run();
  } else if (action === 'pro') {
    tierStatusLabel = '💎 فعال در بخش ویژه (Pro)';
    await db
      .prepare(
        `UPDATE donated_outbounds
         SET status = 'active',
             assigned_tier = 'static_ip',
             allocation_mode = 'pro',
             allow_web = 0,
             allow_download = 0,
             allow_gaming = 0,
             allow_static_ip = 1,
             quarantine_until = NULL,
             updated_at = CURRENT_TIMESTAMP
         WHERE id = ?`
      )
      .bind(outboundId)
      .run();
  } else if (action === 'flow_plus') {
    tierStatusLabel = '🚀 فعال در بخش پلاس / دانلود (Flow+)';
    await db
      .prepare(
        `UPDATE donated_outbounds
         SET status = 'active',
             assigned_tier = 'gaming',
             allocation_mode = 'flow_plus',
             allow_web = 0,
             allow_download = 0,
             allow_gaming = 1,
             allow_static_ip = 1,
             quarantine_until = NULL,
             updated_at = CURRENT_TIMESTAMP
         WHERE id = ?`
      )
      .bind(outboundId)
      .run();
  } else {
    tierStatusLabel = '🗑 حذف / قرنطینه شده';
    await db
      .prepare(
        `UPDATE donated_outbounds
         SET status = 'quarantined',
             quarantine_until = datetime('now', '+365 days'),
             allow_web = 0,
             allow_download = 0,
             allow_gaming = 0,
             allow_static_ip = 0,
             updated_at = CURRENT_TIMESTAMP
         WHERE id = ?`
      )
      .bind(outboundId)
      .run();
  }

  return { ok: true, tierStatusLabel, outbound: existing };
}

// ==============================================================================
// Promo Codes (`promo_codes`)
// ==============================================================================

export interface ParsedPromoInput {
  code: string;
  discountPercent: number;
  maxUses: number;
  validDays: number;
}

export function parsePromoCreationInput(
  raw: string
): { ok: true; value: ParsedPromoInput } | { ok: false; error: string } {
  const parts = raw
    .split('|')
    .map((p) => p.trim())
    .filter(Boolean);

  if (parts.length !== 4) {
    return {
      ok: false,
      error:
        'فرمت نامعتبر است. لطفاً دقیقاً با الگوی «کد | درصد تخفیف | سقف تعداد استفاده | روز اعتبار» ارسال کنید (مثلاً: OFF30 | 30 | 50 | 7).',
    };
  }

  const code = parts[0].toUpperCase();
  if (!/^[A-Z0-9_-]{2,32}$/.test(code)) {
    return {
      ok: false,
      error: 'کد تخفیف باید ۲ تا ۳۲ کاراکتر شامل حروف انگلیسی، عدد، - یا _ باشد.',
    };
  }

  const discountPercent = Number(parts[1]);
  const maxUses = Number(parts[2]);
  const validDays = Number(parts[3]);

  if (!Number.isInteger(discountPercent) || discountPercent < 1 || discountPercent > 100) {
    return { ok: false, error: 'درصد تخفیف باید عدد صحیح بین ۱ تا ۱۰۰ باشد.' };
  }
  if (!Number.isInteger(maxUses) || maxUses < 1 || maxUses > 100_000) {
    return { ok: false, error: 'سقف تعداد استفاده باید عدد صحیح بین ۱ تا ۱۰۰,۰۰۰ باشد.' };
  }
  if (!Number.isInteger(validDays) || validDays < 1 || validDays > 3650) {
    return { ok: false, error: 'روز اعتبار باید عدد صحیح بین ۱ تا ۳۶۵۰ باشد.' };
  }

  return {
    ok: true,
    value: { code, discountPercent, maxUses, validDays },
  };
}

export async function createPromoCode(
  db: D1Database,
  input: ParsedPromoInput,
  createdBy: number
): Promise<{ ok: true; promo: PromoCodeRow } | { ok: false; error: string }> {
  await ensureSchemaColumns(db);
  const expiresAt = new Date(Date.now() + input.validDays * 24 * 60 * 60 * 1000).toISOString();

  const dup = await db
    .prepare('SELECT id FROM promo_codes WHERE code = ? LIMIT 1')
    .bind(input.code)
    .first<{ id: number }>();
  if (dup) {
    return { ok: false, error: `کد تخفیف ${input.code} قبلاً ثبت شده است.` };
  }

  await db
    .prepare(
      `INSERT INTO promo_codes (code, discount_percent, max_uses, used_count, expires_at, created_by)
       VALUES (?, ?, ?, 0, ?, ?)`
    )
    .bind(input.code, input.discountPercent, input.maxUses, expiresAt, createdBy)
    .run();

  const row = await db
    .prepare('SELECT * FROM promo_codes WHERE code = ? LIMIT 1')
    .bind(input.code)
    .first<PromoCodeRow>();
  if (!row) {
    return { ok: false, error: 'خطا در ذخیره کد تخفیف.' };
  }
  return { ok: true, promo: row };
}

export async function validatePromoCode(
  db: D1Database,
  rawCode: string,
  nowMs: number = Date.now()
): Promise<{ ok: true; promo: PromoCodeRow } | { ok: false; error: string }> {
  await ensureSchemaColumns(db);
  const code = rawCode.trim().toUpperCase();
  if (!/^[A-Z0-9_-]{2,32}$/.test(code)) {
    return { ok: false, error: 'کد تخفیف واردشده معتبر نیست.' };
  }

  const promo = await db
    .prepare('SELECT * FROM promo_codes WHERE code = ? LIMIT 1')
    .bind(code)
    .first<PromoCodeRow>();

  if (!promo) {
    return { ok: false, error: 'کد تخفیف یافت نشد.' };
  }

  const expMs = Date.parse(promo.expires_at);
  if (Number.isFinite(expMs) && expMs <= nowMs) {
    return { ok: false, error: 'مهلت استفاده از این کد تخفیف به پایان رسیده است.' };
  }

  if (Number(promo.used_count) >= Number(promo.max_uses)) {
    return { ok: false, error: 'ظرفیت استفاده از این کد تخفیف تکمیل شده است.' };
  }

  return { ok: true, promo };
}

export async function consumePromoCodeAtomic(
  db: D1Database,
  promoId: number
): Promise<{ ok: true; promo: PromoCodeRow } | { ok: false; error: string }> {
  await ensureSchemaColumns(db);
  const nowIso = new Date().toISOString();

  const updateRes = await db
    .prepare(
      `UPDATE promo_codes
       SET used_count = used_count + 1
       WHERE id = ?
         AND used_count < max_uses
         AND expires_at > ?`
    )
    .bind(promoId, nowIso)
    .run();

  if ((updateRes.meta?.changes ?? 0) === 0) {
    return { ok: false, error: 'کد تخفیف منقضی شده یا ظرفیت آن تکمیل شده است.' };
  }

  const updated = await db
    .prepare('SELECT * FROM promo_codes WHERE id = ? LIMIT 1')
    .bind(promoId)
    .first<PromoCodeRow>();
  if (!updated) {
    return { ok: false, error: 'کد تخفیف یافت نشد.' };
  }
  return { ok: true, promo: updated };
}

export function applyDiscountToman(basePrice: number, discountPercent: number): number {
  const pct = Math.max(0, Math.min(100, Math.floor(discountPercent)));
  return Math.max(0, Math.round((basePrice * (100 - pct)) / 100));
}

export async function listRecentPromoCodes(db: D1Database, limit = 8): Promise<PromoCodeRow[]> {
  await ensureSchemaColumns(db);
  const res = await db
    .prepare('SELECT * FROM promo_codes ORDER BY id DESC LIMIT ?')
    .bind(limit)
    .all<PromoCodeRow>();
  return res.results || [];
}

// ==============================================================================
// License Keys (`license_keys`)
// ==============================================================================

export function generateSecureLicenseKey(): string {
  const randomBytes = new Uint8Array(8);
  crypto.getRandomValues(randomBytes);
  const chars: string[] = [];
  for (let i = 0; i < 8; i += 1) {
    chars.push(LICENSE_ALPHABET[randomBytes[i] % LICENSE_ALPHABET.length]);
  }
  return `SENTRA-${chars.slice(0, 4).join('')}-${chars.slice(4, 8).join('')}`;
}

export function parseLicenseParamsInput(
  raw: string
): { ok: true; durationDays: number; quantity: number } | { ok: false; error: string } {
  const tokens = raw
    .replace(/\|/g, ' ')
    .trim()
    .split(/\s+/)
    .filter(Boolean);

  if (tokens.length < 1 || tokens.length > 2) {
    return {
      ok: false,
      error: 'فرمت نامعتبر است. مدت اعتبار (روز) و تعداد (۱ تا ۱۰) را بفرستید، مثلاً: 30 3',
    };
  }

  const durationDays = Number(tokens[0]);
  const quantity = tokens.length === 2 ? Number(tokens[1]) : 1;

  if (!Number.isInteger(durationDays) || durationDays < 1 || durationDays > 3650) {
    return { ok: false, error: 'مدت اعتبار باید عدد صحیح بین ۱ تا ۳۶۵۰ روز باشد.' };
  }
  if (!Number.isInteger(quantity) || quantity < 1 || quantity > 10) {
    return { ok: false, error: 'تعداد لایسنس باید بین ۱ تا ۱۰ عدد باشد.' };
  }

  return { ok: true, durationDays, quantity };
}

export async function createLicenseKeys(
  db: D1Database,
  params: {
    planTier: 'pro' | 'flow_plus';
    durationDays: number;
    quantity: number;
    createdBy: number;
  }
): Promise<LicenseKeyRow[]> {
  await ensureSchemaColumns(db);
  const qty = Math.max(1, Math.min(10, Math.floor(params.quantity)));
  const days = Math.max(1, Math.min(3650, Math.floor(params.durationDays)));
  const created: LicenseKeyRow[] = [];

  for (let i = 0; i < qty; i += 1) {
    let insertedKey: string | null = null;
    for (let attempt = 0; attempt < 5; attempt += 1) {
      const candidate = generateSecureLicenseKey();
      try {
        await db
          .prepare(
            `INSERT INTO license_keys (license_key, plan_tier, duration_days, status, created_by)
             VALUES (?, ?, ?, 'active', ?)`
          )
          .bind(candidate, params.planTier, days, params.createdBy)
          .run();
        insertedKey = candidate;
        break;
      } catch {
        // retry on rare unique collision
      }
    }
    if (insertedKey) {
      const row = await db
        .prepare('SELECT * FROM license_keys WHERE license_key = ? LIMIT 1')
        .bind(insertedKey)
        .first<LicenseKeyRow>();
      if (row) created.push(row);
    }
  }

  return created;
}

export async function redeemLicenseKeyAtomic(
  db: D1Database,
  rawKey: string,
  userId: number
): Promise<
  | {
      ok: true;
      license: LicenseKeyRow;
      expiresAt: string;
      planLabel: string;
      accountRev: number;
    }
  | { ok: false; error: string }
> {
  await ensureSchemaColumns(db);
  const normalized = rawKey.trim().toUpperCase();
  if (!/^SENTRA-[A-Z0-9]{4}-[A-Z0-9]{4}$/.test(normalized)) {
    return {
      ok: false,
      error: 'فرمت کد لایسنس معتبر نیست. کد لایسنس باید به شکل SENTRA-XXXX-XXXX باشد.',
    };
  }

  const lic = await db
    .prepare('SELECT * FROM license_keys WHERE license_key = ? LIMIT 1')
    .bind(normalized)
    .first<LicenseKeyRow>();

  if (!lic) {
    return { ok: false, error: 'کد لایسنس واردشده یافت نشد.' };
  }
  if (lic.status !== 'active') {
    return { ok: false, error: 'این کد لایسنس قبلاً استفاده شده یا غیرفعال است.' };
  }

  // Atomic redemption guard prevents concurrent double-use
  const redeemRes = await db
    .prepare(
      `UPDATE license_keys
       SET status = 'redeemed',
           redeemed_by_user_id = ?,
           redeemed_at = CURRENT_TIMESTAMP
       WHERE id = ? AND status = 'active'`
    )
    .bind(userId, lic.id)
    .run();

  if ((redeemRes.meta?.changes ?? 0) === 0) {
    return { ok: false, error: 'این کد لایسنس قبلاً استفاده شده است.' };
  }

  const isFlow = lic.plan_tier === 'flow_plus';
  const tierName = isFlow ? 'Sentra Flow+' : 'Sentra Pro';
  const planLabel = tierName;
  const specialQuotaBytes = isFlow ? FLOW_PLUS_SPECIAL_QUOTA_BYTES : PRO_SPECIAL_QUOTA_BYTES;
  const trafficLimitBytes = 500 * GIB_BYTES;

  const sub = await db
    .prepare(
      'SELECT id, expires_at, account_rev FROM subscriptions WHERE user_id = ? ORDER BY id DESC LIMIT 1'
    )
    .bind(userId)
    .first<{ id: number; expires_at: string; account_rev?: number }>();

  const baseMs = sub ? Math.max(Date.now(), Date.parse(sub.expires_at) || Date.now()) : Date.now();
  const nextExpiresAt = new Date(baseMs + lic.duration_days * 24 * 60 * 60 * 1000).toISOString();

  let nextAccountRev = 2;
  if (sub) {
    await db
      .prepare(
        `UPDATE subscriptions
         SET tier = ?,
             plan_tier = ?,
             traffic_limit_bytes = ?,
             quota_bytes = 0,
             special_quota_bytes = ?,
             special_used_bytes = 0,
             quota_warned_at = NULL,
             quota_exceeded_warned_at = NULL,
             status = 'active',
             expires_at = ?,
             account_rev = COALESCE(account_rev, 1) + 1,
             updated_at = CURRENT_TIMESTAMP
         WHERE id = ?`
      )
      .bind(tierName, lic.plan_tier, trafficLimitBytes, specialQuotaBytes, nextExpiresAt, sub.id)
      .run();

    const updatedSub = await db
      .prepare('SELECT account_rev FROM subscriptions WHERE id = ? LIMIT 1')
      .bind(sub.id)
      .first<{ account_rev?: number }>();
    nextAccountRev = Number(updatedSub?.account_rev ?? (Number(sub.account_rev ?? 1) + 1));
  }

  return {
    ok: true,
    license: { ...lic, status: 'redeemed', redeemed_by_user_id: userId },
    expiresAt: nextExpiresAt,
    planLabel,
    accountRev: nextAccountRev,
  };
}

// ==============================================================================
// Custom Admin Subscription Grant Parser
// ==============================================================================

export function parseCustomSubGrantInput(
  raw: string
): { ok: true; addDays: number; addGb: number } | { ok: false; error: string } {
  const tokens = raw
    .replace(/\|/g, ' ')
    .trim()
    .split(/\s+/)
    .filter(Boolean);

  if (tokens.length < 1 || tokens.length > 2) {
    return {
      ok: false,
      error:
        'فرمت نامعتبر است. لطفاً «تعداد روز» و «حجم به گیگابایت» را با فاصله یا | بفرستید (مثلاً: 15 50 یا 30 0).',
    };
  }

  const addDays = Number(tokens[0]);
  const addGb = tokens.length === 2 ? Number(tokens[1]) : 0;

  if (!Number.isInteger(addDays) || addDays < 0 || addDays > 3650) {
    return { ok: false, error: 'تعداد روز باید عدد صحیح بین ۰ تا ۳۶۵۰ باشد.' };
  }
  if (!Number.isFinite(addGb) || addGb < 0 || addGb > 10_000) {
    return { ok: false, error: 'حجم اضافه باید عددی بین ۰ تا ۱۰,۰۰۰ گیگابایت باشد.' };
  }
  if (addDays === 0 && addGb === 0) {
    return { ok: false, error: 'حداقل یکی از مقادیر روز یا حجم باید بزرگ‌تر از صفر باشد.' };
  }

  return { ok: true, addDays, addGb };
}
