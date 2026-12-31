import type { ConnectionMode, PlanTier, PlanType, SubscriptionRow } from './types.ts';

export const UNIFIED_PLAN_TIER = 'sentra_unified' as const;
export const UNIFIED_PLAN_DISPLAY_FA = 'اشتراک جامع سنترا';
export const UNIFIED_PLAN_DISPLAY_EN = 'Sentra Unified';

export const UNIFIED_1M_DURATION_DAYS = 30;
export const UNIFIED_3M_DURATION_DAYS = 90;
export const UNIFIED_1M_PRICE_TOMAN = 120000;
export const UNIFIED_3M_PRICE_TOMAN = 320000;

export const STATIC_IP_QUOTA_GB = 50;
export const GAMING_WG_QUOTA_GB = 20;
export const GB_BYTES = 1024 * 1024 * 1024;
export const STATIC_IP_QUOTA_BYTES = STATIC_IP_QUOTA_GB * GB_BYTES; // 50 GB
export const GAMING_WG_QUOTA_BYTES = GAMING_WG_QUOTA_GB * GB_BYTES; // 20 GB
export const UNIFIED_TOTAL_QUOTA_BYTES = STATIC_IP_QUOTA_BYTES + GAMING_WG_QUOTA_BYTES; // 70 GB combined

export const STRICT_MAX_DEVICES = 3;
export const STALE_DEVICE_SESSION_DAYS = 30;
export const STALE_DEVICE_SESSION_MS = STALE_DEVICE_SESSION_DAYS * 86_400_000;

export type SupportedPaidAppMode = 'static_ip' | 'gaming_dns' | 'gaming_wireguard';

export const SUPPORTED_PAID_APP_MODES: readonly SupportedPaidAppMode[] = [
  'static_ip',
  'gaming_dns',
  'gaming_wireguard',
];

export interface DualQuotaBucket {
  used_bytes: number;
  quota_bytes: number;
  remaining_bytes: number;
  percent_used: number;
  depleted: boolean;
}

export interface DualQuotaSnapshot {
  static_ip: DualQuotaBucket;
  gaming_wireguard: DualQuotaBucket;
  used_static_bytes: number;
  quota_static_bytes: number;
  used_gaming_bytes: number;
  quota_gaming_bytes: number;
  total_used_bytes: number;
  total_quota_bytes: number;
}

export function parseSubscriptionTimestampMs(raw: string | null | undefined): number {
  const trimmed = String(raw || '').trim();
  if (!trimmed) return Number.NaN;
  const iso = trimmed.includes('T') ? trimmed : `${trimmed.replace(' ', 'T')}Z`;
  return Date.parse(iso);
}

/**
 * Checks if a raw tier/plan_tier/plan_type value belongs to the unified paid plan
 * (including legacy `pro`, `flow_plus`, or active `gaming_dns` paid subscriptions).
 */
export function isPaidTierString(raw: string | null | undefined): boolean {
  const v = String(raw || '').trim().toLowerCase();
  if (!v) return false;
  return (
    v === 'sentra_unified' ||
    v === 'pro' ||
    v === 'flow_plus' ||
    v === 'gaming_dns' ||
    v === 'paid' ||
    v === 'vip' ||
    v === 'ultra' ||
    v.includes('unified') ||
    v.includes('pro') ||
    v.includes('flow') ||
    v.includes('static') ||
    v.includes('gaming')
  );
}

export function isActiveUnifiedPaidSubscription(
  sub: Pick<
    SubscriptionRow,
    'tier' | 'plan_tier' | 'plan_type' | 'status' | 'expires_at' | 'gaming_dns_expires_at'
  > | null | undefined,
  nowMs = Date.now()
): boolean {
  if (!sub) return false;
  if (sub.status !== 'active') return false;

  // Legacy active standalone gaming_dns subscribers are seamlessly unified into paid access
  const gamingExpSec = Number(sub.gaming_dns_expires_at || 0);
  if (Number.isFinite(gamingExpSec) && gamingExpSec * 1000 > nowMs) {
    return true;
  }

  const paid =
    isPaidTierString(sub.plan_tier) ||
    isPaidTierString(sub.plan_type) ||
    isPaidTierString(sub.tier);
  if (!paid) return false;

  const expiresMs = parseSubscriptionTimestampMs(sub.expires_at);
  if (Number.isFinite(expiresMs) && expiresMs <= nowMs) return false;
  return true;
}

/**
 * Strictly clamps max concurrent devices to [1, 3].
 * Defaults to 3 and never allows accounts to report or exceed 3 devices.
 */
export function resolveStrictMaxDevices(rawMax: unknown): number {
  const n = Number(rawMax);
  if (!Number.isFinite(n) || n <= 0) return STRICT_MAX_DEVICES;
  return Math.min(STRICT_MAX_DEVICES, Math.max(1, Math.floor(n)));
}

/**
 * Maps legacy `browsing`, `web_browsing`, `download`, `general`, etc. to `static_ip`.
 * Preserves `static_ip`, `gaming_dns`, and `gaming_wireguard` (mapping `gaming` -> `gaming_dns`).
 */
export function normalizePaidAppMode(raw: string | null | undefined): SupportedPaidAppMode {
  const v = String(raw || '').trim().toLowerCase();
  if (
    v === 'gaming_wireguard' ||
    v === 'wireguard_gaming' ||
    v === 'wg_gaming' ||
    v === 'gaming_wg' ||
    v === 'wireguard'
  ) {
    return 'gaming_wireguard';
  }
  if (v === 'gaming_dns' || v === 'gaming' || v === 'smart_dns') {
    return 'gaming_dns';
  }
  // `static_ip`, `browsing`, `web_browsing`, `download`, `general`, or empty all map to `static_ip`
  return 'static_ip';
}

/**
 * Maps a paid app mode to the internal sing-box `ConnectionMode` compiler bucket.
 */
export function toSingboxConnectionMode(raw: string | null | undefined): ConnectionMode {
  const normalized = normalizePaidAppMode(raw);
  if (normalized === 'gaming_dns' || normalized === 'gaming_wireguard') {
    return 'gaming';
  }
  return 'static_ip';
}

function buildBucket(usedRaw: unknown, quotaRaw: unknown, defaultQuota: number): DualQuotaBucket {
  const quota =
    Number.isFinite(Number(quotaRaw)) && Number(quotaRaw) > 0
      ? Math.floor(Number(quotaRaw))
      : defaultQuota;
  const used = Math.max(0, Math.floor(Number(usedRaw) || 0));
  const remaining = Math.max(0, quota - used);
  const percent = quota > 0 ? Math.min(100, Math.round((used / quota) * 1000) / 10) : 0;
  return {
    used_bytes: used,
    quota_bytes: quota,
    remaining_bytes: remaining,
    percent_used: percent,
    depleted: quota > 0 && used >= quota,
  };
}

/**
 * Computes the dual fair-usage quota snapshot (50 GB Static IP + 20 GB Gaming WireGuard)
 * for any subscription row, safely falling back to legacy `used_bytes`/`special_used_bytes`
 * if new columns haven't been incremented yet.
 */
export function resolveDualQuotaSnapshot(
  sub: Partial<
    Pick<
      SubscriptionRow,
      | 'used_static_bytes'
      | 'quota_static_bytes'
      | 'used_gaming_bytes'
      | 'quota_gaming_bytes'
      | 'used_bytes'
      | 'upload_bytes'
      | 'download_bytes'
      | 'static_ip_used_mb'
    >
  >
): DualQuotaSnapshot {
  const legacyStaticFallback =
    Number(sub.used_static_bytes ?? 0) > 0
      ? Number(sub.used_static_bytes)
      : Number(sub.static_ip_used_mb ?? 0) > 0
        ? Math.floor(Number(sub.static_ip_used_mb) * 1024 * 1024)
        : Math.max(
            Number(sub.used_bytes ?? 0),
            Number(sub.upload_bytes ?? 0) + Number(sub.download_bytes ?? 0)
          );

  const staticBucket = buildBucket(
    sub.used_static_bytes ?? legacyStaticFallback,
    sub.quota_static_bytes,
    STATIC_IP_QUOTA_BYTES
  );
  const gamingBucket = buildBucket(
    sub.used_gaming_bytes ?? 0,
    sub.quota_gaming_bytes,
    GAMING_WG_QUOTA_BYTES
  );

  return {
    static_ip: staticBucket,
    gaming_wireguard: gamingBucket,
    used_static_bytes: staticBucket.used_bytes,
    quota_static_bytes: staticBucket.quota_bytes,
    used_gaming_bytes: gamingBucket.used_bytes,
    quota_gaming_bytes: gamingBucket.quota_bytes,
    total_used_bytes: staticBucket.used_bytes + gamingBucket.used_bytes,
    total_quota_bytes: staticBucket.quota_bytes + gamingBucket.quota_bytes,
  };
}

/**
 * Resolves unified plan metadata for API responses while preserving legacy fields.
 */
export function resolveUnifiedPlanDisplay(
  sub: Pick<SubscriptionRow, 'tier' | 'plan_tier' | 'plan_type' | 'status' | 'expires_at' | 'gaming_dns_expires_at'>
): {
  unified_tier: 'sentra_unified' | 'free';
  plan_tier: PlanTier;
  plan_type: PlanType;
  display_name_fa: string;
  display_name_en: string;
  is_paid: boolean;
} {
  const isPaid = isActiveUnifiedPaidSubscription(sub);
  if (isPaid) {
    return {
      unified_tier: UNIFIED_PLAN_TIER,
      plan_tier: 'sentra_unified',
      plan_type: 'sentra_unified',
      display_name_fa: UNIFIED_PLAN_DISPLAY_FA,
      display_name_en: UNIFIED_PLAN_DISPLAY_EN,
      is_paid: true,
    };
  }
  return {
    unified_tier: 'free',
    plan_tier: 'free',
    plan_type: 'free',
    display_name_fa: 'نسخه رایگان سنترا',
    display_name_en: 'Sentra Free',
    is_paid: false,
  };
}

export function resolveUnifiedBillingDurationDays(planKey: string | null | undefined): number {
  const key = String(planKey || '').trim().toLowerCase();
  if (
    key === '3m' ||
    key === '90d' ||
    key === 'sentra_unified_3m' ||
    key === 'unified_3m' ||
    key === 'flow_plus'
  ) {
    return UNIFIED_3M_DURATION_DAYS;
  }
  return UNIFIED_1M_DURATION_DAYS;
}

export function resolveUnifiedBillingPriceToman(planKey: string | null | undefined): number {
  return resolveUnifiedBillingDurationDays(planKey) === UNIFIED_3M_DURATION_DAYS
    ? UNIFIED_3M_PRICE_TOMAN
    : UNIFIED_1M_PRICE_TOMAN;
}
