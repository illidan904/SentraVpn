import type { BootstrapSubscription, ConnectionModeId } from '../types/sentra';

export const UNIFIED_STATIC_QUOTA_BYTES = 50 * 1024 * 1024 * 1024; // 50 GB
export const UNIFIED_GAMING_QUOTA_BYTES = 20 * 1024 * 1024 * 1024; // 20 GB
export const UNIFIED_MAX_DEVICES = 3;

export interface DualQuotaSummary {
  planLabelFa: string;
  planLabelEn: string;
  staticUsedBytes: number;
  staticQuotaBytes: number;
  staticPct: number;
  gamingUsedBytes: number;
  gamingQuotaBytes: number;
  gamingPct: number;
  activeDevices: number;
  maxDevices: number;
  remainingDays: number;
}

export function isUnifiedPaidTier(planTier?: string | null): boolean {
  const normalized = String(planTier || '').trim().toLowerCase();
  return (
    normalized === 'sentra_unified' ||
    normalized === 'pro' ||
    normalized === 'flow_plus' ||
    normalized === 'gaming_dns'
  );
}

export function normalizePaidConnectionMode(mode?: string | null): ConnectionModeId {
  const m = String(mode || '').trim().toLowerCase();
  if (m === 'gaming_dns' || m === 'gaming_wireguard' || m === 'gaming') {
    return m as ConnectionModeId;
  }
  return 'static_ip';
}

export function resolveDualQuotaSummary(
  subscription?: BootstrapSubscription | null
): DualQuotaSummary {
  const staticQuotaBytes =
    subscription?.static_ip_quota?.quota_bytes ??
    (typeof subscription?.quota_static_bytes === 'number' && subscription.quota_static_bytes > 0
      ? subscription.quota_static_bytes
      : UNIFIED_STATIC_QUOTA_BYTES);

  const staticUsedBytes = Math.max(
    0,
    subscription?.static_ip_quota?.used_bytes ??
      subscription?.used_static_bytes ??
      subscription?.used_bytes ??
      0
  );

  const gamingQuotaBytes =
    subscription?.gaming_wireguard_quota?.quota_bytes ??
    (typeof subscription?.quota_gaming_bytes === 'number' && subscription.quota_gaming_bytes > 0
      ? subscription.quota_gaming_bytes
      : UNIFIED_GAMING_QUOTA_BYTES);

  const gamingUsedBytes = Math.max(
    0,
    subscription?.gaming_wireguard_quota?.used_bytes ??
      subscription?.used_gaming_bytes ??
      0
  );

  const staticPct =
    staticQuotaBytes > 0
      ? Math.min(100, Math.round((staticUsedBytes / staticQuotaBytes) * 100))
      : 0;
  const gamingPct =
    gamingQuotaBytes > 0
      ? Math.min(100, Math.round((gamingUsedBytes / gamingQuotaBytes) * 100))
      : 0;

  const maxDevices = Math.min(
    UNIFIED_MAX_DEVICES,
    Math.max(1, subscription?.max_concurrent_devices || UNIFIED_MAX_DEVICES)
  );
  const activeDevices = Math.max(0, subscription?.active_devices_count ?? 0);
  const remainingDays = Math.max(0, Math.round(subscription?.remaining_days ?? 0));

  return {
    planLabelFa: subscription?.plan_display_name || 'اشتراک جامع سنترا',
    planLabelEn: 'Sentra Unified',
    staticUsedBytes,
    staticQuotaBytes,
    staticPct,
    gamingUsedBytes,
    gamingQuotaBytes,
    gamingPct,
    activeDevices,
    maxDevices,
    remainingDays,
  };
}

export function formatGbCompact(bytes: number): string {
  const safe = Math.max(0, Number(bytes) || 0);
  const gb = safe / (1024 * 1024 * 1024);
  if (gb === 0) return '0 GB';
  if (gb < 0.1) return `${Math.max(1, Math.round(safe / (1024 * 1024)))} MB`;
  return `${gb >= 10 ? gb.toFixed(1) : gb.toFixed(2)} GB`;
}
