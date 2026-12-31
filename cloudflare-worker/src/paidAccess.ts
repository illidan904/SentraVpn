import { resolvePlanTier } from './singboxCompiler.ts';
import {
  UNIFIED_1M_DURATION_DAYS,
  UNIFIED_1M_PRICE_TOMAN,
  UNIFIED_PLAN_DISPLAY_FA,
  isActiveUnifiedPaidSubscription,
  parseSubscriptionTimestampMs,
} from './unifiedPlan.ts';
import type { SubscriptionRow, WgGamingNodeRow } from './types.ts';

export const SUBSCRIPTION_REQUIRED_CODE = 'SUBSCRIPTION_REQUIRED';
export const CODE_LOGIN_DISABLED_CODE = 'CODE_LOGIN_DISABLED';

export const SUBSCRIPTION_REQUIRED_MESSAGE_FA =
  'استفاده از اپلیکیشن SentraVPN مخصوص کاربران دارای اشتراک فعال است. برای تهیه اشتراک و تنظیم نام کاربری و رمز عبور (یا استفاده از نسخه رایگان در Hiddify و sing-box) به ربات تلگرام @sentraconnect_bot مراجعه کنید.';

export const CODE_LOGIN_DISABLED_MESSAGE_FA =
  'ورود با کد اتصال ۸ رقمی غیرفعال شده است. ورود به اپلیکیشن فقط برای کاربران دارای اشتراک فعال و با نام کاربری و رمز عبور امکان‌پذیر است.';

export const UNIFIED_PRO_PLAN_PRICE_TOMAN = UNIFIED_1M_PRICE_TOMAN;
export const UNIFIED_PRO_DURATION_DAYS = UNIFIED_1M_DURATION_DAYS;
export const UNIFIED_PRO_LABEL_FA = UNIFIED_PLAN_DISPLAY_FA;

/**
 * Checks whether a subscription represents an active unified paid plan.
 * `sentra_unified`, `pro`, legacy `flow_plus`, and active `gaming_dns` are all unified paid subscriptions.
 */
export function isActivePaidSubscription(
  sub: Pick<
    SubscriptionRow,
    'tier' | 'plan_tier' | 'status' | 'expires_at' | 'plan_type' | 'gaming_dns_expires_at'
  > | null | undefined,
  nowMs = Date.now()
): boolean {
  if (!sub) return false;
  if (isActiveUnifiedPaidSubscription(sub, nowMs)) return true;
  if (sub.status !== 'active') return false;
  const planTier = resolvePlanTier(sub);
  if (planTier !== 'pro' && planTier !== 'flow_plus') return false;
  const expiresMs = parseSubscriptionTimestampMs(sub.expires_at);
  if (Number.isFinite(expiresMs) && expiresMs <= nowMs) return false;
  return true;
}

/**
 * Generates a downloadable WireGuard `.conf` document from an active `wg_gaming_nodes` row.
 */
export function buildWireguardGamingConf(
  node: Pick<
    WgGamingNodeRow,
    'name' | 'endpoint' | 'public_key' | 'private_key_or_template' | 'allowed_ips' | 'mtu'
  >,
  dnsServers = '1.1.1.1, 8.8.8.8'
): string {
  const rawTemplate = String(node.private_key_or_template || '').replace(/\\n/g, '\n').trim();
  if (/\[Interface\]/i.test(rawTemplate)) {
    return rawTemplate.endsWith('\n') ? rawTemplate : `${rawTemplate}\n`;
  }
  const mtu = Number.isFinite(node.mtu) ? Math.min(1420, Math.max(1280, Math.round(node.mtu))) : 1280;
  const allowedIps = (node.allowed_ips || '0.0.0.0/0, ::/0').trim() || '0.0.0.0/0, ::/0';
  return [
    `# SentraVPN WireGuard Gaming - ${String(node.name || 'Node').replace(/[\r\n]/g, ' ')}`,
    '[Interface]',
    `PrivateKey = ${rawTemplate}`,
    'Address = 10.66.66.2/32',
    `DNS = ${dnsServers}`,
    `MTU = ${mtu}`,
    '',
    '[Peer]',
    `PublicKey = ${String(node.public_key || '').trim()}`,
    `Endpoint = ${String(node.endpoint || '').trim()}`,
    `AllowedIPs = ${allowedIps}`,
    'PersistentKeepalive = 25',
    '',
  ].join('\n');
}

export function buildSafeDownloadFilename(rawName: string, ext: string): string {
  const cleanBase = String(rawName || 'sentra')
    .replace(/[^a-zA-Z0-9_-]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 40) || 'sentra';
  const cleanExt = ext.replace(/^\.+/, '');
  return `${cleanBase}.${cleanExt}`;
}

export interface PaidOpenVpnRow {
  id: number;
  name: string;
  server_address: string;
  server_port: number;
  raw_uri: string | null;
  country_code?: string | null;
}

/**
 * Queries active OpenVPN configurations stored in `outbounds` (`protocol = 'openvpn' AND is_active = 1`).
 * Returns an empty array if none exist so UI cleanly omits OpenVPN downloads.
 */
export async function listActiveOpenVpnConfigs(db: D1Database): Promise<PaidOpenVpnRow[]> {
  try {
    const res = await db
      .prepare(
        `SELECT id, name, server_address, server_port, raw_uri, country_code
         FROM outbounds
         WHERE LOWER(protocol) = 'openvpn' AND is_active = 1
         ORDER BY id ASC
         LIMIT 5`
      )
      .all<PaidOpenVpnRow>();
    return (res.results || []).filter((r) => Boolean(r.raw_uri && r.raw_uri.trim().length > 10));
  } catch {
    return [];
  }
}

export function resolveOpenVpnFileContent(rawUri: string | null | undefined): string | null {
  const text = String(rawUri || '').trim();
  if (!text) return null;
  if (text.startsWith('openvpn://')) {
    try {
      const decoded = atob(text.slice('openvpn://'.length).trim());
      if (decoded.length > 20) return decoded.endsWith('\n') ? decoded : `${decoded}\n`;
    } catch {
      return null;
    }
  }
  if (/(^|\n)\s*(client|remote|dev\s+tun)/i.test(text)) {
    return text.endsWith('\n') ? text : `${text}\n`;
  }
  return null;
}
