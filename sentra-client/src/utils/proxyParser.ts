import type {
  BootstrapSubscription,
  ConnectionModeItem,
  PersonalConfigItem,
} from '../types/sentra';
import { SENTRA_CLIENT_VERSION } from '../constants';
import {
  compareSemver,
  isNewerVersion,
  normalizeVersion,
} from './appVersion';

export { compareSemver, isNewerVersion, normalizeVersion };

export interface ParsedProxyInput {
  protocol: string;
  name: string;
  server_address: string;
  server_port: number;
  country_code: string;
  flag: string;
  is_subscription: boolean;
  uri: string;
}

const SUPPORTED_PROXY_SCHEMES = [
  'vless://',
  'vmess://',
  'trojan://',
  'ss://',
  'hy2://',
  'hysteria2://',
  'tuic://',
  'wireguard://',
  'wg://',
] as const;

const COUNTRY_HINTS: Array<{ regex: RegExp; code: string; flag: string }> = [
  { regex: /\b(de|germany|frankfurt|falkenstein|nuremberg|berlin|hetzner)\b/i, code: 'DE', flag: '🇩🇪' },
  { regex: /\b(nl|netherlands|amsterdam|rotterdam)\b/i, code: 'NL', flag: '🇳🇱' },
  { regex: /\b(fi|finland|helsinki)\b/i, code: 'FI', flag: '🇫🇮' },
  { regex: /\b(us|usa|america|newyork|dallas|ashburn|miami|losangeles|silicon)\b/i, code: 'US', flag: '🇺🇸' },
  { regex: /\b(gb|uk|london|britain|manchester)\b/i, code: 'GB', flag: '🇬🇧' },
  { regex: /\b(fr|france|paris|gravelines|strasbourg)\b/i, code: 'FR', flag: '🇫🇷' },
  { regex: /\b(tr|turkey|istanbul|ankara)\b/i, code: 'TR', flag: '🇹🇷' },
  { regex: /\b(ae|uae|dubai|emirates)\b/i, code: 'AE', flag: '🇦🇪' },
  { regex: /\b(sg|singapore)\b/i, code: 'SG', flag: '🇸🇬' },
  { regex: /\b(jp|japan|tokyo|osaka)\b/i, code: 'JP', flag: '🇯🇵' },
  { regex: /\b(se|sweden|stockholm)\b/i, code: 'SE', flag: '🇸🇪' },
  { regex: /\b(ch|switzerland|zurich)\b/i, code: 'CH', flag: '🇨🇭' },
  { regex: /\b(ca|canada|toronto|montreal)\b/i, code: 'CA', flag: '🇨🇦' },
  { regex: /\b(at|austria|vienna)\b/i, code: 'AT', flag: '🇦🇹' },
  { regex: /\b(pl|poland|warsaw)\b/i, code: 'PL', flag: '🇵🇱' },
  { regex: /\b(it|italy|milan|rome)\b/i, code: 'IT', flag: '🇮🇹' },
];

export function countryCodeToFlag(code: string | null | undefined): string {
  if (!code || code.length !== 2) return '🌐';
  const upper = code.toUpperCase();
  if (upper === 'XX' || !/^[A-Z]{2}$/.test(upper)) return '🌐';
  const chars = [...upper].map((c) => 0x1f1e6 + (c.charCodeAt(0) - 65));
  return String.fromCodePoint(...chars);
}

export function detectCountryFromText(text: string): { code: string; flag: string } {
  for (const hint of COUNTRY_HINTS) {
    if (hint.regex.test(text)) {
      return { code: hint.code, flag: hint.flag };
    }
  }
  return { code: 'XX', flag: '🌐' };
}

function decodeBase64Safe(raw: string): string | null {
  try {
    const normalized = raw.trim().replace(/-/g, '+').replace(/_/g, '/');
    const padded = normalized + '='.repeat((4 - (normalized.length % 4)) % 4);
    const binary = globalThis.atob(padded);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i += 1) {
      bytes[i] = binary.charCodeAt(i);
    }
    return new TextDecoder('utf-8').decode(bytes);
  } catch {
    return null;
  }
}

function safeDecodeFragment(raw: string): string {
  const cleaned = raw.replace(/^#/, '').trim();
  if (!cleaned) return '';
  try {
    return decodeURIComponent(cleaned).trim();
  } catch {
    return cleaned;
  }
}

function parseHostPort(authority: string, defaultPort: number): { host: string; port: number } {
  const clean = authority.trim();
  if (!clean) return { host: '', port: defaultPort };

  if (clean.startsWith('[')) {
    const endBracket = clean.indexOf(']');
    if (endBracket > 0) {
      const host = clean.slice(1, endBracket);
      const rest = clean.slice(endBracket + 1);
      const port = rest.startsWith(':') ? Number.parseInt(rest.slice(1), 10) : defaultPort;
      return { host, port: Number.isFinite(port) && port > 0 && port <= 65535 ? port : defaultPort };
    }
  }

  const lastColon = clean.lastIndexOf(':');
  if (lastColon > 0) {
    const host = clean.slice(0, lastColon);
    const parsedPort = Number.parseInt(clean.slice(lastColon + 1), 10);
    if (Number.isFinite(parsedPort) && parsedPort > 0 && parsedPort <= 65535) {
      return { host, port: parsedPort };
    }
  }
  return { host: clean, port: defaultPort };
}

export function isSupportedProxyUri(raw: string): boolean {
  const lower = raw.trim().toLowerCase();
  return SUPPORTED_PROXY_SCHEMES.some((s) => lower.startsWith(s));
}

export function isSubscriptionUrl(raw: string): boolean {
  const lower = raw.trim().toLowerCase();
  return lower.startsWith('https://') || lower.startsWith('http://');
}

export function parseProxyInput(rawInput: string, customName?: string): ParsedProxyInput {
  const uri = rawInput.trim();
  if (!uri) {
    throw new Error('لطفاً لینک کانفیگ یا لینک اشتراک را وارد کنید.');
  }

  const lower = uri.toLowerCase();

  // Subscription URL
  if (isSubscriptionUrl(uri)) {
    let parsedUrl: URL;
    try {
      parsedUrl = new URL(uri);
    } catch {
      throw new Error('آدرس لینک اشتراک (Subscription URL) معتبر نیست.');
    }
    const host = parsedUrl.hostname;
    if (!host) {
      throw new Error('دامنه یا آدرس سرور در لینک اشتراک یافت نشد.');
    }
    const port = parsedUrl.port ? Number.parseInt(parsedUrl.port, 10) : parsedUrl.protocol === 'https:' ? 443 : 80;
    const fragmentName = safeDecodeFragment(parsedUrl.hash);
    const name = (customName?.trim() || fragmentName || `Subscription (${host})`).slice(0, 64);
    const country = detectCountryFromText(`${name} ${host}`);
    return {
      protocol: 'SUBSCRIPTION',
      name,
      server_address: host,
      server_port: port,
      country_code: country.code,
      flag: country.flag,
      is_subscription: true,
      uri,
    };
  }

  if (!isSupportedProxyUri(uri)) {
    throw new Error(
      'پروتکل پشتیبانی نمی‌شود. پروتکل‌های مجاز: vless, vmess, trojan, ss, hy2, hysteria2, tuic, wireguard یا لینک اشتراک.'
    );
  }

  // VMess (base64 JSON)
  if (lower.startsWith('vmess://')) {
    const payload = uri.slice('vmess://'.length).trim();
    const decoded = decodeBase64Safe(payload);
    if (!decoded) {
      throw new Error('ساختار Base64 در لینک VMess نامعتبر است.');
    }
    let json: Record<string, unknown>;
    try {
      json = JSON.parse(decoded) as Record<string, unknown>;
    } catch {
      throw new Error('داده JSON داخل لینک VMess قابل خواندن نیست.');
    }
    const host = String(json.add || '').trim();
    const port = Number.parseInt(String(json.port || '443'), 10);
    if (!host || !Number.isFinite(port) || port <= 0 || port > 65535) {
      throw new Error('آدرس سرور یا پورت در کانفیگ VMess معتبر نیست.');
    }
    const ps = String(json.ps || '').trim();
    const name = (customName?.trim() || ps || `VMess · ${host}`).slice(0, 64);
    const country = detectCountryFromText(`${name} ${host}`);
    return {
      protocol: 'VMESS',
      name,
      server_address: host,
      server_port: port,
      country_code: country.code,
      flag: country.flag,
      is_subscription: false,
      uri,
    };
  }

  // Shadowsocks (SIP002 or legacy base64)
  if (lower.startsWith('ss://')) {
    const withoutScheme = uri.slice('ss://'.length);
    const hashIdx = withoutScheme.indexOf('#');
    const mainPart = hashIdx >= 0 ? withoutScheme.slice(0, hashIdx) : withoutScheme;
    const fragment = hashIdx >= 0 ? safeDecodeFragment(withoutScheme.slice(hashIdx + 1)) : '';
    const beforeQuery = mainPart.split('?')[0];

    let host = '';
    let port = 443;
    if (beforeQuery.includes('@')) {
      const hostPort = beforeQuery.split('@').pop() || '';
      const parsed = parseHostPort(hostPort, 443);
      host = parsed.host;
      port = parsed.port;
    } else {
      const decoded = decodeBase64Safe(beforeQuery);
      if (decoded && decoded.includes('@')) {
        const hostPort = decoded.split('@').pop() || '';
        const parsed = parseHostPort(hostPort, 443);
        host = parsed.host;
        port = parsed.port;
      }
    }

    if (!host) {
      throw new Error('آدرس سرور در لینک Shadowsocks یافت نشد.');
    }
    const name = (customName?.trim() || fragment || `Shadowsocks · ${host}`).slice(0, 64);
    const country = detectCountryFromText(`${name} ${host}`);
    return {
      protocol: 'SHADOWSOCKS',
      name,
      server_address: host,
      server_port: port,
      country_code: country.code,
      flag: country.flag,
      is_subscription: false,
      uri,
    };
  }

  // Standard authority-based URIs: vless, trojan, hy2, hysteria2, tuic, wireguard, wg
  const schemeEnd = uri.indexOf('://');
  const rawScheme = uri.slice(0, schemeEnd).toLowerCase();
  const rest = uri.slice(schemeEnd + 3);
  const hashIdx = rest.indexOf('#');
  const body = hashIdx >= 0 ? rest.slice(0, hashIdx) : rest;
  const fragment = hashIdx >= 0 ? safeDecodeFragment(rest.slice(hashIdx + 1)) : '';
  const beforeQuery = body.split('?')[0].split('/')[0];
  const hostPortRaw = beforeQuery.includes('@') ? beforeQuery.split('@').pop() || '' : beforeQuery;
  const defaultPort = rawScheme === 'wireguard' || rawScheme === 'wg' ? 51820 : 443;
  const { host, port } = parseHostPort(hostPortRaw, defaultPort);

  if (!host) {
    throw new Error('آدرس سرور در لینک کانفیگ یافت نشد.');
  }

  const protocolLabelMap: Record<string, string> = {
    vless: 'VLESS',
    trojan: 'TROJAN',
    hy2: 'HYSTERIA2',
    hysteria2: 'HYSTERIA2',
    tuic: 'TUIC',
    wireguard: 'WIREGUARD',
    wg: 'WIREGUARD',
  };
  const protocol = protocolLabelMap[rawScheme] || rawScheme.toUpperCase();
  const name = (customName?.trim() || fragment || `${protocol} · ${host}`).slice(0, 64);
  const country = detectCountryFromText(`${name} ${host}`);

  return {
    protocol,
    name,
    server_address: host,
    server_port: port,
    country_code: country.code,
    flag: country.flag,
    is_subscription: false,
    uri,
  };
}

export function buildPersonalConfigItem(rawInput: string, customName?: string): PersonalConfigItem {
  const parsed = parseProxyInput(rawInput, customName);
  return {
    id: `pc_${Date.now()}_${Math.random().toString(36).slice(2, 8)}`,
    name: parsed.name,
    uri: parsed.uri,
    protocol: parsed.protocol,
    server_address: parsed.server_address,
    server_port: parsed.server_port,
    country_code: parsed.country_code,
    flag: parsed.flag,
    is_subscription: parsed.is_subscription,
    latency_ms: null,
    added_at: new Date().toISOString(),
  };
}

export function formatBytes(bytes: number | null | undefined): string {
  if (bytes === null || bytes === undefined || !Number.isFinite(bytes) || bytes < 0) {
    return '—';
  }
  if (bytes === 0) return '0 B';
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  const exp = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1);
  const value = bytes / 1024 ** exp;
  return `${value >= 100 || exp === 0 ? value.toFixed(0) : value.toFixed(exp >= 3 ? 2 : 1)} ${units[exp]}`;
}

export function formatSpeed(bytesPerSec: number | null | undefined): string {
  if (!bytesPerSec || !Number.isFinite(bytesPerSec) || bytesPerSec <= 0) {
    return '0 KB/s';
  }
  if (bytesPerSec < 1024 * 1024) {
    return `${(bytesPerSec / 1024).toFixed(bytesPerSec < 10240 ? 1 : 0)} KB/s`;
  }
  return `${(bytesPerSec / (1024 * 1024)).toFixed(2)} MB/s`;
}

export function formatDuration(totalSeconds: number): string {
  const safe = Math.max(0, Math.floor(totalSeconds));
  const hrs = Math.floor(safe / 3600);
  const mins = Math.floor((safe % 3600) / 60);
  const secs = safe % 60;
  return [hrs, mins, secs].map((v) => String(v).padStart(2, '0')).join(':');
}

export const APP_VERSION = SENTRA_CLIENT_VERSION;

export type LatencyTier = 'good' | 'fair' | 'poor' | 'timeout' | 'idle';

/**
 * Classifies server latency into standard color tiers:
 * - good (<200ms): green
 * - fair (200..=500ms): yellow/amber
 * - poor (>500ms): red
 * - timeout (tested & unreachable/null/<=0): red
 * - idle (not yet tested & no baseline ping): neutral
 */
export function getLatencyTier(
  ms: number | null | undefined,
  tested = false
): LatencyTier {
  if (ms === null || ms === undefined || !Number.isFinite(ms) || ms <= 0) {
    return tested ? 'timeout' : 'idle';
  }
  if (ms < 200) return 'good';
  if (ms <= 500) return 'fair';
  return 'poor';
}

export function formatPing(
  ms: number | null | undefined,
  lang: 'en' | 'fa' = 'en',
  tested = false
): string {
  if (ms === null || ms === undefined || !Number.isFinite(ms) || ms <= 0) {
    return tested ? (lang === 'fa' ? 'تایم‌اوت' : 'Timeout') : '—';
  }
  return `${Math.round(ms)} ms`;
}

export function isFreeUnlimitedExpiryPlan(
  planTier?: string | null,
  tier?: string | null
): boolean {
  const normalizedPlan = (planTier || '').trim().toLowerCase();
  if (normalizedPlan === 'free') return true;
  const normalizedTier = (tier || '').trim().toLowerCase();
  return normalizedTier.includes('lite');
}

export interface RemainingDaysOptions {
  planTier?: string | null;
  tier?: string | null;
}

export function formatRemainingDays(
  days: number | null | undefined,
  lang: 'en' | 'fa' = 'en',
  options?: RemainingDaysOptions
): string {
  if (isFreeUnlimitedExpiryPlan(options?.planTier, options?.tier)) {
    return lang === 'fa' ? 'بدون محدودیت زمانی' : 'No Expiry';
  }
  if (days === null || days === undefined || !Number.isFinite(days)) return '—';
  if (days <= 0) return lang === 'fa' ? 'منقضی شده' : 'Expired';
  return lang === 'fa' ? `${days} روز باقی‌مانده` : `${days}d left`;
}

export interface ResolvedSubscriptionQuotas {
  hasSplitQuota: boolean;
  webUsedBytes: number;
  webLimitBytes: number;
  downloadUsedBytes: number;
  downloadLimitBytes: number;
  totalUsedBytes: number;
  totalLimitBytes: number;
}

const MIB_BYTES = 1024 * 1024;
const GIB_BYTES = 1024 * 1024 * 1024;

/**
 * Resolves total and Web / Download split quota breakdown for the TopSubscriptionBar.
 * Free ("Sentra Lite") subscriptions default to 2 GB Web + 3 GB Download when limits
 * are absent or zero so the header always shows an accurate 5.00 GB breakdown.
 */
export function resolveSubscriptionQuotas(
  subscription: BootstrapSubscription | null | undefined,
  modes: readonly ConnectionModeItem[] = []
): ResolvedSubscriptionQuotas {
  const isLite = isFreeUnlimitedExpiryPlan(subscription?.plan_tier, subscription?.tier);
  const webMode = modes.find((m) => m.id === 'web_browsing');
  const dlMode = modes.find((m) => m.id === 'download');

  const webUsedBytes =
    typeof subscription?.web_used_bytes === 'number' &&
    Number.isFinite(subscription.web_used_bytes) &&
    subscription.web_used_bytes >= 0
      ? subscription.web_used_bytes
      : Math.max(0, Math.round((subscription?.web_browsing_used_mb ?? webMode?.used_today_mb ?? 0) * MIB_BYTES));

  const downloadUsedBytes =
    typeof subscription?.download_used_bytes === 'number' &&
    Number.isFinite(subscription.download_used_bytes) &&
    subscription.download_used_bytes >= 0
      ? subscription.download_used_bytes
      : Math.max(0, Math.round((subscription?.download_used_mb ?? dlMode?.used_today_mb ?? 0) * MIB_BYTES));

  const webLimitBytes =
    webMode && Number.isFinite(webMode.daily_limit_mb) && webMode.daily_limit_mb > 0
      ? Math.round(webMode.daily_limit_mb * MIB_BYTES)
      : isLite
      ? 2 * GIB_BYTES
      : 0;

  const downloadLimitBytes =
    dlMode && Number.isFinite(dlMode.daily_limit_mb) && dlMode.daily_limit_mb > 0
      ? Math.round(dlMode.daily_limit_mb * MIB_BYTES)
      : isLite
      ? 3 * GIB_BYTES
      : 0;

  const hasSplitQuota = isLite || webLimitBytes > 0 || downloadLimitBytes > 0;
  const splitLimitSum = webLimitBytes + downloadLimitBytes;

  const normalizedPlan = (subscription?.plan_tier || subscription?.tier || '').trim().toLowerCase();
  const planDefaultLimitBytes =
    normalizedPlan.includes('flow')
      ? 120 * GIB_BYTES
      : normalizedPlan.includes('pro')
      ? 50 * GIB_BYTES
      : 5 * GIB_BYTES;

  const rawTotalLimit =
    typeof subscription?.traffic_limit_bytes === 'number' &&
    Number.isFinite(subscription.traffic_limit_bytes) &&
    subscription.traffic_limit_bytes > 0
      ? subscription.traffic_limit_bytes
      : typeof subscription?.quota_bytes === 'number' &&
        Number.isFinite(subscription.quota_bytes) &&
        subscription.quota_bytes > 0
      ? subscription.quota_bytes
      : typeof subscription?.total_gb === 'number' &&
        Number.isFinite(subscription.total_gb) &&
        subscription.total_gb > 0
      ? Math.round(subscription.total_gb * GIB_BYTES)
      : 0;

  const totalLimitBytes =
    rawTotalLimit > 0
      ? rawTotalLimit
      : hasSplitQuota && splitLimitSum > 0
      ? splitLimitSum
      : subscription
      ? planDefaultLimitBytes
      : 0;

  const combinedUpDownBytes =
    (typeof subscription?.upload_bytes === 'number' && Number.isFinite(subscription.upload_bytes)
      ? Math.max(0, subscription.upload_bytes)
      : 0) +
    (typeof subscription?.download_bytes === 'number' && Number.isFinite(subscription.download_bytes)
      ? Math.max(0, subscription.download_bytes)
      : 0);

  const rawTotalUsed =
    typeof subscription?.used_bytes === 'number' &&
    Number.isFinite(subscription.used_bytes) &&
    subscription.used_bytes > 0
      ? subscription.used_bytes
      : combinedUpDownBytes > 0
      ? combinedUpDownBytes
      : typeof subscription?.used_gb === 'number' &&
        Number.isFinite(subscription.used_gb) &&
        subscription.used_gb > 0
      ? Math.round(subscription.used_gb * GIB_BYTES)
      : 0;

  const totalUsedBytes = Math.max(rawTotalUsed, webUsedBytes + downloadUsedBytes);

  return {
    hasSplitQuota,
    webUsedBytes,
    webLimitBytes,
    downloadUsedBytes,
    downloadLimitBytes,
    totalUsedBytes,
    totalLimitBytes,
  };
}

export interface CredentialsValidationOptions {
  confirmPassword?: string;
  email?: string;
}

export function validateCredentialsForm(
  username: string,
  password: string,
  isRegister: boolean,
  lang: 'en' | 'fa' = 'en',
  options?: CredentialsValidationOptions
): string | null {
  const u = username.trim();
  if (!u) {
    return lang === 'fa' ? 'نام کاربری نمی‌تواند خالی باشد.' : 'Username is required.';
  }
  if (isRegister) {
    if (u.length < 3 || u.length > 24) {
      return lang === 'fa'
        ? 'نام کاربری باید بین ۳ تا ۲۴ کاراکتر باشد.'
        : 'Username must be between 3 and 24 characters.';
    }
    if (!/^[a-zA-Z0-9_]+$/.test(u)) {
      return lang === 'fa'
        ? 'نام کاربری فقط می‌تواند شامل حروف انگلیسی، اعداد و زیرخط (_) باشد.'
        : 'Username can only contain letters, numbers, and underscores (_).';
    }
    const cleanEmail = (options?.email ?? '').trim();
    if (cleanEmail && (cleanEmail.length > 120 || !/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(cleanEmail))) {
      return lang === 'fa'
        ? 'فرمت ایمیل واردشده معتبر نیست.'
        : 'Enter a valid email address or leave it blank.';
    }
  } else {
    const cleanSignIn = u.startsWith('@') && !u.slice(1).includes('@') ? u.slice(1) : u;
    if (cleanSignIn.length < 2 || cleanSignIn.length > 254) {
      return lang === 'fa'
        ? 'نام کاربری یا ایمیل واردشده معتبر نیست.'
        : 'Enter a valid username or email address.';
    }
    if (!/^[a-zA-Z0-9_.@+-]+$/.test(cleanSignIn)) {
      return lang === 'fa'
        ? 'نام کاربری یا ایمیل فقط می‌تواند شامل حروف انگلیسی، اعداد و کاراکترهای مجاز باشد.'
        : 'Username or email contains unsupported characters.';
    }
  }
  if (!password) {
    return lang === 'fa' ? 'رمز عبور را وارد کنید.' : 'Password is required.';
  }
  if (isRegister && password.length < 8) {
    return lang === 'fa'
      ? 'رمز عبور برای ثبت‌نام باید حداقل ۸ کاراکتر باشد.'
      : 'Password must be at least 8 characters.';
  }
  if (isRegister && options && options.confirmPassword !== undefined) {
    if (!options.confirmPassword) {
      return lang === 'fa'
        ? 'لطفاً تکرار رمز عبور را وارد کنید.'
        : 'Please confirm your password.';
    }
    if (options.confirmPassword !== password) {
      return lang === 'fa'
        ? 'رمز عبور و تکرار رمز عبور مطابقت ندارند.'
        : 'Passwords do not match.';
    }
  }
  return null;
}

const PERSIAN_DIGITS = '۰۱۲۳۴۵۶۷۸۹';
const ARABIC_DIGITS = '٠١٢٣٤٥٦٧٨٩';

/**
 * Normalizes a SentraVPN 8-digit subscription/connect code:
 * - Converts Persian (۰-۹) and Arabic-Indic (٠-٩) numerals to ASCII 0-9.
 * - Strips whitespace, dashes, zero-width characters, and any other non-digit formatting.
 */
export function normalizeSubscriptionCode(raw: string | null | undefined): string {
  if (typeof raw !== 'string') return '';
  let ascii = '';
  for (let i = 0; i < raw.length; i += 1) {
    const ch = raw[i];
    const pIdx = PERSIAN_DIGITS.indexOf(ch);
    if (pIdx !== -1) {
      ascii += String(pIdx);
      continue;
    }
    const aIdx = ARABIC_DIGITS.indexOf(ch);
    if (aIdx !== -1) {
      ascii += String(aIdx);
      continue;
    }
    if (ch >= '0' && ch <= '9') {
      ascii += ch;
    }
  }
  return ascii;
}

export function isValidSubscriptionCode(raw: string | null | undefined): boolean {
  return /^\d{8}$/.test(normalizeSubscriptionCode(raw));
}

export function validateOtpCode(
  code: string,
  lang: 'en' | 'fa' = 'en'
): string | null {
  const rawTrimmed = (code || '').trim();
  if (!rawTrimmed) {
    return lang === 'fa'
      ? 'لطفاً کد اتصال ۸ رقمی SentraVPN را وارد کنید.'
      : 'Enter your 8-digit SentraVPN Connect Code.';
  }
  const normalized = normalizeSubscriptionCode(rawTrimmed);
  if (!/^\d{8}$/.test(normalized)) {
    return lang === 'fa'
      ? 'کد اتصال باید دقیقاً ۸ رقم عددی باشد.'
      : 'Connect code must be exactly 8 digits.';
  }
  return null;
}

export function computeUsagePercent(usedBytes: number, limitBytes: number): number {
  if (!Number.isFinite(limitBytes) || limitBytes <= 0) return 0;
  if (!Number.isFinite(usedBytes) || usedBytes <= 0) return 0;
  return Math.min(100, Math.round((usedBytes / limitBytes) * 100));
}

/**
 * Deterministically picks the healthy server with the lowest positive latency.
 */
export function selectFastestHealthyServer<
  T extends { id: string; is_online?: boolean; latency_ms?: number | null }
>(
  nodes: T[],
  livePings: Record<string, number | null>
): { node: T; latencyMs: number } | null {
  let best: { node: T; latencyMs: number } | null = null;
  for (const node of nodes) {
    if (node.is_online === false) continue;
    const measured =
      node.id in livePings
        ? livePings[node.id]
        : typeof node.latency_ms === 'number' && node.latency_ms > 0
        ? node.latency_ms
        : null;
    if (measured === null || !Number.isFinite(measured) || measured <= 0) {
      continue;
    }
    if (!best || measured < best.latencyMs) {
      best = { node, latencyMs: Math.round(measured) };
    }
  }
  return best;
}



export function isSafeReleaseUrl(rawUrl: string): boolean {
  try {
    const parsed = new URL(rawUrl);
    if (parsed.protocol !== 'https:') return false;
    if (parsed.hostname !== 'github.com') return false;
    return parsed.pathname.toLowerCase().startsWith('/illidan904/sentravpn/');
  } catch {
    return false;
  }
}

export interface RawAuthApiResponse {
  access_token?: string;
  auth_token?: string;
  subscription_token?: string;
  token?: string;
  connect_code?: string | null;
  plan_tier?: string;
  username?: string;
  tier?: string;
  expires_at?: string | null;
  requires_2fa?: boolean;
  trusted_device?: boolean;
  pending_login_id?: string;
  status?: string;
  expires_in_seconds?: number;
  message?: string;
  error?: string;
  user?: {
    username?: string | null;
    first_name?: string | null;
  };
  subscription?: {
    token?: string;
    connect_code?: string | null;
    plan_tier?: string;
    tier?: string;
    expires_at?: string | null;
  };
}

/**
 * Pure parser normalizing both nested Sentra Core auth responses
 * ({ access_token, user, subscription }) and flat session payloads.
 */
export function parseAuthSessionResponse(
  data: RawAuthApiResponse,
  fallbackUsername = ''
): {
  auth_token: string;
  subscription_token: string;
  connect_code: string | null;
  plan_tier: string;
  username: string;
  tier: string;
  expires_at: string | null;
} | null {
  const subToken =
    data.subscription?.token ||
    data.subscription_token ||
    data.token ||
    data.access_token ||
    data.auth_token;

  if (!subToken || typeof subToken !== 'string' || !subToken.trim()) {
    return null;
  }

  const authToken = data.access_token || data.auth_token || subToken;
  const connectCode = data.subscription?.connect_code ?? data.connect_code ?? null;
  const planTier = data.subscription?.plan_tier || data.plan_tier || 'free';
  const username =
    data.user?.username ||
    data.user?.first_name ||
    data.username ||
    fallbackUsername;
  const tier = data.subscription?.tier || data.tier || '';
  const expiresAt = data.subscription?.expires_at ?? data.expires_at ?? null;

  return {
    auth_token: authToken,
    subscription_token: subToken,
    connect_code: connectCode,
    plan_tier: planTier,
    username,
    tier,
    expires_at: expiresAt,
  };
}

/**
 * Splits `?ed=<N>` or `&ed=<N>` from a WebSocket path into `{ path, maxEarlyData, earlyDataHeaderName }`
 * matching Hiddify / sing-box early-data transport semantics.
 */
export function splitWsEarlyDataPath(rawPath: string): {
  path: string;
  maxEarlyData: number | null;
  earlyDataHeaderName: string | null;
} {
  const trimmed = String(rawPath || '').trim();
  if (!trimmed) {
    return { path: '/', maxEarlyData: null, earlyDataHeaderName: null };
  }
  const qIdx = trimmed.indexOf('?');
  if (qIdx === -1) {
    return { path: trimmed, maxEarlyData: null, earlyDataHeaderName: null };
  }

  const base = trimmed.slice(0, qIdx);
  const query = trimmed.slice(qIdx + 1);
  const kept: string[] = [];
  let maxEarlyData: number | null = null;

  for (const part of query.split('&')) {
    if (!part) continue;
    const eqIdx = part.indexOf('=');
    const key = eqIdx >= 0 ? part.slice(0, eqIdx) : part;
    const val = eqIdx >= 0 ? part.slice(eqIdx + 1) : '';
    if (key.toLowerCase() === 'ed') {
      const parsed = Number.parseInt(val.trim(), 10);
      if (Number.isFinite(parsed) && parsed >= 1 && parsed <= 65536) {
        maxEarlyData = parsed;
        continue;
      }
    }
    kept.push(part);
  }

  if (maxEarlyData === null) {
    return { path: trimmed, maxEarlyData: null, earlyDataHeaderName: null };
  }

  const normalizedBase = base || '/';
  return {
    path: kept.length > 0 ? `${normalizedBase}?${kept.join('&')}` : normalizedBase,
    maxEarlyData,
    earlyDataHeaderName: 'Sec-WebSocket-Protocol',
  };
}

/**
 * Normalizes a sing-box outbound object for Hiddify parity:
 * - WS `?ed=...` splitting into `max_early_data` + `early_data_header_name`
 * - VLESS `packet_encoding: "xudp"` & preserved `flow`
 * - TLS/Reality `utls: { enabled: true, fingerprint: "chrome" }` when missing or `randomized`
 */
export function normalizeHiddifyOutboundForSingbox<T extends Record<string, unknown>>(
  outbound: T
): T {
  const copy: Record<string, unknown> = JSON.parse(JSON.stringify(outbound));
  const obType = String(copy.type || '').trim().toLowerCase();

  if (copy.transport && typeof copy.transport === 'object' && !Array.isArray(copy.transport)) {
    const tr = copy.transport as Record<string, unknown>;
    if (String(tr.type || '').trim().toLowerCase() === 'ws' && typeof tr.path === 'string') {
      const split = splitWsEarlyDataPath(tr.path);
      if (split.maxEarlyData !== null) {
        tr.path = split.path;
        tr.max_early_data = split.maxEarlyData;
        if (!tr.early_data_header_name) {
          tr.early_data_header_name = split.earlyDataHeaderName;
        }
      }
    }
  }

  if (obType === 'vless') {
    if (!copy.packet_encoding || !String(copy.packet_encoding).trim()) {
      copy.packet_encoding = 'xudp';
    }
    if (typeof copy.flow === 'string' && !copy.flow.trim()) {
      delete copy.flow;
    }
  }

  if (copy.tls && typeof copy.tls === 'object' && !Array.isArray(copy.tls)) {
    const tls = copy.tls as Record<string, unknown>;
    if (typeof tls.alpn === 'string') {
      const alpnList = tls.alpn
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean);
      if (alpnList.length > 0) tls.alpn = alpnList;
      else delete tls.alpn;
    }
    const tlsEnabled = tls.enabled === true;
    const realityEnabled =
      Boolean(tls.reality && typeof tls.reality === 'object' && (tls.reality as Record<string, unknown>).enabled === true);

    if ((tlsEnabled || realityEnabled) && (obType === 'vless' || obType === 'vmess' || obType === 'trojan')) {
      const utls = tls.utls && typeof tls.utls === 'object' ? (tls.utls as Record<string, unknown>) : null;
      const fp = utls && typeof utls.fingerprint === 'string' ? utls.fingerprint.trim().toLowerCase() : '';
      if (!utls || utls.enabled !== true || !fp || fp === 'randomized' || fp === 'random') {
        tls.utls = { enabled: true, fingerprint: 'chrome' };
      }
    }
  }

  return copy as T;
}

