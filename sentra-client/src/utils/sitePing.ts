export type SitePingCategory = 'reachable' | 'restricted' | 'unreachable';

export interface SitePingResult {
  url: string;
  ok: boolean;
  status_code: number | null;
  latency_ms: number | null;
  category: SitePingCategory;
  message: string;
}

export interface PresetPingSite {
  id: 'gemini' | 'tradingview' | 'binance' | 'youtube' | 'bybit' | 'chatgpt';
  label: string;
  url: string;
}

export const PRESET_PING_SITES: readonly PresetPingSite[] = [
  { id: 'gemini', label: 'Gemini', url: 'https://gemini.google.com' },
  { id: 'tradingview', label: 'TradingView', url: 'https://www.tradingview.com' },
  { id: 'binance', label: 'Binance', url: 'https://www.binance.com' },
  { id: 'youtube', label: 'YouTube', url: 'https://www.youtube.com' },
] as const;

export const HOME_PING_SITES: readonly PresetPingSite[] = [
  { id: 'gemini', label: 'Gemini', url: 'https://gemini.google.com' },
  { id: 'tradingview', label: 'TradingView', url: 'https://www.tradingview.com' },
  { id: 'binance', label: 'Binance', url: 'https://www.binance.com' },
  { id: 'bybit', label: 'Bybit', url: 'https://www.bybit.com' },
  { id: 'chatgpt', label: 'ChatGPT', url: 'https://chatgpt.com' },
] as const;

const PRIVATE_IPV4_PATTERNS = [
  /^0\./,
  /^10\./,
  /^127\./,
  /^169\.254\./,
  /^172\.(1[6-9]|2\d|3[0-1])\./,
  /^192\.168\./,
  /^100\.(6[4-9]|[7-9]\d|1[0-1]\d|12[0-7])\./,
];

function isBlockedHostname(hostname: string): boolean {
  const clean = hostname.replace(/^\[|\]$/g, '').replace(/\.$/, '').toLowerCase();
  if (!clean) return true;
  if (
    clean === 'localhost' ||
    clean.endsWith('.localhost') ||
    clean.endsWith('.local') ||
    clean.endsWith('.internal') ||
    clean.endsWith('.home.arpa') ||
    clean === '::1' ||
    clean === '::' ||
    clean.startsWith('fc') ||
    clean.startsWith('fd') ||
    clean.startsWith('fe80:')
  ) {
    return true;
  }
  if (PRIVATE_IPV4_PATTERNS.some((re) => re.test(clean))) {
    return true;
  }
  if (!clean.includes('.') && !clean.includes(':')) {
    return true;
  }
  return false;
}

export function normalizeSitePingUrl(rawInput: string): { ok: true; url: string } | { ok: false; error: string } {
  const trimmed = (rawInput || '').trim();
  if (!trimmed || trimmed.length > 1024) {
    return { ok: false, error: 'آدرس سایت را وارد کنید.' };
  }
  if (/[\s\u0000-\u001F\u007F]/.test(trimmed)) {
    return { ok: false, error: 'آدرس سایت شامل کاراکتر غیرمجاز است.' };
  }

  const withScheme = trimmed.includes('://') ? trimmed : `https://${trimmed}`;
  let parsed: URL;
  try {
    parsed = new URL(withScheme);
  } catch {
    return { ok: false, error: 'فرمت آدرس سایت معتبر نیست.' };
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return { ok: false, error: 'فقط آدرس‌های http و https مجاز هستند.' };
  }
  if (parsed.username || parsed.password) {
    return { ok: false, error: 'آدرس سایت نباید شامل نام کاربری یا رمز عبور باشد.' };
  }
  if (isBlockedHostname(parsed.hostname)) {
    return { ok: false, error: 'آدرس‌های داخلی و محلی قابل تست نیستند.' };
  }

  return { ok: true, url: parsed.toString() };
}

export function classifySitePingStatus(statusCode: number | null): {
  category: SitePingCategory;
  ok: boolean;
} {
  if (statusCode === null || !Number.isFinite(statusCode)) {
    return { category: 'unreachable', ok: false };
  }
  if (statusCode >= 200 && statusCode <= 399) {
    return { category: 'reachable', ok: true };
  }
  if (statusCode === 403 || statusCode === 451) {
    return { category: 'restricted', ok: false };
  }
  return { category: 'unreachable', ok: false };
}

export function formatSitePingDisplay(
  result: SitePingResult,
  lang: 'en' | 'fa'
): string {
  if (result.category === 'reachable') {
    const ms = Math.max(1, Math.round(result.latency_ms ?? 1));
    return lang === 'fa' ? `✅ قابل دسترس (${ms} ms)` : `✅ Reachable (${ms} ms)`;
  }
  if (result.category === 'restricted') {
    const code = result.status_code ?? 403;
    return lang === 'fa'
      ? `⚠️ محدودیت IP/تحریم (HTTP ${code})`
      : `⚠️ IP/Geo Restricted (HTTP ${code})`;
  }
  return lang === 'fa' ? '❌ عدم دسترسی / تایم‌اوت' : '❌ Unreachable / Timeout';
}
