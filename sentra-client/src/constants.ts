/**
 * Unified shared configuration constants for Sentra Connect client.
 */

export const DEFAULT_TELEGRAM_BOT_USERNAME = '@sentraconnect_bot';

const RAW_ENV_APP_VERSION =
  typeof import.meta !== 'undefined' && import.meta.env
    ? (import.meta.env.VITE_APP_VERSION as string | undefined)
    : undefined;

const NORMALIZED_ENV_APP_VERSION = (RAW_ENV_APP_VERSION || '')
  .trim()
  .replace(/^v+/i, '')
  .trim();

export const SENTRA_CLIENT_VERSION = NORMALIZED_ENV_APP_VERSION || '0.0.40';
export const SENTRA_CLIENT_HEADER_VALUE = `SentraVPN/${SENTRA_CLIENT_VERSION}`;
export const SENTRA_SUPPORTED_PROTOCOLS = [
  'vless',
  'vmess',
  'trojan',
  'ss',
  'hy2',
  'tuic',
] as const;
export const SENTRA_SUPPORTED_PROTOCOLS_HEADER = SENTRA_SUPPORTED_PROTOCOLS.join(',');

export const DEFAULT_API_BASE_URL = 'https://pol.cyberservice.sbs';
export const SENTRA_SECONDARY_FALLBACK_URL = 'https://sentra-core.kziepr.workers.dev';

export const ENDPOINTS_MANIFEST_URLS: readonly string[] = [
  'https://raw.githubusercontent.com/illidan904/SentraVpn/main/endpoints.json',
  'https://cdn.jsdelivr.net/gh/illidan904/SentraVpn@main/endpoints.json',
];

export const STATIC_NODES_SNAPSHOT_URLS: readonly string[] = [
  'https://raw.githubusercontent.com/illidan904/SentraVpn/main/nodes-snapshot.json',
  'https://cdn.jsdelivr.net/gh/illidan904/SentraVpn@main/nodes-snapshot.json',
];

export const DEFAULT_CUSTOM_DNS = '1.1.1.1';

export const THEME_STORAGE_KEY = 'sentra_theme_v2';
export const SESSION_STORAGE_KEY = 'sentra_session_v2';
export const PERSONAL_CONFIGS_KEY = 'sentra_personal_configs_v2';
export const DEVICE_ID_KEY = 'sentra_device_id';
export const ENDPOINTS_CACHE_STORAGE_KEY = 'sentra_endpoints_cache_v1';
export const OFFLINE_NODES_CACHE_KEY = 'sentra_offline_public_nodes_v1';

export function normalizeBaseUrl(url: string | undefined): string {
  return (url || '').trim().replace(/\/+$/, '');
}

const ENV_API_BASE_URL =
  typeof import.meta !== 'undefined' && import.meta.env
    ? (import.meta.env.VITE_API_BASE_URL as string | undefined)
    : undefined;

const ENV_STATIC_EDGE_BASE_URL =
  typeof import.meta !== 'undefined' && import.meta.env
    ? (import.meta.env.VITE_STATIC_EDGE_BASE_URL as string | undefined)
    : undefined;

export const API_BASE_URL =
  normalizeBaseUrl(ENV_API_BASE_URL) || DEFAULT_API_BASE_URL;

export const STATIC_EDGE_BASE_URL = normalizeBaseUrl(ENV_STATIC_EDGE_BASE_URL);

/**
 * Normalizes a Telegram bot handle by trimming whitespace and removing any
 * leading `@` symbols, falling back to DEFAULT_TELEGRAM_BOT_USERNAME.
 * Safe for both `https://t.me/<username>` URLs and `@<username>` labels.
 */
export function normalizeTelegramBotUsername(
  botUsername?: string | null
): string {
  return (
    botUsername?.replace(/^@+/, '').trim() || DEFAULT_TELEGRAM_BOT_USERNAME
  ).replace(/^@+/, '');
}
