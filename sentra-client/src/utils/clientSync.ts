import type {
  ConnectionModeId,
  PersonalConfigItem,
  RoutingMode,
  SyncedClientPreferences,
  SyncedClientState,
  ThemeMode,
} from '../types/sentra';

// 8-hour automatic background refresh (max 3 automatic sync requests/day per user)
export const SUBSCRIPTION_REFRESH_INTERVAL_MS = 8 * 60 * 60 * 1000;
export const BOOTSTRAP_POLL_INTERVAL_MS = SUBSCRIPTION_REFRESH_INTERVAL_MS;
export const STATE_PUSH_DEBOUNCE_MS = 1_200;
export const MAX_SYNCED_PERSONAL_CONFIGS = 100;

const ALLOWED_MODES = new Set<ConnectionModeId>(['web_browsing', 'download', 'gaming', 'static_ip']);
const ALLOWED_ROUTING = new Set<RoutingMode>(['tunnel', 'system_proxy', 'proxy']);
const ALLOWED_THEMES = new Set<ThemeMode>(['dark', 'light']);

export function sanitizeSyncedPreferences(raw: unknown): SyncedClientPreferences {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return {};
  }
  const obj = raw as Record<string, unknown>;
  const out: SyncedClientPreferences = {};

  if (typeof obj.selected_mode === 'string' && ALLOWED_MODES.has(obj.selected_mode as ConnectionModeId)) {
    out.selected_mode = obj.selected_mode as ConnectionModeId;
  }
  if (typeof obj.routing_mode === 'string' && ALLOWED_ROUTING.has(obj.routing_mode as RoutingMode)) {
    out.routing_mode = obj.routing_mode as RoutingMode;
  }
  if (typeof obj.split_tunneling === 'boolean') {
    out.split_tunneling = obj.split_tunneling;
  }
  if (typeof obj.kill_switch === 'boolean') {
    out.kill_switch = obj.kill_switch;
  }
  if (typeof obj.auto_reconnect === 'boolean') {
    out.auto_reconnect = obj.auto_reconnect;
  }
  if (typeof obj.ping_optimization_enabled === 'boolean') {
    out.ping_optimization_enabled = obj.ping_optimization_enabled;
  }
  if (typeof obj.use_warp === 'boolean') {
    out.use_warp = obj.use_warp;
  }
  if (typeof obj.custom_dns === 'string') {
    const trimmed = obj.custom_dns.trim().slice(0, 64);
    if (trimmed) out.custom_dns = trimmed;
  }
  if (obj.selected_outbound_id === null || typeof obj.selected_outbound_id === 'string') {
    out.selected_outbound_id = obj.selected_outbound_id;
  }
  if (typeof obj.auto_mode === 'boolean') {
    out.auto_mode = obj.auto_mode;
  }
  if (obj.lang === 'fa' || obj.lang === 'en') {
    out.lang = obj.lang;
  }
  if (typeof obj.theme === 'string' && ALLOWED_THEMES.has(obj.theme as ThemeMode)) {
    out.theme = obj.theme as ThemeMode;
  }

  return out;
}

export function sanitizePersonalConfigs(raw: unknown): PersonalConfigItem[] {
  if (!Array.isArray(raw)) return [];
  const seenIds = new Set<string>();
  const cleaned: PersonalConfigItem[] = [];

  for (const item of raw) {
    if (cleaned.length >= MAX_SYNCED_PERSONAL_CONFIGS) break;
    if (!item || typeof item !== 'object') continue;
    const c = item as Partial<PersonalConfigItem>;
    if (typeof c.id !== 'string' || !c.id.trim()) continue;
    if (typeof c.uri !== 'string' || !c.uri.trim()) continue;
    if (seenIds.has(c.id)) continue;
    seenIds.add(c.id);

    cleaned.push({
      id: c.id,
      name: typeof c.name === 'string' && c.name.trim() ? c.name.trim() : 'Personal Node',
      uri: c.uri.trim(),
      protocol: typeof c.protocol === 'string' && c.protocol ? c.protocol : 'UNKNOWN',
      server_address: typeof c.server_address === 'string' ? c.server_address : '',
      server_port: typeof c.server_port === 'number' && Number.isFinite(c.server_port) ? c.server_port : 443,
      country_code: typeof c.country_code === 'string' && c.country_code ? c.country_code : 'XX',
      flag: typeof c.flag === 'string' && c.flag ? c.flag : '🌐',
      is_subscription: Boolean(c.is_subscription),
      latency_ms: typeof c.latency_ms === 'number' && Number.isFinite(c.latency_ms) ? c.latency_ms : null,
      added_at: typeof c.added_at === 'string' && c.added_at ? c.added_at : new Date().toISOString(),
    });
  }

  return cleaned;
}

export function parseIsoTimestampMs(iso: string | null | undefined): number {
  if (!iso || typeof iso !== 'string') return 0;
  const parsed = Date.parse(iso);
  return Number.isFinite(parsed) ? parsed : 0;
}

export function shouldApplyRemoteState(
  lastSyncedAtMs: number,
  remoteUpdatedAt: string | null | undefined
): boolean {
  const remoteMs = parseIsoTimestampMs(remoteUpdatedAt);
  if (remoteMs <= 0) return false;
  return remoteMs > lastSyncedAtMs;
}

export function mergePersonalConfigs(
  local: PersonalConfigItem[],
  remote: PersonalConfigItem[],
  preferRemoteAuthoritative: boolean
): PersonalConfigItem[] {
  const cleanRemote = sanitizePersonalConfigs(remote);
  if (preferRemoteAuthoritative) {
    return cleanRemote;
  }

  const cleanLocal = sanitizePersonalConfigs(local);
  const seenIds = new Set<string>(cleanRemote.map((item) => item.id));
  const seenUris = new Set<string>(cleanRemote.map((item) => item.uri));
  const merged = [...cleanRemote];

  for (const item of cleanLocal) {
    if (merged.length >= MAX_SYNCED_PERSONAL_CONFIGS) break;
    if (seenIds.has(item.id) || seenUris.has(item.uri)) continue;
    seenIds.add(item.id);
    seenUris.add(item.uri);
    merged.push(item);
  }

  return merged;
}

export function buildSyncStatePayload(
  personalConfigs: PersonalConfigItem[],
  preferences: SyncedClientPreferences
): { personal_configs: PersonalConfigItem[]; preferences: SyncedClientPreferences } {
  return {
    personal_configs: sanitizePersonalConfigs(personalConfigs),
    preferences: sanitizeSyncedPreferences(preferences),
  };
}

export function normalizeRemoteClientState(raw: unknown): SyncedClientState | null {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
  const obj = raw as Record<string, unknown>;
  return {
    personal_configs: sanitizePersonalConfigs(obj.personal_configs),
    preferences: sanitizeSyncedPreferences(obj.preferences),
    updated_at: typeof obj.updated_at === 'string' && obj.updated_at.trim() ? obj.updated_at : null,
  };
}

export const BOOTSTRAP_SYNC_CACHE_PREFIX = 'sentra_bootstrap_sync_v1_';

export interface BootstrapSyncCacheEntry<T = unknown> {
  etag: string | null;
  nodesRev: string | null;
  accountRev: number | null;
  data: T;
  updatedAt: string;
}

type StorageLike = Pick<Storage, 'getItem' | 'setItem' | 'removeItem' | 'length' | 'key'>;

function resolveSyncStorage(storage?: StorageLike): StorageLike | null {
  if (storage) return storage;
  if (typeof localStorage === 'undefined') return null;
  return localStorage;
}

function hashBootstrapScopeKey(rawKey: string): string {
  const input = (rawKey || 'guest').trim();
  let h1 = 0x811c9dc5;
  let h2 = 0x9e3779b1;
  for (let i = 0; i < input.length; i += 1) {
    const ch = input.charCodeAt(i);
    h1 ^= ch;
    h1 = Math.imul(h1, 0x01000193);
    h2 ^= ch + i;
    h2 = Math.imul(h2, 0x85ebca6b);
  }
  return `${(h1 >>> 0).toString(16).padStart(8, '0')}${(h2 >>> 0).toString(16).padStart(8, '0')}`;
}

export function buildBootstrapSyncStorageKey(scopeKey: string): string {
  return `${BOOTSTRAP_SYNC_CACHE_PREFIX}${hashBootstrapScopeKey(scopeKey)}`;
}

export function loadBootstrapSyncCache<T>(
  scopeKey: string,
  storage?: StorageLike
): BootstrapSyncCacheEntry<T> | null {
  const store = resolveSyncStorage(storage);
  if (!store) return null;
  try {
    const raw = store.getItem(buildBootstrapSyncStorageKey(scopeKey));
    if (!raw) return null;
    const parsed = JSON.parse(raw) as Partial<BootstrapSyncCacheEntry<T>>;
    if (!parsed || typeof parsed !== 'object' || parsed.data === undefined) {
      return null;
    }
    const parsedAccountRev =
      typeof parsed.accountRev === 'number' && Number.isFinite(parsed.accountRev) && parsed.accountRev > 0
        ? Math.floor(parsed.accountRev)
        : null;
    return {
      etag: typeof parsed.etag === 'string' && parsed.etag.trim() ? parsed.etag.trim() : null,
      nodesRev:
        typeof parsed.nodesRev === 'string' && parsed.nodesRev.trim()
          ? parsed.nodesRev.trim()
          : null,
      accountRev: parsedAccountRev,
      data: parsed.data,
      updatedAt:
        typeof parsed.updatedAt === 'string' && parsed.updatedAt
          ? parsed.updatedAt
          : new Date().toISOString(),
    };
  } catch {
    return null;
  }
}

export function saveBootstrapSyncCache<T>(
  scopeKey: string,
  entry: Omit<BootstrapSyncCacheEntry<T>, 'updatedAt' | 'accountRev'> & {
    accountRev?: number | null;
    updatedAt?: string;
  },
  storage?: StorageLike
): BootstrapSyncCacheEntry<T> {
  const normalizedAccountRev =
    typeof entry.accountRev === 'number' && Number.isFinite(entry.accountRev) && entry.accountRev > 0
      ? Math.floor(entry.accountRev)
      : null;
  const normalized: BootstrapSyncCacheEntry<T> = {
    etag: entry.etag && entry.etag.trim() ? entry.etag.trim() : null,
    nodesRev: entry.nodesRev && entry.nodesRev.trim() ? entry.nodesRev.trim() : null,
    accountRev: normalizedAccountRev,
    data: entry.data,
    updatedAt: entry.updatedAt || new Date().toISOString(),
  };
  const store = resolveSyncStorage(storage);
  if (store) {
    try {
      store.setItem(buildBootstrapSyncStorageKey(scopeKey), JSON.stringify(normalized));
    } catch {
      // ignore storage quota errors
    }
  }
  return normalized;
}

export function clearBootstrapSyncCache(scopeKey?: string | null, storage?: StorageLike): void {
  const store = resolveSyncStorage(storage);
  if (!store) return;
  try {
    if (scopeKey && scopeKey.trim()) {
      store.removeItem(buildBootstrapSyncStorageKey(scopeKey));
      return;
    }
    const keys: string[] = [];
    for (let i = 0; i < store.length; i += 1) {
      const k = store.key(i);
      if (k && k.startsWith(BOOTSTRAP_SYNC_CACHE_PREFIX)) {
        keys.push(k);
      }
    }
    for (const k of keys) {
      store.removeItem(k);
    }
  } catch {
    // ignore storage errors
  }
}

export function hasNodesRevChanged(
  previousNodesRev: string | null | undefined,
  nextNodesRev: string | null | undefined
): boolean {
  const next = typeof nextNodesRev === 'string' ? nextNodesRev.trim() : '';
  if (!next) return false;
  const prev = typeof previousNodesRev === 'string' ? previousNodesRev.trim() : '';
  if (!prev) return true;
  return prev !== next;
}

export function hasAccountRevChanged(
  previousAccountRev: number | null | undefined,
  nextAccountRev: number | null | undefined
): boolean {
  const next =
    typeof nextAccountRev === 'number' && Number.isFinite(nextAccountRev) && nextAccountRev > 0
      ? Math.floor(nextAccountRev)
      : null;
  if (next === null) return false;
  const prev =
    typeof previousAccountRev === 'number' &&
    Number.isFinite(previousAccountRev) &&
    previousAccountRev > 0
      ? Math.floor(previousAccountRev)
      : null;
  if (prev === null) return true;
  return prev !== next;
}

export function decideBootstrapNodeRefresh(params: {
  status: 200 | 304;
  previousNodesRev: string | null | undefined;
  nextNodesRev: string | null | undefined;
  hasCachedNodes: boolean;
}): { useLocalCache: boolean; shouldDownloadNodes: boolean } {
  if (params.status === 304) {
    return { useLocalCache: true, shouldDownloadNodes: false };
  }
  const changed = hasNodesRevChanged(params.previousNodesRev, params.nextNodesRev);
  return {
    useLocalCache: false,
    shouldDownloadNodes: !params.hasCachedNodes || changed,
  };
}

export function decideBootstrapSyncActions(params: {
  status: 200 | 304;
  previousNodesRev: string | null | undefined;
  nextNodesRev: string | null | undefined;
  previousAccountRev: number | null | undefined;
  nextAccountRev: number | null | undefined;
  hasCachedNodes: boolean;
}): {
  useLocalCache: boolean;
  shouldRefreshAccount: boolean;
  shouldDownloadNodes: boolean;
} {
  if (params.status === 304) {
    return {
      useLocalCache: true,
      shouldRefreshAccount: false,
      shouldDownloadNodes: false,
    };
  }
  return {
    useLocalCache: false,
    shouldRefreshAccount: hasAccountRevChanged(params.previousAccountRev, params.nextAccountRev),
    shouldDownloadNodes:
      !params.hasCachedNodes || hasNodesRevChanged(params.previousNodesRev, params.nextNodesRev),
  };
}

export function buildBootstrapSyncHeaders(params: {
  etag?: string | null;
  token?: string | null;
  connectCode?: string | null;
  deviceId?: string | null;
}): Record<string, string> {
  const headers: Record<string, string> = {};
  if (params.deviceId && params.deviceId.trim()) {
    headers['X-Device-Id'] = params.deviceId.trim();
  }
  if (params.token && params.token.trim()) {
    headers['X-Subscription-Token'] = params.token.trim();
  } else if (params.connectCode && params.connectCode.trim()) {
    headers['X-Connect-Code'] = params.connectCode.trim();
  }
  if (params.etag && params.etag.trim()) {
    headers['If-None-Match'] = params.etag.trim();
  }
  return headers;
}

export interface NormalizedSubscriptionQuota {
  used_bytes: number;
  quota_bytes: number;
  traffic_limit_bytes: number;
  remaining_bytes: number;
  quota_exceeded: boolean;
}

export function resolveSubscriptionQuotaMetrics(params: {
  used_bytes?: number | null;
  quota_bytes?: number | null;
  remaining_bytes?: number | null;
  quota_exceeded?: boolean | null;
  fallback_used_bytes?: number;
  fallback_quota_bytes?: number;
  fallback_remaining_bytes?: number;
  fallback_quota_exceeded?: boolean;
}): NormalizedSubscriptionQuota {
  const used =
    typeof params.used_bytes === 'number' && Number.isFinite(params.used_bytes) && params.used_bytes >= 0
      ? Math.floor(params.used_bytes)
      : Math.max(0, Math.floor(params.fallback_used_bytes ?? 0));

  const quotaCandidate =
    typeof params.quota_bytes === 'number' && Number.isFinite(params.quota_bytes) && params.quota_bytes > 0
      ? Math.floor(params.quota_bytes)
      : Math.max(0, Math.floor(params.fallback_quota_bytes ?? 0));

  const remaining =
    typeof params.remaining_bytes === 'number' && Number.isFinite(params.remaining_bytes)
      ? Math.max(0, Math.floor(params.remaining_bytes))
      : quotaCandidate > 0
      ? Math.max(0, quotaCandidate - used)
      : Math.max(0, Math.floor(params.fallback_remaining_bytes ?? 0));

  const quotaExceeded =
    typeof params.quota_exceeded === 'boolean'
      ? params.quota_exceeded
      : quotaCandidate > 0
      ? used >= quotaCandidate || remaining <= 0
      : Boolean(params.fallback_quota_exceeded);

  return {
    used_bytes: used,
    quota_bytes: quotaCandidate,
    traffic_limit_bytes: quotaCandidate,
    remaining_bytes: remaining,
    quota_exceeded: quotaExceeded,
  };
}


