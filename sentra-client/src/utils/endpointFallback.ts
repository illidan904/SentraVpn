import {
  API_BASE_URL,
  DEFAULT_API_BASE_URL,
  ENDPOINTS_CACHE_STORAGE_KEY,
  ENDPOINTS_MANIFEST_URLS,
  SENTRA_CLIENT_VERSION,
  SENTRA_SECONDARY_FALLBACK_URL,
  SENTRA_SUPPORTED_PROTOCOLS_HEADER,
  STATIC_EDGE_BASE_URL,
  STATIC_NODES_SNAPSHOT_URLS,
} from '../constants';

export interface EndpointsManifest {
  schema_version: number;
  updated_at: string;
  primary_api: string;
  fallback_apis: string[];
  backup_api_urls?: string[];
  static_edge_url?: string;
  min_supported_version?: string;
}

interface PersistedEndpointsCache {
  manifest: EndpointsManifest;
  working_api: string | null;
  fetched_at: number;
}

const MANIFEST_TTL_MS = 15 * 60 * 1000; // 15 minutes soft refresh TTL
const MANIFEST_FETCH_TIMEOUT_MS = 6000;
const MAX_FALLBACK_APIS = 8;

let memoryCache: PersistedEndpointsCache | null = null;
let inFlightRefresh: Promise<string[]> | null = null;
let lastControlPlaneSource: string | null = null;

function isPrivateOrBlockedHostname(rawHost: string): boolean {
  const host = rawHost.trim().toLowerCase().replace(/^\[|\]$/g, '').replace(/\.$/, '');
  if (!host || host.length > 253 || !host.includes('.') || /\s/.test(host)) {
    return true;
  }
  if (
    host === 'localhost' ||
    host === '0.0.0.0' ||
    host === 'metadata.google.internal' ||
    host.endsWith('.localhost') ||
    host.endsWith('.local') ||
    host.endsWith('.internal') ||
    host.endsWith('.lan') ||
    host.endsWith('.localdomain') ||
    host.endsWith('.arpa')
  ) {
    return true;
  }

  const ipv4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(host);
  if (ipv4) {
    const octets = ipv4.slice(1).map((n) => Number(n));
    if (octets.some((o) => o < 0 || o > 255)) return true;
    const [a, b] = octets;
    if (a === 0 || a === 10 || a === 127) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
    if (a >= 224) return true;
  }

  return false;
}

/**
 * Validates that an endpoint URL from `endpoints.json` is strictly HTTPS,
 * has no embedded credentials, points to a public hostname, and returns its
 * normalized origin (e.g. `https://backup.example.com`).
 */
export function validateSafeApiOrigin(rawUrl: unknown): string | null {
  if (typeof rawUrl !== 'string') return null;
  const trimmed = rawUrl.trim();
  if (!trimmed || trimmed.length > 256) return null;

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return null;
  }

  if (parsed.protocol !== 'https:') return null;
  if (parsed.username || parsed.password) return null;
  if (isPrivateOrBlockedHostname(parsed.hostname)) return null;

  return parsed.origin.replace(/\/+$/, '');
}

/**
 * Validates a backup API base URL (e.g. Supabase Edge Function URL with a path prefix such as
 * `https://<ref>.supabase.co/functions/v1/sentra-backup`). Enforces HTTPS, no embedded
 * credentials, public non-private hostname, and no query/hash while preserving the pathname.
 */
export function validateSafeBackupApiBaseUrl(rawUrl: unknown): string | null {
  if (typeof rawUrl !== 'string') return null;
  const trimmed = rawUrl.trim();
  if (!trimmed || trimmed.length > 512) return null;
  const lowerTrimmed = trimmed.toLowerCase();
  if (
    trimmed.includes('..') ||
    trimmed.includes('\\') ||
    lowerTrimmed.includes('%2e') ||
    lowerTrimmed.includes('%5c')
  ) {
    return null;
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return null;
  }

  if (parsed.protocol !== 'https:') return null;
  if (parsed.username || parsed.password) return null;
  if (parsed.search || parsed.hash) return null;
  if (isPrivateOrBlockedHostname(parsed.hostname)) return null;

  const rawPath = parsed.pathname || '';
  if (rawPath.includes('..') || rawPath.includes('\\') || rawPath.includes('//')) {
    return null;
  }
  const normalizedPath = rawPath.replace(/\/+$/, '');
  return `${parsed.origin}${normalizedPath}`;
}

export function isSupabaseBackupUrl(rawUrl: string): boolean {
  const lower = rawUrl.trim().toLowerCase();
  return lower.includes('.supabase.co') || lower.includes('/sentra-backup');
}

export function classifyControlPlaneSource(rawUrl: string): string {
  const lower = rawUrl.trim().toLowerCase();
  if (lower.startsWith('sentra-bridge://') || lower.includes('dns_txt')) {
    return 'sentra_bridge';
  }
  if (isSupabaseBackupUrl(lower)) {
    return 'supabase_aws';
  }
  if (lower.includes('cdn.jsdelivr.net')) {
    return 'jsdelivr_mirror';
  }
  if (lower === 'local_cache') {
    return 'local_cache';
  }
  if (lower.replace(/\/+$/, '') === DEFAULT_API_BASE_URL.toLowerCase().replace(/\/+$/, '')) {
    return 'primary';
  }
  return 'fallback_mirror';
}

export function getLastControlPlaneSource(): string | null {
  return lastControlPlaneSource;
}

/**
 * Parses and strictly validates an `endpoints.json` payload fetched from GitHub Raw.
 */
export function parseEndpointsManifest(raw: unknown): EndpointsManifest | null {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
  const obj = raw as Record<string, unknown>;

  const schemaVersion = Number(obj.schema_version);
  if (!Number.isInteger(schemaVersion) || schemaVersion < 1) return null;

  const primaryApi = validateSafeApiOrigin(obj.primary_api);
  const rawFallbacks = Array.isArray(obj.fallback_apis) ? obj.fallback_apis : [];
  const fallbackApis: string[] = [];

  for (const item of rawFallbacks) {
    if (fallbackApis.length >= MAX_FALLBACK_APIS) break;
    const safe = validateSafeApiOrigin(item);
    if (safe && safe !== primaryApi && !fallbackApis.includes(safe)) {
      fallbackApis.push(safe);
    }
  }

  const effectivePrimary = primaryApi || fallbackApis[0] || null;
  if (!effectivePrimary) return null;

  const updatedAt =
    typeof obj.updated_at === 'string' && obj.updated_at.trim().length > 0
      ? obj.updated_at.trim().slice(0, 64)
      : new Date().toISOString();

  const minSupportedVersion =
    typeof obj.min_supported_version === 'string' && obj.min_supported_version.trim().length > 0
      ? obj.min_supported_version.trim().slice(0, 32)
      : undefined;

  const staticEdgeUrl = validateSafeApiOrigin(obj.static_edge_url) || undefined;

  const rawBackups = Array.isArray(obj.backup_api_urls) ? obj.backup_api_urls : [];
  const backupApiUrls: string[] = [];
  for (const item of rawBackups) {
    if (backupApiUrls.length >= MAX_FALLBACK_APIS) break;
    const safe = validateSafeBackupApiBaseUrl(item);
    if (safe && !backupApiUrls.includes(safe)) {
      backupApiUrls.push(safe);
    }
  }

  return {
    schema_version: schemaVersion,
    updated_at: updatedAt,
    primary_api: effectivePrimary,
    fallback_apis: fallbackApis.filter((u) => u !== effectivePrimary),
    backup_api_urls: backupApiUrls,
    static_edge_url: staticEdgeUrl,
    min_supported_version: minSupportedVersion,
  };
}

function loadPersistedCache(): PersistedEndpointsCache | null {
  if (memoryCache) return memoryCache;
  try {
    if (typeof localStorage === 'undefined') return null;
    const raw = localStorage.getItem(ENDPOINTS_CACHE_STORAGE_KEY);
    if (!raw) return null;
    const parsed = JSON.parse(raw) as Partial<PersistedEndpointsCache>;
    const manifest = parseEndpointsManifest(parsed.manifest);
    if (!manifest) return null;
    const workingApi = validateSafeApiOrigin(parsed.working_api);
    const fetchedAt = Number.isFinite(Number(parsed.fetched_at)) ? Number(parsed.fetched_at) : 0;
    memoryCache = {
      manifest,
      working_api: workingApi,
      fetched_at: fetchedAt,
    };
    return memoryCache;
  } catch {
    return null;
  }
}

function persistCache(cache: PersistedEndpointsCache): void {
  memoryCache = cache;
  try {
    if (typeof localStorage !== 'undefined') {
      localStorage.setItem(ENDPOINTS_CACHE_STORAGE_KEY, JSON.stringify(cache));
    }
  } catch {
    // Ignore storage quota errors
  }
}

/**
 * Resets in-memory endpoint cache (for unit tests).
 */
export function resetEndpointsCacheForTests(): void {
  memoryCache = null;
  inFlightRefresh = null;
  lastControlPlaneSource = null;
  try {
    if (typeof localStorage !== 'undefined') {
      localStorage.removeItem(ENDPOINTS_CACHE_STORAGE_KEY);
    }
  } catch {
    // ignore
  }
}

/**
 * Returns the deduplicated, priority-ordered list of remote HTTPS API origins:
 * 1. Last verified working endpoint (sticky)
 * 2. Manifest primary_api (from GitHub Raw endpoints.json)
 * 3. Manifest fallback_apis
 * 4. Configured API_BASE_URL & DEFAULT_API_BASE_URL
 */
export function getOrderedBackendUrls(): string[] {
  const cached = loadPersistedCache();
  const ordered: string[] = [];

  const pushUnique = (candidate: string | null | undefined) => {
    const safe = validateSafeApiOrigin(candidate);
    if (safe && !ordered.includes(safe)) {
      ordered.push(safe);
    }
  };

  if (cached) {
    pushUnique(cached.working_api);
    pushUnique(cached.manifest.primary_api);
    for (const fb of cached.manifest.fallback_apis) {
      pushUnique(fb);
    }
  }

  pushUnique(API_BASE_URL);
  pushUnique(DEFAULT_API_BASE_URL);

  return ordered.length > 0 ? ordered : [DEFAULT_API_BASE_URL];
}

/**
 * Returns validated secondary Worker origins used when primary / manifest domains return
 * network failures, HTTP 429, or HTTP 5xx.
 */
export function getSecondaryFallbackUrls(): string[] {
  const safe = validateSafeApiOrigin(SENTRA_SECONDARY_FALLBACK_URL);
  return safe ? [safe] : [];
}

/**
 * Returns static snapshot fallback URLs hosted on GitHub Raw / jsDelivr.
 */
export function getStaticNodesSnapshotUrls(): string[] {
  return [...STATIC_NODES_SNAPSHOT_URLS];
}

/**
 * Returns the validated Cloudflare Pages static edge origin (from `VITE_STATIC_EDGE_BASE_URL`
 * or `endpoints.json` `static_edge_url`), or `null` when not configured.
 */
export function getStaticEdgeBaseUrl(): string | null {
  const fromEnv = validateSafeApiOrigin(STATIC_EDGE_BASE_URL);
  if (fromEnv) return fromEnv;
  const cached = loadPersistedCache();
  return validateSafeApiOrigin(cached?.manifest.static_edge_url);
}

/**
 * Returns validated independent backup API base URLs (e.g. Supabase Edge Function on AWS)
 * with path prefixes preserved.
 */
export function getBackupApiUrls(): string[] {
  const cached = loadPersistedCache();
  const out: string[] = [];
  for (const item of cached?.manifest.backup_api_urls || []) {
    const safe = validateSafeBackupApiBaseUrl(item);
    if (safe && !out.includes(safe)) {
      out.push(safe);
    }
  }
  return out;
}

/**
 * Returns deduplicated ordered backend URLs followed by secondary Worker origins
 * and finally independent backup API URLs (AWS/Supabase).
 */
export function getOrderedNodeFailoverUrls(): string[] {
  const ordered = [...getOrderedBackendUrls()];
  for (const secondary of getSecondaryFallbackUrls()) {
    if (!ordered.includes(secondary)) {
      ordered.push(secondary);
    }
  }
  for (const backup of getBackupApiUrls()) {
    if (!ordered.includes(backup)) {
      ordered.push(backup);
    }
  }
  return ordered;
}

/**
 * HTTP status codes that trigger automatic endpoint failover (rate limit / Cloudflare 1027 quota / 5xx).
 */
export function shouldFailoverHttpStatus(status: number): boolean {
  return status === 429 || status === 1027 || (status >= 500 && status <= 599);
}

function secureRandomUnit(): number {
  const buf = new Uint32Array(1);
  crypto.getRandomValues(buf);
  return (buf[0] ?? 0) / 0x100000000;
}

/**
 * Computes exponential backoff with random jitter (in ms) before switching to a backup origin.
 */
export function computeExponentialBackoffWithJitterMs(
  attempt: number,
  baseMs = 250,
  maxMs = 4000,
  randomValue = secureRandomUnit()
): number {
  const safeAttempt = Math.max(0, Math.floor(attempt));
  const safeRandom = Math.min(1, Math.max(0, Number.isFinite(randomValue) ? randomValue : 0.5));
  const exp = Math.min(maxMs, baseMs * Math.pow(2, safeAttempt));
  const jitterWindow = Math.max(50, Math.round(exp * 0.35));
  const jitter = Math.floor(safeRandom * jitterWindow);
  return Math.min(maxMs, exp + jitter);
}

/**
 * Applies ±ratio (default ±20%) uniform jitter to polling intervals to prevent thundering herds.
 */
export function computeJitteredIntervalMs(
  baseMs: number,
  ratio = 0.2,
  randomValue = secureRandomUnit()
): number {
  const clampedRatio = Math.min(0.5, Math.max(0, ratio));
  const safeRandom = Math.min(1, Math.max(0, Number.isFinite(randomValue) ? randomValue : 0.5));
  const factor = 1 + (safeRandom * 2 - 1) * clampedRatio;
  return Math.max(1000, Math.round(baseMs * factor));
}

/**
 * Returns standard client version & supported protocol headers sent on all control-plane requests.
 */
export function buildClientCompatibilityHeaders(
  version = SENTRA_CLIENT_VERSION
): Record<string, string> {
  const cleanVer = (version || SENTRA_CLIENT_VERSION).trim() || SENTRA_CLIENT_VERSION;
  return {
    'X-Sentra-Client': `SentraVPN/${cleanVer}`,
    'X-Client-Version': cleanVer,
    'X-App-Version': cleanVer,
    'X-Supported-Protocols': SENTRA_SUPPORTED_PROTOCOLS_HEADER,
  };
}

/**
 * Returns the single highest-priority active API base URL (sticky working domain or primary).
 */
export function resolveActiveApiBaseUrl(): string {
  return getOrderedBackendUrls()[0] || DEFAULT_API_BASE_URL;
}

/**
 * Checks whether a hostname belongs to any trusted dynamic API endpoint from `endpoints.json`
 * or the built-in default API domain.
 */
export function isTrustedApiHost(hostname: string): boolean {
  const cleanHost = hostname.trim().toLowerCase();
  if (!cleanHost) return false;
  for (const origin of getOrderedBackendUrls()) {
    try {
      if (new URL(origin).hostname.toLowerCase() === cleanHost) {
        return true;
      }
    } catch {
      // ignore
    }
  }
  return false;
}

/**
 * Marks a backend base URL as working so subsequent requests prioritize it immediately.
 */
export function markBackendUrlWorking(baseUrl: string): void {
  if (isSupabaseBackupUrl(baseUrl)) {
    // Record AWS backup usage without pinning it over Cloudflare primary domains.
    if (validateSafeBackupApiBaseUrl(baseUrl)) {
      lastControlPlaneSource = 'supabase_aws';
    }
    return;
  }
  const safe = validateSafeApiOrigin(baseUrl);
  if (!safe) return;
  lastControlPlaneSource = classifyControlPlaneSource(safe);
  const cached = loadPersistedCache();
  if (cached) {
    if (cached.working_api === safe) return;
    persistCache({
      ...cached,
      working_api: safe,
    });
    return;
  }

  persistCache({
    manifest: {
      schema_version: 1,
      updated_at: new Date().toISOString(),
      primary_api: DEFAULT_API_BASE_URL,
      fallback_apis: safe === DEFAULT_API_BASE_URL ? [] : [safe],
    },
    working_api: safe,
    fetched_at: 0,
  });
}

/**
 * Probes `<candidate>/api/v1/health` expecting HTTP 200 OK.
 */
export async function probeEndpointHealth(
  baseUrl: string,
  fetchImpl?: typeof fetch,
  timeoutMs = 4000
): Promise<boolean> {
  const safe = validateSafeApiOrigin(baseUrl);
  const fetchFn = fetchImpl || globalThis.fetch;
  if (!safe || typeof fetchFn !== 'function') return false;

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const resp = await fetchFn(`${safe}/api/v1/health`, {
      method: 'GET',
      cache: 'no-store',
      signal: controller.signal,
      headers: {
        Accept: 'application/json',
      },
    });
    clearTimeout(timer);
    return resp.ok;
  } catch {
    clearTimeout(timer);
    return false;
  }
}

/**
 * Fetches `endpoints.json` from GitHub Raw (with jsDelivr mirror fallback),
 * validates HTTPS origins, optionally probes `<candidate>/api/v1/health`,
 * persists them to cache, and returns the updated ordered URL list.
 */
export async function refreshEndpointsFromGitHub(
  options?: {
    force?: boolean;
    probeHealth?: boolean;
    fetchImpl?: typeof fetch;
    manifestUrls?: readonly string[];
    timeoutMs?: number;
  }
): Promise<string[]> {
  const force = Boolean(options?.force);
  const existing = loadPersistedCache();
  if (!force && existing && existing.fetched_at > 0 && Date.now() - existing.fetched_at < MANIFEST_TTL_MS) {
    return getOrderedBackendUrls();
  }

  if (inFlightRefresh && !options?.fetchImpl) {
    return inFlightRefresh;
  }

  const doFetch = async (): Promise<string[]> => {
    const fetchFn = options?.fetchImpl || globalThis.fetch;
    const urls = options?.manifestUrls || ENDPOINTS_MANIFEST_URLS;
    const timeoutMs = options?.timeoutMs ?? MANIFEST_FETCH_TIMEOUT_MS;

    if (typeof fetchFn !== 'function') {
      return getOrderedBackendUrls();
    }

    for (const manifestUrl of urls) {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), timeoutMs);
      try {
        // Cache-busting query only on forced recovery so CDN doesn't serve a stale blocked domain
        const requestUrl = force
          ? `${manifestUrl}${manifestUrl.includes('?') ? '&' : '?'}t=${Math.floor(Date.now() / 60000)}`
          : manifestUrl;
        const response = await fetchFn(requestUrl, {
          method: 'GET',
          cache: 'no-store',
          signal: controller.signal,
          headers: {
            Accept: 'application/json',
          },
        });
        clearTimeout(timer);

        if (!response.ok) continue;
        const rawJson = (await response.json()) as unknown;
        const manifest = parseEndpointsManifest(rawJson);
        if (!manifest) continue;

        const prevWorking = existing?.working_api || null;
        const manifestCandidates = [manifest.primary_api, ...manifest.fallback_apis];
        const manifestUrlsSet = new Set(manifestCandidates);
        let resolvedWorking = prevWorking && manifestUrlsSet.has(prevWorking) ? prevWorking : null;

        if (options?.probeHealth) {
          for (const candidate of manifestCandidates) {
            if (await probeEndpointHealth(candidate, fetchFn, Math.min(timeoutMs, 4000))) {
              resolvedWorking = candidate;
              break;
            }
          }
        }

        persistCache({
          manifest,
          working_api: resolvedWorking,
          fetched_at: Date.now(),
        });

        return getOrderedBackendUrls();
      } catch {
        clearTimeout(timer);
        // Try next mirror URL
      }
    }

    return getOrderedBackendUrls();
  };

  if (options?.fetchImpl) {
    return doFetch();
  }

  inFlightRefresh = doFetch().finally(() => {
    inFlightRefresh = null;
  });
  return inFlightRefresh;
}
