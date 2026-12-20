import type {
  BootstrapResponse,
  ConnectionModeId,
  DonatedOutboundRecord,
  HeartbeatVerdictResponse,
  LatestAppInfo,
  LiveOutboundNode,
  PersistedSession,
  PersonalConfigItem,
  RoutingMode,
  SyncedClientPreferences,
  SyncedClientState,
  TelemetrySnapshot,
  UserDeviceItem,
} from '../types/sentra';
import {
  isSafeReleaseUrl,
  isValidSubscriptionCode,
  normalizeSubscriptionCode,
  parseAuthSessionResponse,
  type RawAuthApiResponse,
} from '../utils/proxyParser';
import {
  isNewerVersion,
  normalizeVersion,
  resolveRuntimeAppVersion,
} from '../utils/appVersion';

export { isValidSubscriptionCode, normalizeSubscriptionCode };

export class ApiRequestError extends Error {
  readonly status?: number;
  readonly code?: string;

  constructor(message: string, options?: { status?: number; code?: string }) {
    super(message);
    this.name = 'ApiRequestError';
    this.status = options?.status;
    this.code = options?.code;
  }
}

export class UserInputValidationError extends Error {
  readonly code: string;
  readonly isUserValidation = true;

  constructor(message: string, code = 'INVALID_CONNECT_CODE') {
    super(message);
    this.name = 'UserInputValidationError';
    this.code = code;
  }
}

export function isUserInputValidationError(err: unknown): boolean {
  if (err instanceof UserInputValidationError) return true;
  if (
    err &&
    typeof err === 'object' &&
    'isUserValidation' in err &&
    (err as { isUserValidation?: unknown }).isUserValidation === true
  ) {
    return true;
  }
  const msg = err instanceof Error ? err.message : String(err ?? '');
  return (
    msg.includes('کد اتصال باید دقیقاً ۸ رقم عددی باشد') ||
    msg.includes('INVALID_CONNECT_CODE') ||
    /Connect code must be exactly 8 digits/i.test(msg)
  );
}
import {
  markNodeFailureReported,
  parseServerNodeId,
  shouldReportNodeFailure,
  type BatteryOptimizationStatus,
} from '../utils/reconnectPolicy';
import {
  clearOfflineConfigCache,
  loadCachedBootstrapSnapshot,
  loadCachedProfileV1,
  loadCachedSingboxConfig,
  saveCachedProfileV1,
  saveCachedSingboxConfig,
} from '../utils/offlineCache';
import {
  buildBootstrapSyncHeaders,
  clearBootstrapSyncCache,
  decideBootstrapSyncActions,
  loadBootstrapSyncCache,
  resolveSubscriptionQuotaMetrics,
  saveBootstrapSyncCache,
} from '../utils/clientSync';
import {
  extractSingboxConfig,
  translateNetworkErrorToPersian,
  validateSingbox114Config,
} from '../utils/singboxConfig';
import { reportClientError } from '../utils/errorReporter';
import {
  type SitePingResult,
  classifySitePingStatus,
  normalizeSitePingUrl,
} from '../utils/sitePing';

import {
  API_BASE_URL,
  DEFAULT_API_BASE_URL,
  DEVICE_ID_KEY,
  OFFLINE_NODES_CACHE_KEY,
  PERSONAL_CONFIGS_KEY,
  SENTRA_CLIENT_HEADER_VALUE,
  SENTRA_CLIENT_VERSION,
  SENTRA_SUPPORTED_PROTOCOLS,
  SENTRA_SUPPORTED_PROTOCOLS_HEADER,
  SESSION_STORAGE_KEY,
} from '../constants';
import {
  buildClientCompatibilityHeaders,
  computeExponentialBackoffWithJitterMs,
  getOrderedBackendUrls,
  getOrderedNodeFailoverUrls,
  getSecondaryFallbackUrls,
  getStaticNodesSnapshotUrls,
  markBackendUrlWorking,
  refreshEndpointsFromGitHub,
  resolveActiveApiBaseUrl,
  shouldFailoverHttpStatus,
} from '../utils/endpointFallback';

export { API_BASE_URL, DEFAULT_API_BASE_URL, SENTRA_CLIENT_HEADER_VALUE };

function sleepMs(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, Math.max(0, ms)));
}

const SUPPORTED_PROTOCOL_SET = new Set<string>(SENTRA_SUPPORTED_PROTOCOLS);

export interface PublicNodesPoolResponse {
  nodes: LiveOutboundNode[];
  source: 'worker' | 'secondary' | 'static_snapshot' | 'offline_cache';
  updatedAt?: string;
}

export function filterNodesBySupportedProtocols<
  T extends { protocol?: string | null; type?: string | null }
>(nodes: readonly T[]): T[] {
  return nodes.filter((node) => {
    const raw = (node.protocol || node.type || '').trim().toLowerCase();
    if (!raw) return true;
    const normalized =
      raw === 'shadowsocks'
        ? 'ss'
        : raw === 'hysteria2'
        ? 'hy2'
        : raw;
    return SUPPORTED_PROTOCOL_SET.has(normalized);
  });
}

function saveOfflinePublicNodesCache(nodes: LiveOutboundNode[]): void {
  try {
    if (typeof localStorage === 'undefined' || nodes.length === 0) return;
    localStorage.setItem(
      OFFLINE_NODES_CACHE_KEY,
      JSON.stringify({
        updatedAt: new Date().toISOString(),
        nodes: nodes.slice(0, 50),
      })
    );
  } catch {
    // ignore quota errors
  }
}

function loadOfflinePublicNodesCache(): { nodes: LiveOutboundNode[]; updatedAt?: string } | null {
  try {
    if (typeof localStorage === 'undefined') return null;
    const raw = localStorage.getItem(OFFLINE_NODES_CACHE_KEY);
    if (!raw) return null;
    const parsed = JSON.parse(raw) as { nodes?: LiveOutboundNode[]; updatedAt?: string };
    if (!Array.isArray(parsed.nodes) || parsed.nodes.length === 0) return null;
    const filtered = filterNodesBySupportedProtocols(parsed.nodes);
    return filtered.length > 0 ? { nodes: filtered, updatedAt: parsed.updatedAt } : null;
  } catch {
    return null;
  }
}

export function getActiveBackendUrls(): string[] {
  const remoteUrls = getOrderedBackendUrls();
  if (!isTauriRuntime() && typeof window !== 'undefined' && window.location?.origin) {
    const host = (window.location.hostname || '').toLowerCase();
    const isGitHubPages = host.endsWith('.github.io');
    const sameOrigin = window.location.origin.replace(/\/+$/, '');
    if (!isGitHubPages && remoteUrls.length > 0 && !remoteUrls.includes(sameOrigin)) {
      return [...remoteUrls, ''];
    }
    return remoteUrls.length > 0 ? remoteUrls : [''];
  }
  return remoteUrls;
}

export async function refreshDynamicEndpoints(force = false): Promise<string[]> {
  const refreshed = await refreshEndpointsFromGitHub({ force });
  if (isTauriRuntime()) {
    void invokeTauri('refresh_api_endpoints', { force }).catch(() => {
      // Non-fatal: webview fallback cache already updated
    });
  }
  return refreshed;
}

interface TauriGlobalBridge {
  __TAURI_INTERNALS__?: {
    invoke?: <T>(cmd: string, args?: Record<string, unknown>) => Promise<T>;
  };
  __TAURI__?: {
    core?: {
      invoke?: <T>(cmd: string, args?: Record<string, unknown>) => Promise<T>;
    };
    event?: {
      listen?: <T>(
        event: string,
        handler: (ev: { payload: T }) => void
      ) => Promise<() => void>;
    };
  };
}

function getTauriBridge(): TauriGlobalBridge {
  return window as unknown as TauriGlobalBridge;
}

export function isTauriRuntime(): boolean {
  if (typeof window === 'undefined') return false;
  const w = getTauriBridge();
  return Boolean(w.__TAURI_INTERNALS__?.invoke || w.__TAURI__?.core?.invoke);
}

export async function invokeTauri<T>(cmd: string, args?: Record<string, unknown>): Promise<T> {
  const w = getTauriBridge();
  const invoker = w.__TAURI__?.core?.invoke || w.__TAURI_INTERNALS__?.invoke;
  if (!invoker) {
    throw new Error('محیط بومی Tauri در دسترس نیست.');
  }
  return invoker<T>(cmd, args);
}

export function detectClientPlatform(): 'android' | 'windows' | undefined {
  if (typeof navigator === 'undefined') return undefined;
  const ua = (navigator.userAgent || '').toLowerCase();
  if (ua.includes('android')) return 'android';
  if (ua.includes('windows') || ua.includes('win64') || ua.includes('win32')) return 'windows';
  return undefined;
}

export async function openExternalUrl(rawUrl: string): Promise<boolean> {
  const clean = (rawUrl || '').trim();
  if (!clean) return false;
  let parsed: URL;
  try {
    parsed = new URL(clean);
  } catch {
    return false;
  }
  if (parsed.protocol !== 'https:' || !parsed.hostname.includes('.')) {
    return false;
  }
  const safeHref = parsed.toString();

  if (isTauriRuntime()) {
    try {
      const ok = await invokeTauri<boolean>('open_external_url', { url: safeHref });
      if (ok) return true;
    } catch {
      // Fallback to browser anchor launch below
    }
  }

  if (typeof document !== 'undefined') {
    const a = document.createElement('a');
    a.href = safeHref;
    a.target = '_blank';
    a.rel = 'noopener noreferrer';
    a.style.display = 'none';
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    return true;
  }
  return false;
}

const PERSISTENT_WEB_DEVICE_ID_RE =
  /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

function generateUuidV4(): string {
  if (typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function') {
    return crypto.randomUUID();
  }
  const bytes = new Uint8Array(16);
  if (typeof crypto !== 'undefined' && typeof crypto.getRandomValues === 'function') {
    crypto.getRandomValues(bytes);
  } else {
    for (let i = 0; i < 16; i += 1) {
      bytes[i] = Math.floor(Math.random() * 256);
    }
  }
  bytes[6] = (bytes[6]! & 0x0f) | 0x40;
  bytes[8] = (bytes[8]! & 0x3f) | 0x80;
  const hex = Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}

export async function getOrCreateWebDeviceId(): Promise<string> {
  try {
    const existing = localStorage.getItem(DEVICE_ID_KEY);
    if (existing && PERSISTENT_WEB_DEVICE_ID_RE.test(existing.trim())) {
      return existing.trim();
    }
  } catch {
    // Ignore storage read errors
  }

  const generated = generateUuidV4();
  try {
    localStorage.setItem(DEVICE_ID_KEY, generated);
  } catch {
    // Ignore storage write errors
  }
  return generated;
}

export interface ClientDeviceMetadata {
  device_id: string;
  device_name: string;
  os: string;
  platform: string;
  user_agent?: string;
  app_version: string;
}

let cachedClientDeviceMetadata: ClientDeviceMetadata | null = null;

function sanitizeHeaderValue(value: string, maxLen = 64): string {
  return (value || '')
    .replace(/[\r\n\t]+/g, ' ')
    .replace(/[^\x20-\x7E]/g, '')
    .trim()
    .slice(0, maxLen);
}

function getFallbackWebDeviceName(): string {
  return 'Web Browser';
}

function getCurrentUserAgent(): string | undefined {
  if (typeof navigator === 'undefined') return undefined;
  const raw = (navigator.userAgent || '').replace(/[\r\n\t]+/g, ' ').trim();
  return raw ? raw.slice(0, 256) : undefined;
}

export async function resolveClientDeviceMetadata(): Promise<ClientDeviceMetadata> {
  if (isTauriRuntime()) {
    if (cachedClientDeviceMetadata) {
      return cachedClientDeviceMetadata;
    }
    try {
      const native = await invokeTauri<Partial<ClientDeviceMetadata>>('get_device_metadata');
      const nativeId = (native?.device_id || '').trim();
      if (nativeId.length >= 8) {
        const nativeOs = (native?.os || detectClientPlatform() || 'desktop').toLowerCase();
        const resolved: ClientDeviceMetadata = {
          device_id: nativeId,
          device_name:
            sanitizeHeaderValue(native?.device_name || '', 64) ||
            (detectClientPlatform() === 'android' ? 'Android Device' : 'Windows PC'),
          os: nativeOs,
          platform: nativeOs,
          user_agent: getCurrentUserAgent(),
          app_version:
            sanitizeHeaderValue(native?.app_version || '', 32) || SENTRA_CLIENT_VERSION,
        };
        cachedClientDeviceMetadata = resolved;
        return resolved;
      }
    } catch {
      // Fall back to browser identity below if native command isn't ready
    }
  }

  const webDeviceId = await getOrCreateWebDeviceId();
  const fallback: ClientDeviceMetadata = {
    device_id: webDeviceId,
    device_name: getFallbackWebDeviceName(),
    os: 'web',
    platform: 'web',
    user_agent: getCurrentUserAgent(),
    app_version: SENTRA_CLIENT_VERSION,
  };
  cachedClientDeviceMetadata = fallback;
  return fallback;
}

function buildDeviceHeaders(meta: ClientDeviceMetadata): Record<string, string> {
  const headers: Record<string, string> = {
    'X-Device-Id': meta.device_id,
    'X-App-Version': meta.app_version,
    'X-Client-Version': meta.app_version || SENTRA_CLIENT_VERSION,
    'X-Supported-Protocols': SENTRA_SUPPORTED_PROTOCOLS_HEADER,
  };
  const safeName = sanitizeHeaderValue(meta.device_name, 64);
  if (safeName) {
    headers['X-Device-Name'] = safeName;
  }
  return headers;
}

function saveLocalSession(session: PersistedSession | null): void {
  try {
    if (!session) {
      localStorage.removeItem(SESSION_STORAGE_KEY);
    } else {
      localStorage.setItem(SESSION_STORAGE_KEY, JSON.stringify(session));
    }
  } catch {
    // ignore storage quota errors
  }
}

function loadLocalSession(): PersistedSession | null {
  try {
    const raw = localStorage.getItem(SESSION_STORAGE_KEY);
    if (!raw) return null;
    const parsed = JSON.parse(raw) as Partial<PersistedSession>;
    if (!parsed.subscription_token) return null;
    return {
      auth_token: parsed.auth_token || parsed.subscription_token,
      subscription_token: parsed.subscription_token,
      connect_code: parsed.connect_code ?? null,
      plan_tier: parsed.plan_tier,
      username: parsed.username || '',
      tier: parsed.tier || '',
      expires_at: parsed.expires_at ?? null,
    };
  } catch {
    return null;
  }
}

async function saveAndroidEncryptedSession(session: PersistedSession | null): Promise<void> {
  if (!isTauriRuntime()) return;
  try {
    if (!session) {
      await invokeTauri('clear_persisted_session').catch(() =>
        invokeTauri('plugin:sentra-vpn|clear_session')
      );
    } else {
      const serialized = JSON.stringify({
        ...session,
        remaining_bytes: 0,
      });
      await invokeTauri('save_persisted_session', {
        sessionJson: serialized,
      }).catch(() =>
        invokeTauri('plugin:sentra-vpn|save_session', {
          payload: serialized,
        })
      );
    }
  } catch {
    // Rust AuthManager / localStorage already persists session on desktop
  }
}

async function loadAndroidEncryptedSession(): Promise<PersistedSession | null> {
  if (!isTauriRuntime()) return null;
  try {
    const rawFromCommand = await invokeTauri<string | null>('load_persisted_session').catch(
      () => null
    );
    let rawJson = rawFromCommand;
    if (!rawJson) {
      const pluginRes = await invokeTauri<{ found?: boolean; payload?: string }>(
        'plugin:sentra-vpn|load_session'
      ).catch(() => null);
      if (pluginRes?.found && pluginRes.payload) {
        rawJson = pluginRes.payload;
      }
    }
    if (rawJson) {
      const parsed = JSON.parse(rawJson) as Partial<PersistedSession>;
      if (parsed.subscription_token) {
        return {
          auth_token: parsed.auth_token || parsed.subscription_token,
          subscription_token: parsed.subscription_token,
          connect_code: parsed.connect_code ?? null,
          plan_tier: parsed.plan_tier,
          username: parsed.username || '',
          tier: parsed.tier || '',
          expires_at: parsed.expires_at ?? null,
        };
      }
    }
  } catch {
    // ignore on desktop
  }
  return null;
}

async function fetchBackendJson<T>(
  path: string,
  options?: RequestInit & { timeoutMs?: number }
): Promise<T> {
  let lastError = 'امکان برقراری ارتباط با سرور مرکزی سنترا وجود ندارد.';
  const timeoutMs = options?.timeoutMs ?? 10000;
  const isCredentialAuthPath =
    path.startsWith('/api/auth/') ||
    path.startsWith('/api/v1/auth/login') ||
    path.startsWith('/api/v1/auth/register') ||
    path.startsWith('/api/v1/auth/code-login') ||
    path.startsWith('/api/v1/auth/exchange-code');

  const tryUrls = async (
    urls: string[]
  ): Promise<{ ok: true; value: T } | { ok: false; shouldRecover: boolean }> => {
    let networkFailure = false;
    for (let idx = 0; idx < urls.length; idx += 1) {
      const baseUrl = urls[idx]!;
      const url = baseUrl ? `${baseUrl.replace(/\/$/, '')}${path}` : path;
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), timeoutMs);
      try {
        const response = await fetch(url, {
          ...options,
          signal: controller.signal,
          headers: {
            'Content-Type': 'application/json',
            ...buildClientCompatibilityHeaders(SENTRA_CLIENT_VERSION),
            ...(options?.headers || {}),
          },
        });
        clearTimeout(timer);

        if (response.status === 401 || response.status === 403) {
          let detail = isCredentialAuthPath
            ? 'نام کاربری یا رمز عبور اشتباه است.'
            : 'نشست کاربری منقضی یا لغو شده است. لطفاً دوباره وارد شوید.';
          let errCode = '';
          try {
            const errJson = (await response.json()) as {
              error?: string;
              message?: string;
              code?: string;
            };
            if (errJson.error || errJson.message) {
              detail = errJson.error || errJson.message || detail;
            }
            if (typeof errJson.code === 'string') {
              errCode = errJson.code;
            }
          } catch {
            // keep default message
          }
          const isOwnershipError =
            response.status === 403 && errCode === 'DEVICE_OWNERSHIP_MISMATCH';
          throw new ApiRequestError(
            isCredentialAuthPath || isOwnershipError ? detail : `AUTH_EXPIRED:${detail}`,
            {
              status: response.status,
              code: errCode || (isCredentialAuthPath ? undefined : 'AUTH_EXPIRED'),
            }
          );
        }

        const text = await response.text();
        let parsed: Record<string, unknown> = {};
        try {
          parsed = text ? (JSON.parse(text) as Record<string, unknown>) : {};
        } catch {
          parsed = {};
        }

        if (!response.ok) {
          const msg =
            (typeof parsed.error === 'string' && parsed.error) ||
            (typeof parsed.message === 'string' && parsed.message) ||
            translateNetworkErrorToPersian(null, response.status);
          const errCode = typeof parsed.code === 'string' ? parsed.code : undefined;
          if (shouldFailoverHttpStatus(response.status)) {
            networkFailure = true;
            lastError = msg;
            void reportClientError({
              moduleOrFile: 'sentra-client/src/services/api.ts',
              actionOrRoute: `${options?.method || 'GET'} ${path}`,
              error: new Error(msg),
              context: { http_status: response.status },
            });
            if (idx + 1 < urls.length) {
              await sleepMs(computeExponentialBackoffWithJitterMs(idx));
            }
            continue;
          }
          throw new ApiRequestError(msg, { status: response.status, code: errCode });
        }

        if (baseUrl) markBackendUrlWorking(baseUrl);
        return { ok: true, value: parsed as T };
      } catch (err) {
        clearTimeout(timer);
        if (err instanceof ApiRequestError) {
          throw err;
        }
        const message = err instanceof Error ? err.message : String(err);
        if (message.startsWith('AUTH_EXPIRED:')) {
          throw err;
        }
        // If server responded with a clear application error (not a network/abort error), throw immediately
        if (
          !message.includes('Failed to fetch') &&
          !message.includes('AbortError') &&
          !message.includes('aborted') &&
          !message.includes('Timeout') &&
          !message.includes('NetworkError') &&
          !message.includes('Load failed')
        ) {
          throw new Error(translateNetworkErrorToPersian(err));
        }
        networkFailure = true;
        lastError = translateNetworkErrorToPersian(err);
        if (idx + 1 < urls.length) {
          await sleepMs(computeExponentialBackoffWithJitterMs(idx));
        }
      }
    }
    return { ok: false, shouldRecover: networkFailure };
  };

  const initialUrls = getActiveBackendUrls();
  const firstAttempt = await tryUrls(initialUrls);
  if (firstAttempt.ok) return firstAttempt.value;

  // Anti-censorship recovery: if all known endpoints are blocked/unreachable or rate-limited,
  // refresh endpoints.json from GitHub Raw, then also try secondary Worker domains.
  if (firstAttempt.shouldRecover) {
    const refreshed = await refreshDynamicEndpoints(true);
    const secondary = getSecondaryFallbackUrls();
    const newlyDiscovered = [...refreshed, ...secondary].filter(
      (u, pos, arr) => !initialUrls.includes(u) && arr.indexOf(u) === pos
    );
    if (newlyDiscovered.length > 0) {
      const retryAttempt = await tryUrls(newlyDiscovered);
      if (retryAttempt.ok) return retryAttempt.value;
    }
  }

  throw new ApiRequestError(lastError, { status: 0, code: 'NETWORK_UNREACHABLE' });
}

async function fetchBackendConfigWithEtag(
  path: string,
  options: RequestInit & { timeoutMs?: number },
  cachedEtag: string | null
): Promise<{ notModified: true; etag: string | null } | { notModified: false; data: Record<string, unknown>; etag: string | null }> {
  let lastError = 'امکان برقراری ارتباط با سرور مرکزی سنترا وجود ندارد.';
  const timeoutMs = options.timeoutMs ?? 12000;

  const tryConfigUrls = async (
    urls: string[]
  ): Promise<
    | { ok: true; result: { notModified: true; etag: string | null } | { notModified: false; data: Record<string, unknown>; etag: string | null } }
    | { ok: false; shouldRecover: boolean }
  > => {
    let networkFailure = false;
    for (let idx = 0; idx < urls.length; idx += 1) {
      const baseUrl = urls[idx]!;
      const url = baseUrl ? `${baseUrl.replace(/\/$/, '')}${path}` : path;
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), timeoutMs);
      try {
        const headers: Record<string, string> = {
          'Content-Type': 'application/json',
          ...buildClientCompatibilityHeaders(SENTRA_CLIENT_VERSION),
          ...((options.headers as Record<string, string>) || {}),
        };
        if (cachedEtag) {
          headers['If-None-Match'] = cachedEtag;
        }

        const response = await fetch(url, {
          ...options,
          signal: controller.signal,
          headers,
        });
        clearTimeout(timer);

        if (response.status === 304) {
          if (baseUrl) markBackendUrlWorking(baseUrl);
          return {
            ok: true,
            result: {
              notModified: true,
              etag: response.headers.get('ETag') || cachedEtag,
            },
          };
        }

        if (response.status === 401 || response.status === 403) {
          let detail = 'نشست کاربری منقضی یا لغو شده است. لطفاً دوباره وارد شوید.';
          try {
            const errJson = (await response.json()) as { error?: string; message?: string };
            if (errJson.error || errJson.message) {
              detail = errJson.error || errJson.message || detail;
            }
          } catch {
            // keep default message
          }
          throw new Error(`AUTH_EXPIRED:${detail}`);
        }

        const text = await response.text();
        let parsed: Record<string, unknown> = {};
        try {
          parsed = text ? (JSON.parse(text) as Record<string, unknown>) : {};
        } catch {
          parsed = {};
        }

        if (!response.ok) {
          const msg =
            (typeof parsed.error === 'string' && parsed.error) ||
            (typeof parsed.message === 'string' && parsed.message) ||
            translateNetworkErrorToPersian(null, response.status);
          if (shouldFailoverHttpStatus(response.status)) {
            networkFailure = true;
            lastError = msg;
            void reportClientError({
              moduleOrFile: 'sentra-client/src/services/api.ts',
              actionOrRoute: `${options.method || 'GET'} ${path}`,
              error: new Error(msg),
              context: { http_status: response.status },
            });
            if (idx + 1 < urls.length) {
              await sleepMs(computeExponentialBackoffWithJitterMs(idx));
            }
            continue;
          }
          throw new Error(msg);
        }

        if (baseUrl) markBackendUrlWorking(baseUrl);
        return {
          ok: true,
          result: {
            notModified: false,
            data: parsed,
            etag: response.headers.get('ETag'),
          },
        };
      } catch (err) {
        clearTimeout(timer);
        const message = err instanceof Error ? err.message : String(err);
        if (message.startsWith('AUTH_EXPIRED:')) {
          throw err;
        }
        if (
          !message.includes('Failed to fetch') &&
          !message.includes('AbortError') &&
          !message.includes('aborted') &&
          !message.includes('Timeout') &&
          !message.includes('NetworkError') &&
          !message.includes('Load failed')
        ) {
          throw new Error(translateNetworkErrorToPersian(err));
        }
        networkFailure = true;
        lastError = translateNetworkErrorToPersian(err);
        if (idx + 1 < urls.length) {
          await sleepMs(computeExponentialBackoffWithJitterMs(idx));
        }
      }
    }
    return { ok: false, shouldRecover: networkFailure };
  };

  const initialUrls = getActiveBackendUrls();
  const firstAttempt = await tryConfigUrls(initialUrls);
  if (firstAttempt.ok) return firstAttempt.result;

  if (firstAttempt.shouldRecover) {
    const refreshed = await refreshDynamicEndpoints(true);
    const secondary = getSecondaryFallbackUrls();
    const newlyDiscovered = [...refreshed, ...secondary].filter(
      (u, pos, arr) => !initialUrls.includes(u) && arr.indexOf(u) === pos
    );
    if (newlyDiscovered.length > 0) {
      const retryAttempt = await tryConfigUrls(newlyDiscovered);
      if (retryAttempt.ok) return retryAttempt.result;
    }
  }

  throw new Error(lastError);
}

/**
 * Fetches the public active nodes pool with multi-tier resilience:
 * 1. Ordered primary/manifest Worker endpoints (`/nodes`)
 * 2. Secondary Worker origin (`sentra-core.kziepr.workers.dev`)
 * 3. Static CDN/GitHub `nodes-snapshot.json`
 * 4. Offline `localStorage` fallback
 */
export async function fetchPublicNodesSnapshotWithFailover(): Promise<PublicNodesPoolResponse> {
  const compatHeaders = buildClientCompatibilityHeaders(SENTRA_CLIENT_VERSION);
  const workerUrls = getOrderedNodeFailoverUrls();
  const secondarySet = new Set(getSecondaryFallbackUrls());

  for (let idx = 0; idx < workerUrls.length; idx += 1) {
    const baseUrl = workerUrls[idx]!;
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 7000);
    try {
      const resp = await fetch(`${baseUrl}/nodes`, {
        method: 'GET',
        headers: {
          Accept: 'application/json',
          ...compatHeaders,
        },
        signal: controller.signal,
      });
      clearTimeout(timer);
      if (resp.ok) {
        const data = (await resp.json()) as {
          nodes?: LiveOutboundNode[];
          outbounds?: LiveOutboundNode[];
          updated_at?: string;
        };
        const rawList = Array.isArray(data.nodes)
          ? data.nodes
          : Array.isArray(data.outbounds)
          ? data.outbounds
          : [];
        const nodes = filterNodesBySupportedProtocols(rawList);
        if (nodes.length > 0) {
          markBackendUrlWorking(baseUrl);
          saveOfflinePublicNodesCache(nodes);
          return {
            nodes,
            source: secondarySet.has(baseUrl) ? 'secondary' : 'worker',
            updatedAt: data.updated_at,
          };
        }
      } else if (shouldFailoverHttpStatus(resp.status) && idx + 1 < workerUrls.length) {
        await sleepMs(computeExponentialBackoffWithJitterMs(idx));
      }
    } catch {
      clearTimeout(timer);
      if (idx + 1 < workerUrls.length) {
        await sleepMs(computeExponentialBackoffWithJitterMs(idx));
      }
    }
  }

  for (const snapshotUrl of getStaticNodesSnapshotUrls()) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 7000);
    try {
      const resp = await fetch(snapshotUrl, {
        method: 'GET',
        headers: { Accept: 'application/json' },
        signal: controller.signal,
      });
      clearTimeout(timer);
      if (resp.ok) {
        const data = (await resp.json()) as {
          nodes?: LiveOutboundNode[];
          updated_at?: string;
        };
        const nodes = filterNodesBySupportedProtocols(
          Array.isArray(data.nodes) ? data.nodes : []
        );
        if (nodes.length > 0) {
          saveOfflinePublicNodesCache(nodes);
          return {
            nodes,
            source: 'static_snapshot',
            updatedAt: data.updated_at,
          };
        }
      }
    } catch {
      clearTimeout(timer);
    }
  }

  const offline = loadOfflinePublicNodesCache();
  if (offline) {
    return {
      nodes: offline.nodes,
      source: 'offline_cache',
      updatedAt: offline.updatedAt,
    };
  }

  return { nodes: [], source: 'offline_cache' };
}

/**
 * Fetches and validates a sing-box 1.14+ configuration exclusively from
 * POST /api/v1/client/config with X-Sentra-Client header, ETag / 304 Not Modified,
 * and local device cache for offline resilience. Public /sub/* endpoints are disabled.
 */
export async function fetchSingboxClientConfig(
  token: string,
  mode: ConnectionModeId = 'web_browsing',
  locationCode?: string,
  connectCode?: string | null,
  options?: { bypassIranSites?: boolean }
): Promise<Record<string, unknown>> {
  const cached = loadCachedSingboxConfig(token, mode, locationCode);
  const cachedProfile = loadCachedProfileV1();
  const persisted = loadLocalSession();
  const rawEffectiveCode = connectCode ?? persisted?.connect_code ?? null;
  const normalizedCode = normalizeSubscriptionCode(rawEffectiveCode);
  const effectiveConnectCode = /^\d{8}$/.test(normalizedCode) ? normalizedCode : null;

  const deviceMeta = await resolveClientDeviceMetadata();

  try {
    const res = await fetchBackendConfigWithEtag(
      '/api/v1/client/config',
      {
        method: 'POST',
        headers: {
          'X-Subscription-Token': token,
          ...buildDeviceHeaders(deviceMeta),
          ...(effectiveConnectCode ? { 'X-Connect-Code': effectiveConnectCode } : {}),
        },
        body: JSON.stringify({
          token,
          ...(effectiveConnectCode ? { connect_code: effectiveConnectCode } : {}),
          mode,
          device_id: deviceMeta.device_id,
          device_name: deviceMeta.device_name,
          os: deviceMeta.os,
          app_version: deviceMeta.app_version,
          ...(locationCode && locationCode !== 'auto' ? { location_code: locationCode } : {}),
        }),
        timeoutMs: 12000,
      },
      cached?.etag ?? null
    );
    if (res.notModified && cached?.config) {
      return cached.config;
    }
    if (res.notModified) {
      throw new Error('پیکربندی کش‌شده روی دستگاه یافت نشد.');
    }
    const extracted = extractSingboxConfig(res.data);
    const serverIspProfile =
      res.data &&
      typeof res.data === 'object' &&
      !Array.isArray(res.data) &&
      (res.data as Record<string, unknown>).isp_profile &&
      typeof (res.data as Record<string, unknown>).isp_profile === 'object'
        ? ((res.data as Record<string, unknown>).isp_profile as import('../../../shared/iranIsps.js').IranIspProfile)
        : cachedProfile?.ispProfile ?? null;
    const validated = validateSingbox114Config(extracted, {
      ispProfile: serverIspProfile,
      applyHysteresis: true,
      bypassIranSites: options?.bypassIranSites ?? true,
    });
    if (!validated.valid) {
      const err = new Error(validated.errors[0] || 'پیکربندی دریافتی با sing-box 1.14+ سازگار نیست.');
      void reportClientError({
        moduleOrFile: 'sentra-client/src/services/api.ts',
        actionOrRoute: 'fetchSingboxClientConfig',
        error: err,
        context: { mode, location_code: locationCode || 'auto', validation_errors: validated.errors },
        subscriptionToken: token,
      });
      throw err;
    }
    saveCachedSingboxConfig(token, mode, locationCode, validated.config, res.etag);
    saveCachedProfileV1({
      singboxConfig: validated.config,
      ...(serverIspProfile ? { ispProfile: serverIspProfile } : {}),
      lastWorkingEndpoint: resolveActiveApiBaseUrl(),
    });
    return validated.config;
  } catch (primaryErr) {
    const msg = primaryErr instanceof Error ? primaryErr.message : String(primaryErr);
    if (!msg.startsWith('AUTH_EXPIRED:')) {
      if (cached?.config) {
        return cached.config;
      }
      if (cachedProfile?.singboxConfig) {
        return cachedProfile.singboxConfig;
      }
    }
    throw primaryErr;
  }
}

export async function restorePersistedSession(): Promise<PersistedSession | null> {
  if (isTauriRuntime()) {
    try {
      const state = await invokeTauri<{
        is_authenticated?: boolean;
        auth_token?: string | null;
        subscription_token?: string | null;
        connect_code?: string | null;
        plan_tier?: string | null;
        username?: string;
        tier?: string;
        expires_at?: string | null;
      }>('get_client_state');

      if (state?.is_authenticated && state.subscription_token) {
        const session: PersistedSession = {
          auth_token: state.auth_token || state.subscription_token,
          subscription_token: state.subscription_token,
          connect_code: state.connect_code ?? null,
          plan_tier: state.plan_tier ?? undefined,
          username: state.username || '',
          tier: state.tier || '',
          expires_at: state.expires_at ?? null,
        };
        saveLocalSession(session);
        return session;
      }
    } catch {
      // fall through to encrypted prefs / localStorage
    }

    const encrypted = await loadAndroidEncryptedSession();
    if (encrypted) {
      saveLocalSession(encrypted);
      return encrypted;
    }
  }

  return loadLocalSession();
}

export async function loginWithCredentials(
  username: string,
  password: string
): Promise<PersistedSession> {
  if (isTauriRuntime()) {
    const state = await invokeTauri<{
      auth_token?: string | null;
      subscription_token?: string | null;
      connect_code?: string | null;
      plan_tier?: string | null;
      username?: string;
      tier?: string;
      expires_at?: string | null;
    }>('login_with_credentials', { username, password });

    if (!state.subscription_token) {
      throw new Error('توکن احراز هویت از سرور دریافت نشد.');
    }
    const session: PersistedSession = {
      auth_token: state.auth_token || state.subscription_token,
      subscription_token: state.subscription_token,
      connect_code: state.connect_code ?? null,
      plan_tier: state.plan_tier ?? undefined,
      username: state.username || username,
      tier: state.tier || '',
      expires_at: state.expires_at ?? null,
    };
    saveLocalSession(session);
    await saveAndroidEncryptedSession(session);
    return session;
  }

  const deviceMeta = await resolveClientDeviceMetadata();
  const data = await fetchBackendJson<RawAuthApiResponse>('/api/v1/auth/login', {
    method: 'POST',
    headers: buildDeviceHeaders(deviceMeta),
    body: JSON.stringify({
      username,
      password,
      device_id: deviceMeta.device_id,
      device_identifier: deviceMeta.device_id,
      device_name: deviceMeta.device_name,
      os: deviceMeta.os,
      platform: deviceMeta.platform,
      ...(deviceMeta.user_agent ? { user_agent: deviceMeta.user_agent } : {}),
      app_version: deviceMeta.app_version,
      client_version: deviceMeta.app_version,
    }),
  });

  const session = parseAuthSessionResponse(data, username);
  if (!session) {
    throw new Error('پاسخ ورود از سرور فاقد توکن معتبر است.');
  }
  saveLocalSession(session);
  return session;
}

export async function registerWithCredentials(
  username: string,
  password: string,
  confirmPassword: string = password,
  email?: string
): Promise<PersistedSession> {
  const cleanEmail = email?.trim() || undefined;
  if (isTauriRuntime()) {
    const state = await invokeTauri<{
      auth_token?: string | null;
      subscription_token?: string | null;
      connect_code?: string | null;
      plan_tier?: string | null;
      username?: string;
      tier?: string;
      expires_at?: string | null;
    }>('register_with_credentials', {
      username,
      password,
      confirmPassword,
      email: cleanEmail ?? null,
    });

    if (!state.subscription_token) {
      throw new Error('ثبت‌نام انجام شد اما توکن نشست دریافت نشد.');
    }
    const session: PersistedSession = {
      auth_token: state.auth_token || state.subscription_token,
      subscription_token: state.subscription_token,
      connect_code: state.connect_code ?? null,
      plan_tier: state.plan_tier ?? 'free',
      username: state.username || username,
      tier: state.tier || '',
      expires_at: state.expires_at ?? null,
    };
    saveLocalSession(session);
    await saveAndroidEncryptedSession(session);
    return session;
  }

  const deviceMeta = await resolveClientDeviceMetadata();
  const data = await fetchBackendJson<RawAuthApiResponse>('/api/v1/auth/register', {
    method: 'POST',
    headers: buildDeviceHeaders(deviceMeta),
    body: JSON.stringify({
      username,
      password,
      confirmPassword,
      ...(cleanEmail ? { email: cleanEmail } : {}),
      device_id: deviceMeta.device_id,
      device_identifier: deviceMeta.device_id,
      device_name: deviceMeta.device_name,
      os: deviceMeta.os,
      app_version: deviceMeta.app_version,
      client_version: deviceMeta.app_version,
    }),
  });

  const session = parseAuthSessionResponse(data, username);
  if (!session) {
    throw new Error('پاسخ ثبت‌نام از سرور فاقد توکن معتبر است.');
  }
  saveLocalSession(session);
  return session;
}

export interface LoginOtpCodeOptions {
  onPending2fa?: (info: {
    pendingLoginId: string;
    expiresAt?: string;
    expiresInSeconds?: number;
    message?: string;
  }) => void;
  signal?: AbortSignal;
  pollIntervalMs?: number;
}

export async function loginWithOtpCode(
  code: string,
  options?: LoginOtpCodeOptions
): Promise<PersistedSession> {
  const normalizedCode = normalizeSubscriptionCode(code);
  if (!/^\d{8}$/.test(normalizedCode)) {
    throw new UserInputValidationError('کد اتصال باید دقیقاً ۸ رقم عددی باشد.');
  }

  if (isTauriRuntime()) {
    const state = await invokeTauri<{
      auth_token?: string | null;
      subscription_token?: string | null;
      connect_code?: string | null;
      plan_tier?: string | null;
      username?: string;
      tier?: string;
      expires_at?: string | null;
    }>('login_with_code', { code: normalizedCode });

    if (!state.subscription_token) {
      throw new Error('ورود با کد ناموفق بود.');
    }
    const stateCode = normalizeSubscriptionCode(state.connect_code);
    const session: PersistedSession = {
      auth_token: state.auth_token || state.subscription_token,
      subscription_token: state.subscription_token,
      connect_code: /^\d{8}$/.test(stateCode) ? stateCode : normalizedCode,
      plan_tier: state.plan_tier ?? undefined,
      username: state.username || '',
      tier: state.tier || '',
      expires_at: state.expires_at ?? null,
    };
    saveLocalSession(session);
    await saveAndroidEncryptedSession(session);
    return session;
  }

  const deviceMeta = await resolveClientDeviceMetadata();
  let authData = await fetchBackendJson<RawAuthApiResponse>('/api/auth/login', {
    method: 'POST',
    headers: buildDeviceHeaders(deviceMeta),
    body: JSON.stringify({
      connect_code: normalizedCode,
      code: normalizedCode,
      device_id: deviceMeta.device_id,
      device_identifier: deviceMeta.device_id,
      device_name: deviceMeta.device_name,
      os: deviceMeta.os,
      platform: deviceMeta.platform,
      ...(deviceMeta.user_agent ? { user_agent: deviceMeta.user_agent } : {}),
      app_version: deviceMeta.app_version,
      client_version: deviceMeta.app_version,
    }),
  });

  if (authData?.requires_2fa && authData.pending_login_id) {
    const pendingId = authData.pending_login_id;
    const expiresInSec = Number(authData.expires_in_seconds || 120);
    const pollIntervalMs = Math.max(50, options?.pollIntervalMs ?? 2000);
    const deadlineMs = Date.now() + Math.max(30, expiresInSec + 5) * 1000;

    options?.onPending2fa?.({
      pendingLoginId: pendingId,
      expiresAt: authData.expires_at ?? undefined,
      expiresInSeconds: expiresInSec,
      message: authData.message,
    });

    while (Date.now() < deadlineMs) {
      if (options?.signal?.aborted) {
        throw new Error('ورود لغو شد.');
      }
      await new Promise<void>((resolve, reject) => {
        const timer = setTimeout(() => {
          options?.signal?.removeEventListener('abort', onAbort);
          resolve();
        }, pollIntervalMs);
        const onAbort = () => {
          clearTimeout(timer);
          reject(new Error('ورود لغو شد.'));
        };
        if (options?.signal) {
          options.signal.addEventListener('abort', onAbort, { once: true });
        }
      });

      const pollData = await fetchBackendJson<RawAuthApiResponse>(
        `/api/v1/auth/login-status?id=${encodeURIComponent(pendingId)}`,
        {
          method: 'GET',
          headers: buildDeviceHeaders(deviceMeta),
        }
      );

      if (pollData.status === 'approved') {
        authData = pollData;
        break;
      }
      if (pollData.status === 'denied') {
        throw new Error(
          pollData.error || pollData.message || 'درخواست ورود توسط مالک اشتراک در تلگرام رد شد.'
        );
      }
      if (pollData.status === 'expired') {
        throw new Error(
          pollData.error ||
            pollData.message ||
            'مهلت تأیید دو مرحله‌ای تلگرام به پایان رسید. لطفاً دوباره وارد شوید.'
        );
      }
    }

    if (authData?.requires_2fa && authData.status !== 'approved') {
      throw new Error('مهلت تأیید دو مرحله‌ای تلگرام به پایان رسید. لطفاً دوباره وارد شوید.');
    }
  }

  const session = parseAuthSessionResponse(authData);
  if (!session) {
    throw new Error('کد اتصال ۸ رقمی واردشده معتبر نیست.');
  }
  const respCode = normalizeSubscriptionCode(session.connect_code);
  const withCode: PersistedSession = {
    ...session,
    connect_code: /^\d{8}$/.test(respCode) ? respCode : normalizedCode,
  };
  saveLocalSession(withCode);
  return withCode;
}

interface CachedEtagEntry<T> {
  etag: string | null;
  nodesRev?: string | null;
  accountRev?: number | null;
  data: T;
}

const clientBootstrapEtagCache = new Map<string, CachedEtagEntry<BootstrapResponse>>();
const unifiedBootstrapEtagCache = new Map<string, CachedEtagEntry<UnifiedBootstrapResponse>>();

export interface UnifiedBootstrapResponse {
  success: boolean;
  auth_source?: 'guest' | 'telegram_miniapp' | 'client_token' | 'connect_code';
  nodes_rev?: string;
  healthy_count?: number;
  latest_app?: {
    platform: 'android' | 'windows' | 'all';
    version: string;
    download_url: string;
    release_url: string;
    portable_zip_url?: string;
    android?: { version: string; download_url: string };
    windows?: { version: string; download_url: string; portable_zip_url: string };
  };
  notice?: string | null;
  account?: {
    account_rev: number;
    tier: string;
    plan_tier: 'free' | 'pro' | 'flow_plus';
    plan_label: string;
    status: string;
    is_active?: boolean;
    connect_code: string | null;
    expires_at: string;
    max_concurrent_devices: number;
    has_used_special_trial: boolean;
    user: {
      id: number;
      user_uuid: string;
      telegram_id: number | null;
      first_name: string;
      last_name: string;
      username: string | null;
      email: string | null;
      has_password: boolean;
      role: string;
    };
    usage: {
      web: { used_bytes: number; limit_bytes: number; unlimited: boolean };
      download: { used_bytes: number; limit_bytes: number; unlimited: boolean };
      special: { used_bytes: number; limit_bytes: number; unlimited: boolean };
      total?: {
        used_bytes: number;
        quota_bytes: number;
        remaining_bytes: number;
        quota_exceeded?: boolean;
      };
    };
  } | null;
  sync: {
    nodes_rev: string;
    account_rev: number | null;
    app_version: string;
    etag: string;
    snapshot_source: string;
    updated_at: string;
  };
  user?: {
    id: number;
    user_uuid: string;
    telegram_id: number | null;
    first_name: string;
    last_name: string;
    username: string | null;
    email: string | null;
    has_password: boolean;
    role: string;
  };
  subscription?: {
    tier: string;
    plan_tier: 'free' | 'pro' | 'flow_plus';
    plan_label: string;
    status: string;
    connect_code: string | null;
    account_rev: number;
    expires_at: string;
    max_concurrent_devices: number;
    has_used_special_trial: boolean;
  };
  traffic?: {
    web: { used_bytes: number; limit_bytes: number; unlimited: boolean };
    download: { used_bytes: number; limit_bytes: number; unlimited: boolean };
    special: { used_bytes: number; limit_bytes: number; unlimited: boolean };
    total?: {
      used_bytes: number;
      quota_bytes: number;
      remaining_bytes: number;
      quota_exceeded?: boolean;
    };
  };
  used_bytes?: number;
  quota_bytes?: number;
  remaining_bytes?: number;
  quota_exceeded?: boolean;
  servers: {
    online_nodes: number;
    healthy_count?: number;
    countries_count: number;
    has_active_gaming: boolean;
    checked_at: string;
  };
  nodes_snapshot?: {
    nodes_rev: string;
    updated_at: string;
    tier: 'free' | 'pro' | 'special';
    node_count: number;
    nodes: Array<Record<string, unknown>>;
    singbox_config: Record<string, unknown>;
  };
  downloads: {
    latest_version: string;
    release_url: string;
    android_apk: string;
    android_version: string;
    windows_exe: string;
    windows_version: string;
    windows_portable_zip: string;
  };
}

export async function logoutSession(): Promise<void> {
  const previous = loadLocalSession();
  clientBootstrapEtagCache.clear();
  unifiedBootstrapEtagCache.clear();
  clearBootstrapSyncCache();
  saveLocalSession(null);
  await saveAndroidEncryptedSession(null);
  await clearOfflineConfigCache(previous?.subscription_token ?? null);
  if (typeof caches !== 'undefined') {
    try {
      const cacheKeys = typeof caches.keys === 'function' ? await caches.keys() : [];
      await Promise.all(cacheKeys.map((cacheKey) => caches.delete(cacheKey)));
    } catch {
      // CacheStorage may be restricted or unavailable
    }
  }
  if (isTauriRuntime()) {
    try {
      await invokeTauri('logout');
    } catch {
      // already cleared locally
    }
  }
}

function extractUnifiedNodesRev(payload: UnifiedBootstrapResponse | null | undefined): string | null {
  const rev = payload?.nodes_rev || payload?.sync?.nodes_rev || payload?.nodes_snapshot?.nodes_rev;
  return typeof rev === 'string' && rev.trim() ? rev.trim() : null;
}

function extractUnifiedAccountRev(
  payload: UnifiedBootstrapResponse | null | undefined
): number | null {
  const raw =
    payload?.account?.account_rev ??
    payload?.sync?.account_rev ??
    payload?.subscription?.account_rev ??
    null;
  return typeof raw === 'number' && Number.isFinite(raw) && raw > 0 ? Math.floor(raw) : null;
}

export async function fetchUnifiedBootstrap(
  token?: string | null,
  connectCode?: string | null,
  platform?: 'android' | 'windows'
): Promise<{
  data: UnifiedBootstrapResponse;
  notModified: boolean;
  nodesChanged: boolean;
  accountChanged: boolean;
  accountRev: number | null;
  etag: string | null;
}> {
  const cleanToken = (token || '').trim();
  const normalizedCode = normalizeSubscriptionCode(connectCode);
  const cleanCode = /^\d{8}$/.test(normalizedCode) ? normalizedCode : '';
  const cacheKey = cleanToken
    ? `tok:${cleanToken}:${platform || 'all'}`
    : cleanCode
    ? `code:${cleanCode}:${platform || 'all'}`
    : `guest:${platform || 'all'}`;

  let cached = unifiedBootstrapEtagCache.get(cacheKey) || null;
  if (!cached) {
    const persisted = loadBootstrapSyncCache<UnifiedBootstrapResponse>(cacheKey);
    if (persisted) {
      cached = {
        etag: persisted.etag,
        nodesRev: persisted.nodesRev,
        accountRev: persisted.accountRev,
        data: persisted.data,
      };
      unifiedBootstrapEtagCache.set(cacheKey, cached);
    }
  }

  const queryPath = platform
    ? `/api/v1/bootstrap?platform=${encodeURIComponent(platform)}`
    : '/api/v1/bootstrap';
  const deviceMeta = await resolveClientDeviceMetadata();
  const headers = {
    ...buildBootstrapSyncHeaders({
      token: cleanToken || null,
      connectCode: cleanCode || null,
      deviceId: deviceMeta.device_id,
    }),
    ...buildDeviceHeaders(deviceMeta),
  };

  const res = await fetchBackendConfigWithEtag(
    queryPath,
    { method: 'GET', headers },
    cached?.etag ?? null
  );

  if (res.notModified && cached) {
    const nextEtag = res.etag ?? cached.etag;
    const cachedAccountRev = cached.accountRev ?? extractUnifiedAccountRev(cached.data);
    if (nextEtag !== cached.etag) {
      const updated = { ...cached, etag: nextEtag, accountRev: cachedAccountRev };
      unifiedBootstrapEtagCache.set(cacheKey, updated);
      saveBootstrapSyncCache(cacheKey, {
        etag: nextEtag,
        nodesRev: updated.nodesRev ?? extractUnifiedNodesRev(updated.data),
        accountRev: cachedAccountRev,
        data: updated.data,
      });
    }
    return {
      data: cached.data,
      notModified: true,
      nodesChanged: false,
      accountChanged: false,
      accountRev: cachedAccountRev,
      etag: nextEtag,
    };
  }

  if (res.notModified) {
    // Fallback if server returned 304 without local cache
    const fresh = await fetchBackendConfigWithEtag(
      queryPath,
      { method: 'GET', headers },
      null
    );
    if (fresh.notModified) {
      throw new Error('پاسخ نامعتبر از سرور دریافت شد.');
    }
    const parsed = fresh.data as unknown as UnifiedBootstrapResponse;
    const nextNodesRev = extractUnifiedNodesRev(parsed);
    const nextAccountRev = extractUnifiedAccountRev(parsed);
    const nextEtag = fresh.etag ?? parsed.sync?.etag ?? null;
    unifiedBootstrapEtagCache.set(cacheKey, {
      etag: nextEtag,
      nodesRev: nextNodesRev,
      accountRev: nextAccountRev,
      data: parsed,
    });
    saveBootstrapSyncCache(cacheKey, {
      etag: nextEtag,
      nodesRev: nextNodesRev,
      accountRev: nextAccountRev,
      data: parsed,
    });
    return {
      data: parsed,
      notModified: false,
      nodesChanged: true,
      accountChanged: nextAccountRev !== null,
      accountRev: nextAccountRev,
      etag: nextEtag,
    };
  }

  const parsed = res.data as unknown as UnifiedBootstrapResponse;
  const previousNodesRev = cached?.nodesRev ?? extractUnifiedNodesRev(cached?.data);
  const nextNodesRev = extractUnifiedNodesRev(parsed);
  const previousAccountRev = cached?.accountRev ?? extractUnifiedAccountRev(cached?.data);
  const nextAccountRev = extractUnifiedAccountRev(parsed);
  const actions = decideBootstrapSyncActions({
    status: 200,
    previousNodesRev,
    nextNodesRev,
    previousAccountRev,
    nextAccountRev,
    hasCachedNodes: Boolean(cached),
  });
  const nextEtag = res.etag ?? parsed.sync?.etag ?? null;
  unifiedBootstrapEtagCache.set(cacheKey, {
    etag: nextEtag,
    nodesRev: nextNodesRev,
    accountRev: nextAccountRev,
    data: parsed,
  });
  saveBootstrapSyncCache(cacheKey, {
    etag: nextEtag,
    nodesRev: nextNodesRev,
    accountRev: nextAccountRev,
    data: parsed,
  });
  return {
    data: parsed,
    notModified: false,
    nodesChanged: actions.shouldDownloadNodes,
    accountChanged: actions.shouldRefreshAccount,
    accountRev: nextAccountRev,
    etag: nextEtag,
  };
}

function mergeUnifiedMetadataIntoBootstrap(
  base: BootstrapResponse,
  unified: UnifiedBootstrapResponse
): BootstrapResponse {
  const acct = unified.account;
  const sub = unified.subscription;
  const traffic = acct?.usage || unified.traffic;
  const usr = acct?.user || unified.user;
  const nextAccountRev = extractUnifiedAccountRev(unified);
  const nextPlanTier = acct?.plan_tier || sub?.plan_tier || base.subscription.plan_tier || 'free';
  const nextExpiresAt = acct?.expires_at || sub?.expires_at || base.subscription.expires_at;
  const expiresMs = Date.parse(nextExpiresAt);
  const nextRemainingDays = Number.isFinite(expiresMs)
    ? Math.max(0, Math.ceil((expiresMs - Date.now()) / (24 * 60 * 60 * 1000)))
    : base.subscription.remaining_days;

  const MIB = 1024 * 1024;
  const updatedModes = traffic
    ? base.modes.map((mode) => {
        if (mode.id === 'web_browsing') {
          const usedMb = Math.round(traffic.web.used_bytes / MIB);
          const limitMb = traffic.web.unlimited ? 0 : Math.round(traffic.web.limit_bytes / MIB);
          const remainingMb = traffic.web.unlimited ? 0 : Math.max(0, limitMb - usedMb);
          return {
            ...mode,
            status: !traffic.web.unlimited && limitMb > 0 && usedMb >= limitMb ? 'depleted' : 'active',
            daily_limit_mb: limitMb,
            used_today_mb: usedMb,
            remaining_today_mb: remainingMb,
          };
        }
        if (mode.id === 'download') {
          const usedMb = Math.round(traffic.download.used_bytes / MIB);
          const limitMb = traffic.download.unlimited
            ? 0
            : Math.round(traffic.download.limit_bytes / MIB);
          const remainingMb = traffic.download.unlimited ? 0 : Math.max(0, limitMb - usedMb);
          return {
            ...mode,
            status:
              !traffic.download.unlimited && limitMb > 0 && usedMb >= limitMb ? 'depleted' : 'active',
            daily_limit_mb: limitMb,
            used_today_mb: usedMb,
            remaining_today_mb: remainingMb,
          };
        }
        if (mode.id === 'static_ip' || mode.id === 'gaming') {
          const usedMb = Math.round(traffic.special.used_bytes / MIB);
          const limitMb = Math.round(traffic.special.limit_bytes / MIB);
          const remainingMb = Math.max(0, limitMb - usedMb);
          const nextStatus =
            mode.id === 'gaming' && mode.status === 'coming_soon'
              ? 'coming_soon'
              : limitMb <= 0 && nextPlanTier === 'free'
              ? 'locked'
              : limitMb > 0 && usedMb >= limitMb
              ? 'depleted'
              : 'active';
          return {
            ...mode,
            status: nextStatus,
            daily_limit_mb: limitMb,
            used_today_mb: usedMb,
            remaining_today_mb: remainingMb,
          };
        }
        return mode;
      })
    : base.modes;

  return {
    ...base,
    server_time: unified.sync?.updated_at || base.server_time,
    latest_app: unified.latest_app ?? base.latest_app,
    user: usr
      ? {
          ...base.user,
          username: usr.username ?? base.user.username,
          first_name: usr.first_name ?? base.user.first_name,
          telegram_id: usr.telegram_id ?? base.user.telegram_id,
          role: usr.role || base.user.role,
          status:
            acct?.is_active === false ? 'disabled' : base.user.status,
        }
      : base.user,
    subscription:
      acct || sub
        ? {
            ...base.subscription,
            tier: acct?.tier || sub?.tier || base.subscription.tier,
            plan_tier: nextPlanTier,
            connect_code:
              acct?.connect_code ?? sub?.connect_code ?? base.subscription.connect_code,
            account_rev: nextAccountRev ?? base.subscription.account_rev,
            status: acct?.status || sub?.status || base.subscription.status,
            expires_at: nextExpiresAt,
            remaining_days: nextRemainingDays,
            max_concurrent_devices:
              acct?.max_concurrent_devices ??
              sub?.max_concurrent_devices ??
              base.subscription.max_concurrent_devices,
            has_used_special_trial:
              acct?.has_used_special_trial ??
              sub?.has_used_special_trial ??
              base.subscription.has_used_special_trial,
            ...(traffic
              ? resolveSubscriptionQuotaMetrics({
                  used_bytes: unified.used_bytes ?? traffic.total?.used_bytes ?? null,
                  quota_bytes: unified.quota_bytes ?? traffic.total?.quota_bytes ?? null,
                  remaining_bytes:
                    unified.remaining_bytes ?? traffic.total?.remaining_bytes ?? null,
                  quota_exceeded: unified.quota_exceeded ?? traffic.total?.quota_exceeded ?? null,
                  fallback_used_bytes: base.subscription.used_bytes,
                  fallback_quota_bytes:
                    base.subscription.quota_bytes ?? base.subscription.traffic_limit_bytes,
                  fallback_remaining_bytes: base.subscription.remaining_bytes,
                  fallback_quota_exceeded: base.subscription.quota_exceeded,
                })
              : {}),
            ...(traffic
              ? {
                  web_used_bytes: traffic.web.used_bytes,
                  download_used_bytes: traffic.download.used_bytes,
                  special_used_bytes: traffic.special.used_bytes,
                  special_quota_bytes: traffic.special.limit_bytes,
                  web_browsing_used_mb: Math.round(traffic.web.used_bytes / MIB),
                  download_used_mb: Math.round(traffic.download.used_bytes / MIB),
                  static_ip_used_mb: Math.round(traffic.special.used_bytes / MIB),
                }
              : {}),
          }
        : base.subscription,
    modes: updatedModes,
  };
}

export async function fetchBootstrap(
  token: string,
  options?: { forceRefresh?: boolean }
): Promise<BootstrapResponse> {
  const forceRefresh = Boolean(options?.forceRefresh);
  let raw: BootstrapResponse;
  const deviceMeta = await resolveClientDeviceMetadata();
  if (forceRefresh) {
    clientBootstrapEtagCache.delete(token);
    unifiedBootstrapEtagCache.clear();
  }
  const cachedEntry = forceRefresh ? null : clientBootstrapEtagCache.get(token) || null;
  const persistedOfflineBootstrap = cachedEntry?.data || loadCachedBootstrapSnapshot(token)?.data || null;

  const fetchFullClientBootstrapHttp = async (bypassClientEtag = false): Promise<BootstrapResponse> => {
    const endpoint =
      bypassClientEtag || forceRefresh
        ? `/api/v1/client/bootstrap?_t=${Date.now()}`
        : '/api/v1/client/bootstrap';
    const res = await fetchBackendConfigWithEtag(
      endpoint,
      {
        method: 'GET',
        ...(bypassClientEtag || forceRefresh ? { cache: 'no-store' as RequestCache } : {}),
        headers: {
          'X-Subscription-Token': token,
          ...buildDeviceHeaders(deviceMeta),
        },
      },
      bypassClientEtag || forceRefresh ? null : cachedEntry?.etag ?? null
    );
    if (res.notModified && cachedEntry) {
      return cachedEntry.data;
    }
    if (res.notModified && persistedOfflineBootstrap) {
      return persistedOfflineBootstrap;
    }
    if (res.notModified) {
      const fresh = await fetchBackendJson<BootstrapResponse>('/api/v1/client/bootstrap', {
        cache: 'no-store',
        headers: {
          'X-Subscription-Token': token,
          ...buildDeviceHeaders(deviceMeta),
        },
      });
      clientBootstrapEtagCache.set(token, { etag: null, data: fresh });
      return fresh;
    }
    const parsed = res.data as unknown as BootstrapResponse;
    clientBootstrapEtagCache.set(token, { etag: res.etag, data: parsed });
    return parsed;
  };

  const fetchHttpWithEtag = async (): Promise<BootstrapResponse> => {
    if (forceRefresh) {
      return fetchFullClientBootstrapHttp(true);
    }

    const persistedSession = loadLocalSession();
    let shouldBypassClientEtag = false;
    let latestAppFromUnified: LatestAppInfo | undefined;
    try {
      const unified = await fetchUnifiedBootstrap(
        token,
        persistedSession?.connect_code ?? null,
        detectClientPlatform()
      );
      latestAppFromUnified = unified.data.latest_app;
      const hasCachedNodes = Boolean(
        persistedOfflineBootstrap && persistedOfflineBootstrap.outbounds.length > 0
      );

      // 304 Not Modified: reuse local cache with zero extra downloads or processing
      if (unified.notModified && persistedOfflineBootstrap) {
        const hydrated = latestAppFromUnified
          ? { ...persistedOfflineBootstrap, latest_app: latestAppFromUnified }
          : persistedOfflineBootstrap;
        clientBootstrapEtagCache.set(token, {
          etag: cachedEntry?.etag ?? null,
          data: hydrated,
        });
        return hydrated;
      }

      const nextPlanTier =
        unified.data.account?.plan_tier || unified.data.subscription?.plan_tier || null;
      const prevPlanTier = persistedOfflineBootstrap?.subscription?.plan_tier || null;
      const planTierChanged = Boolean(nextPlanTier && prevPlanTier && nextPlanTier !== prevPlanTier);

      // 200 OK with unchanged nodes_rev & same plan_tier: immediately apply updated account_rev metadata (plan limits, quotas, profile) without re-downloading node list
      if (
        !unified.notModified &&
        !unified.nodesChanged &&
        !planTierChanged &&
        hasCachedNodes &&
        persistedOfflineBootstrap
      ) {
        const merged = mergeUnifiedMetadataIntoBootstrap(persistedOfflineBootstrap, unified.data);
        clientBootstrapEtagCache.set(token, {
          etag: cachedEntry?.etag ?? null,
          data: merged,
        });
        return merged;
      }

      // If nodes_rev changed or account plan tier changed (e.g. Free -> Pro/Flow+), bypass stale client ETag to get fresh plan limits & tier servers immediately
      if (unified.nodesChanged || unified.accountChanged || planTierChanged) {
        shouldBypassClientEtag = true;
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      if (msg.startsWith('AUTH_EXPIRED:')) {
        throw err;
      }
      // Fall through to full /api/v1/client/bootstrap if /api/v1/bootstrap is unavailable
    }

    const full = await fetchFullClientBootstrapHttp(shouldBypassClientEtag);
    return latestAppFromUnified && !full.latest_app
      ? { ...full, latest_app: latestAppFromUnified }
      : full;
  };

  if (isTauriRuntime() && !forceRefresh) {
    try {
      raw = await invokeTauri<BootstrapResponse>('fetch_client_bootstrap');
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      if (msg.startsWith('AUTH_EXPIRED:')) {
        clientBootstrapEtagCache.delete(token);
        saveLocalSession(null);
        await saveAndroidEncryptedSession(null);
        throw new Error(msg);
      }
      // Fallback to direct HTTP with ETag/304 if backend state wasn't hydrated yet
      raw = await fetchHttpWithEtag();
    }
  } else {
    raw = await fetchHttpWithEtag();
  }

  // Keep persisted local/Android session in sync with live subscription tier/expiry/username (e.g. Telegram upgrades)
  const existing = loadLocalSession();
  if (existing && existing.subscription_token === token && raw.subscription) {
    const refreshed: PersistedSession = {
      ...existing,
      connect_code: raw.subscription.connect_code ?? existing.connect_code ?? null,
      plan_tier: raw.subscription.plan_tier ?? existing.plan_tier,
      username: raw.user?.username || raw.user?.first_name || existing.username,
      tier: raw.subscription.tier || existing.tier,
      expires_at: raw.subscription.expires_at ?? existing.expires_at,
    };
    if (
      refreshed.username !== existing.username ||
      refreshed.tier !== existing.tier ||
      refreshed.expires_at !== existing.expires_at ||
      refreshed.connect_code !== existing.connect_code ||
      refreshed.plan_tier !== existing.plan_tier
    ) {
      saveLocalSession(refreshed);
      void saveAndroidEncryptedSession(refreshed);
    }
  }

  const normalizedBootstrap: BootstrapResponse = {
    ...raw,
    modes: raw.modes || [],
    outbounds: filterNodesBySupportedProtocols(raw.outbounds || []),
    devices: raw.devices || [],
  };

  if (normalizedBootstrap.outbounds.length > 0) {
    saveCachedProfileV1({
      outbounds: normalizedBootstrap.outbounds,
      lastWorkingEndpoint: resolveActiveApiBaseUrl(),
    });
  }

  return normalizedBootstrap;
}

export async function fetchClientSyncState(token: string): Promise<SyncedClientState> {
  if (isTauriRuntime()) {
    try {
      const res = await invokeTauri<SyncedClientState>('fetch_client_state_from_server');
      return {
        personal_configs: Array.isArray(res?.personal_configs) ? res.personal_configs : [],
        preferences: res?.preferences || {},
        updated_at: res?.updated_at ?? null,
      };
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      if (msg.startsWith('AUTH_EXPIRED:')) throw new Error(msg);
      // fall through to HTTP
    }
  }

  const syncDeviceMeta = await resolveClientDeviceMetadata();
  const res = await fetchBackendJson<SyncedClientState>('/api/v1/client/sync-state', {
    headers: {
      'X-Subscription-Token': token,
      ...buildDeviceHeaders(syncDeviceMeta),
    },
  });
  return {
    personal_configs: Array.isArray(res?.personal_configs) ? res.personal_configs : [],
    preferences: res?.preferences || {},
    updated_at: res?.updated_at ?? null,
  };
}

export async function pushClientSyncState(
  token: string,
  payload: {
    personal_configs?: PersonalConfigItem[];
    preferences?: SyncedClientPreferences;
  }
): Promise<SyncedClientState> {
  if (isTauriRuntime()) {
    try {
      const res = await invokeTauri<SyncedClientState>('sync_client_state_to_server', {
        payload,
      });
      return {
        personal_configs: Array.isArray(res?.personal_configs) ? res.personal_configs : [],
        preferences: res?.preferences || {},
        updated_at: res?.updated_at ?? null,
      };
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      if (msg.startsWith('AUTH_EXPIRED:')) throw new Error(msg);
      // fall through to HTTP
    }
  }

  const pushDeviceMeta = await resolveClientDeviceMetadata();
  const res = await fetchBackendJson<SyncedClientState>('/api/v1/client/sync-state', {
    method: 'PUT',
    headers: {
      'X-Subscription-Token': token,
      ...buildDeviceHeaders(pushDeviceMeta),
    },
    body: JSON.stringify(payload),
  });
  return {
    personal_configs: Array.isArray(res?.personal_configs) ? res.personal_configs : [],
    preferences: res?.preferences || {},
    updated_at: res?.updated_at ?? null,
  };
}

export async function sendUsageHeartbeat(
  token: string,
  payload: {
    mode?: ConnectionModeId;
    delta_upload_bytes: number;
    delta_download_bytes: number;
  }
): Promise<HeartbeatVerdictResponse> {
  if (isTauriRuntime()) {
    try {
      return await invokeTauri<HeartbeatVerdictResponse>('report_usage_heartbeat', {
        mode: payload.mode ?? null,
        deltaUploadBytes: Math.max(0, Math.round(payload.delta_upload_bytes)),
        deltaDownloadBytes: Math.max(0, Math.round(payload.delta_download_bytes)),
      });
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      if (msg.startsWith('AUTH_EXPIRED:')) throw new Error(msg);
      // fall through to HTTP
    }
  }

  const hbDeviceMeta = await resolveClientDeviceMetadata();
  return fetchBackendJson<HeartbeatVerdictResponse>('/api/v1/client/heartbeat', {
    method: 'POST',
    headers: {
      'X-Subscription-Token': token,
      ...buildDeviceHeaders(hbDeviceMeta),
    },
    body: JSON.stringify({
      device_id: hbDeviceMeta.device_id,
      device_name: hbDeviceMeta.device_name,
      app_version: hbDeviceMeta.app_version,
      mode: payload.mode || 'web_browsing',
      delta_upload_bytes: Math.max(0, Math.round(payload.delta_upload_bytes)),
      delta_download_bytes: Math.max(0, Math.round(payload.delta_download_bytes)),
    }),
  });
}

export async function donateOutboundToServer(
  token: string,
  payload: { uri: string; name?: string; note?: string }
): Promise<{ success: boolean; id?: number; latency_ms?: number; message?: string }> {
  if (isTauriRuntime()) {
    try {
      return await invokeTauri<{ success: boolean; id?: number; latency_ms?: number; message?: string }>(
        'donate_user_outbound',
        {
          uri: payload.uri,
          name: payload.name || null,
          note: payload.note || null,
        }
      );
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      if (!msg.includes('ابتدا وارد')) {
        throw err;
      }
    }
  }

  return fetchBackendJson<{ success: boolean; id?: number; latency_ms?: number; message?: string }>(
    '/api/v1/client/outbounds/donate',
    {
      method: 'POST',
      headers: { 'X-Subscription-Token': token },
      body: JSON.stringify({
        uri: payload.uri,
        name: payload.name || undefined,
        note: payload.note || undefined,
      }),
      timeoutMs: 15000,
    }
  );
}

export async function addEcosystemOutboundToServer(
  token: string,
  payload: { uri: string; name?: string; note?: string }
): Promise<{ success: boolean; id?: number; is_official?: boolean; status?: string; message?: string }> {
  return fetchBackendJson<{
    success: boolean;
    id?: number;
    is_official?: boolean;
    status?: string;
    message?: string;
  }>('/api/v1/client/outbounds/add', {
    method: 'POST',
    headers: { 'X-Subscription-Token': token },
    body: JSON.stringify({
      uri: payload.uri,
      name: payload.name || undefined,
      note: payload.note || undefined,
    }),
    timeoutMs: 15000,
  });
}

export async function fetchMyDonations(token: string): Promise<DonatedOutboundRecord[]> {
  let res: { donations?: DonatedOutboundRecord[] };
  if (isTauriRuntime()) {
    try {
      res = await invokeTauri<{ donations?: DonatedOutboundRecord[] }>('get_my_donated_outbounds');
      return res.donations || [];
    } catch {
      // fall through to HTTP
    }
  }

  res = await fetchBackendJson<{ donations?: DonatedOutboundRecord[] }>(
    '/api/v1/client/outbounds/my-donations',
    {
      headers: { 'X-Subscription-Token': token },
    }
  );
  return res.donations || [];
}

export async function pingServerNode(host: string, port: number): Promise<number | null> {
  if (!host) return null;
  if (isTauriRuntime()) {
    try {
      const ms = await invokeTauri<number>('ping_server_node', { host, port });
      return ms > 0 ? ms : null;
    } catch {
      return null;
    }
  }

  // Browsers cannot open raw TCP/UDP proxy sockets; web mode uses Core-verified latency metadata.
  return null;
}

export async function setActiveOutboundNative(
  outboundId: string | null,
  personalUri: string | null
): Promise<void> {
  if (!isTauriRuntime()) return;
  try {
    await invokeTauri('set_selected_outbound', {
      outboundId,
      personalUri,
    });
  } catch {
    // ignore outside desktop
  }
}

export async function setConnectionModeNative(mode: ConnectionModeId): Promise<void> {
  if (!isTauriRuntime()) return;
  await invokeTauri('set_connection_mode', { mode });
}

export async function setRoutingModeNative(routingMode: RoutingMode): Promise<void> {
  if (!isTauriRuntime()) return;
  await invokeTauri('set_routing_mode', { routingMode });
}

export async function setSplitTunnelingNative(enabled: boolean): Promise<void> {
  if (!isTauriRuntime()) return;
  await invokeTauri('toggle_split_tunneling', { enabled });
}

export async function setKillSwitchNative(enabled: boolean): Promise<void> {
  if (!isTauriRuntime()) return;
  await invokeTauri('toggle_kill_switch', { enabled });
}

export async function setAutoReconnectNative(enabled: boolean): Promise<void> {
  if (!isTauriRuntime()) return;
  await invokeTauri('set_auto_reconnect', { enabled });
}

export async function setUseWarpNative(enabled: boolean): Promise<void> {
  if (!isTauriRuntime()) return;
  await invokeTauri('set_use_warp', { enabled });
}

/**
 * Resolves the effective 8-digit subscription code before `connect_vpn`:
 * 1. If a non-empty code was explicitly provided, normalizes Persian/Arabic digits &
 *    strips formatting, throwing a `UserInputValidationError` (handled UI feedback,
 *    never sent to Sentry) if it is not 8 digits.
 * 2. If no code was passed, falls back to the authenticated user's persisted
 *    `connect_code` from local session or native restored session state.
 */
export async function resolveAuthenticatedConnectCode(
  explicitCode?: string | null
): Promise<string | null> {
  if (typeof explicitCode === 'string' && explicitCode.trim().length > 0) {
    const normalized = normalizeSubscriptionCode(explicitCode);
    if (!/^\d{8}$/.test(normalized)) {
      throw new UserInputValidationError('کد اتصال باید دقیقاً ۸ رقم عددی باشد.');
    }
    return normalized;
  }

  const localSession = loadLocalSession();
  const localNormalized = normalizeSubscriptionCode(localSession?.connect_code);
  if (/^\d{8}$/.test(localNormalized)) {
    return localNormalized;
  }

  const restored = await restorePersistedSession();
  const restoredNormalized = normalizeSubscriptionCode(restored?.connect_code);
  if (/^\d{8}$/.test(restoredNormalized)) {
    return restoredNormalized;
  }

  return null;
}

export async function connectVpnNative(code?: string | null): Promise<void> {
  if (!isTauriRuntime()) {
    throw new Error(
      'تونل بومی VPN فقط در نسخه نصبی ویندوز یا اندروید اپلیکیشن Sentra Connect در دسترس است.'
    );
  }

  // Validate explicit input or hydrate authenticated user's saved 8-digit code before invoking native core
  const resolvedCode = await resolveAuthenticatedConnectCode(code);

  try {
    await invokeTauri(
      'connect_vpn',
      resolvedCode ? { connectCode: resolvedCode } : undefined
    );
  } catch (err) {
    if (!isUserInputValidationError(err)) {
      void reportClientError({
        moduleOrFile: 'sentra-client/src/services/api.ts',
        actionOrRoute: 'invoke(connect_vpn)',
        error: err,
      });
    }
    throw err;
  }
}

export async function reconnectVpnNative(reason: 'network_switch' | 'device_wake'): Promise<void> {
  if (!isTauriRuntime()) return;
  try {
    await invokeTauri('reconnect_vpn', { reason });
  } catch (err) {
    void reportClientError({
      moduleOrFile: 'sentra-client/src/services/api.ts',
      actionOrRoute: `invoke(reconnect_vpn:${reason})`,
      error: err,
      context: { reason },
    });
    throw err;
  }
}

/**
 * Fire-and-forget lightweight telemetry when a node times out or fails handshake.
 * Enforces a local 15-minute cooldown per nodeId so retries never spam the Worker,
 * and silently swallows all errors so users are never interrupted.
 */
export function reportNodeFailure(
  nodeId: string | number,
  errorCode: string,
  options?: {
    latencyMs?: number;
    networkType?: string;
    connectCode?: string | null;
  }
): Promise<boolean> {
  const numericId = parseServerNodeId(nodeId);
  const sanitizedCode = String(errorCode || '')
    .trim()
    .replace(/[^A-Za-z0-9_.:-]/g, '')
    .slice(0, 64);

  if (numericId === null || !sanitizedCode) {
    return Promise.resolve(false);
  }
  if (!shouldReportNodeFailure(numericId)) {
    return Promise.resolve(false);
  }

  // Record cooldown immediately before async dispatch to coalesce concurrent retries
  markNodeFailureReported(numericId);

  const persisted = loadLocalSession();
  const normalizedCode = normalizeSubscriptionCode(options?.connectCode ?? persisted?.connect_code);
  const effectiveConnectCode = /^\d{8}$/.test(normalizedCode) ? normalizedCode : null;
  const navConn =
    typeof navigator !== 'undefined'
      ? (navigator as Navigator & { connection?: { type?: string; effectiveType?: string } }).connection
      : undefined;
  const networkType =
    (options?.networkType || navConn?.type || navConn?.effectiveType || '').trim().slice(0, 32) ||
    undefined;

  const payload: Record<string, unknown> = {
    node_id: numericId,
    error_code: sanitizedCode,
  };
  if (typeof options?.latencyMs === 'number' && Number.isFinite(options.latencyMs) && options.latencyMs >= 0) {
    payload.latency_ms = Math.round(options.latencyMs);
  }
  if (networkType) {
    payload.network_type = networkType;
  }

  const baseUrl = getActiveBackendUrls()[0] ?? '';
  const url = baseUrl ? `${baseUrl.replace(/\/$/, '')}/api/v1/telemetry/node-report` : '/api/v1/telemetry/node-report';

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 4000);

  return fetch(url, {
    method: 'POST',
    keepalive: true,
    signal: controller.signal,
    headers: {
      'Content-Type': 'application/json',
      ...buildClientCompatibilityHeaders(SENTRA_CLIENT_VERSION),
      ...(effectiveConnectCode ? { 'X-Connect-Code': effectiveConnectCode } : {}),
      ...(persisted?.subscription_token
        ? { 'X-Subscription-Token': persisted.subscription_token }
        : {}),
    },
    body: JSON.stringify(payload),
  })
    .then((res) => res.ok || res.status === 202)
    .catch(() => false)
    .finally(() => {
      clearTimeout(timer);
    });
}

export async function getBatteryOptimizationStatusNative(): Promise<BatteryOptimizationStatus> {
  if (!isTauriRuntime()) {
    return { isAndroid: false, isOptimized: false, canOpenSettings: false };
  }
  try {
    const res = await invokeTauri<Partial<BatteryOptimizationStatus>>(
      'get_battery_optimization_status'
    );
    return {
      isAndroid: Boolean(res?.isAndroid),
      isOptimized: Boolean(res?.isOptimized),
      canOpenSettings: Boolean(res?.canOpenSettings),
    };
  } catch {
    return { isAndroid: false, isOptimized: false, canOpenSettings: false };
  }
}

export async function openBatteryOptimizationSettingsNative(): Promise<boolean> {
  if (!isTauriRuntime()) return false;
  return invokeTauri<boolean>('open_battery_optimization_settings');
}

export async function disconnectVpnNative(): Promise<void> {
  if (!isTauriRuntime()) return;
  await invokeTauri('disconnect_vpn');
}

export interface SingboxHealthResult {
  ok: boolean;
  available: boolean;
  webPreview?: boolean;
  version: string | null;
  binaryPath?: string | null;
  message?: string;
}

export async function checkSingboxHealthNative(): Promise<SingboxHealthResult> {
  if (!isTauriRuntime()) {
    return {
      ok: true,
      available: false,
      webPreview: true,
      version: null,
      message: 'web_preview',
    };
  }
  try {
    const res = await invokeTauri<Partial<SingboxHealthResult>>('check_singbox_health');
    return {
      ok: Boolean(res?.ok),
      available: Boolean(res?.available ?? res?.ok),
      version: typeof res?.version === 'string' && res.version.trim() ? res.version.trim() : null,
      binaryPath: typeof res?.binaryPath === 'string' ? res.binaryPath : null,
      message: typeof res?.message === 'string' ? res.message : undefined,
    };
  } catch (err) {
    return {
      ok: false,
      available: false,
      version: null,
      message: err instanceof Error ? err.message : String(err),
    };
  }
}

export interface ConnectionDoctorReport {
  checkedAt: string;
  internet: {
    ok: boolean;
    latencyMs: number | null;
  };
  api: {
    ok: boolean;
    latencyMs: number | null;
    status?: number;
  };
  core: SingboxHealthResult;
  nodes: {
    ok: boolean;
    webVerified?: boolean;
    testedCount: number;
    reachableCount: number;
    bestName: string | null;
    bestLatencyMs: number | null;
  };
}

async function probeUrlLatency(url: string, timeoutMs: number, noCorsFallback = false): Promise<number | null> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  const start = performance.now();
  try {
    const resp = await fetch(url, {
      method: 'GET',
      cache: 'no-store',
      signal: controller.signal,
      ...(noCorsFallback ? { mode: 'no-cors' as RequestMode } : {}),
    });
    clearTimeout(timer);
    if (noCorsFallback || resp.ok || resp.status < 500) {
      return Math.max(1, Math.round(performance.now() - start));
    }
    return null;
  } catch {
    clearTimeout(timer);
    return null;
  }
}

export async function runConnectionDoctorChecks(
  outbounds: readonly LiveOutboundNode[]
): Promise<ConnectionDoctorReport> {
  const internetPromise = (async () => {
    const primary = await probeUrlLatency('https://1.1.1.1/cdn-cgi/trace', 4000, !isTauriRuntime());
    if (primary !== null) return { ok: true, latencyMs: primary };
    const secondary = await probeUrlLatency(
      'https://dns.google/resolve?name=cloudflare.com',
      4000,
      !isTauriRuntime()
    );
    return secondary !== null
      ? { ok: true, latencyMs: secondary }
      : { ok: false, latencyMs: null };
  })();

  const apiPromise = (async () => {
    for (const baseUrl of getActiveBackendUrls()) {
      const target = baseUrl ? `${baseUrl.replace(/\/$/, '')}/api/v1/bootstrap` : '/api/v1/bootstrap';
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 6000);
      const start = performance.now();
      try {
        const resp = await fetch(target, {
          method: 'GET',
          cache: 'no-store',
          signal: controller.signal,
          headers: { 'X-Sentra-Client': SENTRA_CLIENT_HEADER_VALUE },
        });
        clearTimeout(timer);
        if (resp.ok || resp.status === 304) {
          return {
            ok: true,
            latencyMs: Math.max(1, Math.round(performance.now() - start)),
            status: resp.status,
          };
        }
      } catch {
        clearTimeout(timer);
      }
    }
    return { ok: false, latencyMs: null };
  })();

  const corePromise = checkSingboxHealthNative();

  const nodesPromise = (async () => {
    const onlineNodes = outbounds.filter(
      (node) => node.is_online !== false && Boolean(node.server_address)
    );
    if (!isTauriRuntime()) {
      if (onlineNodes.length === 0) {
        return {
          ok: false,
          webVerified: true,
          testedCount: 0,
          reachableCount: 0,
          bestName: null,
          bestLatencyMs: null,
        };
      }
      const verified = onlineNodes
        .filter(
          (node) =>
            typeof node.latency_ms === 'number' &&
            Number.isFinite(node.latency_ms) &&
            node.latency_ms > 0
        )
        .map((node) => ({ name: node.name, ms: Math.round(node.latency_ms) }))
        .sort((a, b) => a.ms - b.ms);
      const best = verified[0] ?? null;
      return {
        ok: verified.length > 0,
        webVerified: true,
        testedCount: onlineNodes.length,
        reachableCount: verified.length,
        bestName: best?.name ?? null,
        bestLatencyMs: best?.ms ?? null,
      };
    }

    const targets = onlineNodes.slice(0, 5);
    if (targets.length === 0) {
      return {
        ok: false,
        webVerified: false,
        testedCount: 0,
        reachableCount: 0,
        bestName: null,
        bestLatencyMs: null,
      };
    }

    const results = await Promise.all(
      targets.map(async (node) => ({
        name: node.name,
        ms: await pingServerNode(node.server_address, node.server_port),
      }))
    );

    const reachable = results.filter((r): r is { name: string; ms: number } => r.ms !== null && r.ms > 0);
    reachable.sort((a, b) => a.ms - b.ms);
    const best = reachable[0] ?? null;

    return {
      ok: reachable.length > 0,
      webVerified: false,
      testedCount: targets.length,
      reachableCount: reachable.length,
      bestName: best?.name ?? null,
      bestLatencyMs: best?.ms ?? null,
    };
  })();

  const [internet, api, core, nodes] = await Promise.all([
    internetPromise,
    apiPromise,
    corePromise,
    nodesPromise,
  ]);

  return {
    checkedAt: new Date().toISOString(),
    internet,
    api,
    core,
    nodes,
  };
}

export interface GithubReleaseUpdate {
  version: string;
  url: string;
  name?: string;
  changelogFa?: string;
  minRequiredVersion?: string;
  forceUpdate?: boolean;
  androidUrl?: string;
  windowsUrl?: string;
}

export interface AppUpdateProgress {
  platform: 'windows' | 'android' | string;
  stage: 'starting' | 'downloading' | 'installing' | 'restarting' | 'up_to_date' | 'error';
  percent: number;
  downloadedBytes?: number;
  totalBytes?: number;
}

const GITHUB_RELEASES_API =
  'https://api.github.com/repos/illidan904/SentraVpn/releases/latest';

export async function checkGithubLatestRelease(
  currentVersion: string
): Promise<GithubReleaseUpdate | null> {
  // 1. Primary OTA source: Sentra Core Worker `/api/v1/app/version` (with dynamic domain fallback)
  const tryVersionUrls = async (
    urls: string[]
  ): Promise<{ reached: true; update: GithubReleaseUpdate | null } | { reached: false }> => {
    for (const baseUrl of urls) {
      if (!baseUrl) continue;
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 5000);
      try {
        const resp = await fetch(`${baseUrl}/api/v1/app/version`, {
          headers: {
            Accept: 'application/json',
            ...buildClientCompatibilityHeaders(currentVersion),
          },
          cache: 'no-store',
          signal: controller.signal,
        });
        if (resp.ok) {
          markBackendUrlWorking(baseUrl);
          const data = (await resp.json()) as {
            version?: string;
            tag?: string;
            min_required_version?: string;
            changelog_fa?: string;
            release_url?: string;
            downloads?: {
              android?: string;
              windows?: string;
            };
          };
          const latestVer = normalizeVersion(data.version || data.tag || '');
          const minReq = normalizeVersion(data.min_required_version || '');
          if (latestVer && isNewerVersion(latestVer, currentVersion)) {
            const platform = detectClientPlatform();
            const androidUrl =
              data.downloads?.android || `${baseUrl}/api/v1/download/android`;
            const windowsUrl =
              data.downloads?.windows || `${baseUrl}/api/v1/download/windows`;
            const preferredUrl =
              platform === 'android'
                ? androidUrl
                : platform === 'windows'
                ? windowsUrl
                : data.release_url || windowsUrl;
            return {
              reached: true,
              update: {
                version: latestVer,
                url: preferredUrl,
                name: `SentraVPN v${latestVer}`,
                changelogFa: data.changelog_fa?.trim() || undefined,
                minRequiredVersion: minReq || undefined,
                forceUpdate: false,
                androidUrl,
                windowsUrl,
              },
            };
          }
          return { reached: true, update: null };
        }
      } catch {
        // Try next backup domain
      } finally {
        clearTimeout(timer);
      }
    }
    return { reached: false };
  };

  const initialUrls = getOrderedNodeFailoverUrls();
  const firstCheck = await tryVersionUrls(initialUrls);
  if (firstCheck.reached) return firstCheck.update;

  const refreshed = await refreshDynamicEndpoints(true);
  const newlyDiscovered = refreshed.filter((u) => !initialUrls.includes(u));
  if (newlyDiscovered.length > 0) {
    const retryCheck = await tryVersionUrls(newlyDiscovered);
    if (retryCheck.reached) return retryCheck.update;
  }

  // 2. Fallback: GitHub Releases latest API
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 5000);
  try {
    const resp = await fetch(GITHUB_RELEASES_API, {
      headers: { Accept: 'application/vnd.github+json' },
      cache: 'no-store',
      signal: controller.signal,
    });
    if (!resp.ok) return null;
    const data = (await resp.json()) as {
      tag_name?: string;
      html_url?: string;
      name?: string;
    };
    const tag = normalizeVersion(data.tag_name || '');
    const url = (data.html_url || '').trim();
    if (!tag || !url || !isSafeReleaseUrl(url)) return null;
    if (!isNewerVersion(tag, currentVersion)) return null;
    return {
      version: tag,
      url,
      name: data.name?.trim() || undefined,
    };
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}

export async function triggerSelfUpdate(
  fallbackUrl: string,
  onProgress?: (progress: AppUpdateProgress) => void
): Promise<{ mode: 'in_app' | 'browser'; message?: string }> {
  const platform = detectClientPlatform();
  if (!isTauriRuntime()) {
    await openExternalUrl(fallbackUrl);
    return { mode: 'browser' };
  }

  let unlistenMain: (() => void) | null = null;
  let unlistenApk: (() => void) | null = null;
  try {
    const listen = getTauriBridge().__TAURI__?.event?.listen;
    if (onProgress && listen) {
      const handlePayload = (payload: Record<string, unknown>) => {
        onProgress({
          platform: String(payload.platform || platform),
          stage: (payload.stage as AppUpdateProgress['stage']) || 'downloading',
          percent: Number(payload.percent ?? 0),
          downloadedBytes:
            typeof payload.downloaded_bytes === 'number'
              ? payload.downloaded_bytes
              : undefined,
          totalBytes:
            typeof payload.total_bytes === 'number' ? payload.total_bytes : undefined,
        });
      };
      unlistenMain = await listen<Record<string, unknown>>('app-update-progress', (ev) => {
        handlePayload(ev.payload || {});
      });
      unlistenApk = await listen<Record<string, unknown>>('apk-update-progress', (ev) => {
        handlePayload(ev.payload || {});
      });
    }

    if (platform === 'android') {
      onProgress?.({ platform: 'android', stage: 'starting', percent: 0 });
      await invokeTauri('download_and_install_android_apk', {
        url: fallbackUrl || `${resolveActiveApiBaseUrl()}/api/v1/download/android`,
      });
      return { mode: 'in_app' };
    }

    if (platform === 'windows') {
      onProgress?.({ platform: 'windows', stage: 'starting', percent: 0 });
      await invokeTauri('install_windows_update');
      return { mode: 'in_app' };
    }
  } catch {
    // Graceful fallback: if signed updater manifest isn't published yet or OS blocked install, open direct download URL
    await openExternalUrl(fallbackUrl);
    return { mode: 'browser' };
  } finally {
    unlistenMain?.();
    unlistenApk?.();
  }

  await openExternalUrl(fallbackUrl);
  return { mode: 'browser' };
}

export interface WebSubscriptionLinks {
  apiBaseUrl: string;
  connectCode: string | null;
  exportTier: 'lite' | 'pro' | 'flow_plus';
  iosProfileUrl: string | null;
  iosExportUrl: string | null;
  iosV2BoxSubUrl: string | null;
  v2boxImportUrl: string | null;
  hiddifyImportUrl: string | null;
  singboxImportUrl: string | null;
  iosConnectPageUrl: string | null;
  windowsDownloadUrl: string;
  androidDownloadUrl: string;
}

export function resolveWebSubscriptionLinks(options: {
  connectCode?: string | null;
  planTier?: string | null;
  apiBaseUrl?: string;
}): WebSubscriptionLinks {
  const base = (options.apiBaseUrl || resolveActiveApiBaseUrl() || DEFAULT_API_BASE_URL).replace(
    /\/+$/,
    ''
  );
  const normalizedCode = normalizeSubscriptionCode(options.connectCode);
  const validCode = /^\d{8}$/.test(normalizedCode) ? normalizedCode : null;
  const rawTier = (options.planTier || 'free').trim().toLowerCase();
  const exportTier: 'lite' | 'pro' | 'flow_plus' =
    rawTier === 'flow_plus' || rawTier === 'flow+'
      ? 'flow_plus'
      : rawTier === 'pro'
      ? 'pro'
      : 'lite';

  const iosProfileUrl = validCode ? `${base}/api/v1/ios/profile?code=${validCode}` : null;
  const iosExportUrl = validCode
    ? `${base}/api/v1/ios/export?code=${validCode}&tier=${exportTier}`
    : null;
  const iosV2BoxSubUrl = validCode
    ? `${base}/sub/${validCode}?platform=ios&client=v2box`
    : null;
  const v2boxImportUrl = iosV2BoxSubUrl
    ? `v2box://install-sub?url=${encodeURIComponent(iosV2BoxSubUrl)}&name=SentraVPN`
    : null;
  const hiddifyImportUrl = iosExportUrl ? `hiddify://import/${iosExportUrl}#SentraVPN` : null;
  const singboxImportUrl = iosExportUrl
    ? `sing-box://import-remote-profile?url=${iosExportUrl}#SentraVPN`
    : null;
  const iosConnectPageUrl = validCode
    ? `${base}/ios/connect?code=${validCode}&tier=${exportTier}`
    : null;

  return {
    apiBaseUrl: base,
    connectCode: validCode,
    exportTier,
    iosProfileUrl,
    iosExportUrl,
    iosV2BoxSubUrl,
    v2boxImportUrl,
    hiddifyImportUrl,
    singboxImportUrl,
    iosConnectPageUrl,
    windowsDownloadUrl: `${base}/api/v1/download/windows`,
    androidDownloadUrl: `${base}/api/v1/download/android`,
  };
}

export interface RemoveDeviceOptions {
  subscriptionCode?: string | null;
  authToken?: string | null;
}

export interface RemoveDeviceResult {
  success: boolean;
  removed_device_id?: string;
  active_count?: number;
  max_concurrent_devices?: number;
  devices?: UserDeviceItem[];
}

export async function removeUserDevice(
  token: string,
  deviceId: string,
  options?: RemoveDeviceOptions
): Promise<RemoveDeviceResult> {
  const persisted = loadLocalSession() || (await loadAndroidEncryptedSession());
  const effectiveSubToken = (token || persisted?.subscription_token || '').trim();
  const effectiveAuthToken = (
    options?.authToken ||
    persisted?.auth_token ||
    effectiveSubToken ||
    ''
  ).trim();
  const normalizedCode = normalizeSubscriptionCode(
    options?.subscriptionCode ?? persisted?.connect_code ?? ''
  );
  const effectiveSubCode = /^\d{8}$/.test(normalizedCode) ? normalizedCode : null;

  const invalidateCachedBootstrapAfterRemoval = () => {
    clientBootstrapEtagCache.clear();
    unifiedBootstrapEtagCache.clear();
    clearBootstrapSyncCache();
  };

  if (isTauriRuntime()) {
    try {
      const res = await invokeTauri<Partial<RemoveDeviceResult>>('remove_user_device', {
        deviceId,
        subscriptionCode: effectiveSubCode,
        authToken: effectiveAuthToken || null,
      });
      invalidateCachedBootstrapAfterRemoval();
      return {
        success: res?.success !== false,
        removed_device_id: res?.removed_device_id || deviceId,
        active_count: typeof res?.active_count === 'number' ? res.active_count : undefined,
        max_concurrent_devices:
          typeof res?.max_concurrent_devices === 'number'
            ? res.max_concurrent_devices
            : undefined,
        devices: Array.isArray(res?.devices) ? res.devices : undefined,
      };
    } catch (nativeErr) {
      const msg = nativeErr instanceof Error ? nativeErr.message : String(nativeErr || '');
      // If native state lacked persisted credentials, fall through to direct HTTP call with resolved credentials
      if (!msg.includes('کاربر وارد نشده است')) {
        throw nativeErr;
      }
    }
  }

  const headers: Record<string, string> = {};
  const bearerToken = effectiveAuthToken || effectiveSubToken;
  if (bearerToken) {
    headers.Authorization = `Bearer ${bearerToken}`;
  }
  if (effectiveSubToken) {
    headers['X-Subscription-Token'] = effectiveSubToken;
  }
  if (effectiveSubCode) {
    headers['X-Connect-Code'] = effectiveSubCode;
  }

  const payload: Record<string, unknown> = {
    device_id: deviceId,
    target_device_id: deviceId,
  };
  if (effectiveSubCode) {
    payload.subscription_code = effectiveSubCode;
    payload.connect_code = effectiveSubCode;
  }

  const res = await fetchBackendJson<RemoveDeviceResult>('/api/v1/client/devices/remove', {
    method: 'POST',
    headers,
    body: JSON.stringify(payload),
  });
  invalidateCachedBootstrapAfterRemoval();
  return res;
}

export async function cleanupLegacyDevices(
  token: string
): Promise<{ success: boolean; removed_count: number }> {
  const deviceMeta = await resolveClientDeviceMetadata();
  return fetchBackendJson<{ success: boolean; removed_count: number }>(
    '/api/v1/client/devices/cleanup-legacy',
    {
      method: 'POST',
      headers: {
        'X-Subscription-Token': token,
        ...buildDeviceHeaders(deviceMeta),
      },
      body: JSON.stringify({ device_id: deviceMeta.device_id }),
    }
  );
}

export async function requestTelegramLinkCode(token: string): Promise<string> {
  if (isTauriRuntime()) {
    return invokeTauri<string>('get_telegram_link_code');
  }
  const data = await fetchBackendJson<{ code?: string; link_code?: string }>(
    '/api/v1/auth/link-token',
    {
      method: 'POST',
      headers: { 'X-Subscription-Token': token },
    }
  );
  const code = data.code || data.link_code;
  if (!code) throw new Error('کد اتصال تلگرام از سرور دریافت نشد.');
  return code;
}

export interface RedeemLicenseResponse {
  success: boolean;
  plan_tier?: 'pro' | 'flow_plus' | string;
  plan_label?: string;
  duration_days?: number;
  expires_at?: string;
  account_rev?: number;
  message?: string;
}

export async function redeemLicenseKey(
  token: string,
  licenseKey: string
): Promise<RedeemLicenseResponse> {
  const cleanKey = licenseKey.trim().toUpperCase();
  const res = await fetchBackendJson<RedeemLicenseResponse>('/api/v1/license/redeem', {
    method: 'POST',
    headers: {
      'X-Subscription-Token': token,
      Authorization: `Bearer ${token}`,
    },
    body: JSON.stringify({ license_key: cleanKey }),
  });
  clientBootstrapEtagCache.clear();
  unifiedBootstrapEtagCache.clear();
  clearBootstrapSyncCache();
  return res;
}

export async function loadPersonalConfigs(): Promise<PersonalConfigItem[]> {
  if (isTauriRuntime()) {
    try {
      const json = await invokeTauri<string>('load_personal_configs');
      const parsed = JSON.parse(json) as PersonalConfigItem[];
      if (Array.isArray(parsed)) return parsed;
    } catch {
      // fallback to localStorage
    }
  }
  try {
    const raw = localStorage.getItem(PERSONAL_CONFIGS_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw) as PersonalConfigItem[];
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

export async function savePersonalConfigs(items: PersonalConfigItem[]): Promise<void> {
  const serialized = JSON.stringify(items);
  try {
    localStorage.setItem(PERSONAL_CONFIGS_KEY, serialized);
  } catch {
    // ignore storage errors
  }
  if (isTauriRuntime()) {
    try {
      await invokeTauri('save_personal_configs', { configsJson: serialized });
    } catch {
      // ignore if unavailable
    }
  }
}

export interface UsageSyncEventPayload {
  source?: string;
  used_bytes?: number;
  quota_bytes?: number;
  remaining_bytes?: number;
  quota_exceeded?: boolean;
  message?: string;
}

export async function subscribeNativeTelemetry(
  onTelemetry: (snap: TelemetrySnapshot) => void,
  onLog: (line: string) => void,
  onStatus?: (status: 'connected' | 'connecting' | 'disconnected' | 'error', error?: string) => void,
  onSubscriptionSynced?: (payload?: UsageSyncEventPayload) => void
): Promise<() => void> {
  if (!isTauriRuntime()) return () => {};
  const listen = getTauriBridge().__TAURI__?.event?.listen;
  if (!listen) return () => {};
  try {
    type RawTelemetryPayload = {
      download_speed_bps?: number;
      upload_speed_bps?: number;
      total_download_bytes?: number;
      total_upload_bytes?: number;
      ping_ms?: number | null;
      uptime_seconds?: number;
    };
    type RawLogPayload =
      | string
      | { timestamp?: string; level?: string; message?: string };
    type RawStatusPayload = {
      status?: string;
      message?: string | null;
      error?: string | null;
    };

    const handleTelemetry = (ev: { payload: RawTelemetryPayload }) => {
      const p = ev.payload || {};
      onTelemetry({
        download_speed_bps: p.download_speed_bps || 0,
        upload_speed_bps: p.upload_speed_bps || 0,
        total_download_bytes: p.total_download_bytes || 0,
        total_upload_bytes: p.total_upload_bytes || 0,
        ping_ms: p.ping_ms && p.ping_ms > 0 ? p.ping_ms : null,
        uptime_seconds: p.uptime_seconds || 0,
      });
    };

    const handleLog = (ev: { payload: RawLogPayload }) => {
      if (typeof ev.payload === 'string') {
        onLog(ev.payload);
      } else if (ev.payload && typeof ev.payload.message === 'string') {
        const prefix = ev.payload.level ? `[${ev.payload.level}] ` : '';
        onLog(`${prefix}${ev.payload.message}`);
      }
    };

    const handleStatus = (ev: { payload: RawStatusPayload }) => {
      if (!onStatus) return;
      const raw = (ev.payload?.status || '').toLowerCase();
      const errText = ev.payload?.error || ev.payload?.message || undefined;
      if (raw === 'connected') onStatus('connected');
      else if (raw === 'connecting') onStatus('connecting');
      else if (raw === 'error') {
        if (errText) {
          void reportClientError({
            moduleOrFile: 'sentra-client/src/services/api.ts',
            actionOrRoute: 'tauri:connection-status-changed',
            error: new Error(errText),
            context: { native_status: raw },
          });
        }
        onStatus('error', errText);
      } else if (raw === 'disconnected') onStatus('disconnected', errText);
    };

    const handleSubscriptionSynced = (ev: { payload?: UsageSyncEventPayload }) => {
      if (onSubscriptionSynced) {
        onSubscriptionSynced(ev?.payload);
      }
    };

    const handleQuotaExceeded = (ev: { payload?: UsageSyncEventPayload }) => {
      if (onSubscriptionSynced) {
        onSubscriptionSynced({ ...(ev?.payload || {}), quota_exceeded: true });
      }
    };

    const unlisten1 = await listen<RawTelemetryPayload>('vpn-telemetry', handleTelemetry);
    const unlisten2 = await listen<RawTelemetryPayload>('telemetry-speed', handleTelemetry);
    const unlisten3 = await listen<RawLogPayload>('vpn-log', handleLog);
    const unlisten4 = await listen<RawLogPayload>('telemetry-log', handleLog);
    const unlisten5 = await listen<RawStatusPayload>('connection-status-changed', handleStatus);
    const unlisten6 = await listen<UsageSyncEventPayload>('subscription-synced', handleSubscriptionSynced);
    const unlisten7 = await listen<UsageSyncEventPayload>('quota-exceeded', handleQuotaExceeded);

    return () => {
      unlisten1();
      unlisten2();
      unlisten3();
      unlisten4();
      unlisten5();
      unlisten6();
      unlisten7();
    };
  } catch {
    return () => {};
  }
}

export async function checkSitePing(rawUrl: string): Promise<SitePingResult> {
  const normalized = normalizeSitePingUrl(rawUrl);
  if (!normalized.ok) {
    return {
      url: rawUrl,
      ok: false,
      status_code: null,
      latency_ms: null,
      category: 'unreachable',
      message: normalized.error,
    };
  }

  const targetUrl = normalized.url;

  if (isTauriRuntime()) {
    try {
      const res = await invokeTauri<SitePingResult>('check_site_ping', { url: targetUrl });
      return res;
    } catch {
      return {
        url: targetUrl,
        ok: false,
        status_code: null,
        latency_ms: null,
        category: 'unreachable',
        message: 'عدم دسترسی / تایم‌اوت',
      };
    }
  }

  // Browser preview fallback (6s timeout)
  const startedAt = typeof performance !== 'undefined' ? performance.now() : Date.now();
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 6000);
  try {
    const resp = await fetch(targetUrl, {
      method: 'HEAD',
      mode: 'no-cors',
      cache: 'no-store',
      signal: controller.signal,
    });
    clearTimeout(timer);
    const elapsed = Math.max(
      1,
      Math.round((typeof performance !== 'undefined' ? performance.now() : Date.now()) - startedAt)
    );
    if (resp.type === 'opaque') {
      return {
        url: targetUrl,
        ok: true,
        status_code: 200,
        latency_ms: elapsed,
        category: 'reachable',
        message: `قابل دسترس (${elapsed} ms)`,
      };
    }
    const { category, ok } = classifySitePingStatus(resp.status);
    return {
      url: targetUrl,
      ok,
      status_code: resp.status,
      latency_ms: elapsed,
      category,
      message:
        category === 'reachable'
          ? `قابل دسترس (${elapsed} ms)`
          : category === 'restricted'
          ? `محدودیت IP/تحریم (HTTP ${resp.status})`
          : `عدم دسترسی (HTTP ${resp.status})`,
    };
  } catch {
    clearTimeout(timer);
    return {
      url: targetUrl,
      ok: false,
      status_code: null,
      latency_ms: null,
      category: 'unreachable',
      message: 'عدم دسترسی / تایم‌اوت',
    };
  }
}

export interface GamingSessionActivationResult {
  ok: boolean;
  expired?: boolean;
  priceToman: number;
  trialJustStarted?: boolean;
  wgGamingEnabled?: boolean;
  gamingAccess?: import('../types/sentra').GamingAccessInfo | null;
  error?: string;
}

/**
 * Calls POST /api/gaming/activate-session to start/verify the 24h Free Trial or paid Gaming DNS/Pro access.
 */
export async function activateGamingSession(
  session: PersistedSession | null
): Promise<GamingSessionActivationResult> {
  const token = session?.subscription_token || session?.auth_token || '';
  const connectCode = session?.connect_code || '';
  if (!token && !connectCode) {
    return { ok: true, priceToman: 80000, gamingAccess: null };
  }

  const urls = getOrderedNodeFailoverUrls();
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    ...buildClientCompatibilityHeaders(SENTRA_CLIENT_VERSION),
  };
  if (token) {
    headers['Authorization'] = `Bearer ${token}`;
    headers['X-Subscription-Token'] = token;
  }
  if (connectCode) {
    headers['X-Connect-Code'] = connectCode;
  }

  for (const base of urls) {
    const endpoint = `${base.replace(/\/+$/, '')}/api/gaming/activate-session`;
    try {
      const resp = await fetch(endpoint, {
        method: 'POST',
        headers,
        body: JSON.stringify({}),
        cache: 'no-store',
      });
      const data = (await resp.json().catch(() => ({}))) as {
        success?: boolean;
        error?: string;
        price_toman?: number;
        trial_just_started?: boolean;
        wg_gaming_enabled?: boolean;
        gaming_access?: import('../types/sentra').GamingAccessInfo;
      };

      if (resp.status === 403 && data.error === 'GAMING_TRIAL_EXPIRED') {
        return {
          ok: false,
          expired: true,
          priceToman: Number(data.price_toman || 80000),
          gamingAccess: data.gaming_access ?? null,
          error: 'GAMING_TRIAL_EXPIRED',
        };
      }
      if (resp.ok && data.success) {
        if (base) markBackendUrlWorking(base);
        return {
          ok: true,
          expired: false,
          priceToman: Number(data.price_toman || 80000),
          trialJustStarted: Boolean(data.trial_just_started),
          wgGamingEnabled: Boolean(data.wg_gaming_enabled),
          gamingAccess: data.gaming_access ?? null,
        };
      }
    } catch {
      // Try next backend URL
    }
  }

  return {
    ok: false,
    expired: false,
    priceToman: 80000,
    error: 'NETWORK_UNREACHABLE',
  };
}

export interface FetchWgGamingNodesResult {
  ok: boolean;
  locked: boolean;
  expired: boolean;
  priceToman: number;
  nodes: import('../types/sentra').WgGamingNode[];
  error?: string;
}

/**
 * Fetches admin-managed WireGuard gaming nodes from GET /api/gaming/wg-nodes.
 * Strictly returns `{ locked: true, nodes: [] }` when `wg_gaming_enabled == false`.
 */
export async function fetchWireguardGamingNodes(
  session: PersistedSession | null,
  options: { gameId?: string; ispId?: string | null } = {}
): Promise<FetchWgGamingNodesResult> {
  const token = session?.subscription_token || session?.auth_token || '';
  const connectCode = session?.connect_code || '';
  const params = new URLSearchParams();
  if (options.gameId) params.set('game_id', options.gameId);
  if (options.ispId && options.ispId !== 'auto') params.set('isp_id', options.ispId);

  const headers: Record<string, string> = {
    ...buildClientCompatibilityHeaders(SENTRA_CLIENT_VERSION),
  };
  if (token) {
    headers['Authorization'] = `Bearer ${token}`;
    headers['X-Subscription-Token'] = token;
  }
  if (connectCode) {
    headers['X-Connect-Code'] = connectCode;
  }

  const urls = getOrderedNodeFailoverUrls();
  for (const base of urls) {
    const queryStr = params.toString();
    const endpoint = `${base.replace(/\/+$/, '')}/api/gaming/wg-nodes${queryStr ? `?${queryStr}` : ''}`;
    try {
      const resp = await fetch(endpoint, {
        method: 'GET',
        headers,
        cache: 'no-store',
      });
      const data = (await resp.json().catch(() => ({}))) as {
        success?: boolean;
        error?: string;
        wg_gaming_enabled?: boolean;
        price_toman?: number;
        nodes?: import('../types/sentra').WgGamingNode[];
      };

      if (resp.status === 403 && data.error === 'WG_GAMING_LOCKED') {
        return {
          ok: false,
          locked: true,
          expired: false,
          priceToman: 80000,
          nodes: [],
          error: 'WG_GAMING_LOCKED',
        };
      }
      if (resp.status === 403 && data.error === 'GAMING_TRIAL_EXPIRED') {
        return {
          ok: false,
          locked: false,
          expired: true,
          priceToman: Number(data.price_toman || 80000),
          nodes: [],
          error: 'GAMING_TRIAL_EXPIRED',
        };
      }
      if (resp.ok && data.success) {
        if (base) markBackendUrlWorking(base);
        return {
          ok: true,
          locked: data.wg_gaming_enabled === false,
          expired: false,
          priceToman: Number(data.price_toman || 80000),
          nodes: Array.isArray(data.nodes) ? data.nodes : [],
        };
      }
    } catch {
      // Try next fallback endpoint
    }
  }

  return {
    ok: false,
    locked: false,
    expired: false,
    priceToman: 80000,
    nodes: [],
    error: 'NETWORK_UNREACHABLE',
  };
}

export const DESKTOP_UPDATER_MANIFEST_URL =
  'https://github.com/illidan904/SentraVpn/releases/latest/download/latest.json';

/**
 * Runs the One-Click Connection Troubleshooter (`run_connection_diagnostics` Tauri command)
 * on desktop, or returns a safe browser-compatible diagnostics report in Web mode.
 */
export async function runConnectionDiagnostics(): Promise<
  import('../utils/smartConnect').ConnectionDiagnosticsReport
> {
  const { buildWebDiagnosticsFallback } = await import('../utils/smartConnect');
  if (isTauriRuntime()) {
    try {
      const report = await invokeTauri<
        import('../utils/smartConnect').ConnectionDiagnosticsReport
      >('run_connection_diagnostics');
      if (report && Array.isArray(report.steps)) {
        return report;
      }
    } catch {
      // Fall through to safe fallback report
    }
  }

  return buildWebDiagnosticsFallback(0);
}

/**
 * Silently checks the signed GitHub Releases `latest.json` updater manifest on Desktop startup.
 * Strictly compares against the installed app version and returns `null` when already up to date.
 * Strictly a safe no-op in Web runtime (`!isTauriRuntime()`).
 */
export async function checkDesktopUpdaterManifest(
  currentVersion?: string
): Promise<{
  version: string;
  url: string;
  notes?: string;
} | null> {
  if (!isTauriRuntime()) return null;
  try {
    const installedVersion = normalizeVersion(
      currentVersion || (await resolveRuntimeAppVersion())
    );
    const resp = await fetch(DESKTOP_UPDATER_MANIFEST_URL, {
      method: 'GET',
      cache: 'no-store',
    });
    if (!resp.ok) return null;
    const data = (await resp.json().catch(() => null)) as {
      version?: string;
      notes?: string;
      platforms?: Record<string, { url?: string }>;
    } | null;
    const version = normalizeVersion(data?.version || '');
    if (!version || !isNewerVersion(version, installedVersion)) return null;
    const firstPlatformUrl = data?.platforms
      ? Object.values(data.platforms).find((p) => typeof p?.url === 'string' && p.url.startsWith('https://'))
          ?.url
      : undefined;
    return {
      version,
      url: firstPlatformUrl || 'https://github.com/illidan904/SentraVpn/releases/latest',
      notes: typeof data?.notes === 'string' ? data.notes : undefined,
    };
  } catch {
    return null;
  }
}

export async function importOfflineBridgeBlobNative(
  blob: string,
  options?: { pubkeyOverride?: string; connectNow?: boolean }
): Promise<import('../types/sentra').OfflineBridgeImportResult> {
  if (isTauriRuntime()) {
    return invokeTauri<import('../types/sentra').OfflineBridgeImportResult>(
      'import_offline_bridge_blob',
      {
        blob,
        pubkey_override: options?.pubkeyOverride || null,
        connect_now: options?.connectNow ?? true,
      }
    );
  }
  const { verifyAndDecodeBridgeBlob } = await import('../utils/offlineBridge');
  const payload = await verifyAndDecodeBridgeBlob(blob, options?.pubkeyOverride);
  return {
    ok: true,
    version: payload.version,
    issued_at: payload.issued_at,
    expires_at: payload.expires_at,
    relays_count: payload.relays.length,
    nodes_count: payload.nodes.length,
    relay_mode: payload.relays.length > 0,
  };
}

export async function bootstrapBridgeDnsTxtNative(
  domain: string,
  options?: { pubkeyOverride?: string; connectNow?: boolean }
): Promise<import('../types/sentra').OfflineBridgeImportResult> {
  if (isTauriRuntime()) {
    return invokeTauri<import('../types/sentra').OfflineBridgeImportResult>(
      'bootstrap_bridge_dns_txt',
      {
        domain,
        pubkey_override: options?.pubkeyOverride || null,
        connect_now: options?.connectNow ?? true,
      }
    );
  }
  throw new Error('استعلام مستقیم UDP DNS TXT فقط در نسخه نصبی دسکتاپ و اندروید در دسترس است.');
}

export async function setRelayModeNative(enabled: boolean): Promise<void> {
  if (!isTauriRuntime()) return;
  await invokeTauri('set_relay_mode', { enabled });
}

export async function toggleLanShareNative(
  enabled: boolean
): Promise<import('../types/sentra').LanShareInfo> {
  if (!isTauriRuntime()) {
    throw new Error('اشتراک‌گذاری شبکه محلی فقط در نسخه نصبی SentraVPN امکان‌پذیر است.');
  }
  return invokeTauri<import('../types/sentra').LanShareInfo>('toggle_lan_share', { enabled });
}

export async function getLanShareStatusNative(): Promise<
  import('../types/sentra').LanShareInfo | null
> {
  if (!isTauriRuntime()) return null;
  try {
    return await invokeTauri<import('../types/sentra').LanShareInfo | null>('get_lan_share_status');
  } catch {
    return null;
  }
}

export async function connectViaLanBridgeNative(qrPayload: string): Promise<void> {
  const { parseLanBridgeQr } = await import('../utils/offlineBridge');
  parseLanBridgeQr(qrPayload);
  if (!isTauriRuntime()) {
    throw new Error('اتصال تونل به دستگاه همسایه فقط در برنامه نصبی ویندوز یا اندروید انجام می‌شود.');
  }
  await invokeTauri('connect_via_lan_bridge', { qr_payload: qrPayload });
}

export async function shareInstalledApkNative(): Promise<{
  success: boolean;
  file_name: string;
  size_bytes: number;
}> {
  if (!isTauriRuntime()) {
    throw new Error('ارسال آفلاین فایل APK فقط در اپلیکیشن اندروید پشتیبانی می‌شود.');
  }
  return invokeTauri('share_installed_apk');
}

export async function startWebrtcPeerForwarderNative(
  connectTunnel = true
): Promise<{ socks_port: number; ws_port: number; ws_token: string }> {
  if (!isTauriRuntime()) {
    throw new Error('تونل همیار اتصال WebRTC فقط در برنامه بومی پشتیبانی می‌شود.');
  }
  return invokeTauri('start_webrtc_peer_forwarder', { connect_tunnel: connectTunnel });
}

export async function startVolunteerRelayBridgeNative(params: {
  targetHost: string;
  targetPort: number;
  allowlist: import('../types/sentra').AllowedRelayTarget[];
  dailyCapGb: number;
  maxMbps: number;
}): Promise<import('../types/sentra').VolunteerBridgeStats> {
  if (!isTauriRuntime()) {
    throw new Error('رله لوپ‌بک همیار اتصال نیازمند برنامه بومی SentraVPN است.');
  }
  return invokeTauri('start_volunteer_relay_bridge', {
    target_host: params.targetHost,
    target_port: params.targetPort,
    allowlist: params.allowlist,
    daily_cap_gb: params.dailyCapGb,
    max_mbps: params.maxMbps,
  });
}

export async function stopVolunteerRelayBridgeNative(): Promise<void> {
  if (!isTauriRuntime()) return;
  await invokeTauri('stop_volunteer_relay_bridge');
}

export async function getVolunteerBridgeStatsNative(): Promise<
  import('../types/sentra').VolunteerBridgeStats | null
> {
  if (!isTauriRuntime()) return null;
  try {
    return await invokeTauri<import('../types/sentra').VolunteerBridgeStats>(
      'get_volunteer_bridge_stats'
    );
  } catch {
    return null;
  }
}

export async function fetchBridgeRelayTargets(): Promise<{
  allowed_relay_targets: import('../types/sentra').AllowedRelayTarget[];
  stun_servers: string[];
}> {
  const urls = getOrderedNodeFailoverUrls();
  for (const base of urls) {
    const endpoint = `${base.replace(/\/+$/, '')}/v1/bridge/targets`;
    try {
      const resp = await fetch(endpoint, {
        method: 'GET',
        headers: buildClientCompatibilityHeaders(SENTRA_CLIENT_VERSION),
        cache: 'no-store',
      });
      if (!resp.ok) continue;
      const data = (await resp.json().catch(() => null)) as {
        success?: boolean;
        allowed_relay_targets?: import('../types/sentra').AllowedRelayTarget[];
        stun_servers?: string[];
      } | null;
      if (data?.success && Array.isArray(data.allowed_relay_targets)) {
        if (base) markBackendUrlWorking(base);
        return {
          allowed_relay_targets: data.allowed_relay_targets,
          stun_servers: Array.isArray(data.stun_servers)
            ? data.stun_servers
            : ['stun:stun.l.google.com:19302'],
        };
      }
    } catch {
      // try next endpoint
    }
  }
  throw new Error('امکان دریافت فهرست سرورهای مجاز همیار از سرور وجود ندارد.');
}

export async function submitVolunteerOffer(params: {
  offer_sdp: string;
  relay_target_id?: string;
  daily_cap_gb: number;
  max_mbps: number;
}): Promise<{
  session_id: string;
  volunteer_secret: string;
  ttl_seconds: number;
  relay_target_id: string;
  allowed_relay_targets: import('../types/sentra').AllowedRelayTarget[];
  stun_servers: string[];
}> {
  const urls = getOrderedNodeFailoverUrls();
  let lastError = 'ثبت پیشنهاد همیار اتصال ناموفق بود.';
  for (const base of urls) {
    const endpoint = `${base.replace(/\/+$/, '')}/v1/bridge/volunteer/offer`;
    try {
      const resp = await fetch(endpoint, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          ...buildClientCompatibilityHeaders(SENTRA_CLIENT_VERSION),
        },
        body: JSON.stringify(params),
        cache: 'no-store',
      });
      const data = (await resp.json().catch(() => ({}))) as {
        success?: boolean;
        error?: string;
        session_id?: string;
        volunteer_secret?: string;
        ttl_seconds?: number;
        relay_target_id?: string;
        allowed_relay_targets?: import('../types/sentra').AllowedRelayTarget[];
        stun_servers?: string[];
      };
      if (resp.ok && data.success && data.session_id && data.volunteer_secret) {
        if (base) markBackendUrlWorking(base);
        return {
          session_id: data.session_id,
          volunteer_secret: data.volunteer_secret,
          ttl_seconds: Number(data.ttl_seconds || 60),
          relay_target_id: String(data.relay_target_id || ''),
          allowed_relay_targets: Array.isArray(data.allowed_relay_targets)
            ? data.allowed_relay_targets
            : [],
          stun_servers: Array.isArray(data.stun_servers)
            ? data.stun_servers
            : ['stun:stun.l.google.com:19302'],
        };
      }
      if (data.error) lastError = data.error;
      if (resp.status >= 400 && resp.status < 500 && resp.status !== 404) {
        throw new Error(lastError);
      }
    } catch (err) {
      if (err instanceof Error && err.message === lastError) throw err;
    }
  }
  throw new Error(lastError);
}

export async function claimPeerBridgeOffer(): Promise<{
  matched: boolean;
  session_id?: string;
  claim_secret?: string;
  offer_sdp?: string;
  relay_target_id?: string;
  allowed_relay_targets: import('../types/sentra').AllowedRelayTarget[];
  stun_servers: string[];
}> {
  const urls = getOrderedNodeFailoverUrls();
  for (const base of urls) {
    const endpoint = `${base.replace(/\/+$/, '')}/v1/bridge/peer/match`;
    try {
      const resp = await fetch(endpoint, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          ...buildClientCompatibilityHeaders(SENTRA_CLIENT_VERSION),
        },
        body: JSON.stringify({}),
        cache: 'no-store',
      });
      const data = (await resp.json().catch(() => ({}))) as {
        success?: boolean;
        matched?: boolean;
        session_id?: string;
        claim_secret?: string;
        offer_sdp?: string;
        relay_target_id?: string;
        allowed_relay_targets?: import('../types/sentra').AllowedRelayTarget[];
        stun_servers?: string[];
      };
      if (resp.ok && data.success) {
        if (base) markBackendUrlWorking(base);
        return {
          matched: Boolean(data.matched),
          session_id: data.session_id,
          claim_secret: data.claim_secret,
          offer_sdp: data.offer_sdp,
          relay_target_id: data.relay_target_id,
          allowed_relay_targets: Array.isArray(data.allowed_relay_targets)
            ? data.allowed_relay_targets
            : [],
          stun_servers: Array.isArray(data.stun_servers)
            ? data.stun_servers
            : ['stun:stun.l.google.com:19302'],
        };
      }
    } catch {
      // try next endpoint
    }
  }
  throw new Error('هیچ همیار اتصالی در دسترس نیست یا سرور پاسخ نداد.');
}

export async function submitPeerBridgeAnswer(params: {
  session_id: string;
  claim_secret: string;
  answer_sdp: string;
}): Promise<void> {
  const urls = getOrderedNodeFailoverUrls();
  let lastError = 'ارسال پاسخ اتصال همتا ناموفق بود.';
  for (const base of urls) {
    const endpoint = `${base.replace(/\/+$/, '')}/v1/bridge/peer/match`;
    try {
      const resp = await fetch(endpoint, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          ...buildClientCompatibilityHeaders(SENTRA_CLIENT_VERSION),
        },
        body: JSON.stringify(params),
        cache: 'no-store',
      });
      const data = (await resp.json().catch(() => ({}))) as {
        success?: boolean;
        error?: string;
      };
      if (resp.ok && data.success) {
        if (base) markBackendUrlWorking(base);
        return;
      }
      if (data.error) lastError = data.error;
    } catch {
      // try next endpoint
    }
  }
  throw new Error(lastError);
}

export async function pollVolunteerAnswer(
  sessionId: string,
  volunteerSecret: string
): Promise<{ matched: boolean; answer_sdp: string | null }> {
  const urls = getOrderedNodeFailoverUrls();
  for (const base of urls) {
    const endpoint = `${base.replace(/\/+$/, '')}/v1/bridge/volunteer/poll?session_id=${encodeURIComponent(
      sessionId
    )}`;
    try {
      const resp = await fetch(endpoint, {
        method: 'GET',
        headers: {
          'X-Bridge-Secret': volunteerSecret,
          ...buildClientCompatibilityHeaders(SENTRA_CLIENT_VERSION),
        },
        cache: 'no-store',
      });
      if (resp.status === 404) {
        throw new Error('SIGNAL_SESSION_EXPIRED');
      }
      const data = (await resp.json().catch(() => ({}))) as {
        success?: boolean;
        matched?: boolean;
        answer_sdp?: string | null;
      };
      if (resp.ok && data.success) {
        if (base) markBackendUrlWorking(base);
        return {
          matched: Boolean(data.matched && data.answer_sdp),
          answer_sdp: data.answer_sdp || null,
        };
      }
    } catch (err) {
      if (err instanceof Error && err.message === 'SIGNAL_SESSION_EXPIRED') throw err;
    }
  }
  return { matched: false, answer_sdp: null };
}




