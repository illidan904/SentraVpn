import { resolveCleanCountryName } from './nodeRenamer.ts';
import {
  getSystemSetting,
  setSystemSetting,
  SYSTEM_SETTING_KEYS,
} from './telegramTopics.ts';
import {
  upstashDel,
  upstashGetJson,
  upstashSetJson,
} from './upstash.ts';
import type { Env } from './types.ts';

export const FIREFOX_PROXYPASS_REDIS_KEY = 'cache:firefox:proxypass';
export const FIREFOX_TOKEN_SAFETY_BUFFER_SEC = 300; // 5 minutes
export const FIREFOX_DEFAULT_TOKEN_TTL_SEC = 7200; // 2 hours
export const FIREFOX_MIN_CACHE_TTL_SEC = 60;
export const FIREFOX_MAX_CACHE_TTL_SEC = 43200; // 12 hours
export const FIREFOX_ACCOUNT_COOLDOWN_MS = 10 * 60 * 1000; // 10 minutes on 401/429

const DEFAULT_GUARDIAN_ORIGIN = 'https://vpn.mozilla.org';
const DEFAULT_FXA_OAUTH_ORIGIN = 'https://oauth.accounts.firefox.com';

const ALLOWED_UPSTREAM_HOST_SUFFIXES = [
  'vpn.mozilla.org',
  'accounts.firefox.com',
  'fastly.net',
  'fastly-edge.com',
  'mozilla.net',
  'mozilla.com',
] as const;

const COUNTRY_FLAG_MAP: Record<string, string> = {
  DE: '🇩🇪',
  NL: '🇳🇱',
  US: '🇺🇸',
  GB: '🇬🇧',
  UK: '🇬🇧',
  FR: '🇫🇷',
  CH: '🇨🇭',
  SE: '🇸🇪',
  FI: '🇫🇮',
  SG: '🇸🇬',
  CA: '🇨🇦',
  JP: '🇯🇵',
  AT: '🇦🇹',
  BE: '🇧🇪',
  ES: '🇪🇸',
  IT: '🇮🇹',
  NO: '🇳🇴',
  DK: '🇩🇰',
  PL: '🇵🇱',
  CZ: '🇨🇿',
  RO: '🇷🇴',
  AU: '🇦🇺',
  IE: '🇮🇪',
  TR: '🇹🇷',
  AE: '🇦🇪',
};

export interface FirefoxRelayAccountCredential {
  id?: string;
  label?: string;
  guardian_token?: string;
  fxa_access_token?: string;
  fxa_refresh_token?: string;
  client_id?: string;
  proxy_pass_token?: string;
  proxy_pass_expires_at?: number | string;
  guardian_origin?: string;
  servers?: Array<Partial<FirefoxRelayServerNode>>;
}

export interface FirefoxRelayServerNode {
  id: string;
  hostname: string;
  port: number;
  country_code: string;
  country_name: string;
  city_name: string;
  healthy: boolean;
}

export interface FirefoxProxyPassCacheEntry {
  v: 1;
  proxy_pass_token: string;
  expires_at_ms: number;
  fetched_at_ms: number;
  account_index: number;
  account_label: string;
  servers: FirefoxRelayServerNode[];
}

export interface FirefoxSingboxHttpOutbound {
  type: 'http';
  tag: string;
  server: string;
  server_port: number;
  tls: {
    enabled: true;
    server_name: string;
  };
  headers: {
    'Proxy-Authorization': string;
  };
}

export interface FirefoxRelayCacheHealth {
  enabled: boolean;
  configuredAccounts: number;
  hasCachedToken: boolean;
  cacheSource: 'memory' | 'redis' | 'none';
  activeAccountLabel: string | null;
  serverCount: number;
  expiresInSec: number;
  fetchedAtIso: string | null;
}

export interface FirefoxRelayFetchOptions {
  fetchImpl?: typeof fetch;
  nowMs?: number;
  forceRefresh?: boolean;
}

interface InMemoryCacheSlot {
  entry: FirefoxProxyPassCacheEntry | null;
  cooldownUntilByAccount: Map<number, number>;
}

const memorySlot: InMemoryCacheSlot = {
  entry: null,
  cooldownUntilByAccount: new Map<number, number>(),
};

export function resetFirefoxRelayCachesForTests(): void {
  memorySlot.entry = null;
  memorySlot.cooldownUntilByAccount.clear();
}

export function isAllowedFirefoxUpstreamUrl(rawUrl: string): boolean {
  try {
    const parsed = new URL(rawUrl);
    if (parsed.protocol !== 'https:') return false;
    const host = parsed.hostname.toLowerCase();
    return ALLOWED_UPSTREAM_HOST_SUFFIXES.some(
      (suffix) => host === suffix || host.endsWith(`.${suffix}`)
    );
  } catch {
    return false;
  }
}

export function isValidRelayHostname(rawHost: string): boolean {
  const host = rawHost.trim().toLowerCase();
  if (!host || host.length > 253) return false;
  if (host === 'localhost' || host === '127.0.0.1' || host === '::1') return false;
  if (/^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.)/.test(host)) return false;
  if (!/^[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?$/.test(host)) return false;
  return host.includes('.');
}

function parseTimestampMs(raw: number | string | undefined | null): number | null {
  if (typeof raw === 'number' && Number.isFinite(raw) && raw > 0) {
    return raw < 10_000_000_000 ? raw * 1000 : raw;
  }
  if (typeof raw === 'string' && raw.trim().length > 0) {
    const asNum = Number(raw.trim());
    if (Number.isFinite(asNum) && asNum > 0) {
      return asNum < 10_000_000_000 ? asNum * 1000 : asNum;
    }
    const parsed = Date.parse(raw.trim());
    if (Number.isFinite(parsed) && parsed > 0) return parsed;
  }
  return null;
}

function normalizeCountryCode(raw?: string | null): string {
  const clean = String(raw || '')
    .trim()
    .toUpperCase()
    .replace(/[^A-Z]/g, '');
  if (clean === 'UK') return 'GB';
  return clean.length === 2 ? clean : 'XX';
}

function normalizeCityName(raw?: string | null): string {
  const cleaned = String(raw || '')
    .replace(/[^\p{L}\p{N}\s.-]/gu, ' ')
    .replace(/\s+/g, ' ')
    .trim();
  return cleaned.slice(0, 40);
}

export function normalizeFirefoxServerList(
  rawServers: unknown
): FirefoxRelayServerNode[] {
  if (!Array.isArray(rawServers)) return [];
  const seenHost = new Set<string>();
  const normalized: FirefoxRelayServerNode[] = [];

  for (const item of rawServers) {
    if (!item || typeof item !== 'object') continue;
    const rec = item as Record<string, unknown>;

    // Support both flat server lists and Mozilla Guardian nested countries -> cities -> servers structure
    if (Array.isArray(rec.cities)) {
      const countryCode = normalizeCountryCode(String(rec.code || rec.country_code || ''));
      const countryName = resolveCleanCountryName(
        countryCode,
        String(rec.name || rec.country_name || '')
      );
      for (const cityItem of rec.cities) {
        if (!cityItem || typeof cityItem !== 'object') continue;
        const cityRec = cityItem as Record<string, unknown>;
        const cityName = normalizeCityName(String(cityRec.name || cityRec.city_name || ''));
        const nestedServers = Array.isArray(cityRec.servers) ? cityRec.servers : [];
        for (const srvItem of nestedServers) {
          if (!srvItem || typeof srvItem !== 'object') continue;
          const srv = srvItem as Record<string, unknown>;
          const hostname = String(
            srv.hostname || srv.fqdn || srv.proxy_host || srv.host || ''
          )
            .trim()
            .toLowerCase();
          if (!isValidRelayHostname(hostname) || seenHost.has(hostname)) continue;
          const portNum = Number(srv.port || srv.server_port || 443);
          const port =
            Number.isInteger(portNum) && portNum >= 1 && portNum <= 65535 ? portNum : 443;
          const healthy = srv.healthy !== false && srv.include_in_country !== false;
          if (!healthy) continue;
          seenHost.add(hostname);
          normalized.push({
            id: `ff-${countryCode.toLowerCase()}-${hostname}`,
            hostname,
            port,
            country_code: countryCode,
            country_name: countryName,
            city_name: cityName,
            healthy: true,
          });
        }
      }
      continue;
    }

    const hostname = String(
      rec.hostname || rec.fqdn || rec.server || rec.proxy_host || rec.host || ''
    )
      .trim()
      .toLowerCase();
    if (!isValidRelayHostname(hostname) || seenHost.has(hostname)) continue;

    const countryCode = normalizeCountryCode(
      String(rec.country_code || rec.country || rec.code || '')
    );
    const countryName = resolveCleanCountryName(
      countryCode,
      String(rec.country_name || rec.country || '')
    );
    const cityName = normalizeCityName(String(rec.city_name || rec.city || ''));
    const portNum = Number(rec.port || rec.server_port || 443);
    const port =
      Number.isInteger(portNum) && portNum >= 1 && portNum <= 65535 ? portNum : 443;
    const healthy = rec.healthy !== false;
    if (!healthy) continue;

    seenHost.add(hostname);
    normalized.push({
      id: String(rec.id || `ff-${countryCode.toLowerCase()}-${hostname}`),
      hostname,
      port,
      country_code: countryCode,
      country_name: countryName,
      city_name: cityName,
      healthy: true,
    });
  }

  // Keep at most 1 relay per country+city (up to 16 top locations) so subscription stays fast and clean
  const dedupByLocation = new Map<string, FirefoxRelayServerNode>();
  for (const srv of normalized) {
    const locKey = `${srv.country_code}:${srv.city_name.toLowerCase() || srv.country_name.toLowerCase()}`;
    if (!dedupByLocation.has(locKey)) {
      dedupByLocation.set(locKey, srv);
    }
  }
  return Array.from(dedupByLocation.values()).slice(0, 16);
}

export function parseFirefoxRelayCredentials(
  raw: string | null | undefined
): FirefoxRelayAccountCredential[] {
  const trimmed = String(raw || '').trim();
  if (!trimmed) return [];

  if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
    try {
      const parsed = JSON.parse(trimmed) as unknown;
      const list = Array.isArray(parsed)
        ? parsed
        : parsed && typeof parsed === 'object' && Array.isArray((parsed as { accounts?: unknown }).accounts)
        ? ((parsed as { accounts: unknown[] }).accounts)
        : [parsed];
      return list
        .filter((entry): entry is Record<string, unknown> => Boolean(entry && typeof entry === 'object'))
        .map((entry, idx) => ({
          id: typeof entry.id === 'string' ? entry.id.trim() : `account-${idx + 1}`,
          label: typeof entry.label === 'string' && entry.label.trim() ? entry.label.trim() : `Edge #${idx + 1}`,
          guardian_token:
            typeof entry.guardian_token === 'string'
              ? entry.guardian_token.trim()
              : typeof entry.token === 'string'
              ? entry.token.trim()
              : undefined,
          fxa_access_token:
            typeof entry.fxa_access_token === 'string' ? entry.fxa_access_token.trim() : undefined,
          fxa_refresh_token:
            typeof entry.fxa_refresh_token === 'string' ? entry.fxa_refresh_token.trim() : undefined,
          client_id: typeof entry.client_id === 'string' ? entry.client_id.trim() : undefined,
          proxy_pass_token:
            typeof entry.proxy_pass_token === 'string' ? entry.proxy_pass_token.trim() : undefined,
          proxy_pass_expires_at:
            typeof entry.proxy_pass_expires_at === 'number' ||
            typeof entry.proxy_pass_expires_at === 'string'
              ? entry.proxy_pass_expires_at
              : undefined,
          guardian_origin:
            typeof entry.guardian_origin === 'string' ? entry.guardian_origin.trim() : undefined,
          servers: Array.isArray(entry.servers)
            ? (entry.servers as Array<Partial<FirefoxRelayServerNode>>)
            : undefined,
        }))
        .filter((acc) =>
          Boolean(
            acc.guardian_token ||
              acc.fxa_access_token ||
              acc.fxa_refresh_token ||
              acc.proxy_pass_token
          )
        );
    } catch {
      return [];
    }
  }

  // Plain newline/comma-separated guardian tokens
  return trimmed
    .split(/[\r\n,]+/)
    .map((line) => line.trim())
    .filter((line) => line.length >= 16)
    .map((token, idx) => ({
      id: `account-${idx + 1}`,
      label: `Edge #${idx + 1}`,
      guardian_token: token,
    }));
}

export async function loadConfiguredFirefoxAccounts(
  env: Pick<Env, 'DB' | 'SENTRA_KV' | 'FIREFOX_RELAY_CREDENTIALS'>
): Promise<FirefoxRelayAccountCredential[]> {
  const fromEnv = parseFirefoxRelayCredentials(env.FIREFOX_RELAY_CREDENTIALS);
  if (fromEnv.length > 0) return fromEnv;

  if (!env.DB) return [];
  try {
    const rawFromD1 = await getSystemSetting(
      env.DB,
      SYSTEM_SETTING_KEYS.FIREFOX_RELAY_CREDENTIALS,
      env.SENTRA_KV
    );
    return parseFirefoxRelayCredentials(rawFromD1);
  } catch {
    return [];
  }
}

export async function getFirefoxEdgeSubEnabled(
  env: Pick<Env, 'DB' | 'SENTRA_KV'>
): Promise<boolean> {
  if (!env.DB) return true;
  try {
    const val = await getSystemSetting(
      env.DB,
      SYSTEM_SETTING_KEYS.FIREFOX_SUB_ENABLED,
      env.SENTRA_KV
    );
    return val !== '0';
  } catch {
    return true;
  }
}

export async function setFirefoxEdgeSubEnabled(
  env: Pick<Env, 'DB' | 'SENTRA_KV' | 'UPSTASH_REDIS_REST_URL' | 'UPSTASH_REDIS_REST_TOKEN'>,
  enabled: boolean
): Promise<void> {
  await setSystemSetting(
    env.DB,
    SYSTEM_SETTING_KEYS.FIREFOX_SUB_ENABLED,
    enabled ? '1' : '0',
    env.SENTRA_KV,
    env
  );
  if (!enabled) {
    memorySlot.entry = null;
    await upstashDel(env, FIREFOX_PROXYPASS_REDIS_KEY).catch(() => undefined);
  }
}

function isCacheEntryFresh(entry: FirefoxProxyPassCacheEntry | null, nowMs: number): boolean {
  if (!entry || !entry.proxy_pass_token || !Array.isArray(entry.servers) || entry.servers.length === 0) {
    return false;
  }
  return entry.expires_at_ms - nowMs > FIREFOX_TOKEN_SAFETY_BUFFER_SEC * 1000;
}

async function exchangeRefreshTokenIfNeeded(
  account: FirefoxRelayAccountCredential,
  fetchImpl: typeof fetch
): Promise<string | null> {
  if (account.guardian_token) return account.guardian_token;
  if (account.fxa_access_token) return account.fxa_access_token;
  if (!account.fxa_refresh_token) return null;

  const tokenUrl = `${DEFAULT_FXA_OAUTH_ORIGIN}/v1/token`;
  if (!isAllowedFirefoxUpstreamUrl(tokenUrl)) return null;

  const resp = await fetchImpl(tokenUrl, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      grant_type: 'refresh_token',
      refresh_token: account.fxa_refresh_token,
      ...(account.client_id ? { client_id: account.client_id } : {}),
    }),
  });
  if (!resp.ok) {
    const err = new Error(`FXA_REFRESH_HTTP_${resp.status}`) as Error & { status?: number };
    err.status = resp.status;
    throw err;
  }
  const data = (await resp.json().catch(() => null)) as Record<string, unknown> | null;
  const accessToken = typeof data?.access_token === 'string' ? data.access_token.trim() : '';
  return accessToken || null;
}

async function fetchProxyPassFromGuardian(
  account: FirefoxRelayAccountCredential,
  accountIndex: number,
  fetchImpl: typeof fetch,
  nowMs: number
): Promise<FirefoxProxyPassCacheEntry | null> {
  // Fast path: pre-provisioned active ProxyPass token + servers in secret payload
  if (account.proxy_pass_token) {
    const expMs =
      parseTimestampMs(account.proxy_pass_expires_at) ??
      nowMs + FIREFOX_DEFAULT_TOKEN_TTL_SEC * 1000;
    const preServers = normalizeFirefoxServerList(account.servers || []);
    if (expMs - nowMs > FIREFOX_TOKEN_SAFETY_BUFFER_SEC * 1000 && preServers.length > 0) {
      return {
        v: 1,
        proxy_pass_token: account.proxy_pass_token,
        expires_at_ms: expMs,
        fetched_at_ms: nowMs,
        account_index: accountIndex,
        account_label: account.label || `Edge #${accountIndex + 1}`,
        servers: preServers,
      };
    }
  }

  const guardianOrigin = (account.guardian_origin || DEFAULT_GUARDIAN_ORIGIN).replace(/\/+$/, '');
  if (!isAllowedFirefoxUpstreamUrl(guardianOrigin)) {
    return null;
  }

  const authToken = await exchangeRefreshTokenIfNeeded(account, fetchImpl);
  if (!authToken) return null;

  const headers = {
    Authorization: `Bearer ${authToken}`,
    Accept: 'application/json',
    'User-Agent': 'SentraEdgeRelay/1.0',
  };

  // 1. Fetch Guardian ProxyPass token
  const passUrl = `${guardianOrigin}/api/v1/vpn/proxypass`;
  const passResp = await fetchImpl(passUrl, { method: 'GET', headers });
  if (!passResp.ok) {
    const err = new Error(`GUARDIAN_PROXYPASS_HTTP_${passResp.status}`) as Error & {
      status?: number;
    };
    err.status = passResp.status;
    throw err;
  }
  const passJson = (await passResp.json().catch(() => null)) as Record<string, unknown> | null;
  const proxyPassToken = String(
    passJson?.token || passJson?.proxy_pass_token || passJson?.access_token || ''
  ).trim();
  if (!proxyPassToken) return null;

  const expiresInSec =
    typeof passJson?.expires_in === 'number' && Number.isFinite(passJson.expires_in)
      ? passJson.expires_in
      : FIREFOX_DEFAULT_TOKEN_TTL_SEC;
  const expiresAtMs =
    parseTimestampMs(passJson?.expires_at as string | number | undefined) ??
    nowMs + Math.max(FIREFOX_MIN_CACHE_TTL_SEC + FIREFOX_TOKEN_SAFETY_BUFFER_SEC, expiresInSec) * 1000;

  // 2. Fetch relay server list (prefer inline servers from response or preconfigured list, else /servers)
  let servers = normalizeFirefoxServerList(
    passJson?.servers || passJson?.countries || account.servers || []
  );

  if (servers.length === 0) {
    const serversUrl = `${guardianOrigin}/api/v1/vpn/servers`;
    const srvResp = await fetchImpl(serversUrl, { method: 'GET', headers });
    if (!srvResp.ok) {
      const err = new Error(`GUARDIAN_SERVERS_HTTP_${srvResp.status}`) as Error & {
        status?: number;
      };
      err.status = srvResp.status;
      throw err;
    }
    const srvJson = (await srvResp.json().catch(() => null)) as Record<string, unknown> | null;
    servers = normalizeFirefoxServerList(
      srvJson?.countries || srvJson?.servers || (Array.isArray(srvJson) ? srvJson : [])
    );
  }

  if (servers.length === 0) return null;

  return {
    v: 1,
    proxy_pass_token: proxyPassToken,
    expires_at_ms: expiresAtMs,
    fetched_at_ms: nowMs,
    account_index: accountIndex,
    account_label: account.label || `Edge #${accountIndex + 1}`,
    servers,
  };
}

export async function getActiveFirefoxProxyPassState(
  env: Pick<
    Env,
    'DB' | 'SENTRA_KV' | 'FIREFOX_RELAY_CREDENTIALS' | 'UPSTASH_REDIS_REST_URL' | 'UPSTASH_REDIS_REST_TOKEN'
  >,
  options: FirefoxRelayFetchOptions = {}
): Promise<FirefoxProxyPassCacheEntry | null> {
  const nowMs = options.nowMs ?? Date.now();
  const fetchImpl = options.fetchImpl ?? fetch;

  const accounts = await loadConfiguredFirefoxAccounts(env);
  if (accounts.length === 0) {
    return null;
  }

  // 1. L1 isolate memory cache
  if (!options.forceRefresh && isCacheEntryFresh(memorySlot.entry, nowMs)) {
    return memorySlot.entry;
  }

  // 2. L2 Upstash Redis edge cache (silent fallback when Redis is unset or unreachable)
  if (!options.forceRefresh) {
    const cachedRedis = await upstashGetJson<FirefoxProxyPassCacheEntry>(
      env,
      FIREFOX_PROXYPASS_REDIS_KEY
    ).catch(() => null);
    if (isCacheEntryFresh(cachedRedis, nowMs)) {
      memorySlot.entry = cachedRedis;
      return cachedRedis;
    }
  }

  // 3. Multi-account fetch & automatic 401/429 failover
  const candidateOrder: number[] = [];
  const coolingOrder: number[] = [];
  for (let i = 0; i < accounts.length; i += 1) {
    const cooldownUntil = memorySlot.cooldownUntilByAccount.get(i) ?? 0;
    if (cooldownUntil > nowMs) {
      coolingOrder.push(i);
    } else {
      candidateOrder.push(i);
    }
  }

  for (const idx of [...candidateOrder, ...coolingOrder]) {
    const account = accounts[idx];
    try {
      const fresh = await fetchProxyPassFromGuardian(account, idx, fetchImpl, nowMs);
      if (!fresh) continue;

      memorySlot.cooldownUntilByAccount.delete(idx);
      memorySlot.entry = fresh;

      const remainingSec = Math.floor((fresh.expires_at_ms - nowMs) / 1000);
      const cacheTtlSec = Math.max(
        FIREFOX_MIN_CACHE_TTL_SEC,
        Math.min(FIREFOX_MAX_CACHE_TTL_SEC, remainingSec - FIREFOX_TOKEN_SAFETY_BUFFER_SEC)
      );

      await upstashSetJson(env, FIREFOX_PROXYPASS_REDIS_KEY, fresh, cacheTtlSec).catch(
        () => undefined
      );
      return fresh;
    } catch (err) {
      const status = (err as { status?: number })?.status;
      if (status === 401 || status === 403 || status === 429) {
        memorySlot.cooldownUntilByAccount.set(idx, nowMs + FIREFOX_ACCOUNT_COOLDOWN_MS);
      }
      // Continue failover to next configured account without crashing subscriptions
    }
  }

  return null;
}

export function formatFirefoxEdgeTag(server: FirefoxRelayServerNode, usedTags: Set<string>): string {
  const flag = COUNTRY_FLAG_MAP[server.country_code] || '🌐';
  const baseCountry = resolveCleanCountryName(server.country_code, server.country_name);
  const base = `${flag} ${baseCountry} (Edge)`;
  if (!usedTags.has(base)) {
    usedTags.add(base);
    return base;
  }
  if (server.city_name) {
    const withCity = `${flag} ${baseCountry} - ${server.city_name} (Edge)`;
    if (!usedTags.has(withCity)) {
      usedTags.add(withCity);
      return withCity;
    }
  }
  let suffix = 2;
  while (usedTags.has(`${flag} ${baseCountry} #${suffix} (Edge)`)) {
    suffix += 1;
  }
  const numbered = `${flag} ${baseCountry} #${suffix} (Edge)`;
  usedTags.add(numbered);
  return numbered;
}

export async function getActiveFirefoxEdgeOutbounds(
  env: Pick<
    Env,
    'DB' | 'SENTRA_KV' | 'FIREFOX_RELAY_CREDENTIALS' | 'UPSTASH_REDIS_REST_URL' | 'UPSTASH_REDIS_REST_TOKEN'
  >,
  options: FirefoxRelayFetchOptions & { existingTags?: Iterable<string> } = {}
): Promise<FirefoxSingboxHttpOutbound[]> {
  try {
    const enabled = await getFirefoxEdgeSubEnabled(env);
    if (!enabled) return [];

    const state = await getActiveFirefoxProxyPassState(env, options);
    if (!state || !state.proxy_pass_token || state.servers.length === 0) {
      return [];
    }

    const usedTags = new Set<string>(options.existingTags || []);
    const outbounds: FirefoxSingboxHttpOutbound[] = [];

    for (const srv of state.servers) {
      if (!srv.healthy || !isValidRelayHostname(srv.hostname)) continue;
      const tag = formatFirefoxEdgeTag(srv, usedTags);
      outbounds.push({
        type: 'http',
        tag,
        server: srv.hostname,
        server_port: srv.port || 443,
        tls: {
          enabled: true,
          server_name: srv.hostname,
        },
        headers: {
          'Proxy-Authorization': `Bearer ${state.proxy_pass_token}`,
        },
      });
    }

    return outbounds;
  } catch {
    return [];
  }
}

/**
 * Injects Firefox Edge HTTP+TLS outbounds into a compiled sing-box / Hiddify JSON config:
 * - Appends each outbound before the trailing `direct` outbound.
 * - Registers each tag inside every `urltest` and `selector` group.
 * - Leaves all existing Sentra outbounds, DNS, and Iranian split-tunneling rules intact.
 */
export function injectFirefoxOutboundsIntoSingboxConfig(
  config: Record<string, unknown>,
  firefoxOutbounds: FirefoxSingboxHttpOutbound[]
): { config: Record<string, unknown>; injectedCount: number } {
  if (!firefoxOutbounds.length || !Array.isArray(config.outbounds)) {
    return { config, injectedCount: 0 };
  }

  const rawOutbounds = config.outbounds as Array<Record<string, unknown>>;
  const existingTags = new Set<string>(
    rawOutbounds
      .map((ob) => (typeof ob?.tag === 'string' ? ob.tag : ''))
      .filter(Boolean)
  );

  const uniqueNewOutbounds = firefoxOutbounds.filter((ob) => !existingTags.has(ob.tag));
  if (uniqueNewOutbounds.length === 0) {
    return { config, injectedCount: 0 };
  }

  const newTags = uniqueNewOutbounds.map((ob) => ob.tag);
  const updatedOutbounds: Array<Record<string, unknown>> = [];
  let insertedConcrete = false;

  for (const ob of rawOutbounds) {
    const obType = typeof ob?.type === 'string' ? ob.type : '';
    const obTag = typeof ob?.tag === 'string' ? ob.tag : '';

    if (obType === 'urltest' && Array.isArray(ob.outbounds)) {
      const currentList = ob.outbounds.filter((item): item is string => typeof item === 'string');
      updatedOutbounds.push({
        ...ob,
        outbounds: [...currentList, ...newTags.filter((t) => !currentList.includes(t))],
      });
      continue;
    }

    if (obType === 'selector' && Array.isArray(ob.outbounds)) {
      const currentList = ob.outbounds.filter((item): item is string => typeof item === 'string');
      const directIdx = currentList.indexOf('direct');
      const toInsert = newTags.filter((t) => !currentList.includes(t));
      const nextList =
        directIdx >= 0
          ? [...currentList.slice(0, directIdx), ...toInsert, ...currentList.slice(directIdx)]
          : [...currentList, ...toInsert];
      updatedOutbounds.push({
        ...ob,
        outbounds: nextList,
      });
      continue;
    }

    if (obType === 'direct' && obTag === 'direct' && !insertedConcrete) {
      updatedOutbounds.push(
        ...(uniqueNewOutbounds as unknown as Array<Record<string, unknown>>)
      );
      insertedConcrete = true;
    }

    updatedOutbounds.push(ob);
  }

  if (!insertedConcrete) {
    updatedOutbounds.push(
      ...(uniqueNewOutbounds as unknown as Array<Record<string, unknown>>)
    );
  }

  return {
    config: {
      ...config,
      outbounds: updatedOutbounds,
    },
    injectedCount: uniqueNewOutbounds.length,
  };
}

export async function getFirefoxRelayCacheHealth(
  env: Pick<
    Env,
    'DB' | 'SENTRA_KV' | 'FIREFOX_RELAY_CREDENTIALS' | 'UPSTASH_REDIS_REST_URL' | 'UPSTASH_REDIS_REST_TOKEN'
  >,
  nowMs: number = Date.now()
): Promise<FirefoxRelayCacheHealth> {
  const [enabled, accounts] = await Promise.all([
    getFirefoxEdgeSubEnabled(env),
    loadConfiguredFirefoxAccounts(env),
  ]);

  let entry: FirefoxProxyPassCacheEntry | null = null;
  let cacheSource: 'memory' | 'redis' | 'none' = 'none';

  if (isCacheEntryFresh(memorySlot.entry, nowMs)) {
    entry = memorySlot.entry;
    cacheSource = 'memory';
  } else {
    const fromRedis = await upstashGetJson<FirefoxProxyPassCacheEntry>(
      env,
      FIREFOX_PROXYPASS_REDIS_KEY
    ).catch(() => null);
    if (isCacheEntryFresh(fromRedis, nowMs)) {
      entry = fromRedis;
      cacheSource = 'redis';
    }
  }

  const expiresInSec = entry ? Math.max(0, Math.floor((entry.expires_at_ms - nowMs) / 1000)) : 0;

  return {
    enabled,
    configuredAccounts: accounts.length,
    hasCachedToken: Boolean(entry),
    cacheSource,
    activeAccountLabel: entry?.account_label ?? null,
    serverCount: entry?.servers.length ?? 0,
    expiresInSec,
    fetchedAtIso: entry ? new Date(entry.fetched_at_ms).toISOString() : null,
  };
}
