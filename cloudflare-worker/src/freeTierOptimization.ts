/**
 * Free-Tier Cloudflare Worker, Edge Cache, Upstash & Anti-Leak Optimization Helpers.
 *
 * Designed to multiply Free-tier headroom (5x-6x capacity) with zero node-quality
 * degradation and zero changes to Paid subscription behavior:
 * 1. Deterministic weak ETag + immediate `304 Not Modified` for Free `/sub/:token`
 *    with `Profile-Update-Interval: 6` (6-hour passive background refresh).
 * 2. Edge Cache (`caches.default`) wrappers for:
 *    - Healthy harvested node pool (up to 200 nodes, 3 min isolate RAM / 5 min Edge Cache)
 *    - Compiled Free-tier `/sub/:token` responses (5 min Edge Cache, keyed on `sub_v`)
 * 3. Soft per-isolate sliding-window anti-leak burst guard for Free-tier tokens
 *    (max 8 requests per 10 minutes -> HTTP 429 with `Retry-After: 600` before D1/Turso).
 */

import {
  buildEdgeCacheKeyRequest,
  buildVersionedCachePath,
  getDefaultEdgeCache,
  isEmptyCacheableResponseBody,
  matchesWeakEtag,
} from './edgeCache.ts';
import type { ActiveNodesPoolSnapshot } from './kvCache.ts';

export const FREE_SUB_PROFILE_UPDATE_INTERVAL_HOURS = 6;
export const FREE_SUB_EDGE_TTL_SECONDS = 300; // 5 minutes in Cloudflare Edge Cache
export const FREE_POOL_ISOLATE_TTL_MS = 3 * 60_000; // 3 minutes in Worker isolate RAM
export const FREE_POOL_EDGE_TTL_SECONDS = 300; // 5 minutes in Cloudflare Edge Cache

export const FREE_TOKEN_BURST_MAX_REQUESTS = 8;
export const FREE_TOKEN_BURST_WINDOW_MS = 10 * 60_000; // 10 minutes sliding window
export const FREE_TOKEN_BURST_RETRY_AFTER_SEC = 600;
const MAX_TRACKED_FREE_TOKENS = 4096;
const KNOWN_FREE_TOKEN_TTL_MS = 10 * 60_000;

export const EDGE_CACHE_PATH_FREE_HEALTHY_POOL = '/__edge_cache/v1/free/healthy_pool';
export const EDGE_CACHE_PATH_FREE_SUB_PREFIX = '/__edge_cache/v1/free/sub';

// Bounded isolate-local sliding-window store keyed by hashed token (never raw secrets).
const freeTokenBurstStore = new Map<string, number[]>();
const knownFreeTokenExpiry = new Map<string, number>();

export function resetFreeTierOptimizationForTests(): void {
  freeTokenBurstStore.clear();
  knownFreeTokenExpiry.clear();
}

function sanitizeEtagPart(raw: string | number | null | undefined, fallback = '0'): string {
  const cleaned = String(raw ?? fallback)
    .trim()
    .replace(/[^A-Za-z0-9._:]/g, '')
    .slice(0, 48);
  return cleaned || fallback;
}

function evictOldestIfNeeded<K, V>(map: Map<K, V>, maxSize: number): void {
  if (map.size < maxSize) return;
  const oldest = map.keys().next().value;
  if (oldest !== undefined) {
    map.delete(oldest);
  }
}

/**
 * Remembers that a short connect-code/token hash belongs to a Free-tier subscription
 * for the duration of the burst window so repeat abusive requests can be rejected
 * with 429 BEFORE querying D1/Turso or compiling configs.
 */
export function markKnownFreeTokenHash(
  tokenHash: string,
  nowMs: number = Date.now()
): void {
  const safeKey = sanitizeEtagPart(tokenHash, '');
  if (!safeKey) return;
  if (knownFreeTokenExpiry.size >= MAX_TRACKED_FREE_TOKENS) {
    for (const [k, exp] of knownFreeTokenExpiry.entries()) {
      if (exp <= nowMs) knownFreeTokenExpiry.delete(k);
      if (knownFreeTokenExpiry.size < MAX_TRACKED_FREE_TOKENS) break;
    }
    evictOldestIfNeeded(knownFreeTokenExpiry, MAX_TRACKED_FREE_TOKENS);
  }
  knownFreeTokenExpiry.set(safeKey, nowMs + KNOWN_FREE_TOKEN_TTL_MS);
}

export function clearKnownFreeTokenHash(tokenHash: string): void {
  const safeKey = sanitizeEtagPart(tokenHash, '');
  if (!safeKey) return;
  knownFreeTokenExpiry.delete(safeKey);
}

export function isKnownFreeTokenHash(
  tokenHash: string,
  nowMs: number = Date.now()
): boolean {
  const safeKey = sanitizeEtagPart(tokenHash, '');
  if (!safeKey) return false;
  const exp = knownFreeTokenExpiry.get(safeKey);
  if (exp === undefined) return false;
  if (exp <= nowMs) {
    knownFreeTokenExpiry.delete(safeKey);
    return false;
  }
  return true;
}

export interface FreeTokenBurstResult {
  allowed: boolean;
  count: number;
  limit: number;
  retryAfterSec: number;
}

/**
 * Soft per-isolate sliding-window burst guard for Free-tier `/sub/:token`.
 * Allows up to 8 requests per 10 minutes per free token (well above any legitimate user);
 * leaked public-channel tokens hammered beyond the cap receive HTTP 429 + `Retry-After: 600`.
 * Never called for Paid subscriptions.
 */
export function checkFreeTokenBurstLimit(
  tokenHash: string,
  nowMs: number = Date.now()
): FreeTokenBurstResult {
  const safeKey = sanitizeEtagPart(tokenHash, 'anon');
  const windowCutoff = nowMs - FREE_TOKEN_BURST_WINDOW_MS;
  const prev = freeTokenBurstStore.get(safeKey);
  const activeTimestamps = prev ? prev.filter((ts) => ts > windowCutoff) : [];

  if (activeTimestamps.length >= FREE_TOKEN_BURST_MAX_REQUESTS) {
    freeTokenBurstStore.set(safeKey, activeTimestamps);
    return {
      allowed: false,
      count: activeTimestamps.length,
      limit: FREE_TOKEN_BURST_MAX_REQUESTS,
      retryAfterSec: FREE_TOKEN_BURST_RETRY_AFTER_SEC,
    };
  }

  if (!prev && freeTokenBurstStore.size >= MAX_TRACKED_FREE_TOKENS) {
    for (const [k, list] of freeTokenBurstStore.entries()) {
      const remaining = list.filter((ts) => ts > windowCutoff);
      if (remaining.length === 0) {
        freeTokenBurstStore.delete(k);
      } else {
        freeTokenBurstStore.set(k, remaining);
      }
      if (freeTokenBurstStore.size < MAX_TRACKED_FREE_TOKENS) break;
    }
    evictOldestIfNeeded(freeTokenBurstStore, MAX_TRACKED_FREE_TOKENS);
  }

  activeTimestamps.push(nowMs);
  freeTokenBurstStore.set(safeKey, activeTimestamps);
  return {
    allowed: true,
    count: activeTimestamps.length,
    limit: FREE_TOKEN_BURST_MAX_REQUESTS,
    retryAfterSec: 0,
  };
}

export function buildFreeTokenBurstLimitResponse(
  retryAfterSec: number = FREE_TOKEN_BURST_RETRY_AFTER_SEC
): Response {
  const safeRetry = Math.max(60, Math.floor(retryAfterSec || FREE_TOKEN_BURST_RETRY_AFTER_SEC));
  return new Response(
    JSON.stringify({
      success: false,
      code: 'FREE_TOKEN_RATE_LIMITED',
      error: 'تعداد درخواست‌های لینک اشتراک رایگان بیش از حد مجاز است. لطفاً ۱۰ دقیقه دیگر تلاش کنید.',
    }),
    {
      status: 429,
      headers: {
        'Content-Type': 'application/json; charset=utf-8',
        'Cache-Control': 'no-store, no-cache, must-revalidate',
        Pragma: 'no-cache',
        'Retry-After': String(safeRetry),
      },
    }
  );
}

/**
 * Builds a lightweight deterministic weak ETag for Free-tier `/sub/:token` responses:
 * `W/"free-<poolRevision>-<hourBucket>-<nodeCap>-<format>-<clientVariant>-<tokenHash8>"`.
 */
export function buildFreeSubWeakEtag(params: {
  poolRevision: string;
  hourBucket: number;
  nodeCap: number;
  format: string;
  clientVariant: string;
  tokenHash8: string;
}): string {
  const parts = [
    'free',
    sanitizeEtagPart(params.poolRevision, 'v1'),
    sanitizeEtagPart(params.hourBucket, '0'),
    sanitizeEtagPart(params.nodeCap, '15'),
    sanitizeEtagPart(params.format, 'singbox'),
    sanitizeEtagPart(params.clientVariant, 'std'),
    sanitizeEtagPart(params.tokenHash8, '0').slice(0, 8),
  ];
  return `W/"${parts.join('-')}"`;
}

/**
 * Returns an immediate empty-body `304 Not Modified` response for Free-tier subscriptions
 * with matching `ETag` and `Profile-Update-Interval: 6`, skipping full compilation.
 */
export function buildFreeSubNotModifiedResponse(
  etag: string,
  extraHeaders: Record<string, string> = {}
): Response {
  return new Response(null, {
    status: 304,
    headers: {
      ETag: etag,
      'Profile-Update-Interval': String(FREE_SUB_PROFILE_UPDATE_INTERVAL_HOURS),
      'Cache-Control': 'no-store, no-cache, must-revalidate',
      Pragma: 'no-cache',
      'X-Sentra-Cache': 'HIT-304',
      'X-Sentra-Sub-Cache': 'HIT-304',
      ...extraHeaders,
    },
  });
}

/**
 * Builds a canonical `caches.default` key path for compiled Free-tier `/sub/:token` responses,
 * keyed by `sub_v` (pool epoch), hashed token, negotiated format, mode, iOS flag, hour, and cap.
 */
export function buildFreeSubEdgeCachePath(params: {
  subEpoch: string;
  tokenHash8: string;
  format: string;
  mode: string;
  clientVariant: string;
  hourBucket: number;
  nodeCap: number;
}): string {
  const cleanHash = sanitizeEtagPart(params.tokenHash8, '0').slice(0, 12);
  const cleanFormat = sanitizeEtagPart(params.format, 'singbox');
  const cleanMode = sanitizeEtagPart(params.mode || 'default', 'default');
  const cleanVariant = sanitizeEtagPart(params.clientVariant, 'std');
  const basePath = `${EDGE_CACHE_PATH_FREE_SUB_PREFIX}/${cleanHash}?fmt=${encodeURIComponent(
    cleanFormat
  )}&mode=${encodeURIComponent(cleanMode)}&cv=${encodeURIComponent(cleanVariant)}&h=${
    params.hourBucket
  }&c=${params.nodeCap}`;
  return buildVersionedCachePath(basePath, params.subEpoch);
}

/**
 * Attempts to serve a compiled Free-tier `/sub/:token` response directly from
 * Cloudflare Edge Cache (`caches.default`) in <1ms CPU with zero DB/Turso queries.
 * Supports `If-None-Match` (`304 Not Modified`) and safely ignores empty poisoned entries.
 */
export async function matchFreeSubEdgeCache(params: {
  request: Request;
  cachePath: string;
  method: string;
  expectedEtag?: string;
  extraHeaders?: Record<string, string>;
  ctx?: ExecutionContext;
}): Promise<Response | null> {
  const cache = getDefaultEdgeCache();
  if (!cache) return null;

  const cacheKey = buildEdgeCacheKeyRequest(params.cachePath, params.request);
  try {
    const cached = await cache.match(cacheKey);
    if (!cached) return null;

    const cachedText = await cached.clone().text().catch(() => '');
    if (isEmptyCacheableResponseBody(cached.headers, cachedText)) {
      const delPromise = Promise.resolve(cache.delete(cacheKey)).catch(() => false);
      if (params.ctx && typeof params.ctx.waitUntil === 'function') {
        params.ctx.waitUntil(delPromise);
      } else {
        await delPromise;
      }
      return null;
    }

    const effectiveEtag = params.expectedEtag || cached.headers.get('ETag') || '';
    const incomingIfNoneMatch = params.request.headers.get('If-None-Match');
    if (effectiveEtag && matchesWeakEtag(incomingIfNoneMatch, effectiveEtag)) {
      return buildFreeSubNotModifiedResponse(effectiveEtag, params.extraHeaders);
    }

    const headers = new Headers(cached.headers);
    headers.set('Cache-Control', 'no-store, no-cache, must-revalidate');
    headers.set('Pragma', 'no-cache');
    headers.set('Profile-Update-Interval', String(FREE_SUB_PROFILE_UPDATE_INTERVAL_HOURS));
    headers.set('X-Sentra-Cache', 'HIT');
    headers.set('X-Sentra-Sub-Cache', 'HIT');
    if (effectiveEtag) {
      headers.set('ETag', effectiveEtag);
    }
    if (params.extraHeaders) {
      for (const [k, v] of Object.entries(params.extraHeaders)) {
        headers.set(k, v);
      }
    }

    return new Response(params.method === 'HEAD' ? null : cachedText, {
      status: 200,
      headers,
    });
  } catch (err) {
    console.warn('[Sentra FreeSub EdgeCache Match Error]', params.cachePath, err);
    return null;
  }
}

/**
 * Stores a non-empty compiled Free-tier `/sub/:token` HTTP response in Cloudflare Edge Cache
 * (`caches.default`) for 5 minutes (300s). Never calls `KV.put`.
 */
export async function storeFreeSubEdgeCache(params: {
  cachePath: string;
  body: string;
  headers: Record<string, string>;
  origin?: string | Request | null;
  ctx?: ExecutionContext;
  ttlSeconds?: number;
}): Promise<boolean> {
  const cache = getDefaultEdgeCache();
  if (!cache) return false;

  const storeHeaders = new Headers(params.headers);
  if (isEmptyCacheableResponseBody(storeHeaders, params.body)) {
    return false;
  }

  const ttl = Math.max(30, Math.floor(params.ttlSeconds ?? FREE_SUB_EDGE_TTL_SECONDS));
  storeHeaders.set('Cache-Control', `public, max-age=${ttl}`);
  storeHeaders.delete('Pragma');
  storeHeaders.set('X-Sentra-Cache', 'HIT');
  storeHeaders.set('X-Sentra-Sub-Cache', 'HIT');

  const cacheKey = buildEdgeCacheKeyRequest(params.cachePath, params.origin);
  const toStore = new Response(params.body, {
    status: 200,
    headers: storeHeaders,
  });

  const putPromise = Promise.resolve(cache.put(cacheKey, toStore))
    .then(() => true)
    .catch((err) => {
      console.warn('[Sentra FreeSub EdgeCache Put Error]', params.cachePath, err);
      return false;
    });

  if (params.ctx && typeof params.ctx.waitUntil === 'function') {
    params.ctx.waitUntil(putPromise);
    return true;
  }
  return await putPromise;
}

/**
 * Reads the healthy harvested node pool (up to 200 nodes) from Cloudflare Edge Cache
 * (`caches.default`), keyed by `sub_v` so any epoch bump invalidates immediately.
 */
export async function getCachedHealthyPoolFromEdge(
  subEpoch: string | undefined,
  origin?: string | Request | null,
  nowMs: number = Date.now()
): Promise<ActiveNodesPoolSnapshot | null> {
  const cache = getDefaultEdgeCache();
  if (!cache) return null;

  const cachePath = buildVersionedCachePath(
    EDGE_CACHE_PATH_FREE_HEALTHY_POOL,
    subEpoch || 'v1'
  );
  const cacheKey = buildEdgeCacheKeyRequest(cachePath, origin);
  try {
    const cached = await cache.match(cacheKey);
    if (!cached || cached.status !== 200) return null;
    const parsed = (await cached.json()) as Partial<ActiveNodesPoolSnapshot> | null;
    if (
      !parsed ||
      typeof parsed.version !== 'string' ||
      !parsed.version ||
      !Array.isArray(parsed.donated) ||
      !Array.isArray(parsed.core)
    ) {
      return null;
    }
    const hasNodes =
      parsed.donated.length > 0 ||
      parsed.core.some(
        (c) =>
          c.is_active !== 0 &&
          typeof c.server_address === 'string' &&
          c.server_address.trim() !== '' &&
          c.server_address !== '127.0.0.1'
      );
    if (!hasNodes) return null;
    if (subEpoch && parsed.subEpoch && parsed.subEpoch !== subEpoch) {
      return null;
    }
    return {
      version: parsed.version,
      subEpoch: parsed.subEpoch || subEpoch,
      fetchedAtMs: nowMs,
      donated: parsed.donated,
      core: parsed.core,
      hasActiveGaming: Boolean(parsed.hasActiveGaming),
      locations: Array.isArray(parsed.locations) ? parsed.locations : [],
    };
  } catch (err) {
    console.warn('[Sentra Pool EdgeCache Match Error]', cachePath, err);
    return null;
  }
}

/**
 * Stores a non-empty healthy active node pool snapshot in Cloudflare Edge Cache
 * (`caches.default`) for 5 minutes (300s), keyed by `sub_v`, with zero `KV.put`.
 */
export async function putCachedHealthyPoolInEdge(
  subEpoch: string | undefined,
  snapshot: ActiveNodesPoolSnapshot,
  origin?: string | Request | null,
  ctx?: ExecutionContext,
  ttlSeconds: number = FREE_POOL_EDGE_TTL_SECONDS
): Promise<boolean> {
  const cache = getDefaultEdgeCache();
  if (!cache) return false;
  const hasNodes =
    snapshot.donated.length > 0 ||
    snapshot.core.some(
      (c) =>
        c.is_active !== 0 &&
        typeof c.server_address === 'string' &&
        c.server_address.trim() !== '' &&
        c.server_address !== '127.0.0.1'
    );
  if (!hasNodes) return false;

  const cachePath = buildVersionedCachePath(
    EDGE_CACHE_PATH_FREE_HEALTHY_POOL,
    subEpoch || snapshot.subEpoch || 'v1'
  );
  const cacheKey = buildEdgeCacheKeyRequest(cachePath, origin);
  const safeTtl = Math.max(30, Math.floor(ttlSeconds));
  const payload = JSON.stringify({
    version: snapshot.version,
    subEpoch: snapshot.subEpoch || subEpoch || 'v1',
    donated: snapshot.donated.slice(0, 200),
    core: snapshot.core,
    hasActiveGaming: snapshot.hasActiveGaming,
    locations: snapshot.locations,
  });

  const toStore = new Response(payload, {
    status: 200,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': `public, max-age=${safeTtl}`,
      'X-Sentra-Sub-Version': snapshot.subEpoch || subEpoch || 'v1',
    },
  });

  const putPromise = Promise.resolve(cache.put(cacheKey, toStore))
    .then(() => true)
    .catch((err) => {
      console.warn('[Sentra Pool EdgeCache Put Error]', cachePath, err);
      return false;
    });

  if (ctx && typeof ctx.waitUntil === 'function') {
    ctx.waitUntil(putPromise);
    return true;
  }
  return await putPromise;
}
