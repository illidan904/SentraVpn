/**
 * Cloudflare Edge Cache API (`caches.default`) wrapper for SentraVPN Worker.
 *
 * Serves high-traffic read-only GET endpoints directly from Cloudflare's Edge
 * POP cache with ZERO Cloudflare D1 reads and ZERO Cloudflare KV reads/writes.
 *
 * Exposes `X-Sentra-Cache: HIT | MISS` diagnostic headers and supports targeted
 * `caches.default.delete(...)` invalidation whenever QualityEngine or an admin
 * updates nodes, subscription sources, or client release versions.
 */

export const EDGE_TTL_NODES_SECONDS = 180; // 3 minutes for active nodes & locations
export const EDGE_TTL_PUBLIC_NODES_SECONDS = 60; // 60s fresh edge TTL for public /nodes
export const EDGE_SWR_PUBLIC_NODES_SECONDS = 300; // 5m stale-while-revalidate for public /nodes
export const EDGE_TTL_METADATA_SECONDS = 600; // 10 minutes for app version & sing-box rule-sets

export const DEFAULT_EDGE_ORIGIN = 'https://pol.cyberservice.sbs';

export const EDGE_CACHE_PATHS = {
  NODES_ACTIVE: '/__edge_cache/v1/nodes/active',
  NODES_SNAPSHOT: '/__edge_cache/v1/nodes/snapshot',
  INTERNAL_SNAPSHOT: '/__edge_cache/v1/internal/snapshot',
  PUBLIC_NODES: '/__edge_cache/v1/public/nodes',
  CLIENT_LOCATIONS: '/__edge_cache/v1/client/locations',
  CLIENT_VERSION: '/__edge_cache/v1/client/version',
  RULE_SETS_INDEX: '/__edge_cache/v1/client/rule-sets',
  BOOTSTRAP: '/__edge_cache/v1/bootstrap',
  INTELLIGENCE: '/__edge_cache/v1/intelligence',
} as const;

/**
 * Computes a deterministic 64-bit FNV-1a ETag (`"<16-hex>"`) over serialized payload bytes
 * so identical node lists across isolates yield identical ETags and `304 Not Modified` hits.
 */
export function computeDeterministicPayloadEtag(payload: string): string {
  let h1 = 0x811c9dc5;
  let h2 = 0x9e3779b1;
  for (let i = 0; i < payload.length; i += 1) {
    const ch = payload.charCodeAt(i);
    h1 ^= ch;
    h1 = Math.imul(h1, 0x01000193);
    h2 ^= ch + (i & 0xff);
    h2 = Math.imul(h2, 0x85ebca6b);
  }
  const hex = `${(h1 >>> 0).toString(16).padStart(8, '0')}${(h2 >>> 0).toString(16).padStart(8, '0')}`;
  return `"sn-${hex}"`;
}

/**
 * Builds a lightweight revision-based weak ETag (`W/"<part1>-<part2>..."`)
 * without expensive SHA/MD5 hashing so Worker CPU stays well under 1ms.
 */
export function buildRevisionEtag(
  parts: Array<string | number | null | undefined>
): string {
  const cleaned = parts
    .map((p) =>
      String(p ?? '0')
        .trim()
        .replace(/[^A-Za-z0-9._:]/g, '')
        .slice(0, 48)
    )
    .filter(Boolean);
  return `W/"${cleaned.join('-') || '0'}"`;
}

/**
 * Checks whether an incoming `If-None-Match` header matches the current ETag
 * per RFC 7232 weak comparison semantics.
 */
export function matchesWeakEtag(
  ifNoneMatchHeader: string | null | undefined,
  currentEtag: string
): boolean {
  if (!ifNoneMatchHeader) return false;
  const normalize = (tag: string): string =>
    tag.trim().replace(/^W\//i, '').replace(/^"|"$/g, '');
  const target = normalize(currentEtag);
  if (!target) return false;

  return ifNoneMatchHeader
    .split(',')
    .map((part) => part.trim())
    .some((candidate) => candidate === '*' || normalize(candidate) === target);
}

/**
 * Builds an instant empty-body `304 Not Modified` response with `ETag`,
 * `Cache-Control`, and `X-Sentra-Cache: HIT-304`.
 */
export function buildNotModifiedResponse(
  etag: string,
  cacheControl = `public, max-age=${EDGE_TTL_NODES_SECONDS}`
): Response {
  return new Response(null, {
    status: 304,
    headers: {
      ETag: etag,
      'Cache-Control': cacheControl,
      'X-Sentra-Cache': 'HIT-304',
    },
  });
}

let testEdgeCacheOverride: Cache | null | undefined = undefined;
let lastKnownEdgeOrigin: string = DEFAULT_EDGE_ORIGIN;

/**
 * Allows unit tests running in Node.js (where `caches.default` is undefined)
 * to inject an in-memory `Cache` implementation and verify real HIT/MISS/delete flows.
 */
export function setEdgeCacheOverrideForTests(cache: Cache | null | undefined): void {
  testEdgeCacheOverride = cache;
}

export function resetEdgeOriginForTests(): void {
  lastKnownEdgeOrigin = DEFAULT_EDGE_ORIGIN;
}

export function getDefaultEdgeCache(): Cache | null {
  if (testEdgeCacheOverride !== undefined) {
    return testEdgeCacheOverride;
  }
  const g = globalThis as unknown as { caches?: { default?: Cache } };
  if (g.caches && g.caches.default) {
    return g.caches.default;
  }
  return null;
}

export function resolveEdgeOrigin(source?: string | Request | null): string {
  if (source) {
    try {
      const rawUrl = typeof source === 'string' ? source : source.url;
      const parsed = new URL(rawUrl);
      if (parsed.protocol === 'https:' || parsed.protocol === 'http:') {
        lastKnownEdgeOrigin = parsed.origin;
        return parsed.origin;
      }
    } catch {
      // Fallback to last known origin
    }
  }
  return lastKnownEdgeOrigin || DEFAULT_EDGE_ORIGIN;
}

export function buildEdgeCacheKeyRequest(path: string, origin?: string | Request | null): Request {
  const baseOrigin = resolveEdgeOrigin(origin);
  const normalizedPath = path.startsWith('/') ? path : `/${path}`;
  return new Request(`${baseOrigin}${normalizedPath}`, { method: 'GET' });
}

/**
 * Appends a canonical protocol filter query segment (`?proto=...`) to an Edge Cache path
 * only when a client sends a restrictive `X-Supported-Protocols` header. Default clients
 * continue using the exact base path so invalidation and cache hit ratios remain maximal.
 */
export function buildProtocolAwareCachePath(
  basePath: string,
  canonicalProtocolKey: string | null | undefined
): string {
  const cleanKey = (canonicalProtocolKey || '').trim().toLowerCase();
  if (!cleanKey) return basePath;
  const sep = basePath.includes('?') ? '&' : '?';
  return `${basePath}${sep}proto=${encodeURIComponent(cleanKey)}`;
}

/**
 * Keys an Edge Cache path by `sub_v` (and optional protocol filter) so bumping
 * Upstash `cache:sub:version` immediately busts every POP-local `caches.default`
 * entry without relying on POP-local `cache.delete()`.
 */
export function buildVersionedCachePath(
  basePath: string,
  subVersion: string | number | null | undefined,
  canonicalProtocolKey?: string | null
): string {
  const cleanVersion = String(subVersion ?? '')
    .trim()
    .replace(/[^A-Za-z0-9._-]/g, '')
    .slice(0, 48);
  let nextPath = basePath;
  if (cleanVersion) {
    const sep = nextPath.includes('?') ? '&' : '?';
    nextPath = `${nextPath}${sep}v=${encodeURIComponent(cleanVersion)}`;
  }
  return buildProtocolAwareCachePath(nextPath, canonicalProtocolKey);
}

const META_OUTBOUND_TYPES = new Set(['selector', 'urltest', 'direct', 'block', 'dns']);

export function isEmptyCacheableResponseBody(
  headers: Headers,
  bodyText: string
): boolean {
  if (headers.get('X-Sentra-Cache') === 'BYPASS-EMPTY') {
    return true;
  }
  if (headers.get('X-Sentra-Cache-Skip') === '1') {
    return true;
  }
  const nodesCountHeader = headers.get('X-Sentra-Nodes-Count');
  if (nodesCountHeader !== null && nodesCountHeader.trim() === '0') {
    return true;
  }

  const trimmed = bodyText.trim();
  if (!trimmed) {
    return true;
  }

  const ct = (headers.get('Content-Type') || '').toLowerCase();
  if (ct.includes('json') || trimmed.startsWith('[') || trimmed.startsWith('{')) {
    try {
      const parsed = JSON.parse(trimmed) as unknown;
      if (Array.isArray(parsed)) {
        return parsed.length === 0;
      }
      if (parsed && typeof parsed === 'object') {
        const obj = parsed as Record<string, unknown>;
        const keys = Object.keys(obj);
        if (keys.length === 0) return true;
        if (typeof obj.count === 'number' && obj.count === 0) return true;
        if (typeof obj.total === 'number' && obj.total === 0) return true;
        if (Array.isArray(obj.nodes) && obj.nodes.length === 0) {
          if (!Array.isArray(obj.outbounds) || obj.outbounds.length === 0) {
            return true;
          }
        }
        // Detect sing-box profiles that only contain meta/fallback direct outbounds
        if (!('nodes' in obj) && Array.isArray(obj.outbounds) && !('count' in obj) && !('total' in obj)) {
          const hasRealOutbound = (obj.outbounds as unknown[]).some((ob) => {
            if (!ob || typeof ob !== 'object') return false;
            const rec = ob as Record<string, unknown>;
            const t = String(rec.type || '').trim().toLowerCase();
            if (!t || META_OUTBOUND_TYPES.has(t)) return false;
            return true;
          });
          if (!hasRealOutbound) return true;
        }
      }
    } catch {
      // Non-JSON body; fall through
    }
  }

  return false;
}

/**
 * Wraps a GET response producer with Cloudflare Edge Cache (`caches.default`)
 * and optional revision-based `ETag` / `If-None-Match` (`304 Not Modified`).
 * - Never caches empty responses (`[]`, empty node pools, fallback-only profiles, `X-Sentra-Nodes-Count: 0`,
 *   or `Cache-Control: no-store`) and purges any previously poisoned empty cache entry on read.
 * - On `If-None-Match` match: returns `304 Not Modified` with `X-Sentra-Cache: HIT-304`.
 * - On HIT: returns cached response immediately with `X-Sentra-Cache: HIT`.
 * - On MISS: runs `producer()`, stores non-empty HTTP 200 responses with
 *   `Cache-Control: public, max-age=<ttlSeconds>`, and returns with `X-Sentra-Cache: MISS`.
 */
export async function withEdgeCache(params: {
  cachePath: string;
  ttlSeconds: number;
  staleWhileRevalidateSeconds?: number;
  origin?: string | Request | null;
  request?: Request;
  etag?: string;
  ctx?: ExecutionContext;
  shouldCache?: (response: Response, bodyText: string) => boolean;
  producer: () => Promise<Response>;
}): Promise<Response> {
  const cache = getDefaultEdgeCache();
  const originSource = params.origin ?? params.request ?? null;
  const cacheKey = buildEdgeCacheKeyRequest(params.cachePath, originSource);
  const swrSec =
    typeof params.staleWhileRevalidateSeconds === 'number' &&
    params.staleWhileRevalidateSeconds > 0
      ? Math.floor(params.staleWhileRevalidateSeconds)
      : 0;
  const cacheControl =
    swrSec > 0
      ? `public, max-age=${params.ttlSeconds}, stale-while-revalidate=${swrSec}`
      : `public, max-age=${params.ttlSeconds}`;
  const incomingIfNoneMatch =
    params.request?.headers.get('If-None-Match') ??
    (params.origin instanceof Request ? params.origin.headers.get('If-None-Match') : null);

  if (params.etag && matchesWeakEtag(incomingIfNoneMatch, params.etag)) {
    return buildNotModifiedResponse(params.etag, cacheControl);
  }

  if (cache) {
    try {
      const cached = await cache.match(cacheKey);
      if (cached) {
        const cachedText = await cached.clone().text().catch(() => '');
        const poisonedEmpty = isEmptyCacheableResponseBody(cached.headers, cachedText);
        if (poisonedEmpty) {
          const delPromise = Promise.resolve(cache.delete(cacheKey)).catch(() => false);
          if (params.ctx && typeof params.ctx.waitUntil === 'function') {
            params.ctx.waitUntil(delPromise);
          } else {
            await delPromise;
          }
        } else {
          const cachedEtag = params.etag || cached.headers.get('ETag') || '';
          if (cachedEtag && matchesWeakEtag(incomingIfNoneMatch, cachedEtag)) {
            return buildNotModifiedResponse(cachedEtag, cacheControl);
          }
          const headers = new Headers(cached.headers);
          headers.set('X-Sentra-Cache', 'HIT');
          if (!headers.get('Cache-Control')) {
            headers.set('Cache-Control', cacheControl);
          }
          if (cachedEtag && !headers.get('ETag')) {
            headers.set('ETag', cachedEtag);
          }
          return new Response(cached.body, {
            status: cached.status,
            statusText: cached.statusText,
            headers,
          });
        }
      }
    } catch (err) {
      console.warn('[Sentra EdgeCache Match Error]', params.cachePath, err);
    }
  }

  const fresh = await params.producer();
  if (fresh.status !== 200) {
    return fresh;
  }

  const bodyBuf = await fresh.arrayBuffer();
  const bodyText = new TextDecoder().decode(bodyBuf);
  const skipCache =
    isEmptyCacheableResponseBody(fresh.headers, bodyText) ||
    (typeof params.shouldCache === 'function' && !params.shouldCache(fresh, bodyText));

  const clientHeaders = new Headers(fresh.headers);
  if (skipCache) {
    clientHeaders.set('Cache-Control', 'no-store, no-cache, must-revalidate');
    clientHeaders.set('X-Sentra-Cache', 'BYPASS-EMPTY');
    return new Response(bodyBuf, {
      status: 200,
      headers: clientHeaders,
    });
  }

  clientHeaders.set('Cache-Control', cacheControl);
  clientHeaders.set('X-Sentra-Cache', 'MISS');
  const effectiveEtag = params.etag || clientHeaders.get('ETag') || '';
  if (effectiveEtag) {
    clientHeaders.set('ETag', effectiveEtag);
  }

  if (cache) {
    const storeHeaders = new Headers(clientHeaders);
    storeHeaders.set('X-Sentra-Cache', 'HIT');
    const toStore = new Response(bodyBuf.slice(0), {
      status: 200,
      headers: storeHeaders,
    });
    const putPromise = Promise.resolve(cache.put(cacheKey, toStore)).catch((err) => {
      console.warn('[Sentra EdgeCache Put Error]', params.cachePath, err);
    });
    if (params.ctx && typeof params.ctx.waitUntil === 'function') {
      params.ctx.waitUntil(putPromise);
    } else {
      await putPromise;
    }
  }

  if (effectiveEtag && matchesWeakEtag(incomingIfNoneMatch, effectiveEtag)) {
    return buildNotModifiedResponse(effectiveEtag, cacheControl);
  }

  return new Response(bodyBuf, {
    status: 200,
    headers: clientHeaders,
  });
}

async function deleteEdgeCachePaths(
  paths: readonly string[],
  origin?: string | Request | null
): Promise<number> {
  const cache = getDefaultEdgeCache();
  if (!cache) return 0;

  let deleted = 0;
  await Promise.allSettled(
    paths.map(async (p) => {
      try {
        const keyReq = buildEdgeCacheKeyRequest(p, origin);
        const ok = await cache.delete(keyReq);
        if (ok) deleted += 1;
      } catch (err) {
        console.warn('[Sentra EdgeCache Delete Error]', p, err);
      }
    })
  );
  return deleted;
}

/**
 * Purges Edge-cached node, snapshot & location responses immediately after QualityEngine
 * health-report updates or admin node/sublink additions/deletions.
 */
export async function invalidateEdgeNodesCache(
  origin?: string | Request | null
): Promise<number> {
  return await deleteEdgeCachePaths(
    [
      EDGE_CACHE_PATHS.NODES_ACTIVE,
      EDGE_CACHE_PATHS.NODES_SNAPSHOT,
      EDGE_CACHE_PATHS.INTERNAL_SNAPSHOT,
      EDGE_CACHE_PATHS.PUBLIC_NODES,
      EDGE_CACHE_PATHS.CLIENT_LOCATIONS,
      EDGE_CACHE_PATHS.BOOTSTRAP,
      '/nodes',
      '/v1/nodes',
      '/api/nodes',
      '/api/v1/nodes',
      '/api/v1/nodes/active',
      '/sub',
      '/api/v1/nodes/snapshot',
    ],
    origin
  );
}

/**
 * Purges Edge-cached `/v1/intelligence` snapshot entries immediately after updates.
 */
export async function invalidateEdgeIntelligenceCache(
  origin?: string | Request | null
): Promise<number> {
  return await deleteEdgeCachePaths(
    [EDGE_CACHE_PATHS.INTELLIGENCE, '/v1/intelligence', '/api/v1/intelligence'],
    origin
  );
}

/**
 * Purges Edge-cached client version & release metadata immediately after a new
 * APK/EXE/ZIP release is synced or uploaded via Telegram.
 */
export async function invalidateEdgeVersionCache(
  origin?: string | Request | null
): Promise<number> {
  return await deleteEdgeCachePaths([EDGE_CACHE_PATHS.CLIENT_VERSION], origin);
}

/**
 * Built-in lightweight sing-box 1.14+ headless rule-sets served from Edge Cache
 * (10-minute TTL, zero D1/KV reads).
 */
export const SINGBOX_RULE_SETS: Record<string, Record<string, unknown>> = {
  'iran-direct': {
    version: 3,
    rules: [
      {
        domain_suffix: ['.ir', '.shaparak.ir', '.bankmellat.ir', '.bmi.ir', '.digikala.com', '.snapp.ir', '.aparat.com'],
        ip_cidr: ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '127.0.0.0/8'],
      },
    ],
  },
  'ads-block': {
    version: 3,
    rules: [
      {
        domain_suffix: [
          'doubleclick.net',
          'googlesyndication.com',
          'googleadservices.com',
          'adnxs.com',
          'taboola.com',
          'outbrain.com',
          'yektanet.com',
          'tapsell.ir',
        ],
      },
    ],
  },
};
