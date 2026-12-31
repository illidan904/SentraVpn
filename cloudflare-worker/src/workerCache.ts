import { computeEffectiveNodeScore } from './circuitBreaker.ts';
import {
  compileClientSingboxConfig,
  compilePlanTierSingboxConfig,
  compileV2RaySubscriptionBase64,
  filterDonatedForPlanTier,
} from './singboxCompiler.ts';
import {
  computeActiveNodesVersionHash,
  getOrLoadActiveNodesCache,
  getOrLoadCompiledPlanConfigCache,
  invalidateActiveNodesKvCache,
  invalidateSystemSettingsKvCache,
  L1_ACTIVE_NODES_TTL_MS,
  resetKvL1CachesForTests,
  type ActiveNodesPoolSnapshot,
  type CachedLocationSummary,
  type CachedTopicRoutingConfig,
  type CompiledPlanConfigSnapshot,
} from './kvCache.ts';
import { invalidateEdgeNodesCache } from './edgeCache.ts';
import {
  FREE_POOL_EDGE_TTL_SECONDS,
  FREE_POOL_ISOLATE_TTL_MS,
  getCachedHealthyPoolFromEdge,
  putCachedHealthyPoolInEdge,
  resetFreeTierOptimizationForTests,
} from './freeTierOptimization.ts';
import {
  FALLBACK_MAX_STALE_MS,
  filterEligibleActiveDonatedNodesWithDiagnostics,
  getNodeCheckTimestampMs,
  MIN_FRESH_NODES_BEFORE_FALLBACK,
  parseUtcTimestampMs,
  resolveNodeStaleWindowMs,
} from './nodeFilters.ts';
import { IRAN_ISP_PROFILES } from '../../shared/iranIsps.js';
import {
  bumpSubCacheEpochRedis,
  getSubCacheEpochRedis,
  resetUpstashFallbackForTests,
  upstashDel,
  upstashGet,
  upstashGetJson,
  upstashSetJson,
} from './upstash.ts';
import {
  fetchActiveHarvestedNodesFromTurso,
  getAppSettingFromTurso,
  isTursoConfigured,
  TURSO_SETTING_HARVESTER_NODES_ENABLED,
} from './turso.ts';
import {
  inspectAndPromoteWhenZeroActiveNodes,
  resetEdgeProbeStateForTests,
} from './edgeNodeProbe.ts';
import type {
  ClientPlatform,
  ClientRuntimeParams,
  ConnectionMode,
  DonatedOutboundRow,
  Env,
  OutboundRow,
  PlanTier,
} from './types.ts';

export const UPSTASH_CACHE_KEY_ACTIVE_NODES = 'cache:nodes:active';
export const UPSTASH_CACHE_KEY_WG_NODES = 'cache:wg_nodes';
export const UPSTASH_KEY_HARVESTER_NODES_ENABLED = 'settings:harvester_nodes_enabled';
export const UPSTASH_SUB_CACHE_KEYS = [
  'cache:sub:nodes',
  'cache:nodes:snapshot',
  'cache:compiled:free',
  'cache:compiled:pro',
  'cache:compiled:flow_plus',
] as const;
export const UPSTASH_ACTIVE_NODES_TTL_SEC = 300;

export type {
  ActiveNodesPoolSnapshot,
  CachedLocationSummary,
  CachedTopicRoutingConfig,
  CompiledPlanConfigSnapshot,
};

export const ISOLATE_CACHE_TTL_MS = L1_ACTIVE_NODES_TTL_MS; // 5 minutes per Worker isolate
const MAX_COMPILED_VARIANTS = 64;
const MAX_RATE_LIMIT_IPS = 1000;
const D1_BATCH_CHUNK_SIZE = 50;

interface CompiledSingboxEntry {
  config: Record<string, unknown>;
  json: string;
}

export interface CachedAppReleaseVersions {
  androidUrl: string;
  windowsUrl: string;
  androidVersion: string;
  windowsVersion: string;
  expiresAtMs: number;
}

interface IsolateCacheStore {
  lastPoolVersion: string;
  compiledSingbox: Map<string, CompiledSingboxEntry>;
  compiledV2Ray: Map<string, string>;
  appReleases: CachedAppReleaseVersions | null;
}

function createEmptyStore(): IsolateCacheStore {
  return {
    lastPoolVersion: '',
    compiledSingbox: new Map(),
    compiledV2Ray: new Map(),
    appReleases: null,
  };
}

// Production Cloudflare Workers D1Database instances share one isolate-wide cache.
// Plain JS mock DB objects in unit tests get isolated WeakMap slots so separate
// test databases never pollute each other while repeated requests on the same DB
// exercise real cache hits and invalidation.
let globalIsolateStore: IsolateCacheStore = createEmptyStore();
const mockDbStores = new WeakMap<object, IsolateCacheStore>();

function getStore(db: D1Database): IsolateCacheStore {
  if (db && typeof db === 'object' && db.constructor === Object) {
    let store = mockDbStores.get(db);
    if (!store) {
      store = createEmptyStore();
      mockDbStores.set(db, store);
    }
    return store;
  }
  return globalIsolateStore;
}

export function resetAllWorkerCachesForTests(): void {
  globalIsolateStore = createEmptyStore();
  ipRateLimitStore.clear();
  resetKvL1CachesForTests();
  resetUpstashFallbackForTests();
  resetEdgeProbeStateForTests();
  resetFreeTierOptimizationForTests();
}

/**
 * Executes an array of prepared D1 statements in chunks via `db.batch()` to
 * minimize network round-trips and Worker CPU time. Falls back sequentially
 * only for minimal unit-test adapters that omit `.batch()`.
 */
export async function executeD1Batch<T = unknown>(
  db: D1Database,
  statements: D1PreparedStatement[],
  chunkSize: number = D1_BATCH_CHUNK_SIZE
): Promise<D1Result<T>[]> {
  if (statements.length === 0) return [];
  const results: D1Result<T>[] = [];
  const hasBatch = typeof db.batch === 'function';

  for (let i = 0; i < statements.length; i += chunkSize) {
    const chunk = statements.slice(i, i + chunkSize);
    if (hasBatch) {
      const batchRes = await db.batch<T>(chunk);
      results.push(...batchRes);
    } else {
      for (const stmt of chunk) {
        const res = await stmt.all<T>();
        results.push(res);
      }
    }
  }
  return results;
}

function deriveHasActiveGaming(
  donated: DonatedOutboundRow[],
  core: OutboundRow[]
): boolean {
  for (const row of donated) {
    if (row.allow_gaming === 1 || row.assigned_tier === 'gaming') {
      return true;
    }
  }
  for (const row of core) {
    if (row.server_address !== '127.0.0.1' && row.mode_category === 'gaming') {
      return true;
    }
  }
  return false;
}

function deriveLocations(donated: DonatedOutboundRow[]): CachedLocationSummary[] {
  const byCountry = new Map<string, CachedLocationSummary>();
  for (const row of donated) {
    const code = (row.country_code || 'XX').toUpperCase();
    const name = row.country_name || 'جهانی 🌍';
    const key = `${code}|${name}`;
    const ping = Number.isFinite(Number(row.latency_ms)) ? Number(row.latency_ms) : 9999;
    const prev = byCountry.get(key);
    if (!prev) {
      byCountry.set(key, {
        country_code: row.country_code || 'XX',
        country_name: name,
        active_nodes: 1,
        best_ping: ping,
      });
    } else {
      prev.active_nodes += 1;
      if (ping < prev.best_ping) {
        prev.best_ping = ping;
      }
    }
  }
  return Array.from(byCountry.values()).sort((a, b) => a.best_ping - b.best_ping);
}

/**
 * Loads the active nodes pool (`donated_outbounds` + `outbounds`) via 3-tier cache:
 *   L1: Isolate RAM (5 minutes, 0 KV reads, 0 D1 reads)
 *   L2: Cloudflare KV `cache:active_nodes_v1` (1 hour, 0 D1 reads, 0 KV writes)
 *   L3: Single batched D1 read with narrow columns -> populates L1 & L2
 */
export type UpstashEnvLike = Pick<
  Env,
  | 'UPSTASH_REDIS_REST_URL'
  | 'UPSTASH_REDIS_REST_TOKEN'
  | 'TURSO_DATABASE_URL'
  | 'TURSO_AUTH_TOKEN'
  | 'NODE_STALE_MINUTES'
> & {
  GITHUB_TOKEN?: string;
};

const ZERO_NODE_RECHECK_COOLDOWN_MS = 15_000;
const zeroNodeLastCheckByDb = new WeakMap<object, number>();
let globalZeroNodeLastCheckMs = 0;

function hasAnyRealActiveNode(donated: DonatedOutboundRow[], core: OutboundRow[]): boolean {
  if (donated.length > 0) return true;
  return core.some(
    (c) =>
      c.is_active !== 0 &&
      typeof c.server_address === 'string' &&
      c.server_address.trim() !== '' &&
      c.server_address !== '127.0.0.1'
  );
}

function getLastZeroNodeCheckMs(db: D1Database): number {
  if (db && typeof db === 'object' && db.constructor === Object) {
    return zeroNodeLastCheckByDb.get(db) ?? 0;
  }
  return globalZeroNodeLastCheckMs;
}

function setLastZeroNodeCheckMs(db: D1Database, tsMs: number): void {
  if (db && typeof db === 'object' && db.constructor === Object) {
    zeroNodeLastCheckByDb.set(db, tsMs);
  } else {
    globalZeroNodeLastCheckMs = tsMs;
  }
}

export async function invalidateAllUpstashIspCaches(upstashEnv?: UpstashEnvLike | null): Promise<void> {
  if (!upstashEnv) return;
  const keys = IRAN_ISP_PROFILES.map((p) => `cache:isp:${p.id}`);
  keys.push('cache:isp:unknown', 'cache:isp:adaptive_unknown');
  await upstashDel(upstashEnv, ...keys).catch(() => false);
}

export async function isHarvesterNodesEnabled(
  env?: (UpstashEnvLike & { DB?: D1Database }) | null
): Promise<boolean> {
  if (!env) return true;
  if (env.UPSTASH_REDIS_REST_URL && env.UPSTASH_REDIS_REST_TOKEN) {
    const raw = await upstashGet(env, UPSTASH_KEY_HARVESTER_NODES_ENABLED).catch(() => null);
    if (raw !== null) {
      const clean = raw.trim().replace(/^"|"$/g, '').toLowerCase();
      if (clean === '0' || clean === 'false' || clean === 'off') return false;
      if (clean === '1' || clean === 'true' || clean === 'on') return true;
    }
  }
  if (isTursoConfigured(env)) {
    const fromTurso = await getAppSettingFromTurso(env, TURSO_SETTING_HARVESTER_NODES_ENABLED).catch(() => null);
    if (fromTurso !== null) {
      const clean = fromTurso.trim().toLowerCase();
      if (clean === '0' || clean === 'false' || clean === 'off') return false;
      if (clean === '1' || clean === 'true' || clean === 'on') return true;
    }
  }
  if (env.DB) {
    try {
      const row = await env.DB.prepare(
        `SELECT value FROM system_settings WHERE key = ? LIMIT 1`
      )
        .bind(TURSO_SETTING_HARVESTER_NODES_ENABLED)
        .first<{ value: string }>();
      if (row && typeof row.value === 'string') {
        const clean = row.value.trim().toLowerCase();
        if (clean === '0' || clean === 'false' || clean === 'off') return false;
        if (clean === '1' || clean === 'true' || clean === 'on') return true;
      }
    } catch {
      // Ignore missing system_settings table in minimal DBs
    }
  }
  return true;
}

/**
 * Computes a collision-safe deduplication key for a donated/harvested node:
 * uses `fingerprint_sha256` when present, otherwise includes a credential/raw_link
 * discriminator so distinct nodes behind a shared CDN host:port are not collapsed.
 */
export function computeNodeDedupKey(row: Pick<DonatedOutboundRow, 'fingerprint_sha256' | 'protocol' | 'server_address' | 'server_port' | 'raw_link' | 'config_json' | 'compiled_outbound_json'>): string {
  const fp = String(row.fingerprint_sha256 || '').trim().toLowerCase();
  if (fp) return `fp:${fp}`;
  const proto = String(row.protocol || '').trim().toLowerCase();
  const host = String(row.server_address || '').trim().toLowerCase();
  const port = Number(row.server_port || 0);
  const rawLink = String(row.raw_link || '').trim().split('#')[0];
  let credHint = '';
  if (rawLink) {
    const schemeSep = rawLink.indexOf('://');
    const atIdx = rawLink.indexOf('@', schemeSep >= 0 ? schemeSep + 3 : 0);
    if (schemeSep >= 0 && atIdx > schemeSep) {
      credHint = rawLink.slice(schemeSep + 3, atIdx);
    } else if (/^vmess:\/\//i.test(rawLink)) {
      credHint = rawLink.slice(8, 72);
    } else {
      credHint = rawLink.slice(0, 64);
    }
  } else {
    const cfgRaw = String(row.compiled_outbound_json || row.config_json || '');
    const uuidMatch = /"uuid"\s*:\s*"([^"]+)"/.exec(cfgRaw);
    const passMatch = /"password"\s*:\s*"([^"]+)"/.exec(cfgRaw);
    credHint = (uuidMatch?.[1] || passMatch?.[1] || '').trim();
  }
  return `ep:${proto}|${host}|${port}|${credHint}`;
}

export interface D1TursoMergeResult {
  merged: DonatedOutboundRow[];
  droppedByTursoOverride: number;
  keptD1OverStaleTurso: number;
  tursoAdded: number;
}

function isRowHealthyAndActive(row: DonatedOutboundRow, nowMs: number): boolean {
  const st = String(row.status || '').trim().toLowerCase();
  if (st && st !== 'active') return false;
  const qRaw = String(row.quarantine_until || '').trim();
  if (qRaw) {
    const qMs = parseUtcTimestampMs(qRaw);
    if (Number.isFinite(qMs) && qMs > nowMs) return false;
  }
  if (typeof row.health_score === 'number' && Number.isFinite(row.health_score) && row.health_score <= 0) {
    return false;
  }
  return true;
}

/**
 * Merges active D1 `donated_outbounds` with Turso `harvested_nodes` safely:
 * - Never drops an active D1 row simply because Turso returned non-empty rows.
 * - Non-harvested D1 rows (`is_harvested != 1`) are never overridden by Turso.
 * - A Turso row may override a matching harvested D1 row ONLY when the Turso row is
 *   healthy/active, fresh within `staleWindowMs`, AND has a strictly newer check timestamp
 *   (or the D1 row lacks a valid timestamp).
 */
export function mergeD1AndTursoActiveNodes(
  d1Rows: DonatedOutboundRow[],
  tursoRows: DonatedOutboundRow[] | null,
  options: {
    harvesterEnabled: boolean;
    nowMs: number;
    staleWindowMs: number;
  }
): D1TursoMergeResult {
  const { harvesterEnabled, nowMs, staleWindowMs } = options;
  const byKey = new Map<string, DonatedOutboundRow>();

  for (const row of d1Rows) {
    if (!harvesterEnabled && Number(row.is_harvested || 0) === 1) {
      continue;
    }
    const key = computeNodeDedupKey(row);
    const prev = byKey.get(key);
    if (!prev) {
      byKey.set(key, row);
      continue;
    }
    // Preserve non-harvested or newer D1 row when duplicate keys exist inside D1
    const prevHarvested = Number(prev.is_harvested || 0) === 1;
    const rowHarvested = Number(row.is_harvested || 0) === 1;
    if (prevHarvested && !rowHarvested) {
      byKey.set(key, row);
    } else if (prevHarvested === rowHarvested) {
      const prevTs = getNodeCheckTimestampMs(prev);
      const rowTs = getNodeCheckTimestampMs(row);
      if (Number.isFinite(rowTs) && (!Number.isFinite(prevTs) || rowTs > prevTs)) {
        byKey.set(key, row);
      }
    }
  }

  let droppedByTursoOverride = 0;
  let keptD1OverStaleTurso = 0;
  let tursoAdded = 0;

  if (harvesterEnabled && Array.isArray(tursoRows) && tursoRows.length > 0) {
    for (const tursoRow of tursoRows) {
      if (!isRowHealthyAndActive(tursoRow, nowMs)) {
        continue;
      }
      const key = computeNodeDedupKey(tursoRow);
      const existing = byKey.get(key);
      if (!existing) {
        byKey.set(key, tursoRow);
        tursoAdded += 1;
        continue;
      }
      if (Number(existing.is_harvested || 0) !== 1) {
        // Never overwrite an admin/community donated node with a harvested Turso copy
        continue;
      }
      const tursoTs = getNodeCheckTimestampMs(tursoRow);
      const d1Ts = getNodeCheckTimestampMs(existing);
      const isTursoFresh = Number.isFinite(tursoTs) && nowMs - tursoTs <= staleWindowMs;
      const isTursoNewer = Number.isFinite(tursoTs) && (!Number.isFinite(d1Ts) || tursoTs > d1Ts);

      if (isTursoFresh && isTursoNewer) {
        byKey.set(key, tursoRow);
        droppedByTursoOverride += 1;
      } else {
        keptD1OverStaleTurso += 1;
      }
    }
  }

  return {
    merged: Array.from(byKey.values()),
    droppedByTursoOverride,
    keptD1OverStaleTurso,
    tursoAdded,
  };
}

async function queryAndMergeActivePoolFromL3(
  db: D1Database,
  nowMs: number,
  upstashEnv?: UpstashEnvLike | null
): Promise<{ donated: DonatedOutboundRow[]; core: OutboundRow[] }> {
  const donatedStmt = db.prepare(
    `SELECT id, tag, protocol, server_address, server_port, config_json,
            compiled_outbound_json,
            latency_ms, speed_mbps, assigned_tier, health_score, status, fail_count,
            consecutive_failures, quarantine_until, score_history_json, client_fail_reports,
            raw_link, fingerprint_sha256, is_official, label, display_name, country_code, country_name,
            allow_web, allow_download, allow_gaming, allow_static_ip,
            gemini_ok, trading_safe, speed_score, jitter_ms, allocation_mode, bypass_conditions,
            is_harvested, consecutive_passes, avg_latency_ms, quality_score, last_verified_at,
            last_checked_at, updated_at
     FROM donated_outbounds
     WHERE LOWER(COALESCE(NULLIF(TRIM(status), ''), 'active')) = 'active'
       AND (quarantine_until IS NULL OR quarantine_until = '' OR datetime(quarantine_until) <= datetime('now'))
     ORDER BY is_official DESC, health_score DESC, speed_score DESC, latency_ms ASC
     LIMIT 200`
  );

  const coreStmt = db.prepare(
    `SELECT id, tag, protocol, mode_category, server_address, server_port,
            uuid, password, network_transport, tls_enabled, tls_sni,
            reality_public_key, reality_short_id, min_tier, country_code, is_active, weight
     FROM outbounds
     WHERE is_active = 1
     ORDER BY weight DESC, id ASC
     LIMIT 100`
  );

  let donatedRes: D1Result<Record<string, unknown>> | undefined;
  let coreRes: D1Result<Record<string, unknown>> | undefined;
  try {
    [donatedRes, coreRes] = await executeD1Batch<Record<string, unknown>>(db, [
      donatedStmt,
      coreStmt,
    ]);
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err || '');
    if (!/no such column|has no column named/i.test(msg)) {
      throw err;
    }
    const legacyDonatedStmt = db.prepare(
      `SELECT id, tag, protocol, server_address, server_port, config_json,
              latency_ms, speed_mbps, assigned_tier, health_score, status, fail_count,
              raw_link, fingerprint_sha256, is_official, label, country_code, country_name,
              allow_web, allow_download, allow_gaming, allow_static_ip,
              gemini_ok, trading_safe, speed_score, jitter_ms, allocation_mode
       FROM donated_outbounds
       WHERE LOWER(COALESCE(NULLIF(TRIM(status), ''), 'active')) = 'active'
       ORDER BY is_official DESC, health_score DESC, speed_score DESC, latency_ms ASC
       LIMIT 200`
    );
    [donatedRes, coreRes] = await executeD1Batch<Record<string, unknown>>(db, [
      legacyDonatedStmt,
      coreStmt,
    ]);
  }

  const donatedRaw = ((donatedRes?.results || []) as unknown) as DonatedOutboundRow[];
  const hasD1Harvested = donatedRaw.some((row) => Number(row.is_harvested || 0) === 1);
  const shouldCheckToggle =
    hasD1Harvested ||
    isTursoConfigured(upstashEnv) ||
    Boolean(upstashEnv?.UPSTASH_REDIS_REST_URL && upstashEnv?.UPSTASH_REDIS_REST_TOKEN);
  const harvesterEnabled = shouldCheckToggle
    ? await isHarvesterNodesEnabled(upstashEnv ? { ...upstashEnv, DB: db } : { DB: db })
    : true;

  const staleWindowMs = resolveNodeStaleWindowMs(upstashEnv);
  let tursoHarvested: DonatedOutboundRow[] | null = null;
  if (harvesterEnabled && isTursoConfigured(upstashEnv)) {
    tursoHarvested = await fetchActiveHarvestedNodesFromTurso(upstashEnv);
  }

  const mergeResult = mergeD1AndTursoActiveNodes(donatedRaw, tursoHarvested, {
    harvesterEnabled,
    nowMs,
    staleWindowMs,
  });
  const mergedDonatedRaw = mergeResult.merged;

  const { eligible: donated, diagnostics: filterDiag } =
    filterEligibleActiveDonatedNodesWithDiagnostics(mergedDonatedRaw, nowMs, {
      harvesterEnabled,
      staleWindowMs,
      allowStaleFallback: true,
      minFreshNodes: MIN_FRESH_NODES_BEFORE_FALLBACK,
      fallbackMaxAgeMs: FALLBACK_MAX_STALE_MS,
    });
  if (mergedDonatedRaw.length > 0 && donated.length === 0) {
    console.warn(
      '[Sentra Node Funnel Drop]',
      JSON.stringify({
        stage: 'after_status_and_staleness_filter',
        raw_db_nodes: mergedDonatedRaw.length,
        harvester_enabled: harvesterEnabled,
        after_status_and_staleness_filter: 0,
        rejection_reasons: filterDiag.rejection_reasons,
      })
    );
  }
  const core = ((coreRes?.results || []) as unknown) as OutboundRow[];
  return { donated, core };
}

/**
 * Pure L3 loader for snapshot rebuilds: queries and merges active D1 + Turso nodes
 * (with stale fallback) WITHOUT triggering extra KV deletes or re-populating flushed
 * Upstash Redis keys.
 */
export async function loadFreshActiveNodesPoolFromL3(
  db: D1Database,
  nowMs: number = Date.now(),
  upstashEnv?: UpstashEnvLike | null
): Promise<{ donated: DonatedOutboundRow[]; core: OutboundRow[]; subEpoch?: string }> {
  const { donated, core } = await queryAndMergeActivePoolFromL3(db, nowMs, upstashEnv);
  const hasRedis = Boolean(
    upstashEnv?.UPSTASH_REDIS_REST_URL && upstashEnv?.UPSTASH_REDIS_REST_TOKEN
  );
  const subEpoch = hasRedis ? await getSubCacheEpochRedis(upstashEnv).catch(() => undefined) : undefined;
  return { donated, core, subEpoch };
}

export async function getCachedActiveNodesPool(
  db: D1Database,
  kv?: KVNamespace,
  nowMs: number = Date.now(),
  upstashEnv?: UpstashEnvLike | null,
  options: {
    forceRefresh?: boolean;
    skipKvWrite?: boolean;
    isolateTtlMs?: number;
    edgeCacheTtlSec?: number;
    edgeOrigin?: string | Request | null;
    ctx?: ExecutionContext;
  } = {}
): Promise<ActiveNodesPoolSnapshot> {
  const store = getStore(db);
  const forceRefresh = Boolean(options.forceRefresh);
  const skipKvWrite = Boolean(options.skipKvWrite);
  const hasRedis = Boolean(
    upstashEnv?.UPSTASH_REDIS_REST_URL && upstashEnv?.UPSTASH_REDIS_REST_TOKEN
  );

  let previousRedisSnap: ActiveNodesPoolSnapshot | null = null;
  let currentSubEpoch: string | undefined = undefined;
  if (hasRedis) {
    if (skipKvWrite && !forceRefresh) {
      // Free/public hot path: fetch only sub_v so L1 RAM (3m) + Edge Cache (5m)
      // serve repeat requests with zero Upstash payload reads and zero KV.put writes.
      currentSubEpoch = await getSubCacheEpochRedis(upstashEnv);
    } else {
      const [redisSnap, epoch] = await Promise.all([
        upstashGetJson<ActiveNodesPoolSnapshot>(upstashEnv, UPSTASH_CACHE_KEY_ACTIVE_NODES),
        getSubCacheEpochRedis(upstashEnv),
      ]);
      previousRedisSnap = redisSnap;
      currentSubEpoch = epoch;
      const redisEpochMatches =
        !previousRedisSnap?.subEpoch || previousRedisSnap.subEpoch === currentSubEpoch;
      // Never trust or serve a poisoned empty or stale-epoch snapshot from Upstash Redis
      if (
        !forceRefresh &&
        previousRedisSnap &&
        redisEpochMatches &&
        typeof previousRedisSnap.version === 'string' &&
        Array.isArray(previousRedisSnap.donated) &&
        Array.isArray(previousRedisSnap.core) &&
        hasAnyRealActiveNode(previousRedisSnap.donated, previousRedisSnap.core)
      ) {
        if (store.lastPoolVersion !== previousRedisSnap.version) {
          store.lastPoolVersion = previousRedisSnap.version;
          store.compiledSingbox.clear();
          store.compiledV2Ray.clear();
        }
        return previousRedisSnap.subEpoch
          ? previousRedisSnap
          : { ...previousRedisSnap, subEpoch: currentSubEpoch };
      }
    }
  }

  if (forceRefresh) {
    await invalidateActiveNodesKvCache(db, kv).catch(() => undefined);
  }

  const useEdgePoolCache =
    !forceRefresh &&
    ((typeof options.edgeCacheTtlSec === 'number' && options.edgeCacheTtlSec > 0) || skipKvWrite);
  const edgeTtlSec = options.edgeCacheTtlSec ?? FREE_POOL_EDGE_TTL_SECONDS;
  const isolateTtlMs =
    options.isolateTtlMs ?? (skipKvWrite ? FREE_POOL_ISOLATE_TTL_MS : undefined);

  const { snapshot, source } = await getOrLoadActiveNodesCache(
    db,
    skipKvWrite ? undefined : kv,
    async () => {
      let { donated, core } = await queryAndMergeActivePoolFromL3(db, nowMs, upstashEnv);

      if (!hasAnyRealActiveNode(donated, core)) {
        const lastCheck = getLastZeroNodeCheckMs(db);
        if (nowMs - lastCheck >= ZERO_NODE_RECHECK_COOLDOWN_MS) {
          setLastZeroNodeCheckMs(db, nowMs);
          const probeOutcome = await inspectAndPromoteWhenZeroActiveNodes(
            {
              DB: db,
              TURSO_DATABASE_URL: upstashEnv?.TURSO_DATABASE_URL,
              TURSO_AUTH_TOKEN: upstashEnv?.TURSO_AUTH_TOKEN,
              GITHUB_TOKEN: upstashEnv?.GITHUB_TOKEN,
            },
            { nowMs }
          );
          if (probeOutcome.promotedD1 + probeOutcome.promotedTurso > 0) {
            ({ donated, core } = await queryAndMergeActivePoolFromL3(db, nowMs, upstashEnv));
          }
        }
      }

      return {
        version: computeActiveNodesVersionHash(donated, core),
        ...(currentSubEpoch ? { subEpoch: currentSubEpoch } : {}),
        donated,
        core,
        hasActiveGaming: deriveHasActiveGaming(donated, core),
        locations: deriveLocations(donated),
      };
    },
    nowMs,
    currentSubEpoch,
    {
      skipKvWrite,
      l1TtlMs: isolateTtlMs,
      ...(useEdgePoolCache
        ? {
            edgeReader: () =>
              getCachedHealthyPoolFromEdge(currentSubEpoch, options.edgeOrigin, nowMs),
            edgeWriter: (snap) =>
              putCachedHealthyPoolInEdge(
                currentSubEpoch,
                snap,
                options.edgeOrigin,
                options.ctx,
                edgeTtlSec
              ),
          }
        : {}),
    }
  );

  if (store.lastPoolVersion !== snapshot.version) {
    store.lastPoolVersion = snapshot.version;
    store.compiledSingbox.clear();
    store.compiledV2Ray.clear();
  }

  // Never cache empty pools in Upstash Redis; when active node count/version changed from a
  // previously cached snapshot, refresh Redis AND bump `sub_v` so subscription caches update.
  if (
    hasRedis &&
    !skipKvWrite &&
    (forceRefresh || source === 'l3' || source === 'l2') &&
    hasAnyRealActiveNode(snapshot.donated, snapshot.core)
  ) {
    const prevCount = previousRedisSnap
      ? (Array.isArray(previousRedisSnap.donated) ? previousRedisSnap.donated.length : 0) +
        (Array.isArray(previousRedisSnap.core) ? previousRedisSnap.core.length : 0)
      : -1;
    const nextCount = snapshot.donated.length + snapshot.core.length;
    const versionChanged =
      previousRedisSnap !== null &&
      (previousRedisSnap.version !== snapshot.version || prevCount !== nextCount);

    let effectiveSubEpoch = currentSubEpoch || snapshot.subEpoch;
    if (versionChanged) {
      const bumped = await bumpSubCacheEpochRedis(upstashEnv).catch(() => false);
      if (bumped) {
        effectiveSubEpoch = await getSubCacheEpochRedis(upstashEnv).catch(() => effectiveSubEpoch);
      }
    }

    const snapshotToStore: ActiveNodesPoolSnapshot = effectiveSubEpoch
      ? { ...snapshot, subEpoch: effectiveSubEpoch }
      : snapshot;

    await upstashSetJson(
      upstashEnv,
      UPSTASH_CACHE_KEY_ACTIVE_NODES,
      snapshotToStore,
      UPSTASH_ACTIVE_NODES_TTL_SEC
    ).catch(() => false);

    return snapshotToStore;
  }

  return snapshot;
}

export async function invalidateNodesCache(
  db?: D1Database,
  kv?: KVNamespace,
  edgeOrigin?: string | Request | null,
  upstashEnv?: UpstashEnvLike | null
): Promise<void> {
  if (db) {
    const store = getStore(db);
    store.lastPoolVersion = '';
    store.compiledSingbox.clear();
    store.compiledV2Ray.clear();
  }
  globalIsolateStore.lastPoolVersion = '';
  globalIsolateStore.compiledSingbox.clear();
  globalIsolateStore.compiledV2Ray.clear();

  await Promise.allSettled([
    invalidateActiveNodesKvCache(db, kv),
    invalidateEdgeNodesCache(edgeOrigin),
    upstashEnv
      ? upstashDel(
          upstashEnv,
          UPSTASH_CACHE_KEY_ACTIVE_NODES,
          UPSTASH_CACHE_KEY_WG_NODES,
          ...UPSTASH_SUB_CACHE_KEYS,
          ...IRAN_ISP_PROFILES.map((p) => `cache:isp:${p.id}`),
          'cache:isp:unknown',
          'cache:isp:adaptive_unknown'
        )
      : Promise.resolve(false),
    upstashEnv ? bumpSubCacheEpochRedis(upstashEnv) : Promise.resolve(false),
  ]);
}

export async function getCachedHasActiveGaming(
  db: D1Database,
  kv?: KVNamespace,
  nowMs?: number
): Promise<boolean> {
  const pool = await getCachedActiveNodesPool(db, kv, nowMs);
  return pool.hasActiveGaming;
}

export async function getCachedLocations(
  db: D1Database,
  kv?: KVNamespace,
  nowMs?: number
): Promise<CachedLocationSummary[]> {
  const pool = await getCachedActiveNodesPool(db, kv, nowMs);
  return pool.locations;
}

export function filterPoolForMode(
  pool: ActiveNodesPoolSnapshot,
  mode: ConnectionMode,
  locationCode?: string
): { donated: DonatedOutboundRow[]; core: OutboundRow[] } {
  const loc = (locationCode || '').trim().toUpperCase();

  const matchesMode = (row: DonatedOutboundRow): boolean => {
    const tierStr = String(row.assigned_tier || '').trim().toLowerCase();
    const hasNoExplicitFlags =
      !tierStr &&
      row.allow_web === undefined &&
      row.allow_download === undefined &&
      row.allow_gaming === undefined &&
      row.allow_static_ip === undefined;
    if (mode === 'static_ip') {
      return row.allow_static_ip === 1 || tierStr === 'static_ip' || tierStr === 'all';
    }
    if (mode === 'gaming') {
      return row.allow_gaming === 1 || tierStr === 'gaming' || tierStr === 'all';
    }
    if (mode === 'download') {
      return hasNoExplicitFlags || row.allow_download === 1 || tierStr === 'download' || tierStr === 'all';
    }
    return hasNoExplicitFlags || row.allow_web === 1 || tierStr === 'web_browsing' || tierStr === 'all';
  };

  let donated = pool.donated.filter((row) => {
    if (!matchesMode(row)) return false;
    if (loc && loc !== 'AUTO' && (row.country_code || '').toUpperCase() !== loc) {
      return false;
    }
    return true;
  });

  const compareNodes = (a: DonatedOutboundRow, b: DonatedOutboundRow): number => {
    const effA = computeEffectiveNodeScore(a.health_score, a.client_fail_reports);
    const effB = computeEffectiveNodeScore(b.health_score, b.client_fail_reports);
    if (effB !== effA) return effB - effA;
    if ((b.is_official || 0) !== (a.is_official || 0)) {
      return (b.is_official || 0) - (a.is_official || 0);
    }
    if ((b.speed_score || 0) !== (a.speed_score || 0)) {
      return (b.speed_score || 0) - (a.speed_score || 0);
    }
    return (a.latency_ms ?? 9999) - (b.latency_ms ?? 9999);
  };

  donated.sort(compareNodes);

  if (donated.length === 0 && (mode === 'web_browsing' || mode === 'download')) {
    donated = [...pool.donated].sort(compareNodes);
  }

  const core = pool.core.filter(
    (row) => row.mode_category === mode || row.mode_category === 'all'
  );

  return { donated, core };
}

function setBoundedMap<K, V>(map: Map<K, V>, key: K, value: V, maxSize: number): void {
  if (!map.has(key) && map.size >= maxSize) {
    const oldest = map.keys().next().value;
    if (oldest !== undefined) {
      map.delete(oldest);
    }
  }
  map.set(key, value);
}

/**
 * Returns a cached compiled sing-box 1.14+ config and its pre-serialized JSON
 * string so repeated user requests skip JSON compilation & serialization (<1ms CPU).
 */
export async function getCachedCompiledSingbox(
  db: D1Database,
  options: {
    mode: ConnectionMode;
    platform?: ClientPlatform;
    planTier?: PlanTier;
    runtimeParams?: Partial<ClientRuntimeParams>;
    locationCode?: string;
    preferFirstAsDefault?: boolean;
    includeClashApi: boolean;
    onError?: (source: string, errorDetails: unknown) => void;
    kv?: KVNamespace;
    upstashEnv?: UpstashEnvLike | null;
    nowMs?: number;
  }
): Promise<{ config: Record<string, unknown>; json: string; poolVersion: string }> {
  const pool = await getCachedActiveNodesPool(db, options.kv, options.nowMs, options.upstashEnv);
  const store = getStore(db);
  const locKey = (options.locationCode || 'AUTO').trim().toUpperCase() || 'AUTO';
  const platformKey = options.platform || 'windows';
  const planKey = options.planTier || 'all';
  const cacheKey = `${pool.version}:${platformKey}:${planKey}:${options.mode}:${locKey}:${
    options.preferFirstAsDefault ? 1 : 0
  }:${options.includeClashApi ? 1 : 0}`;

  const cached = store.compiledSingbox.get(cacheKey);
  if (cached) {
    return {
      config: cached.config,
      json: cached.json,
      poolVersion: pool.version,
    };
  }

  const filtered = filterPoolForMode(pool, options.mode, options.locationCode);
  const donated = options.planTier
    ? filterDonatedForPlanTier(filtered.donated, options.planTier)
    : filtered.donated;
  const core = options.planTier
    ? filtered.core.filter((ob) => {
        if (ob.is_active === 0) return false;
        if (options.planTier === 'flow_plus') return true;
        if (options.planTier === 'pro') return ob.mode_category !== 'gaming';
        return (
          ob.mode_category === 'web_browsing' ||
          ob.mode_category === 'download' ||
          ob.mode_category === 'all'
        );
      })
    : filtered.core;

  const config = compileClientSingboxConfig(core, donated, {
    mode: options.mode,
    platform: options.platform,
    runtimeParams: options.runtimeParams,
    preferFirstAsDefault: options.preferFirstAsDefault,
    includeClashApi: options.includeClashApi,
    onError: options.onError,
  });
  const json = JSON.stringify(config);
  const rawOutbounds = Array.isArray(config.outbounds)
    ? (config.outbounds as Array<Record<string, unknown>>)
    : [];
  const hasRealProxyOutbound = rawOutbounds.some((ob) => {
    const t = String(ob.type || '').trim().toLowerCase();
    return Boolean(t) && t !== 'selector' && t !== 'urltest' && t !== 'direct' && t !== 'block' && t !== 'dns';
  });
  if (hasRealProxyOutbound) {
    setBoundedMap(store.compiledSingbox, cacheKey, { config, json }, MAX_COMPILED_VARIANTS);
  }
  return { config, json, poolVersion: pool.version };
}

/**
 * Serves the precompiled ready-to-use sing-box 1.14+ JSON string for a plan tier
 * (`free`, `pro`, `flow_plus`) directly from L1 Isolate RAM or L2 Cloudflare KV
 * (`cache:compiled_cfg_<tier>_v1`), achieving <1ms CPU with zero raw-link parsing.
 */
export async function getCachedPrecompiledPlanConfig(
  db: D1Database,
  planTier: PlanTier,
  options: {
    kv?: KVNamespace;
    upstashEnv?: UpstashEnvLike | null;
    nowMs?: number;
    onError?: (source: string, errorDetails: unknown) => void;
  } = {}
): Promise<{
  configJson: string;
  poolVersion: string;
  nodeCount: number;
  source: 'l1' | 'l2' | 'l3';
}> {
  const { snapshot, source } = await getOrLoadCompiledPlanConfigCache(
    db,
    options.kv,
    planTier,
    async () => {
      const pool = await getCachedActiveNodesPool(db, options.kv, options.nowMs, options.upstashEnv);
      const compiled = compilePlanTierSingboxConfig(pool.core, pool.donated, planTier, {
        includeClashApi: true,
        onError: options.onError,
      });
      return {
        poolVersion: pool.version,
        configJson: compiled.json,
        nodeCount: compiled.nodeCount,
      };
    },
    options.nowMs
  );

  return {
    configJson: snapshot.configJson,
    poolVersion: snapshot.poolVersion,
    nodeCount: snapshot.nodeCount,
    source,
  };
}

/**
 * Returns a cached Base64 V2Ray subscription string for the given mode & location.
 */
export async function getCachedV2RayBase64(
  db: D1Database,
  mode: ConnectionMode,
  locationCode?: string,
  kv?: KVNamespace,
  nowMs?: number
): Promise<{ base64: string; poolVersion: string }> {
  const pool = await getCachedActiveNodesPool(db, kv, nowMs);
  const store = getStore(db);
  const locKey = (locationCode || 'AUTO').trim().toUpperCase() || 'AUTO';
  const cacheKey = `${pool.version}:${mode}:${locKey}`;

  const cached = store.compiledV2Ray.get(cacheKey);
  if (cached !== undefined) {
    return { base64: cached, poolVersion: pool.version };
  }

  const { donated, core } = filterPoolForMode(pool, mode, locationCode);
  const base64 = compileV2RaySubscriptionBase64(donated, core);
  if (base64.trim().length > 0) {
    setBoundedMap(store.compiledV2Ray, cacheKey, base64, MAX_COMPILED_VARIANTS);
  }
  return { base64, poolVersion: pool.version };
}

export async function invalidateSystemSettingsCache(
  db?: D1Database,
  kv?: KVNamespace
): Promise<void> {
  await invalidateSystemSettingsKvCache(db, kv);
}

const APP_RELEASES_CACHE_TTL_MS = 60_000;

export async function getCachedAppReleaseVersions(
  db: D1Database,
  nowMs: number = Date.now()
): Promise<{
  baseReleaseUrl: string;
  baseDownloadUrl: string;
  androidUrl: string;
  windowsUrl: string;
  androidVersion: string;
  windowsVersion: string;
}> {
  const baseReleaseUrl = 'https://github.com/illidan904/SentraVpn/releases/latest';
  const baseDownloadUrl = `${baseReleaseUrl}/download`;
  const store = getStore(db);

  if (store.appReleases && nowMs < store.appReleases.expiresAtMs) {
    return {
      baseReleaseUrl,
      baseDownloadUrl,
      androidUrl: store.appReleases.androidUrl,
      windowsUrl: store.appReleases.windowsUrl,
      androidVersion: store.appReleases.androidVersion,
      windowsVersion: store.appReleases.windowsVersion,
    };
  }

  let androidUrl = `${baseDownloadUrl}/SentraVPN-Android-Universal.apk`;
  let windowsUrl = `${baseDownloadUrl}/SentraVPN-Windows-Setup-x64.exe`;
  let androidVersion = '0.0.40';
  let windowsVersion = '0.0.40';

  try {
    const relRows = await db
      .prepare('SELECT platform, version, github_url FROM app_release_files')
      .all<{ platform: string; version: string; github_url: string }>();
    for (const r of relRows.results || []) {
      if (r.platform === 'android') {
        if (r.github_url) androidUrl = r.github_url;
        if (r.version) androidVersion = r.version;
      } else if (r.platform === 'windows') {
        if (r.github_url) windowsUrl = r.github_url;
        if (r.version) windowsVersion = r.version;
      }
    }
  } catch {
    // Fallback defaults already set
  }

  store.appReleases = {
    androidUrl,
    windowsUrl,
    androidVersion,
    windowsVersion,
    expiresAtMs: nowMs + APP_RELEASES_CACHE_TTL_MS,
  };

  return {
    baseReleaseUrl,
    baseDownloadUrl,
    androidUrl,
    windowsUrl,
    androidVersion,
    windowsVersion,
  };
}

export function invalidateAppReleaseVersionsCache(db?: D1Database): void {
  if (db) {
    getStore(db).appReleases = null;
  }
  globalIsolateStore.appReleases = null;
}

/**
 * Fast deterministic weak ETag generator (dual 32-bit FNV-1a, <0.05ms CPU).
 * Never pass raw secrets or subscription tokens as inputs.
 */
export function computeWeakEtag(parts: Array<string | number | boolean | null | undefined>): string {
  let h1 = 0x811c9dc5;
  let h2 = 0x9e3779b1;
  for (let p = 0; p < parts.length; p += 1) {
    const str = String(parts[p] ?? '');
    for (let i = 0; i < str.length; i += 1) {
      const ch = str.charCodeAt(i);
      h1 ^= ch;
      h1 = Math.imul(h1, 0x01000193);
      h2 ^= ch + ((p + 1) * 31) + i;
      h2 = Math.imul(h2, 0x85ebca6b);
    }
    h1 ^= 0x7c;
    h1 = Math.imul(h1, 0x01000193);
  }
  const hex = `${(h1 >>> 0).toString(16).padStart(8, '0')}${(h2 >>> 0)
    .toString(16)
    .padStart(8, '0')}`;
  return `W/"${hex}"`;
}

export function matchesIfNoneMatch(
  headerValue: string | null | undefined,
  currentEtag: string
): boolean {
  if (!headerValue) return false;
  const normalize = (tag: string) => tag.trim().replace(/^W\//i, '');
  const target = normalize(currentEtag);
  const candidates = headerValue.split(',');
  for (const raw of candidates) {
    const trimmed = raw.trim();
    if (trimmed === '*') return true;
    if (normalize(trimmed) === target) return true;
  }
  return false;
}

// ============================================================================
// In-Memory Per-IP Public Endpoint Rate Limiter (Zero D1 Reads / Writes)
// ============================================================================
type RateLimitBucket =
  | 'sub'
  | 'logs'
  | 'node_report'
  | 'usage_sync'
  | 'license_redeem'
  | 'miniapp_admin_import'
  | 'miniapp_device_reset';

interface IpWindowEntry {
  windowStartMs: number;
  count: number;
}

const RATE_LIMIT_CONFIG: Record<RateLimitBucket, { maxRequests: number; windowMs: number }> = {
  sub: { maxRequests: 30, windowMs: 60_000 },
  logs: { maxRequests: 15, windowMs: 60_000 },
  node_report: { maxRequests: 3, windowMs: 60_000 },
  usage_sync: { maxRequests: 6, windowMs: 60_000 },
  license_redeem: { maxRequests: 6, windowMs: 60_000 },
  miniapp_admin_import: { maxRequests: 15, windowMs: 60_000 },
  miniapp_device_reset: { maxRequests: 12, windowMs: 60_000 },
};

const ipRateLimitStore = new Map<string, IpWindowEntry>();

export function extractClientIp(request: Request): string {
  const cfIp = request.headers.get('CF-Connecting-IP')?.trim();
  if (cfIp) return cfIp.slice(0, 64);
  const xff = request.headers.get('X-Forwarded-For')?.split(',')[0]?.trim();
  if (xff) return xff.slice(0, 64);
  return 'unknown';
}

export function checkPublicIpRateLimit(
  bucket: RateLimitBucket,
  ip: string,
  nowMs: number = Date.now()
): { allowed: boolean; retryAfterSec: number } {
  const cfg = RATE_LIMIT_CONFIG[bucket];
  const key = `${bucket}:${ip || 'unknown'}`;
  const existing = ipRateLimitStore.get(key);

  if (existing && nowMs - existing.windowStartMs < cfg.windowMs) {
    if (existing.count >= cfg.maxRequests) {
      const remainingMs = Math.max(1000, cfg.windowMs - (nowMs - existing.windowStartMs));
      return { allowed: false, retryAfterSec: Math.ceil(remainingMs / 1000) };
    }
    existing.count += 1;
    return { allowed: true, retryAfterSec: 0 };
  }

  // Prune expired or evict oldest key if map reached capacity (FIFO)
  if (ipRateLimitStore.size >= MAX_RATE_LIMIT_IPS) {
    for (const [k, entry] of ipRateLimitStore.entries()) {
      if (nowMs - entry.windowStartMs >= cfg.windowMs) {
        ipRateLimitStore.delete(k);
      }
      if (ipRateLimitStore.size < MAX_RATE_LIMIT_IPS) break;
    }
    if (ipRateLimitStore.size >= MAX_RATE_LIMIT_IPS) {
      const oldestKey = ipRateLimitStore.keys().next().value;
      if (oldestKey !== undefined) {
        ipRateLimitStore.delete(oldestKey);
      }
    }
  }

  ipRateLimitStore.set(key, { windowStartMs: nowMs, count: 1 });
  return { allowed: true, retryAfterSec: 0 };
}

export const NODE_REPORT_MAX_PER_MINUTE = 3;

/**
 * Enforces max 3 failure reports per minute per connect_code or client IP,
 * backed by Cloudflare KV (`SENTRA_KV`) with seamless in-memory fallback.
 */
export async function checkNodeReportRateLimit(
  kv: KVNamespace | undefined,
  identityKey: string,
  nowMs: number = Date.now()
): Promise<{ allowed: boolean; retryAfterSec: number }> {
  const safeIdentity = (identityKey || 'unknown').trim().slice(0, 80) || 'unknown';
  if (kv) {
    try {
      const minuteBucket = Math.floor(nowMs / 60_000);
      const kvKey = `rl:node_report:${safeIdentity}:${minuteBucket}`;
      const raw = await kv.get(kvKey);
      const currentCount = raw ? Math.max(0, parseInt(raw, 10) || 0) : 0;
      const elapsedInMinuteMs = nowMs % 60_000;
      const retryAfterSec = Math.max(1, Math.ceil((60_000 - elapsedInMinuteMs) / 1000));
      if (currentCount >= NODE_REPORT_MAX_PER_MINUTE) {
        return { allowed: false, retryAfterSec };
      }
      await kv.put(kvKey, String(currentCount + 1), { expirationTtl: 65 });
      return { allowed: true, retryAfterSec: 0 };
    } catch {
      // Fall through to in-memory limiter if KV is unavailable
    }
  }
  return checkPublicIpRateLimit('node_report', safeIdentity, nowMs);
}

export const USAGE_SYNC_MAX_PER_MINUTE = 6;

/**
 * Enforces max 6 usage telemetry sync requests per minute per connect code,
 * backed by Cloudflare KV (`SENTRA_KV`) with seamless in-memory fallback.
 */
export async function checkUsageSyncRateLimit(
  kv: KVNamespace | undefined,
  connectCode: string,
  nowMs: number = Date.now()
): Promise<{ allowed: boolean; retryAfterSec: number }> {
  const safeCode = (connectCode || 'unknown').trim().slice(0, 32) || 'unknown';
  if (kv) {
    try {
      const minuteBucket = Math.floor(nowMs / 60_000);
      const kvKey = `rl:usage_sync:${safeCode}:${minuteBucket}`;
      const raw = await kv.get(kvKey);
      const currentCount = raw ? Math.max(0, parseInt(raw, 10) || 0) : 0;
      const elapsedInMinuteMs = nowMs % 60_000;
      const retryAfterSec = Math.max(1, Math.ceil((60_000 - elapsedInMinuteMs) / 1000));
      if (currentCount >= USAGE_SYNC_MAX_PER_MINUTE) {
        return { allowed: false, retryAfterSec };
      }
      await kv.put(kvKey, String(currentCount + 1), { expirationTtl: 65 });
      return { allowed: true, retryAfterSec: 0 };
    } catch {
      // Fall through to in-memory limiter if KV is unavailable
    }
  }
  return checkPublicIpRateLimit('usage_sync', safeCode, nowMs);
}

