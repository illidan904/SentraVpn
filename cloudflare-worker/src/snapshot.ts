import {
  buildEdgeCacheKeyRequest,
  buildVersionedCachePath,
  EDGE_CACHE_PATHS,
  EDGE_TTL_NODES_SECONDS,
  getDefaultEdgeCache,
  invalidateEdgeNodesCache,
} from './edgeCache.ts';
import { computeEffectiveNodeScore } from './circuitBreaker.ts';
import type { CachedLocationSummary } from './kvCache.ts';
import { compilePlanTierSingboxConfig, resolveCleanCountryName } from './singboxCompiler.ts';
export { resolveCleanCountryName };
import { getSubCacheEpochRedis } from './upstash.ts';
import { getCachedActiveNodesPool, loadFreshActiveNodesPoolFromL3 } from './workerCache.ts';
import type { DonatedOutboundRow, Env, OutboundRow, PlanTier } from './types.ts';

/**
 * Unified Nodes Snapshot Module (`SENTRA_NODES_SNAPSHOT`)
 *
 * Single source of truth for healthy active nodes & precompiled sing-box 1.14+
 * configs across Worker endpoints, Telegram Mini App, and SentraVPN Clients.
 *
 * Read hierarchy (sub-5ms CPU, near-zero D1/KV consumption):
 *   1. L0 Isolate RAM (3 min)
 *   2. L1 Cloudflare Edge Cache (`caches.default`, 3 min)
 *   3. L2 Cloudflare KV (`SENTRA_NODES_SNAPSHOT`, 1 hour)
 *   4. L3 Cold-Start D1 Fallback (builds once, writes KV + Edge + RAM)
 */

export const KV_KEY_NODES_SNAPSHOT = 'SENTRA_NODES_SNAPSHOT' as const;
export const SNAPSHOT_RAM_TTL_MS = 3 * 60_000;
export const SNAPSHOT_KV_TTL_SEC = 3600;

export interface SnapshotNodeSummary {
  id: string;
  db_id: number;
  tag: string;
  name: string;
  protocol: string;
  category: string;
  country_code: string;
  country_name: string;
  flag: string;
  latency_ms: number;
  health_score: number;
  is_official: boolean;
  allow_web: boolean;
  allow_download: boolean;
  allow_gaming: boolean;
  allow_static_ip: boolean;
}

export interface SnapshotTierBundle {
  node_count: number;
  nodes: SnapshotNodeSummary[];
  singbox_config: Record<string, unknown>;
}

export interface NodesSnapshot {
  nodes_rev: string;
  sub_v?: string;
  updated_at: string;
  healthy_count: number;
  countries_count: number;
  avg_ping_ms: number;
  has_active_gaming: boolean;
  locations: CachedLocationSummary[];
  tiers: {
    free: SnapshotTierBundle;
    pro: SnapshotTierBundle;
    special: SnapshotTierBundle;
  };
}

export type SnapshotCacheSource = 'ram' | 'edge' | 'kv' | 'd1-cold' | 'rebuilt';

interface RamSnapshotEntry {
  fetchedAtMs: number;
  snapshot: NodesSnapshot;
}

let globalRamSnapshot: RamSnapshotEntry | null = null;
const mockDbRamSnapshots = new WeakMap<object, RamSnapshotEntry>();

function getRamSnapshot(db: D1Database, nowMs: number): NodesSnapshot | null {
  const entry =
    db && typeof db === 'object' && db.constructor === Object
      ? mockDbRamSnapshots.get(db) || null
      : globalRamSnapshot;
  if (entry && nowMs - entry.fetchedAtMs < SNAPSHOT_RAM_TTL_MS) {
    return entry.snapshot;
  }
  return null;
}

function setRamSnapshot(db: D1Database, snapshot: NodesSnapshot, nowMs: number): void {
  const entry: RamSnapshotEntry = { fetchedAtMs: nowMs, snapshot };
  if (db && typeof db === 'object' && db.constructor === Object) {
    mockDbRamSnapshots.set(db, entry);
  } else {
    globalRamSnapshot = entry;
  }
}

export function clearSnapshotRamCacheForTests(db?: D1Database): void {
  globalRamSnapshot = null;
  if (db && typeof db === 'object') {
    mockDbRamSnapshots.delete(db);
  }
}

function fnv1aHex(input: string): string {
  let hash = 2166136261;
  for (let i = 0; i < input.length; i += 1) {
    hash ^= input.charCodeAt(i);
    hash = Math.imul(hash, 16777619);
  }
  return (hash >>> 0).toString(16).padStart(8, '0');
}

// Clean country names are provided by `resolveCleanCountryName` in `./singboxCompiler.ts`

export function assignStandardizedNodeNames<
  T extends { country_code?: string | null; country_name?: string | null; name: string }
>(nodes: T[]): T[] {
  const rankByCountry = new Map<string, number>();
  return nodes.map((node) => {
    const code = String(node.country_code || 'XX').trim().toUpperCase() || 'XX';
    const cleanCountry = resolveCleanCountryName(code, node.country_name);
    const nextRank = (rankByCountry.get(code) ?? 0) + 1;
    rankByCountry.set(code, nextRank);
    return {
      ...node,
      name: `${cleanCountry} #${nextRank}`,
    };
  });
}

function summarizeNode(row: DonatedOutboundRow): SnapshotNodeSummary {
  const countryCode = (row.country_code || 'XX').toUpperCase();
  const countryName = row.country_name || 'Global 🌐';
  const cleanCountry = resolveCleanCountryName(countryCode, countryName);
  const effectiveScore = computeEffectiveNodeScore(row.health_score, row.client_fail_reports);
  return {
    id: `donated_${row.id}`,
    db_id: row.id,
    tag: row.tag,
    name: `${cleanCountry} #1`,
    protocol: row.protocol,
    category: row.assigned_tier || 'web_browsing',
    country_code: countryCode,
    country_name: countryName,
    flag: countryName.split(' ').pop() || '🌍',
    latency_ms: Math.max(0, Number(row.latency_ms) || 0),
    health_score: effectiveScore,
    is_official: Number(row.is_official || 0) === 1,
    allow_web: Number(row.allow_web ?? 1) === 1,
    allow_download: Number(row.allow_download ?? 1) === 1,
    allow_gaming: Number(row.allow_gaming ?? 0) === 1,
    allow_static_ip: Number(row.allow_static_ip ?? 0) === 1,
  };
}

function computeAveragePingMs(donated: DonatedOutboundRow[]): number {
  let sum = 0;
  let count = 0;
  for (const row of donated) {
    const ping = Number(row.latency_ms);
    if (Number.isFinite(ping) && ping > 0 && ping < 9999) {
      sum += ping;
      count += 1;
    }
  }
  return count > 0 ? Math.round(sum / count) : 0;
}

function computeLocations(donated: DonatedOutboundRow[]): CachedLocationSummary[] {
  const map = new Map<string, CachedLocationSummary>();
  for (const row of donated) {
    const code = (row.country_code || 'XX').toUpperCase();
    const name = row.country_name || 'Global 🌐';
    const ping = Math.max(0, Number(row.latency_ms) || 0);
    const existing = map.get(code);
    if (!existing) {
      map.set(code, {
        country_code: code,
        country_name: name,
        active_nodes: 1,
        best_ping: ping,
      });
    } else {
      existing.active_nodes += 1;
      if (ping > 0 && (existing.best_ping === 0 || ping < existing.best_ping)) {
        existing.best_ping = ping;
      }
    }
  }
  return Array.from(map.values()).sort((a, b) => {
    if (a.best_ping === 0 && b.best_ping > 0) return 1;
    if (b.best_ping === 0 && a.best_ping > 0) return -1;
    return a.best_ping - b.best_ping;
  });
}

function safeCompileTierConfig(
  tier: PlanTier,
  donated: DonatedOutboundRow[],
  core: OutboundRow[]
): Record<string, unknown> {
  try {
    const compiled = compilePlanTierSingboxConfig(core, donated, tier, {
      includeClashApi: true,
    });
    return compiled.config;
  } catch {
    return {
      log: { level: 'warn', timestamp: true },
      outbounds: [{ type: 'direct', tag: 'direct' }],
    };
  }
}

async function queryActiveNodesFromPool(
  env: Env,
  nowMs: number,
  forceRefresh = false
): Promise<{ donated: DonatedOutboundRow[]; core: OutboundRow[]; subEpoch?: string }> {
  const pool = await getCachedActiveNodesPool(env.DB, env.SENTRA_KV, nowMs, env, {
    forceRefresh,
  });
  return { donated: pool.donated, core: pool.core, subEpoch: pool.subEpoch };
}

function buildSnapshotPayload(
  donated: DonatedOutboundRow[],
  core: OutboundRow[],
  nowMs: number,
  forceUniqueNonce = false,
  subEpoch?: string
): NodesSnapshot {
  const sortedDonated = [...donated].sort((a, b) => {
    const scoreA = computeEffectiveNodeScore(a.health_score, a.client_fail_reports);
    const scoreB = computeEffectiveNodeScore(b.health_score, b.client_fail_reports);
    if (scoreB !== scoreA) return scoreB - scoreA;
    if ((b.is_official || 0) !== (a.is_official || 0)) {
      return (b.is_official || 0) - (a.is_official || 0);
    }
    const pingA = Number(a.latency_ms) > 0 ? Number(a.latency_ms) : 9999;
    const pingB = Number(b.latency_ms) > 0 ? Number(b.latency_ms) : 9999;
    return pingA - pingB;
  });

  const summaries = sortedDonated.map(summarizeNode);
  const freeNodes = assignStandardizedNodeNames(
    summaries.filter(
      (n) => n.allow_web || n.allow_download || n.category === 'web_browsing' || n.category === 'download'
    )
  );
  const proNodes = assignStandardizedNodeNames(
    summaries.filter(
      (n) => n.allow_web || n.allow_download || n.allow_static_ip
    )
  );
  const specialNodes = assignStandardizedNodeNames(
    summaries.filter(
      (n) => n.allow_static_ip || n.allow_gaming || n.category === 'static_ip' || n.category === 'gaming'
    )
  );

  const locations = computeLocations(sortedDonated);
  const avgPingMs = computeAveragePingMs(sortedDonated);
  const hasActiveGaming = sortedDonated.some(
    (n) => Number(n.allow_gaming || 0) === 1 || n.assigned_tier === 'gaming'
  );

  const fingerprintSeed = [
    sortedDonated
      .map(
        (d) =>
          `${d.id}:${computeEffectiveNodeScore(d.health_score, d.client_fail_reports)}:${d.latency_ms}:${d.updated_at || ''}`
      )
      .join(','),
    core.map((c) => `${c.id}:${c.weight}`).join(','),
    forceUniqueNonce ? String(nowMs) : '',
  ].join('|');

  const shortHash = fnv1aHex(fingerprintSeed);
  const tsBase36 = Math.floor(nowMs / 1000).toString(36);
  const nodesRev = `${tsBase36}_${shortHash}`;

  return {
    nodes_rev: nodesRev,
    ...(subEpoch ? { sub_v: subEpoch } : {}),
    updated_at: new Date(nowMs).toISOString(),
    healthy_count: sortedDonated.length + core.length,
    countries_count: locations.length,
    avg_ping_ms: avgPingMs,
    has_active_gaming: hasActiveGaming,
    locations,
    tiers: {
      free: {
        node_count: freeNodes.length,
        nodes: freeNodes,
        singbox_config: safeCompileTierConfig('free', sortedDonated, core),
      },
      pro: {
        node_count: proNodes.length,
        nodes: proNodes,
        singbox_config: safeCompileTierConfig('pro', sortedDonated, core),
      },
      special: {
        node_count: specialNodes.length,
        nodes: specialNodes,
        singbox_config: safeCompileTierConfig('flow_plus', sortedDonated, core),
      },
    },
  };
}

async function readSnapshotFromEdgeCache(
  origin?: string | Request | null,
  subEpoch?: string
): Promise<NodesSnapshot | null> {
  const cache = getDefaultEdgeCache();
  if (!cache) return null;
  try {
    const cachePath = buildVersionedCachePath(EDGE_CACHE_PATHS.INTERNAL_SNAPSHOT, subEpoch);
    const keyReq = buildEdgeCacheKeyRequest(cachePath, origin);
    const cached = await cache.match(keyReq);
    if (!cached) return null;
    const parsed = (await cached.json()) as NodesSnapshot;
    if (
      parsed &&
      typeof parsed.nodes_rev === 'string' &&
      parsed.tiers &&
      parsed.healthy_count > 0 &&
      (!subEpoch || !parsed.sub_v || parsed.sub_v === subEpoch)
    ) {
      return parsed;
    }
  } catch (err) {
    console.warn('[Sentra Snapshot Edge Read Error]', err);
  }
  return null;
}

async function writeSnapshotToEdgeCache(
  snapshot: NodesSnapshot,
  origin?: string | Request | null,
  ctx?: ExecutionContext
): Promise<void> {
  if (snapshot.healthy_count <= 0) return;
  const cache = getDefaultEdgeCache();
  if (!cache) return;
  try {
    const cachePath = buildVersionedCachePath(EDGE_CACHE_PATHS.INTERNAL_SNAPSHOT, snapshot.sub_v);
    const keyReq = buildEdgeCacheKeyRequest(cachePath, origin);
    const resp = new Response(JSON.stringify(snapshot), {
      status: 200,
      headers: {
        'Content-Type': 'application/json; charset=utf-8',
        'Cache-Control': `public, max-age=${EDGE_TTL_NODES_SECONDS}`,
        ETag: `W/"${snapshot.nodes_rev}"`,
        ...(snapshot.sub_v ? { 'X-Sentra-Sub-Version': snapshot.sub_v } : {}),
      },
    });
    const putPromise = Promise.resolve(cache.put(keyReq, resp)).catch((err) => {
      console.warn('[Sentra Snapshot Edge Put Error]', err);
    });
    if (ctx && typeof ctx.waitUntil === 'function') {
      ctx.waitUntil(putPromise);
    } else {
      await putPromise;
    }
  } catch (err) {
    console.warn('[Sentra Snapshot Edge Write Error]', err);
  }
}

async function readSnapshotFromKv(
  kv?: KVNamespace,
  subEpoch?: string
): Promise<NodesSnapshot | null> {
  if (!kv) return null;
  try {
    const raw = await kv.get(KV_KEY_NODES_SNAPSHOT, 'json');
    if (raw && typeof raw === 'object') {
      const candidate = raw as NodesSnapshot;
      if (
        typeof candidate.nodes_rev === 'string' &&
        candidate.tiers &&
        candidate.healthy_count > 0 &&
        (!subEpoch || !candidate.sub_v || candidate.sub_v === subEpoch)
      ) {
        return candidate;
      }
    }
  } catch (err) {
    console.warn('[Sentra Snapshot KV Read Error]', err);
  }
  return null;
}

async function writeSnapshotToKv(
  kv: KVNamespace | undefined,
  snapshot: NodesSnapshot
): Promise<void> {
  if (!kv || snapshot.healthy_count <= 0) return;
  try {
    await kv.put(KV_KEY_NODES_SNAPSHOT, JSON.stringify(snapshot), {
      expirationTtl: SNAPSHOT_KV_TTL_SEC,
    });
  } catch (err) {
    console.warn('[Sentra Snapshot KV Write Error]', err);
  }
}

/**
 * Resolves the unified `NodesSnapshot` with multi-layer caching keyed by `sub_v`:
 *   RAM -> Cloudflare Edge Cache (`INTERNAL_SNAPSHOT`) -> Cloudflare KV (`SENTRA_NODES_SNAPSHOT`) -> Unified Pool Build.
 */
export async function getOrBuildNodesSnapshot(
  env: Env,
  origin?: string | Request | null,
  ctx?: ExecutionContext,
  nowMs = Date.now()
): Promise<{ snapshot: NodesSnapshot; source: SnapshotCacheSource }> {
  const hasRedis = Boolean(env.UPSTASH_REDIS_REST_URL && env.UPSTASH_REDIS_REST_TOKEN);
  const subEpoch = hasRedis ? await getSubCacheEpochRedis(env).catch(() => undefined) : undefined;
  const epochOk = (snap: NodesSnapshot): boolean =>
    snap.healthy_count > 0 && (!subEpoch || !snap.sub_v || snap.sub_v === subEpoch);

  // 1. L0 Isolate RAM
  const fromRam = getRamSnapshot(env.DB, nowMs);
  if (fromRam && epochOk(fromRam)) {
    return { snapshot: fromRam, source: 'ram' };
  }

  // 2. L1 Cloudflare Edge Cache (`caches.default`, separate INTERNAL_SNAPSHOT key)
  const fromEdge = await readSnapshotFromEdgeCache(origin, subEpoch);
  if (fromEdge && epochOk(fromEdge)) {
    setRamSnapshot(env.DB, fromEdge, nowMs);
    return { snapshot: fromEdge, source: 'edge' };
  }

  // 3. L2 Cloudflare KV (`SENTRA_NODES_SNAPSHOT`)
  const fromKv = await readSnapshotFromKv(env.SENTRA_KV, subEpoch);
  if (fromKv && epochOk(fromKv)) {
    setRamSnapshot(env.DB, fromKv, nowMs);
    await writeSnapshotToEdgeCache(fromKv, origin, ctx);
    return { snapshot: fromKv, source: 'kv' };
  }

  // 4. L3 Cold-Start Fallback: Build from the exact same unified pool (D1 + Turso + stale fallback)
  const { donated, core, subEpoch: poolEpoch } = await queryActiveNodesFromPool(env, nowMs, false);
  const fresh = buildSnapshotPayload(donated, core, nowMs, false, poolEpoch || subEpoch);
  if (fresh.healthy_count > 0) {
    setRamSnapshot(env.DB, fresh, nowMs);
    await writeSnapshotToKv(env.SENTRA_KV, fresh);
    await writeSnapshotToEdgeCache(fresh, origin, ctx);
  }
  return { snapshot: fresh, source: 'd1-cold' };
}

/**
 * Rebuilds `SENTRA_NODES_SNAPSHOT` immediately from the unified active pool, writes the new snapshot to
 * `SENTRA_KV`, refreshes Isolate RAM, and invalidates `caches.default` Edge Cache.
 * Called whenever QualityEngine writes health updates or an Admin mutates nodes/sublinks.
 */
export async function rebuildNodesSnapshot(
  env: Env,
  origin?: string | Request | null,
  nowMs = Date.now()
): Promise<NodesSnapshot> {
  const { donated, core, subEpoch } = await loadFreshActiveNodesPoolFromL3(env.DB, nowMs, env);
  const snapshot = buildSnapshotPayload(donated, core, nowMs, true, subEpoch);
  if (snapshot.healthy_count > 0) {
    setRamSnapshot(env.DB, snapshot, nowMs);
    await writeSnapshotToKv(env.SENTRA_KV, snapshot);
  } else {
    clearSnapshotRamCacheForTests(env.DB);
    if (env.SENTRA_KV) {
      try {
        await env.SENTRA_KV.delete(KV_KEY_NODES_SNAPSHOT);
      } catch (err) {
        console.warn('[Sentra Snapshot KV Delete Error]', err);
      }
    }
  }
  await invalidateEdgeNodesCache(origin);
  return snapshot;
}

/**
 * Selects the entitled tier bundle from a `NodesSnapshot` for a user's `PlanTier`.
 */
export function selectSnapshotTierForPlan(
  snapshot: NodesSnapshot,
  planTier: PlanTier
): { tierKey: 'free' | 'pro' | 'special'; bundle: SnapshotTierBundle } {
  if (planTier === 'flow_plus') {
    return { tierKey: 'special', bundle: snapshot.tiers.special };
  }
  if (planTier === 'pro') {
    return { tierKey: 'pro', bundle: snapshot.tiers.pro };
  }
  return { tierKey: 'free', bundle: snapshot.tiers.free };
}

export interface CircuitBreakerInput {
  isHealthy: boolean;
  currentConsecutiveFailures: number;
  currentClientFailReports?: number;
  rawScore: number;
  existingScoreHistoryJson?: string | null;
  nowMs?: number;
}

export interface CircuitBreakerTransition {
  consecutiveFailures: number;
  quarantineUntil: string | null;
  scoreHistory: number[];
  scoreHistoryJson: string;
  averageScore: number;
  clientFailReports: number;
  shouldDeactivate: boolean;
}

const CIRCUIT_BREAKER_QUARANTINE_MS = 2 * 60 * 60 * 1000;

export function computeCircuitBreakerTransition(
  input: CircuitBreakerInput
): CircuitBreakerTransition {
  const nowMs = typeof input.nowMs === 'number' && Number.isFinite(input.nowMs) ? input.nowMs : Date.now();
  const clampedScore = Math.max(0, Math.min(100, Math.round(Number(input.rawScore) || 0)));

  let previousScores: number[] = [];
  if (typeof input.existingScoreHistoryJson === 'string' && input.existingScoreHistoryJson.trim()) {
    try {
      const parsed = JSON.parse(input.existingScoreHistoryJson);
      if (Array.isArray(parsed)) {
        previousScores = parsed
          .map((v) => Number(v))
          .filter((v) => Number.isFinite(v))
          .map((v) => Math.max(0, Math.min(100, Math.round(v))));
      }
    } catch {
      previousScores = [];
    }
  }

  const scoreHistory = [clampedScore, ...previousScores].slice(0, 3);
  const averageScore = Math.round(
    scoreHistory.reduce((acc, value) => acc + value, 0) / Math.max(1, scoreHistory.length)
  );

  if (input.isHealthy) {
    return {
      consecutiveFailures: 0,
      quarantineUntil: null,
      scoreHistory,
      scoreHistoryJson: JSON.stringify(scoreHistory),
      averageScore,
      clientFailReports: 0,
      shouldDeactivate: false,
    };
  }

  const consecutiveFailures = Math.max(0, Math.floor(Number(input.currentConsecutiveFailures) || 0)) + 1;
  const quarantineUntil =
    consecutiveFailures >= 3 ? new Date(nowMs + CIRCUIT_BREAKER_QUARANTINE_MS).toISOString() : null;

  return {
    consecutiveFailures,
    quarantineUntil,
    scoreHistory,
    scoreHistoryJson: JSON.stringify(scoreHistory),
    averageScore,
    clientFailReports: Math.max(0, Math.floor(Number(input.currentClientFailReports) || 0)),
    shouldDeactivate: consecutiveFailures >= 5,
  };
}
