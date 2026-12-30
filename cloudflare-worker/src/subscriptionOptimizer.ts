import { computeEffectiveNodeScore } from './circuitBreaker.ts';
import type { DonatedOutboundRow } from './types.ts';

/**
 * Default concrete proxy node cap for iOS clients (Hiddify/SFI/V2Box/Streisand/Shadowrocket).
 * iOS NetworkExtension enforces a strict 50MB RAM ceiling (Jetsam); keeping 18 diverse,
 * high-health nodes prevents urltest probe spikes and OOM disconnects during peak load.
 */
export const IOS_SUBSCRIPTION_NODE_CAP = 18;
export const IOS_URLTEST_INTERVAL = '5m';
export const IOS_URLTEST_TOLERANCE_MS = 150;
export const FREE_ELASTIC_ANCHOR_COUNT = 5;

/**
 * Computes the adaptive node cap served to a free-tier subscription based on
 * the current 15-minute active free-client load.
 *
 * - Low load (`< 40`): `15` nodes
 * - Medium load (`40..149`): `25` nodes
 * - High load (`150..299`): `35` nodes
 * - Peak load (`>= 300`): `45` nodes
 *
 * iOS clients remain strictly capped at `IOS_SUBSCRIPTION_NODE_CAP` (18) to avoid
 * `NEPacketTunnelProvider` 50MB Jetsam OOM kills.
 */
export function computeElasticFreeNodeCap(
  activeLoad: number,
  options?: { isIos?: boolean }
): number {
  const safeLoad = Number.isFinite(activeLoad) && activeLoad > 0 ? Math.floor(activeLoad) : 0;
  let cap = 15;
  if (safeLoad >= 300) {
    cap = 45;
  } else if (safeLoad >= 150) {
    cap = 35;
  } else if (safeLoad >= 40) {
    cap = 25;
  }
  if (options?.isIos === true) {
    return Math.min(cap, IOS_SUBSCRIPTION_NODE_CAP);
  }
  return cap;
}

const STRUCTURAL_OUTBOUND_TYPES = new Set([
  'selector',
  'urltest',
  'direct',
  'block',
  'dns',
]);

/**
 * Detects whether a subscription request originates from an iOS/iPadOS client
 * (Hiddify on iOS/Darwin, SFI, V2Box, Streisand, Shadowrocket, etc.) while
 * explicitly avoiding false positives on Android, Windows, or Linux clients.
 */
export function detectIosSubscriptionClient(options: {
  userAgent?: string | null;
  platform?: string | null;
  client?: string | null;
}): boolean {
  const platform = String(options.platform || '').trim().toLowerCase();
  if (
    platform === 'ios' ||
    platform === 'iphone' ||
    platform === 'ipad' ||
    platform === 'iphoneos'
  ) {
    return true;
  }
  if (platform === 'android' || platform === 'windows' || platform === 'linux' || platform === 'macos') {
    return false;
  }

  const client = String(options.client || '').trim().toLowerCase();
  if (
    client === 'ios' ||
    client === 'v2box' ||
    client === 'streisand' ||
    client === 'shadowrocket' ||
    client === 'sfi' ||
    client === 'hiddify-ios'
  ) {
    return true;
  }

  const ua = String(options.userAgent || '').trim();
  if (!ua) return false;

  // Explicit desktop/Android platform markers override generic app names unless iOS/iPhone/iPad is explicitly present.
  const hasExplicitIosDevice = /\b(iphone|ipad|ipod|ios|iphoneos|cfnetwork)\b/i.test(ua);
  if (hasExplicitIosDevice) return true;

  const hasNonIosPlatform = /\b(android|windows|win64|win32|wow64|linux|ubuntu|x86_64)\b/i.test(ua);
  if (hasNonIosPlatform) return false;

  // iOS-specific VPN clients & Darwin-based sing-box/Hiddify builds
  if (
    /\b(sfi|v2box|streisand|shadowrocket|loon|stash|quantumult|sing-box-ios)\b/i.test(ua) ||
    /\bdarwin\b/i.test(ua)
  ) {
    return true;
  }

  return false;
}

/**
 * Deterministic 32-bit FNV-1a hash for stable per-user PRNG seeding.
 */
function fnv1a32(input: string): number {
  let hash = 0x811c9dc5;
  for (let i = 0; i < input.length; i++) {
    hash ^= input.charCodeAt(i);
    hash = Math.imul(hash, 0x01000193);
  }
  return hash >>> 0;
}

/**
 * Short non-reversible 8-hex-char fingerprint for per-user ETag differentiation
 * without ever exposing raw subscription tokens or 8-digit connect codes.
 */
export function hashSubscriptionSeedShort(seed: string): string {
  return fnv1a32(seed || 'sentra-default-seed').toString(16).padStart(8, '0');
}

/**
 * Mulberry32 deterministic PRNG returning values in [0, 1).
 */
function createSeededRng(seedStr: string): () => number {
  let state = fnv1a32(seedStr || 'sentra-default-seed') || 0x9e3779b9;
  return () => {
    state = (state + 0x6d2b79f5) >>> 0;
    let t = Math.imul(state ^ (state >>> 15), 1 | state);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

/**
 * Computes a diversity bucket key combining country + panel/subnet/protocol so
 * interleaved outputs preserve geographic and upstream-server variety.
 */
function resolveNodeDiversityKey(row: DonatedOutboundRow): string {
  const cc = String(row.country_code || 'XX').trim().toUpperCase() || 'XX';
  const donorOrPanel =
    row.donor_user_id != null && Number.isFinite(Number(row.donor_user_id))
      ? `d${row.donor_user_id}`
      : String(row.label || '').trim().toLowerCase().slice(0, 16) ||
        String(row.server_address || '')
          .trim()
          .toLowerCase()
          .split('.')
          .slice(0, 2)
          .join('.') ||
        String(row.protocol || 'proxy').toLowerCase();
  return `${cc}:${donorOrPanel}`;
}

function computeQualityWeight(row: DonatedOutboundRow): number {
  const effectiveScore = Math.max(
    1,
    computeEffectiveNodeScore(row.health_score, row.client_fail_reports)
  );
  const officialBonus = row.is_official ? 12 : 0;
  const ping = Number(row.latency_ms);
  const pingBonus =
    Number.isFinite(ping) && ping > 0
      ? Math.max(0, Math.min(20, Math.round((500 - Math.min(ping, 500)) / 25)))
      : 4;
  return effectiveScore + officialBonus + pingBonus;
}

/**
 * Deterministically load-balances healthy nodes for a specific user token / connect code
 * to prevent thundering-herd pileups onto the same 1–2 top servers under peak load.
 *
 * Properties:
 * - Same `userSeed` + same pool => identical, stable ordering across refreshes.
 * - Different `userSeed`s => evenly spread top-tier node order.
 * - Preserves high-health tiering (healthy top-tier nodes stay ahead of degraded nodes)
 *   and country/panel diversity via bucketed round-robin interleaving.
 */
export function balanceNodesDeterministicallyForUser<T extends DonatedOutboundRow>(
  rows: readonly T[],
  userSeed: string,
  options?: { maxCount?: number; topTierSize?: number }
): T[] {
  if (!Array.isArray(rows) || rows.length <= 1) {
    const copy = Array.isArray(rows) ? [...rows] : [];
    return options?.maxCount && options.maxCount > 0 ? copy.slice(0, options.maxCount) : copy;
  }

  const normalizedSeed = String(userSeed || '').trim() || 'sentra-anonymous';

  // First establish canonical quality ranking (independent of input order for determinism)
  const ranked = [...rows].sort((a, b) => {
    const scoreA = computeEffectiveNodeScore(a.health_score, a.client_fail_reports);
    const scoreB = computeEffectiveNodeScore(b.health_score, b.client_fail_reports);
    if (scoreB !== scoreA) return scoreB - scoreA;
    if ((b.is_official || 0) !== (a.is_official || 0)) {
      return (b.is_official || 0) - (a.is_official || 0);
    }
    const pingA = Number(a.latency_ms) > 0 ? Number(a.latency_ms) : 9999;
    const pingB = Number(b.latency_ms) > 0 ? Number(b.latency_ms) : 9999;
    if (pingA !== pingB) return pingA - pingB;
    return (Number(a.id) || 0) - (Number(b.id) || 0);
  });

  // Partition into healthy tiers so degraded nodes never jump ahead of healthy top-tier nodes,
  // while healthy peers spread load across users.
  const topTierSize = Math.max(
    12,
    Math.min(ranked.length, options?.topTierSize ?? Math.max(24, Math.ceil(ranked.length * 0.45)))
  );
  const tiers: T[][] = [];
  if (ranked.length <= topTierSize) {
    tiers.push(ranked);
  } else {
    tiers.push(ranked.slice(0, topTierSize));
    const rest = ranked.slice(topTierSize);
    const chunkSize = 24;
    for (let i = 0; i < rest.length; i += chunkSize) {
      tiers.push(rest.slice(i, i + chunkSize));
    }
  }

  const result: T[] = [];

  for (let tierIdx = 0; tierIdx < tiers.length; tierIdx++) {
    const tier = tiers[tierIdx];
    const rng = createSeededRng(`${normalizedSeed}:tier:${tierIdx}`);

    // Group tier nodes into country+panel diversity buckets
    const bucketMap = new Map<string, Array<{ row: T; sortKey: number }>>();
    for (const row of tier) {
      const key = resolveNodeDiversityKey(row);
      const weight = computeQualityWeight(row);
      // Deterministic per-node random key weighted by node quality so healthy/low-ping
      // nodes stay statistically preferred while rotating across users.
      const nodeRng = createSeededRng(
        `${normalizedSeed}:node:${row.id ?? ''}:${row.server_address}:${row.server_port}`
      );
      const jitter = 0.45 + 0.55 * nodeRng();
      const sortKey = weight * jitter;
      const list = bucketMap.get(key) || [];
      list.push({ row, sortKey });
      bucketMap.set(key, list);
    }

    // Sort items inside each bucket by deterministic weighted score
    const buckets: Array<{ key: string; items: T[] }> = [];
    for (const [key, entries] of bucketMap.entries()) {
      entries.sort((a, b) => b.sortKey - a.sortKey);
      buckets.push({ key, items: entries.map((e) => e.row) });
    }

    // Deterministic Fisher-Yates shuffle on bucket order so different users start
    // on different countries & upstream panels
    buckets.sort((a, b) => a.key.localeCompare(b.key));
    for (let i = buckets.length - 1; i > 0; i--) {
      const j = Math.floor(rng() * (i + 1));
      const tmp = buckets[i];
      buckets[i] = buckets[j];
      buckets[j] = tmp;
    }

    // Round-robin interleave across buckets to maximize diversity in the top N slots
    let remaining = true;
    let round = 0;
    while (remaining) {
      remaining = false;
      for (const bucket of buckets) {
        if (round < bucket.items.length) {
          result.push(bucket.items[round]);
          remaining = true;
        }
      }
      round += 1;
    }
  }

  if (options?.maxCount && options.maxCount > 0 && result.length > options.maxCount) {
    return result.slice(0, options.maxCount);
  }
  return result;
}

/**
 * Selects an elastic, deduplicated slice of healthy nodes for a free-tier user.
 *
 * - Deduplicates by protocol/host/port (falling back to numeric `id`).
 * - Always ranks canonically by effective health score, official flag, and latency.
 * - Low load (`activeLoad < 40`): serves up to `targetCap` top healthiest nodes.
 * - Medium/high load (`activeLoad >= 40`): ALWAYS anchors the top-5 healthiest nodes
 *   and distributes the remaining slots across the broader healthy pool using a
 *   deterministic `hash(userToken + ':' + hourBucket)` rotation offset so concurrent
 *   free users spread across different servers instead of piling onto one node.
 */
export function selectElasticFreeNodes<T extends DonatedOutboundRow>(
  pool: readonly T[],
  userToken: string,
  hourBucket: number,
  targetCap: number,
  activeLoad: number
): T[] {
  if (!Array.isArray(pool) || pool.length === 0 || targetCap <= 0) {
    return [];
  }

  const cap = Math.max(1, Math.floor(targetCap));
  const seen = new Set<string>();
  const deduped: T[] = [];

  for (const row of pool) {
    if (!row) continue;
    const addr = String(row.server_address || '').trim().toLowerCase();
    const port = Number(row.server_port || 0);
    const proto = String(row.protocol || 'proxy').trim().toLowerCase();
    const dedupKey = addr && port > 0 ? `${proto}|${addr}|${port}` : `id:${String(row.id ?? deduped.length)}`;
    if (seen.has(dedupKey)) continue;
    seen.add(dedupKey);
    deduped.push(row);
  }

  const ranked = [...deduped].sort((a, b) => {
    const scoreA = computeEffectiveNodeScore(a.health_score, a.client_fail_reports);
    const scoreB = computeEffectiveNodeScore(b.health_score, b.client_fail_reports);
    if (scoreB !== scoreA) return scoreB - scoreA;
    if ((b.is_official || 0) !== (a.is_official || 0)) {
      return (b.is_official || 0) - (a.is_official || 0);
    }
    const pingA = Number(a.latency_ms) > 0 ? Number(a.latency_ms) : 9999;
    const pingB = Number(b.latency_ms) > 0 ? Number(b.latency_ms) : 9999;
    if (pingA !== pingB) return pingA - pingB;
    return (Number(a.id) || 0) - (Number(b.id) || 0);
  });

  if (ranked.length <= cap) {
    return ranked;
  }

  const safeLoad = Number.isFinite(activeLoad) && activeLoad > 0 ? Math.floor(activeLoad) : 0;
  if (safeLoad < 40) {
    return ranked.slice(0, cap);
  }

  const anchorCount = Math.min(FREE_ELASTIC_ANCHOR_COUNT, cap, ranked.length);
  const anchor = ranked.slice(0, anchorCount);
  const remainder = ranked.slice(anchorCount);
  const needed = Math.min(cap - anchor.length, remainder.length);
  if (needed <= 0) {
    return anchor;
  }

  const safeToken = String(userToken || '').trim() || 'sentra-free';
  const safeHour = Number.isFinite(hourBucket) ? Math.floor(hourBucket) : 0;
  const offset = fnv1a32(`${safeToken}:${safeHour}`) % remainder.length;

  const rotated: T[] = [];
  for (let i = 0; i < needed; i++) {
    rotated.push(remainder[(offset + i) % remainder.length]);
  }
  return [...anchor, ...rotated];
}

/**
 * Optimizes a compiled sing-box / Hiddify JSON profile for iOS NetworkExtension
 * (50MB Jetsam RAM limit & cellular stability on Iranian ISPs):
 *
 * - Caps concrete proxy outbounds to `maxNodes` (default 18, within 16–20)
 * - Tunes `urltest` to `interval: "5m"`, `tolerance: 150`, `interrupt_exist_connections: false`
 * - Drops redundant `Sentra Game` urltest & heavy rule-sets on non-gaming iOS profiles
 * - Strips unstable `multiplex` (`mux`) and sets `tcp_fast_open: false` on proxy outbounds
 * - Prunes dangling tags from `selector` / `urltest` / `route`
 */
export function optimizeSingboxConfigForIos(
  config: Record<string, any>,
  options?: {
    maxNodes?: number;
    isGaming?: boolean;
  }
): { config: Record<string, any>; concreteNodeCount: number } {
  const cloned: Record<string, any> = JSON.parse(JSON.stringify(config || {}));
  const maxNodes = Math.max(
    1,
    Math.min(20, Math.floor(options?.maxNodes ?? IOS_SUBSCRIPTION_NODE_CAP))
  );
  const isGaming = Boolean(options?.isGaming);

  const rawOutbounds: Array<Record<string, any>> = Array.isArray(cloned.outbounds)
    ? cloned.outbounds
    : [];

  const concreteOutbounds: Array<Record<string, any>> = [];
  for (const ob of rawOutbounds) {
    const ty = String(ob?.type || '').toLowerCase();
    if (ty && !STRUCTURAL_OUTBOUND_TYPES.has(ty) && ob?.tag) {
      concreteOutbounds.push(ob);
    }
  }

  // Keep up to `maxNodes` concrete outbounds (preserving balanced order & country/protocol diversity)
  const keptConcrete: Array<Record<string, any>> = [];
  const keptTags = new Set<string>();
  for (const ob of concreteOutbounds) {
    if (keptConcrete.length >= maxNodes) break;
    const tag = String(ob.tag);
    if (keptTags.has(tag)) continue;

    // Harden proxy outbound for iOS cellular stability & Iran ISP compatibility:
    // - remove unstable multiplex (mux)
    // - disable tcp_fast_open (TFO stalls/drops on mobile carriers)
    delete ob.multiplex;
    ob.tcp_fast_open = false;

    keptConcrete.push(ob);
    keptTags.add(tag);
  }

  const droppedUrltestTags = new Set<string>();
  const finalOutbounds: Array<Record<string, any>> = [];

  for (const ob of rawOutbounds) {
    const ty = String(ob?.type || '').toLowerCase();
    const tag = String(ob?.tag || '');

    if (ty === 'urltest') {
      // On non-gaming iOS profiles, drop redundant secondary `Sentra Game` urltest to halve probe RAM/CPU
      if (!isGaming && tag === 'Sentra Game') {
        droppedUrltestTags.add(tag);
        continue;
      }
      const existingRefs: string[] = Array.isArray(ob.outbounds) ? ob.outbounds : [];
      const filteredRefs = existingRefs.filter((t) => keptTags.has(t));
      const finalRefs =
        filteredRefs.length > 0
          ? filteredRefs
          : keptConcrete.map((c) => String(c.tag));

      if (finalRefs.length === 0) {
        droppedUrltestTags.add(tag);
        continue;
      }

      ob.outbounds = finalRefs;
      ob.interval = IOS_URLTEST_INTERVAL;
      ob.tolerance = IOS_URLTEST_TOLERANCE_MS;
      ob.interrupt_exist_connections = false;
      finalOutbounds.push(ob);
      continue;
    }

    if (ty === 'selector') {
      finalOutbounds.push(ob);
      continue;
    }

    if (STRUCTURAL_OUTBOUND_TYPES.has(ty)) {
      finalOutbounds.push(ob);
      continue;
    }

    if (keptTags.has(tag)) {
      finalOutbounds.push(ob);
    }
  }

  const validAllTags = new Set<string>(
    finalOutbounds.map((ob) => String(ob?.tag || '')).filter(Boolean)
  );

  // Clean selector outbound lists & defaults so no dangling tags remain
  for (const ob of finalOutbounds) {
    if (String(ob?.type || '').toLowerCase() !== 'selector') continue;
    const rawRefs: string[] = Array.isArray(ob.outbounds) ? ob.outbounds : [];
    const cleanedRefs = rawRefs.filter(
      (ref) => validAllTags.has(ref) && !droppedUrltestTags.has(ref) && ref !== ob.tag
    );
    // Ensure all kept concrete tags are selectable
    for (const concrete of keptConcrete) {
      const cTag = String(concrete.tag);
      if (!cleanedRefs.includes(cTag)) {
        cleanedRefs.push(cTag);
      }
    }
    ob.outbounds = cleanedRefs;
    if (!ob.default || !cleanedRefs.includes(String(ob.default))) {
      ob.default = cleanedRefs[0] || 'direct';
    }
  }

  cloned.outbounds = finalOutbounds;

  // Keep routing lean on iOS: remove heavy remote rule_sets and dangling rules referencing dropped outbounds
  if (cloned.route && typeof cloned.route === 'object') {
    if (Array.isArray(cloned.route.rule_set)) {
      delete cloned.route.rule_set;
    }
    if (Array.isArray(cloned.route.rules)) {
      cloned.route.rules = cloned.route.rules.filter((rule: Record<string, any>) => {
        if (!rule || typeof rule !== 'object') return false;
        if (rule.rule_set) return false;
        const target = typeof rule.outbound === 'string' ? rule.outbound : '';
        if (target && droppedUrltestTags.has(target)) return false;
        if (target && !validAllTags.has(target)) return false;
        return true;
      });
    }
    if (
      typeof cloned.route.final === 'string' &&
      !validAllTags.has(cloned.route.final)
    ) {
      const firstSelector = finalOutbounds.find(
        (ob) => String(ob?.type || '').toLowerCase() === 'selector'
      );
      cloned.route.final = firstSelector?.tag || keptConcrete[0]?.tag || 'direct';
    }
  }

  return {
    config: cloned,
    concreteNodeCount: keptConcrete.length,
  };
}
