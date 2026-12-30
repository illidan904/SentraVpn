import type { DonatedOutboundRow } from './types.ts';

export const HARVESTED_FRESH_WINDOW_MS = 90 * 60 * 1000; // 90 minutes (3 missed 30-min harvester cycles)
export const DEFAULT_NODE_STALE_MINUTES = 24 * 60; // 24 hours recommended override window
export const FALLBACK_MAX_STALE_MS = 72 * 60 * 60 * 1000; // 72 hours last-known-active ceiling
export const MIN_FRESH_NODES_BEFORE_FALLBACK = 10;

export function parseUtcTimestampMs(raw: string | null | undefined): number {
  const str = String(raw || '').trim();
  if (!str) return NaN;
  // SQLite CURRENT_TIMESTAMP returns 'YYYY-MM-DD HH:MM:SS' (UTC without timezone suffix)
  const normalized = /^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}(?:\.\d+)?$/.test(str)
    ? `${str.replace(' ', 'T')}Z`
    : str;
  return Date.parse(normalized);
}

/**
 * Extracts the most relevant check/verification timestamp (epoch ms) for a node row.
 */
export function getNodeCheckTimestampMs(row: DonatedOutboundRow): number {
  const rowAny = row as unknown as Record<string, unknown>;
  const createdAtRaw =
    typeof rowAny.created_at === 'string' ? rowAny.created_at : '';
  const verifiedIso = String(
    row.last_verified_at ||
      row.last_checked_at ||
      row.last_online_at ||
      row.updated_at ||
      createdAtRaw ||
      ''
  ).trim();
  if (!verifiedIso) return NaN;
  return parseUtcTimestampMs(verifiedIso);
}

/**
 * Resolves the primary fresh-node window (ms) from `NODE_STALE_MINUTES` env var,
 * falling back to `HARVESTED_FRESH_WINDOW_MS` (90m) so fresh nodes are always preferred
 * while two-tier fallback protects against empty/collapsed pools.
 */
export function resolveNodeStaleWindowMs(
  envOrMinutes?: { NODE_STALE_MINUTES?: string } | number | null
): number {
  if (typeof envOrMinutes === 'number' && Number.isFinite(envOrMinutes) && envOrMinutes >= 1) {
    return Math.floor(envOrMinutes) * 60 * 1000;
  }
  if (envOrMinutes && typeof envOrMinutes === 'object') {
    const raw = String(envOrMinutes.NODE_STALE_MINUTES || '').trim();
    if (raw) {
      const parsed = Number.parseInt(raw, 10);
      if (Number.isFinite(parsed) && parsed >= 1) {
        return Math.min(parsed, 7 * 24 * 60) * 60 * 1000;
      }
    }
  }
  return HARVESTED_FRESH_WINDOW_MS;
}

export interface HarvestedFilterDiagnostics {
  input_total: number;
  non_harvested_kept: number;
  harvested_input: number;
  harvested_kept: number;
  dropped_harvester_disabled: number;
  dropped_status_not_active: number;
  dropped_status_pending: number;
  dropped_status_offline: number;
  dropped_stale_timestamp: number;
  dropped_invalid_timestamp: number;
  dropped_beyond_fallback_window: number;
  stale_fallback_used: boolean;
  stale_fallback_kept: number;
  fresh_window_minutes: number;
  missing_timestamp_kept: number;
  rejection_reasons: string[];
}

export interface FilterEligibleOptions {
  harvesterEnabled?: boolean;
  staleWindowMs?: number;
  allowStaleFallback?: boolean;
  minFreshNodes?: number;
  fallbackMaxAgeMs?: number;
}

/**
 * Serves all active admin/donated nodes alongside verified harvested nodes,
 * returning exact rejection counts for funnel diagnostics:
 * - Status comparison is case-insensitive (`'ACTIVE'` / `'active'` / omitted -> active).
 * - Non-harvested (`is_harvested != 1`) nodes are kept when active (or status omitted).
 * - Harvested (`is_harvested == 1`) nodes are kept when `harvesterEnabled !== false`,
 *   status is active (or omitted), and either:
 *   - at least one timestamp (`last_verified_at` | `last_checked_at` | `last_online_at` | `updated_at` | `created_at`)
 *     is valid and within `staleWindowMs` (default 90 min, configurable via `NODE_STALE_MINUTES`), OR
 *   - all optional timestamp fields are missing/blank (prevents silent drop of legacy rows).
 * - When `allowStaleFallback` is enabled and fewer than `minFreshNodes` (default 10) fresh nodes
 *   exist, automatically rescues last-known-active nodes checked within `fallbackMaxAgeMs` (default 72h)
 *   so the app and Hiddify subscriptions never collapse to a handful of nodes.
 */
export function filterEligibleActiveDonatedNodesWithDiagnostics(
  rows: DonatedOutboundRow[],
  nowMs: number = Date.now(),
  options: FilterEligibleOptions = {}
): { eligible: DonatedOutboundRow[]; diagnostics: HarvestedFilterDiagnostics } {
  const harvesterEnabled = options.harvesterEnabled !== false;
  const freshWindowMs =
    typeof options.staleWindowMs === 'number' && Number.isFinite(options.staleWindowMs) && options.staleWindowMs > 0
      ? options.staleWindowMs
      : HARVESTED_FRESH_WINDOW_MS;
  const freshWindowMinutes = Math.max(1, Math.round(freshWindowMs / 60000));
  const allowStaleFallback = options.allowStaleFallback === true;
  const minFreshNodes =
    typeof options.minFreshNodes === 'number' && Number.isFinite(options.minFreshNodes) && options.minFreshNodes >= 1
      ? Math.floor(options.minFreshNodes)
      : MIN_FRESH_NODES_BEFORE_FALLBACK;
  const fallbackMaxAgeMs =
    typeof options.fallbackMaxAgeMs === 'number' && Number.isFinite(options.fallbackMaxAgeMs) && options.fallbackMaxAgeMs > freshWindowMs
      ? options.fallbackMaxAgeMs
      : Math.max(FALLBACK_MAX_STALE_MS, freshWindowMs);

  const nonHarvested: DonatedOutboundRow[] = [];
  const activeHarvested: DonatedOutboundRow[] = [];
  const fallbackCandidates: Array<{ row: DonatedOutboundRow; tsMs: number }> = [];
  const diag: HarvestedFilterDiagnostics = {
    input_total: rows.length,
    non_harvested_kept: 0,
    harvested_input: 0,
    harvested_kept: 0,
    dropped_harvester_disabled: 0,
    dropped_status_not_active: 0,
    dropped_status_pending: 0,
    dropped_status_offline: 0,
    dropped_stale_timestamp: 0,
    dropped_invalid_timestamp: 0,
    dropped_beyond_fallback_window: 0,
    stale_fallback_used: false,
    stale_fallback_kept: 0,
    fresh_window_minutes: freshWindowMinutes,
    missing_timestamp_kept: 0,
    rejection_reasons: [],
  };

  for (const row of rows) {
    const isHarvested = Number(row.is_harvested || 0) === 1;
    const normalizedStatus = String(row.status || '').trim().toLowerCase();

    if (normalizedStatus && normalizedStatus !== 'active') {
      if (isHarvested) diag.harvested_input += 1;
      diag.dropped_status_not_active += 1;
      if (normalizedStatus === 'pending') diag.dropped_status_pending += 1;
      else diag.dropped_status_offline += 1;
      continue;
    }

    if (!isHarvested) {
      nonHarvested.push(row);
      diag.non_harvested_kept += 1;
      continue;
    }

    diag.harvested_input += 1;

    if (!harvesterEnabled) {
      diag.dropped_harvester_disabled += 1;
      continue;
    }

    const rowAny = row as unknown as Record<string, unknown>;
    const createdAtRaw =
      typeof rowAny.created_at === 'string' ? rowAny.created_at : '';
    const verifiedIso = String(
      row.last_verified_at ||
        row.last_checked_at ||
        row.last_online_at ||
        row.updated_at ||
        createdAtRaw ||
        ''
    ).trim();

    if (!verifiedIso) {
      // Missing optional timestamp fields must not silently drop an otherwise valid active node
      diag.missing_timestamp_kept += 1;
      activeHarvested.push(row);
      diag.harvested_kept += 1;
      continue;
    }

    const verifiedMs = parseUtcTimestampMs(verifiedIso);
    if (!Number.isFinite(verifiedMs)) {
      diag.dropped_invalid_timestamp += 1;
      continue;
    }
    const ageMs = nowMs - verifiedMs;
    if (ageMs > freshWindowMs) {
      diag.dropped_stale_timestamp += 1;
      if (allowStaleFallback && ageMs <= fallbackMaxAgeMs) {
        fallbackCandidates.push({ row, tsMs: verifiedMs });
      } else {
        diag.dropped_beyond_fallback_window += 1;
      }
      continue;
    }

    activeHarvested.push(row);
    diag.harvested_kept += 1;
  }

  activeHarvested.sort((a, b) => {
    const latA = Number(a.avg_latency_ms || a.latency_ms || 9999);
    const latB = Number(b.avg_latency_ms || b.latency_ms || 9999);
    if (latA !== latB) return latA - latB;
    return (b.quality_score ?? b.health_score ?? 0) - (a.quality_score ?? a.health_score ?? 0);
  });

  if (
    allowStaleFallback &&
    nonHarvested.length + activeHarvested.length < minFreshNodes &&
    fallbackCandidates.length > 0
  ) {
    fallbackCandidates.sort((a, b) => {
      if (b.tsMs !== a.tsMs) return b.tsMs - a.tsMs;
      const latA = Number(a.row.avg_latency_ms || a.row.latency_ms || 9999);
      const latB = Number(b.row.avg_latency_ms || b.row.latency_ms || 9999);
      if (latA !== latB) return latA - latB;
      return (
        (b.row.quality_score ?? b.row.health_score ?? 0) -
        (a.row.quality_score ?? a.row.health_score ?? 0)
      );
    });
    for (const candidate of fallbackCandidates) {
      activeHarvested.push(candidate.row);
    }
    diag.stale_fallback_used = true;
    diag.stale_fallback_kept = fallbackCandidates.length;
    diag.harvested_kept += fallbackCandidates.length;
  }

  if (diag.dropped_harvester_disabled > 0) {
    diag.rejection_reasons.push(`harvester_disabled=${diag.dropped_harvester_disabled}`);
  }
  if (diag.dropped_status_pending > 0) {
    diag.rejection_reasons.push(`status=pending(${diag.dropped_status_pending})`);
  }
  if (diag.dropped_status_offline > 0) {
    diag.rejection_reasons.push(`status=offline/inactive(${diag.dropped_status_offline})`);
  }
  if (diag.dropped_stale_timestamp > 0) {
    diag.rejection_reasons.push(`stale_timestamp>${freshWindowMinutes}m(${diag.dropped_stale_timestamp})`);
  }
  if (diag.stale_fallback_kept > 0) {
    diag.rejection_reasons.push(
      `stale_fallback_kept=${diag.stale_fallback_kept}(<=${Math.round(fallbackMaxAgeMs / 3600000)}h)`
    );
  }
  if (diag.dropped_invalid_timestamp > 0) {
    diag.rejection_reasons.push(`invalid_timestamp(${diag.dropped_invalid_timestamp})`);
  }

  return { eligible: [...nonHarvested, ...activeHarvested], diagnostics: diag };
}

export function filterEligibleActiveDonatedNodes(
  rows: DonatedOutboundRow[],
  nowMs: number = Date.now(),
  options?: FilterEligibleOptions
): DonatedOutboundRow[] {
  return filterEligibleActiveDonatedNodesWithDiagnostics(rows, nowMs, options).eligible;
}

export const PUBLIC_NODES_MAX_CAP = 50;
export const HEALTHY_CANDIDATE_POOL_CAP = 200;

function effectiveNodeLatencyMs(row: DonatedOutboundRow): number {
  const lat = Number(row.latency_ms);
  if (Number.isFinite(lat) && lat > 0) return lat;
  const avg = Number(row.avg_latency_ms);
  if (Number.isFinite(avg) && avg > 0) return avg;
  return 9999;
}

/**
 * Selects up to `maxCount` (default 50, within the 40–50 cap) lowest-latency, diverse
 * healthy nodes using country + protocol round-robin interleaving.
 * Ensures every available country and protocol gets represented early without exceeding the cap.
 */
export function selectDiverseLowestLatencyNodes(
  rows: DonatedOutboundRow[],
  maxCount: number = PUBLIC_NODES_MAX_CAP
): DonatedOutboundRow[] {
  const cap = Math.max(1, Math.min(PUBLIC_NODES_MAX_CAP, Math.floor(maxCount)));
  const healthy = rows.filter((r) => {
    const st = String(r.status || '').trim().toLowerCase();
    return !st || st === 'active';
  });

  const sorted = [...healthy].sort((a, b) => {
    const latA = effectiveNodeLatencyMs(a);
    const latB = effectiveNodeLatencyMs(b);
    if (latA !== latB) return latA - latB;
    const scoreA = Number(a.quality_score ?? a.health_score ?? 0);
    const scoreB = Number(b.quality_score ?? b.health_score ?? 0);
    if (scoreB !== scoreA) return scoreB - scoreA;
    if ((b.is_official || 0) !== (a.is_official || 0)) {
      return (b.is_official || 0) - (a.is_official || 0);
    }
    return a.id - b.id;
  });

  if (sorted.length <= cap) {
    return sorted;
  }

  // Group by country, interleaving distinct protocols within each country queue
  const byCountry = new Map<string, DonatedOutboundRow[]>();
  for (const row of sorted) {
    const country = (row.country_code || 'XX').trim().toUpperCase() || 'XX';
    const list = byCountry.get(country);
    if (list) {
      list.push(row);
    } else {
      byCountry.set(country, [row]);
    }
  }

  // Reorder each country's queue so distinct protocols come in round-robin order (lowest latency per protocol first)
  const countryQueues: DonatedOutboundRow[][] = [];
  for (const group of byCountry.values()) {
    const byProto = new Map<string, DonatedOutboundRow[]>();
    for (const row of group) {
      const proto = (row.protocol || 'unknown').trim().toLowerCase();
      const q = byProto.get(proto);
      if (q) q.push(row);
      else byProto.set(proto, [row]);
    }
    const protoQueues = Array.from(byProto.values());
    const interleaved: DonatedOutboundRow[] = [];
    let pushed = true;
    while (pushed) {
      pushed = false;
      for (const pq of protoQueues) {
        const next = pq.shift();
        if (next) {
          interleaved.push(next);
          pushed = true;
        }
      }
    }
    countryQueues.push(interleaved);
  }

  // Round-robin pick 1 node per country (ordered by each country's best latency) up to `cap`
  const selected: DonatedOutboundRow[] = [];
  let roundHadItem = true;
  while (selected.length < cap && roundHadItem) {
    roundHadItem = false;
    for (const cq of countryQueues) {
      if (selected.length >= cap) break;
      const next = cq.shift();
      if (next) {
        selected.push(next);
        roundHadItem = true;
      }
    }
  }

  return selected;
}

export const DEFAULT_SUPPORTED_PROTOCOLS = [
  'vless',
  'vmess',
  'trojan',
  'shadowsocks',
  'hysteria2',
  'tuic',
] as const;

const DEFAULT_SUPPORTED_SET = new Set<string>(DEFAULT_SUPPORTED_PROTOCOLS);
const LEGACY_CORE_PROTOCOLS = ['vless', 'vmess', 'trojan', 'shadowsocks'] as const;

export function normalizeSupportedProtocolName(raw: string): string | null {
  const clean = String(raw || '').trim().toLowerCase();
  if (!clean) return null;
  switch (clean) {
    case 'vless':
      return 'vless';
    case 'vmess':
      return 'vmess';
    case 'trojan':
      return 'trojan';
    case 'ss':
    case 'shadowsocks':
      return 'shadowsocks';
    case 'hy2':
    case 'hysteria2':
    case 'hysteria':
      return 'hysteria2';
    case 'tuic':
      return 'tuic';
    case 'wg':
    case 'wireguard':
      return 'wireguard';
    default:
      return null;
  }
}

export interface ClientProtocolCapabilities {
  clientVersion: string | null;
  allowedProtocols: Set<string> | null;
  canonicalKey: string | null;
  isRestricted: boolean;
}

function isLegacyPre1ClientVersion(version: string | null): boolean {
  if (!version) return false;
  const cleaned = version.trim().replace(/^v/i, '').split('-')[0];
  const parts = cleaned.split('.').map((p) => Number.parseInt(p, 10));
  if (parts.length < 2 || Number.isNaN(parts[0]) || Number.isNaN(parts[1])) return false;
  return parts[0] < 1;
}

/**
 * Parses `X-Client-Version` (or `X-App-Version`) and `X-Supported-Protocols` headers.
 * - Absent/empty `X-Supported-Protocols` allows all protocols for full backward compatibility
 *   (except pre-1.0 versions, which conservatively receive core vless/vmess/trojan/shadowsocks).
 * - Restricted protocol subsets produce a deterministic sorted `canonicalKey` for Edge Cache keys.
 */
export function parseClientProtocolCapabilities(request: Request): ClientProtocolCapabilities {
  const rawVersion = (
    request.headers.get('X-Client-Version') ||
    request.headers.get('X-App-Version') ||
    ''
  ).trim();
  const clientVersion = rawVersion ? rawVersion.slice(0, 32) : null;

  const rawProtoHeader = (request.headers.get('X-Supported-Protocols') || '').trim();
  if (!rawProtoHeader) {
    if (isLegacyPre1ClientVersion(clientVersion)) {
      const legacySet = new Set<string>(LEGACY_CORE_PROTOCOLS);
      const canonicalKey = [...legacySet].sort().join(',');
      return {
        clientVersion,
        allowedProtocols: legacySet,
        canonicalKey,
        isRestricted: true,
      };
    }
    return {
      clientVersion,
      allowedProtocols: null,
      canonicalKey: null,
      isRestricted: false,
    };
  }

  const parsed = new Set<string>();
  for (const part of rawProtoHeader.split(',')) {
    const normalized = normalizeSupportedProtocolName(part);
    if (normalized) parsed.add(normalized);
  }

  if (parsed.size === 0) {
    return {
      clientVersion,
      allowedProtocols: null,
      canonicalKey: null,
      isRestricted: false,
    };
  }

  const coversAllDefaults = [...DEFAULT_SUPPORTED_SET].every((p) => parsed.has(p));
  const canonicalKey = coversAllDefaults ? null : [...parsed].sort().join(',');

  return {
    clientVersion,
    allowedProtocols: parsed,
    canonicalKey,
    isRestricted: !coversAllDefaults,
  };
}

export function filterCompatibleProtocols<T extends { protocol?: string | null }>(
  rows: readonly T[],
  allowedProtocols: Set<string> | null
): T[] {
  if (!allowedProtocols || allowedProtocols.size === 0) {
    return [...rows];
  }
  return rows.filter((row) => {
    const norm = normalizeSupportedProtocolName(row.protocol || '');
    return norm !== null && allowedProtocols.has(norm);
  });
}

const META_OUTBOUND_TYPES = new Set(['selector', 'urltest', 'direct', 'block', 'dns']);

/**
 * Removes proxy outbounds incompatible with `allowedProtocols` from a compiled sing-box
 * config JSON object, pruning dangling references from `selector`/`urltest` outbounds and
 * keeping `default`/`route.final` pointing to a valid remaining outbound.
 */
export function filterSingboxConfigByProtocols(
  config: Record<string, unknown> | null | undefined,
  allowedProtocols: Set<string> | null
): Record<string, unknown> | null {
  if (!config || typeof config !== 'object') return null;
  if (!allowedProtocols || allowedProtocols.size === 0) return config;

  const rawOutbounds = Array.isArray(config.outbounds)
    ? (config.outbounds as Array<Record<string, unknown>>)
    : null;
  if (!rawOutbounds) return config;

  const removedTags = new Set<string>();
  const keptOutbounds: Array<Record<string, unknown>> = [];

  for (const ob of rawOutbounds) {
    if (!ob || typeof ob !== 'object') continue;
    const obType = String(ob.type || '').trim().toLowerCase();
    const obTag = typeof ob.tag === 'string' ? ob.tag : '';
    if (META_OUTBOUND_TYPES.has(obType)) {
      keptOutbounds.push({ ...ob });
      continue;
    }
    const norm = normalizeSupportedProtocolName(obType);
    if (norm && allowedProtocols.has(norm)) {
      keptOutbounds.push({ ...ob });
    } else if (obTag) {
      removedTags.add(obTag);
    }
  }

  if (removedTags.size === 0) return config;

  const validTags = new Set<string>();
  for (const ob of keptOutbounds) {
    if (typeof ob.tag === 'string' && ob.tag) {
      validTags.add(ob.tag);
    }
  }

  const sanitizedOutbounds = keptOutbounds.map((ob) => {
    const obType = String(ob.type || '').trim().toLowerCase();
    if ((obType === 'selector' || obType === 'urltest') && Array.isArray(ob.outbounds)) {
      const nextTags = (ob.outbounds as unknown[])
        .filter((t): t is string => typeof t === 'string' && !removedTags.has(t) && validTags.has(t));
      const updated: Record<string, unknown> = {
        ...ob,
        outbounds: nextTags.length > 0 ? nextTags : validTags.has('direct') ? ['direct'] : [],
      };
      if (obType === 'selector' && typeof ob.default === 'string' && !validTags.has(ob.default)) {
        const list = updated.outbounds as string[];
        if (list.length > 0) updated.default = list[0];
        else delete updated.default;
      }
      return updated;
    }
    return ob;
  });

  const nextConfig: Record<string, unknown> = {
    ...config,
    outbounds: sanitizedOutbounds,
  };

  if (config.route && typeof config.route === 'object') {
    const routeObj = { ...(config.route as Record<string, unknown>) };
    if (typeof routeObj.final === 'string' && !validTags.has(routeObj.final)) {
      const fallback = sanitizedOutbounds.find(
        (o) => typeof o.tag === 'string' && o.type === 'selector'
      )?.tag;
      if (typeof fallback === 'string') {
        routeObj.final = fallback;
      } else if (validTags.has('direct')) {
        routeObj.final = 'direct';
      }
    }
    nextConfig.route = routeObj;
  }

  return nextConfig;
}


