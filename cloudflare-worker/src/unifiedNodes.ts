import { computeEffectiveNodeScore } from './circuitBreaker.ts';
import { listActiveProvisionedAccountsWithActivePanels } from './donatedPanelStore.ts';
import { fetchProvisionedAccountNodes } from './donatedSubService.ts';
import { getLastEdgeProbeSummary, type LastEdgeProbeSummary } from './edgeNodeProbe.ts';
import type { ActiveNodesPoolSnapshot } from './kvCache.ts';
import {
  FALLBACK_MAX_STALE_MS,
  filterCompatibleProtocols,
  filterEligibleActiveDonatedNodesWithDiagnostics,
  MIN_FRESH_NODES_BEFORE_FALLBACK,
  parseUtcTimestampMs,
  PUBLIC_NODES_MAX_CAP,
  resolveNodeStaleWindowMs,
  selectDiverseLowestLatencyNodes,
  type ClientProtocolCapabilities,
} from './nodeFilters.ts';
import { createUniqueTagAllocator, renameUriNonDestructively } from './nodeRenamer.ts';
import {
  compileIosTierExportConfig,
  filterDonatedForPlanTier,
} from './singboxCompiler.ts';
import { assignStandardizedNodeNames, resolveCleanCountryName } from './snapshot.ts';
import {
  buildValidatedCoreNode,
  buildValidatedSubscriptionNode,
  buildValidatedSubscriptionNodeDetailed,
  isValidProxyUri,
  type ValidatedSubscriptionNode,
} from './subscriptionFormatter.ts';
import { fetchAllTursoHarvestedRowsForDiagnostics, isTursoConfigured } from './turso.ts';
import type { DonatedOutboundRow, Env, OutboundRow } from './types.ts';
import {
  computeNodeDedupKey,
  isHarvesterNodesEnabled,
  mergeD1AndTursoActiveNodes,
} from './workerCache.ts';

export interface UnifiedClientNodeItem {
  id: string;
  db_id: number;
  name: string;
  display_name: string;
  tag: string;
  protocol: string;
  category: string;
  country_code: string;
  country_name: string;
  flag: string;
  latency_ms: number;
  health_score: number;
  is_official: boolean;
  is_online: boolean;
  server_address: string;
  server_port: number;
  uri: string | null;
}

export interface NodePipelineFunnelDiagnostics {
  raw_db_nodes: number;
  d1_raw_nodes: number;
  turso_raw_nodes: number;
  turso_stats: {
    total: number;
    active: number;
    pending: number;
    offline: number;
  };
  turso_configured: boolean;
  core_active_nodes: number;
  panel_nodes: number;
  harvester_enabled: boolean;
  active_in_d1: number;
  dropped_by_quarantine: number;
  dropped_by_turso_override: number;
  kept_d1_over_stale_turso: number;
  dropped_by_dedup_or_country_cap: number;
  dropped_by_tier_or_category: number;
  dropped_by_core_or_health_score: number;
  dropped_by_singbox_parse_or_validation: Record<string, number>;
  written_to_upstash: number;
  after_harvester_toggle: number;
  after_status_and_staleness_filter: number;
  after_tier_and_category_filter: number;
  after_formatter_validation: number;
  stale_fallback_used: boolean;
  stale_fallback_kept: number;
  fresh_window_minutes: number;
  formatter_skip_reasons: Record<string, number>;
  status_staleness_rejection_reasons: string[];
  edge_probe_summary: LastEdgeProbeSummary | null;
  final_served_to_app: number;
  final_served_to_hiddify: number;
}

const META_OUTBOUND_TYPES = new Set(['selector', 'urltest', 'direct', 'block', 'dns']);
const ALL_SUPPORTED_CLIENT_PROTOCOLS = new Set([
  'vless',
  'vmess',
  'trojan',
  'hysteria2',
  'tuic',
  'shadowsocks',
]);

function normalizeProtocolAlias(raw: string): string {
  const lower = String(raw || '').trim().toLowerCase();
  if (lower === 'ss') return 'shadowsocks';
  if (lower === 'hy2') return 'hysteria2';
  return lower;
}

function isInvalidOrLoopbackHost(rawHost: string): boolean {
  const h = String(rawHost || '').trim().toLowerCase().replace(/^\[|\]$/g, '');
  if (!h) return true;
  if (h === '127.0.0.1' || h === '0.0.0.0' || h === 'localhost' || h === '::1') return true;
  if (h.startsWith('127.')) return true;
  return false;
}

/**
 * Safely reads verified proxy nodes from active donated panels (`donated_panels` +
 * active `provisioned_accounts`) without modifying any panel config or leaking secrets.
 */
export async function collectActivePanelExtraNodes(
  env: Env,
  maxAccounts: number = 4
): Promise<{ uris: string[]; outbounds: Record<string, unknown>[] }> {
  const accounts = await listActiveProvisionedAccountsWithActivePanels(env, maxAccounts);
  if (accounts.length === 0) {
    return { uris: [], outbounds: [] };
  }

  const uris: string[] = [];
  const outbounds: Record<string, unknown>[] = [];
  const seenEndpoints = new Set<string>();

  const settled = await Promise.allSettled(
    accounts.map((acc) => fetchProvisionedAccountNodes(env, acc))
  );

  for (const res of settled) {
    if (res.status !== 'fulfilled') continue;
    const { uris: accUris, outbounds: accObs } = res.value;
    for (let i = 0; i < accObs.length; i += 1) {
      const ob = accObs[i];
      const proto = normalizeProtocolAlias(String(ob.type || ''));
      const server = String(ob.server || '').trim().toLowerCase();
      const port = Number(ob.server_port || 0);
      if (!proto || isInvalidOrLoopbackHost(server) || !Number.isInteger(port) || port <= 0) {
        continue;
      }
      const key = `${proto}|${server}|${port}`;
      if (seenEndpoints.has(key)) continue;
      seenEndpoints.add(key);
      outbounds.push({ ...ob, type: proto });
      if (accUris[i]) {
        uris.push(accUris[i]);
      }
    }
    if (accObs.length === 0) {
      for (const uri of accUris) {
        if (!uris.includes(uri)) uris.push(uri);
      }
    }
  }

  return { uris, outbounds };
}

function panelOutboundToPseudoDonatedRow(
  ob: Record<string, unknown>,
  uri: string | null,
  idx: number
): DonatedOutboundRow | null {
  const proto = normalizeProtocolAlias(String(ob.type || ''));
  const server = String(ob.server || '').trim();
  const port = Number(ob.server_port || 0);
  if (!proto || isInvalidOrLoopbackHost(server) || !Number.isInteger(port) || port <= 0) {
    return null;
  }
  const tag = String(ob.tag || `Panel Node #${idx + 1}`).trim();
  const nowIso = new Date().toISOString();
  const normalizedOb = { ...ob, type: proto };
  return {
    id: 3_000_000 + idx,
    donor_user_id: null,
    tag,
    label: tag,
    display_name: tag,
    protocol: proto,
    server_address: server,
    server_port: port,
    config_json: JSON.stringify(normalizedOb),
    compiled_outbound_json: JSON.stringify(normalizedOb),
    validation_error: null,
    latency_ms: 85,
    avg_latency_ms: 85,
    speed_mbps: 15,
    speed_score: 70,
    jitter_ms: 5,
    assigned_tier: 'web_browsing',
    quality_score: 90,
    health_score: 95,
    status: 'active',
    fail_count: 0,
    consecutive_failures: 0,
    consecutive_passes: 2,
    quarantine_until: null,
    score_history_json: null,
    client_fail_reports: 0,
    raw_link: uri,
    rejection_reason: null,
    fingerprint_sha256: null,
    offline_since: null,
    is_official: 1,
    is_harvested: 0,
    country_code: 'XX',
    country_name: 'Global 🌐',
    allow_web: 1,
    allow_download: 1,
    allow_gaming: 1,
    allow_static_ip: 0,
    gemini_ok: 0,
    trading_safe: 0,
    last_online_at: nowIso,
    last_verified_at: nowIso,
    last_checked_at: nowIso,
    allocation_mode: 'all',
    bypass_conditions: 0,
  };
}

/**
 * Unifies all active node sources (`pool.donated`, Turso harvested merged in `pool.donated`,
 * non-loopback `pool.core`, and active `donated_panels` cached/provisioned nodes) into
 * standardized client node objects with guaranteed valid connectable proxy URIs,
 * returning exact formatter skip diagnostics alongside the list.
 */
export async function buildUnifiedClientNodesListWithFunnel(
  env: Env,
  pool: ActiveNodesPoolSnapshot,
  caps: ClientProtocolCapabilities,
  options: {
    maxCap?: number;
    diversePublicSelect?: boolean;
  } = {}
): Promise<{
  nodes: UnifiedClientNodeItem[];
  sourceCount: number;
  compatibleCount: number;
  selectedCount: number;
  formatterSkipReasons: Record<string, number>;
}> {
  const maxCap = Math.max(1, Math.min(PUBLIC_NODES_MAX_CAP, options.maxCap ?? PUBLIC_NODES_MAX_CAP));

  // Build synthetic DonatedOutboundRow entries for non-loopback core outbounds & active panel nodes
  const extraRows: DonatedOutboundRow[] = [];
  const seenEndpoints = new Set<string>();
  for (const row of pool.donated) {
    seenEndpoints.add(computeNodeDedupKey(row));
  }

  for (const ob of pool.core) {
    if (ob.is_active === 0 || !ob.server_address || isInvalidOrLoopbackHost(ob.server_address)) {
      continue;
    }
    const epKey = `${normalizeProtocolAlias(ob.protocol)}|${String(ob.server_address || '').toLowerCase()}|${Number(ob.server_port || 0)}`;
    if (seenEndpoints.has(epKey)) continue;
    const validCore = buildValidatedCoreNode(ob, ob.tag || `Core #${ob.id}`);
    if (!validCore) continue;
    seenEndpoints.add(epKey);

    const countryCode = (ob.country_code || 'XX').toUpperCase();
    const cleanCountry = resolveCleanCountryName(countryCode, null);
    const nowIso = new Date().toISOString();

    extraRows.push({
      id: 2_000_000 + ob.id,
      donor_user_id: null,
      tag: ob.tag || `Core #${ob.id}`,
      label: ob.tag || `Core #${ob.id}`,
      display_name: ob.tag || null,
      protocol: normalizeProtocolAlias(ob.protocol),
      server_address: ob.server_address,
      server_port: ob.server_port,
      config_json: JSON.stringify(validCore.outbound || {}),
      compiled_outbound_json: JSON.stringify(validCore.outbound || {}),
      validation_error: null,
      latency_ms: 55,
      avg_latency_ms: 55,
      speed_mbps: 25,
      speed_score: 85,
      jitter_ms: 3,
      assigned_tier: ob.mode_category || 'web_browsing',
      quality_score: 98,
      health_score: 100,
      status: 'active',
      fail_count: 0,
      consecutive_failures: 0,
      consecutive_passes: 2,
      quarantine_until: null,
      score_history_json: null,
      client_fail_reports: 0,
      raw_link: validCore.uri,
      rejection_reason: null,
      fingerprint_sha256: null,
      offline_since: null,
      is_official: 1,
      is_harvested: 0,
      country_code: countryCode,
      country_name: cleanCountry,
      allow_web: 1,
      allow_download: 1,
      allow_gaming: ob.mode_category === 'gaming' || ob.mode_category === 'all' ? 1 : 0,
      allow_static_ip: ob.mode_category === 'static_ip' || ob.mode_category === 'all' ? 1 : 0,
      gemini_ok: 0,
      trading_safe: 0,
      last_online_at: nowIso,
      last_verified_at: nowIso,
      last_checked_at: nowIso,
      allocation_mode: ob.mode_category || 'all',
      bypass_conditions: 0,
    });
  }

  const panelExtra = await collectActivePanelExtraNodes(env, 4);
  for (let i = 0; i < panelExtra.outbounds.length; i += 1) {
    const ob = panelExtra.outbounds[i];
    const epKey = `${normalizeProtocolAlias(String(ob.type || ''))}|${String(ob.server || '').toLowerCase()}|${Number(ob.server_port || 0)}`;
    if (seenEndpoints.has(epKey)) continue;
    const pseudo = panelOutboundToPseudoDonatedRow(ob, panelExtra.uris[i] || null, i);
    if (!pseudo) continue;
    seenEndpoints.add(epKey);
    extraRows.push(pseudo);
  }

  const unifiedSourceRows = [...pool.donated, ...extraRows];
  const compatible = filterCompatibleProtocols(unifiedSourceRows, caps.allowedProtocols);

  const selected = options.diversePublicSelect
    ? selectDiverseLowestLatencyNodes(compatible, maxCap)
    : [...compatible]
        .sort((a, b) => {
          const scoreA = computeEffectiveNodeScore(a.health_score, a.client_fail_reports);
          const scoreB = computeEffectiveNodeScore(b.health_score, b.client_fail_reports);
          if (scoreB !== scoreA) return scoreB - scoreA;
          if ((b.is_official || 0) !== (a.is_official || 0)) {
            return (b.is_official || 0) - (a.is_official || 0);
          }
          const pingA = Number(a.latency_ms) > 0 ? Number(a.latency_ms) : 9999;
          const pingB = Number(b.latency_ms) > 0 ? Number(b.latency_ms) : 9999;
          return pingA - pingB;
        })
        .slice(0, maxCap);

  const allocator = createUniqueTagAllocator();
  const formatterSkipReasons: Record<string, number> = {};
  const validItems: UnifiedClientNodeItem[] = [];

  for (const row of selected) {
    const brandedDisplayName = allocator.reserveForNode({
      displayName: row.display_name,
      countryCode: row.country_code,
      countryName: row.country_name,
    })!;
    const detailed = buildValidatedSubscriptionNodeDetailed(row, brandedDisplayName);
    let uri = detailed.node?.uri || null;
    if (!uri && row.raw_link && isValidProxyUri(row.raw_link)) {
      uri = renameUriNonDestructively(row.raw_link, brandedDisplayName);
    }
    if (!uri || !isValidProxyUri(uri)) {
      const reason = detailed.reason || 'invalid_uri';
      formatterSkipReasons[reason] = (formatterSkipReasons[reason] || 0) + 1;
      continue;
    }

    const idPrefix =
      row.id >= 3_000_000
        ? `panel_${row.id - 3_000_000}`
        : row.id >= 2_000_000
        ? `core_${row.id - 2_000_000}`
        : `donated_${row.id}`;
    const dbId =
      row.id >= 3_000_000
        ? row.id - 3_000_000
        : row.id >= 2_000_000
        ? row.id - 2_000_000
        : row.id;

    validItems.push({
      id: idPrefix,
      db_id: dbId,
      name: '',
      display_name: brandedDisplayName,
      tag: row.tag,
      protocol: normalizeProtocolAlias(row.protocol),
      category: row.assigned_tier || 'web_browsing',
      country_code: (row.country_code || 'XX').toUpperCase(),
      country_name: row.country_name || 'Global 🌐',
      flag: (row.country_name || '🌍').split(' ').pop() || '🌍',
      latency_ms: row.latency_ms,
      health_score: computeEffectiveNodeScore(row.health_score, row.client_fail_reports),
      is_official: row.is_official === 1,
      is_online: !row.status || String(row.status).toLowerCase() === 'active',
      server_address: row.server_address,
      server_port: row.server_port,
      uri,
    });
  }

  return {
    nodes: assignStandardizedNodeNames(validItems),
    sourceCount: unifiedSourceRows.length,
    compatibleCount: compatible.length,
    selectedCount: selected.length,
    formatterSkipReasons,
  };
}

export async function buildUnifiedClientNodesList(
  env: Env,
  pool: ActiveNodesPoolSnapshot,
  caps: ClientProtocolCapabilities,
  options: {
    maxCap?: number;
    diversePublicSelect?: boolean;
  } = {}
): Promise<UnifiedClientNodeItem[]> {
  const result = await buildUnifiedClientNodesListWithFunnel(env, pool, caps, options);
  return result.nodes;
}

/**
 * Injects verified active donated panel outbounds into a compiled iOS/Hiddify sing-box
 * JSON config when available (removing dummy `direct` placeholder tags when real nodes exist).
 */
export function mergePanelOutboundsIntoSingboxConfig(
  config: Record<string, unknown>,
  panelOutbounds: Record<string, unknown>[],
  baseNodeCount: number
): { config: Record<string, unknown>; totalNodeCount: number } {
  if (panelOutbounds.length === 0) {
    return { config, totalNodeCount: baseNodeCount };
  }

  const rawOutbounds = Array.isArray(config.outbounds)
    ? ([...config.outbounds] as Array<Record<string, unknown>>)
    : [];

  const existingEndpoints = new Set<string>();
  const existingTags = new Set<string>();
  for (const ob of rawOutbounds) {
    if (typeof ob.tag === 'string' && ob.tag) existingTags.add(ob.tag);
    const t = normalizeProtocolAlias(String(ob.type || ''));
    const s = String(ob.server || '').trim().toLowerCase();
    const p = Number(ob.server_port || 0);
    if (t && s && p > 0) existingEndpoints.add(`${t}|${s}|${p}`);
  }

  const addedOutbounds: Record<string, unknown>[] = [];
  const addedTags: string[] = [];
  for (let i = 0; i < panelOutbounds.length; i += 1) {
    const ob = { ...panelOutbounds[i] };
    const t = normalizeProtocolAlias(String(ob.type || ''));
    const s = String(ob.server || '').trim().toLowerCase();
    const p = Number(ob.server_port || 0);
    const key = `${t}|${s}|${p}`;
    if (!t || isInvalidOrLoopbackHost(s) || !Number.isInteger(p) || p <= 0 || existingEndpoints.has(key)) {
      continue;
    }
    existingEndpoints.add(key);

    let tag = String(ob.tag || `Sentra Panel #${i + 1}`).trim() || `Sentra Panel #${i + 1}`;
    if (existingTags.has(tag)) tag = `${tag} #${addedTags.length + 1}`;
    existingTags.add(tag);
    ob.type = t;
    ob.tag = tag;
    addedOutbounds.push(ob);
    addedTags.push(tag);
  }

  if (addedOutbounds.length === 0) {
    return { config, totalNodeCount: baseNodeCount };
  }

  // Filter out empty dummy `direct` fallback placeholder when real nodes are present
  const directPlaceholderTags = new Set<string>();
  const filteredOutbounds = rawOutbounds.filter((ob) => {
    const isPlaceholder =
      baseNodeCount === 0 &&
      ob.type === 'direct' &&
      ob.tag !== 'direct' &&
      typeof ob.tag === 'string';
    if (isPlaceholder) {
      directPlaceholderTags.add(ob.tag as string);
      return false;
    }
    return true;
  });

  const directIdx = filteredOutbounds.findIndex((o) => o.type === 'direct' && o.tag === 'direct');
  if (directIdx >= 0) {
    filteredOutbounds.splice(directIdx, 0, ...addedOutbounds);
  } else {
    filteredOutbounds.push(...addedOutbounds);
  }

  const updatedOutbounds = filteredOutbounds.map((ob) => {
    const type = String(ob.type || '').toLowerCase();
    if ((type === 'selector' || type === 'urltest') && Array.isArray(ob.outbounds)) {
      const cleaned = (ob.outbounds as unknown[])
        .filter((t): t is string => typeof t === 'string' && !directPlaceholderTags.has(t));
      if (type === 'selector') {
        const directPos = cleaned.lastIndexOf('direct');
        if (directPos >= 0) {
          cleaned.splice(directPos, 0, ...addedTags);
        } else {
          cleaned.push(...addedTags);
        }
      } else {
        cleaned.push(...addedTags);
      }
      return { ...ob, outbounds: cleaned };
    }
    return ob;
  });

  return {
    config: {
      ...config,
      outbounds: updatedOutbounds,
    },
    totalNodeCount: baseNodeCount + addedOutbounds.length,
  };
}

/**
 * Helper to convert panel extra nodes into ValidatedSubscriptionNode entries for Clash/Base64/Raw subs.
 */
export function buildValidatedPanelNodesList(
  panelExtra: { uris: string[]; outbounds: Record<string, unknown>[] }
): ValidatedSubscriptionNode[] {
  const out: ValidatedSubscriptionNode[] = [];
  for (let i = 0; i < panelExtra.outbounds.length; i += 1) {
    const ob = panelExtra.outbounds[i];
    const pseudo = panelOutboundToPseudoDonatedRow(ob, panelExtra.uris[i] || null, i);
    if (!pseudo) continue;
    const valid = buildValidatedSubscriptionNode(pseudo, pseudo.tag);
    if (valid) out.push(valid);
  }
  return out;
}

function countConcreteSingboxOutbounds(config: Record<string, unknown>): number {
  const outbounds = Array.isArray(config.outbounds)
    ? (config.outbounds as Array<Record<string, unknown>>)
    : [];
  let count = 0;
  for (const ob of outbounds) {
    const t = String(ob?.type || '').trim().toLowerCase();
    if (!t || META_OUTBOUND_TYPES.has(t)) continue;
    count += 1;
  }
  return count;
}

/**
 * Computes exact end-to-end funnel counts across D1, Turso, donated panels,
 * status/staleness filters, protocol/category filters, formatter validation,
 * Windows/Android app JSON output, and Hiddify/sing-box output.
 */
export async function computeNodePipelineFunnel(
  env: Env,
  options: { nowMs?: number } = {}
): Promise<NodePipelineFunnelDiagnostics> {
  const nowMs = options.nowMs ?? Date.now();
  const tursoConfigured = isTursoConfigured(env);

  const [d1DonatedRes, d1CoreRes, tursoRawRows, harvesterEnabled, panelExtra] =
    await Promise.all([
      env.DB.prepare('SELECT * FROM donated_outbounds LIMIT 500')
        .all<DonatedOutboundRow>()
        .catch(() => ({ results: [] as DonatedOutboundRow[] })),
      env.DB.prepare('SELECT * FROM outbounds WHERE is_active = 1 LIMIT 200')
        .all<OutboundRow>()
        .catch(() => ({ results: [] as OutboundRow[] })),
      tursoConfigured
        ? fetchAllTursoHarvestedRowsForDiagnostics(env, 250).catch(() => null)
        : Promise.resolve(null),
      isHarvesterNodesEnabled(env).catch(() => true),
      collectActivePanelExtraNodes(env, 4).catch(() => ({ uris: [], outbounds: [] })),
    ]);

  const d1RawRows = Array.isArray(d1DonatedRes?.results) ? d1DonatedRes.results : [];
  const coreActiveRows = (Array.isArray(d1CoreRes?.results) ? d1CoreRes.results : []).filter(
    (c) => c.is_active !== 0 && !isInvalidOrLoopbackHost(c.server_address)
  );
  const tursoRows = Array.isArray(tursoRawRows) ? tursoRawRows : [];

  // Trace exact fate of active rows in D1 `donated_outbounds`
  const d1ActiveRows = d1RawRows.filter((row) => {
    const st = String(row.status || '').trim().toLowerCase();
    return !st || st === 'active';
  });
  const activeInD1 = d1ActiveRows.length;
  let droppedByQuarantine = 0;
  const unquarantinedD1Active: DonatedOutboundRow[] = [];
  for (const row of d1ActiveRows) {
    const qRaw = String(row.quarantine_until || '').trim();
    if (qRaw) {
      const qMs = parseUtcTimestampMs(qRaw);
      if (Number.isFinite(qMs) && qMs > nowMs) {
        droppedByQuarantine += 1;
        continue;
      }
    }
    unquarantinedD1Active.push(row);
  }

  const activeTursoRows = tursoRows.filter((row) => {
    const st = String(row.status || '').trim().toLowerCase();
    return !st || st === 'active';
  });
  const tursoStats = { total: tursoRows.length, active: 0, pending: 0, offline: 0 };
  for (const row of tursoRows) {
    const st = String(row.status || '').trim().toLowerCase();
    if (!st || st === 'active') tursoStats.active += 1;
    else if (st === 'pending') tursoStats.pending += 1;
    else tursoStats.offline += 1;
  }

  const staleWindowMs = resolveNodeStaleWindowMs(env);
  const mergeResult = mergeD1AndTursoActiveNodes(
    unquarantinedD1Active,
    tursoConfigured ? activeTursoRows : null,
    {
      harvesterEnabled,
      nowMs,
      staleWindowMs,
    }
  );
  const droppedByTursoOverride = mergeResult.droppedByTursoOverride;
  const keptD1OverStaleTurso = mergeResult.keptD1OverStaleTurso;
  const dedupedActiveRows = mergeResult.merged;
  const droppedByDedupFromD1 = Math.max(
    0,
    unquarantinedD1Active.filter((r) => (harvesterEnabled ? true : Number(r.is_harvested || 0) !== 1)).length +
      mergeResult.tursoAdded -
      dedupedActiveRows.length -
      droppedByTursoOverride
  );
  let droppedByDedupOrCountryCap = droppedByDedupFromD1;

  const allDbDonatedRows: DonatedOutboundRow[] = [...d1RawRows, ...tursoRows];
  const rawDbNodes = tursoRows.length + d1RawRows.length + coreActiveRows.length;

  const afterHarvesterToggleRows = allDbDonatedRows.filter((row) =>
    harvesterEnabled ? true : Number(row.is_harvested || 0) !== 1
  );
  const afterHarvesterToggle = afterHarvesterToggleRows.length + coreActiveRows.length;

  const filterOpts = {
    harvesterEnabled,
    staleWindowMs,
    allowStaleFallback: true,
    minFreshNodes: MIN_FRESH_NODES_BEFORE_FALLBACK,
    fallbackMaxAgeMs: FALLBACK_MAX_STALE_MS,
  };
  const filterRes = filterEligibleActiveDonatedNodesWithDiagnostics(allDbDonatedRows, nowMs, filterOpts);
  const afterStatusAndStaleness = filterRes.eligible.length + coreActiveRows.length;

  const dedupedFilterRes = filterEligibleActiveDonatedNodesWithDiagnostics(dedupedActiveRows, nowMs, filterOpts);

  const poolForFunnel = {
    version: '',
    fetchedAtMs: nowMs,
    donated: dedupedFilterRes.eligible,
    core: coreActiveRows,
    hasActiveGaming: false,
    locations: [],
  };

  const compatibleDonated = filterCompatibleProtocols(
    filterRes.eligible,
    ALL_SUPPORTED_CLIENT_PROTOCOLS
  );
  const compatibleCore = coreActiveRows.filter((c) =>
    ALL_SUPPORTED_CLIENT_PROTOCOLS.has(normalizeProtocolAlias(c.protocol))
  );
  const afterTierAndCategory =
    compatibleDonated.length + compatibleCore.length + panelExtra.outbounds.length;

  // Tier/category & health/score breakdown on the active deduplicated pool
  const tierMatched = filterDonatedForPlanTier(poolForFunnel.donated, 'free');
  const tierDropCount = Math.max(0, poolForFunnel.donated.length - tierMatched.length);
  const protoDropCount = Math.max(0, filterRes.eligible.length - compatibleDonated.length);
  const droppedByTierOrCategory = tierDropCount + protoDropCount;

  const healthDroppedDonated = (tierMatched.length > 0 ? tierMatched : poolForFunnel.donated).filter(
    (row) => {
      const baseHealth =
        typeof row.health_score === 'number' && Number.isFinite(row.health_score)
          ? row.health_score
          : 100;
      if (baseHealth <= 0) return true;
      return computeEffectiveNodeScore(baseHealth, row.client_fail_reports) <= 0;
    }
  ).length;
  let droppedByCoreOrHealthScore = healthDroppedDonated;

  const formatterSkipReasons: Record<string, number> = {};
  let afterFormatterValidation = 0;
  for (const row of compatibleDonated) {
    const detailed = buildValidatedSubscriptionNodeDetailed(
      row,
      row.display_name || row.tag || 'Node'
    );
    if (detailed.node) {
      afterFormatterValidation += 1;
    } else {
      const reason = detailed.reason || 'invalid_uri';
      formatterSkipReasons[reason] = (formatterSkipReasons[reason] || 0) + 1;
    }
  }
  for (const ob of compatibleCore) {
    if (buildValidatedCoreNode(ob, ob.tag || 'Core')) {
      afterFormatterValidation += 1;
    } else {
      droppedByCoreOrHealthScore += 1;
      formatterSkipReasons['invalid_core_outbound'] =
        (formatterSkipReasons['invalid_core_outbound'] || 0) + 1;
    }
  }
  for (const panelNode of buildValidatedPanelNodesList(panelExtra)) {
    if (panelNode.uri && isValidProxyUri(panelNode.uri)) {
      afterFormatterValidation += 1;
    } else {
      formatterSkipReasons['invalid_panel_node'] =
        (formatterSkipReasons['invalid_panel_node'] || 0) + 1;
    }
  }

  let finalServedToApp = 0;
  let finalServedToHiddify = 0;
  const droppedBySingboxParseOrValidation: Record<string, number> = {};
  const writtenToUpstash = poolForFunnel.donated.length + poolForFunnel.core.length;

  const appRes = await buildUnifiedClientNodesListWithFunnel(
    env,
    poolForFunnel,
    {
      clientVersion: null,
      allowedProtocols: ALL_SUPPORTED_CLIENT_PROTOCOLS,
      canonicalKey: 'funnel_all',
      isRestricted: false,
    },
    { maxCap: PUBLIC_NODES_MAX_CAP, diversePublicSelect: false }
  );
  finalServedToApp = appRes.nodes.length;
  if (appRes.compatibleCount > appRes.selectedCount) {
    droppedByDedupOrCountryCap += appRes.compatibleCount - appRes.selectedCount;
  }

  const compiled = compileIosTierExportConfig(poolForFunnel.core, poolForFunnel.donated, {
    tier: 'lite',
    onError: (_source, errorDetails) => {
      const colonIdx = errorDetails.indexOf('): ');
      const reason = (colonIdx >= 0 ? errorDetails.slice(colonIdx + 3) : errorDetails)
        .trim()
        .slice(0, 80);
      droppedBySingboxParseOrValidation[reason] =
        (droppedBySingboxParseOrValidation[reason] || 0) + 1;
    },
  });
  const merged = mergePanelOutboundsIntoSingboxConfig(
    compiled.config,
    panelExtra.outbounds,
    compiled.nodeCount
  );
  finalServedToHiddify = countConcreteSingboxOutbounds(merged.config);

  return {
    raw_db_nodes: rawDbNodes,
    d1_raw_nodes: d1RawRows.length,
    turso_raw_nodes: tursoRows.length,
    turso_stats: tursoStats,
    turso_configured: tursoConfigured,
    core_active_nodes: coreActiveRows.length,
    panel_nodes: panelExtra.outbounds.length,
    harvester_enabled: harvesterEnabled,
    active_in_d1: activeInD1,
    dropped_by_quarantine: droppedByQuarantine,
    dropped_by_turso_override: droppedByTursoOverride,
    kept_d1_over_stale_turso: keptD1OverStaleTurso,
    dropped_by_dedup_or_country_cap: droppedByDedupOrCountryCap,
    dropped_by_tier_or_category: droppedByTierOrCategory,
    dropped_by_core_or_health_score: droppedByCoreOrHealthScore,
    dropped_by_singbox_parse_or_validation: droppedBySingboxParseOrValidation,
    written_to_upstash: writtenToUpstash,
    after_harvester_toggle: afterHarvesterToggle,
    after_status_and_staleness_filter: afterStatusAndStaleness,
    after_tier_and_category_filter: afterTierAndCategory,
    after_formatter_validation: afterFormatterValidation,
    stale_fallback_used: dedupedFilterRes.diagnostics.stale_fallback_used || filterRes.diagnostics.stale_fallback_used,
    stale_fallback_kept: Math.max(
      dedupedFilterRes.diagnostics.stale_fallback_kept,
      filterRes.diagnostics.stale_fallback_kept
    ),
    fresh_window_minutes: filterRes.diagnostics.fresh_window_minutes,
    formatter_skip_reasons: formatterSkipReasons,
    status_staleness_rejection_reasons: filterRes.diagnostics.rejection_reasons,
    edge_probe_summary: getLastEdgeProbeSummary(),
    final_served_to_app: finalServedToApp,
    final_served_to_hiddify: finalServedToHiddify,
  };
}

