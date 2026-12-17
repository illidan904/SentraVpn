import { computeEffectiveNodeScore } from './circuitBreaker.ts';
import { listActiveProvisionedAccountsWithActivePanels } from './donatedPanelStore.ts';
import { fetchProvisionedAccountNodes } from './donatedSubService.ts';
import type { ActiveNodesPoolSnapshot } from './kvCache.ts';
import {
  filterCompatibleProtocols,
  PUBLIC_NODES_MAX_CAP,
  selectDiverseLowestLatencyNodes,
  type ClientProtocolCapabilities,
} from './nodeFilters.ts';
import { createUniqueTagAllocator, renameUriNonDestructively } from './nodeRenamer.ts';
import { assignStandardizedNodeNames, resolveCleanCountryName } from './snapshot.ts';
import {
  buildValidatedCoreNode,
  buildValidatedSubscriptionNode,
  type ValidatedSubscriptionNode,
} from './subscriptionFormatter.ts';
import type { DonatedOutboundRow, Env } from './types.ts';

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
      const proto = String(ob.type || '').toLowerCase();
      const server = String(ob.server || '').toLowerCase();
      const port = Number(ob.server_port || 0);
      if (!proto || !server || server === '127.0.0.1' || port <= 0) continue;
      const key = `${proto}|${server}|${port}`;
      if (seenEndpoints.has(key)) continue;
      seenEndpoints.add(key);
      outbounds.push({ ...ob });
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
  const proto = String(ob.type || '').trim().toLowerCase();
  const server = String(ob.server || '').trim();
  const port = Number(ob.server_port || 0);
  if (!proto || !server || server === '127.0.0.1' || !Number.isInteger(port) || port <= 0) {
    return null;
  }
  const tag = String(ob.tag || `Panel Node #${idx + 1}`).trim();
  const nowIso = new Date().toISOString();
  return {
    id: 3_000_000 + idx,
    donor_user_id: null,
    tag,
    label: tag,
    display_name: tag,
    protocol: proto,
    server_address: server,
    server_port: port,
    config_json: JSON.stringify(ob),
    compiled_outbound_json: JSON.stringify(ob),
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
 * standardized client node objects with guaranteed valid proxy URIs.
 */
export async function buildUnifiedClientNodesList(
  env: Env,
  pool: ActiveNodesPoolSnapshot,
  caps: ClientProtocolCapabilities,
  options: {
    maxCap?: number;
    diversePublicSelect?: boolean;
  } = {}
): Promise<UnifiedClientNodeItem[]> {
  const maxCap = Math.max(1, Math.min(PUBLIC_NODES_MAX_CAP, options.maxCap ?? PUBLIC_NODES_MAX_CAP));

  // Build synthetic DonatedOutboundRow entries for non-loopback core outbounds & active panel nodes
  const extraRows: DonatedOutboundRow[] = [];
  const seenEndpoints = new Set<string>();
  for (const row of pool.donated) {
    seenEndpoints.add(
      `${String(row.protocol || '').toLowerCase()}|${String(row.server_address || '').toLowerCase()}|${Number(row.server_port || 0)}`
    );
  }

  for (const ob of pool.core) {
    if (ob.is_active === 0 || !ob.server_address || ob.server_address === '127.0.0.1') {
      continue;
    }
    const epKey = `${String(ob.protocol || '').toLowerCase()}|${String(ob.server_address || '').toLowerCase()}|${Number(ob.server_port || 0)}`;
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
      protocol: ob.protocol,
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
    const epKey = `${String(ob.type || '').toLowerCase()}|${String(ob.server || '').toLowerCase()}|${Number(ob.server_port || 0)}`;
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

  return assignStandardizedNodeNames(
    selected.map((row) => {
      const brandedDisplayName = allocator.reserveForNode({
        displayName: row.display_name,
        countryCode: row.country_code,
        countryName: row.country_name,
      })!;
      const validNode = buildValidatedSubscriptionNode(row, brandedDisplayName);
      const uri =
        validNode?.uri ||
        (row.raw_link ? renameUriNonDestructively(row.raw_link, brandedDisplayName) : null);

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

      return {
        id: idPrefix,
        db_id: dbId,
        name: '',
        display_name: brandedDisplayName,
        tag: row.tag,
        protocol: row.protocol,
        category: row.assigned_tier || 'web_browsing',
        country_code: (row.country_code || 'XX').toUpperCase(),
        country_name: row.country_name || 'Global 🌐',
        flag: (row.country_name || '🌍').split(' ').pop() || '🌍',
        latency_ms: row.latency_ms,
        health_score: computeEffectiveNodeScore(row.health_score, row.client_fail_reports),
        is_official: row.is_official === 1,
        is_online: !row.status || row.status === 'active',
        server_address: row.server_address,
        server_port: row.server_port,
        uri,
      };
    })
  );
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
    const t = String(ob.type || '').toLowerCase();
    const s = String(ob.server || '').toLowerCase();
    const p = Number(ob.server_port || 0);
    if (t && s && p > 0) existingEndpoints.add(`${t}|${s}|${p}`);
  }

  const addedOutbounds: Record<string, unknown>[] = [];
  const addedTags: string[] = [];
  for (let i = 0; i < panelOutbounds.length; i += 1) {
    const ob = { ...panelOutbounds[i] };
    const t = String(ob.type || '').toLowerCase();
    const s = String(ob.server || '').toLowerCase();
    const p = Number(ob.server_port || 0);
    const key = `${t}|${s}|${p}`;
    if (!t || !s || p <= 0 || existingEndpoints.has(key)) continue;
    existingEndpoints.add(key);

    let tag = String(ob.tag || `Sentra Panel #${i + 1}`).trim() || `Sentra Panel #${i + 1}`;
    if (existingTags.has(tag)) tag = `${tag} #${addedTags.length + 1}`;
    existingTags.add(tag);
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
