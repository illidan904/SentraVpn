import { rebuildNodesSnapshot } from './snapshot.ts';
import { ensureSchemaColumns } from './supportSessions.ts';
import type { Env } from './types.ts';
import { executeD1Batch, invalidateNodesCache } from './workerCache.ts';

export type AdminNodeSource = 'admin_nodes' | 'harvested_nodes' | 'wg_gaming_nodes' | 'outbounds';

export interface ManagedAdminNode {
  source: AdminNodeSource;
  badge: '[Admin]' | '[Harvested]' | '[WG-Gaming]';
  id: number;
  name: string;
  protocol: string;
  countryCode: string;
  endpoint: string;
  latencyMs: number;
  status: string;
  extraInfo: string;
}

export interface ManagedNodesPageResult {
  items: ManagedAdminNode[];
  total: number;
  page: number;
  pageSize: number;
  totalPages: number;
  counts: {
    admin: number;
    harvested: number;
    wgGaming: number;
  };
}

export const ADMIN_NODES_PAGE_SIZE = 8;

const ALLOWED_ADMIN_NODE_SOURCES: ReadonlySet<string> = new Set<AdminNodeSource>([
  'admin_nodes',
  'harvested_nodes',
  'wg_gaming_nodes',
  'outbounds',
]);

export function parseAdminNodeSource(raw: string): AdminNodeSource | null {
  const normalized = String(raw || '').trim().toLowerCase();
  if (!ALLOWED_ADMIN_NODE_SOURCES.has(normalized)) {
    return null;
  }
  return normalized as AdminNodeSource;
}

function normalizeDisplayName(rawName: string | null | undefined, fallback: string): string {
  const cleaned = String(rawName || '')
    .replace(/[\r\n\t]+/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
  return cleaned || fallback;
}

function normalizeLatencyMs(avgLatency: unknown, latency: unknown): number {
  const avg = Number(avgLatency);
  if (Number.isFinite(avg) && avg > 0 && avg < 9999) return Math.round(avg);
  const raw = Number(latency);
  if (Number.isFinite(raw) && raw > 0 && raw < 9999) return Math.round(raw);
  return 0;
}

function formatEndpoint(host: string | null | undefined, port: unknown): string {
  const h = String(host || '').trim();
  const p = Number(port);
  if (!h) return 'unknown';
  if (Number.isFinite(p) && p > 0) {
    return h.includes(':') && !h.startsWith('[') ? `[${h}]:${p}` : `${h}:${p}`;
  }
  return h;
}

interface DonatedAdminQueryRow {
  id: number;
  tag: string;
  display_name: string | null;
  label: string | null;
  protocol: string;
  server_address: string;
  server_port: number;
  country_code: string | null;
  latency_ms: number | null;
  avg_latency_ms: number | null;
  status: string;
  is_official: number | null;
  is_harvested: number | null;
  assigned_tier: string | null;
}

interface WgAdminQueryRow {
  id: number;
  name: string;
  region: string;
  endpoint: string;
  mtu: number;
  supported_games: string;
  is_active: number;
}

interface CoreOutboundQueryRow {
  id: number;
  tag: string;
  protocol: string;
  server_address: string;
  server_port: number;
  country_code: string | null;
  mode_category: string | null;
  is_active: number;
}

/**
 * Lists all active managed nodes across admin/donated outbounds (`donated_outbounds` with `is_harvested = 0`),
 * harvested outbounds (`donated_outbounds` with `is_harvested = 1`), WireGuard Gaming nodes (`wg_gaming_nodes`),
 * and non-loopback static core outbounds (`outbounds`).
 */
export async function listActiveManagedNodes(db: D1Database): Promise<ManagedAdminNode[]> {
  await ensureSchemaColumns(db);

  let donatedRows: DonatedAdminQueryRow[] = [];
  let wgRows: WgAdminQueryRow[] = [];
  let coreRows: CoreOutboundQueryRow[] = [];

  try {
    const [donatedRes, wgRes, coreRes] = await executeD1Batch<Record<string, unknown>>(db, [
      db.prepare(
        `SELECT id, tag, display_name, label, protocol, server_address, server_port,
                country_code, latency_ms, avg_latency_ms, status, is_official, is_harvested, assigned_tier
         FROM donated_outbounds
         WHERE status = 'active'
         ORDER BY is_harvested ASC, is_official DESC, latency_ms ASC, id DESC
         LIMIT 250`
      ),
      db.prepare(
        `SELECT id, name, region, endpoint, mtu, supported_games, is_active
         FROM wg_gaming_nodes
         WHERE is_active = 1
         ORDER BY id DESC
         LIMIT 100`
      ),
      db.prepare(
        `SELECT id, tag, protocol, server_address, server_port, country_code, mode_category, is_active
         FROM outbounds
         WHERE is_active = 1 AND server_address != '127.0.0.1'
         ORDER BY weight DESC, id DESC
         LIMIT 50`
      ),
    ]);
    donatedRows = ((donatedRes?.results || []) as unknown) as DonatedAdminQueryRow[];
    wgRows = ((wgRes?.results || []) as unknown) as WgAdminQueryRow[];
    coreRows = ((coreRes?.results || []) as unknown) as CoreOutboundQueryRow[];
  } catch {
    // Fallback gracefully if a legacy test DB is missing optional columns or tables
    try {
      const donatedRes = await db
        .prepare(
          `SELECT id, tag, label, protocol, server_address, server_port,
                  country_code, latency_ms, status, is_official, assigned_tier
           FROM donated_outbounds
           WHERE status = 'active'
           ORDER BY is_official DESC, latency_ms ASC, id DESC
           LIMIT 250`
        )
        .all<DonatedAdminQueryRow>();
      donatedRows = donatedRes.results || [];
    } catch {
      donatedRows = [];
    }
    try {
      const wgRes = await db
        .prepare(
          `SELECT id, name, region, endpoint, mtu, supported_games, is_active
           FROM wg_gaming_nodes
           WHERE is_active = 1
           ORDER BY id DESC
           LIMIT 100`
        )
        .all<WgAdminQueryRow>();
      wgRows = wgRes.results || [];
    } catch {
      wgRows = [];
    }
  }

  const adminList: ManagedAdminNode[] = [];
  const harvestedList: ManagedAdminNode[] = [];
  const wgList: ManagedAdminNode[] = [];

  for (const row of donatedRows) {
    const isHarvested = Number(row.is_harvested || 0) === 1;
    const country = String(row.country_code || 'XX').trim().toUpperCase() || 'XX';
    const proto = String(row.protocol || 'proxy').trim().toUpperCase();
    const displayName = normalizeDisplayName(
      row.display_name || row.label || row.tag,
      `${country} #${row.id}`
    );
    const node: ManagedAdminNode = {
      source: isHarvested ? 'harvested_nodes' : 'admin_nodes',
      badge: isHarvested ? '[Harvested]' : '[Admin]',
      id: Number(row.id),
      name: displayName,
      protocol: proto,
      countryCode: country,
      endpoint: formatEndpoint(row.server_address, row.server_port),
      latencyMs: normalizeLatencyMs(row.avg_latency_ms, row.latency_ms),
      status: row.status,
      extraInfo: isHarvested
        ? 'Harvester Auto-Verified'
        : Number(row.is_official || 0) === 1
          ? `Official (${row.assigned_tier || 'web_browsing'})`
          : `Community (${row.assigned_tier || 'web_browsing'})`,
    };
    if (isHarvested) {
      harvestedList.push(node);
    } else {
      adminList.push(node);
    }
  }

  for (const row of coreRows) {
    const country = String(row.country_code || 'XX').trim().toUpperCase() || 'XX';
    adminList.push({
      source: 'outbounds',
      badge: '[Admin]',
      id: Number(row.id),
      name: normalizeDisplayName(row.tag, `Core #${row.id}`),
      protocol: String(row.protocol || 'proxy').trim().toUpperCase(),
      countryCode: country,
      endpoint: formatEndpoint(row.server_address, row.server_port),
      latencyMs: 0,
      status: 'active',
      extraInfo: `Core (${row.mode_category || 'all'})`,
    });
  }

  for (const row of wgRows) {
    const region = String(row.region || 'DE').trim().toUpperCase() || 'DE';
    wgList.push({
      source: 'wg_gaming_nodes',
      badge: '[WG-Gaming]',
      id: Number(row.id),
      name: normalizeDisplayName(row.name, `WG #${row.id}`),
      protocol: 'WIREGUARD',
      countryCode: region,
      endpoint: String(row.endpoint || '').trim() || 'unknown',
      latencyMs: 0,
      status: 'active',
      extraInfo: `MTU ${row.mtu} · Games: ${row.supported_games || 'all'}`,
    });
  }

  return [...adminList, ...wgList, ...harvestedList];
}

export async function getManagedNodesPage(
  db: D1Database,
  requestedPage = 0,
  pageSize = ADMIN_NODES_PAGE_SIZE
): Promise<ManagedNodesPageResult> {
  const all = await listActiveManagedNodes(db);
  const safePageSize = Math.max(1, Math.min(20, Math.floor(pageSize)));
  const total = all.length;
  const totalPages = Math.max(1, Math.ceil(total / safePageSize));
  const page = Math.max(0, Math.min(totalPages - 1, Math.floor(requestedPage || 0)));
  const start = page * safePageSize;

  let admin = 0;
  let harvested = 0;
  let wgGaming = 0;
  for (const item of all) {
    if (item.badge === '[Admin]') admin += 1;
    else if (item.badge === '[Harvested]') harvested += 1;
    else wgGaming += 1;
  }

  return {
    items: all.slice(start, start + safePageSize),
    total,
    page,
    pageSize: safePageSize,
    totalPages,
    counts: { admin, harvested, wgGaming },
  };
}

/**
 * Fetches a single managed node by strictly allowlisted logical source table and numeric ID.
 */
export async function getManagedNodeById(
  db: D1Database,
  source: AdminNodeSource,
  nodeId: number
): Promise<ManagedAdminNode | null> {
  if (!Number.isSafeInteger(nodeId) || nodeId <= 0) return null;
  await ensureSchemaColumns(db);

  switch (source) {
    case 'admin_nodes':
    case 'harvested_nodes': {
      const row = await db
        .prepare(
          `SELECT id, tag, display_name, label, protocol, server_address, server_port,
                  country_code, latency_ms, avg_latency_ms, status, is_official, is_harvested, assigned_tier
           FROM donated_outbounds
           WHERE id = ? AND COALESCE(is_harvested, 0) = ?
           LIMIT 1`
        )
        .bind(nodeId, source === 'harvested_nodes' ? 1 : 0)
        .first<DonatedAdminQueryRow>();
      if (!row) return null;
      const isHarvested = Number(row.is_harvested || 0) === 1;
      const country = String(row.country_code || 'XX').trim().toUpperCase() || 'XX';
      return {
        source,
        badge: isHarvested ? '[Harvested]' : '[Admin]',
        id: Number(row.id),
        name: normalizeDisplayName(
          row.display_name || row.label || row.tag,
          `${country} #${row.id}`
        ),
        protocol: String(row.protocol || 'proxy').trim().toUpperCase(),
        countryCode: country,
        endpoint: formatEndpoint(row.server_address, row.server_port),
        latencyMs: normalizeLatencyMs(row.avg_latency_ms, row.latency_ms),
        status: row.status,
        extraInfo: isHarvested
          ? 'Harvester Auto-Verified'
          : Number(row.is_official || 0) === 1
            ? `Official (${row.assigned_tier || 'web_browsing'})`
            : `Community (${row.assigned_tier || 'web_browsing'})`,
      };
    }

    case 'wg_gaming_nodes': {
      const row = await db
        .prepare(
          `SELECT id, name, region, endpoint, mtu, supported_games, is_active
           FROM wg_gaming_nodes
           WHERE id = ?
           LIMIT 1`
        )
        .bind(nodeId)
        .first<WgAdminQueryRow>();
      if (!row) return null;
      const region = String(row.region || 'DE').trim().toUpperCase() || 'DE';
      return {
        source: 'wg_gaming_nodes',
        badge: '[WG-Gaming]',
        id: Number(row.id),
        name: normalizeDisplayName(row.name, `WG #${row.id}`),
        protocol: 'WIREGUARD',
        countryCode: region,
        endpoint: String(row.endpoint || '').trim() || 'unknown',
        latencyMs: 0,
        status: row.is_active === 1 ? 'active' : 'inactive',
        extraInfo: `MTU ${row.mtu} · Games: ${row.supported_games || 'all'}`,
      };
    }

    case 'outbounds': {
      const row = await db
        .prepare(
          `SELECT id, tag, protocol, server_address, server_port, country_code, mode_category, is_active
           FROM outbounds
           WHERE id = ?
           LIMIT 1`
        )
        .bind(nodeId)
        .first<CoreOutboundQueryRow>();
      if (!row) return null;
      const country = String(row.country_code || 'XX').trim().toUpperCase() || 'XX';
      return {
        source: 'outbounds',
        badge: '[Admin]',
        id: Number(row.id),
        name: normalizeDisplayName(row.tag, `Core #${row.id}`),
        protocol: String(row.protocol || 'proxy').trim().toUpperCase(),
        countryCode: country,
        endpoint: formatEndpoint(row.server_address, row.server_port),
        latencyMs: 0,
        status: row.is_active === 1 ? 'active' : 'inactive',
        extraInfo: `Core (${row.mode_category || 'all'})`,
      };
    }
  }
}

/**
 * Deletes a managed node from its corresponding D1 table using strictly parameterized SQL
 * and immediately invalidates L1 isolate RAM, Cloudflare KV, Edge Cache, Upstash Redis
 * (`cache:nodes:active`, `cache:wg_nodes`, subscription caches), and `SENTRA_NODES_SNAPSHOT`.
 */
export async function deleteManagedNodeAndInvalidateCache(
  env: Env,
  source: AdminNodeSource,
  nodeId: number
): Promise<{ deleted: boolean; source: AdminNodeSource; nodeId: number }> {
  if (!Number.isSafeInteger(nodeId) || nodeId <= 0) {
    return { deleted: false, source, nodeId };
  }
  await ensureSchemaColumns(env.DB);

  let changes = 0;
  switch (source) {
    case 'admin_nodes': {
      const res = await env.DB.prepare(
        `DELETE FROM donated_outbounds WHERE id = ? AND COALESCE(is_harvested, 0) = 0`
      )
        .bind(nodeId)
        .run();
      changes = Number(res.meta?.changes || 0);
      break;
    }
    case 'harvested_nodes': {
      const res = await env.DB.prepare(
        `DELETE FROM donated_outbounds WHERE id = ? AND is_harvested = 1`
      )
        .bind(nodeId)
        .run();
      changes = Number(res.meta?.changes || 0);
      break;
    }
    case 'wg_gaming_nodes': {
      const res = await env.DB.prepare(`DELETE FROM wg_gaming_nodes WHERE id = ?`)
        .bind(nodeId)
        .run();
      changes = Number(res.meta?.changes || 0);
      break;
    }
    case 'outbounds': {
      const res = await env.DB.prepare(`DELETE FROM outbounds WHERE id = ?`)
        .bind(nodeId)
        .run();
      changes = Number(res.meta?.changes || 0);
      break;
    }
  }

  await invalidateNodesCache(env.DB, env.SENTRA_KV, null, env);
  await rebuildNodesSnapshot(env).catch(() => undefined);

  return {
    deleted: changes > 0,
    source,
    nodeId,
  };
}

/**
 * Removes offline, rejected, quarantined, or repeatedly failing nodes from D1
 * (`donated_outbounds` & inactive `wg_gaming_nodes`) and flushes all edge/Upstash caches immediately.
 */
export async function pruneOfflineAndDeadNodesAndInvalidateCache(
  env: Env
): Promise<{ deletedDonated: number; deletedWg: number; totalDeleted: number }> {
  await ensureSchemaColumns(env.DB);

  const [donatedRes, wgRes] = await executeD1Batch(env.DB, [
    env.DB.prepare(
      `DELETE FROM donated_outbounds
       WHERE status IN ('inactive', 'rejected', 'quarantined')
          OR fail_count >= 3
          OR consecutive_failures >= 2`
    ),
    env.DB.prepare(`DELETE FROM wg_gaming_nodes WHERE is_active = 0`),
  ]);

  const deletedDonated = Number(donatedRes?.meta?.changes || 0);
  const deletedWg = Number(wgRes?.meta?.changes || 0);

  await invalidateNodesCache(env.DB, env.SENTRA_KV, null, env);
  await rebuildNodesSnapshot(env).catch(() => undefined);

  return {
    deletedDonated,
    deletedWg,
    totalDeleted: deletedDonated + deletedWg,
  };
}
