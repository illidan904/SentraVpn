import { createClient, type Client, type InArgs, type ResultSet, type Row } from '@libsql/client/web';
import type { DonatedOutboundRow, Env } from './types.ts';

export type TursoEnvLike = Pick<Env, 'TURSO_DATABASE_URL' | 'TURSO_AUTH_TOKEN'>;

export interface TursoClientLike {
  execute(stmt: { sql: string; args?: InArgs } | string): Promise<ResultSet>;
  batch?(
    stmts: Array<{ sql: string; args?: InArgs } | string>,
    mode?: 'write' | 'read' | 'deferred'
  ): Promise<ResultSet[]>;
  close?(): void;
}

export interface TursoHarvestedNodeUpsert {
  fingerprint_sha256: string;
  tag: string;
  label: string;
  display_name: string;
  protocol: string;
  server_address: string;
  server_port: number;
  config_json: string;
  compiled_outbound_json: string;
  raw_link: string | null;
  country_code: string;
  country_name: string;
  source_id?: string | null;
  source_type?: string | null;
  source_channel?: string | null;
  latency_ms: number;
  avg_latency_ms: number;
  jitter_ms: number;
  speed_mbps: number;
  speed_score: number;
  quality_score: number;
  health_score: number;
  verified_at: string;
}

export interface TursoTelegramSourceRow {
  id: number;
  username: string;
  display_name: string | null;
  enabled: boolean;
  priority: number;
  max_nodes: number;
  last_scraped_at: string | null;
  last_status: string | null;
  last_fetched_count: number;
}

export interface TursoTelegramSourceInput {
  username: string;
  display_name?: string | null;
  enabled?: boolean;
  priority?: number;
  max_nodes?: number;
  last_scraped_at?: string | null;
  last_status?: string | null;
  last_fetched_count?: number;
}

export interface TursoHarvesterSyncSummary {
  ok: true;
  inserted: number;
  updated: number;
  pruned: number;
  deletedStale: number;
  missedMarked: number;
}

export interface TursoGamingTelemetryEntry {
  ispId?: string | null;
  ispName: string;
  ispAsn?: number | null;
  gameId: string;
  dnsId?: string | null;
  pingMs: number;
  jitterMs?: number;
  packetLossPct?: number;
  country?: string | null;
  recordedAt?: string;
}

export interface TursoSecurityAuditEntry {
  eventType: string;
  severity?: 'info' | 'warn' | 'error' | 'critical';
  actor?: string | null;
  ipAddress?: string | null;
  country?: string | null;
  route?: string | null;
  details?: Record<string, unknown> | string | null;
}

const HARVESTED_FRESH_WINDOW_MS = 90 * 60 * 1000;
const HARVESTED_STALE_PRUNE_WINDOW_MS = 48 * 60 * 60 * 1000;
const TURSO_MULTIROW_UPSERT_CHUNK = 20;
const TURSO_HARVESTED_ID_OFFSET = 1_000_000;

const TURSO_DDL_STATEMENTS: readonly string[] = [
  `CREATE TABLE IF NOT EXISTS harvested_nodes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    fingerprint_sha256 TEXT NOT NULL UNIQUE,
    tag TEXT NOT NULL,
    label TEXT,
    display_name TEXT,
    protocol TEXT NOT NULL,
    server_address TEXT NOT NULL,
    server_port INTEGER NOT NULL,
    config_json TEXT NOT NULL,
    compiled_outbound_json TEXT,
    raw_link TEXT,
    country_code TEXT NOT NULL DEFAULT 'XX',
    country_name TEXT NOT NULL DEFAULT 'Global 🌐',
    source_id TEXT,
    source_type TEXT NOT NULL DEFAULT 'feed',
    source_channel TEXT,
    latency_ms INTEGER NOT NULL DEFAULT 0,
    avg_latency_ms INTEGER NOT NULL DEFAULT 0,
    jitter_ms INTEGER NOT NULL DEFAULT 0,
    speed_mbps REAL NOT NULL DEFAULT 0,
    speed_score INTEGER NOT NULL DEFAULT 50,
    quality_score INTEGER NOT NULL DEFAULT 80,
    health_score INTEGER NOT NULL DEFAULT 80,
    status TEXT NOT NULL DEFAULT 'active',
    consecutive_passes INTEGER NOT NULL DEFAULT 1,
    consecutive_failures INTEGER NOT NULL DEFAULT 0,
    allow_web INTEGER NOT NULL DEFAULT 1,
    allow_download INTEGER NOT NULL DEFAULT 1,
    allow_gaming INTEGER NOT NULL DEFAULT 0,
    allow_static_ip INTEGER NOT NULL DEFAULT 0,
    last_verified_at TEXT NOT NULL,
    last_online_at TEXT,
    last_checked_at TEXT NOT NULL,
    offline_since TEXT,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
  )`,
  `CREATE INDEX IF NOT EXISTS idx_harvested_nodes_status_verified ON harvested_nodes(status, last_verified_at DESC)`,
  `CREATE TABLE IF NOT EXISTS harvester_run_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    runner TEXT NOT NULL DEFAULT 'node-harvester',
    checked_at TEXT NOT NULL,
    input_count INTEGER NOT NULL DEFAULT 0,
    synced_count INTEGER NOT NULL DEFAULT 0,
    inserted_count INTEGER NOT NULL DEFAULT 0,
    updated_count INTEGER NOT NULL DEFAULT 0,
    pruned_count INTEGER NOT NULL DEFAULT 0,
    missed_marked_count INTEGER NOT NULL DEFAULT 0,
    rejected_count INTEGER NOT NULL DEFAULT 0,
    duration_ms INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
  )`,
  `CREATE TABLE IF NOT EXISTS gaming_telemetry_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    isp_id TEXT,
    isp_name TEXT NOT NULL,
    isp_asn INTEGER,
    game_id TEXT NOT NULL DEFAULT 'all',
    dns_id TEXT,
    ping_ms INTEGER NOT NULL,
    jitter_ms INTEGER NOT NULL DEFAULT 0,
    packet_loss_pct REAL NOT NULL DEFAULT 0,
    country TEXT DEFAULT 'XX',
    recorded_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
  )`,
  `CREATE TABLE IF NOT EXISTS security_audit_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_type TEXT NOT NULL,
    severity TEXT NOT NULL DEFAULT 'warn',
    actor TEXT,
    ip_address TEXT,
    country TEXT,
    route TEXT,
    details_json TEXT,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
  )`,
  `CREATE TABLE IF NOT EXISTS telegram_sources (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE,
    display_name TEXT,
    enabled INTEGER NOT NULL DEFAULT 1,
    priority INTEGER NOT NULL DEFAULT 1,
    max_nodes INTEGER NOT NULL DEFAULT 150,
    last_scraped_at TEXT,
    last_status TEXT,
    last_fetched_count INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
  )`,
  `CREATE INDEX IF NOT EXISTS idx_telegram_sources_enabled_priority ON telegram_sources(enabled, priority ASC, username ASC)`,
  `INSERT OR IGNORE INTO telegram_sources (username, display_name, enabled, priority, max_nodes) VALUES ('meliproxyy', 'MeliProxyy Public Channel', 1, 1, 150)`,
];

type TursoClientFactory = (config: { url: string; authToken: string }) => TursoClientLike;

let customClientFactory: TursoClientFactory | null = null;
let cachedSingletonKey = '';
let cachedSingletonClient: TursoClientLike | null = null;
let schemaInitializedKey = '';

export function setTursoClientFactoryForTests(factory: TursoClientFactory | null): void {
  customClientFactory = factory;
  cachedSingletonKey = '';
  cachedSingletonClient = null;
  schemaInitializedKey = '';
}

export function resetTursoClientForTests(): void {
  cachedSingletonKey = '';
  cachedSingletonClient = null;
  schemaInitializedKey = '';
}

export function normalizeTursoDatabaseUrl(rawUrl?: string | null): string | null {
  const trimmed = String(rawUrl || '').trim();
  if (!trimmed) return null;

  const checkUrl = trimmed.replace(/^libsql:\/\//i, 'https://');
  try {
    const parsed = new URL(checkUrl);
    if (
      parsed.protocol === 'https:' ||
      (parsed.protocol === 'http:' &&
        (parsed.hostname === 'localhost' || parsed.hostname === '127.0.0.1'))
    ) {
      return trimmed;
    }
    return null;
  } catch {
    return null;
  }
}

export function isTursoConfigured(env?: TursoEnvLike | null): boolean {
  const url = normalizeTursoDatabaseUrl(env?.TURSO_DATABASE_URL);
  const token = String(env?.TURSO_AUTH_TOKEN || '').trim();
  return Boolean(url && token);
}

/**
 * Returns a lazy singleton `@libsql/client/web` client for Cloudflare Workers.
 * Returns `null` when `TURSO_DATABASE_URL` or `TURSO_AUTH_TOKEN` is unset or invalid,
 * enabling silent fallback to D1 / no-op without throwing.
 */
export function getTursoClient(env?: TursoEnvLike | null): TursoClientLike | null {
  const url = normalizeTursoDatabaseUrl(env?.TURSO_DATABASE_URL);
  const authToken = String(env?.TURSO_AUTH_TOKEN || '').trim();
  if (!url || !authToken) return null;

  const key = `${url}|${authToken}`;
  if (cachedSingletonClient && cachedSingletonKey === key) {
    return cachedSingletonClient;
  }

  try {
    const factory: TursoClientFactory =
      customClientFactory ?? ((cfg) => createClient(cfg) as unknown as Client);
    cachedSingletonClient = factory({ url, authToken });
    cachedSingletonKey = key;
    return cachedSingletonClient;
  } catch (err) {
    console.warn('[Sentra Turso Client Init Fallback]', err instanceof Error ? err.message : err);
    return null;
  }
}

const TURSO_MIGRATION_ALTERS: readonly string[] = [
  `ALTER TABLE harvested_nodes ADD COLUMN source_id TEXT`,
  `ALTER TABLE harvested_nodes ADD COLUMN source_type TEXT NOT NULL DEFAULT 'feed'`,
  `ALTER TABLE harvested_nodes ADD COLUMN source_channel TEXT`,
];

async function ensureTursoSchema(client: TursoClientLike, cacheKey: string): Promise<void> {
  if (schemaInitializedKey === cacheKey) return;
  if (typeof client.batch === 'function') {
    await client.batch([...TURSO_DDL_STATEMENTS], 'write');
  } else {
    for (const sql of TURSO_DDL_STATEMENTS) {
      await client.execute(sql);
    }
  }
  for (const alterSql of TURSO_MIGRATION_ALTERS) {
    try {
      await client.execute(alterSql);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err || '');
      if (!/duplicate column|already exists/i.test(msg)) {
        console.warn('[Sentra Turso Column Migration Warning]', msg);
      }
    }
  }
  schemaInitializedKey = cacheKey;
}

function rowField(row: Record<string, unknown>, key: string): unknown {
  return row[key];
}

function mapTursoRowToDonatedOutbound(row: Record<string, unknown>, index: number): DonatedOutboundRow {
  const rawId = Number(rowField(row, 'id'));
  const safeId =
    Number.isSafeInteger(rawId) && rawId > 0
      ? TURSO_HARVESTED_ID_OFFSET + rawId
      : TURSO_HARVESTED_ID_OFFSET + index + 1;
  const latency = Number(rowField(row, 'latency_ms') ?? rowField(row, 'avg_latency_ms') ?? 0);
  const avgLatency = Number(rowField(row, 'avg_latency_ms') ?? latency);
  const quality = Number(rowField(row, 'quality_score') ?? rowField(row, 'health_score') ?? 80);
  const health = Number(rowField(row, 'health_score') ?? quality);

  return {
    id: safeId,
    donor_user_id: null,
    tag: String(rowField(row, 'tag') || 'Harvested Node'),
    label: String(rowField(row, 'label') || rowField(row, 'tag') || 'Harvested Node'),
    display_name: String(
      rowField(row, 'display_name') || rowField(row, 'tag') || 'Harvested Node'
    ),
    protocol: String(rowField(row, 'protocol') || 'vless'),
    server_address: String(rowField(row, 'server_address') || ''),
    server_port: Number(rowField(row, 'server_port') || 443),
    config_json: String(rowField(row, 'config_json') || '{}'),
    compiled_outbound_json:
      typeof rowField(row, 'compiled_outbound_json') === 'string'
        ? String(rowField(row, 'compiled_outbound_json'))
        : String(rowField(row, 'config_json') || '{}'),
    validation_error: null,
    latency_ms: latency,
    avg_latency_ms: avgLatency,
    speed_mbps: Number(rowField(row, 'speed_mbps') || 0),
    speed_score: Number(rowField(row, 'speed_score') || 50),
    jitter_ms: Number(rowField(row, 'jitter_ms') || 0),
    assigned_tier: 'web_browsing',
    quality_score: quality,
    health_score: Math.max(1, Math.min(100, health)),
    status: 'active',
    fail_count: Number(rowField(row, 'consecutive_failures') || 0),
    consecutive_failures: Number(rowField(row, 'consecutive_failures') || 0),
    consecutive_passes: Math.max(1, Number(rowField(row, 'consecutive_passes') || 1)),
    quarantine_until: null,
    score_history_json: null,
    client_fail_reports: 0,
    raw_link: typeof rowField(row, 'raw_link') === 'string' ? String(rowField(row, 'raw_link')) : null,
    rejection_reason: null,
    fingerprint_sha256:
      typeof rowField(row, 'fingerprint_sha256') === 'string'
        ? String(rowField(row, 'fingerprint_sha256'))
        : null,
    offline_since: null,
    is_official: 0,
    is_harvested: 1,
    country_code: String(rowField(row, 'country_code') || 'XX'),
    country_name: String(rowField(row, 'country_name') || 'Global 🌐'),
    allow_web: Number(rowField(row, 'allow_web') ?? 1),
    allow_download: Number(rowField(row, 'allow_download') ?? 1),
    allow_gaming: Number(rowField(row, 'allow_gaming') ?? 0),
    allow_static_ip: Number(rowField(row, 'allow_static_ip') ?? 0),
    gemini_ok: 0,
    trading_safe: 0,
    last_online_at:
      typeof rowField(row, 'last_online_at') === 'string'
        ? String(rowField(row, 'last_online_at'))
        : null,
    last_verified_at:
      typeof rowField(row, 'last_verified_at') === 'string'
        ? String(rowField(row, 'last_verified_at'))
        : null,
    last_checked_at: String(rowField(row, 'last_checked_at') || new Date().toISOString()),
    updated_at:
      typeof rowField(row, 'updated_at') === 'string'
        ? String(rowField(row, 'updated_at'))
        : undefined,
    allocation_mode: 'auto',
    bypass_conditions: 0,
  };
}

/**
 * Fetches active harvested nodes from Turso.
 * Returns `null` if Turso is unconfigured or unreachable so callers seamlessly fall back to D1.
 */
export async function fetchActiveHarvestedNodesFromTurso(
  env?: TursoEnvLike | null,
  limit: number = 120
): Promise<DonatedOutboundRow[] | null> {
  const client = getTursoClient(env);
  if (!client) return null;

  try {
    await ensureTursoSchema(client, cachedSingletonKey);
    const res = await client.execute({
      sql: `SELECT id, fingerprint_sha256, tag, label, display_name, protocol,
                   server_address, server_port, config_json, compiled_outbound_json,
                   raw_link, country_code, country_name, latency_ms, avg_latency_ms,
                   jitter_ms, speed_mbps, speed_score, quality_score, health_score,
                   status, consecutive_passes, consecutive_failures,
                   allow_web, allow_download, allow_gaming, allow_static_ip,
                   last_verified_at, last_online_at, last_checked_at, updated_at
            FROM harvested_nodes
            WHERE status = 'active'
            ORDER BY quality_score DESC, health_score DESC, avg_latency_ms ASC
            LIMIT ?`,
      args: [Math.max(1, Math.min(200, Math.floor(limit)))],
    });
    const rows = Array.isArray(res?.rows) ? res.rows : [];
    return rows.map((row: Row, idx: number) =>
      mapTursoRowToDonatedOutbound(row as unknown as Record<string, unknown>, idx)
    );
  } catch (err) {
    console.warn('[Sentra Turso Harvested Read Fallback]', err instanceof Error ? err.message : err);
    return null;
  }
}

/**
 * Routes 30-minute harvester node upserts, 90-minute staleness pruning, and run-history
 * metrics directly to Turso libSQL so D1's daily write quota is preserved.
 * Returns `{ ok: false }` when Turso is unconfigured or unreachable so callers fall back to D1.
 */
export async function syncHarvestedNodesToTurso(
  env: TursoEnvLike | undefined | null,
  nodes: TursoHarvestedNodeUpsert[],
  meta: {
    runner: string;
    checkedAtIso: string;
    nowMs: number;
    inputCount: number;
    rejectedCount: number;
    durationMs?: number;
  }
): Promise<TursoHarvesterSyncSummary | { ok: false }> {
  const client = getTursoClient(env);
  if (!client) return { ok: false };

  try {
    await ensureTursoSchema(client, cachedSingletonKey);

    const existingRes = await client.execute({
      sql: `SELECT id, fingerprint_sha256, protocol, server_address, server_port,
                   status, consecutive_passes, consecutive_failures,
                   last_verified_at, last_checked_at, updated_at
            FROM harvested_nodes`,
    });

    interface ExistingTursoRow {
      id: number;
      fingerprint_sha256: string;
      protocol: string;
      server_address: string;
      server_port: number;
      status: string;
      consecutive_passes: number;
      consecutive_failures: number;
      last_verified_at: string | null;
      last_checked_at: string | null;
      updated_at: string | null;
    }

    const existingRows: ExistingTursoRow[] = (existingRes?.rows || []).map((raw: Row) => {
      const r = raw as unknown as Record<string, unknown>;
      return {
        id: Number(r.id || 0),
        fingerprint_sha256: String(r.fingerprint_sha256 || ''),
        protocol: String(r.protocol || ''),
        server_address: String(r.server_address || ''),
        server_port: Number(r.server_port || 0),
        status: String(r.status || 'inactive'),
        consecutive_passes: Number(r.consecutive_passes || 0),
        consecutive_failures: Number(r.consecutive_failures || 0),
        last_verified_at: typeof r.last_verified_at === 'string' ? r.last_verified_at : null,
        last_checked_at: typeof r.last_checked_at === 'string' ? r.last_checked_at : null,
        updated_at: typeof r.updated_at === 'string' ? r.updated_at : null,
      };
    });

    const existingByFp = new Map<string, ExistingTursoRow>();
    const existingByHost = new Map<string, ExistingTursoRow>();
    for (const row of existingRows) {
      if (row.fingerprint_sha256) existingByFp.set(row.fingerprint_sha256, row);
      const hostKey = `${row.protocol.toLowerCase()}|${row.server_address.toLowerCase()}|${row.server_port}`;
      if (!existingByHost.has(hostKey)) existingByHost.set(hostKey, row);
    }

    const writeStmts: Array<{ sql: string; args: InArgs }> = [];
    const seenExistingIds = new Set<number>();
    const multiRowUpserts: TursoHarvestedNodeUpsert[] = [];
    let inserted = 0;
    let updated = 0;

    for (const node of nodes) {
      const hostKey = `${node.protocol.toLowerCase()}|${node.server_address.toLowerCase()}|${node.server_port}`;
      const existingByFingerprint = existingByFp.get(node.fingerprint_sha256);
      const existingByHostMatch = existingByHost.get(hostKey);
      const existing = existingByFingerprint || existingByHostMatch;

      if (
        existing &&
        !existingByFingerprint &&
        existingByHostMatch &&
        !seenExistingIds.has(existing.id)
      ) {
        // Host/port matched under a rotated fingerprint -> update row by id
        seenExistingIds.add(existing.id);
        updated += 1;
        const nextPasses = Math.max(1, existing.consecutive_passes + 1);
        writeStmts.push({
          sql: `UPDATE harvested_nodes
                SET tag = ?, label = ?, display_name = ?, protocol = ?,
                    server_address = ?, server_port = ?, config_json = ?,
                    compiled_outbound_json = ?, raw_link = COALESCE(?, raw_link),
                    country_code = ?, country_name = ?,
                    source_id = COALESCE(?, source_id),
                    source_type = COALESCE(?, source_type),
                    source_channel = COALESCE(?, source_channel),
                    latency_ms = ?, avg_latency_ms = ?,
                    jitter_ms = ?, speed_mbps = ?, speed_score = ?, quality_score = ?,
                    health_score = ?, status = 'active', consecutive_passes = ?,
                    consecutive_failures = 0, last_verified_at = ?, last_online_at = ?,
                    last_checked_at = ?, offline_since = NULL, updated_at = CURRENT_TIMESTAMP
                WHERE id = ?`,
          args: [
            node.tag,
            node.label,
            node.display_name,
            node.protocol,
            node.server_address,
            node.server_port,
            node.config_json,
            node.compiled_outbound_json,
            node.raw_link,
            node.country_code,
            node.country_name,
            node.source_id ?? null,
            node.source_type ?? null,
            node.source_channel ?? null,
            node.latency_ms,
            node.avg_latency_ms,
            node.jitter_ms,
            node.speed_mbps,
            node.speed_score,
            node.quality_score,
            node.health_score,
            nextPasses,
            node.verified_at,
            node.verified_at,
            meta.checkedAtIso,
            existing.id,
          ],
        });
      } else {
        if (existingByFingerprint) {
          seenExistingIds.add(existingByFingerprint.id);
          updated += 1;
        } else {
          inserted += 1;
        }
        multiRowUpserts.push(node);
      }
    }

    // Batch multi-row INSERT ... ON CONFLICT(fingerprint_sha256) DO UPDATE statements inside the write transaction
    for (let i = 0; i < multiRowUpserts.length; i += TURSO_MULTIROW_UPSERT_CHUNK) {
      const chunk = multiRowUpserts.slice(i, i + TURSO_MULTIROW_UPSERT_CHUNK);
      const placeholders = chunk
        .map(
          () => `(
            ?, ?, ?, ?, ?,
            ?, ?, ?, ?,
            ?, ?, ?, ?, ?, ?,
            ?, ?, ?, ?, ?,
            ?, ?,
            'active', 1, 0,
            1, 1, 0, 0,
            ?, ?, ?
          )`
        )
        .join(', ');
      const args: InArgs = [];
      for (const node of chunk) {
        args.push(
          node.fingerprint_sha256,
          node.tag,
          node.label,
          node.display_name,
          node.protocol,
          node.server_address,
          node.server_port,
          node.config_json,
          node.compiled_outbound_json,
          node.raw_link,
          node.country_code,
          node.country_name,
          node.source_id ?? null,
          node.source_type ?? 'feed',
          node.source_channel ?? null,
          node.latency_ms,
          node.avg_latency_ms,
          node.jitter_ms,
          node.speed_mbps,
          node.speed_score,
          node.quality_score,
          node.health_score,
          node.verified_at,
          node.verified_at,
          meta.checkedAtIso
        );
      }
      writeStmts.push({
        sql: `INSERT INTO harvested_nodes (
                fingerprint_sha256, tag, label, display_name, protocol,
                server_address, server_port, config_json, compiled_outbound_json,
                raw_link, country_code, country_name, source_id, source_type, source_channel,
                latency_ms, avg_latency_ms, jitter_ms, speed_mbps, speed_score,
                quality_score, health_score,
                status, consecutive_passes, consecutive_failures,
                allow_web, allow_download, allow_gaming, allow_static_ip,
                last_verified_at, last_online_at, last_checked_at
              ) VALUES ${placeholders}
              ON CONFLICT(fingerprint_sha256) DO UPDATE SET
                tag = excluded.tag,
                label = excluded.label,
                display_name = excluded.display_name,
                config_json = excluded.config_json,
                compiled_outbound_json = excluded.compiled_outbound_json,
                raw_link = COALESCE(excluded.raw_link, harvested_nodes.raw_link),
                source_id = COALESCE(excluded.source_id, harvested_nodes.source_id),
                source_type = COALESCE(excluded.source_type, harvested_nodes.source_type),
                source_channel = COALESCE(excluded.source_channel, harvested_nodes.source_channel),
                latency_ms = excluded.latency_ms,
                avg_latency_ms = excluded.avg_latency_ms,
                jitter_ms = excluded.jitter_ms,
                speed_mbps = excluded.speed_mbps,
                speed_score = excluded.speed_score,
                quality_score = excluded.quality_score,
                health_score = excluded.health_score,
                status = 'active',
                consecutive_passes = harvested_nodes.consecutive_passes + 1,
                consecutive_failures = 0,
                last_verified_at = excluded.last_verified_at,
                last_online_at = excluded.last_online_at,
                last_checked_at = excluded.last_checked_at,
                offline_since = NULL,
                updated_at = CURRENT_TIMESTAMP`,
        args,
      });
    }

    let pruned = 0;
    let missedMarked = 0;
    let deletedStale = 0;
    const stale48hCutoffIso = new Date(meta.nowMs - HARVESTED_STALE_PRUNE_WINDOW_MS).toISOString();

    for (const row of existingRows) {
      if (seenExistingIds.has(row.id) || row.status !== 'active') continue;
      const verifiedStr = row.last_verified_at || row.last_checked_at || row.updated_at || '';
      const verifiedMs = Date.parse(verifiedStr);
      const isStaleBeyond90Min =
        !Number.isFinite(verifiedMs) || meta.nowMs - verifiedMs > HARVESTED_FRESH_WINDOW_MS;
      const nextMisses = Math.max(0, row.consecutive_failures) + 1;

      if (isStaleBeyond90Min) {
        pruned += 1;
        writeStmts.push({
          sql: `UPDATE harvested_nodes
                SET status = 'inactive',
                    consecutive_passes = 0,
                    consecutive_failures = ?,
                    offline_since = COALESCE(offline_since, ?),
                    last_checked_at = ?,
                    updated_at = CURRENT_TIMESTAMP
                WHERE id = ?`,
          args: [nextMisses, meta.checkedAtIso, meta.checkedAtIso, row.id],
        });
      } else {
        missedMarked += 1;
        writeStmts.push({
          sql: `UPDATE harvested_nodes
                SET consecutive_failures = ?,
                    last_checked_at = ?,
                    updated_at = CURRENT_TIMESTAMP
                WHERE id = ?`,
          args: [nextMisses, meta.checkedAtIso, row.id],
        });
      }
    }

    // Hard-prune stale inactive nodes older than 48 hours to keep Turso storage compact
    for (const row of existingRows) {
      if (row.status === 'active' || seenExistingIds.has(row.id)) continue;
      const checkStr = row.last_checked_at || row.last_verified_at || row.updated_at || '';
      const checkMs = Date.parse(checkStr);
      if (Number.isFinite(checkMs) && meta.nowMs - checkMs > HARVESTED_STALE_PRUNE_WINDOW_MS) {
        deletedStale += 1;
      }
    }
    writeStmts.push({
      sql: `DELETE FROM harvested_nodes
            WHERE status != 'active'
              AND COALESCE(offline_since, last_checked_at, last_verified_at, updated_at) < ?`,
      args: [stale48hCutoffIso],
    });

    // Record summary row in harvester_run_history
    writeStmts.push({
      sql: `INSERT INTO harvester_run_history (
              runner, checked_at, input_count, synced_count, inserted_count,
              updated_count, pruned_count, missed_marked_count, rejected_count, duration_ms
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      args: [
        String(meta.runner || 'node-harvester').slice(0, 64),
        meta.checkedAtIso,
        meta.inputCount,
        inserted + updated,
        inserted,
        updated,
        pruned + deletedStale,
        missedMarked,
        meta.rejectedCount,
        Math.max(0, Math.round(meta.durationMs || 0)),
      ],
    });

    if (typeof client.batch === 'function') {
      await client.batch(writeStmts, 'write');
    } else {
      for (const stmt of writeStmts) {
        await client.execute(stmt);
      }
    }

    return { ok: true, inserted, updated, pruned, deletedStale, missedMarked };
  } catch (err) {
    console.warn('[Sentra Turso Harvester Sync Fallback]', err instanceof Error ? err.message : err);
    return { ok: false };
  }
}

/**
 * Logs a gaming telemetry event into Turso `gaming_telemetry_logs`.
 * Silent no-op when Turso is unconfigured or unreachable — never throws.
 */
export async function logGamingTelemetryToTurso(
  env: TursoEnvLike | undefined | null,
  entry: TursoGamingTelemetryEntry
): Promise<boolean> {
  const client = getTursoClient(env);
  if (!client) return false;

  try {
    await ensureTursoSchema(client, cachedSingletonKey);
    await client.execute({
      sql: `INSERT INTO gaming_telemetry_logs (
              isp_id, isp_name, isp_asn, game_id, dns_id,
              ping_ms, jitter_ms, packet_loss_pct, country, recorded_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      args: [
        entry.ispId ? String(entry.ispId).slice(0, 48) : null,
        String(entry.ispName || 'Unknown').slice(0, 64),
        typeof entry.ispAsn === 'number' && Number.isInteger(entry.ispAsn) ? entry.ispAsn : null,
        String(entry.gameId || 'all').slice(0, 32),
        entry.dnsId ? String(entry.dnsId).slice(0, 64) : null,
        Math.max(0, Math.min(5000, Math.round(Number(entry.pingMs) || 0))),
        Math.max(0, Math.min(5000, Math.round(Number(entry.jitterMs) || 0))),
        Math.max(0, Math.min(100, Number(entry.packetLossPct) || 0)),
        entry.country ? String(entry.country).slice(0, 8) : 'XX',
        entry.recordedAt || new Date().toISOString(),
      ],
    });
    return true;
  } catch (err) {
    console.warn('[Sentra Turso Gaming Telemetry No-op]', err instanceof Error ? err.message : err);
    return false;
  }
}

/**
 * Logs a security audit event into Turso `security_audit_logs`.
 * Silent no-op when Turso is unconfigured or unreachable — never throws.
 */
export async function logSecurityAuditToTurso(
  env: TursoEnvLike | undefined | null,
  entry: TursoSecurityAuditEntry
): Promise<boolean> {
  const client = getTursoClient(env);
  if (!client) return false;

  try {
    await ensureTursoSchema(client, cachedSingletonKey);
    const detailsJson =
      entry.details === null || entry.details === undefined
        ? null
        : typeof entry.details === 'string'
        ? entry.details.slice(0, 4000)
        : JSON.stringify(entry.details).slice(0, 4000);

    await client.execute({
      sql: `INSERT INTO security_audit_logs (
              event_type, severity, actor, ip_address, country, route, details_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?)`,
      args: [
        String(entry.eventType || 'security_event').slice(0, 64),
        entry.severity || 'warn',
        entry.actor ? String(entry.actor).slice(0, 96) : null,
        entry.ipAddress ? String(entry.ipAddress).slice(0, 64) : null,
        entry.country ? String(entry.country).slice(0, 8) : null,
        entry.route ? String(entry.route).slice(0, 128) : null,
        detailsJson,
      ],
    });
    return true;
  } catch (err) {
    console.warn('[Sentra Turso Security Audit No-op]', err instanceof Error ? err.message : err);
    return false;
  }
}

/**
 * Schedules a non-blocking Turso background write via `ctx.waitUntil(...)` so
 * user-facing API latency is unaffected and errors never propagate.
 */
export function dispatchTursoBackgroundWrite(
  ctx: ExecutionContext | undefined,
  task: () => Promise<unknown>
): void {
  const safePromise = Promise.resolve()
    .then(task)
    .catch((err) => {
      console.warn('[Sentra Turso Async Write Ignored]', err instanceof Error ? err.message : err);
    });

  if (ctx && typeof ctx.waitUntil === 'function') {
    ctx.waitUntil(safePromise);
  }
}

export function normalizeTelegramUsername(raw: string): string | null {
  const cleaned = String(raw || '')
    .trim()
    .replace(/^https?:\/\/t\.me\/(?:s\/)?/i, '')
    .replace(/^@+/, '')
    .split(/[/?#]/)[0]
    .trim()
    .toLowerCase();
  if (!/^[a-z][a-z0-9_]{3,31}$/.test(cleaned)) {
    return null;
  }
  return cleaned;
}

export async function listTelegramSourcesFromTurso(
  env: TursoEnvLike | undefined | null,
  includeDisabled = false
): Promise<TursoTelegramSourceRow[] | null> {
  const client = getTursoClient(env);
  if (!client) return null;

  try {
    await ensureTursoSchema(client, cachedSingletonKey);
    const whereClause = includeDisabled ? '' : 'WHERE enabled = 1';
    const res = await client.execute({
      sql: `SELECT id, username, display_name, enabled, priority, max_nodes,
                   last_scraped_at, last_status, last_fetched_count
            FROM telegram_sources
            ${whereClause}
            ORDER BY priority ASC, username ASC`,
    });
    return (res?.rows || []).map((raw: Row) => {
      const r = raw as unknown as Record<string, unknown>;
      return {
        id: Number(r.id || 0),
        username: String(r.username || ''),
        display_name: typeof r.display_name === 'string' ? r.display_name : null,
        enabled: Number(r.enabled ?? 1) === 1,
        priority: Number(r.priority || 1),
        max_nodes: Number(r.max_nodes || 150),
        last_scraped_at: typeof r.last_scraped_at === 'string' ? r.last_scraped_at : null,
        last_status: typeof r.last_status === 'string' ? r.last_status : null,
        last_fetched_count: Number(r.last_fetched_count || 0),
      };
    });
  } catch (err) {
    console.warn('[Sentra Turso Telegram Sources Read Warning]', err instanceof Error ? err.message : err);
    return null;
  }
}

export async function upsertTelegramSourcesInTurso(
  env: TursoEnvLike | undefined | null,
  entries: TursoTelegramSourceInput[]
): Promise<{ ok: true; upserted: number } | { ok: false }> {
  const client = getTursoClient(env);
  if (!client) return { ok: false };

  try {
    await ensureTursoSchema(client, cachedSingletonKey);
    const stmts: Array<{ sql: string; args: InArgs }> = [];
    let upserted = 0;

    for (const entry of entries) {
      const username = normalizeTelegramUsername(entry.username);
      if (!username) continue;
      upserted += 1;
      const enabledInt = entry.enabled === false ? 0 : 1;
      const priority = Math.max(1, Math.min(100, Math.round(Number(entry.priority ?? 1))));
      const maxNodes = Math.max(10, Math.min(500, Math.round(Number(entry.max_nodes ?? 150))));
      const displayName = entry.display_name ? String(entry.display_name).trim().slice(0, 80) : null;

      stmts.push({
        sql: `INSERT INTO telegram_sources (
                username, display_name, enabled, priority, max_nodes,
                last_scraped_at, last_status, last_fetched_count
              ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
              ON CONFLICT(username) DO UPDATE SET
                display_name = COALESCE(excluded.display_name, telegram_sources.display_name),
                enabled = excluded.enabled,
                priority = excluded.priority,
                max_nodes = excluded.max_nodes,
                last_scraped_at = COALESCE(excluded.last_scraped_at, telegram_sources.last_scraped_at),
                last_status = COALESCE(excluded.last_status, telegram_sources.last_status),
                last_fetched_count = COALESCE(excluded.last_fetched_count, telegram_sources.last_fetched_count),
                updated_at = CURRENT_TIMESTAMP`,
        args: [
          username,
          displayName,
          enabledInt,
          priority,
          maxNodes,
          entry.last_scraped_at ?? null,
          entry.last_status ?? null,
          typeof entry.last_fetched_count === 'number'
            ? Math.max(0, Math.round(entry.last_fetched_count))
            : 0,
        ],
      });
    }

    if (stmts.length > 0) {
      if (typeof client.batch === 'function') {
        await client.batch(stmts, 'write');
      } else {
        for (const stmt of stmts) {
          await client.execute(stmt);
        }
      }
    }
    return { ok: true, upserted };
  } catch (err) {
    console.warn('[Sentra Turso Telegram Sources Upsert Warning]', err instanceof Error ? err.message : err);
    return { ok: false };
  }
}

