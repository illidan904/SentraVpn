import { createClient, type Client, type InArgs, type ResultSet, type Row } from '@libsql/client/web';
import { parseUtcTimestampMs } from './nodeFilters.ts';
import type { DomesticRelayRow, DonatedOutboundRow, Env } from './types.ts';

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
  is_gaming_udp?: boolean;
  packet_loss_pct?: number;
  gaming_region?: string | null;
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
  `INSERT OR IGNORE INTO telegram_sources (username, display_name, enabled, priority, max_nodes) VALUES ('v2rayng_org', 'V2RayNG Org Public Channel', 1, 1, 150)`,
  `INSERT OR IGNORE INTO telegram_sources (username, display_name, enabled, priority, max_nodes) VALUES ('PrivateVPNs', 'PrivateVPNs Public Channel', 1, 2, 150)`,
  `INSERT OR IGNORE INTO telegram_sources (username, display_name, enabled, priority, max_nodes) VALUES ('DirectVPN', 'DirectVPN Public Channel', 1, 2, 150)`,
  `INSERT OR IGNORE INTO telegram_sources (username, display_name, enabled, priority, max_nodes) VALUES ('v2ray_outlineir', 'V2Ray OutlineIR Public Channel', 1, 2, 150)`,
  `INSERT OR IGNORE INTO telegram_sources (username, display_name, enabled, priority, max_nodes) VALUES ('ShadowProxy66', 'ShadowProxy66 Public Channel', 1, 2, 150)`,
  `CREATE TABLE IF NOT EXISTS intelligence_snapshots (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    version TEXT NOT NULL UNIQUE,
    etag TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    source TEXT NOT NULL DEFAULT 'automated-harvester',
    iran_cidr_count INTEGER NOT NULL DEFAULT 0,
    isp_count INTEGER NOT NULL DEFAULT 0,
    game_count INTEGER NOT NULL DEFAULT 0,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
  )`,
  `CREATE INDEX IF NOT EXISTS idx_intelligence_snapshots_updated ON intelligence_snapshots(updated_at DESC, id DESC)`,
  `CREATE TABLE IF NOT EXISTS donated_panels (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    panel_type TEXT NOT NULL CHECK(panel_type IN ('pasarguard', '3x-ui', 'marzban', 'hiddify')),
    base_url TEXT NOT NULL,
    encrypted_credentials TEXT NOT NULL,
    donor_tg_id INTEGER NOT NULL,
    status TEXT NOT NULL DEFAULT 'active' CHECK(status IN ('active', 'auth_failed', 'offline', 'paused')),
    detected_inbounds_json TEXT NOT NULL DEFAULT '[]',
    active_users_count INTEGER NOT NULL DEFAULT 0,
    last_checked_at TEXT DEFAULT NULL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
  )`,
  `CREATE INDEX IF NOT EXISTS idx_donated_panels_status ON donated_panels(status, active_users_count ASC, id ASC)`,
  `CREATE INDEX IF NOT EXISTS idx_donated_panels_donor ON donated_panels(donor_tg_id, created_at DESC)`,
  `CREATE TABLE IF NOT EXISTS usage_tiers (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    slug TEXT NOT NULL UNIQUE CHECK(slug IN ('browsing', 'gaming', 'download', 'general')),
    display_name TEXT NOT NULL,
    quota_gb REAL NOT NULL CHECK(quota_gb > 0),
    duration_days INTEGER NOT NULL DEFAULT 30 CHECK(duration_days >= 1),
    max_devices INTEGER NOT NULL DEFAULT 3 CHECK(max_devices >= 1 AND max_devices <= 3),
    routing_profile TEXT NOT NULL CHECK(routing_profile IN ('direct_ir', 'low_jitter_game', 'high_throughput'))
  )`,
  `INSERT OR IGNORE INTO usage_tiers (slug, display_name, quota_gb, duration_days, max_devices, routing_profile) VALUES ('browsing', 'وب‌گردی / Browsing', 15, 30, 3, 'direct_ir')`,
  `INSERT OR IGNORE INTO usage_tiers (slug, display_name, quota_gb, duration_days, max_devices, routing_profile) VALUES ('gaming', 'گیمینگ / Gaming', 20, 30, 3, 'low_jitter_game')`,
  `INSERT OR IGNORE INTO usage_tiers (slug, display_name, quota_gb, duration_days, max_devices, routing_profile) VALUES ('download', 'دانلود / Download', 60, 30, 3, 'high_throughput')`,
  `INSERT OR IGNORE INTO usage_tiers (slug, display_name, quota_gb, duration_days, max_devices, routing_profile) VALUES ('general', 'عمومی / General', 30, 30, 3, 'direct_ir')`,
  `CREATE TABLE IF NOT EXISTS provisioned_accounts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    panel_id INTEGER NOT NULL,
    sentra_user_id TEXT NOT NULL,
    tier_slug TEXT NOT NULL CHECK(tier_slug IN ('browsing', 'gaming', 'download', 'general')),
    sub_token TEXT NOT NULL UNIQUE,
    remote_username_or_uuid TEXT NOT NULL,
    remote_sub_url TEXT NOT NULL DEFAULT '',
    max_devices INTEGER NOT NULL DEFAULT 3,
    bound_device_ids_json TEXT NOT NULL DEFAULT '[]',
    quota_bytes INTEGER NOT NULL DEFAULT 0,
    used_upload_bytes INTEGER NOT NULL DEFAULT 0,
    used_download_bytes INTEGER NOT NULL DEFAULT 0,
    expire_at TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active' CHECK(status IN ('active', 'quota_exceeded', 'revoked', 'expired')),
    last_synced_at TEXT DEFAULT NULL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
  )`,
  `CREATE INDEX IF NOT EXISTS idx_provisioned_accounts_token ON provisioned_accounts(sub_token)`,
  `CREATE INDEX IF NOT EXISTS idx_provisioned_accounts_user ON provisioned_accounts(sentra_user_id, created_at DESC)`,
  `CREATE INDEX IF NOT EXISTS idx_provisioned_accounts_panel_status ON provisioned_accounts(panel_id, status)`,
  `CREATE TABLE IF NOT EXISTS domestic_relays (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    tag TEXT NOT NULL,
    protocol TEXT NOT NULL,
    server_address TEXT NOT NULL,
    server_port INTEGER NOT NULL,
    config_json TEXT NOT NULL,
    compiled_outbound_json TEXT,
    raw_link TEXT,
    country_code TEXT NOT NULL DEFAULT 'IR',
    is_transit_only INTEGER NOT NULL DEFAULT 1 CHECK(is_transit_only = 1),
    is_active INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(protocol, server_address, server_port)
  )`,
  `CREATE INDEX IF NOT EXISTS idx_domestic_relays_active ON domestic_relays(is_active, is_transit_only, updated_at DESC)`,
  `CREATE TABLE IF NOT EXISTS app_settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
  )`,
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

export async function ensureTursoClientReady(
  env?: TursoEnvLike | null
): Promise<TursoClientLike | null> {
  const client = getTursoClient(env);
  if (!client) return null;
  await ensureTursoSchema(client, cachedSingletonKey);
  return client;
}

function rowField(row: Record<string, unknown>, key: string): unknown {
  if (key in row) return row[key];
  const lower = key.toLowerCase();
  for (const k of Object.keys(row)) {
    if (k.toLowerCase() === lower) return row[k];
  }
  return undefined;
}

function pickRowField(row: Record<string, unknown>, keys: readonly string[]): unknown {
  for (const key of keys) {
    const val = rowField(row, key);
    if (val !== undefined && val !== null && !(typeof val === 'string' && val.trim() === '')) {
      return val;
    }
  }
  return undefined;
}

function extractEndpointFromJsonOrUri(
  jsonRaw: string | null,
  uriRaw: string | null
): { protocol?: string; server?: string; port?: number } {
  if (jsonRaw) {
    try {
      const parsed = JSON.parse(jsonRaw) as Record<string, unknown>;
      const proto = typeof parsed.type === 'string'
        ? parsed.type
        : typeof parsed.protocol === 'string'
        ? parsed.protocol
        : undefined;
      const server = typeof parsed.server === 'string' ? parsed.server.trim() : undefined;
      const portNum = Number(parsed.server_port ?? parsed.port ?? 0);
      return {
        protocol: proto ? proto.trim().toLowerCase() : undefined,
        server: server || undefined,
        port: Number.isInteger(portNum) && portNum > 0 && portNum <= 65535 ? portNum : undefined,
      };
    } catch {
      // fall through to URI extraction
    }
  }
  if (uriRaw) {
    const trimmedUri = uriRaw.trim();
    const m = /^(vless|vmess|trojan|hy2|hysteria2|tuic|ss):\/\//i.exec(trimmedUri);
    if (m) {
      const scheme = m[1].toLowerCase();
      const protocol = scheme === 'ss' ? 'shadowsocks' : scheme === 'hy2' ? 'hysteria2' : scheme;
      if (scheme === 'ss' && !trimmedUri.slice('ss://'.length).split('#')[0].includes('@')) {
        try {
          const rawB64 = trimmedUri
            .slice('ss://'.length)
            .split('#')[0]
            .split('?')[0]
            .replace(/-/g, '+')
            .replace(/_/g, '/');
          const pad = rawB64.length % 4 === 0 ? '' : '='.repeat(4 - (rawB64.length % 4));
          const decoded = atob(rawB64 + pad);
          const atIdx = decoded.lastIndexOf('@');
          if (atIdx > 0) {
            const hostPort = decoded.slice(atIdx + 1);
            const colonIdx = hostPort.lastIndexOf(':');
            if (colonIdx > 0) {
              const server = hostPort.slice(0, colonIdx).replace(/^\[|\]$/g, '').trim();
              const portNum = Number(hostPort.slice(colonIdx + 1));
              return {
                protocol,
                server: server || undefined,
                port: Number.isInteger(portNum) && portNum > 0 && portNum <= 65535 ? portNum : undefined,
              };
            }
          }
        } catch {
          return { protocol };
        }
      }
      if (protocol !== 'vmess') {
        try {
          const parsed = new URL(trimmedUri.replace(/^(vless|trojan|hy2|hysteria2|tuic|ss):\/\//i, 'http://'));
          const portNum = Number(parsed.port || 0);
          return {
            protocol,
            server: parsed.hostname.replace(/^\[|\]$/g, '') || undefined,
            port: Number.isInteger(portNum) && portNum > 0 && portNum <= 65535 ? portNum : undefined,
          };
        } catch {
          return { protocol };
        }
      }
      return { protocol };
    }
  }
  return {};
}

function mapTursoRowToDonatedOutbound(row: Record<string, unknown>, index: number): DonatedOutboundRow {
  const rawId = Number(rowField(row, 'id'));
  const safeId =
    Number.isSafeInteger(rawId) && rawId > 0
      ? TURSO_HARVESTED_ID_OFFSET + rawId
      : TURSO_HARVESTED_ID_OFFSET + index + 1;

  const rawConfigVal = pickRowField(row, ['config_json', 'config', 'outbound_json', 'outbound']);
  const rawCompiledVal = pickRowField(row, ['compiled_outbound_json', 'outbound_json', 'outbound', 'config_json', 'config']);
  const rawLinkVal = pickRowField(row, ['raw_link', 'uri', 'link', 'url']);
  const configJson = typeof rawConfigVal === 'string' ? rawConfigVal : '{}';
  const compiledJson = typeof rawCompiledVal === 'string' ? rawCompiledVal : configJson;
  const rawLink = typeof rawLinkVal === 'string' ? rawLinkVal.trim() || null : null;

  const inferred = extractEndpointFromJsonOrUri(
    compiledJson !== '{}' ? compiledJson : configJson !== '{}' ? configJson : null,
    rawLink
  );

  const rawProto = String(
    pickRowField(row, ['protocol', 'type']) || inferred.protocol || 'vless'
  )
    .trim()
    .toLowerCase();
  const protocol = rawProto === 'ss' ? 'shadowsocks' : rawProto === 'hy2' ? 'hysteria2' : rawProto;

  const serverAddress = String(
    pickRowField(row, ['server_address', 'server', 'host', 'address']) || inferred.server || ''
  ).trim();
  const portVal = Number(pickRowField(row, ['server_port', 'port']) ?? inferred.port ?? 0);
  const serverPort = Number.isInteger(portVal) && portVal >= 1 && portVal <= 65535 ? portVal : 443;

  const latency = Number(
    pickRowField(row, ['latency_ms', 'avg_latency_ms', 'ping_ms', 'ping']) ?? 0
  );
  const avgLatency = Number(pickRowField(row, ['avg_latency_ms']) ?? latency);
  const rawQuality = pickRowField(row, ['quality_score', 'score']);
  const rawHealth = pickRowField(row, ['health_score']);
  const quality = rawQuality !== undefined ? Number(rawQuality) : rawHealth !== undefined ? Number(rawHealth) : 80;
  const healthNum = rawHealth !== undefined ? Number(rawHealth) : quality;
  const healthScore = Number.isFinite(healthNum) ? Math.max(0, Math.min(100, healthNum)) : 80;

  const rawStatus = pickRowField(row, ['status']);
  const normalizedStatus = typeof rawStatus === 'string' ? rawStatus.trim().toLowerCase() : 'active';
  const status = (normalizedStatus || 'active') as DonatedOutboundRow['status'];

  const rawTag = String(
    pickRowField(row, ['tag', 'display_name', 'label', 'name']) || 'Harvested Node'
  ).trim();
  const rawLabel = String(
    pickRowField(row, ['label', 'display_name', 'name', 'tag']) || rawTag
  ).trim();
  const rawDisplayName = String(
    pickRowField(row, ['display_name', 'name', 'label', 'tag']) || rawTag
  ).trim();
  const rawTier = pickRowField(row, ['assigned_tier', 'tier', 'category']);
  const assignedTier = typeof rawTier === 'string' ? rawTier.trim().toLowerCase() || 'web_browsing' : 'web_browsing';

  const rawVerifiedAt = pickRowField(row, ['last_verified_at', 'verified_at']);
  const rawCheckedAt = pickRowField(row, ['last_checked_at', 'checked_at']);
  const rawOnlineAt = pickRowField(row, ['last_online_at', 'online_at']);
  const rawUpdatedAt = pickRowField(row, ['updated_at']);
  const rawCreatedAt = pickRowField(row, ['created_at']);

  const allowWebRaw = rowField(row, 'allow_web');
  const allowDownloadRaw = rowField(row, 'allow_download');
  const allowGamingRaw = rowField(row, 'allow_gaming');
  const allowStaticRaw = rowField(row, 'allow_static_ip');

  return {
    id: safeId,
    donor_user_id: null,
    tag: rawTag,
    label: rawLabel,
    display_name: rawDisplayName,
    protocol,
    server_address: serverAddress,
    server_port: serverPort,
    config_json: configJson,
    compiled_outbound_json: compiledJson,
    validation_error: null,
    latency_ms: Number.isFinite(latency) ? latency : 0,
    avg_latency_ms: Number.isFinite(avgLatency) ? avgLatency : 0,
    speed_mbps: Number(rowField(row, 'speed_mbps') || 0),
    speed_score: Number(rowField(row, 'speed_score') ?? 50),
    jitter_ms: Number(rowField(row, 'jitter_ms') || 0),
    assigned_tier: assignedTier,
    quality_score: Number.isFinite(quality) ? quality : 80,
    health_score: healthScore,
    status,
    fail_count: Number(rowField(row, 'consecutive_failures') || 0),
    consecutive_failures: Number(rowField(row, 'consecutive_failures') || 0),
    consecutive_passes: Math.max(1, Number(rowField(row, 'consecutive_passes') || 1)),
    quarantine_until: null,
    score_history_json: null,
    client_fail_reports: 0,
    raw_link: rawLink,
    rejection_reason: null,
    fingerprint_sha256:
      typeof rowField(row, 'fingerprint_sha256') === 'string'
        ? String(rowField(row, 'fingerprint_sha256'))
        : null,
    offline_since: null,
    is_official: 0,
    is_harvested: 1,
    country_code: String(pickRowField(row, ['country_code', 'country']) || 'XX').toUpperCase(),
    country_name: String(pickRowField(row, ['country_name']) || 'Global 🌐'),
    allow_web: allowWebRaw !== undefined && allowWebRaw !== null ? Number(allowWebRaw) : 1,
    allow_download: allowDownloadRaw !== undefined && allowDownloadRaw !== null ? Number(allowDownloadRaw) : 1,
    allow_gaming: allowGamingRaw !== undefined && allowGamingRaw !== null ? Number(allowGamingRaw) : 0,
    allow_static_ip: allowStaticRaw !== undefined && allowStaticRaw !== null ? Number(allowStaticRaw) : 0,
    gemini_ok: 0,
    trading_safe: 0,
    last_online_at: typeof rawOnlineAt === 'string' ? rawOnlineAt : null,
    last_verified_at: typeof rawVerifiedAt === 'string' ? rawVerifiedAt : null,
    last_checked_at: typeof rawCheckedAt === 'string' ? rawCheckedAt : '',
    updated_at: typeof rawUpdatedAt === 'string' ? rawUpdatedAt : undefined,
    ...(typeof rawCreatedAt === 'string' ? { created_at: rawCreatedAt } : {}),
    allocation_mode: 'auto',
    bypass_conditions: 0,
  };
}

/**
 * Fetches active harvested nodes from Turso.
 * Tolerates read-only tokens (DDL failure does not block SELECT) and falls back to `SELECT *`
 * if legacy tables are missing optional columns.
 * Returns `null` if Turso is unconfigured or unreachable so callers seamlessly fall back to D1.
 */
export async function fetchActiveHarvestedNodesFromTurso(
  env?: TursoEnvLike | null,
  limit: number = 200
): Promise<DonatedOutboundRow[] | null> {
  const client = getTursoClient(env);
  if (!client) return null;

  const safeLimit = Math.max(1, Math.min(200, Math.floor(limit)));
  try {
    await ensureTursoSchema(client, cachedSingletonKey);
  } catch (err) {
    console.warn('[Sentra Turso Schema Ensure Skipped]', err instanceof Error ? err.message : err);
  }

  try {
    const res = await client.execute({
      sql: `SELECT id, fingerprint_sha256, tag, label, display_name, protocol,
                   server_address, server_port, config_json, compiled_outbound_json,
                   raw_link, country_code, country_name, latency_ms, avg_latency_ms,
                   jitter_ms, speed_mbps, speed_score, quality_score, health_score,
                   status, consecutive_passes, consecutive_failures,
                   allow_web, allow_download, allow_gaming, allow_static_ip,
                   last_verified_at, last_online_at, last_checked_at, updated_at, created_at
            FROM harvested_nodes
            WHERE LOWER(COALESCE(NULLIF(TRIM(status), ''), 'active')) = 'active'
            ORDER BY quality_score DESC, health_score DESC, avg_latency_ms ASC
            LIMIT ?`,
      args: [safeLimit],
    });
    const rows = Array.isArray(res?.rows) ? res.rows : [];
    return rows.map((row: Row, idx: number) =>
      mapTursoRowToDonatedOutbound(row as unknown as Record<string, unknown>, idx)
    );
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err || '');
    if (/no such column|has no column/i.test(msg)) {
      try {
        const legacyRes = await client.execute({
          sql: `SELECT * FROM harvested_nodes LIMIT ?`,
          args: [safeLimit],
        });
        const rows = Array.isArray(legacyRes?.rows) ? legacyRes.rows : [];
        return rows
          .map((row: Row, idx: number) =>
            mapTursoRowToDonatedOutbound(row as unknown as Record<string, unknown>, idx)
          )
          .filter((r) => !r.status || r.status.toLowerCase() === 'active');
      } catch (legacyErr) {
        console.warn(
          '[Sentra Turso Legacy Harvested Read Fallback]',
          legacyErr instanceof Error ? legacyErr.message : legacyErr
        );
        return null;
      }
    }
    console.warn('[Sentra Turso Harvested Read Fallback]', msg);
    return null;
  }
}

/**
 * Fetches ALL rows (active, pending, offline) from Turso `harvested_nodes` for admin funnel
 * diagnostics so `/debug_nodes` can compute exact stage-by-stage drop reasons.
 */
export async function fetchAllTursoHarvestedRowsForDiagnostics(
  env?: TursoEnvLike | null,
  limit: number = 250
): Promise<DonatedOutboundRow[] | null> {
  const client = getTursoClient(env);
  if (!client) return null;

  const safeLimit = Math.max(1, Math.min(500, Math.floor(limit)));
  try {
    await ensureTursoSchema(client, cachedSingletonKey);
  } catch {
    // Non-fatal on read-only tokens
  }
  try {
    const res = await client.execute({
      sql: `SELECT * FROM harvested_nodes ORDER BY id DESC LIMIT ?`,
      args: [safeLimit],
    });
    const rows = Array.isArray(res?.rows) ? res.rows : [];
    return rows.map((row: Row, idx: number) =>
      mapTursoRowToDonatedOutbound(row as unknown as Record<string, unknown>, idx)
    );
  } catch (err) {
    console.warn('[Sentra Turso Diagnostic Rows Warning]', err instanceof Error ? err.message : err);
    return null;
  }
}

export interface TursoNodesDiagnosticStats {
  configured: boolean;
  total: number;
  active: number;
  pending: number;
  offline: number;
  error?: string;
}

export async function getTursoNodesDiagnosticStats(
  env?: TursoEnvLike | null
): Promise<TursoNodesDiagnosticStats> {
  if (!isTursoConfigured(env)) {
    return { configured: false, total: 0, active: 0, pending: 0, offline: 0 };
  }
  const client = getTursoClient(env);
  if (!client) {
    return { configured: true, total: 0, active: 0, pending: 0, offline: 0 };
  }

  try {
    await ensureTursoSchema(client, cachedSingletonKey);
  } catch {
    // Non-fatal on read-only tokens
  }

  let groupByError: string | undefined;
  try {
    const res = await client.execute({
      sql: `SELECT LOWER(COALESCE(NULLIF(TRIM(status), ''), 'active')) AS status, COUNT(*) AS cnt FROM harvested_nodes GROUP BY LOWER(COALESCE(NULLIF(TRIM(status), ''), 'active'))`,
    });
    let total = 0;
    let active = 0;
    let pending = 0;
    let offline = 0;
    for (const raw of res?.rows || []) {
      const r = raw as unknown as Record<string, unknown>;
      const values = Object.values(r);
      const status = String(r.status ?? values[0] ?? '').trim().toLowerCase();
      const rawCnt = r.cnt ?? r['COUNT(*)'] ?? values[1] ?? 0;
      const cnt = Math.max(0, Number(rawCnt) || 0);
      total += cnt;
      if (!status || status === 'active') active += cnt;
      else if (status === 'pending') pending += cnt;
      else offline += cnt;
    }
    if (total > 0) {
      return { configured: true, total, active, pending, offline };
    }
  } catch (err) {
    groupByError = err instanceof Error ? err.message : String(err || '');
    console.warn('[Sentra Turso Diagnostics Warning]', groupByError);
  }

  // Fallback query matching fetchAllTursoHarvestedRowsForDiagnostics so stats never diverge
  try {
    const fallbackRes = await client.execute({
      sql: `SELECT status FROM harvested_nodes LIMIT 500`,
    });
    let total = 0;
    let active = 0;
    let pending = 0;
    let offline = 0;
    for (const raw of fallbackRes?.rows || []) {
      const r = raw as unknown as Record<string, unknown>;
      const status = String(r.status ?? Object.values(r)[0] ?? '').trim().toLowerCase();
      total += 1;
      if (!status || status === 'active') active += 1;
      else if (status === 'pending') pending += 1;
      else offline += 1;
    }
    return { configured: true, total, active, pending, offline };
  } catch (fallbackErr) {
    const errMsg = fallbackErr instanceof Error ? fallbackErr.message : String(fallbackErr || '');
    console.warn('[Sentra Turso Diagnostics Fallback Warning]', errMsg);
    return {
      configured: true,
      total: 0,
      active: 0,
      pending: 0,
      offline: 0,
      error: groupByError || errMsg,
    };
  }
}

export interface TursoPendingHarvestedRow {
  tursoId: number;
  row: DonatedOutboundRow;
}

export async function fetchRecentPendingHarvestedNodesFromTurso(
  env?: TursoEnvLike | null,
  withinMinutes: number = 30,
  limit: number = 16,
  nowMs: number = Date.now()
): Promise<TursoPendingHarvestedRow[]> {
  const client = getTursoClient(env);
  if (!client) return [];

  try {
    await ensureTursoSchema(client, cachedSingletonKey);
    const res = await client.execute({
      sql: `SELECT id, fingerprint_sha256, tag, label, display_name, protocol,
                   server_address, server_port, config_json, compiled_outbound_json,
                   raw_link, country_code, country_name, latency_ms, avg_latency_ms,
                   jitter_ms, speed_mbps, speed_score, quality_score, health_score,
                   status, consecutive_passes, consecutive_failures,
                   allow_web, allow_download, allow_gaming, allow_static_ip,
                   last_verified_at, last_online_at, last_checked_at, updated_at, created_at
            FROM harvested_nodes
            WHERE status = 'pending'
            ORDER BY id DESC
            LIMIT ?`,
      args: [Math.max(1, Math.min(50, Math.floor(limit) * 2))],
    });
    const cutoffMs = nowMs - Math.max(1, withinMinutes) * 60_000;
    const out: TursoPendingHarvestedRow[] = [];
    for (const raw of res?.rows || []) {
      const rec = raw as unknown as Record<string, unknown>;
      const tsStr = String(rec.updated_at || rec.created_at || rec.last_checked_at || '');
      const tsMs = parseUtcTimestampMs(tsStr);
      if (Number.isFinite(tsMs) && tsMs < cutoffMs) {
        continue;
      }
      const tursoId = Number(rec.id || 0);
      if (!Number.isSafeInteger(tursoId) || tursoId <= 0) continue;
      out.push({
        tursoId,
        row: mapTursoRowToDonatedOutbound(rec, out.length),
      });
      if (out.length >= limit) break;
    }
    return out;
  } catch (err) {
    console.warn('[Sentra Turso Pending Read Warning]', err instanceof Error ? err.message : err);
    return [];
  }
}

export async function promoteTursoHarvestedNodesActive(
  env: TursoEnvLike | undefined | null,
  updates: Array<{ tursoId: number; latencyMs: number }>,
  nowMs: number = Date.now()
): Promise<number> {
  if (updates.length === 0) return 0;
  const client = getTursoClient(env);
  if (!client) return 0;

  try {
    await ensureTursoSchema(client, cachedSingletonKey);
    const nowIso = new Date(nowMs).toISOString();
    const stmts: Array<{ sql: string; args: InArgs }> = updates.map((u) => {
      const lat = Math.max(1, Math.min(9999, Math.round(u.latencyMs || 80)));
      return {
        sql: `UPDATE harvested_nodes
              SET status = 'active',
                  latency_ms = ?,
                  avg_latency_ms = ?,
                  health_score = MAX(COALESCE(health_score, 80), 85),
                  quality_score = MAX(COALESCE(quality_score, 80), 85),
                  consecutive_passes = MAX(COALESCE(consecutive_passes, 0), 1),
                  consecutive_failures = 0,
                  last_verified_at = ?,
                  last_online_at = ?,
                  last_checked_at = ?,
                  offline_since = NULL,
                  updated_at = ?
              WHERE id = ?`,
        args: [lat, lat, nowIso, nowIso, nowIso, nowIso, u.tursoId],
      };
    });

    if (typeof client.batch === 'function') {
      await client.batch(stmts, 'write');
    } else {
      for (const s of stmts) {
        await client.execute(s);
      }
    }
    return updates.length;
  } catch (err) {
    console.warn('[Sentra Turso Pending Promote Warning]', err instanceof Error ? err.message : err);
    return 0;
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
            1, 1, ?, 0,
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
          node.is_gaming_udp ? 1 : 0,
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
                allow_gaming = excluded.allow_gaming,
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

export interface TursoPurgeNodesSummary {
  ok: boolean;
  configured: boolean;
  deletedHarvestedNodes: number;
  deletedRunHistory: number;
  totalDeleted: number;
}

/**
 * Deletes all rows from `harvested_nodes` and `harvester_run_history` in Turso.
 * Used by authenticated `POST /admin/nodes/purge` to execute a clean full slate purge.
 */
export async function purgeAllNodesInTurso(
  env: TursoEnvLike | undefined | null
): Promise<TursoPurgeNodesSummary> {
  const client = getTursoClient(env);
  if (!client) {
    return {
      ok: false,
      configured: false,
      deletedHarvestedNodes: 0,
      deletedRunHistory: 0,
      totalDeleted: 0,
    };
  }

  try {
    await ensureTursoSchema(client, cachedSingletonKey);
    const [nodesCountRes, historyCountRes] = await Promise.all([
      client.execute({ sql: 'SELECT COUNT(*) AS cnt FROM harvested_nodes' }),
      client.execute({ sql: 'SELECT COUNT(*) AS cnt FROM harvester_run_history' }),
    ]);

    const nodesBefore = Number(
      ((nodesCountRes?.rows?.[0] as unknown as Record<string, unknown> | undefined)?.cnt ?? 0)
    );
    const historyBefore = Number(
      ((historyCountRes?.rows?.[0] as unknown as Record<string, unknown> | undefined)?.cnt ?? 0)
    );

    const deleteStmts = [
      { sql: 'DELETE FROM harvested_nodes' },
      { sql: 'DELETE FROM harvester_run_history' },
    ];
    if (typeof client.batch === 'function') {
      await client.batch(deleteStmts, 'write');
    } else {
      for (const stmt of deleteStmts) {
        await client.execute(stmt);
      }
    }

    const deletedHarvestedNodes = Number.isFinite(nodesBefore) ? Math.max(0, nodesBefore) : 0;
    const deletedRunHistory = Number.isFinite(historyBefore) ? Math.max(0, historyBefore) : 0;
    return {
      ok: true,
      configured: true,
      deletedHarvestedNodes,
      deletedRunHistory,
      totalDeleted: deletedHarvestedNodes + deletedRunHistory,
    };
  } catch (err) {
    console.warn('[Sentra Turso Full Purge Warning]', err instanceof Error ? err.message : err);
    return {
      ok: false,
      configured: true,
      deletedHarvestedNodes: 0,
      deletedRunHistory: 0,
      totalDeleted: 0,
    };
  }
}

export interface TursoIntelligenceSnapshotRow {
  id: number;
  version: string;
  etag: string;
  payload_json: string;
  source: string;
  iran_cidr_count: number;
  isp_count: number;
  game_count: number;
  updated_at: string;
}

export async function getLatestIntelligenceSnapshotFromTurso(
  env: TursoEnvLike | undefined | null
): Promise<TursoIntelligenceSnapshotRow | null> {
  const client = getTursoClient(env);
  if (!client) return null;

  try {
    await ensureTursoSchema(client, cachedSingletonKey);
    const res = await client.execute({
      sql: `SELECT id, version, etag, payload_json, source, iran_cidr_count, isp_count, game_count, updated_at
            FROM intelligence_snapshots
            ORDER BY updated_at DESC, id DESC
            LIMIT 1`,
    });
    const raw = res?.rows?.[0] as unknown as Record<string, unknown> | undefined;
    if (!raw || typeof raw.payload_json !== 'string' || !raw.payload_json.trim()) {
      return null;
    }
    return {
      id: Number(raw.id || 0),
      version: String(raw.version || ''),
      etag: String(raw.etag || ''),
      payload_json: String(raw.payload_json),
      source: String(raw.source || 'turso'),
      iran_cidr_count: Number(raw.iran_cidr_count || 0),
      isp_count: Number(raw.isp_count || 0),
      game_count: Number(raw.game_count || 0),
      updated_at: String(raw.updated_at || new Date().toISOString()),
    };
  } catch (err) {
    console.warn('[Sentra Turso Intelligence Read Fallback]', err instanceof Error ? err.message : err);
    return null;
  }
}

export async function upsertIntelligenceSnapshotInTurso(
  env: TursoEnvLike | undefined | null,
  input: {
    version: string;
    etag: string;
    payloadJson: string;
    source: string;
    iranCidrCount: number;
    ispCount: number;
    gameCount: number;
    updatedAt?: string;
  }
): Promise<boolean> {
  const client = getTursoClient(env);
  if (!client) return false;

  try {
    await ensureTursoSchema(client, cachedSingletonKey);
    const updatedAt = input.updatedAt || new Date().toISOString();
    await client.execute({
      sql: `INSERT INTO intelligence_snapshots (
              version, etag, payload_json, source, iran_cidr_count, isp_count, game_count, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(version) DO UPDATE SET
              etag = excluded.etag,
              payload_json = excluded.payload_json,
              source = excluded.source,
              iran_cidr_count = excluded.iran_cidr_count,
              isp_count = excluded.isp_count,
              game_count = excluded.game_count,
              updated_at = excluded.updated_at`,
      args: [
        input.version.slice(0, 64),
        input.etag.slice(0, 96),
        input.payloadJson,
        input.source.slice(0, 64),
        Math.max(0, Math.round(input.iranCidrCount)),
        Math.max(0, Math.round(input.ispCount)),
        Math.max(0, Math.round(input.gameCount)),
        updatedAt,
      ],
    });
    return true;
  } catch (err) {
    console.warn('[Sentra Turso Intelligence Write Warning]', err instanceof Error ? err.message : err);
    return false;
  }
}

export interface UpsertDomesticRelayInput {
  tag: string;
  protocol: string;
  server_address: string;
  server_port: number;
  config_json: string;
  compiled_outbound_json?: string | null;
  raw_link?: string | null;
  country_code?: string;
}

export async function upsertDomesticRelayInTurso(
  env: TursoEnvLike | undefined | null,
  input: UpsertDomesticRelayInput
): Promise<DomesticRelayRow | null> {
  const client = getTursoClient(env);
  if (!client) return null;

  try {
    await ensureTursoSchema(client, cachedSingletonKey);
    const country = (input.country_code || 'IR').trim().toUpperCase().slice(0, 4) || 'IR';
    const compiled = input.compiled_outbound_json ?? input.config_json;
    await client.execute({
      sql: `INSERT INTO domestic_relays (
              tag, protocol, server_address, server_port, config_json,
              compiled_outbound_json, raw_link, country_code, is_transit_only, is_active, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, 1, CURRENT_TIMESTAMP)
            ON CONFLICT(protocol, server_address, server_port) DO UPDATE SET
              tag = excluded.tag,
              config_json = excluded.config_json,
              compiled_outbound_json = excluded.compiled_outbound_json,
              raw_link = excluded.raw_link,
              country_code = excluded.country_code,
              is_transit_only = 1,
              is_active = 1,
              updated_at = CURRENT_TIMESTAMP`,
      args: [
        input.tag.slice(0, 80),
        input.protocol.toLowerCase().slice(0, 24),
        input.server_address.trim(),
        Math.max(1, Math.min(65535, Math.floor(input.server_port))),
        input.config_json,
        compiled,
        input.raw_link ?? null,
        country,
      ],
    });

    const rowRes = await client.execute({
      sql: `SELECT id, tag, protocol, server_address, server_port, config_json, compiled_outbound_json,
                   raw_link, country_code, is_transit_only, is_active, created_at, updated_at
            FROM domestic_relays
            WHERE protocol = ? AND server_address = ? AND server_port = ?
            LIMIT 1`,
      args: [
        input.protocol.toLowerCase().slice(0, 24),
        input.server_address.trim(),
        Math.max(1, Math.min(65535, Math.floor(input.server_port))),
      ],
    });
    const raw = rowRes?.rows?.[0] as unknown as Record<string, unknown> | undefined;
    if (!raw) return null;
    return {
      id: Number(raw.id || 0),
      tag: String(raw.tag || input.tag),
      protocol: String(raw.protocol || input.protocol),
      server_address: String(raw.server_address || input.server_address),
      server_port: Number(raw.server_port || input.server_port),
      config_json: String(raw.config_json || input.config_json),
      compiled_outbound_json:
        typeof raw.compiled_outbound_json === 'string' ? raw.compiled_outbound_json : compiled,
      raw_link: typeof raw.raw_link === 'string' ? raw.raw_link : input.raw_link ?? null,
      country_code: String(raw.country_code || country),
      is_transit_only: 1,
      is_active: Number(raw.is_active ?? 1),
      created_at: typeof raw.created_at === 'string' ? raw.created_at : undefined,
      updated_at: typeof raw.updated_at === 'string' ? raw.updated_at : undefined,
    };
  } catch (err) {
    console.warn('[Sentra Turso Domestic Relay Upsert Warning]', err instanceof Error ? err.message : err);
    return null;
  }
}

export async function listActiveDomesticRelaysFromTurso(
  env: TursoEnvLike | undefined | null,
  limit = 16
): Promise<DomesticRelayRow[]> {
  const client = getTursoClient(env);
  if (!client) return [];

  try {
    await ensureTursoSchema(client, cachedSingletonKey);
    const safeLimit = Math.max(1, Math.min(50, Math.floor(limit)));
    const res = await client.execute({
      sql: `SELECT id, tag, protocol, server_address, server_port, config_json, compiled_outbound_json,
                   raw_link, country_code, is_transit_only, is_active, created_at, updated_at
            FROM domestic_relays
            WHERE is_active = 1 AND is_transit_only = 1
            ORDER BY updated_at DESC, id DESC
            LIMIT ?`,
      args: [safeLimit],
    });
    const rows = Array.isArray(res?.rows) ? (res.rows as unknown as Array<Record<string, unknown>>) : [];
    return rows.map((raw) => ({
      id: Number(raw.id || 0),
      tag: String(raw.tag || 'Domestic Relay'),
      protocol: String(raw.protocol || 'vless'),
      server_address: String(raw.server_address || ''),
      server_port: Number(raw.server_port || 443),
      config_json: String(raw.config_json || '{}'),
      compiled_outbound_json:
        typeof raw.compiled_outbound_json === 'string' ? raw.compiled_outbound_json : null,
      raw_link: typeof raw.raw_link === 'string' ? raw.raw_link : null,
      country_code: String(raw.country_code || 'IR'),
      is_transit_only: Number(raw.is_transit_only ?? 1),
      is_active: Number(raw.is_active ?? 1),
      created_at: typeof raw.created_at === 'string' ? raw.created_at : undefined,
      updated_at: typeof raw.updated_at === 'string' ? raw.updated_at : undefined,
    }));
  } catch (err) {
    console.warn('[Sentra Turso Domestic Relay List Warning]', err instanceof Error ? err.message : err);
    return [];
  }
}

export async function deleteDomesticRelayInTurso(
  env: TursoEnvLike | undefined | null,
  relayId: number
): Promise<boolean> {
  const client = getTursoClient(env);
  if (!client || !Number.isSafeInteger(relayId) || relayId <= 0) return false;
  try {
    await ensureTursoSchema(client, cachedSingletonKey);
    const res = await client.execute({
      sql: 'DELETE FROM domestic_relays WHERE id = ?',
      args: [relayId],
    });
    return Number(res?.rowsAffected ?? 0) > 0;
  } catch {
    return false;
  }
}

export const TURSO_SETTING_HARVESTER_NODES_ENABLED = 'harvester_nodes_enabled';

export async function getAppSettingFromTurso(
  env: TursoEnvLike | undefined | null,
  key: string
): Promise<string | null> {
  const client = getTursoClient(env);
  if (!client || !key.trim()) return null;
  try {
    await ensureTursoSchema(client, cachedSingletonKey);
  } catch {
    // Non-fatal on read-only tokens
  }
  try {
    const res = await client.execute({
      sql: `SELECT value FROM app_settings WHERE key = ? LIMIT 1`,
      args: [key.trim()],
    });
    const row = res?.rows?.[0] as unknown as Record<string, unknown> | undefined;
    const val = row?.value;
    return typeof val === 'string' ? val : null;
  } catch {
    return null;
  }
}




