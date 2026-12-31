/**
 * SentraVPN Independent AWS Failover Backend (`sentra-backup`)
 *
 * Pure, runtime-agnostic request handler designed for Supabase Edge Functions (Deno)
 * and direct unit testing under Node.js (`node --experimental-strip-types --test`).
 *
 * Capabilities:
 * - GET  /health                          -> Independent AWS liveness probe
 * - GET  /v1/intelligence                 -> Mirror-backed ISP/DNS/Gaming registry (10m RAM cache)
 * - POST /api/v1/gaming/telemetry         -> Direct Upstash REST write (`gaming:waze:<isp>:<game>:<mode>`)
 * - GET  /api/v1/gaming/recommendations   -> Direct Upstash REST read + composite Waze ranking
 * - GET  /api/v1/nodes/emergency          -> Read-only Turso HTTP `/v2/pipeline` top 20 healthy nodes (2m RAM cache)
 * - Restricted relay pass-through ONLY for `/api/v1/auth/*`, `/api/v1/client/*`,
 *   and `/api/v1/telemetry/usage` to `PRIMARY_WORKER_URL` over AWS backbone (10s timeout).
 *   Every other path returns HTTP 404 (never acts as an open proxy).
 */

export const DEFAULT_STATIC_EDGE_INTELLIGENCE_URL =
  'https://cdn.jsdelivr.net/gh/illidan904/SentraVpn@main/edge-static/v1/intelligence.json';
export const DEFAULT_PRIMARY_WORKER_URL = 'https://pol.cyberservice.sbs';

export const INTELLIGENCE_CACHE_TTL_MS = 10 * 60_000; // 10 minutes
export const EMERGENCY_NODES_CACHE_TTL_MS = 2 * 60_000; // 2 minutes
export const RELAY_TIMEOUT_MS = 10_000; // 10 seconds
export const UPSTREAM_TIMEOUT_MS = 8_000;

export const GAMING_WAZE_WINDOW_TTL_SEC = 1800; // 30 minutes rolling window (matches Worker)
const MAX_SAMPLES_PER_TARGET = 40;
const MAX_TARGETS_PER_BUCKET = 24;
const TELEMETRY_RL_MAX = 30;
const TELEMETRY_RL_WINDOW_MS = 60_000;

const RELAY_ALLOWED_PREFIXES = ['/api/v1/auth/', '/api/v1/client/'] as const;
const RELAY_ALLOWED_EXACT_PATHS = ['/api/v1/telemetry/usage'] as const;

const RELAY_ALLOWED_FORWARD_HEADERS = new Set([
  'accept',
  'authorization',
  'content-type',
  'if-none-match',
  'x-app-version',
  'x-client-version',
  'x-device-id',
  'x-device-name',
  'x-subscription-token',
  'x-supported-protocols',
]);

export type GamingTelemetryMode = 'dns' | 'wireguard';

export interface SupabaseBackupEnv {
  PRIMARY_WORKER_URL?: string;
  STATIC_EDGE_INTELLIGENCE_URL?: string;
  UPSTASH_REDIS_REST_URL?: string;
  UPSTASH_REDIS_REST_TOKEN?: string;
  TURSO_DATABASE_URL?: string;
  TURSO_AUTH_TOKEN?: string;
}

export interface BackupHandlerOptions {
  fetchImpl?: typeof fetch;
  nowMs?: () => number;
}

interface StoredTargetWindow {
  target_id: string;
  samples: Array<{
    ts: number;
    ping: number;
    jitter: number;
    loss: number;
    ok: boolean;
  }>;
}

interface StoredWazeBucket {
  updated_at: number;
  targets: Record<string, StoredTargetWindow>;
}

export interface RankedWazeTarget {
  target_id: string;
  sample_count: number;
  success_rate: number;
  median_ping_ms: number;
  avg_ping_ms: number;
  jitter_ms: number;
  packet_loss_pct: number;
  score: number;
  source: 'live_waze' | 'static_default';
}

interface CachedPayload {
  body: string;
  contentType: string;
  etag: string | null;
  expiresAtMs: number;
}

interface EmergencyNodeItem {
  id: string;
  tag: string;
  name: string;
  protocol: string;
  country_code: string;
  server_address: string;
  server_port: number;
  avg_latency_ms: number;
  jitter_ms: number;
  quality_score: number;
  outbound_json: Record<string, unknown> | null;
  raw_link: string | null;
}

let intelligenceCache: { url: string; entry: CachedPayload } | null = null;
let emergencyNodesCache: CachedPayload | null = null;
const memoryTelemetryBuckets = new Map<string, { expiresAtMs: number; bucket: StoredWazeBucket }>();
const telemetryRateLimitMap = new Map<string, { count: number; resetAtMs: number }>();

export function resetSupabaseBackupCachesForTests(): void {
  intelligenceCache = null;
  emergencyNodesCache = null;
  memoryTelemetryBuckets.clear();
  telemetryRateLimitMap.clear();
}

function isBlockedHostname(rawHost: string): boolean {
  const host = rawHost
    .trim()
    .toLowerCase()
    .replace(/^\[|\]$/g, '')
    .replace(/\.+$/, '');
  if (!host || host.length > 253 || !host.includes('.') || /\s/.test(host)) {
    return true;
  }
  if (
    host === 'localhost' ||
    host === '0.0.0.0' ||
    host === 'metadata.google.internal' ||
    host.endsWith('.localhost') ||
    host.endsWith('.local') ||
    host.endsWith('.internal') ||
    host.endsWith('.lan') ||
    host.endsWith('.localdomain') ||
    host.endsWith('.arpa')
  ) {
    return true;
  }
  const ipv4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(host);
  if (ipv4) {
    const octets = ipv4.slice(1).map((n) => Number(n));
    if (octets.some((o) => o < 0 || o > 255)) return true;
    const [a, b] = octets;
    if (a === 0 || a === 10 || a === 127) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
    if (a >= 224) return true;
  }
  return false;
}

export function validateSafeHttpsUrl(raw?: string | null): string | null {
  const trimmed = String(raw || '').trim();
  if (!trimmed || trimmed.length > 512) return null;
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== 'https:') return null;
    if (parsed.username || parsed.password) return null;
    if (isBlockedHostname(parsed.hostname)) return null;
    return parsed.toString();
  } catch {
    return null;
  }
}

function validateSafeHttpsOrigin(raw?: string | null): string | null {
  const valid = validateSafeHttpsUrl(raw);
  if (!valid) return null;
  try {
    return new URL(valid).origin.replace(/\/+$/, '');
  } catch {
    return null;
  }
}

/**
 * Strips Supabase function invocation prefixes (`/functions/v1/sentra-backup` or `/sentra-backup`)
 * so routes match the main Cloudflare Worker API exactly.
 */
export function normalizeBackupRoutePath(rawPathname: string): string {
  let path = String(rawPathname || '/').trim() || '/';
  if (path.startsWith('/functions/v1/sentra-backup')) {
    path = path.slice('/functions/v1/sentra-backup'.length);
  } else if (path === '/sentra-backup' || path.startsWith('/sentra-backup/')) {
    path = path.slice('/sentra-backup'.length);
  }
  if (!path.startsWith('/')) path = `/${path}`;
  return path.length > 1 ? path.replace(/\/+$/, '') : '/';
}

/**
 * Strict allowlist check for AWS relay pass-through.
 * Rejects path traversal attempts, encoded dots, backslashes, double slashes, and all admin/other routes.
 */
export function isRelayPathAllowed(pathname: string): boolean {
  if (!pathname || !pathname.startsWith('/') || pathname.length > 256) return false;
  const lower = pathname.toLowerCase();
  if (
    pathname.includes('..') ||
    pathname.includes('//') ||
    pathname.includes('\\') ||
    lower.includes('%2e') ||
    lower.includes('%2f') ||
    lower.includes('%5c')
  ) {
    return false;
  }
  if ((RELAY_ALLOWED_EXACT_PATHS as readonly string[]).includes(pathname)) {
    return true;
  }
  return RELAY_ALLOWED_PREFIXES.some((prefix) => pathname.startsWith(prefix));
}

function sanitizeTelemetryKey(raw: unknown, fallback = 'unknown'): string {
  const cleaned = String(raw || '')
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9_-]/g, '')
    .slice(0, 48);
  return cleaned || fallback;
}

export function buildWazeRedisKey(
  ispKey: string,
  gameId: string,
  mode: GamingTelemetryMode
): string {
  return `gaming:waze:${sanitizeTelemetryKey(ispKey)}:${sanitizeTelemetryKey(gameId, 'all')}:${mode}`;
}

function computeWazeQualityScore(params: {
  successRate: number;
  avgPingMs: number;
  jitterMs: number;
  packetLossPct: number;
}): number {
  const sr = Math.min(1, Math.max(0, Number(params.successRate) || 0));
  const ping = Math.max(0, Number(params.avgPingMs) || 0);
  const jitter = Math.max(0, Number(params.jitterMs) || 0);
  const loss = Math.min(100, Math.max(0, Number(params.packetLossPct) || 0));
  const raw = sr * 100 - ping * 0.4 - jitter * 1.5 - loss * 15;
  return Math.round(raw * 100) / 100;
}

function computeMedian(values: number[]): number {
  if (values.length === 0) return 0;
  const sorted = [...values].sort((a, b) => a - b);
  const mid = Math.floor(sorted.length / 2);
  if (sorted.length % 2 === 1) return sorted[mid]!;
  return Math.round(((sorted[mid - 1]! + sorted[mid]!) / 2) * 10) / 10;
}

function pruneBucketWindow(bucket: StoredWazeBucket, nowMs: number): StoredWazeBucket {
  const cutoff = nowMs - GAMING_WAZE_WINDOW_TTL_SEC * 1000;
  const nextTargets: Record<string, StoredTargetWindow> = {};
  for (const [tid, entry] of Object.entries(bucket.targets || {})) {
    const fresh = (entry.samples || [])
      .filter((s) => s.ts >= cutoff)
      .slice(-MAX_SAMPLES_PER_TARGET);
    if (fresh.length > 0) {
      nextTargets[tid] = { target_id: tid, samples: fresh };
    }
  }
  return { updated_at: nowMs, targets: nextTargets };
}

function rankWazeBucket(bucket: StoredWazeBucket | null): RankedWazeTarget[] {
  if (!bucket || !bucket.targets) return [];
  const ranked: RankedWazeTarget[] = [];
  for (const [targetId, entry] of Object.entries(bucket.targets)) {
    const samples = entry.samples || [];
    if (samples.length === 0) continue;
    const okCount = samples.filter((s) => s.ok).length;
    const successRate = okCount / samples.length;
    const pings = samples.map((s) => s.ping);
    const jitters = samples.map((s) => s.jitter);
    const losses = samples.map((s) => s.loss);
    const avgPing = Math.round((pings.reduce((a, b) => a + b, 0) / pings.length) * 10) / 10;
    const medianPing = computeMedian(pings);
    const avgJitter = Math.round((jitters.reduce((a, b) => a + b, 0) / jitters.length) * 10) / 10;
    const avgLoss = Math.round((losses.reduce((a, b) => a + b, 0) / losses.length) * 10) / 10;
    ranked.push({
      target_id: targetId,
      sample_count: samples.length,
      success_rate: Math.round(successRate * 1000) / 1000,
      median_ping_ms: medianPing,
      avg_ping_ms: avgPing,
      jitter_ms: avgJitter,
      packet_loss_pct: avgLoss,
      score: computeWazeQualityScore({
        successRate,
        avgPingMs: avgPing,
        jitterMs: avgJitter,
        packetLossPct: avgLoss,
      }),
      source: 'live_waze',
    });
  }
  return ranked.sort((a, b) => {
    if (b.score !== a.score) return b.score - a.score;
    return a.median_ping_ms - b.median_ping_ms;
  });
}

function buildCorsHeaders(request: Request, isRelayRoute: boolean): Record<string, string> {
  const origin = request.headers.get('Origin');
  const allowOrigin = isRelayRoute ? (origin && origin !== 'null' ? origin : '') : '*';
  const headers: Record<string, string> = {
    'Access-Control-Allow-Methods': 'GET, POST, PUT, PATCH, DELETE, OPTIONS',
    'Access-Control-Allow-Headers':
      'Authorization, Content-Type, Accept, If-None-Match, X-Sentra-Client, X-Client-Version, X-App-Version, X-Supported-Protocols, X-Subscription-Token, X-Device-Id, X-Device-Name',
    'Access-Control-Expose-Headers':
      'ETag, X-Sentra-Relay, X-Sentra-Backup-Provider, X-Sentra-Sub-Version, Retry-After',
  };
  if (allowOrigin) {
    headers['Access-Control-Allow-Origin'] = allowOrigin;
    if (isRelayRoute) {
      headers['Vary'] = 'Origin';
    }
  }
  return headers;
}

function jsonResponse(
  data: unknown,
  status: number,
  corsHeaders: Record<string, string>,
  extraHeaders?: Record<string, string>
): Response {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'X-Content-Type-Options': 'nosniff',
      'X-Sentra-Backup-Provider': 'supabase-edge',
      ...corsHeaders,
      ...(extraHeaders || {}),
    },
  });
}

async function fetchWithTimeout(
  fetchImpl: typeof fetch,
  url: string,
  init: RequestInit,
  timeoutMs: number
): Promise<Response> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await fetchImpl(url, { ...init, signal: controller.signal });
  } finally {
    clearTimeout(timer);
  }
}

async function upstashPipeline(
  env: SupabaseBackupEnv,
  fetchImpl: typeof fetch,
  commands: unknown[][]
): Promise<Array<{ result?: unknown; error?: string }> | null> {
  const base = validateSafeHttpsOrigin(env.UPSTASH_REDIS_REST_URL);
  const token = String(env.UPSTASH_REDIS_REST_TOKEN || '').trim();
  if (!base || !token) return null;

  try {
    const resp = await fetchWithTimeout(
      fetchImpl,
      `${base}/pipeline`,
      {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${token}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify(commands),
      },
      UPSTREAM_TIMEOUT_MS
    );
    if (!resp.ok) return null;
    const data = await resp.json();
    return Array.isArray(data) ? (data as Array<{ result?: unknown; error?: string }>) : null;
  } catch {
    return null;
  }
}

async function loadWazeBucket(
  env: SupabaseBackupEnv,
  fetchImpl: typeof fetch,
  redisKey: string,
  nowMs: number
): Promise<{ bucket: StoredWazeBucket | null; source: 'upstash' | 'memory' | 'none' }> {
  const res = await upstashPipeline(env, fetchImpl, [['GET', redisKey]]);
  const rawVal = res?.[0]?.result;
  if (typeof rawVal === 'string' && rawVal.trim()) {
    try {
      const parsed = JSON.parse(rawVal) as StoredWazeBucket;
      if (parsed && typeof parsed === 'object' && parsed.targets) {
        return { bucket: pruneBucketWindow(parsed, nowMs), source: 'upstash' };
      }
    } catch {
      // Ignore malformed Redis value
    }
  }
  const mem = memoryTelemetryBuckets.get(redisKey);
  if (mem && mem.expiresAtMs > nowMs) {
    return { bucket: pruneBucketWindow(mem.bucket, nowMs), source: 'memory' };
  }
  if (mem) memoryTelemetryBuckets.delete(redisKey);
  return { bucket: null, source: 'none' };
}

async function saveWazeBucket(
  env: SupabaseBackupEnv,
  fetchImpl: typeof fetch,
  redisKey: string,
  bucket: StoredWazeBucket,
  nowMs: number
): Promise<'upstash' | 'memory'> {
  const res = await upstashPipeline(env, fetchImpl, [
    ['SET', redisKey, JSON.stringify(bucket), 'EX', String(GAMING_WAZE_WINDOW_TTL_SEC)],
  ]);
  if (res && !res[0]?.error) {
    return 'upstash';
  }
  if (memoryTelemetryBuckets.size > 512) {
    for (const [k, v] of memoryTelemetryBuckets.entries()) {
      if (v.expiresAtMs <= nowMs) memoryTelemetryBuckets.delete(k);
    }
  }
  memoryTelemetryBuckets.set(redisKey, {
    expiresAtMs: nowMs + GAMING_WAZE_WINDOW_TTL_SEC * 1000,
    bucket,
  });
  return 'memory';
}

function checkTelemetryRateLimit(clientIp: string, nowMs: number): boolean {
  const key = clientIp || 'unknown';
  const entry = telemetryRateLimitMap.get(key);
  if (!entry || entry.resetAtMs <= nowMs) {
    if (telemetryRateLimitMap.size > 2048) {
      for (const [k, v] of telemetryRateLimitMap.entries()) {
        if (v.resetAtMs <= nowMs) telemetryRateLimitMap.delete(k);
      }
    }
    telemetryRateLimitMap.set(key, { count: 1, resetAtMs: nowMs + TELEMETRY_RL_WINDOW_MS });
    return true;
  }
  if (entry.count >= TELEMETRY_RL_MAX) return false;
  entry.count += 1;
  return true;
}

function normalizeTursoHttpUrl(raw?: string | null): string | null {
  const trimmed = String(raw || '').trim();
  if (!trimmed) return null;
  const httpCandidate = trimmed.toLowerCase().startsWith('libsql://')
    ? `https://${trimmed.slice('libsql://'.length)}`
    : trimmed;
  const origin = validateSafeHttpsOrigin(httpCandidate);
  return origin ? `${origin}/v2/pipeline` : null;
}

function hranaCellToValue(cell: { type?: string; value?: unknown } | undefined): unknown {
  if (!cell || cell.type === 'null') return null;
  if (cell.type === 'integer') {
    const n = Number(cell.value);
    return Number.isFinite(n) ? n : 0;
  }
  if (cell.type === 'float') {
    const n = Number(cell.value);
    return Number.isFinite(n) ? n : 0;
  }
  return cell.value ?? null;
}

async function handleGetIntelligence(
  env: SupabaseBackupEnv,
  fetchImpl: typeof fetch,
  nowMs: number,
  corsHeaders: Record<string, string>
): Promise<Response> {
  const mirrorUrl =
    validateSafeHttpsUrl(env.STATIC_EDGE_INTELLIGENCE_URL) ||
    DEFAULT_STATIC_EDGE_INTELLIGENCE_URL;

  if (
    intelligenceCache &&
    intelligenceCache.url === mirrorUrl &&
    intelligenceCache.entry.expiresAtMs > nowMs
  ) {
    return new Response(intelligenceCache.entry.body, {
      status: 200,
      headers: {
        'Content-Type': intelligenceCache.entry.contentType,
        'Cache-Control': 'public, max-age=600',
        'X-Content-Type-Options': 'nosniff',
        'X-Sentra-Backup-Provider': 'supabase-edge',
        'X-Sentra-Cache': 'HIT',
        ...(intelligenceCache.entry.etag ? { ETag: intelligenceCache.entry.etag } : {}),
        ...corsHeaders,
      },
    });
  }

  try {
    const resp = await fetchWithTimeout(
      fetchImpl,
      mirrorUrl,
      { method: 'GET', headers: { Accept: 'application/json' } },
      UPSTREAM_TIMEOUT_MS
    );
    if (!resp.ok) {
      throw new Error(`HTTP ${resp.status}`);
    }
    const text = await resp.text();
    // Validate JSON before caching
    const parsed = JSON.parse(text) as Record<string, unknown>;
    if (!parsed || typeof parsed !== 'object') {
      throw new Error('Invalid JSON payload');
    }
    const contentType = resp.headers.get('Content-Type') || 'application/json; charset=utf-8';
    const etag = resp.headers.get('ETag');
    intelligenceCache = {
      url: mirrorUrl,
      entry: {
        body: text,
        contentType,
        etag,
        expiresAtMs: nowMs + INTELLIGENCE_CACHE_TTL_MS,
      },
    };
    return new Response(text, {
      status: 200,
      headers: {
        'Content-Type': contentType,
        'Cache-Control': 'public, max-age=600',
        'X-Content-Type-Options': 'nosniff',
        'X-Sentra-Backup-Provider': 'supabase-edge',
        'X-Sentra-Cache': 'MISS',
        ...(etag ? { ETag: etag } : {}),
        ...corsHeaders,
      },
    });
  } catch {
    if (intelligenceCache && intelligenceCache.url === mirrorUrl) {
      return new Response(intelligenceCache.entry.body, {
        status: 200,
        headers: {
          'Content-Type': intelligenceCache.entry.contentType,
          'Cache-Control': 'public, max-age=120',
          'X-Content-Type-Options': 'nosniff',
          'X-Sentra-Backup-Provider': 'supabase-edge',
          'X-Sentra-Cache': 'STALE',
          ...corsHeaders,
        },
      });
    }
    return jsonResponse(
      { ok: false, error: 'Intelligence mirror unavailable.' },
      502,
      corsHeaders
    );
  }
}

async function handleGetEmergencyNodes(
  env: SupabaseBackupEnv,
  fetchImpl: typeof fetch,
  nowMs: number,
  corsHeaders: Record<string, string>
): Promise<Response> {
  if (emergencyNodesCache && emergencyNodesCache.expiresAtMs > nowMs) {
    return new Response(emergencyNodesCache.body, {
      status: 200,
      headers: {
        'Content-Type': emergencyNodesCache.contentType,
        'Cache-Control': 'public, max-age=120',
        'X-Content-Type-Options': 'nosniff',
        'X-Sentra-Backup-Provider': 'supabase-edge',
        'X-Sentra-Cache': 'HIT',
        ...corsHeaders,
      },
    });
  }

  const pipelineUrl = normalizeTursoHttpUrl(env.TURSO_DATABASE_URL);
  const tursoToken = String(env.TURSO_AUTH_TOKEN || '').trim();
  if (!pipelineUrl || !tursoToken) {
    return jsonResponse(
      { ok: false, code: 'TURSO_NOT_CONFIGURED', error: 'Emergency node database not configured.' },
      503,
      corsHeaders
    );
  }

  try {
    const resp = await fetchWithTimeout(
      fetchImpl,
      pipelineUrl,
      {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${tursoToken}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          requests: [
            {
              type: 'execute',
              stmt: {
                // Strictly read-only fixed SQL with zero interpolated user input.
                sql: `SELECT id, fingerprint_sha256, tag, display_name, protocol,
                             server_address, server_port, country_code,
                             avg_latency_ms, jitter_ms, quality_score,
                             compiled_outbound_json, config_json, raw_link
                      FROM harvested_nodes
                      WHERE LOWER(COALESCE(NULLIF(TRIM(status), ''), 'active')) = 'active'
                      ORDER BY quality_score DESC, avg_latency_ms ASC
                      LIMIT 20`,
              },
            },
            { type: 'close' },
          ],
        }),
      },
      UPSTREAM_TIMEOUT_MS
    );

    if (!resp.ok) {
      throw new Error(`Turso HTTP ${resp.status}`);
    }

    const hrana = (await resp.json()) as {
      results?: Array<{
        type?: string;
        response?: {
          result?: {
            cols?: Array<{ name?: string }>;
            rows?: Array<Array<{ type?: string; value?: unknown }>>;
          };
        };
      }>;
    };

    const resultObj = hrana.results?.[0]?.response?.result;
    const cols = resultObj?.cols || [];
    const rows = resultObj?.rows || [];
    const nodes: EmergencyNodeItem[] = [];

    for (let idx = 0; idx < rows.length; idx++) {
      const cells = rows[idx] || [];
      const rec: Record<string, unknown> = {};
      for (let c = 0; c < cols.length; c++) {
        const colName = cols[c]?.name;
        if (colName) rec[colName] = hranaCellToValue(cells[c]);
      }

      const rawOutbound = rec.compiled_outbound_json || rec.config_json;
      let outboundJson: Record<string, unknown> | null = null;
      if (typeof rawOutbound === 'string' && rawOutbound.trim()) {
        try {
          const parsed = JSON.parse(rawOutbound);
          if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
            outboundJson = parsed as Record<string, unknown>;
          }
        } catch {
          outboundJson = null;
        }
      }

      const server = String(rec.server_address || '').trim();
      const port = Number(rec.server_port || 0);
      if (!server || port < 1 || port > 65535) continue;

      const country = String(rec.country_code || 'XX').trim().toUpperCase().slice(0, 2) || 'XX';
      const tag = String(rec.tag || rec.display_name || `Emergency-${country}-${idx + 1}`).trim();
      nodes.push({
        id: String(rec.fingerprint_sha256 || rec.id || `turso-${idx + 1}`),
        tag,
        name: String(rec.display_name || tag),
        protocol: String(rec.protocol || outboundJson?.type || 'vless').toLowerCase(),
        country_code: country,
        server_address: server,
        server_port: port,
        avg_latency_ms: Math.max(0, Math.round(Number(rec.avg_latency_ms || 0))),
        jitter_ms: Math.max(0, Math.round(Number(rec.jitter_ms || 0))),
        quality_score: Number(rec.quality_score || 0),
        outbound_json: outboundJson,
        raw_link: typeof rec.raw_link === 'string' && rec.raw_link.trim() ? rec.raw_link.trim() : null,
      });
    }

    const payloadBody = JSON.stringify({
      ok: true,
      success: true,
      provider: 'supabase-edge',
      source: 'turso',
      count: nodes.length,
      updated_at: new Date(nowMs).toISOString(),
      nodes,
    });

    emergencyNodesCache = {
      body: payloadBody,
      contentType: 'application/json; charset=utf-8',
      etag: null,
      expiresAtMs: nowMs + EMERGENCY_NODES_CACHE_TTL_MS,
    };

    return new Response(payloadBody, {
      status: 200,
      headers: {
        'Content-Type': 'application/json; charset=utf-8',
        'Cache-Control': 'public, max-age=120',
        'X-Content-Type-Options': 'nosniff',
        'X-Sentra-Backup-Provider': 'supabase-edge',
        'X-Sentra-Cache': 'MISS',
        ...corsHeaders,
      },
    });
  } catch {
    if (emergencyNodesCache) {
      return new Response(emergencyNodesCache.body, {
        status: 200,
        headers: {
          'Content-Type': emergencyNodesCache.contentType,
          'Cache-Control': 'public, max-age=30',
          'X-Content-Type-Options': 'nosniff',
          'X-Sentra-Backup-Provider': 'supabase-edge',
          'X-Sentra-Cache': 'STALE',
          ...corsHeaders,
        },
      });
    }
    return jsonResponse(
      { ok: false, error: 'Failed to load emergency nodes.' },
      502,
      corsHeaders
    );
  }
}

async function handlePostGamingTelemetry(
  request: Request,
  env: SupabaseBackupEnv,
  fetchImpl: typeof fetch,
  nowMs: number,
  corsHeaders: Record<string, string>
): Promise<Response> {
  const clientIp =
    (request.headers.get('x-forwarded-for') || '').split(',')[0]?.trim() ||
    request.headers.get('cf-connecting-ip') ||
    'unknown';
  if (!checkTelemetryRateLimit(clientIp, nowMs)) {
    return jsonResponse(
      { success: false, code: 'RATE_LIMITED', error: 'Too many telemetry samples.' },
      429,
      corsHeaders,
      { 'Retry-After': '60' }
    );
  }

  let body: unknown;
  try {
    body = await request.json();
  } catch {
    return jsonResponse({ success: false, code: 'INVALID_JSON', error: 'Invalid JSON body.' }, 400, corsHeaders);
  }

  if (!body || typeof body !== 'object' || Array.isArray(body)) {
    return jsonResponse({ success: false, code: 'INVALID_PAYLOAD', error: 'Invalid payload.' }, 400, corsHeaders);
  }

  const obj = body as Record<string, unknown>;
  const modeRaw = String(obj.mode || '').trim().toLowerCase();
  const mode: GamingTelemetryMode | null =
    modeRaw === 'dns' || modeRaw === 'smart_dns' || modeRaw === 'auth_only'
      ? 'dns'
      : modeRaw === 'wireguard' || modeRaw === 'gaming_wireguard' || modeRaw === 'warp'
        ? 'wireguard'
        : null;
  if (!mode) {
    return jsonResponse({ success: false, code: 'INVALID_MODE', error: 'mode must be "dns" or "wireguard".' }, 400, corsHeaders);
  }

  const ispKey = sanitizeTelemetryKey(obj.isp_key ?? obj.isp, '');
  const gameId = sanitizeTelemetryKey(obj.game_id ?? obj.game, '');
  const targetId = sanitizeTelemetryKey(obj.target_id ?? obj.dns_id ?? obj.node_id, '');
  if (!ispKey || !gameId || !targetId) {
    return jsonResponse(
      { success: false, code: 'INVALID_PAYLOAD', error: 'isp_key, game_id, and target_id are required.' },
      400,
      corsHeaders
    );
  }

  const avgPing = Number(obj.avg_ping_ms ?? obj.ping_ms);
  const jitter = Number(obj.jitter_ms ?? 0);
  const loss = Number(obj.packet_loss_pct ?? obj.loss_pct ?? 0);
  if (
    !Number.isFinite(avgPing) ||
    avgPing < 0 ||
    avgPing > 5000 ||
    !Number.isFinite(jitter) ||
    jitter < 0 ||
    jitter > 2000 ||
    !Number.isFinite(loss) ||
    loss < 0 ||
    loss > 100
  ) {
    return jsonResponse(
      { success: false, code: 'INVALID_RANGE', error: 'Invalid ping, jitter, or packet_loss_pct range.' },
      400,
      corsHeaders
    );
  }

  const key = buildWazeRedisKey(ispKey, gameId, mode);
  const loaded = await loadWazeBucket(env, fetchImpl, key, nowMs);
  const bucket: StoredWazeBucket = loaded.bucket || { updated_at: nowMs, targets: {} };
  const existing = bucket.targets[targetId] || { target_id: targetId, samples: [] };
  existing.samples.push({
    ts: nowMs,
    ping: Math.round(avgPing * 10) / 10,
    jitter: Math.round(jitter * 10) / 10,
    loss: Math.round(loss * 10) / 10,
    ok: obj.success !== false,
  });
  existing.samples = existing.samples.slice(-MAX_SAMPLES_PER_TARGET);
  bucket.targets[targetId] = existing;

  const targetKeys = Object.keys(bucket.targets);
  if (targetKeys.length > MAX_TARGETS_PER_BUCKET) {
    const oldestKey = targetKeys.sort((a, b) => {
      const aLast = bucket.targets[a]?.samples.at(-1)?.ts ?? 0;
      const bLast = bucket.targets[b]?.samples.at(-1)?.ts ?? 0;
      return aLast - bLast;
    })[0];
    if (oldestKey) delete bucket.targets[oldestKey];
  }
  bucket.updated_at = nowMs;

  const storage = await saveWazeBucket(env, fetchImpl, key, bucket, nowMs);
  const rankings = rankWazeBucket(bucket);

  return jsonResponse(
    {
      success: true,
      storage,
      provider: 'supabase-edge',
      window_minutes: Math.round(GAMING_WAZE_WINDOW_TTL_SEC / 60),
      top_target: rankings[0] || null,
    },
    200,
    corsHeaders,
    { 'Cache-Control': 'no-store' }
  );
}

async function handleGetGamingRecommendations(
  url: URL,
  env: SupabaseBackupEnv,
  fetchImpl: typeof fetch,
  nowMs: number,
  corsHeaders: Record<string, string>
): Promise<Response> {
  const ispKey = sanitizeTelemetryKey(
    url.searchParams.get('isp') || url.searchParams.get('isp_key'),
    'adaptive_unknown'
  );
  const gameId = sanitizeTelemetryKey(
    url.searchParams.get('game') || url.searchParams.get('game_id'),
    'all'
  );
  const rawMode = (url.searchParams.get('mode') || '').trim().toLowerCase();
  const requestedMode: GamingTelemetryMode | 'all' =
    rawMode === 'wireguard' || rawMode === 'gaming_wireguard'
      ? 'wireguard'
      : rawMode === 'dns' || rawMode === 'smart_dns'
        ? 'dns'
        : 'all';

  const [dnsLoaded, wgLoaded] = await Promise.all([
    loadWazeBucket(env, fetchImpl, buildWazeRedisKey(ispKey, gameId, 'dns'), nowMs),
    loadWazeBucket(env, fetchImpl, buildWazeRedisKey(ispKey, gameId, 'wireguard'), nowMs),
  ]);

  const dnsRankings = rankWazeBucket(dnsLoaded.bucket);
  const wgRankings = rankWazeBucket(wgLoaded.bucket);
  const primaryList = requestedMode === 'wireguard' ? wgRankings : dnsRankings;

  const storage =
    dnsLoaded.source === 'upstash' || wgLoaded.source === 'upstash'
      ? 'upstash'
      : dnsLoaded.source === 'memory' || wgLoaded.source === 'memory'
        ? 'memory'
        : 'static_default';

  return jsonResponse(
    {
      success: true,
      ok: true,
      provider: 'supabase-edge',
      isp: ispKey,
      isp_key: ispKey,
      game: gameId,
      game_id: gameId,
      mode: requestedMode,
      window_minutes: Math.round(GAMING_WAZE_WINDOW_TTL_SEC / 60),
      storage,
      source: primaryList.length > 0 ? 'live_telemetry' : 'static_fallback',
      recommended_dns: dnsRankings[0] || null,
      recommended_wireguard: wgRankings[0] || null,
      recommended: primaryList.map((entry) => ({
        ...entry,
        id: entry.target_id,
        dns_id: entry.target_id,
        samples: entry.sample_count,
      })),
      dns_rankings: dnsRankings,
      wireguard_rankings: wgRankings,
    },
    200,
    corsHeaders,
    { 'Cache-Control': 'public, max-age=30' }
  );
}

async function handleAllowlistedRelay(
  request: Request,
  normalizedPath: string,
  search: string,
  env: SupabaseBackupEnv,
  fetchImpl: typeof fetch,
  corsHeaders: Record<string, string>
): Promise<Response> {
  const primaryOrigin =
    validateSafeHttpsOrigin(env.PRIMARY_WORKER_URL) || DEFAULT_PRIMARY_WORKER_URL;
  const targetUrl = `${primaryOrigin}${normalizedPath}${search}`;

  const forwardHeaders = new Headers();
  request.headers.forEach((value, key) => {
    const lower = key.toLowerCase();
    if (lower.startsWith('x-sentra-') || RELAY_ALLOWED_FORWARD_HEADERS.has(lower)) {
      if (lower !== 'x-sentra-relay') {
        forwardHeaders.set(key, value);
      }
    }
  });
  forwardHeaders.set('X-Sentra-Relay', 'supabase-edge');

  const method = request.method.toUpperCase();
  const hasBody = method !== 'GET' && method !== 'HEAD';
  const body = hasBody ? await request.arrayBuffer() : undefined;

  try {
    const upstreamResp = await fetchWithTimeout(
      fetchImpl,
      targetUrl,
      {
        method,
        headers: forwardHeaders,
        body,
        redirect: 'manual',
      },
      RELAY_TIMEOUT_MS
    );

    const outHeaders = new Headers();
    const copyHeaderNames = [
      'content-type',
      'cache-control',
      'etag',
      'retry-after',
      'x-sentra-sub-version',
      'x-sentra-cache',
    ];
    for (const h of copyHeaderNames) {
      const val = upstreamResp.headers.get(h);
      if (val) outHeaders.set(h, val);
    }
    outHeaders.set('X-Content-Type-Options', 'nosniff');
    outHeaders.set('X-Sentra-Relay', 'supabase-edge');
    outHeaders.set('X-Sentra-Backup-Provider', 'supabase-edge');
    for (const [k, v] of Object.entries(corsHeaders)) {
      outHeaders.set(k, v);
    }

    return new Response(method === 'HEAD' ? null : upstreamResp.body, {
      status: upstreamResp.status,
      headers: outHeaders,
    });
  } catch (err) {
    const isAbort = err instanceof Error && err.name === 'AbortError';
    return jsonResponse(
      {
        ok: false,
        code: isAbort ? 'RELAY_TIMEOUT' : 'RELAY_UPSTREAM_UNREACHABLE',
        error: isAbort
          ? 'Primary backend relay timed out.'
          : 'Primary backend is temporarily unreachable via AWS relay.',
      },
      isAbort ? 504 : 502,
      corsHeaders
    );
  }
}

export async function handleSupabaseBackupRequest(
  request: Request,
  env: SupabaseBackupEnv = {},
  options: BackupHandlerOptions = {}
): Promise<Response> {
  const fetchImpl = options.fetchImpl || globalThis.fetch;
  const nowMs = (options.nowMs || Date.now)();
  const url = new URL(request.url);
  const path = normalizeBackupRoutePath(url.pathname);
  const method = request.method.toUpperCase();
  const isRelay = isRelayPathAllowed(path);
  const corsHeaders = buildCorsHeaders(request, isRelay);

  if (method === 'OPTIONS') {
    return new Response(null, { status: 204, headers: corsHeaders });
  }

  if (method === 'GET' && (path === '/health' || path === '/api/v1/health')) {
    return jsonResponse(
      { ok: true, provider: 'supabase-edge', ts: new Date(nowMs).toISOString() },
      200,
      corsHeaders,
      { 'Cache-Control': 'no-store' }
    );
  }

  if (method === 'GET' && (path === '/v1/intelligence' || path === '/api/v1/intelligence')) {
    return await handleGetIntelligence(env, fetchImpl, nowMs, corsHeaders);
  }

  if (method === 'GET' && path === '/api/v1/nodes/emergency') {
    return await handleGetEmergencyNodes(env, fetchImpl, nowMs, corsHeaders);
  }

  if (method === 'POST' && path === '/api/v1/gaming/telemetry') {
    return await handlePostGamingTelemetry(request, env, fetchImpl, nowMs, corsHeaders);
  }

  if (method === 'GET' && path === '/api/v1/gaming/recommendations') {
    return await handleGetGamingRecommendations(url, env, fetchImpl, nowMs, corsHeaders);
  }

  if (isRelay) {
    return await handleAllowlistedRelay(request, path, url.search, env, fetchImpl, corsHeaders);
  }

  return jsonResponse(
    { ok: false, code: 'NOT_FOUND', error: 'Endpoint not available on sentra-backup.' },
    404,
    corsHeaders
  );
}
