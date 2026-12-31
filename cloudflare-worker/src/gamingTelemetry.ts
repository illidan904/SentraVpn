import {
  GAMING_ANTI_SANCTION_DNS_REGISTRY,
} from '../../shared/intelligenceCatalog.js';
import { getIranIspById } from '../../shared/iranIsps.js';
import {
  checkUpstashRateLimit,
  upstashGetJson,
  upstashSetJson,
} from './upstash.ts';
import type { Env } from './types.ts';

export const GAMING_WAZE_WINDOW_TTL_SEC = 1800; // 30-minute rolling window
const MAX_SAMPLES_PER_TARGET = 40;
const MAX_TARGETS_PER_BUCKET = 24;
const TELEMETRY_RATE_LIMIT_MAX = 30;
const TELEMETRY_RATE_LIMIT_WINDOW_SEC = 60;

export type GamingTelemetryMode = 'dns' | 'wireguard';

export interface GamingTelemetrySubmission {
  isp_key: string;
  game_id: string;
  mode: GamingTelemetryMode;
  target_id: string;
  avg_ping_ms: number;
  jitter_ms: number;
  packet_loss_pct: number;
  success: boolean;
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

export interface GamingWazeRecommendationResponse {
  success: true;
  ok: true;
  isp: string;
  isp_key: string;
  isp_name_fa: string;
  game: string;
  game_id: string;
  mode?: GamingTelemetryMode | 'all';
  window_minutes: number;
  storage: 'upstash' | 'memory' | 'static_default';
  source: 'live_telemetry' | 'static_fallback';
  recommended_dns: RankedWazeTarget | null;
  recommended_wireguard: RankedWazeTarget | null;
  recommended: Array<
    RankedWazeTarget & {
      id: string;
      dns_id: string;
      samples: number;
    }
  >;
  dns_rankings: RankedWazeTarget[];
  wireguard_rankings: RankedWazeTarget[];
}

const memoryWazeBuckets = new Map<string, { expiresAtMs: number; bucket: StoredWazeBucket }>();

export function resetGamingTelemetryMemoryForTests(): void {
  memoryWazeBuckets.clear();
}

export function sanitizeTelemetryKey(raw: unknown, fallback = 'unknown'): string {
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

/**
 * Composite Waze quality score:
 *   score = success_rate * 100 - avg_ping_ms * 0.4 - jitter_ms * 1.5 - packet_loss_pct * 15
 */
export function computeWazeQualityScore(params: {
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
    const fresh = (entry.samples || []).filter((s) => s.ts >= cutoff).slice(-MAX_SAMPLES_PER_TARGET);
    if (fresh.length > 0) {
      nextTargets[tid] = { target_id: tid, samples: fresh };
    }
  }
  return { updated_at: nowMs, targets: nextTargets };
}

async function loadBucket(
  env: Env,
  redisKey: string,
  nowMs: number
): Promise<{ bucket: StoredWazeBucket | null; source: 'upstash' | 'memory' | 'none' }> {
  const fromRedis = await upstashGetJson<StoredWazeBucket>(env, redisKey);
  if (fromRedis && typeof fromRedis === 'object' && fromRedis.targets) {
    return { bucket: pruneBucketWindow(fromRedis, nowMs), source: 'upstash' };
  }
  const mem = memoryWazeBuckets.get(redisKey);
  if (mem && mem.expiresAtMs > nowMs) {
    return { bucket: pruneBucketWindow(mem.bucket, nowMs), source: 'memory' };
  }
  if (mem) {
    memoryWazeBuckets.delete(redisKey);
  }
  return { bucket: null, source: 'none' };
}

async function saveBucket(
  env: Env,
  redisKey: string,
  bucket: StoredWazeBucket,
  nowMs: number
): Promise<'upstash' | 'memory'> {
  const wroteRedis = await upstashSetJson(env, redisKey, bucket, GAMING_WAZE_WINDOW_TTL_SEC);
  if (wroteRedis) {
    return 'upstash';
  }
  if (memoryWazeBuckets.size > 512) {
    for (const [k, v] of memoryWazeBuckets.entries()) {
      if (v.expiresAtMs <= nowMs) memoryWazeBuckets.delete(k);
    }
  }
  memoryWazeBuckets.set(redisKey, {
    expiresAtMs: nowMs + GAMING_WAZE_WINDOW_TTL_SEC * 1000,
    bucket,
  });
  return 'memory';
}

export function rankWazeBucket(bucket: StoredWazeBucket | null): RankedWazeTarget[] {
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
    const score = computeWazeQualityScore({
      successRate,
      avgPingMs: avgPing,
      jitterMs: avgJitter,
      packetLossPct: avgLoss,
    });

    ranked.push({
      target_id: targetId,
      sample_count: samples.length,
      success_rate: Math.round(successRate * 1000) / 1000,
      median_ping_ms: medianPing,
      avg_ping_ms: avgPing,
      jitter_ms: avgJitter,
      packet_loss_pct: avgLoss,
      score,
      source: 'live_waze',
    });
  }

  return ranked.sort((a, b) => {
    if (b.score !== a.score) return b.score - a.score;
    return a.median_ping_ms - b.median_ping_ms;
  });
}

function buildStaticDnsFallback(ispKey: string): RankedWazeTarget[] {
  const isp = getIranIspById(ispKey);
  const normalizedIsp = (isp?.id || ispKey || '').toLowerCase();
  const preferredIps = new Set<string>(
    (isp?.recommendedDns || []).map((s: string) => String(s).trim())
  );
  const matched = GAMING_ANTI_SANCTION_DNS_REGISTRY.filter(
    (d) =>
      d.recommended_isps.includes(normalizedIsp) ||
      preferredIps.has(d.primary) ||
      preferredIps.has(d.secondary)
  );
  const matchedIds = new Set(matched.map((d) => d.id));
  const ordered = [
    ...matched,
    ...GAMING_ANTI_SANCTION_DNS_REGISTRY.filter((d) => !matchedIds.has(d.id)),
  ].slice(0, 4);

  return ordered.map((d, idx) => ({
    target_id: d.id,
    sample_count: 0,
    success_rate: 1,
    median_ping_ms: 28 + idx * 8,
    avg_ping_ms: 28 + idx * 8,
    jitter_ms: 3 + idx,
    packet_loss_pct: 0,
    score: computeWazeQualityScore({
      successRate: 1,
      avgPingMs: 28 + idx * 8,
      jitterMs: 3 + idx,
      packetLossPct: 0,
    }),
    source: 'static_default',
  }));
}

function buildStaticWireguardFallback(ispKey: string): RankedWazeTarget[] {
  const isp = getIranIspById(ispKey);
  const isMobile = isp?.type === 'mobile' || isp?.type === 'wireless';
  const routes = isMobile
    ? [
        { id: 'wg-ae-dubai', ping: 54, jitter: 5 },
        { id: 'wg-de-frankfurt', ping: 84, jitter: 6 },
      ]
    : [
        { id: 'wg-de-frankfurt', ping: 68, jitter: 4 },
        { id: 'wg-ae-dubai', ping: 58, jitter: 4 },
      ];
  return routes.map((r) => ({
    target_id: r.id,
    sample_count: 0,
    success_rate: 1,
    median_ping_ms: r.ping,
    avg_ping_ms: r.ping,
    jitter_ms: r.jitter,
    packet_loss_pct: 0,
    score: computeWazeQualityScore({
      successRate: 1,
      avgPingMs: r.ping,
      jitterMs: r.jitter,
      packetLossPct: 0,
    }),
    source: 'static_default',
  }));
}

export function validateGamingTelemetryBody(
  raw: unknown
): { ok: true; value: GamingTelemetrySubmission } | { ok: false; error: string } {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return { ok: false, error: 'Invalid telemetry payload.' };
  }
  const obj = raw as Record<string, unknown>;
  const modeRaw = String(obj.mode || '').trim().toLowerCase();
  const normalizedMode: GamingTelemetryMode | null =
    modeRaw === 'dns' || modeRaw === 'smart_dns' || modeRaw === 'auth_only'
      ? 'dns'
      : modeRaw === 'wireguard' || modeRaw === 'gaming_wireguard' || modeRaw === 'warp'
        ? 'wireguard'
        : null;
  if (!normalizedMode) {
    return { ok: false, error: 'mode must be "dns" or "wireguard".' };
  }
  const ispKey = sanitizeTelemetryKey(obj.isp_key ?? obj.isp, '');
  const gameId = sanitizeTelemetryKey(obj.game_id ?? obj.game, '');
  const targetId = sanitizeTelemetryKey(obj.target_id ?? obj.dns_id ?? obj.node_id, '');
  if (!ispKey || !gameId || !targetId) {
    return { ok: false, error: 'isp_key, game_id, and target_id are required.' };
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
    return { ok: false, error: 'Invalid ping, jitter, or packet_loss_pct range.' };
  }

  return {
    ok: true,
    value: {
      isp_key: ispKey,
      game_id: gameId,
      mode: normalizedMode,
      target_id: targetId,
      avg_ping_ms: Math.round(avgPing * 10) / 10,
      jitter_ms: Math.round(jitter * 10) / 10,
      packet_loss_pct: Math.round(loss * 10) / 10,
      success: obj.success !== false,
    },
  };
}

export async function recordGamingTelemetrySample(
  env: Env,
  sample: GamingTelemetrySubmission,
  nowMs = Date.now()
): Promise<{ storage: 'upstash' | 'memory'; rankings: RankedWazeTarget[] }> {
  const key = buildWazeRedisKey(sample.isp_key, sample.game_id, sample.mode);
  const loaded = await loadBucket(env, key, nowMs);
  const bucket: StoredWazeBucket = loaded.bucket || { updated_at: nowMs, targets: {} };

  const existing = bucket.targets[sample.target_id] || {
    target_id: sample.target_id,
    samples: [],
  };
  existing.samples.push({
    ts: nowMs,
    ping: sample.avg_ping_ms,
    jitter: sample.jitter_ms,
    loss: sample.packet_loss_pct,
    ok: sample.success,
  });
  existing.samples = existing.samples.slice(-MAX_SAMPLES_PER_TARGET);
  bucket.targets[sample.target_id] = existing;

  // Bound total distinct targets per key to prevent Redis memory amplification
  const targetKeys = Object.keys(bucket.targets);
  if (targetKeys.length > MAX_TARGETS_PER_BUCKET) {
    const oldestKey = targetKeys
      .sort((a, b) => {
        const aLast = bucket.targets[a]?.samples.at(-1)?.ts ?? 0;
        const bLast = bucket.targets[b]?.samples.at(-1)?.ts ?? 0;
        return aLast - bLast;
      })[0];
    if (oldestKey) delete bucket.targets[oldestKey];
  }

  bucket.updated_at = nowMs;
  const storage = await saveBucket(env, key, bucket, nowMs);
  return { storage, rankings: rankWazeBucket(bucket) };
}

export async function getGamingWazeRecommendations(
  env: Env,
  ispKeyRaw: string,
  gameIdRaw: string,
  nowMs = Date.now(),
  requestedMode: GamingTelemetryMode | 'all' = 'all'
): Promise<GamingWazeRecommendationResponse> {
  const ispKey = sanitizeTelemetryKey(ispKeyRaw, 'adaptive_unknown');
  const gameId = sanitizeTelemetryKey(gameIdRaw, 'all');
  const ispProfile = getIranIspById(ispKey);
  const ispNameFa = ispProfile?.nameFa || ispKey;

  const [dnsLoaded, wgLoaded] = await Promise.all([
    loadBucket(env, buildWazeRedisKey(ispKey, gameId, 'dns'), nowMs),
    loadBucket(env, buildWazeRedisKey(ispKey, gameId, 'wireguard'), nowMs),
  ]);

  const liveDns = rankWazeBucket(dnsLoaded.bucket);
  const liveWg = rankWazeBucket(wgLoaded.bucket);

  const dnsRankings = liveDns.length > 0 ? liveDns : buildStaticDnsFallback(ispKey);
  const wgRankings = liveWg.length > 0 ? liveWg : buildStaticWireguardFallback(ispKey);

  const storage =
    dnsLoaded.source === 'upstash' || wgLoaded.source === 'upstash'
      ? 'upstash'
      : dnsLoaded.source === 'memory' || wgLoaded.source === 'memory'
        ? 'memory'
        : 'static_default';

  const primaryList = requestedMode === 'wireguard' ? wgRankings : dnsRankings;
  const hasLivePrimary =
    requestedMode === 'wireguard' ? liveWg.length > 0 : liveDns.length > 0;

  return {
    success: true,
    ok: true,
    isp: ispKey,
    isp_key: ispKey,
    isp_name_fa: ispNameFa,
    game: gameId,
    game_id: gameId,
    mode: requestedMode,
    window_minutes: Math.round(GAMING_WAZE_WINDOW_TTL_SEC / 60),
    storage,
    source: hasLivePrimary ? 'live_telemetry' : 'static_fallback',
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
  };
}

function telemetryJson(data: unknown, status = 200, extraHeaders?: Record<string, string>): Response {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store',
      'X-Content-Type-Options': 'nosniff',
      ...(extraHeaders || {}),
    },
  });
}

/**
 * POST /api/v1/gaming/telemetry — Anonymous, rate-limited crowdsourced gaming telemetry
 */
export async function handlePostGamingTelemetry(
  request: Request,
  env: Env,
  clientIp: string
): Promise<Response> {
  const rl = await checkUpstashRateLimit(env, {
    key: `rl:gaming:waze:${clientIp}`,
    maxRequests: TELEMETRY_RATE_LIMIT_MAX,
    windowSeconds: TELEMETRY_RATE_LIMIT_WINDOW_SEC,
  });
  if (!rl.allowed) {
    return telemetryJson(
      {
        success: false,
        code: 'RATE_LIMITED',
        error: 'Too many telemetry samples. Please retry shortly.',
      },
      429,
      { 'Retry-After': String(rl.retryAfterSec) }
    );
  }

  let body: unknown;
  try {
    body = await request.json();
  } catch {
    return telemetryJson({ success: false, code: 'INVALID_JSON', error: 'Invalid JSON body.' }, 400);
  }

  const parsed = validateGamingTelemetryBody(body);
  if (!parsed.ok) {
    return telemetryJson({ success: false, code: 'INVALID_PAYLOAD', error: parsed.error }, 400);
  }

  const saved = await recordGamingTelemetrySample(env, parsed.value);
  return telemetryJson({
    success: true,
    storage: saved.storage,
    window_minutes: Math.round(GAMING_WAZE_WINDOW_TTL_SEC / 60),
    top_target: saved.rankings[0] || null,
  });
}

/**
 * GET /api/v1/gaming/recommendations?isp=<isp_key>&game=<game_id>
 */
export async function handleGetGamingRecommendations(
  url: URL,
  env: Env
): Promise<Response> {
  const isp = url.searchParams.get('isp') || url.searchParams.get('isp_key') || 'adaptive_unknown';
  const game = url.searchParams.get('game') || url.searchParams.get('game_id') || 'all';
  const rawMode = (url.searchParams.get('mode') || '').trim().toLowerCase();
  const mode: GamingTelemetryMode | 'all' =
    rawMode === 'wireguard' || rawMode === 'gaming_wireguard'
      ? 'wireguard'
      : rawMode === 'dns' || rawMode === 'smart_dns'
        ? 'dns'
        : 'all';
  const report = await getGamingWazeRecommendations(env, isp, game, Date.now(), mode);
  return telemetryJson(report, 200, { 'Cache-Control': 'public, max-age=30' });
}
