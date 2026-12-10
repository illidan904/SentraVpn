import {
  IRAN_ISP_PROFILES,
  buildAdaptiveUnknownIspProfile,
  getIranIspById,
  matchIranIsp,
  resolveCanonicalGamingDnsId,
  type IranIspProfile,
} from '../../shared/iranIsps.js';
import { ensureSchemaColumns } from './supportSessions.ts';
import {
  dispatchTursoBackgroundWrite,
  isTursoConfigured,
  logGamingTelemetryToTurso,
} from './turso.ts';
import type { Env } from './types.ts';
import { checkUpstashRateLimit, upstashDel, upstashGetJson, upstashSetJson } from './upstash.ts';
import { extractClientIp } from './workerCache.ts';

const ISP_TELEMETRY_CACHE_TTL_SEC = 180;
const GAMING_TELEMETRY_RATE_LIMIT_MAX = 30;
const GAMING_TELEMETRY_RATE_LIMIT_WINDOW_SEC = 3600;

interface CfNetworkMetadata {
  asn?: number | string;
  asOrganization?: string;
  country?: string;
}

interface TelemetryRecommendationRow {
  dns_id: string;
  avg_ping_ms: number;
  success_count: number;
  updated_at?: string;
}

function ispJsonResponse(data: unknown, status = 200, extraHeaders?: Record<string, string>): Response {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store, no-cache, must-revalidate',
      'X-Content-Type-Options': 'nosniff',
      ...(extraHeaders || {}),
    },
  });
}

function isMissingTelemetryTableError(err: unknown): boolean {
  const msg = (err instanceof Error ? err.message : String(err || '')).toLowerCase();
  return msg.includes('no such table') || msg.includes('no such column');
}

export function detectRequestIsp(
  request: Request,
  ispIdOverride?: string | null
): {
  profile: IranIspProfile | null;
  matchedBy: 'override' | 'asn' | 'org' | 'none';
  asn: number | null;
  rawOrg: string | null;
  country: string;
} {
  const cf = (request as Request & { cf?: CfNetworkMetadata }).cf;
  const rawAsn = cf?.asn !== undefined && cf?.asn !== null ? Number(cf.asn) : NaN;
  const asn = Number.isInteger(rawAsn) && rawAsn > 0 ? rawAsn : null;
  const rawOrg =
    typeof cf?.asOrganization === 'string' && cf.asOrganization.trim().length > 0
      ? cf.asOrganization.trim()
      : null;
  const country =
    typeof cf?.country === 'string' && cf.country.trim().length > 0
      ? cf.country.trim().toUpperCase().slice(0, 8)
      : typeof request.headers.get('CF-IPCountry') === 'string' &&
          request.headers.get('CF-IPCountry')!.trim().length > 0
        ? request.headers.get('CF-IPCountry')!.trim().toUpperCase().slice(0, 8)
        : 'XX';

  const override = getIranIspById(ispIdOverride);
  if (override) {
    return {
      profile: override,
      matchedBy: 'override',
      asn,
      rawOrg,
      country,
    };
  }

  const matched = matchIranIsp({
    asn,
    asOrganization: rawOrg,
  });

  return {
    profile: matched.profile,
    matchedBy: matched.matchedBy,
    asn: matched.asn ?? asn,
    rawOrg,
    country,
  };
}

export function serializeIspProfileSummary(
  detection: ReturnType<typeof detectRequestIsp>
): Record<string, unknown> | null {
  if (!detection.profile) return null;
  return {
    id: detection.profile.id,
    name_en: detection.profile.nameEn,
    name_fa: detection.profile.nameFa,
    type: detection.profile.type,
    network_type: detection.profile.networkType,
    mtu: detection.profile.mtu,
    dpi_profile: detection.profile.dpiProfile,
    asn: detection.asn,
    matched_by: detection.matchedBy,
    is_adaptive_fallback: Boolean(detection.profile.isAdaptiveFallback),
    tuning: detection.profile.tuning,
    recommended_dns: detection.profile.recommendedDns,
  };
}

function normalizeGameId(raw: unknown): string {
  const clean = String(raw || 'all')
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9_-]/g, '');
  return clean.slice(0, 32) || 'all';
}

function normalizeDnsId(raw: unknown): string | null {
  const clean = String(raw || '').trim();
  if (!clean || clean.length > 64 || !/^[a-zA-Z0-9_.-]+$/.test(clean)) {
    return null;
  }
  return resolveCanonicalGamingDnsId(clean);
}

/**
 * GET /api/network/isp
 * Inspects `request.cf?.asn` and `request.cf?.asOrganization` (with optional `?isp_id=` override
 * and `?game_id=`) to identify the user's Iranian ISP across all 20 operators and merge
 * crowdsourced D1 latency telemetry with curated ISP presets.
 */
export async function handleNetworkIspRequest(
  request: Request,
  url: URL,
  env: Env
): Promise<Response> {
  const overrideId = url.searchParams.get('isp_id') || url.searchParams.get('isp');
  const gameId = normalizeGameId(url.searchParams.get('game_id') || 'all');
  const detected = detectRequestIsp(request, overrideId);

  const isAdaptiveFallback = !detected.profile;
  const profile: IranIspProfile =
    detected.profile ||
    buildAdaptiveUnknownIspProfile({
      asn: detected.asn,
      asOrganization: detected.rawOrg,
    });
  const matchedBy = isAdaptiveFallback ? 'adaptive_fallback' : detected.matchedBy;
  const ispName = profile.nameEn || detected.rawOrg || 'Adaptive Network Profile';
  const defaultDnsIds = profile.recommendedDns || ['radar-game', 'electro', 'shecan', 'cloudflare'];
  const ispCacheId = isAdaptiveFallback ? 'adaptive_unknown' : profile.id;
  const ispRedisKey = `cache:isp:${ispCacheId}`;

  let telemetryRows: TelemetryRecommendationRow[] = [];
  let cachedBucket: Record<string, TelemetryRecommendationRow[]> | null = null;
  let loadedFromUpstash = false;

  cachedBucket = await upstashGetJson<Record<string, TelemetryRecommendationRow[]>>(env, ispRedisKey);
  if (cachedBucket && Array.isArray(cachedBucket[gameId])) {
    telemetryRows = cachedBucket[gameId]!;
    loadedFromUpstash = true;
  }

  if (!loadedFromUpstash && env.DB) {
    try {
      const candidateNames = Array.from(
        new Set([profile?.nameEn, profile?.id, detected.rawOrg, ispName].filter(Boolean) as string[])
      );
      if (candidateNames.length > 0) {
        const placeholders = candidateNames.map(() => '?').join(', ');
        const res = await env.DB.prepare(
          `SELECT dns_id, ROUND(AVG(avg_ping_ms), 1) AS avg_ping_ms, SUM(success_count) AS success_count, MAX(updated_at) AS updated_at
           FROM gaming_isp_telemetry
           WHERE LOWER(isp_name) IN (${placeholders})
             AND (game_id = ? OR game_id = 'all')
           GROUP BY dns_id
           ORDER BY AVG(avg_ping_ms) ASC, SUM(success_count) DESC
           LIMIT 10`
        )
          .bind(...candidateNames.map((n) => n.toLowerCase()), gameId)
          .all<TelemetryRecommendationRow>();
        telemetryRows = res?.results || [];
        await upstashSetJson(
          env,
          ispRedisKey,
          { ...(cachedBucket || {}), [gameId]: telemetryRows },
          ISP_TELEMETRY_CACHE_TTL_SEC
        );
      }
    } catch (err) {
      if (!isMissingTelemetryTableError(err)) {
        console.warn('[Sentra Gaming ISP Read Warning]', err);
      }
      telemetryRows = [];
    }
  }

  const recommendations: Array<{
    dns_id: string;
    avg_ping_ms: number | null;
    success_count: number;
    source: 'crowdsourced' | 'curated_preset';
  }> = [];
  const seenDnsIds = new Set<string>();

  for (const row of telemetryRows) {
    const canonical = resolveCanonicalGamingDnsId(row.dns_id);
    if (!canonical || seenDnsIds.has(canonical)) continue;
    seenDnsIds.add(canonical);
    recommendations.push({
      dns_id: canonical,
      avg_ping_ms: Number.isFinite(Number(row.avg_ping_ms)) ? Number(row.avg_ping_ms) : null,
      success_count: Math.max(1, Math.round(Number(row.success_count) || 1)),
      source: 'crowdsourced',
    });
  }

  for (const presetId of defaultDnsIds) {
    const canonical = resolveCanonicalGamingDnsId(presetId);
    if (!canonical || seenDnsIds.has(canonical)) continue;
    seenDnsIds.add(canonical);
    recommendations.push({
      dns_id: canonical,
      avg_ping_ms: null,
      success_count: 0,
      source: 'curated_preset',
    });
  }

  return ispJsonResponse({
    success: true,
    id: profile.id,
    nameEn: profile.nameEn,
    nameFa: profile.nameFa,
    type: profile.type,
    network_type: profile.networkType,
    mtu: profile.mtu,
    is_adaptive_fallback: isAdaptiveFallback,
    isp_name: ispName,
    dpi_profile: profile.dpiProfile,
    asn: detected.asn,
    country: detected.country,
    raw_org: detected.rawOrg,
    matched_by: matchedBy,
    game_id: gameId,
    tuning: profile.tuning,
    recommendedDns: defaultDnsIds,
    recommended_dns: defaultDnsIds,
    recommended_dns_ids: defaultDnsIds,
    recommendations,
    available_isps: IRAN_ISP_PROFILES.map((p) => ({
      id: p.id,
      nameEn: p.nameEn,
      nameFa: p.nameFa,
      type: p.type,
      networkType: p.networkType,
      mtu: p.mtu,
      asns: p.asns,
    })),
  });
}

/**
 * POST /api/gaming/telemetry
 * Stores anonymous crowdsourced DNS benchmark latency per ISP & game (zero PII).
 */
export async function handleGamingTelemetryPost(
  request: Request,
  env: Env,
  ctx?: ExecutionContext
): Promise<Response> {
  const clientIp = extractClientIp(request);
  const rate = await checkUpstashRateLimit(env, {
    key: `rl:gaming:telemetry:${clientIp}`,
    maxRequests: GAMING_TELEMETRY_RATE_LIMIT_MAX,
    windowSeconds: GAMING_TELEMETRY_RATE_LIMIT_WINDOW_SEC,
  });
  if (!rate.allowed) {
    return ispJsonResponse(
      {
        success: false,
        code: 'RATE_LIMITED',
        error: 'Too many gaming telemetry submissions. Please wait before retrying.',
        retry_after_seconds: rate.retryAfterSec,
      },
      429,
      { 'Retry-After': String(rate.retryAfterSec) }
    );
  }

  let body: Record<string, unknown>;
  try {
    const raw = await request.text();
    if (!raw || raw.length > 2048) {
      return ispJsonResponse({ success: false, code: 'INVALID_BODY', error: 'Invalid payload size.' }, 400);
    }
    const parsed = JSON.parse(raw) as unknown;
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      return ispJsonResponse({ success: false, code: 'INVALID_BODY', error: 'Expected JSON object.' }, 400);
    }
    body = parsed as Record<string, unknown>;
  } catch {
    return ispJsonResponse({ success: false, code: 'INVALID_JSON', error: 'Malformed JSON body.' }, 400);
  }

  const rawIspName = String(body.isp_name || '')
    .replace(/[\r\n\t\x00-\x1f\x7f]/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
  const gameId = normalizeGameId(body.game_id || 'all');
  const dnsId = normalizeDnsId(body.dns_id);
  const pingNum = Number(body.ping_ms);

  if (!rawIspName || rawIspName.length > 64) {
    return ispJsonResponse({ success: false, code: 'INVALID_ISP_NAME', error: 'isp_name is required (max 64 chars).' }, 400);
  }
  if (!dnsId) {
    return ispJsonResponse({ success: false, code: 'INVALID_DNS_ID', error: 'dns_id is invalid.' }, 400);
  }
  if (!Number.isFinite(pingNum) || pingNum < 1 || pingNum > 2500) {
    return ispJsonResponse({ success: false, code: 'INVALID_PING_MS', error: 'ping_ms must be between 1 and 2500.' }, 400);
  }

  const cleanPing = Math.round(pingNum);
  const jitterNum = Number(body.jitter_ms);
  const packetLossNum = Number(body.packet_loss_pct);
  const detectedReqIsp = detectRequestIsp(request);
  const matchedPreset =
    getIranIspById(rawIspName) || matchIranIsp({ asOrganization: rawIspName }).profile;
  const canonicalIspName = matchedPreset?.nameEn || rawIspName;

  if (isTursoConfigured(env)) {
    // Offload high-write gaming telemetry asynchronously to Turso via ctx.waitUntil
    // so D1 write quota is preserved and user response latency is zero.
    dispatchTursoBackgroundWrite(ctx, () =>
      logGamingTelemetryToTurso(env, {
        ispId: matchedPreset?.id || rawIspName,
        ispName: canonicalIspName,
        ispAsn: matchedPreset?.asns?.[0] ?? detectedReqIsp.asn,
        gameId,
        dnsId,
        pingMs: cleanPing,
        jitterMs: Number.isFinite(jitterNum) ? jitterNum : undefined,
        packetLossPct: Number.isFinite(packetLossNum) ? packetLossNum : undefined,
        country: detectedReqIsp.country,
      })
    );
  } else {
    try {
      await env.DB.prepare(
        `INSERT INTO gaming_isp_telemetry (isp_name, game_id, dns_id, avg_ping_ms, success_count, updated_at)
         VALUES (?, ?, ?, ?, 1, CURRENT_TIMESTAMP)
         ON CONFLICT(isp_name, game_id, dns_id) DO UPDATE SET
           avg_ping_ms = ROUND((avg_ping_ms * success_count + excluded.avg_ping_ms) * 1.0 / (success_count + 1), 1),
           success_count = success_count + 1,
           updated_at = CURRENT_TIMESTAMP`
      )
        .bind(canonicalIspName, gameId, dnsId, cleanPing)
        .run();
    } catch (err) {
      if (isMissingTelemetryTableError(err)) {
        await ensureSchemaColumns(env.DB);
        await env.DB.prepare(
          `INSERT INTO gaming_isp_telemetry (isp_name, game_id, dns_id, avg_ping_ms, success_count, updated_at)
           VALUES (?, ?, ?, ?, 1, CURRENT_TIMESTAMP)
           ON CONFLICT(isp_name, game_id, dns_id) DO UPDATE SET
             avg_ping_ms = ROUND((avg_ping_ms * success_count + excluded.avg_ping_ms) * 1.0 / (success_count + 1), 1),
             success_count = success_count + 1,
             updated_at = CURRENT_TIMESTAMP`
        )
          .bind(canonicalIspName, gameId, dnsId, cleanPing)
          .run();
      } else {
        throw err;
      }
    }
  }

  const ispCacheKeys = Array.from(
    new Set([
      matchedPreset?.id ? `cache:isp:${matchedPreset.id}` : '',
      `cache:isp:${canonicalIspName.toLowerCase().replace(/[^a-z0-9_-]+/g, '_').slice(0, 48) || 'unknown'}`,
      `cache:isp:${rawIspName.toLowerCase().replace(/[^a-z0-9_-]+/g, '_').slice(0, 48) || 'unknown'}`,
    ].filter(Boolean))
  );
  await upstashDel(env, ...ispCacheKeys);

  return ispJsonResponse({
    success: true,
    isp_name: canonicalIspName,
    game_id: gameId,
    dns_id: dnsId,
    ping_ms: cleanPing,
  });
}
