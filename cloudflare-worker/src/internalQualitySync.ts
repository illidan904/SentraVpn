import {
  computeOutboundFingerprint,
  validateSingboxOutbound,
  type SingboxOutboundConfig,
} from './outboundAnalyzer.ts';
import { formatBrandedDisplayName, sanitizeDisplayName } from './nodeRenamer.ts';
import { constantTimeEquals, extractBearerOrHeaderSecret } from './security.ts';
import { ensureSchemaColumns } from './supportSessions.ts';
import { executeD1Batch, invalidateNodesCache } from './workerCache.ts';
import { invalidateActiveNodesKvCache } from './kvCache.ts';
import { invalidateEdgeNodesCache } from './edgeCache.ts';
import { flushNodeAndSubCachesUpstash } from './upstash.ts';
import { logTelemetryToTurso } from './tursoClient.ts';
import { reportWorkerError } from './errorReporter.ts';
import type {
  DonatedOutboundRow,
  Env,
  InternalQualitySyncNode,
  InternalQualitySyncPayload,
  SubscriptionSourceRow,
} from './types.ts';

const MAX_CANDIDATES_LIMIT = 400;
const MAX_SUB_SOURCES_LIMIT = 100;
const MAX_SYNC_INPUT_NODES = 400;
const MAX_PER_COUNTRY_CAP = 5;

const COUNTRY_ENGLISH_NAMES: Record<string, string> = {
  DE: 'Germany',
  NL: 'Netherlands',
  FI: 'Finland',
  US: 'United States',
  GB: 'United Kingdom',
  FR: 'France',
  TR: 'Turkey',
  SG: 'Singapore',
  AE: 'UAE',
  SE: 'Sweden',
  CH: 'Switzerland',
  CA: 'Canada',
  JP: 'Japan',
  PL: 'Poland',
  AT: 'Austria',
  BE: 'Belgium',
  BG: 'Bulgaria',
  CZ: 'Czechia',
  DK: 'Denmark',
  EE: 'Estonia',
  ES: 'Spain',
  GR: 'Greece',
  HK: 'Hong Kong',
  HU: 'Hungary',
  IE: 'Ireland',
  IL: 'Israel',
  IN: 'India',
  IT: 'Italy',
  KR: 'South Korea',
  LT: 'Lithuania',
  LU: 'Luxembourg',
  LV: 'Latvia',
  MD: 'Moldova',
  NO: 'Norway',
  PT: 'Portugal',
  RO: 'Romania',
  RS: 'Serbia',
  RU: 'Russia',
  SK: 'Slovakia',
  TW: 'Taiwan',
  UA: 'Ukraine',
  AU: 'Australia',
  BR: 'Brazil',
  XX: 'Global',
};

const COUNTRY_DISPLAY_FA: Record<string, string> = {
  DE: 'آلمان 🇩🇪',
  NL: 'هلند 🇳🇱',
  FI: 'فنلاند 🇫🇮',
  US: 'آمریکا 🇺🇸',
  GB: 'انگلستان 🇬🇧',
  FR: 'فرانسه 🇫🇷',
  TR: 'ترکیه 🇹🇷',
  SG: 'سنگاپور 🇸🇬',
  AE: 'امارات 🇦🇪',
  SE: 'سوئد 🇸🇪',
  CH: 'سوئیس 🇨🇭',
  CA: 'کانادا 🇨🇦',
  JP: 'ژاپن 🇯🇵',
  PL: 'لهستان 🇵🇱',
  AT: 'اتریش 🇦🇹',
  ES: 'اسپانیا 🇪🇸',
  IT: 'ایتالیا 🇮🇹',
  RO: 'رومانی 🇷🇴',
  HK: 'هنگ‌کنگ 🇭🇰',
  KR: 'کره جنوبی 🇰🇷',
  NO: 'نروژ 🇳🇴',
  DK: 'دانمارک 🇩🇰',
  IE: 'ایرلند 🇮🇪',
  AU: 'استرالیا 🇦🇺',
  XX: 'جهانی 🌍',
};

function internalJsonResponse(data: unknown, status = 200): Response {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store, no-cache, must-revalidate',
      'X-Content-Type-Options': 'nosniff',
    },
  });
}

function isMissingSchemaElementError(err: unknown): boolean {
  const msg = (err instanceof Error ? err.message : String(err || '')).toLowerCase();
  return msg.includes('no such column') || msg.includes('no such table');
}

function normalizeCountryCode(raw: unknown): string {
  const clean = typeof raw === 'string' ? raw.trim().toUpperCase() : '';
  if (/^[A-Z]{2}$/.test(clean)) {
    return clean;
  }
  return 'XX';
}

function resolveCountryDisplayName(code: string): string {
  return COUNTRY_DISPLAY_FA[code] || COUNTRY_ENGLISH_NAMES[code] || code;
}

function sanitizeCleanName(raw: unknown, countryCode: string, rank: number): string {
  const fallbackBase = COUNTRY_ENGLISH_NAMES[countryCode] || countryCode;
  const fallback = `${fallbackBase} #${rank}`;
  if (typeof raw !== 'string') return fallback;
  const cleaned = raw.replace(/[\r\n\t\x00-\x1f\x7f]/g, ' ').replace(/\s+/g, ' ').trim();
  if (!cleaned || cleaned.length > 64) return fallback;
  return cleaned;
}

function computeQualityScores(latencyMs: number, jitterMs: number, geminiOk: boolean): {
  speedScore: number;
  healthScore: number;
} {
  const clampedLatency = Math.max(1, Math.min(15000, Math.round(latencyMs)));
  const clampedJitter = Math.max(0, Math.min(5000, Math.round(jitterMs)));
  const latencyScore = Math.max(10, Math.min(100, Math.round(100 - (clampedLatency - 80) / 25)));
  const jitterPenalty = Math.min(25, Math.round(clampedJitter / 25));
  const geminiBonus = geminiOk ? 5 : 0;
  const speedScore = Math.max(10, Math.min(100, latencyScore - jitterPenalty));
  const healthScore = Math.max(20, Math.min(100, speedScore + geminiBonus));
  return { speedScore, healthScore };
}

/**
 * Verifies Authorization: Bearer <QUALITY_SECRET> (also accepting X-Quality-Secret
 * and legacy QUALITY_ENGINE_SECRET) using constant-time SHA-256 comparison.
 */
export async function verifyInternalQualityAuth(
  request: Request,
  env: Env
): Promise<{ ok: true } | { ok: false; response: Response }> {
  const primarySecret = (env.QUALITY_SECRET || '').trim();
  const legacySecret = (env.QUALITY_ENGINE_SECRET || '').trim();
  if (!primarySecret && !legacySecret) {
    return {
      ok: false,
      response: internalJsonResponse(
        {
          ok: false,
          success: false,
          code: 'QUALITY_SECRET_UNCONFIGURED',
          error: 'QUALITY_SECRET is not configured on Worker.',
        },
        503
      ),
    };
  }

  const provided = extractBearerOrHeaderSecret(request, 'X-Quality-Secret');
  if (!provided) {
    return {
      ok: false,
      response: internalJsonResponse(
        {
          ok: false,
          success: false,
          code: 'UNAUTHORIZED_QUALITY_ENGINE',
          error: 'Missing Bearer token for internal Quality Engine endpoint.',
        },
        401
      ),
    };
  }

  let matched = false;
  if (primarySecret && (await constantTimeEquals(provided, primarySecret))) {
    matched = true;
  } else if (legacySecret && (await constantTimeEquals(provided, legacySecret))) {
    matched = true;
  }

  if (!matched) {
    return {
      ok: false,
      response: internalJsonResponse(
        {
          ok: false,
          success: false,
          code: 'UNAUTHORIZED_QUALITY_ENGINE',
          error: 'Invalid Bearer token for internal Quality Engine endpoint.',
        },
        401
      ),
    };
  }

  return { ok: true };
}

/**
 * GET /api/v1/internal/nodes/candidates
 * Returns raw/donated outbounds and active subscription links stored in D1
 * so the GitHub Actions Quality Engine can run real sing-box end-to-end checks.
 */
export async function handleInternalNodesCandidates(
  request: Request,
  env: Env,
  ctx?: ExecutionContext
): Promise<Response> {
  const auth = await verifyInternalQualityAuth(request, env);
  if (!auth.ok) return auth.response;

  try {
    await ensureSchemaColumns(env.DB);
    let candidateRows: DonatedOutboundRow[] = [];
    let subSourceRows: SubscriptionSourceRow[] = [];
    let schemaFallback = false;

    try {
      const [nodesRes, subsRes] = await executeD1Batch<Record<string, unknown>>(env.DB, [
        env.DB.prepare(
          `SELECT id, tag, label, protocol, server_address, server_port,
                  config_json, compiled_outbound_json, raw_link,
                  country_code, country_name, status, latency_ms, health_score,
                  is_official, assigned_tier, allocation_mode,
                  allow_web, allow_download, allow_gaming, allow_static_ip,
                  bypass_conditions, fingerprint_sha256, last_checked_at
           FROM donated_outbounds
           WHERE status IN ('active', 'inactive', 'pending', 'quarantined')
           ORDER BY is_official DESC, health_score DESC, id ASC
           LIMIT ?`
        ).bind(MAX_CANDIDATES_LIMIT),
        env.DB.prepare(
          `SELECT id, category, sub_url, tag, status, total_nodes, healthy_nodes, bypass_conditions, last_sync_at
           FROM subscription_sources
           WHERE status = 'active'
           ORDER BY id ASC
           LIMIT ?`
        ).bind(MAX_SUB_SOURCES_LIMIT),
      ]);
      candidateRows = ((nodesRes?.results || []) as unknown) as DonatedOutboundRow[];
      subSourceRows = ((subsRes?.results || []) as unknown) as SubscriptionSourceRow[];
    } catch (batchErr) {
      if (!isMissingSchemaElementError(batchErr)) {
        throw batchErr;
      }
      schemaFallback = true;
      const fallbackNodes = await env.DB.prepare(
        `SELECT id, tag, protocol, server_address, server_port, config_json, raw_link,
                country_code, status, latency_ms, health_score, is_official, fingerprint_sha256
         FROM donated_outbounds
         WHERE status IN ('active', 'inactive', 'pending', 'quarantined')
         ORDER BY id ASC
         LIMIT ?`
      )
        .bind(MAX_CANDIDATES_LIMIT)
        .all<Record<string, unknown>>();
      candidateRows = ((fallbackNodes?.results || []) as unknown) as DonatedOutboundRow[];

      try {
        const fallbackSubs = await env.DB.prepare(
          `SELECT id, category, sub_url, tag, total_nodes, healthy_nodes, last_sync_at
           FROM subscription_sources
           ORDER BY id ASC
           LIMIT ?`
        )
          .bind(MAX_SUB_SOURCES_LIMIT)
          .all<Record<string, unknown>>();
        subSourceRows = ((fallbackSubs?.results || []) as unknown) as SubscriptionSourceRow[];
      } catch (subErr) {
        if (!isMissingSchemaElementError(subErr)) throw subErr;
        subSourceRows = [];
      }
    }

    return internalJsonResponse({
      ok: true,
      success: true,
      schema_fallback: schemaFallback,
      fetched_at: new Date().toISOString(),
      counts: {
        candidates: candidateRows.length,
        subscription_sources: subSourceRows.length,
      },
      candidates: candidateRows.map((row) => ({
        id: row.id,
        tag: row.tag,
        label: row.label || null,
        protocol: row.protocol,
        server_address: row.server_address,
        server_port: Number(row.server_port),
        outbound_json: row.compiled_outbound_json || row.config_json,
        config_json: row.config_json,
        compiled_outbound_json: row.compiled_outbound_json || null,
        raw_link: row.raw_link || null,
        country_code: row.country_code || 'XX',
        country_name: row.country_name || 'جهانی 🌍',
        status: row.status,
        latency_ms: Number(row.latency_ms || 9999),
        health_score: Number(row.health_score || 0),
        is_official: Number(row.is_official || 0) === 1,
        assigned_tier: row.assigned_tier || 'web_browsing',
        allocation_mode: row.allocation_mode || 'auto',
        allow_web: row.allow_web ?? 1,
        allow_download: row.allow_download ?? 1,
        allow_gaming: row.allow_gaming ?? 0,
        allow_static_ip: row.allow_static_ip ?? 0,
        bypass_conditions: Number(row.bypass_conditions || 0) === 1,
        fingerprint_sha256: row.fingerprint_sha256 || null,
        last_checked_at: row.last_checked_at || null,
      })),
      subscription_sources: subSourceRows.map((src) => ({
        id: src.id,
        category: src.category,
        sub_url: src.sub_url,
        tag: src.tag || null,
        total_nodes: Number(src.total_nodes || 0),
        healthy_nodes: Number(src.healthy_nodes || 0),
        bypass_conditions: Number(src.bypass_conditions || 0) === 1,
        last_sync_at: src.last_sync_at || null,
      })),
    });
  } catch (err) {
    const errMessage = err instanceof Error ? err.message : String(err || 'Unknown D1 error');
    await reportWorkerError(env, ctx, {
      moduleOrFile: 'cloudflare-worker/src/internalQualitySync.ts',
      actionOrRoute: 'GET /api/v1/internal/nodes/candidates',
      error: err,
      context: { endpoint: '/api/v1/internal/nodes/candidates' },
    });
    return internalJsonResponse(
      { ok: false, success: false, error: errMessage },
      500
    );
  }
}

interface NormalizedSyncCandidate {
  candidateId: number | null;
  countryCode: string;
  countryName: string;
  rawCleanName: string | undefined;
  rawDisplayName: string | undefined;
  cleanName: string;
  displayName: string;
  latencyMs: number;
  jitterMs: number;
  speedMbps: number;
  speedScore: number;
  healthScore: number;
  geminiOk: boolean;
  tradingSafe: boolean;
  protocol: string;
  serverAddress: string;
  serverPort: number;
  outbound: SingboxOutboundConfig;
  rawOutboundJson: string;
  fingerprintSha256: string;
  rawLink: string | null;
  bypassConditions: boolean;
  checkedAt: string;
}

/**
 * POST /api/v1/internal/nodes/sync
 * Atomically updates the active D1 node pool with the top 5 fastest healthy nodes
 * per country verified by GitHub Actions, preserving original protocols without
 * forcing `mux`.
 */
export async function handleInternalNodesSync(
  request: Request,
  env: Env,
  ctx?: ExecutionContext
): Promise<Response> {
  const auth = await verifyInternalQualityAuth(request, env);
  if (!auth.ok) return auth.response;

  let payload: InternalQualitySyncPayload;
  try {
    payload = (await request.json()) as InternalQualitySyncPayload;
  } catch {
    return internalJsonResponse(
      { ok: false, success: false, code: 'INVALID_JSON', error: 'Invalid JSON request body.' },
      400
    );
  }

  if (!payload || !Array.isArray(payload.nodes)) {
    return internalJsonResponse(
      {
        ok: false,
        success: false,
        code: 'INVALID_PAYLOAD',
        error: 'Payload must contain a "nodes" array.',
      },
      400
    );
  }

  const maxPerCountry = Math.max(
    1,
    Math.min(MAX_PER_COUNTRY_CAP, Math.floor(Number(payload.max_per_country) || MAX_PER_COUNTRY_CAP))
  );
  const defaultCheckedAt =
    typeof payload.checked_at === 'string' && !Number.isNaN(Date.parse(payload.checked_at))
      ? new Date(payload.checked_at).toISOString()
      : new Date().toISOString();

  if (payload.nodes.length === 0 && !payload.allow_empty_sync) {
    return internalJsonResponse(
      {
        ok: false,
        success: false,
        code: 'EMPTY_SYNC_REJECTED',
        error:
          'No valid healthy nodes in sync payload. Existing D1 active pool preserved (pass allow_empty_sync: true to force deactivation).',
        rejected_count: 0,
        rejected_reasons: [],
      },
      400
    );
  }

  let existingRows: Array<{
    id: number;
    fingerprint_sha256: string | null;
    status: string;
    is_official: number;
    bypass_conditions?: number;
  }> = [];

  try {
    await ensureSchemaColumns(env.DB);
    try {
      const existingRes = await env.DB.prepare(
        `SELECT id, fingerprint_sha256, status, is_official, bypass_conditions
         FROM donated_outbounds`
      ).all<{
        id: number;
        fingerprint_sha256: string | null;
        status: string;
        is_official: number;
        bypass_conditions: number;
      }>();
      existingRows = existingRes?.results || [];
    } catch (err) {
      if (!isMissingSchemaElementError(err)) throw err;
      const existingFallback = await env.DB.prepare(
        `SELECT id, fingerprint_sha256, status, is_official
         FROM donated_outbounds`
      ).all<{
        id: number;
        fingerprint_sha256: string | null;
        status: string;
        is_official: number;
      }>();
      existingRows = existingFallback?.results || [];
    }
  } catch (err) {
    const errMessage = err instanceof Error ? err.message : String(err || 'Unknown D1 read error');
    await reportWorkerError(env, ctx, {
      moduleOrFile: 'cloudflare-worker/src/internalQualitySync.ts',
      actionOrRoute: 'POST /api/v1/internal/nodes/sync (read)',
      error: err,
      context: { endpoint: '/api/v1/internal/nodes/sync' },
    });
    return internalJsonResponse({ ok: false, success: false, error: errMessage }, 500);
  }

  const existingById = new Map<
    number,
    { id: number; fingerprint_sha256: string | null; status: string; bypass_conditions: number }
  >();
  const existingByFingerprint = new Map<
    string,
    { id: number; status: string; bypass_conditions: number }
  >();

  for (const row of existingRows) {
    const bypassFlag = Number(row.bypass_conditions || 0) === 1 ? 1 : 0;
    existingById.set(row.id, {
      id: row.id,
      fingerprint_sha256: row.fingerprint_sha256,
      status: row.status,
      bypass_conditions: bypassFlag,
    });
    if (row.fingerprint_sha256) {
      existingByFingerprint.set(row.fingerprint_sha256, {
        id: row.id,
        status: row.status,
        bypass_conditions: bypassFlag,
      });
    }
  }

  const dedupByFingerprint = new Map<string, NormalizedSyncCandidate>();
  let rejectedCount = 0;
  const rejectedReasons: string[] = [];

  for (const item of payload.nodes.slice(0, MAX_SYNC_INPUT_NODES)) {
    if (!item || typeof item !== 'object') {
      rejectedCount += 1;
      continue;
    }

    const latencyRaw = Number(item.latency_ms);
    if (!Number.isFinite(latencyRaw) || latencyRaw <= 0 || latencyRaw > 15000) {
      rejectedCount += 1;
      if (rejectedReasons.length < 10) rejectedReasons.push('invalid latency_ms');
      continue;
    }

    let outboundRaw: Record<string, unknown>;
    if (typeof item.outbound_json === 'string') {
      try {
        outboundRaw = JSON.parse(item.outbound_json) as Record<string, unknown>;
      } catch {
        rejectedCount += 1;
        if (rejectedReasons.length < 10) rejectedReasons.push('malformed outbound_json string');
        continue;
      }
    } else if (item.outbound_json && typeof item.outbound_json === 'object' && !Array.isArray(item.outbound_json)) {
      outboundRaw = { ...(item.outbound_json as Record<string, unknown>) };
    } else {
      rejectedCount += 1;
      if (rejectedReasons.length < 10) rejectedReasons.push('missing outbound_json');
      continue;
    }

    const candidateId =
      Number.isInteger(Number(item.candidate_id)) && Number(item.candidate_id) > 0
        ? Number(item.candidate_id)
        : null;
    const existingByCandId = candidateId !== null ? existingById.get(candidateId) : undefined;
    const bypassConditions =
      item.bypass_conditions === true ||
      Number(item.bypass_conditions) === 1 ||
      existingByCandId?.bypass_conditions === 1;

    // Preserve original protocol without forcing multiplex/mux; honor bypass_conditions when enabled
    const validated = validateSingboxOutbound(outboundRaw, { bypassConditions });
    if (!validated.ok) {
      rejectedCount += 1;
      if (rejectedReasons.length < 10) rejectedReasons.push(validated.error);
      continue;
    }

    const canonicalOutbound = validated.outbound;
    const countryCode = normalizeCountryCode(item.country_code);
    const countryName = resolveCountryDisplayName(countryCode);
    const latencyMs = Math.max(1, Math.round(latencyRaw));
    const jitterMs = Math.max(0, Math.min(5000, Math.round(Number(item.jitter_ms) || 0)));
    const speedMbps = Math.max(0, Math.min(10000, Number(item.speed_mbps) || 0));
    const geminiOk = Boolean(item.gemini_ok);
    const tradingSafe = Boolean(item.trading_safe);
    const computedScores = computeQualityScores(latencyMs, jitterMs, geminiOk);
    const healthScore =
      Number.isFinite(Number(item.health_score)) && Number(item.health_score) > 0
        ? Math.max(1, Math.min(100, Math.round(Number(item.health_score))))
        : computedScores.healthScore;

    const fingerprintSha256 = await computeOutboundFingerprint(
      canonicalOutbound.server,
      canonicalOutbound.server_port,
      canonicalOutbound.type,
      canonicalOutbound
    );

    const existingByFpRow = existingByFingerprint.get(fingerprintSha256);
    const effectiveBypass = bypassConditions || existingByFpRow?.bypass_conditions === 1;

    const checkedAt =
      typeof item.checked_at === 'string' && !Number.isNaN(Date.parse(item.checked_at))
        ? new Date(item.checked_at).toISOString()
        : defaultCheckedAt;

    const normalized: NormalizedSyncCandidate = {
      candidateId,
      countryCode,
      countryName,
      rawCleanName: typeof item.clean_name === 'string' ? item.clean_name : undefined,
      rawDisplayName: typeof item.display_name === 'string' ? item.display_name : undefined,
      cleanName: '',
      displayName: '',
      latencyMs,
      jitterMs,
      speedMbps,
      speedScore: computedScores.speedScore,
      healthScore,
      geminiOk,
      tradingSafe,
      protocol: canonicalOutbound.type,
      serverAddress: canonicalOutbound.server,
      serverPort: canonicalOutbound.server_port,
      outbound: canonicalOutbound,
      // Store the original unmodified raw outbound JSON without overwriting tag or stripping fields;
      // surgical non-destructive renaming is applied strictly at export/subscription generation time.
      rawOutboundJson: JSON.stringify(outboundRaw),
      fingerprintSha256,
      rawLink:
        typeof item.raw_link === 'string' && item.raw_link.trim().length > 0
          ? item.raw_link.trim().slice(0, 4096)
          : null,
      bypassConditions: effectiveBypass,
      checkedAt,
    };

    const existing = dedupByFingerprint.get(fingerprintSha256);
    if (!existing || normalized.latencyMs < existing.latencyMs) {
      dedupByFingerprint.set(fingerprintSha256, normalized);
    }
  }

  // Group by country, rank by latency ascending (tie-break: health_score desc, gemini_ok desc), cap at top 5 per country
  const byCountry = new Map<string, NormalizedSyncCandidate[]>();
  for (const node of dedupByFingerprint.values()) {
    const bucket = byCountry.get(node.countryCode) || [];
    bucket.push(node);
    byCountry.set(node.countryCode, bucket);
  }

  const selectedNodes: NormalizedSyncCandidate[] = [];
  const countriesSummary: Record<string, { count: number; best_latency_ms: number; names: string[] }> = {};

  for (const [countryCode, bucket] of Array.from(byCountry.entries()).sort(([a], [b]) =>
    a.localeCompare(b)
  )) {
    bucket.sort((a, b) => {
      if (a.latencyMs !== b.latencyMs) return a.latencyMs - b.latencyMs;
      if (b.healthScore !== a.healthScore) return b.healthScore - a.healthScore;
      return Number(b.geminiOk) - Number(a.geminiOk);
    });

    const topBucket = bucket.slice(0, maxPerCountry);
    const names: string[] = [];

    for (let i = 0; i < topBucket.length; i += 1) {
      const node = topBucket[i];
      const rank = i + 1;
      const cleanName = sanitizeCleanName(node.rawCleanName, countryCode, rank);
      const defaultBranded = formatBrandedDisplayName(countryCode, node.countryName, rank);
      const displayName =
        node.rawDisplayName && node.rawDisplayName.trim().length > 0
          ? sanitizeDisplayName(node.rawDisplayName, defaultBranded)
          : defaultBranded;
      node.cleanName = cleanName;
      node.displayName = displayName;
      selectedNodes.push(node);
      names.push(cleanName);
    }

    if (topBucket.length > 0) {
      countriesSummary[countryCode] = {
        count: topBucket.length,
        best_latency_ms: topBucket[0].latencyMs,
        names,
      };
    }
  }

  if (selectedNodes.length === 0 && !payload.allow_empty_sync) {
    return internalJsonResponse(
      {
        ok: false,
        success: false,
        code: 'EMPTY_SYNC_REJECTED',
        error:
          'No valid healthy nodes in sync payload. Existing D1 active pool preserved (pass allow_empty_sync: true to force deactivation).',
        rejected_count: rejectedCount,
        rejected_reasons: rejectedReasons,
      },
      400
    );
  }

  try {
    const statements: D1PreparedStatement[] = [];
    const syncedExistingIds = new Set<number>();
    let updated = 0;
    let inserted = 0;

    for (const node of selectedNodes) {
      const matchedByFp = existingByFingerprint.get(node.fingerprintSha256);
      const matchedById =
        !matchedByFp && node.candidateId !== null ? existingById.get(node.candidateId) : undefined;
      const targetId = matchedByFp?.id ?? matchedById?.id ?? null;

      if (targetId !== null && !syncedExistingIds.has(targetId)) {
        syncedExistingIds.add(targetId);
        updated += 1;
        statements.push(
          env.DB.prepare(
            `UPDATE donated_outbounds
             SET tag = ?,
                 label = ?,
                 display_name = ?,
                 protocol = ?,
                 server_address = ?,
                 server_port = ?,
                 config_json = ?,
                 compiled_outbound_json = ?,
                 raw_link = COALESCE(?, raw_link),
                 validation_error = NULL,
                 fingerprint_sha256 = ?,
                 country_code = ?,
                 country_name = ?,
                 latency_ms = ?,
                 jitter_ms = ?,
                 speed_mbps = ?,
                 speed_score = ?,
                 health_score = ?,
                 gemini_ok = ?,
                 trading_safe = ?,
                 bypass_conditions = ?,
                 status = 'active',
                 fail_count = 0,
                 consecutive_failures = 0,
                 quarantine_until = NULL,
                 offline_since = NULL,
                 last_online_at = ?,
                 last_checked_at = ?,
                 updated_at = CURRENT_TIMESTAMP
             WHERE id = ?`
          ).bind(
            node.cleanName,
            node.cleanName,
            node.displayName,
            node.protocol,
            node.serverAddress,
            node.serverPort,
            node.rawOutboundJson,
            node.rawOutboundJson,
            node.rawLink,
            node.fingerprintSha256,
            node.countryCode,
            node.countryName,
            node.latencyMs,
            node.jitterMs,
            node.speedMbps,
            node.speedScore,
            node.healthScore,
            node.geminiOk ? 1 : 0,
            node.tradingSafe ? 1 : 0,
            node.bypassConditions ? 1 : 0,
            node.checkedAt,
            node.checkedAt,
            targetId
          )
        );
      } else {
        inserted += 1;
        statements.push(
          env.DB.prepare(
            `INSERT INTO donated_outbounds (
               donor_user_id, tag, label, display_name, protocol, server_address, server_port,
               config_json, compiled_outbound_json, validation_error,
               raw_link, fingerprint_sha256, country_code, country_name,
               latency_ms, jitter_ms, speed_mbps, speed_score, health_score,
               gemini_ok, trading_safe, assigned_tier, status,
               fail_count, consecutive_failures, is_official,
               allow_web, allow_download, allow_gaming, allow_static_ip,
               allocation_mode, bypass_conditions, last_online_at, last_checked_at
             )
             VALUES (
               NULL, ?, ?, ?, ?, ?, ?,
               ?, ?, NULL,
               ?, ?, ?, ?,
               ?, ?, ?, ?, ?,
               ?, ?, 'web_browsing', 'active',
               0, 0, 0,
               1, 1, 0, 0,
               'auto', ?, ?, ?
             )`
          ).bind(
            node.cleanName,
            node.cleanName,
            node.displayName,
            node.protocol,
            node.serverAddress,
            node.serverPort,
            node.rawOutboundJson,
            node.rawOutboundJson,
            node.rawLink,
            node.fingerprintSha256,
            node.countryCode,
            node.countryName,
            node.latencyMs,
            node.jitterMs,
            node.speedMbps,
            node.speedScore,
            node.healthScore,
            node.geminiOk ? 1 : 0,
            node.tradingSafe ? 1 : 0,
            node.bypassConditions ? 1 : 0,
            node.checkedAt,
            node.checkedAt
          )
        );
      }
    }

    // Deactivate previously active nodes not selected in the verified top-5-per-country set
    let deactivated = 0;
    for (const row of existingRows) {
      if (row.status === 'active' && !syncedExistingIds.has(row.id)) {
        deactivated += 1;
        statements.push(
          env.DB.prepare(
            `UPDATE donated_outbounds
             SET status = 'inactive',
                 offline_since = COALESCE(offline_since, ?),
                 last_checked_at = ?,
                 updated_at = CURRENT_TIMESTAMP
             WHERE id = ?`
          ).bind(defaultCheckedAt, defaultCheckedAt, row.id)
        );
      }
    }

    // Optionally update subscription source sync counters
    let subscriptionSourcesUpdated = 0;
    if (Array.isArray(payload.subscription_sources)) {
      for (const src of payload.subscription_sources.slice(0, MAX_SUB_SOURCES_LIMIT)) {
        const srcId = Number(src?.source_id);
        if (!Number.isInteger(srcId) || srcId <= 0) continue;
        const total = Math.max(0, Math.round(Number(src.total_nodes) || 0));
        const healthy = Math.max(0, Math.round(Number(src.healthy_nodes) || 0));
        subscriptionSourcesUpdated += 1;
        statements.push(
          env.DB.prepare(
            `UPDATE subscription_sources
             SET total_nodes = ?,
                 healthy_nodes = ?,
                 last_sync_at = ?
             WHERE id = ?`
          ).bind(total, healthy, defaultCheckedAt, srcId)
        );
      }
    }

    // Execute all writes atomically in a single D1 batch transaction
    if (statements.length > 0) {
      await env.DB.batch(statements);
      await invalidateNodesCache(env.DB, env.SENTRA_KV, request, env);
      await flushNodeAndSubCachesUpstash(env);
      await invalidateActiveNodesKvCache(env.DB, env.SENTRA_KV);
      await invalidateEdgeNodesCache(request);
    }

    const tursoWrite = logTelemetryToTurso(env, {
      platform: 'github-actions',
      eventType: 'internal_quality_sync',
      details: {
        runner: payload.runner || 'github-actions-quality-engine',
        checked_at: defaultCheckedAt,
        synced_count: selectedNodes.length,
        updated,
        inserted,
        deactivated,
        rejected_count: rejectedCount,
        subscription_sources_updated: subscriptionSourcesUpdated,
        countries: countriesSummary,
      },
    }).then(() => undefined);

    if (ctx && typeof ctx.waitUntil === 'function') {
      ctx.waitUntil(tursoWrite);
    } else {
      await tursoWrite;
    }

    return internalJsonResponse({
      ok: true,
      success: true,
      checked_at: defaultCheckedAt,
      max_per_country: maxPerCountry,
      synced_count: selectedNodes.length,
      updated,
      inserted,
      deactivated,
      rejected_count: rejectedCount,
      subscription_sources_updated: subscriptionSourcesUpdated,
      countries: countriesSummary,
    });
  } catch (err) {
    const errMessage = err instanceof Error ? err.message : String(err || 'Unknown D1 batch error');
    await reportWorkerError(env, ctx, {
      moduleOrFile: 'cloudflare-worker/src/internalQualitySync.ts',
      actionOrRoute: 'POST /api/v1/internal/nodes/sync',
      error: err,
      context: {
        endpoint: '/api/v1/internal/nodes/sync',
        selected_count: selectedNodes.length,
      },
    });
    return internalJsonResponse(
      { ok: false, success: false, error: errMessage },
      500
    );
  }
}
