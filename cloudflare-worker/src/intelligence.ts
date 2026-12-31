import {
  buildDefaultIntelligenceSnapshot,
  CURATED_GAMING_AUTH_REGISTRY,
  GAMING_ANTI_SANCTION_DNS_REGISTRY,
  INTELLIGENCE_SCHEMA_VERSION,
  type IntelligenceSnapshot,
} from '../../shared/intelligenceCatalog.js';
import { verifyAdminPurgeAuth } from './adminNodePurge.ts';
import {
  computeDeterministicPayloadEtag,
  EDGE_CACHE_PATHS,
  EDGE_TTL_METADATA_SECONDS,
  invalidateEdgeIntelligenceCache,
  withEdgeCache,
} from './edgeCache.ts';
import {
  getLatestIntelligenceSnapshotFromTurso,
  upsertIntelligenceSnapshotInTurso,
} from './turso.ts';
import type { Env } from './types.ts';
import { upstashDel } from './upstash.ts';

function normalizeIntelligencePayload(obj: unknown): IntelligenceSnapshot | null {
  if (!obj || typeof obj !== 'object' || Array.isArray(obj)) return null;
  const rec = obj as Record<string, unknown>;
  const version = typeof rec.version === 'string' ? rec.version.trim() : '';
  const dnsCandidate = (rec.dns ?? rec.smart_dns) as Record<string, unknown> | undefined;
  const ispsCandidate = rec.isps ?? rec.iran_isps;
  const gamesCandidate = rec.games ?? rec.game_profiles;
  const iranCidrsCandidate = rec.iran_cidrs;

  if (
    !version ||
    !dnsCandidate ||
    !Array.isArray(dnsCandidate.domestic) ||
    dnsCandidate.domestic.length === 0 ||
    !Array.isArray(ispsCandidate) ||
    ispsCandidate.length === 0 ||
    !Array.isArray(gamesCandidate) ||
    gamesCandidate.length === 0 ||
    !Array.isArray(iranCidrsCandidate)
  ) {
    return null;
  }

  return {
    schema_version: Number(rec.schema_version) || INTELLIGENCE_SCHEMA_VERSION,
    version: version.slice(0, 64),
    updated_at: typeof rec.updated_at === 'string' && rec.updated_at ? rec.updated_at : new Date().toISOString(),
    source: String(rec.source || 'automated-updater').slice(0, 64),
    dns: {
      domestic: dnsCandidate.domestic as IntelligenceSnapshot['dns']['domestic'],
      global_encrypted: Array.isArray(dnsCandidate.global_encrypted)
        ? (dnsCandidate.global_encrypted as IntelligenceSnapshot['dns']['global_encrypted'])
        : [],
      anti_sanction_registry: Array.isArray(dnsCandidate.anti_sanction_registry) && dnsCandidate.anti_sanction_registry.length > 0
        ? (dnsCandidate.anti_sanction_registry as IntelligenceSnapshot['dns']['anti_sanction_registry'])
        : GAMING_ANTI_SANCTION_DNS_REGISTRY,
      race_interval_sec: Number(dnsCandidate.race_interval_sec) || 900,
      probe_timeout_ms: Number(dnsCandidate.probe_timeout_ms) || 1200,
    },
    isps: ispsCandidate as IntelligenceSnapshot['isps'],
    games: gamesCandidate as IntelligenceSnapshot['games'],
    game_auth_registry: Array.isArray(rec.game_auth_registry) && rec.game_auth_registry.length > 0
      ? (rec.game_auth_registry as IntelligenceSnapshot['game_auth_registry'])
      : CURATED_GAMING_AUTH_REGISTRY,
    iran_cidrs: iranCidrsCandidate as string[],
  };
}

/**
 * GET /v1/intelligence (and /api/v1/intelligence)
 *
 * Serves versioned Iranian ISP mappings, low-ping Smart DNS pools, Iranian direct CIDRs,
 * and dedicated game routing profiles (Robrun, Path of Exile 1 & 2) with ETag / 304 caching.
 */
export async function handleGetIntelligence(
  request: Request,
  env: Env,
  ctx?: ExecutionContext
): Promise<Response> {
  return await withEdgeCache({
    cachePath: EDGE_CACHE_PATHS.INTELLIGENCE,
    ttlSeconds: EDGE_TTL_METADATA_SECONDS,
    staleWhileRevalidateSeconds: 1800,
    origin: request,
    request,
    ctx,
    producer: async () => {
      let snapshot: IntelligenceSnapshot = buildDefaultIntelligenceSnapshot();
      let storageSource = 'static-fallback';

      const tursoRow = await getLatestIntelligenceSnapshotFromTurso(env);
      if (tursoRow) {
        try {
          const parsed = normalizeIntelligencePayload(JSON.parse(tursoRow.payload_json) as unknown);
          if (parsed) {
            snapshot = {
              ...parsed,
              schema_version: parsed.schema_version || INTELLIGENCE_SCHEMA_VERSION,
              version: tursoRow.version || parsed.version,
              updated_at: tursoRow.updated_at || parsed.updated_at,
              source: tursoRow.source || parsed.source || 'turso',
            };
            storageSource = 'turso';
          }
        } catch {
          // Fall back cleanly to static builtin intelligence snapshot
        }
      }

      const payloadJson = JSON.stringify({
        success: true,
        storage: storageSource,
        ...snapshot,
        smart_dns: snapshot.dns,
        iran_isps: snapshot.isps,
        game_profiles: snapshot.games,
      });
      const etag = computeDeterministicPayloadEtag(payloadJson);

      return new Response(payloadJson, {
        status: 200,
        headers: {
          'Content-Type': 'application/json; charset=utf-8',
          ETag: etag,
          'X-Sentra-Intelligence-Version': snapshot.version,
        },
      });
    },
  });
}

/**
 * POST /api/admin/intelligence
 *
 * Authenticated endpoint allowing the 12-hour intelligence updater to push a validated
 * routing/ISP/DNS/game intelligence snapshot into Turso and invalidate Edge Cache.
 */
export async function handlePostIntelligenceUpdate(
  request: Request,
  env: Env
): Promise<Response> {
  const auth = await verifyAdminPurgeAuth(request, env);
  if (!auth.ok) return auth.response;

  let body: unknown;
  try {
    body = await request.json();
  } catch {
    return new Response(
      JSON.stringify({ success: false, code: 'INVALID_JSON', error: 'Invalid JSON payload.' }),
      { status: 400, headers: { 'Content-Type': 'application/json; charset=utf-8' } }
    );
  }

  const normalized = normalizeIntelligencePayload(body);
  if (!normalized) {
    return new Response(
      JSON.stringify({
        success: false,
        code: 'INVALID_INTELLIGENCE_SCHEMA',
        error: 'Payload must include version, dns/smart_dns.domestic, isps/iran_isps, games/game_profiles, and iran_cidrs.',
      }),
      { status: 400, headers: { 'Content-Type': 'application/json; charset=utf-8' } }
    );
  }

  const payloadJson = JSON.stringify(normalized);
  const etag = computeDeterministicPayloadEtag(payloadJson);

  const saved = await upsertIntelligenceSnapshotInTurso(env, {
    version: normalized.version,
    etag,
    payloadJson,
    source: normalized.source,
    iranCidrCount: normalized.iran_cidrs.length,
    ispCount: normalized.isps.length,
    gameCount: normalized.games.length,
    updatedAt: normalized.updated_at,
  });

  await Promise.allSettled([
    invalidateEdgeIntelligenceCache(request),
    upstashDel(env, 'cache:intel:latest'),
  ]);

  return new Response(
    JSON.stringify({
      success: true,
      stored_in_turso: saved,
      version: normalized.version,
      etag,
      iran_cidr_count: normalized.iran_cidrs.length,
      isp_count: normalized.isps.length,
      game_count: normalized.games.length,
    }),
    {
      status: 200,
      headers: {
        'Content-Type': 'application/json; charset=utf-8',
        'Cache-Control': 'no-store',
      },
    }
  );
}
