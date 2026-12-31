import { invalidateEdgeNodesCache } from './edgeCache.ts';
import { invalidateActiveNodesKvCache } from './kvCache.ts';
import {
  computeOutboundFingerprint,
  validateSingboxOutbound,
  type SingboxOutboundConfig,
} from './outboundAnalyzer.ts';
import { constantTimeEquals, extractBearerOrHeaderSecret } from './security.ts';
import { rebuildNodesSnapshot } from './snapshot.ts';
import { ensureSchemaColumns } from './supportSessions.ts';
import { filterEligibleActiveDonatedNodes } from './nodeFilters.ts';
import {
  isTursoConfigured,
  listTelegramSourcesFromTurso,
  normalizeTelegramUsername,
  syncHarvestedNodesToTurso,
  upsertTelegramSourcesInTurso,
  type TursoHarvestedNodeUpsert,
  type TursoTelegramSourceInput,
} from './turso.ts';
import type { Env } from './types.ts';
import { invalidateNodesCache } from './workerCache.ts';

export { filterEligibleActiveDonatedNodes };

const MAX_HARVESTED_INPUT_NODES = 200;
const HARVESTED_FRESH_WINDOW_MS = 90 * 60 * 1000; // 90 minutes (3 missed 30-minute cycles)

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
  ES: 'Spain',
  IT: 'Italy',
  RO: 'Romania',
  HK: 'Hong Kong',
  KR: 'South Korea',
  NO: 'Norway',
  DK: 'Denmark',
  IE: 'Ireland',
  AU: 'Australia',
  XX: 'Global',
};

function adminJsonResponse(data: unknown, status = 200): Response {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store, no-cache, must-revalidate',
      'X-Content-Type-Options': 'nosniff',
    },
  });
}

export function countryCodeToFlagEmoji(countryCode: string): string {
  const code = String(countryCode || 'XX').trim().toUpperCase();
  if (!/^[A-Z]{2}$/.test(code) || code === 'XX') {
    return '🌐';
  }
  const offset = 0x1f1e6 - 65;
  return String.fromCodePoint(code.charCodeAt(0) + offset, code.charCodeAt(1) + offset);
}

export function formatHarvestedProtocolLabel(outbound: Record<string, unknown>): string {
  const proto = String(outbound.type || '').trim().toLowerCase();
  if (proto === 'vless') {
    const tls = outbound.tls as Record<string, unknown> | undefined;
    const reality = tls?.reality as Record<string, unknown> | undefined;
    if (reality?.enabled) return 'VLESS-Reality';
    const transport = String((outbound.transport as Record<string, unknown> | undefined)?.type || '')
      .trim()
      .toLowerCase();
    if (transport === 'ws') return 'VLESS-WS';
    if (transport === 'grpc') return 'VLESS-gRPC';
    return 'VLESS';
  }
  if (proto === 'hysteria2') return 'Hysteria2';
  if (proto === 'tuic') return 'TUIC';
  if (proto === 'trojan') return 'Trojan';
  if (proto === 'vmess') return 'VMess';
  if (proto === 'shadowsocks') return 'Shadowsocks';
  return proto.toUpperCase() || 'PROXY';
}

export function formatHarvestedDisplayTag(
  countryCode: string,
  outbound: Record<string, unknown>,
  avgLatencyMs: number,
  sourceLabel?: string | null
): string {
  const code = /^[A-Z]{2}$/.test(countryCode) ? countryCode : 'XX';
  const flag = countryCodeToFlagEmoji(code);
  const protoLabel = formatHarvestedProtocolLabel(outbound);
  const latency = Math.max(1, Math.round(Number(avgLatencyMs) || 1));
  const cleanSource = String(sourceLabel || '').trim();
  if (cleanSource) {
    return `${flag} ${code} · ${protoLabel} · ${latency}ms · ${cleanSource}`;
  }
  return `${flag} ${code} · ${protoLabel} · ${latency}ms`;
}


export async function verifyHarvesterAdminAuth(
  request: Request,
  env: Env
): Promise<{ ok: true } | { ok: false; response: Response }> {
  const secrets = [env.HARVESTER_SECRET, env.QUALITY_SECRET, env.QUALITY_ENGINE_SECRET]
    .map((s) => (s || '').trim())
    .filter(Boolean);

  if (secrets.length === 0) {
    return {
      ok: false,
      response: adminJsonResponse(
        {
          ok: false,
          success: false,
          code: 'HARVESTER_SECRET_UNCONFIGURED',
          error: 'HARVESTER_SECRET is not configured on Worker.',
        },
        503
      ),
    };
  }

  const provided =
    extractBearerOrHeaderSecret(request, 'X-Harvester-Secret') ||
    extractBearerOrHeaderSecret(request, 'X-Quality-Secret');

  if (!provided) {
    return {
      ok: false,
      response: adminJsonResponse(
        {
          ok: false,
          success: false,
          code: 'UNAUTHORIZED_HARVESTER',
          error: 'Missing Bearer/X-Harvester-Secret credential.',
        },
        401
      ),
    };
  }

  for (const secret of secrets) {
    if (await constantTimeEquals(provided, secret)) {
      return { ok: true };
    }
  }

  return {
    ok: false,
    response: adminJsonResponse(
      {
        ok: false,
        success: false,
        code: 'UNAUTHORIZED_HARVESTER',
        error: 'Invalid harvester credential.',
      },
      401
    ),
  };
}

interface IncomingHarvestedNode {
  fingerprint_sha256?: string | null;
  source_id?: string | null;
  source_type?: string | null;
  source_channel?: string | null;
  country_code?: string | null;
  protocol?: string | null;
  avg_latency_ms?: number;
  latency_ms?: number;
  jitter_ms?: number;
  packet_loss_pct?: number;
  is_gaming_udp?: boolean;
  gaming_region?: string | null;
  speed_mbps?: number;
  quality_score?: number;
  health_score?: number;
  outbound_json?: Record<string, unknown> | string;
  raw_link?: string | null;
  verified_at?: string | null;
}

const UNSAFE_OUTBOUND_KEYS = [
  'dns',
  'dns_server',
  'dns_servers',
  'domain_resolver',
  'domain_strategy',
  'resolver',
  'route',
  'routing',
  'inbounds',
  'outbounds',
  'experimental',
  'detour',
];

function stripUnsafeOutboundOverrides(outbound: Record<string, unknown>): Record<string, unknown> {
  const cleaned: Record<string, unknown> = { ...outbound };
  for (const key of UNSAFE_OUTBOUND_KEYS) {
    delete cleaned[key];
  }
  return cleaned;
}

/**
 * POST /api/admin/sync-harvested-nodes
 * Authenticated endpoint for `node-harvester`:
 * - Validates incoming verified nodes with `validateSingboxOutbound`
 * - Formats standardized display tags (`🇩🇪 DE · VLESS-Reality · 142ms`)
 * - Increments `consecutive_passes` and updates `avg_latency_ms`, `quality_score`, `last_verified_at`
 * - Prunes harvested nodes missing >= 2 consecutive cycles or > 4 hours
 * - Invalidates L1/L2/Edge caches and rebuilds `SENTRA_NODES_SNAPSHOT`
 */
export async function handleSyncHarvestedNodes(
  request: Request,
  env: Env,
  ctx?: ExecutionContext
): Promise<Response> {
  const auth = await verifyHarvesterAdminAuth(request, env);
  if (!auth.ok) return auth.response;

  let body: {
    runner?: string;
    checked_at?: string;
    allow_empty_sync?: boolean;
    nodes?: IncomingHarvestedNode[];
  };
  try {
    body = (await request.json()) as typeof body;
  } catch {
    return adminJsonResponse(
      { ok: false, success: false, code: 'INVALID_JSON', error: 'Invalid JSON request body.' },
      400
    );
  }

  if (!body || !Array.isArray(body.nodes)) {
    return adminJsonResponse(
      { ok: false, success: false, code: 'INVALID_PAYLOAD', error: 'Expected "nodes" array.' },
      400
    );
  }

  const nowIso =
    typeof body.checked_at === 'string' && !Number.isNaN(Date.parse(body.checked_at))
      ? new Date(body.checked_at).toISOString()
      : new Date().toISOString();
  const nowMs = Date.parse(nowIso);

  if (body.nodes.length === 0 && !body.allow_empty_sync) {
    return adminJsonResponse(
      {
        ok: false,
        success: false,
        code: 'EMPTY_SYNC_REJECTED',
        error: 'Zero nodes provided. Preserving existing active pool.',
      },
      400
    );
  }

  const startMs = Date.now();
  const seenFingerprints = new Set<string>();
  let rejectedCount = 0;
  const validatedNodes: TursoHarvestedNodeUpsert[] = [];
  const syncedTags: string[] = [];

  for (const rawNode of body.nodes.slice(0, MAX_HARVESTED_INPUT_NODES)) {
    if (!rawNode || typeof rawNode !== 'object') {
      rejectedCount += 1;
      continue;
    }

    let outboundRaw: Record<string, unknown>;
    if (typeof rawNode.outbound_json === 'string') {
      try {
        outboundRaw = JSON.parse(rawNode.outbound_json) as Record<string, unknown>;
      } catch {
        rejectedCount += 1;
        continue;
      }
    } else if (
      rawNode.outbound_json &&
      typeof rawNode.outbound_json === 'object' &&
      !Array.isArray(rawNode.outbound_json)
    ) {
      outboundRaw = { ...rawNode.outbound_json };
    } else {
      rejectedCount += 1;
      continue;
    }

    outboundRaw = stripUnsafeOutboundOverrides(outboundRaw);

    const validated = validateSingboxOutbound(outboundRaw);
    if (!validated.ok) {
      rejectedCount += 1;
      continue;
    }
    const canonical: SingboxOutboundConfig = validated.outbound;
    const avgLatencyMs = Math.max(
      1,
      Math.min(15000, Math.round(Number(rawNode.avg_latency_ms ?? rawNode.latency_ms ?? 0)))
    );
    if (!Number.isFinite(avgLatencyMs) || avgLatencyMs <= 0) {
      rejectedCount += 1;
      continue;
    }

    const jitterMs = Math.max(0, Math.min(5000, Math.round(Number(rawNode.jitter_ms || 0))));
    const speedMbps = Math.max(0, Math.min(10000, Number(rawNode.speed_mbps || 0)));
    const rawScore = Number(rawNode.quality_score ?? rawNode.health_score ?? 80);
    const qualityScore = Math.max(1, Math.min(120, Math.round(Number.isFinite(rawScore) ? rawScore : 80)));
    const clampedHealth = Math.max(1, Math.min(100, qualityScore));
    const speedScore = Math.max(10, Math.min(100, Math.round(speedMbps * 10)));

    const rawCc = String(rawNode.country_code || 'XX').trim().toUpperCase();
    const countryCode = /^[A-Z]{2}$/.test(rawCc) ? rawCc : 'XX';
    const countryName = `${COUNTRY_ENGLISH_NAMES[countryCode] || countryCode} ${countryCodeToFlagEmoji(countryCode)}`;
    const sourceChannel =
      typeof rawNode.source_channel === 'string' && rawNode.source_channel.trim()
        ? normalizeTelegramUsername(rawNode.source_channel) || rawNode.source_channel.trim().slice(0, 64)
        : null;
    const sourceId =
      typeof rawNode.source_id === 'string' && rawNode.source_id.trim()
        ? rawNode.source_id.trim().slice(0, 64)
        : sourceChannel
        ? `tg:${sourceChannel}`
        : null;
    const sourceType =
      typeof rawNode.source_type === 'string' && rawNode.source_type.trim()
        ? rawNode.source_type.trim().slice(0, 32)
        : sourceChannel
        ? 'telegram'
        : 'feed';
    const sourceLabel = sourceChannel ? `@${sourceChannel}` : sourceId;
    const displayTag = formatHarvestedDisplayTag(countryCode, outboundRaw, avgLatencyMs, sourceLabel);

    const computedFp = await computeOutboundFingerprint(
      canonical.server,
      canonical.server_port,
      canonical.type,
      canonical
    );
    const providedFp =
      typeof rawNode.fingerprint_sha256 === 'string' &&
      /^[a-f0-9]{32,128}$/i.test(rawNode.fingerprint_sha256.trim())
        ? rawNode.fingerprint_sha256.trim().toLowerCase()
        : null;
    const fingerprint = providedFp || computedFp;

    if (seenFingerprints.has(fingerprint)) continue;
    seenFingerprints.add(fingerprint);

    const verifiedAt =
      typeof rawNode.verified_at === 'string' && !Number.isNaN(Date.parse(rawNode.verified_at))
        ? new Date(rawNode.verified_at).toISOString()
        : nowIso;
    const rawLink =
      typeof rawNode.raw_link === 'string' && rawNode.raw_link.trim()
        ? rawNode.raw_link.trim().slice(0, 4096)
        : null;
    const rawOutboundStr = JSON.stringify(outboundRaw);

    const packetLossPct = Math.max(0, Math.min(100, Number(rawNode.packet_loss_pct || 0)));
    const isGamingUdpProto =
      canonical.type === 'wireguard' || canonical.type === 'hysteria2' || canonical.type === 'tuic';
    const isGamingUdp =
      Boolean(rawNode.is_gaming_udp) && isGamingUdpProto && jitterMs <= 20 && packetLossPct === 0;
    const rawGamingRegion = String(rawNode.gaming_region || countryCode).trim().toUpperCase();
    const gamingRegion = /^[A-Z]{2}$/.test(rawGamingRegion) ? rawGamingRegion : countryCode;

    syncedTags.push(displayTag);
    validatedNodes.push({
      fingerprint_sha256: fingerprint,
      tag: displayTag,
      label: displayTag,
      display_name: displayTag,
      protocol: canonical.type,
      server_address: canonical.server,
      server_port: canonical.server_port,
      config_json: rawOutboundStr,
      compiled_outbound_json: rawOutboundStr,
      raw_link: rawLink,
      country_code: countryCode,
      country_name: countryName,
      source_id: sourceId,
      source_type: sourceType,
      source_channel: sourceChannel,
      latency_ms: avgLatencyMs,
      avg_latency_ms: avgLatencyMs,
      jitter_ms: jitterMs,
      speed_mbps: speedMbps,
      speed_score: speedScore,
      quality_score: qualityScore,
      health_score: clampedHealth,
      verified_at: verifiedAt,
      is_gaming_udp: isGamingUdp,
      packet_loss_pct: packetLossPct,
      gaming_region: isGamingUdp ? gamingRegion : null,
    });
  }

  // Tier 3 (Turso libSQL): Offload high-frequency 30-minute harvester writes away from D1
  if (isTursoConfigured(env)) {
    const tursoOutcome = await syncHarvestedNodesToTurso(env, validatedNodes, {
      runner: typeof body.runner === 'string' && body.runner.trim() ? body.runner.trim() : 'node-harvester',
      checkedAtIso: nowIso,
      nowMs,
      inputCount: body.nodes.length,
      rejectedCount,
      durationMs: Date.now() - startMs,
    });

    if (tursoOutcome.ok) {
      await Promise.allSettled([
        invalidateNodesCache(env.DB, env.SENTRA_KV, request, env),
        invalidateActiveNodesKvCache(env.DB, env.SENTRA_KV),
        invalidateEdgeNodesCache(request),
      ]);
      await rebuildNodesSnapshot(env, request, nowMs).catch((err) => {
        console.warn('[Sentra Harvester Snapshot Rebuild Warning]', err);
      });

      const keepAlive = ctx?.waitUntil;
      void keepAlive;

      return adminJsonResponse({
        ok: true,
        success: true,
        storage: 'turso',
        checked_at: nowIso,
        synced_count: tursoOutcome.inserted + tursoOutcome.updated,
        inserted: tursoOutcome.inserted,
        updated: tursoOutcome.updated,
        pruned: tursoOutcome.pruned,
        missed_marked: tursoOutcome.missedMarked,
        rejected_count: rejectedCount,
        sample_tags: syncedTags.slice(0, 10),
      });
    }
  }

  // Graceful D1 fallback when Turso is unconfigured or unreachable
  await ensureSchemaColumns(env.DB);

  const existingRes = await env.DB.prepare(
    `SELECT id, fingerprint_sha256, server_address, server_port, protocol,
            status, is_harvested, consecutive_passes, consecutive_failures,
            last_verified_at, last_checked_at, updated_at
     FROM donated_outbounds`
  ).all<{
    id: number;
    fingerprint_sha256: string | null;
    server_address: string;
    server_port: number;
    protocol: string;
    status: string;
    is_harvested: number;
    consecutive_passes: number;
    consecutive_failures: number;
    last_verified_at: string | null;
    last_checked_at: string | null;
    updated_at: string | null;
  }>();

  const existingByFp = new Map<string, NonNullable<typeof existingRes.results>[number]>();
  const existingByHost = new Map<string, NonNullable<typeof existingRes.results>[number]>();
  const existingHarvestedRows: Array<NonNullable<typeof existingRes.results>[number]> = [];

  for (const row of existingRes.results || []) {
    if (row.fingerprint_sha256) {
      existingByFp.set(row.fingerprint_sha256, row);
    }
    const hostKey = `${String(row.protocol || '').toLowerCase()}|${String(row.server_address || '').toLowerCase()}|${Number(row.server_port)}`;
    if (!existingByHost.has(hostKey)) {
      existingByHost.set(hostKey, row);
    }
    if (Number(row.is_harvested || 0) === 1) {
      existingHarvestedRows.push(row);
    }
  }

  const statements: D1PreparedStatement[] = [];
  const seenExistingIds = new Set<number>();
  let inserted = 0;
  let updated = 0;

  for (const node of validatedNodes) {
    const hostKey = `${node.protocol.toLowerCase()}|${node.server_address.toLowerCase()}|${node.server_port}`;
    const existing = existingByFp.get(node.fingerprint_sha256) || existingByHost.get(hostKey);

    if (existing && !seenExistingIds.has(existing.id)) {
      seenExistingIds.add(existing.id);
      const nextPasses = Math.max(1, Number(existing.consecutive_passes || 0) + 1);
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
               country_code = ?,
               country_name = ?,
               latency_ms = ?,
               avg_latency_ms = ?,
               jitter_ms = ?,
               speed_mbps = ?,
               speed_score = ?,
               quality_score = ?,
               health_score = ?,
               allow_gaming = ?,
               is_harvested = 1,
               consecutive_passes = ?,
               last_verified_at = ?,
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
          node.latency_ms,
          node.avg_latency_ms,
          node.jitter_ms,
          node.speed_mbps,
          node.speed_score,
          node.quality_score,
          node.health_score,
          node.is_gaming_udp ? 1 : 0,
          nextPasses,
          node.verified_at,
          node.verified_at,
          nowIso,
          existing.id
        )
      );
    } else if (!existing) {
      inserted += 1;
      statements.push(
        env.DB.prepare(
          `INSERT INTO donated_outbounds (
             donor_user_id, tag, label, display_name, protocol, server_address, server_port,
             config_json, compiled_outbound_json, validation_error,
             raw_link, fingerprint_sha256, country_code, country_name,
             latency_ms, avg_latency_ms, jitter_ms, speed_mbps, speed_score,
             quality_score, health_score,
             assigned_tier, status, fail_count, consecutive_failures, is_official,
             is_harvested, consecutive_passes, last_verified_at,
             allow_web, allow_download, allow_gaming, allow_static_ip,
             allocation_mode, last_online_at, last_checked_at
           )
           VALUES (
             NULL, ?, ?, ?, ?, ?, ?,
             ?, ?, NULL,
             ?, ?, ?, ?,
             ?, ?, ?, ?, ?,
             ?, ?,
             'web_browsing', 'active', 0, 0, 0,
             1, 1, ?,
             1, 1, ?, 0,
             'auto', ?, ?
           )`
        ).bind(
          node.tag,
          node.label,
          node.display_name,
          node.protocol,
          node.server_address,
          node.server_port,
          node.config_json,
          node.compiled_outbound_json,
          node.raw_link,
          node.fingerprint_sha256,
          node.country_code,
          node.country_name,
          node.latency_ms,
          node.avg_latency_ms,
          node.jitter_ms,
          node.speed_mbps,
          node.speed_score,
          node.quality_score,
          node.health_score,
          node.verified_at,
          node.is_gaming_udp ? 1 : 0,
          node.verified_at,
          nowIso
        )
      );
    }
  }

  // Deactivate stale harvested nodes not seen within the last 90 minutes (3 missed 30-min cycles)
  let missedMarked = 0;
  let pruned = 0;
  for (const row of existingHarvestedRows) {
    if (seenExistingIds.has(row.id) || row.status !== 'active') continue;

    const verifiedStr = row.last_verified_at || row.last_checked_at || row.updated_at || '';
    const verifiedMs = Date.parse(verifiedStr);
    const isStaleBeyond90Min = !Number.isFinite(verifiedMs) || nowMs - verifiedMs > HARVESTED_FRESH_WINDOW_MS;
    const nextMisses = Math.max(0, Number(row.consecutive_failures || 0)) + 1;

    if (isStaleBeyond90Min) {
      pruned += 1;
      statements.push(
        env.DB.prepare(
          `UPDATE donated_outbounds
           SET status = 'inactive',
               consecutive_passes = 0,
               consecutive_failures = ?,
               offline_since = COALESCE(offline_since, ?),
               last_checked_at = ?,
               updated_at = CURRENT_TIMESTAMP
           WHERE id = ?`
        ).bind(nextMisses, nowIso, nowIso, row.id)
      );
    } else {
      missedMarked += 1;
      statements.push(
        env.DB.prepare(
          `UPDATE donated_outbounds
           SET consecutive_failures = ?,
               last_checked_at = ?,
               updated_at = CURRENT_TIMESTAMP
           WHERE id = ?`
        ).bind(nextMisses, nowIso, row.id)
      );
    }
  }

  if (statements.length > 0) {
    await env.DB.batch(statements);
    await Promise.allSettled([
      invalidateNodesCache(env.DB, env.SENTRA_KV, request, env),
      invalidateActiveNodesKvCache(env.DB, env.SENTRA_KV),
      invalidateEdgeNodesCache(request),
    ]);
    await rebuildNodesSnapshot(env, request, nowMs).catch((err) => {
      console.warn('[Sentra Harvester Snapshot Rebuild Warning]', err);
    });
  }

  const keepAlive = ctx?.waitUntil;
  void keepAlive;

  return adminJsonResponse({
    ok: true,
    success: true,
    storage: 'd1',
    checked_at: nowIso,
    synced_count: inserted + updated,
    inserted,
    updated,
    pruned,
    missed_marked: missedMarked,
    rejected_count: rejectedCount,
    sample_tags: syncedTags.slice(0, 10),
  });
}

/**
 * GET /api/admin/telegram-sources
 * Returns active (or all with ?all=1) configurable public Telegram channel sources from Turso.
 */
export async function handleListTelegramSources(
  request: Request,
  env: Env
): Promise<Response> {
  const auth = await verifyHarvesterAdminAuth(request, env);
  if (!auth.ok) return auth.response;

  const url = new URL(request.url);
  const includeDisabled = url.searchParams.get('all') === '1';

  const rows = await listTelegramSourcesFromTurso(env, includeDisabled);
  if (!rows) {
    return adminJsonResponse({
      ok: true,
      storage: 'default-fallback',
      channels: [
        {
          username: 'meliproxyy',
          display_name: 'MeliProxyy Public Channel',
          enabled: true,
          priority: 1,
          max_nodes: 150,
        },
      ],
    });
  }

  return adminJsonResponse({
    ok: true,
    storage: 'turso',
    channels: rows,
  });
}

/**
 * POST /api/admin/telegram-sources
 * Adds, toggles, or updates scrape telemetry for public Telegram channels in Turso.
 */
export async function handleUpsertTelegramSources(
  request: Request,
  env: Env
): Promise<Response> {
  const auth = await verifyHarvesterAdminAuth(request, env);
  if (!auth.ok) return auth.response;

  if (!isTursoConfigured(env)) {
    return adminJsonResponse(
      { ok: false, code: 'TURSO_UNCONFIGURED', error: 'Turso is not configured on Worker.' },
      503
    );
  }

  let body: { channels?: TursoTelegramSourceInput[] } | TursoTelegramSourceInput;
  try {
    body = (await request.json()) as typeof body;
  } catch {
    return adminJsonResponse(
      { ok: false, code: 'INVALID_JSON', error: 'Invalid JSON request body.' },
      400
    );
  }

  const rawList: TursoTelegramSourceInput[] = Array.isArray((body as { channels?: unknown })?.channels)
    ? ((body as { channels: TursoTelegramSourceInput[] }).channels)
    : (body as TursoTelegramSourceInput)?.username
    ? [body as TursoTelegramSourceInput]
    : [];

  if (rawList.length === 0) {
    return adminJsonResponse(
      { ok: false, code: 'INVALID_PAYLOAD', error: 'Expected "channels" array or single "username" entry.' },
      400
    );
  }

  const outcome = await upsertTelegramSourcesInTurso(env, rawList.slice(0, 100));
  if (!outcome.ok) {
    return adminJsonResponse(
      { ok: false, code: 'TURSO_WRITE_FAILED', error: 'Failed to update telegram_sources in Turso.' },
      502
    );
  }

  return adminJsonResponse({
    ok: true,
    storage: 'turso',
    upserted: outcome.upserted,
  });
}
