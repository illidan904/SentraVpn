import { invalidateEdgeIntelligenceCache, invalidateEdgeNodesCache } from './edgeCache.ts';
import { invalidateActiveNodesKvCache } from './kvCache.ts';
import { constantTimeEquals, extractBearerOrHeaderSecret } from './security.ts';
import {
  dispatchTursoBackgroundWrite,
  logSecurityAuditToTurso,
  purgeAllNodesInTurso,
} from './turso.ts';
import type { Env } from './types.ts';
import { flushNodeAndSubCachesUpstash } from './upstash.ts';
import { extractClientIp, invalidateNodesCache } from './workerCache.ts';

function adminPurgeJsonResponse(data: unknown, status = 200): Response {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store, no-cache, must-revalidate',
      'X-Content-Type-Options': 'nosniff',
    },
  });
}

/**
 * Verifies admin purge authorization using constant-time comparison against
 * `ADMIN_SECRET`, `QUALITY_SECRET`, `QUALITY_ENGINE_SECRET`, or `HARVESTER_SECRET`.
 */
export async function verifyAdminPurgeAuth(
  request: Request,
  env: Env
): Promise<{ ok: true } | { ok: false; response: Response }> {
  const configuredSecrets = [
    env.ADMIN_SECRET,
    env.QUALITY_SECRET,
    env.QUALITY_ENGINE_SECRET,
    env.HARVESTER_SECRET,
  ]
    .map((s) => (s || '').trim())
    .filter(Boolean);

  if (configuredSecrets.length === 0) {
    return {
      ok: false,
      response: adminPurgeJsonResponse(
        {
          purged: false,
          success: false,
          code: 'ADMIN_SECRET_UNCONFIGURED',
          error: 'ADMIN_SECRET / QUALITY_SECRET is not configured on Worker.',
        },
        503
      ),
    };
  }

  const provided =
    extractBearerOrHeaderSecret(request, 'X-Admin-Secret') ||
    extractBearerOrHeaderSecret(request, 'X-Quality-Secret') ||
    extractBearerOrHeaderSecret(request, 'X-Harvester-Secret');

  if (!provided) {
    return {
      ok: false,
      response: adminPurgeJsonResponse(
        {
          purged: false,
          success: false,
          code: 'UNAUTHORIZED_ADMIN',
          error: 'Missing Authorization Bearer or X-Admin-Secret header.',
        },
        401
      ),
    };
  }

  for (const secret of configuredSecrets) {
    if (await constantTimeEquals(provided, secret)) {
      return { ok: true };
    }
  }

  return {
    ok: false,
    response: adminPurgeJsonResponse(
      {
        purged: false,
        success: false,
        code: 'UNAUTHORIZED_ADMIN',
        error: 'Invalid admin purge credential.',
      },
      401
    ),
  };
}

async function deleteAllRowsFromD1TableSafe(db: D1Database, tableName: string): Promise<number> {
  // Strict allowlist of purgeable D1 tables to prevent any dynamic SQL injection
  const ALLOWED_TABLES = new Set([
    'donated_outbounds',
    'node_health_reports',
    'node_failure_reports',
    'quality_check_logs',
  ]);
  if (!ALLOWED_TABLES.has(tableName)) return 0;

  try {
    const countRow = await db
      .prepare(`SELECT COUNT(*) AS cnt FROM ${tableName}`)
      .first<{ cnt?: number }>();
    const before = Math.max(0, Number(countRow?.cnt || 0));
    await db.prepare(`DELETE FROM ${tableName}`).run();
    return before;
  } catch {
    // Table may not exist in older D1 schemas; safely skip
    return 0;
  }
}

/**
 * POST /admin/nodes/purge (and /api/admin/nodes/purge)
 *
 * Securely wipes all harvested & donated nodes across:
 *   1. Turso (`harvested_nodes`, `harvester_run_history`)
 *   2. Cloudflare D1 (`donated_outbounds` & stale node health tables)
 *   3. Upstash Redis (all `cache:nodes:*`, `cache:sub:*`, `cache:compiled:*`, `cache:isp:*` keys + epoch bump)
 *   4. Cloudflare KV (`SENTRA_KV`) & Worker isolate RAM caches
 *   5. Cloudflare Edge Cache (`caches.default`) entries for `/nodes`, `/sub`, and snapshots
 */
export async function handleAdminNodesPurge(
  request: Request,
  env: Env,
  ctx?: ExecutionContext
): Promise<Response> {
  const auth = await verifyAdminPurgeAuth(request, env);
  if (!auth.ok) return auth.response;

  const purgedAt = new Date().toISOString();

  // 1. Purge Turso node & history tables
  const tursoResult = await purgeAllNodesInTurso(env);

  // 2. Purge D1 node & stale health tables
  const d1DonatedDeleted = await deleteAllRowsFromD1TableSafe(env.DB, 'donated_outbounds');
  const d1HealthDeleted =
    (await deleteAllRowsFromD1TableSafe(env.DB, 'node_health_reports')) +
    (await deleteAllRowsFromD1TableSafe(env.DB, 'node_failure_reports')) +
    (await deleteAllRowsFromD1TableSafe(env.DB, 'quality_check_logs'));
  const d1TotalDeleted = d1DonatedDeleted + d1HealthDeleted;

  // 3. Flush Upstash Redis node & subscription keys
  const upstashResult = await flushNodeAndSubCachesUpstash(env);

  // 4 & 5. Invalidate Worker L1 RAM, Cloudflare KV, and Cloudflare Edge Cache
  const [, , edgeNodesDeleted] = await Promise.all([
    invalidateNodesCache(env.DB, env.SENTRA_KV, request, env),
    invalidateActiveNodesKvCache(env.DB, env.SENTRA_KV),
    invalidateEdgeNodesCache(request),
    invalidateEdgeIntelligenceCache(request),
  ]);

  const totalDeletedRows = tursoResult.totalDeleted + d1TotalDeleted;

  dispatchTursoBackgroundWrite(ctx, () =>
    logSecurityAuditToTurso(env, {
      eventType: 'admin_nodes_full_purge',
      severity: 'warn',
      actor: 'admin_api',
      ipAddress: extractClientIp(request),
      route: new URL(request.url).pathname,
      details: {
        deleted_rows: totalDeletedRows,
        turso_deleted: tursoResult.totalDeleted,
        d1_deleted: d1TotalDeleted,
        upstash_deleted_keys: upstashResult.deletedKeys,
        edge_cache_purged: edgeNodesDeleted,
      },
    })
  );

  return adminPurgeJsonResponse({
    purged: true,
    success: true,
    deleted_rows: totalDeletedRows,
    turso: {
      configured: tursoResult.configured,
      ok: tursoResult.ok,
      deleted_harvested_nodes: tursoResult.deletedHarvestedNodes,
      deleted_run_history: tursoResult.deletedRunHistory,
    },
    d1: {
      deleted_donated_outbounds: d1DonatedDeleted,
      deleted_health_rows: d1HealthDeleted,
    },
    upstash: {
      ok: upstashResult.ok,
      deleted_keys: upstashResult.deletedKeys,
      epoch_bumped: upstashResult.epochBumped,
    },
    edge_cache_purged: edgeNodesDeleted,
    purged_at: purgedAt,
  });
}
