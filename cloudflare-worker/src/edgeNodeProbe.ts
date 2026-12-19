import { parseUtcTimestampMs } from './nodeFilters.ts';
import { isBlockedHost } from './security.ts';
import {
  fetchRecentPendingHarvestedNodesFromTurso,
  getTursoNodesDiagnosticStats,
  promoteTursoHarvestedNodesActive,
  type TursoNodesDiagnosticStats,
} from './turso.ts';
import type { Env } from './types.ts';

export interface EdgeProbeResult {
  reachable: boolean;
  latencyMs: number;
  reason?: string;
}

export type EdgeProbeOverrideFn = (
  host: string,
  port: number,
  timeoutMs: number
) => Promise<EdgeProbeResult>;

export interface D1NodesDiagnosticStats {
  total: number;
  active: number;
  pending: number;
  offline: number;
  coreActive: number;
}

export interface NodeRepositoryDiagnostics {
  d1: D1NodesDiagnosticStats;
  turso: TursoNodesDiagnosticStats;
  panelsActive: number;
  panelsTotal: number;
}

export interface LastEdgeProbeSummary {
  probed: number;
  promotedD1: number;
  promotedTurso: number;
  failureReasons: string[];
  timestampIso: string;
}

const DEFAULT_PENDING_WINDOW_MINUTES = 30;
const MAX_PENDING_PROBE_BATCH = 8;
const PROBE_TIMEOUT_MS = 2500;
const TLS_CAPABLE_PORTS = new Set([443, 8443, 2053, 2083, 2087, 2096]);
const GITHUB_HARVESTER_COOLDOWN_MS = 5 * 60_000;

let probeOverrideForTests: EdgeProbeOverrideFn | null = null;
let lastGithubDispatchMs = 0;
let lastProbeSummary: LastEdgeProbeSummary | null = null;

export function getLastEdgeProbeSummary(): LastEdgeProbeSummary | null {
  return lastProbeSummary;
}

export function setEdgeNodeProbeOverrideForTests(fn: EdgeProbeOverrideFn | null): void {
  probeOverrideForTests = fn;
}

export function resetEdgeProbeStateForTests(): void {
  probeOverrideForTests = null;
  lastGithubDispatchMs = 0;
  lastProbeSummary = null;
}

function isValidExternalEndpoint(host: string, port: number): { ok: true; host: string; port: number } | { ok: false; reason: string } {
  const cleanHost = String(host || '').trim().replace(/^\[|\]$/g, '');
  const numericPort = Number(port);
  if (!cleanHost || cleanHost.length > 253) {
    return { ok: false, reason: 'INVALID_HOST' };
  }
  if (!Number.isInteger(numericPort) || numericPort < 1 || numericPort > 65535) {
    return { ok: false, reason: 'INVALID_PORT' };
  }
  if (isBlockedHost(cleanHost)) {
    return { ok: false, reason: 'SSRF_BLOCKED_HOST' };
  }
  return { ok: true, host: cleanHost, port: numericPort };
}

/**
 * SSRF-safe edge TCP/TLS reachability check for recently added pending nodes.
 * Rejects loopback, RFC1918, link-local, metadata, and internal hostnames.
 */
export async function probeEdgeEndpointReachability(
  host: string,
  port: number,
  timeoutMs: number = PROBE_TIMEOUT_MS
): Promise<EdgeProbeResult> {
  const checked = isValidExternalEndpoint(host, port);
  if (!checked.ok) {
    return { reachable: false, latencyMs: 0, reason: checked.reason };
  }

  const safeTimeout = Math.max(500, Math.min(5000, Math.floor(timeoutMs)));
  if (probeOverrideForTests) {
    return await probeOverrideForTests(checked.host, checked.port, safeTimeout);
  }

  const startedAt = Date.now();

  // 1. Prefer Cloudflare Workers native TCP socket connect (`cloudflare:sockets`) loaded dynamically
  //    so Node.js unit-test ESM loader never attempts to resolve the `cloudflare:` scheme statically.
  try {
    const cfSocketsSpecifier = ['cloudflare', 'sockets'].join(':');
    const socketsMod = (await import(/* @vite-ignore */ cfSocketsSpecifier)) as {
      connect?: (addr: { hostname: string; port: number }) => {
        opened: Promise<unknown>;
        close: () => Promise<void>;
      };
    };
    if (typeof socketsMod?.connect === 'function') {
      const socket = socketsMod.connect({ hostname: checked.host, port: checked.port });
      let timer: ReturnType<typeof setTimeout> | undefined;
      try {
        await Promise.race([
          socket.opened,
          new Promise<never>((_, reject) => {
            timer = setTimeout(() => reject(new Error('TCP_CONNECT_TIMEOUT')), safeTimeout);
          }),
        ]);
        const latencyMs = Math.max(1, Date.now() - startedAt);
        return { reachable: true, latencyMs };
      } finally {
        if (timer) clearTimeout(timer);
        await Promise.resolve(socket.close()).catch(() => undefined);
      }
    }
  } catch {
    // Fall through to TLS/HTTPS fetch reachability probe on TLS ports
  }

  // 2. HTTPS TLS reachability fallback (any HTTP status proves TCP + TLS handshake succeeded)
  if (TLS_CAPABLE_PORTS.has(checked.port)) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), safeTimeout);
    try {
      const formattedHost = checked.host.includes(':') ? `[${checked.host}]` : checked.host;
      await fetch(`https://${formattedHost}:${checked.port}/`, {
        method: 'HEAD',
        redirect: 'manual',
        signal: controller.signal,
      });
      const latencyMs = Math.max(1, Date.now() - startedAt);
      return { reachable: true, latencyMs };
    } catch (err) {
      return {
        reachable: false,
        latencyMs: 0,
        reason: err instanceof Error ? err.message : 'TLS_PROBE_FAILED',
      };
    } finally {
      clearTimeout(timer);
    }
  }

  return { reachable: false, latencyMs: 0, reason: 'TCP_PROBE_UNAVAILABLE' };
}

export async function collectNodeRepositoryDiagnostics(
  env: Pick<Env, 'DB' | 'TURSO_DATABASE_URL' | 'TURSO_AUTH_TOKEN'>
): Promise<NodeRepositoryDiagnostics> {
  const d1: D1NodesDiagnosticStats = {
    total: 0,
    active: 0,
    pending: 0,
    offline: 0,
    coreActive: 0,
  };

  try {
    const statusRes = await env.DB.prepare(
      `SELECT LOWER(COALESCE(status, 'inactive')) AS status, COUNT(*) AS cnt
       FROM donated_outbounds
       GROUP BY LOWER(COALESCE(status, 'inactive'))`
    ).all<{ status: string; cnt: number }>();

    for (const row of statusRes.results || []) {
      const st = String(row.status || '').toLowerCase();
      const cnt = Math.max(0, Number(row.cnt || 0));
      d1.total += cnt;
      if (st === 'active') d1.active += cnt;
      else if (st === 'pending') d1.pending += cnt;
      else d1.offline += cnt;
    }
  } catch {
    // Ignore if table is absent in minimal mock test DBs
  }

  try {
    const coreRow = await env.DB.prepare(
      `SELECT COUNT(*) AS cnt
       FROM outbounds
       WHERE is_active = 1 AND server_address != '127.0.0.1'`
    ).first<{ cnt: number }>();
    d1.coreActive = Math.max(0, Number(coreRow?.cnt || 0));
  } catch {
    d1.coreActive = 0;
  }

  let panelsActive = 0;
  let panelsTotal = 0;
  try {
    const panelRes = await env.DB.prepare(
      `SELECT LOWER(COALESCE(status, 'offline')) AS status, COUNT(*) AS cnt
       FROM donated_panels
       GROUP BY LOWER(COALESCE(status, 'offline'))`
    ).all<{ status: string; cnt: number }>();
    for (const row of panelRes.results || []) {
      const cnt = Math.max(0, Number(row.cnt || 0));
      panelsTotal += cnt;
      if (String(row.status || '').toLowerCase() === 'active') {
        panelsActive += cnt;
      }
    }
  } catch {
    panelsActive = 0;
    panelsTotal = 0;
  }

  const turso = await getTursoNodesDiagnosticStats(env);

  return { d1, turso, panelsActive, panelsTotal };
}

async function triggerOptionalHarvesterDispatch(env: Pick<Env, 'GITHUB_TOKEN'>, nowMs: number): Promise<void> {
  const token = String(env.GITHUB_TOKEN || '').trim();
  if (!token) return;
  if (nowMs - lastGithubDispatchMs < GITHUB_HARVESTER_COOLDOWN_MS) return;
  lastGithubDispatchMs = nowMs;

  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 2500);
    try {
      await fetch(
        'https://api.github.com/repos/illidan904/SentraVpn/actions/workflows/node-harvester.yml/dispatches',
        {
          method: 'POST',
          headers: {
            Authorization: `Bearer ${token}`,
            Accept: 'application/vnd.github+json',
            'User-Agent': 'SentraVPN-Worker',
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({ ref: 'main' }),
          signal: controller.signal,
        }
      );
    } finally {
      clearTimeout(timer);
    }
  } catch {
    // Non-blocking best effort
  }
}

interface PendingD1NodeRow {
  id: number;
  server_address: string;
  server_port: number;
  created_at?: string | null;
  updated_at?: string | null;
  last_checked_at?: string | null;
}

export async function inspectAndPromoteWhenZeroActiveNodes(
  env: Pick<
    Env,
    'DB' | 'TURSO_DATABASE_URL' | 'TURSO_AUTH_TOKEN' | 'GITHUB_TOKEN'
  >,
  options: {
    withinMinutes?: number;
    nowMs?: number;
  } = {}
): Promise<{
  diagnostics: NodeRepositoryDiagnostics;
  probed: number;
  promotedD1: number;
  promotedTurso: number;
}> {
  const nowMs = options.nowMs ?? Date.now();
  const withinMinutes = Math.max(1, options.withinMinutes ?? DEFAULT_PENDING_WINDOW_MINUTES);
  const cutoffMs = nowMs - withinMinutes * 60_000;

  const diagnostics = await collectNodeRepositoryDiagnostics(env);
  console.warn(
    '[Sentra Zero Active Nodes]',
    JSON.stringify({
      d1_total: diagnostics.d1.total,
      d1_active: diagnostics.d1.active,
      d1_pending: diagnostics.d1.pending,
      d1_offline: diagnostics.d1.offline,
      d1_core_active: diagnostics.d1.coreActive,
      turso_configured: diagnostics.turso.configured,
      turso_total: diagnostics.turso.total,
      turso_active: diagnostics.turso.active,
      turso_pending: diagnostics.turso.pending,
      turso_offline: diagnostics.turso.offline,
      panels_active: diagnostics.panelsActive,
    })
  );

  // Fetch recent pending rows from D1 & Turso
  let d1Pending: PendingD1NodeRow[] = [];
  if (diagnostics.d1.pending > 0) {
    try {
      const res = await env.DB.prepare(
        `SELECT id, server_address, server_port, created_at, updated_at, last_checked_at
         FROM donated_outbounds
         WHERE status = 'pending'
         ORDER BY id DESC
         LIMIT 16`
      ).all<PendingD1NodeRow>();
      d1Pending = (res.results || []).filter((r) => {
        const tsStr = r.updated_at || r.created_at || r.last_checked_at || '';
        const tsMs = parseUtcTimestampMs(tsStr);
        return !Number.isFinite(tsMs) || tsMs >= cutoffMs;
      });
    } catch {
      d1Pending = [];
    }
  }

  const tursoPending =
    diagnostics.turso.configured && diagnostics.turso.pending > 0
      ? await fetchRecentPendingHarvestedNodesFromTurso(env, withinMinutes, MAX_PENDING_PROBE_BATCH, nowMs)
      : [];

  type ProbeCandidate =
    | { target: 'd1'; id: number; host: string; port: number }
    | { target: 'turso'; id: number; host: string; port: number };

  const candidates: ProbeCandidate[] = [
    ...d1Pending.map((r) => ({
      target: 'd1' as const,
      id: r.id,
      host: r.server_address,
      port: Number(r.server_port || 0),
    })),
    ...tursoPending.map((t) => ({
      target: 'turso' as const,
      id: t.tursoId,
      host: t.row.server_address,
      port: Number(t.row.server_port || 0),
    })),
  ].slice(0, MAX_PENDING_PROBE_BATCH);

  if (candidates.length === 0) {
    lastProbeSummary = {
      probed: 0,
      promotedD1: 0,
      promotedTurso: 0,
      failureReasons:
        diagnostics.d1.pending + diagnostics.turso.pending > 0
          ? [`pending_older_than_${withinMinutes}m`]
          : ['no_pending_candidates'],
      timestampIso: new Date(nowMs).toISOString(),
    };
    await triggerOptionalHarvesterDispatch(env, nowMs);
    return { diagnostics, probed: 0, promotedD1: 0, promotedTurso: 0 };
  }

  const probeResults = await Promise.all(
    candidates.map(async (cand) => ({
      cand,
      res: await probeEdgeEndpointReachability(cand.host, cand.port, PROBE_TIMEOUT_MS),
    }))
  );

  const d1Updates: Array<{ id: number; latencyMs: number }> = [];
  const tursoUpdates: Array<{ tursoId: number; latencyMs: number }> = [];
  const failureReasonCounts = new Map<string, number>();

  for (const { cand, res } of probeResults) {
    if (!res.reachable) {
      const reasonKey = String(res.reason || 'UNREACHABLE').trim().slice(0, 64);
      failureReasonCounts.set(reasonKey, (failureReasonCounts.get(reasonKey) || 0) + 1);
      continue;
    }
    if (cand.target === 'd1') {
      d1Updates.push({ id: cand.id, latencyMs: res.latencyMs });
    } else {
      tursoUpdates.push({ tursoId: cand.id, latencyMs: res.latencyMs });
    }
  }

  let promotedD1 = 0;
  if (d1Updates.length > 0) {
    const nowIso = new Date(nowMs).toISOString();
    const stmts = d1Updates.map((u) =>
      env.DB.prepare(
        `UPDATE donated_outbounds
         SET status = 'active',
             latency_ms = ?,
             health_score = MAX(COALESCE(health_score, 80), 85),
             consecutive_failures = 0,
             rejection_reason = NULL,
             last_verified_at = ?,
             last_online_at = ?,
             last_checked_at = ?,
             updated_at = ?
         WHERE id = ?`
      ).bind(
        Math.max(1, Math.min(9999, Math.round(u.latencyMs || 80))),
        nowIso,
        nowIso,
        nowIso,
        nowIso,
        u.id
      )
    );
    if (typeof env.DB.batch === 'function') {
      await env.DB.batch(stmts);
    } else {
      for (const s of stmts) {
        await s.run();
      }
    }
    promotedD1 = d1Updates.length;
  }

  const promotedTurso = await promoteTursoHarvestedNodesActive(env, tursoUpdates, nowMs);
  lastProbeSummary = {
    probed: candidates.length,
    promotedD1,
    promotedTurso,
    failureReasons: Array.from(failureReasonCounts.entries()).map(
      ([reason, count]) => `${reason}(${count})`
    ),
    timestampIso: new Date(nowMs).toISOString(),
  };

  if (promotedD1 + promotedTurso === 0) {
    await triggerOptionalHarvesterDispatch(env, nowMs);
  }

  return {
    diagnostics,
    probed: candidates.length,
    promotedD1,
    promotedTurso,
  };
}
