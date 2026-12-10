import type { DonatedOutboundRow } from './types.ts';

export const HARVESTED_FRESH_WINDOW_MS = 90 * 60 * 1000; // 90 minutes (3 missed 30-min harvester cycles)

/**
 * Serves all active admin/donated nodes alongside freshly verified harvested nodes:
 * - Non-harvested (`is_harvested != 1`) nodes are always kept as-is.
 * - Harvested (`is_harvested == 1`) nodes are immediately eligible as soon as they
 *   are active and verified within the last 90 minutes (no `consecutive_passes >= 2` quarantine gate).
 */
export function filterEligibleActiveDonatedNodes(
  rows: DonatedOutboundRow[],
  nowMs: number = Date.now()
): DonatedOutboundRow[] {
  const nonHarvested: DonatedOutboundRow[] = [];
  const activeHarvested: DonatedOutboundRow[] = [];

  for (const row of rows) {
    if (Number(row.is_harvested || 0) !== 1) {
      nonHarvested.push(row);
      continue;
    }

    if (row.status && row.status !== 'active') {
      continue;
    }

    const verifiedIso = row.last_verified_at || row.last_checked_at || row.updated_at || '';
    const verifiedMs = Date.parse(verifiedIso);
    if (!Number.isFinite(verifiedMs) || nowMs - verifiedMs > HARVESTED_FRESH_WINDOW_MS) {
      continue;
    }

    activeHarvested.push(row);
  }

  activeHarvested.sort((a, b) => {
    const latA = Number(a.avg_latency_ms || a.latency_ms || 9999);
    const latB = Number(b.avg_latency_ms || b.latency_ms || 9999);
    if (latA !== latB) return latA - latB;
    return (b.quality_score ?? b.health_score ?? 0) - (a.quality_score ?? a.health_score ?? 0);
  });

  return [...nonHarvested, ...activeHarvested];
}
