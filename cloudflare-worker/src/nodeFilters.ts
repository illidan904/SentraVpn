import type { DonatedOutboundRow } from './types.ts';

const HARVESTED_FRESH_WINDOW_MS = 4 * 60 * 60 * 1000;
const MIN_TOTAL_NODES_FOR_SINGLE_PASS_FALLBACK = 5;

/**
 * Enforces strict quality-gate serving policy without touching admin/donated non-harvested nodes:
 * - Non-harvested (`is_harvested != 1`) nodes are always kept as-is.
 * - Harvested (`is_harvested == 1`) nodes require verification within the last 4 hours AND
 *   `consecutive_passes >= 2`.
 * - Fallback: if total eligible active nodes < 5, freshly verified 1-pass harvested nodes
 *   (still within 4 hours) are appended by highest `quality_score` / lowest `avg_latency_ms`
 *   until reaching 5 total nodes (or exhausting eligible 1-pass candidates).
 */
export function filterEligibleActiveDonatedNodes(
  rows: DonatedOutboundRow[],
  nowMs: number = Date.now()
): DonatedOutboundRow[] {
  const nonHarvested: DonatedOutboundRow[] = [];
  const multiPassHarvested: DonatedOutboundRow[] = [];
  const singlePassHarvested: DonatedOutboundRow[] = [];

  for (const row of rows) {
    if (Number(row.is_harvested || 0) !== 1) {
      nonHarvested.push(row);
      continue;
    }

    const verifiedIso = row.last_verified_at || row.last_checked_at || row.updated_at || '';
    const verifiedMs = Date.parse(verifiedIso);
    if (!Number.isFinite(verifiedMs) || nowMs - verifiedMs > HARVESTED_FRESH_WINDOW_MS) {
      continue;
    }

    const passes = Number(row.consecutive_passes || 0);
    if (passes >= 2) {
      multiPassHarvested.push(row);
    } else if (passes >= 1) {
      singlePassHarvested.push(row);
    }
  }

  const combined = [...nonHarvested, ...multiPassHarvested];
  if (combined.length < MIN_TOTAL_NODES_FOR_SINGLE_PASS_FALLBACK && singlePassHarvested.length > 0) {
    singlePassHarvested.sort((a, b) => {
      const scoreDiff = (b.quality_score ?? b.health_score ?? 0) - (a.quality_score ?? a.health_score ?? 0);
      if (scoreDiff !== 0) return scoreDiff;
      return (a.avg_latency_ms || a.latency_ms || 9999) - (b.avg_latency_ms || b.latency_ms || 9999);
    });
    const needed = MIN_TOTAL_NODES_FOR_SINGLE_PASS_FALLBACK - combined.length;
    combined.push(...singlePassHarvested.slice(0, needed));
  }

  return combined;
}
