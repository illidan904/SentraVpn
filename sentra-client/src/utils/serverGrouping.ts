import type { LiveOutboundNode } from '../types/sentra';
import { countryCodeToFlag } from './proxyParser';
import { resolveOutboundLatency } from './pingOptimization';

export interface CountryServerGroup {
  countryCode: string;
  countryName: string;
  flag: string;
  totalHealthyCount: number;
  nodes: LiveOutboundNode[];
}

export interface GroupedCountryServersResult {
  groups: CountryServerGroup[];
  fastestNodeId: string | null;
  totalVisibleNodes: number;
}

export const MAX_NODES_PER_COUNTRY = 5;

function compareQualityAndLatency(
  a: LiveOutboundNode,
  b: LiveOutboundNode,
  livePings: Record<string, number | null>
): number {
  const healthA = Number.isFinite(a.health_score) ? a.health_score : 0;
  const healthB = Number.isFinite(b.health_score) ? b.health_score : 0;
  if (healthB !== healthA) {
    return healthB - healthA;
  }

  const latA = resolveOutboundLatency(a, livePings);
  const latB = resolveOutboundLatency(b, livePings);

  const aValid = latA.latencyMs !== null && latA.latencyMs > 0;
  const bValid = latB.latencyMs !== null && latB.latencyMs > 0;
  if (aValid && bValid && latA.latencyMs !== latB.latencyMs) {
    return (latA.latencyMs as number) - (latB.latencyMs as number);
  }
  if (aValid !== bValid) {
    return aValid ? -1 : 1;
  }

  if (a.is_official !== b.is_official) {
    return a.is_official ? -1 : 1;
  }

  return a.name.localeCompare(b.name);
}

/**
 * Filters to healthy servers (`is_online !== false`), groups them by country,
 * sorts inside each country by `health_score` descending then lowest positive latency
 * ascending, limits each country to at most Top 5 servers, and omits empty countries.
 */
export function buildGroupedCountryServers(
  outbounds: readonly LiveOutboundNode[],
  livePings: Record<string, number | null>,
  maxPerCountry = MAX_NODES_PER_COUNTRY
): GroupedCountryServersResult {
  const healthyNodes = outbounds.filter((node) => node.is_online !== false);
  const byCountry = new Map<string, { countryName: string; flag: string; nodes: LiveOutboundNode[] }>();

  for (const node of healthyNodes) {
    const code = (node.country_code || 'XX').trim().toUpperCase() || 'XX';
    const rawFlag = (node.flag || '').trim();
    const flag = rawFlag && rawFlag !== '🌐' ? rawFlag : countryCodeToFlag(code);
    const countryName = (node.country_name || '').trim() || (code === 'XX' ? 'Global' : code);

    const existing = byCountry.get(code);
    if (existing) {
      existing.nodes.push(node);
      if (existing.flag === '🌐' && flag !== '🌐') {
        existing.flag = flag;
      }
      if (existing.countryName === code && countryName !== code) {
        existing.countryName = countryName;
      }
    } else {
      byCountry.set(code, {
        countryName,
        flag,
        nodes: [node],
      });
    }
  }

  const groups: CountryServerGroup[] = [];
  for (const [countryCode, entry] of byCountry.entries()) {
    if (entry.nodes.length === 0) continue;
    const sorted = [...entry.nodes].sort((a, b) => compareQualityAndLatency(a, b, livePings));
    const sliced = sorted.slice(0, Math.max(1, maxPerCountry));
    groups.push({
      countryCode,
      countryName: entry.countryName,
      flag: entry.flag,
      totalHealthyCount: sorted.length,
      nodes: sliced,
    });
  }

  groups.sort((a, b) => {
    const bestDiff = compareQualityAndLatency(a.nodes[0], b.nodes[0], livePings);
    if (bestDiff !== 0) return bestDiff;
    return a.countryName.localeCompare(b.countryName);
  });

  // Identify the single fastest positive-latency node among displayed nodes
  let fastestNodeId: string | null = null;
  let bestLatency = Number.POSITIVE_INFINITY;
  let totalVisibleNodes = 0;

  for (const group of groups) {
    for (const node of group.nodes) {
      totalVisibleNodes += 1;
      const lat = resolveOutboundLatency(node, livePings).latencyMs;
      if (lat !== null && lat > 0 && lat < bestLatency) {
        bestLatency = lat;
        fastestNodeId = node.id;
      }
    }
  }

  return {
    groups,
    fastestNodeId,
    totalVisibleNodes,
  };
}
