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

const COUNTRY_DISPLAY_NAMES: Record<string, string> = {
  DE: 'Germany',
  NL: 'Netherlands',
  US: 'United States',
  GB: 'United Kingdom',
  UK: 'United Kingdom',
  FR: 'France',
  FI: 'Finland',
  SE: 'Sweden',
  NO: 'Norway',
  DK: 'Denmark',
  CH: 'Switzerland',
  AT: 'Austria',
  PL: 'Poland',
  IT: 'Italy',
  ES: 'Spain',
  PT: 'Portugal',
  IE: 'Ireland',
  BE: 'Belgium',
  CZ: 'Czechia',
  RO: 'Romania',
  BG: 'Bulgaria',
  HU: 'Hungary',
  UA: 'Ukraine',
  TR: 'Turkey',
  AE: 'UAE',
  SG: 'Singapore',
  JP: 'Japan',
  KR: 'South Korea',
  HK: 'Hong Kong',
  TW: 'Taiwan',
  IN: 'India',
  AU: 'Australia',
  CA: 'Canada',
  BR: 'Brazil',
  RU: 'Russia',
  LV: 'Latvia',
  LT: 'Lithuania',
  EE: 'Estonia',
  MD: 'Moldova',
  GR: 'Greece',
  IR: 'Iran',
  XX: 'Global',
};

/**
 * Resolves a clean, emoji-free country name from an ISO-2 code or raw country_name label.
 */
export function resolveCleanCountryName(
  countryCode?: string | null,
  countryName?: string | null
): string {
  const code = String(countryCode || '').trim().toUpperCase();
  if (code && COUNTRY_DISPLAY_NAMES[code]) {
    return COUNTRY_DISPLAY_NAMES[code];
  }
  const stripped = String(countryName || '')
    .replace(/[\u{1F1E6}-\u{1F1FF}\u{1F300}-\u{1FAFF}\u{2600}-\u{27BF}]/gu, '')
    .replace(/\s+/g, ' ')
    .trim();
  if (stripped) return stripped;
  return code && code !== 'XX' ? code : 'Global';
}

/**
 * Builds the standardized server display name (`{CountryName} #{index + 1}`),
 * completely hiding raw donated config remarks, channel IDs, or advertising text.
 */
export function formatStandardizedServerName(
  countryCode: string | null | undefined,
  countryName: string | null | undefined,
  index: number
): string {
  const cleanCountry = resolveCleanCountryName(countryCode, countryName);
  const rank = Math.max(1, Math.floor(index) + 1);
  return `${cleanCountry} #${rank}`;
}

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

  return a.id.localeCompare(b.id);
}

/**
 * Normalizes every server outbound's display `name` to `{CountryName} #{rank}`
 * based on per-country quality/latency ranking while preserving `id` and `tag`
 * intact for sing-box routing.
 */
export function normalizeOutboundsDisplayNames(
  outbounds: readonly LiveOutboundNode[],
  livePings: Record<string, number | null> = {}
): LiveOutboundNode[] {
  const byCountry = new Map<string, LiveOutboundNode[]>();
  for (const node of outbounds) {
    const code = (node.country_code || 'XX').trim().toUpperCase() || 'XX';
    const list = byCountry.get(code);
    if (list) {
      list.push(node);
    } else {
      byCountry.set(code, [node]);
    }
  }

  const cleanNameById = new Map<string, { name: string; countryName: string; flag: string }>();
  for (const [code, list] of byCountry.entries()) {
    const sorted = [...list].sort((a, b) => compareQualityAndLatency(a, b, livePings));
    sorted.forEach((node, idx) => {
      const cleanCountry = resolveCleanCountryName(code, node.country_name);
      const rawFlag = (node.flag || '').trim();
      const flag = rawFlag && rawFlag !== '🌐' ? rawFlag : countryCodeToFlag(code);
      cleanNameById.set(node.id, {
        name: `${cleanCountry} #${idx + 1}`,
        countryName: cleanCountry,
        flag,
      });
    });
  }

  return outbounds.map((node) => {
    const mapped = cleanNameById.get(node.id);
    if (!mapped) return node;
    return {
      ...node,
      name: mapped.name,
      country_name: mapped.countryName,
      flag: mapped.flag,
    };
  });
}

/**
 * Filters to healthy servers (`is_online !== false`), groups them by country,
 * sorts inside each country by `health_score` descending then lowest positive latency
 * ascending, limits each country to at most Top 5 servers, assigns standardized
 * `{CountryName} #{index + 1}` names, and omits empty countries.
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
    const countryName = resolveCleanCountryName(code, node.country_name);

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
    const sliced = sorted.slice(0, Math.max(1, maxPerCountry)).map((node, index) => ({
      ...node,
      name: formatStandardizedServerName(countryCode, entry.countryName, index),
      country_name: entry.countryName,
      flag: node.flag && node.flag !== '🌐' ? node.flag : entry.flag,
    }));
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
