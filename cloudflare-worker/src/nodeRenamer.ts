/**
 * Non-destructive node renaming helpers for proxy URIs and sing-box outbounds.
 *
 * Core invariant: NEVER re-serialize, rebuild, or strip proxy connection parameters
 * when branding node display names / outbound tags. Perform surgical label/tag
 * replacement only so TLS, Reality, uTLS, transport, multiplex, bandwidth, and
 * raw URI query parameter ordering remain 100% intact.
 */

export const COUNTRY_DISPLAY_NAMES: Record<string, string> = {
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

const HASH_FRAGMENT_SCHEMES = new Set([
  'vless',
  'trojan',
  'hy2',
  'hysteria2',
  'tuic',
  'ss',
  'wg',
  'wireguard',
]);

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

export function sanitizeDisplayName(
  rawName: string | null | undefined,
  fallback = 'Sentra | Global #1'
): string {
  const cleaned = String(rawName ?? '')
    .replace(/[\x00-\x1F\x7F]+/g, ' ')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, 96);
  return cleaned || fallback;
}

/**
 * Formats the canonical Sentra branded display name, e.g. `Sentra | Germany #1`.
 */
export function formatBrandedDisplayName(
  countryCode?: string | null,
  countryName?: string | null,
  rank = 1
): string {
  const cleanCountry = resolveCleanCountryName(countryCode, countryName);
  const safeRank = Number.isInteger(rank) && rank > 0 ? rank : 1;
  return `Sentra | ${cleanCountry} #${safeRank}`;
}

function decodeBase64Utf8(input: string): string {
  const compact = input.replace(/\s+/g, '').replace(/-/g, '+').replace(/_/g, '/');
  const padLen = compact.length % 4;
  const padded = padLen === 0 ? compact : compact + '='.repeat(4 - padLen);
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  return new TextDecoder().decode(bytes);
}

function encodeBase64Utf8(input: string): string {
  const bytes = new TextEncoder().encode(input);
  let binary = '';
  const chunkSize = 0x8000;
  for (let i = 0; i < bytes.length; i += chunkSize) {
    const slice = bytes.subarray(i, Math.min(i + chunkSize, bytes.length));
    for (let j = 0; j < slice.length; j += 1) {
      binary += String.fromCharCode(slice[j]);
    }
  }
  return btoa(binary);
}

/**
 * Surgically renames a proxy URI without ever reconstructing connection parameters:
 * - For `vless://`, `trojan://`, `hy2://`, `hysteria2://`, `tuic://`, `ss://`, `wg://`, `wireguard://`:
 *   Splits strictly at the first `#` (never calls `new URL()`), preserving the base URI
 *   100% byte-for-byte untouched and appending `#${encodeURIComponent(newDisplayName)}`.
 * - For `vmess://`:
 *   Decodes the Base64 JSON payload, updates ONLY `"ps"` to `newDisplayName` while leaving
 *   every other JSON property untouched, and re-encodes to Base64.
 */
export function renameUriNonDestructively(rawUri: string, newDisplayName: string): string {
  if (typeof rawUri !== 'string') return '';
  const trimmed = rawUri.trim();
  if (!trimmed) return rawUri;

  const schemeMatch = trimmed.match(/^([a-zA-Z0-9+.-]+):\/\//);
  if (!schemeMatch) return rawUri;

  const scheme = schemeMatch[1].toLowerCase();
  const safeName = sanitizeDisplayName(newDisplayName);

  if (scheme === 'vmess') {
    const payloadRaw = trimmed.slice(schemeMatch[0].length).trim();
    if (!payloadRaw) return rawUri;
    try {
      const decoded = decodeBase64Utf8(payloadRaw);
      const parsed = JSON.parse(decoded) as unknown;
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
        return rawUri;
      }
      const updated = {
        ...(parsed as Record<string, unknown>),
        ps: safeName,
      };
      return `vmess://${encodeBase64Utf8(JSON.stringify(updated))}`;
    } catch {
      return rawUri;
    }
  }

  if (HASH_FRAGMENT_SCHEMES.has(scheme)) {
    const hashIdx = trimmed.indexOf('#');
    const base = hashIdx === -1 ? trimmed : trimmed.slice(0, hashIdx);
    return `${base}#${encodeURIComponent(safeName)}`;
  }

  return rawUri;
}

/**
 * Surgically renames a `sing-box` outbound object by shallow-cloning the original raw
 * outbound and overwriting ONLY `outbound.tag = newUniqueTag`.
 * Never touches or strips protocol, `tls`, `reality`, `utls`, `transport`, `multiplex`,
 * bandwidth (`up_mbps`/`down_mbps`), or custom fields.
 */
export function renameOutboundNonDestructively<T extends Record<string, unknown>>(
  outbound: T,
  newUniqueTag: string
): T {
  const safeTag = sanitizeDisplayName(newUniqueTag);
  return {
    ...outbound,
    tag: safeTag,
  };
}

export interface UniqueTagAllocator {
  reserveExact(preferredTag: string): string;
  reserveForNode(params: {
    displayName?: string | null;
    countryCode?: string | null;
    countryName?: string | null;
    maxPerCountry?: number;
  }): string | null;
}

/**
 * Guarantees strictly unique outbound tags across an entire `sing-box` config or
 * subscription export while tracking per-country ranks and optional per-country caps.
 */
export function createUniqueTagAllocator(reservedTags: Iterable<string> = []): UniqueTagAllocator {
  const usedTags = new Set<string>(reservedTags);
  const countByCountry = new Map<string, number>();

  const reserveExact = (preferredTag: string): string => {
    const clean = sanitizeDisplayName(preferredTag);
    if (!usedTags.has(clean)) {
      usedTags.add(clean);
      return clean;
    }

    const numbered = clean.match(/^(.*)#(\d+)$/);
    if (numbered) {
      const prefix = numbered[1];
      let rank = Number(numbered[2]) + 1;
      while (usedTags.has(`${prefix}#${rank}`)) {
        rank += 1;
      }
      const candidate = `${prefix}#${rank}`;
      usedTags.add(candidate);
      return candidate;
    }

    let dupIdx = 2;
    while (usedTags.has(`${clean} (${dupIdx})`)) {
      dupIdx += 1;
    }
    const candidate = `${clean} (${dupIdx})`;
    usedTags.add(candidate);
    return candidate;
  };

  const reserveForNode = (params: {
    displayName?: string | null;
    countryCode?: string | null;
    countryName?: string | null;
    maxPerCountry?: number;
  }): string | null => {
    const cleanCountry = resolveCleanCountryName(params.countryCode, params.countryName);
    const countryKey = cleanCountry.toLowerCase();
    const currentCount = countByCountry.get(countryKey) ?? 0;
    if (
      typeof params.maxPerCountry === 'number' &&
      params.maxPerCountry > 0 &&
      currentCount >= params.maxPerCountry
    ) {
      return null;
    }
    const nextRank = currentCount + 1;
    countByCountry.set(countryKey, nextRank);

    const explicit =
      typeof params.displayName === 'string' && params.displayName.trim().length > 0
        ? params.displayName.trim()
        : null;
    const preferred = explicit || formatBrandedDisplayName(params.countryCode, params.countryName, nextRank);
    return reserveExact(preferred);
  };

  return {
    reserveExact,
    reserveForNode,
  };
}
