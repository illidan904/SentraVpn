export interface IosV2BoxNodeInput {
  uri: string;
  countryCode?: string | null;
  countryName?: string | null;
  fallbackName?: string | null;
}

export interface IosV2BoxFormattedEntry {
  label: string;
  baseLocation: string;
  countryCode: string;
  uri: string;
}

export const GLOBAL_SERVER_LABEL = '🌐 Global Server';

const OFFICIAL_IOS_COUNTRY_LABELS: Readonly<Record<string, string>> = {
  DE: '🇩🇪 Germany',
  NL: '🇳🇱 Netherlands',
  FR: '🇫🇷 France',
  US: '🇺🇸 United States',
  TR: '🇹🇷 Turkey',
  AE: '🇦🇪 UAE',
  FI: '🇫🇮 Finland',
  GB: '🇬🇧 United Kingdom',
  UK: '🇬🇧 United Kingdom',
  SG: '🇸🇬 Singapore',
  JP: '🇯🇵 Japan',
  CA: '🇨🇦 Canada',
  CH: '🇨🇭 Switzerland',
  SE: '🇸🇪 Sweden',
  PL: '🇵🇱 Poland',
  AT: '🇦🇹 Austria',
  IT: '🇮🇹 Italy',
  ES: '🇪🇸 Spain',
  BH: '🇧🇭 Bahrain',
  OM: '🇴🇲 Oman',
  QA: '🇶🇦 Qatar',
  KW: '🇰🇼 Kuwait',
  SA: '🇸🇦 Saudi Arabia',
  RU: '🇷🇺 Russia',
  RO: '🇷🇴 Romania',
  BG: '🇧🇬 Bulgaria',
  CZ: '🇨🇿 Czechia',
  IE: '🇮🇪 Ireland',
  NO: '🇳🇴 Norway',
  DK: '🇩🇰 Denmark',
  BE: '🇧🇪 Belgium',
  HK: '🇭🇰 Hong Kong',
  KR: '🇰🇷 South Korea',
  AU: '🇦🇺 Australia',
  IN: '🇮🇳 India',
  BR: '🇧🇷 Brazil',
  IR: '🇮🇷 Iran',
  LV: '🇱🇻 Latvia',
  LT: '🇱🇹 Lithuania',
  EE: '🇪🇪 Estonia',
  LU: '🇱🇺 Luxembourg',
  MD: '🇲🇩 Moldova',
  UA: '🇺🇦 Ukraine',
  GR: '🇬🇷 Greece',
  HU: '🇭🇺 Hungary',
  PT: '🇵🇹 Portugal',
  MX: '🇲🇽 Mexico',
  ZA: '🇿🇦 South Africa',
  TW: '🇹🇼 Taiwan',
  SK: '🇸🇰 Slovakia',
  SI: '🇸🇮 Slovenia',
  RS: '🇷🇸 Serbia',
  IL: '🇮🇱 Israel',
  AM: '🇦🇲 Armenia',
  GE: '🇬🇪 Georgia',
  AZ: '🇦🇿 Azerbaijan',
  KZ: '🇰🇿 Kazakhstan',
};

const COUNTRY_NAME_ALIASES: ReadonlyArray<[RegExp, string]> = [
  [/🇩🇪|\bgermany\b|\bdeutschland\b|\bfrankfurt\b|\bfalkenstein\b|\bnuremberg\b|\bmunich\b|\bberlin\b/i, 'DE'],
  [/🇳🇱|\bnetherlands\b|\bholland\b|\bamsterdam\b|\brotterdam\b/i, 'NL'],
  [/🇫🇷|\bfrance\b|\bparis\b|\bmarseille\b|\bstrasbourg\b|\bgravelines\b/i, 'FR'],
  [/🇺🇸|\bunited\s*states\b|\busa\b|\bnew\s*york\b|\blos\s*angeles\b|\bmiami\b|\bdallas\b|\bchicago\b|\bseattle\b|\bashburn\b|\bsilicon\s*valley\b/i, 'US'],
  [/🇹🇷|\bturkey\b|\btürkiye\b|\bistanbul\b|\bankara\b|\bizmir\b/i, 'TR'],
  [/🇦🇪|\buae\b|\bunited\s*arab\s*emirates\b|\bdubai\b|\babu\s*dhabi\b|\bfujairah\b/i, 'AE'],
  [/🇫🇮|\bfinland\b|\bhelsinki\b/i, 'FI'],
  [/🇬🇧|\bunited\s*kingdom\b|\bbritain\b|\blondon\b|\bmanchester\b|\buk\b/i, 'GB'],
  [/🇸🇬|\bsingapore\b/i, 'SG'],
  [/🇯🇵|\bjapan\b|\btokyo\b|\bosaka\b/i, 'JP'],
  [/🇨🇦|\bcanada\b|\btoronto\b|\bmontreal\b|\bvancouver\b/i, 'CA'],
  [/🇨🇭|\bswitzerland\b|\bzurich\b|\bgeneva\b/i, 'CH'],
  [/🇸🇪|\bsweden\b|\bstockholm\b/i, 'SE'],
  [/🇵🇱|\bpoland\b|\bwarsaw\b/i, 'PL'],
  [/🇦🇹|\baustria\b|\bvienna\b/i, 'AT'],
  [/🇮🇹|\bitaly\b|\bmilan\b|\brome\b/i, 'IT'],
  [/🇪🇸|\bspain\b|\bmadrid\b|\bbarcelona\b/i, 'ES'],
  [/🇧🇭|\bbahrain\b|\bmanama\b/i, 'BH'],
  [/🇴🇲|\boman\b|\bmuscat\b/i, 'OM'],
  [/🇶🇦|\bqatar\b|\bdoha\b/i, 'QA'],
  [/🇷🇺|\brussia\b|\bmoscow\b/i, 'RU'],
  [/🇷🇴|\bromania\b|\bbucharest\b/i, 'RO'],
  [/🇧🇬|\bbulgaria\b|\bsofia\b/i, 'BG'],
  [/🇨🇿|\bczech(?:ia|\s*republic)?\b|\bprague\b/i, 'CZ'],
  [/🇮🇪|\bireland\b|\bdublin\b/i, 'IE'],
  [/🇳🇴|\bnorway\b|\boslo\b/i, 'NO'],
  [/🇩🇰|\bdenmark\b|\bcopenhagen\b/i, 'DK'],
  [/🇧🇪|\bbelgium\b|\bbrussels\b/i, 'BE'],
  [/🇭🇰|\bhong\s*kong\b/i, 'HK'],
  [/🇰🇷|\bsouth\s*korea\b|\bkorea\b|\bseoul\b/i, 'KR'],
  [/🇦🇺|\baustralia\b|\bsydney\b|\bmelbourne\b/i, 'AU'],
  [/🇮🇳|\bindia\b|\bmumbai\b|\bbangalore\b/i, 'IN'],
  [/🇧🇷|\bbrazil\b|\bsao\s*paulo\b/i, 'BR'],
  [/🇮🇷|\biran\b|\btehran\b/i, 'IR'],
  [/🇱🇻|\blatvia\b|\briga\b/i, 'LV'],
  [/🇱🇹|\blithuania\b|\bvilnius\b/i, 'LT'],
  [/🇪🇪|\bestonia\b|\btallinn\b/i, 'EE'],
  [/🇱🇺|\bluxembourg\b/i, 'LU'],
  [/🇺🇦|\bukraine\b|\bkyiv\b/i, 'UA'],
  [/🇬🇷|\bgreece\b|\bathens\b/i, 'GR'],
  [/🇭🇺|\bhungary\b|\bbudapest\b/i, 'HU'],
  [/🇵🇹|\bportugal\b|\blisbon\b/i, 'PT'],
  [/🇦🇲|\barmenia\b|\byerevan\b/i, 'AM'],
  [/🇬🇪|\bgeorgia\b|\btbilisi\b/i, 'GE'],
  [/🇦🇿|\bazerbaijan\b|\bbaku\b/i, 'AZ'],
  [/🇰🇿|\bkazakhstan\b|\balmaty\b/i, 'KZ'],
];

/**
 * Query parameters allowed in standard V2Box / Xray / Hysteria2 / TUIC URIs.
 * Non-standard JSON/fragment extensions (`fragment`, `noise`, `mux`, `singbox`, etc.)
 * are intentionally excluded so V2Box imports links cleanly without parser errors.
 */
const V2BOX_ALLOWED_QUERY_PARAMS = new Set([
  'security',
  'sni',
  'fp',
  'pbk',
  'sid',
  'type',
  'path',
  'host',
  'alpn',
  'spx',
  'encryption',
  'flow',
  'servicename',
  'mode',
  'authority',
  'obfs',
  'obfs-password',
  'insecure',
  'allowinsecure',
  'mport',
  'pinsha256',
  'headertype',
  'seed',
  'quicsecurity',
  'key',
  'congestion_control',
  'udp_relay_mode',
  'disable_sni',
  'reduce_rtt',
  'peer',
  'upmbps',
  'downmbps',
  'fastopen',
  'plugin',
]);

function safeDecodeComponent(value: string): string {
  try {
    return decodeURIComponent(value);
  } catch {
    return value;
  }
}

function decodeBase64Utf8(raw: string): string | null {
  try {
    const cleaned = raw.trim().replace(/-/g, '+').replace(/_/g, '/');
    const pad = cleaned.length % 4 === 0 ? '' : '='.repeat(4 - (cleaned.length % 4));
    const binary = atob(cleaned + pad);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
      bytes[i] = binary.charCodeAt(i);
    }
    return new TextDecoder().decode(bytes);
  } catch {
    return null;
  }
}

export function encodeBase64Utf8(text: string): string {
  const bytes = new TextEncoder().encode(text);
  let binary = '';
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

/**
 * Resolves a clean 2-letter ISO country code from explicit metadata or noisy URI fragments.
 */
export function resolveIosCountryCode(options: {
  countryCode?: string | null;
  countryName?: string | null;
  fallbackName?: string | null;
  uri?: string | null;
}): string {
  const rawCode = String(options.countryCode || '')
    .trim()
    .toUpperCase();
  if (rawCode && rawCode !== 'XX' && rawCode !== 'ZZ' && OFFICIAL_IOS_COUNTRY_LABELS[rawCode]) {
    return rawCode === 'UK' ? 'GB' : rawCode;
  }

  let uriFragment = '';
  if (options.uri) {
    const trimmed = options.uri.trim();
    const hashIdx = trimmed.indexOf('#');
    if (hashIdx >= 0) {
      uriFragment = safeDecodeComponent(trimmed.slice(hashIdx + 1));
    } else if (/^vmess:\/\//i.test(trimmed)) {
      const decoded = decodeBase64Utf8(trimmed.slice('vmess://'.length));
      if (decoded) {
        try {
          const parsed = JSON.parse(decoded) as { ps?: unknown };
          if (typeof parsed.ps === 'string') {
            uriFragment = parsed.ps;
          }
        } catch {
          // ignore malformed vmess JSON
        }
      }
    }
  }

  const haystack = [options.countryName || '', options.fallbackName || '', uriFragment]
    .filter(Boolean)
    .join(' ')
    .replace(/[_-]+/g, ' ');

  if (haystack) {
    for (const [pattern, iso] of COUNTRY_NAME_ALIASES) {
      if (pattern.test(haystack)) {
        return iso;
      }
    }
  }

  return 'XX';
}

/**
 * Resolves the clean official location label for iOS V2Box display (e.g., `🇩🇪 Germany`),
 * stripping any repository names, Telegram handles, or promotional suffixes.
 */
export function resolveOfficialIosLocationLabel(options: {
  countryCode?: string | null;
  countryName?: string | null;
  fallbackName?: string | null;
  uri?: string | null;
}): { countryCode: string; label: string } {
  const iso = resolveIosCountryCode(options);
  const label = OFFICIAL_IOS_COUNTRY_LABELS[iso] || GLOBAL_SERVER_LABEL;
  return { countryCode: iso, label };
}

function sanitizeV2BoxQueryString(rawQuery: string): string {
  if (!rawQuery) return '';
  const kept: string[] = [];
  const pairs = rawQuery.split('&');
  for (const pair of pairs) {
    if (!pair) continue;
    const eqIdx = pair.indexOf('=');
    const rawKey = eqIdx >= 0 ? pair.slice(0, eqIdx) : pair;
    const rawVal = eqIdx >= 0 ? pair.slice(eqIdx + 1) : '';
    const keyLower = safeDecodeComponent(rawKey).trim().toLowerCase();
    if (!keyLower || !V2BOX_ALLOWED_QUERY_PARAMS.has(keyLower)) {
      continue;
    }
    const decodedVal = safeDecodeComponent(rawVal).trim();
    // Drop non-standard JSON blobs injected into query parameters that V2Box rejects
    if (decodedVal.startsWith('{') && decodedVal.endsWith('}')) {
      continue;
    }
    if (eqIdx >= 0) {
      kept.push(`${rawKey}=${rawVal}`);
    } else {
      kept.push(rawKey);
    }
  }
  return kept.join('&');
}

/**
 * Formats an individual proxy URI for strict V2Box iOS compatibility:
 * - Preserves standard protocol credentials, host, port, and V2Box-compatible transport/TLS params.
 * - Strips non-standard JSON/fragment extensions that V2Box rejects.
 * - Replaces any noisy/repo/promotional `#remark` with the URL-encoded official location label.
 * - Never mutates core `sing-box` configs.
 */
export function formatIosV2BoxUri(rawUri: string, officialLocationLabel: string): string | null {
  const trimmed = String(rawUri || '').trim();
  if (!trimmed) return null;

  const cleanLabel = String(officialLocationLabel || GLOBAL_SERVER_LABEL)
    .replace(/[\r\n\t]+/g, ' ')
    .replace(/\s+/g, ' ')
    .trim() || GLOBAL_SERVER_LABEL;

  if (/^vmess:\/\//i.test(trimmed)) {
    const hashIdx = trimmed.indexOf('#');
    const body = (hashIdx >= 0 ? trimmed.slice(0, hashIdx) : trimmed).slice('vmess://'.length);
    const decoded = decodeBase64Utf8(body);
    if (!decoded) return null;
    try {
      const payload = JSON.parse(decoded) as Record<string, unknown>;
      if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
        return null;
      }
      // Strip non-standard sing-box/xray fragment extensions inside vmess JSON if present
      delete payload.fragment;
      delete payload.noise;
      delete payload.mux;
      payload.ps = cleanLabel;
      return `vmess://${encodeBase64Utf8(JSON.stringify(payload))}`;
    } catch {
      return null;
    }
  }

  const schemeMatch = /^(vless|trojan|hy2|hysteria2|tuic|ss):\/\//i.exec(trimmed);
  if (!schemeMatch) {
    return null;
  }

  const scheme = schemeMatch[1].toLowerCase();
  const hashIdx = trimmed.indexOf('#');
  const withoutHash = hashIdx >= 0 ? trimmed.slice(0, hashIdx) : trimmed;
  const queryIdx = withoutHash.indexOf('?');

  const encodedRemark = encodeURIComponent(cleanLabel);

  if (queryIdx < 0) {
    // Normalize hysteria2:// -> hy2://? Keep original scheme (V2Box supports both hy2:// and hysteria2://)
    return `${withoutHash}#${encodedRemark}`;
  }

  const authorityPart = withoutHash.slice(0, queryIdx);
  const rawQuery = withoutHash.slice(queryIdx + 1);
  const cleanQuery = scheme === 'ss' ? rawQuery : sanitizeV2BoxQueryString(rawQuery);

  return cleanQuery
    ? `${authorityPart}?${cleanQuery}#${encodedRemark}`
    : `${authorityPart}#${encodedRemark}`;
}

/**
 * Formats a pool of nodes into clean V2Box-compatible iOS entries.
 * Appends a numeric index (`🇩🇪 Germany 1`, `🇩🇪 Germany 2`) ONLY when 2+ nodes share the same location.
 */
export function buildIosV2BoxSubscription(nodes: IosV2BoxNodeInput[]): {
  entries: IosV2BoxFormattedEntry[];
  rawText: string;
  base64Text: string;
} {
  const candidates: Array<{
    rawUri: string;
    countryCode: string;
    baseLocation: string;
  }> = [];

  for (const item of nodes) {
    const rawUri = String(item?.uri || '').trim();
    if (!rawUri) continue;
    const resolved = resolveOfficialIosLocationLabel({
      countryCode: item.countryCode,
      countryName: item.countryName,
      fallbackName: item.fallbackName,
      uri: rawUri,
    });
    // Quick validation that the URI is a supported V2Box link before counting it
    if (!formatIosV2BoxUri(rawUri, resolved.label)) continue;
    candidates.push({
      rawUri,
      countryCode: resolved.countryCode,
      baseLocation: resolved.label,
    });
  }

  const totals = new Map<string, number>();
  for (const c of candidates) {
    totals.set(c.baseLocation, (totals.get(c.baseLocation) || 0) + 1);
  }

  const seen = new Map<string, number>();
  const entries: IosV2BoxFormattedEntry[] = [];

  for (const c of candidates) {
    const totalForLocation = totals.get(c.baseLocation) || 1;
    const idx = (seen.get(c.baseLocation) || 0) + 1;
    seen.set(c.baseLocation, idx);

    const finalLabel = totalForLocation > 1 ? `${c.baseLocation} ${idx}` : c.baseLocation;
    const formattedUri = formatIosV2BoxUri(c.rawUri, finalLabel);
    if (!formattedUri) continue;

    entries.push({
      label: finalLabel,
      baseLocation: c.baseLocation,
      countryCode: c.countryCode,
      uri: formattedUri,
    });
  }

  const rawText = entries.map((e) => e.uri).join('\n');
  const base64Text = rawText ? encodeBase64Utf8(rawText) : '';
  return { entries, rawText, base64Text };
}
