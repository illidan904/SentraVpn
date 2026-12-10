/**
 * Authoritative Iranian ISP Network Intelligence Database (20 Major Operators & BGP ASNs)
 * Shared single source of truth across Cloudflare Worker ASN detector and Sentra Client.
 */

/**
 * @typedef {'mobile' | 'fixed' | 'wireless' | 'adaptive'} IranIspType
 *
 * @typedef {Object} IranIspTuning
 * @property {boolean} tlsFragment
 * @property {string} [fragmentLength]
 * @property {string} [fragmentInterval]
 * @property {string[]} preferredProtocols
 * @property {string} tcpKeepAlive
 * @property {number} mtu
 *
 * @typedef {Object} IranIspProfile
 * @property {string} id
 * @property {string} nameEn
 * @property {string} nameFa
 * @property {number[]} asns
 * @property {IranIspType} type
 * @property {string} networkType
 * @property {number} mtu
 * @property {string} dpiProfile
 * @property {IranIspTuning} tuning
 * @property {string[]} recommendedDns
 * @property {string[]} orgKeywords
 * @property {boolean} [isAdaptiveFallback]
 */

/** @type {IranIspProfile[]} */
export const IRAN_ISP_PROFILES = [
  {
    id: 'mci',
    nameEn: 'MCI / Hamrah-e-Aval',
    nameFa: 'همراه اول (MCI)',
    asns: [197207],
    type: 'mobile',
    networkType: 'Mobile',
    mtu: 1380,
    dpiProfile: 'Aggressive TLS SNI throttling & heavy UDP shaping on mobile LTE/5G',
    tuning: {
      tlsFragment: true,
      fragmentLength: '10-30',
      fragmentInterval: '10-20',
      preferredProtocols: ['vless-reality', 'vless-ws-tls'],
      tcpKeepAlive: '10m',
      mtu: 1380,
    },
    recommendedDns: ['shelter', 'radar-game', 'google', '403-online'],
    orgKeywords: ['mobile communication company of iran', 'mci', 'hamrah', 'ir-mci'],
  },
  {
    id: 'irancell',
    nameEn: 'Irancell',
    nameFa: 'ایرانسل (MTN Irancell)',
    asns: [44244],
    type: 'mobile',
    networkType: 'Mobile / TD-LTE',
    mtu: 1380,
    dpiProfile: 'Strict active TLS probing with selective QUIC/UDP allowance',
    tuning: {
      tlsFragment: true,
      fragmentLength: '15-40',
      fragmentInterval: '10-20',
      preferredProtocols: ['vless-reality', 'trojan', 'hysteria2'],
      tcpKeepAlive: '12m',
      mtu: 1380,
    },
    recommendedDns: ['radar-game', 'electro', 'cloudflare', 'shecan'],
    orgKeywords: ['irancell', 'mtn irancell'],
  },
  {
    id: 'rightel',
    nameEn: 'Rightel',
    nameFa: 'رایتل (Rightel)',
    asns: [57218],
    type: 'mobile',
    networkType: 'Mobile',
    mtu: 1380,
    dpiProfile: 'Tight TLS SNI filtering; clean Hysteria2 & gRPC transport throughput',
    tuning: {
      tlsFragment: true,
      fragmentLength: '10-30',
      fragmentInterval: '15-25',
      preferredProtocols: ['hysteria2', 'vless-grpc', 'vless-reality'],
      tcpKeepAlive: '10m',
      mtu: 1380,
    },
    recommendedDns: ['403-online', 'shecan', 'quad9-unfiltered', 'radar-game'],
    orgKeywords: ['rightel'],
  },
  {
    id: 'shatel-mobile',
    nameEn: 'Shatel Mobile',
    nameFa: 'شاتل موبایل',
    asns: [34369],
    type: 'mobile',
    networkType: 'Mobile',
    mtu: 1400,
    dpiProfile: 'Permissive peering on Reality/Trojan/Hysteria2 without aggressive fragment need',
    tuning: {
      tlsFragment: false,
      preferredProtocols: ['vless-reality', 'trojan', 'hysteria2'],
      tcpKeepAlive: '15m',
      mtu: 1400,
    },
    recommendedDns: ['radar-game', 'shatel-gaming', 'cloudflare', 'electro'],
    orgKeywords: ['shatel mobile', 'aria shatel mobile'],
  },
  {
    id: 'mobinnet',
    nameEn: 'Mobinnet',
    nameFa: 'مبین‌نت',
    asns: [50810, 47330],
    type: 'wireless',
    networkType: 'TD-LTE',
    mtu: 1400,
    dpiProfile: 'TD-LTE stateful TLS packet inspection requiring medium ClientHello fragmentation',
    tuning: {
      tlsFragment: true,
      fragmentLength: '20-50',
      fragmentInterval: '10-20',
      preferredProtocols: ['vless-reality', 'vless-ws-tls'],
      tcpKeepAlive: '15m',
      mtu: 1400,
    },
    recommendedDns: ['electro', 'shecan', 'gcore', 'radar-game'],
    orgKeywords: ['mobinnet', 'mobin net'],
  },
  {
    id: 'tci',
    nameEn: 'TCI / Mokhaberat',
    nameFa: 'مخابرات ایران (TCI)',
    asns: [58224],
    type: 'fixed',
    networkType: 'ADSL / Fiber',
    mtu: 1420,
    dpiProfile: 'Deep fixed-line DPI blocking non-fragmented TLS & unencrypted UDP gaming traffic',
    tuning: {
      tlsFragment: true,
      fragmentLength: '10-25',
      fragmentInterval: '10-20',
      preferredProtocols: ['vless-reality', 'vless-ws-tls'],
      tcpKeepAlive: '15m',
      mtu: 1420,
    },
    recommendedDns: ['shelter', 'shecan', '403-online', 'begzar'],
    orgKeywords: ['telecommunication company of iran', 'tci', 'mokhaberat', 'dci.ir'],
  },
  {
    id: 'asiatech',
    nameEn: 'Asiatech',
    nameFa: 'آسیاتک',
    asns: [43754, 211421],
    type: 'fixed',
    networkType: 'ADSL / Fiber',
    mtu: 1440,
    dpiProfile: 'Clean fixed-line international peering favoring low-overhead Reality & Hysteria2',
    tuning: {
      tlsFragment: false,
      preferredProtocols: ['vless-reality', 'hysteria2', 'trojan'],
      tcpKeepAlive: '15m',
      mtu: 1440,
    },
    recommendedDns: ['cloudflare', 'radar-game', 'level3-1', 'electro'],
    orgKeywords: ['asiatech', 'asia tech'],
  },
  {
    id: 'shatel',
    nameEn: 'Shatel',
    nameFa: 'شاتل (ثابت)',
    asns: [31549],
    type: 'fixed',
    networkType: 'ADSL / Fiber',
    mtu: 1440,
    dpiProfile: 'Low-overhead ADSL/VDSL/FTTH routes with direct Shatel gaming DNS peering',
    tuning: {
      tlsFragment: false,
      preferredProtocols: ['vless-reality', 'hysteria2', 'trojan'],
      tcpKeepAlive: '15m',
      mtu: 1440,
    },
    recommendedDns: ['shatel-gaming', 'radar-game', 'cloudflare', 'google'],
    orgKeywords: ['aria shatel', 'shatel'],
  },
  {
    id: 'parsonline',
    nameEn: 'ParsOnline',
    nameFa: 'پارس آنلاین',
    asns: [16322, 60976],
    type: 'fixed',
    networkType: 'ADSL / Fiber',
    mtu: 1440,
    dpiProfile: 'Stable Tier-1 transit routes favoring clean Reality, Trojan & gRPC handshakes',
    tuning: {
      tlsFragment: false,
      preferredProtocols: ['vless-reality', 'trojan', 'vless-grpc'],
      tcpKeepAlive: '15m',
      mtu: 1440,
    },
    recommendedDns: ['electro', '403-online', 'google', 'cloudflare'],
    orgKeywords: ['parsonline', 'pars online'],
  },
  {
    id: 'sabanet',
    nameEn: 'Sabanet',
    nameFa: 'صبانت',
    asns: [39501],
    type: 'fixed',
    networkType: 'ADSL',
    mtu: 1420,
    dpiProfile: 'Regional fixed-line DPI requiring TLS fragmentation and anti-sanction DNS',
    tuning: {
      tlsFragment: true,
      fragmentLength: '15-35',
      fragmentInterval: '10-20',
      preferredProtocols: ['vless-reality', 'vless-ws-tls'],
      tcpKeepAlive: '15m',
      mtu: 1420,
    },
    recommendedDns: ['shecan', 'begzar', 'quad9-unfiltered', '403-online'],
    orgKeywords: ['sabanet', 'saba net', 'neda gostar'],
  },
  // --- Expanded 10 Major Iranian ISPs ---
  {
    id: 'hiweb',
    nameEn: 'HiWEB',
    nameFa: 'های‌وب (HiWEB)',
    asns: [25124],
    type: 'fixed',
    networkType: 'ADSL / TD-LTE',
    mtu: 1420,
    dpiProfile: 'Mixed fixed & wireless access with moderate SNI inspection; Reality/WS-TLS resilient',
    tuning: {
      tlsFragment: true,
      fragmentLength: '15-35',
      fragmentInterval: '10-20',
      preferredProtocols: ['vless-reality', 'vless-ws-tls', 'trojan'],
      tcpKeepAlive: '14m',
      mtu: 1420,
    },
    recommendedDns: ['radar-game', 'electro', 'shecan', '403-online'],
    orgKeywords: ['hiweb', 'hi web', 'dade gostar asr novin'],
  },
  {
    id: 'zitel',
    nameEn: 'Zitel',
    nameFa: 'زی‌تل (Zitel)',
    asns: [202468],
    type: 'fixed',
    networkType: 'TD-LTE / Fixed Wireless',
    mtu: 1400,
    dpiProfile: 'High-bandwidth fixed TD-LTE network favoring clean Reality & Hysteria2 routes',
    tuning: {
      tlsFragment: false,
      preferredProtocols: ['vless-reality', 'hysteria2', 'trojan'],
      tcpKeepAlive: '15m',
      mtu: 1400,
    },
    recommendedDns: ['radar-game', 'cloudflare', 'electro', 'google'],
    orgKeywords: ['zitel', 'zi-tel'],
  },
  {
    id: 'pishgaman',
    nameEn: 'Pishgaman',
    nameFa: 'پیشگامان (Pishgaman)',
    asns: [48159],
    type: 'fixed',
    networkType: 'Fiber / ADSL',
    mtu: 1440,
    dpiProfile: 'Nationwide ADSL/FTTH operator with stateful TLS filtering on international links',
    tuning: {
      tlsFragment: true,
      fragmentLength: '15-40',
      fragmentInterval: '10-20',
      preferredProtocols: ['vless-reality', 'trojan', 'vless-ws-tls'],
      tcpKeepAlive: '15m',
      mtu: 1440,
    },
    recommendedDns: ['electro', 'radar-game', 'shecan', '403-online'],
    orgKeywords: ['pishgaman', 'pishgaman toseeh'],
  },
  {
    id: 'fanava',
    nameEn: 'Fanava',
    nameFa: 'فن‌آوا (Fanava)',
    asns: [43317],
    type: 'fixed',
    networkType: 'Fiber / ADSL',
    mtu: 1440,
    dpiProfile: 'Fixed ADSL & enterprise fiber transit; smooth Reality and gRPC handshakes',
    tuning: {
      tlsFragment: true,
      fragmentLength: '15-35',
      fragmentInterval: '10-20',
      preferredProtocols: ['vless-reality', 'vless-grpc', 'trojan'],
      tcpKeepAlive: '15m',
      mtu: 1440,
    },
    recommendedDns: ['shecan', 'electro', 'radar-game', 'cloudflare'],
    orgKeywords: ['fanava', 'fan ava', 'fanavagroup'],
  },
  {
    id: 'afranet',
    nameEn: 'Afranet',
    nameFa: 'افرانت (Afranet)',
    asns: [25184],
    type: 'fixed',
    networkType: 'Fiber',
    mtu: 1450,
    dpiProfile: 'Low-jitter business/datacenter fiber peering supporting Reality, Trojan & Hysteria2',
    tuning: {
      tlsFragment: false,
      preferredProtocols: ['vless-reality', 'hysteria2', 'trojan'],
      tcpKeepAlive: '15m',
      mtu: 1450,
    },
    recommendedDns: ['cloudflare', 'radar-game', 'google', 'electro'],
    orgKeywords: ['afranet', 'afra net'],
  },
  {
    id: 'respina',
    nameEn: 'Respina',
    nameFa: 'رسپینا (Respina)',
    asns: [42337],
    type: 'fixed',
    networkType: 'Fiber',
    mtu: 1460,
    dpiProfile: 'Dedicated enterprise fiber & low-latency EU peering with minimal packet fragmentation',
    tuning: {
      tlsFragment: false,
      preferredProtocols: ['vless-reality', 'trojan', 'hysteria2'],
      tcpKeepAlive: '15m',
      mtu: 1460,
    },
    recommendedDns: ['cloudflare', 'google', 'radar-game', 'level3-1'],
    orgKeywords: ['respina', 'respina networks'],
  },
  {
    id: 'didehbanet',
    nameEn: 'Didehbanet',
    nameFa: 'دیده‌بان‌نت (Didehbanet)',
    asns: [57566],
    type: 'wireless',
    networkType: 'TD-LTE / ADSL',
    mtu: 1400,
    dpiProfile: 'Regional wireless & ADSL operator; benefits from light TLS fragmentation',
    tuning: {
      tlsFragment: true,
      fragmentLength: '15-35',
      fragmentInterval: '10-20',
      preferredProtocols: ['vless-reality', 'vless-ws-tls', 'trojan'],
      tcpKeepAlive: '14m',
      mtu: 1400,
    },
    recommendedDns: ['radar-game', 'electro', '403-online', 'shecan'],
    orgKeywords: ['didehbanet', 'didehban', 'dideban'],
  },
  {
    id: 'petiak',
    nameEn: 'Petiak',
    nameFa: 'پتیاک (Petiak)',
    asns: [49666],
    type: 'wireless',
    networkType: 'Fiber / Wireless',
    mtu: 1420,
    dpiProfile: 'Point-to-point wireless & fiber gaming ISP with clean international routing',
    tuning: {
      tlsFragment: false,
      preferredProtocols: ['vless-reality', 'hysteria2', 'trojan'],
      tcpKeepAlive: '15m',
      mtu: 1420,
    },
    recommendedDns: ['radar-game', 'cloudflare', 'electro', 'google'],
    orgKeywords: ['petiak', 'petyak'],
  },
  {
    id: 'datak',
    nameEn: 'Datak',
    nameFa: 'داتک (Datak)',
    asns: [21341],
    type: 'fixed',
    networkType: 'ADSL / Fiber',
    mtu: 1440,
    dpiProfile: 'Fixed ADSL & corporate fiber links with standard SNI filtering',
    tuning: {
      tlsFragment: true,
      fragmentLength: '15-40',
      fragmentInterval: '10-20',
      preferredProtocols: ['vless-reality', 'trojan', 'vless-ws-tls'],
      tcpKeepAlive: '15m',
      mtu: 1440,
    },
    recommendedDns: ['shecan', 'electro', 'radar-game', '403-online'],
    orgKeywords: ['datak', 'datak telecom'],
  },
  {
    id: 'fdc',
    nameEn: 'Farabord Dadeh (FDC)',
    nameFa: 'فرابرد داده ایرانیان (FDC)',
    asns: [50530],
    type: 'fixed',
    networkType: 'Fiber / ADSL',
    mtu: 1440,
    dpiProfile: 'Fixed broadband & fiber transit with moderate DPI; Reality & WS-TLS optimal',
    tuning: {
      tlsFragment: true,
      fragmentLength: '15-35',
      fragmentInterval: '10-20',
      preferredProtocols: ['vless-reality', 'vless-ws-tls', 'trojan'],
      tcpKeepAlive: '15m',
      mtu: 1440,
    },
    recommendedDns: ['electro', 'radar-game', '403-online', 'cloudflare'],
    orgKeywords: ['farabord', 'fdc', 'farabord dadeh'],
  },
];

/**
 * Synthesizes an optimal `adaptive_unknown` ISP profile whenever a user's ASN/organization
 * does not match any of the 20 pre-mapped Iranian ISPs.
 * Ensures zero dead states and safe defaults (`mtu: 1360`, adaptive TLS fragmentation).
 * @param {{
 *   asn?: number | null;
 *   asOrganization?: string | null;
 *   preferTlsFragment?: boolean;
 *   avgLatencyMs?: number | null;
 *   packetLossPct?: number | null;
 * }} [input]
 * @returns {IranIspProfile}
 */
export function buildAdaptiveUnknownIspProfile(input = {}) {
  const asn =
    typeof input.asn === 'number' && Number.isInteger(input.asn) && input.asn > 0
      ? input.asn
      : null;
  const org = String(input.asOrganization || '').trim();
  const tlsFragment =
    typeof input.preferTlsFragment === 'boolean'
      ? input.preferTlsFragment
      : typeof input.packetLossPct === 'number' && input.packetLossPct === 0 && typeof input.avgLatencyMs === 'number' && input.avgLatencyMs < 110
        ? false
        : true;

  return {
    id: 'adaptive_unknown',
    nameEn: org ? `${org} (Adaptive)` : 'Adaptive Network Profile',
    nameFa: org ? `${org} (پروفایل تطبیقی)` : 'پروفایل تطبیقی شبکه',
    asns: asn ? [asn] : [],
    type: 'adaptive',
    networkType: 'Adaptive',
    mtu: 1360,
    dpiProfile: 'Dynamic live-probed profile with safe MTU 1360 and adaptive TLS fragmentation',
    tuning: {
      tlsFragment,
      ...(tlsFragment ? { fragmentLength: '15-35', fragmentInterval: '10-20' } : {}),
      preferredProtocols: ['vless-reality', 'vless-ws-tls', 'trojan', 'hysteria2'],
      tcpKeepAlive: '12m',
      mtu: 1360,
    },
    recommendedDns: ['radar-game', 'electro', 'shecan', 'cloudflare'],
    orgKeywords: [],
    isAdaptiveFallback: true,
  };
}

/** Canonical DNS ID aliases bridging ISP preset IDs and `gamingDns.js` IDs */
export const GAMING_DNS_ID_ALIASES = {
  'radar-game': 'radar_game',
  radar_game: 'radar_game',
  electro: 'electro',
  shecan: 'shecan_free',
  shecan_free: 'shecan_free',
  '403-online': 'dns_403',
  dns_403: 'dns_403',
  shelter: 'shelter',
  begzar: 'begzar',
  'shatel-gaming': 'shatel_gaming',
  shatel_gaming: 'shatel_gaming',
  cloudflare: 'cloudflare_gaming',
  cloudflare_gaming: 'cloudflare_gaming',
  google: 'google',
  gcore: 'gcore',
  'quad9-unfiltered': 'quad9_unfiltered',
  quad9_unfiltered: 'quad9_unfiltered',
  'level3-1': 'level3_gaming_1',
  level3_gaming_1: 'level3_gaming_1',
};

/**
 * Resolves either a canonical ISP preset DNS ID (`"radar-game"`) or a `gamingDns.js` ID (`"radar_game"`).
 * @param {string} rawId
 * @returns {string}
 */
export function resolveCanonicalGamingDnsId(rawId) {
  const key = String(rawId || '').trim().toLowerCase();
  return GAMING_DNS_ID_ALIASES[key] || String(rawId || '').trim();
}

/**
 * Fetches an Iranian ISP profile by ID (`mci`, `irancell`, `hiweb`, `adaptive_unknown`, etc.).
 * @param {string | null | undefined} id
 * @returns {IranIspProfile | null}
 */
export function getIranIspById(id) {
  const clean = String(id || '').trim().toLowerCase();
  if (!clean) return null;
  if (clean === 'adaptive_unknown') {
    return buildAdaptiveUnknownIspProfile();
  }
  const exact = IRAN_ISP_PROFILES.find((p) => p.id === clean);
  if (exact) return exact;
  const compact = clean.replace(/[\s_-]+/g, '');
  const byCompact = IRAN_ISP_PROFILES.find((p) => p.id.replace(/[\s_-]+/g, '') === compact);
  if (byCompact) return byCompact;
  const asnMatch = /^(?:as)?(\d{3,10})$/i.exec(clean);
  if (asnMatch) {
    const asnNum = Number(asnMatch[1]);
    return IRAN_ISP_PROFILES.find((p) => p.asns.includes(asnNum)) || null;
  }
  return null;
}

/**
 * Matches an exact BGP ASN first, then falls back cleanly to AS organization name.
 * Distinguishes sub-brands cleanly (e.g. Shatel Mobile AS34369 vs Shatel Fixed AS31549).
 * @param {{ asn?: number | string | null; asOrganization?: string | null; ip?: string | null }} input
 * @returns {{ profile: IranIspProfile | null; matchedBy: 'asn' | 'org' | 'none'; asn: number | null }}
 */
export function matchIranIsp(input = {}) {
  const numericAsn =
    input.asn !== undefined && input.asn !== null && String(input.asn).trim() !== ''
      ? Number(input.asn)
      : NaN;
  const validAsn = Number.isInteger(numericAsn) && numericAsn > 0 ? numericAsn : null;

  if (validAsn !== null) {
    const byAsn = IRAN_ISP_PROFILES.find((p) => p.asns.includes(validAsn));
    if (byAsn) {
      return { profile: byAsn, matchedBy: 'asn', asn: validAsn };
    }
  }

  const orgLower = String(input.asOrganization || '').trim().toLowerCase();
  if (orgLower) {
    for (const profile of IRAN_ISP_PROFILES) {
      if (profile.orgKeywords.some((kw) => orgLower.includes(kw))) {
        return { profile, matchedBy: 'org', asn: validAsn };
      }
    }
  }

  return { profile: null, matchedBy: 'none', asn: validAsn };
}

/**
 * Always resolves a usable ISP profile: returns the matched Iranian ISP or synthesizes
 * an `adaptive_unknown` profile (`mtu: 1360`, adaptive TLS fragmentation) when unmatched.
 * @param {{ asn?: number | string | null; asOrganization?: string | null; preferTlsFragment?: boolean }} input
 * @returns {{ profile: IranIspProfile; matchedBy: 'asn' | 'org' | 'adaptive_fallback'; asn: number | null; isAdaptiveFallback: boolean }}
 */
export function resolveIranIspOrAdaptive(input = {}) {
  const matched = matchIranIsp(input);
  if (matched.profile) {
    return {
      profile: matched.profile,
      matchedBy: matched.matchedBy === 'none' ? 'adaptive_fallback' : matched.matchedBy,
      asn: matched.asn,
      isAdaptiveFallback: false,
    };
  }
  return {
    profile: buildAdaptiveUnknownIspProfile({
      asn: matched.asn,
      asOrganization: input.asOrganization,
      preferTlsFragment: input.preferTlsFragment,
    }),
    matchedBy: 'adaptive_fallback',
    asn: matched.asn,
    isAdaptiveFallback: true,
  };
}

/**
 * Classifies a concrete sing-box outbound object into a normalized protocol key
 * (`vless-reality`, `vless-ws-tls`, `vless-grpc`, `trojan`, `hysteria2`, etc.).
 * @param {Record<string, any>} outbound
 * @returns {string}
 */
export function classifyOutboundProtocolKey(outbound) {
  if (!outbound || typeof outbound !== 'object') return 'unknown';
  const type = String(outbound.type || '').trim().toLowerCase();
  if (type === 'vless') {
    const hasReality = Boolean(outbound.tls?.reality?.enabled);
    if (hasReality) return 'vless-reality';
    const transport = String(outbound.transport?.type || '').trim().toLowerCase();
    if (transport === 'grpc') return 'vless-grpc';
    if (transport === 'ws' && outbound.tls?.enabled) return 'vless-ws-tls';
    if (outbound.tls?.enabled) return 'vless-tls';
    return 'vless';
  }
  return type || 'unknown';
}

/**
 * Applies an ISP's `tuning` rules cleanly to any sing-box 1.14+ configuration object:
 * - Enables strict boolean `tls.fragment` (+ `fragment_fallback_delay`) for high-DPI operators
 *   and removes TLS fragment overhead for clean operators
 * - Applies `tcp_keep_alive` onto proxy outbounds
 * - Reorders `urltest` outbound tag list to prioritize `preferredProtocols`
 * @param {Record<string, any>} rawConfig
 * @param {IranIspProfile | null | undefined} ispProfile
 * @returns {Record<string, any>}
 */
export function applyIspTuningToSingboxConfig(rawConfig, ispProfile) {
  if (!rawConfig || typeof rawConfig !== 'object' || !ispProfile?.tuning) {
    return rawConfig;
  }

  const config = structuredClone(rawConfig);
  const tuning = ispProfile.tuning;
  const outbounds = Array.isArray(config.outbounds) ? config.outbounds : [];

  /** @type {Map<string, number>} */
  const protocolPriorityMap = new Map();
  const preferred = Array.isArray(tuning.preferredProtocols) ? tuning.preferredProtocols : [];

  for (let i = 0; i < outbounds.length; i += 1) {
    const ob = outbounds[i];
    if (!ob || typeof ob !== 'object') continue;
    const type = String(ob.type || '').toLowerCase();
    if (type === 'selector' || type === 'urltest' || type === 'direct' || type === 'block' || type === 'dns') {
      continue;
    }

    const protoKey = classifyOutboundProtocolKey(ob);
    const rankIdx = preferred.indexOf(protoKey);
    if (typeof ob.tag === 'string') {
      protocolPriorityMap.set(ob.tag, rankIdx === -1 ? 999 : rankIdx);
    }

    // Apply TCP keepalive on TCP-carrying proxy outbounds (safe across sing-box 1.14+)
    if (tuning.tcpKeepAlive && type !== 'hysteria2' && type !== 'tuic' && type !== 'wireguard') {
      ob.tcp_keep_alive = tuning.tcpKeepAlive;
    }

    // Apply TLS fragmentation strictly using sing-box 1.14+ boolean tls.fragment
    if (ob.tls && typeof ob.tls === 'object' && ob.tls.enabled === true && type !== 'hysteria2' && type !== 'tuic') {
      if (tuning.tlsFragment) {
        ob.tls.fragment = true;
        if (typeof ob.tls.fragment_fallback_delay !== 'string') {
          ob.tls.fragment_fallback_delay = '500ms';
        }
      } else {
        delete ob.tls.fragment;
        delete ob.tls.fragment_fallback_delay;
        delete ob.tls.record_fragment;
      }
    }
  }

  // Prioritize preferredProtocols inside urltest outbounds while keeping relative stability
  if (preferred.length > 0) {
    for (const ob of outbounds) {
      if (!ob || typeof ob !== 'object' || ob.type !== 'urltest' || !Array.isArray(ob.outbounds)) {
        continue;
      }
      const original = ob.outbounds.slice();
      ob.outbounds = original.sort((tagA, tagB) => {
        const rankA = protocolPriorityMap.get(String(tagA)) ?? 999;
        const rankB = protocolPriorityMap.get(String(tagB)) ?? 999;
        return rankA - rankB;
      });
    }
  }

  return config;
}
