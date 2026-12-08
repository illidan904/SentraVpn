/**
 * Authoritative Iranian ISP Network Intelligence Database (10 Operators & BGP ASNs)
 * Shared single source of truth across Cloudflare Worker ASN detector and Sentra Client.
 */

/**
 * @typedef {'mobile' | 'fixed' | 'wireless'} IranIspType
 *
 * @typedef {Object} IranIspTuning
 * @property {boolean} tlsFragment
 * @property {string} [fragmentLength]
 * @property {string} [fragmentInterval]
 * @property {string[]} preferredProtocols
 * @property {string} tcpKeepAlive
 *
 * @typedef {Object} IranIspProfile
 * @property {string} id
 * @property {string} nameEn
 * @property {string} nameFa
 * @property {number[]} asns
 * @property {IranIspType} type
 * @property {string} dpiProfile
 * @property {IranIspTuning} tuning
 * @property {string[]} recommendedDns
 * @property {string[]} orgKeywords
 */

/** @type {IranIspProfile[]} */
export const IRAN_ISP_PROFILES = [
  {
    id: 'mci',
    nameEn: 'MCI / Hamrah-e-Aval',
    nameFa: 'همراه اول (MCI)',
    asns: [197207],
    type: 'mobile',
    dpiProfile: 'Aggressive TLS SNI throttling & heavy UDP shaping on mobile LTE/5G',
    tuning: {
      tlsFragment: true,
      fragmentLength: '10-30',
      fragmentInterval: '10-20',
      preferredProtocols: ['vless-reality', 'vless-ws-tls'],
      tcpKeepAlive: '10m',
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
    dpiProfile: 'Strict active TLS probing with selective QUIC/UDP allowance',
    tuning: {
      tlsFragment: true,
      fragmentLength: '15-40',
      fragmentInterval: '10-20',
      preferredProtocols: ['vless-reality', 'trojan', 'hysteria2'],
      tcpKeepAlive: '12m',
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
    dpiProfile: 'Tight TLS SNI filtering; clean Hysteria2 & gRPC transport throughput',
    tuning: {
      tlsFragment: true,
      fragmentLength: '10-30',
      fragmentInterval: '15-25',
      preferredProtocols: ['hysteria2', 'vless-grpc', 'vless-reality'],
      tcpKeepAlive: '10m',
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
    dpiProfile: 'Permissive peering on Reality/Trojan/Hysteria2 without aggressive fragment need',
    tuning: {
      tlsFragment: false,
      preferredProtocols: ['vless-reality', 'trojan', 'hysteria2'],
      tcpKeepAlive: '15m',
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
    dpiProfile: 'TD-LTE stateful TLS packet inspection requiring medium ClientHello fragmentation',
    tuning: {
      tlsFragment: true,
      fragmentLength: '20-50',
      fragmentInterval: '10-20',
      preferredProtocols: ['vless-reality', 'vless-ws-tls'],
      tcpKeepAlive: '15m',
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
    dpiProfile: 'Deep fixed-line DPI blocking non-fragmented TLS & unencrypted UDP gaming traffic',
    tuning: {
      tlsFragment: true,
      fragmentLength: '10-25',
      fragmentInterval: '10-20',
      preferredProtocols: ['vless-reality', 'vless-ws-tls'],
      tcpKeepAlive: '15m',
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
    dpiProfile: 'Clean fixed-line international peering favoring low-overhead Reality & Hysteria2',
    tuning: {
      tlsFragment: false,
      preferredProtocols: ['vless-reality', 'hysteria2', 'trojan'],
      tcpKeepAlive: '15m',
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
    dpiProfile: 'Low-overhead ADSL/VDSL/FTTH routes with direct Shatel gaming DNS peering',
    tuning: {
      tlsFragment: false,
      preferredProtocols: ['vless-reality', 'hysteria2', 'trojan'],
      tcpKeepAlive: '15m',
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
    dpiProfile: 'Stable Tier-1 transit routes favoring clean Reality, Trojan & gRPC handshakes',
    tuning: {
      tlsFragment: false,
      preferredProtocols: ['vless-reality', 'trojan', 'vless-grpc'],
      tcpKeepAlive: '15m',
    },
    recommendedDns: ['electro', '403-online', 'google', 'cloudflare'],
    orgKeywords: ['parsonline', 'pars online', 'pishgaman'],
  },
  {
    id: 'sabanet',
    nameEn: 'Sabanet',
    nameFa: 'صبانت',
    asns: [39501],
    type: 'fixed',
    dpiProfile: 'Regional fixed-line DPI requiring TLS fragmentation and anti-sanction DNS',
    tuning: {
      tlsFragment: true,
      fragmentLength: '15-35',
      fragmentInterval: '10-20',
      preferredProtocols: ['vless-reality', 'vless-ws-tls'],
      tcpKeepAlive: '15m',
    },
    recommendedDns: ['shecan', 'begzar', 'quad9-unfiltered', '403-online'],
    orgKeywords: ['sabanet', 'saba net', 'neda gostar'],
  },
];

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
 * Fetches an Iranian ISP profile by ID (`mci`, `irancell`, `shatel-mobile`, etc.).
 * @param {string | null | undefined} id
 * @returns {IranIspProfile | null}
 */
export function getIranIspById(id) {
  const clean = String(id || '').trim().toLowerCase();
  if (!clean) return null;
  return IRAN_ISP_PROFILES.find((p) => p.id === clean) || null;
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
    // Check Shatel Mobile before Shatel Fixed when matching organization text
    for (const profile of IRAN_ISP_PROFILES) {
      if (profile.orgKeywords.some((kw) => orgLower.includes(kw))) {
        return { profile, matchedBy: 'org', asn: validAsn };
      }
    }
  }

  return { profile: null, matchedBy: 'none', asn: validAsn };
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
