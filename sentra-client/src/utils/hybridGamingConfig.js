/**
 * Gaming Mode sing-box 1.14+ Config Builders:
 * 1. `buildDnsOnlyGamingSingboxConfig`: Pure DNS-only direct routing with zero VPN tunnel
 *    overhead (used for `dns_ping_boost` games and Android one-tap Gaming DNS).
 * 2. `buildHybridGamingSingboxConfig`: Split-tunneling architecture for `anti_sanction_dns`
 *    games (keeps game traffic & UDP ports direct on #1 Gaming DNS while tunneling Discord,
 *    Telegram, YouTube, and sanction-blocked auth portals via `urltest` VPN). Automatically
 *    delegates to `buildDnsOnlyGamingSingboxConfig` when `gameProfile.optimizationType === 'dns_ping_boost'`
 *    or `dnsOnly === true` so non-blocked games never suffer full-tunnel latency spikes.
 */

import { isValidDnsIpv4, isValidDnsIpv6 } from '../data/gamingDns';
import { applyIspTuningToSingboxConfig } from '../../../shared/iranIsps.js';
import { validateSingbox114Config } from './singboxConfig';

export const HYBRID_TUNNELED_DOMAINS = [
  'discord.com',
  'discord.gg',
  'discordapp.com',
  'discordapp.net',
  'discord.media',
  'discordstatus.com',
  't.me',
  'telegram.org',
  'telegram.me',
  'tdesktop.com',
  'youtube.com',
  'youtu.be',
  'googlevideo.com',
  'ytimg.com',
  'store.steampowered.com',
  'steamcommunity.com',
  'epicgames.com',
  'ea.com',
  'origin.com',
  'riotgames.com',
  'battle.net',
];

export const HYBRID_GAME_UDP_PORT_RANGES = [
  '3074:3074',
  '3478:3480',
  '7000:9000',
  '27000:27100',
];

/**
 * Parses a minimal concrete proxy outbound tag placeholder from Sentra node list
 * or URI strings when full server config compilation is performed offline/locally.
 * @param {any[]} outbounds
 * @param {any[]} personalConfigs
 * @returns {{ outbounds: Record<string, unknown>[]; tags: string[] }}
 */
function buildHybridProxyOutbounds(outbounds, personalConfigs) {
  /** @type {Record<string, unknown>[]} */
  const collected = [];
  /** @type {Set<string>} */
  const seenTags = new Set();

  const pushUniqueNode = (rawTag, addr, port) => {
    const tag = String(rawTag || '').trim().slice(0, 64);
    const server = String(addr || '').trim();
    const serverPort = Number(port);
    if (!tag || seenTags.has(tag) || !server || !Number.isInteger(serverPort) || serverPort <= 0) {
      return;
    }
    seenTags.add(tag);
    collected.push({
      type: 'socks',
      tag,
      server,
      server_port: serverPort,
    });
  };

  for (const node of Array.isArray(outbounds) ? outbounds : []) {
    if (collected.length >= 5) break;
    if (node && node.is_online !== false && node.server_address && node.server_port) {
      pushUniqueNode(node.tag || node.name || node.id, node.server_address, node.server_port);
    }
  }

  for (const cfg of Array.isArray(personalConfigs) ? personalConfigs : []) {
    if (collected.length >= 6) break;
    if (cfg && cfg.server_address && cfg.server_port) {
      pushUniqueNode(cfg.name || cfg.id, cfg.server_address, cfg.server_port);
    }
  }

  return {
    outbounds: collected,
    tags: collected.map((o) => String(o.tag)),
  };
}

/**
 * Normalizes game domains from a GameProfile with a safe fallback.
 * @param {any} gameProfile
 * @returns {string[]}
 */
function extractGameDomains(gameProfile) {
  if (Array.isArray(gameProfile?.testDomains)) {
    const clean = gameProfile.testDomains
      .map((d) => String(d || '').trim().toLowerCase())
      .filter((d) => d.includes('.'));
    if (clean.length > 0) return clean;
  }
  return ['auth.riotgames.com'];
}

/**
 * Generates a pure DNS-only direct sing-box 1.14+ config with ZERO proxy tunnel overhead.
 * Ideal for `dns_ping_boost` mobile/desktop games and one-tap Gaming DNS optimization on
 * Iranian mobile/fiber ISPs where tunneling game traffic would increase ping or jitter.
 *
 * @param {{
 *   primaryDns: string;
 *   secondaryDns?: string;
 *   ipv6Primary?: string | null;
 *   gameProfile?: any;
 *   ispProfile?: import('../../../shared/iranIsps.js').IranIspProfile | null;
 *   platform?: 'desktop' | 'android';
 *   mixedPort?: number;
 * }} params
 */
export function buildDnsOnlyGamingSingboxConfig({
  primaryDns,
  secondaryDns,
  ipv6Primary = null,
  gameProfile,
  ispProfile = null,
  platform = 'desktop',
  mixedPort = 2080,
}) {
  const safePrimary = isValidDnsIpv4(primaryDns) ? String(primaryDns).trim() : '1.1.1.1';
  const safeSecondary =
    secondaryDns && isValidDnsIpv4(secondaryDns) && String(secondaryDns).trim() !== safePrimary
      ? String(secondaryDns).trim()
      : null;
  const safeIpv6Primary =
    ipv6Primary && isValidDnsIpv6(ipv6Primary) ? String(ipv6Primary).trim() : null;
  const gameDomains = extractGameDomains(gameProfile);
  const isAndroid = platform === 'android';

  /** @type {Record<string, unknown>[]} */
  const dnsServers = [
    {
      type: 'udp',
      tag: 'dns-gaming',
      server: safePrimary,
      server_port: 53,
    },
  ];
  if (safeSecondary) {
    dnsServers.push({
      type: 'udp',
      tag: 'dns-gaming-secondary',
      server: safeSecondary,
      server_port: 53,
    });
  }
  if (safeIpv6Primary) {
    dnsServers.push({
      type: 'udp',
      tag: 'dns-gaming-ipv6',
      server: safeIpv6Primary,
      server_port: 53,
    });
  }

  /** @type {Record<string, unknown>[]} */
  const inbounds = isAndroid
    ? [
        {
          type: 'mixed',
          tag: 'mixed-in',
          listen: '127.0.0.1',
          listen_port: mixedPort,
          set_system_proxy: false,
        },
      ]
    : [
        {
          type: 'tun',
          tag: 'tun-gaming-dns',
          interface_name: 'sentra-gdns-tun',
          address: ['172.19.0.1/30'],
          mtu: 1400,
          auto_route: true,
          strict_route: true,
          stack: 'gvisor',
        },
      ];

  /** @type {Record<string, unknown>} */
  const route = {
    default_domain_resolver: 'dns-gaming',
    final: 'direct',
    rules: [
      { action: 'sniff', timeout: '300ms' },
      { protocol: 'dns', action: 'hijack-dns' },
      { ip_is_private: true, outbound: 'direct' },
      { domain_suffix: gameDomains, outbound: 'direct' },
    ],
  };
  if (!isAndroid) {
    route.auto_detect_interface = true;
  }

  const rawConfig = {
    log: {
      level: 'warn',
      timestamp: true,
    },
    dns: {
      servers: dnsServers,
      rules: [
        {
          domain_suffix: gameDomains,
          server: 'dns-gaming',
        },
      ],
      final: 'dns-gaming',
      strategy: 'prefer_ipv4',
    },
    inbounds,
    outbounds: [
      {
        type: 'direct',
        tag: 'direct',
      },
    ],
    route,
  };

  const adapted = ispProfile ? applyIspTuningToSingboxConfig(rawConfig, ispProfile) : rawConfig;
  const validated = validateSingbox114Config(adapted, {
    platform,
    ispProfile,
    applyHysteresis: false,
    bypassIranSites: false,
  });

  return {
    ...validated,
    mode: 'dns_only',
    optimizationType: gameProfile?.optimizationType || 'dns_ping_boost',
  };
}

/**
 * Generates a strict sing-box 1.14+ Gaming Mode JSON config.
 * Automatically produces a zero-proxy DNS-only config when `gameProfile.optimizationType === 'dns_ping_boost'`
 * or `dnsOnly === true`.
 *
 * @param {{
 *   primaryDns: string;
 *   secondaryDns?: string;
 *   ipv6Primary?: string | null;
 *   bypassIranSites?: boolean;
 *   dnsOnly?: boolean;
 *   gameProfile?: any;
 *   outbounds?: any[];
 *   personalConfigs?: any[];
 *   ispProfile?: import('../../../shared/iranIsps.js').IranIspProfile | null;
 *   platform?: 'desktop' | 'android';
 * }} params
 */
export function buildHybridGamingSingboxConfig({
  primaryDns,
  secondaryDns,
  ipv6Primary = null,
  bypassIranSites = true,
  dnsOnly = false,
  gameProfile,
  outbounds = [],
  personalConfigs = [],
  ispProfile = null,
  platform = 'desktop',
}) {
  // Games tagged `dns_ping_boost` apply the fastest benchmarked Gaming DNS strictly
  // via direct routing — never forcing full-tunnel proxy overhead.
  if (dnsOnly || gameProfile?.optimizationType === 'dns_ping_boost') {
    return buildDnsOnlyGamingSingboxConfig({
      primaryDns,
      secondaryDns,
      ipv6Primary,
      gameProfile,
      ispProfile,
      platform,
    });
  }

  const safePrimary = isValidDnsIpv4(primaryDns) ? String(primaryDns).trim() : '10.202.10.10';
  const safeSecondary =
    secondaryDns && isValidDnsIpv4(secondaryDns) && String(secondaryDns).trim() !== safePrimary
      ? String(secondaryDns).trim()
      : null;
  const safeIpv6Primary =
    ipv6Primary && isValidDnsIpv6(ipv6Primary) ? String(ipv6Primary).trim() : null;

  const gameDomains = extractGameDomains(gameProfile);

  const isDesktop = platform !== 'android';
  const gameProcessNames =
    isDesktop && Array.isArray(gameProfile?.processNames)
      ? Array.from(
          new Set(
            gameProfile.processNames
              .map((p) => String(p || '').trim())
              .filter((p) => p.length > 0 && p.length <= 128)
          )
        )
      : [];
  const launcherProcessNames =
    isDesktop && Array.isArray(gameProfile?.launcherProcesses)
      ? Array.from(
          new Set(
            gameProfile.launcherProcesses
              .map((p) => String(p || '').trim())
              .filter((p) => p.length > 0 && p.length <= 128)
          )
        )
      : [];

  const { outbounds: proxyNodes, tags: proxyTags } = buildHybridProxyOutbounds(
    outbounds,
    personalConfigs
  );
  const hasProxyPool = proxyTags.length > 0;
  const proxyTargetTag = hasProxyPool ? 'proxy-auto' : 'direct';

  /** @type {Record<string, unknown>[]} */
  const dnsServers = [
    {
      type: 'udp',
      tag: 'dns-gaming',
      server: safePrimary,
      server_port: 53,
    },
  ];
  if (safeSecondary) {
    dnsServers.push({
      type: 'udp',
      tag: 'dns-gaming-secondary',
      server: safeSecondary,
      server_port: 53,
    });
  }
  if (safeIpv6Primary) {
    dnsServers.push({
      type: 'udp',
      tag: 'dns-gaming-ipv6',
      server: safeIpv6Primary,
      server_port: 53,
    });
  }
  dnsServers.push(
    hasProxyPool
      ? {
          type: 'https',
          tag: 'dns-remote',
          server: '1.1.1.1',
          server_port: 443,
          path: '/dns-query',
          detour: 'proxy-auto',
        }
      : {
          type: 'udp',
          tag: 'dns-remote',
          server: safeSecondary || safePrimary,
          server_port: 53,
        }
  );

  /** @type {Record<string, unknown>[]} */
  const dnsRules = [
    {
      domain_suffix: HYBRID_TUNNELED_DOMAINS,
      server: 'dns-remote',
    },
    {
      domain_suffix: gameDomains,
      server: 'dns-gaming',
    },
  ];

  /** @type {Record<string, unknown>[]} */
  const compiledOutbounds = [...proxyNodes];
  if (hasProxyPool) {
    compiledOutbounds.push({
      type: 'urltest',
      tag: 'proxy-auto',
      outbounds: proxyTags,
      url: 'https://www.gstatic.com/generate_204',
      interval: '3m',
      tolerance: 80,
      interrupt_exist_connections: false,
    });
  }
  compiledOutbounds.push({
    type: 'direct',
    tag: 'direct',
  });

  /** @type {Record<string, unknown>[]} */
  const routeRules = [
    { action: 'sniff', timeout: '300ms' },
    { protocol: 'dns', action: 'hijack-dns' },
    { ip_is_private: true, outbound: 'direct' },
    { rule_set: 'geosite-category-ads-all', action: 'reject' },
  ];

  // Desktop process-name split tunneling: game executables stay direct on #1 Smart DNS
  // while voice/store/launcher processes tunnel cleanly without affecting game latency.
  if (gameProcessNames.length > 0) {
    routeRules.push({
      process_name: gameProcessNames,
      outbound: 'direct',
    });
  }
  if (launcherProcessNames.length > 0) {
    routeRules.push({
      process_name: launcherProcessNames,
      outbound: proxyTargetTag,
    });
  }

  routeRules.push(
    {
      domain_suffix: HYBRID_TUNNELED_DOMAINS,
      outbound: proxyTargetTag,
    },
    {
      domain_suffix: gameDomains,
      outbound: 'direct',
    },
    {
      network: 'udp',
      port_range: HYBRID_GAME_UDP_PORT_RANGES,
      outbound: 'direct',
    }
  );

  /** @type {Record<string, unknown>[]} */
  const inbounds = isDesktop
    ? [
        {
          type: 'tun',
          tag: 'tun-hybrid-gaming',
          interface_name: 'sentra-hybrid-tun',
          address: ['172.19.0.1/30'],
          mtu: 1400,
          auto_route: true,
          strict_route: true,
          stack: 'gvisor',
        },
      ]
    : [
        {
          type: 'mixed',
          tag: 'mixed-in',
          listen: '127.0.0.1',
          listen_port: 2080,
          set_system_proxy: false,
        },
      ];

  const rawConfig = {
    log: {
      level: 'warn',
      timestamp: true,
    },
    dns: {
      servers: dnsServers,
      rules: dnsRules,
      final: 'dns-gaming',
      strategy: 'prefer_ipv4',
    },
    inbounds,
    outbounds: compiledOutbounds,
    route: {
      ...(isDesktop ? { auto_detect_interface: true } : {}),
      default_domain_resolver: 'dns-gaming',
      final: 'direct',
      rule_set: [
        {
          tag: 'geosite-category-ads-all',
          type: 'remote',
          format: 'binary',
          url: 'https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-category-ads-all.srs',
          download_detour: proxyTargetTag,
        },
      ],
      rules: routeRules,
    },
  };

  const adapted = ispProfile ? applyIspTuningToSingboxConfig(rawConfig, ispProfile) : rawConfig;
  const validated = validateSingbox114Config(adapted, {
    platform,
    ispProfile,
    applyHysteresis: true,
    bypassIranSites,
  });

  return {
    ...validated,
    mode: hasProxyPool ? 'hybrid' : 'dns_only',
    optimizationType: gameProfile?.optimizationType || 'anti_sanction_dns',
  };
}

/**
 * Generates a Zero-Ping Auth-Only Anti-Sanction sing-box 1.14+ config:
 * ONLY authentication / lobby domains resolve via the Iranian anti-sanction DNS;
 * all other domains resolve via low-latency local/anycast DNS and `route.final = 'direct'`
 * keeps gameplay UDP packets 100% direct with zero tunnel overhead.
 *
 * @param {{
 *   antiSanctionDns: string;
 *   secondaryDns?: string;
 *   authDomains?: string[];
 *   platform?: 'desktop' | 'android';
 *   mixedPort?: number;
 * }} params
 */
export function buildAuthOnlyAntiSanctionSingboxConfig({
  antiSanctionDns,
  secondaryDns,
  authDomains = ['auth.riotgames.com'],
  platform = 'desktop',
  mixedPort = 2080,
}) {
  const safeAntiSanction = isValidDnsIpv4(antiSanctionDns)
    ? String(antiSanctionDns).trim()
    : '10.202.10.10';
  const safeDirectDns =
    secondaryDns && isValidDnsIpv4(secondaryDns) && String(secondaryDns).trim() !== safeAntiSanction
      ? String(secondaryDns).trim()
      : '1.1.1.1';
  const cleanDomains = Array.from(
    new Set(
      (Array.isArray(authDomains) ? authDomains : [])
        .map((d) => String(d || '').trim().toLowerCase())
        .filter((d) => d.includes('.'))
    )
  );
  const targetDomains = cleanDomains.length > 0 ? cleanDomains : ['auth.riotgames.com'];
  const isAndroid = platform === 'android';

  const rawConfig = {
    log: { level: 'warn', timestamp: true },
    dns: {
      servers: [
        { type: 'udp', tag: 'dns-anti-sanction', server: safeAntiSanction, server_port: 53 },
        { type: 'udp', tag: 'dns-direct-fast', server: safeDirectDns, server_port: 53 },
      ],
      rules: [
        { domain_suffix: targetDomains, server: 'dns-anti-sanction' },
      ],
      final: 'dns-direct-fast',
      strategy: 'prefer_ipv4',
    },
    inbounds: isAndroid
      ? [
          {
            type: 'mixed',
            tag: 'mixed-in',
            listen: '127.0.0.1',
            listen_port: mixedPort,
            set_system_proxy: false,
          },
        ]
      : [
          {
            type: 'tun',
            tag: 'tun-auth-only',
            interface_name: 'sentra-auth-tun',
            address: ['172.19.0.1/30'],
            mtu: 1400,
            auto_route: true,
            strict_route: true,
            stack: 'gvisor',
          },
        ],
    outbounds: [{ type: 'direct', tag: 'direct' }],
    route: {
      ...(isAndroid ? {} : { auto_detect_interface: true }),
      default_domain_resolver: 'dns-direct-fast',
      final: 'direct',
      rules: [
        { action: 'sniff', timeout: '300ms' },
        { protocol: 'dns', action: 'hijack-dns' },
        { ip_is_private: true, outbound: 'direct' },
      ],
    },
  };

  return {
    ...rawConfig,
    mode: 'auth_only_anti_sanction',
    authDomains: targetDomains,
  };
}

/**
 * Generates an ExitLag-style Per-Game Process WireGuard sing-box 1.14+ config:
 * On Windows, ONLY the active game's `process_name` list (and its auth domains) route through
 * the dedicated WireGuard gaming outbound (`endpoint_independent_nat: true`, `mtu: 1280`,
 * `udp_timeout: "5m"`), while `route.final = "direct"` keeps browsers and OS updates out of
 * the gaming tunnel to prevent bufferbloat.
 *
 * @param {{
 *   gamingOutbound?: Record<string, unknown>;
 *   primaryDns?: string;
 *   processNames?: string[];
 *   authDomains?: string[];
 *   platform?: 'desktop' | 'android';
 *   mixedPort?: number;
 *   perGameTunnel?: boolean;
 *   customMtu?: number | null;
 * }} params
 */
export function buildPerGameWireguardSingboxConfig({
  gamingOutbound,
  primaryDns = '10.202.10.10',
  processNames = [],
  authDomains = ['auth.riotgames.com'],
  platform = 'desktop',
  mixedPort = 2080,
  perGameTunnel = true,
  customMtu = null,
}) {
  const safeDns = isValidDnsIpv4(primaryDns) ? String(primaryDns).trim() : '10.202.10.10';
  const rawMtu = Number(customMtu ?? gamingOutbound?.mtu ?? 1280);
  const effectiveMtu = Number.isFinite(rawMtu)
    ? Math.max(1280, Math.min(1420, Math.round(rawMtu)))
    : 1280;
  const cleanProcesses = Array.from(
    new Set(
      (Array.isArray(processNames) ? processNames : [])
        .map((p) => String(p || '').trim())
        .filter((p) => p.length > 0 && p.length <= 128)
    )
  );
  const cleanDomains = Array.from(
    new Set(
      (Array.isArray(authDomains) ? authDomains : [])
        .map((d) => String(d || '').trim().toLowerCase())
        .filter((d) => d.includes('.'))
    )
  );
  const isAndroid = platform === 'android';

  const wgOutbound = gamingOutbound
    ? {
        ...gamingOutbound,
        tag: 'wg-gaming',
        mtu: effectiveMtu,
        udp_timeout: '5m',
      }
    : null;

  const outbounds = wgOutbound
    ? [wgOutbound, { type: 'direct', tag: 'direct' }]
    : [{ type: 'direct', tag: 'direct' }];

  const targetOutbound = wgOutbound ? 'wg-gaming' : 'direct';

  /** @type {Record<string, unknown>[]} */
  const routeRules = [
    { action: 'sniff', timeout: '300ms' },
    { protocol: 'dns', action: 'hijack-dns' },
    { ip_is_private: true, outbound: 'direct' },
  ];

  const usePerGameSplit =
    Boolean(perGameTunnel) && (!isAndroid ? cleanProcesses.length > 0 || cleanDomains.length > 0 : false);

  if (usePerGameSplit) {
    if (!isAndroid && cleanProcesses.length > 0) {
      routeRules.push({
        process_name: cleanProcesses,
        outbound: targetOutbound,
      });
    }
    if (cleanDomains.length > 0) {
      routeRules.push({
        domain_suffix: cleanDomains,
        outbound: targetOutbound,
      });
    }
  }

  return {
    log: { level: 'warn', timestamp: true },
    dns: {
      servers: [
        { type: 'udp', tag: 'dns-gaming', server: safeDns, server_port: 53 },
        { type: 'udp', tag: 'dns-local', server: '1.1.1.1', server_port: 53 },
      ],
      rules:
        cleanDomains.length > 0
          ? [{ domain_suffix: cleanDomains, server: 'dns-gaming' }]
          : [],
      final: 'dns-local',
      strategy: 'prefer_ipv4',
    },
    inbounds: isAndroid
      ? [
          {
            type: 'mixed',
            tag: 'mixed-in',
            listen: '127.0.0.1',
            listen_port: mixedPort,
            set_system_proxy: false,
          },
        ]
      : [
          {
            type: 'tun',
            tag: 'tun-gaming-wg',
            interface_name: 'sentra-game-wg',
            address: ['172.19.0.1/30'],
            mtu: effectiveMtu,
            auto_route: true,
            strict_route: true,
            stack: 'gvisor',
            endpoint_independent_nat: true,
            udp_timeout: '5m',
          },
        ],
    outbounds,
    route: {
      ...(isAndroid ? {} : { auto_detect_interface: true }),
      default_domain_resolver: 'dns-gaming',
      final: usePerGameSplit ? 'direct' : targetOutbound,
      rules: routeRules,
    },
    mode: usePerGameSplit ? 'per_game_wireguard' : 'full_gaming_wireguard',
  };
}
