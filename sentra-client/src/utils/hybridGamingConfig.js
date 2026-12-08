/**
 * Hybrid Gaming Mode sing-box 1.14+ Config Builder
 * Split-tunneling architecture:
 *  - Selected game traffic, UDP game ports, and DNS bypass tunnel (`direct` + #1 Gaming DNS)
 *  - Discord, Telegram, YouTube, and sanction-blocked store/auth portals tunnel via `urltest` VPN
 *  - Ads blocked via modern sing-box 1.14+ remote rule_set + `action: "reject"`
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
 * Generates a strict sing-box 1.14+ Hybrid Gaming Mode JSON config.
 * @param {{
 *   primaryDns: string;
 *   secondaryDns?: string;
 *   ipv6Primary?: string | null;
 *   bypassIranSites?: boolean;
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
  gameProfile,
  outbounds = [],
  personalConfigs = [],
  ispProfile = null,
  platform = 'desktop',
}) {
  const safePrimary = isValidDnsIpv4(primaryDns) ? String(primaryDns).trim() : '10.202.10.10';
  const safeSecondary =
    secondaryDns && isValidDnsIpv4(secondaryDns) && String(secondaryDns).trim() !== safePrimary
      ? String(secondaryDns).trim()
      : null;
  const safeIpv6Primary =
    ipv6Primary && isValidDnsIpv6(ipv6Primary) ? String(ipv6Primary).trim() : null;

  const gameDomains = Array.isArray(gameProfile?.testDomains)
    ? gameProfile.testDomains
        .map((d) => String(d || '').trim().toLowerCase())
        .filter((d) => d.includes('.'))
    : ['auth.riotgames.com'];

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
    inbounds: [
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
    ],
    outbounds: compiledOutbounds,
    route: {
      auto_detect_interface: true,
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
  return validateSingbox114Config(adapted, {
    platform,
    ispProfile,
    applyHysteresis: true,
    bypassIranSites,
  });
}
