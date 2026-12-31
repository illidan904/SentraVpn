/**
 * SentraVPN Unified Smart DNS, Game Server Routing & Iranian Network Intelligence Catalog
 *
 * Single source of truth shared across Cloudflare Worker, frontend clients, and
 * versioned `/v1/intelligence` snapshots updated every 12 hours.
 */

import { IRAN_ISP_PROFILES } from './iranIsps.js';

export const INTELLIGENCE_SCHEMA_VERSION = 2;
export const INTELLIGENCE_STATIC_VERSION = '2026.12.15-r1';

/**
 * Curated Domestic / Low-Ping Direct Resolvers (Iranian anti-sanction & low-RTT peering)
 * Used for `.ir`/domestic traffic and unpoisoned proxy-hostname resolution.
 */
export const SMART_DNS_DOMESTIC_RESOLVERS = [
  {
    id: 'shecan-primary',
    name: 'Shecan Primary',
    address: '178.22.122.100',
    protocol: 'udp',
    port: 53,
    tier: 'domestic',
    anti_sanction: true,
    priority: 1,
    recommended_isps: ['mci', 'irancell', 'tci', 'shatel', 'asiatech', 'parsonline'],
  },
  {
    id: 'shecan-secondary',
    name: 'Shecan Secondary',
    address: '185.51.200.2',
    protocol: 'udp',
    port: 53,
    tier: 'domestic',
    anti_sanction: true,
    priority: 2,
    recommended_isps: ['mci', 'irancell', 'tci', 'rightel'],
  },
  {
    id: 'radar-primary',
    name: 'Radar Game Primary',
    address: '10.202.10.10',
    protocol: 'udp',
    port: 53,
    tier: 'domestic',
    anti_sanction: true,
    gaming_optimized: true,
    priority: 3,
    recommended_isps: ['irancell', 'mci', 'shatel', 'tci', 'hiweb', 'zitel'],
  },
  {
    id: 'radar-secondary',
    name: 'Radar Game Secondary',
    address: '10.202.10.11',
    protocol: 'udp',
    port: 53,
    tier: 'domestic',
    anti_sanction: true,
    gaming_optimized: true,
    priority: 4,
    recommended_isps: ['irancell', 'mci', 'shatel', 'tci'],
  },
  {
    id: 'electro-primary',
    name: 'Electro Primary',
    address: '78.157.42.100',
    protocol: 'udp',
    port: 53,
    tier: 'domestic',
    anti_sanction: true,
    gaming_optimized: true,
    priority: 5,
    recommended_isps: ['mci', 'tci', 'rightel', 'asiatech', 'parsonline'],
  },
  {
    id: 'electro-secondary',
    name: 'Electro Secondary',
    address: '78.157.42.101',
    protocol: 'udp',
    port: 53,
    tier: 'domestic',
    anti_sanction: true,
    gaming_optimized: true,
    priority: 6,
    recommended_isps: ['mci', 'tci', 'rightel', 'asiatech'],
  },
  {
    id: '403-primary',
    name: '403.online Primary',
    address: '10.202.10.202',
    protocol: 'udp',
    port: 53,
    tier: 'domestic',
    anti_sanction: true,
    gaming_optimized: true,
    priority: 7,
    recommended_isps: ['irancell', 'mci', 'shatel', 'tci', 'hiweb', 'mobinnet'],
  },
  {
    id: '403-secondary',
    name: '403.online Secondary',
    address: '10.202.10.102',
    protocol: 'udp',
    port: 53,
    tier: 'domestic',
    anti_sanction: true,
    gaming_optimized: true,
    priority: 8,
    recommended_isps: ['irancell', 'mci', 'shatel', 'tci'],
  },
  {
    id: 'begzar-primary',
    name: 'Begzar Primary',
    address: '185.55.226.26',
    protocol: 'udp',
    port: 53,
    tier: 'domestic',
    anti_sanction: true,
    gaming_optimized: true,
    priority: 9,
    recommended_isps: ['mci', 'irancell', 'shatel', 'asiatech', 'parsonline'],
  },
  {
    id: 'begzar-secondary',
    name: 'Begzar Secondary',
    address: '185.55.225.25',
    protocol: 'udp',
    port: 53,
    tier: 'domestic',
    anti_sanction: true,
    gaming_optimized: true,
    priority: 10,
    recommended_isps: ['mci', 'irancell', 'shatel', 'asiatech'],
  },
  {
    id: 'shatel-primary',
    name: 'Shatel Local Primary',
    address: '85.15.1.14',
    protocol: 'udp',
    port: 53,
    tier: 'domestic',
    anti_sanction: false,
    gaming_optimized: true,
    priority: 11,
    recommended_isps: ['shatel', 'shatel-mobile', 'tci'],
  },
  {
    id: 'shatel-secondary',
    name: 'Shatel Local Secondary',
    address: '85.15.1.15',
    protocol: 'udp',
    port: 53,
    tier: 'domestic',
    anti_sanction: false,
    gaming_optimized: true,
    priority: 12,
    recommended_isps: ['shatel', 'shatel-mobile', 'tci'],
  },
];

/**
 * Server-driven Iranian Anti-Sanction & Low-Latency Gaming DNS Registry.
 * Served via `/v1/intelligence` so IPs can be updated remotely without an app release.
 */
export const GAMING_ANTI_SANCTION_DNS_REGISTRY = [
  {
    id: 'electro',
    name: 'Electro',
    primary: '78.157.42.100',
    secondary: '78.157.42.101',
    anti_sanction: true,
    is_iranian_proxy: true,
    recommended_isps: ['mci', 'tci', 'rightel', 'asiatech', 'parsonline'],
  },
  {
    id: 'radar_game',
    name: 'Radar Game',
    primary: '10.202.10.10',
    secondary: '10.202.10.11',
    anti_sanction: true,
    is_iranian_proxy: true,
    recommended_isps: ['irancell', 'mci', 'shatel', 'tci', 'hiweb', 'zitel'],
  },
  {
    id: '403_online',
    name: '403.online',
    primary: '10.202.10.202',
    secondary: '10.202.10.102',
    anti_sanction: true,
    is_iranian_proxy: true,
    recommended_isps: ['irancell', 'mci', 'shatel', 'tci', 'mobinnet'],
  },
  {
    id: 'shecan',
    name: 'Shecan',
    primary: '178.22.122.100',
    secondary: '185.51.200.2',
    anti_sanction: true,
    is_iranian_proxy: true,
    recommended_isps: ['mci', 'irancell', 'tci', 'shatel', 'asiatech', 'parsonline'],
  },
  {
    id: 'begzar',
    name: 'Begzar',
    primary: '185.55.226.26',
    secondary: '185.55.225.25',
    anti_sanction: true,
    is_iranian_proxy: true,
    recommended_isps: ['mci', 'irancell', 'shatel', 'asiatech'],
  },
  {
    id: 'shatel_local',
    name: 'Shatel / Local',
    primary: '85.15.1.14',
    secondary: '85.15.1.15',
    anti_sanction: false,
    is_iranian_proxy: false,
    recommended_isps: ['shatel', 'shatel-mobile', 'tci'],
  },
  {
    id: 'cloudflare',
    name: 'Cloudflare',
    primary: '1.1.1.1',
    secondary: '1.0.0.1',
    anti_sanction: false,
    is_iranian_proxy: false,
    recommended_isps: ['all'],
  },
  {
    id: 'google',
    name: 'Google',
    primary: '8.8.8.8',
    secondary: '8.8.4.4',
    anti_sanction: false,
    is_iranian_proxy: false,
    recommended_isps: ['all'],
  },
];

const DEFAULT_GAME_REGION_PROBE_HOSTS = {
  DE: 'dynamodb.eu-central-1.amazonaws.com',
  AE: 'dynamodb.me-central-1.amazonaws.com',
  BH: 'dynamodb.me-south-1.amazonaws.com',
  TR: 'ec2.eu-central-1.amazonaws.com',
  SE: 'dynamodb.eu-north-1.amazonaws.com',
};

/**
 * Curated PC + Android Game Auth Domains & Regional Probe Hosts for Smart DNS Racing
 * and Zero-Ping Auth-Only Anti-Sanction mode.
 */
export const CURATED_GAMING_AUTH_REGISTRY = [
  {
    id: 'valorant',
    platform: 'windows',
    auth_domains: ['auth.riotgames.com', 'entitlements.auth.riotgames.com', 'clientconfig.rpg.riotgames.com'],
    region_probe_hosts: { ...DEFAULT_GAME_REGION_PROBE_HOSTS },
  },
  {
    id: 'cs2',
    platform: 'windows',
    auth_domains: ['store.steampowered.com', 'api.steampowered.com', 'steamcommunity.com'],
    region_probe_hosts: { ...DEFAULT_GAME_REGION_PROBE_HOSTS },
  },
  {
    id: 'dota2',
    platform: 'windows',
    auth_domains: ['api.steampowered.com', 'steamcommunity.com', 'store.steampowered.com'],
    region_probe_hosts: { ...DEFAULT_GAME_REGION_PROBE_HOSTS },
  },
  {
    id: 'lol',
    platform: 'windows',
    auth_domains: ['auth.riotgames.com', 'leagueoflegends.com', 'riotgames.com'],
    region_probe_hosts: { ...DEFAULT_GAME_REGION_PROBE_HOSTS },
  },
  {
    id: 'apex',
    platform: 'windows',
    auth_domains: ['ea.com', 'accounts.ea.com', 'signin.ea.com'],
    region_probe_hosts: { ...DEFAULT_GAME_REGION_PROBE_HOSTS },
  },
  {
    id: 'warzone',
    platform: 'windows',
    auth_domains: ['battle.net', 'oauth.battle.net', 'activision.com'],
    region_probe_hosts: { ...DEFAULT_GAME_REGION_PROBE_HOSTS },
  },
  {
    id: 'fortnite',
    platform: 'windows',
    auth_domains: ['epicgames.com', 'account-public-service-prod.ol.epicgames.com', 'launcher-public-service-prod06.ol.epicgames.com'],
    region_probe_hosts: { ...DEFAULT_GAME_REGION_PROBE_HOSTS },
  },
  {
    id: 'eafc',
    platform: 'windows',
    auth_domains: ['ea.com', 'accounts.ea.com', 'utas.mob.v2.fut.ea.com'],
    region_probe_hosts: { ...DEFAULT_GAME_REGION_PROBE_HOSTS },
  },
  {
    id: 'poe2',
    platform: 'windows',
    auth_domains: ['pathofexile2.com', 'login.pathofexile2.com', 'pathofexile.com'],
    region_probe_hosts: { ...DEFAULT_GAME_REGION_PROBE_HOSTS },
  },
  {
    id: 'robrun',
    platform: 'windows',
    auth_domains: ['auth.robrun.com', 'api.robrun.com', 'matchmaking.robrun.com'],
    region_probe_hosts: { ...DEFAULT_GAME_REGION_PROBE_HOSTS },
  },
  {
    id: 'gtaonline',
    platform: 'windows',
    auth_domains: ['rockstargames.com', 'socialclub.rockstargames.com', 'prod.ros.rockstargames.com'],
    region_probe_hosts: { ...DEFAULT_GAME_REGION_PROBE_HOSTS },
  },
  {
    id: 'minecraft',
    platform: 'windows',
    auth_domains: ['login.live.com', 'xboxlive.com', 'sessionserver.mojang.com'],
    region_probe_hosts: { ...DEFAULT_GAME_REGION_PROBE_HOSTS },
  },
  {
    id: 'pubg_mobile',
    platform: 'android',
    auth_domains: ['igamecj.com', 'gcloudsdk.com', 'pubgmobile.com'],
    region_probe_hosts: { ...DEFAULT_GAME_REGION_PROBE_HOSTS },
  },
  {
    id: 'cod_mobile',
    platform: 'android',
    auth_domains: ['activision.com', 'callofduty.com', 'garena.com'],
    region_probe_hosts: { ...DEFAULT_GAME_REGION_PROBE_HOSTS },
  },
  {
    id: 'brawl_stars',
    platform: 'android',
    auth_domains: ['supercell.com', 'game.brawlstarsgame.com', 'id.supercell.com'],
    region_probe_hosts: { ...DEFAULT_GAME_REGION_PROBE_HOSTS },
  },
  {
    id: 'clash_royale',
    platform: 'android',
    auth_domains: ['supercell.com', 'game.clashroyaleapp.com', 'id.supercell.com'],
    region_probe_hosts: { ...DEFAULT_GAME_REGION_PROBE_HOSTS },
  },
  {
    id: 'clash_of_clans',
    platform: 'android',
    auth_domains: ['supercell.com', 'gamea.clashofclans.com', 'id.supercell.com'],
    region_probe_hosts: { ...DEFAULT_GAME_REGION_PROBE_HOSTS },
  },
  {
    id: 'mlbb',
    platform: 'android',
    auth_domains: ['mobilelegends.com', 'moonton.com', 'api.mobilelegends.com'],
    region_probe_hosts: { ...DEFAULT_GAME_REGION_PROBE_HOSTS },
  },
  {
    id: 'free_fire',
    platform: 'android',
    auth_domains: ['freefiremobile.com', 'garena.com', 'ff.garena.com'],
    region_probe_hosts: { ...DEFAULT_GAME_REGION_PROBE_HOSTS },
  },
  {
    id: 'genshin_mobile',
    platform: 'android',
    auth_domains: ['hoyoverse.com', 'sdk-os-static.hoyoverse.com', 'genshin.hoyoverse.com'],
    region_probe_hosts: { ...DEFAULT_GAME_REGION_PROBE_HOSTS },
  },
  {
    id: 'eafc_mobile',
    platform: 'android',
    auth_domains: ['ea.com', 'accounts.ea.com', 'fifa.ea.com'],
    region_probe_hosts: { ...DEFAULT_GAME_REGION_PROBE_HOSTS },
  },
  {
    id: 'roblox_mobile',
    platform: 'android',
    auth_domains: ['roblox.com', 'auth.roblox.com', 'clientsettings.roblox.com'],
    region_probe_hosts: { ...DEFAULT_GAME_REGION_PROBE_HOSTS },
  },
];

/**
 * Curated Global Encrypted / Unfiltered Resolvers routed cleanly through VPN detour
 * to guarantee zero DNS leaks and immunity from domestic DNS poisoning.
 */
export const SMART_DNS_GLOBAL_ENCRYPTED_RESOLVERS = [
  {
    id: 'cloudflare-doh',
    name: 'Cloudflare DoH',
    endpoint: 'https://1.1.1.1/dns-query',
    server: '1.1.1.1',
    protocol: 'https',
    port: 443,
    path: '/dns-query',
    tier: 'global_encrypted',
    priority: 1,
  },
  {
    id: 'quad9-doh',
    name: 'Quad9 DoH',
    endpoint: 'https://9.9.9.9/dns-query',
    server: '9.9.9.9',
    protocol: 'https',
    port: 443,
    path: '/dns-query',
    tier: 'global_encrypted',
    priority: 2,
  },
  {
    id: 'google-doh',
    name: 'Google DoH',
    endpoint: 'https://8.8.8.8/dns-query',
    server: '8.8.8.8',
    protocol: 'https',
    port: 443,
    path: '/dns-query',
    tier: 'global_encrypted',
    priority: 3,
  },
  {
    id: 'adguard-dns',
    name: 'AdGuard DNS',
    endpoint: '94.140.14.14',
    server: '94.140.14.14',
    protocol: 'udp',
    port: 53,
    path: null,
    tier: 'global_encrypted',
    priority: 4,
  },
];

/**
 * Returns the preferred low-ping domestic direct DNS IPv4 for a given Iranian ISP ID.
 */
export function resolvePreferredDomesticDnsForIsp(ispId) {
  const clean = String(ispId || '')
    .trim()
    .toLowerCase();
  if (!clean) return SMART_DNS_DOMESTIC_RESOLVERS[0].address;
  const matched = SMART_DNS_DOMESTIC_RESOLVERS.find(
    (r) => Array.isArray(r.recommended_isps) && r.recommended_isps.includes(clean)
  );
  return matched ? matched.address : SMART_DNS_DOMESTIC_RESOLVERS[0].address;
}

/**
 * First-Class Dedicated Game Server Routing Profiles
 * Includes Robrun and Path of Exile 1 & 2 with full auth/API/CDN domains,
 * TCP/UDP game server port ranges, and low-jitter UDP relay hints.
 */
export const DEDICATED_GAME_ROUTING_PROFILES = [
  {
    id: 'robrun',
    name: 'Robrun',
    short_name: 'Robrun',
    publisher: 'Robrun Interactive',
    category: 'Action Multiplayer',
    low_jitter_mode: true,
    udp_relay_required: true,
    preferred_regions: ['DE', 'TR', 'AE', 'NL', 'FI'],
    domains: [
      'robrun.com',
      'robrun.gg',
      'robrun.io',
      'auth.robrun.com',
      'api.robrun.com',
      'cdn.robrun.com',
      'assets.robrun.com',
      'matchmaking.robrun.com',
      'launcher.robrun.com',
      'relay.robrun.com',
      'game.robrun.com',
      'status.robrun.com',
    ],
    domain_suffixes: ['.robrun.com', '.robrun.gg', '.robrun.io'],
    domain_keywords: ['robrun'],
    tcp_ports: [443, 8443],
    tcp_port_ranges: ['7777:7800', '27015:27030'],
    udp_ports: [7777, 7778],
    udp_port_ranges: ['7777:7850', '27000:27100', '30000:30100'],
    process_names: [
      'Robrun.exe',
      'RobrunLauncher.exe',
      'RobrunClient-Win64-Shipping.exe',
      'RobrunGame.exe',
    ],
    android_packages: ['com.robrun.game', 'gg.robrun.mobile'],
    steam_app_ids: [],
    recommended_dns: ['10.202.10.10', '78.157.42.100', '178.22.122.100'],
  },
  {
    id: 'poe1',
    name: 'Path of Exile',
    short_name: 'PoE 1',
    publisher: 'Grinding Gear Games',
    category: 'Action RPG',
    low_jitter_mode: true,
    udp_relay_required: true,
    preferred_regions: ['DE', 'NL', 'GB', 'FR', 'RU', 'SG'],
    domains: [
      'pathofexile.com',
      'www.pathofexile.com',
      'login.pathofexile.com',
      'patch.pathofexile.com',
      'ggg.com',
      'grindinggear.com',
      'poecdn.com',
      'patch.poecdn.com',
      'web.poecdn.com',
      'cdn.poecdn.com',
    ],
    domain_suffixes: [
      '.pathofexile.com',
      '.poecdn.com',
      '.grindinggear.com',
      '.ggg.com',
    ],
    domain_keywords: ['pathofexile', 'poecdn', 'grindinggear'],
    tcp_ports: [443, 3724, 6112, 12995],
    tcp_port_ranges: ['20481:20499'],
    udp_ports: [6112],
    udp_port_ranges: ['20481:20499'],
    process_names: [
      'PathOfExile.exe',
      'PathOfExileSteam.exe',
      'PathOfExile_x64.exe',
      'PathOfExile_x64Steam.exe',
      'PathOfExile_KG.exe',
    ],
    android_packages: [],
    steam_app_ids: ['238960'],
    recommended_dns: ['10.202.10.10', '78.157.42.100', '178.22.122.100'],
  },
  {
    id: 'poe2',
    name: 'Path of Exile 2',
    short_name: 'PoE 2',
    publisher: 'Grinding Gear Games',
    category: 'Action RPG',
    low_jitter_mode: true,
    udp_relay_required: true,
    preferred_regions: ['DE', 'NL', 'GB', 'FR', 'SG'],
    domains: [
      'poe2.com',
      'www.poe2.com',
      'pathofexile2.com',
      'www.pathofexile2.com',
      'login.pathofexile2.com',
      'patch.pathofexile2.com',
      'pathofexile.com',
      'ggg.com',
      'grindinggear.com',
      'poecdn.com',
      'patch.poecdn.com',
      'web.poecdn.com',
    ],
    domain_suffixes: [
      '.poe2.com',
      '.pathofexile2.com',
      '.pathofexile.com',
      '.poecdn.com',
      '.grindinggear.com',
      '.ggg.com',
    ],
    domain_keywords: ['pathofexile2', 'poe2', 'poecdn', 'grindinggear'],
    tcp_ports: [443, 3724, 6112, 12995],
    tcp_port_ranges: ['20481:20499'],
    udp_ports: [6112],
    udp_port_ranges: ['20481:20499'],
    process_names: [
      'PathOfExile2.exe',
      'PathOfExile2Steam.exe',
      'PathOfExile2_x64.exe',
      'PathOfExile2_x64Steam.exe',
    ],
    android_packages: [],
    steam_app_ids: ['2694490'],
    recommended_dns: ['10.202.10.10', '78.157.42.100', '178.22.122.100'],
  },
];

/**
 * Representative Iranian ISP/domestic CIDR blocks kept direct in split-tunnel & Game Mode
 * (continuously expanded/refreshed by the 12-hour intelligence updater in Turso).
 */
export const IRAN_DIRECT_CIDRS = [
  '2.144.0.0/14',
  '2.176.0.0/12',
  '5.22.0.0/16',
  '5.52.0.0/16',
  '5.74.0.0/15',
  '5.106.0.0/15',
  '5.112.0.0/12',
  '5.160.0.0/16',
  '5.200.0.0/16',
  '5.208.0.0/13',
  '31.2.128.0/17',
  '31.24.200.0/21',
  '31.56.0.0/14',
  '37.98.0.0/16',
  '37.137.0.0/16',
  '37.156.0.0/15',
  '37.254.0.0/15',
  '46.209.0.0/16',
  '46.224.0.0/15',
  '78.38.0.0/15',
  '78.157.32.0/19',
  '79.127.0.0/17',
  '80.191.0.0/16',
  '85.15.0.0/18',
  '85.185.0.0/16',
  '89.165.0.0/17',
  '91.98.0.0/15',
  '92.114.16.0/20',
  '93.110.0.0/16',
  '94.182.0.0/15',
  '95.38.0.0/16',
  '151.232.0.0/13',
  '176.65.192.0/18',
  '178.22.122.0/24',
  '185.51.200.0/22',
  '185.143.232.0/22',
  '188.158.0.0/15',
  '188.210.0.0/15',
  '194.225.0.0/16',
  '217.218.0.0/15',
];

/**
 * Aggregates all dedicated game routing domain suffixes, ports, and port ranges
 * for injection into sing-box `route.rules` when Low-Jitter Game Mode is active.
 */
export function buildSingboxGameRoutingRules(targetOutbound = 'Sentra Game') {
  const domainSuffixSet = new Set();
  const domainKeywordSet = new Set();
  const tcpPortSet = new Set();
  const udpPortSet = new Set();
  const tcpRangeSet = new Set();
  const udpRangeSet = new Set();

  for (const profile of DEDICATED_GAME_ROUTING_PROFILES) {
    for (const s of profile.domain_suffixes || []) domainSuffixSet.add(s);
    for (const k of profile.domain_keywords || []) domainKeywordSet.add(k);
    for (const p of profile.tcp_ports || []) {
      if (p !== 443) tcpPortSet.add(p);
    }
    for (const p of profile.udp_ports || []) udpPortSet.add(p);
    for (const r of profile.tcp_port_ranges || []) tcpRangeSet.add(r);
    for (const r of profile.udp_port_ranges || []) udpRangeSet.add(r);
  }

  const rules = [
    {
      domain_suffix: Array.from(domainSuffixSet),
      outbound: targetOutbound,
    },
  ];

  if (domainKeywordSet.size > 0) {
    rules.push({
      domain_keyword: Array.from(domainKeywordSet),
      outbound: targetOutbound,
    });
  }

  if (tcpPortSet.size > 0 || tcpRangeSet.size > 0) {
    const tcpRule = {
      network: 'tcp',
      outbound: targetOutbound,
    };
    if (tcpPortSet.size > 0) tcpRule.port = Array.from(tcpPortSet).sort((a, b) => a - b);
    if (tcpRangeSet.size > 0) tcpRule.port_range = Array.from(tcpRangeSet);
    rules.push(tcpRule);
  }

  if (udpPortSet.size > 0 || udpRangeSet.size > 0) {
    const udpRule = {
      network: 'udp',
      outbound: targetOutbound,
    };
    if (udpPortSet.size > 0) udpRule.port = Array.from(udpPortSet).sort((a, b) => a - b);
    if (udpRangeSet.size > 0) udpRule.port_range = Array.from(udpRangeSet);
    rules.push(udpRule);
  }

  return rules;
}

/**
 * Builds the default versioned routing/ISP/DNS/game intelligence snapshot served
 * by `GET /v1/intelligence` (and used as fallback when Turso has no newer snapshot).
 */
export function buildDefaultIntelligenceSnapshot(updatedAt = '2026-12-31T00:00:00.000Z') {
  return {
    schema_version: INTELLIGENCE_SCHEMA_VERSION,
    version: INTELLIGENCE_STATIC_VERSION,
    updated_at: updatedAt,
    source: 'static-builtin',
    dns: {
      domestic: SMART_DNS_DOMESTIC_RESOLVERS,
      global_encrypted: SMART_DNS_GLOBAL_ENCRYPTED_RESOLVERS,
      anti_sanction_registry: GAMING_ANTI_SANCTION_DNS_REGISTRY,
      race_interval_sec: 300,
      probe_timeout_ms: 1200,
    },
    isps: IRAN_ISP_PROFILES.map((isp) => ({
      id: isp.id,
      name_en: isp.nameEn,
      name_fa: isp.nameFa,
      type: isp.type,
      asns: isp.asns,
      preferred_domestic_dns: resolvePreferredDomesticDnsForIsp(isp.id),
      recommended_dns_ids: isp.recommendedDnsIds,
      tuning: isp.tuning,
    })),
    iran_cidrs: [...IRAN_DIRECT_CIDRS],
    games: DEDICATED_GAME_ROUTING_PROFILES,
    game_auth_registry: CURATED_GAMING_AUTH_REGISTRY,
  };
}
