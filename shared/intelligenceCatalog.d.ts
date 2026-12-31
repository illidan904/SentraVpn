import type { IranIspTuning } from './iranIsps.js';

export interface SmartDnsDomesticResolver {
  id: string;
  name: string;
  address: string;
  protocol: 'udp';
  port: number;
  tier: 'domestic';
  anti_sanction: boolean;
  gaming_optimized?: boolean;
  priority: number;
  recommended_isps: string[];
}

export interface SmartDnsGlobalResolver {
  id: string;
  name: string;
  endpoint: string;
  server: string;
  protocol: 'https' | 'udp';
  port: number;
  path: string | null;
  tier: 'global_encrypted';
  priority: number;
}

export interface DedicatedGameRoutingProfile {
  id: string;
  name: string;
  short_name: string;
  publisher: string;
  category: string;
  low_jitter_mode: boolean;
  udp_relay_required: boolean;
  preferred_regions: string[];
  domains: string[];
  domain_suffixes: string[];
  domain_keywords: string[];
  tcp_ports: number[];
  tcp_port_ranges: string[];
  udp_ports: number[];
  udp_port_ranges: string[];
  process_names: string[];
  android_packages: string[];
  steam_app_ids: string[];
  recommended_dns: string[];
}

export interface IntelligenceIspEntry {
  id: string;
  name_en: string;
  name_fa: string;
  type: string;
  asns: number[];
  preferred_domestic_dns: string;
  recommended_dns_ids: string[];
  tuning: IranIspTuning;
}

export interface GamingAntiSanctionDnsEntry {
  id: string;
  name: string;
  primary: string;
  secondary: string;
  anti_sanction: boolean;
  is_iranian_proxy: boolean;
  recommended_isps: string[];
}

export interface CuratedGamingAuthEntry {
  id: string;
  platform: 'windows' | 'android';
  auth_domains: string[];
  region_probe_hosts: Record<string, string>;
}

export interface IntelligenceSnapshot {
  schema_version: number;
  version: string;
  updated_at: string;
  source: string;
  dns: {
    domestic: SmartDnsDomesticResolver[];
    global_encrypted: SmartDnsGlobalResolver[];
    anti_sanction_registry?: GamingAntiSanctionDnsEntry[];
    race_interval_sec: number;
    probe_timeout_ms: number;
  };
  isps: IntelligenceIspEntry[];
  iran_cidrs: string[];
  games: DedicatedGameRoutingProfile[];
  game_auth_registry?: CuratedGamingAuthEntry[];
}

export declare const INTELLIGENCE_SCHEMA_VERSION: number;
export declare const INTELLIGENCE_STATIC_VERSION: string;
export declare const SMART_DNS_DOMESTIC_RESOLVERS: SmartDnsDomesticResolver[];
export declare const SMART_DNS_GLOBAL_ENCRYPTED_RESOLVERS: SmartDnsGlobalResolver[];
export declare const GAMING_ANTI_SANCTION_DNS_REGISTRY: GamingAntiSanctionDnsEntry[];
export declare const CURATED_GAMING_AUTH_REGISTRY: CuratedGamingAuthEntry[];
export declare const DEDICATED_GAME_ROUTING_PROFILES: DedicatedGameRoutingProfile[];
export declare const IRAN_DIRECT_CIDRS: string[];

export declare function resolvePreferredDomesticDnsForIsp(ispId?: string | null): string;
export declare function buildSingboxGameRoutingRules(
  targetOutbound?: string
): Array<Record<string, unknown>>;
export declare function buildDefaultIntelligenceSnapshot(
  updatedAt?: string
): IntelligenceSnapshot;
