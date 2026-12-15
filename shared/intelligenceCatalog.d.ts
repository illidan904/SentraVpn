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

export interface IntelligenceSnapshot {
  schema_version: number;
  version: string;
  updated_at: string;
  source: string;
  dns: {
    domestic: SmartDnsDomesticResolver[];
    global_encrypted: SmartDnsGlobalResolver[];
    race_interval_sec: number;
    probe_timeout_ms: number;
  };
  isps: IntelligenceIspEntry[];
  iran_cidrs: string[];
  games: DedicatedGameRoutingProfile[];
}

export declare const INTELLIGENCE_SCHEMA_VERSION: number;
export declare const INTELLIGENCE_STATIC_VERSION: string;
export declare const SMART_DNS_DOMESTIC_RESOLVERS: SmartDnsDomesticResolver[];
export declare const SMART_DNS_GLOBAL_ENCRYPTED_RESOLVERS: SmartDnsGlobalResolver[];
export declare const DEDICATED_GAME_ROUTING_PROFILES: DedicatedGameRoutingProfile[];
export declare const IRAN_DIRECT_CIDRS: string[];

export declare function resolvePreferredDomesticDnsForIsp(ispId?: string | null): string;
export declare function buildSingboxGameRoutingRules(
  targetOutbound?: string
): Array<Record<string, unknown>>;
export declare function buildDefaultIntelligenceSnapshot(
  updatedAt?: string
): IntelligenceSnapshot;
