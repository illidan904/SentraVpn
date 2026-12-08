export type IranIspType = 'mobile' | 'fixed' | 'wireless';

export interface IranIspTuning {
  tlsFragment: boolean;
  fragmentLength?: string;
  fragmentInterval?: string;
  preferredProtocols: string[];
  tcpKeepAlive: string;
}

export interface IranIspProfile {
  id: string;
  nameEn: string;
  nameFa: string;
  asns: number[];
  type: IranIspType;
  dpiProfile: string;
  tuning: IranIspTuning;
  recommendedDns: string[];
  orgKeywords: string[];
}

export interface IranIspMatchResult {
  profile: IranIspProfile | null;
  matchedBy: 'asn' | 'org' | 'none';
  asn: number | null;
}

export declare const IRAN_ISP_PROFILES: IranIspProfile[];
export declare const GAMING_DNS_ID_ALIASES: Record<string, string>;

export declare function resolveCanonicalGamingDnsId(rawId: string): string;
export declare function getIranIspById(id: string | null | undefined): IranIspProfile | null;
export declare function matchIranIsp(input?: {
  asn?: number | string | null;
  asOrganization?: string | null;
  ip?: string | null;
}): IranIspMatchResult;
export declare function classifyOutboundProtocolKey(outbound: Record<string, unknown>): string;
export declare function applyIspTuningToSingboxConfig(
  rawConfig: Record<string, unknown>,
  ispProfile: IranIspProfile | null | undefined
): Record<string, unknown>;
