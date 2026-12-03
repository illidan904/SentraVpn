import { isBlockedHost, sha256Hex, validateExternalHttpsUrl } from './security.ts';

export interface ParseOutboundOptions {
  bypassConditions?: boolean;
}

export interface SingboxTlsConfig {
  enabled: boolean;
  server_name?: string;
  insecure?: boolean;
  alpn?: string[];
  fragment?: boolean;
  fragment_fallback_delay?: string;
  record_fragment?: boolean;
  utls?: {
    enabled: boolean;
    fingerprint: string;
  };
  reality?: {
    enabled: boolean;
    public_key: string;
    short_id: string;
  };
  [key: string]: unknown;
}

export interface SingboxTransportConfig {
  type: 'ws' | 'grpc' | 'httpupgrade' | 'http' | 'quic' | string;
  path?: string;
  headers?: Record<string, string>;
  host?: string[];
  service_name?: string;
  max_early_data?: number;
  early_data_header_name?: string;
  [key: string]: unknown;
}

export interface SingboxMultiplexConfig {
  enabled: boolean;
  protocol?: string;
  max_connections?: number;
  min_streams?: number;
  max_streams?: number;
  padding?: boolean;
  [key: string]: unknown;
}

export interface SingboxOutboundConfig {
  type: AllowedProtocol | string;
  tag: string;
  server: string;
  server_port: number;
  uuid?: string;
  password?: string;
  method?: string;
  plugin?: string;
  plugin_opts?: string;
  flow?: string;
  alter_id?: number;
  security?: string;
  packet_encoding?: string;
  congestion_control?: 'cubic' | 'new_reno' | 'bbr' | string;
  udp_relay_mode?: 'native' | 'quic' | string;
  zero_rtt_handshake?: boolean;
  local_address?: string[];
  private_key?: string;
  peer_public_key?: string;
  pre_shared_key?: string;
  reserved?: number[];
  mtu?: number;
  peers?: Array<Record<string, unknown>>;
  obfs?: {
    type: string;
    password?: string;
    [key: string]: unknown;
  };
  tls?: SingboxTlsConfig;
  transport?: SingboxTransportConfig;
  multiplex?: SingboxMultiplexConfig;
  [key: string]: unknown;
}

export interface ParsedProxy {
  tag: string;
  protocol: string;
  server_address: string;
  server_port: number;
  config_json: SingboxOutboundConfig;
  compiled_outbound_json: string;
  fingerprint_sha256: string;
  country_code: string;
  country_name: string;
  raw_link: string;
  bypass_conditions?: boolean;
}

export type AllowedProtocol =
  | 'vless'
  | 'vmess'
  | 'trojan'
  | 'hysteria2'
  | 'tuic'
  | 'shadowsocks'
  | 'wireguard';

export type AllowedTransport = 'tcp' | 'ws' | 'grpc' | 'httpupgrade' | 'http' | 'quic';

export const ALLOWED_PROTOCOLS = new Set<AllowedProtocol>([
  'vless',
  'vmess',
  'trojan',
  'hysteria2',
  'tuic',
  'shadowsocks',
  'wireguard',
]);

export const ALLOWED_TRANSPORTS = new Set<AllowedTransport>([
  'tcp',
  'ws',
  'grpc',
  'httpupgrade',
  'http',
  'quic',
]);

export const INCOMPATIBLE_TRANSPORTS = new Set<string>([
  'xhttp',
  'splithttp',
  'kcp',
  'mkcp',
  'h3',
  'http3',
  'domainsocket',
  'meek',
]);

const ALLOWED_UTLS_FINGERPRINTS = new Set([
  'chrome',
  'firefox',
  'safari',
  'edge',
  'ios',
  'android',
  '360',
  'qq',
  'random',
  'randomized',
]);

const ALLOWED_VMESS_SECURITIES = new Set([
  'auto',
  'aes-128-gcm',
  'chacha20-poly1305',
  'zero',
]);

const ALLOWED_TUIC_CONGESTION = new Set(['cubic', 'new_reno', 'bbr']);

const ALLOWED_VLESS_FLOWS = new Set(['xtls-rprx-vision']);

const REALITY_PBK_PATTERN = /^[A-Za-z0-9+/_-]{3,128}={0,2}$/;
const HEX_SID_PATTERN = /^[0-9a-fA-F]{0,16}$/;
const VALID_SNI_PATTERN =
  /^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$/;
const IPV4_PATTERN = /^\d{1,3}(?:\.\d{1,3}){3}$/;

export const NON_PROXY_OUTBOUND_TYPES = new Set<string>([
  'direct',
  'block',
  'dns',
  'selector',
  'urltest',
  'freedom',
  'blackhole',
  'dns-out',
  'reject',
  'pass',
]);

export function normalizeProtocolName(rawProtocol: string): AllowedProtocol | null {
  const clean = (rawProtocol || '').trim().toLowerCase();
  if (clean === 'hy2' || clean === 'hysteria2') return 'hysteria2';
  if (clean === 'ss' || clean === 'shadowsocks') return 'shadowsocks';
  if (clean === 'wg' || clean === 'wireguard') return 'wireguard';
  if (ALLOWED_PROTOCOLS.has(clean as AllowedProtocol)) {
    return clean as AllowedProtocol;
  }
  return null;
}

export function normalizeProtocolNameFlexible(rawProtocol: string): string | null {
  const clean = (rawProtocol || '').trim().toLowerCase();
  if (!clean || NON_PROXY_OUTBOUND_TYPES.has(clean)) return null;
  if (clean === 'hy2' || clean === 'hysteria2') return 'hysteria2';
  if (clean === 'ss' || clean === 'shadowsocks') return 'shadowsocks';
  if (clean === 'wg' || clean === 'wireguard') return 'wireguard';
  if (!/^[a-z0-9_-]{2,32}$/.test(clean)) return null;
  return clean;
}

export function normalizeAndValidateTransport(
  rawTransport: string | null | undefined,
  options?: ParseOutboundOptions
): string {
  const clean = (rawTransport || '').trim().toLowerCase();
  if (!clean || clean === 'tcp' || clean === 'raw' || clean === 'none') {
    return 'tcp';
  }
  if (clean === 'h2' || clean === 'http2') {
    return 'http';
  }
  if (ALLOWED_TRANSPORTS.has(clean as AllowedTransport)) {
    return clean;
  }
  if (options?.bypassConditions) {
    return clean;
  }
  if (INCOMPATIBLE_TRANSPORTS.has(clean)) {
    throw new Error(
      `ترنسپورت «${clean}» در هسته فعلی sing-box 1.14+ پشتیبانی نمی‌شود. ترنسپورت‌های مجاز: tcp (raw)، ws، grpc، httpupgrade، quic و http.`
    );
  }
  throw new Error(
    `ترنسپورت ناشناخته یا ناسازگار «${clean}» در هسته فعلی پشتیبانی نمی‌شود. ترنسپورت‌های مجاز: tcp (raw)، ws، grpc، httpupgrade، quic و http.`
  );
}

function assertValidServerHost(host: string): string {
  const clean = host.trim().replace(/^\[|\]$/g, '');
  if (!clean || clean.length > 253 || /\s/.test(clean)) {
    throw new Error('آدرس سرور (Host) نامعتبر است.');
  }
  if (isBlockedHost(clean)) {
    throw new Error('آدرس سرور به محدوده محلی یا خصوصی تعلق دارد و مسدود شد.');
  }
  return clean;
}

function assertValidServerPort(rawPort: unknown): number {
  const port = Number(rawPort);
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error('پورت سرور باید عددی صحیح بین ۱ تا ۶۵۵۳۵ باشد.');
  }
  return port;
}

function isValidRealitySni(sni: string): boolean {
  const clean = sni.trim();
  if (!clean || IPV4_PATTERN.test(clean) || clean.includes(':')) {
    return false;
  }
  return VALID_SNI_PATTERN.test(clean);
}

function assertValidRealitySettings(params: {
  publicKey: string;
  serverName: string;
  shortId: string;
}): void {
  const pbk = params.publicKey.trim();
  const sni = params.serverName.trim();
  const sid = params.shortId.trim();

  if (!pbk || !REALITY_PBK_PATTERN.test(pbk) || ['none', 'null', 'undefined'].includes(pbk.toLowerCase())) {
    throw new Error(
      'تنظیمات Reality ناقص است: کلید عمومی معتبر (pbk / public_key) یافت نشد.'
    );
  }
  if (!sni || !isValidRealitySni(sni)) {
    throw new Error(
      'تنظیمات Reality ناقص است: دامنه SNI معتبر (server_name) مشخص نشده است.'
    );
  }
  if (sid && !HEX_SID_PATTERN.test(sid)) {
    throw new Error(
      'تنظیمات Reality نامعتبر است: مقدار short_id (sid) باید هگزادسیمال و حداکثر ۱۶ کاراکتر باشد.'
    );
  }
}

function normalizeFingerprint(rawFp: string | null | undefined): string {
  const clean = (rawFp || '').trim().toLowerCase();
  if (clean && ALLOWED_UTLS_FINGERPRINTS.has(clean)) {
    return clean;
  }
  return 'chrome';
}

function safeDecodeURIComponent(value: string): string {
  try {
    return decodeURIComponent(value.replace(/\+/g, ' '));
  } catch {
    return value;
  }
}

export function decodeBase64Flexible(input: string): string {
  const cleaned = input.trim().replace(/-/g, '+').replace(/_/g, '/').replace(/\s+/g, '');
  const padded = cleaned.padEnd(Math.ceil(cleaned.length / 4) * 4, '=');
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  return new TextDecoder().decode(bytes);
}

/**
 * Ensures any Reality-enabled outbound strictly includes a valid uTLS configuration
 * (`utls: { enabled: true, fingerprint: fp || "chrome" }`), required by sing-box 1.12+/1.14+.
 */
export function enforceRealityUtls(
  config: SingboxOutboundConfig,
  explicitFp?: string | null
): SingboxOutboundConfig {
  const cloned: SingboxOutboundConfig = structuredClone(config);
  const fp = explicitFp ? normalizeFingerprint(explicitFp) : null;

  if (cloned.tls) {
    const isReality = Boolean(cloned.tls.reality?.enabled);
    if (isReality) {
      cloned.tls.enabled = true;
      const existingFp = cloned.tls.utls?.fingerprint;
      cloned.tls.utls = {
        enabled: true,
        fingerprint: normalizeFingerprint(fp || existingFp || 'chrome'),
      };
      if (cloned.tls.reality) {
        cloned.tls.reality.public_key = String(cloned.tls.reality.public_key || '').trim();
        cloned.tls.reality.short_id = String(cloned.tls.reality.short_id || '').trim();
      }
    } else if (fp && cloned.tls.enabled) {
      cloned.tls.utls = {
        enabled: true,
        fingerprint: fp,
      };
    }
  }

  return cloned;
}

/**
 * Strictly validates and normalizes an outbound object to the canonical
 * sing-box 1.14+ schema, stripping any deprecated or Xray-only fields.
 */
export function validateSingboxOutboundStrict(
  rawObj: unknown
): { ok: true; outbound: SingboxOutboundConfig; compiledJson: string } | { ok: false; error: string } {
  try {
    if (!rawObj || typeof rawObj !== 'object' || Array.isArray(rawObj)) {
      return { ok: false, error: 'ساختار اوتباند sing-box باید یک آبجکت JSON معتبر باشد.' };
    }
    const obj = rawObj as Record<string, unknown>;
    const rawProto = String(obj.type || obj.protocol || '').trim().toLowerCase();
    const protocol = normalizeProtocolName(rawProto);
    if (!protocol) {
      return {
        ok: false,
        error: `پروتکل «${rawProto || 'نامشخص'}» در لیست سفید هسته sing-box 1.14+ پشتیبانی نمی‌شود. پروتکل‌های مجاز: vless، vmess، trojan، hysteria2، tuic، shadowsocks و wireguard.`,
      };
    }

    const server = assertValidServerHost(String(obj.server || ''));
    const server_port = assertValidServerPort(obj.server_port);
    const tag = String(obj.tag || `sentra-${protocol}`).trim().slice(0, 128) || `sentra-${protocol}`;

    const canonical: SingboxOutboundConfig = {
      type: protocol,
      tag,
      server,
      server_port,
    };

    // Protocol-specific required fields (only valid sing-box 1.14+ fields)
    if (protocol === 'vless') {
      const uuid = String(obj.uuid || '').trim();
      if (!uuid || uuid.length < 2 || /\s/.test(uuid)) {
        return { ok: false, error: 'کانفیگ VLESS فاقد شناسه UUID معتبر است.' };
      }
      canonical.uuid = uuid;
      const rawFlow = String(obj.flow || '').trim().toLowerCase();
      if (rawFlow) {
        const normalizedFlow = rawFlow === 'xtls-rprx-vision-udp443' ? 'xtls-rprx-vision' : rawFlow;
        if (!ALLOWED_VLESS_FLOWS.has(normalizedFlow)) {
          return {
            ok: false,
            error: `مقدار flow «${rawFlow}» در هسته sing-box 1.14+ پشتیبانی نمی‌شود.`,
          };
        }
        canonical.flow = normalizedFlow;
      }
      const pktEnc = String(obj.packet_encoding || 'xudp').trim().toLowerCase();
      if (pktEnc === 'xudp' || pktEnc === 'packetaddr') {
        canonical.packet_encoding = pktEnc;
      }
    } else if (protocol === 'vmess') {
      const uuid = String(obj.uuid || '').trim();
      if (!uuid || uuid.length < 2 || /\s/.test(uuid)) {
        return { ok: false, error: 'کانفیگ VMess فاقد شناسه UUID معتبر است.' };
      }
      const rawSec = String(obj.security || 'auto').trim().toLowerCase();
      if (rawSec === 'none') {
        return { ok: false, error: 'روش رمزنگاری «none» در VMess به دلایل امنیتی مسدود است.' };
      }
      const security = ALLOWED_VMESS_SECURITIES.has(rawSec) ? rawSec : 'auto';
      const alterId = Number.isInteger(Number(obj.alter_id)) ? Math.max(0, Number(obj.alter_id)) : 0;
      canonical.uuid = uuid;
      canonical.security = security;
      canonical.alter_id = alterId;
    } else if (protocol === 'trojan') {
      const password = String(obj.password || '').trim();
      if (!password) {
        return { ok: false, error: 'کانفیگ Trojan فاقد رمز عبور (password) معتبر است.' };
      }
      canonical.password = password;
    } else if (protocol === 'hysteria2') {
      const password = String(obj.password || '').trim();
      if (!password) {
        return { ok: false, error: 'کانفیگ Hysteria2 فاقد رمز عبور (password) معتبر است.' };
      }
      canonical.password = password;
      if (obj.obfs && typeof obj.obfs === 'object' && !Array.isArray(obj.obfs)) {
        const obfsObj = obj.obfs as Record<string, unknown>;
        const obfsType = String(obfsObj.type || '').trim().toLowerCase();
        const obfsPass = String(obfsObj.password || '').trim();
        if (obfsType === 'salamander' && obfsPass) {
          canonical.obfs = { type: 'salamander', password: obfsPass };
        }
      }
    } else if (protocol === 'tuic') {
      const uuid = String(obj.uuid || '').trim();
      const password = String(obj.password || '').trim();
      if (!uuid || !password) {
        return { ok: false, error: 'کانفیگ TUIC نیازمند هر دو فیلد uuid و password است.' };
      }
      canonical.uuid = uuid;
      canonical.password = password;
      const cc = String(obj.congestion_control || 'bbr').trim().toLowerCase();
      canonical.congestion_control = (ALLOWED_TUIC_CONGESTION.has(cc) ? cc : 'bbr') as
        | 'cubic'
        | 'new_reno'
        | 'bbr';
      const udpRelay = String(obj.udp_relay_mode || '').trim().toLowerCase();
      if (udpRelay === 'native' || udpRelay === 'quic') {
        canonical.udp_relay_mode = udpRelay;
      }
      if (obj.zero_rtt_handshake === true) {
        canonical.zero_rtt_handshake = true;
      }
    } else if (protocol === 'shadowsocks') {
      const method = String(obj.method || '').trim().toLowerCase();
      const password = String(obj.password || '').trim();
      if (!method || method === 'none' || method === 'plain') {
        return { ok: false, error: 'کانفیگ Shadowsocks نیازمند الگوریتم رمزنگاری AEAD یا 2022 معتبر است.' };
      }
      if (!password) {
        return { ok: false, error: 'کانفیگ Shadowsocks فاقد رمز عبور (password) است.' };
      }
      canonical.method = method;
      canonical.password = password;
      if (typeof obj.plugin === 'string' && obj.plugin.trim()) {
        canonical.plugin = obj.plugin.trim();
      }
      if (typeof obj.plugin_opts === 'string' && obj.plugin_opts.trim()) {
        canonical.plugin_opts = obj.plugin_opts.trim();
      }
    } else if (protocol === 'wireguard') {
      const privateKey = String(obj.private_key || '').trim();
      const peerPublicKey = String(obj.peer_public_key || '').trim();
      const peers = Array.isArray(obj.peers)
        ? (obj.peers.filter((p) => p && typeof p === 'object') as Array<Record<string, unknown>>)
        : [];
      if (!privateKey) {
        return { ok: false, error: 'کانفیگ WireGuard فاقد کلید خصوصی (private_key) است.' };
      }
      if (!peerPublicKey && peers.length === 0) {
        return { ok: false, error: 'کانفیگ WireGuard فاقد کلید عمومی سرور (peer_public_key) است.' };
      }
      canonical.private_key = privateKey;
      if (peerPublicKey) {
        canonical.peer_public_key = peerPublicKey;
      }
      if (peers.length > 0) {
        canonical.peers = peers;
      }
      if (Array.isArray(obj.local_address)) {
        const addrs = obj.local_address.map((a) => String(a || '').trim()).filter(Boolean);
        if (addrs.length > 0) canonical.local_address = addrs;
      } else if (typeof obj.local_address === 'string' && obj.local_address.trim()) {
        canonical.local_address = obj.local_address
          .split(',')
          .map((a) => a.trim())
          .filter(Boolean);
      }
      if (typeof obj.pre_shared_key === 'string' && obj.pre_shared_key.trim()) {
        canonical.pre_shared_key = obj.pre_shared_key.trim();
      }
      if (Array.isArray(obj.reserved)) {
        const resBytes = obj.reserved
          .map((n) => Number(n))
          .filter((n) => Number.isInteger(n) && n >= 0 && n <= 255);
        if (resBytes.length === 3) canonical.reserved = resBytes;
      }
      const mtuNum = Number(obj.mtu);
      if (Number.isInteger(mtuNum) && mtuNum >= 576 && mtuNum <= 9000) {
        canonical.mtu = mtuNum;
      }
    }

    // Strict Transport Whitelist (only for protocols supporting V2Ray transport in sing-box 1.14+)
    const rawTransportObj =
      obj.transport && typeof obj.transport === 'object' && !Array.isArray(obj.transport)
        ? (obj.transport as Record<string, unknown>)
        : null;
    const rawTransportStr =
      typeof obj.network === 'string'
        ? obj.network
        : rawTransportObj && typeof rawTransportObj.type === 'string'
        ? rawTransportObj.type
        : '';

    if (rawTransportStr) {
      const normalizedTransport = normalizeAndValidateTransport(rawTransportStr);
      if (normalizedTransport !== 'tcp') {
        if (
          protocol === 'hysteria2' ||
          protocol === 'tuic' ||
          protocol === 'shadowsocks' ||
          protocol === 'wireguard'
        ) {
          return {
            ok: false,
            error: `ترنسپورت «${normalizedTransport}» برای پروتکل «${protocol}» در هسته sing-box 1.14+ مجاز نیست.`,
          };
        }

        const transport: SingboxTransportConfig = { type: normalizedTransport };
        if (rawTransportObj) {
          if (normalizedTransport === 'ws' || normalizedTransport === 'httpupgrade') {
            if (typeof rawTransportObj.path === 'string' && rawTransportObj.path.trim()) {
              transport.path = rawTransportObj.path.trim();
            }
            const headersObj =
              rawTransportObj.headers &&
              typeof rawTransportObj.headers === 'object' &&
              !Array.isArray(rawTransportObj.headers)
                ? (rawTransportObj.headers as Record<string, unknown>)
                : null;
            if (headersObj) {
              const cleanHeaders: Record<string, string> = {};
              for (const [k, v] of Object.entries(headersObj)) {
                if (typeof v === 'string' && v.trim()) {
                  cleanHeaders[k] = v.trim();
                }
              }
              if (Object.keys(cleanHeaders).length > 0) {
                transport.headers = cleanHeaders;
              }
            }
            if (normalizedTransport === 'ws') {
              const ed = Number(rawTransportObj.max_early_data);
              if (Number.isInteger(ed) && ed > 0 && ed <= 4096) {
                transport.max_early_data = ed;
              }
              if (
                typeof rawTransportObj.early_data_header_name === 'string' &&
                rawTransportObj.early_data_header_name.trim()
              ) {
                transport.early_data_header_name = rawTransportObj.early_data_header_name.trim();
              }
            }
          } else if (normalizedTransport === 'grpc') {
            const svc = String(rawTransportObj.service_name || rawTransportObj.path || '')
              .trim()
              .replace(/^\/+/, '');
            if (svc) {
              transport.service_name = svc;
            }
          } else if (normalizedTransport === 'http') {
            if (typeof rawTransportObj.path === 'string' && rawTransportObj.path.trim()) {
              transport.path = rawTransportObj.path.trim();
            }
            if (Array.isArray(rawTransportObj.host)) {
              const hosts = rawTransportObj.host
                .map((h) => String(h || '').trim())
                .filter(Boolean);
              if (hosts.length > 0) transport.host = hosts;
            } else if (typeof rawTransportObj.host === 'string' && rawTransportObj.host.trim()) {
              transport.host = [rawTransportObj.host.trim()];
            }
          }
        }
        canonical.transport = transport;
      }
    }

    // Strict TLS / Reality / uTLS standardization for sing-box 1.14+
    const rawTls =
      obj.tls && typeof obj.tls === 'object' && !Array.isArray(obj.tls)
        ? (obj.tls as Record<string, unknown>)
        : null;

    if (rawTls && rawTls.enabled === true) {
      const tls: SingboxTlsConfig = { enabled: true };
      const serverName = String(rawTls.server_name || '').trim();
      if (serverName) {
        tls.server_name = serverName;
      }
      if (rawTls.insecure === true) {
        tls.insecure = true;
      }
      if (Array.isArray(rawTls.alpn)) {
        const alpnList = rawTls.alpn.map((a) => String(a || '').trim()).filter(Boolean);
        if (alpnList.length > 0) tls.alpn = alpnList;
      }

      // Normalize sing-box OutboundTLSOptions.fragment (must strictly be boolean, never object)
      if ('fragment' in rawTls && rawTls.fragment !== undefined) {
        const rawFrag = rawTls.fragment;
        if (typeof rawFrag === 'boolean') {
          tls.fragment = rawFrag;
        } else if (rawFrag && typeof rawFrag === 'object' && !Array.isArray(rawFrag)) {
          const fragObj = rawFrag as Record<string, unknown>;
          tls.fragment = typeof fragObj.enabled === 'boolean' ? fragObj.enabled : true;
        } else if (typeof rawFrag === 'string') {
          const lower = rawFrag.trim().toLowerCase();
          if (lower === 'true' || lower === '1') {
            tls.fragment = true;
          } else if (lower === 'false' || lower === '0') {
            tls.fragment = false;
          }
        }
      }
      if (typeof rawTls.record_fragment === 'boolean') {
        tls.record_fragment = rawTls.record_fragment;
      } else if (
        rawTls.record_fragment &&
        typeof rawTls.record_fragment === 'object' &&
        !Array.isArray(rawTls.record_fragment)
      ) {
        const recObj = rawTls.record_fragment as Record<string, unknown>;
        tls.record_fragment = typeof recObj.enabled === 'boolean' ? recObj.enabled : true;
      }
      if (
        typeof rawTls.fragment_fallback_delay === 'string' &&
        /^\d+(?:\.\d+)?(?:ns|us|µs|ms|s|m|h)$/.test(rawTls.fragment_fallback_delay.trim())
      ) {
        tls.fragment_fallback_delay = rawTls.fragment_fallback_delay.trim();
      } else if (tls.fragment === true) {
        tls.fragment_fallback_delay = '500ms';
      }

      const rawUtls =
        rawTls.utls && typeof rawTls.utls === 'object' && !Array.isArray(rawTls.utls)
          ? (rawTls.utls as Record<string, unknown>)
          : null;
      if (rawUtls && rawUtls.enabled === true) {
        tls.utls = {
          enabled: true,
          fingerprint: normalizeFingerprint(String(rawUtls.fingerprint || 'chrome')),
        };
      }

      const rawReality =
        rawTls.reality && typeof rawTls.reality === 'object' && !Array.isArray(rawTls.reality)
          ? (rawTls.reality as Record<string, unknown>)
          : null;
      if (rawReality && rawReality.enabled === true) {
        const pbk = String(rawReality.public_key || '').trim();
        const sid = String(rawReality.short_id || '').trim();
        assertValidRealitySettings({
          publicKey: pbk,
          serverName: tls.server_name || '',
          shortId: sid,
        });
        tls.reality = {
          enabled: true,
          public_key: pbk,
          short_id: sid,
        };
        // Mandatory uTLS for Reality in sing-box 1.14+
        tls.utls = {
          enabled: true,
          fingerprint: normalizeFingerprint(tls.utls?.fingerprint || 'chrome'),
        };
      }

      canonical.tls = tls;
    } else if (protocol === 'trojan' || protocol === 'hysteria2' || protocol === 'tuic') {
      canonical.tls = {
        enabled: true,
        server_name: server,
      };
    }

    // Preserve explicit multiplex ONLY if the original donated outbound had multiplex enabled;
    // NEVER force-inject multiplex onto nodes that did not define it.
    if (obj.multiplex && typeof obj.multiplex === 'object' && !Array.isArray(obj.multiplex)) {
      const rawMux = obj.multiplex as Record<string, unknown>;
      if (rawMux.enabled === true) {
        const mux: SingboxMultiplexConfig = { enabled: true };
        if (typeof rawMux.protocol === 'string' && rawMux.protocol.trim()) {
          mux.protocol = rawMux.protocol.trim();
        }
        const maxConn = Number(rawMux.max_connections);
        if (Number.isInteger(maxConn) && maxConn > 0) mux.max_connections = maxConn;
        const minStreams = Number(rawMux.min_streams);
        if (Number.isInteger(minStreams) && minStreams > 0) mux.min_streams = minStreams;
        const maxStreams = Number(rawMux.max_streams);
        if (Number.isInteger(maxStreams) && maxStreams > 0) mux.max_streams = maxStreams;
        if (typeof rawMux.padding === 'boolean') mux.padding = rawMux.padding;
        canonical.multiplex = mux;
      }
    }

    // VLESS requires TLS or Reality
    if (protocol === 'vless' && !canonical.tls?.enabled) {
      return {
        ok: false,
        error: 'کانفیگ VLESS بدون رمزنگاری TLS یا Reality در سنترا مجاز نیست.',
      };
    }

    // Note: VLESS Vision flow cannot be combined with non-TCP transports in sing-box 1.14+
    if (protocol === 'vless' && canonical.flow && canonical.transport) {
      delete canonical.flow;
    }

    const finalOutbound = enforceRealityUtls(canonical);
    return {
      ok: true,
      outbound: finalOutbound,
      compiledJson: JSON.stringify(finalOutbound),
    };
  } catch (err) {
    return {
      ok: false,
      error: err instanceof Error ? err.message : 'ساختار کانفیگ با استاندارد sing-box 1.14+ سازگار نیست.',
    };
  }
}

/**
 * Unconditional / bypass-filter validator (`bypass_conditions = true`):
 * Skips strict TLS/Reality/SNI/fingerprint/transport/cipher rejections and preserves
 * raw `sing-box` outbound fields untouched while still blocking SSRF/private hosts
 * and non-proxy utility outbound types (`direct`, `block`, `dns`, `selector`, `urltest`).
 */
export function validateSingboxOutboundBypass(
  rawObj: unknown
): { ok: true; outbound: SingboxOutboundConfig; compiledJson: string } | { ok: false; error: string } {
  try {
    if (!rawObj || typeof rawObj !== 'object' || Array.isArray(rawObj)) {
      return { ok: false, error: 'ساختار اوتباند sing-box باید یک آبجکت JSON معتبر باشد.' };
    }
    const obj = rawObj as Record<string, unknown>;
    const rawProto = String(obj.type || obj.protocol || '').trim().toLowerCase();
    const protocol = normalizeProtocolNameFlexible(rawProto);
    if (!protocol) {
      return {
        ok: false,
        error: `نوع اوتباند «${rawProto || 'نامشخص'}» یک پروکسی قابل اتصال نیست.`,
      };
    }

    const server = assertValidServerHost(String(obj.server || obj.address || ''));
    const server_port = assertValidServerPort(obj.server_port ?? obj.port);
    const tag = String(obj.tag || `sentra-${protocol}`).trim().slice(0, 128) || `sentra-${protocol}`;

    const preserved: SingboxOutboundConfig = {
      ...(structuredClone(obj) as Record<string, unknown>),
      type: protocol,
      tag,
      server,
      server_port,
    };
    delete preserved.protocol;
    delete preserved.address;
    delete preserved.port;

    // Normalize Xray-style object `tls.fragment` to boolean if present so sing-box doesn't crash on parse
    if (preserved.tls && typeof preserved.tls === 'object' && !Array.isArray(preserved.tls)) {
      const tlsObj = preserved.tls as Record<string, unknown>;
      if (tlsObj.fragment && typeof tlsObj.fragment === 'object' && !Array.isArray(tlsObj.fragment)) {
        const frag = tlsObj.fragment as Record<string, unknown>;
        tlsObj.fragment = typeof frag.enabled === 'boolean' ? frag.enabled : true;
      }
      if (
        tlsObj.record_fragment &&
        typeof tlsObj.record_fragment === 'object' &&
        !Array.isArray(tlsObj.record_fragment)
      ) {
        const rec = tlsObj.record_fragment as Record<string, unknown>;
        tlsObj.record_fragment = typeof rec.enabled === 'boolean' ? rec.enabled : true;
      }
    }

    return {
      ok: true,
      outbound: preserved,
      compiledJson: JSON.stringify(preserved),
    };
  } catch (err) {
    return {
      ok: false,
      error: err instanceof Error ? err.message : 'ساختار کانفیگ نامعتبر است.',
    };
  }
}

export function validateSingboxOutbound(
  rawObj: unknown,
  options?: ParseOutboundOptions
): { ok: true; outbound: SingboxOutboundConfig; compiledJson: string } | { ok: false; error: string } {
  return options?.bypassConditions
    ? validateSingboxOutboundBypass(rawObj)
    : validateSingboxOutboundStrict(rawObj);
}

/**
 * Computes a deterministic SHA-256 deduplication fingerprint matching Sentra's
 * outbound_analyzer.rs deep fingerprinting logic (host + port + protocol + secret).
 */
export async function computeOutboundFingerprint(
  serverAddress: string,
  serverPort: number,
  protocol: string,
  config: SingboxOutboundConfig
): Promise<string> {
  const secret =
    (typeof config.uuid === 'string' && config.uuid) ||
    (typeof config.password === 'string' && config.password) ||
    (typeof config.private_key === 'string' && config.private_key) ||
    (typeof config.tls?.reality?.public_key === 'string' && config.tls.reality.public_key) ||
    '';

  const canonical = `${serverAddress.trim().toLowerCase()}:${serverPort}:${protocol.trim().toLowerCase()}:${secret.trim()}`;
  return sha256Hex(canonical);
}

const COUNTRY_HINTS: Array<{ code: string; name: string; patterns: RegExp }> = [
  { code: 'DE', name: 'آلمان 🇩🇪', patterns: /🇩🇪|\bgermany\b|\bfrankfurt\b|\bhetzner\b|\bde[-_\s]?\d*\b/i },
  { code: 'NL', name: 'هلند 🇳🇱', patterns: /🇳🇱|\bnetherlands\b|\bamsterdam\b|\bnl[-_\s]?\d*\b/i },
  { code: 'FI', name: 'فنلاند 🇫🇮', patterns: /🇫🇮|\bfinland\b|\bhelsinki\b|\bfi[-_\s]?\d*\b/i },
  { code: 'US', name: 'آمریکا 🇺🇸', patterns: /🇺🇸|\busa\b|\bunited states\b|\bnew york\b|\blos angeles\b|\bus[-_\s]?\d*\b/i },
  { code: 'GB', name: 'انگلستان 🇬🇧', patterns: /🇬🇧|\buk\b|\blondon\b|\bbritain\b|\bgb[-_\s]?\d*\b/i },
  { code: 'FR', name: 'فرانسه 🇫🇷', patterns: /🇫🇷|\bfrance\b|\bparis\b|\bfr[-_\s]?\d*\b/i },
  { code: 'TR', name: 'ترکیه 🇹🇷', patterns: /🇹🇷|\bturkey\b|\bistanbul\b|\btr[-_\s]?\d*\b/i },
  { code: 'SG', name: 'سنگاپور 🇸🇬', patterns: /🇸🇬|\bsingapore\b|\bsg[-_\s]?\d*\b/i },
  { code: 'AE', name: 'امارات 🇦🇪', patterns: /🇦🇪|\bdubai\b|\buae\b|\bae[-_\s]?\d*\b/i },
  { code: 'SE', name: 'سوئد 🇸🇪', patterns: /🇸🇪|\bsweden\b|\bstockholm\b|\bse[-_\s]?\d*\b/i },
  { code: 'CH', name: 'سوئیس 🇨🇭', patterns: /🇨🇭|\bswitzerland\b|\bzurich\b|\bch[-_\s]?\d*\b/i },
  { code: 'CA', name: 'کانادا 🇨🇦', patterns: /🇨🇦|\bcanada\b|\btoronto\b|\bca[-_\s]?\d*\b/i },
  { code: 'JP', name: 'ژاپن 🇯🇵', patterns: /🇯🇵|\bjapan\b|\btokyo\b|\bjp[-_\s]?\d*\b/i },
  { code: 'PL', name: 'لهستان 🇵🇱', patterns: /🇵🇱|\bpoland\b|\bwarsaw\b|\bpl[-_\s]?\d*\b/i },
];

export function detectCountryFromTag(tag: string): { country_code: string; country_name: string } {
  for (const hint of COUNTRY_HINTS) {
    if (hint.patterns.test(tag)) {
      return { country_code: hint.code, country_name: hint.name };
    }
  }
  return { country_code: 'XX', country_name: 'جهانی 🌍' };
}

interface ParsedOutboundCore {
  tag: string;
  protocol: string;
  server_address: string;
  server_port: number;
  config_json: SingboxOutboundConfig;
  compiled_outbound_json: string;
}

function parseStandardUri(raw: string, options?: ParseOutboundOptions): ParsedOutboundCore {
  const bypass = Boolean(options?.bypassConditions);
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    throw new Error('لینک پروکسی ساختار URL معتبر ندارد.');
  }

  const scheme = url.protocol.replace(':', '').toLowerCase();
  const protocol = bypass ? normalizeProtocolNameFlexible(scheme) : normalizeProtocolName(scheme);
  if (!protocol || protocol === 'vmess' || protocol === 'shadowsocks' || protocol === 'wireguard') {
    throw new Error(
      `پروتکل «${scheme}» در لیست سفید هسته sing-box 1.14+ پشتیبانی نمی‌شود. پروتکل‌های مجاز: vless، vmess، trojan، hysteria2، tuic، shadowsocks و wireguard.`
    );
  }

  const server_address = assertValidServerHost(url.hostname);
  const server_port = assertValidServerPort(url.port ? Number(url.port) : 443);
  const tag = url.hash ? safeDecodeURIComponent(url.hash.slice(1)).trim() || 'sentra-node' : 'sentra-node';

  const rawConfig: Record<string, unknown> = {
    type: protocol,
    tag,
    server: server_address,
    server_port,
  };

  if (protocol === 'vless') {
    rawConfig.uuid = safeDecodeURIComponent(url.username);
    rawConfig.packet_encoding = (url.searchParams.get('packetEncoding') || 'xudp').trim() || 'xudp';
  } else if (protocol === 'trojan' || protocol === 'hysteria2') {
    const password = url.password
      ? safeDecodeURIComponent(url.password)
      : safeDecodeURIComponent(url.username);
    rawConfig.password = password;
    if (protocol === 'hysteria2') {
      const obfsType = (url.searchParams.get('obfs') || '').trim().toLowerCase();
      const obfsPass = (url.searchParams.get('obfs-password') || '').trim();
      if (obfsType === 'salamander' && obfsPass) {
        rawConfig.obfs = { type: 'salamander', password: obfsPass };
      } else if (bypass && obfsType && obfsPass) {
        rawConfig.obfs = { type: obfsType, password: obfsPass };
      }
    }
  } else if (protocol === 'tuic') {
    rawConfig.uuid = safeDecodeURIComponent(url.username);
    rawConfig.password = safeDecodeURIComponent(url.password);
    rawConfig.congestion_control = (url.searchParams.get('congestion_control') || 'bbr').trim();
    const udpRelay = (url.searchParams.get('udp_relay_mode') || '').trim();
    if (udpRelay) rawConfig.udp_relay_mode = udpRelay;
  } else if (bypass) {
    if (url.username) rawConfig.username = safeDecodeURIComponent(url.username);
    if (url.password) rawConfig.password = safeDecodeURIComponent(url.password);
  }

  const rawNetType = (url.searchParams.get('type') || url.searchParams.get('net') || '').trim().toLowerCase();
  const normalizedTransport = normalizeAndValidateTransport(rawNetType, options);
  const pathParam = (url.searchParams.get('path') || '').trim();
  const hostParam = (url.searchParams.get('host') || '').trim();
  const serviceName = (url.searchParams.get('serviceName') || '').trim();

  if (normalizedTransport !== 'tcp') {
    if (normalizedTransport === 'ws' || normalizedTransport === 'httpupgrade') {
      const transport: Record<string, unknown> = { type: normalizedTransport };
      if (pathParam) transport.path = pathParam;
      if (hostParam) transport.headers = { Host: hostParam };
      rawConfig.transport = transport;
    } else if (normalizedTransport === 'grpc') {
      const transport: Record<string, unknown> = { type: 'grpc' };
      if (serviceName || pathParam) {
        transport.service_name = serviceName || pathParam.replace(/^\/+/, '');
      }
      rawConfig.transport = transport;
    } else if (normalizedTransport === 'http') {
      const transport: Record<string, unknown> = { type: 'http' };
      if (pathParam) transport.path = pathParam;
      if (hostParam) transport.host = [hostParam];
      rawConfig.transport = transport;
    } else if (normalizedTransport === 'quic') {
      rawConfig.transport = { type: 'quic' };
    } else if (bypass) {
      const transport: Record<string, unknown> = { type: normalizedTransport };
      if (pathParam) transport.path = pathParam;
      if (hostParam) transport.host = [hostParam];
      if (serviceName) transport.service_name = serviceName;
      rawConfig.transport = transport;
    }
  }

  const muxParam = (url.searchParams.get('mux') || '').trim().toLowerCase();
  if (muxParam === '1' || muxParam === 'true') {
    rawConfig.multiplex = { enabled: true };
  }

  const securityParam = (url.searchParams.get('security') || '').trim().toLowerCase();
  const sni = (url.searchParams.get('sni') || url.searchParams.get('peer') || '').trim();
  const pbk = (url.searchParams.get('pbk') || '').trim();
  const sid = (url.searchParams.get('sid') || '').trim();
  const fpParam = (url.searchParams.get('fp') || '').trim();
  const flow = (url.searchParams.get('flow') || '').trim();
  const alpnRaw = (url.searchParams.get('alpn') || '').trim();
  const insecureParam = (url.searchParams.get('insecure') || url.searchParams.get('allowInsecure') || '').trim();

  if (protocol === 'vless' && flow) {
    rawConfig.flow = flow;
  }

  const isReality = securityParam === 'reality' || Boolean(pbk);
  const explicitlyPlain = securityParam === 'none' || securityParam === 'plain';
  const needsTls =
    !explicitlyPlain &&
    (isReality ||
      securityParam === 'tls' ||
      protocol === 'trojan' ||
      protocol === 'hysteria2' ||
      protocol === 'tuic' ||
      Boolean(sni));

  if (needsTls) {
    const tls: SingboxTlsConfig = {
      enabled: true,
    };
    if (sni) {
      tls.server_name = sni;
    } else if (!isReality && (protocol === 'trojan' || protocol === 'hysteria2' || protocol === 'tuic')) {
      tls.server_name = server_address;
    }
    if (insecureParam === '1' || insecureParam.toLowerCase() === 'true') {
      tls.insecure = true;
    }
    if (alpnRaw) {
      const alpnList = alpnRaw
        .split(',')
        .map((a) => a.trim())
        .filter(Boolean);
      if (alpnList.length > 0) tls.alpn = alpnList;
    }
    if (fpParam) {
      tls.utls = {
        enabled: true,
        fingerprint: bypass ? fpParam : normalizeFingerprint(fpParam),
      };
    }
    if (isReality) {
      if (!bypass) {
        assertValidRealitySettings({
          publicKey: pbk,
          serverName: sni,
          shortId: sid,
        });
      }
      tls.reality = {
        enabled: true,
        public_key: pbk,
        short_id: sid,
      };
      tls.utls = {
        enabled: true,
        fingerprint: bypass ? fpParam || 'chrome' : normalizeFingerprint(fpParam || 'chrome'),
      };
    }
    rawConfig.tls = tls;
  }

  const validated = validateSingboxOutbound(rawConfig, options);
  if (!validated.ok) {
    throw new Error(validated.error);
  }

  return {
    tag: validated.outbound.tag,
    protocol: validated.outbound.type,
    server_address: validated.outbound.server,
    server_port: validated.outbound.server_port,
    config_json: validated.outbound,
    compiled_outbound_json: validated.compiledJson,
  };
}

function parseVmessUri(raw: string, options?: ParseOutboundOptions): ParsedOutboundCore {
  const bypass = Boolean(options?.bypassConditions);
  const b64 = raw.slice('vmess://'.length).trim();
  let json: Record<string, unknown>;
  try {
    json = JSON.parse(decodeBase64Flexible(b64)) as Record<string, unknown>;
  } catch {
    throw new Error('محتوای vmess معتبر نیست.');
  }

  const server_address = assertValidServerHost(String(json.add || ''));
  const server_port = assertValidServerPort(json.port || 443);

  const tag = String(json.ps || 'sentra-vmess').trim() || 'sentra-vmess';
  const uuid = String(json.id || '').trim();
  const security = String(json.scy || 'auto').trim();
  const fp = String(json.fp || '').trim();

  const rawNet = String(json.net || 'tcp').trim().toLowerCase();
  const normalizedTransport = normalizeAndValidateTransport(rawNet, options);

  const rawConfig: Record<string, unknown> = {
    type: 'vmess',
    tag,
    server: server_address,
    server_port,
    uuid,
    security,
    alter_id: Number(json.aid || 0) || 0,
  };

  if (String(json.tls || '').toLowerCase() === 'tls') {
    const tls: SingboxTlsConfig = {
      enabled: true,
      server_name: String(json.sni || json.host || server_address).trim(),
    };
    if (fp) {
      tls.utls = { enabled: true, fingerprint: bypass ? fp : normalizeFingerprint(fp) };
    }
    if (typeof json.alpn === 'string' && json.alpn.trim()) {
      const alpnList = json.alpn
        .split(',')
        .map((a) => a.trim())
        .filter(Boolean);
      if (alpnList.length > 0) tls.alpn = alpnList;
    }
    const insecureRaw = String(json.insecure ?? json.allowInsecure ?? '').trim().toLowerCase();
    if (insecureRaw === '1' || insecureRaw === 'true') {
      tls.insecure = true;
    }
    rawConfig.tls = tls;
  }

  if (normalizedTransport === 'ws' || normalizedTransport === 'httpupgrade') {
    const transport: Record<string, unknown> = { type: normalizedTransport };
    if (json.path) transport.path = String(json.path).trim();
    if (json.host) transport.headers = { Host: String(json.host).trim() };
    rawConfig.transport = transport;
  } else if (normalizedTransport === 'grpc') {
    rawConfig.transport = {
      type: 'grpc',
      service_name: String(json.path || '').trim().replace(/^\/+/, ''),
    };
  } else if (normalizedTransport === 'http') {
    const transport: Record<string, unknown> = { type: 'http' };
    if (json.path) transport.path = String(json.path).trim();
    if (json.host) transport.host = [String(json.host).trim()];
    rawConfig.transport = transport;
  } else if (normalizedTransport === 'quic') {
    rawConfig.transport = { type: 'quic' };
  } else if (bypass && normalizedTransport !== 'tcp') {
    const transport: Record<string, unknown> = { type: normalizedTransport };
    if (json.path) transport.path = String(json.path).trim();
    if (json.host) transport.host = [String(json.host).trim()];
    rawConfig.transport = transport;
  }

  const validated = validateSingboxOutbound(rawConfig, options);
  if (!validated.ok) {
    throw new Error(validated.error);
  }

  return {
    tag: validated.outbound.tag,
    protocol: validated.outbound.type,
    server_address: validated.outbound.server,
    server_port: validated.outbound.server_port,
    config_json: validated.outbound,
    compiled_outbound_json: validated.compiledJson,
  };
}

function parseShadowsocksUri(raw: string, options?: ParseOutboundOptions): ParsedOutboundCore {
  const withoutScheme = raw.slice('ss://'.length).trim();
  const hashIdx = withoutScheme.indexOf('#');
  const mainPart = hashIdx >= 0 ? withoutScheme.slice(0, hashIdx) : withoutScheme;
  const tag =
    hashIdx >= 0
      ? safeDecodeURIComponent(withoutScheme.slice(hashIdx + 1)).trim() || 'sentra-ss'
      : 'sentra-ss';

  const queryIdx = mainPart.indexOf('?');
  const corePart = queryIdx >= 0 ? mainPart.slice(0, queryIdx) : mainPart;

  let method = 'aes-256-gcm';
  let password = '';
  let server_address = '';
  let server_port = 443;

  const atIdx = corePart.lastIndexOf('@');
  if (atIdx >= 0) {
    const userinfoRaw = corePart.slice(0, atIdx);
    const hostPort = corePart.slice(atIdx + 1);
    let userinfo = userinfoRaw;
    if (!userinfoRaw.includes(':')) {
      try {
        userinfo = decodeBase64Flexible(userinfoRaw);
      } catch {
        userinfo = userinfoRaw;
      }
    }
    const colonIdx = userinfo.indexOf(':');
    if (colonIdx < 0) throw new Error('فرمت احراز هویت Shadowsocks معتبر نیست.');
    method = userinfo.slice(0, colonIdx);
    password = userinfo.slice(colonIdx + 1);

    let parsedHost: URL;
    try {
      parsedHost = new URL(`http://${hostPort}`);
    } catch {
      throw new Error('آدرس یا پورت سرور Shadowsocks نامعتبر است.');
    }
    server_address = assertValidServerHost(parsedHost.hostname);
    server_port = assertValidServerPort(parsedHost.port ? Number(parsedHost.port) : 443);
  } else {
    const decoded = decodeBase64Flexible(corePart);
    const decodedAt = decoded.lastIndexOf('@');
    if (decodedAt < 0) throw new Error('فرمت لینک Shadowsocks نامعتبر است.');
    const cred = decoded.slice(0, decodedAt);
    const hostPort = decoded.slice(decodedAt + 1);
    const colonIdx = cred.indexOf(':');
    if (colonIdx < 0) throw new Error('روش رمزنگاری Shadowsocks یافت نشد.');
    method = cred.slice(0, colonIdx);
    password = cred.slice(colonIdx + 1);

    let parsedHost: URL;
    try {
      parsedHost = new URL(`http://${hostPort}`);
    } catch {
      throw new Error('آدرس یا پورت سرور Shadowsocks نامعتبر است.');
    }
    server_address = assertValidServerHost(parsedHost.hostname);
    server_port = assertValidServerPort(parsedHost.port ? Number(parsedHost.port) : 443);
  }

  let plugin: string | undefined;
  let plugin_opts: string | undefined;
  if (queryIdx >= 0) {
    const queryStr = mainPart.slice(queryIdx + 1);
    const params = new URLSearchParams(queryStr);
    const rawPlugin = (params.get('plugin') || '').trim();
    if (rawPlugin) {
      const semiIdx = rawPlugin.indexOf(';');
      if (semiIdx >= 0) {
        plugin = rawPlugin.slice(0, semiIdx).trim() || undefined;
        plugin_opts = rawPlugin.slice(semiIdx + 1).trim() || undefined;
      } else {
        plugin = rawPlugin;
      }
    }
  }

  const validated = validateSingboxOutbound(
    {
      type: 'shadowsocks',
      tag,
      server: server_address,
      server_port,
      method,
      password,
      ...(plugin ? { plugin } : {}),
      ...(plugin_opts ? { plugin_opts } : {}),
    },
    options
  );
  if (!validated.ok) {
    throw new Error(validated.error);
  }

  return {
    tag: validated.outbound.tag,
    protocol: validated.outbound.type,
    server_address: validated.outbound.server,
    server_port: validated.outbound.server_port,
    config_json: validated.outbound,
    compiled_outbound_json: validated.compiledJson,
  };
}

function parseWireguardUri(raw: string, options?: ParseOutboundOptions): ParsedOutboundCore {
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    throw new Error('لینک WireGuard ساختار URL معتبر ندارد.');
  }

  const server_address = assertValidServerHost(url.hostname);
  const server_port = assertValidServerPort(url.port ? Number(url.port) : 51820);
  const tag = url.hash ? safeDecodeURIComponent(url.hash.slice(1)).trim() || 'sentra-wg' : 'sentra-wg';
  const private_key = safeDecodeURIComponent(url.username || '').trim();
  const peer_public_key = (
    url.searchParams.get('publickey') ||
    url.searchParams.get('peer_public_key') ||
    url.searchParams.get('pubkey') ||
    ''
  ).trim();
  const pre_shared_key = (
    url.searchParams.get('presharedkey') ||
    url.searchParams.get('pre_shared_key') ||
    url.searchParams.get('psk') ||
    ''
  ).trim();
  const addressRaw = (
    url.searchParams.get('address') ||
    url.searchParams.get('local_address') ||
    '10.66.0.2/32'
  ).trim();
  const local_address = addressRaw
    .split(',')
    .map((a) => a.trim())
    .filter(Boolean);
  const mtuParam = Number(url.searchParams.get('mtu'));
  const reservedRaw = (url.searchParams.get('reserved') || '').trim();
  const reserved = reservedRaw
    ? reservedRaw
        .split(',')
        .map((n) => Number(n.trim()))
        .filter((n) => Number.isInteger(n) && n >= 0 && n <= 255)
    : [];

  const rawConfig: Record<string, unknown> = {
    type: 'wireguard',
    tag,
    server: server_address,
    server_port,
    private_key,
    peer_public_key,
    local_address,
  };
  if (pre_shared_key) rawConfig.pre_shared_key = pre_shared_key;
  if (Number.isInteger(mtuParam) && mtuParam >= 576 && mtuParam <= 9000) {
    rawConfig.mtu = mtuParam;
  }
  if (reserved.length === 3) {
    rawConfig.reserved = reserved;
  }

  const validated = validateSingboxOutbound(rawConfig, options);
  if (!validated.ok) {
    throw new Error(validated.error);
  }

  return {
    tag: validated.outbound.tag,
    protocol: validated.outbound.type,
    server_address: validated.outbound.server,
    server_port: validated.outbound.server_port,
    config_json: validated.outbound,
    compiled_outbound_json: validated.compiledJson,
  };
}

function parseRawSingboxJson(raw: string, options?: ParseOutboundOptions): ParsedOutboundCore {
  let obj: Record<string, unknown>;
  try {
    obj = JSON.parse(raw) as Record<string, unknown>;
  } catch {
    throw new Error('ساختار JSON کانفیگ sing-box معتبر نیست.');
  }

  const validated = validateSingboxOutbound(obj, options);
  if (!validated.ok) {
    throw new Error(validated.error);
  }

  return {
    tag: validated.outbound.tag,
    protocol: validated.outbound.type,
    server_address: validated.outbound.server,
    server_port: validated.outbound.server_port,
    config_json: validated.outbound,
    compiled_outbound_json: validated.compiledJson,
  };
}

async function buildParsedProxyFromCore(
  parsed: ParsedOutboundCore,
  rawLink: string,
  bypassConditions: boolean
): Promise<ParsedProxy> {
  const fingerprint_sha256 = await computeOutboundFingerprint(
    parsed.server_address,
    parsed.server_port,
    parsed.protocol,
    parsed.config_json
  );
  const country = detectCountryFromTag(parsed.tag);

  return {
    ...parsed,
    fingerprint_sha256,
    country_code: country.country_code,
    country_name: country.country_name,
    raw_link: rawLink,
    bypass_conditions: bypassConditions,
  };
}

/**
 * Parses a single proxy URI or sing-box JSON outbound.
 * When `options.bypassConditions` is true, skips strict TLS/Reality/SNI/transport
 * rejections while preserving original parameters and still blocking SSRF/private hosts.
 */
export async function parseOutboundInput(
  rawInput: string,
  options?: ParseOutboundOptions
): Promise<ParsedProxy> {
  const trimmed = rawInput.trim();
  const bypass = Boolean(options?.bypassConditions);
  if (!trimmed) {
    throw new Error('ورودی لینک یا کانفیگ خالی است.');
  }

  let parsed: ParsedOutboundCore;

  if (trimmed.startsWith('{') && trimmed.endsWith('}')) {
    parsed = parseRawSingboxJson(trimmed, options);
  } else if (/^vmess:\/\//i.test(trimmed)) {
    parsed = parseVmessUri(trimmed, options);
  } else if (/^ss:\/\//i.test(trimmed)) {
    parsed = parseShadowsocksUri(trimmed, options);
  } else if (/^(wireguard|wg):\/\//i.test(trimmed)) {
    parsed = parseWireguardUri(trimmed, options);
  } else if (/^(vless|trojan|hy2|hysteria2|tuic):\/\//i.test(trimmed)) {
    parsed = parseStandardUri(trimmed, options);
  } else if (bypass && /^[a-z][a-z0-9+.-]*:\/\//i.test(trimmed)) {
    parsed = parseStandardUri(trimmed, options);
  } else if (/^([a-z0-9+.-]+):\/\//i.test(trimmed)) {
    const scheme = trimmed.split('://')[0].toLowerCase();
    throw new Error(
      `پروتکل «${scheme}» در لیست سفید هسته sing-box 1.14+ پشتیبانی نمی‌شود. پروتکل‌های مجاز: vless، vmess، trojan، hysteria2، tuic، shadowsocks و wireguard.`
    );
  } else {
    throw new Error(
      'فرمت لینک پشتیبانی نمی‌شود. پروتکل‌های مجاز: vless://، vmess://، trojan://، hy2://، tuic://، ss://، wireguard:// یا JSON استاندارد sing-box.'
    );
  }

  return buildParsedProxyFromCore(parsed, trimmed, bypass);
}

/**
 * Converts an Xray-style outbound object (with `protocol`, `settings.vnext`/`settings.servers`,
 * and `streamSettings`) into one or more sing-box outbound objects.
 */
function convertXrayOutboundToSingbox(rawObj: Record<string, unknown>): Array<Record<string, unknown>> {
  const proto = String(rawObj.protocol || '').trim().toLowerCase();
  if (!proto || NON_PROXY_OUTBOUND_TYPES.has(proto)) return [];

  const tagBase = String(rawObj.tag || `xray-${proto}`).trim() || `xray-${proto}`;
  const settings =
    rawObj.settings && typeof rawObj.settings === 'object' && !Array.isArray(rawObj.settings)
      ? (rawObj.settings as Record<string, unknown>)
      : {};
  const stream =
    rawObj.streamSettings &&
    typeof rawObj.streamSettings === 'object' &&
    !Array.isArray(rawObj.streamSettings)
      ? (rawObj.streamSettings as Record<string, unknown>)
      : {};

  // Shared streamSettings -> sing-box tls + transport mapping
  const buildStreamFields = (serverHost: string): { tls?: Record<string, unknown>; transport?: Record<string, unknown> } => {
    const out: { tls?: Record<string, unknown>; transport?: Record<string, unknown> } = {};
    const security = String(stream.security || '').trim().toLowerCase();
    if (security === 'tls') {
      const tlsSet =
        stream.tlsSettings && typeof stream.tlsSettings === 'object'
          ? (stream.tlsSettings as Record<string, unknown>)
          : {};
      const tlsCfg: Record<string, unknown> = {
        enabled: true,
        server_name: String(tlsSet.serverName || serverHost).trim(),
      };
      if (tlsSet.allowInsecure === true) tlsCfg.insecure = true;
      if (Array.isArray(tlsSet.alpn) && tlsSet.alpn.length > 0) {
        tlsCfg.alpn = tlsSet.alpn.map((a) => String(a).trim()).filter(Boolean);
      }
      if (typeof tlsSet.fingerprint === 'string' && tlsSet.fingerprint.trim()) {
        tlsCfg.utls = { enabled: true, fingerprint: tlsSet.fingerprint.trim() };
      }
      out.tls = tlsCfg;
    } else if (security === 'reality') {
      const rSet =
        stream.realitySettings && typeof stream.realitySettings === 'object'
          ? (stream.realitySettings as Record<string, unknown>)
          : {};
      out.tls = {
        enabled: true,
        server_name: String(rSet.serverName || serverHost).trim(),
        utls: {
          enabled: true,
          fingerprint: String(rSet.fingerprint || 'chrome').trim() || 'chrome',
        },
        reality: {
          enabled: true,
          public_key: String(rSet.publicKey || '').trim(),
          short_id: String(rSet.shortId || '').trim(),
        },
      };
    }

    const net = String(stream.network || 'tcp').trim().toLowerCase();
    if (net === 'ws') {
      const ws = (stream.wsSettings || {}) as Record<string, unknown>;
      const tr: Record<string, unknown> = { type: 'ws' };
      if (typeof ws.path === 'string' && ws.path) tr.path = ws.path;
      if (ws.headers && typeof ws.headers === 'object') tr.headers = ws.headers;
      else if (typeof ws.host === 'string' && ws.host) tr.headers = { Host: ws.host };
      out.transport = tr;
    } else if (net === 'httpupgrade') {
      const hu = (stream.httpupgradeSettings || {}) as Record<string, unknown>;
      const tr: Record<string, unknown> = { type: 'httpupgrade' };
      if (typeof hu.path === 'string' && hu.path) tr.path = hu.path;
      if (typeof hu.host === 'string' && hu.host) tr.headers = { Host: hu.host };
      out.transport = tr;
    } else if (net === 'grpc') {
      const gr = (stream.grpcSettings || {}) as Record<string, unknown>;
      out.transport = {
        type: 'grpc',
        service_name: String(gr.serviceName || '').trim(),
      };
    } else if (net === 'h2' || net === 'http') {
      const h2 = (stream.httpSettings || {}) as Record<string, unknown>;
      const tr: Record<string, unknown> = { type: 'http' };
      if (typeof h2.path === 'string' && h2.path) tr.path = h2.path;
      if (Array.isArray(h2.host)) tr.host = h2.host.map(String);
      out.transport = tr;
    } else if (net && net !== 'tcp' && net !== 'raw') {
      const custom: Record<string, unknown> = { type: net };
      const xhttp = (stream.xhttpSettings || stream.splithttpSettings || {}) as Record<string, unknown>;
      if (typeof xhttp.path === 'string' && xhttp.path) custom.path = xhttp.path;
      if (typeof xhttp.host === 'string' && xhttp.host) custom.host = [xhttp.host];
      out.transport = custom;
    }

    return out;
  };

  const results: Array<Record<string, unknown>> = [];

  if ((proto === 'vless' || proto === 'vmess') && Array.isArray(settings.vnext)) {
    for (const v of settings.vnext as Array<Record<string, unknown>>) {
      const server = String(v.address || '').trim();
      const server_port = Number(v.port);
      const users = Array.isArray(v.users) ? (v.users as Array<Record<string, unknown>>) : [{}];
      const user = users[0] || {};
      const streamFields = buildStreamFields(server);
      const ob: Record<string, unknown> = {
        type: proto,
        tag: tagBase,
        server,
        server_port,
        uuid: String(user.id || '').trim(),
        ...streamFields,
      };
      if (proto === 'vless' && typeof user.flow === 'string' && user.flow.trim()) {
        ob.flow = user.flow.trim();
      }
      if (proto === 'vmess') {
        ob.security = String(user.security || 'auto').trim() || 'auto';
        ob.alter_id = Number(user.alterId || 0) || 0;
      }
      results.push(ob);
    }
    return results;
  }

  if ((proto === 'trojan' || proto === 'shadowsocks') && Array.isArray(settings.servers)) {
    for (const s of settings.servers as Array<Record<string, unknown>>) {
      const server = String(s.address || '').trim();
      const server_port = Number(s.port);
      const streamFields = buildStreamFields(server);
      const ob: Record<string, unknown> = {
        type: proto,
        tag: tagBase,
        server,
        server_port,
        password: String(s.password || '').trim(),
        ...streamFields,
      };
      if (proto === 'shadowsocks') {
        ob.method = String(s.method || 'aes-256-gcm').trim();
      }
      results.push(ob);
    }
    return results;
  }

  return results;
}

/**
 * Strips surrounding single/double YAML quotes cleanly.
 */
function unquoteYamlScalar(raw: string): string {
  const s = raw.trim();
  if ((s.startsWith('"') && s.endsWith('"')) || (s.startsWith("'") && s.endsWith("'"))) {
    return s.slice(1, -1);
  }
  return s;
}

/**
 * Parses a single inline YAML mapping `{ key: val, ... }` used by Clash/Mihomo subscriptions.
 */
function parseInlineYamlObject(raw: string): Record<string, unknown> | null {
  const trimmed = raw.trim();
  if (!trimmed.startsWith('{') || !trimmed.endsWith('}')) return null;

  // Fast path: valid JSON
  try {
    const parsed = JSON.parse(trimmed);
    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
      return parsed as Record<string, unknown>;
    }
  } catch {
    // Fall through to lenient Clash YAML flow-map parser
  }

  const inner = trimmed.slice(1, -1);
  const out: Record<string, unknown> = {};

  const splitTopLevel = (str: string, sep: string): string[] => {
    const parts: string[] = [];
    let cur = '';
    let depthBrace = 0;
    let depthBracket = 0;
    let inQuote: string | null = null;
    for (let idx = 0; idx < str.length; idx += 1) {
      const ch = str[idx];
      if (inQuote) {
        cur += ch;
        if (ch === '\\' && idx + 1 < str.length) {
          cur += str[idx + 1];
          idx += 1;
        } else if (ch === inQuote) {
          inQuote = null;
        }
        continue;
      }
      if (ch === '"' || ch === "'") {
        inQuote = ch;
        cur += ch;
      } else if (ch === '{') {
        depthBrace += 1;
        cur += ch;
      } else if (ch === '}') {
        depthBrace = Math.max(0, depthBrace - 1);
        cur += ch;
      } else if (ch === '[') {
        depthBracket += 1;
        cur += ch;
      } else if (ch === ']') {
        depthBracket = Math.max(0, depthBracket - 1);
        cur += ch;
      } else if (ch === sep && depthBrace === 0 && depthBracket === 0) {
        parts.push(cur);
        cur = '';
      } else {
        cur += ch;
      }
    }
    if (cur.trim()) parts.push(cur);
    return parts;
  };

  const parseValue = (v: string): unknown => {
    const tv = v.trim();
    if (!tv) return '';
    if (tv === 'true') return true;
    if (tv === 'false') return false;
    if (tv === 'null' || tv === '~') return null;
    if (/^-?\d+$/.test(tv)) return Number(tv);
    if (tv.startsWith('{') && tv.endsWith('}')) {
      return parseInlineYamlObject(tv) ?? tv;
    }
    if (tv.startsWith('[') && tv.endsWith(']')) {
      return splitTopLevel(tv.slice(1, -1), ',').map((el) => parseValue(el));
    }
    return unquoteYamlScalar(tv);
  };

  const entries = splitTopLevel(inner, ',');
  let parsedEntries = 0;
  for (const entry of entries) {
    const colonIdx = entry.indexOf(':');
    if (colonIdx <= 0) continue;
    const key = unquoteYamlScalar(entry.slice(0, colonIdx));
    const val = parseValue(entry.slice(colonIdx + 1));
    if (key) out[key] = val;
    parsedEntries += 1;
  }

  return parsedEntries > 0 ? out : null;
}

/**
 * Lightweight Clash / Clash Meta (Mihomo) YAML `proxies:` extractor.
 * Supports both inline `- { name: ..., type: ... }` and multi-line indented proxy blocks.
 */
function extractClashYamlProxies(yamlText: string): Array<Record<string, unknown>> {
  const lines = yamlText.split(/\r?\n/);
  const proxiesIdx = lines.findIndex((line) => /^proxies\s*:\s*(?:#.*)?$/i.test(line.trimEnd()));
  if (proxiesIdx < 0) return [];

  const items: Array<Record<string, unknown>> = [];
  let current: Record<string, unknown> | null = null;
  let currentNestedKey: string | null = null;
  let currentNestedIndent = 0;

  const flush = () => {
    if (current && Object.keys(current).length > 0) {
      items.push(current);
    }
    current = null;
    currentNestedKey = null;
    currentNestedIndent = 0;
  };

  const parseScalar = (rawVal: string): unknown => {
    const clean = rawVal.replace(/\s+#.*$/, '').trim();
    if (clean === 'true') return true;
    if (clean === 'false') return false;
    if (clean === 'null' || clean === '~') return null;
    if (/^-?\d+$/.test(clean)) return Number(clean);
    if (clean.startsWith('{') && clean.endsWith('}')) {
      return parseInlineYamlObject(clean) ?? clean;
    }
    if (clean.startsWith('[') && clean.endsWith(']')) {
      return clean
        .slice(1, -1)
        .split(',')
        .map((s) => unquoteYamlScalar(s))
        .filter(Boolean);
    }
    return unquoteYamlScalar(clean);
  };

  for (let i = proxiesIdx + 1; i < lines.length; i += 1) {
    const rawLine = lines[i];
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;

    // Next top-level YAML key (0 indent, not starting with '-') ends `proxies:` section
    const indent = rawLine.length - rawLine.trimStart().length;
    if (indent === 0 && !trimmed.startsWith('-')) {
      break;
    }

    if (trimmed.startsWith('-')) {
      const afterDash = trimmed.slice(1).trim();
      if (afterDash.startsWith('{') && afterDash.endsWith('}')) {
        flush();
        const inlineObj = parseInlineYamlObject(afterDash);
        if (inlineObj) items.push(inlineObj);
        continue;
      }
      if (currentNestedKey && indent > currentNestedIndent) {
        // List item under a nested array like `alpn:`
        const existingArr = current?.[currentNestedKey];
        if (Array.isArray(existingArr)) {
          existingArr.push(parseScalar(afterDash));
        } else if (current) {
          current[currentNestedKey] = [parseScalar(afterDash)];
        }
        continue;
      }
      flush();
      current = {};
      if (afterDash) {
        const colonIdx = afterDash.indexOf(':');
        if (colonIdx > 0) {
          const k = unquoteYamlScalar(afterDash.slice(0, colonIdx));
          const v = afterDash.slice(colonIdx + 1).trim();
          if (v) {
            current[k] = parseScalar(v);
          } else {
            currentNestedKey = k;
            currentNestedIndent = indent;
            current[k] = {};
          }
        }
      }
      continue;
    }

    if (!current) continue;
    const colonIdx = trimmed.indexOf(':');
    if (colonIdx <= 0) continue;
    const key = unquoteYamlScalar(trimmed.slice(0, colonIdx));
    const valStr = trimmed.slice(colonIdx + 1).trim();

    if (currentNestedKey && indent > currentNestedIndent) {
      const parent = current[currentNestedKey];
      if (parent && typeof parent === 'object' && !Array.isArray(parent)) {
        if (valStr) {
          (parent as Record<string, unknown>)[key] = parseScalar(valStr);
        } else {
          (parent as Record<string, unknown>)[key] = {};
        }
      }
      continue;
    }

    currentNestedKey = null;
    if (!valStr) {
      currentNestedKey = key;
      currentNestedIndent = indent;
      current[key] = {};
    } else {
      current[key] = parseScalar(valStr);
    }
  }

  flush();
  return items;
}

/**
 * Converts a Clash/Mihomo proxy map into a sing-box outbound object.
 */
function convertClashProxyToSingbox(proxy: Record<string, unknown>): Record<string, unknown> | null {
  const rawType = String(proxy.type || '').trim().toLowerCase();
  const proto = normalizeProtocolNameFlexible(rawType);
  if (!proto) return null;

  const server = String(proxy.server || '').trim();
  const server_port = Number(proxy.port);
  const tag = String(proxy.name || `clash-${proto}`).trim() || `clash-${proto}`;
  if (!server || !Number.isInteger(server_port)) return null;

  const out: Record<string, unknown> = {
    type: proto,
    tag,
    server,
    server_port,
  };

  if (proto === 'vless') {
    out.uuid = String(proxy.uuid || '').trim();
    if (typeof proxy.flow === 'string' && proxy.flow.trim()) out.flow = proxy.flow.trim();
  } else if (proto === 'vmess') {
    out.uuid = String(proxy.uuid || '').trim();
    out.security = String(proxy.cipher || 'auto').trim() || 'auto';
    out.alter_id = Number(proxy.alterId ?? 0) || 0;
  } else if (proto === 'trojan') {
    out.password = String(proxy.password || '').trim();
  } else if (proto === 'shadowsocks') {
    out.method = String(proxy.cipher || 'aes-256-gcm').trim();
    out.password = String(proxy.password || '').trim();
    if (typeof proxy.plugin === 'string' && proxy.plugin.trim()) out.plugin = proxy.plugin.trim();
  } else if (proto === 'hysteria2') {
    out.password = String(proxy.password || '').trim();
    if (proxy.obfs && proxy['obfs-password']) {
      out.obfs = {
        type: String(proxy.obfs).trim(),
        password: String(proxy['obfs-password']).trim(),
      };
    }
  } else if (proto === 'tuic') {
    out.uuid = String(proxy.uuid || '').trim();
    out.password = String(proxy.password || '').trim();
    if (typeof proxy['congestion-controller'] === 'string') {
      out.congestion_control = proxy['congestion-controller'].trim();
    }
  } else if (proto === 'wireguard') {
    out.private_key = String(proxy['private-key'] || '').trim();
    out.peer_public_key = String(proxy['public-key'] || '').trim();
    if (typeof proxy.ip === 'string' && proxy.ip.trim()) {
      out.local_address = [proxy.ip.includes('/') ? proxy.ip.trim() : `${proxy.ip.trim()}/32`];
    }
  }

  // TLS / Reality
  const realityOpts =
    proxy['reality-opts'] && typeof proxy['reality-opts'] === 'object'
      ? (proxy['reality-opts'] as Record<string, unknown>)
      : null;
  const sni = String(proxy.servername || proxy.sni || '').trim();
  const hasTls =
    proxy.tls === true ||
    Boolean(realityOpts) ||
    proto === 'trojan' ||
    proto === 'hysteria2' ||
    proto === 'tuic';
  if (hasTls) {
    const tlsCfg: Record<string, unknown> = { enabled: true };
    if (sni) tlsCfg.server_name = sni;
    if (proxy['skip-cert-verify'] === true) tlsCfg.insecure = true;
    if (Array.isArray(proxy.alpn) && proxy.alpn.length > 0) {
      tlsCfg.alpn = proxy.alpn.map(String);
    }
    const fp = String(proxy['client-fingerprint'] || '').trim();
    if (fp) {
      tlsCfg.utls = { enabled: true, fingerprint: fp };
    }
    if (realityOpts) {
      tlsCfg.reality = {
        enabled: true,
        public_key: String(realityOpts['public-key'] || '').trim(),
        short_id: String(realityOpts['short-id'] || '').trim(),
      };
      if (!tlsCfg.utls) tlsCfg.utls = { enabled: true, fingerprint: 'chrome' };
    }
    out.tls = tlsCfg;
  }

  // Transport
  const network = String(proxy.network || 'tcp').trim().toLowerCase();
  if (network === 'ws') {
    const wsOpts = (proxy['ws-opts'] || {}) as Record<string, unknown>;
    const tr: Record<string, unknown> = { type: 'ws' };
    if (typeof wsOpts.path === 'string' && wsOpts.path) tr.path = wsOpts.path;
    if (wsOpts.headers && typeof wsOpts.headers === 'object') tr.headers = wsOpts.headers;
    out.transport = tr;
  } else if (network === 'grpc') {
    const grpcOpts = (proxy['grpc-opts'] || {}) as Record<string, unknown>;
    out.transport = {
      type: 'grpc',
      service_name: String(grpcOpts['grpc-service-name'] || '').trim(),
    };
  } else if (network === 'h2' || network === 'http') {
    const h2Opts = (proxy['h2-opts'] || proxy['http-opts'] || {}) as Record<string, unknown>;
    const tr: Record<string, unknown> = { type: 'http' };
    if (typeof h2Opts.path === 'string' && h2Opts.path) tr.path = h2Opts.path;
    if (Array.isArray(h2Opts.host)) tr.host = h2Opts.host.map(String);
    out.transport = tr;
  } else if (network && network !== 'tcp' && network !== 'raw') {
    out.transport = { type: network };
  }

  return out;
}

export type DetectedSubscriptionFormat =
  | 'json-singbox'
  | 'json-xray'
  | 'yaml-clash'
  | 'base64'
  | 'plain-uri'
  | 'unknown';

/**
 * Decodes a subscription payload in any common panel format (Pasargad, Marzban, X-UI, Hiddify):
 * - JSON `sing-box` or `Xray` config objects (extracting valid proxy `outbounds` while ignoring `direct`/`block`/`dns`/`selector`/`urltest`)
 * - YAML / Clash Meta `proxies:` lists
 * - Base64-encoded (standard or URL-safe) lists of URI lines, JSON, or YAML
 * - Plain-text URI lines (`vless://`, `vmess://`, `trojan://`, `ss://`, `hy2://`, `hysteria2://`, `tuic://`, `wg://`)
 */
export async function parseSubscriptionPayload(
  rawBody: string,
  options?: ParseOutboundOptions
): Promise<{
  nodes: ParsedProxy[];
  skipped: number;
  rejectionReasons: string[];
  detectedFormat: DetectedSubscriptionFormat;
}> {
  const bypass = Boolean(options?.bypassConditions);
  let text = rawBody.replace(/^\uFEFF/, '').trim();
  let detectedFormat: DetectedSubscriptionFormat = 'unknown';

  const nodes: ParsedProxy[] = [];
  const seen = new Set<string>();
  const rejectionReasons: string[] = [];
  let skipped = 0;

  if (!text) {
    return { nodes, skipped, rejectionReasons, detectedFormat };
  }

  const pushValidatedObject = async (rawObj: Record<string, unknown>, rawSource: string) => {
    const rawType = String(rawObj.type || rawObj.protocol || '').trim().toLowerCase();
    if (NON_PROXY_OUTBOUND_TYPES.has(rawType)) {
      return; // Intentionally ignore utility outbounds (direct, block, dns, selector, urltest)
    }
    const validated = validateSingboxOutbound(rawObj, options);
    if (!validated.ok) {
      skipped += 1;
      if (rejectionReasons.length < 25) {
        rejectionReasons.push(validated.error);
      }
      return;
    }
    const proxy = await buildParsedProxyFromCore(
      {
        tag: validated.outbound.tag,
        protocol: validated.outbound.type,
        server_address: validated.outbound.server,
        server_port: validated.outbound.server_port,
        config_json: validated.outbound,
        compiled_outbound_json: validated.compiledJson,
      },
      rawSource,
      bypass
    );
    if (seen.has(proxy.fingerprint_sha256)) return;
    seen.add(proxy.fingerprint_sha256);
    nodes.push(proxy);
  };

  // Step 1: Try Base64 decoding when content is neither plain URIs nor JSON nor YAML `proxies:`
  const looksLikeUriList = /^(vless|vmess|trojan|hy2|hysteria2|tuic|ss|wireguard|wg):\/\//im.test(text);
  const looksLikeJson = (text.startsWith('{') && text.endsWith('}')) || (text.startsWith('[') && text.endsWith(']'));
  const looksLikeClashYaml = /^proxies\s*:/im.test(text);

  if (!looksLikeUriList && !looksLikeJson && !looksLikeClashYaml) {
    try {
      const decoded = decodeBase64Flexible(text).replace(/^\uFEFF/, '').trim();
      if (
        /^(vless|vmess|trojan|hy2|hysteria2|tuic|ss|wireguard|wg|socks|http):\/\//im.test(decoded) ||
        (decoded.startsWith('{') && decoded.endsWith('}')) ||
        (decoded.startsWith('[') && decoded.endsWith(']')) ||
        /^proxies\s*:/im.test(decoded)
      ) {
        text = decoded;
        detectedFormat = 'base64';
      }
    } catch {
      // Keep original text
    }
  }

  // Step 2: JSON `sing-box` or `Xray` config / outbound array / single outbound
  if ((text.startsWith('{') && text.endsWith('}')) || (text.startsWith('[') && text.endsWith(']'))) {
    try {
      const parsedJson = JSON.parse(text) as unknown;
      let rawOutbounds: Array<Record<string, unknown>> = [];
      let isXray = false;

      if (Array.isArray(parsedJson)) {
        rawOutbounds = parsedJson.filter(
          (item): item is Record<string, unknown> => Boolean(item && typeof item === 'object' && !Array.isArray(item))
        );
      } else if (parsedJson && typeof parsedJson === 'object') {
        const doc = parsedJson as Record<string, unknown>;
        if (Array.isArray(doc.outbounds)) {
          rawOutbounds = doc.outbounds.filter(
            (item): item is Record<string, unknown> => Boolean(item && typeof item === 'object' && !Array.isArray(item))
          );
        } else if (doc.type || doc.protocol) {
          rawOutbounds = [doc];
        }
      }

      if (rawOutbounds.length > 0) {
        for (const item of rawOutbounds) {
          const itemProto = String(item.type || item.protocol || '').trim().toLowerCase();
          if (NON_PROXY_OUTBOUND_TYPES.has(itemProto)) continue;

          if (
            typeof item.protocol === 'string' &&
            item.settings &&
            typeof item.settings === 'object' &&
            !item.server
          ) {
            isXray = true;
            const converted = convertXrayOutboundToSingbox(item);
            if (converted.length === 0) {
              skipped += 1;
              continue;
            }
            for (const sbObj of converted) {
              await pushValidatedObject(sbObj, JSON.stringify(sbObj));
            }
          } else {
            await pushValidatedObject(item, JSON.stringify(item));
          }
        }
        detectedFormat = isXray ? 'json-xray' : 'json-singbox';
        return { nodes, skipped, rejectionReasons, detectedFormat };
      }
    } catch {
      // Fall through to line-by-line parsing in case of NDJSON or malformed wrapper
    }
  }

  // Step 3: Clash / Mihomo YAML `proxies:` list
  if (/^proxies\s*:/im.test(text)) {
    const clashProxies = extractClashYamlProxies(text);
    if (clashProxies.length > 0) {
      detectedFormat = 'yaml-clash';
      for (const p of clashProxies) {
        const sbObj = convertClashProxyToSingbox(p);
        if (!sbObj) {
          skipped += 1;
          if (rejectionReasons.length < 25) {
            rejectionReasons.push(`پروکسی YAML با نوع «${String(p.type || 'نامشخص')}» قابل تبدیل نبود.`);
          }
          continue;
        }
        await pushValidatedObject(sbObj, JSON.stringify(sbObj));
      }
      return { nodes, skipped, rejectionReasons, detectedFormat };
    }
  }

  // Step 4: Plain-text URI lines (or decoded Base64 URI lines)
  const lines = text
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l.length > 0 && !l.startsWith('#') && !l.startsWith('//'));

  if (detectedFormat === 'unknown' && lines.some((l) => /^[a-z][a-z0-9+.-]*:\/\//i.test(l))) {
    detectedFormat = 'plain-uri';
  }

  for (const line of lines) {
    try {
      const node = await parseOutboundInput(line, options);
      if (seen.has(node.fingerprint_sha256)) continue;
      seen.add(node.fingerprint_sha256);
      nodes.push(node);
    } catch (err) {
      skipped += 1;
      if (rejectionReasons.length < 25) {
        rejectionReasons.push(err instanceof Error ? err.message : 'کانفیگ نامعتبر');
      }
    }
  }

  return { nodes, skipped, rejectionReasons, detectedFormat };
}

export interface SubscriptionFetchDiagnostics {
  ok: boolean;
  url: string;
  finalUrl: string;
  httpStatus: number | null;
  contentType: string;
  detectedFormat: DetectedSubscriptionFormat;
  nodes: ParsedProxy[];
  skipped: number;
  rejectionReasons: string[];
  errorCategory?:
    | 'invalid_url'
    | 'network_or_tls'
    | 'timeout'
    | 'http_error'
    | 'empty_body'
    | 'unrecognized_payload'
    | 'blocked_redirect';
  errorSummary?: string;
  payloadSnippet?: string;
}

const MAX_SUB_FETCH_BODY_BYTES = 1024 * 1024; // 1 MiB safety limit
const SUB_FETCH_USER_AGENTS = [
  'sing-box/1.14.0 (v2rayNG/1.8.5)',
  'v2rayNG/1.8.5',
] as const;

function buildSafePayloadSnippet(raw: string): string {
  return raw
    .replace(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/g, ' ')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, 180);
}

/**
 * Fetches and parses an external subscription URL (Pasargad, Marzban, X-UI, Hiddify, Clash, sing-box)
 * with non-standard port support (`:2096`, `:2083`, `:8443`, `:8080`, etc.), 15s timeout,
 * `redirect: 'follow'`, standard client User-Agent fallback, anti-SSRF redirect verification,
 * and exact human-readable error diagnostics.
 */
export async function fetchAndParseSubscriptionUrl(
  rawUrl: string,
  options?: ParseOutboundOptions & { timeoutMs?: number }
): Promise<SubscriptionFetchDiagnostics> {
  let validUrl: URL;
  try {
    validUrl = validateExternalHttpsUrl(rawUrl);
  } catch (err) {
    return {
      ok: false,
      url: rawUrl.trim(),
      finalUrl: rawUrl.trim(),
      httpStatus: null,
      contentType: '',
      detectedFormat: 'unknown',
      nodes: [],
      skipped: 0,
      rejectionReasons: [],
      errorCategory: 'invalid_url',
      errorSummary: err instanceof Error ? err.message : 'آدرس سابسکریپشن نامعتبر است.',
    };
  }

  const timeoutMs = Math.max(3_000, Math.min(25_000, Number(options?.timeoutMs) || 15_000));
  let lastHttpStatus: number | null = null;
  let lastContentType = '';
  let lastFinalUrl = validUrl.toString();
  let lastBody = '';
  let lastNetError: string | null = null;
  let lastWasTimeout = false;

  for (let attempt = 0; attempt < SUB_FETCH_USER_AGENTS.length; attempt += 1) {
    const ua = SUB_FETCH_USER_AGENTS[attempt];
    try {
      const resp = await fetch(validUrl.toString(), {
        method: 'GET',
        redirect: 'follow',
        headers: {
          'User-Agent': ua,
          Accept: '*/*',
        },
        signal: AbortSignal.timeout(timeoutMs),
      });

      lastHttpStatus = resp.status;
      lastContentType = resp.headers.get('content-type') || '';
      lastFinalUrl = resp.url || validUrl.toString();

      // Anti-SSRF check on final redirect destination
      try {
        const finalParsed = new URL(lastFinalUrl);
        if (
          (finalParsed.protocol !== 'http:' && finalParsed.protocol !== 'https:') ||
          isBlockedHost(finalParsed.hostname)
        ) {
          return {
            ok: false,
            url: validUrl.toString(),
            finalUrl: lastFinalUrl,
            httpStatus: resp.status,
            contentType: lastContentType,
            detectedFormat: 'unknown',
            nodes: [],
            skipped: 0,
            rejectionReasons: [],
            errorCategory: 'blocked_redirect',
            errorSummary: 'ریدایرکت سابسکریپشن به آدرس داخلی یا غیرمجاز مسدود شد.',
          };
        }
      } catch {
        // Ignore if resp.url is empty in unit test mocks
      }

      const rawText = (await resp.text()).slice(0, MAX_SUB_FETCH_BODY_BYTES);
      lastBody = rawText;

      if (!resp.ok) {
        // Retry once with alternate UA on 403/406/429 (common panel UA filters)
        if (attempt === 0 && (resp.status === 403 || resp.status === 406 || resp.status === 429)) {
          continue;
        }
        const snippet = buildSafePayloadSnippet(rawText);
        return {
          ok: false,
          url: validUrl.toString(),
          finalUrl: lastFinalUrl,
          httpStatus: resp.status,
          contentType: lastContentType,
          detectedFormat: 'unknown',
          nodes: [],
          skipped: 0,
          rejectionReasons: [],
          errorCategory: 'http_error',
          errorSummary: `پاسخ ناموفق سرور سابسکریپشن (HTTP ${resp.status}${resp.statusText ? ` ${resp.statusText}` : ''})${
            snippet ? ` — پاسخ: ${snippet}` : ''
          }`,
          payloadSnippet: snippet || undefined,
        };
      }

      const trimmedBody = rawText.trim();
      if (!trimmedBody) {
        if (attempt === 0) continue;
        return {
          ok: false,
          url: validUrl.toString(),
          finalUrl: lastFinalUrl,
          httpStatus: resp.status,
          contentType: lastContentType,
          detectedFormat: 'unknown',
          nodes: [],
          skipped: 0,
          rejectionReasons: [],
          errorCategory: 'empty_body',
          errorSummary: `سرور سابسکریپشن پاسخ خالی برگرداند (HTTP ${resp.status}).`,
        };
      }

      const parsed = await parseSubscriptionPayload(trimmedBody, options);
      if (parsed.nodes.length > 0) {
        return {
          ok: true,
          url: validUrl.toString(),
          finalUrl: lastFinalUrl,
          httpStatus: resp.status,
          contentType: lastContentType,
          detectedFormat: parsed.detectedFormat,
          nodes: parsed.nodes,
          skipped: parsed.skipped,
          rejectionReasons: parsed.rejectionReasons,
        };
      }

      // If panel returned an HTML page for `sing-box` UA, retry once with `v2rayNG/1.8.5`
      const looksHtml = /^<!doctype html|^<html/i.test(trimmedBody) || lastContentType.includes('text/html');
      if (attempt === 0 && looksHtml) {
        continue;
      }

      const snippet = buildSafePayloadSnippet(trimmedBody);
      const sampleReason = parsed.rejectionReasons[0]
        ? ` دلیل رد شدن: ${parsed.rejectionReasons[0]}`
        : '';
      return {
        ok: false,
        url: validUrl.toString(),
        finalUrl: lastFinalUrl,
        httpStatus: resp.status,
        contentType: lastContentType,
        detectedFormat: parsed.detectedFormat,
        nodes: [],
        skipped: parsed.skipped,
        rejectionReasons: parsed.rejectionReasons,
        errorCategory: 'unrecognized_payload',
        errorSummary: looksHtml
          ? `پاسخ دریافتی صفحه HTML بود (احتمالاً توکن منقضی شده یا پنل نیاز به لینک مستقیم ساب دارد) — HTTP ${resp.status}.`
          : `هیچ نود معتبری در پاسخ سابسکریپشن یافت نشد (فرمت: ${parsed.detectedFormat} | خطوط ردشده: ${parsed.skipped}).${sampleReason}`,
        payloadSnippet: snippet || undefined,
      };
    } catch (err) {
      const errMsg = err instanceof Error ? err.message : String(err);
      const errName = err instanceof Error ? err.name : '';
      lastNetError = errMsg;
      lastWasTimeout =
        errName === 'TimeoutError' ||
        errName === 'AbortError' ||
        /timeout|aborted/i.test(errMsg);
      if (attempt === 0 && !lastWasTimeout) {
        continue;
      }
      break;
    }
  }

  const portHint = validUrl.port ? ` (پورت ${validUrl.port})` : '';
  return {
    ok: false,
    url: validUrl.toString(),
    finalUrl: lastFinalUrl,
    httpStatus: lastHttpStatus,
    contentType: lastContentType,
    detectedFormat: 'unknown',
    nodes: [],
    skipped: 0,
    rejectionReasons: [],
    errorCategory: lastWasTimeout ? 'timeout' : 'network_or_tls',
    errorSummary: lastWasTimeout
      ? `اتمام زمان اتصال (Timeout ${Math.round(timeoutMs / 1000)}s) به سرور سابسکریپشن${portHint}: ${lastNetError || 'پاسخی دریافت نشد'}`
      : `خطای اتصال شبکه / SSL / پورت${portHint}: ${lastNetError || 'اتصال برقرار نشد'}`,
    payloadSnippet: lastBody ? buildSafePayloadSnippet(lastBody) : undefined,
  };
}

/**
 * Strict security & sing-box 1.14+ schema audit matching QualityEngine.
 * When `options.bypassConditions` is true, validates basic host/port safety only.
 */
export function auditOutboundSecurity(
  protocol: string,
  config: SingboxOutboundConfig | Record<string, unknown>,
  options?: ParseOutboundOptions
): { passed: boolean; reason: string | null } {
  if (options?.bypassConditions) {
    const validated = validateSingboxOutboundBypass({
      ...(config as Record<string, unknown>),
      type: protocol,
    });
    return validated.ok
      ? { passed: true, reason: null }
      : { passed: false, reason: validated.error };
  }

  const normalizedProto = normalizeProtocolName(protocol);
  if (!normalizedProto) {
    return {
      passed: false,
      reason: `پروتکل «${protocol}» در لیست سفید sing-box 1.14+ مجاز نیست.`,
    };
  }
  const validated = validateSingboxOutboundStrict({
    ...(config as Record<string, unknown>),
    type: normalizedProto,
  });
  if (!validated.ok) {
    return { passed: false, reason: validated.error };
  }
  return { passed: true, reason: null };
}

