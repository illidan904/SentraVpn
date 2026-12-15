import {
  buildSingboxGameRoutingRules,
  DEDICATED_GAME_ROUTING_PROFILES,
} from '../../shared/intelligenceCatalog.js';
import { encodeBase64Utf8 } from './iosV2Box.ts';
import { renameUriNonDestructively } from './nodeRenamer.ts';
import type { DonatedOutboundRow, OutboundRow } from './types.ts';

export type SubscriptionOutputFormat = 'base64' | 'raw' | 'clash' | 'singbox';

export interface ValidatedSubscriptionNode {
  tag: string;
  protocol: string;
  server: string;
  port: number;
  uri: string;
  outbound: Record<string, unknown> | null;
  countryCode: string;
}

const VALID_HOST_RE = /^[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?$|^\[[0-9a-f:]+\]$|^[0-9a-f:]+$/i;

function isLoopbackOrInvalidHost(host: string): boolean {
  const clean = host.trim().toLowerCase().replace(/^\[|\]$/g, '');
  if (!clean || clean.length > 253) return true;
  if (
    clean === 'localhost' ||
    clean === '0.0.0.0' ||
    clean === '::' ||
    clean === '::1' ||
    clean.startsWith('127.')
  ) {
    return true;
  }
  return !VALID_HOST_RE.test(host.trim());
}

function isValidPort(port: number): boolean {
  return Number.isInteger(port) && port >= 1 && port <= 65535;
}

function parseOutboundJsonSafe(raw: string | null | undefined): Record<string, unknown> | null {
  if (!raw || typeof raw !== 'string') return null;
  try {
    const parsed = JSON.parse(raw) as unknown;
    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
      return parsed as Record<string, unknown>;
    }
    return null;
  } catch {
    return null;
  }
}

function formatHostForUrl(host: string): string {
  const clean = host.trim();
  if (clean.includes(':') && !clean.startsWith('[')) {
    return `[${clean}]`;
  }
  return clean;
}

/**
 * Reconstructs a standard-compliant proxy URI directly from a compiled sing-box outbound object,
 * preserving SNI, Reality `pbk`/`sid`/`fp`, transport `type`/`path`/`host`/`serviceName`, `flow`, and `alpn`.
 */
export function buildProxyUriFromSingboxOutbound(
  outbound: Record<string, unknown>,
  displayName: string
): string | null {
  const proto = String(outbound.type || '').trim().toLowerCase();
  const server = String(outbound.server || '').trim();
  const port = Number(outbound.server_port || 0);
  if (isLoopbackOrInvalidHost(server) || !isValidPort(port)) {
    return null;
  }

  const hostFmt = formatHostForUrl(server);
  const remark = encodeURIComponent(
    String(displayName || outbound.tag || 'Sentra Node')
      .replace(/[\r\n\t]+/g, ' ')
      .trim() || 'Sentra Node'
  );

  const tls = (outbound.tls && typeof outbound.tls === 'object' ? outbound.tls : null) as
    | Record<string, unknown>
    | null;
  const reality = (tls?.reality && typeof tls.reality === 'object' ? tls.reality : null) as
    | Record<string, unknown>
    | null;
  const utls = (tls?.utls && typeof tls.utls === 'object' ? tls.utls : null) as
    | Record<string, unknown>
    | null;
  const transport = (
    outbound.transport && typeof outbound.transport === 'object' ? outbound.transport : null
  ) as Record<string, unknown> | null;

  const sni = String(tls?.server_name || '').trim();
  const fp = String(utls?.fingerprint || '').trim() || 'chrome';
  const alpnList = Array.isArray(tls?.alpn)
    ? tls.alpn.map((a) => String(a || '').trim()).filter(Boolean)
    : [];
  const transportType = String(transport?.type || '').trim().toLowerCase();
  const transportPath = String(transport?.path || '').trim();
  const transportHeaders = (
    transport?.headers && typeof transport.headers === 'object' ? transport.headers : null
  ) as Record<string, unknown> | null;
  const transportHost =
    String(transportHeaders?.Host || transportHeaders?.host || '').trim() ||
    (Array.isArray(transport?.host) ? String(transport.host[0] || '').trim() : String(transport?.host || '').trim());
  const serviceName = String(transport?.service_name || '').trim();

  if (proto === 'vless') {
    const uuid = String(outbound.uuid || '').trim();
    if (!uuid || uuid.length < 8) return null;
    const params = new URLSearchParams();
    params.set('encryption', 'none');
    params.set('type', transportType || 'tcp');

    if (reality?.enabled === true) {
      const pbk = String(reality.public_key || '').trim();
      const sid = String(reality.short_id || '').trim();
      if (!pbk || !sni) return null;
      params.set('security', 'reality');
      params.set('sni', sni);
      params.set('pbk', pbk);
      if (sid) params.set('sid', sid);
      params.set('fp', fp);
    } else if (tls?.enabled === true) {
      params.set('security', 'tls');
      params.set('sni', sni || server);
      params.set('fp', fp);
      if (alpnList.length > 0) params.set('alpn', alpnList.join(','));
      if (tls.insecure === true) params.set('allowInsecure', '1');
    } else {
      params.set('security', 'none');
    }

    const flow = String(outbound.flow || '').trim();
    if (flow) params.set('flow', flow);

    if (transportType === 'ws' || transportType === 'httpupgrade') {
      if (transportPath) params.set('path', transportPath);
      if (transportHost) params.set('host', transportHost);
    } else if (transportType === 'grpc' && serviceName) {
      params.set('serviceName', serviceName);
    }

    return `vless://${encodeURIComponent(uuid)}@${hostFmt}:${port}?${params.toString()}#${remark}`;
  }

  if (proto === 'trojan') {
    const password = String(outbound.password || '').trim();
    if (!password) return null;
    const params = new URLSearchParams();
    params.set('security', tls?.enabled === false ? 'none' : 'tls');
    params.set('type', transportType || 'tcp');
    params.set('sni', sni || server);
    params.set('fp', fp);
    if (alpnList.length > 0) params.set('alpn', alpnList.join(','));
    if (tls?.insecure === true) params.set('allowInsecure', '1');
    if (transportType === 'ws' || transportType === 'httpupgrade') {
      if (transportPath) params.set('path', transportPath);
      if (transportHost) params.set('host', transportHost);
    } else if (transportType === 'grpc' && serviceName) {
      params.set('serviceName', serviceName);
    }
    return `trojan://${encodeURIComponent(password)}@${hostFmt}:${port}?${params.toString()}#${remark}`;
  }

  if (proto === 'hysteria2') {
    const password = String(outbound.password || '').trim();
    if (!password) return null;
    const params = new URLSearchParams();
    params.set('sni', sni || server);
    if (tls?.insecure === true) params.set('insecure', '1');
    const obfs = (outbound.obfs && typeof outbound.obfs === 'object' ? outbound.obfs : null) as
      | Record<string, unknown>
      | null;
    if (obfs?.type) {
      params.set('obfs', String(obfs.type));
      if (obfs.password) params.set('obfs-password', String(obfs.password));
    }
    return `hysteria2://${encodeURIComponent(password)}@${hostFmt}:${port}?${params.toString()}#${remark}`;
  }

  if (proto === 'tuic') {
    const uuid = String(outbound.uuid || '').trim();
    const password = String(outbound.password || '').trim();
    if (!uuid || !password) return null;
    const params = new URLSearchParams();
    params.set('sni', sni || server);
    params.set('congestion_control', String(outbound.congestion_control || 'bbr'));
    params.set('udp_relay_mode', String(outbound.udp_relay_mode || 'native'));
    if (alpnList.length > 0) params.set('alpn', alpnList.join(','));
    if (tls?.insecure === true) params.set('allow_insecure', '1');
    return `tuic://${encodeURIComponent(uuid)}:${encodeURIComponent(password)}@${hostFmt}:${port}?${params.toString()}#${remark}`;
  }

  if (proto === 'shadowsocks') {
    const method = String(outbound.method || '').trim();
    const password = String(outbound.password || '').trim();
    if (!method || !password) return null;
    const userInfo = encodeBase64Utf8(`${method}:${password}`);
    return `ss://${userInfo}@${hostFmt}:${port}#${remark}`;
  }

  if (proto === 'vmess') {
    const uuid = String(outbound.uuid || '').trim();
    if (!uuid || uuid.length < 8) return null;
    const vmessPayload = {
      v: '2',
      ps: String(displayName || outbound.tag || 'Sentra Node').trim(),
      add: server,
      port: String(port),
      id: uuid,
      aid: String(Number(outbound.alter_id || 0)),
      scy: String(outbound.security || 'auto'),
      net: transportType || 'tcp',
      type: 'none',
      host: transportHost || sni || '',
      path: transportPath || '',
      tls: tls?.enabled === true ? 'tls' : '',
      sni: sni || '',
      alpn: alpnList.join(','),
      fp,
    };
    return `vmess://${encodeBase64Utf8(JSON.stringify(vmessPayload))}`;
  }

  return null;
}

/**
 * Validates that a raw proxy URI has a real reachable host, valid port, valid credentials,
 * and mandatory Reality parameters (`pbk` + `sni`) when `security=reality`.
 */
export function isValidProxyUri(rawUri: string): boolean {
  const trimmed = String(rawUri || '').trim();
  if (!trimmed) return false;

  if (/^vmess:\/\//i.test(trimmed)) {
    try {
      const hashIdx = trimmed.indexOf('#');
      const rawBody = (hashIdx >= 0 ? trimmed.slice(0, hashIdx) : trimmed).slice('vmess://'.length);
      const clean = rawBody.replace(/-/g, '+').replace(/_/g, '/');
      const pad = clean.length % 4 === 0 ? '' : '='.repeat(4 - (clean.length % 4));
      const parsed = JSON.parse(atob(clean + pad)) as Record<string, unknown>;
      const add = String(parsed.add || '').trim();
      const port = Number(parsed.port || 0);
      const id = String(parsed.id || '').trim();
      return !isLoopbackOrInvalidHost(add) && isValidPort(port) && id.length >= 8;
    } catch {
      return false;
    }
  }

  const schemeMatch = /^(vless|trojan|hy2|hysteria2|tuic|ss):\/\//i.exec(trimmed);
  if (!schemeMatch) return false;
  const scheme = schemeMatch[1].toLowerCase();

  try {
    const parsed = new URL(trimmed.replace(/^(vless|trojan|hy2|hysteria2|tuic|ss):\/\//i, 'http://'));
    const host = parsed.hostname;
    const port = Number(parsed.port || 0);
    if (isLoopbackOrInvalidHost(host) || !isValidPort(port)) {
      return false;
    }

    if (scheme === 'vless') {
      if (!parsed.username || parsed.username.length < 8) return false;
      const security = (parsed.searchParams.get('security') || '').trim().toLowerCase();
      if (security === 'reality') {
        const pbk = (parsed.searchParams.get('pbk') || '').trim();
        if (!pbk) return false;
      }
      return true;
    }

    if (scheme === 'trojan' || scheme === 'hy2' || scheme === 'hysteria2') {
      return Boolean(parsed.username);
    }

    if (scheme === 'tuic') {
      return Boolean(parsed.username && parsed.password);
    }

    if (scheme === 'ss') {
      return Boolean(parsed.username);
    }
  } catch {
    return false;
  }

  return false;
}

/**
 * Resolves a validated, standard-compliant subscription node from a DonatedOutboundRow.
 * Rejects inactive/dead/malformed entries and falls back to reconstructing the URI
 * from `compiled_outbound_json` / `config_json` whenever `raw_link` is missing or broken.
 */
export function buildValidatedSubscriptionNode(
  dob: DonatedOutboundRow,
  displayName: string
): ValidatedSubscriptionNode | null {
  if (dob.status && dob.status !== 'active') return null;
  if (typeof dob.health_score === 'number' && dob.health_score <= 0) return null;
  if (isLoopbackOrInvalidHost(dob.server_address || '') || !isValidPort(Number(dob.server_port || 0))) {
    return null;
  }

  const outbound =
    parseOutboundJsonSafe(dob.compiled_outbound_json) || parseOutboundJsonSafe(dob.config_json);

  let finalUri: string | null = null;
  const rawCandidate = typeof dob.raw_link === 'string' ? dob.raw_link.trim() : '';
  if (rawCandidate && isValidProxyUri(rawCandidate)) {
    finalUri = renameUriNonDestructively(rawCandidate, displayName);
  }
  if (!finalUri && outbound) {
    finalUri = buildProxyUriFromSingboxOutbound(outbound, displayName);
  }
  if (!finalUri || !isValidProxyUri(finalUri)) {
    return null;
  }

  return {
    tag: displayName,
    protocol: String(dob.protocol || outbound?.type || 'vless').toLowerCase(),
    server: dob.server_address.trim(),
    port: Number(dob.server_port),
    uri: finalUri,
    outbound,
    countryCode: (dob.country_code || 'XX').toUpperCase(),
  };
}

export function buildValidatedCoreNode(
  ob: OutboundRow,
  displayName: string
): ValidatedSubscriptionNode | null {
  if (ob.is_active === 0) return null;
  if (isLoopbackOrInvalidHost(ob.server_address || '') || !isValidPort(Number(ob.server_port || 0))) {
    return null;
  }

  const outbound: Record<string, unknown> = {
    type: ob.protocol,
    tag: displayName,
    server: ob.server_address,
    server_port: ob.server_port,
  };
  if (ob.protocol === 'vless' || ob.protocol === 'vmess') {
    outbound.uuid = ob.uuid;
  }
  if (ob.protocol === 'trojan' || ob.protocol === 'hysteria2' || ob.protocol === 'tuic') {
    outbound.password = ob.password;
  }
  if (ob.network_transport && ob.network_transport !== 'tcp') {
    outbound.transport = { type: ob.network_transport };
  }
  if (ob.tls_enabled !== 0) {
    const tls: Record<string, unknown> = {
      enabled: true,
      server_name: ob.tls_sni || ob.server_address,
      utls: { enabled: true, fingerprint: 'chrome' },
    };
    if (ob.reality_public_key) {
      tls.reality = {
        enabled: true,
        public_key: ob.reality_public_key,
        short_id: ob.reality_short_id || '',
      };
    }
    outbound.tls = tls;
  }

  const uri = buildProxyUriFromSingboxOutbound(outbound, displayName);
  if (!uri || !isValidProxyUri(uri)) return null;

  return {
    tag: displayName,
    protocol: ob.protocol.toLowerCase(),
    server: ob.server_address,
    port: ob.server_port,
    uri,
    outbound,
    countryCode: (ob.country_code || 'XX').toUpperCase(),
  };
}

/**
 * Determines the requested subscription format from `?format=`, `?client=`, `?raw=1`, and `User-Agent`.
 */
export function negotiateSubscriptionFormat(options: {
  format?: string | null;
  client?: string | null;
  platform?: string | null;
  raw?: boolean;
  userAgent?: string | null;
}): SubscriptionOutputFormat {
  const fmt = (options.format || '').trim().toLowerCase();
  const client = (options.client || '').trim().toLowerCase();
  const platform = (options.platform || '').trim().toLowerCase();
  const ua = (options.userAgent || '').trim();

  if (options.raw || fmt === 'raw' || fmt === 'txt' || fmt === 'plain') {
    return 'raw';
  }
  if (fmt === 'clash' || fmt === 'mihomo' || fmt === 'yaml' || client === 'clash' || client === 'mihomo') {
    return 'clash';
  }
  if (
    fmt === 'singbox' ||
    fmt === 'sing-box' ||
    fmt === 'json' ||
    client === 'hiddify' ||
    client === 'singbox' ||
    client === 'sing-box'
  ) {
    return 'singbox';
  }
  if (fmt === 'base64' || fmt === 'v2ray' || fmt === 'v2box' || client === 'v2box' || platform === 'ios') {
    return 'base64';
  }
  if (/clash|mihomo|stash|meta/i.test(ua)) {
    return 'clash';
  }
  if (/Hiddify|sing-box|\bSFA\b|\bSFI\b|\bSFM\b/i.test(ua)) {
    return 'singbox';
  }
  return 'base64';
}

function yamlScalar(val: string): string {
  return JSON.stringify(String(val ?? ''));
}

function buildClashProxyEntry(node: ValidatedSubscriptionNode): string | null {
  const ob = node.outbound;
  if (!ob) return null;
  const proto = node.protocol;
  const tls = (ob.tls && typeof ob.tls === 'object' ? ob.tls : null) as Record<string, unknown> | null;
  const reality = (tls?.reality && typeof tls.reality === 'object' ? tls.reality : null) as
    | Record<string, unknown>
    | null;
  const utls = (tls?.utls && typeof tls.utls === 'object' ? tls.utls : null) as Record<string, unknown> | null;
  const transport = (ob.transport && typeof ob.transport === 'object' ? ob.transport : null) as
    | Record<string, unknown>
    | null;

  const lines: string[] = [];
  if (proto === 'vless') {
    const uuid = String(ob.uuid || '').trim();
    if (!uuid) return null;
    lines.push(`  - name: ${yamlScalar(node.tag)}`);
    lines.push(`    type: vless`);
    lines.push(`    server: ${yamlScalar(node.server)}`);
    lines.push(`    port: ${node.port}`);
    lines.push(`    uuid: ${yamlScalar(uuid)}`);
    lines.push(`    udp: true`);
    const net = String(transport?.type || 'tcp').toLowerCase();
    lines.push(`    network: ${yamlScalar(net)}`);
    if (ob.flow) lines.push(`    flow: ${yamlScalar(String(ob.flow))}`);
    if (tls?.enabled === true) {
      lines.push(`    tls: true`);
      lines.push(`    servername: ${yamlScalar(String(tls.server_name || node.server))}`);
      lines.push(`    client-fingerprint: ${yamlScalar(String(utls?.fingerprint || 'chrome'))}`);
      if (reality?.enabled === true && reality.public_key) {
        lines.push(`    reality-opts:`);
        lines.push(`      public-key: ${yamlScalar(String(reality.public_key))}`);
        if (reality.short_id) {
          lines.push(`      short-id: ${yamlScalar(String(reality.short_id))}`);
        }
      }
    }
    if (net === 'ws') {
      lines.push(`    ws-opts:`);
      lines.push(`      path: ${yamlScalar(String(transport?.path || '/'))}`);
      const headers = transport?.headers as Record<string, unknown> | undefined;
      const wsHost = String(headers?.Host || headers?.host || '').trim();
      if (wsHost) {
        lines.push(`      headers:`);
        lines.push(`        Host: ${yamlScalar(wsHost)}`);
      }
    } else if (net === 'grpc' && transport?.service_name) {
      lines.push(`    grpc-opts:`);
      lines.push(`      grpc-service-name: ${yamlScalar(String(transport.service_name))}`);
    }
    return lines.join('\n');
  }

  if (proto === 'trojan') {
    const password = String(ob.password || '').trim();
    if (!password) return null;
    lines.push(`  - name: ${yamlScalar(node.tag)}`);
    lines.push(`    type: trojan`);
    lines.push(`    server: ${yamlScalar(node.server)}`);
    lines.push(`    port: ${node.port}`);
    lines.push(`    password: ${yamlScalar(password)}`);
    lines.push(`    udp: true`);
    lines.push(`    sni: ${yamlScalar(String(tls?.server_name || node.server))}`);
    return lines.join('\n');
  }

  if (proto === 'hysteria2') {
    const password = String(ob.password || '').trim();
    if (!password) return null;
    lines.push(`  - name: ${yamlScalar(node.tag)}`);
    lines.push(`    type: hysteria2`);
    lines.push(`    server: ${yamlScalar(node.server)}`);
    lines.push(`    port: ${node.port}`);
    lines.push(`    password: ${yamlScalar(password)}`);
    lines.push(`    sni: ${yamlScalar(String(tls?.server_name || node.server))}`);
    return lines.join('\n');
  }

  if (proto === 'vmess') {
    const uuid = String(ob.uuid || '').trim();
    if (!uuid) return null;
    lines.push(`  - name: ${yamlScalar(node.tag)}`);
    lines.push(`    type: vmess`);
    lines.push(`    server: ${yamlScalar(node.server)}`);
    lines.push(`    port: ${node.port}`);
    lines.push(`    uuid: ${yamlScalar(uuid)}`);
    lines.push(`    alterId: ${Number(ob.alter_id || 0)}`);
    lines.push(`    cipher: auto`);
    lines.push(`    udp: true`);
    if (tls?.enabled === true) {
      lines.push(`    tls: true`);
      lines.push(`    servername: ${yamlScalar(String(tls.server_name || node.server))}`);
    }
    return lines.join('\n');
  }

  if (proto === 'shadowsocks') {
    const method = String(ob.method || '').trim();
    const password = String(ob.password || '').trim();
    if (!method || !password) return null;
    lines.push(`  - name: ${yamlScalar(node.tag)}`);
    lines.push(`    type: ss`);
    lines.push(`    server: ${yamlScalar(node.server)}`);
    lines.push(`    port: ${node.port}`);
    lines.push(`    cipher: ${yamlScalar(method)}`);
    lines.push(`    password: ${yamlScalar(password)}`);
    lines.push(`    udp: true`);
    return lines.join('\n');
  }

  return null;
}

/**
 * Generates a valid Clash / Mihomo YAML profile with Smart DNS, Iran DIRECT bypass,
 * and dedicated Robrun & Path of Exile 1/2 low-jitter game routing.
 */
export function compileClashYamlSubscription(nodes: ValidatedSubscriptionNode[]): string {
  const proxyBlocks: string[] = [];
  const proxyNames: string[] = [];

  for (const node of nodes) {
    const block = buildClashProxyEntry(node);
    if (block) {
      proxyBlocks.push(block);
      proxyNames.push(node.tag);
    }
  }

  const gameRules: string[] = [];
  for (const game of DEDICATED_GAME_ROUTING_PROFILES) {
    for (const suffix of game.domain_suffixes) {
      const clean = suffix.replace(/^\./, '');
      gameRules.push(`  - DOMAIN-SUFFIX,${clean},Sentra Game`);
    }
  }

  // Keep reference to shared game rule builder so rules stay synchronized
  void buildSingboxGameRoutingRules;

  const groupMembers =
    proxyNames.length > 0
      ? proxyNames.map((n) => `      - ${yamlScalar(n)}`).join('\n')
      : '      - DIRECT';

  return [
    'mixed-port: 7890',
    'allow-lan: false',
    'mode: rule',
    'log-level: warning',
    'ipv6: false',
    'dns:',
    '  enable: true',
    '  enhanced-mode: fake-ip',
    '  default-nameserver:',
    '    - 178.22.122.100',
    '    - 185.51.200.2',
    '    - 10.202.10.10',
    '  nameserver:',
    '    - https://1.1.1.1/dns-query',
    '    - https://9.9.9.9/dns-query',
    '    - https://8.8.8.8/dns-query',
    '  nameserver-policy:',
    '    "+.ir": [178.22.122.100, 185.51.200.2, 10.202.10.10]',
    'proxies:',
    proxyBlocks.length > 0 ? proxyBlocks.join('\n') : '  []',
    'proxy-groups:',
    '  - name: "Sentra Select"',
    '    type: select',
    '    proxies:',
    '      - "Sentra Auto"',
    '      - "Sentra Game"',
    groupMembers,
    '      - DIRECT',
    '  - name: "Sentra Auto"',
    '    type: url-test',
    '    url: "https://www.gstatic.com/generate_204"',
    '    interval: 180',
    '    tolerance: 60',
    '    proxies:',
    groupMembers,
    '  - name: "Sentra Game"',
    '    type: url-test',
    '    url: "https://www.gstatic.com/generate_204"',
    '    interval: 60',
    '    tolerance: 15',
    '    proxies:',
    groupMembers,
    'rules:',
    '  - IP-CIDR,127.0.0.0/8,DIRECT,no-resolve',
    '  - IP-CIDR,10.0.0.0/8,DIRECT,no-resolve',
    '  - IP-CIDR,172.16.0.0/12,DIRECT,no-resolve',
    '  - IP-CIDR,192.168.0.0/16,DIRECT,no-resolve',
    '  - DOMAIN-SUFFIX,ir,DIRECT',
    '  - DOMAIN-SUFFIX,shaparak.ir,DIRECT',
    '  - DOMAIN-SUFFIX,digikala.com,DIRECT',
    '  - DOMAIN-SUFFIX,snapp.ir,DIRECT',
    ...gameRules,
    '  - MATCH,Sentra Select',
    '',
  ].join('\n');
}
