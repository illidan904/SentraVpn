#!/usr/bin/env node
/**
 * Stage 1 — Multi-Source Harvester & Strict Parser
 *
 * 1. Fetches subscription feeds (plain-text URI, Base64, Clash YAML, sing-box JSON)
 *    from `sources.json`.
 * 2. Parses `vless://`, `vmess://`, `trojan://`, `hy2://` / `hysteria2://`, and `tuic://`.
 * 3. Drops insecure or broken configs (private/bogon IPs, missing SNI on TLS/Reality,
 *    weak/none encryption, missing Reality public key, invalid ports/transports).
 * 4. Deduplicates strictly by `(protocol, server, port, uuid/password, sni, path)`.
 */

import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));

export const HARVEST_ALLOWED_PROTOCOLS = new Set([
  'vless',
  'vmess',
  'trojan',
  'hysteria2',
  'tuic',
]);

export const HARVEST_ALLOWED_TRANSPORTS = new Set([
  'tcp',
  'ws',
  'grpc',
  'httpupgrade',
  'http',
  'quic',
]);

const ALLOWED_VMESS_CIPHERS = new Set(['auto', 'aes-128-gcm', 'chacha20-poly1305']);
const WEAK_CIPHERS = new Set([
  'none',
  'zero',
  'rc4',
  'rc4-md5',
  'des',
  '3des',
  'aes-128-cfb',
  'aes-192-cfb',
  'aes-256-cfb',
  'bf-cfb',
]);

const DEFAULT_TIMEOUT_MS = 10_000;
const DEFAULT_MAX_BODY_BYTES = 2 * 1024 * 1024;
const DEFAULT_MAX_NODES_PER_SOURCE = 150;
export const DEFAULT_MAX_CANDIDATES = 350;
const DEFAULT_FETCH_CONCURRENCY = 4;

const VALID_DOMAIN_REGEX =
  /^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$/;
const IPV4_REGEX = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;
const REALITY_PBK_REGEX = /^[A-Za-z0-9+/_-]{16,128}={0,2}$/;

/**
 * Checks whether a host is loopback, RFC1918 private, CGNAT, link-local,
 * bogon/reserved IPv4/IPv6, cloud metadata, or internal domain.
 */
export function isPrivateOrBogonHost(rawHost) {
  const host = String(rawHost || '')
    .trim()
    .toLowerCase()
    .replace(/^\[|\]$/g, '')
    .replace(/\.$/, '');
  if (!host || host.length > 253 || /[\s\r\n/\\]/.test(host)) return true;

  if (
    host === 'localhost' ||
    host === '0.0.0.0' ||
    host === '::' ||
    host === '::1' ||
    host === 'metadata' ||
    host === 'metadata.google.internal' ||
    host.endsWith('.localhost') ||
    host.endsWith('.local') ||
    host.endsWith('.internal') ||
    host.endsWith('.lan') ||
    host.endsWith('.localdomain') ||
    host.endsWith('.arpa')
  ) {
    return true;
  }

  // Reject obfuscated integer / hex / octal IPv4
  if (/^(?:0x[0-9a-f]+|0[0-7]+|\d+)$/i.test(host)) return true;

  // IPv4-mapped IPv6
  const mappedMatch = /^::ffff:(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})$/.exec(host);
  const candidateIpv4 = mappedMatch ? mappedMatch[1] : host;

  const ipv4Match = IPV4_REGEX.exec(candidateIpv4);
  if (ipv4Match) {
    const octets = ipv4Match.slice(1).map((n) => Number(n));
    if (octets.some((o) => !Number.isInteger(o) || o < 0 || o > 255)) return true;
    const [a, b, c] = octets;
    if (a === 0 || a === 10 || a === 127) return true; // Current network, RFC1918, Loopback
    if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT 100.64.0.0/10
    if (a === 169 && b === 254) return true; // Link-local / Metadata
    if (a === 172 && b >= 16 && b <= 31) return true; // RFC1918
    if (a === 192 && b === 0 && c === 0) return true; // IETF Protocol Assignments
    if (a === 192 && b === 0 && c === 2) return true; // TEST-NET-1
    if (a === 192 && b === 168) return true; // RFC1918
    if (a === 198 && (b === 18 || b === 19)) return true; // Benchmarking RFC 2544
    if (a === 198 && b === 51 && c === 100) return true; // TEST-NET-2 (allow if domain not used, block bogon in prod)
    if (a === 203 && b === 0 && c === 113) return true; // TEST-NET-3
    if (a >= 224) return true; // Multicast & Reserved
    return false;
  }

  if (host.includes(':')) {
    if (
      host === '::' ||
      host === '::1' ||
      /^0*:0*:0*:0*:0*:0*:0*:[01]$/.test(host) ||
      host.startsWith('fc') ||
      host.startsWith('fd') ||
      host.startsWith('fe8') ||
      host.startsWith('fe9') ||
      host.startsWith('fea') ||
      host.startsWith('feb') ||
      host.startsWith('ff') ||
      host.startsWith('::ffff:') ||
      host.startsWith('2001:db8:')
    ) {
      return true;
    }
    return false;
  }

  // Must at least look like a domain name with a dot
  return !host.includes('.');
}

export function validateExternalFeedUrl(rawUrl) {
  const cleaned = String(rawUrl || '').trim();
  if (!cleaned || cleaned.length > 2048 || /[\s\r\n]/.test(cleaned)) return null;
  let parsed;
  try {
    parsed = new URL(cleaned);
  } catch {
    return null;
  }
  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') return null;
  if (isPrivateOrBogonHost(parsed.hostname)) return null;
  return parsed.toString();
}

export function normalizeProtocol(raw) {
  const clean = String(raw || '').trim().toLowerCase();
  if (clean === 'hy2' || clean === 'hysteria2') return 'hysteria2';
  if (HARVEST_ALLOWED_PROTOCOLS.has(clean)) return clean;
  return null;
}

function isValidSniValue(rawSni) {
  const clean = String(rawSni || '').trim().replace(/^\[|\]$/g, '').replace(/\.$/, '');
  if (!clean || clean.length > 253) return false;
  if (IPV4_REGEX.test(clean) || clean.includes(':')) return false;
  if (isPrivateOrBogonHost(clean)) return false;
  return VALID_DOMAIN_REGEX.test(clean);
}

function safeDecodeURIComponent(value) {
  try {
    return decodeURIComponent(String(value || '').replace(/\+/g, ' '));
  } catch {
    return String(value || '');
  }
}

function decodeBase64Flexible(input) {
  const clean = String(input || '')
    .trim()
    .replace(/-/g, '+')
    .replace(/_/g, '/')
    .replace(/\s+/g, '');
  if (!clean) return '';
  const padLen = (4 - (clean.length % 4)) % 4;
  return Buffer.from(clean + '='.repeat(padLen), 'base64').toString('utf8');
}

function stripRawUriFragment(rawUri) {
  const idx = rawUri.indexOf('#');
  return idx === -1 ? rawUri : rawUri.slice(0, idx);
}

/**
 * Extracts normalized `(protocol, server, port, secret, sni, path)` deduplication tuple.
 */
export function buildDedupComponents(outbound) {
  const protocol = String(outbound.type || '').trim().toLowerCase();
  const server = String(outbound.server || '').trim().toLowerCase();
  const port = Number(outbound.server_port || 0);
  const secret = String(outbound.uuid || outbound.password || '').trim();
  const sni = String(outbound.tls?.server_name || '').trim().toLowerCase();
  const transportPath = String(
    outbound.transport?.path ||
      outbound.transport?.service_name ||
      (Array.isArray(outbound.transport?.host) ? outbound.transport.host[0] : '') ||
      ''
  ).trim();

  return {
    protocol,
    server,
    port,
    secret,
    sni,
    path: transportPath,
  };
}

export function buildDedupKey(outbound) {
  const c = buildDedupComponents(outbound);
  return `${c.protocol}\0${c.server}\0${c.port}\0${c.secret}\0${c.sni}\0${c.path}`;
}

export function computeStrictFingerprint(outbound) {
  return crypto.createHash('sha256').update(buildDedupKey(outbound)).digest('hex');
}

/**
 * Validates a normalized sing-box outbound strictly against security & structural rules.
 * Drops private/bogon IPs, invalid ports, missing credentials, weak encryption,
 * and missing SNI on TLS/Reality.
 */
export function validateAndNormalizeOutbound(rawObj, options = {}) {
  const allowTestNet = Boolean(options.allowTestNet);
  if (!rawObj || typeof rawObj !== 'object' || Array.isArray(rawObj)) {
    return { ok: false, reason: 'invalid_object' };
  }

  const proto = normalizeProtocol(rawObj.type);
  if (!proto) {
    return { ok: false, reason: 'unsupported_protocol' };
  }

  const server = String(rawObj.server || '')
    .trim()
    .replace(/^\[|\]$/g, '');
  let port = Number(rawObj.server_port);
  if (
    (!rawObj.server_port || !Number.isInteger(port)) &&
    proto === 'hysteria2' &&
    Array.isArray(rawObj.server_ports) &&
    rawObj.server_ports.length > 0
  ) {
    const firstRange = String(rawObj.server_ports[0] || '').trim();
    const portMatch = /^(\d{1,5})(?:[:-]\d{1,5})?$/.exec(firstRange);
    if (portMatch) {
      port = Number(portMatch[1]);
    }
  }
  if (!server || !Number.isInteger(port) || port < 1 || port > 65535) {
    return { ok: false, reason: 'invalid_server_or_port' };
  }
  if (!allowTestNet && isPrivateOrBogonHost(server)) {
    return { ok: false, reason: 'private_or_bogon_host' };
  }

  const outbound = {
    ...rawObj,
    type: proto,
    tag: String(rawObj.tag || `${proto}-${server}`).trim().slice(0, 96) || `${proto}-${server}`,
    server,
    server_port: port,
  };
  if (outbound.server_ports !== undefined) {
    delete outbound.server_ports;
  }

  // Credentials & protocol-level encryption validation
  if (proto === 'vless') {
    const uuid = String(rawObj.uuid || '').trim();
    if (!uuid || uuid.length < 8 || /[\s\r\n\x00-\x1f]/.test(uuid)) {
      return { ok: false, reason: 'missing_uuid' };
    }
    outbound.uuid = uuid;
    if (rawObj.encryption && String(rawObj.encryption).trim().toLowerCase() !== 'none') {
      const enc = String(rawObj.encryption).trim().toLowerCase();
      if (WEAK_CIPHERS.has(enc)) return { ok: false, reason: 'weak_encryption' };
    }
    delete outbound.encryption;
  } else if (proto === 'vmess') {
    const uuid = String(rawObj.uuid || '').trim();
    if (!uuid || uuid.length < 8 || /[\s\r\n\x00-\x1f]/.test(uuid)) {
      return { ok: false, reason: 'missing_uuid' };
    }
    outbound.uuid = uuid;
    const scy = String(rawObj.security || 'auto').trim().toLowerCase();
    if (WEAK_CIPHERS.has(scy) || !ALLOWED_VMESS_CIPHERS.has(scy)) {
      return { ok: false, reason: 'weak_vmess_cipher' };
    }
    outbound.security = scy;
    outbound.alter_id = Number.isInteger(Number(rawObj.alter_id)) ? Number(rawObj.alter_id) : 0;
  } else if (proto === 'trojan') {
    const pw = String(rawObj.password || '').trim();
    if (!pw || /[\r\n\x00-\x1f]/.test(pw)) return { ok: false, reason: 'missing_password' };
    outbound.password = pw;
  } else if (proto === 'hysteria2') {
    const pw = String(rawObj.password || '').trim();
    if (!pw || /[\r\n\x00-\x1f]/.test(pw)) return { ok: false, reason: 'missing_password' };
    outbound.password = pw;
  } else if (proto === 'tuic') {
    const uuid = String(rawObj.uuid || '').trim();
    const pw = String(rawObj.password || '').trim();
    if (
      !uuid ||
      !pw ||
      /[\s\r\n\x00-\x1f]/.test(uuid) ||
      /[\r\n\x00-\x1f]/.test(pw)
    ) {
      return { ok: false, reason: 'missing_tuic_credentials' };
    }
    outbound.uuid = uuid;
    outbound.password = pw;
  }

  // TLS & Reality verification (require TLS/Reality & valid SNI on all protocols; discard legacy unencrypted configs)
  const tlsRaw = rawObj.tls && typeof rawObj.tls === 'object' && !Array.isArray(rawObj.tls) ? rawObj.tls : null;
  const tlsEnabled = Boolean(tlsRaw?.enabled);

  if (!tlsEnabled) {
    return { ok: false, reason: 'missing_tls_transport_security' };
  }

  const sni = String(tlsRaw.server_name || '').trim();
  if (!sni || !isValidSniValue(sni)) {
    return { ok: false, reason: 'missing_or_invalid_sni' };
  }

  if (tlsRaw.reality && typeof tlsRaw.reality === 'object' && tlsRaw.reality.enabled) {
    const pbk = String(tlsRaw.reality.public_key || '').trim();
    if (!pbk || !REALITY_PBK_REGEX.test(pbk)) {
      return { ok: false, reason: 'missing_or_invalid_reality_pbk' };
    }
    if (!tlsRaw.utls || !tlsRaw.utls.enabled) {
      outbound.tls = {
        ...tlsRaw,
        utls: { enabled: true, fingerprint: 'chrome' },
      };
    }
  }

  // Transport validation
  if (rawObj.transport && typeof rawObj.transport === 'object' && !Array.isArray(rawObj.transport)) {
    const trType = String(rawObj.transport.type || '').trim().toLowerCase();
    if (trType && trType !== 'tcp' && !HARVEST_ALLOWED_TRANSPORTS.has(trType)) {
      return { ok: false, reason: `unsupported_transport:${trType}` };
    }
    if (trType === 'ws' || trType === 'httpupgrade') {
      const hostHdr = rawObj.transport.headers?.Host ?? rawObj.transport.headers?.host;
      if (hostHdr !== undefined && String(hostHdr).trim() !== '' && !isValidSniValue(hostHdr)) {
        return { ok: false, reason: 'invalid_transport_host_header' };
      }
    } else if (trType === 'http') {
      const hosts = Array.isArray(rawObj.transport.host)
        ? rawObj.transport.host
        : rawObj.transport.host
          ? [rawObj.transport.host]
          : [];
      for (const h of hosts) {
        if (!isValidSniValue(h)) {
          return { ok: false, reason: 'invalid_transport_host_header' };
        }
      }
    }
  }

  return { ok: true, outbound };
}

/**
 * Parses a single proxy URI (`vless://`, `vmess://`, `trojan://`, `hy2://`, `hysteria2://`, `tuic://`).
 */
export function parseProxyUri(rawUri, options = {}) {
  const trimmed = String(rawUri || '').trim();
  if (!trimmed) return { ok: false, reason: 'empty_uri' };

  if (trimmed.startsWith('{') && trimmed.endsWith('}')) {
    try {
      const parsed = JSON.parse(trimmed);
      const res = validateAndNormalizeOutbound(parsed, options);
      return res.ok ? { ...res, rawLink: trimmed } : res;
    } catch {
      return { ok: false, reason: 'malformed_json_line' };
    }
  }

  if (/^vmess:\/\//i.test(trimmed)) {
    try {
      const payload = trimmed.slice('vmess://'.length).trim();
      const json = JSON.parse(decodeBase64Flexible(payload));
      const server = String(json.add || '').trim();
      const port = Number(json.port);
      const uuid = String(json.id || '').trim();
      if (!server || !uuid || !Number.isInteger(port)) {
        return { ok: false, reason: 'malformed_vmess' };
      }

      const tlsFlag = String(json.tls || '').trim().toLowerCase();
      const explicitSni = String(json.sni || json.host || '').trim();
      const ob = {
        type: 'vmess',
        tag: String(json.ps || `vmess-${server}`).trim(),
        server,
        server_port: port,
        uuid,
        alter_id: Number.isInteger(Number(json.aid)) ? Number(json.aid) : 0,
        security: String(json.scy || 'auto').trim().toLowerCase() || 'auto',
      };

      if (tlsFlag === 'tls') {
        if (!explicitSni) {
          return { ok: false, reason: 'missing_or_invalid_sni' };
        }
        ob.tls = {
          enabled: true,
          server_name: explicitSni,
          insecure: json.allowInsecure === 1 || json.allowInsecure === true,
          ...(json.fp ? { utls: { enabled: true, fingerprint: String(json.fp).trim() } } : {}),
        };
      }

      const netType = String(json.net || 'tcp').trim().toLowerCase();
      if (netType === 'ws' || netType === 'httpupgrade') {
        ob.transport = {
          type: netType,
          path: String(json.path || '/'),
          ...(json.host ? { headers: { Host: String(json.host).trim() } } : {}),
        };
      } else if (netType === 'grpc') {
        ob.transport = {
          type: 'grpc',
          service_name: String(json.path || 'grpc'),
        };
      } else if (netType === 'h2' || netType === 'http') {
        ob.transport = {
          type: 'http',
          path: String(json.path || '/'),
          ...(json.host
            ? {
                host: String(json.host)
                  .split(',')
                  .map((h) => h.trim())
                  .filter(Boolean),
              }
            : {}),
        };
      } else if (netType !== 'tcp' && netType !== 'raw' && netType !== 'none') {
        ob.transport = { type: netType };
      }

      const res = validateAndNormalizeOutbound(ob, options);
      return res.ok ? { ...res, rawLink: trimmed } : res;
    } catch {
      return { ok: false, reason: 'malformed_vmess' };
    }
  }

  const schemeMatch = /^(vless|trojan|hy2|hysteria2|tuic):\/\//i.exec(trimmed);
  if (!schemeMatch) {
    return { ok: false, reason: 'unsupported_scheme' };
  }

  const proto = normalizeProtocol(schemeMatch[1]);
  if (!proto) return { ok: false, reason: 'unsupported_scheme' };

  let url;
  try {
    url = new URL(trimmed.replace(/^[a-z0-9+.-]+:\/\//i, 'https://'));
  } catch {
    return { ok: false, reason: 'malformed_uri' };
  }

  const server = url.hostname.replace(/^\[|\]$/g, '');
  const port = Number(url.port || 443);
  const tag = url.hash ? safeDecodeURIComponent(url.hash.slice(1)) : `${proto}-${server}`;
  const params = url.searchParams;
  const security = (params.get('security') || '').trim().toLowerCase();
  const sni = (params.get('sni') || params.get('peer') || '').trim();
  const fp = (params.get('fp') || '').trim();
  const alpnRaw = (params.get('alpn') || '').trim();
  const insecure = params.get('allowInsecure') === '1' || params.get('insecure') === '1';

  const ob = {
    type: proto,
    tag,
    server,
    server_port: port,
  };

  if (proto === 'vless') {
    ob.uuid = safeDecodeURIComponent(url.username);
    const enc = (params.get('encryption') || '').trim().toLowerCase();
    if (enc) ob.encryption = enc;
    const flow = (params.get('flow') || '').trim();
    if (flow === 'xtls-rprx-vision') ob.flow = flow;
  } else if (proto === 'trojan') {
    ob.password = safeDecodeURIComponent(url.username);
  } else if (proto === 'hysteria2') {
    ob.password = safeDecodeURIComponent(url.username || url.password);
    if (params.get('obfs') === 'salamander' && params.get('obfs-password')) {
      ob.obfs = { type: 'salamander', password: params.get('obfs-password') };
    }
  } else if (proto === 'tuic') {
    ob.uuid = safeDecodeURIComponent(url.username);
    ob.password = safeDecodeURIComponent(url.password);
    ob.congestion_control = (params.get('congestion_control') || 'bbr').trim();
    ob.udp_relay_mode = (params.get('udp_relay_mode') || 'native').trim();
  }

  // Transport resolution (needed before TLS SNI fallback check)
  const rawType = (params.get('type') || params.get('net') || 'tcp').trim().toLowerCase();
  const normalizedType =
    rawType === 'h2' || rawType === 'http2' ? 'http' : rawType === 'raw' ? 'tcp' : rawType;
  const hostHdr = (params.get('host') || '').trim();

  // Strict TLS / Reality handling: require explicit SNI (allow valid host header fallback on WS/HTTPUpgrade/HTTP TLS, or valid domain fallback for non-Reality trojan/hy2/tuic)
  const usesTls =
    proto === 'hysteria2' ||
    proto === 'tuic' ||
    security === 'tls' ||
    security === 'reality' ||
    (proto === 'trojan' && security !== 'none');

  if (usesTls) {
    const firstHttpHost = hostHdr.split(',')[0]?.trim() || '';
    const canUseHostAsSni =
      (normalizedType === 'ws' || normalizedType === 'httpupgrade' || normalizedType === 'http') &&
      isValidSniValue(firstHttpHost);
    const resolvedSni =
      sni ||
      (security !== 'reality' && canUseHostAsSni ? firstHttpHost : '') ||
      (security !== 'reality' && proto !== 'vless' && isValidSniValue(server) ? server : '');
    const tlsCfg = {
      enabled: true,
      server_name: resolvedSni,
      insecure,
    };
    if (alpnRaw) {
      tlsCfg.alpn = alpnRaw
        .split(',')
        .map((a) => a.trim())
        .filter(Boolean);
    }
    if (fp) {
      tlsCfg.utls = { enabled: true, fingerprint: fp };
    }
    if (security === 'reality') {
      tlsCfg.reality = {
        enabled: true,
        public_key: (params.get('pbk') || '').trim(),
        short_id: (params.get('sid') || '').trim(),
      };
      if (!tlsCfg.utls) {
        tlsCfg.utls = { enabled: true, fingerprint: 'chrome' };
      }
    }
    ob.tls = tlsCfg;
  }

  // Transport
  if (normalizedType !== 'tcp') {
    if (!HARVEST_ALLOWED_TRANSPORTS.has(normalizedType)) {
      return { ok: false, reason: `unsupported_transport:${normalizedType}` };
    }
    if (normalizedType === 'ws' || normalizedType === 'httpupgrade') {
      ob.transport = {
        type: normalizedType,
        path: safeDecodeURIComponent(params.get('path') || '/'),
        ...(hostHdr ? { headers: { Host: hostHdr } } : {}),
      };
    } else if (normalizedType === 'grpc') {
      ob.transport = {
        type: 'grpc',
        service_name: safeDecodeURIComponent(params.get('serviceName') || params.get('path') || 'grpc'),
      };
    } else if (normalizedType === 'http') {
      const hostHdr = (params.get('host') || '').trim();
      ob.transport = {
        type: 'http',
        path: safeDecodeURIComponent(params.get('path') || '/'),
        ...(hostHdr
          ? {
              host: hostHdr
                .split(',')
                .map((h) => h.trim())
                .filter(Boolean),
            }
          : {}),
      };
    } else if (normalizedType === 'quic') {
      ob.transport = { type: 'quic' };
    }
  }

  const res = validateAndNormalizeOutbound(ob, options);
  return res.ok ? { ...res, rawLink: trimmed } : res;
}

function unquoteYamlScalar(raw) {
  const s = String(raw || '').trim();
  if ((s.startsWith('"') && s.endsWith('"')) || (s.startsWith("'") && s.endsWith("'"))) {
    return s.slice(1, -1);
  }
  return s;
}

function parseClashInlineMap(text) {
  const trimmed = String(text || '').trim();
  if (!trimmed.startsWith('{') || !trimmed.endsWith('}')) return null;
  const inner = trimmed.slice(1, -1);
  const parts = [];
  let cur = '';
  let depthBrace = 0;
  let depthBracket = 0;
  let inQuote = null;
  for (let i = 0; i < inner.length; i += 1) {
    const ch = inner[i];
    if (inQuote) {
      cur += ch;
      if (ch === '\\' && i + 1 < inner.length) {
        cur += inner[i + 1];
        i += 1;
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
    } else if (ch === ',' && depthBrace === 0 && depthBracket === 0) {
      parts.push(cur);
      cur = '';
    } else {
      cur += ch;
    }
  }
  if (cur.trim()) parts.push(cur);

  const out = {};
  for (const part of parts) {
    const colon = part.indexOf(':');
    if (colon <= 0) continue;
    const key = unquoteYamlScalar(part.slice(0, colon));
    const valRaw = part.slice(colon + 1).trim();
    if (!key) continue;
    if (valRaw.startsWith('{') && valRaw.endsWith('}')) {
      out[key] = parseClashInlineMap(valRaw) || {};
    } else if (valRaw.startsWith('[') && valRaw.endsWith(']')) {
      out[key] = valRaw
        .slice(1, -1)
        .split(',')
        .map((s) => unquoteYamlScalar(s))
        .filter(Boolean);
    } else if (valRaw === 'true') {
      out[key] = true;
    } else if (valRaw === 'false') {
      out[key] = false;
    } else if (/^-?\d+(\.\d+)?$/.test(valRaw)) {
      out[key] = Number(valRaw);
    } else {
      out[key] = unquoteYamlScalar(valRaw);
    }
  }
  return out;
}

function extractClashYamlProxies(rawYaml) {
  const lines = String(rawYaml || '').split(/\r?\n/);
  const proxies = [];
  let inProxies = false;
  let current = null;
  let currentNestedKey = null;

  const flush = () => {
    if (current && Object.keys(current).length > 0) proxies.push(current);
    current = null;
    currentNestedKey = null;
  };

  for (const rawLine of lines) {
    const stripped = rawLine.trim();
    if (!stripped || stripped.startsWith('#')) continue;
    if (/^proxies\s*:\s*$/i.test(stripped)) {
      inProxies = true;
      continue;
    }
    if (!inProxies) continue;
    if (/^[a-zA-Z0-9_-]+\s*:/.test(rawLine) && !rawLine.startsWith(' ') && !rawLine.startsWith('\t')) {
      flush();
      break;
    }
    if (/^\s*-\s*\{.*\}\s*$/.test(rawLine)) {
      flush();
      const inlineText = rawLine.replace(/^\s*-\s*/, '').trim();
      const obj = parseClashInlineMap(inlineText);
      if (obj) proxies.push(obj);
      continue;
    }
    const itemStart = /^\s*-\s+([a-zA-Z0-9_-]+)\s*:\s*(.*)$/.exec(rawLine);
    if (itemStart) {
      flush();
      current = {};
      const k = itemStart[1];
      const v = itemStart[2].trim();
      current[k] =
        v === 'true'
          ? true
          : v === 'false'
          ? false
          : /^\d+$/.test(v)
          ? Number(v)
          : unquoteYamlScalar(v);
      continue;
    }
    if (current) {
      const indentMatch = /^(\s+)([a-zA-Z0-9_-]+)\s*:\s*(.*)$/.exec(rawLine);
      if (indentMatch) {
        const indent = indentMatch[1].length;
        const k = indentMatch[2];
        const v = indentMatch[3].trim();
        if (indent <= 4) {
          if (!v) {
            currentNestedKey = k;
            current[k] = {};
          } else {
            currentNestedKey = null;
            current[k] =
              v.startsWith('{') && v.endsWith('}')
                ? parseClashInlineMap(v) || {}
                : v === 'true'
                ? true
                : v === 'false'
                ? false
                : /^\d+$/.test(v)
                ? Number(v)
                : unquoteYamlScalar(v);
          }
        } else if (currentNestedKey && typeof current[currentNestedKey] === 'object') {
          current[currentNestedKey][k] =
            v === 'true'
              ? true
              : v === 'false'
              ? false
              : /^\d+$/.test(v)
              ? Number(v)
              : unquoteYamlScalar(v);
        }
      }
    }
  }
  flush();
  return proxies;
}

function convertClashProxyToSingbox(proxy) {
  const rawType = String(proxy?.type || '').trim().toLowerCase();
  const proto = normalizeProtocol(rawType);
  if (!proto) return null;

  const server = String(proxy.server || '').trim();
  const serverPort = Number(proxy.port);
  if (!server || !Number.isInteger(serverPort)) return null;

  const ob = {
    type: proto,
    tag: String(proxy.name || `${proto}-${server}`).trim(),
    server,
    server_port: serverPort,
  };

  if (proto === 'vless' || proto === 'vmess') {
    ob.uuid = String(proxy.uuid || '').trim();
    if (proto === 'vless' && proxy.flow) ob.flow = String(proxy.flow).trim();
    if (proto === 'vmess') {
      ob.security = String(proxy.cipher || 'auto').trim().toLowerCase() || 'auto';
      ob.alter_id = Number(proxy.alterId || 0) || 0;
    }
  } else if (proto === 'trojan' || proto === 'hysteria2') {
    ob.password = String(proxy.password || '').trim();
  } else if (proto === 'tuic') {
    ob.uuid = String(proxy.uuid || '').trim();
    ob.password = String(proxy.password || '').trim();
    ob.congestion_control = String(proxy['congestion-controller'] || 'bbr').trim();
    ob.udp_relay_mode = String(proxy['udp-relay-mode'] || 'native').trim();
  }

  const tlsEnabled =
    proxy.tls === true ||
    proto === 'trojan' ||
    proto === 'hysteria2' ||
    proto === 'tuic' ||
    Boolean(proxy['reality-opts']);

  if (tlsEnabled) {
    const rawSni = String(proxy.servername || proxy.sni || '').trim();
    const resolvedSni =
      rawSni ||
      (!proxy['reality-opts'] && proto !== 'vless' && isValidSniValue(server) ? server : '');
    const tlsCfg = {
      enabled: true,
      server_name: resolvedSni,
    };
    if (proxy['skip-cert-verify'] === true) tlsCfg.insecure = true;
    if (Array.isArray(proxy.alpn) && proxy.alpn.length > 0) tlsCfg.alpn = proxy.alpn.map(String);
    if (proxy['client-fingerprint']) {
      tlsCfg.utls = { enabled: true, fingerprint: String(proxy['client-fingerprint']).trim() };
    }
    if (proxy['reality-opts'] && typeof proxy['reality-opts'] === 'object') {
      const ro = proxy['reality-opts'];
      tlsCfg.reality = {
        enabled: true,
        public_key: String(ro['public-key'] || '').trim(),
        short_id: String(ro['short-id'] || '').trim(),
      };
      if (!tlsCfg.utls) tlsCfg.utls = { enabled: true, fingerprint: 'chrome' };
    }
    ob.tls = tlsCfg;
  }

  const net = String(proxy.network || 'tcp').trim().toLowerCase();
  if (net === 'ws' || net === 'httpupgrade') {
    const wsOpts = proxy['ws-opts'] || {};
    ob.transport = {
      type: net,
      path: String(wsOpts.path || '/'),
      ...(wsOpts.headers && typeof wsOpts.headers === 'object' ? { headers: wsOpts.headers } : {}),
    };
  } else if (net === 'grpc') {
    const grOpts = proxy['grpc-opts'] || {};
    ob.transport = {
      type: 'grpc',
      service_name: String(grOpts['grpc-service-name'] || 'grpc').trim(),
    };
  } else if (net === 'h2' || net === 'http') {
    const h2Opts = proxy['h2-opts'] || {};
    ob.transport = {
      type: 'http',
      path: String(h2Opts.path || '/'),
      ...(Array.isArray(h2Opts.host) ? { host: h2Opts.host.map(String) } : {}),
    };
  } else if (net && net !== 'tcp' && net !== 'raw') {
    ob.transport = { type: net };
  }

  return ob;
}

function buildCanonicalUriFromOutbound(outbound) {
  const tag = encodeURIComponent(outbound.tag || `${outbound.type}-${outbound.server}`);
  if (outbound.type === 'vmess') {
    const payload = {
      v: '2',
      ps: outbound.tag || `vmess-${outbound.server}`,
      add: outbound.server,
      port: outbound.server_port,
      id: outbound.uuid,
      aid: outbound.alter_id ?? 0,
      scy: outbound.security || 'auto',
      net: outbound.transport?.type || 'tcp',
      type: 'none',
      host:
        outbound.transport?.headers?.Host ||
        (Array.isArray(outbound.transport?.host) ? outbound.transport.host[0] : '') ||
        '',
      path: outbound.transport?.path || outbound.transport?.service_name || '',
      tls: outbound.tls?.enabled ? 'tls' : '',
      sni: outbound.tls?.server_name || '',
      fp: outbound.tls?.utls?.fingerprint || '',
    };
    return `vmess://${Buffer.from(JSON.stringify(payload), 'utf8').toString('base64')}`;
  }

  const params = new URLSearchParams();
  if (outbound.tls?.enabled) {
    params.set('security', outbound.tls.reality?.enabled ? 'reality' : 'tls');
    if (outbound.tls.server_name) params.set('sni', outbound.tls.server_name);
    if (outbound.tls.utls?.fingerprint) params.set('fp', outbound.tls.utls.fingerprint);
    if (Array.isArray(outbound.tls.alpn) && outbound.tls.alpn.length > 0) {
      params.set('alpn', outbound.tls.alpn.join(','));
    }
    if (outbound.tls.insecure) params.set('allowInsecure', '1');
    if (outbound.tls.reality?.enabled) {
      params.set('pbk', outbound.tls.reality.public_key || '');
      if (outbound.tls.reality.short_id) params.set('sid', outbound.tls.reality.short_id);
    }
  }
  if (outbound.flow) params.set('flow', outbound.flow);
  if (outbound.transport?.type) {
    params.set('type', outbound.transport.type);
    if (outbound.transport.path) params.set('path', outbound.transport.path);
    if (outbound.transport.service_name) params.set('serviceName', outbound.transport.service_name);
    const host =
      outbound.transport.headers?.Host ||
      (Array.isArray(outbound.transport.host) ? outbound.transport.host.join(',') : '');
    if (host) params.set('host', host);
  }
  if (outbound.type === 'hysteria2' && outbound.obfs?.type === 'salamander' && outbound.obfs.password) {
    params.set('obfs', 'salamander');
    params.set('obfs-password', outbound.obfs.password);
  }
  if (outbound.type === 'tuic') {
    if (outbound.congestion_control) params.set('congestion_control', outbound.congestion_control);
    if (outbound.udp_relay_mode) params.set('udp_relay_mode', outbound.udp_relay_mode);
  }

  const hostFmt = outbound.server.includes(':') ? `[${outbound.server}]` : outbound.server;
  const auth =
    outbound.type === 'tuic'
      ? `${encodeURIComponent(outbound.uuid || '')}:${encodeURIComponent(outbound.password || '')}`
      : encodeURIComponent(outbound.uuid || outbound.password || '');
  const qs = params.toString();
  return `${outbound.type}://${auth}@${hostFmt}:${outbound.server_port}${qs ? `?${qs}` : ''}#${tag}`;
}

/**
 * Multi-format feed parser supporting plain-text URI lists, Base64 subscriptions,
 * Clash YAML `proxies:`, and sing-box JSON configs.
 */
export function parseFeedPayload(rawBody, options = {}) {
  const trimmed = String(rawBody || '').replace(/^\uFEFF/, '').trim();
  const dropped = {};
  const recordDrop = (reason) => {
    dropped[reason] = (dropped[reason] || 0) + 1;
  };

  if (!trimmed) {
    return { items: [], detectedFormat: 'empty', dropped };
  }

  const collectFromJson = (parsedJson) => {
    const items = [];
    let rawList = [];
    if (Array.isArray(parsedJson)) {
      rawList = parsedJson;
    } else if (parsedJson && typeof parsedJson === 'object') {
      if (Array.isArray(parsedJson.outbounds)) {
        rawList = parsedJson.outbounds;
      } else if (Array.isArray(parsedJson.proxies)) {
        rawList = parsedJson.proxies;
      } else {
        rawList = [parsedJson];
      }
    }

    for (const entry of rawList) {
      if (!entry || typeof entry !== 'object' || Array.isArray(entry)) continue;
      const candidateObj =
        entry.port && !entry.server_port && entry.name ? convertClashProxyToSingbox(entry) : entry;
      if (!candidateObj) {
        recordDrop('unsupported_protocol');
        continue;
      }
      const res = validateAndNormalizeOutbound(candidateObj, options);
      if (!res.ok) {
        recordDrop(res.reason);
        continue;
      }
      items.push({
        outbound: res.outbound,
        raw_link: buildCanonicalUriFromOutbound(res.outbound),
      });
    }

    return { items, detectedFormat: 'singbox_json', dropped };
  };

  // 1. JSON
  if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
    try {
      return collectFromJson(JSON.parse(trimmed));
    } catch {
      // Fall through to text / base64
    }
  }

  // 2. Clash YAML
  if (/^proxies\s*:/m.test(trimmed)) {
    const items = [];
    for (const proxy of extractClashYamlProxies(trimmed)) {
      const converted = convertClashProxyToSingbox(proxy);
      if (!converted) {
        recordDrop('unsupported_protocol');
        continue;
      }
      const res = validateAndNormalizeOutbound(converted, options);
      if (!res.ok) {
        recordDrop(res.reason);
        continue;
      }
      items.push({
        outbound: res.outbound,
        raw_link: buildCanonicalUriFromOutbound(res.outbound),
      });
    }
    return { items, detectedFormat: 'clash_yaml', dropped };
  }

  // 3. Base64 decode attempt if no URI scheme visible
  let working = trimmed;
  let wasBase64 = false;
  if (!/^(vless|vmess|trojan|hy2|hysteria2|tuic):\/\//im.test(working)) {
    const compact = working.replace(/\s+/g, '');
    if (/^[A-Za-z0-9+/_-]+=*$/.test(compact) && compact.length >= 16) {
      try {
        const decoded = decodeBase64Flexible(compact).trim();
        if (decoded && decoded !== working) {
          if (decoded.startsWith('{') || decoded.startsWith('[')) {
            try {
              const jsonRes = collectFromJson(JSON.parse(decoded));
              return { ...jsonRes, detectedFormat: 'base64_singbox_json' };
            } catch {
              // Fall through
            }
          }
          if (/^proxies\s*:/m.test(decoded)) {
            const items = [];
            for (const proxy of extractClashYamlProxies(decoded)) {
              const converted = convertClashProxyToSingbox(proxy);
              if (!converted) {
                recordDrop('unsupported_protocol');
                continue;
              }
              const res = validateAndNormalizeOutbound(converted, options);
              if (!res.ok) {
                recordDrop(res.reason);
                continue;
              }
              items.push({
                outbound: res.outbound,
                raw_link: buildCanonicalUriFromOutbound(res.outbound),
              });
            }
            return { items, detectedFormat: 'base64_clash_yaml', dropped };
          }
          if (/:\/\//.test(decoded)) {
            working = decoded;
            wasBase64 = true;
          }
        }
      } catch {
        // Ignore malformed Base64
      }
    }
  }

  // 4. Plain-text URI list
  const lines = working
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line.length > 0 && !line.startsWith('#') && !line.startsWith('//'));

  const items = [];
  for (const line of lines) {
    const res = parseProxyUri(line, options);
    if (!res.ok) {
      recordDrop(res.reason);
      continue;
    }
    items.push({
      outbound: res.outbound,
      raw_link: stripRawUriFragment(res.rawLink) === res.rawLink ? res.rawLink : line,
    });
  }

  return {
    items,
    detectedFormat: wasBase64 ? 'base64_uri_list' : 'plain_uri_list',
    dropped,
  };
}

/**
 * Computes deterministic pre-filter priority score so high-priority feeds (`priority: 1`)
 * and modern anti-censorship transports (VLESS-Reality, Hysteria2, TUIC, VLESS WS/gRPC/TLS, Trojan)
 * enter the deep sing-box stress test before fallback entries.
 */
export function scoreCandidatePriority(entry) {
  const ob = entry?.outbound;
  if (!ob) return 0;
  const sourcePriorityRaw = Number(entry.source_priority);
  const sourcePriority =
    Number.isFinite(sourcePriorityRaw) && sourcePriorityRaw >= 1 ? Math.floor(sourcePriorityRaw) : 2;
  const sourceTierBonus =
    sourcePriority === 1 ? 10_000 : Math.max(0, 6_000 - (sourcePriority - 1) * 1_000);

  const proto = String(ob.type || '').trim().toLowerCase();
  const transport = String(ob.transport?.type || 'tcp').trim().toLowerCase();
  const hasReality = Boolean(ob.tls?.reality?.enabled);

  let protocolScore = 100;
  if (proto === 'vless' && hasReality) {
    protocolScore = 600;
  } else if (proto === 'hysteria2') {
    protocolScore = 500;
  } else if (proto === 'tuic') {
    protocolScore = 450;
  } else if (proto === 'vless' && (transport === 'grpc' || transport === 'ws' || transport === 'httpupgrade' || transport === 'http')) {
    protocolScore = 400;
  } else if (proto === 'vless') {
    protocolScore = 350;
  } else if (proto === 'trojan') {
    protocolScore = 300;
  } else if (proto === 'vmess') {
    protocolScore = 200;
  }

  return sourceTierBonus + protocolScore;
}

/**
 * Sorts unique candidates by priority score (preserving feed order on ties)
 * and caps the pool to `maxCandidates` (default 350).
 */
export function prioritizeAndCapCandidates(entries, maxCandidates = DEFAULT_MAX_CANDIDATES) {
  const limit = Number.isFinite(Number(maxCandidates)) && Number(maxCandidates) > 0
    ? Math.floor(Number(maxCandidates))
    : DEFAULT_MAX_CANDIDATES;

  const indexed = (Array.isArray(entries) ? entries : [])
    .filter((entry) => entry && entry.outbound)
    .map((entry, idx) => ({
      entry: {
        ...entry,
        priority_score: scoreCandidatePriority(entry),
      },
      idx,
    }));

  indexed.sort((a, b) => {
    if (b.entry.priority_score !== a.entry.priority_score) {
      return b.entry.priority_score - a.entry.priority_score;
    }
    return a.idx - b.idx;
  });

  return indexed.slice(0, limit).map((item) => item.entry);
}

/**
 * Strictly deduplicates candidate nodes by `(protocol, server, port, uuid/password, sni, path)`.
 * Retains the highest-priority source attribution if duplicates appear across feeds.
 */
export function deduplicateNodes(entries) {
  const seen = new Map();
  let duplicateCount = 0;

  for (const entry of entries) {
    if (!entry || !entry.outbound) continue;
    const key = buildDedupKey(entry.outbound);
    const existing = seen.get(key);
    if (existing) {
      duplicateCount += 1;
      const incomingPriority = Number(entry.source_priority ?? 99);
      const existingPriority = Number(existing.source_priority ?? 99);
      if (incomingPriority < existingPriority) {
        seen.set(key, {
          ...existing,
          source_id: entry.source_id || existing.source_id,
          source_priority: entry.source_priority,
        });
      }
      continue;
    }
    const fp = computeStrictFingerprint(entry.outbound);
    seen.set(key, {
      ...entry,
      dedup_key: key,
      fingerprint_sha256: fp,
    });
  }

  return {
    unique: Array.from(seen.values()),
    duplicateCount,
  };
}

async function fetchFeedText(url, timeoutMs, maxBodyBytes, fetchImpl = fetch) {
  const safeUrl = validateExternalFeedUrl(url);
  if (!safeUrl) {
    return { ok: false, error: 'blocked_or_invalid_url', body: '' };
  }

  try {
    const res = await fetchImpl(safeUrl, {
      method: 'GET',
      redirect: 'follow',
      headers: {
        'User-Agent': 'sing-box/1.14.0 (SentraNodeHarvester/1.0)',
        Accept: 'text/plain, application/json, application/yaml, */*',
      },
      signal: AbortSignal.timeout(timeoutMs),
    });
    if (!res.ok) {
      return { ok: false, error: `http_${res.status}`, body: '' };
    }
    const text = await res.text();
    if (Buffer.byteLength(text, 'utf8') > maxBodyBytes) {
      return {
        ok: true,
        truncated: true,
        body: Buffer.from(text, 'utf8').subarray(0, maxBodyBytes).toString('utf8'),
      };
    }
    return { ok: true, truncated: false, body: text };
  } catch (err) {
    return {
      ok: false,
      error: err instanceof Error ? err.message : String(err),
      body: '',
    };
  }
}

async function mapWithConcurrency(items, concurrency, workerFn) {
  const results = new Array(items.length);
  let nextIdx = 0;
  const workerCount = Math.max(1, Math.min(concurrency, items.length));

  await Promise.all(
    Array.from({ length: workerCount }, async () => {
      while (nextIdx < items.length) {
        const currentIdx = nextIdx;
        nextIdx += 1;
        results[currentIdx] = await workerFn(items[currentIdx], currentIdx);
      }
    })
  );

  return results;
}

export async function harvestNodes(options = {}) {
  const sourcesPath =
    options.sourcesPath ||
    process.env.HARVESTER_SOURCES_FILE ||
    path.join(__dirname, 'sources.json');
  const fetchImpl = options.fetchImpl || fetch;

  const rawCfg = JSON.parse(await fs.readFile(sourcesPath, 'utf8'));
  const defaults = rawCfg.defaults || {};
  const timeoutMs = Number(options.timeoutMs || defaults.timeoutMs || DEFAULT_TIMEOUT_MS);
  const maxBodyBytes = Number(options.maxBodyBytes || defaults.maxBodyBytes || DEFAULT_MAX_BODY_BYTES);
  const maxCandidates = Number(
    options.maxCandidates ??
      process.env.HARVESTER_MAX_CANDIDATES ??
      defaults.maxCandidates ??
      DEFAULT_MAX_CANDIDATES
  );
  const concurrency = Number(options.concurrency ?? DEFAULT_FETCH_CONCURRENCY);

  const sources = (Array.isArray(rawCfg.sources) ? rawCfg.sources : [])
    .filter((s) => s && s.enabled !== false)
    .map((s, idx) => ({
      ...s,
      priority: Number.isFinite(Number(s.priority)) && Number(s.priority) >= 1 ? Math.floor(Number(s.priority)) : 2,
      _order: idx,
    }))
    .sort((a, b) => (a.priority !== b.priority ? a.priority - b.priority : a._order - b._order));

  const perSourceResults = await mapWithConcurrency(sources, concurrency, async (src) => {
    const sourceId = src.id || src.name || src.url;
    const sourceName = src.name || sourceId;
    const limit = Number(src.max_nodes || defaults.maxNodesPerSource || DEFAULT_MAX_NODES_PER_SOURCE);

    try {
      const fetched = await fetchFeedText(src.url, timeoutMs, maxBodyBytes, fetchImpl);
      if (!fetched.ok) {
        console.warn(
          `[Harvester Stage 1] Warning: source "${sourceId}" fetch failed (${fetched.error}); continuing with remaining sources.`
        );
        return {
          items: [],
          dropped: {},
          stat: {
            id: sourceId,
            name: sourceName,
            priority: src.priority,
            url: src.url,
            ok: false,
            error: fetched.error,
            parsed: 0,
            total_in_feed: 0,
            unique_contributed: 0,
          },
        };
      }

      const parsed = parseFeedPayload(fetched.body, {
        allowTestNet: options.allowTestNet,
        formatHint: src.format,
      });

      const sliced = parsed.items.slice(0, limit).map((item) => ({
        ...item,
        source_id: sourceId,
        source_priority: src.priority,
      }));

      if (sliced.length === 0) {
        console.warn(
          `[Harvester Stage 1] Warning: source "${sourceId}" returned 0 valid nodes (format: ${parsed.detectedFormat}).`
        );
      }

      return {
        items: sliced,
        dropped: parsed.dropped,
        stat: {
          id: sourceId,
          name: sourceName,
          priority: src.priority,
          url: src.url,
          ok: true,
          format: parsed.detectedFormat,
          parsed: sliced.length,
          total_in_feed: parsed.items.length,
          unique_contributed: 0,
        },
      };
    } catch (err) {
      const errMsg = err instanceof Error ? err.message : String(err);
      console.warn(
        `[Harvester Stage 1] Warning: source "${sourceId}" threw unexpected error (${errMsg}); continuing with remaining sources.`
      );
      return {
        items: [],
        dropped: {},
        stat: {
          id: sourceId,
          name: sourceName,
          priority: src.priority,
          url: src.url,
          ok: false,
          error: errMsg,
          parsed: 0,
          total_in_feed: 0,
          unique_contributed: 0,
        },
      };
    }
  });

  const allParsed = [];
  const sourceStats = [];
  const dropReasons = {};

  for (const res of perSourceResults) {
    allParsed.push(...res.items);
    sourceStats.push(res.stat);
    for (const [reason, count] of Object.entries(res.dropped)) {
      dropReasons[reason] = (dropReasons[reason] || 0) + count;
    }
  }

  const { unique, duplicateCount } = deduplicateNodes(allParsed);
  const selectedCandidates = prioritizeAndCapCandidates(unique, maxCandidates);
  const cappedCount = Math.max(0, unique.length - selectedCandidates.length);

  const selectedPerSource = new Map();
  const dedupPerSource = new Map();
  const protocolBreakdown = {};

  for (const item of unique) {
    dedupPerSource.set(item.source_id, (dedupPerSource.get(item.source_id) || 0) + 1);
  }
  for (const item of selectedCandidates) {
    selectedPerSource.set(item.source_id, (selectedPerSource.get(item.source_id) || 0) + 1);
    const hasReality = Boolean(item.outbound?.tls?.reality?.enabled);
    const label = item.outbound?.type === 'vless' && hasReality
      ? 'vless-reality'
      : String(item.outbound?.type || 'unknown');
    protocolBreakdown[label] = (protocolBreakdown[label] || 0) + 1;
  }

  for (const stat of sourceStats) {
    stat.unique_contributed = selectedPerSource.get(stat.id) || 0;
    stat.dedup_contributed = dedupPerSource.get(stat.id) || 0;
  }

  const zeroYieldSources = sourceStats
    .filter((s) => !s.ok || Number(s.parsed || 0) === 0)
    .map((s) => ({
      id: s.id,
      name: s.name,
      priority: s.priority,
      ok: s.ok,
      error: s.error || (s.parsed === 0 ? 'zero_valid_nodes' : undefined),
    }));

  return {
    harvested_at: new Date().toISOString(),
    sources_total: sources.length,
    sources_succeeded: sourceStats.filter((s) => s.ok).length,
    raw_parsed_count: allParsed.length,
    duplicate_count: duplicateCount,
    unique_count: unique.length,
    candidate_limit: maxCandidates,
    capped_count: cappedCount,
    protocol_breakdown: protocolBreakdown,
    drop_reasons: dropReasons,
    source_stats: sourceStats,
    zero_yield_sources: zeroYieldSources,
    candidates: selectedCandidates,
  };
}

function parseCliArg(flag) {
  const idx = process.argv.indexOf(flag);
  if (idx !== -1 && process.argv[idx + 1]) return process.argv[idx + 1];
  return null;
}

async function main() {
  const outPath =
    parseCliArg('--out') ||
    process.env.HARVESTER_CANDIDATES_FILE ||
    path.join(__dirname, 'candidates.json');
  const sourcesPath = parseCliArg('--sources') || process.env.HARVESTER_SOURCES_FILE || undefined;

  const result = await harvestNodes({ sourcesPath });
  await fs.writeFile(outPath, JSON.stringify(result, null, 2), 'utf8');

  console.log(
    `[Harvester Stage 1] Sources: ${result.sources_succeeded}/${result.sources_total} | ` +
      `Parsed: ${result.raw_parsed_count} | Duplicates removed: ${result.duplicate_count} | ` +
      `Selected top ${result.candidates.length}/${result.unique_count} candidates (cap: ${result.candidate_limit})`
  );
  if (result.zero_yield_sources.length > 0) {
    console.warn(
      `[Harvester Stage 1] Zero-yield repositories (${result.zero_yield_sources.length}): ${result.zero_yield_sources.map((z) => z.id).join(', ')}`
    );
  }
  console.log(`[Harvester Stage 1] Output written to ${outPath}`);
}

const isDirectExecution =
  typeof process.argv[1] === 'string' &&
  import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href;

if (isDirectExecution) {
  main().catch((err) => {
    console.error('[Harvester Stage 1] Fatal error:', err);
    process.exitCode = 1;
  });
}
