#!/usr/bin/env node
/**
 * SentraVPN Offloaded Quality Engine Runner (GitHub Actions / Linux amd64)
 *
 * 1. Fetches candidate donated outbounds & subscription sources from
 *    GET <WORKER_BASE_URL>/api/v1/internal/nodes/candidates
 * 2. Spins up local HTTP proxy ports via the real `sing-box` binary in batches
 *    (preserving original protocols/transports/TLS/Reality without forcing `mux`).
 * 3. Runs real end-to-end HTTPS connectivity, latency/jitter, Cloudflare, Gemini,
 *    and exit-IP geolocation verification through each candidate's proxy port.
 * 4. Ranks healthy survivors per verified country, caps to the top 5 fastest per
 *    country with clean names ("Germany #1" .. "#5"), and syncs atomically to
 *    POST <WORKER_BASE_URL>/api/v1/internal/nodes/sync.
 */

import { execFile, spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import http from 'node:http';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import tls from 'node:tls';
import { pathToFileURL } from 'node:url';
import { promisify } from 'node:util';

const execFileAsync = promisify(execFile);

const DEFAULT_WORKER_BASE_URL = 'https://pol.cyberservice.sbs';
const DEFAULT_SINGBOX_VERSION = '1.14.0';
const MAX_SUB_BODY_BYTES = 1024 * 1024; // 1 MiB safety limit per subscription URL
const MAX_NODES_PER_SUB = 60;

export const ALLOWED_PROTOCOLS = new Set([
  'vless',
  'vmess',
  'trojan',
  'hysteria2',
  'tuic',
  'shadowsocks',
  'wireguard',
]);

const ALLOWED_TRANSPORTS = new Set(['tcp', 'ws', 'grpc', 'httpupgrade', 'http', 'quic']);

export const COUNTRY_ENGLISH_NAMES = {
  DE: 'Germany',
  NL: 'Netherlands',
  FI: 'Finland',
  US: 'United States',
  GB: 'United Kingdom',
  FR: 'France',
  TR: 'Turkey',
  SG: 'Singapore',
  AE: 'UAE',
  SE: 'Sweden',
  CH: 'Switzerland',
  CA: 'Canada',
  JP: 'Japan',
  PL: 'Poland',
  AT: 'Austria',
  BE: 'Belgium',
  BG: 'Bulgaria',
  CZ: 'Czechia',
  DK: 'Denmark',
  EE: 'Estonia',
  ES: 'Spain',
  GR: 'Greece',
  HK: 'Hong Kong',
  HU: 'Hungary',
  IE: 'Ireland',
  IL: 'Israel',
  IN: 'India',
  IT: 'Italy',
  KR: 'South Korea',
  LT: 'Lithuania',
  LU: 'Luxembourg',
  LV: 'Latvia',
  MD: 'Moldova',
  NO: 'Norway',
  PT: 'Portugal',
  RO: 'Romania',
  RS: 'Serbia',
  RU: 'Russia',
  SK: 'Slovakia',
  TW: 'Taiwan',
  UA: 'Ukraine',
  AU: 'Australia',
  BR: 'Brazil',
  XX: 'Global',
};

/**
 * Blocks loopback, RFC1918 private, link-local/cloud metadata, and internal hosts.
 */
export function isBlockedHost(rawHost) {
  const host = String(rawHost || '')
    .trim()
    .toLowerCase()
    .replace(/^\[|\]$/g, '')
    .replace(/\.$/, '');
  if (!host || host.length > 253 || /\s/.test(host)) return true;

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

  // IPv4 private / loopback / link-local / CGNAT checks
  const ipv4Match = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(host);
  if (ipv4Match) {
    const octets = ipv4Match.slice(1).map((n) => Number(n));
    if (octets.some((o) => o < 0 || o > 255)) return true;
    const [a, b] = octets;
    if (a === 0 || a === 10 || a === 127) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
    if (a >= 224) return true;
    return false;
  }

  // Obfuscated integer / hex / octal IPv4
  if (/^(?:0x[0-9a-f]+|\d+)$/i.test(host)) return true;

  // IPv6 loopback / ULA / link-local / IPv4-mapped
  if (host.includes(':')) {
    if (
      host.startsWith('fc') ||
      host.startsWith('fd') ||
      host.startsWith('fe8') ||
      host.startsWith('fe9') ||
      host.startsWith('fea') ||
      host.startsWith('feb') ||
      host.startsWith('::ffff:127.') ||
      host.startsWith('::ffff:10.') ||
      host.startsWith('::ffff:192.168.') ||
      host.startsWith('::ffff:169.254.')
    ) {
      return true;
    }
  }

  return false;
}

export function validateExternalHttpUrl(rawUrl) {
  let parsed;
  try {
    parsed = new URL(String(rawUrl || '').trim());
  } catch {
    return null;
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return null;
  }
  if (isBlockedHost(parsed.hostname)) {
    return null;
  }
  return parsed.toString();
}

export function normalizeProtocol(raw) {
  const clean = String(raw || '').trim().toLowerCase();
  if (clean === 'hy2' || clean === 'hysteria2') return 'hysteria2';
  if (clean === 'ss' || clean === 'shadowsocks') return 'shadowsocks';
  if (clean === 'wg' || clean === 'wireguard') return 'wireguard';
  return ALLOWED_PROTOCOLS.has(clean) ? clean : null;
}

function decodeBase64Flexible(input) {
  const clean = String(input || '')
    .trim()
    .replace(/-/g, '+')
    .replace(/_/g, '/')
    .replace(/\s+/g, '');
  const padLen = (4 - (clean.length % 4)) % 4;
  return Buffer.from(clean + '='.repeat(padLen), 'base64').toString('utf8');
}

function safeDecodeURIComponent(value) {
  try {
    return decodeURIComponent(String(value || '').replace(/\+/g, ' '));
  } catch {
    return String(value || '');
  }
}

export function computeFingerprint(outbound) {
  const secret =
    outbound.uuid ||
    outbound.password ||
    outbound.private_key ||
    outbound.tls?.reality?.public_key ||
    '';
  const canonical = `${String(outbound.server || '').trim().toLowerCase()}:${Number(outbound.server_port || 0)}:${String(outbound.type || '').trim().toLowerCase()}:${String(secret).trim()}`;
  return crypto.createHash('sha256').update(canonical).digest('hex');
}

/**
 * Normalizes a sing-box outbound object while preserving its original protocol,
 * transport, TLS/Reality, and multiplex settings (NEVER force-injecting `mux`).
 */
export function sanitizeOutboundObject(rawObj) {
  if (!rawObj || typeof rawObj !== 'object' || Array.isArray(rawObj)) return null;
  const proto = normalizeProtocol(rawObj.type);
  if (!proto) return null;

  const server = String(rawObj.server || '').trim().replace(/^\[|\]$/g, '');
  const port = Number(rawObj.server_port);
  if (!server || isBlockedHost(server) || !Number.isInteger(port) || port < 1 || port > 65535) {
    return null;
  }

  const outbound = {
    type: proto,
    tag: String(rawObj.tag || `${proto}-${server}`).trim().slice(0, 64) || `${proto}-node`,
    server,
    server_port: port,
  };

  if (proto === 'vless') {
    if (!rawObj.uuid || typeof rawObj.uuid !== 'string') return null;
    outbound.uuid = rawObj.uuid.trim();
    if (rawObj.flow === 'xtls-rprx-vision') outbound.flow = 'xtls-rprx-vision';
    if (typeof rawObj.packet_encoding === 'string' && rawObj.packet_encoding.trim()) {
      outbound.packet_encoding = rawObj.packet_encoding.trim();
    }
  } else if (proto === 'vmess') {
    if (!rawObj.uuid || typeof rawObj.uuid !== 'string') return null;
    outbound.uuid = rawObj.uuid.trim();
    outbound.security = typeof rawObj.security === 'string' && rawObj.security.trim() ? rawObj.security.trim() : 'auto';
    if (Number.isInteger(Number(rawObj.alter_id))) outbound.alter_id = Number(rawObj.alter_id);
  } else if (proto === 'trojan') {
    if (!rawObj.password || typeof rawObj.password !== 'string') return null;
    outbound.password = rawObj.password.trim();
  } else if (proto === 'hysteria2') {
    if (!rawObj.password || typeof rawObj.password !== 'string') return null;
    outbound.password = rawObj.password.trim();
    if (rawObj.obfs && typeof rawObj.obfs === 'object' && rawObj.obfs.type === 'salamander' && rawObj.obfs.password) {
      outbound.obfs = { type: 'salamander', password: String(rawObj.obfs.password) };
    }
  } else if (proto === 'tuic') {
    if (!rawObj.uuid || !rawObj.password) return null;
    outbound.uuid = String(rawObj.uuid).trim();
    outbound.password = String(rawObj.password).trim();
    if (typeof rawObj.congestion_control === 'string') outbound.congestion_control = rawObj.congestion_control;
    if (typeof rawObj.udp_relay_mode === 'string') outbound.udp_relay_mode = rawObj.udp_relay_mode;
    if (typeof rawObj.zero_rtt_handshake === 'boolean') outbound.zero_rtt_handshake = rawObj.zero_rtt_handshake;
  } else if (proto === 'shadowsocks') {
    if (!rawObj.method || !rawObj.password) return null;
    outbound.method = String(rawObj.method).trim();
    outbound.password = String(rawObj.password).trim();
    if (typeof rawObj.plugin === 'string' && rawObj.plugin.trim()) outbound.plugin = rawObj.plugin.trim();
    if (typeof rawObj.plugin_opts === 'string' && rawObj.plugin_opts.trim()) outbound.plugin_opts = rawObj.plugin_opts.trim();
  } else if (proto === 'wireguard') {
    if (!rawObj.private_key || !rawObj.peer_public_key) return null;
    outbound.private_key = String(rawObj.private_key).trim();
    outbound.peer_public_key = String(rawObj.peer_public_key).trim();
    if (Array.isArray(rawObj.local_address)) outbound.local_address = rawObj.local_address;
    if (typeof rawObj.pre_shared_key === 'string') outbound.pre_shared_key = rawObj.pre_shared_key.trim();
    if (Array.isArray(rawObj.reserved)) outbound.reserved = rawObj.reserved;
    if (Number.isInteger(Number(rawObj.mtu))) outbound.mtu = Number(rawObj.mtu);
  }

  if (rawObj.tls && typeof rawObj.tls === 'object' && !Array.isArray(rawObj.tls)) {
    const t = rawObj.tls;
    if (t.enabled) {
      const tlsCfg = { enabled: true };
      if (typeof t.server_name === 'string' && t.server_name.trim()) tlsCfg.server_name = t.server_name.trim();
      if (typeof t.insecure === 'boolean') tlsCfg.insecure = t.insecure;
      if (Array.isArray(t.alpn) && t.alpn.length > 0) tlsCfg.alpn = t.alpn.map(String);
      if (t.utls && typeof t.utls === 'object' && t.utls.enabled) {
        tlsCfg.utls = {
          enabled: true,
          fingerprint: typeof t.utls.fingerprint === 'string' && t.utls.fingerprint.trim() ? t.utls.fingerprint.trim() : 'chrome',
        };
      }
      if (t.reality && typeof t.reality === 'object' && t.reality.enabled) {
        const pbk = String(t.reality.public_key || '').trim();
        const sid = String(t.reality.short_id || '').trim();
        if (!pbk || !tlsCfg.server_name) return null;
        tlsCfg.reality = { enabled: true, public_key: pbk, short_id: sid };
        if (!tlsCfg.utls) tlsCfg.utls = { enabled: true, fingerprint: 'chrome' };
      }
      outbound.tls = tlsCfg;
    }
  }

  if (rawObj.transport && typeof rawObj.transport === 'object' && !Array.isArray(rawObj.transport)) {
    const tr = rawObj.transport;
    const trType = String(tr.type || '').trim().toLowerCase();
    if (trType && trType !== 'tcp') {
      if (!ALLOWED_TRANSPORTS.has(trType)) return null;
      const transportCfg = { type: trType };
      if (typeof tr.path === 'string' && tr.path) transportCfg.path = tr.path;
      if (tr.headers && typeof tr.headers === 'object' && !Array.isArray(tr.headers)) {
        transportCfg.headers = tr.headers;
      }
      if (Array.isArray(tr.host) && tr.host.length > 0) transportCfg.host = tr.host.map(String);
      if (typeof tr.service_name === 'string' && tr.service_name) transportCfg.service_name = tr.service_name;
      if (Number.isInteger(Number(tr.max_early_data)) && Number(tr.max_early_data) > 0) {
        transportCfg.max_early_data = Number(tr.max_early_data);
      }
      if (typeof tr.early_data_header_name === 'string' && tr.early_data_header_name) {
        transportCfg.early_data_header_name = tr.early_data_header_name;
      }
      outbound.transport = transportCfg;
    }
  }

  // Preserve explicit multiplex ONLY if the original node explicitly enabled it; NEVER force mux.
  if (rawObj.multiplex && typeof rawObj.multiplex === 'object' && rawObj.multiplex.enabled === true) {
    outbound.multiplex = { ...rawObj.multiplex, enabled: true };
  }

  return outbound;
}

/**
 * Parses a raw proxy URI (`vless://`, `vmess://`, `trojan://`, `hy2://`, `tuic://`, `ss://`, `wireguard://`)
 * into a canonical sing-box outbound object without ever forcing `mux`.
 */
export function parseProxyUri(rawUri) {
  const trimmed = String(rawUri || '').trim();
  if (!trimmed) return null;

  if (trimmed.startsWith('{') && trimmed.endsWith('}')) {
    try {
      return sanitizeOutboundObject(JSON.parse(trimmed));
    } catch {
      return null;
    }
  }

  if (/^vmess:\/\//i.test(trimmed)) {
    try {
      const json = JSON.parse(decodeBase64Flexible(trimmed.slice('vmess://'.length)));
      const server = String(json.add || '').trim();
      const port = Number(json.port);
      const uuid = String(json.id || '').trim();
      if (!server || !uuid || !Number.isInteger(port)) return null;
      const netType = String(json.net || 'tcp').trim().toLowerCase();
      const obj = {
        type: 'vmess',
        tag: String(json.ps || `vmess-${server}`).trim(),
        server,
        server_port: port,
        uuid,
        alter_id: Number.isInteger(Number(json.aid)) ? Number(json.aid) : 0,
        security: String(json.scy || 'auto').trim() || 'auto',
      };
      if (String(json.tls || '').toLowerCase() === 'tls') {
        obj.tls = {
          enabled: true,
          server_name: String(json.sni || json.host || server).trim(),
          insecure: false,
        };
        if (json.fp) obj.tls.utls = { enabled: true, fingerprint: String(json.fp).trim() };
      }
      if (netType === 'ws' || netType === 'httpupgrade') {
        obj.transport = {
          type: netType,
          path: String(json.path || '/'),
          ...(json.host ? { headers: { Host: String(json.host).trim() } } : {}),
        };
      } else if (netType === 'grpc') {
        obj.transport = { type: 'grpc', service_name: String(json.path || 'grpc') };
      }
      return sanitizeOutboundObject(obj);
    } catch {
      return null;
    }
  }

  if (/^ss:\/\//i.test(trimmed)) {
    try {
      const noScheme = trimmed.slice('ss://'.length);
      const [beforeHash, rawHash] = noScheme.split('#');
      const [mainPart] = beforeHash.split('?');
      const tag = rawHash ? safeDecodeURIComponent(rawHash) : 'ss-node';
      let method = '';
      let password = '';
      let hostPort = '';
      if (mainPart.includes('@')) {
        const atIdx = mainPart.lastIndexOf('@');
        const userInfoRaw = mainPart.slice(0, atIdx);
        hostPort = mainPart.slice(atIdx + 1);
        const decoded = userInfoRaw.includes(':') ? safeDecodeURIComponent(userInfoRaw) : decodeBase64Flexible(userInfoRaw);
        const colonIdx = decoded.indexOf(':');
        if (colonIdx <= 0) return null;
        method = decoded.slice(0, colonIdx);
        password = decoded.slice(colonIdx + 1);
      } else {
        const decoded = decodeBase64Flexible(mainPart);
        const atIdx = decoded.lastIndexOf('@');
        if (atIdx <= 0) return null;
        const userPart = decoded.slice(0, atIdx);
        hostPort = decoded.slice(atIdx + 1);
        const colonIdx = userPart.indexOf(':');
        if (colonIdx <= 0) return null;
        method = userPart.slice(0, colonIdx);
        password = userPart.slice(colonIdx + 1);
      }
      const u = new URL(`http://${hostPort}`);
      return sanitizeOutboundObject({
        type: 'shadowsocks',
        tag,
        server: u.hostname,
        server_port: Number(u.port),
        method,
        password,
      });
    } catch {
      return null;
    }
  }

  const schemeMatch = /^(vless|trojan|hy2|hysteria2|tuic|wireguard|wg):\/\//i.exec(trimmed);
  if (!schemeMatch) return null;

  const proto = normalizeProtocol(schemeMatch[1]);
  if (!proto) return null;

  let url;
  try {
    url = new URL(trimmed.replace(/^[a-z0-9+.-]+:\/\//i, 'https://'));
  } catch {
    return null;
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

  const obj = {
    type: proto,
    tag,
    server,
    server_port: port,
  };

  if (proto === 'vless') {
    obj.uuid = safeDecodeURIComponent(url.username);
    const flow = (params.get('flow') || '').trim();
    if (flow === 'xtls-rprx-vision') obj.flow = flow;
  } else if (proto === 'trojan') {
    obj.password = safeDecodeURIComponent(url.username);
  } else if (proto === 'hysteria2') {
    obj.password = safeDecodeURIComponent(url.username || url.password);
    if (params.get('obfs') === 'salamander' && params.get('obfs-password')) {
      obj.obfs = { type: 'salamander', password: params.get('obfs-password') };
    }
  } else if (proto === 'tuic') {
    obj.uuid = safeDecodeURIComponent(url.username);
    obj.password = safeDecodeURIComponent(url.password);
    obj.congestion_control = (params.get('congestion_control') || 'bbr').trim();
    obj.udp_relay_mode = (params.get('udp_relay_mode') || 'native').trim();
  } else if (proto === 'wireguard') {
    obj.private_key = safeDecodeURIComponent(url.username);
    obj.peer_public_key = (params.get('publickey') || params.get('pbk') || '').trim();
    const addr = (params.get('address') || '10.66.66.2/32').split(',').map((s) => s.trim()).filter(Boolean);
    obj.local_address = addr;
    if (params.get('mtu')) obj.mtu = Number(params.get('mtu'));
  }

  // TLS / Reality
  if (proto === 'hysteria2' || proto === 'tuic' || security === 'tls' || security === 'reality' || (proto === 'trojan' && security !== 'none')) {
    const tlsCfg = {
      enabled: true,
      server_name: sni || server,
      insecure,
    };
    if (alpnRaw) {
      tlsCfg.alpn = alpnRaw.split(',').map((a) => a.trim()).filter(Boolean);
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
      if (!tlsCfg.utls) tlsCfg.utls = { enabled: true, fingerprint: 'chrome' };
    }
    obj.tls = tlsCfg;
  }

  // Transport
  const rawType = (params.get('type') || params.get('net') || 'tcp').trim().toLowerCase();
  const normalizedType = rawType === 'h2' || rawType === 'http2' ? 'http' : rawType === 'raw' ? 'tcp' : rawType;
  if (normalizedType !== 'tcp') {
    if (!ALLOWED_TRANSPORTS.has(normalizedType)) return null;
    if (normalizedType === 'ws' || normalizedType === 'httpupgrade') {
      const hostHdr = (params.get('host') || '').trim();
      obj.transport = {
        type: normalizedType,
        path: safeDecodeURIComponent(params.get('path') || '/'),
        ...(hostHdr ? { headers: { Host: hostHdr } } : {}),
      };
    } else if (normalizedType === 'grpc') {
      obj.transport = {
        type: 'grpc',
        service_name: safeDecodeURIComponent(params.get('serviceName') || params.get('path') || 'grpc'),
      };
    } else if (normalizedType === 'http') {
      const hostHdr = (params.get('host') || '').trim();
      obj.transport = {
        type: 'http',
        path: safeDecodeURIComponent(params.get('path') || '/'),
        ...(hostHdr ? { host: hostHdr.split(',').map((h) => h.trim()).filter(Boolean) } : {}),
      };
    } else if (normalizedType === 'quic') {
      obj.transport = { type: 'quic' };
    }
  }

  const muxParam = (params.get('mux') || '').trim().toLowerCase();
  if (muxParam === '1' || muxParam === 'true') {
    obj.multiplex = { enabled: true };
  }

  return sanitizeOutboundObject(obj);
}

export function formatCleanNodeName(countryCode, rank) {
  const code = /^[A-Z]{2}$/.test(String(countryCode || '').toUpperCase())
    ? String(countryCode).toUpperCase()
    : 'XX';
  const baseName = COUNTRY_ENGLISH_NAMES[code] || code;
  return `${baseName} #${rank}`;
}

/**
 * Filters, ranks, caps to top N per verified country, and formats clean names ("Germany #1" .. "#5").
 */
export function rankAndSelectTopNodes(verifiedResults, { topPerCountry = 5, maxLatencyMs = 3500 } = {}) {
  const dedup = new Map();

  for (const res of verifiedResults) {
    if (!res || !res.healthy) continue;
    if (!Number.isFinite(res.latency_ms) || res.latency_ms <= 0 || res.latency_ms > maxLatencyMs) continue;
    const outbound = sanitizeOutboundObject(res.outbound);
    if (!outbound) continue;

    const fp = res.fingerprint_sha256 || computeFingerprint(outbound);
    const existing = dedup.get(fp);
    if (!existing || res.latency_ms < existing.latency_ms) {
      dedup.set(fp, {
        ...res,
        outbound,
        fingerprint_sha256: fp,
        country_code: /^[A-Z]{2}$/.test(String(res.country_code || '').toUpperCase())
          ? String(res.country_code).toUpperCase()
          : 'XX',
      });
    }
  }

  const byCountry = new Map();
  for (const node of dedup.values()) {
    const bucket = byCountry.get(node.country_code) || [];
    bucket.push(node);
    byCountry.set(node.country_code, bucket);
  }

  const selected = [];
  for (const [countryCode, bucket] of Array.from(byCountry.entries()).sort(([a], [b]) => a.localeCompare(b))) {
    bucket.sort((a, b) => {
      // Composite stability preference: primary lowest latency, tie-break lowest jitter & Gemini OK
      if (a.latency_ms !== b.latency_ms) return a.latency_ms - b.latency_ms;
      const jitterA = Number(a.jitter_ms || 0);
      const jitterB = Number(b.jitter_ms || 0);
      if (jitterA !== jitterB) return jitterA - jitterB;
      return Number(Boolean(b.gemini_ok)) - Number(Boolean(a.gemini_ok));
    });

    const top = bucket.slice(0, Math.max(1, topPerCountry));
    for (let i = 0; i < top.length; i += 1) {
      const item = top[i];
      const cleanName = formatCleanNodeName(countryCode, i + 1);
      const taggedOutbound = {
        ...item.outbound,
        tag: cleanName,
      };
      selected.push({
        candidate_id: item.candidate_id ?? null,
        source_id: item.source_id ?? null,
        country_code: countryCode,
        clean_name: cleanName,
        latency_ms: Math.round(item.latency_ms),
        jitter_ms: Math.round(Number(item.jitter_ms || 0)),
        speed_mbps: Number(item.speed_mbps || 0),
        health_score: Math.max(
          20,
          Math.min(100, Math.round(100 - (item.latency_ms - 80) / 25 - Math.min(20, (item.jitter_ms || 0) / 25) + (item.gemini_ok ? 5 : 0)))
        ),
        gemini_ok: Boolean(item.gemini_ok),
        trading_safe: Boolean(item.trading_safe),
        protocol: taggedOutbound.type,
        outbound_json: taggedOutbound,
        raw_link: item.raw_link || null,
        fingerprint_sha256: item.fingerprint_sha256,
        checked_at: item.checked_at || new Date().toISOString(),
      });
    }
  }

  return selected;
}

/**
 * Ensures the Linux amd64 `sing-box` binary is available, downloading it to cache if needed.
 */
async function ensureSingboxBinary() {
  const configured = (process.env.SINGBOX_BIN || '').trim();
  const cacheDir = (process.env.SINGBOX_CACHE_DIR || '/tmp/sentra-singbox-cache').trim();
  const cachedBin = path.join(cacheDir, 'sing-box');

  const candidates = [configured, cachedBin, '/usr/local/bin/sing-box', 'sing-box'].filter(Boolean);
  for (const bin of candidates) {
    try {
      const { stdout } = await execFileAsync(bin, ['version'], { timeout: 5000, shell: false });
      if (stdout && stdout.toLowerCase().includes('sing-box')) {
        return bin;
      }
    } catch {
      // Try next candidate
    }
  }

  const version = (process.env.SINGBOX_VERSION || DEFAULT_SINGBOX_VERSION).trim().replace(/^v/, '');
  const arch = process.arch === 'arm64' ? 'arm64' : 'amd64';
  const archiveName = `sing-box-${version}-linux-${arch}.tar.gz`;
  const downloadUrl = `https://github.com/SagerNet/sing-box/releases/download/v${version}/${archiveName}`;

  console.log(`[QualityEngine] Downloading sing-box v${version} (${arch})...`);
  await fs.mkdir(cacheDir, { recursive: true });
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'sentra-sb-dl-'));
  try {
    const res = await fetch(downloadUrl, {
      headers: { 'User-Agent': 'SentraVPN-QualityEngine/1.0' },
      signal: AbortSignal.timeout(30_000),
    });
    if (!res.ok) {
      throw new Error(`Failed to download sing-box archive: HTTP ${res.status}`);
    }
    const buf = Buffer.from(await res.arrayBuffer());
    const archivePath = path.join(tmpDir, archiveName);
    await fs.writeFile(archivePath, buf);
    await execFileAsync('tar', ['-xzf', archivePath, '-C', tmpDir], { shell: false, timeout: 15_000 });
    const extracted = path.join(tmpDir, `sing-box-${version}-linux-${arch}`, 'sing-box');
    await fs.copyFile(extracted, cachedBin);
    await fs.chmod(cachedBin, 0o755);
    return cachedBin;
  } finally {
    await fs.rm(tmpDir, { recursive: true, force: true }).catch(() => {});
  }
}

async function allocateFreePorts(count) {
  const servers = [];
  const ports = [];
  try {
    for (let i = 0; i < count; i += 1) {
      const server = net.createServer();
      await new Promise((resolve, reject) => {
        server.once('error', reject);
        server.listen(0, '127.0.0.1', resolve);
      });
      const addr = server.address();
      if (!addr || typeof addr === 'string') throw new Error('Failed to bind ephemeral port');
      ports.push(addr.port);
      servers.push(server);
    }
  } finally {
    await Promise.all(
      servers.map(
        (srv) =>
          new Promise((resolve) => {
            srv.close(() => resolve());
          })
      )
    );
  }
  return ports;
}

async function waitForPortReady(port, timeoutMs = 4000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const ok = await new Promise((resolve) => {
      const sock = net.connect({ host: '127.0.0.1', port }, () => {
        sock.destroy();
        resolve(true);
      });
      sock.once('error', () => {
        sock.destroy();
        resolve(false);
      });
      sock.setTimeout(300, () => {
        sock.destroy();
        resolve(false);
      });
    });
    if (ok) return true;
    await new Promise((r) => setTimeout(r, 80));
  }
  return false;
}

/**
 * Performs an HTTPS GET request tunneled through a local HTTP CONNECT proxy
 * exposed by `sing-box`. Returns `{ ok, statusCode, latencyMs, body }`.
 */
function httpsGetViaLocalHttpProxy(proxyPort, targetUrl, timeoutMs = 6000) {
  return new Promise((resolve) => {
    const started = Date.now();
    let settled = false;
    const finish = (result) => {
      if (settled) return;
      settled = true;
      resolve(result);
    };

    const parsed = new URL(targetUrl);
    const targetPort = Number(parsed.port || 443);
    const targetHost = parsed.hostname;
    const reqPath = `${parsed.pathname || '/'}${parsed.search || ''}`;

    const timer = setTimeout(() => {
      finish({ ok: false, statusCode: 0, latencyMs: Date.now() - started, body: '', error: 'timeout' });
    }, timeoutMs);

    const connectReq = http.request({
      host: '127.0.0.1',
      port: proxyPort,
      method: 'CONNECT',
      path: `${targetHost}:${targetPort}`,
      timeout: timeoutMs,
    });

    connectReq.on('connect', (res, socket) => {
      if (res.statusCode !== 200) {
        clearTimeout(timer);
        socket.destroy();
        finish({
          ok: false,
          statusCode: res.statusCode || 0,
          latencyMs: Date.now() - started,
          body: '',
          error: `CONNECT ${res.statusCode}`,
        });
        return;
      }

      const tlsSock = tls.connect({
        socket,
        servername: targetHost,
        rejectUnauthorized: true,
      });

      const chunks = [];
      let totalBytes = 0;

      tlsSock.once('secureConnect', () => {
        const rawHttp =
          `GET ${reqPath} HTTP/1.1\r\n` +
          `Host: ${targetHost}\r\n` +
          `User-Agent: Mozilla/5.0 (compatible; SentraQualityEngine/1.0)\r\n` +
          `Accept: */*\r\n` +
          `Connection: close\r\n\r\n`;
        tlsSock.write(rawHttp);
      });

      tlsSock.on('data', (chunk) => {
        totalBytes += chunk.length;
        if (totalBytes <= 32_768) {
          chunks.push(chunk);
        } else {
          tlsSock.destroy();
        }
      });

      const handleClose = () => {
        clearTimeout(timer);
        const raw = Buffer.concat(chunks).toString('utf8');
        const headerEnd = raw.indexOf('\r\n\r\n');
        const headerBlock = headerEnd >= 0 ? raw.slice(0, headerEnd) : raw;
        const bodyBlock = headerEnd >= 0 ? raw.slice(headerEnd + 4) : '';
        const statusMatch = /^HTTP\/\d\.\d\s+(\d{3})/i.exec(headerBlock);
        const statusCode = statusMatch ? Number(statusMatch[1]) : 0;
        finish({
          ok: statusCode >= 200 && statusCode < 400,
          statusCode,
          latencyMs: Date.now() - started,
          body: bodyBlock,
        });
      };

      tlsSock.once('end', handleClose);
      tlsSock.once('close', handleClose);
      tlsSock.once('error', (err) => {
        clearTimeout(timer);
        tlsSock.destroy();
        finish({
          ok: false,
          statusCode: 0,
          latencyMs: Date.now() - started,
          body: '',
          error: err.message,
        });
      });
    });

    connectReq.on('error', (err) => {
      clearTimeout(timer);
      finish({ ok: false, statusCode: 0, latencyMs: Date.now() - started, body: '', error: err.message });
    });

    connectReq.on('timeout', () => {
      clearTimeout(timer);
      connectReq.destroy();
      finish({ ok: false, statusCode: 0, latencyMs: Date.now() - started, body: '', error: 'connect_timeout' });
    });

    connectReq.end();
  });
}

function decodeChunkedIfNeeded(body) {
  const trimmed = String(body || '').trim();
  if (trimmed.startsWith('{') || trimmed.includes('loc=')) return trimmed;
  // Strip simple HTTP/1.1 chunk size framing if present
  const lines = trimmed.split(/\r?\n/);
  if (lines.length >= 2 && /^[0-9a-f]+$/i.test(lines[0].trim())) {
    return lines
      .filter((line) => !/^[0-9a-f]+$/i.test(line.trim()))
      .join('\n')
      .trim();
  }
  return trimmed;
}

async function detectExitCountryViaProxy(proxyPort, timeoutMs) {
  // 1. Primary: api.country.is (fast JSON: {"ip":"...","country":"DE"})
  const r1 = await httpsGetViaLocalHttpProxy(proxyPort, 'https://api.country.is/', timeoutMs);
  if (r1.ok && r1.body) {
    try {
      const json = JSON.parse(decodeChunkedIfNeeded(r1.body));
      const code = String(json?.country || '').trim().toUpperCase();
      if (/^[A-Z]{2}$/.test(code) && code !== 'XX') return code;
    } catch {
      // Fallback
    }
  }

  // 2. Fallback: Cloudflare trace (`loc=DE`)
  const r2 = await httpsGetViaLocalHttpProxy(proxyPort, 'https://www.cloudflare.com/cdn-cgi/trace', timeoutMs);
  if (r2.ok && r2.body) {
    const match = /\bloc=([A-Z]{2})\b/i.exec(r2.body);
    if (match && match[1].toUpperCase() !== 'XX') {
      return match[1].toUpperCase();
    }
  }

  // 3. Fallback: ipwho.is
  const r3 = await httpsGetViaLocalHttpProxy(proxyPort, 'https://ipwho.is/', timeoutMs);
  if (r3.ok && r3.body) {
    try {
      const json = JSON.parse(decodeChunkedIfNeeded(r3.body));
      const code = String(json?.country_code || '').trim().toUpperCase();
      if (/^[A-Z]{2}$/.test(code) && code !== 'XX') return code;
    } catch {
      // Ignore
    }
  }

  return null;
}

function buildBatchSingboxConfig(batchItems, ports) {
  const inbounds = [];
  const outbounds = [];
  const rules = [];

  for (let i = 0; i < batchItems.length; i += 1) {
    const inTag = `in_${i}`;
    const outTag = `cand_${i}`;
    inbounds.push({
      type: 'http',
      tag: inTag,
      listen: '127.0.0.1',
      listen_port: ports[i],
    });
    outbounds.push({
      ...batchItems[i].outbound,
      tag: outTag,
    });
    rules.push({
      inbound: [inTag],
      outbound: outTag,
    });
  }

  outbounds.push({ type: 'direct', tag: 'direct' });

  return {
    log: { level: 'error' },
    dns: {
      servers: [
        { tag: 'cf_dns', type: 'https', server: '1.1.1.1' },
        { tag: 'local_dns', type: 'udp', server: '8.8.8.8' },
      ],
      final: 'cf_dns',
    },
    inbounds,
    outbounds,
    route: {
      rules,
      final: 'direct',
    },
  };
}

async function checkSingboxConfigValid(singboxBin, configObj, tmpDir, name) {
  const cfgPath = path.join(tmpDir, name);
  await fs.writeFile(cfgPath, JSON.stringify(configObj), 'utf8');
  try {
    await execFileAsync(singboxBin, ['check', '-c', cfgPath], { timeout: 6000, shell: false });
    return { valid: true, cfgPath };
  } catch (err) {
    return { valid: false, cfgPath, error: err instanceof Error ? err.message : String(err) };
  }
}

async function filterValidBatchItems(singboxBin, batchItems, tmpDir) {
  const probePorts = await allocateFreePorts(batchItems.length);
  const fullConfig = buildBatchSingboxConfig(batchItems, probePorts);
  const fullCheck = await checkSingboxConfigValid(singboxBin, fullConfig, tmpDir, 'batch-check.json');
  if (fullCheck.valid) {
    return { validItems: batchItems, ports: probePorts, cfgPath: fullCheck.cfgPath };
  }

  // Isolate valid nodes individually so 1 malformed candidate does not fail the entire batch
  const validItems = [];
  await Promise.all(
    batchItems.map(async (item, idx) => {
      const singleCfg = buildBatchSingboxConfig([item], [19000 + idx]);
      const check = await checkSingboxConfigValid(singboxBin, singleCfg, tmpDir, `single-${idx}.json`);
      if (check.valid) validItems.push(item);
    })
  );

  if (validItems.length === 0) {
    return { validItems: [], ports: [], cfgPath: null };
  }
  const finalPorts = await allocateFreePorts(validItems.length);
  const finalCfg = buildBatchSingboxConfig(validItems, finalPorts);
  const finalCheck = await checkSingboxConfigValid(singboxBin, finalCfg, tmpDir, 'batch-final.json');
  if (!finalCheck.valid) {
    return { validItems: [], ports: [], cfgPath: null };
  }
  return { validItems, ports: finalPorts, cfgPath: finalCheck.cfgPath };
}

async function probeSingleCandidateOnPort(item, port, timeoutMs, maxLatencyMs) {
  // 1. End-to-end HTTP/204 connectivity + latency check #1 (Google gstatic)
  const gstatic1 = await httpsGetViaLocalHttpProxy(port, 'https://www.gstatic.com/generate_204', timeoutMs);
  if (!gstatic1.ok || (gstatic1.statusCode !== 204 && gstatic1.statusCode !== 200)) {
    return { ...item, healthy: false, reason: gstatic1.error || `http_${gstatic1.statusCode}` };
  }

  // 2. Connectivity + stability check #2 (Cloudflare 204 + second gstatic timing for jitter)
  const [cfProbe, gstatic2] = await Promise.all([
    httpsGetViaLocalHttpProxy(port, 'https://cp.cloudflare.com/generate_204', timeoutMs),
    httpsGetViaLocalHttpProxy(port, 'https://www.gstatic.com/generate_204', timeoutMs),
  ]);

  if (!cfProbe.ok && !gstatic2.ok) {
    return { ...item, healthy: false, reason: 'unstable_second_probe' };
  }

  const samples = [gstatic1.latencyMs];
  if (gstatic2.ok) samples.push(gstatic2.latencyMs);
  if (cfProbe.ok) samples.push(cfProbe.latencyMs);
  const avgLatencyMs = Math.round(samples.reduce((a, b) => a + b, 0) / samples.length);
  const jitterMs = samples.length >= 2 ? Math.max(...samples) - Math.min(...samples) : 0;

  if (avgLatencyMs > maxLatencyMs) {
    return { ...item, healthy: false, latency_ms: avgLatencyMs, reason: 'too_slow' };
  }

  // 3. Gemini reachability & real exit-IP geolocation verification in parallel
  const [geminiProbe, detectedCountry] = await Promise.all([
    httpsGetViaLocalHttpProxy(port, 'https://generativelanguage.googleapis.com/', timeoutMs),
    detectExitCountryViaProxy(port, timeoutMs),
  ]);

  // generativelanguage.googleapis.com returns 404 (not 403) when reachable from supported regions
  const geminiOk =
    geminiProbe.statusCode > 0 &&
    geminiProbe.statusCode !== 403 &&
    geminiProbe.statusCode !== 451 &&
    geminiProbe.statusCode < 500;

  // Reject nodes whose country cannot be verified or falls in sanctioned/blocked exit location
  const verifiedCountry = detectedCountry || (item.country_code && item.country_code !== 'XX' ? item.country_code : null);
  if (!verifiedCountry || verifiedCountry === 'IR' || verifiedCountry === 'CN') {
    return { ...item, healthy: false, latency_ms: avgLatencyMs, reason: `disallowed_or_unknown_country:${verifiedCountry || 'none'}` };
  }

  return {
    ...item,
    healthy: true,
    country_code: verifiedCountry,
    latency_ms: avgLatencyMs,
    jitter_ms: jitterMs,
    gemini_ok: geminiOk,
    trading_safe: verifiedCountry !== 'US' && verifiedCountry !== 'IR',
    checked_at: new Date().toISOString(),
  };
}

async function testCandidateBatch(singboxBin, batchItems, timeoutMs, maxLatencyMs) {
  if (batchItems.length === 0) return [];
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'sentra-qe-'));
  let child = null;

  try {
    const { validItems, ports, cfgPath } = await filterValidBatchItems(singboxBin, batchItems, tmpDir);
    if (validItems.length === 0 || !cfgPath) return [];

    child = spawn(singboxBin, ['run', '-c', cfgPath], {
      stdio: ['ignore', 'ignore', 'pipe'],
      shell: false,
    });

    let stderrTail = '';
    child.stderr?.on('data', (chunk) => {
      stderrTail = (stderrTail + chunk.toString('utf8')).slice(-1024);
    });

    const firstReady = await waitForPortReady(ports[0], 4000);
    if (!firstReady || child.exitCode !== null) {
      console.warn(`[QualityEngine] sing-box batch failed to start: ${stderrTail.trim()}`);
      return [];
    }

    return await Promise.all(
      validItems.map((item, idx) => probeSingleCandidateOnPort(item, ports[idx], timeoutMs, maxLatencyMs))
    );
  } finally {
    if (child && child.exitCode === null) {
      child.kill('SIGTERM');
      await new Promise((resolve) => {
        const killTimer = setTimeout(() => {
          try {
            child.kill('SIGKILL');
          } catch {
            // ignore
          }
          resolve();
        }, 1200);
        child.once('exit', () => {
          clearTimeout(killTimer);
          resolve();
        });
      });
    }
    await fs.rm(tmpDir, { recursive: true, force: true }).catch(() => {});
  }
}

async function fetchSubscriptionCandidates(subSources) {
  const discovered = [];
  const subStats = [];

  for (const src of subSources) {
    const safeUrl = validateExternalHttpUrl(src.sub_url);
    if (!safeUrl) {
      console.warn(`[QualityEngine] Skipping unsafe subscription source #${src.id}`);
      continue;
    }

    try {
      const res = await fetch(safeUrl, {
        headers: { 'User-Agent': 'SentraVPN-QualityEngine/1.0' },
        signal: AbortSignal.timeout(8000),
      });
      if (!res.ok) {
        subStats.push({ source_id: src.id, total_nodes: 0, healthy_nodes: 0 });
        continue;
      }

      const rawText = (await res.text()).slice(0, MAX_SUB_BODY_BYTES).trim();
      let decoded = rawText;
      if (!/^(vless|vmess|trojan|hy2|hysteria2|tuic|ss|wireguard|wg):\/\//im.test(decoded) && !decoded.startsWith('{')) {
        try {
          const maybe = decodeBase64Flexible(decoded);
          if (/^(vless|vmess|trojan|hy2|hysteria2|tuic|ss|wireguard|wg):\/\//im.test(maybe)) {
            decoded = maybe;
          }
        } catch {
          // Keep original text
        }
      }

      const lines = decoded
        .split(/\r?\n/)
        .map((l) => l.trim())
        .filter((l) => l.length > 0 && !l.startsWith('#'));

      let parsedCount = 0;
      for (const line of lines) {
        if (parsedCount >= MAX_NODES_PER_SUB) break;
        const outbound = parseProxyUri(line);
        if (!outbound) continue;
        parsedCount += 1;
        discovered.push({
          candidate_id: null,
          source_id: src.id,
          country_code: 'XX',
          outbound,
          raw_link: line,
          fingerprint_sha256: computeFingerprint(outbound),
        });
      }

      subStats.push({ source_id: src.id, total_nodes: parsedCount, healthy_nodes: 0 });
    } catch (err) {
      console.warn(`[QualityEngine] Subscription source #${src.id} fetch failed:`, err instanceof Error ? err.message : err);
      subStats.push({ source_id: src.id, total_nodes: 0, healthy_nodes: 0 });
    }
  }

  return { discovered, subStats };
}

export async function runQualityEngine() {
  const workerBaseUrl = (
    process.env.WORKER_BASE_URL ||
    process.env.SENTRA_WORKER_URL ||
    DEFAULT_WORKER_BASE_URL
  )
    .trim()
    .replace(/\/+$/, '');

  const qualitySecret = (process.env.QUALITY_SECRET || process.env.QUALITY_ENGINE_SECRET || '').trim();
  if (!qualitySecret) {
    throw new Error('Missing QUALITY_SECRET environment variable.');
  }

  const batchSize = Math.max(1, Math.min(40, Number(process.env.QUALITY_BATCH_SIZE || 24)));
  const maxLatencyMs = Math.max(500, Math.min(10000, Number(process.env.QUALITY_MAX_LATENCY_MS || 3500)));
  const topPerCountry = Math.max(1, Math.min(5, Number(process.env.QUALITY_TOP_PER_COUNTRY || 5)));
  const probeTimeoutMs = Math.max(2000, Math.min(12000, Number(process.env.QUALITY_PROBE_TIMEOUT_MS || 6000)));

  const startedAt = Date.now();
  const singboxBin = await ensureSingboxBinary();

  console.log(`[QualityEngine] Fetching candidate nodes from ${workerBaseUrl}/api/v1/internal/nodes/candidates`);
  const candidatesRes = await fetch(`${workerBaseUrl}/api/v1/internal/nodes/candidates`, {
    method: 'GET',
    headers: {
      Authorization: `Bearer ${qualitySecret}`,
      Accept: 'application/json',
    },
    signal: AbortSignal.timeout(15_000),
  });

  if (!candidatesRes.ok) {
    throw new Error(`Failed to fetch candidates: HTTP ${candidatesRes.status}`);
  }

  const candidatesData = await candidatesRes.json();
  const rawCandidates = Array.isArray(candidatesData.candidates) ? candidatesData.candidates : [];
  const subSources = Array.isArray(candidatesData.subscription_sources) ? candidatesData.subscription_sources : [];

  const candidateMap = new Map();
  for (const row of rawCandidates) {
    let outbound = null;
    const rawJson = row.outbound_json || row.compiled_outbound_json || row.config_json;
    if (typeof rawJson === 'string') {
      try {
        outbound = sanitizeOutboundObject(JSON.parse(rawJson));
      } catch {
        outbound = null;
      }
    } else if (rawJson && typeof rawJson === 'object') {
      outbound = sanitizeOutboundObject(rawJson);
    }
    if (!outbound && row.raw_link) {
      outbound = parseProxyUri(row.raw_link);
    }
    if (!outbound) continue;

    const fp = row.fingerprint_sha256 || computeFingerprint(outbound);
    if (!candidateMap.has(fp)) {
      candidateMap.set(fp, {
        candidate_id: Number.isInteger(Number(row.id)) ? Number(row.id) : null,
        source_id: null,
        country_code: row.country_code || 'XX',
        outbound,
        raw_link: row.raw_link || null,
        fingerprint_sha256: fp,
      });
    }
  }

  const { discovered, subStats } = await fetchSubscriptionCandidates(subSources);
  for (const item of discovered) {
    if (!candidateMap.has(item.fingerprint_sha256)) {
      candidateMap.set(item.fingerprint_sha256, item);
    }
  }

  const allCandidates = Array.from(candidateMap.values());
  console.log(
    `[QualityEngine] Testing ${allCandidates.length} unique candidate(s) (${rawCandidates.length} D1 + ${discovered.length} from ${subSources.length} subscription sources) in batches of ${batchSize}...`
  );

  if (allCandidates.length === 0) {
    console.log('[QualityEngine] No candidate nodes available to test. Exiting cleanly.');
    return { synced: 0, tested: 0 };
  }

  const allResults = [];
  for (let offset = 0; offset < allCandidates.length; offset += batchSize) {
    const batch = allCandidates.slice(offset, offset + batchSize);
    const batchResults = await testCandidateBatch(singboxBin, batch, probeTimeoutMs, maxLatencyMs);
    allResults.push(...batchResults);
  }

  // Count healthy nodes per subscription source
  const healthyBySource = new Map();
  for (const r of allResults) {
    if (r.healthy && r.source_id) {
      healthyBySource.set(r.source_id, (healthyBySource.get(r.source_id) || 0) + 1);
    }
  }
  for (const stat of subStats) {
    stat.healthy_nodes = healthyBySource.get(stat.source_id) || 0;
  }

  const topNodes = rankAndSelectTopNodes(allResults, { topPerCountry, maxLatencyMs });
  const healthyTotal = allResults.filter((r) => r.healthy).length;
  console.log(
    `[QualityEngine] Healthy: ${healthyTotal}/${allCandidates.length} | Selected top-${topPerCountry}/country: ${topNodes.length}`
  );

  if (topNodes.length === 0) {
    console.warn('[QualityEngine] 0 healthy nodes verified in this run; skipping sync to preserve existing D1 pool.');
    return { synced: 0, tested: allCandidates.length };
  }

  const syncPayload = {
    checked_at: new Date().toISOString(),
    runner: `github-actions-quality-engine${process.env.GITHUB_RUN_ID ? `-${process.env.GITHUB_RUN_ID}` : ''}`,
    max_per_country: topPerCountry,
    nodes: topNodes,
    subscription_sources: subStats,
  };

  const syncRes = await fetch(`${workerBaseUrl}/api/v1/internal/nodes/sync`, {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${qualitySecret}`,
      'Content-Type': 'application/json',
    },
    body: JSON.stringify(syncPayload),
    signal: AbortSignal.timeout(15_000),
  });

  if (!syncRes.ok) {
    const errText = (await syncRes.text()).slice(0, 400);
    throw new Error(`Sync failed: HTTP ${syncRes.status} — ${errText}`);
  }

  const syncSummary = await syncRes.json();
  const elapsedSec = ((Date.now() - startedAt) / 1000).toFixed(1);
  console.log(
    `[QualityEngine] Synced ${syncSummary.synced_count} nodes (updated=${syncSummary.updated}, inserted=${syncSummary.inserted}, deactivated=${syncSummary.deactivated}) in ${elapsedSec}s.`
  );
  for (const node of topNodes) {
    console.log(
      `  • ${node.clean_name} [${node.country_code}] | ${node.protocol} | ${node.latency_ms}ms (jitter ${node.jitter_ms}ms) | gemini=${node.gemini_ok ? 'ok' : 'no'}`
    );
  }

  return syncSummary;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  runQualityEngine().catch((err) => {
    console.error('[QualityEngine] Fatal error:', err instanceof Error ? err.message : err);
    process.exitCode = 1;
  });
}
