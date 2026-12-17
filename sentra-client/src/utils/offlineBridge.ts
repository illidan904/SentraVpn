import jsQR from 'jsqr';
import type {
  AllowedRelayTarget,
  LanBridgeTarget,
  OfflineBridgePayload,
  SdpExchangeBundle,
} from '../types/sentra';

export const SENTRA_BRIDGE_PREFIX = 'sentra-bridge://v1/';
export const SENTRA_LAN_PREFIX = 'sentra-lan://v1/';
export const SENTRA_SDP_PREFIX = 'sentra-sdp://v1/';
const MAX_DECOMPRESSED_BYTES = 128 * 1024;
const ED25519_SPKI_PREFIX = new Uint8Array([
  0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
]);

function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy.buffer;
}

export function encodeBase64Url(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

export function decodeBase64Flexible(input: string): Uint8Array {
  const normalized = String(input || '')
    .trim()
    .replace(/-/g, '+')
    .replace(/_/g, '/');
  if (!normalized) {
    throw new Error('EMPTY_BASE64');
  }
  const padded = normalized + '='.repeat((4 - (normalized.length % 4)) % 4);
  const binary = atob(padded);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

function decodeHexBytes(hex: string): Uint8Array {
  const clean = hex.trim().replace(/^0x/i, '');
  if (clean.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(clean)) {
    throw new Error('INVALID_HEX_KEY');
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < clean.length; i += 2) {
    out[i / 2] = Number.parseInt(clean.slice(i, i + 2), 16);
  }
  return out;
}

export function resolveConfiguredBridgePublicKey(pubkeyOverride?: string): string {
  if (pubkeyOverride && pubkeyOverride.trim()) {
    return pubkeyOverride.trim();
  }
  const envVal = (
    import.meta as unknown as { env?: Record<string, string | undefined> }
  )?.env?.VITE_BRIDGE_SIGNING_PUBLIC_KEY;
  if (envVal && envVal.trim()) {
    return envVal.trim();
  }
  const nodeEnv = (
    globalThis as unknown as { process?: { env?: Record<string, string | undefined> } }
  )?.process?.env?.VITE_BRIDGE_SIGNING_PUBLIC_KEY;
  if (nodeEnv && nodeEnv.trim()) {
    return nodeEnv.trim();
  }
  return '';
}

export async function importEd25519VerifyKey(rawKey: string): Promise<CryptoKey> {
  let clean = String(rawKey || '').trim();
  if (clean.includes('-----BEGIN')) {
    clean = clean
      .split(/\r?\n/)
      .filter((line) => !line.trim().startsWith('-----'))
      .join('');
  }
  if (!clean) {
    throw new Error('BRIDGE_PUBLIC_KEY_MISSING');
  }

  const rawBytes =
    clean.replace(/^0x/i, '').length >= 64 && /^[0-9a-fA-F]+$/.test(clean.replace(/^0x/i, ''))
      ? decodeHexBytes(clean)
      : decodeBase64Flexible(clean);

  let spkiBytes: Uint8Array;
  if (rawBytes.length === 32) {
    spkiBytes = new Uint8Array(ED25519_SPKI_PREFIX.length + 32);
    spkiBytes.set(ED25519_SPKI_PREFIX, 0);
    spkiBytes.set(rawBytes, ED25519_SPKI_PREFIX.length);
  } else if (rawBytes.length === 44) {
    spkiBytes = rawBytes;
  } else {
    throw new Error('INVALID_ED25519_PUBLIC_KEY');
  }

  return crypto.subtle.importKey(
    'spki',
    toArrayBuffer(spkiBytes),
    { name: 'Ed25519' },
    false,
    ['verify']
  );
}

async function readStreamCapped(
  stream: ReadableStream<Uint8Array>,
  maxBytes = MAX_DECOMPRESSED_BYTES
): Promise<Uint8Array> {
  const reader = stream.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;

  while (true) {
    const { value, done } = await reader.read();
    if (done) break;
    if (!value) continue;
    total += value.byteLength;
    if (total > maxBytes) {
      await reader.cancel();
      throw new Error('BRIDGE_PAYLOAD_TOO_LARGE');
    }
    chunks.push(value);
  }

  const out = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return out;
}

async function compressDeflateRaw(bytes: Uint8Array): Promise<Uint8Array> {
  const stream = new Blob([toArrayBuffer(bytes)])
    .stream()
    .pipeThrough(new CompressionStream('deflate-raw'));
  return new Uint8Array(await new Response(stream).arrayBuffer());
}

async function decompressDeflateRaw(bytes: Uint8Array): Promise<Uint8Array> {
  try {
    const stream = new Blob([toArrayBuffer(bytes)])
      .stream()
      .pipeThrough(new DecompressionStream('deflate-raw'));
    return await readStreamCapped(stream);
  } catch {
    const stream = new Blob([toArrayBuffer(bytes)])
      .stream()
      .pipeThrough(new DecompressionStream('deflate'));
    return await readStreamCapped(stream);
  }
}

/**
 * Verifies Ed25519 signature over `<payload_b64url>` STRICTLY BEFORE decompressing,
 * guarding against decompression bombs and forged bridge bundles.
 */
export async function verifyAndDecodeBridgeBlob(
  rawBlob: string,
  pubkeyOverride?: string,
  nowSecs: number = Math.floor(Date.now() / 1000)
): Promise<OfflineBridgePayload> {
  const trimmed = String(rawBlob || '').trim();
  if (!trimmed.startsWith(SENTRA_BRIDGE_PREFIX)) {
    throw new Error('INVALID_BRIDGE_PREFIX');
  }

  const body = trimmed.slice(SENTRA_BRIDGE_PREFIX.length);
  const parts = body.split('.');
  if (parts.length !== 2 || !parts[0] || !parts[1]) {
    throw new Error('INVALID_BRIDGE_FORMAT');
  }
  const [payloadB64, sigB64] = parts;

  const publicKeyRaw = resolveConfiguredBridgePublicKey(pubkeyOverride);
  const verifyKey = await importEd25519VerifyKey(publicKeyRaw);

  let sigBytes: Uint8Array;
  try {
    sigBytes = decodeBase64Flexible(sigB64);
  } catch {
    throw new Error('INVALID_BRIDGE_SIGNATURE_ENCODING');
  }
  if (sigBytes.length !== 64) {
    throw new Error('INVALID_BRIDGE_SIGNATURE_LENGTH');
  }

  const signingBytes = new TextEncoder().encode(payloadB64);
  const sigValid = await crypto.subtle.verify(
    'Ed25519',
    verifyKey,
    toArrayBuffer(sigBytes),
    toArrayBuffer(signingBytes)
  );
  if (!sigValid) {
    throw new Error('BRIDGE_SIGNATURE_INVALID');
  }

  // Only AFTER cryptographic Ed25519 verification passes do we decode and decompress.
  const compressedBytes = decodeBase64Flexible(payloadB64);
  const decompressedBytes = await decompressDeflateRaw(compressedBytes);
  const jsonText = new TextDecoder().decode(decompressedBytes);
  const parsed = JSON.parse(jsonText) as Partial<OfflineBridgePayload>;

  if (!parsed || parsed.version !== 1) {
    throw new Error('UNSUPPORTED_BRIDGE_VERSION');
  }
  if (
    typeof parsed.issued_at !== 'number' ||
    typeof parsed.expires_at !== 'number' ||
    !Number.isFinite(parsed.expires_at) ||
    parsed.expires_at <= nowSecs
  ) {
    throw new Error('BRIDGE_EXPIRED');
  }

  return {
    version: 1,
    issued_at: Math.floor(parsed.issued_at),
    expires_at: Math.floor(parsed.expires_at),
    relays: Array.isArray(parsed.relays) ? parsed.relays : [],
    nodes: Array.isArray(parsed.nodes) ? parsed.nodes : [],
  };
}

export function isExcludedLanIpv4Address(ip: string): boolean {
  const parts = String(ip || '').trim().split('.');
  if (parts.length !== 4) return true;
  const octets = parts.map((p) => (/^\d{1,3}$/.test(p) ? Number(p) : -1));
  if (octets.some((n) => n < 0 || n > 255)) return true;
  const [a, b] = octets;
  if (a === 127 || a === 0 || a >= 224) return true; // loopback, unspecified, multicast/reserved
  if (a === 169 && b === 254) return true; // APIPA link-local
  if (a === 172 && b === 19) return true; // sing-box TUN 172.19.0.0/16
  return false;
}

export function encodeLanBridgeQr(target: Omit<LanBridgeTarget, 'v' | 'proto'> & { proto?: string }): string {
  if (isExcludedLanIpv4Address(target.ip)) {
    throw new Error('INVALID_LAN_IP');
  }
  if (!Number.isInteger(target.port) || target.port <= 0 || target.port > 65535) {
    throw new Error('INVALID_LAN_PORT');
  }
  if (!target.u || !target.p) {
    throw new Error('LAN_CREDENTIALS_REQUIRED');
  }
  const payload: LanBridgeTarget = {
    v: 1,
    ip: target.ip.trim(),
    port: target.port,
    u: target.u,
    p: target.p,
    proto: target.proto || 'socks',
  };
  const encoded = encodeBase64Url(new TextEncoder().encode(JSON.stringify(payload)));
  return `${SENTRA_LAN_PREFIX}${encoded}`;
}

export function parseLanBridgeQr(rawQr: string): LanBridgeTarget {
  const trimmed = String(rawQr || '').trim();
  if (!trimmed.startsWith(SENTRA_LAN_PREFIX)) {
    throw new Error('INVALID_LAN_QR_PREFIX');
  }
  const body = trimmed.slice(SENTRA_LAN_PREFIX.length);
  const decoded = decodeBase64Flexible(body);
  const parsed = JSON.parse(new TextDecoder().decode(decoded)) as Partial<LanBridgeTarget>;
  if (!parsed || parsed.v !== 1) {
    throw new Error('UNSUPPORTED_LAN_QR_VERSION');
  }
  if (!parsed.ip || isExcludedLanIpv4Address(parsed.ip)) {
    throw new Error('INVALID_LAN_IP');
  }
  if (
    typeof parsed.port !== 'number' ||
    !Number.isInteger(parsed.port) ||
    parsed.port <= 0 ||
    parsed.port > 65535
  ) {
    throw new Error('INVALID_LAN_PORT');
  }
  if (!parsed.u || !parsed.p) {
    throw new Error('LAN_CREDENTIALS_REQUIRED');
  }
  return {
    v: 1,
    ip: parsed.ip.trim(),
    port: parsed.port,
    u: parsed.u,
    p: parsed.p,
    proto: parsed.proto || 'socks',
  };
}

export async function compressSdpCode(bundle: Omit<SdpExchangeBundle, 'v'>): Promise<string> {
  const payload: SdpExchangeBundle = {
    v: 1,
    kind: bundle.kind,
    sdp: bundle.sdp,
    ...(bundle.target_id ? { target_id: bundle.target_id } : {}),
  };
  const compressed = await compressDeflateRaw(
    new TextEncoder().encode(JSON.stringify(payload))
  );
  return `${SENTRA_SDP_PREFIX}${encodeBase64Url(compressed)}`;
}

export async function decompressSdpCode(rawCode: string): Promise<SdpExchangeBundle> {
  const trimmed = String(rawCode || '').trim();
  if (!trimmed.startsWith(SENTRA_SDP_PREFIX)) {
    throw new Error('INVALID_SDP_PREFIX');
  }
  const compressed = decodeBase64Flexible(trimmed.slice(SENTRA_SDP_PREFIX.length));
  const decompressed = await decompressDeflateRaw(compressed);
  const parsed = JSON.parse(new TextDecoder().decode(decompressed)) as Partial<SdpExchangeBundle>;
  if (
    !parsed ||
    parsed.v !== 1 ||
    (parsed.kind !== 'offer' && parsed.kind !== 'answer') ||
    typeof parsed.sdp !== 'string' ||
    !parsed.sdp.trim()
  ) {
    throw new Error('INVALID_SDP_PAYLOAD');
  }
  return {
    v: 1,
    kind: parsed.kind,
    sdp: parsed.sdp,
    ...(parsed.target_id ? { target_id: parsed.target_id } : {}),
  };
}

export function isPrivateOrLoopbackHost(rawHost: string): boolean {
  const host = String(rawHost || '')
    .trim()
    .replace(/^\[/, '')
    .replace(/\]$/, '')
    .replace(/\.$/, '')
    .toLowerCase();
  if (!host) return true;
  if (
    host === 'localhost' ||
    host === '0.0.0.0' ||
    host === '::' ||
    host === '::1' ||
    host.endsWith('.localhost') ||
    host.endsWith('.local') ||
    host.endsWith('.internal') ||
    host.endsWith('.lan') ||
    host.endsWith('.localdomain')
  ) {
    return true;
  }

  const ipv4Match = host.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (ipv4Match) {
    const octets = ipv4Match.slice(1).map((v) => Number(v));
    if (octets.some((n) => n < 0 || n > 255)) return true;
    const [a, b] = octets;
    if (
      a === 0 ||
      a === 10 ||
      a === 127 ||
      (a === 169 && b === 254) ||
      (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168) ||
      (a === 100 && b >= 64 && b <= 127) ||
      a >= 224
    ) {
      return true;
    }
    return false;
  }

  if (host.includes(':')) {
    const firstHextet = host.split(':')[0] || '0';
    if (host === '::' || host === '::1') return true;
    const val = Number.parseInt(firstHextet, 16);
    if (!Number.isNaN(val) && ((val & 0xfe00) === 0xfc00 || (val & 0xffc0) === 0xfe80)) {
      return true;
    }
  }

  return false;
}

export function isAllowedVolunteerRelayTarget(
  host: string,
  port: number,
  allowlist: readonly AllowedRelayTarget[]
): AllowedRelayTarget | null {
  const cleanHost = String(host || '').trim().toLowerCase();
  if (!cleanHost || !Number.isInteger(port) || port <= 0 || port > 65535) {
    return null;
  }
  if (isPrivateOrLoopbackHost(cleanHost)) {
    return null;
  }
  for (const item of allowlist) {
    const allowedHost = String(item.host || '').trim().toLowerCase();
    if (!isPrivateOrLoopbackHost(allowedHost) && allowedHost === cleanHost && item.port === port) {
      return item;
    }
  }
  return null;
}

export interface VolunteerQuotaSnapshot {
  dateUtc: string;
  dailyCapGb: number;
  maxMbps: number;
  dailyCapBytes: number;
  bytesRelayedToday: number;
  remainingBytes: number;
  isPausedQuota: boolean;
}

export function clampVolunteerCapGb(value: number): number {
  if (!Number.isFinite(value)) return 5;
  return Math.max(1, Math.min(20, Math.round(value)));
}

export function clampVolunteerMaxMbps(value: number): number {
  if (!Number.isFinite(value)) return 10;
  return Math.max(2, Math.min(20, Math.round(value)));
}

function getUtcDateKey(nowMs: number = Date.now()): string {
  return new Date(nowMs).toISOString().slice(0, 10);
}

const VOLUNTEER_QUOTA_STORAGE_PREFIX = 'sentra_volunteer_quota_v1_';

export class VolunteerQuotaTracker {
  private dailyCapGb: number;
  private maxMbps: number;
  private bytesRelayedToday = 0;
  private dateUtc: string;

  constructor(options?: {
    dailyCapGb?: number;
    maxMbps?: number;
    nowMs?: number;
  }) {
    this.dailyCapGb = clampVolunteerCapGb(options?.dailyCapGb ?? 5);
    this.maxMbps = clampVolunteerMaxMbps(options?.maxMbps ?? 10);
    this.dateUtc = getUtcDateKey(options?.nowMs);
    this.loadFromStorage();
  }

  private getStorageKey(): string {
    return `${VOLUNTEER_QUOTA_STORAGE_PREFIX}${this.dateUtc}`;
  }

  private loadFromStorage(): void {
    try {
      if (typeof localStorage === 'undefined') return;
      const raw = localStorage.getItem(this.getStorageKey());
      if (!raw) return;
      const parsed = JSON.parse(raw) as { bytes?: number };
      if (typeof parsed?.bytes === 'number' && Number.isFinite(parsed.bytes) && parsed.bytes >= 0) {
        this.bytesRelayedToday = parsed.bytes;
      }
    } catch {
      // ignore storage errors
    }
  }

  private saveToStorage(): void {
    try {
      if (typeof localStorage === 'undefined') return;
      localStorage.setItem(
        this.getStorageKey(),
        JSON.stringify({ bytes: this.bytesRelayedToday })
      );
    } catch {
      // ignore storage errors
    }
  }

  private rollDayIfNeeded(nowMs: number): void {
    const today = getUtcDateKey(nowMs);
    if (today !== this.dateUtc) {
      this.dateUtc = today;
      this.bytesRelayedToday = 0;
      this.loadFromStorage();
    }
  }

  public setLimits(dailyCapGb: number, maxMbps: number): void {
    this.dailyCapGb = clampVolunteerCapGb(dailyCapGb);
    this.maxMbps = clampVolunteerMaxMbps(maxMbps);
  }

  public recordBytes(deltaBytes: number, nowMs: number = Date.now()): VolunteerQuotaSnapshot {
    this.rollDayIfNeeded(nowMs);
    if (Number.isFinite(deltaBytes) && deltaBytes > 0) {
      this.bytesRelayedToday += Math.floor(deltaBytes);
      this.saveToStorage();
    }
    return this.getSnapshot(nowMs);
  }

  public getSnapshot(nowMs: number = Date.now()): VolunteerQuotaSnapshot {
    this.rollDayIfNeeded(nowMs);
    const dailyCapBytes = this.dailyCapGb * 1024 * 1024 * 1024;
    const remainingBytes = Math.max(0, dailyCapBytes - this.bytesRelayedToday);
    return {
      dateUtc: this.dateUtc,
      dailyCapGb: this.dailyCapGb,
      maxMbps: this.maxMbps,
      dailyCapBytes,
      bytesRelayedToday: this.bytesRelayedToday,
      remainingBytes,
      isPausedQuota: this.bytesRelayedToday >= dailyCapBytes,
    };
  }
}

export function decodeQrFromImageData(
  data: Uint8ClampedArray,
  width: number,
  height: number
): string | null {
  if (!data || width <= 0 || height <= 0) return null;
  const result = jsQR(data, width, height, { inversionAttempts: 'attemptBoth' });
  return result?.data ? result.data.trim() : null;
}

export async function decodeQrFromImageFile(file: File): Promise<string | null> {
  if (typeof document === 'undefined' || typeof createImageBitmap === 'undefined') {
    throw new Error('CANVAS_UNAVAILABLE');
  }
  const bitmap = await createImageBitmap(file);
  try {
    const canvas = document.createElement('canvas');
    canvas.width = bitmap.width;
    canvas.height = bitmap.height;
    const ctx = canvas.getContext('2d');
    if (!ctx) return null;
    ctx.drawImage(bitmap, 0, 0);
    const imageData = ctx.getImageData(0, 0, canvas.width, canvas.height);
    return decodeQrFromImageData(imageData.data, imageData.width, imageData.height);
  } finally {
    bitmap.close?.();
  }
}
