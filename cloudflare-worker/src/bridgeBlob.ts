export const SENTRA_BRIDGE_PREFIX = 'sentra-bridge://v1/';
const DEFAULT_BRIDGE_TTL_SEC = 7 * 24 * 60 * 60; // 7 days
const MAX_DECOMPRESSED_BRIDGE_BYTES = 128 * 1024;

export interface BridgeOutboundEntry {
  tag: string;
  protocol: string;
  server: string;
  port: number;
  uri?: string | null;
  outbound?: Record<string, unknown> | null;
}

export interface BridgeBlobPayload {
  version: 1;
  issued_at: number;
  expires_at: number;
  relays: BridgeOutboundEntry[];
  nodes: BridgeOutboundEntry[];
}

export interface BuildBridgeBlobInput {
  relays: BridgeOutboundEntry[];
  nodes: BridgeOutboundEntry[];
  issuedAtSec?: number;
  ttlSeconds?: number;
}

export type VerifyBridgeBlobResult =
  | { ok: true; payload: BridgeBlobPayload }
  | { ok: false; code: string; error: string };

const PKCS8_ED25519_PREFIX = new Uint8Array([
  0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06,
  0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
]);

const SPKI_ED25519_PREFIX = new Uint8Array([
  0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65,
  0x70, 0x03, 0x21, 0x00,
]);

function concatBytes(a: Uint8Array, b: Uint8Array): Uint8Array {
  const out = new Uint8Array(a.length + b.length);
  out.set(a, 0);
  out.set(b, a.length);
  return out;
}

function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy.buffer;
}

export function encodeBase64Url(bytes: Uint8Array): string {
  let binary = '';
  const chunkSize = 0x8000;
  for (let i = 0; i < bytes.length; i += chunkSize) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunkSize));
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

export function decodeBase64Url(input: string): Uint8Array {
  const normalized = input.trim().replace(/-/g, '+').replace(/_/g, '/');
  if (!normalized || !/^[A-Za-z0-9+/]*={0,2}$/.test(normalized)) {
    throw new Error('INVALID_BASE64URL');
  }
  const padLen = (4 - (normalized.length % 4)) % 4;
  const padded = normalized + '='.repeat(padLen);
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

function decodeHexBytes(hex: string): Uint8Array {
  const clean = hex.trim().replace(/^0x/i, '');
  if (clean.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(clean)) {
    throw new Error('INVALID_HEX_KEY');
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i += 1) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function parseKeyMaterialBytes(rawKey: string): Uint8Array {
  const trimmed = rawKey.trim();
  if (!trimmed) {
    throw new Error('EMPTY_KEY');
  }
  if (/-----BEGIN [A-Z ]+-----/.test(trimmed)) {
    const b64 = trimmed
      .replace(/-----BEGIN [A-Z ]+-----/g, '')
      .replace(/-----END [A-Z ]+-----/g, '')
      .replace(/\s+/g, '');
    return decodeBase64Url(b64);
  }
  if (/^(?:0x)?[0-9a-fA-F]{64,}$/.test(trimmed)) {
    return decodeHexBytes(trimmed);
  }
  return decodeBase64Url(trimmed);
}

export async function importEd25519PrivateKey(rawPrivateKey: string): Promise<CryptoKey> {
  const rawBytes = parseKeyMaterialBytes(rawPrivateKey);
  const pkcs8Bytes =
    rawBytes.length === 32
      ? concatBytes(PKCS8_ED25519_PREFIX, rawBytes)
      : rawBytes.length === 64
        ? concatBytes(PKCS8_ED25519_PREFIX, rawBytes.subarray(0, 32))
        : rawBytes;

  return await crypto.subtle.importKey(
    'pkcs8',
    toArrayBuffer(pkcs8Bytes),
    { name: 'Ed25519' },
    false,
    ['sign']
  );
}

export async function importEd25519PublicKey(rawPublicKey: string): Promise<CryptoKey> {
  const rawBytes = parseKeyMaterialBytes(rawPublicKey);
  if (rawBytes.length === 32) {
    try {
      return await crypto.subtle.importKey(
        'spki',
        toArrayBuffer(concatBytes(SPKI_ED25519_PREFIX, rawBytes)),
        { name: 'Ed25519' },
        false,
        ['verify']
      );
    } catch {
      return await crypto.subtle.importKey(
        'raw',
        toArrayBuffer(rawBytes),
        { name: 'Ed25519' },
        false,
        ['verify']
      );
    }
  }

  return await crypto.subtle.importKey(
    'spki',
    toArrayBuffer(rawBytes),
    { name: 'Ed25519' },
    false,
    ['verify']
  );
}

async function compressDeflateRaw(data: Uint8Array): Promise<Uint8Array> {
  const stream = new Blob([toArrayBuffer(data)]).stream().pipeThrough(
    new CompressionStream('deflate-raw')
  );
  return new Uint8Array(await new Response(stream).arrayBuffer());
}

async function decompressWithLimit(
  data: Uint8Array,
  format: 'deflate-raw' | 'gzip'
): Promise<Uint8Array> {
  const stream = new Blob([toArrayBuffer(data)]).stream().pipeThrough(
    new DecompressionStream(format)
  );
  const reader = stream.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;

  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    if (!value) continue;
    total += value.byteLength;
    if (total > MAX_DECOMPRESSED_BRIDGE_BYTES) {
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

async function compressZlib(data: Uint8Array): Promise<Uint8Array> {
  const stream = new Blob([toArrayBuffer(data)]).stream().pipeThrough(
    new CompressionStream('deflate')
  );
  return new Uint8Array(await new Response(stream).arrayBuffer());
}

function sanitizeCompactOutbound(
  ob: Record<string, unknown> | null | undefined,
  forcedTag?: string
): Record<string, unknown> | null {
  if (!ob || typeof ob !== 'object' || Array.isArray(ob)) return null;
  const copy: Record<string, unknown> = {};
  for (const [key, val] of Object.entries(ob)) {
    if (val !== undefined && val !== null) {
      copy[key] = val;
    }
  }
  if (forcedTag) {
    copy.tag = forcedTag;
  }
  return copy;
}

function normalizeBridgeEntries(entries: BridgeOutboundEntry[]): BridgeOutboundEntry[] {
  const out: BridgeOutboundEntry[] = [];
  for (const item of entries) {
    const server = String(item.server || '').trim();
    const protocol = String(item.protocol || '').trim().toLowerCase();
    const port = Number(item.port || 0);
    if (!server || !protocol || !Number.isInteger(port) || port <= 0 || port > 65535) {
      continue;
    }
    const tag = String(item.tag || `${protocol}-${server}`).trim().slice(0, 48);
    const cleanedOutbound = sanitizeCompactOutbound(item.outbound, tag);
    out.push({
      tag,
      protocol,
      server,
      port,
      ...(item.uri ? { uri: String(item.uri).trim() } : {}),
      ...(cleanedOutbound ? { outbound: cleanedOutbound } : {}),
    });
  }
  return out;
}

/**
 * Packs a compact bridge payload, compresses with `deflate-raw`, and signs the
 * Base64URL-encoded payload string with Ed25519 so clients verify the signature
 * strictly BEFORE attempting decompression.
 */
export async function buildAndSignBridgeBlob(
  input: BuildBridgeBlobInput,
  privateKeyRaw: string
): Promise<{ blob: string; payload: BridgeBlobPayload; byteLength: number }> {
  const nowSec =
    typeof input.issuedAtSec === 'number' && Number.isFinite(input.issuedAtSec)
      ? Math.floor(input.issuedAtSec)
      : Math.floor(Date.now() / 1000);
  const ttlSec = Math.max(
    60,
    Math.min(
      365 * 24 * 60 * 60,
      typeof input.ttlSeconds === 'number' && Number.isFinite(input.ttlSeconds)
        ? Math.floor(input.ttlSeconds)
        : DEFAULT_BRIDGE_TTL_SEC
    )
  );

  const payload: BridgeBlobPayload = {
    version: 1,
    issued_at: nowSec,
    expires_at: nowSec + ttlSec,
    relays: normalizeBridgeEntries(input.relays).slice(0, 4),
    nodes: normalizeBridgeEntries(input.nodes).slice(0, 8),
  };

  const jsonBytes = new TextEncoder().encode(JSON.stringify(payload));
  const compressed = await compressDeflateRaw(jsonBytes);
  const payloadB64 = encodeBase64Url(compressed);

  const privateKey = await importEd25519PrivateKey(privateKeyRaw);
  const signingBytes = new TextEncoder().encode(payloadB64);
  const sigBuffer = await crypto.subtle.sign('Ed25519', privateKey, toArrayBuffer(signingBytes));
  const sigB64 = encodeBase64Url(new Uint8Array(sigBuffer));

  const blob = `${SENTRA_BRIDGE_PREFIX}${payloadB64}.${sigB64}`;
  return {
    blob,
    payload,
    byteLength: blob.length,
  };
}

/**
 * Verifies the Ed25519 signature over `<payload_b64url>` BEFORE decompressing,
 * then checks payload schema and expiration.
 */
export async function verifyAndDecodeBridgeBlob(
  rawBlob: string,
  publicKeyRaw: string,
  nowSec: number = Math.floor(Date.now() / 1000)
): Promise<VerifyBridgeBlobResult> {
  const trimmed = String(rawBlob || '').trim();
  if (!trimmed.startsWith(SENTRA_BRIDGE_PREFIX)) {
    return {
      ok: false,
      code: 'INVALID_BRIDGE_PREFIX',
      error: 'فرمت کد آفلاین معتبر نیست (باید با sentra-bridge://v1/ شروع شود).',
    };
  }

  const body = trimmed.slice(SENTRA_BRIDGE_PREFIX.length);
  const parts = body.split('.');
  if (parts.length !== 2 || !parts[0] || !parts[1]) {
    return {
      ok: false,
      code: 'INVALID_BRIDGE_FORMAT',
      error: 'ساختار امضا یا داده در کد آفلاین ناقص است.',
    };
  }

  const [payloadB64, sigB64] = parts;
  let sigBytes: Uint8Array;
  let compressedBytes: Uint8Array;
  try {
    sigBytes = decodeBase64Url(sigB64);
    compressedBytes = decodeBase64Url(payloadB64);
  } catch {
    return {
      ok: false,
      code: 'INVALID_BRIDGE_ENCODING',
      error: 'کدگذاری Base64URL در کد آفلاین معتبر نیست.',
    };
  }

  if (sigBytes.length !== 64) {
    return {
      ok: false,
      code: 'INVALID_SIGNATURE_LENGTH',
      error: 'طول امضای Ed25519 نامعتبر است.',
    };
  }

  let signatureValid = false;
  try {
    const publicKey = await importEd25519PublicKey(publicKeyRaw);
    const signedBytes = new TextEncoder().encode(payloadB64);
    signatureValid = await crypto.subtle.verify(
      'Ed25519',
      publicKey,
      toArrayBuffer(sigBytes),
      toArrayBuffer(signedBytes)
    );
  } catch {
    return {
      ok: false,
      code: 'SIGNATURE_VERIFY_ERROR',
      error: 'امکان بررسی امضای کد آفلاین وجود ندارد.',
    };
  }

  if (!signatureValid) {
    return {
      ok: false,
      code: 'INVALID_SIGNATURE',
      error: 'امضای دیجیتال کد آفلاین نامعتبر یا دستکاری شده است.',
    };
  }

  let decompressed: Uint8Array;
  try {
    decompressed = await decompressWithLimit(compressedBytes, 'deflate-raw');
  } catch {
    try {
      decompressed = await decompressWithLimit(compressedBytes, 'gzip');
    } catch {
      return {
        ok: false,
        code: 'DECOMPRESS_FAILED',
        error: 'فشرده‌گشایی داده کد آفلاین ناموفق بود.',
      };
    }
  }

  let parsed: BridgeBlobPayload;
  try {
    parsed = JSON.parse(new TextDecoder().decode(decompressed)) as BridgeBlobPayload;
  } catch {
    return {
      ok: false,
      code: 'INVALID_PAYLOAD_JSON',
      error: 'ساختار JSON کد آفلاین معتبر نیست.',
    };
  }

  if (!parsed || parsed.version !== 1) {
    return {
      ok: false,
      code: 'UNSUPPORTED_VERSION',
      error: 'نسخه کد آفلاین پشتیبانی نمی‌شود.',
    };
  }

  if (
    !Number.isFinite(parsed.expires_at) ||
    !Number.isFinite(parsed.issued_at) ||
    parsed.expires_at <= nowSec
  ) {
    return {
      ok: false,
      code: 'BRIDGE_EXPIRED',
      error: 'تاریخ اعتبار این کد آفلاین به پایان رسیده است.',
    };
  }

  return {
    ok: true,
    payload: {
      version: 1,
      issued_at: Math.floor(parsed.issued_at),
      expires_at: Math.floor(parsed.expires_at),
      relays: Array.isArray(parsed.relays) ? normalizeBridgeEntries(parsed.relays) : [],
      nodes: Array.isArray(parsed.nodes) ? normalizeBridgeEntries(parsed.nodes) : [],
    },
  };
}

// ============================================================================
// Pure-TypeScript ISO/IEC 18004 QR Code Generator (EC Level L, Versions 1..25)
// + Zero-Dependency Grayscale PNG Encoder (`renderQrPngBytes`)
// ============================================================================

const VERSION_L_TABLE: ReadonlyArray<[number, number, number, number, number, number]> = [
  [0, 0, 0, 0, 0, 0],
  [26, 7, 1, 19, 0, 0],
  [44, 10, 1, 34, 0, 0],
  [70, 15, 1, 55, 0, 0],
  [100, 20, 1, 80, 0, 0],
  [134, 26, 1, 108, 0, 0],
  [172, 18, 2, 68, 0, 0],
  [196, 20, 2, 78, 0, 0],
  [242, 24, 2, 97, 0, 0],
  [292, 30, 2, 116, 0, 0],
  [346, 18, 2, 68, 2, 69],
  [404, 20, 4, 81, 0, 0],
  [466, 24, 2, 92, 2, 93],
  [532, 26, 4, 107, 0, 0],
  [581, 30, 3, 115, 1, 116],
  [655, 22, 5, 87, 1, 88],
  [733, 24, 5, 98, 1, 99],
  [815, 28, 1, 107, 5, 108],
  [901, 30, 5, 120, 1, 121],
  [991, 28, 3, 113, 4, 114],
  [1085, 28, 3, 107, 5, 108],
  [1156, 28, 4, 116, 4, 117],
  [1258, 28, 2, 111, 7, 112],
  [1364, 30, 4, 121, 5, 122],
  [1474, 30, 6, 117, 4, 118],
  [1588, 26, 8, 106, 4, 107],
];

const ALIGNMENT_POSITIONS: ReadonlyArray<ReadonlyArray<number>> = [
  [],
  [],
  [6, 18],
  [6, 22],
  [6, 26],
  [6, 30],
  [6, 34],
  [6, 22, 38],
  [6, 24, 42],
  [6, 26, 46],
  [6, 28, 50],
  [6, 30, 54],
  [6, 32, 58],
  [6, 34, 62],
  [6, 26, 46, 66],
  [6, 26, 48, 70],
  [6, 26, 50, 74],
  [6, 30, 54, 78],
  [6, 30, 56, 82],
  [6, 30, 58, 86],
  [6, 34, 62, 90],
  [6, 28, 50, 72, 94],
  [6, 26, 50, 74, 98],
  [6, 30, 54, 78, 102],
  [6, 28, 54, 80, 106],
  [6, 32, 58, 84, 110],
];

const GF_EXP = new Uint8Array(512);
const GF_LOG = new Uint8Array(256);
(() => {
  let x = 1;
  for (let i = 0; i < 255; i++) {
    GF_EXP[i] = x;
    GF_LOG[x] = i;
    x <<= 1;
    if (x & 0x100) x ^= 0x11d;
  }
  for (let i = 255; i < 512; i++) {
    GF_EXP[i] = GF_EXP[i - 255];
  }
})();

function gfMul(a: number, b: number): number {
  if (a === 0 || b === 0) return 0;
  return GF_EXP[GF_LOG[a] + GF_LOG[b]];
}

function rsGeneratorPoly(degree: number): Uint8Array {
  let poly = new Uint8Array([1]);
  for (let i = 0; i < degree; i++) {
    const next = new Uint8Array(poly.length + 1);
    const factor = GF_EXP[i];
    for (let j = 0; j < poly.length; j++) {
      next[j] ^= poly[j];
      next[j + 1] ^= gfMul(poly[j], factor);
    }
    poly = next;
  }
  return poly;
}

function rsComputeRemainder(data: Uint8Array, ecLen: number): Uint8Array {
  const gen = rsGeneratorPoly(ecLen);
  const rem = new Uint8Array(ecLen);
  for (let i = 0; i < data.length; i++) {
    const factor = data[i] ^ rem[0];
    rem.copyWithin(0, 1);
    rem[ecLen - 1] = 0;
    if (factor !== 0) {
      for (let j = 0; j < ecLen; j++) {
        rem[j] ^= gfMul(gen[j + 1], factor);
      }
    }
  }
  return rem;
}

function encodeFormatBits(ecLevelBits: number, maskPattern: number): number {
  const data = (ecLevelBits << 3) | (maskPattern & 7);
  let rem = data << 10;
  const poly = 0x537;
  for (let i = 14; i >= 10; i--) {
    if ((rem >> i) & 1) {
      rem ^= poly << (i - 10);
    }
  }
  return ((data << 10) | rem) ^ 0x5412;
}

function encodeVersionBits(version: number): number {
  let rem = version << 12;
  const poly = 0x1f25;
  for (let i = 17; i >= 12; i--) {
    if ((rem >> i) & 1) {
      rem ^= poly << (i - 12);
    }
  }
  return (version << 12) | rem;
}

export interface QrMatrix {
  version: number;
  size: number;
  modules: boolean[][];
}

export function generateQrMatrix(text: string): QrMatrix {
  const bytes = new TextEncoder().encode(String(text || ''));
  let version = 1;
  let found = false;

  for (let v = 1; v < VERSION_L_TABLE.length; v++) {
    const [, , g1Blocks, g1Data, g2Blocks, g2Data] = VERSION_L_TABLE[v];
    const totalDataCw = g1Blocks * g1Data + g2Blocks * g2Data;
    const countBits = v <= 9 ? 8 : 16;
    const capacityBytes = Math.floor((totalDataCw * 8 - 4 - countBits) / 8);
    if (bytes.length <= capacityBytes) {
      version = v;
      found = true;
      break;
    }
  }

  if (!found) {
    throw new Error(`QR payload (${bytes.length} bytes) exceeds maximum supported capacity.`);
  }

  const [, ecPerBlock, g1Blocks, g1Data, g2Blocks, g2Data] = VERSION_L_TABLE[version];
  const totalDataCw = g1Blocks * g1Data + g2Blocks * g2Data;
  const countBits = version <= 9 ? 8 : 16;

  const bits: number[] = [];
  const pushBits = (val: number, len: number) => {
    for (let i = len - 1; i >= 0; i--) {
      bits.push((val >> i) & 1);
    }
  };

  pushBits(0b0100, 4);
  pushBits(bytes.length, countBits);
  for (let i = 0; i < bytes.length; i++) {
    pushBits(bytes[i], 8);
  }
  const maxDataBits = totalDataCw * 8;
  const terminator = Math.min(4, maxDataBits - bits.length);
  pushBits(0, terminator);
  while (bits.length % 8 !== 0) bits.push(0);

  const dataCw = new Uint8Array(totalDataCw);
  let cwIdx = 0;
  for (let i = 0; i < bits.length && cwIdx < totalDataCw; i += 8) {
    let b = 0;
    for (let j = 0; j < 8; j++) b = (b << 1) | bits[i + j];
    dataCw[cwIdx++] = b;
  }
  const padBytes = [0xec, 0x11];
  let padIdx = 0;
  while (cwIdx < totalDataCw) {
    dataCw[cwIdx++] = padBytes[padIdx++ & 1];
  }

  const dataBlocks: Uint8Array[] = [];
  const ecBlocks: Uint8Array[] = [];
  let offset = 0;
  for (let i = 0; i < g1Blocks; i++) {
    const blk = dataCw.slice(offset, offset + g1Data);
    offset += g1Data;
    dataBlocks.push(blk);
    ecBlocks.push(rsComputeRemainder(blk, ecPerBlock));
  }
  for (let i = 0; i < g2Blocks; i++) {
    const blk = dataCw.slice(offset, offset + g2Data);
    offset += g2Data;
    dataBlocks.push(blk);
    ecBlocks.push(rsComputeRemainder(blk, ecPerBlock));
  }

  const finalCodewords: number[] = [];
  const maxDataLen = Math.max(g1Data, g2Data);
  for (let i = 0; i < maxDataLen; i++) {
    for (const blk of dataBlocks) {
      if (i < blk.length) finalCodewords.push(blk[i]);
    }
  }
  for (let i = 0; i < ecPerBlock; i++) {
    for (const blk of ecBlocks) {
      finalCodewords.push(blk[i]);
    }
  }

  const size = version * 4 + 17;
  const modules: boolean[][] = Array.from({ length: size }, () => Array(size).fill(false));
  const isFunction: boolean[][] = Array.from({ length: size }, () => Array(size).fill(false));

  const setFunc = (r: number, c: number, val: boolean) => {
    if (r >= 0 && r < size && c >= 0 && c < size) {
      modules[r][c] = val;
      isFunction[r][c] = true;
    }
  };

  const drawFinder = (top: number, left: number) => {
    for (let dr = -1; dr <= 7; dr++) {
      for (let dc = -1; dc <= 7; dc++) {
        const r = top + dr;
        const c = left + dc;
        if (r < 0 || r >= size || c < 0 || c >= size) continue;
        const inOuter = dr >= 0 && dr <= 6 && dc >= 0 && dc <= 6;
        const onBorder = dr === 0 || dr === 6 || dc === 0 || dc === 6;
        const inInner = dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4;
        setFunc(r, c, inOuter && (onBorder || inInner));
      }
    }
  };
  drawFinder(0, 0);
  drawFinder(0, size - 7);
  drawFinder(size - 7, 0);

  const align = ALIGNMENT_POSITIONS[version];
  for (const r of align) {
    for (const c of align) {
      if (isFunction[r][c]) continue;
      for (let dr = -2; dr <= 2; dr++) {
        for (let dc = -2; dc <= 2; dc++) {
          const dark = Math.max(Math.abs(dr), Math.abs(dc)) !== 1;
          setFunc(r + dr, c + dc, dark);
        }
      }
    }
  }

  for (let i = 8; i < size - 8; i++) {
    if (!isFunction[6][i]) setFunc(6, i, i % 2 === 0);
    if (!isFunction[i][6]) setFunc(i, 6, i % 2 === 0);
  }

  setFunc(size - 8, 8, true);
  for (let i = 0; i <= 8; i++) {
    if (!isFunction[8][i]) setFunc(8, i, false);
    if (!isFunction[i][8]) setFunc(i, 8, false);
  }
  for (let i = 0; i < 8; i++) {
    if (!isFunction[8][size - 1 - i]) setFunc(8, size - 1 - i, false);
    if (!isFunction[size - 1 - i][8]) setFunc(size - 1 - i, 8, false);
  }

  if (version >= 7) {
    const vBits = encodeVersionBits(version);
    for (let i = 0; i < 18; i++) {
      const bit = ((vBits >> i) & 1) === 1;
      const a = Math.floor(i / 3);
      const b = size - 11 + (i % 3);
      setFunc(a, b, bit);
      setFunc(b, a, bit);
    }
  }

  const maskPattern = 0;
  let bitIndex = 0;
  const totalBits = finalCodewords.length * 8;
  let upward = true;

  for (let right = size - 1; right >= 1; right -= 2) {
    if (right === 6) right = 5;
    for (let step = 0; step < size; step++) {
      const r = upward ? size - 1 - step : step;
      for (let j = 0; j < 2; j++) {
        const c = right - j;
        if (isFunction[r][c]) continue;
        let dark = false;
        if (bitIndex < totalBits) {
          const cw = finalCodewords[bitIndex >> 3];
          dark = ((cw >> (7 - (bitIndex & 7))) & 1) === 1;
          bitIndex++;
        }
        if ((r + c) % 2 === 0) dark = !dark;
        modules[r][c] = dark;
      }
    }
    upward = !upward;
  }

  const fmt = encodeFormatBits(0b01, maskPattern);
  for (let i = 0; i <= 5; i++) setFunc(8, i, ((fmt >> (14 - i)) & 1) === 1);
  setFunc(8, 7, ((fmt >> 8) & 1) === 1);
  setFunc(8, 8, ((fmt >> 7) & 1) === 1);
  setFunc(7, 8, ((fmt >> 6) & 1) === 1);
  for (let i = 0; i <= 5; i++) setFunc(5 - i, 8, ((fmt >> (5 - i)) & 1) === 1);

  for (let i = 0; i < 7; i++) setFunc(size - 1 - i, 8, ((fmt >> (14 - i)) & 1) === 1);
  for (let i = 0; i < 8; i++) setFunc(8, size - 8 + i, ((fmt >> (7 - i)) & 1) === 1);

  return { version, size, modules };
}

const CRC_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let n = 0; n < 256; n += 1) {
    let c = n;
    for (let k = 0; k < 8; k += 1) {
      c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
    }
    table[n] = c >>> 0;
  }
  return table;
})();

function crc32(bytes: Uint8Array): number {
  let c = 0xffffffff;
  for (let i = 0; i < bytes.length; i += 1) {
    c = CRC_TABLE[(c ^ bytes[i]) & 0xff] ^ (c >>> 8);
  }
  return (c ^ 0xffffffff) >>> 0;
}

function makePngChunk(type: string, data: Uint8Array): Uint8Array {
  const out = new Uint8Array(12 + data.length);
  const view = new DataView(out.buffer);
  view.setUint32(0, data.length, false);
  for (let i = 0; i < 4; i += 1) {
    out[4 + i] = type.charCodeAt(i);
  }
  out.set(data, 8);
  const crc = crc32(out.subarray(4, 8 + data.length));
  view.setUint32(8 + data.length, crc, false);
  return out;
}

/**
 * Renders a UTF-8 string into an in-memory PNG QR code (`image/png`) without
 * calling any external QR API.
 */
export async function renderQrPngBytes(
  text: string,
  options: { scale?: number; quietZone?: number } = {}
): Promise<Uint8Array> {
  const matrix = generateQrMatrix(text);
  const scale = Math.max(2, Math.min(12, Math.floor(options.scale ?? 5)));
  const quiet = Math.max(2, Math.min(8, Math.floor(options.quietZone ?? 4)));
  const dim = (matrix.size + quiet * 2) * scale;

  const stride = 1 + dim;
  const rawPixels = new Uint8Array(dim * stride);
  rawPixels.fill(0xff);

  for (let y = 0; y < dim; y += 1) {
    const rowOffset = y * stride;
    rawPixels[rowOffset] = 0x00; // PNG filter type 0 (None)
    const modY = Math.floor(y / scale) - quiet;
    if (modY < 0 || modY >= matrix.size) continue;
    const modRow = matrix.modules[modY];
    for (let x = 0; x < dim; x += 1) {
      const modX = Math.floor(x / scale) - quiet;
      if (modX >= 0 && modX < matrix.size && modRow[modX]) {
        rawPixels[rowOffset + 1 + x] = 0x00;
      }
    }
  }

  const ihdr = new Uint8Array(13);
  const ihdrView = new DataView(ihdr.buffer);
  ihdrView.setUint32(0, dim, false);
  ihdrView.setUint32(4, dim, false);
  ihdr[8] = 8; // bit depth
  ihdr[9] = 0; // grayscale
  ihdr[10] = 0; // compression method
  ihdr[11] = 0; // filter method
  ihdr[12] = 0; // interlace none

  const idatPayload = await compressZlib(rawPixels);
  const signature = new Uint8Array([137, 80, 78, 71, 13, 10, 26, 10]);
  const ihdrChunk = makePngChunk('IHDR', ihdr);
  const idatChunk = makePngChunk('IDAT', idatPayload);
  const iendChunk = makePngChunk('IEND', new Uint8Array(0));

  const png = new Uint8Array(
    signature.length + ihdrChunk.length + idatChunk.length + iendChunk.length
  );
  let pos = 0;
  png.set(signature, pos);
  pos += signature.length;
  png.set(ihdrChunk, pos);
  pos += ihdrChunk.length;
  png.set(idatChunk, pos);
  pos += idatChunk.length;
  png.set(iendChunk, pos);
  return png;
}
