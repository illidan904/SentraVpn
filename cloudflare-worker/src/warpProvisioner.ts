/**
 * One-Click Cloudflare WARP Free Account Provisioner for SentraVPN.
 *
 * - Generates genuine RFC 7748 Curve25519 (X25519) WireGuard keypairs in pure TypeScript
 *   using native BigInt modular arithmetic (zero native dependencies; works identically
 *   in Cloudflare Workers and Node.js test environments).
 * - Registers a free WARP client via `POST https://api.cloudflareclient.com/v0a2158/reg`.
 * - Decodes `client_id` base64 into the 3-byte WireGuard `reserved` tuple `[b0, b1, b2]`.
 * - Persists the active credential bundle into D1 `warp_accounts` using parameterized SQL.
 */

import { WARP_DEFAULT_PEER_PUBLIC_KEY } from './gamingUdpPool.ts';

export const CLOUDFLARE_WARP_REG_URL = 'https://api.cloudflareclient.com/v0a2158/reg';

const P = (1n << 255n) - 19n;
const A24 = 121665n;

function mod(x: bigint): bigint {
  const r = x % P;
  return r >= 0n ? r : r + P;
}

function modPow(base: bigint, exp: bigint): bigint {
  let result = 1n;
  let b = mod(base);
  let e = exp;
  while (e > 0n) {
    if ((e & 1n) === 1n) {
      result = (result * b) % P;
    }
    b = (b * b) % P;
    e >>= 1n;
  }
  return result;
}

function decodeLittleEndian25519(bytes: Uint8Array): bigint {
  let n = 0n;
  for (let i = 0; i < 32; i++) {
    const byteVal = i === 31 ? bytes[i] & 0x7f : bytes[i];
    n |= BigInt(byteVal) << BigInt(8 * i);
  }
  return n;
}

function encodeLittleEndian32(n: bigint): Uint8Array {
  const out = new Uint8Array(32);
  let val = mod(n);
  for (let i = 0; i < 32; i++) {
    out[i] = Number(val & 0xffn);
    val >>= 8n;
  }
  return out;
}

function clampScalar(raw: Uint8Array): Uint8Array {
  if (raw.length !== 32) {
    throw new Error('X25519 private key must be exactly 32 bytes');
  }
  const k = new Uint8Array(raw);
  k[0] &= 248;
  k[31] &= 127;
  k[31] |= 64;
  return k;
}

/**
 * RFC 7748 X25519 Montgomery ladder scalar multiplication `X25519(k, u)`.
 */
export function x25519ScalarMult(scalarBytes: Uint8Array, uBytes: Uint8Array): Uint8Array {
  const kBytes = clampScalar(scalarBytes);
  let k = 0n;
  for (let i = 0; i < 32; i++) {
    k |= BigInt(kBytes[i]) << BigInt(8 * i);
  }

  const x1 = decodeLittleEndian25519(uBytes);
  let x2 = 1n;
  let z2 = 0n;
  let x3 = x1;
  let z3 = 1n;
  let swap = 0n;

  for (let t = 254; t >= 0; t--) {
    const kt = (k >> BigInt(t)) & 1n;
    swap ^= kt;
    if (swap === 1n) {
      [x2, x3] = [x3, x2];
      [z2, z3] = [z3, z2];
    }
    swap = kt;

    const a = mod(x2 + z2);
    const aa = mod(a * a);
    const b = mod(x2 - z2);
    const bb = mod(b * b);
    const e = mod(aa - bb);
    const c = mod(x3 + z3);
    const d = mod(x3 - z3);
    const da = mod(d * a);
    const cb = mod(c * b);
    const daPlusCb = mod(da + cb);
    const daMinusCb = mod(da - cb);

    x3 = mod(daPlusCb * daPlusCb);
    z3 = mod(x1 * mod(daMinusCb * daMinusCb));
    x2 = mod(aa * bb);
    z2 = mod(e * mod(aa + mod(A24 * e)));
  }

  if (swap === 1n) {
    [x2, x3] = [x3, x2];
    [z2, z3] = [z3, z2];
  }

  const z2Inv = modPow(z2, P - 2n);
  return encodeLittleEndian32(mod(x2 * z2Inv));
}

/**
 * Computes the Curve25519 X25519 public key from a 32-byte private key (basepoint u = 9).
 */
export function x25519PublicFromPrivate(privateKeyBytes: Uint8Array): Uint8Array {
  const basepoint = new Uint8Array(32);
  basepoint[0] = 9;
  return x25519ScalarMult(privateKeyBytes, basepoint);
}

export function bytesToBase64(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

export function base64ToBytes(raw: string): Uint8Array {
  const cleaned = raw.trim();
  const binary = atob(cleaned);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

export interface WarpKeypair {
  privateKeyBase64: string;
  publicKeyBase64: string;
}

/**
 * Generates a fresh clamped Curve25519 X25519 WireGuard keypair in base64 format.
 */
export function generateWarpX25519Keypair(): WarpKeypair {
  const rawPrivate = new Uint8Array(32);
  crypto.getRandomValues(rawPrivate);
  const clampedPrivate = clampScalar(rawPrivate);
  const publicBytes = x25519PublicFromPrivate(clampedPrivate);
  return {
    privateKeyBase64: bytesToBase64(clampedPrivate),
    publicKeyBase64: bytesToBase64(publicBytes),
  };
}

/**
 * Decodes Cloudflare WARP's base64 `client_id` into the 3-byte WireGuard `reserved` tuple.
 */
export function decodeWarpClientIdToReserved(clientIdBase64: string): [number, number, number] {
  const trimmed = String(clientIdBase64 || '').trim();
  if (!trimmed) {
    return [0, 0, 0];
  }
  try {
    const bytes = base64ToBytes(trimmed);
    if (bytes.length >= 3) {
      return [bytes[0] & 0xff, bytes[1] & 0xff, bytes[2] & 0xff];
    }
  } catch {
    // Fall back safely on malformed client_id
  }
  return [0, 0, 0];
}

function normalizeCidr(address: string | undefined, suffix: '/32' | '/128', fallback: string): string {
  const clean = String(address || '').trim();
  if (!clean) return fallback;
  return clean.includes('/') ? clean : `${clean}${suffix}`;
}

export interface ProvisionedWarpAccount {
  accountId: string;
  privateKey: string;
  peerPublicKey: string;
  ipv4Address: string;
  ipv6Address: string;
  reserved: [number, number, number];
  licenseKey: string | null;
  activeCount: number;
}

interface CloudflareWarpRegResponse {
  id?: string;
  account?: {
    id?: string;
    license?: string;
  };
  config?: {
    client_id?: string;
    peers?: Array<{
      public_key?: string;
    }>;
    interface?: {
      addresses?: {
        v4?: string;
        v6?: string;
      };
    };
  };
}

export async function countActiveWarpAccounts(db: D1Database): Promise<number> {
  try {
    const row = await db
      .prepare('SELECT COUNT(*) AS total FROM warp_accounts WHERE is_active = 1')
      .first<{ total?: number }>();
    return Number(row?.total || 0);
  } catch {
    return 0;
  }
}

/**
 * Registers a free Cloudflare WARP client, decodes its 3-byte `reserved` client ID,
 * inserts an active row into D1 `warp_accounts`, and returns the provisioned summary.
 */
export async function provisionFreeWarpAccount(
  db: D1Database,
  fetchImpl: typeof fetch = fetch
): Promise<ProvisionedWarpAccount> {
  const { privateKeyBase64, publicKeyBase64 } = generateWarpX25519Keypair();

  const response = await fetchImpl(CLOUDFLARE_WARP_REG_URL, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json; charset=UTF-8',
      'User-Agent': 'okhttp/3.12.1',
      'CF-Client-Version': 'a-6.11-2223',
    },
    body: JSON.stringify({
      key: publicKeyBase64,
      install_id: '',
      fcm_token: '',
      tos: new Date().toISOString(),
      type: 'Android',
      model: 'SentraVPN',
      locale: 'en_US',
    }),
  });

  if (!response.ok) {
    const detail = await response.text().catch(() => '');
    throw new Error(
      `Cloudflare WARP registration failed (HTTP ${response.status})${detail ? `: ${detail.slice(0, 140)}` : ''}`
    );
  }

  const data = (await response.json()) as CloudflareWarpRegResponse;
  const accountId = String(data.id || data.account?.id || '').trim();
  const clientId = String(data.config?.client_id || '').trim();
  if (!accountId || !clientId) {
    throw new Error('Cloudflare WARP registration response missing account_id or client_id');
  }

  const reserved = decodeWarpClientIdToReserved(clientId);
  const peerPublicKey =
    String(data.config?.peers?.[0]?.public_key || '').trim() || WARP_DEFAULT_PEER_PUBLIC_KEY;
  const ipv4Address = normalizeCidr(data.config?.interface?.addresses?.v4, '/32', '172.16.0.2/32');
  const ipv6Address = normalizeCidr(
    data.config?.interface?.addresses?.v6,
    '/128',
    '2606:4700:110:8a36:df92:102a:9602:fa18/128'
  );
  const licenseKey = String(data.account?.license || '').trim() || null;

  await db
    .prepare(
      `INSERT INTO warp_accounts (
        account_id, private_key, public_key, ipv4_address, ipv6_address, reserved, license_key, is_active
      ) VALUES (?, ?, ?, ?, ?, ?, ?, 1)`
    )
    .bind(
      accountId,
      privateKeyBase64,
      peerPublicKey,
      ipv4Address,
      ipv6Address,
      JSON.stringify(reserved),
      licenseKey
    )
    .run();

  const activeCount = await countActiveWarpAccounts(db);

  return {
    accountId,
    privateKey: privateKeyBase64,
    peerPublicKey,
    ipv4Address,
    ipv6Address,
    reserved,
    licenseKey,
    activeCount,
  };
}
