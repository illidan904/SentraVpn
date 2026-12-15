import type { Env } from './types.ts';

const encoder = new TextEncoder();
const decoder = new TextDecoder();

export interface DonatedPanelCredentials {
  username?: string;
  password?: string;
  api_key?: string;
  admin_path?: string;
  admin_uuid?: string;
}

function bytesToBase64Url(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function base64UrlToBytes(input: string): Uint8Array<ArrayBuffer> {
  const normalized = input.replace(/-/g, '+').replace(/_/g, '/');
  const pad = normalized.length % 4 === 0 ? '' : '='.repeat(4 - (normalized.length % 4));
  const binary = atob(normalized + pad);
  const out = new Uint8Array(new ArrayBuffer(binary.length));
  for (let i = 0; i < binary.length; i += 1) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

/**
 * Derives a deterministic 256-bit AES-GCM key from `PANEL_VAULT_KEY` via SHA-256
 * (byte-for-byte compatible with Go's `sha256.Sum256([]byte(key))` + `cipher.NewGCM`).
 */
async function importVaultAesKey(rawVaultKey: string): Promise<CryptoKey> {
  const trimmed = String(rawVaultKey || '').trim();
  if (trimmed.length < 16) {
    throw new Error('PANEL_VAULT_KEY must be configured with at least 16 characters.');
  }
  const digest = await crypto.subtle.digest('SHA-256', encoder.encode(trimmed));
  return await crypto.subtle.importKey('raw', digest, { name: 'AES-GCM', length: 256 }, false, [
    'encrypt',
    'decrypt',
  ]);
}

export function resolvePanelVaultKey(env?: Pick<Env, 'PANEL_VAULT_KEY'> | null): string {
  const key = typeof env?.PANEL_VAULT_KEY === 'string' ? env.PANEL_VAULT_KEY.trim() : '';
  if (key.length < 16) {
    throw new Error('PANEL_VAULT_KEY is missing or shorter than 16 characters.');
  }
  return key;
}

/**
 * Encrypts panel credentials as AES-256-GCM ciphertext in cross-runtime format:
 * `v1:<base64url(12-byte-iv)>:<base64url(ciphertext||16-byte-tag)>`.
 */
export async function encryptPanelCredentials(
  creds: DonatedPanelCredentials,
  vaultKey: string
): Promise<string> {
  const aesKey = await importVaultAesKey(vaultKey);
  const iv = new Uint8Array(new ArrayBuffer(12));
  crypto.getRandomValues(iv);

  const plaintext = encoder.encode(JSON.stringify(creds));
  const encrypted = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, aesKey, plaintext);
  return `v1:${bytesToBase64Url(iv)}:${bytesToBase64Url(new Uint8Array(encrypted))}`;
}

/**
 * Decrypts AES-256-GCM credentials produced by either `cloudflare-worker` or `node-harvester-go`.
 */
export async function decryptPanelCredentials(
  encryptedBlob: string,
  vaultKey: string
): Promise<DonatedPanelCredentials> {
  const raw = String(encryptedBlob || '').trim();
  const parts = raw.split(':');
  if (parts.length !== 3 || parts[0] !== 'v1' || !parts[1] || !parts[2]) {
    throw new Error('Malformed encrypted panel credentials payload.');
  }
  const aesKey = await importVaultAesKey(vaultKey);
  const iv = base64UrlToBytes(parts[1]);
  if (iv.byteLength !== 12) {
    throw new Error('Invalid AES-256-GCM IV length.');
  }
  const ciphertext = base64UrlToBytes(parts[2]);
  const decrypted = await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, aesKey, ciphertext);
  const parsed = JSON.parse(decoder.decode(decrypted)) as unknown;
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error('Decrypted panel credentials payload is invalid.');
  }
  return parsed as DonatedPanelCredentials;
}

/**
 * Generates an unguessable 192-bit random subscription token for `/sub/<sub_token>`.
 */
export function generateProvisionedSubToken(): string {
  const bytes = new Uint8Array(24);
  crypto.getRandomValues(bytes);
  let hex = '';
  for (let i = 0; i < bytes.length; i += 1) {
    hex += bytes[i].toString(16).padStart(2, '0');
  }
  return `sp_${hex}`;
}

/**
 * Strips raw credentials, cookies, JWTs, and API keys from any diagnostic text before logging.
 */
export function redactPanelSecrets(text: string): string {
  return String(text || '')
    .replace(/(Bearer\s+)[A-Za-z0-9._\-~+/=]+/gi, '$1[REDACTED]')
    .replace(/(Hiddify-API-Key\s*[:=]\s*)[^\s,;]+/gi, '$1[REDACTED]')
    .replace(/(X-Api-Key\s*[:=]\s*)[^\s,;]+/gi, '$1[REDACTED]')
    .replace(/(Cookie\s*[:=]\s*)[^\r\n]+/gi, '$1[REDACTED]')
    .replace(/(password|secret|token|api_key|apikey)(\s*[:=]\s*"?)[^"&,\s}]+/gi, '$1$2[REDACTED]');
}
