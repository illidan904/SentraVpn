import assert from 'node:assert/strict';
import test from 'node:test';
import {
  bytesToBase64,
  decodeWarpClientIdToReserved,
  generateWarpX25519Keypair,
  provisionFreeWarpAccount,
  x25519ScalarMult,
} from '../warpProvisioner.ts';
import { resolveActiveWarpAccount } from '../gamingUdpPool.ts';
import type { Env } from '../types.ts';

function hexToBytes(hex: string): Uint8Array {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

test('RFC 7748 X25519 scalar multiplication matches official test vector', () => {
  // RFC 7748 Section 5.2 Test Vector #1
  const scalar = hexToBytes('a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4');
  const uCoord = hexToBytes('e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c');
  const expected = 'c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552';

  const result = x25519ScalarMult(scalar, uCoord);
  assert.equal(bytesToHex(result), expected);
});

test('generateWarpX25519Keypair generates valid 32-byte base64 WireGuard keys', () => {
  const kp = generateWarpX25519Keypair();
  assert.equal(Buffer.from(kp.privateKeyBase64, 'base64').length, 32);
  assert.equal(Buffer.from(kp.publicKeyBase64, 'base64').length, 32);
  assert.notEqual(kp.privateKeyBase64, kp.publicKeyBase64);
});

test('decodeWarpClientIdToReserved decodes 3-byte client_id base64 accurately', () => {
  const clientId = bytesToBase64(new Uint8Array([194, 41, 7]));
  assert.deepEqual(decodeWarpClientIdToReserved(clientId), [194, 41, 7]);
  assert.deepEqual(decodeWarpClientIdToReserved(''), [0, 0, 0]);
});

test('provisionFreeWarpAccount registers via Cloudflare API, inserts into D1, and resolves in gamingUdpPool', async () => {
  const rows: Array<Record<string, unknown>> = [];
  let lastBoundArgs: unknown[] = [];

  const mockDb = {
    prepare(sql: string) {
      const normalized = sql.replace(/\s+/g, ' ').trim();
      const stmt = {
        args: [] as unknown[],
        bind(...args: unknown[]) {
          stmt.args = args;
          return stmt;
        },
        async run() {
          if (normalized.startsWith('INSERT INTO warp_accounts')) {
            lastBoundArgs = stmt.args;
            rows.push({
              id: rows.length + 1,
              account_id: stmt.args[0],
              private_key: stmt.args[1],
              public_key: stmt.args[2],
              ipv4_address: stmt.args[3],
              ipv6_address: stmt.args[4],
              reserved: stmt.args[5],
              license_key: stmt.args[6],
              is_active: 1,
            });
          }
          return { success: true };
        },
        async first<T>() {
          if (normalized.includes('COUNT(*)')) {
            return { total: rows.filter((r) => r.is_active === 1).length } as T;
          }
          if (normalized.includes('FROM warp_accounts')) {
            const active = rows.filter((r) => r.is_active === 1);
            return (active[active.length - 1] ?? null) as T;
          }
          return null as T;
        },
        async all<T>() {
          return { results: rows as T[] };
        },
      };
      return stmt;
    },
  } as unknown as D1Database;

  const clientIdBase64 = bytesToBase64(new Uint8Array([42, 117, 209]));
  const peerPub = 'bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=';

  let capturedMethod = '';
  let capturedBody: Record<string, unknown> = {};
  const mockFetch = (async (_url: RequestInfo | URL, init?: RequestInit) => {
    capturedMethod = String(init?.method || '');
    capturedBody = JSON.parse(String(init?.body || '{}')) as Record<string, unknown>;
    return new Response(
      JSON.stringify({
        id: 'warp-acc-001',
        account: { id: 'warp-acc-001', license: 'lic-free-123' },
        config: {
          client_id: clientIdBase64,
          peers: [{ public_key: peerPub }],
          interface: {
            addresses: {
              v4: '172.16.0.2',
              v6: '2606:4700:110:8a36::2',
            },
          },
        },
      }),
      { status: 200, headers: { 'Content-Type': 'application/json' } }
    );
  }) as typeof fetch;

  const provisioned = await provisionFreeWarpAccount(mockDb, mockFetch);

  assert.equal(capturedMethod, 'POST');
  assert.equal(typeof capturedBody.key, 'string');
  assert.equal(Buffer.from(String(capturedBody.key), 'base64').length, 32);

  assert.equal(provisioned.accountId, 'warp-acc-001');
  assert.equal(provisioned.ipv4Address, '172.16.0.2/32');
  assert.equal(provisioned.ipv6Address, '2606:4700:110:8a36::2/128');
  assert.deepEqual(provisioned.reserved, [42, 117, 209]);
  assert.equal(provisioned.peerPublicKey, peerPub);
  assert.equal(provisioned.activeCount, 1);
  assert.equal(lastBoundArgs[0], 'warp-acc-001');
  assert.equal(lastBoundArgs[5], '[42,117,209]');

  // Regression check: resolveActiveWarpAccount must immediately resolve the newly provisioned row
  const resolved = await resolveActiveWarpAccount({ DB: mockDb } as unknown as Env, []);
  assert.ok(resolved);
  assert.equal(resolved.source, 'warp_accounts');
  assert.equal(resolved.private_key, provisioned.privateKey);
  assert.equal(resolved.peer_public_key, peerPub);
  assert.deepEqual(resolved.reserved, [42, 117, 209]);
  assert.deepEqual(resolved.local_address, ['172.16.0.2/32', '2606:4700:110:8a36::2/128']);
});
