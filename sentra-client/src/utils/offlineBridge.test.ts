import assert from 'node:assert/strict';
import test from 'node:test';
import type { AllowedRelayTarget } from '../types/sentra';
import {
  SENTRA_BRIDGE_PREFIX,
  VolunteerQuotaTracker,
  compressSdpCode,
  decodeQrFromImageData,
  decompressSdpCode,
  encodeBase64Url,
  encodeLanBridgeQr,
  isAllowedVolunteerRelayTarget,
  parseLanBridgeQr,
  verifyAndDecodeBridgeBlob,
} from './offlineBridge';
import { generateQrMatrix } from './qrSvg';

async function makeSignedBlob(
  payloadObj: Record<string, unknown>
): Promise<{ blob: string; publicKeyB64: string }> {
  const pair = (await crypto.subtle.generateKey(
    { name: 'Ed25519' },
    true,
    ['sign', 'verify']
  )) as CryptoKeyPair;
  const spki = new Uint8Array(await crypto.subtle.exportKey('spki', pair.publicKey));
  const rawPub32 = spki.slice(spki.length - 32);

  const jsonBytes = new TextEncoder().encode(JSON.stringify(payloadObj));
  const cs = new CompressionStream('deflate-raw');
  const writer = cs.writable.getWriter();
  await writer.write(jsonBytes);
  await writer.close();
  const compressed = new Uint8Array(await new Response(cs.readable).arrayBuffer());

  const payloadB64 = encodeBase64Url(compressed);
  const sig = new Uint8Array(
    await crypto.subtle.sign('Ed25519', pair.privateKey, new TextEncoder().encode(payloadB64))
  );
  return {
    blob: `${SENTRA_BRIDGE_PREFIX}${payloadB64}.${encodeBase64Url(sig)}`,
    publicKeyB64: encodeBase64Url(rawPub32),
  };
}

test('verifyAndDecodeBridgeBlob verifies Ed25519 BEFORE decompression and enforces expiry', async () => {
  const { blob, publicKeyB64 } = await makeSignedBlob({
    version: 1,
    issued_at: 1_700_000_000,
    expires_at: 1_700_050_000,
    relays: [{ tag: 'relay-0', protocol: 'vless', server: '1.2.3.4', port: 443 }],
    nodes: [{ tag: 'exit-0', protocol: 'vless', server: '5.6.7.8', port: 443 }],
  });

  const okPayload = await verifyAndDecodeBridgeBlob(blob, publicKeyB64, 1_700_000_100);
  assert.equal(okPayload.relays.length, 1);
  assert.equal(okPayload.nodes.length, 1);

  // Tamper payload with invalid non-deflate bytes -> signature failure must fire first
  const [, sigPart] = blob.slice(SENTRA_BRIDGE_PREFIX.length).split('.');
  const invalidDeflate = encodeBase64Url(new Uint8Array([255, 1, 2, 3, 250]));
  await assert.rejects(
    () =>
      verifyAndDecodeBridgeBlob(
        `${SENTRA_BRIDGE_PREFIX}${invalidDeflate}.${sigPart}`,
        publicKeyB64,
        1_700_000_100
      ),
    /BRIDGE_SIGNATURE_INVALID/
  );

  // Expired bundle rejected cleanly
  await assert.rejects(
    () => verifyAndDecodeBridgeBlob(blob, publicKeyB64, 1_700_060_000),
    /BRIDGE_EXPIRED/
  );
});

test('encodeLanBridgeQr and parseLanBridgeQr roundtrip valid LAN IPs and reject TUN/loopback IPs', () => {
  const qr = encodeLanBridgeQr({
    ip: '192.168.43.1',
    port: 10809,
    u: 'sentra_user',
    p: 's3cr3tPass',
  });
  const parsed = parseLanBridgeQr(qr);
  assert.equal(parsed.ip, '192.168.43.1');
  assert.equal(parsed.port, 10809);
  assert.equal(parsed.u, 'sentra_user');
  assert.equal(parsed.p, 's3cr3tPass');

  assert.throws(
    () =>
      encodeLanBridgeQr({
        ip: '127.0.0.1',
        port: 10809,
        u: 'u',
        p: 'p',
      }),
    /INVALID_LAN_IP/
  );
  assert.throws(
    () =>
      encodeLanBridgeQr({
        ip: '172.19.0.1',
        port: 10809,
        u: 'u',
        p: 'p',
      }),
    /INVALID_LAN_IP/
  );
});

test('compressSdpCode and decompressSdpCode roundtrip compact WebRTC SDP bundles', async () => {
  const code = await compressSdpCode({
    kind: 'offer',
    target_id: 'node-1',
    sdp: 'v=0\r\no=- 999 2 IN IP4 203.0.113.10\r\ns=-\r\nt=0 0\r\na=ice-ufrag:abcd\r\n',
  });
  assert.ok(code.startsWith('sentra-sdp://v1/'));
  const decoded = await decompressSdpCode(code);
  assert.equal(decoded.kind, 'offer');
  assert.equal(decoded.target_id, 'node-1');
  assert.ok(decoded.sdp.includes('ice-ufrag:abcd'));
});

test('Volunteer relay safety rejects private/unlisted hosts and pauses at daily GB cap', () => {
  const allowlist: AllowedRelayTarget[] = [
    { id: 'node-1', host: '198.51.100.44', port: 443, protocol: 'vless', label: 'DE Entry' },
  ];

  assert.equal(isAllowedVolunteerRelayTarget('127.0.0.1', 443, allowlist), null);
  assert.equal(isAllowedVolunteerRelayTarget('192.168.1.10', 443, allowlist), null);
  assert.equal(isAllowedVolunteerRelayTarget('example.com', 443, allowlist), null);
  assert.equal(isAllowedVolunteerRelayTarget('198.51.100.44', 8080, allowlist), null);
  assert.equal(isAllowedVolunteerRelayTarget('198.51.100.44', 443, allowlist)?.id, 'node-1');

  const tracker = new VolunteerQuotaTracker({
    dailyCapGb: 1,
    maxMbps: 25,
    nowMs: Date.UTC(2026, 5, 1, 12, 0, 0),
  });
  const halfGb = 512 * 1024 * 1024;
  let snap = tracker.recordBytes(halfGb, Date.UTC(2026, 5, 1, 12, 5, 0));
  assert.equal(snap.maxMbps, 20); // clamped to 2..20
  assert.equal(snap.isPausedQuota, false);

  snap = tracker.recordBytes(halfGb, Date.UTC(2026, 5, 1, 12, 10, 0));
  assert.equal(snap.isPausedQuota, true);
});

test('qrSvg renders v1..v25 QR matrices that decode cleanly with jsQR', () => {
  const payload = `${SENTRA_BRIDGE_PREFIX}${'A'.repeat(650)}.${'B'.repeat(86)}`;
  const matrix = generateQrMatrix(payload);
  assert.ok(matrix.version >= 16, `Expected v16+ QR matrix, got v${matrix.version}`);

  const quiet = 4;
  const scale = 3;
  const dim = (matrix.size + quiet * 2) * scale;
  const rgba = new Uint8ClampedArray(dim * dim * 4);
  for (let y = 0; y < dim; y++) {
    const my = Math.floor(y / scale) - quiet;
    for (let x = 0; x < dim; x++) {
      const mx = Math.floor(x / scale) - quiet;
      const dark = my >= 0 && my < matrix.size && mx >= 0 && mx < matrix.size && matrix.modules[my][mx];
      const v = dark ? 0 : 255;
      const idx = (y * dim + x) * 4;
      rgba[idx] = v;
      rgba[idx + 1] = v;
      rgba[idx + 2] = v;
      rgba[idx + 3] = 255;
    }
  }
  const decoded = decodeQrFromImageData(rgba, dim, dim);
  assert.equal(decoded, payload);
});
