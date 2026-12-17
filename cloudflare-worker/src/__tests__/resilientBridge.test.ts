import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import jsQR from 'jsqr';
import {
  SENTRA_BRIDGE_PREFIX,
  buildAndSignBridgeBlob,
  encodeBase64Url,
  generateQrMatrix,
  renderQrPngBytes,
  verifyAndDecodeBridgeBlob,
} from '../bridgeBlob.ts';
import { routeRequest } from '../routes.ts';
import { ADMIN_ONLY_ERROR_TEXT } from '../telegramPanelFlows.ts';
import { handleTelegramWebhook } from '../telegramWebhook.ts';
import { setTursoClientFactoryForTests } from '../turso.ts';
import type { Env } from '../types.ts';
import { resetAllWorkerCachesForTests } from '../workerCache.ts';

function createSqliteD1Adapter(): { db: D1Database; sqlite: DatabaseSync } {
  const sqlite = new DatabaseSync(':memory:');
  const schemaPath = path.resolve(import.meta.dirname, '../../schema.sql');
  const sql = fs.readFileSync(schemaPath, 'utf8');
  for (const stmt of sql.split(';').map((s) => s.trim()).filter(Boolean)) {
    sqlite.exec(stmt);
  }

  const db = {
    prepare(query: string) {
      let params: unknown[] = [];
      const stmtObj = {
        bind(...args: unknown[]) {
          params = args;
          return stmtObj;
        },
        async first<T = Record<string, unknown>>() {
          const row = sqlite.prepare(query).get(...(params as never[])) as T | undefined;
          return row ?? null;
        },
        async all<T = Record<string, unknown>>() {
          const rows = sqlite.prepare(query).all(...(params as never[])) as T[];
          return { results: rows };
        },
        async run() {
          const info = sqlite.prepare(query).run(...(params as never[]));
          return {
            success: true,
            meta: { last_row_id: Number(info.lastInsertRowid) },
          };
        },
      };
      return stmtObj;
    },
  } as unknown as D1Database;

  return { db, sqlite };
}

function createSqliteTursoAdapter(): {
  sqlite: DatabaseSync;
  install: () => void;
  uninstall: () => void;
} {
  const sqlite = new DatabaseSync(':memory:');
  const executeStmt = async (stmt: { sql: string; args?: unknown[] } | string) => {
    const sql = typeof stmt === 'string' ? stmt : stmt.sql;
    const args = typeof stmt === 'string' ? [] : Array.isArray(stmt.args) ? stmt.args : [];
    const upper = sql.trim().toUpperCase();
    if (upper.startsWith('SELECT')) {
      const rows = sqlite.prepare(sql).all(...(args as never[])) as Array<Record<string, unknown>>;
      const columns = rows.length > 0 ? Object.keys(rows[0]) : [];
      return {
        columns,
        columnTypes: columns.map(() => ''),
        rows: rows as never[],
        rowsAffected: 0,
        lastInsertRowid: undefined,
        toJSON: () => ({}),
      };
    }
    const info = sqlite.prepare(sql).run(...(args as never[]));
    return {
      columns: [],
      columnTypes: [],
      rows: [],
      rowsAffected: Number(info.changes || 0),
      lastInsertRowid: BigInt(info.lastInsertRowid || 0),
      toJSON: () => ({}),
    };
  };

  return {
    sqlite,
    install: () => {
      setTursoClientFactoryForTests(() => ({
        execute: executeStmt as never,
        batch: async (stmts) => {
          const out = [];
          for (const s of stmts) {
            try {
              out.push(await executeStmt(s as { sql: string; args?: unknown[] } | string));
            } catch (err) {
              // Ignore duplicate column error during idempotent schema init
              if (!String(err).includes('duplicate column')) {
                throw err;
              }
            }
          }
          return out as never;
        },
        close: () => {},
      }));
    },
    uninstall: () => {
      setTursoClientFactoryForTests(null);
      sqlite.close();
    },
  };
}

async function generateEd25519TestPair(): Promise<{
  privateKeyB64: string;
  publicKeyB64: string;
}> {
  const pair = (await crypto.subtle.generateKey(
    { name: 'Ed25519' },
    true,
    ['sign', 'verify']
  )) as CryptoKeyPair;
  const pkcs8 = new Uint8Array(await crypto.subtle.exportKey('pkcs8', pair.privateKey));
  const spki = new Uint8Array(await crypto.subtle.exportKey('spki', pair.publicKey));
  return {
    privateKeyB64: encodeBase64Url(pkcs8),
    publicKeyB64: encodeBase64Url(spki),
  };
}

test('Ed25519 bridge blob signing, verification BEFORE decompression, and expiry checks', async () => {
  const { privateKeyB64, publicKeyB64 } = await generateEd25519TestPair();
  const { blob, byteLength } = await buildAndSignBridgeBlob(
    {
      relays: [
        {
          tag: 'domestic-relay-0',
          protocol: 'vless',
          server: 'ir-relay.example.net',
          port: 8443,
          uri: 'vless://11111111-1111-4111-8111-111111111111@ir-relay.example.net:8443?type=ws#IR-Relay',
        },
      ],
      nodes: [
        {
          tag: 'de-exit-1',
          protocol: 'vless',
          server: '198.51.100.10',
          port: 443,
          uri: 'vless://22222222-2222-4222-8222-222222222222@198.51.100.10:443?security=reality#DE',
        },
      ],
      issuedAtSec: 1_700_000_000,
      ttlSeconds: 3600,
    },
    privateKeyB64
  );

  assert.ok(blob.startsWith(SENTRA_BRIDGE_PREFIX));
  assert.ok(byteLength < 1500, `Expected QR-friendly compact blob, got ${byteLength} bytes`);

  const verified = await verifyAndDecodeBridgeBlob(blob, publicKeyB64, 1_700_000_100);
  assert.equal(verified.ok, true);
  if (verified.ok) {
    assert.equal(verified.payload.relays.length, 1);
    assert.equal(verified.payload.nodes.length, 1);
    assert.equal(verified.payload.relays[0].server, 'ir-relay.example.net');
  }

  // Tamper payload with invalid non-deflate bytes -> must fail Ed25519 BEFORE attempting decompression
  const [, sigPart] = blob.slice(SENTRA_BRIDGE_PREFIX.length).split('.');
  const fakeGarbageB64 = encodeBase64Url(new Uint8Array([0xff, 0x00, 0xfe, 0x01, 0xaa]));
  const tampered = await verifyAndDecodeBridgeBlob(
    `${SENTRA_BRIDGE_PREFIX}${fakeGarbageB64}.${sigPart}`,
    publicKeyB64,
    1_700_000_100
  );
  assert.equal(tampered.ok, false);
  if (!tampered.ok) {
    assert.equal(tampered.code, 'INVALID_SIGNATURE');
  }

  // Expired timestamp check
  const expired = await verifyAndDecodeBridgeBlob(blob, publicKeyB64, 1_700_004_000);
  assert.equal(expired.ok, false);
  if (!expired.ok) {
    assert.equal(expired.code, 'BRIDGE_EXPIRED');
  }
});

test('QR generator + grayscale PNG encoder renders a PNG that decodes back cleanly via jsQR', async () => {
  const { privateKeyB64 } = await generateEd25519TestPair();
  const { blob } = await buildAndSignBridgeBlob(
    {
      relays: [],
      nodes: [
        {
          tag: 'nl-1',
          protocol: 'vless',
          server: '203.0.113.5',
          port: 443,
          uri: 'vless://33333333-3333-4333-8333-333333333333@203.0.113.5:443#NL-1',
        },
      ],
    },
    privateKeyB64
  );

  const matrix = generateQrMatrix(blob);
  const pngBytes = await renderQrPngBytes(blob, { scale: 4, quietZone: 4 });
  assert.deepEqual(Array.from(pngBytes.subarray(0, 8)), [137, 80, 78, 71, 13, 10, 26, 10]);

  const quiet = 4;
  const scale = 4;
  const dim = (matrix.size + quiet * 2) * scale;
  const rgba = new Uint8ClampedArray(dim * dim * 4);
  for (let y = 0; y < dim; y++) {
    const my = Math.floor(y / scale) - quiet;
    for (let x = 0; x < dim; x++) {
      const mx = Math.floor(x / scale) - quiet;
      const dark =
        my >= 0 && my < matrix.size && mx >= 0 && mx < matrix.size && matrix.modules[my][mx];
      const v = dark ? 0 : 255;
      const idx = (y * dim + x) * 4;
      rgba[idx] = v;
      rgba[idx + 1] = v;
      rgba[idx + 2] = v;
      rgba[idx + 3] = 255;
    }
  }
  const decoded = jsQR(rgba, dim, dim);
  assert.ok(decoded, 'Expected QR matrix generated by bridgeBlob.ts to decode cleanly');
  assert.equal(decoded.data, blob);
});

test('Telegram admin-only /add_relay and /export_bridge block non-admins and work end-to-end for ADMIN_TG_IDS', async () => {
  resetAllWorkerCachesForTests();
  const { db, sqlite } = createSqliteD1Adapter();
  const turso = createSqliteTursoAdapter();
  turso.install();

  const { privateKeyB64, publicKeyB64 } = await generateEd25519TestPair();
  const exitCfg = JSON.stringify({
    type: 'vless',
    tag: 'de-exit-bridge',
    server: '198.51.100.77',
    server_port: 443,
    uuid: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',
  });
  sqlite
    .prepare(
      `INSERT INTO donated_outbounds (
        tag, protocol, server_address, server_port, config_json, compiled_outbound_json,
        status, health_score, latency_ms, country_code, country_name,
        allow_web, allow_download, allow_gaming, allow_static_ip
      ) VALUES ('de-exit-bridge', 'vless', '198.51.100.77', 443, ?, ?, 'active', 95, 42, 'DE', 'Germany 🇩🇪', 1, 1, 0, 0)`
    )
    .run(exitCfg, exitCfg);

  const originalFetch = globalThis.fetch;
  const tgMessages: Array<{ text: string; chatId: unknown }> = [];
  let sentPhotos = 0;

  globalThis.fetch = (async (input: string | URL | Request, init?: RequestInit) => {
    const url = String(input);
    if (url.includes('/sendMessage')) {
      const parsed = JSON.parse(String(init?.body || '{}')) as {
        chat_id?: unknown;
        text?: string;
      };
      tgMessages.push({ chatId: parsed.chat_id, text: parsed.text || '' });
    } else if (url.includes('/sendPhoto')) {
      sentPhotos += 1;
    }
    return new Response(JSON.stringify({ ok: true, result: { message_id: 1 } }), {
      status: 200,
      headers: { 'Content-Type': 'application/json' },
    });
  }) as typeof fetch;

  const env = {
    DB: db,
    TURSO_DATABASE_URL: 'https://turso.test.local',
    TURSO_AUTH_TOKEN: 'turso-test-token',
    TELEGRAM_BOT_TOKEN: '123456:TEST_TOKEN',
    ADMIN_TG_IDS: '99001',
    BRIDGE_SIGNING_PRIVATE_KEY: privateKeyB64,
  } as Env;

  try {
    // 1) Non-admin must be blocked from /add_relay and /export_bridge
    for (const cmd of [
      '/add_relay vless://11111111-1111-4111-8111-111111111111@ir-relay.sentra.test:8443#IR',
      '/export_bridge',
    ]) {
      const resp = await handleTelegramWebhook(
        new Request('https://worker.test/api/v1/telegram/webhook', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            update_id: 1,
            message: {
              message_id: 10,
              chat: { id: 55555, type: 'private' },
              from: { id: 55555, username: 'guest_user' },
              text: cmd,
            },
          }),
        }),
        env
      );
      assert.equal(resp.status, 200);
    }
    assert.equal(
      tgMessages.filter((m) => m.text.includes(ADMIN_ONLY_ERROR_TEXT)).length,
      2
    );

    // 2) Admin /add_relay inserts domestic transit relay with is_transit_only = 1 into Turso
    tgMessages.length = 0;
    await handleTelegramWebhook(
      new Request('https://worker.test/api/v1/telegram/webhook', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          update_id: 2,
          message: {
            message_id: 11,
            chat: { id: 99001, type: 'private' },
            from: { id: 99001, username: 'admin_user' },
            text: '/add_relay vless://11111111-1111-4111-8111-111111111111@ir-relay.sentra.test:8443?type=ws#IR-Transit',
          },
        }),
      }),
      env
    );

    const relayRows = turso.sqlite
      .prepare('SELECT server_address, server_port, is_transit_only, is_active FROM domestic_relays')
      .all() as Array<{ server_address: string; server_port: number; is_transit_only: number; is_active: number }>;
    assert.equal(relayRows.length, 1);
    assert.equal(relayRows[0].server_address, 'ir-relay.sentra.test');
    assert.equal(relayRows[0].server_port, 8443);
    assert.equal(relayRows[0].is_transit_only, 1);
    assert.equal(relayRows[0].is_active, 1);

    // 3) Admin /export_bridge generates valid Ed25519 sentra-bridge://v1/... + QR photo
    tgMessages.length = 0;
    sentPhotos = 0;
    await handleTelegramWebhook(
      new Request('https://worker.test/api/v1/telegram/webhook', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          update_id: 3,
          message: {
            message_id: 12,
            chat: { id: 99001, type: 'private' },
            from: { id: 99001, username: 'admin_user' },
            text: '/export_bridge',
          },
        }),
      }),
      env
    );

    assert.equal(sentPhotos, 1, 'Expected /export_bridge to send a QR PNG via sendPhoto');
    const blobMsg = tgMessages.find((m) => m.text.includes(SENTRA_BRIDGE_PREFIX));
    assert.ok(blobMsg, 'Expected /export_bridge to send text containing sentra-bridge://v1/...');
    const match = blobMsg.text.match(/sentra-bridge:\/\/v1\/[^\s`<]+/);
    assert.ok(match);

    const verified = await verifyAndDecodeBridgeBlob(match[0], publicKeyB64);
    assert.equal(verified.ok, true);
    if (verified.ok) {
      assert.equal(verified.payload.relays.length, 1);
      assert.equal(verified.payload.nodes.length, 1);
      assert.equal(verified.payload.relays[0].server, 'ir-relay.sentra.test');
      assert.equal(verified.payload.nodes[0].server, '198.51.100.77');
    }
  } finally {
    globalThis.fetch = originalFetch;
    turso.uninstall();
    sqlite.close();
  }
});

test('Volunteer WebRTC signaling validates relay allowlist, enforces 60s TTL & claim secret, and rate-limits spam', async () => {
  resetAllWorkerCachesForTests();
  const { db, sqlite } = createSqliteD1Adapter();
  const entryCfg = JSON.stringify({
    type: 'vless',
    tag: 'entry-fr',
    server: '203.0.113.88',
    server_port: 443,
    uuid: 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb',
  });
  sqlite
    .prepare(
      `INSERT INTO donated_outbounds (
        id, tag, protocol, server_address, server_port, config_json, compiled_outbound_json,
        status, health_score, latency_ms, country_code, country_name,
        allow_web, allow_download, allow_gaming, allow_static_ip
      ) VALUES (1, 'entry-fr', 'vless', '203.0.113.88', 443, ?, ?, 'active', 95, 35, 'FR', 'France 🇫🇷', 1, 1, 0, 0)`
    )
    .run(entryCfg, entryCfg);

  const kvStore = new Map<string, { value: string; ex?: number }>();
  const lists = new Map<string, string[]>();
  const rlCounts = new Map<string, number>();

  const originalFetch = globalThis.fetch;
  globalThis.fetch = (async (input: string | URL | Request, init?: RequestInit) => {
    const urlStr = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
    if (urlStr === 'https://upstash.test.local/pipeline') {
      const cmds = JSON.parse(String(init?.body || '[]')) as Array<unknown[]>;
      const results = cmds.map((cmd) => {
        const op = String(cmd[0]).toUpperCase();
        const key = String(cmd[1] ?? '');
        if (op === 'GET') {
          return { result: kvStore.has(key) ? kvStore.get(key)!.value : (rlCounts.has(key) ? String(rlCounts.get(key)) : null) };
        }
        if (op === 'SET') {
          const exIdx = cmd.findIndex((c) => String(c).toUpperCase() === 'EX');
          const ex = exIdx >= 0 ? Number(cmd[exIdx + 1]) : undefined;
          kvStore.set(key, { value: String(cmd[2] ?? ''), ex });
          return { result: 'OK' };
        }
        if (op === 'LPUSH') {
          const arr = lists.get(key) || [];
          arr.unshift(String(cmd[2] ?? ''));
          lists.set(key, arr);
          return { result: arr.length };
        }
        if (op === 'RPUSH') {
          const arr = lists.get(key) || [];
          arr.push(String(cmd[2] ?? ''));
          lists.set(key, arr);
          return { result: arr.length };
        }
        if (op === 'RPOP') {
          const arr = lists.get(key) || [];
          const popped = arr.pop() ?? null;
          lists.set(key, arr);
          return { result: popped };
        }
        if (op === 'LPOP') {
          const arr = lists.get(key) || [];
          const popped = arr.shift() ?? null;
          lists.set(key, arr);
          return { result: popped };
        }
        if (op === 'LTRIM') {
          return { result: 'OK' };
        }
        if (op === 'EXPIRE') {
          return { result: 1 };
        }
        if (op === 'INCR') {
          const next = (rlCounts.get(key) ?? 0) + 1;
          rlCounts.set(key, next);
          return { result: next };
        }
        if (op === 'TTL') {
          return { result: 60 };
        }
        return { result: 'OK' };
      });
      return new Response(JSON.stringify(results), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    }
    return originalFetch(input, init);
  }) as typeof fetch;

  const env = {
    DB: db,
    UPSTASH_REDIS_REST_URL: 'https://upstash.test.local',
    UPSTASH_REDIS_REST_TOKEN: 'test-token',
  } as Env;

  const sampleOfferSdp =
    'v=0\r\no=- 123 2 IN IP4 198.51.100.3\r\ns=-\r\nt=0 0\r\nm=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\na=ice-ufrag:u123\r\n';
  const sampleAnswerSdp =
    'v=0\r\no=- 456 2 IN IP4 198.51.100.9\r\ns=-\r\nt=0 0\r\nm=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\na=ice-ufrag:u456\r\n';

  try {
    // 1) Targets endpoint exposes verified allowlist
    const targetsResp = await routeRequest(
      new Request('https://worker.test/v1/bridge/targets', {
        headers: { 'CF-Connecting-IP': '198.51.100.2' },
      }),
      env
    );
    assert.equal(targetsResp.status, 200);
    const targetsJson = (await targetsResp.json()) as {
      allowed_relay_targets: Array<{ id: string; host: string; port: number }>;
    };
    assert.equal(targetsJson.allowed_relay_targets.length, 1);
    assert.equal(targetsJson.allowed_relay_targets[0].host, '203.0.113.88');
    const validTargetId = targetsJson.allowed_relay_targets[0].id;

    // 2) Arbitrary disallowed target rejected with 403
    const badTargetResp = await routeRequest(
      new Request('https://worker.test/v1/bridge/volunteer/offer', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'CF-Connecting-IP': '198.51.100.2',
        },
        body: JSON.stringify({
          offer_sdp: sampleOfferSdp,
          relay_target_id: 'node-evil-9999',
        }),
      }),
      env
    );
    assert.equal(badTargetResp.status, 403);

    // 3) Valid volunteer offer stored with 60s TTL
    const offerResp = await routeRequest(
      new Request('https://worker.test/v1/bridge/volunteer/offer', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'CF-Connecting-IP': '198.51.100.3',
        },
        body: JSON.stringify({
          offer_sdp: sampleOfferSdp,
          relay_target_id: validTargetId,
          daily_cap_gb: 5,
          max_mbps: 10,
        }),
      }),
      env
    );
    assert.equal(offerResp.status, 200);
    const offerJson = (await offerResp.json()) as {
      session_id: string;
      volunteer_secret: string;
      ttl_seconds: number;
    };
    assert.equal(offerJson.ttl_seconds, 60);
    const storedEntry = kvStore.get(`bridge:webrtc:session:${offerJson.session_id}`);
    assert.equal(storedEntry?.ex, 60);

    // 4) Censored peer claims waiting offer
    const claimResp = await routeRequest(
      new Request('https://worker.test/v1/bridge/peer/match', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'CF-Connecting-IP': '198.51.100.9',
        },
        body: JSON.stringify({}),
      }),
      env
    );
    assert.equal(claimResp.status, 200);
    const claimJson = (await claimResp.json()) as {
      matched: boolean;
      session_id: string;
      claim_secret: string;
      offer_sdp: string;
    };
    assert.equal(claimJson.matched, true);
    assert.equal(claimJson.session_id, offerJson.session_id);

    // Wrong claim secret rejected
    const wrongAnswerResp = await routeRequest(
      new Request('https://worker.test/v1/bridge/peer/match', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'CF-Connecting-IP': '198.51.100.9',
        },
        body: JSON.stringify({
          session_id: claimJson.session_id,
          claim_secret: 'wrong-secret',
          answer_sdp: sampleAnswerSdp,
        }),
      }),
      env
    );
    assert.equal(wrongAnswerResp.status, 403);

    // Valid answer submitted & volunteer retrieves it with matching secret
    const answerResp = await routeRequest(
      new Request('https://worker.test/v1/bridge/peer/match', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'CF-Connecting-IP': '198.51.100.9',
        },
        body: JSON.stringify({
          session_id: claimJson.session_id,
          claim_secret: claimJson.claim_secret,
          answer_sdp: sampleAnswerSdp,
        }),
      }),
      env
    );
    assert.equal(answerResp.status, 200);

    const pollResp = await routeRequest(
      new Request(
        `https://worker.test/v1/bridge/volunteer/poll?session_id=${encodeURIComponent(offerJson.session_id)}`,
        {
          headers: {
            'X-Bridge-Secret': offerJson.volunteer_secret,
            'CF-Connecting-IP': '198.51.100.3',
          },
        }
      ),
      env
    );
    assert.equal(pollResp.status, 200);
    const pollJson = (await pollResp.json()) as { matched: boolean; answer_sdp: string };
    assert.equal(pollJson.matched, true);
    assert.ok(pollJson.answer_sdp.includes('456'));

    // 5) Rate limiting blocks excessive offer bursts with 429
    let saw429 = false;
    for (let i = 0; i < 30; i++) {
      const burst = await routeRequest(
        new Request('https://worker.test/v1/bridge/volunteer/offer', {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'CF-Connecting-IP': '198.51.100.250',
          },
          body: JSON.stringify({
            offer_sdp: sampleOfferSdp,
            relay_target_id: validTargetId,
          }),
        }),
        env
      );
      if (burst.status === 429) {
        saw429 = true;
        break;
      }
    }
    assert.equal(saw429, true, 'Expected rate limiter to reject excessive bridge offer bursts');
  } finally {
    globalThis.fetch = originalFetch;
    sqlite.close();
  }
});
