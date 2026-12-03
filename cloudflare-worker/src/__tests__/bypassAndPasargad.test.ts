import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync, type SQLInputValue } from 'node:sqlite';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

import worker from '../index.ts';
import { signTelegramInitDataForTests } from '../miniAppAuth.ts';
import {
  auditOutboundSecurity,
  fetchAndParseSubscriptionUrl,
  parseOutboundInput,
  parseSubscriptionPayload,
} from '../outboundAnalyzer.ts';
import { validateExternalHttpsUrl, validateUserSubmittedSublink } from '../security.ts';
import { resetAllWorkerCachesForTests } from '../workerCache.ts';
import type { Env } from '../types.ts';
import {
  parseProxyUri as qeParseProxyUri,
  parseSubscriptionPayload as qeParseSubscriptionPayload,
  rankAndSelectTopNodes as qeRankAndSelectTopNodes,
  sanitizeOutboundObject as qeSanitizeOutboundObject,
  validateExternalHttpUrl as qeValidateExternalHttpUrl,
} from '../../../scripts/quality-engine.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const schemaSql = fs.readFileSync(path.resolve(__dirname, '../../schema.sql'), 'utf8');
const BOT_TOKEN = '123456789:TEST_BOT_TOKEN_FOR_BYPASS_PASARGAD';

function toSqlParams(values: unknown[]): SQLInputValue[] {
  return values.map((v) => (v === undefined ? null : (v as SQLInputValue)));
}

function createSqliteD1() {
  const sqlite = new DatabaseSync(':memory:');
  sqlite.exec(schemaSql);

  const makeStmt = (sql: string, bound: unknown[] = []) => ({
    bind(...values: unknown[]) {
      return makeStmt(sql, values);
    },
    async first<T = Record<string, unknown>>(colName?: string): Promise<T | null> {
      const row = sqlite.prepare(sql).get(...toSqlParams(bound)) as
        | Record<string, unknown>
        | undefined;
      if (!row) return null;
      if (colName) return (row[colName] as T) ?? null;
      return row as T;
    },
    async all<T = Record<string, unknown>>(): Promise<D1Result<T>> {
      const results = sqlite.prepare(sql).all(...toSqlParams(bound)) as T[];
      return {
        results,
        success: true,
        meta: {
          duration: 1,
          size_after: 0,
          rows_read: results.length,
          rows_written: 0,
          last_row_id: 0,
          changed_db: false,
          changes: 0,
        },
      };
    },
    async run(): Promise<D1Result> {
      const info = sqlite.prepare(sql).run(...toSqlParams(bound));
      const changes = Number(info.changes || 0);
      return {
        results: [],
        success: true,
        meta: {
          duration: 1,
          size_after: 0,
          rows_read: 0,
          rows_written: changes,
          last_row_id: Number(info.lastInsertRowid || 0),
          changed_db: changes > 0,
          changes,
        },
      };
    },
    async raw<T = unknown[]>(): Promise<T[]> {
      const rows = sqlite.prepare(sql).all(...toSqlParams(bound)) as Record<string, unknown>[];
      return rows.map((r) => Object.values(r)) as T[];
    },
    _sql: sql,
    _bound: bound,
  });

  const db = {
    prepare(sql: string) {
      return makeStmt(sql);
    },
    async batch(statements: Array<{ _sql: string; _bound: unknown[] }>) {
      const results: D1Result[] = [];
      sqlite.exec('BEGIN');
      try {
        for (const s of statements) {
          const trimmed = s._sql.trim().toUpperCase();
          if (trimmed.startsWith('SELECT') || trimmed.startsWith('PRAGMA')) {
            const rows = sqlite.prepare(s._sql).all(...toSqlParams(s._bound));
            results.push({
              results: rows,
              success: true,
              meta: {
                duration: 1,
                size_after: 0,
                rows_read: rows.length,
                rows_written: 0,
                last_row_id: 0,
                changed_db: false,
                changes: 0,
              },
            });
          } else {
            const info = sqlite.prepare(s._sql).run(...toSqlParams(s._bound));
            const changes = Number(info.changes || 0);
            results.push({
              results: [],
              success: true,
              meta: {
                duration: 1,
                size_after: 0,
                rows_read: 0,
                rows_written: changes,
                last_row_id: Number(info.lastInsertRowid || 0),
                changed_db: changes > 0,
                changes,
              },
            });
          }
        }
        sqlite.exec('COMMIT');
      } catch (err) {
        sqlite.exec('ROLLBACK');
        throw err;
      }
      return results;
    },
  } as unknown as D1Database;

  return { db, sqlite };
}

test('URL validation accepts Pasargad non-standard ports & complex tokens while blocking SSRF', () => {
  const pasargadUrl =
    'https://panel.pasargardsub.ir:2096/sub/eyJhbGciOi.token_part-12345=abc/v2';
  const parsed = validateExternalHttpsUrl(pasargadUrl);
  assert.equal(parsed.hostname, 'panel.pasargardsub.ir');
  assert.equal(parsed.port, '2096');
  assert.equal(validateUserSubmittedSublink(pasargadUrl).toString(), pasargadUrl);
  assert.equal(qeValidateExternalHttpUrl(pasargadUrl), pasargadUrl);

  // Also supports other panel ports like :2083, :8443, :8080
  assert.equal(
    validateExternalHttpsUrl('http://sub.example.org:8080/sub/tok.en-1_2').port,
    '8080'
  );

  // Anti-SSRF checks must remain enforced
  assert.throws(() => validateExternalHttpsUrl('https://127.0.0.1:2096/sub/abc'));
  assert.throws(() => validateExternalHttpsUrl('http://169.254.169.254/latest/meta-data/'));
  assert.throws(() => validateExternalHttpsUrl('https://192.168.1.50:2096/sub/abc'));
  assert.throws(() => validateExternalHttpsUrl('https://localhost:2096/sub/abc'));
  assert.equal(qeValidateExternalHttpUrl('https://127.0.0.1:2096/sub/abc'), null);
  assert.equal(qeValidateExternalHttpUrl('http://10.0.0.1:8080/sub/abc'), null);
});

test('outboundAnalyzer bypass mode accepts non-standard transports & raw sing-box JSON while still blocking SSRF', async () => {
  const xhttpVless =
    'vless://11111111-1111-1111-1111-111111111111@203.0.113.40:8443?type=xhttp&path=%2Fapi&host=cdn.example.org&security=none#DE-XHTTP';

  // Strict mode rejects xhttp transport
  await assert.rejects(() => parseOutboundInput(xhttpVless));

  // Bypass mode accepts xhttp without TLS and preserves parameters
  const parsedBypass = await parseOutboundInput(xhttpVless, { bypassConditions: true });
  assert.equal(parsedBypass.protocol, 'vless');
  assert.equal(parsedBypass.bypass_conditions, true);
  assert.equal(parsedBypass.config_json.transport?.type, 'xhttp');
  assert.equal(parsedBypass.config_json.tls, undefined);
  assert.equal(
    auditOutboundSecurity(parsedBypass.protocol, parsedBypass.config_json, {
      bypassConditions: true,
    }).passed,
    true
  );

  // Raw sing-box JSON with custom anti-censorship keys preserved untouched under bypass
  const customJson = JSON.stringify({
    type: 'vless',
    tag: 'Custom-DE',
    server: '203.0.113.41',
    server_port: 2096,
    uuid: '22222222-2222-2222-2222-222222222222',
    transport: { type: 'splithttp', path: '/stream', mode: 'packet-up' },
    custom_padding: 'enabled-v2',
  });
  await assert.rejects(() => parseOutboundInput(customJson));
  const parsedCustom = await parseOutboundInput(customJson, { bypassConditions: true });
  assert.equal(parsedCustom.config_json.custom_padding, 'enabled-v2');
  assert.equal(parsedCustom.config_json.transport?.type, 'splithttp');

  // SSRF loopback/private hosts are STILL blocked even in bypass mode
  await assert.rejects(() =>
    parseOutboundInput(
      'vless://11111111-1111-1111-1111-111111111111@127.0.0.1:443?security=none#Local',
      { bypassConditions: true }
    )
  );
  await assert.rejects(() =>
    parseOutboundInput(
      JSON.stringify({
        type: 'vless',
        tag: 'Metadata',
        server: '169.254.169.254',
        server_port: 80,
        uuid: '11111111-1111-1111-1111-111111111111',
      }),
      { bypassConditions: true }
    )
  );
});

test('parseSubscriptionPayload supports Base64, plain URIs, sing-box JSON, Xray JSON, and Clash YAML', async () => {
  const vless1 =
    'vless://11111111-1111-1111-1111-111111111111@203.0.113.50:443?type=ws&path=%2Fws&security=tls&sni=de.example.org#Germany-WS';
  const trojan1 = 'trojan://secretpass@203.0.113.51:443?sni=nl.example.org#Netherlands-TR';

  // 1. Base64 URI list
  const b64Payload = Buffer.from(`${vless1}\n${trojan1}`).toString('base64');
  const resB64 = await parseSubscriptionPayload(b64Payload);
  assert.equal(resB64.detectedFormat, 'base64');
  assert.equal(resB64.nodes.length, 2);

  // 2. sing-box full JSON config (skips direct, block, dns, selector, urltest)
  const singboxJson = JSON.stringify({
    outbounds: [
      { type: 'selector', tag: 'proxy', outbounds: ['DE-1'] },
      { type: 'urltest', tag: 'auto', outbounds: ['DE-1'] },
      { type: 'direct', tag: 'direct' },
      { type: 'block', tag: 'block' },
      { type: 'dns', tag: 'dns-out' },
      {
        type: 'vless',
        tag: 'DE-Singbox',
        server: '203.0.113.52',
        server_port: 443,
        uuid: '33333333-3333-3333-3333-333333333333',
        tls: { enabled: true, server_name: 'sb.example.org' },
      },
    ],
  });
  const resSb = await parseSubscriptionPayload(singboxJson);
  assert.equal(resSb.detectedFormat, 'json-singbox');
  assert.equal(resSb.nodes.length, 1);
  assert.equal(resSb.nodes[0].server_address, '203.0.113.52');

  // 3. Xray JSON config (skips freedom/blackhole, converts vnext + streamSettings)
  const xrayJson = JSON.stringify({
    outbounds: [
      { protocol: 'freedom', tag: 'direct' },
      { protocol: 'blackhole', tag: 'block' },
      {
        tag: 'DE-Xray',
        protocol: 'vless',
        settings: {
          vnext: [
            {
              address: '203.0.113.53',
              port: 443,
              users: [{ id: '44444444-4444-4444-4444-444444444444', flow: 'xtls-rprx-vision' }],
            },
          ],
        },
        streamSettings: {
          network: 'tcp',
          security: 'tls',
          tlsSettings: { serverName: 'xray.example.org', fingerprint: 'chrome' },
        },
      },
    ],
  });
  const resXray = await parseSubscriptionPayload(xrayJson);
  assert.equal(resXray.detectedFormat, 'json-xray');
  assert.equal(resXray.nodes.length, 1);
  assert.equal(resXray.nodes[0].server_address, '203.0.113.53');
  assert.equal(resXray.nodes[0].config_json.flow, 'xtls-rprx-vision');

  // 4. Clash Meta YAML proxies
  const clashYaml = [
    'port: 7890',
    'proxies:',
    '  - { name: "DE-Clash-Inline", type: trojan, server: 203.0.113.54, port: 443, password: "pw1", sni: "c1.example.org" }',
    '  - name: "NL-Clash-Block"',
    '    type: vless',
    '    server: 203.0.113.55',
    '    port: 443',
    '    uuid: 55555555-5555-5555-5555-555555555555',
    '    tls: true',
    '    servername: c2.example.org',
    '    network: ws',
    '    ws-opts:',
    '      path: /ws',
    'proxy-groups:',
    '  - name: Proxy',
  ].join('\n');
  const resClash = await parseSubscriptionPayload(clashYaml);
  assert.equal(resClash.detectedFormat, 'yaml-clash');
  assert.equal(resClash.nodes.length, 2);
  assert.equal(resClash.nodes[0].protocol, 'trojan');
  assert.equal(resClash.nodes[1].protocol, 'vless');
  assert.equal(resClash.nodes[1].config_json.transport?.type, 'ws');
});

test('fetchAndParseSubscriptionUrl handles Pasargad :2096 UA fallback, diagnostics, and SSRF redirect blocking', async () => {
  const originalFetch = globalThis.fetch;
  try {
    const seenUAs: string[] = [];
    const vlessLine =
      'vless://11111111-1111-1111-1111-111111111111@203.0.113.60:443?type=xhttp&security=none#Pasargad-Node';

    // Simulate Pasargad returning HTML on first UA, then Base64 on v2rayNG fallback UA
    globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
      const headers = new Headers(init?.headers);
      seenUAs.push(headers.get('User-Agent') || '');
      if (seenUAs.length === 1) {
        return new Response('<!DOCTYPE html><html><body>Pasargad Web Panel</body></html>', {
          status: 200,
          headers: { 'Content-Type': 'text/html' },
        });
      }
      return new Response(Buffer.from(vlessLine).toString('base64'), {
        status: 200,
        headers: { 'Content-Type': 'text/plain' },
      });
    }) as typeof fetch;

    const diag = await fetchAndParseSubscriptionUrl(
      'https://panel.pasargardsub.ir:2096/sub/tok.en-with_dash=123',
      { bypassConditions: true }
    );
    assert.equal(diag.ok, true);
    assert.equal(diag.nodes.length, 1);
    assert.equal(diag.detectedFormat, 'base64');
    assert.equal(seenUAs[0], 'sing-box/1.14.0 (v2rayNG/1.8.5)');
    assert.equal(seenUAs[1], 'v2rayNG/1.8.5');

    // HTTP 502 diagnostic error
    globalThis.fetch = (async () =>
      new Response('Bad Gateway from panel upstream', { status: 502, statusText: 'Bad Gateway' })) as typeof fetch;
    const diag502 = await fetchAndParseSubscriptionUrl('https://panel.pasargardsub.ir:2096/sub/bad');
    assert.equal(diag502.ok, false);
    assert.equal(diag502.errorCategory, 'http_error');
    assert.equal(diag502.httpStatus, 502);
    assert.match(diag502.errorSummary || '', /502/);

    // Blocked SSRF redirect to 127.0.0.1
    globalThis.fetch = (async () => {
      const resp = new Response(vlessLine, { status: 200 });
      Object.defineProperty(resp, 'url', { value: 'http://127.0.0.1:8080/internal' });
      return resp;
    }) as typeof fetch;
    const diagRedirect = await fetchAndParseSubscriptionUrl(
      'https://panel.pasargardsub.ir:2096/sub/redirect'
    );
    assert.equal(diagRedirect.ok, false);
    assert.equal(diagRedirect.errorCategory, 'blocked_redirect');
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test('Telegram Bot unconditional import flow (adm_add_node_bypass) stores bypass_conditions = 1 in D1', async () => {
  const { db, sqlite } = createSqliteD1();
  resetAllWorkerCachesForTests();
  const originalFetch = globalThis.fetch;
  const sentMessages: Array<{ method: string; body: Record<string, unknown> }> = [];

  try {
    globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
      const urlStr = String(input);
      if (urlStr.includes('api.telegram.org')) {
        const method = urlStr.split('/').pop() || '';
        const body = init?.body ? (JSON.parse(String(init.body)) as Record<string, unknown>) : {};
        sentMessages.push({ method, body });
        return new Response(JSON.stringify({ ok: true, result: { message_id: 101 } }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      return new Response('', { status: 404 });
    }) as typeof fetch;

    const env: Env = {
      DB: db,
      TELEGRAM_BOT_TOKEN: BOT_TOKEN,
      TELEGRAM_WEBHOOK_SECRET: 'wh-secret-test',
      ADMIN_CHAT_IDS: '999001',
    };

    const sendUpdate = async (update: Record<string, unknown>) =>
      worker.fetch(
        new Request('https://pol.cyberservice.sbs/api/v1/telegram/webhook', {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'X-Telegram-Bot-Api-Secret-Token': 'wh-secret-test',
          },
          body: JSON.stringify(update),
        }),
        env,
        {} as ExecutionContext
      );

    // 1. Open admin panel -> must include `➕ افزودن نود بدون شرایط`
    await sendUpdate({
      update_id: 1,
      callback_query: {
        id: 'cb1',
        from: { id: 999001, first_name: 'Admin' },
        message: { message_id: 10, chat: { id: 999001, type: 'private' } },
        data: 'adm_panel_home',
      },
    });
    const homeMsg = sentMessages.find((m) => m.method === 'editMessageText' || m.method === 'sendMessage');
    assert.ok(homeMsg);
    assert.match(JSON.stringify(homeMsg.body.reply_markup), /افزودن نود بدون شرایط/);
    assert.match(JSON.stringify(homeMsg.body.reply_markup), /adm_add_node_bypass/);

    // 2. Click `adm_add_node_bypass` -> `adm_ob_bypass_alloc_all`
    await sendUpdate({
      update_id: 2,
      callback_query: {
        id: 'cb2',
        from: { id: 999001, first_name: 'Admin' },
        message: { message_id: 10, chat: { id: 999001, type: 'private' } },
        data: 'adm_ob_bypass_alloc_all',
      },
    });

    // 3. Paste a non-standard xhttp VLESS without TLS
    await sendUpdate({
      update_id: 3,
      message: {
        message_id: 11,
        from: { id: 999001, first_name: 'Admin' },
        chat: { id: 999001, type: 'private' },
        text: 'vless://aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa@203.0.113.70:8443?type=xhttp&path=%2Fx&security=none#DE-Bypass-Bot',
      },
    });

    const row = sqlite
      .prepare('SELECT tag, protocol, bypass_conditions, compiled_outbound_json FROM donated_outbounds WHERE server_address = ?')
      .get('203.0.113.70') as {
      tag: string;
      protocol: string;
      bypass_conditions: number;
      compiled_outbound_json: string;
    };
    assert.ok(row);
    assert.equal(row.bypass_conditions, 1);
    const compiled = JSON.parse(row.compiled_outbound_json) as Record<string, unknown>;
    assert.equal((compiled.transport as Record<string, unknown>)?.type, 'xhttp');
  } finally {
    globalThis.fetch = originalFetch;
    sqlite.close();
  }
});

test('Mini App admin import API enforces RBAC and persists bypass_conditions & Pasargad sublink', async () => {
  const { db, sqlite } = createSqliteD1();
  resetAllWorkerCachesForTests();
  const originalFetch = globalThis.fetch;

  try {
    const env: Env = {
      DB: db,
      TELEGRAM_BOT_TOKEN: BOT_TOKEN,
      ADMIN_CHAT_ID: '777001',
    };

    const nowSec = String(Math.floor(Date.now() / 1000));
    const userInitData = await signTelegramInitDataForTests(
      { auth_date: nowSec, user: JSON.stringify({ id: 777002, first_name: 'RegularUser' }) },
      BOT_TOKEN
    );
    const adminInitData = await signTelegramInitDataForTests(
      { auth_date: nowSec, user: JSON.stringify({ id: 777001, first_name: 'SuperAdmin' }) },
      BOT_TOKEN
    );

    // 1. /api/v1/miniapp/me exposes admin.can_manage_outbounds correctly
    const meUserRes = await worker.fetch(
      new Request('https://pol.cyberservice.sbs/api/v1/miniapp/me', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-Telegram-Init-Data': userInitData },
        body: '{}',
      }),
      env,
      {} as ExecutionContext
    );
    const meUserJson = (await meUserRes.json()) as { admin: { can_manage_outbounds: boolean } };
    assert.equal(meUserJson.admin.can_manage_outbounds, false);

    const meAdminRes = await worker.fetch(
      new Request('https://pol.cyberservice.sbs/api/v1/miniapp/me', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-Telegram-Init-Data': adminInitData },
        body: '{}',
      }),
      env,
      {} as ExecutionContext
    );
    const meAdminJson = (await meAdminRes.json()) as { admin: { can_manage_outbounds: boolean } };
    assert.equal(meAdminJson.admin.can_manage_outbounds, true);

    // 2. Non-admin gets 403 Forbidden on /api/v1/miniapp/admin/nodes/import
    const forbiddenRes = await worker.fetch(
      new Request('https://pol.cyberservice.sbs/api/v1/miniapp/admin/nodes/import', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-Telegram-Init-Data': userInitData },
        body: JSON.stringify({
          input: 'vless://11111111-1111-1111-1111-111111111111@203.0.113.80:443?security=none#Hack',
          bypass_conditions: true,
        }),
      }),
      env,
      {} as ExecutionContext
    );
    assert.equal(forbiddenRes.status, 403);

    // 3. Admin imports a Pasargad :2096 subscription under bypass_conditions = true
    const pasargadBody = Buffer.from(
      'vless://bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb@203.0.113.81:2096?type=xhttp&security=none#DE-Pasargad'
    ).toString('base64');
    globalThis.fetch = (async () =>
      new Response(pasargadBody, { status: 200, headers: { 'Content-Type': 'text/plain' } })) as typeof fetch;

    const importRes = await worker.fetch(
      new Request('https://pol.cyberservice.sbs/api/v1/miniapp/admin/nodes/import', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-Telegram-Init-Data': adminInitData },
        body: JSON.stringify({
          input: 'https://panel.pasargardsub.ir:2096/sub/tok.en-999',
          allocation_mode: 'all',
          bypass_conditions: true,
        }),
      }),
      env,
      {} as ExecutionContext
    );
    assert.equal(importRes.status, 200);
    const importJson = (await importRes.json()) as {
      success: boolean;
      added: number;
      bypass_conditions: boolean;
      subscription_saved: boolean;
    };
    assert.equal(importJson.success, true);
    assert.equal(importJson.added, 1);
    assert.equal(importJson.bypass_conditions, true);
    assert.equal(importJson.subscription_saved, true);

    const dbNode = sqlite
      .prepare('SELECT bypass_conditions FROM donated_outbounds WHERE server_address = ?')
      .get('203.0.113.81') as { bypass_conditions: number };
    assert.equal(dbNode.bypass_conditions, 1);

    const dbSub = sqlite
      .prepare('SELECT bypass_conditions, sub_url FROM subscription_sources WHERE sub_url LIKE ?')
      .get('%pasargardsub.ir:2096%') as { bypass_conditions: number; sub_url: string };
    assert.equal(dbSub.bypass_conditions, 1);
  } finally {
    globalThis.fetch = originalFetch;
    sqlite.close();
  }
});

test('internalQualitySync and quality-engine.mjs honor bypass_conditions & multi-format Pasargad payloads', async () => {
  const { db, sqlite } = createSqliteD1();
  resetAllWorkerCachesForTests();

  try {
    const customOutbound = {
      type: 'vless',
      tag: 'Raw-Bypass-DE',
      server: '203.0.113.90',
      server_port: 2096,
      uuid: 'cccccccc-cccc-cccc-cccc-cccccccccccc',
      transport: { type: 'xhttp', path: '/custom' },
      custom_flag: 'keep-me',
    };

    // Quality engine helpers: strict rejects xhttp; bypass keeps custom fields untouched
    assert.equal(qeSanitizeOutboundObject(customOutbound), null);
    const qeBypass = qeSanitizeOutboundObject(customOutbound, { bypassConditions: true });
    assert.ok(qeBypass);
    assert.equal(qeBypass.custom_flag, 'keep-me');
    assert.equal(qeBypass.transport.type, 'xhttp');

    // Quality engine URI parser in bypass mode
    const qeUri = qeParseProxyUri(
      'vless://cccccccc-cccc-cccc-cccc-cccccccccccc@203.0.113.91:8443?type=xhttp&path=%2Fx&security=none#DE-X',
      { bypassConditions: true }
    );
    assert.ok(qeUri);
    assert.equal(qeUri.transport.type, 'xhttp');

    // Quality engine multi-format subscription parser (Clash YAML + Xray JSON)
    const qeYaml = qeParseSubscriptionPayload(
      'proxies:\n  - { name: "DE-1", type: trojan, server: 203.0.113.92, port: 443, password: "p", sni: "s.example.org" }'
    );
    assert.equal(qeYaml.detectedFormat, 'clash_yaml');
    assert.equal(qeYaml.outbounds.length, 1);

    // Quality engine ranking propagates bypass_conditions and custom outbound keys
    const ranked = qeRankAndSelectTopNodes([
      {
        healthy: true,
        country_code: 'DE',
        latency_ms: 4200, // higher than standard 3500ms cap, allowed for bypass nodes
        jitter_ms: 20,
        gemini_ok: true,
        bypass_conditions: true,
        outbound: customOutbound,
      },
    ]);
    assert.equal(ranked.length, 1);
    assert.equal(ranked[0].bypass_conditions, true);
    assert.equal(ranked[0].outbound_json.custom_flag, 'keep-me');

    // Sync to Worker POST /api/v1/internal/nodes/sync and verify GET /candidates returns bypass_conditions
    const env: Env = {
      DB: db,
      QUALITY_SECRET: 'test-quality-secret-bypass',
    };

    const syncRes = await worker.fetch(
      new Request('https://pol.cyberservice.sbs/api/v1/internal/nodes/sync', {
        method: 'POST',
        headers: {
          Authorization: 'Bearer test-quality-secret-bypass',
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          nodes: [
            ...ranked,
            {
              // SSRF host must STILL be rejected even with bypass_conditions: true
              country_code: 'US',
              clean_name: 'United States #1',
              latency_ms: 10,
              protocol: 'vless',
              bypass_conditions: true,
              outbound_json: {
                type: 'vless',
                tag: 'SSRF-Bypass',
                server: '127.0.0.1',
                server_port: 443,
                uuid: 'dddddddd-dddd-dddd-dddd-dddddddddddd',
              },
            },
          ],
        }),
      }),
      env,
      {} as ExecutionContext
    );
    assert.equal(syncRes.status, 200);
    const syncBody = (await syncRes.json()) as { synced_count: number; rejected_count: number };
    assert.equal(syncBody.synced_count, 1);
    assert.equal(syncBody.rejected_count, 1);

    const candRes = await worker.fetch(
      new Request('https://pol.cyberservice.sbs/api/v1/internal/nodes/candidates', {
        headers: { Authorization: 'Bearer test-quality-secret-bypass' },
      }),
      env,
      {} as ExecutionContext
    );
    assert.equal(candRes.status, 200);
    const candJson = (await candRes.json()) as {
      candidates: Array<{ bypass_conditions: boolean; outbound_json: string }>;
    };
    assert.equal(candJson.candidates.length, 1);
    assert.equal(candJson.candidates[0].bypass_conditions, true);
    const persisted = JSON.parse(candJson.candidates[0].outbound_json) as Record<string, unknown>;
    assert.equal(persisted.custom_flag, 'keep-me');
    assert.equal((persisted.transport as Record<string, unknown>)?.type, 'xhttp');
  } finally {
    sqlite.close();
  }
});
