import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { fileURLToPath } from 'node:url';
import {
  createDonatedPanel,
  createProvisionedAccount,
  getProvisionedAccountBySubToken,
  GIB_BYTES,
  listDonatedPanels,
} from '../donatedPanelStore.ts';
import { provisionUserOnBestDonatedPanel } from '../donatedSubService.ts';
import { collectNodeRepositoryDiagnostics } from '../edgeNodeProbe.ts';
import {
  detectPanelType,
  HiddifyAdapter,
  MarzbanAdapter,
  PasarGuardAdapter,
  ThreeXUIAdapter,
} from '../panelAdapters.ts';
import {
  decryptPanelCredentials,
  encryptPanelCredentials,
  redactPanelSecrets,
} from '../panelVault.ts';
import { routeRequest } from '../routes.ts';
import {
  ADMIN_ONLY_ERROR_TEXT,
  hasActivePanelDonateWizardInMemoryForTests,
  isAdmin,
  resetTelegramPanelFlowStateForTests,
} from '../telegramPanelFlows.ts';
import { handleTelegramWebhook } from '../telegramWebhook.ts';
import { resetTursoClientForTests, setTursoClientFactoryForTests } from '../turso.ts';
import { resetAllWorkerCachesForTests } from '../workerCache.ts';
import type { Env } from '../types.ts';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const WORKER_ROOT = path.resolve(__dirname, '../..');
const SCHEMA_SQL = fs.readFileSync(path.join(WORKER_ROOT, 'schema.sql'), 'utf8');
const TEST_VAULT_KEY = 'unit-test-aes-256-gcm-panel-vault-key-2026!';

function createSqliteD1Adapter(): { db: D1Database; sqlite: DatabaseSync } {
  const sqlite = new DatabaseSync(':memory:');
  sqlite.exec(SCHEMA_SQL);

  const db = {
    prepare(query: string) {
      let bound: unknown[] = [];
      const stmtObj = {
        bind(...values: unknown[]) {
          bound = values;
          return stmtObj;
        },
        async first<T = Record<string, unknown>>() {
          const row = sqlite.prepare(query).get(...(bound as never[])) as T | undefined;
          return row ?? null;
        },
        async all<T = Record<string, unknown>>() {
          const rows = sqlite.prepare(query).all(...(bound as never[])) as T[];
          return { results: rows, success: true, meta: {} };
        },
        async run() {
          const res = sqlite.prepare(query).run(...(bound as never[]));
          return {
            results: [],
            success: true,
            meta: {
              last_row_id: Number(res.lastInsertRowid || 0),
              changes: Number(res.changes || 0),
            },
          };
        },
      };
      return stmtObj;
    },
    async batch(statements: Array<{ all?: () => Promise<unknown>; run?: () => Promise<unknown> }>) {
      const results = [];
      for (const s of statements) {
        if (typeof s.all === 'function') {
          results.push(await s.all());
        } else if (typeof s.run === 'function') {
          results.push(await s.run());
        }
      }
      return results;
    },
  } as unknown as D1Database;

  return { db, sqlite };
}

function createTestEnv(db: D1Database, overrides: Partial<Env> = {}): Env {
  return {
    DB: db,
    ADMIN_SECRET: 'admin-usage-secret-2026',
    PANEL_VAULT_KEY: TEST_VAULT_KEY,
    TELEGRAM_BOT_TOKEN: '123456:TEST_TELEGRAM_BOT_TOKEN',
    PUBLIC_BASE_URL: 'https://api.sentravpn.ir',
    ...overrides,
  } as Env;
}

function withMockedFetch<T>(
  handler: (url: string, init?: RequestInit) => Promise<Response>,
  fn: () => Promise<T>
): Promise<T> {
  const orig = globalThis.fetch;
  globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const u = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
    return await handler(u, init);
  }) as typeof fetch;
  return fn().finally(() => {
    globalThis.fetch = orig;
  });
}

test('AES-256-GCM panelVault encrypts/decrypts round-trip, rejects tampered blobs, and redacts secrets', async () => {
  const creds = {
    username: 'panel_admin',
    password: 'UltraSecretPassword!99',
    api_key: 'hiddify-uuid-secret-key',
  };
  const encrypted = await encryptPanelCredentials(creds, TEST_VAULT_KEY);
  assert.ok(encrypted.startsWith('v1:'));
  assert.equal(encrypted.includes('UltraSecretPassword'), false);
  assert.equal(encrypted.includes('hiddify-uuid-secret-key'), false);

  const decrypted = await decryptPanelCredentials(encrypted, TEST_VAULT_KEY);
  assert.deepEqual(decrypted, creds);

  // Tampered ciphertext MUST fail GCM auth tag verification
  const tampered = encrypted.slice(0, -4) + 'AAAA';
  await assert.rejects(() => decryptPanelCredentials(tampered, TEST_VAULT_KEY));
  await assert.rejects(() => decryptPanelCredentials(encrypted, 'wrong-vault-key-must-fail-12345'));

  const sanitized = redactPanelSecrets(
    'Authorization: Bearer eyJabc.def.ghi Hiddify-API-Key: mysecretkey password=topsecret'
  );
  assert.equal(sanitized.includes('eyJabc'), false);
  assert.equal(sanitized.includes('mysecretkey'), false);
  assert.equal(sanitized.includes('topsecret'), false);
});

test('All 4 panel adapters enforce read-only inbounds, zero destructive endpoints, limitIp/HWID=3, and exact tier quotas', async () => {
  const recordedCalls: Array<{ method: string; url: string; body?: string }> = [];
  const forbiddenPatterns = [
    /\/apply/i,
    /\/restart/i,
    /\/xray\/config/i,
    /\/panel\/api\/inbounds\/(add|update|del)(\/|$)/i,
    /\/api\/v2\/admin\/config/i,
  ];

  await withMockedFetch(
    async (url, init) => {
      const method = (init?.method || 'GET').toUpperCase();
      const bodyStr = typeof init?.body === 'string' ? init.body : undefined;
      recordedCalls.push({ method, url, body: bodyStr });

      // Assert zero destructive endpoints are ever called
      for (const pat of forbiddenPatterns) {
        assert.equal(pat.test(url), false, `Forbidden destructive call detected: ${method} ${url}`);
      }

      // 1. PasarGuard mock
      if (url.startsWith('https://pg.example.com')) {
        if (url.endsWith('/api/admin/token')) {
          return new Response(JSON.stringify({ access_token: 'pg-jwt-123', panel: 'pasarguard' }), {
            status: 200,
            headers: { 'Content-Type': 'application/json', 'x-panel-type': 'pasarguard' },
          });
        }
        if (url.endsWith('/api/inbounds')) {
          assert.equal(method, 'GET');
          return new Response(
            JSON.stringify({
              vless: [{ tag: 'VLESS-REALITY', port: 443, network: 'tcp', tls: 'reality' }],
            }),
            { status: 200, headers: { 'Content-Type': 'application/json' } }
          );
        }
        if (url.endsWith('/api/user') && method === 'POST') {
          const parsed = JSON.parse(bodyStr || '{}') as Record<string, unknown>;
          assert.equal(parsed.data_limit, 20 * GIB_BYTES); // Gaming 20 GB
          assert.equal(parsed.hwid_device_limit, 3);
          assert.equal(parsed.device_limit, 3);
          return new Response(
            JSON.stringify({
              username: parsed.username,
              subscription_url: `/sub/${parsed.username}`,
            }),
            { status: 200, headers: { 'Content-Type': 'application/json' } }
          );
        }
        if (url.includes('/api/user/') && method === 'GET') {
          return new Response(
            JSON.stringify({
              used_traffic: 3 * GIB_BYTES,
              upload_traffic: 1 * GIB_BYTES,
              download_traffic: 2 * GIB_BYTES,
              status: 'active',
              expire: Math.floor(Date.now() / 1000) + 86400 * 10,
            }),
            { status: 200, headers: { 'Content-Type': 'application/json' } }
          );
        }
        if (url.includes('/api/user/') && method === 'DELETE') {
          return new Response(JSON.stringify({ ok: true }), { status: 200 });
        }
      }

      // 2. 3x-ui mock (with custom webBasePath `/secretpanel`)
      if (url.startsWith('https://xui.example.com/secretpanel')) {
        if (url.endsWith('/login')) {
          return new Response(JSON.stringify({ success: true }), {
            status: 200,
            headers: {
              'Content-Type': 'application/json',
              'Set-Cookie': '3x-ui=mock_session_cookie; Path=/; HttpOnly',
            },
          });
        }
        if (url.endsWith('/panel/api/inbounds/list')) {
          assert.equal(method, 'GET');
          return new Response(
            JSON.stringify({
              success: true,
              obj: [
                { id: 7, remark: 'DE-Reality', enable: true, protocol: 'vless', port: 443 },
                { id: 8, remark: 'Disabled-Inb', enable: false, protocol: 'vmess', port: 8443 },
              ],
            }),
            { status: 200, headers: { 'Content-Type': 'application/json' } }
          );
        }
        if (url.endsWith('/panel/api/inbounds/addClient') && method === 'POST') {
          const bodyObj = JSON.parse(bodyStr || '{}') as { id: number; settings: string };
          assert.equal(bodyObj.id, 7);
          const settings = JSON.parse(bodyObj.settings) as { clients: Array<Record<string, unknown>> };
          assert.equal(settings.clients[0].limitIp, 3);
          assert.equal(settings.clients[0].totalGB, 60 * GIB_BYTES); // Download 60 GB
          assert.equal(settings.clients[0].enable, true);
          return new Response(JSON.stringify({ success: true }), { status: 200 });
        }
        if (url.includes('/panel/api/inbounds/getClientTraffics/')) {
          return new Response(
            JSON.stringify({
              success: true,
              obj: {
                up: 500_000_000,
                down: 1_500_000_000,
                total: 60 * GIB_BYTES,
                expiryTime: Date.now() + 86400_000 * 25,
                enable: true,
              },
            }),
            { status: 200 }
          );
        }
        if (url.includes('/delClient/')) {
          return new Response(JSON.stringify({ success: true }), { status: 200 });
        }
      }

      // 3. Marzban mock
      if (url.startsWith('https://mz.example.com')) {
        if (url.endsWith('/api/admin/token')) {
          return new Response(JSON.stringify({ access_token: 'mz-jwt-456' }), {
            status: 200,
            headers: { 'Content-Type': 'application/json' },
          });
        }
        if (url.endsWith('/api/system')) {
          return new Response(JSON.stringify({ version: '0.7.0', mem_total: 4096 }), { status: 200 });
        }
        if (url.endsWith('/api/inbounds')) {
          return new Response(
            JSON.stringify({ trojan: [{ tag: 'TROJAN-WS', port: 443, network: 'ws' }] }),
            { status: 200 }
          );
        }
        if (url.endsWith('/api/user') && method === 'POST') {
          const parsed = JSON.parse(bodyStr || '{}') as Record<string, unknown>;
          assert.equal(parsed.data_limit, 15 * GIB_BYTES); // Browsing 15 GB
          assert.deepEqual(parsed.inbounds, { trojan: ['TROJAN-WS'] });
          return new Response(
            JSON.stringify({
              username: parsed.username,
              subscription_url: `/sub/${parsed.username}`,
            }),
            { status: 200 }
          );
        }
        if (url.includes('/api/user/') && method === 'GET') {
          return new Response(
            JSON.stringify({ used_traffic: 2_500_000_000, status: 'active' }),
            { status: 200 }
          );
        }
      }

      // 4. Hiddify mock
      if (url.startsWith('https://hid.example.com/admpath')) {
        if (url.endsWith('/api/v2/panel/info/')) {
          assert.equal((init?.headers as Record<string, string>)['Hiddify-API-Key'], '11111111-2222-3333-4444-555555555555');
          return new Response(JSON.stringify({ version: '10.80.0', protocols: ['vless', 'hysteria2'] }), {
            status: 200,
          });
        }
        if (url.endsWith('/api/v2/admin/user/') && method === 'POST') {
          const parsed = JSON.parse(bodyStr || '{}') as Record<string, unknown>;
          assert.equal(parsed.usage_limit_GB, 30); // General 30 GB
          assert.equal(parsed.package_days, 30);
          assert.equal(parsed.mode, 'no_reset');
          return new Response(
            JSON.stringify({
              uuid: 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee',
              sub_link: 'https://hid.example.com/aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee/all.txt',
            }),
            { status: 200 }
          );
        }
        if (url.endsWith('/api/v2/admin/user/aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee/') && method === 'GET') {
          return new Response(
            JSON.stringify({ current_usage_GB: 4.5, usage_limit_GB: 30, enable: true }),
            { status: 200 }
          );
        }
      }

      return new Response('Not Found', { status: 404 });
    },
    async () => {
      // PasarGuard
      const pg = new PasarGuardAdapter('https://pg.example.com', { username: 'admin', password: 'pw' });
      const pgInbs = await pg.listExistingInbounds();
      assert.equal(pgInbs.length, 1);
      const pgUser = await pg.provisionUser({
        sentraUserId: 'tg_101',
        tierSlug: 'gaming',
        tierQuotaGB: 20,
        durationDays: 30,
        maxDevices: 3,
      });
      const pgUsage = await pg.getUserUsage(pgUser.remoteId);
      assert.equal(pgUsage.uploadBytes, 1 * GIB_BYTES);
      assert.equal(pgUsage.downloadBytes, 2 * GIB_BYTES);
      assert.equal(await pg.revokeUser(pgUser.remoteId), true);

      // 3x-ui
      const xui = new ThreeXUIAdapter('https://xui.example.com/secretpanel', {
        username: 'admin',
        password: 'pw',
      });
      const xuiInbs = await xui.listExistingInbounds();
      assert.equal(xuiInbs.length, 1); // disabled inbound skipped
      const xuiUser = await xui.provisionUser({
        sentraUserId: 'tg_102',
        tierSlug: 'download',
        tierQuotaGB: 60,
        durationDays: 30,
        maxDevices: 3,
      });
      const xuiUsage = await xui.getUserUsage(xuiUser.remoteId);
      assert.equal(xuiUsage.uploadBytes, 500_000_000);
      assert.equal(xuiUsage.downloadBytes, 1_500_000_000);
      assert.equal(await xui.revokeUser(xuiUser.remoteId), true);

      // Marzban (plus detectPanelType)
      const detectedMz = await detectPanelType('https://mz.example.com', {
        username: 'admin',
        password: 'pw',
      });
      assert.equal(detectedMz.panelType, 'marzban');
      const mz = new MarzbanAdapter('https://mz.example.com', { username: 'admin', password: 'pw' });
      const mzUser = await mz.provisionUser({
        sentraUserId: 'tg_103',
        tierSlug: 'browsing',
        tierQuotaGB: 15,
        durationDays: 30,
        maxDevices: 3,
      });
      const mzUsage = await mz.getUserUsage(mzUser.remoteId);
      assert.equal(mzUsage.totalBytes, 2_500_000_000);

      // Hiddify (with full Hiddify Admin URL auto-detection)
      const detectedHid = await detectPanelType(
        'https://hid.example.com/admpath/11111111-2222-3333-4444-555555555555/admin/',
        {}
      );
      assert.equal(detectedHid.panelType, 'hiddify');
      const hid = new HiddifyAdapter(detectedHid.normalizedBaseUrl, detectedHid.normalizedCreds);
      const hidUser = await hid.provisionUser({
        sentraUserId: 'tg_104',
        tierSlug: 'general',
        tierQuotaGB: 30,
        durationDays: 30,
        maxDevices: 3,
      });
      const hidUsage = await hid.getUserUsage(hidUser.remoteId);
      assert.equal(hidUsage.totalBytes, Math.round(4.5 * GIB_BYTES));
    }
  );

  assert.ok(recordedCalls.length >= 16);
});

test('/sub/:sub_token delivers sing-box JSON (iOS/Hiddify) & Base64 with Subscription-Userinfo, enforces 3-device cap and quota_exceeded', async () => {
  resetAllWorkerCachesForTests();
  const { db, sqlite } = createSqliteD1Adapter();
  try {
    const env = createTestEnv(db);
    const encCreds = await encryptPanelCredentials(
      { username: 'admin', password: 'secret-panel-password' },
      TEST_VAULT_KEY
    );
    const panel = await createDonatedPanel(env, {
      panel_type: 'pasarguard',
      base_url: 'https://panel-live.example.com',
      encrypted_credentials: encCreds,
      donor_tg_id: 90001,
      detected_inbounds_json: JSON.stringify([{ id: '1', tag: 'VLESS-1', protocol: 'vless', enabled: true }]),
    });

    const quotaBytes = 20 * GIB_BYTES;
    const expireAt = new Date(Date.now() + 86400_000 * 30).toISOString();
    const acc = await createProvisionedAccount(env, {
      panel_id: panel.id,
      sentra_user_id: 'tg_555',
      tier_slug: 'gaming',
      sub_token: 'sp_testtoken000111222333444555666777888999000aaabbb',
      remote_username_or_uuid: 'st_gam_555',
      remote_sub_url: 'https://panel-live.example.com/sub/st_gam_555',
      max_devices: 3,
      quota_bytes: quotaBytes,
      expire_at: expireAt,
    });

    // Make last_synced_at stale (> 5 min ago) to trigger on-demand polling
    const staleIso = new Date(Date.now() - 10 * 60 * 1000).toISOString();
    sqlite
      .prepare(`UPDATE provisioned_accounts SET last_synced_at = ? WHERE id = ?`)
      .run(staleIso, acc.id);

    let mockUsedTraffic = 5 * GIB_BYTES;
    const sampleVlessUri =
      'vless://11111111-2222-3333-4444-555555555555@198.51.100.42:443?encryption=none&security=reality&sni=www.microsoft.com&pbk=RealityKeyTest123&sid=a1b2&fp=chrome&type=tcp#DE-Game-1';

    await withMockedFetch(
      async (url) => {
        if (url === 'https://panel-live.example.com/api/admin/token') {
          return new Response(JSON.stringify({ access_token: 'pg-live-jwt' }), { status: 200 });
        }
        if (url === 'https://panel-live.example.com/api/user/st_gam_555') {
          return new Response(
            JSON.stringify({
              upload_traffic: 1 * GIB_BYTES,
              download_traffic: mockUsedTraffic - 1 * GIB_BYTES,
              used_traffic: mockUsedTraffic,
              status: 'active',
            }),
            { status: 200 }
          );
        }
        if (url === 'https://panel-live.example.com/sub/st_gam_555') {
          return new Response(Buffer.from(sampleVlessUri, 'utf8').toString('base64'), {
            status: 200,
          });
        }
        return new Response('Not found', { status: 404 });
      },
      async () => {
        // 1. sing-box iOS (`SFI`) -> receives sing-box JSON + Robrun/PoE routing + Subscription-Userinfo headers
        const sfiRes = await routeRequest(
          new Request(`https://api.sentravpn.ir/sub/${acc.sub_token}`, {
            headers: {
              'User-Agent': 'SFI/1.12.0 (sing-box iOS)',
              'X-Sentra-Device-ID': 'dev-ios-1',
            },
          }),
          env
        );
        assert.equal(sfiRes.status, 200);
        const userInfo = sfiRes.headers.get('Subscription-Userinfo') || '';
        assert.ok(userInfo.includes(`upload=${1 * GIB_BYTES}`), `Unexpected Subscription-Userinfo: ${userInfo}`);
        assert.ok(userInfo.includes(`download=${4 * GIB_BYTES}`));
        assert.ok(userInfo.includes(`total=${quotaBytes}`));
        assert.equal(sfiRes.headers.get('Profile-Update-Interval'), '1');
        assert.ok((sfiRes.headers.get('Profile-Title') || '').startsWith('base64:'));
        assert.ok((sfiRes.headers.get('Content-Disposition') || '').includes('SentraVPN-gaming.json'));

        const sbCfg = (await sfiRes.json()) as {
          outbounds: Array<{ tag?: string; type?: string }>;
          route: { rules: Array<Record<string, unknown>> };
        };
        assert.ok(sbCfg.outbounds.some((o) => o.tag === 'Sentra Game'));
        assert.ok(sbCfg.outbounds.some((o) => o.type === 'vless'));
        assert.ok(
          sbCfg.route.rules.some(
            (r) =>
              r.outbound === 'Sentra Game' &&
              Array.isArray(r.domain_suffix) &&
              (r.domain_suffix as string[]).some((s) => s.includes('robrun.com')) &&
              (r.domain_suffix as string[]).some((s) => s.includes('pathofexile2.com'))
          )
        );

        // 2. Hiddify client (`HiddifyNext`) -> device #2 allowed, receives sing-box JSON
        const hidRes = await routeRequest(
          new Request(`https://api.sentravpn.ir/sub/${acc.sub_token}`, {
            headers: {
              'User-Agent': 'HiddifyNext/2.5.0',
              'X-Sentra-Device-ID': 'dev-hiddify-2',
            },
          }),
          env
        );
        assert.equal(hidRes.status, 200);
        assert.ok((hidRes.headers.get('Content-Type') || '').includes('application/json'));

        // 3. Standard V2Ray client -> device #3 allowed, receives Base64 URIs + .txt filename
        const v2Res = await routeRequest(
          new Request(`https://api.sentravpn.ir/sub/${acc.sub_token}`, {
            headers: {
              'User-Agent': 'v2rayNG/1.9.0',
              'X-Sentra-Device-ID': 'dev-v2ray-3',
            },
          }),
          env
        );
        assert.equal(v2Res.status, 200);
        assert.ok((v2Res.headers.get('Content-Disposition') || '').includes('SentraVPN-gaming.txt'));
        const decodedV2 = Buffer.from((await v2Res.text()).trim(), 'base64').toString('utf8');
        assert.ok(decodedV2.includes('vless://11111111-2222-3333-4444-555555555555@198.51.100.42:443'));

        // 4. Device #4 MUST be rejected with 403 MAX_DEVICES_REACHED
        const dev4Res = await routeRequest(
          new Request(`https://api.sentravpn.ir/sub/${acc.sub_token}`, {
            headers: {
              'User-Agent': 'SFI/1.12.0',
              'X-Sentra-Device-ID': 'dev-unauthorized-4',
            },
          }),
          env
        );
        assert.equal(dev4Res.status, 403);
        const dev4Json = (await dev4Res.json()) as { code?: string; max_devices?: number };
        assert.equal(dev4Json.code, 'MAX_DEVICES_REACHED');
        assert.equal(dev4Json.max_devices, 3);

        // 5. /v1/me/usage & /admin/usage/summary reflect live cross-client usage
        const meRes = await routeRequest(
          new Request('https://api.sentravpn.ir/v1/me/usage', {
            headers: { Authorization: `Bearer ${acc.sub_token}` },
          }),
          env
        );
        assert.equal(meRes.status, 200);
        const meJson = (await meRes.json()) as {
          tier_slug: string;
          used_bytes: number;
          quota_bytes: number;
          active_devices_count: number;
          max_devices: number;
        };
        assert.equal(meJson.tier_slug, 'gaming');
        assert.equal(meJson.used_bytes, 5 * GIB_BYTES);
        assert.equal(meJson.active_devices_count, 3);
        assert.equal(meJson.max_devices, 3);

        // Admin usage summary requires ADMIN_SECRET (403 Forbidden otherwise)
        const unauthSummary = await routeRequest(
          new Request('https://api.sentravpn.ir/admin/usage/summary'),
          env
        );
        assert.equal(unauthSummary.status, 403);

        const summaryRes = await routeRequest(
          new Request('https://api.sentravpn.ir/admin/usage/summary', {
            headers: { Authorization: 'Bearer admin-usage-secret-2026' },
          }),
          env
        );
        assert.equal(summaryRes.status, 200);
        const summaryJson = (await summaryRes.json()) as {
          total_used_bytes: number;
          by_panel: unknown[];
          by_tier: unknown[];
        };
        assert.equal(summaryJson.total_used_bytes, 5 * GIB_BYTES);
        assert.equal(summaryJson.by_panel.length, 1);
        assert.equal(summaryJson.by_tier.length, 4);

        // 6. Simulate quota exceeded (>20 GB) and stale timestamp -> transitions to quota_exceeded & blocks refresh
        mockUsedTraffic = 21 * GIB_BYTES;
        sqlite
          .prepare(`UPDATE provisioned_accounts SET last_synced_at = ? WHERE id = ?`)
          .run(staleIso, acc.id);

        const blockedRes = await routeRequest(
          new Request(`https://api.sentravpn.ir/sub/${acc.sub_token}`, {
            headers: { 'User-Agent': 'SFI/1.12.0', 'X-Sentra-Device-ID': 'dev-ios-1' },
          }),
          env
        );
        assert.equal(blockedRes.status, 403);
        const blockedJson = (await blockedRes.json()) as { code?: string };
        assert.equal(blockedJson.code, 'QUOTA_EXCEEDED');

        const updatedAcc = await getProvisionedAccountBySubToken(env, acc.sub_token);
        assert.equal(updatedAcc?.status, 'quota_exceeded');
      }
    );
  } finally {
    sqlite.close();
  }
});

test('Telegram /donate_panel deletes password message, encrypts credentials with AES-256-GCM, and /get_sub provisions tiered link', async () => {
  resetAllWorkerCachesForTests();
  resetTelegramPanelFlowStateForTests();
  const { db, sqlite } = createSqliteD1Adapter();
  try {
    const env = createTestEnv(db, { ADMIN_TG_IDS: '424242, 777000' });
    const tgSentMessages: Array<{ chat_id: number; text: string; reply_markup?: unknown }> = [];
    const tgDeletedMessages: Array<{ chat_id: number; message_id: number }> = [];

    await withMockedFetch(
      async (url, init) => {
        if (url.includes('api.telegram.org') && url.endsWith('/sendMessage')) {
          const payload = JSON.parse(String(init?.body || '{}')) as {
            chat_id: number;
            text: string;
            reply_markup?: unknown;
          };
          tgSentMessages.push(payload);
          return new Response(JSON.stringify({ ok: true, result: { message_id: 99 } }), {
            status: 200,
          });
        }
        if (url.includes('api.telegram.org') && url.endsWith('/deleteMessage')) {
          const payload = JSON.parse(String(init?.body || '{}')) as {
            chat_id: number;
            message_id: number;
          };
          tgDeletedMessages.push(payload);
          return new Response(JSON.stringify({ ok: true, result: true }), { status: 200 });
        }
        if (url.includes('api.telegram.org') && url.endsWith('/answerCallbackQuery')) {
          return new Response(JSON.stringify({ ok: true }), { status: 200 });
        }

        // Mock PasarGuard panel for /donate_panel & /get_sub
        if (url === 'https://donor-pg.example.com/api/admin/token') {
          return new Response(JSON.stringify({ access_token: 'donor-jwt', panel: 'pasarguard' }), {
            status: 200,
            headers: { 'x-panel-type': 'pasarguard' },
          });
        }
        if (url === 'https://donor-pg.example.com/api/inbounds') {
          return new Response(
            JSON.stringify({ vless: [{ tag: 'VLESS-TCP-REALITY', port: 443 }] }),
            { status: 200 }
          );
        }
        if (url === 'https://donor-pg.example.com/api/user' && init?.method === 'POST') {
          const body = JSON.parse(String(init.body || '{}')) as { username: string };
          return new Response(
            JSON.stringify({
              username: body.username,
              subscription_url: `/sub/${body.username}`,
            }),
            { status: 200 }
          );
        }
        return new Response('Not Found', { status: 404 });
      },
      async () => {
        const postWebhookUpdate = async (update: Record<string, unknown>) =>
          await handleTelegramWebhook(
            new Request('https://api.sentravpn.ir/api/v1/telegram/webhook', {
              method: 'POST',
              headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify(update),
            }),
            env
          );

        const makeMsgUpdate = (messageId: number, text: string) => ({
          update_id: messageId,
          message: {
            message_id: messageId,
            chat: { id: 424242, type: 'private' as const },
            from: { id: 424242, first_name: 'Donor', is_bot: false },
            text,
          },
        });

        // Step 1: /donate_panel
        await postWebhookUpdate(makeMsgUpdate(10, '/donate_panel'));
        assert.ok(tgSentMessages.at(-1)?.text.includes('اهدای پنل'));

        // Step 2: Send panel URL
        await postWebhookUpdate(makeMsgUpdate(11, 'https://donor-pg.example.com'));
        assert.ok(tgSentMessages.at(-1)?.text.includes('نام کاربری'));

        // Step 3: Send username
        await postWebhookUpdate(makeMsgUpdate(12, 'rootadmin'));
        assert.ok(tgSentMessages.at(-1)?.text.includes('رمز عبور'));

        // Step 4: Send password -> MUST trigger deleteMessage(424242, 13) and save encrypted creds
        await postWebhookUpdate(makeMsgUpdate(13, 'SuperSecretPass!2026'));
        assert.ok(
          tgDeletedMessages.some((d) => d.chat_id === 424242 && d.message_id === 13),
          'Expected password message to be immediately deleted via deleteMessage'
        );
        assert.ok(tgSentMessages.at(-1)?.text.includes('PASARGUARD'));
        assert.equal(tgSentMessages.at(-1)?.text.includes('SuperSecretPass!2026'), false);

        const panels = await listDonatedPanels(env, { donorTgId: 424242 });
        assert.equal(panels.length, 1);
        assert.equal(panels[0].panel_type, 'pasarguard');
        assert.equal(panels[0].encrypted_credentials.includes('SuperSecretPass!2026'), false);
        const decrypted = await decryptPanelCredentials(
          panels[0].encrypted_credentials,
          TEST_VAULT_KEY
        );
        assert.equal(decrypted.username, 'rootadmin');
        assert.equal(decrypted.password, 'SuperSecretPass!2026');

        // Step 5: /get_sub -> inline tier keyboard
        await postWebhookUpdate(makeMsgUpdate(14, '/get_sub'));
        const subMenuMsg = tgSentMessages.at(-1);
        const kb = (subMenuMsg?.reply_markup as { inline_keyboard?: Array<Array<{ callback_data: string }>> })
          ?.inline_keyboard;
        assert.ok(kb && kb.length === 4);
        assert.ok(kb.some((row) => row[0].callback_data === 'get_sub_tier:gaming'));

        // Step 6: User taps Gaming tier -> provisions account and sends /sub/<token>
        await postWebhookUpdate({
          update_id: 15,
          callback_query: {
            id: 'cbq_15',
            from: { id: 424242, first_name: 'Donor', is_bot: false },
            message: {
              message_id: 99,
              chat: { id: 424242, type: 'private' },
              from: { id: 424242, first_name: 'Donor', is_bot: false },
            },
            data: 'get_sub_tier:gaming',
          },
        });
        const provisionedMsg = tgSentMessages.at(-1)?.text || '';
        assert.ok(provisionedMsg.includes('https://api.sentravpn.ir/sub/sp_'));
        assert.ok(provisionedMsg.includes('Hiddify'));
        assert.ok(provisionedMsg.includes('sing-box'));

        // Step 7: /my_panels & /usage_stats (allowed for ADMIN_TG_IDS)
        await postWebhookUpdate(makeMsgUpdate(16, '/my_panels'));
        assert.ok((tgSentMessages.at(-1)?.text || '').includes('PASARGUARD'));

        await postWebhookUpdate(makeMsgUpdate(17, '/usage_stats'));
        assert.ok((tgSentMessages.at(-1)?.text || '').includes('آمار مصرف لحظه‌ای'));
      }
    );
  } finally {
    sqlite.close();
  }
});

test('Telegram ADMIN_TG_IDS guard rejects non-admins without Redis state while keeping /get_sub open to regular users', async () => {
  resetAllWorkerCachesForTests();
  resetTelegramPanelFlowStateForTests();
  const { db, sqlite } = createSqliteD1Adapter();
  try {
    const env = createTestEnv(db, {
      ADMIN_TG_IDS: '10001, 20002',
      UPSTASH_REDIS_REST_URL: 'https://mock-upstash.example.com',
      UPSTASH_REDIS_REST_TOKEN: 'mock-upstash-token',
    });

    // Unit-check isAdmin() edge cases
    assert.equal(isAdmin(env, 10001), true);
    assert.equal(isAdmin(env, 20002), true);
    assert.equal(isAdmin(env, 999888), false);
    assert.equal(isAdmin(createTestEnv(db, { ADMIN_TG_IDS: '' }), 10001), false);
    assert.equal(isAdmin(createTestEnv(db), 10001), false);

    // Seed one active donated panel owned by admin so regular user can use /get_sub
    const encCreds = await encryptPanelCredentials(
      { username: 'admin', password: 'secret-panel-password' },
      TEST_VAULT_KEY
    );
    const seededPanel = await createDonatedPanel(env, {
      panel_type: 'pasarguard',
      base_url: 'https://admin-only-pg.example.com',
      encrypted_credentials: encCreds,
      donor_tg_id: 10001,
      detected_inbounds_json: JSON.stringify([{ id: '1', tag: 'VLESS-1', protocol: 'vless', enabled: true }]),
    });

    const tgSentMessages: Array<{ chat_id: number; text: string; reply_markup?: unknown }> = [];
    const redisWriteUrls: string[] = [];

    await withMockedFetch(
      async (url, init) => {
        if (url.startsWith('https://mock-upstash.example.com')) {
          redisWriteUrls.push(url);
          return new Response(JSON.stringify({ result: null }), { status: 200 });
        }
        if (url.includes('api.telegram.org') && url.endsWith('/sendMessage')) {
          const payload = JSON.parse(String(init?.body || '{}')) as {
            chat_id: number;
            text: string;
            reply_markup?: unknown;
          };
          tgSentMessages.push(payload);
          return new Response(JSON.stringify({ ok: true, result: { message_id: 200 } }), {
            status: 200,
          });
        }
        if (url.includes('api.telegram.org') && url.endsWith('/answerCallbackQuery')) {
          return new Response(JSON.stringify({ ok: true }), { status: 200 });
        }
        if (url === 'https://admin-only-pg.example.com/api/admin/token') {
          return new Response(JSON.stringify({ access_token: 'pg-jwt', panel: 'pasarguard' }), {
            status: 200,
          });
        }
        if (url === 'https://admin-only-pg.example.com/api/inbounds') {
          return new Response(JSON.stringify({ vless: [{ tag: 'VLESS-1', port: 443 }] }), {
            status: 200,
          });
        }
        if (url === 'https://admin-only-pg.example.com/api/user' && init?.method === 'POST') {
          const body = JSON.parse(String(init.body || '{}')) as { username: string };
          return new Response(
            JSON.stringify({ username: body.username, subscription_url: `/sub/${body.username}` }),
            { status: 200 }
          );
        }
        return new Response('Not Found', { status: 404 });
      },
      async () => {
        const postWebhookUpdate = async (update: Record<string, unknown>) =>
          await handleTelegramWebhook(
            new Request('https://api.sentravpn.ir/api/v1/telegram/webhook', {
              method: 'POST',
              headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify(update),
            }),
            env
          );

        const nonAdminId = 999888;
        const makeMsg = (uid: number, messageId: number, text: string) => ({
          update_id: messageId,
          message: {
            message_id: messageId,
            chat: { id: uid, type: 'private' as const },
            from: { id: uid, first_name: 'RegularUser', is_bot: false },
            text,
          },
        });
        const makeCb = (uid: number, updateId: number, data: string) => ({
          update_id: updateId,
          callback_query: {
            id: `cb_${updateId}`,
            from: { id: uid, first_name: 'RegularUser', is_bot: false },
            message: {
              message_id: 200,
              chat: { id: uid, type: 'private' as const },
              from: { id: uid, first_name: 'RegularUser', is_bot: false },
            },
            data,
          },
        });

        // 1. Non-admin direct commands are immediately rejected with zero Redis state created
        for (const [idx, cmd] of ['/donate_panel', '/my_panels', '/usage_stats'].entries()) {
          await postWebhookUpdate(makeMsg(nonAdminId, 100 + idx, cmd));
          assert.equal(tgSentMessages.at(-1)?.text, ADMIN_ONLY_ERROR_TEXT);
          assert.equal(hasActivePanelDonateWizardInMemoryForTests(nonAdminId), false);
        }
        assert.equal(
          redisWriteUrls.length,
          0,
          'Non-admin panel commands must not create or touch Redis wizard state'
        );

        // 2. Non-admin panel-management inline callbacks are rejected & panel remains intact
        for (const [idx, cbData] of [
          'panel_mgr:donate',
          'panel_mgr:list',
          'panel_mgr:usage',
          `panel_mgr:delete:${seededPanel.id}`,
        ].entries()) {
          await postWebhookUpdate(makeCb(nonAdminId, 120 + idx, cbData));
          assert.equal(tgSentMessages.at(-1)?.text, ADMIN_ONLY_ERROR_TEXT);
          assert.equal(hasActivePanelDonateWizardInMemoryForTests(nonAdminId), false);
        }
        assert.equal((await listDonatedPanels(env)).length, 1);

        // 3. Regular user /start menu hides all panel donation/management buttons
        await postWebhookUpdate(makeMsg(nonAdminId, 130, '/start'));
        const startPayloads = tgSentMessages.slice(-2);
        for (const msg of startPayloads) {
          const markupStr = JSON.stringify(msg.reply_markup || {});
          assert.equal(markupStr.includes('panel_mgr:'), false);
          assert.equal(markupStr.includes('اهدای پنل'), false);
          assert.equal(markupStr.includes('پنل مدیریت'), false);
        }

        // 4. Regular user CAN still use /get_sub and provision a subscription
        await postWebhookUpdate(makeMsg(nonAdminId, 131, '/get_sub'));
        const subMenuKb = (
          tgSentMessages.at(-1)?.reply_markup as {
            inline_keyboard?: Array<Array<{ callback_data: string }>>;
          }
        )?.inline_keyboard;
        assert.ok(subMenuKb && subMenuKb.length === 4);

        await postWebhookUpdate(makeCb(nonAdminId, 132, 'get_sub_tier:browsing'));
        assert.ok((tgSentMessages.at(-1)?.text || '').includes('https://api.sentravpn.ir/sub/sp_'));

        // 5. Authorized admin (10001) CAN delete the panel via callback
        await postWebhookUpdate(makeCb(10001, 140, `panel_mgr:delete:${seededPanel.id}`));
        assert.ok((tgSentMessages.at(-1)?.text || '').includes('با موفقیت حذف شد'));
        assert.equal((await listDonatedPanels(env)).length, 0);
      }
    );
  } finally {
    sqlite.close();
  }
});

test('HTTP panel management & usage endpoints enforce constant-time ADMIN_SECRET (403 Forbidden otherwise)', async () => {
  resetAllWorkerCachesForTests();
  const { db, sqlite } = createSqliteD1Adapter();
  try {
    const env = createTestEnv(db, {
      ADMIN_SECRET: 'super-strict-admin-secret-2026',
      QUALITY_SECRET: 'different-quality-secret-2026',
    });

    await withMockedFetch(
      async (url) => {
        if (url === 'https://http-panel.example.com/api/admin/token') {
          return new Response(JSON.stringify({ access_token: 'http-pg-jwt', panel: 'pasarguard' }), {
            status: 200,
            headers: { 'x-panel-type': 'pasarguard' },
          });
        }
        if (url === 'https://http-panel.example.com/api/inbounds') {
          return new Response(
            JSON.stringify({ vless: [{ tag: 'VLESS-HTTP', port: 443 }] }),
            { status: 200 }
          );
        }
        return new Response('Not Found', { status: 404 });
      },
      async () => {
        const panelPayload = JSON.stringify({
          base_url: 'https://http-panel.example.com',
          username: 'rootadmin',
          password: 'HttpSecretPassword!2026',
          donor_tg_id: 10001,
        });

        // 1. Missing secret -> 403 Forbidden on all panel management & usage routes
        assert.equal(
          (
            await routeRequest(
              new Request('https://api.sentravpn.ir/admin/panels', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: panelPayload,
              }),
              env
            )
          ).status,
          403
        );
        assert.equal(
          (
            await routeRequest(
              new Request('https://api.sentravpn.ir/admin/panels/1', { method: 'DELETE' }),
              env
            )
          ).status,
          403
        );
        assert.equal(
          (await routeRequest(new Request('https://api.sentravpn.ir/admin/usage/summary'), env)).status,
          403
        );

        // 2. Wrong secret & non-ADMIN_SECRET (e.g. QUALITY_SECRET) -> 403 Forbidden
        for (const badHeader of [
          { Authorization: 'Bearer wrong-secret' },
          { 'X-Admin-Secret': 'different-quality-secret-2026' },
          { Authorization: 'Bearer different-quality-secret-2026' },
        ]) {
          assert.equal(
            (
              await routeRequest(
                new Request('https://api.sentravpn.ir/admin/panels', {
                  method: 'POST',
                  headers: { 'Content-Type': 'application/json', ...badHeader },
                  body: panelPayload,
                }),
                env
              )
            ).status,
            403
          );
          assert.equal(
            (
              await routeRequest(
                new Request('https://api.sentravpn.ir/admin/panels/1', {
                  method: 'DELETE',
                  headers: badHeader,
                }),
                env
              )
            ).status,
            403
          );
          assert.equal(
            (
              await routeRequest(
                new Request('https://api.sentravpn.ir/admin/usage/summary', { headers: badHeader }),
                env
              )
            ).status,
            403
          );
        }

        // 3. Unconfigured ADMIN_SECRET fails closed with 403 Forbidden
        const unconfiguredEnv = createTestEnv(db, { ADMIN_SECRET: '' });
        assert.equal(
          (
            await routeRequest(
              new Request('https://api.sentravpn.ir/admin/usage/summary', {
                headers: { Authorization: 'Bearer anything' },
              }),
              unconfiguredEnv
            )
          ).status,
          403
        );

        // 4. Valid ADMIN_SECRET succeeds on POST /admin/panels (201, no secret leakage)
        const createRes = await routeRequest(
          new Request('https://api.sentravpn.ir/admin/panels', {
            method: 'POST',
            headers: {
              'Content-Type': 'application/json',
              Authorization: 'Bearer super-strict-admin-secret-2026',
            },
            body: panelPayload,
          }),
          env
        );
        assert.equal(createRes.status, 201);
        const createText = await createRes.text();
        assert.equal(createText.includes('HttpSecretPassword!2026'), false);
        assert.equal(createText.includes('encrypted_credentials'), false);
        const createdJson = JSON.parse(createText) as {
          success: boolean;
          panel: { id: number; panel_type: string; base_url: string };
        };
        assert.equal(createdJson.success, true);
        assert.equal(createdJson.panel.panel_type, 'pasarguard');
        assert.equal(createdJson.panel.base_url, 'https://http-panel.example.com');

        // 5. Valid X-Admin-Secret succeeds on GET /admin/usage/summary (200)
        const summaryRes = await routeRequest(
          new Request('https://api.sentravpn.ir/admin/usage/summary', {
            headers: { 'X-Admin-Secret': 'super-strict-admin-secret-2026' },
          }),
          env
        );
        assert.equal(summaryRes.status, 200);
        const summaryJson = (await summaryRes.json()) as { active_panels_count: number };
        assert.equal(summaryJson.active_panels_count, 1);

        // 6. Valid ADMIN_SECRET succeeds on DELETE /admin/panels/:id (200)
        const delRes = await routeRequest(
          new Request(`https://api.sentravpn.ir/admin/panels/${createdJson.panel.id}`, {
            method: 'DELETE',
            headers: { Authorization: 'Bearer super-strict-admin-secret-2026' },
          }),
          env
        );
        assert.equal(delRes.status, 200);
        const delJson = (await delRes.json()) as { deleted: boolean; panel_id: number };
        assert.equal(delJson.deleted, true);
        assert.equal(delJson.panel_id, createdJson.panel.id);
        assert.equal((await listDonatedPanels(env)).length, 0);
      }
    );
  } finally {
    sqlite.close();
  }
});

test('provisioned /sub/sp_* caps iOS clients to <=20 nodes with 5m/150ms urltest and defaults fallback origin to pol.cyberservice.sbs', async () => {
  resetAllWorkerCachesForTests();
  const { db, sqlite } = createSqliteD1Adapter();
  const env = createTestEnv(db, { PUBLIC_BASE_URL: undefined });

  try {
    // Seed 26 active repository nodes so non-iOS gets >20 while iOS must be capped at 18
    for (let i = 1; i <= 26; i += 1) {
      const server = `198.51.100.${i}`;
      const uuid = `11111111-2222-4333-8444-5555555555${String(i).padStart(2, '0')}`;
      const ob = JSON.stringify({
        type: 'vless',
        tag: `DE-Node-${i}`,
        server,
        server_port: 443,
        uuid,
        tls: { enabled: true, server_name: 'cdn.example.com' },
      });
      const uri = `vless://${uuid}@${server}:443?security=tls&sni=cdn.example.com#DE-Node-${i}`;
      sqlite
        .prepare(
          `INSERT INTO donated_outbounds (
             tag, display_name, protocol, server_address, server_port,
             config_json, compiled_outbound_json, raw_link,
             latency_ms, speed_mbps, health_score, status,
             country_code, country_name, allow_web, allow_download, allocation_mode
           ) VALUES (?, ?, 'vless', ?, 443, ?, ?, ?, ?, 45.0, ?, 'active', 'DE', 'Germany', 1, 1, 'all')`
        )
        .run(`DE-Node-${i}`, `DE-Node-${i}`, server, ob, ob, uri, 30 + i, 99 - i);
    }

    const encrypted = await encryptPanelCredentials(
      { username: 'admin', password: 'secret' },
      TEST_VAULT_KEY
    );
    const panel = await createDonatedPanel(env, {
      panel_type: 'pasarguard',
      base_url: 'https://ios-panel.example.com',
      encrypted_credentials: encrypted,
      donor_tg_id: 999999,
      detected_inbounds_json: JSON.stringify([{ tag: 'VLESS', protocol: 'vless', port: 443 }]),
    });

    await withMockedFetch(
      async (url) => {
        if (url.includes('/api/admin/token')) {
          return new Response(JSON.stringify({ access_token: 'tok-ios' }), { status: 200 });
        }
        if (url.includes('/api/inbounds')) {
          return new Response(
            JSON.stringify({ vless: [{ tag: 'VLESS-TCP', protocol: 'vless', port: 443 }] }),
            { status: 200 }
          );
        }
        if (url.includes('/api/user')) {
          return new Response(
            JSON.stringify({
              username: 'sentra_ios_u1',
              subscription_url: 'https://ios-panel.example.com/sub/ios-remote-1',
              used_traffic: 0,
              data_limit: 15 * GIB_BYTES,
              status: 'active',
            }),
            { status: 200 }
          );
        }
        if (url.includes('/sub/ios-remote-1')) {
          const panelUri =
            'vless://aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee@203.0.113.10:443?security=tls&sni=panel.example.com#Panel-Primary';
          return new Response(Buffer.from(panelUri, 'utf8').toString('base64'), { status: 200 });
        }
        return new Response('Not Found', { status: 404 });
      },
      async () => {
        // 1. Default fallback origin must be https://pol.cyberservice.sbs when PUBLIC_BASE_URL is unset
        const provisioned = await provisionUserOnBestDonatedPanel(env, {
          sentraUserId: 'tg-ios-audit-user',
          tierSlug: 'browsing',
        });
        assert.ok(
          provisioned.subUrl.startsWith('https://pol.cyberservice.sbs/sub/sp_'),
          `Expected fallback origin https://pol.cyberservice.sbs, got ${provisioned.subUrl}`
        );

        // 2. iOS Hiddify/sing-box request must cap concrete nodes to 18 (<=20) and tune urltest to 5m / 150ms
        const iosRes = await routeRequest(
          new Request(`https://pol.cyberservice.sbs/sub/${provisioned.account.sub_token}`, {
            headers: { 'User-Agent': 'HiddifyNext/2.5.7 (iOS; iPhone15,2)' },
          }),
          env
        );
        assert.equal(iosRes.status, 200);
        const iosProfile = (await iosRes.json()) as {
          outbounds: Array<Record<string, unknown>>;
        };
        const iosConcrete = iosProfile.outbounds.filter(
          (o) => !['selector', 'urltest', 'direct', 'block', 'dns'].includes(String(o.type))
        );
        assert.equal(iosConcrete.length, 18, `Expected iOS concrete cap of 18, got ${iosConcrete.length}`);
        const iosAuto = iosProfile.outbounds.find((o) => o.tag === 'Sentra Auto');
        assert.ok(iosAuto);
        assert.equal(iosAuto.interval, '5m');
        assert.equal(iosAuto.tolerance, 150);

        // 3. Android Hiddify request keeps the full pool (>20 nodes) and standard 2m interval
        const androidRes = await routeRequest(
          new Request(`https://pol.cyberservice.sbs/sub/${provisioned.account.sub_token}`, {
            headers: { 'User-Agent': 'HiddifyNext/2.5.7 (Android)' },
          }),
          env
        );
        assert.equal(androidRes.status, 200);
        const androidProfile = (await androidRes.json()) as {
          outbounds: Array<Record<string, unknown>>;
        };
        const androidConcrete = androidProfile.outbounds.filter(
          (o) => !['selector', 'urltest', 'direct', 'block', 'dns'].includes(String(o.type))
        );
        assert.ok(
          androidConcrete.length > 20,
          `Expected Android concrete outbounds > 20, got ${androidConcrete.length}`
        );
        const androidAuto = androidProfile.outbounds.find((o) => o.tag === 'Sentra Auto');
        assert.ok(androidAuto);
        assert.equal(androidAuto.interval, '2m');
      }
    );

    assert.ok(panel.id > 0);
  } finally {
    sqlite.close();
  }
});

test('collectNodeRepositoryDiagnostics reads donated_panels from Turso via listDonatedPanels when configured', async () => {
  resetAllWorkerCachesForTests();
  resetTursoClientForTests();
  const { db, sqlite } = createSqliteD1Adapter();
  const tursoSqlite = new DatabaseSync(':memory:');

  try {
    tursoSqlite.exec(SCHEMA_SQL);
    // Keep D1 donated_panels completely empty, while Turso holds 2 panels (1 active, 1 offline)
    tursoSqlite
      .prepare(
        `INSERT INTO donated_panels (panel_type, base_url, encrypted_credentials, donor_tg_id, status)
         VALUES ('pasarguard', 'https://turso-panel-1.example.com', 'enc1', 1001, 'active'),
                ('marzban', 'https://turso-panel-2.example.com', 'enc2', 1002, 'offline')`
      )
      .run();

    setTursoClientFactoryForTests(() => ({
      async execute(stmt) {
        const sql = typeof stmt === 'string' ? stmt : stmt.sql;
        const args = typeof stmt === 'string' ? [] : stmt.args || [];
        const trimmed = sql.trim().toUpperCase();
        if (trimmed.startsWith('SELECT') || trimmed.startsWith('PRAGMA')) {
          const rows = tursoSqlite.prepare(sql).all(...(args as never[])) as Record<string, unknown>[];
          return { rows, rowsAffected: 0 };
        }
        const res = tursoSqlite.prepare(sql).run(...(args as never[]));
        return {
          rows: [],
          rowsAffected: Number(res.changes ?? 0),
          lastInsertRowid: res.lastInsertRowid,
        };
      },
      async batch(stmts) {
        return stmts.map((s) => {
          const sql = typeof s === 'string' ? s : s.sql;
          const args = typeof s === 'string' ? [] : s.args || [];
          const res = tursoSqlite.prepare(sql).run(...(args as never[]));
          return { rows: [], rowsAffected: Number(res.changes ?? 0) };
        });
      },
    }));

    const tursoEnv = createTestEnv(db, {
      TURSO_DATABASE_URL: 'libsql://unit-test-panels.turso.io',
      TURSO_AUTH_TOKEN: 'unit-test-turso-token',
    });

    const diag = await collectNodeRepositoryDiagnostics(tursoEnv);
    assert.equal(diag.panelsTotal, 2, 'Must count donated_panels from Turso rather than empty D1');
    assert.equal(diag.panelsActive, 1, 'Must count active donated_panels from Turso');
  } finally {
    resetTursoClientForTests();
    tursoSqlite.close();
    sqlite.close();
  }
});

