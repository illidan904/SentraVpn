import test from 'node:test';
import assert from 'node:assert/strict';
import {
  applyLowJitterGamingOutboundToConfig,
  buildLowJitterGamingOutbound,
  handleGetGamingUdpPool,
  resetGamingUdpPoolCacheForTests,
  validatePreferredWarpEndpoint,
  WARP_DEFAULT_PEER_PUBLIC_KEY,
} from '../gamingUdpPool.ts';
import {
  handleGetGamingRecommendations,
  handlePostGamingTelemetry,
  resetGamingTelemetryMemoryForTests,
} from '../gamingTelemetry.ts';
import { routeRequest } from '../routes.ts';
import { GAMING_WG_QUOTA_BYTES, STATIC_IP_QUOTA_BYTES } from '../unifiedPlan.ts';
import type { Env, SubscriptionRow, UserRow, WgGamingNodeRow } from '../types.ts';

const TEST_WARP_PRIV_KEY = 'uP9k4dQ8eB2sX7vL1mN6cR0tY3wZ5aF8gH2jK4lM9nQ=';

function makePaidSub(overrides: Partial<SubscriptionRow> = {}): SubscriptionRow {
  return {
    id: 101,
    user_id: 501,
    tier: 'sentra_unified',
    plan_tier: 'sentra_unified',
    plan_type: 'sentra_unified',
    connect_code: '88776655',
    token: 'sentra_paid_token_gaming_udp_123',
    status: 'active',
    upload_bytes: 0,
    download_bytes: 0,
    used_static_bytes: 1_000_000_000,
    quota_static_bytes: STATIC_IP_QUOTA_BYTES,
    used_gaming_bytes: 2_000_000_000,
    quota_gaming_bytes: GAMING_WG_QUOTA_BYTES,
    traffic_limit_bytes: STATIC_IP_QUOTA_BYTES,
    speed_limit_bps: 0,
    max_concurrent_devices: 3,
    web_browsing_used_mb: 0,
    download_used_mb: 0,
    static_ip_used_mb: 0,
    last_quota_reset: new Date().toISOString(),
    starts_at: new Date(Date.now() - 86400_000).toISOString(),
    expires_at: new Date(Date.now() + 25 * 86400_000).toISOString(),
    created_at: new Date().toISOString(),
    updated_at: new Date().toISOString(),
    ...overrides,
  };
}

function makeFreeSub(): SubscriptionRow {
  return makePaidSub({
    id: 102,
    tier: 'free',
    plan_tier: 'free',
    plan_type: 'free',
    token: 'sentra_free_token_gaming_udp_456',
  });
}

function makeTestUser(): UserRow {
  return {
    id: 501,
    user_uuid: 'u-gaming-501',
    telegram_id: 990011,
    username: 'gamer_ir',
    email: null,
    password_hash: null,
    first_name: 'Reza',
    last_name: null,
    role: 'user',
    status: 'active',
    auth_code: null,
    auth_code_expires_at: null,
    link_code: null,
    link_code_expires_at: null,
    outbound_reward_banned: 0,
    created_at: new Date().toISOString(),
    updated_at: new Date().toISOString(),
  };
}

function createMockEnv(options: {
  sub?: SubscriptionRow;
  user?: UserRow;
  wgNodes?: WgGamingNodeRow[];
  warpPrivateKey?: string;
} = {}): Env {
  const sub = options.sub || makePaidSub();
  const user = options.user || makeTestUser();
  const wgNodes: WgGamingNodeRow[] = options.wgNodes || [
    {
      id: 7,
      name: 'Frankfurt Low-Jitter WG',
      region: 'DE',
      endpoint: '198.51.100.77:51820',
      public_key: WARP_DEFAULT_PEER_PUBLIC_KEY,
      private_key_or_template: TEST_WARP_PRIV_KEY,
      allowed_ips: '0.0.0.0/0',
      mtu: 1280,
      supported_games: 'valorant,cs2,dota2',
      is_active: 1,
    },
  ];

  const db = {
    prepare(sql: string) {
      const normalized = sql.replace(/\s+/g, ' ').trim();
      return {
        bind(..._args: unknown[]) {
          return this;
        },
        async first<T = unknown>(): Promise<T | null> {
          if (normalized.includes('FROM warp_accounts')) {
            return null;
          }
          if (normalized.includes('FROM subscriptions') && normalized.includes('JOIN users')) {
            return {
              ...sub,
              u_id: user.id,
              u_user_uuid: user.user_uuid,
              u_telegram_id: user.telegram_id,
              u_username: user.username,
              u_email: user.email,
              u_password_hash: user.password_hash,
              u_first_name: user.first_name,
              u_last_name: user.last_name,
              u_role: user.role,
              u_status: user.status,
              u_auth_code: user.auth_code,
              u_auth_code_expires_at: user.auth_code_expires_at,
              u_link_code: user.link_code,
              u_link_code_expires_at: user.link_code_expires_at,
              u_outbound_reward_banned: user.outbound_reward_banned,
              u_created_at: user.created_at,
              u_updated_at: user.updated_at,
              user_status: user.status,
              first_name: user.first_name,
              role: user.role,
            } as unknown as T;
          }
          if (normalized.includes('FROM subscriptions')) {
            return sub as unknown as T;
          }
          if (normalized.includes('FROM users')) {
            return user as unknown as T;
          }
          if (normalized.includes('FROM system_settings')) {
            return { value: '1' } as unknown as T;
          }
          if (normalized.includes('FROM device_sessions')) {
            return null;
          }
          return null;
        },
        async all<T = unknown>(): Promise<{ results: T[] }> {
          if (normalized.includes('FROM wg_gaming_nodes')) {
            return { results: wgNodes as unknown as T[] };
          }
          if (normalized.includes('FROM donated_outbounds')) {
            return {
              results: [
                {
                  id: 42,
                  donor_user_id: null,
                  tag: 'de-hy2-gaming',
                  label: 'DE Hysteria2 Gaming',
                  display_name: '🇩🇪 DE · Hysteria2 · 52ms',
                  protocol: 'hysteria2',
                  server_address: '45.83.220.42',
                  server_port: 8443,
                  config_json: JSON.stringify({
                    type: 'hysteria2',
                    tag: 'de-hy2-gaming',
                    server: '45.83.220.42',
                    server_port: 8443,
                    password: 'gaming-secret-password',
                    tls: { enabled: true, server_name: 'de-edge.sentravpn.net', insecure: true },
                  }),
                  compiled_outbound_json: null,
                  country_code: 'DE',
                  country_name: 'Germany',
                  latency_ms: 52,
                  avg_latency_ms: 52,
                  jitter_ms: 4,
                  speed_mbps: 15,
                  quality_score: 95,
                  health_score: 95,
                  status: 'active',
                  is_harvested: 1,
                  allow_web: 1,
                  allow_download: 1,
                  allow_gaming: 1,
                  allow_static_ip: 0,
                },
              ] as unknown as T[],
            };
          }
          if (normalized.includes('FROM outbounds')) {
            return { results: [] };
          }
          if (normalized.includes('FROM device_sessions')) {
            return { results: [] };
          }
          return { results: [] };
        },
        async run() {
          return { success: true, meta: { changes: 1 } };
        },
      };
    },
    async batch(stmts: Array<{ all: () => Promise<{ results: unknown[] }> }>) {
      return Promise.all((stmts || []).map((s) => s.all()));
    },
  } as unknown as D1Database;

  return {
    DB: db,
    WARP_PRIVATE_KEY: options.warpPrivateKey ?? TEST_WARP_PRIV_KEY,
    WARP_PEER_PUBLIC_KEY: WARP_DEFAULT_PEER_PUBLIC_KEY,
    WARP_LOCAL_ADDRESS: '172.16.0.2/32',
    WARP_RESERVED_BYTES: '[12, 34, 56]',
  } as Env;
}

test('Phase 2: strictly validates preferred_warp_endpoint and blocks private/loopback/SSRF targets', () => {
  const validV4 = validatePreferredWarpEndpoint('162.159.192.10:2408');
  assert.equal(validV4.ok, true);
  if (validV4.ok) {
    assert.equal(validV4.host, '162.159.192.10');
    assert.equal(validV4.port, 2408);
    assert.equal(validV4.canonical, '162.159.192.10:2408');
  }

  const validV6 = validatePreferredWarpEndpoint('[2606:4700:d0::a29f:c001]:2408');
  assert.equal(validV6.ok, true);

  for (const bad of [
    '',
    '127.0.0.1:2408',
    '10.0.0.1:500',
    '192.168.1.5:2408',
    '169.254.169.254:80',
    '172.16.0.1:2408',
    '100.64.0.1:2408',
    '[::1]:2408',
    '[fe80::1]:2408',
    'evil.example.com:2408',
    '162.159.192.10:0',
    '162.159.192.10:70000',
    '162.159.192.10:2408;rm -rf /',
  ]) {
    assert.equal(validatePreferredWarpEndpoint(bad).ok, false, `Expected ${bad} to be rejected`);
  }
});

test('Phase 2: enforces paid-only auth on GET /api/v1/gaming/udp-pool and caches pool for 2 minutes', async () => {
  resetGamingUdpPoolCacheForTests();
  const env = createMockEnv();

  // Unauthenticated -> 401
  const unauth = await handleGetGamingUdpPool(env, null);
  assert.equal(unauth.status, 401);

  // Free subscriber -> 403
  const freeRes = await handleGetGamingUdpPool(env, makeFreeSub());
  assert.equal(freeRes.status, 403);

  // Paid subscriber -> 200 (cache MISS first, then HIT)
  const first = await handleGetGamingUdpPool(env, makePaidSub());
  assert.equal(first.status, 200);
  assert.equal(first.headers.get('X-Sentra-Gaming-Pool-Cache'), 'MISS');
  const body1 = (await first.json()) as Record<string, unknown>;
  assert.equal(body1.success, true);
  assert.equal(body1.cache_ttl_sec, 120);

  const quota = body1.gaming_quota as Record<string, unknown>;
  assert.equal(quota.quota_bytes, GAMING_WG_QUOTA_BYTES);
  assert.equal(quota.used_bytes, 2_000_000_000);
  assert.equal(quota.remaining_bytes, GAMING_WG_QUOTA_BYTES - 2_000_000_000);

  const warpAccount = body1.warp_account as Record<string, unknown>;
  assert.equal(warpAccount.private_key, TEST_WARP_PRIV_KEY);
  assert.equal(warpAccount.peer_public_key, WARP_DEFAULT_PEER_PUBLIC_KEY);
  assert.deepEqual(warpAccount.reserved, [12, 34, 56]);
  assert.equal(warpAccount.mtu, 1280);

  const udpNodes = body1.udp_nodes as Array<Record<string, unknown>>;
  assert.ok(udpNodes.length >= 2);
  assert.equal(udpNodes.some((n) => n.protocol === 'wireguard'), true);
  assert.equal(udpNodes.some((n) => n.protocol === 'hysteria2'), true);

  const second = await handleGetGamingUdpPool(env, makePaidSub());
  assert.equal(second.status, 200);
  assert.equal(second.headers.get('X-Sentra-Gaming-Pool-Cache'), 'HIT');
});

test('Phase 2: compiles preferred_warp_endpoint into valid sing-box 1.14+ low-jitter WireGuard outbound', () => {
  const ep = validatePreferredWarpEndpoint('162.159.193.10:4500');
  assert.equal(ep.ok, true);
  if (!ep.ok) return;

  const outbound = buildLowJitterGamingOutbound({
    preferredWarpEndpoint: ep,
    warpAccount: {
      private_key: TEST_WARP_PRIV_KEY,
      peer_public_key: WARP_DEFAULT_PEER_PUBLIC_KEY,
      local_address: ['172.16.0.2/32'],
      reserved: [12, 34, 56],
      mtu: 1280,
      source: 'env',
    },
  });

  assert.notEqual(outbound, null);
  assert.equal(outbound?.type, 'wireguard');
  assert.equal(outbound?.server, '162.159.193.10');
  assert.equal(outbound?.server_port, 4500);
  assert.equal(outbound?.mtu, 1280);
  assert.equal(outbound?.udp_timeout, '5m');
  assert.deepEqual(outbound?.reserved, [12, 34, 56]);

  const baseConfig = {
    inbounds: [{ type: 'tun', tag: 'tun-in', mtu: 9000 }],
    outbounds: [
      { type: 'selector', tag: 'Sentra Select', outbounds: ['auto', 'direct'], default: 'auto' },
      { type: 'direct', tag: 'direct' },
    ],
  };

  const compiled = applyLowJitterGamingOutboundToConfig(baseConfig, outbound!);
  const inbounds = compiled.inbounds as Array<Record<string, unknown>>;
  assert.equal(inbounds[0]?.mtu, 1280);
  assert.equal(inbounds[0]?.endpoint_independent_nat, true);

  const outbounds = compiled.outbounds as Array<Record<string, unknown>>;
  const selector = outbounds.find((o) => o.tag === 'Sentra Select');
  assert.equal(selector?.default, 'Sentra Gaming WARP');
  const wg = outbounds.find((o) => o.tag === 'Sentra Gaming WARP');
  assert.equal(wg?.type, 'wireguard');
  assert.equal(wg?.server, '162.159.193.10');
  assert.equal(wg?.server_port, 4500);
});

test('Phase 2: POST /api/v1/client/config rejects invalid SSRF preferred_warp_endpoint and enforces 20 GB gaming quota', async () => {
  resetGamingUdpPoolCacheForTests();
  const env = createMockEnv();
  const ctx = { waitUntil() {}, passThroughOnException() {} } as unknown as ExecutionContext;

  // 1. Reject loopback SSRF endpoint with 400
  const badReq = new Request('https://api.sentravpn.test/api/v1/client/config', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'X-Sentra-Client': 'SentraVPN/0.0.40',
      Authorization: 'Bearer sentra_paid_token_gaming_udp_123',
    },
    body: JSON.stringify({
      mode: 'gaming_wireguard',
      preferred_warp_endpoint: '127.0.0.1:2408',
    }),
  });
  const badRes = await routeRequest(badReq, env, ctx);
  assert.equal(badRes.status, 400);
  const badBody = (await badRes.json()) as Record<string, unknown>;
  assert.equal(badBody.code, 'INVALID_WARP_ENDPOINT');

  // 2. Enforce 20 GB gaming quota depletion -> 402
  const depletedEnv = createMockEnv({
    sub: makePaidSub({ used_gaming_bytes: GAMING_WG_QUOTA_BYTES + 1024 }),
  });
  const depletedReq = new Request('https://api.sentravpn.test/api/v1/client/config', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'X-Sentra-Client': 'SentraVPN/0.0.40',
      Authorization: 'Bearer sentra_paid_token_gaming_udp_123',
    },
    body: JSON.stringify({
      mode: 'gaming_wireguard',
      preferred_warp_endpoint: '162.159.192.10:2408',
    }),
  });
  const depletedRes = await routeRequest(depletedReq, depletedEnv, ctx);
  assert.equal(depletedRes.status, 402);
  const depletedBody = (await depletedRes.json()) as Record<string, unknown>;
  assert.equal(depletedBody.code, 'GAMING_QUOTA_EXCEEDED');
});

test('Phase 2: supports mode=wireguard live telemetry submission and recommendations', async () => {
  resetGamingTelemetryMemoryForTests();
  const env = createMockEnv();

  const postReq = new Request('https://api.sentravpn.test/api/v1/gaming/telemetry', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      isp_key: 'irancell',
      game_id: 'valorant',
      mode: 'wireguard',
      target_id: 'warp_162_159_192_10_2408',
      avg_ping_ms: 48,
      jitter_ms: 3,
      packet_loss_pct: 0,
      success: true,
    }),
  });
  const postRes = await handlePostGamingTelemetry(postReq, env, '203.0.113.9');
  assert.equal(postRes.status, 200);

  const recUrl = new URL(
    'https://api.sentravpn.test/api/v1/gaming/recommendations?isp=irancell&game=valorant&mode=wireguard'
  );
  const recRes = await handleGetGamingRecommendations(recUrl, env);
  assert.equal(recRes.status, 200);
  const recBody = (await recRes.json()) as Record<string, unknown>;
  assert.equal(recBody.mode, 'wireguard');
  assert.equal(recBody.source, 'live_telemetry');
  const recommended = recBody.recommended as Array<Record<string, unknown>>;
  assert.equal(recommended[0]?.target_id, 'warp_162_159_192_10_2408');
});
