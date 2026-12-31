import assert from 'node:assert/strict';
import test from 'node:test';
import {
  fetchGamingRecommendations,
  fetchGamingUdpPool,
  scanGamingWarpEndpointsNativeOrFallback,
} from '../services/gamingEngineApi';

test('Phase 2: returns ranked web-preview WARP endpoints when running outside Tauri', async () => {
  const report = await scanGamingWarpEndpointsNativeOrFallback({
    warpAccount: null,
    candidateEndpoints: ['162.159.192.1:2408', '188.114.96.1:500'],
  });
  assert.equal(report.source, 'web_fallback');
  assert.equal(report.udp_blocked, false);
  assert.equal(report.best_endpoint, '162.159.192.1:2408');
  assert.equal(report.endpoints.length, 2);
  assert.ok(report.endpoints[0].score <= report.endpoints[1].score);
});

test('Phase 2: fetches authenticated /api/v1/gaming/udp-pool with Bearer token', async () => {
  const originalFetch = globalThis.fetch;
  const calls: Array<{ url: string; init?: RequestInit }> = [];
  globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    calls.push({ url: String(input), init });
    return new Response(
      JSON.stringify({
        success: true,
        gaming_quota: {
          used_bytes: 1024,
          quota_bytes: 21474836480,
          remaining_bytes: 21474835456,
          depleted: false,
        },
        udp_nodes: [
          {
            id: 'wg_1',
            name: 'DE Frankfurt WG',
            protocol: 'wireguard',
            region: 'DE',
            endpoint: '198.51.100.10:51820',
            server: '198.51.100.10',
            server_port: 51820,
            avg_ping_ms: 52,
            jitter_ms: 3,
            packet_loss_pct: 0,
            gaming_ready: true,
            source: 'wg_gaming_nodes',
          },
        ],
        warp_account: {
          private_key: 'test-priv',
          peer_public_key: 'test-pub',
          local_address: ['172.16.0.2/32'],
          reserved: [1, 2, 3],
          mtu: 1280,
        },
        warp_endpoint_hints: ['162.159.192.1:2408'],
      }),
      { status: 200, headers: { 'Content-Type': 'application/json' } }
    );
  }) as typeof fetch;

  try {
    const pool = await fetchGamingUdpPool('sentra_paid_tok_123');
    assert.equal(pool?.success, true);
    assert.equal(pool?.udp_nodes[0]?.region, 'DE');
    assert.equal(pool?.warp_account?.mtu, 1280);
    assert.ok(calls.length >= 1);
    assert.ok(calls[0].url.includes('/api/v1/gaming/udp-pool'));
    const headers = calls[0].init?.headers as Record<string, string>;
    assert.equal(headers.Authorization, 'Bearer sentra_paid_tok_123');
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test('Phase 2: requests mode=wireguard when querying live ISP gaming recommendations', async () => {
  const originalFetch = globalThis.fetch;
  const calls: string[] = [];
  globalThis.fetch = (async (input: RequestInfo | URL) => {
    calls.push(String(input));
    return new Response(
      JSON.stringify({
        success: true,
        ok: true,
        isp_key: 'irancell',
        game_id: 'valorant',
        mode: 'wireguard',
        source: 'live_telemetry',
        wireguard_rankings: [
          {
            target_id: 'wg-de-frankfurt',
            sample_count: 14,
            avg_ping_ms: 51,
            jitter_ms: 3,
            packet_loss_pct: 0,
            score: 75,
          },
        ],
      }),
      { status: 200, headers: { 'Content-Type': 'application/json' } }
    );
  }) as typeof fetch;

  try {
    const res = await fetchGamingRecommendations('irancell', 'valorant', 'wireguard');
    assert.equal(res?.ok, true);
    assert.equal(res?.recommended[0]?.dns_id, 'wg-de-frankfurt');
    assert.equal(res?.recommended[0]?.samples, 14);
    assert.ok(calls.length >= 1);
    assert.ok(calls[0].includes('mode=wireguard'));
  } finally {
    globalThis.fetch = originalFetch;
  }
});
