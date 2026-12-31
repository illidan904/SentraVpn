import assert from 'node:assert/strict';
import test from 'node:test';
import {
  GAMING_WAZE_WINDOW_TTL_SEC,
  computeWazeQualityScore,
  getGamingWazeRecommendations,
  handleGetGamingRecommendations,
  handlePostGamingTelemetry,
  recordGamingTelemetrySample,
  resetGamingTelemetryMemoryForTests,
} from '../gamingTelemetry.ts';
import { buildDefaultIntelligenceSnapshot } from '../../../shared/intelligenceCatalog.js';
import type { Env } from '../types.ts';

function createMinimalEnv(): Env {
  return {
    DB: {} as D1Database,
  };
}

test('computeWazeQualityScore uses exact composite formula (success_rate*100 - ping*0.4 - jitter*1.5 - loss*15)', () => {
  const clean = computeWazeQualityScore({
    successRate: 1,
    avgPingMs: 25,
    jitterMs: 2,
    packetLossPct: 0,
  });
  // 100 - 10 - 3 - 0 = 87
  assert.equal(clean, 87);

  const lossy = computeWazeQualityScore({
    successRate: 0.8,
    avgPingMs: 50,
    jitterMs: 10,
    packetLossPct: 5,
  });
  // 80 - 20 - 15 - 75 = -30
  assert.equal(lossy, -30);
  assert.ok(clean > lossy);
});

test('Waze of Gaming aggregates 30-min rolling samples in memory fallback, ranks winners, and expires old samples', async () => {
  resetGamingTelemetryMemoryForTests();
  const env = createMinimalEnv();
  const t0 = 1_800_000_000_000;

  // Before any live samples -> falls back cleanly to static ISP intelligence defaults
  const staticRec = await getGamingWazeRecommendations(env, 'mci', 'valorant', t0);
  assert.equal(staticRec.storage, 'static_default');
  assert.ok(staticRec.recommended_dns);
  assert.equal(staticRec.recommended_dns?.source, 'static_default');
  assert.ok(staticRec.recommended_wireguard);

  // Submit noisy Electro samples + clean Radar Game samples
  await recordGamingTelemetrySample(
    env,
    {
      isp_key: 'mci',
      game_id: 'valorant',
      mode: 'dns',
      target_id: 'electro',
      avg_ping_ms: 85,
      jitter_ms: 14,
      packet_loss_pct: 2,
      success: true,
    },
    t0
  );
  await recordGamingTelemetrySample(
    env,
    {
      isp_key: 'mci',
      game_id: 'valorant',
      mode: 'dns',
      target_id: 'radar_game',
      avg_ping_ms: 18,
      jitter_ms: 2,
      packet_loss_pct: 0,
      success: true,
    },
    t0 + 1000
  );
  await recordGamingTelemetrySample(
    env,
    {
      isp_key: 'mci',
      game_id: 'valorant',
      mode: 'dns',
      target_id: 'radar_game',
      avg_ping_ms: 22,
      jitter_ms: 3,
      packet_loss_pct: 0,
      success: true,
    },
    t0 + 2000
  );

  const liveRec = await getGamingWazeRecommendations(env, 'mci', 'valorant', t0 + 5000);
  assert.equal(liveRec.storage, 'memory');
  assert.equal(liveRec.recommended_dns?.target_id, 'radar_game');
  assert.equal(liveRec.recommended_dns?.sample_count, 2);
  assert.equal(liveRec.recommended_dns?.median_ping_ms, 20);
  assert.equal(liveRec.recommended_dns?.source, 'live_waze');
  assert.equal(liveRec.dns_rankings.length, 2);
  assert.ok(liveRec.dns_rankings[0]!.score > liveRec.dns_rankings[1]!.score);

  // After 30-minute TTL expires -> falls back cleanly to static defaults
  const expiredRec = await getGamingWazeRecommendations(
    env,
    'mci',
    'valorant',
    t0 + (GAMING_WAZE_WINDOW_TTL_SEC + 10) * 1000
  );
  assert.equal(expiredRec.storage, 'static_default');
  assert.equal(expiredRec.recommended_dns?.source, 'static_default');
});

test('POST /api/v1/gaming/telemetry and GET /api/v1/gaming/recommendations HTTP handlers validate and serve rankings', async () => {
  resetGamingTelemetryMemoryForTests();
  const env = createMinimalEnv();

  const badRes = await handlePostGamingTelemetry(
    new Request('https://api.sentra.test/api/v1/gaming/telemetry', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ isp_key: 'shatel', mode: 'invalid_mode' }),
    }),
    env,
    '198.51.100.10'
  );
  assert.equal(badRes.status, 400);

  const okRes = await handlePostGamingTelemetry(
    new Request('https://api.sentra.test/api/v1/gaming/telemetry', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        isp_key: 'shatel',
        game_id: 'cs2',
        mode: 'wireguard',
        target_id: 'wg-de-frankfurt',
        avg_ping_ms: 62,
        jitter_ms: 3,
        packet_loss_pct: 0,
        success: true,
      }),
    }),
    env,
    '198.51.100.10'
  );
  assert.equal(okRes.status, 200);
  const okJson = (await okRes.json()) as any;
  assert.equal(okJson.success, true);
  assert.equal(okJson.top_target.target_id, 'wg-de-frankfurt');

  const recRes = await handleGetGamingRecommendations(
    new URL('https://api.sentra.test/api/v1/gaming/recommendations?isp=shatel&game=cs2'),
    env
  );
  assert.equal(recRes.status, 200);
  const recJson = (await recRes.json()) as any;
  assert.equal(recJson.recommended_wireguard.target_id, 'wg-de-frankfurt');
  assert.equal(recJson.recommended_wireguard.sample_count, 1);

  // Verify /v1/intelligence default snapshot exposes all 8 anti-sanction DNS entries + curated game auth registry
  const intel = buildDefaultIntelligenceSnapshot();
  const dnsIds = intel.dns.anti_sanction_registry.map((d: any) => d.id);
  for (const id of ['electro', 'radar_game', '403_online', 'shecan', 'begzar', 'shatel_local', 'cloudflare', 'google']) {
    assert.ok(dnsIds.includes(id), `Expected ${id} in intelligence anti_sanction_registry`);
  }
  assert.ok(intel.game_auth_registry.length >= 20);
});
