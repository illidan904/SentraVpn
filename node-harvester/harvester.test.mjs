import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import {
  DEFAULT_MAX_CANDIDATES,
  deduplicateNodes,
  harvestNodes,
  isPrivateOrBogonHost,
  parseFeedPayload,
  prioritizeAndCapCandidates,
  scoreCandidatePriority,
  validateAndNormalizeOutbound,
} from './harvest.js';
import {
  applyAdaptiveFallbackTier,
  computeCompositeScore,
  probeNodeWithGates,
} from './tester.js';
import {
  buildPipelineSummaryMarkdown,
  rankTopHarvestedNodes,
  syncHarvestedNodesToWorker,
} from './sync-to-worker.js';
import {
  resolvePipelineOptions,
  runHarvesterPipeline,
} from './run-harvester.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));

const VALID_UUID = '11111111-2222-4333-8444-555555555555';
const REALITY_PBK = 'abcdefghijklmnopqrstuvwxyz0123456789ABCD';

test('Stage 1 harvest.js parses plain URIs, Base64, Clash YAML, and sing-box JSON while dropping insecure/bogon configs', () => {
  // 1. Plain-text URI list: keeps valid VLESS-Reality & Hysteria2, drops bogon IP, drops missing SNI, drops weak VMess cipher
  const plainFeed = [
    '# public feed',
    `vless://${VALID_UUID}@93.184.216.34:443?security=reality&sni=www.microsoft.com&pbk=${REALITY_PBK}&sid=1a2b&fp=chrome#DE-Node`,
    `hy2://hy2pass@de1.example.org:8443?sni=de1.example.org#HY2-Node`,
    `vless://${VALID_UUID}@192.168.1.50:443?security=reality&sni=www.microsoft.com&pbk=${REALITY_PBK}#Private-Bogon`,
    `vless://${VALID_UUID}@93.184.216.35:443?security=tls#Missing-SNI`,
    `vmess://${Buffer.from(JSON.stringify({ add: '93.184.216.36', port: 443, id: VALID_UUID, scy: 'none', tls: 'tls', sni: 'cdn.example.org' })).toString('base64')}`,
  ].join('\n');

  const plainRes = parseFeedPayload(plainFeed);
  assert.equal(plainRes.detectedFormat, 'plain_uri_list');
  assert.equal(plainRes.items.length, 2);
  assert.equal(plainRes.items[0].outbound.type, 'vless');
  assert.equal(plainRes.items[1].outbound.type, 'hysteria2');
  assert.ok((plainRes.dropped.private_or_bogon_host || 0) >= 1);
  assert.ok((plainRes.dropped.missing_or_invalid_sni || 0) >= 1);
  assert.ok((plainRes.dropped.weak_vmess_cipher || 0) >= 1);

  // 2. Base64-encoded subscription feed
  const b64Feed = Buffer.from(
    `trojan://trpass@tr1.example.org:443?sni=tr1.example.org&fp=chrome#Trojan-1\n` +
      `vless://${VALID_UUID}@1.1.1.1:443?type=ws&security=tls&sni=ws.example.org&path=%2Fws#VLESS-WS`,
    'utf8'
  ).toString('base64');
  const b64Res = parseFeedPayload(b64Feed);
  assert.equal(b64Res.detectedFormat, 'base64_uri_list');
  assert.equal(b64Res.items.length, 2);

  // 3. Clash YAML feed
  const clashYaml = [
    'proxies:',
    '  - name: Clash-TUIC',
    '    type: tuic',
    '    server: tuic.example.org',
    '    port: 8443',
    `    uuid: ${VALID_UUID}`,
    '    password: secret',
    '    sni: tuic.example.org',
    '    tls: true',
  ].join('\n');
  const yamlRes = parseFeedPayload(clashYaml);
  assert.equal(yamlRes.detectedFormat, 'clash_yaml');
  assert.equal(yamlRes.items.length, 1);
  assert.equal(yamlRes.items[0].outbound.type, 'tuic');

  // 4. sing-box JSON feed
  const singboxJson = JSON.stringify({
    outbounds: [
      {
        type: 'vless',
        tag: 'sb-1',
        server: '8.8.8.8',
        server_port: 443,
        uuid: VALID_UUID,
        tls: {
          enabled: true,
          server_name: 'www.cloudflare.com',
          reality: { enabled: true, public_key: REALITY_PBK, short_id: 'ab' },
        },
      },
      { type: 'direct', tag: 'direct' },
    ],
  });
  const jsonRes = parseFeedPayload(singboxJson);
  assert.equal(jsonRes.detectedFormat, 'singbox_json');
  assert.equal(jsonRes.items.length, 1);
  assert.equal(jsonRes.items[0].outbound.tls.utls.fingerprint, 'chrome');

  // 5. Bogon & private host detection
  assert.equal(isPrivateOrBogonHost('127.0.0.1'), true);
  assert.equal(isPrivateOrBogonHost('10.20.30.40'), true);
  assert.equal(isPrivateOrBogonHost('169.254.169.254'), true);
  assert.equal(isPrivateOrBogonHost('93.184.216.34'), false);

  // 6. Strict deduplication across identical tuples
  const dupAttempt = [
    ...plainRes.items,
    ...plainRes.items,
    ...b64Res.items,
  ];
  const dedup = deduplicateNodes(dupAttempt);
  assert.equal(dedup.unique.length, 4);
  assert.equal(dedup.duplicateCount, 2);

  // 7. Reject unencrypted VLESS
  const unencryptedVless = validateAndNormalizeOutbound({
    type: 'vless',
    server: '93.184.216.34',
    server_port: 80,
    uuid: VALID_UUID,
  });
  assert.equal(unencryptedVless.ok, false);
  assert.equal(unencryptedVless.reason, 'missing_tls_transport_security');
});

test('Stage 2 tester.js enforces all 4 strict quality gates & composite scoring', async () => {
  const candidate = {
    fingerprint_sha256: 'fp-test-1',
    outbound: {
      type: 'vless',
      server: '93.184.216.34',
      server_port: 443,
      uuid: VALID_UUID,
    },
  };

  // Happy path: passes all 4 gates
  const passResult = await probeNodeWithGates(candidate, 18080, {
    probeFn: async (_port, url) => {
      if (url.includes('generate_204')) {
        return { ok: true, statusCode: 204, latencyMs: 140, body: '', bodyBytes: 0 };
      }
      if (url.includes('api.github.com/zen')) {
        return { ok: true, statusCode: 200, latencyMs: 120, body: 'Keep it logically awesome.', bodyBytes: 26 };
      }
      if (url.includes('cdn-cgi/trace')) {
        return { ok: true, statusCode: 200, latencyMs: 110, body: 'ip=1.2.3.4\nloc=DE\n', bodyBytes: 18 };
      }
      if (url.includes('speed.cloudflare.com/__down')) {
        return {
          ok: true,
          statusCode: 200,
          latencyMs: 100,
          downloadDurationMs: 100,
          body: '',
          bodyBytes: 262_144,
        };
      }
      throw new Error(`Unexpected URL: ${url}`);
    },
  });

  assert.equal(passResult.passed, true);
  assert.equal(passResult.country_code, 'DE');
  assert.equal(passResult.avg_latency_ms, 140);
  assert.equal(passResult.jitter_ms, 0);
  assert.ok(passResult.speed_mbps > 15);
  assert.ok(passResult.quality_score > 90);

  // Gate 1 failure: round 2 fails
  let cfCalls = 0;
  const gate1Fail = await probeNodeWithGates(candidate, 18081, {
    probeFn: async (_port, url) => {
      if (url.includes('cp.cloudflare.com')) {
        cfCalls += 1;
        if (cfCalls === 2) return { ok: false, statusCode: 0, latencyMs: 5000, body: '', bodyBytes: 0, error: 'timeout' };
      }
      return { ok: true, statusCode: 204, latencyMs: 120, body: '', bodyBytes: 0 };
    },
  });
  assert.equal(gate1Fail.passed, false);
  assert.equal(gate1Fail.failed_gate, 'gate1_stability');

  // Gate 2 failure: high latency
  const gate2Fail = await probeNodeWithGates(candidate, 18082, {
    maxLatencyMs: 550,
    probeFn: async () => ({ ok: true, statusCode: 204, latencyMs: 700, body: '', bodyBytes: 0 }),
  });
  assert.equal(gate2Fail.passed, false);
  assert.equal(gate2Fail.failed_gate, 'gate2_latency');

  // Gate 3 failure: GitHub API blocked (403)
  const gate3Fail = await probeNodeWithGates(candidate, 18083, {
    probeFn: async (_port, url) => {
      if (url.includes('generate_204')) {
        return { ok: true, statusCode: 204, latencyMs: 120, body: '', bodyBytes: 0 };
      }
      if (url.includes('api.github.com/zen')) {
        return { ok: false, statusCode: 403, latencyMs: 150, body: 'Forbidden', bodyBytes: 9 };
      }
      return { ok: true, statusCode: 200, latencyMs: 120, body: 'loc=DE\n', bodyBytes: 7 };
    },
  });
  assert.equal(gate3Fail.passed, false);
  assert.equal(gate3Fail.failed_gate, 'gate3_antisanction');

  // Gate 3 failure: sanctioned exit country
  const gate3Sanctioned = await probeNodeWithGates(candidate, 18084, {
    probeFn: async (_port, url) => {
      if (url.includes('generate_204')) {
        return { ok: true, statusCode: 204, latencyMs: 120, body: '', bodyBytes: 0 };
      }
      if (url.includes('api.github.com/zen')) {
        return { ok: true, statusCode: 200, latencyMs: 120, body: 'Zen', bodyBytes: 3 };
      }
      return { ok: true, statusCode: 200, latencyMs: 120, body: 'loc=IR\n', bodyBytes: 7 };
    },
  });
  assert.equal(gate3Sanctioned.passed, false);
  assert.equal(gate3Sanctioned.failed_gate, 'gate3_country');

  // Gate 4 failure: slow throughput (< minSpeedMbps)
  const gate4Fail = await probeNodeWithGates(candidate, 18085, {
    minSpeedMbps: 2.0,
    probeFn: async (_port, url) => {
      if (url.includes('generate_204')) {
        return { ok: true, statusCode: 204, latencyMs: 120, body: '', bodyBytes: 0 };
      }
      if (url.includes('api.github.com/zen')) {
        return { ok: true, statusCode: 200, latencyMs: 120, body: 'Zen', bodyBytes: 3 };
      }
      if (url.includes('cdn-cgi/trace')) {
        return { ok: true, statusCode: 200, latencyMs: 120, body: 'loc=FI\n', bodyBytes: 7 };
      }
      return {
        ok: true,
        statusCode: 200,
        latencyMs: 5000,
        downloadDurationMs: 5000,
        body: '',
        bodyBytes: 262_144, // ~0.42 Mbps
      };
    },
  });
  assert.equal(gate4Fail.passed, false);
  assert.equal(gate4Fail.failed_gate, 'gate4_throughput');

  // Score calculation check
  const scored = computeCompositeScore({ avgLatencyMs: 100, jitterMs: 20, speedMbps: 20 });
  assert.equal(scored.speedBonus, 12);
  assert.equal(scored.score, 101);
});

test('Stage 3 sync-to-worker.js ranks top nodes, pushes authenticated payload to Worker, and formats markdown report', async () => {
  const passedNodes = Array.from({ length: 30 }, (_, idx) => ({
    fingerprint_sha256: `fp-${idx + 1}`,
    country_code: idx % 2 === 0 ? 'DE' : 'FI',
    avg_latency_ms: 80 + idx * 10,
    jitter_ms: 5 + idx,
    speed_mbps: 30 - idx * 0.5,
    outbound: {
      type: 'vless',
      server: `93.184.216.${idx + 1}`,
      server_port: 443,
      uuid: VALID_UUID,
      tls: {
        enabled: true,
        server_name: 'www.microsoft.com',
        reality: { enabled: true, public_key: REALITY_PBK, short_id: '1a' },
      },
    },
  }));

  const top25 = rankTopHarvestedNodes(passedNodes, 25);
  assert.equal(top25.length, 25);
  assert.ok(top25[0].quality_score >= top25[24].quality_score);
  assert.equal(top25[0].fingerprint_sha256, 'fp-1');

  let capturedUrl = '';
  let capturedHeaders = {};
  let capturedBody = null;

  const syncResult = await syncHarvestedNodesToWorker({
    verifiedData: {
      harvested_summary: {
        sources_total: 4,
        sources_succeeded: 4,
        raw_parsed_count: 120,
        duplicate_count: 20,
        unique_count: 100,
      },
      tested_count: 100,
      passed_count: 30,
      failed_count: 70,
      passed_nodes: passedNodes,
    },
    workerBaseUrl: 'https://pol.cyberservice.sbs',
    harvesterSecret: 'super-secret-harvester',
    topLimit: 25,
    fetchImpl: async (url, init) => {
      capturedUrl = String(url);
      capturedHeaders = init.headers;
      capturedBody = JSON.parse(String(init.body));
      return new Response(JSON.stringify({ success: true, synced_count: 25 }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    },
  });

  assert.equal(syncResult.ok, true);
  assert.equal(syncResult.synced_count, 25);
  assert.equal(capturedUrl, 'https://pol.cyberservice.sbs/api/admin/sync-harvested-nodes');
  assert.equal(capturedHeaders.Authorization, 'Bearer super-secret-harvester');
  assert.equal(capturedHeaders['X-Harvester-Secret'], 'super-secret-harvester');
  assert.equal(capturedBody.nodes.length, 25);

  const md = buildPipelineSummaryMarkdown(syncResult);
  assert.ok(md.includes('Sentra Zero-Cost Node Harvester Report'));
  assert.ok(md.includes('VLESS-Reality'));
  assert.ok(md.includes('HTTP 200'));
  assert.equal(syncResult.low_yield_alert_sent, false);
});

test('Stage 3 sync-to-worker.js dispatches Sentry warning when fewer than 5 nodes pass and stays silent when >= 5 pass', async () => {
  const makeNode = (idx) => ({
    fingerprint_sha256: `fp-low-${idx}`,
    country_code: 'DE',
    avg_latency_ms: 95 + idx * 5,
    jitter_ms: 6,
    speed_mbps: 18,
    outbound: {
      type: 'vless',
      server: `93.184.216.${10 + idx}`,
      server_port: 443,
      uuid: VALID_UUID,
      tls: {
        enabled: true,
        server_name: 'www.microsoft.com',
        reality: { enabled: true, public_key: REALITY_PBK, short_id: '1a' },
      },
    },
  });

  const sentryRequests = [];
  const sampleSentryDsn = 'https://publickey123@o123456.ingest.sentry.io/789012';
  const sampleRunUrl = 'https://github.com/illidan904/SentraVpn/actions/runs/999888777';
  const sampleSourceStats = [
    { id: 'barry-far-vless', ok: true, count: 40 },
    { id: 'broken-mirror', ok: false, count: 0, error: 'HTTP 404' },
  ];

  // Case A: 3 passing nodes (< 5) -> pushes to Worker AND sends Sentry warning with source breakdown
  const lowYieldRes = await syncHarvestedNodesToWorker({
    verifiedData: {
      harvested_summary: {
        sources_total: 2,
        sources_succeeded: 1,
        source_stats: sampleSourceStats,
        raw_parsed_count: 40,
        duplicate_count: 5,
        unique_count: 35,
      },
      tested_count: 35,
      passed_count: 3,
      failed_count: 32,
      gate_failures: { gate1_stability: 20, gate3_antisanction: 12 },
      passed_nodes: [makeNode(1), makeNode(2), makeNode(3)],
    },
    workerBaseUrl: 'https://pol.cyberservice.sbs',
    harvesterSecret: 'secret-token',
    sentryDsn: sampleSentryDsn,
    runUrl: sampleRunUrl,
    fetchImpl: async (url, init) => {
      const target = String(url);
      if (target.includes('/api/789012/store/')) {
        sentryRequests.push({
          url: target,
          headers: init.headers,
          body: JSON.parse(String(init.body)),
        });
        return new Response(JSON.stringify({ id: 'evt-1' }), { status: 200 });
      }
      return new Response(JSON.stringify({ success: true, synced_count: 3 }), { status: 200 });
    },
  });

  assert.equal(lowYieldRes.ok, true);
  assert.equal(lowYieldRes.synced_count, 3);
  assert.equal(lowYieldRes.low_yield_alert_sent, true);
  assert.equal(sentryRequests.length, 1);
  assert.equal(sentryRequests[0].body.level, 'warning');
  assert.equal(sentryRequests[0].body.tags.alert_type, 'low_yield');
  assert.equal(sentryRequests[0].body.tags.passed_count, '3');
  assert.equal(sentryRequests[0].body.extra.run_url, sampleRunUrl);
  assert.equal(sentryRequests[0].body.extra.source_stats.length, 2);
  assert.equal(sentryRequests[0].body.extra.failed_sources.length, 1);
  assert.equal(sentryRequests[0].body.extra.gate_failures.gate1_stability, 20);
  assert.match(sentryRequests[0].headers['X-Sentry-Auth'], /sentry_key=publickey123/);

  // Case B: 0 passing nodes -> skips Worker push, still dispatches Sentry warning
  const zeroRes = await syncHarvestedNodesToWorker({
    verifiedData: {
      harvested_summary: {
        sources_total: 2,
        sources_succeeded: 0,
        source_stats: [{ id: 'broken-mirror', ok: false, count: 0, error: 'timeout' }],
        raw_parsed_count: 0,
        duplicate_count: 0,
        unique_count: 0,
      },
      tested_count: 0,
      passed_count: 0,
      failed_count: 0,
      gate_failures: {},
      passed_nodes: [],
    },
    workerBaseUrl: 'https://pol.cyberservice.sbs',
    harvesterSecret: 'secret-token',
    sentryDsn: sampleSentryDsn,
    runUrl: sampleRunUrl,
    fetchImpl: async (url, init) => {
      const target = String(url);
      if (target.includes('/api/789012/store/')) {
        sentryRequests.push({
          url: target,
          headers: init.headers,
          body: JSON.parse(String(init.body)),
        });
        return new Response(JSON.stringify({ id: 'evt-2' }), { status: 200 });
      }
      throw new Error('Should not push to Worker when 0 nodes pass');
    },
  });

  assert.equal(zeroRes.worker_status, 'skipped_empty');
  assert.equal(zeroRes.low_yield_alert_sent, true);
  assert.equal(sentryRequests.length, 2);
  assert.equal(sentryRequests[1].body.extra.passed_count, 0);

  // Case C: 5 passing nodes (>= threshold) -> does NOT trigger Sentry warning
  const healthyRes = await syncHarvestedNodesToWorker({
    verifiedData: {
      harvested_summary: {
        sources_total: 2,
        sources_succeeded: 2,
        source_stats: sampleSourceStats,
        raw_parsed_count: 60,
        duplicate_count: 0,
        unique_count: 60,
      },
      tested_count: 60,
      passed_count: 5,
      failed_count: 55,
      gate_failures: {},
      passed_nodes: [makeNode(1), makeNode(2), makeNode(3), makeNode(4), makeNode(5)],
    },
    workerBaseUrl: 'https://pol.cyberservice.sbs',
    harvesterSecret: 'secret-token',
    sentryDsn: sampleSentryDsn,
    runUrl: sampleRunUrl,
    fetchImpl: async (url) => {
      const target = String(url);
      if (target.includes('/api/789012/store/')) {
        throw new Error('Should not dispatch Sentry low-yield alert when >= 5 nodes pass');
      }
      return new Response(JSON.stringify({ success: true, synced_count: 5 }), { status: 200 });
    },
  });

  assert.equal(healthyRes.ok, true);
  assert.equal(healthyRes.low_yield_alert_sent, false);
});

test('Stage 1 sources.json defines the 8 curated priority-tagged feeds with 10s timeout and 350 candidate cap', async () => {
  const raw = await fs.readFile(path.join(__dirname, 'sources.json'), 'utf8');
  const cfg = JSON.parse(raw);

  assert.equal(cfg.defaults.timeoutMs, 10000);
  assert.equal(cfg.defaults.maxCandidates, 350);
  assert.equal(cfg.sources.length, 8);

  const expectedUrls = [
    'https://raw.githubusercontent.com/soroushmirzaei/telegram-configs-collector/main/protocols/reality',
    'https://raw.githubusercontent.com/soroushmirzaei/telegram-configs-collector/main/protocols/hysteria',
    'https://raw.githubusercontent.com/yebekhe/TVC/main/subscriptions/xray/normal/vless',
    'https://raw.githubusercontent.com/yebekhe/TVC/main/subscriptions/singbox/normal/hysteria2.json',
    'https://raw.githubusercontent.com/barry-far/V2ray-Config/main/Splitted-By-Protocol/vless.txt',
    'https://raw.githubusercontent.com/barry-far/V2ray-Config/main/Splitted-By-Protocol/trojan.txt',
    'https://raw.githubusercontent.com/Epodonios/v2ray-configs/main/Splitted-By-Protocol/vless.txt',
    'https://raw.githubusercontent.com/MatinGhanbari/v2ray-configs/main/subscriptions/filtered/subs/vless.txt',
  ];

  assert.deepEqual(
    cfg.sources.map((s) => s.url),
    expectedUrls
  );
  for (const src of cfg.sources) {
    assert.ok(src.id && src.name && src.format);
    assert.equal(src.enabled, true);
    assert.ok(src.priority === 1 || src.priority === 2);
  }
  assert.equal(cfg.sources.filter((s) => s.priority === 1).length, 4);
  assert.equal(cfg.sources.filter((s) => s.priority === 2).length, 4);
});

test('Stage 1 harvest.js enforces strict pre-filter (unencrypted legacy, invalid WS host, sing-box JSON array) & 350 priority capping', () => {
  // 1. Plain + sing-box JSON array (hysteria2 with server_ports + direct outbound)
  const jsonArrayFeed = JSON.stringify([
    {
      type: 'hysteria2',
      tag: 'tvc-hy2-1',
      server: '93.184.216.50',
      server_ports: ['20000:30000'],
      password: 'hy2-secret-password',
      tls: { enabled: true, server_name: 'cdn.example.org' },
    },
    {
      type: 'vless',
      tag: 'bad-host-ws',
      server: '93.184.216.51',
      server_port: 443,
      uuid: VALID_UUID,
      tls: { enabled: true, server_name: 'cdn.example.org' },
      transport: { type: 'ws', path: '/ws', headers: { Host: 'localhost' } },
    },
    { type: 'direct', tag: 'direct' },
  ]);
  const arrRes = parseFeedPayload(jsonArrayFeed);
  assert.equal(arrRes.detectedFormat, 'singbox_json');
  assert.equal(arrRes.items.length, 1);
  assert.equal(arrRes.items[0].outbound.type, 'hysteria2');
  assert.equal(arrRes.items[0].outbound.server_port, 20000);
  assert.equal(arrRes.dropped.invalid_transport_host_header, 1);

  // 2. Discard unencrypted VMess & malformed URIs, allow VLESS WS+TLS host-to-SNI fallback
  const filterFeed = [
    `vmess://${Buffer.from(JSON.stringify({ add: '93.184.216.52', port: 80, id: VALID_UUID, scy: 'auto', tls: '' })).toString('base64')}`,
    `vless://${VALID_UUID}@93.184.216.53:443?type=ws&security=tls&host=ws.cdn.example.org&path=%2Fchat#WS-HostOnly`,
    `vless://${VALID_UUID}@127.0.0.1:443?security=reality&sni=www.microsoft.com&pbk=${REALITY_PBK}#Loopback`,
    'not-a-valid-proxy-uri',
  ].join('\n');
  const filterRes = parseFeedPayload(filterFeed);
  assert.equal(filterRes.items.length, 1);
  assert.equal(filterRes.items[0].outbound.tls.server_name, 'ws.cdn.example.org');
  assert.equal(filterRes.dropped.missing_tls_transport_security, 1);
  assert.equal(filterRes.dropped.private_or_bogon_host, 1);
  assert.equal(filterRes.dropped.unsupported_scheme, 1);

  // 3. Priority ranking & 350-node cap
  const p2Reality = {
    source_id: 'barry-far-vless',
    source_priority: 2,
    outbound: {
      type: 'vless',
      server: '93.184.216.60',
      server_port: 443,
      uuid: VALID_UUID,
      tls: { enabled: true, server_name: 'www.microsoft.com', reality: { enabled: true, public_key: REALITY_PBK } },
    },
  };
  const p1Reality = {
    ...p2Reality,
    source_id: 'soroush-reality',
    source_priority: 1,
    outbound: { ...p2Reality.outbound, server: '93.184.216.61' },
  };
  const p1Hysteria2 = {
    source_id: 'soroush-hysteria',
    source_priority: 1,
    outbound: {
      type: 'hysteria2',
      server: '93.184.216.62',
      server_port: 443,
      password: 'pw',
      tls: { enabled: true, server_name: 'cdn.example.org' },
    },
  };
  assert.ok(scoreCandidatePriority(p1Reality) > scoreCandidatePriority(p1Hysteria2));
  assert.ok(scoreCandidatePriority(p1Hysteria2) > scoreCandidatePriority(p2Reality));

  const manyCandidates = Array.from({ length: 400 }, (_, i) => ({
    source_id: i < 200 ? 'barry-far-trojan' : 'soroush-reality',
    source_priority: i < 200 ? 2 : 1,
    outbound: {
      type: i < 200 ? 'trojan' : 'vless',
      server: `93.184.${Math.floor(i / 250) + 1}.${(i % 250) + 1}`,
      server_port: 443,
      uuid: VALID_UUID,
      password: 'pw',
      tls: {
        enabled: true,
        server_name: 'www.microsoft.com',
        ...(i >= 200 ? { reality: { enabled: true, public_key: REALITY_PBK } } : {}),
      },
    },
  }));
  const capped = prioritizeAndCapCandidates(manyCandidates, DEFAULT_MAX_CANDIDATES);
  assert.equal(capped.length, 350);
  assert.equal(capped[0].source_priority, 1);
  assert.equal(capped[199].source_priority, 1);
  assert.equal(capped[200].source_priority, 2);
});

test('Stage 1 harvestNodes handles failing sources gracefully and records per-source yield & zero-yield alerts', async () => {
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'sentra-harvest-test-'));
  const tmpSources = path.join(tmpDir, 'sources.json');
  try {
    await fs.writeFile(
      tmpSources,
      JSON.stringify({
        defaults: { timeoutMs: 10000, maxCandidates: 350 },
        sources: [
          {
            id: 'soroush-reality',
            name: 'SoroushMirzaei Reality',
            url: 'https://example.org/reality.txt',
            format: 'auto',
            priority: 1,
            enabled: true,
          },
          {
            id: 'broken-repo',
            name: 'Broken Feed',
            url: 'https://example.org/down.txt',
            format: 'text',
            priority: 1,
            enabled: true,
          },
          {
            id: 'empty-repo',
            name: 'Empty Filtered Feed',
            url: 'https://example.org/empty.txt',
            format: 'text',
            priority: 2,
            enabled: true,
          },
          {
            id: 'barry-far-trojan',
            name: 'Barry-Far Trojan',
            url: 'https://example.org/trojan.txt',
            format: 'text',
            priority: 2,
            enabled: true,
          },
        ],
      }),
      'utf8'
    );

    const res = await harvestNodes({
      sourcesPath: tmpSources,
      fetchImpl: async (url) => {
        const target = String(url);
        if (target.endsWith('/reality.txt')) {
          return new Response(
            `vless://${VALID_UUID}@93.184.216.70:443?security=reality&sni=www.microsoft.com&pbk=${REALITY_PBK}#R1\n`,
            { status: 200 }
          );
        }
        if (target.endsWith('/down.txt')) {
          return new Response('Service Unavailable', { status: 503 });
        }
        if (target.endsWith('/empty.txt')) {
          return new Response('# only comments, 0 valid nodes\nss://broken@127.0.0.1:80#legacy\n', { status: 200 });
        }
        return new Response(
          `trojan://secret@93.184.216.71:443?sni=tr.example.org#T1\n` +
            `vless://${VALID_UUID}@93.184.216.70:443?security=reality&sni=www.microsoft.com&pbk=${REALITY_PBK}#DupLowerPriority\n`,
          { status: 200 }
        );
      },
    });

    assert.equal(res.sources_total, 4);
    assert.equal(res.sources_succeeded, 3);
    assert.equal(res.unique_count, 2);
    assert.equal(res.zero_yield_sources.length, 2);
    assert.deepEqual(
      res.zero_yield_sources.map((z) => z.id),
      ['broken-repo', 'empty-repo']
    );

    const realityStat = res.source_stats.find((s) => s.id === 'soroush-reality');
    const trojanStat = res.source_stats.find((s) => s.id === 'barry-far-trojan');
    assert.equal(realityStat.unique_contributed, 1);
    assert.equal(trojanStat.unique_contributed, 1);

    // Ensure Sentry low-yield alert & markdown summary expose zero_yield_sources & Per-Source Yield table
    const sentryEvents = [];
    const syncRes = await syncHarvestedNodesToWorker({
      verifiedData: {
        harvested_summary: res,
        tested_count: 2,
        passed_count: 2,
        failed_count: 0,
        passed_nodes: [
          {
            fingerprint_sha256: res.candidates[0].fingerprint_sha256,
            source_id: 'soroush-reality',
            country_code: 'DE',
            avg_latency_ms: 90,
            jitter_ms: 5,
            speed_mbps: 25,
            outbound: res.candidates[0].outbound,
          },
        ],
      },
      workerBaseUrl: 'https://pol.cyberservice.sbs',
      harvesterSecret: 'secret-token',
      sentryDsn: 'https://publickey123@o123456.ingest.sentry.io/789012',
      fetchImpl: async (url, init) => {
        if (String(url).includes('/store/')) {
          sentryEvents.push(JSON.parse(String(init.body)));
          return new Response(JSON.stringify({ id: 'evt-zero' }), { status: 200 });
        }
        return new Response(JSON.stringify({ success: true, synced_count: 1 }), { status: 200 });
      },
    });

    assert.equal(syncRes.low_yield_alert_sent, true);
    assert.equal(sentryEvents.length, 1);
    assert.equal(sentryEvents[0].tags.zero_yield_sources_count, '2');
    assert.ok(sentryEvents[0].message.formatted.includes('broken-repo, empty-repo'));
    assert.equal(sentryEvents[0].extra.zero_yield_sources.length, 2);

    const md = buildPipelineSummaryMarkdown(syncRes);
    assert.ok(md.includes('#### Per-Source Yield'));
    assert.ok(md.includes('`soroush-reality`'));
    assert.ok(md.includes('Empty (0)'));
  } finally {
    await fs.rm(tmpDir, { recursive: true, force: true }).catch(() => {});
  }
});

test('Stage 2 adaptive fallback promotes clean 2/3-round <=950ms nodes only when < 10 pass strict gates', async () => {
  const candidate = {
    fingerprint_sha256: 'fp-fallback-1',
    outbound: {
      type: 'vless',
      server: '93.184.216.90',
      server_port: 443,
      uuid: VALID_UUID,
    },
  };

  // 2/3 rounds succeed with 780ms latency, Gate 3 clean DE, Gate 4 returns 0.3 Mbps
  let cfRound = 0;
  const partialNode = await probeNodeWithGates(candidate, 18090, {
    collectFallback: true,
    probeFn: async (_port, url) => {
      if (url.includes('cp.cloudflare.com')) {
        cfRound += 1;
        if (cfRound === 2) {
          return { ok: false, statusCode: 0, latencyMs: 5000, body: '', bodyBytes: 0, error: 'timeout' };
        }
        return { ok: true, statusCode: 204, latencyMs: 780, body: '', bodyBytes: 0 };
      }
      if (url.includes('gstatic.com')) {
        return { ok: true, statusCode: 204, latencyMs: 760, body: '', bodyBytes: 0 };
      }
      if (url.includes('api.github.com/zen')) {
        return { ok: true, statusCode: 200, latencyMs: 250, body: 'Mind your words.', bodyBytes: 16 };
      }
      if (url.includes('cdn-cgi/trace')) {
        return { ok: true, statusCode: 200, latencyMs: 200, body: 'loc=DE\n', bodyBytes: 7 };
      }
      return {
        ok: true,
        statusCode: 200,
        latencyMs: 3000,
        downloadDurationMs: 3000,
        body: '',
        bodyBytes: 150_000,
      };
    },
  });

  assert.equal(partialNode.passed, false);
  assert.equal(partialNode.failed_gate, 'gate1_stability');
  assert.equal(partialNode.rounds_passed, 2);
  assert.ok(partialNode.fallback_node);
  assert.equal(partialNode.fallback_node.quality_tier, 'adaptive_fallback');
  assert.equal(partialNode.fallback_node.country_code, 'DE');

  // > 950ms latency must NOT qualify for adaptive fallback
  const tooSlowForFallback = await probeNodeWithGates(candidate, 18091, {
    collectFallback: true,
    probeFn: async () => ({ ok: true, statusCode: 204, latencyMs: 1100, body: '', bodyBytes: 0 }),
  });
  assert.equal(tooSlowForFallback.passed, false);
  assert.equal(tooSlowForFallback.fallback_node, undefined);

  // When fewer than 10 strict nodes pass, fallback nodes are included
  const withFallback = applyAdaptiveFallbackTier([partialNode], { fallbackMinStrict: 10 });
  assert.equal(withFallback.strict_passed_count, 0);
  assert.equal(withFallback.fallback_passed_count, 1);
  assert.equal(withFallback.fallback_triggered, true);
  assert.equal(withFallback.passed_count, 1);

  // When >= 10 strict nodes pass, fallback nodes are omitted
  const tenStrict = Array.from({ length: 10 }, (_, idx) => ({
    passed: true,
    fingerprint_sha256: `strict-${idx}`,
    avg_latency_ms: 120 + idx,
    jitter_ms: 10,
    speed_mbps: 20,
    outbound: candidate.outbound,
  }));
  const withoutFallback = applyAdaptiveFallbackTier([...tenStrict, partialNode], {
    fallbackMinStrict: 10,
  });
  assert.equal(withoutFallback.strict_passed_count, 10);
  assert.equal(withoutFallback.fallback_passed_count, 0);
  assert.equal(withoutFallback.fallback_triggered, false);
  assert.equal(withoutFallback.passed_count, 10);
});

test('run-harvester.mjs resolves WORKER_URL, defaults top-30 limit, and completes unified pipeline cleanly', async () => {
  const opts = resolvePipelineOptions(['--dry-run'], {
    WORKER_URL: 'https://worker.example.org',
    HARVESTER_SECRET: 'secret-123',
  });
  assert.equal(opts.dryRun, true);
  assert.equal(opts.workerUrl, 'https://worker.example.org');
  assert.equal(opts.maxCandidates, 300);
  assert.equal(opts.batchSize, 20);
  assert.equal(opts.topLimit, 30);

  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'sentra-run-harvester-'));
  const tmpSources = path.join(tmpDir, 'sources.json');
  try {
    await fs.writeFile(
      tmpSources,
      JSON.stringify({
        defaults: { timeoutMs: 10000, maxCandidates: 300 },
        sources: [
          {
            id: 'soroush-reality',
            name: 'Reality Feed',
            url: 'https://example.org/reality.txt',
            format: 'text',
            priority: 1,
            enabled: true,
          },
        ],
      }),
      'utf8'
    );

    let postedUrl = '';
    let postedAuth = '';
    const res = await runHarvesterPipeline({
      sourcesPath: tmpSources,
      dryRun: false,
      writeReports: false,
      workerUrl: 'https://worker.example.org',
      harvesterSecret: 'runner-secret',
      fetchImpl: async () =>
        new Response(
          `vless://${VALID_UUID}@93.184.216.95:443?security=reality&sni=www.microsoft.com&pbk=${REALITY_PBK}#OK\n`,
          { status: 200 }
        ),
      runStressTestsFn: async (candidates) => {
        const resProbe = await probeNodeWithGates(candidates[0], 18099, {
          probeFn: async (_port, url) => {
            if (url.includes('generate_204')) {
              return { ok: true, statusCode: 204, latencyMs: 120, body: '', bodyBytes: 0 };
            }
            if (url.includes('api.github.com/zen')) {
              return { ok: true, statusCode: 200, latencyMs: 110, body: 'Zen', bodyBytes: 3 };
            }
            if (url.includes('cdn-cgi/trace')) {
              return { ok: true, statusCode: 200, latencyMs: 100, body: 'loc=DE\n', bodyBytes: 7 };
            }
            return {
              ok: true,
              statusCode: 200,
              latencyMs: 120,
              downloadDurationMs: 120,
              body: '',
              bodyBytes: 262_144,
            };
          },
        });
        return applyAdaptiveFallbackTier([resProbe]);
      },
      syncFetchImpl: async (url, init) => {
        postedUrl = String(url);
        postedAuth = init.headers.Authorization;
        return new Response(JSON.stringify({ ok: true, inserted: 1 }), { status: 200 });
      },
    });

    assert.ok(res.summaryLine.includes('Harvested: 1'));
    assert.ok(res.summaryLine.includes('Tested: 1'));
    assert.ok(res.summaryLine.includes('Passed: 1'));
    assert.ok(res.summaryLine.includes('Worker Response Status: HTTP 200'));
    assert.equal(postedUrl, 'https://worker.example.org/api/admin/sync-harvested-nodes');
    assert.equal(postedAuth, 'Bearer runner-secret');

    // Verify WORKER_URL env fallback in syncHarvestedNodesToWorker
    const prevWorkerUrl = process.env.WORKER_URL;
    process.env.WORKER_URL = 'https://env-worker.example.org';
    try {
      let resolvedEndpoint = '';
      const syncEnvRes = await syncHarvestedNodesToWorker({
        verifiedData: {
          tested_count: 1,
          passed_count: 1,
          passed_nodes: [
            {
              fingerprint_sha256: 'fp-env-1',
              country_code: 'NL',
              avg_latency_ms: 110,
              jitter_ms: 8,
              speed_mbps: 15,
              outbound: {
                type: 'vless',
                server: '93.184.216.96',
                server_port: 443,
                uuid: VALID_UUID,
                tls: {
                  enabled: true,
                  server_name: 'www.microsoft.com',
                  reality: { enabled: true, public_key: REALITY_PBK },
                },
              },
            },
          ],
        },
        harvesterSecret: 'env-secret',
        fetchImpl: async (url) => {
          resolvedEndpoint = String(url);
          return new Response(JSON.stringify({ ok: true }), { status: 200 });
        },
      });
      assert.equal(resolvedEndpoint, 'https://env-worker.example.org/api/admin/sync-harvested-nodes');
      assert.equal(syncEnvRes.worker_status, 'HTTP 200');
    } finally {
      if (prevWorkerUrl === undefined) delete process.env.WORKER_URL;
      else process.env.WORKER_URL = prevWorkerUrl;
    }
  } finally {
    await fs.rm(tmpDir, { recursive: true, force: true }).catch(() => {});
  }
});


