import assert from 'node:assert/strict';
import test from 'node:test';
import {
  SENTRA_CLIENT_VERSION,
  SENTRA_SECONDARY_FALLBACK_URL,
  SENTRA_SUPPORTED_PROTOCOLS_HEADER,
} from '../constants';
import { resolveBannerUpdate } from '../components/UpdateBanner';
import {
  fetchPublicNodesSnapshotWithFailover,
  filterNodesBySupportedProtocols,
} from '../services/api';
import type { LiveOutboundNode } from '../types/sentra';
import {
  buildClientCompatibilityHeaders,
  computeExponentialBackoffWithJitterMs,
  computeJitteredIntervalMs,
  getOrderedNodeFailoverUrls,
  getSecondaryFallbackUrls,
  getStaticNodesSnapshotUrls,
  resetEndpointsCacheForTests,
  shouldFailoverHttpStatus,
} from './endpointFallback';

function makeNode(id: string, protocol: string): LiveOutboundNode {
  return {
    id,
    name: `Sentra | ${id}`,
    tag: id,
    protocol,
    category: 'web_browsing',
    country_code: 'DE',
    country_name: 'Germany',
    flag: '🇩🇪',
    latency_ms: 85,
    health_score: 96,
    is_official: true,
    is_online: true,
    server_address: `${id}.example.com`,
    server_port: 443,
  };
}

test('shouldFailoverHttpStatus handles 429 and 5xx while keeping 4xx client/auth errors direct', () => {
  assert.equal(shouldFailoverHttpStatus(429), true);
  assert.equal(shouldFailoverHttpStatus(500), true);
  assert.equal(shouldFailoverHttpStatus(502), true);
  assert.equal(shouldFailoverHttpStatus(503), true);
  assert.equal(shouldFailoverHttpStatus(504), true);

  assert.equal(shouldFailoverHttpStatus(200), false);
  assert.equal(shouldFailoverHttpStatus(304), false);
  assert.equal(shouldFailoverHttpStatus(400), false);
  assert.equal(shouldFailoverHttpStatus(401), false);
  assert.equal(shouldFailoverHttpStatus(403), false);
  assert.equal(shouldFailoverHttpStatus(404), false);
});

test('computeJitteredIntervalMs stays strictly within ±20% bounds', () => {
  const baseMs = 8 * 60 * 60 * 1000;
  assert.equal(computeJitteredIntervalMs(baseMs, 0.2, 0), Math.round(baseMs * 0.8));
  assert.equal(computeJitteredIntervalMs(baseMs, 0.2, 0.5), baseMs);
  assert.equal(computeJitteredIntervalMs(baseMs, 0.2, 1), Math.round(baseMs * 1.2));
});

test('computeExponentialBackoffWithJitterMs grows exponentially and caps at maxMs', () => {
  assert.equal(computeExponentialBackoffWithJitterMs(0, 250, 4000, 0), 250);
  assert.equal(computeExponentialBackoffWithJitterMs(1, 250, 4000, 0), 500);
  assert.equal(computeExponentialBackoffWithJitterMs(2, 250, 4000, 0), 1000);
  assert.equal(computeExponentialBackoffWithJitterMs(10, 250, 4000, 1), 4000);
});

test('secondary Worker URL, static snapshot URLs, and compatibility headers are properly configured', () => {
  resetEndpointsCacheForTests();
  const secondary = getSecondaryFallbackUrls();
  assert.deepEqual(secondary, [SENTRA_SECONDARY_FALLBACK_URL]);

  const failoverUrls = getOrderedNodeFailoverUrls();
  assert.equal(failoverUrls.includes(SENTRA_SECONDARY_FALLBACK_URL), true);

  const snapshotUrls = getStaticNodesSnapshotUrls();
  assert.equal(snapshotUrls.length >= 2, true);
  assert.equal(
    snapshotUrls.every((u) => u.endsWith('/nodes-snapshot.json') || u.endsWith('nodes-snapshot.json')),
    true
  );

  const headers = buildClientCompatibilityHeaders();
  assert.equal(headers['X-Client-Version'], SENTRA_CLIENT_VERSION);
  assert.equal(headers['X-Supported-Protocols'], SENTRA_SUPPORTED_PROTOCOLS_HEADER);
  assert.equal(headers['X-Sentra-Client'], `SentraVPN/${SENTRA_CLIENT_VERSION}`);
});

test('filterNodesBySupportedProtocols skips incompatible future protocols silently', () => {
  const filtered = filterNodesBySupportedProtocols([
    makeNode('n1', 'vless'),
    makeNode('n2', 'hy2'),
    makeNode('n3', 'shadowsocks'),
    makeNode('n4', 'anytls_v2_future'),
    makeNode('n5', 'tuic'),
    makeNode('n6', 'mieru'),
  ]);
  assert.deepEqual(
    filtered.map((n) => n.id),
    ['n1', 'n2', 'n3', 'n5']
  );
});

test('fetchPublicNodesSnapshotWithFailover attaches compat headers and fails over from 429 to secondary Worker', async () => {
  resetEndpointsCacheForTests();
  const originalFetch = globalThis.fetch;
  const requests: Array<{ url: string; headers: Record<string, string> }> = [];

  globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    const hdrs = Object.fromEntries(new Headers(init?.headers).entries());
    requests.push({ url, headers: hdrs });

    if (url.startsWith('https://pol.cyberservice.sbs')) {
      return new Response(JSON.stringify({ error: 'Rate limited' }), { status: 429 });
    }
    if (url.startsWith(SENTRA_SECONDARY_FALLBACK_URL)) {
      return new Response(
        JSON.stringify({
          nodes: [makeNode('sec-de', 'vless'), makeNode('sec-future', 'future_proto')],
          updated_at: '2026-12-12T04:00:00Z',
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } }
      );
    }
    return new Response('not found', { status: 404 });
  }) as typeof fetch;

  try {
    const res = await fetchPublicNodesSnapshotWithFailover();
    assert.equal(res.source, 'secondary');
    assert.deepEqual(
      res.nodes.map((n) => n.id),
      ['sec-de']
    );
    assert.equal(requests.length, 2);
    assert.equal(requests[0]?.headers['x-client-version'], SENTRA_CLIENT_VERSION);
    assert.equal(requests[0]?.headers['x-supported-protocols'], SENTRA_SUPPORTED_PROTOCOLS_HEADER);
  } finally {
    globalThis.fetch = originalFetch;
    resetEndpointsCacheForTests();
  }
});

test('fetchPublicNodesSnapshotWithFailover falls back to static snapshot when all Workers fail with 5xx', async () => {
  resetEndpointsCacheForTests();
  const originalFetch = globalThis.fetch;

  globalThis.fetch = (async (input: RequestInfo | URL) => {
    const url = String(input);
    if (url.endsWith('/nodes')) {
      return new Response('edge overloaded', { status: 503 });
    }
    if (url.includes('nodes-snapshot.json')) {
      return new Response(
        JSON.stringify({
          nodes: [makeNode('snap-nl', 'trojan')],
          updated_at: '2026-12-12T04:15:00Z',
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } }
      );
    }
    return new Response('error', { status: 500 });
  }) as typeof fetch;

  try {
    const res = await fetchPublicNodesSnapshotWithFailover();
    assert.equal(res.source, 'static_snapshot');
    assert.deepEqual(
      res.nodes.map((n) => n.id),
      ['snap-nl']
    );
  } finally {
    globalThis.fetch = originalFetch;
    resetEndpointsCacheForTests();
  }
});

test('resolveBannerUpdate never force-blocks older clients', () => {
  const resolved = resolveBannerUpdate({
    version: 'v9.9.9',
    url: 'https://github.com/illidan904/SentraVpn/releases/latest',
    minRequiredVersion: '9.0.0',
    forceUpdate: true,
    changelogFa: 'نسخه جدید منتشر شد',
  });
  assert.ok(resolved);
  assert.equal(resolved.version, 'v9.9.9');
  assert.equal(resolved.forceUpdate, false);
});
