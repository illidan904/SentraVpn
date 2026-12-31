import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import {
  classifyControlPlaneSource,
  getBackupApiUrls,
  getLastControlPlaneSource,
  getOrderedBackendUrls,
  getOrderedNodeFailoverUrls,
  getStaticEdgeBaseUrl,
  isTrustedApiHost,
  markBackendUrlWorking,
  parseEndpointsManifest,
  probeEndpointHealth,
  refreshEndpointsFromGitHub,
  resetEndpointsCacheForTests,
  resolveActiveApiBaseUrl,
  shouldFailoverHttpStatus,
  validateSafeApiOrigin,
  validateSafeBackupApiBaseUrl,
} from './endpointFallback';
import { fetchIntelligenceSnapshot } from '../services/api';
import { formatControlPlaneSourceBadge } from '../services/gamingEngineApi';

const __dirname = path.dirname(fileURLToPath(import.meta.url));

test('root endpoints.json exists and parses as a valid anti-censorship manifest', () => {
  const manifestPath = path.resolve(__dirname, '../../../endpoints.json');
  const raw = JSON.parse(fs.readFileSync(manifestPath, 'utf8')) as {
    schema_version: number;
    primary_api: string;
    fallback_apis: string[];
    min_supported_version?: string;
  };
  const parsed = parseEndpointsManifest(raw);
  assert.ok(parsed);
  assert.equal(parsed.schema_version, 1);
  assert.equal(validateSafeApiOrigin(parsed.primary_api), parsed.primary_api);
  assert.equal(parsed.primary_api, raw.primary_api.replace(/\/+$/, ''));
  assert.deepEqual(
    parsed.fallback_apis,
    raw.fallback_apis.map((u) => u.replace(/\/+$/, ''))
  );
  assert.ok(parsed.fallback_apis.every((u) => validateSafeApiOrigin(u) === u));
  assert.equal(parsed.min_supported_version, '0.0.40');
});

test('validateSafeApiOrigin enforces HTTPS-only public hosts and blocks SSRF/credentials/downgrade', () => {
  assert.equal(validateSafeApiOrigin('https://pol.cyberservice.sbs/api/v1'), 'https://pol.cyberservice.sbs');
  assert.equal(validateSafeApiOrigin('https://backup1.sentra-mirror.org/'), 'https://backup1.sentra-mirror.org');
  assert.equal(validateSafeApiOrigin('http://pol.cyberservice.sbs'), null);
  assert.equal(validateSafeApiOrigin('https://127.0.0.1:8443'), null);
  assert.equal(validateSafeApiOrigin('https://169.254.169.254'), null);
  assert.equal(validateSafeApiOrigin('https://192.168.1.10'), null);
  assert.equal(validateSafeApiOrigin('https://localhost'), null);
  assert.equal(validateSafeApiOrigin('https://user:pass@backup.example.com'), null);
  assert.equal(validateSafeApiOrigin('javascript:alert(1)'), null);
});

test('refreshEndpointsFromGitHub switches to mirror on failure, prioritizes working fallback, and trusts dynamic host', async () => {
  resetEndpointsCacheForTests();

  const calls: string[] = [];
  const fakeFetch: typeof fetch = async (input) => {
    const url = String(input);
    calls.push(url);
    if (url.includes('raw.githubusercontent.com')) {
      throw new Error('Failed to fetch');
    }
    return new Response(
      JSON.stringify({
        schema_version: 1,
        updated_at: '2026-12-02T04:00:00Z',
        primary_api: 'https://pol.cyberservice.sbs',
        fallback_apis: [
          'http://insecure.example.com', // rejected (HTTP)
          'https://127.0.0.1', // rejected (loopback)
          'https://mirror1.cyberservice.sbs',
          'https://mirror2.cyberservice.sbs',
        ],
        min_supported_version: '1.0.15',
      }),
      { status: 200, headers: { 'Content-Type': 'application/json' } }
    );
  };

  const discovered = await refreshEndpointsFromGitHub({
    force: true,
    fetchImpl: fakeFetch,
  });

  assert.equal(calls.length, 2);
  assert.deepEqual(discovered, [
    'https://pol.cyberservice.sbs',
    'https://mirror1.cyberservice.sbs',
    'https://mirror2.cyberservice.sbs',
  ]);
  assert.equal(isTrustedApiHost('mirror1.cyberservice.sbs'), true);
  assert.equal(isTrustedApiHost('evil.example.com'), false);

  // Marking fallback as working pins it to #1 for all subsequent calls
  markBackendUrlWorking('https://mirror1.cyberservice.sbs');
  assert.equal(resolveActiveApiBaseUrl(), 'https://mirror1.cyberservice.sbs');
  assert.equal(getOrderedBackendUrls()[0], 'https://mirror1.cyberservice.sbs');

  resetEndpointsCacheForTests();
});

test('refreshEndpointsFromGitHub with probeHealth selects and persists first healthy /api/v1/health domain', async () => {
  resetEndpointsCacheForTests();

  const fakeFetch: typeof fetch = async (input) => {
    const url = String(input);
    if (url.includes('endpoints.json')) {
      return new Response(
        JSON.stringify({
          schema_version: 1,
          updated_at: '2026-12-02T12:00:00Z',
          primary_api: 'https://blocked.example.com',
          fallback_apis: ['https://healthy-edge.example.com'],
          min_supported_version: '1.0.15',
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } }
      );
    }
    if (url === 'https://blocked.example.com/api/v1/health') {
      throw new Error('Connection reset');
    }
    if (url === 'https://healthy-edge.example.com/api/v1/health') {
      return new Response(JSON.stringify({ status: 'ok' }), { status: 200 });
    }
    return new Response('not found', { status: 404 });
  };

  assert.equal(await probeEndpointHealth('https://healthy-edge.example.com', fakeFetch), true);
  assert.equal(await probeEndpointHealth('https://127.0.0.1', fakeFetch), false);

  const ordered = await refreshEndpointsFromGitHub({
    force: true,
    probeHealth: true,
    fetchImpl: fakeFetch,
  });

  assert.equal(ordered[0], 'https://healthy-edge.example.com');
  assert.equal(resolveActiveApiBaseUrl(), 'https://healthy-edge.example.com');
  resetEndpointsCacheForTests();
});

test('static_edge_url is validated in endpoints manifest and fetchIntelligenceSnapshot prefers static edge before falling back to Worker', async () => {
  resetEndpointsCacheForTests();

  const validManifest = parseEndpointsManifest({
    schema_version: 1,
    updated_at: '2026-12-31T00:00:00Z',
    primary_api: 'https://pol.cyberservice.sbs',
    fallback_apis: [],
    static_edge_url: 'https://edge.sentravpn.sbs/',
  });
  assert.ok(validManifest);
  assert.equal(validManifest.static_edge_url, 'https://edge.sentravpn.sbs');

  const insecureManifest = parseEndpointsManifest({
    schema_version: 1,
    updated_at: '2026-12-31T00:00:00Z',
    primary_api: 'https://pol.cyberservice.sbs',
    fallback_apis: [],
    static_edge_url: 'http://insecure.example.com',
  });
  assert.ok(insecureManifest);
  assert.equal(insecureManifest.static_edge_url, undefined);

  // Persist manifest containing static_edge_url
  await refreshEndpointsFromGitHub({
    force: true,
    fetchImpl: async () =>
      new Response(JSON.stringify(validManifest), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      }),
  });
  assert.equal(getStaticEdgeBaseUrl(), 'https://edge.sentravpn.sbs');

  // 1. Static edge succeeds -> ZERO Worker calls
  const staticCalls: string[] = [];
  const staticResult = await fetchIntelligenceSnapshot({
    fetchImpl: async (input) => {
      const url = String(input);
      staticCalls.push(url);
      if (url === 'https://edge.sentravpn.sbs/v1/intelligence.json') {
        return new Response(
          JSON.stringify({
            success: true,
            version: '2026.12.31-static',
            dns: { domestic: [], global_encrypted: [], anti_sanction_registry: [] },
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }
      return new Response('unexpected', { status: 500 });
    },
  });
  assert.ok(staticResult);
  assert.equal(staticResult.source, 'static_edge');
  assert.equal(staticResult.url, 'https://edge.sentravpn.sbs/v1/intelligence.json');
  assert.deepEqual(staticCalls, ['https://edge.sentravpn.sbs/v1/intelligence.json']);

  // 2. Static edge fails -> seamless fallback to Worker /v1/intelligence
  const fallbackCalls: string[] = [];
  const fallbackResult = await fetchIntelligenceSnapshot({
    fetchImpl: async (input) => {
      const url = String(input);
      fallbackCalls.push(url);
      if (url.endsWith('/v1/intelligence.json')) {
        return new Response('not found', { status: 404 });
      }
      return new Response(
        JSON.stringify({
          success: true,
          version: '2026.12.31-worker',
          dns: { domestic: [], global_encrypted: [], anti_sanction_registry: [] },
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } }
      );
    },
  });
  assert.ok(fallbackResult);
  assert.equal(fallbackResult.source, 'worker');
  assert.equal(fallbackCalls[0], 'https://edge.sentravpn.sbs/v1/intelligence.json');
  assert.ok(fallbackCalls[1].endsWith('/v1/intelligence'));

  resetEndpointsCacheForTests();
});

test('backup_api_urls preserves Supabase path prefix, triggers failover on 1027, and formats AWS backup badge', async () => {
  resetEndpointsCacheForTests();

  const backupUrl = 'https://xyzref.supabase.co/functions/v1/sentra-backup';
  assert.equal(validateSafeBackupApiBaseUrl(`${backupUrl}/`), backupUrl);
  assert.equal(validateSafeBackupApiBaseUrl('http://xyzref.supabase.co/functions/v1/sentra-backup'), null);
  assert.equal(validateSafeBackupApiBaseUrl('https://127.0.0.1/functions/v1/sentra-backup'), null);
  assert.equal(validateSafeBackupApiBaseUrl(`${backupUrl}?foo=bar`), null);
  assert.equal(validateSafeBackupApiBaseUrl('https://user:pass@xyzref.supabase.co/functions/v1/sentra-backup'), null);
  assert.equal(validateSafeBackupApiBaseUrl(`${backupUrl}/../evil`), null);

  assert.equal(shouldFailoverHttpStatus(429), true);
  assert.equal(shouldFailoverHttpStatus(1027), true);
  assert.equal(shouldFailoverHttpStatus(503), true);
  assert.equal(shouldFailoverHttpStatus(401), false);

  await refreshEndpointsFromGitHub({
    force: true,
    fetchImpl: async () =>
      new Response(
        JSON.stringify({
          schema_version: 1,
          updated_at: '2026-12-31T12:00:00Z',
          primary_api: 'https://api-b56021.cyberservice.sbs',
          fallback_apis: ['https://edge-8911a1.cyberservice.sbs'],
          backup_api_urls: [
            'http://insecure.supabase.co/functions/v1/sentra-backup',
            `${backupUrl}/`,
          ],
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } }
      ),
  });

  assert.deepEqual(getBackupApiUrls(), [backupUrl]);
  const failoverOrder = getOrderedNodeFailoverUrls();
  assert.equal(failoverOrder[0], 'https://api-b56021.cyberservice.sbs');
  assert.equal(failoverOrder[failoverOrder.length - 1], backupUrl);

  // Marking Supabase backup URL working records supabase_aws without pinning over Cloudflare primary
  markBackendUrlWorking(backupUrl);
  assert.equal(getLastControlPlaneSource(), 'supabase_aws');
  assert.equal(resolveActiveApiBaseUrl(), 'https://api-b56021.cyberservice.sbs');

  assert.equal(classifyControlPlaneSource(backupUrl), 'supabase_aws');
  assert.equal(
    formatControlPlaneSourceBadge(
      { source: 'supabase_aws', active_url: backupUrl, is_fallback: true },
      'fa'
    ),
    'پشتیبان AWS (Supabase)'
  );
  assert.equal(
    formatControlPlaneSourceBadge(
      { source: 'supabase_aws', active_url: backupUrl, is_fallback: true },
      'en'
    ),
    'AWS Backup (Supabase)'
  );

  resetEndpointsCacheForTests();
});



