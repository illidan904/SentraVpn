import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import {
  getOrderedBackendUrls,
  isTrustedApiHost,
  markBackendUrlWorking,
  parseEndpointsManifest,
  probeEndpointHealth,
  refreshEndpointsFromGitHub,
  resetEndpointsCacheForTests,
  resolveActiveApiBaseUrl,
  validateSafeApiOrigin,
} from './endpointFallback';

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

