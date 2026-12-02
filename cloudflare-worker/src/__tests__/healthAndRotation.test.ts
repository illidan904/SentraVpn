import assert from 'node:assert/strict';
import test from 'node:test';
import worker from '../index.ts';
import type { Env } from '../types.ts';
import {
  generateSubdomain,
  pickNextZone,
  updateEndpointsManifestObject,
  validateZoneEntry,
} from '../../../scripts/rotate-domain.mjs';

test('GET /api/v1/health returns 200 OK {"status":"ok"} with zero D1 queries', async () => {
  let dbTouched = false;
  const failingDb = {
    prepare() {
      dbTouched = true;
      throw new Error('DB must not be called on /api/v1/health');
    },
  } as unknown as D1Database;

  const env = {
    DB: failingDb,
    PUBLIC_BASE_URL: 'https://pol.cyberservice.sbs',
  } as unknown as Env;

  const req = new Request('https://pol.cyberservice.sbs/api/v1/health', { method: 'GET' });
  const resp = await worker.fetch(req, env, {} as ExecutionContext);

  assert.equal(resp.status, 200);
  assert.equal(dbTouched, false);
  assert.equal(resp.headers.get('cache-control'), 'no-store, no-cache, must-revalidate');
  const body = (await resp.json()) as { status: string };
  assert.deepEqual(body, { status: 'ok' });
});

test('rotate-domain helpers validate zones, alternate domains, generate innocuous subdomains, and cap fallback_apis at 2', () => {
  const z1 = validateZoneEntry({
    zone_id: 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
    domain: 'cyberservice.sbs',
  });
  const z2 = validateZoneEntry({
    zone_id: 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb',
    domain: 'edge-mirror.net',
  });
  assert.ok(z1);
  assert.ok(z2);
  assert.equal(validateZoneEntry({ zone_id: 'invalid', domain: 'cyberservice.sbs' }), null);
  assert.equal(
    validateZoneEntry({ zone_id: 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', domain: 'not a domain!' }),
    null
  );

  // Prefers alternate zone when current primary uses z1
  const picked = pickNextZone([z1, z2], 'https://pol.cyberservice.sbs');
  assert.equal(picked.domain, 'edge-mirror.net');

  const sub = generateSubdomain('edge-mirror.net');
  assert.match(sub, /^[a-z]+-[0-9a-f]{6}\.edge-mirror\.net$/);

  // Caps fallback_apis at the 2 most recent backups
  const updated = updateEndpointsManifestObject(
    {
      schema_version: 1,
      updated_at: '2026-12-01T00:00:00Z',
      primary_api: 'https://cdn-111111.cyberservice.sbs',
      fallback_apis: [
        'https://api-222222.edge-mirror.net',
        'https://edge-333333.cyberservice.sbs',
      ],
      min_supported_version: '1.0.15',
    },
    'https://static-444444.edge-mirror.net',
    '2026-12-02T12:00:00Z'
  );

  assert.equal(updated.primary_api, 'https://static-444444.edge-mirror.net');
  assert.deepEqual(updated.fallback_apis, [
    'https://cdn-111111.cyberservice.sbs',
    'https://api-222222.edge-mirror.net',
  ]);
  assert.equal(updated.updated_at, '2026-12-02T12:00:00Z');
  assert.equal(updated.min_supported_version, '1.0.15');
});
