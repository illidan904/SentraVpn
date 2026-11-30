#!/usr/bin/env node
/**
 * SentraVPN Live Worker Smoke Test
 *
 * Usage:
 *   node cloudflare-worker/scripts/smoke-test-live.mjs [https://sentra-core.kziepr.workers.dev]
 *
 * Verifies:
 *   1. Guest GET /api/v1/bootstrap?platform=android -> 200 OK, ETag, JSON schema
 *   2. Conditional GET with If-None-Match -> 304 Not Modified & cache header/latency
 *   3. Guest GET /api/v1/bootstrap?platform=windows -> 200 OK & latest_app validation
 */

import assert from 'node:assert/strict';

const DEFAULT_BASE_URL = 'https://sentra-core.kziepr.workers.dev';
const rawTarget = (process.argv[2] || DEFAULT_BASE_URL).trim().replace(/\/+$/, '');

let baseUrl;
try {
  const parsed = new URL(rawTarget);
  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    throw new Error(`Unsupported protocol: ${parsed.protocol}`);
  }
  baseUrl = parsed.toString().replace(/\/+$/, '');
} catch (err) {
  console.error(`❌ Invalid target URL "${rawTarget}": ${err instanceof Error ? err.message : String(err)}`);
  process.exit(1);
}

async function timedFetch(url, options = {}) {
  const startedAt = performance.now();
  const resp = await fetch(url, {
    ...options,
    signal: AbortSignal.timeout(15_000),
  });
  const elapsedMs = Math.round((performance.now() - startedAt) * 10) / 10;
  return { resp, elapsedMs };
}

function validateGuestBootstrapSchema(payload, expectedPlatform) {
  assert.equal(payload?.success, true, 'payload.success must be true');
  assert.equal(payload?.account, null, 'guest bootstrap payload.account must be null');
  assert.equal(typeof payload?.nodes_rev, 'string', 'payload.nodes_rev must be a string');
  assert.ok(payload.nodes_rev.length > 0, 'payload.nodes_rev must be non-empty');
  assert.equal(typeof payload?.healthy_count, 'number', 'payload.healthy_count must be a number');
  assert.ok(payload.healthy_count >= 0, 'payload.healthy_count must be >= 0');
  assert.ok('notice' in payload, 'payload must include notice field (string or null)');
  assert.ok(payload.latest_app && typeof payload.latest_app === 'object', 'payload.latest_app must exist');
  assert.equal(payload.latest_app.platform, expectedPlatform, `latest_app.platform must be ${expectedPlatform}`);
  assert.equal(typeof payload.latest_app.version, 'string', 'latest_app.version must be a string');
  assert.equal(typeof payload.latest_app.download_url, 'string', 'latest_app.download_url must be a string');
}

async function run() {
  console.log(`\n🔎 SentraVPN Live Smoke Test -> ${baseUrl}\n`);

  // 1. Guest Android Bootstrap
  const androidUrl = `${baseUrl}/api/v1/bootstrap?platform=android`;
  const step1 = await timedFetch(androidUrl);
  assert.equal(step1.resp.status, 200, `Expected 200 from ${androidUrl}, got ${step1.resp.status}`);
  const etag = step1.resp.headers.get('etag');
  assert.ok(etag && etag.length > 4, 'Missing ETag header on /api/v1/bootstrap');
  const cacheHeader1 = step1.resp.headers.get('x-sentra-cache') || step1.resp.headers.get('cf-cache-status') || 'N/A';
  const androidJson = await step1.resp.json();
  validateGuestBootstrapSchema(androidJson, 'android');

  console.log(
    `✅ [1/3] GET /api/v1/bootstrap?platform=android -> ${step1.resp.status} (${step1.elapsedMs}ms) | cache=${cacheHeader1} | etag=${etag}`
  );
  console.log(
    `       nodes_rev=${androidJson.nodes_rev} | healthy_count=${androidJson.healthy_count} | android=${androidJson.latest_app.version} | notice=${
      androidJson.notice ? 'present' : 'null'
    }`
  );

  // 2. ETag / 304 Conditional Revalidation
  const step2 = await timedFetch(androidUrl, {
    headers: { 'If-None-Match': etag },
  });
  assert.equal(step2.resp.status, 304, `Expected 304 Not Modified with If-None-Match=${etag}, got ${step2.resp.status}`);
  const cacheHeader2 = step2.resp.headers.get('x-sentra-cache') || step2.resp.headers.get('cf-cache-status') || 'N/A';
  const body304 = await step2.resp.text();
  assert.equal(body304, '', '304 response body must be empty');

  console.log(
    `✅ [2/3] Conditional If-None-Match -> ${step2.resp.status} Not Modified (${step2.elapsedMs}ms) | cache=${cacheHeader2}`
  );

  // 3. Guest Windows Bootstrap
  const windowsUrl = `${baseUrl}/api/v1/bootstrap?platform=windows`;
  const step3 = await timedFetch(windowsUrl);
  assert.equal(step3.resp.status, 200, `Expected 200 from ${windowsUrl}, got ${step3.resp.status}`);
  const windowsJson = await step3.resp.json();
  validateGuestBootstrapSchema(windowsJson, 'windows');
  const winEtag = step3.resp.headers.get('etag') || 'N/A';

  console.log(
    `✅ [3/3] GET /api/v1/bootstrap?platform=windows -> ${step3.resp.status} (${step3.elapsedMs}ms) | windows=${windowsJson.latest_app.version} | etag=${winEtag}`
  );
  console.log('\n🎉 All live smoke-test assertions passed.\n');
}

run().catch((err) => {
  console.error(`\n❌ Live smoke test failed: ${err instanceof Error ? err.message : String(err)}\n`);
  process.exit(1);
});
