import assert from 'node:assert/strict';
import test from 'node:test';
import {
  handleSupabaseBackupRequest,
  normalizeBackupRoutePath,
  isRelayPathAllowed,
  buildWazeRedisKey,
  resetSupabaseBackupCachesForTests,
  INTELLIGENCE_CACHE_TTL_MS,
  EMERGENCY_NODES_CACHE_TTL_MS,
  type SupabaseBackupEnv,
} from '../../../supabase/functions/sentra-backup/handler.ts';

test('health endpoint returns ok and strips Supabase invocation prefixes', async () => {
  resetSupabaseBackupCachesForTests();
  assert.equal(normalizeBackupRoutePath('/functions/v1/sentra-backup/health'), '/health');
  assert.equal(normalizeBackupRoutePath('/sentra-backup/health'), '/health');
  assert.equal(normalizeBackupRoutePath('/sentra-backup'), '/');

  for (const path of [
    '/health',
    '/sentra-backup/health',
    '/functions/v1/sentra-backup/health',
    '/functions/v1/sentra-backup/api/v1/health',
  ]) {
    const resp = await handleSupabaseBackupRequest(
      new Request(`https://abc.supabase.co${path}`, { method: 'GET' }),
      {},
      { nowMs: () => 1_700_000_000_000 }
    );
    assert.equal(resp.status, 200);
    const body = (await resp.json()) as { ok: boolean; provider: string; ts: string };
    assert.equal(body.ok, true);
    assert.equal(body.provider, 'supabase-edge');
    assert.ok(body.ts.startsWith('2023-'));
  }
});

test('allowlisted relay forwards auth, client, and usage telemetry with X-Sentra-Relay header', async () => {
  resetSupabaseBackupCachesForTests();
  const captured: Array<{ url: string; method: string; headers: Headers; redirect?: RequestRedirect }> = [];

  const env: SupabaseBackupEnv = {
    PRIMARY_WORKER_URL: 'https://api-b56021.cyberservice.sbs',
  };

  const fakeFetch: typeof fetch = async (input, init) => {
    captured.push({
      url: String(input),
      method: init?.method || 'GET',
      headers: new Headers(init?.headers),
      redirect: init?.redirect,
    });
    return new Response(JSON.stringify({ ok: true, relayed: true }), {
      status: 200,
      headers: { 'Content-Type': 'application/json' },
    });
  };

  const loginResp = await handleSupabaseBackupRequest(
    new Request('https://abc.supabase.co/functions/v1/sentra-backup/api/v1/auth/login', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: 'Bearer test-token',
        'X-Sentra-Client': 'SentraVPN/0.0.40',
        'X-Sentra-Relay': 'spoofed',
        'X-Evil-Header': 'drop-me',
        Origin: 'https://app.sentravpn.sbs',
      },
      body: JSON.stringify({ username: 'u1', password: 'p1' }),
    }),
    env,
    { fetchImpl: fakeFetch }
  );

  assert.equal(loginResp.status, 200);
  assert.equal(loginResp.headers.get('X-Sentra-Relay'), 'supabase-edge');
  assert.equal(loginResp.headers.get('Access-Control-Allow-Origin'), 'https://app.sentravpn.sbs');
  assert.equal(loginResp.headers.get('Vary'), 'Origin');
  assert.equal(captured.length, 1);
  assert.equal(captured[0]!.url, 'https://api-b56021.cyberservice.sbs/api/v1/auth/login');
  assert.equal(captured[0]!.redirect, 'manual');
  assert.equal(captured[0]!.headers.get('X-Sentra-Relay'), 'supabase-edge');
  assert.equal(captured[0]!.headers.get('Authorization'), 'Bearer test-token');
  assert.equal(captured[0]!.headers.get('X-Sentra-Client'), 'SentraVPN/0.0.40');
  assert.equal(captured[0]!.headers.get('X-Evil-Header'), null);

  const clientResp = await handleSupabaseBackupRequest(
    new Request('https://abc.supabase.co/sentra-backup/api/v1/client/bootstrap?v=1', {
      method: 'GET',
      headers: { Authorization: 'Bearer tok' },
    }),
    env,
    { fetchImpl: fakeFetch }
  );
  assert.equal(clientResp.status, 200);
  assert.equal(captured[1]!.url, 'https://api-b56021.cyberservice.sbs/api/v1/client/bootstrap?v=1');

  const usageResp = await handleSupabaseBackupRequest(
    new Request('https://abc.supabase.co/functions/v1/sentra-backup/api/v1/telemetry/usage', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ bytes: 1234 }),
    }),
    env,
    { fetchImpl: fakeFetch }
  );
  assert.equal(usageResp.status, 200);
  assert.equal(captured[2]!.url, 'https://api-b56021.cyberservice.sbs/api/v1/telemetry/usage');
});

test('non-allowlisted and path-traversal routes return 404 without calling upstream fetch', async () => {
  resetSupabaseBackupCachesForTests();
  let upstreamCalls = 0;
  const fakeFetch: typeof fetch = async () => {
    upstreamCalls += 1;
    return new Response('should-not-happen', { status: 500 });
  };

  const blockedPaths = [
    '/admin',
    '/api/admin/purge',
    '/api/v1/auth/../admin/users',
    '/api/v1/auth/%2e%2e/admin/users',
    '/api/v1/auth//double-slash',
    '/api/v1/auth/@evil.example/login',
    '/api/v1/auth/http:evil.example',
    '/api/v1/client/..\\secret',
    '/api/v1/telemetry/usage/extra',
    '/proxy?url=https://evil.example',
    '/sub/token-123',
  ];

  for (const path of blockedPaths) {
    assert.equal(isRelayPathAllowed(path), false, `Expected blocked: ${path}`);
    const resp = await handleSupabaseBackupRequest(
      new Request(`https://abc.supabase.co/functions/v1/sentra-backup${path}`, {
        method: 'GET',
      }),
      { PRIMARY_WORKER_URL: 'https://api-b56021.cyberservice.sbs' },
      { fetchImpl: fakeFetch }
    );
    assert.equal(resp.status, 404, `Expected 404 for ${path}`);
  }
  assert.equal(upstreamCalls, 0);

  // Verify dangerous query values (:// or @) are stripped before forwarding
  let forwardedUrl = '';
  const queryResp = await handleSupabaseBackupRequest(
    new Request(
      'https://abc.supabase.co/functions/v1/sentra-backup/api/v1/client/bootstrap?v=1&next=https://evil.example&user=a@b.com',
      { method: 'GET' }
    ),
    { PRIMARY_WORKER_URL: 'https://api-b56021.cyberservice.sbs' },
    {
      fetchImpl: async (input) => {
        forwardedUrl = String(input);
        return new Response(JSON.stringify({ ok: true }), { status: 200 });
      },
    }
  );
  assert.equal(queryResp.status, 200);
  assert.equal(forwardedUrl, 'https://api-b56021.cyberservice.sbs/api/v1/client/bootstrap?v=1');
});

test('intelligence endpoint caches mirror response for 10 minutes and serves HIT', async () => {
  resetSupabaseBackupCachesForTests();
  let fetchCount = 0;
  let now = 1_700_000_000_000;

  const env: SupabaseBackupEnv = {
    STATIC_EDGE_INTELLIGENCE_URL: 'https://edge.sentravpn.sbs/v1/intelligence.json',
  };

  const fakeFetch: typeof fetch = async (input) => {
    fetchCount += 1;
    assert.equal(String(input), 'https://edge.sentravpn.sbs/v1/intelligence.json');
    return new Response(JSON.stringify({ ok: true, version: '2026.12.31-r1' }), {
      status: 200,
      headers: { 'Content-Type': 'application/json', ETag: '"intel-v1"' },
    });
  };

  const first = await handleSupabaseBackupRequest(
    new Request('https://abc.supabase.co/functions/v1/sentra-backup/v1/intelligence'),
    env,
    { fetchImpl: fakeFetch, nowMs: () => now }
  );
  assert.equal(first.status, 200);
  assert.equal(first.headers.get('X-Sentra-Cache'), 'MISS');
  assert.equal(first.headers.get('ETag'), '"intel-v1"');
  assert.equal(fetchCount, 1);

  // Within 10m TTL -> HIT
  now += INTELLIGENCE_CACHE_TTL_MS - 1_000;
  const second = await handleSupabaseBackupRequest(
    new Request('https://abc.supabase.co/functions/v1/sentra-backup/v1/intelligence'),
    env,
    { fetchImpl: fakeFetch, nowMs: () => now }
  );
  assert.equal(second.status, 200);
  assert.equal(second.headers.get('X-Sentra-Cache'), 'HIT');
  assert.equal(fetchCount, 1);

  // After TTL expires -> refetches
  now += 2_000;
  const third = await handleSupabaseBackupRequest(
    new Request('https://abc.supabase.co/functions/v1/sentra-backup/v1/intelligence'),
    env,
    { fetchImpl: fakeFetch, nowMs: () => now }
  );
  assert.equal(third.status, 200);
  assert.equal(third.headers.get('X-Sentra-Cache'), 'MISS');
  assert.equal(fetchCount, 2);
});

test('gaming telemetry and recommendations match Worker Upstash gaming:waze schema', async () => {
  resetSupabaseBackupCachesForTests();
  const store = new Map<string, string>();
  const pipelineCommands: unknown[][][] = [];
  const now = 1_700_000_000_000;

  const env: SupabaseBackupEnv = {
    UPSTASH_REDIS_REST_URL: 'https://test-redis.upstash.io',
    UPSTASH_REDIS_REST_TOKEN: 'test-token-placeholder',
  };

  const fakeFetch: typeof fetch = async (input, init) => {
    assert.equal(String(input), 'https://test-redis.upstash.io/pipeline');
    const cmds = JSON.parse(String(init?.body || '[]')) as unknown[][];
    pipelineCommands.push(cmds);
    const results = cmds.map((cmd) => {
      const op = String(cmd[0] || '').toUpperCase();
      if (op === 'GET') {
        return { result: store.get(String(cmd[1])) ?? null };
      }
      if (op === 'SET') {
        store.set(String(cmd[1]), String(cmd[2]));
        return { result: 'OK' };
      }
      return { result: null };
    });
    return new Response(JSON.stringify(results), { status: 200 });
  };

  const postResp = await handleSupabaseBackupRequest(
    new Request('https://abc.supabase.co/functions/v1/sentra-backup/api/v1/gaming/telemetry', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        isp_key: 'Irancell',
        game_id: 'valorant',
        mode: 'dns',
        target_id: 'electro',
        avg_ping_ms: 48,
        jitter_ms: 4,
        packet_loss_pct: 0,
        success: true,
      }),
    }),
    env,
    { fetchImpl: fakeFetch, nowMs: () => now }
  );
  assert.equal(postResp.status, 200);
  const postJson = (await postResp.json()) as {
    success: boolean;
    storage: string;
    top_target: { target_id: string; score: number };
  };
  assert.equal(postJson.success, true);
  assert.equal(postJson.storage, 'upstash');
  assert.equal(postJson.top_target.target_id, 'electro');

  const expectedKey = buildWazeRedisKey('Irancell', 'valorant', 'dns');
  assert.equal(expectedKey, 'gaming:waze:irancell:valorant:dns');
  assert.ok(store.has(expectedKey));

  // Verify SET command preserves 30-minute TTL
  const setCmd = pipelineCommands.flat().find((c) => c[0] === 'SET');
  assert.ok(setCmd);
  assert.equal(setCmd![1], expectedKey);
  assert.equal(setCmd![3], 'EX');
  assert.equal(setCmd![4], '1800');

  const getResp = await handleSupabaseBackupRequest(
    new Request(
      'https://abc.supabase.co/functions/v1/sentra-backup/api/v1/gaming/recommendations?isp=Irancell&game=valorant&mode=dns'
    ),
    env,
    { fetchImpl: fakeFetch, nowMs: () => now + 5_000 }
  );
  assert.equal(getResp.status, 200);
  const getJson = (await getResp.json()) as {
    success: boolean;
    storage: string;
    source: string;
    recommended_dns: { target_id: string; median_ping_ms: number } | null;
  };
  assert.equal(getJson.success, true);
  assert.equal(getJson.storage, 'upstash');
  assert.equal(getJson.source, 'live_telemetry');
  assert.equal(getJson.recommended_dns?.target_id, 'electro');
  assert.equal(getJson.recommended_dns?.median_ping_ms, 48);
});

test('emergency nodes endpoint executes read-only Turso pipeline query and caches for 2 minutes', async () => {
  resetSupabaseBackupCachesForTests();
  let tursoCalls = 0;
  let now = 1_700_000_000_000;

  const env: SupabaseBackupEnv = {
    TURSO_DATABASE_URL: 'libsql://sentra-test.turso.io',
    TURSO_AUTH_TOKEN: 'turso-test-token',
  };

  const fakeFetch: typeof fetch = async (input, init) => {
    tursoCalls += 1;
    assert.equal(String(input), 'https://sentra-test.turso.io/v2/pipeline');
    const body = JSON.parse(String(init?.body || '{}')) as {
      requests?: Array<{ type: string; stmt?: { sql?: string } }>;
    };
    const sql = body.requests?.[0]?.stmt?.sql || '';
    assert.match(sql, /^SELECT /i);
    assert.match(sql, /FROM harvested_nodes/i);
    assert.match(sql, /LIMIT 20/i);

    return new Response(
      JSON.stringify({
        results: [
          {
            type: 'ok',
            response: {
              result: {
                cols: [
                  { name: 'id' },
                  { name: 'fingerprint_sha256' },
                  { name: 'tag' },
                  { name: 'display_name' },
                  { name: 'protocol' },
                  { name: 'server_address' },
                  { name: 'server_port' },
                  { name: 'country_code' },
                  { name: 'avg_latency_ms' },
                  { name: 'jitter_ms' },
                  { name: 'quality_score' },
                  { name: 'compiled_outbound_json' },
                  { name: 'config_json' },
                  { name: 'raw_link' },
                ],
                rows: [
                  [
                    { type: 'integer', value: '1' },
                    { type: 'text', value: 'fp-abc' },
                    { type: 'text', value: 'DE-Emergency-1' },
                    { type: 'text', value: 'Germany #1' },
                    { type: 'text', value: 'vless' },
                    { type: 'text', value: 'edge.example.net' },
                    { type: 'integer', value: '443' },
                    { type: 'text', value: 'de' },
                    { type: 'integer', value: '62' },
                    { type: 'integer', value: '5' },
                    { type: 'float', value: 94.5 },
                    { type: 'text', value: '{"type":"vless","server":"edge.example.net","server_port":443}' },
                    { type: 'null' },
                    { type: 'text', value: 'vless://id@edge.example.net:443' },
                  ],
                ],
              },
            },
          },
        ],
      }),
      { status: 200 }
    );
  };

  const first = await handleSupabaseBackupRequest(
    new Request('https://abc.supabase.co/functions/v1/sentra-backup/api/v1/nodes/emergency'),
    env,
    { fetchImpl: fakeFetch, nowMs: () => now }
  );
  assert.equal(first.status, 200);
  assert.equal(first.headers.get('X-Sentra-Cache'), 'MISS');
  const data = (await first.json()) as {
    ok: boolean;
    source: string;
    count: number;
    nodes: Array<{ id: string; country_code: string; server_port: number; outbound_json: { type: string } }>;
  };
  assert.equal(data.ok, true);
  assert.equal(data.source, 'turso');
  assert.equal(data.count, 1);
  assert.equal(data.nodes[0]!.id, 'fp-abc');
  assert.equal(data.nodes[0]!.country_code, 'DE');
  assert.equal(data.nodes[0]!.server_port, 443);
  assert.equal(data.nodes[0]!.outbound_json.type, 'vless');

  // Within 2m cache -> HIT
  now += EMERGENCY_NODES_CACHE_TTL_MS - 1_000;
  const second = await handleSupabaseBackupRequest(
    new Request('https://abc.supabase.co/functions/v1/sentra-backup/api/v1/nodes/emergency'),
    env,
    { fetchImpl: fakeFetch, nowMs: () => now }
  );
  assert.equal(second.status, 200);
  assert.equal(second.headers.get('X-Sentra-Cache'), 'HIT');
  assert.equal(tursoCalls, 1);
});
