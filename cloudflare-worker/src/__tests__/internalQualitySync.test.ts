import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import worker from '../index.ts';
import type { Env } from '../types.ts';
import {
  formatCleanNodeName,
  isBlockedHost,
  parseProxyUri,
  rankAndSelectTopNodes,
  validateExternalHttpUrl,
} from '../../../scripts/quality-engine.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const schemaSql = fs.readFileSync(path.resolve(__dirname, '../../schema.sql'), 'utf8');

function createSqliteD1() {
  const sqlite = new DatabaseSync(':memory:');
  sqlite.exec(schemaSql);

  const db = {
    prepare(sql: string) {
      const bound: unknown[] = [];
      const stmt = {
        bind(...params: unknown[]) {
          bound.length = 0;
          bound.push(...params);
          return stmt;
        },
        async first<T>() {
          const row = sqlite.prepare(sql).get(...bound);
          return (row ?? null) as T | null;
        },
        async all<T>() {
          const results = sqlite.prepare(sql).all(...bound);
          return { results: results as T[], success: true };
        },
        async run() {
          const info = sqlite.prepare(sql).run(...bound);
          return {
            success: true,
            meta: {
              changes: Number(info.changes ?? 0),
              last_row_id: Number(info.lastInsertRowid ?? 0),
            },
          };
        },
      };
      return stmt;
    },
    async batch(statements: Array<{ all?: () => Promise<unknown>; run: () => Promise<unknown> }>) {
      const results = [];
      sqlite.exec('BEGIN');
      try {
        for (const s of statements) {
          results.push(await s.all());
        }
        sqlite.exec('COMMIT');
      } catch (err) {
        sqlite.exec('ROLLBACK');
        throw err;
      }
      return results;
    },
  } as unknown as D1Database;

  return { db, sqlite };
}

test('GET /api/v1/internal/nodes/candidates enforces Bearer QUALITY_SECRET and returns D1 candidates & subscription sources', async () => {
  const { db, sqlite } = createSqliteD1();
  try {
    sqlite
      .prepare(
        `INSERT INTO donated_outbounds (
           tag, protocol, server_address, server_port, config_json, compiled_outbound_json,
           raw_link, fingerprint_sha256, country_code, status, is_official
         ) VALUES (?, 'vless', '203.0.113.10', 443, ?, ?, ?, 'fp_cand_1', 'DE', 'active', 0)`
      )
      .run(
        'raw-de-1',
        JSON.stringify({
          type: 'vless',
          tag: 'raw-de-1',
          server: '203.0.113.10',
          server_port: 443,
          uuid: '11111111-1111-1111-1111-111111111111',
        }),
        JSON.stringify({
          type: 'vless',
          tag: 'raw-de-1',
          server: '203.0.113.10',
          server_port: 443,
          uuid: '11111111-1111-1111-1111-111111111111',
        }),
        'vless://11111111-1111-1111-1111-111111111111@203.0.113.10:443#raw-de-1'
      );

    sqlite
      .prepare(
        `INSERT INTO subscription_sources (category, sub_url, tag, status, total_nodes, healthy_nodes)
         VALUES ('web_browsing', 'https://example.org/sub.txt', 'MainSub', 'active', 12, 5)`
      )
      .run();

    // 1. Unconfigured secret -> 503
    const res503 = await worker.fetch(
      new Request('https://pol.cyberservice.sbs/api/v1/internal/nodes/candidates'),
      { DB: db } as Env,
      {} as ExecutionContext
    );
    assert.equal(res503.status, 503);

    const env: Env = {
      DB: db,
      QUALITY_SECRET: 'super-secret-quality-token-2026',
    };

    // 2. Missing / invalid Bearer token -> 401
    const res401 = await worker.fetch(
      new Request('https://pol.cyberservice.sbs/api/v1/internal/nodes/candidates', {
        headers: { Authorization: 'Bearer wrong-token' },
      }),
      env,
      {} as ExecutionContext
    );
    assert.equal(res401.status, 401);

    // 3. Valid Bearer token -> 200 with no-store header and full candidate list
    const res200 = await worker.fetch(
      new Request('https://pol.cyberservice.sbs/api/v1/internal/nodes/candidates', {
        headers: { Authorization: 'Bearer super-secret-quality-token-2026' },
      }),
      env,
      {} as ExecutionContext
    );
    assert.equal(res200.status, 200);
    assert.match(res200.headers.get('Cache-Control') || '', /no-store/);

    const body = (await res200.json()) as {
      ok: boolean;
      counts: { candidates: number; subscription_sources: number };
      candidates: Array<{ tag: string; protocol: string; server_address: string }>;
      subscription_sources: Array<{ sub_url: string; category: string }>;
    };

    assert.equal(body.ok, true);
    assert.equal(body.counts.candidates, 1);
    assert.equal(body.counts.subscription_sources, 1);
    assert.equal(body.candidates[0].server_address, '203.0.113.10');
    assert.equal(body.subscription_sources[0].sub_url, 'https://example.org/sub.txt');
  } finally {
    sqlite.close();
  }
});

test('POST /api/v1/internal/nodes/sync atomically caps top 5 per country, preserves protocols without mux, rejects SSRF, and deactivates stale nodes', async () => {
  const { db, sqlite } = createSqliteD1();
  try {
    // Seed 1 stale active node that is NOT in the synced list -> should be deactivated
    sqlite
      .prepare(
        `INSERT INTO donated_outbounds (
           tag, protocol, server_address, server_port, config_json, compiled_outbound_json,
           fingerprint_sha256, country_code, status
         ) VALUES ('Stale-Node', 'vless', '198.51.100.99', 443, '{}', '{}', 'fp_stale_node', 'US', 'active')`
      )
      .run();

    sqlite
      .prepare(
        `INSERT INTO subscription_sources (category, sub_url, tag, status, total_nodes, healthy_nodes)
         VALUES ('web_browsing', 'https://example.org/sub-sync.txt', 'SubSync', 'active', 0, 0)`
      )
      .run();
    const subRow = sqlite
      .prepare(`SELECT id FROM subscription_sources WHERE sub_url = 'https://example.org/sub-sync.txt'`)
      .get() as { id: number };

    const env: Env = {
      DB: db,
      QUALITY_SECRET: 'sync-secret-token',
    };

    // Empty sync without allow_empty_sync must be rejected (400) to protect active pool
    const emptyRes = await worker.fetch(
      new Request('https://pol.cyberservice.sbs/api/v1/internal/nodes/sync', {
        method: 'POST',
        headers: {
          Authorization: 'Bearer sync-secret-token',
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ nodes: [] }),
      }),
      env,
      {} as ExecutionContext
    );
    assert.equal(emptyRes.status, 400);

    // Build 7 healthy Germany nodes + 2 Netherlands nodes + 1 SSRF loopback node (must be rejected)
    const nodesPayload = [
      ...Array.from({ length: 7 }, (_, idx) => ({
        country_code: 'DE',
        clean_name: `Germany #${idx + 1}`,
        latency_ms: 90 + idx * 25,
        jitter_ms: 8,
        gemini_ok: true,
        protocol: idx % 2 === 0 ? 'vless' : 'trojan',
        outbound_json:
          idx % 2 === 0
            ? {
                type: 'vless',
                tag: `raw-de-${idx}`,
                server: `203.0.113.${20 + idx}`,
                server_port: 443,
                uuid: `11111111-1111-1111-1111-11111111111${idx}`,
                tls: { enabled: true, server_name: `de${idx}.example.org` },
                transport: { type: 'ws', path: '/ws' },
              }
            : {
                type: 'trojan',
                tag: `raw-de-${idx}`,
                server: `203.0.113.${20 + idx}`,
                server_port: 443,
                password: `trojan-pass-${idx}`,
                tls: { enabled: true, server_name: `tr${idx}.example.org` },
              },
        checked_at: '2026-12-02T04:00:00.000Z',
      })),
      {
        country_code: 'NL',
        clean_name: 'Netherlands #1',
        latency_ms: 110,
        gemini_ok: true,
        protocol: 'hysteria2',
        outbound_json: {
          type: 'hysteria2',
          tag: 'nl-hy2',
          server: '203.0.113.81',
          server_port: 8443,
          password: 'hy2-password',
          tls: { enabled: true, server_name: 'nl1.example.org' },
        },
      },
      {
        country_code: 'NL',
        clean_name: 'Netherlands #2',
        latency_ms: 150,
        gemini_ok: false,
        protocol: 'vless',
        outbound_json: {
          type: 'vless',
          tag: 'nl-vless',
          server: '203.0.113.82',
          server_port: 443,
          uuid: '22222222-2222-2222-2222-222222222222',
          tls: { enabled: true, server_name: 'nl2.example.org' },
        },
      },
      {
        // SSRF private host -> must be rejected
        country_code: 'US',
        clean_name: 'United States #1',
        latency_ms: 5,
        protocol: 'vless',
        outbound_json: {
          type: 'vless',
          tag: 'ssrf-local',
          server: '127.0.0.1',
          server_port: 443,
          uuid: '33333333-3333-3333-3333-333333333333',
        },
      },
    ];

    const syncRes = await worker.fetch(
      new Request('https://pol.cyberservice.sbs/api/v1/internal/nodes/sync', {
        method: 'POST',
        headers: {
          Authorization: 'Bearer sync-secret-token',
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          checked_at: '2026-12-02T04:00:00.000Z',
          runner: 'github-actions-quality-engine',
          nodes: nodesPayload,
          subscription_sources: [
            { source_id: subRow.id, total_nodes: 10, healthy_nodes: 9 },
          ],
        }),
      }),
      env,
      {} as ExecutionContext
    );

    assert.equal(syncRes.status, 200);
    const body = (await syncRes.json()) as {
      ok: boolean;
      synced_count: number;
      inserted: number;
      deactivated: number;
      rejected_count: number;
      subscription_sources_updated: number;
      countries: Record<string, { count: number; best_latency_ms: number; names: string[] }>;
    };

    assert.equal(body.ok, true);
    assert.equal(body.synced_count, 7); // 5 Germany (capped) + 2 Netherlands
    assert.equal(body.inserted, 7);
    assert.equal(body.deactivated, 1); // Stale-Node deactivated
    assert.equal(body.rejected_count, 1); // 127.0.0.1 SSRF rejected
    assert.equal(body.subscription_sources_updated, 1);
    assert.equal(body.countries.DE.count, 5);
    assert.equal(body.countries.DE.best_latency_ms, 90);
    assert.deepEqual(body.countries.DE.names, [
      'Germany #1',
      'Germany #2',
      'Germany #3',
      'Germany #4',
      'Germany #5',
    ]);
    assert.equal(body.countries.NL.count, 2);

    // Verify D1 state: Stale-Node is inactive, active pool has 7 nodes, NO forced multiplex/mux
    const stale = sqlite
      .prepare(`SELECT status FROM donated_outbounds WHERE fingerprint_sha256 = 'fp_stale_node'`)
      .get() as { status: string };
    assert.equal(stale.status, 'inactive');

    const activeRows = sqlite
      .prepare(`SELECT tag, display_name, protocol, compiled_outbound_json, latency_ms FROM donated_outbounds WHERE status = 'active' ORDER BY country_code, latency_ms`)
      .all() as Array<{ tag: string; display_name: string | null; protocol: string; compiled_outbound_json: string; latency_ms: number }>;

    assert.equal(activeRows.length, 7);
    for (const row of activeRows) {
      const cfg = JSON.parse(row.compiled_outbound_json) as Record<string, unknown>;
      assert.equal(row.display_name, `Sentra | ${row.tag}`);
      assert.notEqual(cfg.tag, row.display_name, 'Original raw outbound tag must remain unmodified in D1');
      assert.equal(cfg.type, row.protocol);
      assert.equal(cfg.multiplex, undefined, 'Sync must preserve original protocol without forcing mux');
    }

    const updatedSub = sqlite
      .prepare('SELECT total_nodes, healthy_nodes FROM subscription_sources WHERE id = ?')
      .get(subRow.id) as { total_nodes: number; healthy_nodes: number };
    assert.equal(updatedSub.total_nodes, 10);
    assert.equal(updatedSub.healthy_nodes, 9);
  } finally {
    sqlite.close();
  }
});

test('scripts/quality-engine.mjs helpers enforce SSRF filtering, preserve original protocols without mux, and rank top 5 per country', () => {
  assert.equal(isBlockedHost('127.0.0.1'), true);
  assert.equal(isBlockedHost('169.254.169.254'), true);
  assert.equal(isBlockedHost('10.20.30.40'), true);
  assert.equal(isBlockedHost('203.0.113.45'), false);
  assert.equal(validateExternalHttpUrl('file:///etc/passwd'), null);
  assert.equal(validateExternalHttpUrl('http://127.0.0.1:8080/sub'), null);
  assert.equal(validateExternalHttpUrl('https://example.org/nodes.txt'), 'https://example.org/nodes.txt');

  const vless = parseProxyUri(
    'vless://11111111-1111-1111-1111-111111111111@203.0.113.55:443?type=ws&path=%2Fws&security=tls&sni=de.example.org&fp=chrome#DE-Raw'
  );
  assert.ok(vless);
  assert.equal(vless.type, 'vless');
  assert.equal(vless.transport?.type, 'ws');
  assert.equal(vless.multiplex, undefined);

  const hy2 = parseProxyUri('hy2://secretpass@203.0.113.56:8443?sni=nl.example.org#NL-Hy2');
  assert.ok(hy2);
  assert.equal(hy2.type, 'hysteria2');
  assert.equal(hy2.multiplex, undefined);

  assert.equal(formatCleanNodeName('DE', 1), 'Germany #1');
  assert.equal(formatCleanNodeName('NL', 3), 'Netherlands #3');

  const synthetic = Array.from({ length: 8 }, (_, idx) => ({
    healthy: idx < 7, // 1 dead node
    country_code: 'DE',
    latency_ms: 500 - idx * 40,
    jitter_ms: 10,
    gemini_ok: true,
    outbound: {
      type: 'vless',
      tag: `raw-${idx}`,
      server: `203.0.113.${100 + idx}`,
      server_port: 443,
      uuid: `11111111-1111-1111-1111-11111111110${idx}`,
    },
  }));

  const ranked = rankAndSelectTopNodes(synthetic, { topPerCountry: 5, maxLatencyMs: 3500 });
  assert.equal(ranked.length, 5);
  assert.deepEqual(
    ranked.map((n) => n.clean_name),
    ['Germany #1', 'Germany #2', 'Germany #3', 'Germany #4', 'Germany #5']
  );
  assert.equal(ranked[0].latency_ms, 260);
  assert.equal(ranked[0].outbound_json.multiplex, undefined);
});
