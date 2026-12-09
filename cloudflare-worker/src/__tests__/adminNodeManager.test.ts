import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { fileURLToPath } from 'node:url';
import {
  ADMIN_NODES_PAGE_SIZE,
  deleteManagedNodeAndInvalidateCache,
  getManagedNodeById,
  getManagedNodesPage,
  listActiveManagedNodes,
  parseAdminNodeSource,
  pruneOfflineAndDeadNodesAndInvalidateCache,
} from '../adminNodeManager.ts';
import { handleTelegramWebhook } from '../telegramWebhook.ts';
import { resetAllWorkerCachesForTests } from '../workerCache.ts';
import { clearSnapshotRamCacheForTests } from '../snapshot.ts';
import type { Env } from '../types.ts';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const WORKER_ROOT = path.resolve(__dirname, '../..');
const SCHEMA_SQL = fs.readFileSync(path.join(WORKER_ROOT, 'schema.sql'), 'utf8');

function createSqliteD1Adapter(): { db: D1Database; sqlite: DatabaseSync } {
  const sqlite = new DatabaseSync(':memory:');
  sqlite.exec(SCHEMA_SQL);

  const db = {
    prepare(query: string) {
      let bound: unknown[] = [];
      const stmtObj = {
        bind(...values: unknown[]) {
          bound = values;
          return stmtObj;
        },
        async first<T = Record<string, unknown>>() {
          const row = sqlite.prepare(query).get(...(bound as never[])) as T | undefined;
          return row ?? null;
        },
        async all<T = Record<string, unknown>>() {
          const rows = sqlite.prepare(query).all(...(bound as never[])) as T[];
          return { results: rows, success: true, meta: {} };
        },
        async run() {
          const res = sqlite.prepare(query).run(...(bound as never[]));
          return {
            results: [],
            success: true,
            meta: {
              last_row_id: Number(res.lastInsertRowid || 0),
              changes: Number(res.changes || 0),
            },
          };
        },
        _isReadQuery: /^\s*(SELECT|PRAGMA|WITH)\b/i.test(query),
      };
      return stmtObj;
    },
    async batch(statements: Array<{ _isReadQuery?: boolean; all?: () => Promise<unknown>; run?: () => Promise<unknown> }>) {
      const results = [];
      for (const s of statements) {
        if (s._isReadQuery && typeof s.all === 'function') {
          results.push(await s.all());
        } else if (typeof s.run === 'function') {
          results.push(await s.run());
        } else if (typeof s.all === 'function') {
          results.push(await s.all());
        }
      }
      return results;
    },
  } as unknown as D1Database;

  return { db, sqlite };
}

function seedMixedNodes(sqlite: DatabaseSync) {
  const sampleCfg = (ip: string) =>
    JSON.stringify({
      type: 'vless',
      server: ip,
      server_port: 443,
      uuid: '11111111-1111-4111-8111-111111111111',
      tls: { enabled: true, server_name: 'cdn.example.com' },
    });

  // 4 active admin/official nodes
  for (let i = 1; i <= 4; i += 1) {
    sqlite
      .prepare(
        `INSERT INTO donated_outbounds (
           tag, display_name, protocol, server_address, server_port, config_json,
           status, fingerprint_sha256, is_official, is_harvested, country_code,
           latency_ms, avg_latency_ms, assigned_tier
         ) VALUES (?, ?, 'vless', ?, 443, ?, 'active', ?, 1, 0, 'DE', ?, ?, 'web_browsing')`
      )
      .run(
        `Admin-DE-${i}`,
        `Admin DE #${i}`,
        `198.51.100.${i}`,
        sampleCfg(`198.51.100.${i}`),
        `fp-admin-${i}`,
        40 + i * 5,
        40 + i * 5
      );
  }

  // 4 active harvested nodes
  for (let i = 1; i <= 4; i += 1) {
    sqlite
      .prepare(
        `INSERT INTO donated_outbounds (
           tag, display_name, protocol, server_address, server_port, config_json,
           status, fingerprint_sha256, is_official, is_harvested, country_code,
           latency_ms, avg_latency_ms, consecutive_passes, last_verified_at
         ) VALUES (?, ?, 'hysteria2', ?, 8443, ?, 'active', ?, 0, 1, 'FI', ?, ?, 2, CURRENT_TIMESTAMP)`
      )
      .run(
        `Harvested-FI-${i}`,
        `🇫🇮 FI · Hysteria2 · ${110 + i * 10}ms`,
        `198.51.100.${50 + i}`,
        sampleCfg(`198.51.100.${50 + i}`),
        `fp-harv-${i}`,
        110 + i * 10,
        110 + i * 10
      );
  }

  // 2 active WG Gaming nodes + 1 inactive WG Gaming node
  for (let i = 1; i <= 2; i += 1) {
    sqlite
      .prepare(
        `INSERT INTO wg_gaming_nodes (
           name, region, endpoint, public_key, private_key_or_template,
           allowed_ips, mtu, supported_games, is_active
         ) VALUES (?, 'DE', ?, 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=', 'BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=', '0.0.0.0/0', 1320, 'valorant,cs2', 1)`
      )
      .run(`Frankfurt WG #${i}`, `185.10.20.${i}:51820`);
  }
  sqlite
    .prepare(
      `INSERT INTO wg_gaming_nodes (
         name, region, endpoint, public_key, private_key_or_template,
         allowed_ips, mtu, supported_games, is_active
       ) VALUES ('Dead WG #3', 'NL', '185.10.20.99:51820', 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=', 'BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=', '0.0.0.0/0', 1320, 'all', 0)`
    )
    .run();

  // 1 active non-loopback core outbound
  sqlite
    .prepare(
      `INSERT INTO outbounds (tag, protocol, mode_category, server_address, server_port, country_code, is_active)
       VALUES ('Core-NL-1', 'vless', 'all', '203.0.113.10', 443, 'NL', 1)`
    )
    .run();

  // Dead/offline/failing donated nodes for pruning verification
  sqlite
    .prepare(
      `INSERT INTO donated_outbounds (
         tag, protocol, server_address, server_port, config_json,
         status, fingerprint_sha256, is_official, is_harvested, fail_count, consecutive_failures
       ) VALUES
         ('Offline-1', 'vless', '203.0.113.20', 443, '{}', 'inactive', 'fp-dead-1', 0, 1, 0, 0),
         ('Rejected-2', 'vless', '203.0.113.21', 443, '{}', 'rejected', 'fp-dead-2', 0, 0, 0, 0),
         ('Failing-3', 'vless', '203.0.113.22', 443, '{}', 'active', 'fp-dead-3', 0, 1, 4, 0),
         ('ConsecFail-4', 'vless', '203.0.113.23', 443, '{}', 'active', 'fp-dead-4', 0, 1, 0, 2)`
    )
    .run();
}

test('adminNodeManager lists, paginates, deletes across all node sources, prunes dead nodes, and invalidates Upstash caches', async () => {
  resetAllWorkerCachesForTests();
  clearSnapshotRamCacheForTests();
  const { db, sqlite } = createSqliteD1Adapter();
  const originalFetch = globalThis.fetch;
  const upstashCommands: string[][] = [];

  globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    if (url.startsWith('https://upstash.test')) {
      const pipeline = JSON.parse(String(init?.body || '[]')) as string[][];
      for (const cmd of pipeline) {
        if (Array.isArray(cmd)) upstashCommands.push(cmd);
      }
      return new Response(JSON.stringify(pipeline.map(() => ({ result: 1 }))), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    }
    return new Response(JSON.stringify({ ok: true }), { status: 200 });
  }) as typeof fetch;

  try {
    seedMixedNodes(sqlite);
    const env = {
      DB: db,
      UPSTASH_REDIS_REST_URL: 'https://upstash.test',
      UPSTASH_REDIS_REST_TOKEN: 'test-token',
    } as Env;

    assert.equal(parseAdminNodeSource('admin_nodes'), 'admin_nodes');
    assert.equal(parseAdminNodeSource('harvested_nodes'), 'harvested_nodes');
    assert.equal(parseAdminNodeSource('wg_gaming_nodes'), 'wg_gaming_nodes');
    assert.equal(parseAdminNodeSource('outbounds'), 'outbounds');
    assert.equal(parseAdminNodeSource('users; DROP TABLE users;--'), null);

    // 4 admin + 1 core + 2 active WG + 4 harvested + 2 active-but-failing donated = 13 total active rows
    const allNodes = await listActiveManagedNodes(db);
    assert.equal(allNodes.length, 13);

    const page0 = await getManagedNodesPage(db, 0, ADMIN_NODES_PAGE_SIZE);
    assert.equal(page0.items.length, 8);
    assert.equal(page0.totalPages, 2);
    assert.equal(page0.counts.admin, 5); // 4 donated admin + 1 core outbound
    assert.equal(page0.counts.wgGaming, 2);
    assert.equal(page0.counts.harvested, 6); // 4 healthy harvested + 2 active failing harvested

    const page1 = await getManagedNodesPage(db, 1, ADMIN_NODES_PAGE_SIZE);
    assert.equal(page1.items.length, 5);

    // Inspect and delete one node from each source
    const firstAdmin = allNodes.find((n) => n.source === 'admin_nodes')!;
    const firstHarvested = allNodes.find((n) => n.source === 'harvested_nodes')!;
    const firstWg = allNodes.find((n) => n.source === 'wg_gaming_nodes')!;
    const firstCore = allNodes.find((n) => n.source === 'outbounds')!;

    assert.equal((await getManagedNodeById(db, 'admin_nodes', firstAdmin.id))?.id, firstAdmin.id);
    assert.equal((await getManagedNodeById(db, 'wg_gaming_nodes', firstWg.id))?.badge, '[WG-Gaming]');

    const delAdmin = await deleteManagedNodeAndInvalidateCache(env, 'admin_nodes', firstAdmin.id);
    assert.equal(delAdmin.deleted, true);
    const delHarv = await deleteManagedNodeAndInvalidateCache(env, 'harvested_nodes', firstHarvested.id);
    assert.equal(delHarv.deleted, true);
    const delWg = await deleteManagedNodeAndInvalidateCache(env, 'wg_gaming_nodes', firstWg.id);
    assert.equal(delWg.deleted, true);
    const delCore = await deleteManagedNodeAndInvalidateCache(env, 'outbounds', firstCore.id);
    assert.equal(delCore.deleted, true);

    assert.equal(await getManagedNodeById(db, 'admin_nodes', firstAdmin.id), null);
    assert.equal(await getManagedNodeById(db, 'wg_gaming_nodes', firstWg.id), null);

    // Verify Upstash DEL flushed cache:nodes:active and cache:wg_nodes
    const delCmds = upstashCommands.filter((c) => c[0] === 'DEL');
    assert.ok(delCmds.length >= 4);
    assert.ok(delCmds[0].includes('cache:nodes:active'));
    assert.ok(delCmds[0].includes('cache:wg_nodes'));
    assert.ok(delCmds[0].includes('cache:sub:nodes'));

    // Prune offline/rejected/failing donated nodes & inactive WG nodes
    const pruneRes = await pruneOfflineAndDeadNodesAndInvalidateCache(env);
    assert.equal(pruneRes.deletedDonated, 4);
    assert.equal(pruneRes.deletedWg, 1);
    assert.equal(pruneRes.totalDeleted, 5);

    const remaining = await listActiveManagedNodes(db);
    assert.equal(remaining.length, 7); // 3 admin + 1 WG + 3 healthy harvested
  } finally {
    globalThis.fetch = originalFetch;
    sqlite.close();
  }
});

test('Telegram Admin Panel supports paginated active node inspection, 2-step delete, bulk prune, and enforces RBAC', async () => {
  resetAllWorkerCachesForTests();
  clearSnapshotRamCacheForTests();
  const { db, sqlite } = createSqliteD1Adapter();
  const originalFetch = globalThis.fetch;
  const tgCalls: Array<{ method: string; body: Record<string, unknown> }> = [];
  const upstashDeletes: string[][] = [];

  globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    if (url.includes('api.telegram.org')) {
      const method = url.split('/').pop() || '';
      const body = JSON.parse(String(init?.body || '{}')) as Record<string, unknown>;
      tgCalls.push({ method, body });
      return new Response(JSON.stringify({ ok: true, result: { message_id: 500 } }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    }
    if (url.startsWith('https://upstash.test')) {
      const pipeline = JSON.parse(String(init?.body || '[]')) as string[][];
      for (const cmd of pipeline) {
        if (Array.isArray(cmd) && cmd[0] === 'DEL') upstashDeletes.push(cmd);
      }
      return new Response(JSON.stringify(pipeline.map(() => ({ result: 1 }))), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    }
    return new Response(JSON.stringify({ ok: true }), { status: 200 });
  }) as typeof fetch;

  const makeCallbackRequest = (fromId: number, data: string) =>
    new Request('https://pol.cyberservice.sbs/telegram/webhook', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Telegram-Bot-Api-Secret-Token': 'wh-secret',
      },
      body: JSON.stringify({
        update_id: Math.floor(Math.random() * 1_000_000),
        callback_query: {
          id: `cb-${Math.random().toString(36).slice(2)}`,
          from: { id: fromId, first_name: 'AdminTester' },
          message: { message_id: 77, chat: { id: fromId, type: 'private' } },
          data,
        },
      }),
    });

  try {
    seedMixedNodes(sqlite);
    const adminId = 999001;
    const regularUserId = 888002;
    const usersOnlySubAdminId = 777003;

    sqlite
      .prepare(
        `INSERT INTO bot_admins (telegram_id, name, permissions, added_by)
         VALUES (?, 'Users Only SubAdmin', '["users"]', ?)`
      )
      .run(usersOnlySubAdminId, adminId);

    const env = {
      DB: db,
      TELEGRAM_BOT_TOKEN: '123456:TESTTOKEN',
      TELEGRAM_WEBHOOK_SECRET: 'wh-secret',
      ADMIN_TELEGRAM_ID: String(adminId),
      UPSTASH_REDIS_REST_URL: 'https://upstash.test',
      UPSTASH_REDIS_REST_TOKEN: 'upstash-tok',
    } as Env;

    // 1. Open paginated node list as Super Admin
    await handleTelegramWebhook(makeCallbackRequest(adminId, 'adm_list_nodes'), env);
    const listCall = tgCalls.filter((c) => c.method === 'editMessageText' || c.method === 'sendMessage').at(-1);
    assert.ok(listCall);
    const listText = String(listCall.body.text || '');
    assert.ok(listText.includes('[Admin]'));
    assert.ok(listText.includes('[WG-Gaming]'));
    assert.ok(listText.includes('[Harvested]'));
    assert.ok(listText.includes('صفحه <b>1</b> از <b>2</b>'));

    const allNodes = await listActiveManagedNodes(db);
    const targetWg = allNodes.find((n) => n.source === 'wg_gaming_nodes')!;

    // 2. Inspect node detail
    await handleTelegramWebhook(
      makeCallbackRequest(adminId, `adm_mnode_view:wg_gaming_nodes:${targetWg.id}:0`),
      env
    );
    const detailCall = tgCalls.filter((c) => c.method === 'editMessageText' || c.method === 'sendMessage').at(-1);
    assert.ok(String(detailCall?.body.text || '').includes(targetWg.name));

    // 3. Step 1: Delete confirmation prompt
    await handleTelegramWebhook(
      makeCallbackRequest(adminId, `adm_mnode_del:wg_gaming_nodes:${targetWg.id}:0`),
      env
    );
    const confirmCall = tgCalls.filter((c) => c.method === 'editMessageText' || c.method === 'sendMessage').at(-1);
    assert.ok(String(confirmCall?.body.text || '').includes('تأیید حذف نود'));

    // 4. Step 2: Confirm delete -> node deleted from D1 + Upstash invalidated
    await handleTelegramWebhook(
      makeCallbackRequest(adminId, `adm_mnode_del_ok:wg_gaming_nodes:${targetWg.id}:0`),
      env
    );
    assert.equal(await getManagedNodeById(db, 'wg_gaming_nodes', targetWg.id), null);
    assert.ok(upstashDeletes.some((cmd) => cmd.includes('cache:wg_nodes')));

    // 5. Bulk prune flow
    await handleTelegramWebhook(makeCallbackRequest(adminId, 'adm_nodes_prune'), env);
    const pruneConfirm = tgCalls.filter((c) => c.method === 'editMessageText' || c.method === 'sendMessage').at(-1);
    assert.ok(String(pruneConfirm?.body.text || '').includes('تأیید پاک‌سازی'));

    await handleTelegramWebhook(makeCallbackRequest(adminId, 'adm_nodes_prune_ok'), env);
    const deadLeft = sqlite
      .prepare(`SELECT COUNT(*) AS cnt FROM donated_outbounds WHERE status IN ('inactive', 'rejected', 'quarantined') OR fail_count >= 3 OR consecutive_failures >= 2`)
      .get() as { cnt: number };
    assert.equal(deadLeft.cnt, 0);

    // 6. RBAC: regular user & users-only sub-admin cannot delete nodes
    const remainingAdmin = (await listActiveManagedNodes(db)).find((n) => n.source === 'admin_nodes')!;
    await handleTelegramWebhook(
      makeCallbackRequest(regularUserId, `adm_mnode_del_ok:admin_nodes:${remainingAdmin.id}:0`),
      env
    );
    assert.ok(await getManagedNodeById(db, 'admin_nodes', remainingAdmin.id));

    await handleTelegramWebhook(
      makeCallbackRequest(usersOnlySubAdminId, `adm_mnode_del_ok:admin_nodes:${remainingAdmin.id}:0`),
      env
    );
    assert.ok(await getManagedNodeById(db, 'admin_nodes', remainingAdmin.id));
  } finally {
    globalThis.fetch = originalFetch;
    sqlite.close();
  }
});
