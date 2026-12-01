import assert from 'node:assert/strict';
import test from 'node:test';
import type { PersonalConfigItem } from '../types/sentra';
import {
  BOOTSTRAP_POLL_INTERVAL_MS,
  MAX_SYNCED_PERSONAL_CONFIGS,
  SUBSCRIPTION_REFRESH_INTERVAL_MS,
  buildBootstrapSyncHeaders,
  buildSyncStatePayload,
  clearBootstrapSyncCache,
  decideBootstrapNodeRefresh,
  decideBootstrapSyncActions,
  hasAccountRevChanged,
  hasNodesRevChanged,
  loadBootstrapSyncCache,
  mergePersonalConfigs,
  normalizeRemoteClientState,
  resolveSubscriptionQuotaMetrics,
  sanitizePersonalConfigs,
  sanitizeSyncedPreferences,
  saveBootstrapSyncCache,
  shouldApplyRemoteState,
} from './clientSync';

function makeConfig(id: string, uri = `vless://u@1.1.1.1:443#${id}`): PersonalConfigItem {
  return {
    id,
    name: `Node ${id}`,
    uri,
    protocol: 'VLESS',
    server_address: '1.1.1.1',
    server_port: 443,
    country_code: 'DE',
    flag: '🇩🇪',
    is_subscription: false,
    latency_ms: 42,
    added_at: '2026-01-01T00:00:00Z',
  };
}

test('sanitizeSyncedPreferences preserves valid modes including gaming and strips invalid enum values', () => {
  const withGaming = sanitizeSyncedPreferences({
    selected_mode: 'gaming',
    routing_mode: 'invalid_mode',
    split_tunneling: true,
    kill_switch: false,
    auto_reconnect: true,
    ping_optimization_enabled: true,
    use_warp: true,
    custom_dns: '  9.9.9.9  ',
    selected_outbound_id: 'node-de-1',
    auto_mode: false,
    lang: 'fa',
    theme: 'dark',
  });

  assert.equal(withGaming.selected_mode, 'gaming');
  assert.equal(withGaming.routing_mode, undefined);
  assert.equal(withGaming.split_tunneling, true);
  assert.equal(withGaming.kill_switch, false);
  assert.equal(withGaming.custom_dns, '9.9.9.9');
  assert.equal(withGaming.selected_outbound_id, 'node-de-1');
  assert.equal(withGaming.lang, 'fa');
  assert.equal(withGaming.theme, 'dark');

  const withInvalidMode = sanitizeSyncedPreferences({
    selected_mode: 'unsupported_mode',
    lang: 'de',
    theme: 'sepia',
  });
  assert.equal(withInvalidMode.selected_mode, undefined);
  assert.equal(withInvalidMode.lang, undefined);
  assert.equal(withInvalidMode.theme, undefined);
});

test('sanitizePersonalConfigs deduplicates ids and enforces cap', () => {
  const many: PersonalConfigItem[] = [];
  for (let i = 0; i < MAX_SYNCED_PERSONAL_CONFIGS + 25; i++) {
    many.push(makeConfig(`cfg-${i}`));
  }
  many.unshift(makeConfig('cfg-0'));

  const cleaned = sanitizePersonalConfigs(many);
  assert.equal(cleaned.length, MAX_SYNCED_PERSONAL_CONFIGS);
  assert.equal(cleaned[0].id, 'cfg-0');
});

test('shouldApplyRemoteState only applies strictly newer remote timestamps', () => {
  assert.equal(shouldApplyRemoteState(0, null), false);
  assert.equal(shouldApplyRemoteState(0, ''), false);
  assert.equal(shouldApplyRemoteState(0, 'not-a-date'), false);

  const t1 = '2026-05-01T10:00:00.000Z';
  const t2 = '2026-05-01T10:05:00.000Z';
  assert.equal(shouldApplyRemoteState(0, t1), true);
  assert.equal(shouldApplyRemoteState(Date.parse(t1), t1), false);
  assert.equal(shouldApplyRemoteState(Date.parse(t1), t2), true);
  assert.equal(shouldApplyRemoteState(Date.parse(t2), t1), false);
});

test('mergePersonalConfigs respects authoritative remote updates and unions on initial sync', () => {
  const a = makeConfig('a', 'vless://a@1.1.1.1:443#a');
  const b = makeConfig('b', 'vless://b@2.2.2.2:443#b');
  const c = makeConfig('c', 'vless://c@3.3.3.3:443#c');

  // Authoritative remote state propagates deletions (e.g., removed on Android)
  const authoritative = mergePersonalConfigs([a, b], [b, c], true);
  assert.deepEqual(
    authoritative.map((x) => x.id),
    ['b', 'c']
  );

  // Non-authoritative merge preserves local configs before first cloud upload
  const initialUnion = mergePersonalConfigs([a, b], [b, c], false);
  assert.deepEqual(
    initialUnion.map((x) => x.id),
    ['b', 'c', 'a']
  );
});

test('buildSyncStatePayload and normalizeRemoteClientState round-trip safely', () => {
  const payload = buildSyncStatePayload([makeConfig('x')], {
    selected_mode: 'download',
    routing_mode: 'tunnel',
    use_warp: false,
    lang: 'en',
  });

  const normalized = normalizeRemoteClientState({
    ...payload,
    updated_at: '2026-05-01T12:00:00.000Z',
  });

  assert.ok(normalized);
  assert.equal(normalized.personal_configs.length, 1);
  assert.equal(normalized.personal_configs[0].id, 'x');
  assert.equal(normalized.preferences.selected_mode, 'download');
  assert.equal(normalized.updated_at, '2026-05-01T12:00:00.000Z');
});

test('background subscription refresh interval is set to 8 hours (max 3 auto requests/day)', () => {
  assert.equal(SUBSCRIPTION_REFRESH_INTERVAL_MS, 8 * 60 * 60 * 1000);
  assert.equal(BOOTSTRAP_POLL_INTERVAL_MS, 8 * 60 * 60 * 1000);
});

test('bootstrap ETag cache persists in storage and gates node downloads on 304 and nodes_rev changes', () => {
  const map = new Map<string, string>();
  const mockStorage = {
    get length() {
      return map.size;
    },
    key(index: number) {
      return Array.from(map.keys())[index] ?? null;
    },
    getItem(key: string) {
      return map.get(key) ?? null;
    },
    setItem(key: string, value: string) {
      map.set(key, value);
    },
    removeItem(key: string) {
      map.delete(key);
    },
  };

  saveBootstrapSyncCache(
    'tok:user-1:all',
    {
      etag: 'W/"usr-rev1-1-1.0.0"',
      nodesRev: 'rev1',
      data: { healthy_count: 5 },
    },
    mockStorage
  );

  const loaded = loadBootstrapSyncCache<{ healthy_count: number }>('tok:user-1:all', mockStorage);
  assert.ok(loaded);
  assert.equal(loaded.etag, 'W/"usr-rev1-1-1.0.0"');
  assert.equal(loaded.nodesRev, 'rev1');
  assert.equal(loaded.data.healthy_count, 5);

  const headers = buildBootstrapSyncHeaders({
    etag: loaded.etag,
    token: 'user-1',
    deviceId: 'dev-1',
  });
  assert.equal(headers['If-None-Match'], 'W/"usr-rev1-1-1.0.0"');
  assert.equal(headers['X-Subscription-Token'], 'user-1');

  // 304 uses local cache without downloading nodes
  assert.deepEqual(
    decideBootstrapNodeRefresh({
      status: 304,
      previousNodesRev: 'rev1',
      nextNodesRev: 'rev1',
      hasCachedNodes: true,
    }),
    { useLocalCache: true, shouldDownloadNodes: false }
  );

  // 200 with same nodes_rev skips node list download when local nodes exist
  assert.equal(hasNodesRevChanged('rev1', 'rev1'), false);
  assert.deepEqual(
    decideBootstrapNodeRefresh({
      status: 200,
      previousNodesRev: 'rev1',
      nextNodesRev: 'rev1',
      hasCachedNodes: true,
    }),
    { useLocalCache: false, shouldDownloadNodes: false }
  );

  // 200 with changed nodes_rev triggers node list download
  assert.equal(hasNodesRevChanged('rev1', 'rev2'), true);
  assert.deepEqual(
    decideBootstrapNodeRefresh({
      status: 200,
      previousNodesRev: 'rev1',
      nextNodesRev: 'rev2',
      hasCachedNodes: true,
    }),
    { useLocalCache: false, shouldDownloadNodes: true }
  );

  clearBootstrapSyncCache('tok:user-1:all', mockStorage);
  assert.equal(loadBootstrapSyncCache('tok:user-1:all', mockStorage), null);
});

test('bootstrap sync persists accountRev and detects immediate account_rev upgrades independently of nodes_rev', () => {
  const map = new Map<string, string>();
  const mockStorage = {
    get length() {
      return map.size;
    },
    key(index: number) {
      return Array.from(map.keys())[index] ?? null;
    },
    getItem(key: string) {
      return map.get(key) ?? null;
    },
    setItem(key: string, value: string) {
      map.set(key, value);
    },
    removeItem(key: string) {
      map.delete(key);
    },
  };

  saveBootstrapSyncCache(
    'tok:user-2:all',
    {
      etag: 'W/"usr-rev1-1-1.0.0"',
      nodesRev: 'rev1',
      accountRev: 1,
      data: { account: { account_rev: 1, plan_tier: 'free' } },
    },
    mockStorage
  );

  const loaded = loadBootstrapSyncCache<{ account: { account_rev: number; plan_tier: string } }>(
    'tok:user-2:all',
    mockStorage
  );
  assert.ok(loaded);
  assert.equal(loaded.accountRev, 1);

  assert.equal(hasAccountRevChanged(1, 1), false);
  assert.equal(hasAccountRevChanged(1, 2), true);
  assert.equal(hasAccountRevChanged(null, 1), true);
  assert.equal(hasAccountRevChanged(1, null), false);

  // 304 -> zero work
  assert.deepEqual(
    decideBootstrapSyncActions({
      status: 304,
      previousNodesRev: 'rev1',
      nextNodesRev: 'rev1',
      previousAccountRev: 1,
      nextAccountRev: 1,
      hasCachedNodes: true,
    }),
    { useLocalCache: true, shouldRefreshAccount: false, shouldDownloadNodes: false }
  );

  // 200 with account_rev bumped (e.g. admin upgrade) and unchanged nodes_rev -> refresh account immediately without forcing nodes download
  assert.deepEqual(
    decideBootstrapSyncActions({
      status: 200,
      previousNodesRev: 'rev1',
      nextNodesRev: 'rev1',
      previousAccountRev: 1,
      nextAccountRev: 2,
      hasCachedNodes: true,
    }),
    { useLocalCache: false, shouldRefreshAccount: true, shouldDownloadNodes: false }
  );

  // 200 with both changed -> refresh account AND download nodes
  assert.deepEqual(
    decideBootstrapSyncActions({
      status: 200,
      previousNodesRev: 'rev1',
      nextNodesRev: 'rev2',
      previousAccountRev: 2,
      nextAccountRev: 3,
      hasCachedNodes: true,
    }),
    { useLocalCache: false, shouldRefreshAccount: true, shouldDownloadNodes: true }
  );
});

test('resolveSubscriptionQuotaMetrics normalizes live telemetry usage and quota exhaustion accurately', () => {
  const active = resolveSubscriptionQuotaMetrics({
    used_bytes: 2_500_000_000,
    quota_bytes: 10_000_000_000,
    fallback_used_bytes: 1_000_000_000,
    fallback_quota_bytes: 5_000_000_000,
  });
  assert.equal(active.used_bytes, 2_500_000_000);
  assert.equal(active.quota_bytes, 10_000_000_000);
  assert.equal(active.traffic_limit_bytes, 10_000_000_000);
  assert.equal(active.remaining_bytes, 7_500_000_000);
  assert.equal(active.quota_exceeded, false);

  const exhausted = resolveSubscriptionQuotaMetrics({
    used_bytes: 10_500_000_000,
    fallback_quota_bytes: 10_000_000_000,
  });
  assert.equal(exhausted.remaining_bytes, 0);
  assert.equal(exhausted.quota_exceeded, true);

  const unlimited = resolveSubscriptionQuotaMetrics({
    used_bytes: 50_000_000_000,
    quota_bytes: 0,
    remaining_bytes: 0,
    quota_exceeded: false,
  });
  assert.equal(unlimited.quota_bytes, 0);
  assert.equal(unlimited.quota_exceeded, false);

  const codeHeaders = buildBootstrapSyncHeaders({
    connectCode: ' 12345678 ',
    deviceId: 'dev-android',
  });
  assert.equal(codeHeaders['X-Connect-Code'], '12345678');
  assert.equal(codeHeaders['X-Subscription-Token'], undefined);
});



