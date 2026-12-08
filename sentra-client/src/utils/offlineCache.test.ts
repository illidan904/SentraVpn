import test from 'node:test';
import assert from 'node:assert/strict';
import {
  CACHED_PROFILE_STORAGE_KEY,
  clearOfflineConfigCache,
  hashCacheScope,
  loadCachedActiveServer,
  loadCachedBootstrapSnapshot,
  loadCachedDonationsSnapshot,
  loadCachedProfileV1,
  loadCachedSingboxConfig,
  saveCachedActiveServer,
  saveCachedBootstrapSnapshot,
  saveCachedDonationsSnapshot,
  saveCachedProfileV1,
  saveCachedSingboxConfig,
} from './offlineCache.ts';
import type { ActiveServerSelection, BootstrapResponse, DonatedOutboundRecord } from '../types/sentra.ts';

class MemoryStorage {
  private map = new Map<string, string>();
  get length(): number {
    return this.map.size;
  }
  key(index: number): string | null {
    return Array.from(this.map.keys())[index] ?? null;
  }
  getItem(key: string): string | null {
    return this.map.get(key) ?? null;
  }
  setItem(key: string, value: string): void {
    this.map.set(key, value);
  }
  removeItem(key: string): void {
    this.map.delete(key);
  }
}

function makeSampleBootstrap(username: string): BootstrapResponse {
  return {
    success: true,
    server_time: '2026-11-25T12:00:00Z',
    bot_username: '@sentraconnect_bot',
    user: {
      id: 1,
      user_uuid: 'uuid-1',
      username,
      first_name: username,
      telegram_id: null,
      role: 'user',
      status: 'active',
    },
    subscription: {
      tier: 'Sentra Pro',
      token: `sentra_${username}`,
      status: 'active',
      upload_bytes: 1024,
      download_bytes: 2048,
      used_bytes: 3072,
      traffic_limit_bytes: 10_000_000,
      remaining_bytes: 9_996_928,
      web_browsing_used_mb: 1,
      download_used_mb: 2,
      static_ip_used_mb: 0,
      active_devices_count: 1,
      max_concurrent_devices: 3,
      remaining_days: 30,
      expires_at: '2026-12-25T12:00:00Z',
    },
    devices: [],
    modes: [
      {
        id: 'web_browsing',
        name: 'Web',
        status: 'active',
        daily_limit_mb: 2048,
        used_today_mb: 1,
        remaining_today_mb: 2047,
        speed_desc: 'Fast',
        security_desc: 'TLS',
        description: 'Web',
      },
      {
        id: 'gaming',
        name: 'Gaming',
        status: 'active',
        daily_limit_mb: 204800,
        used_today_mb: 0,
        remaining_today_mb: 204800,
        speed_desc: 'Ultra-Low Ping',
        security_desc: 'Full-Cone NAT',
        description: 'Gaming',
      },
    ],
    outbounds: [
      {
        id: 'node-1',
        db_id: 1,
        name: 'Frankfurt Pro',
        tag: 'DE-1',
        protocol: 'VLESS',
        category: 'web_browsing',
        country_code: 'DE',
        country_name: 'Germany',
        flag: '🇩🇪',
        latency_ms: 54,
        health_score: 100,
        is_official: true,
        is_online: true,
        server_address: 'de.example.com',
        server_port: 443,
        uri: 'vless://1111@de.example.com:443#DE',
      },
    ],
  };
}

test('caches and restores last known configuration synchronously with token scope isolation', async () => {
  const storage = new MemoryStorage();
  const tokenA = 'sentra_alpha_token_12345';
  const tokenB = 'sentra_beta_token_67890';

  assert.notEqual(hashCacheScope(tokenA), hashCacheScope(tokenB));
  assert.equal(hashCacheScope(tokenA).includes('alpha'), false);

  const saved = saveCachedBootstrapSnapshot(tokenA, makeSampleBootstrap('alice'), storage);
  assert.ok(saved);
  assert.equal(saved.data.modes.some((m) => m.id === 'gaming'), true);

  const restoredA = loadCachedBootstrapSnapshot(tokenA, storage);
  assert.ok(restoredA);
  assert.equal(restoredA.data.user.username, 'alice');
  assert.equal(restoredA.data.outbounds.length, 1);
  assert.equal(restoredA.data.outbounds[0].name, 'Frankfurt Pro');

  // Different account token must NOT see Alice's cached configuration
  assert.equal(loadCachedBootstrapSnapshot(tokenB, storage), null);

  // Donations & active server selection cache
  const donations: DonatedOutboundRecord[] = [
    {
      id: 7,
      name: 'Community NL',
      protocol: 'HYSTERIA2',
      server_address: 'nl.example.com',
      server_port: 8443,
      country_code: 'NL',
      flag: '🇳🇱',
      latency_ms: 48,
      status: 'active',
      reward_days: 7,
      created_at: '2026-11-25T10:00:00Z',
    },
  ];
  saveCachedDonationsSnapshot(tokenA, donations, storage);
  const restoredDonations = loadCachedDonationsSnapshot(tokenA, storage);
  assert.equal(restoredDonations?.length, 1);
  assert.equal(restoredDonations?.[0].name, 'Community NL');

  const activeSel: ActiveServerSelection = {
    kind: 'server',
    id: 'node-1',
    name: 'Frankfurt Pro',
    protocol: 'VLESS',
    country_code: 'DE',
    country_name: 'Germany',
    flag: '🇩🇪',
    server_address: 'de.example.com',
    server_port: 443,
    latency_ms: 54,
    is_official: true,
  };
  saveCachedActiveServer(tokenA, activeSel, storage);
  assert.equal(loadCachedActiveServer(tokenA, storage)?.id, 'node-1');

  // Sing-box compiled config + ETag caching for 304 Not Modified & offline fallback
  saveCachedSingboxConfig(
    tokenA,
    'web_browsing',
    'DE',
    { outbounds: [{ type: 'vless', tag: 'DE-1' }] },
    'W/"abc1234567890def"',
    storage
  );
  const restoredSingbox = loadCachedSingboxConfig(tokenA, 'web_browsing', 'DE', storage);
  assert.ok(restoredSingbox);
  assert.equal(restoredSingbox.etag, 'W/"abc1234567890def"');
  assert.equal(loadCachedSingboxConfig(tokenB, 'web_browsing', 'DE', storage), null);
  assert.equal(loadCachedSingboxConfig(tokenA, 'gaming', 'DE', storage), null);

  // Logout clears cached config cleanly
  await clearOfflineConfigCache(tokenA, storage);
  assert.equal(loadCachedBootstrapSnapshot(tokenA, storage), null);
  assert.equal(loadCachedDonationsSnapshot(tokenA, storage), null);
  assert.equal(loadCachedActiveServer(tokenA, storage), null);
  assert.equal(loadCachedSingboxConfig(tokenA, 'web_browsing', 'DE', storage), null);
});

test('persists and merges unified offline fallback profile under sentra_cached_profile_v1', async () => {
  const storage = new MemoryStorage();
  const sampleBootstrap = makeSampleBootstrap('offline_tester');

  saveCachedProfileV1(
    {
      outbounds: sampleBootstrap.outbounds,
      lastWorkingEndpoint: 'https://pol.cyberservice.sbs',
    },
    storage
  );

  // Merge ISP profile and sing-box config without clobbering outbounds
  saveCachedProfileV1(
    {
      ispProfile: {
        id: 'irancell',
        nameEn: 'Irancell',
        nameFa: 'ایرانسل',
        type: 'mobile',
        asns: [44244],
        dpiCharacteristics: 'Aggressive TLS SNI DPI',
        tuning: {
          tlsFragment: true,
          fragmentLength: '10-30',
          fragmentInterval: '10-20',
          preferredProtocol: 'vless-reality',
          mux: false,
          mtu: 1280,
        },
        recommendedDns: ['radar_game', 'electro'],
      } as any,
      singboxConfig: {
        outbounds: [{ type: 'urltest', tag: 'Sentra Auto', interval: '3m', tolerance: 80 }],
      },
    },
    storage
  );

  assert.ok(storage.getItem(CACHED_PROFILE_STORAGE_KEY), 'Expected exact storage key sentra_cached_profile_v1');

  const restored = loadCachedProfileV1(storage);
  assert.ok(restored);
  assert.equal(restored.version, 1);
  assert.equal(restored.outbounds.length, 1);
  assert.equal(restored.outbounds[0].id, 'node-1');
  assert.equal(restored.ispProfile?.id, 'irancell');
  assert.equal(restored.lastWorkingEndpoint, 'https://pol.cyberservice.sbs');
  assert.ok(restored.singboxConfig);

  await clearOfflineConfigCache(null, storage);
  assert.equal(loadCachedProfileV1(storage), null);
});

