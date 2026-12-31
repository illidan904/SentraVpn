import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {
  CURATED_ANDROID_GAME_IDS,
  CURATED_GAME_IDS,
  CURATED_WINDOWS_GAME_IDS,
  getCuratedGamingCatalog,
  getGameIconPath,
} from '../data/gameProfiles.js';
import {
  buildAuthOnlyAntiSanctionSingboxConfig,
  buildPerGameWireguardSingboxConfig,
} from './hybridGamingConfig.js';
import {
  UNIFIED_GAMING_QUOTA_BYTES,
  UNIFIED_STATIC_QUOTA_BYTES,
  isUnifiedPaidTier,
  normalizePaidConnectionMode,
  resolveDualQuotaSummary,
} from './dualQuota.ts';
import { HOME_PING_SITES } from './sitePing.ts';

test('curated 22-game catalog has 12 Windows + 10 Android titles and bundled local SVG icons', () => {
  assert.equal(CURATED_WINDOWS_GAME_IDS.length, 12);
  assert.equal(CURATED_ANDROID_GAME_IDS.length, 10);
  assert.equal(CURATED_GAME_IDS.length, 22);

  const all = getCuratedGamingCatalog('all');
  const win = getCuratedGamingCatalog('windows');
  const android = getCuratedGamingCatalog('android');

  assert.equal(all.length, 22);
  assert.equal(win.length, 12);
  assert.equal(android.length, 10);

  const publicIconsDir = path.resolve(process.cwd(), 'public', 'game-icons');
  for (const game of all) {
    assert.ok(game.displayTitleFa.length > 0, `Missing Persian title for ${game.id}`);
    assert.equal(game.iconPath, `./game-icons/${game.id}.svg`);
    assert.equal(getGameIconPath(game.id), `./game-icons/${game.id}.svg`);
    assert.ok(
      fs.existsSync(path.join(publicIconsDir, `${game.id}.svg`)),
      `Missing bundled SVG icon file for ${game.id}`
    );
  }
});

test('Zero-Ping Auth-Only Anti-Sanction config routes only auth domains via anti-sanction DNS and keeps gameplay direct', () => {
  const cfg = buildAuthOnlyAntiSanctionSingboxConfig({
    antiSanctionDns: '10.202.10.10',
    secondaryDns: '1.1.1.1',
    authDomains: ['auth.riotgames.com', 'valorant.secure.dyn.riotcdn.net'],
    platform: 'desktop',
  });

  assert.equal(cfg.mode, 'auth_only_anti_sanction');
  assert.equal(cfg.route.final, 'direct');
  assert.equal(cfg.dns.final, 'dns-direct-fast');
  assert.deepEqual(cfg.dns.rules[0].domain_suffix, [
    'auth.riotgames.com',
    'valorant.secure.dyn.riotcdn.net',
  ]);
  assert.equal(cfg.dns.rules[0].server, 'dns-anti-sanction');
  assert.equal(cfg.outbounds.length, 1);
  assert.equal(cfg.outbounds[0].tag, 'direct');
});

test('Per-Game WireGuard config isolates only game process_name on Windows with MTU 1280 and route.final=direct', () => {
  const cfg = buildPerGameWireguardSingboxConfig({
    gamingOutbound: {
      type: 'wireguard',
      server: '198.51.100.20',
      server_port: 51820,
      peer_public_key: 'pubkey',
      private_key: 'privkey',
      local_address: ['10.7.0.2/32'],
    },
    primaryDns: '78.157.42.100',
    processNames: ['VALORANT-Win64-Shipping.exe', 'cs2.exe'],
    authDomains: ['auth.riotgames.com'],
    platform: 'desktop',
  });

  assert.equal(cfg.mode, 'per_game_wireguard');
  assert.equal(cfg.route.final, 'direct');
  assert.equal(cfg.inbounds[0].mtu, 1280);
  assert.equal(cfg.inbounds[0].endpoint_independent_nat, true);
  assert.equal(cfg.inbounds[0].udp_timeout, '5m');

  const procRule = cfg.route.rules.find((r) => Array.isArray(r.process_name));
  assert.ok(procRule, 'Expected process_name routing rule');
  assert.deepEqual(procRule.process_name, ['VALORANT-Win64-Shipping.exe', 'cs2.exe']);
  assert.equal(procRule.outbound, 'wg-gaming');
});

test('dual fair-usage quota summary enforces 50GB Static IP, 20GB Gaming WireGuard, 3-device cap, and legacy mode mapping', () => {
  assert.equal(isUnifiedPaidTier('sentra_unified'), true);
  assert.equal(isUnifiedPaidTier('pro'), true);
  assert.equal(isUnifiedPaidTier('free'), false);

  assert.equal(normalizePaidConnectionMode('web_browsing'), 'static_ip');
  assert.equal(normalizePaidConnectionMode('download'), 'static_ip');
  assert.equal(normalizePaidConnectionMode('gaming_wireguard'), 'gaming_wireguard');
  assert.equal(normalizePaidConnectionMode('gaming_dns'), 'gaming_dns');

  const summary = resolveDualQuotaSummary({
    tier: 'sentra_unified',
    plan_tier: 'sentra_unified',
    plan_display_name: 'اشتراک جامع سنترا',
    token: 'tok',
    status: 'active',
    upload_bytes: 0,
    download_bytes: 0,
    used_bytes: 5 * 1024 ** 3,
    used_static_bytes: 10 * 1024 ** 3,
    quota_static_bytes: UNIFIED_STATIC_QUOTA_BYTES,
    used_gaming_bytes: 4 * 1024 ** 3,
    quota_gaming_bytes: UNIFIED_GAMING_QUOTA_BYTES,
    traffic_limit_bytes: UNIFIED_STATIC_QUOTA_BYTES,
    remaining_bytes: 40 * 1024 ** 3,
    web_browsing_used_mb: 0,
    download_used_mb: 0,
    static_ip_used_mb: 0,
    active_devices_count: 2,
    max_concurrent_devices: 5,
    remaining_days: 28,
    expires_at: '2027-01-28T00:00:00Z',
  });

  assert.equal(summary.staticPct, 20);
  assert.equal(summary.gamingPct, 20);
  assert.equal(summary.maxDevices, 3);
  assert.equal(summary.activeDevices, 2);
  assert.deepEqual(
    HOME_PING_SITES.map((s) => s.id),
    ['gemini', 'tradingview', 'binance', 'bybit', 'chatgpt']
  );
});
