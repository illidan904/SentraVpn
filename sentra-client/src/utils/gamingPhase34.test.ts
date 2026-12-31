import assert from 'node:assert/strict';
import test from 'node:test';
import { buildPerGameWireguardSingboxConfig } from './hybridGamingConfig.js';
import {
  formatControlPlaneSourceBadge,
  formatFallbackTransitionText,
} from '../services/gamingEngineApi.ts';

test('buildPerGameWireguardSingboxConfig respects perGameTunnel toggle and clamped customMtu', () => {
  const wgOutbound = {
    type: 'wireguard',
    server: '162.159.192.1',
    server_port: 2408,
    private_key: 'test-key',
    peer_public_key: 'test-peer',
    local_address: ['172.16.0.2/32'],
  };

  // Per-game isolation ON with discovered PPPoE MTU 1412
  const isolated = buildPerGameWireguardSingboxConfig({
    gamingOutbound: wgOutbound,
    primaryDns: '10.202.10.10',
    processNames: ['VALORANT-Win64-Shipping.exe', 'RiotClientServices.exe'],
    authDomains: ['auth.riotgames.com'],
    platform: 'desktop',
    perGameTunnel: true,
    customMtu: 1412,
  });
  assert.equal(isolated.route.final, 'direct');
  assert.equal((isolated.outbounds[0] as Record<string, unknown>).mtu, 1412);
  assert.equal((isolated.inbounds[0] as Record<string, unknown>).mtu, 1412);
  assert.ok(
    isolated.route.rules.some(
      (r: Record<string, unknown>) =>
        Array.isArray(r.process_name) && r.process_name.includes('VALORANT-Win64-Shipping.exe')
    )
  );

  // Per-game isolation OFF routes full gaming TUN and clamps out-of-range MTU safely
  const fullTunnel = buildPerGameWireguardSingboxConfig({
    gamingOutbound: wgOutbound,
    primaryDns: '10.202.10.10',
    processNames: ['cs2.exe'],
    authDomains: ['api.steampowered.com'],
    platform: 'desktop',
    perGameTunnel: false,
    customMtu: 1600,
  });
  assert.equal(fullTunnel.route.final, 'wg-gaming');
  assert.equal((fullTunnel.outbounds[0] as Record<string, unknown>).mtu, 1420);
  assert.equal((fullTunnel.inbounds[0] as Record<string, unknown>).mtu, 1420);
});

test('formatFallbackTransitionText formats Tier 2 -> Tier 3 -> Tier 4 transitions calmly', () => {
  const faText = formatFallbackTransitionText(
    { to_tier: 'resilient_udp', message_fa: '' },
    'fa'
  );
  assert.ok(faText.includes('اختلال UDP'));
  assert.ok(faText.includes('Hysteria2'));

  const enText = formatFallbackTransitionText(
    { to_tier: 'tcp_reality_rescue', message_fa: '' },
    'en'
  );
  assert.ok(enText.includes('TCP Reality Rescue'));
});

test('formatControlPlaneSourceBadge hides primary and formats blackout mirrors cleanly', () => {
  assert.equal(
    formatControlPlaneSourceBadge(
      { source: 'primary', active_url: 'https://pol.cyberservice.sbs', is_fallback: false },
      'fa'
    ),
    null
  );

  const jsd = formatControlPlaneSourceBadge(
    { source: 'jsdelivr_mirror', active_url: 'https://cdn.jsdelivr.net/...', is_fallback: true },
    'fa'
  );
  assert.ok(jsd && jsd.includes('jsDelivr'));

  const bridge = formatControlPlaneSourceBadge(
    { source: 'sentra_bridge', active_url: 'sentra-bridge://v1/abc', is_fallback: true },
    'fa'
  );
  assert.ok(bridge && bridge.includes('Sentra Bridge'));
});
