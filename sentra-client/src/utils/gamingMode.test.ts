import assert from 'node:assert/strict';
import test from 'node:test';
import gamingDnsDefault, {
  GAMING_DNS_COUNTS,
  GAMING_DNS_PROVIDERS,
  addCustomGamingDns,
  isValidDnsIpv4,
  isValidDnsIpv6,
  loadCustomGamingDns,
  removeCustomGamingDns,
} from '../data/gamingDns';
import { getGameProfileById } from '../data/gameProfiles';
import {
  analyzeGamingConnection,
  classifySinkholeIpv4,
  detectIpv6Support,
  probeDualHopLatency,
  resolveEffectiveSecondaryDns,
} from '../services/gamingAnalyzer';
import { buildHybridGamingSingboxConfig } from './hybridGamingConfig';
import { validateSingbox114Config } from './singboxConfig';
import {
  IRAN_ISP_PROFILES,
  applyIspTuningToSingboxConfig,
  matchIranIsp,
  resolveCanonicalGamingDnsId,
} from '../../../shared/iranIsps';

function createMemoryLocalStorage() {
  const store = new Map<string, string>();
  return {
    getItem: (k: string) => (store.has(k) ? store.get(k)! : null),
    setItem: (k: string, v: string) => {
      store.set(k, String(v));
    },
    removeItem: (k: string) => {
      store.delete(k);
    },
  };
}

test('60-provider Gaming DNS registry covers PacketRaft (11), ExitLag (13), and DNS Jumper (36) without duplicates', () => {
  assert.strictEqual(gamingDnsDefault, GAMING_DNS_PROVIDERS);
  assert.equal(GAMING_DNS_PROVIDERS.length, 60);
  assert.equal(GAMING_DNS_COUNTS.antiSanction, 11);
  assert.equal(GAMING_DNS_COUNTS.gamingPro, 13);
  assert.equal(GAMING_DNS_COUNTS.dnsJumperAll, 36);

  const ids = new Set<string>();
  const primaries = new Set<string>();
  for (const p of GAMING_DNS_PROVIDERS) {
    assert.ok(!ids.has(p.id), `Duplicate provider id: ${p.id}`);
    assert.ok(!primaries.has(p.primary), `Duplicate primary DNS: ${p.primary}`);
    assert.ok(isValidDnsIpv4(p.primary), `Invalid primary IPv4: ${p.primary}`);
    ids.add(p.id);
    primaries.add(p.primary);
  }
});

test('custom Gaming DNS CRUD validates IPv4s, rejects duplicates/loopback, and persists to localStorage', () => {
  const prevStorage = (globalThis as Record<string, unknown>).localStorage;
  (globalThis as Record<string, unknown>).localStorage = createMemoryLocalStorage();

  try {
    assert.equal(isValidDnsIpv4('127.0.0.1'), false);
    assert.equal(isValidDnsIpv4('0.0.0.0'), false);
    assert.equal(isValidDnsIpv4('999.1.1.1'), false);
    assert.equal(isValidDnsIpv4('9.9.9.11'), true);

    const bad = addCustomGamingDns({ name: 'Bad', primary: '127.0.0.1' });
    assert.equal(bad.ok, false);

    const dup = addCustomGamingDns({ name: 'Dup', primary: '1.1.1.1' });
    assert.equal(dup.ok, false);

    const added = addCustomGamingDns({
      name: 'My Gaming Resolver',
      primary: '45.90.28.10',
      secondary: '45.90.30.10',
    });
    assert.equal(added.ok, true);
    if (added.ok) {
      assert.equal(loadCustomGamingDns().length, 1);
      const afterRemove = removeCustomGamingDns(added.provider.id);
      assert.equal(afterRemove.length, 0);
    }
  } finally {
    (globalThis as Record<string, unknown>).localStorage = prevStorage;
  }
});

test('analyzeGamingConnection bounds concurrency, detects sinkholes, and resolves #1 + #2 fallback', async () => {
  assert.equal(classifySinkholeIpv4('10.10.34.35'), 'sinkhole_10_10_34');
  assert.equal(classifySinkholeIpv4('127.0.0.1'), 'sinkhole_loopback');
  assert.equal(classifySinkholeIpv4('104.18.32.1'), null);

  let inFlight = 0;
  let maxInFlight = 0;
  const game = getGameProfileById('valorant');
  const subset = GAMING_DNS_PROVIDERS.slice(0, 20);

  const run = await analyzeGamingConnection(game, subset, {
    concurrency: 15,
    prober: async (provider) => {
      inFlight += 1;
      maxInFlight = Math.max(maxInFlight, inFlight);
      await new Promise((r) => setTimeout(r, 8));
      inFlight -= 1;

      if (provider.id === 'radar_game') {
        return {
          provider,
          dnsLatencyMs: 12,
          resolvedIps: ['162.249.72.1'],
          isPoisoned: false,
          blockReason: null,
          gamePingMs: 42,
          jitterMs: 3,
          packetLossPct: 0,
          samplesMs: [40, 44, 41, 43],
          sanctionStatus: 'passed',
        };
      }
      if (provider.id === 'electro') {
        return {
          provider,
          dnsLatencyMs: 18,
          resolvedIps: ['162.249.72.2'],
          isPoisoned: false,
          blockReason: null,
          gamePingMs: 58,
          jitterMs: 4,
          packetLossPct: 0,
          samplesMs: [55, 60, 58, 59],
          sanctionStatus: 'passed',
        };
      }
      return {
        provider,
        dnsLatencyMs: 25,
        resolvedIps: ['10.10.34.35'],
        isPoisoned: true,
        blockReason: 'sinkhole_10_10_34',
        gamePingMs: null,
        jitterMs: null,
        packetLossPct: 100,
        samplesMs: [],
        sanctionStatus: 'blocked',
      };
    },
  });

  assert.ok(maxInFlight <= 15 && maxInFlight >= 2);
  assert.equal(run.bestProvider?.provider.id, 'radar_game');
  assert.equal(run.fallbackSecondaryProvider?.provider.id, 'electro');

  const secondary = resolveEffectiveSecondaryDns(run.bestProvider.provider, run.sortedResults);
  assert.equal(secondary.isAutoFallback, true);
  assert.equal(secondary.secondaryDns, '78.157.42.100');
});

test('Iranian ISP Intelligence registry covers 10 operators, matches ASNs accurately, and tunes sing-box configs cleanly', () => {
  assert.equal(IRAN_ISP_PROFILES.length, 10);

  // Shatel Mobile (34369) vs Shatel Fixed (31549) distinction
  const shatelMobile = matchIranIsp({ asn: 34369, asOrganization: 'Shatel Mobile' });
  assert.equal(shatelMobile.profile?.id, 'shatel-mobile');
  assert.equal(shatelMobile.matchedBy, 'asn');
  assert.equal(shatelMobile.profile?.tuning.tlsFragment, false);

  const shatelFixed = matchIranIsp({ asn: 31549, asOrganization: 'Aria Shatel' });
  assert.equal(shatelFixed.profile?.id, 'shatel');
  assert.equal(shatelFixed.matchedBy, 'asn');

  const mci = matchIranIsp({ asn: 197207 });
  assert.equal(mci.profile?.id, 'mci');
  assert.equal(mci.profile?.tuning.tlsFragment, true);
  assert.equal(resolveCanonicalGamingDnsId(mci.profile!.recommendedDns[0]), 'shelter');

  const sampleSingbox: Record<string, unknown> = {
    log: { level: 'warn' },
    dns: { servers: [{ type: 'local', tag: 'dns-direct' }], final: 'dns-direct' },
    outbounds: [
      { type: 'urltest', tag: 'Sentra Auto', outbounds: ['node-hy2', 'node-ws', 'node-reality'] },
      { type: 'hysteria2', tag: 'node-hy2', server: '1.2.3.4', server_port: 443, tls: { enabled: true } },
      {
        type: 'vless',
        tag: 'node-ws',
        server: '1.2.3.5',
        server_port: 443,
        transport: { type: 'ws' },
        tls: { enabled: true, fragment: true },
      },
      {
        type: 'vless',
        tag: 'node-reality',
        server: '1.2.3.6',
        server_port: 443,
        tls: { enabled: true, reality: { enabled: true } },
      },
      { type: 'direct', tag: 'direct' },
    ],
    route: { final: 'Sentra Auto' },
  };

  const mciTuned = applyIspTuningToSingboxConfig(sampleSingbox, mci.profile);
  const mciUrltest = (mciTuned.outbounds as any[]).find((o) => o.tag === 'Sentra Auto');
  assert.deepEqual(mciUrltest.outbounds, ['node-reality', 'node-ws', 'node-hy2']);
  const mciReality = (mciTuned.outbounds as any[]).find((o) => o.tag === 'node-reality');
  assert.equal(mciReality.tls.fragment, true);
  assert.equal(mciReality.tcp_keep_alive, '10m');

  const shatelTuned = applyIspTuningToSingboxConfig(sampleSingbox, shatelFixed.profile);
  const shatelWs = (shatelTuned.outbounds as any[]).find((o) => o.tag === 'node-ws');
  assert.equal('fragment' in shatelWs.tls, false);
  const shatelUrltest = (shatelTuned.outbounds as any[]).find((o) => o.tag === 'Sentra Auto');
  assert.deepEqual(shatelUrltest.outbounds, ['node-reality', 'node-hy2', 'node-ws']);

  // Hybrid Gaming Mode sing-box 1.14+ schema verification
  const hybrid = buildHybridGamingSingboxConfig({
    primaryDns: '10.202.10.10',
    secondaryDns: '78.157.42.100',
    gameProfile: getGameProfileById('valorant'),
    outbounds: [
      { id: 'n1', tag: 'DE #1', server_address: '95.1.2.3', server_port: 443, is_online: true },
    ],
    ispProfile: mci.profile,
  });

  assert.equal(hybrid.valid, true, hybrid.errors.join('; '));
  const route = hybrid.config.route as Record<string, any>;
  assert.equal(route.final, 'direct');
  assert.ok(Array.isArray(route.rule_set));
  assert.equal(route.rule_set[0].tag, 'geosite-category-ads-all');
  const discordRule = route.rules.find(
    (r: any) => Array.isArray(r.domain_suffix) && r.domain_suffix.includes('discord.com')
  );
  assert.equal(discordRule.outbound, 'proxy-auto');
  const udpRule = route.rules.find((r: any) => r.network === 'udp');
  assert.equal(udpRule.outbound, 'direct');
  const rawJson = JSON.stringify(hybrid.config);
  assert.equal(rawJson.includes('"geosite":'), false);

  const recheck = validateSingbox114Config(hybrid.config, { ispProfile: mci.profile });
  assert.equal(recheck.valid, true);
});

test('IPv6 Gaming DNS pairs, detectIpv6Support, probeDualHopLatency, and Hybrid hysteresis/IPv6/Iran-bypass work cleanly', async () => {
  // 1. IPv6 DNS metadata validation across the 60-provider database
  assert.ok(GAMING_DNS_COUNTS.ipv6Supported >= 20, 'Expected >= 20 IPv6-capable DNS providers');
  assert.equal(isValidDnsIpv6('2606:4700:4700::1111'), true);
  assert.equal(isValidDnsIpv6('::1'), false);
  assert.equal(isValidDnsIpv6('1.1.1.1'), false);

  for (const p of GAMING_DNS_PROVIDERS) {
    if (p.ipv6Primary) {
      assert.ok(isValidDnsIpv6(p.ipv6Primary), `Invalid ipv6Primary on ${p.id}: ${p.ipv6Primary}`);
    }
    if (p.ipv6Secondary) {
      assert.ok(isValidDnsIpv6(p.ipv6Secondary), `Invalid ipv6Secondary on ${p.id}: ${p.ipv6Secondary}`);
    }
  }

  // 2. detectIpv6Support: direct ipv6_edge success, doh_aaaa fallback, and offline failure
  const directV6 = await detectIpv6Support({
    fetchImpl: async (url) => {
      if (String(url).includes('2606:4700:4700::1111')) {
        return new Response('ip=2001:4860:4860::8888\n', { status: 200 });
      }
      throw new Error('unexpected');
    },
  });
  assert.equal(directV6.supported, true);
  assert.equal(directV6.source, 'ipv6_edge');

  const dohV6 = await detectIpv6Support({
    fetchImpl: async (url) => {
      if (String(url).includes('2606:4700:4700::1111')) {
        throw new Error('network unreachable');
      }
      return new Response(
        JSON.stringify({ Answer: [{ type: 28, data: '2606:4700:4700::1111' }] }),
        { status: 200 }
      );
    },
  });
  assert.equal(dohV6.supported, true);
  assert.equal(dohV6.source, 'doh_aaaa');

  const noV6 = await detectIpv6Support({
    fetchImpl: async () => {
      throw new Error('offline');
    },
  });
  assert.equal(noV6.supported, false);
  assert.equal(noV6.source, 'none');

  // 3. probeDualHopLatency classification (healthy, local ISP spike, game server lag, offline)
  const game = getGameProfileById('valorant');
  const isLocalProbe = (url: string) =>
    url.includes('/api/v1/health') || url.includes('1.1.1.1');

  const healthyHop = await probeDualHopLatency(game, {
    probeUrlFn: async (url) => (isLocalProbe(String(url)) ? 22 : 68),
  });
  assert.equal(healthyHop.localEdgeMs, 22);
  assert.equal(healthyHop.gameEndpointMs, 68);
  assert.equal(healthyHop.deltaMs, 46);
  assert.equal(healthyHop.bottleneck, 'healthy');

  const ispSpike = await probeDualHopLatency(game, {
    probeUrlFn: async (url) => (isLocalProbe(String(url)) ? 165 : 190),
  });
  assert.equal(ispSpike.bottleneck, 'local');

  const gameLag = await probeDualHopLatency(game, {
    probeUrlFn: async (url) => (isLocalProbe(String(url)) ? 35 : 215),
  });
  assert.equal(gameLag.bottleneck, 'game');

  const offlineHop = await probeDualHopLatency(game, {
    probeUrlFn: async () => null,
  });
  assert.equal(offlineHop.bottleneck, 'offline');

  // 4. Hybrid Gaming Mode includes urltest hysteresis, optional IPv6 DNS server, and geoip-ir remote rule_set
  const mci = matchIranIsp({ asn: 197207 });
  const hybridV6 = buildHybridGamingSingboxConfig({
    primaryDns: '1.1.1.1',
    secondaryDns: '1.0.0.1',
    ipv6Primary: '2606:4700:4700::1111',
    bypassIranSites: true,
    gameProfile: game,
    outbounds: [
      { id: 'n1', tag: 'DE #1', server_address: '95.1.2.3', server_port: 443, is_online: true },
    ],
    ispProfile: mci.profile,
  });

  assert.equal(hybridV6.valid, true, hybridV6.errors.join('; '));
  const outbounds = hybridV6.config.outbounds as Array<Record<string, any>>;
  const proxyAuto = outbounds.find((o) => o.tag === 'proxy-auto');
  assert.equal(proxyAuto.type, 'urltest');
  assert.equal(proxyAuto.interval, '3m');
  assert.equal(proxyAuto.tolerance, 80);
  assert.equal(proxyAuto.interrupt_exist_connections, false);

  const dnsServers = (hybridV6.config.dns as Record<string, any>).servers as Array<Record<string, any>>;
  const v6Dns = dnsServers.find((s) => s.tag === 'dns-gaming-ipv6');
  assert.ok(v6Dns, 'Expected dns-gaming-ipv6 server when ipv6Primary is supplied');
  assert.equal(v6Dns.server, '2606:4700:4700::1111');

  const route = hybridV6.config.route as Record<string, any>;
  const iranRuleSet = (route.rule_set as Array<Record<string, any>>).find((rs) => rs.tag === 'geoip-ir');
  assert.ok(iranRuleSet, 'Expected geoip-ir remote binary rule_set when bypassIranSites is enabled');
  assert.equal(iranRuleSet.type, 'remote');
  assert.equal(iranRuleSet.format, 'binary');
});

