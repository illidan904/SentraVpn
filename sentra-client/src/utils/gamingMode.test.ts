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
import {
  CATALOG_GAMES,
  GAME_PROFILES,
  GAME_SERVER_REGIONS,
  detectGamingPlatform,
  getCatalogGamesForPlatform,
  getDefaultGameIdForPlatform,
  getGameProfileById,
  getGameProfilesForPlatform,
  getOptimizationBadgeInfo,
} from '../data/gameProfiles';
import {
  analyzeGamingConnection,
  buildGameAwareDnsCandidatePool,
  classifySinkholeIpv4,
  detectIpv6Support,
  probeDualHopLatency,
  probeGameServerRegions,
  resolveEffectiveSecondaryDns,
  runAdaptiveConnectionProbe,
} from '../services/gamingAnalyzer';
import {
  buildDnsOnlyGamingSingboxConfig,
  buildHybridGamingSingboxConfig,
} from './hybridGamingConfig';
import { validateSingbox114Config } from './singboxConfig';
import {
  GAMING_DNS_PLAN_PRICE_TOMAN,
  GAMING_TRIAL_DURATION_SECONDS,
  buildWireguardConfText,
  computePingSparklineStats,
  evaluateClientGamingAccess,
  formatTrialCountdown,
  rankWireguardGamingNodes,
  resolveCarrierWgMtu,
} from './wireguardGamingConfig';
import { buildQrSvgPath, generateQrMatrix } from './qrSvg';
import {
  IRAN_ISP_PROFILES,
  applyIspTuningToSingboxConfig,
  getIranIspById,
  matchIranIsp,
  resolveCanonicalGamingDnsId,
  resolveIranIspOrAdaptive,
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

test('Iranian ISP Intelligence registry covers 20 operators, matches ASNs + adaptive_unknown fallback, and tunes sing-box configs cleanly', async () => {
  assert.equal(IRAN_ISP_PROFILES.length, 20);
  assert.ok(CATALOG_GAMES.length >= 20, 'Expected >= 20 multiplayer game titles in catalog');

  // Shatel Mobile (34369) vs Shatel Fixed (31549) distinction
  const shatelMobile = matchIranIsp({ asn: 34369, asOrganization: 'Shatel Mobile' });
  assert.equal(shatelMobile.profile?.id, 'shatel-mobile');
  assert.equal(shatelMobile.matchedBy, 'asn');
  assert.equal(shatelMobile.profile?.tuning.tlsFragment, false);

  const shatelFixed = matchIranIsp({ asn: 31549, asOrganization: 'Aria Shatel' });
  assert.equal(shatelFixed.profile?.id, 'shatel');
  assert.equal(shatelFixed.matchedBy, 'asn');

  // New major Iranian ISPs
  assert.equal(matchIranIsp({ asn: 25124 }).profile?.id, 'hiweb');
  assert.equal(matchIranIsp({ asn: 202468 }).profile?.id, 'zitel');
  assert.equal(matchIranIsp({ asn: 48159 }).profile?.id, 'pishgaman');
  assert.equal(matchIranIsp({ asn: 50530 }).profile?.id, 'fdc');

  // Unknown ASN -> adaptive_unknown fallback with MTU 1360
  const adaptive = resolveIranIspOrAdaptive({ asn: 64512, asOrganization: 'Local Fiber', country: 'IR' });
  assert.equal(adaptive.isAdaptiveFallback, true);
  assert.equal(adaptive.profile.id, 'adaptive_unknown');
  assert.equal(adaptive.profile.tuning.mtu, 1360);

  // Adaptive connection probe picks TLS fragment when high latency/timeouts detected
  const adaptiveProbe = await runAdaptiveConnectionProbe({
    baseProfile: adaptive.profile,
    probeUrlFn: async () => 340,
  });
  assert.equal(adaptiveProbe.profile.tuning.mtu, 1360);
  assert.equal(adaptiveProbe.tlsFragmentRecommended, true);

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

test('Gaming access tiers enforce 24h Free Trial, 80,000 Toman Gaming DNS plan, and Pro unlimited access', () => {
  const now = 1_750_000_000;

  // 1. Free user before starting trial
  const unstarted = evaluateClientGamingAccess(
    { plan_tier: 'free', gaming_trial_started_at: null, gaming_dns_expires_at: null },
    now
  );
  assert.equal(unstarted.allowed, true);
  assert.equal(unstarted.accessSource, 'free_trial_unstarted');
  assert.equal(unstarted.trialRemainingSeconds, GAMING_TRIAL_DURATION_SECONDS);

  // 2. Free user 2h into 24h trial -> 22h remaining
  const activeTrial = evaluateClientGamingAccess(
    { plan_tier: 'free', gaming_trial_started_at: now - 7200, gaming_dns_expires_at: null },
    now
  );
  assert.equal(activeTrial.allowed, true);
  assert.equal(activeTrial.isTrialActive, true);
  assert.equal(activeTrial.trialRemainingSeconds, GAMING_TRIAL_DURATION_SECONDS - 7200);
  assert.equal(formatTrialCountdown(activeTrial.trialRemainingSeconds, 'en'), '22h 00m');
  assert.ok(formatTrialCountdown(activeTrial.trialRemainingSeconds, 'fa').includes('22 ساعت'));

  // 3. Free user past 24h -> locked with 80,000 Toman upgrade prompt
  const expired = evaluateClientGamingAccess(
    { plan_tier: 'free', gaming_trial_started_at: now - 90000, gaming_dns_expires_at: null },
    now
  );
  assert.equal(expired.allowed, false);
  assert.equal(expired.isTrialExpired, true);
  assert.equal(expired.priceToman, GAMING_DNS_PLAN_PRICE_TOMAN);
  assert.equal(expired.priceToman, 80000);

  // 4. Standalone 80,000 Toman Gaming DNS plan active even after trial expired
  const paidGamingDns = evaluateClientGamingAccess(
    {
      plan_tier: 'free',
      plan_type: 'gaming_dns',
      gaming_trial_started_at: now - 200000,
      gaming_dns_expires_at: now + 30 * 86400,
    },
    now
  );
  assert.equal(paidGamingDns.allowed, true);
  assert.equal(paidGamingDns.accessSource, 'gaming_dns');
  assert.equal(paidGamingDns.isPaidGamingDns, true);
  assert.equal(paidGamingDns.isProOrFlow, false);

  // 5. Pro plan always unlimited
  const pro = evaluateClientGamingAccess(
    { plan_tier: 'pro', status: 'active', expires_at: new Date((now + 86400) * 1000).toISOString() },
    now
  );
  assert.equal(pro.allowed, true);
  assert.equal(pro.isProOrFlow, true);
});

test('Game profiles include exact processNames, region endpoints, Desktop process_name routing, and carrier WG MTU (1280/1380)', async () => {
  // Verify exact requested executables exist across profiles
  const allProcessNames = new Set(GAME_PROFILES.flatMap((g) => g.processNames || []));
  for (const exe of [
    'VALORANT-Win64-Shipping.exe',
    'cs2.exe',
    'cod.exe',
    'FortniteClient-Win64-Shipping.exe',
    'FC24.exe',
    'FC25.exe',
    'dota2.exe',
    'TslGame.exe',
  ]) {
    assert.ok(allProcessNames.has(exe), `Expected process name ${exe} in GAME_PROFILES`);
  }

  assert.deepEqual(
    GAME_SERVER_REGIONS.map((r) => r.id),
    ['auto', 'BH', 'AE', 'DE', 'TR']
  );

  // Desktop hybrid gaming config emits process_name rules; Android omits them
  const valorant = getGameProfileById('valorant');
  const desktopHybrid = buildHybridGamingSingboxConfig({
    primaryDns: '10.202.10.10',
    gameProfile: valorant,
    outbounds: [{ id: 'n1', tag: 'DE1', server_address: '95.1.2.3', server_port: 443, is_online: true }],
    platform: 'desktop',
  });
  assert.equal(desktopHybrid.valid, true, desktopHybrid.errors.join('; '));
  const desktopRules = (desktopHybrid.config.route as Record<string, any>).rules as Array<Record<string, any>>;
  const gameProcRule = desktopRules.find(
    (r) => Array.isArray(r.process_name) && r.process_name.includes('VALORANT-Win64-Shipping.exe')
  );
  assert.ok(gameProcRule, 'Expected Desktop process_name rule for Valorant executable');
  assert.equal(gameProcRule.outbound, 'direct');

  const launcherProcRule = desktopRules.find(
    (r) => Array.isArray(r.process_name) && r.process_name.includes('Discord.exe')
  );
  assert.ok(launcherProcRule, 'Expected Desktop process_name rule for Discord.exe');
  assert.equal(launcherProcRule.outbound, 'proxy-auto');

  const androidHybrid = buildHybridGamingSingboxConfig({
    primaryDns: '10.202.10.10',
    gameProfile: valorant,
    outbounds: [{ id: 'n1', tag: 'DE1', server_address: '95.1.2.3', server_port: 443, is_online: true }],
    platform: 'android',
  });
  assert.equal(androidHybrid.valid, true, androidHybrid.errors.join('; '));
  const androidRules = (androidHybrid.config.route as Record<string, any>).rules as Array<Record<string, any>>;
  assert.equal(
    androidRules.some((r) => 'process_name' in r),
    false,
    'Android sing-box config must omit process_name rules'
  );

  // Carrier WireGuard MTU tuning: 1280 for Iranian mobile/wireless, 1380 for fixed broadband
  const mci = matchIranIsp({ asn: 197207 }).profile;
  const irancell = matchIranIsp({ asn: 44244 }).profile;
  const mobinnet = matchIranIsp({ asn: 50810 }).profile;
  const shatel = matchIranIsp({ asn: 31549 }).profile;
  const tci = matchIranIsp({ asn: 58224 }).profile;

  assert.equal(resolveCarrierWgMtu(1360, mci), 1280);
  assert.equal(resolveCarrierWgMtu(1360, irancell), 1280);
  assert.equal(resolveCarrierWgMtu(1360, mobinnet), 1280);
  assert.equal(resolveCarrierWgMtu(1320, shatel), 1380);
  assert.equal(resolveCarrierWgMtu(1280, tci), 1380);

  // Regional RTT probe + WireGuard targetRegion prioritization
  const regionProbe = await probeGameServerRegions(valorant, {
    probeUrlFn: async (url) => {
      if (url.includes('me-south-1')) return 44; // BH
      if (url.includes('me-central-1')) return 38; // AE
      if (url.includes('eu-central-1')) return 92; // DE
      return 64; // TR
    },
  });
  assert.equal(regionProbe.bestRegion, 'AE');
  assert.equal(regionProbe.bestPingMs, 38);

  const sampleNodes = [
    {
      id: 1,
      name: 'WG Dubai Gaming',
      region: 'AE',
      endpoint: '185.10.20.30:51820',
      public_key: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=',
      private_key_or_template: 'BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=',
      allowed_ips: '0.0.0.0/0, ::/0',
      mtu: 1320,
      supported_games: ['valorant', 'cs2'],
    },
    {
      id: 2,
      name: 'WG Frankfurt Gaming',
      region: 'DE',
      endpoint: '185.10.20.31:51820',
      public_key: 'CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=',
      private_key_or_template: 'DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD=',
      allowed_ips: '0.0.0.0/0, ::/0',
      mtu: 1320,
      supported_games: ['valorant', 'cs2'],
    },
  ];
  const probeMap = new Map([
    [1, { latencyMs: 55, jitterMs: 4, packetLossPct: 0, reachable: true }],
    [2, { latencyMs: 78, jitterMs: 3, packetLossPct: 0, reachable: true }],
  ]);

  const rankedDe = rankWireguardGamingNodes(sampleNodes, probeMap, {
    gameId: 'valorant',
    targetRegion: 'DE',
    ispProfile: shatel,
  });
  assert.equal(rankedDe[0].node.region, 'DE');
  assert.equal(rankedDe[0].recommendedMtu, 1380);

  // .conf export + pure local QR SVG generation
  const confText = buildWireguardConfText(sampleNodes[0], {
    ispProfile: mci,
    primaryDns: '10.202.10.10',
  });
  assert.ok(confText.includes('MTU = 1280'));
  assert.ok(confText.includes('DNS = 10.202.10.10'));
  const qr = generateQrMatrix(confText);
  assert.ok(qr.size >= 21);
  const svg = buildQrSvgPath(qr, 2);
  assert.ok(svg.pathD.length > 100);

  // 15-sample ping & packet loss sparkline statistics
  const spark = computePingSparklineStats([
    42, 46, 44, null, 50, 48, 44, 46, 52, 48, 44, 46, 48, 50, 46, 44, 48,
  ]);
  assert.equal(spark.samples.length, 15);
  assert.equal(spark.packetLossPct, Math.round((1 / 15) * 100));
  assert.ok(typeof spark.avgMs === 'number' && spark.avgMs >= 44 && spark.avgMs <= 50);
  assert.ok(typeof spark.jitterMs === 'number' && spark.jitterMs >= 0);
  assert.ok(spark.polyline.split(' ').length === 14);
});

test('Android platform filtering returns only mobile games (PUBG Mobile & COD Mobile first) and excludes PC-only titles', () => {
  assert.equal(
    detectGamingPlatform('Mozilla/5.0 (Linux; Android 15; SM-A546E) AppleWebKit/537.36'),
    'android'
  );
  assert.equal(
    detectGamingPlatform('Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'),
    'desktop'
  );
  assert.equal(getDefaultGameIdForPlatform('android'), 'pubg_mobile');
  assert.equal(getDefaultGameIdForPlatform('desktop'), 'valorant');

  const androidGames = getCatalogGamesForPlatform('android');
  const androidIds = androidGames.map((g) => g.id);

  // PUBG Mobile and Call of Duty: Mobile MUST appear at the top on Android
  assert.equal(androidIds[0], 'pubg_mobile');
  assert.equal(androidIds[1], 'cod_mobile');

  const expectedMobileAntiSanction = [
    'pubg_mobile',
    'cod_mobile',
    'brawl_stars',
    'clash_of_clans',
    'clash_royale',
    'wild_rift',
    'tft_mobile',
    'eafc_mobile',
    'warzone_mobile',
  ];
  const expectedMobileDnsBoost = [
    'free_fire',
    'mlbb',
    'efootball_mobile',
    'genshin_mobile',
    'minecraft_bedrock',
    'arena_breakout',
    'roblox_mobile',
    'stumble_guys',
    'eight_ball_pool',
  ];

  for (const id of expectedMobileAntiSanction) {
    const profile = androidGames.find((g) => g.id === id);
    assert.ok(profile, `Expected mobile anti-sanction game ${id} on Android`);
    assert.equal(profile.optimizationType, 'anti_sanction_dns');
    assert.ok(profile.platforms.includes('android'));
    assert.ok(profile.testDomains.length >= 2);
    assert.ok(profile.regionEndpoints.BH && profile.regionEndpoints.DE);
  }

  for (const id of expectedMobileDnsBoost) {
    const profile = androidGames.find((g) => g.id === id);
    assert.ok(profile, `Expected mobile DNS-ping-boost game ${id} on Android`);
    assert.equal(profile.optimizationType, 'dns_ping_boost');
    assert.ok(profile.platforms.includes('android'));
    assert.ok(profile.testDomains.length >= 2);
    assert.ok(profile.regionEndpoints.BH && profile.regionEndpoints.DE);
  }

  // PC-only titles MUST NOT appear in Android game catalog
  for (const pcOnlyId of ['valorant', 'cs2', 'dota2', 'tarkov', 'rust', 'warzone', 'wow', 'poe2']) {
    assert.ok(!androidIds.includes(pcOnlyId), `PC-only game ${pcOnlyId} must be excluded on Android`);
  }

  // Desktop platform filtering preserves PC games and excludes Android-only titles
  const desktopGames = getCatalogGamesForPlatform('desktop');
  const desktopIds = desktopGames.map((g) => g.id);
  for (const pcId of ['valorant', 'cs2', 'dota2', 'fortnite', 'warzone', 'eafc', 'tarkov', 'rust']) {
    assert.ok(desktopIds.includes(pcId), `Desktop catalog must retain PC title ${pcId}`);
  }
  for (const mobileOnlyId of ['pubg_mobile', 'cod_mobile', 'free_fire', 'mlbb', 'eight_ball_pool']) {
    assert.ok(
      !desktopIds.includes(mobileOnlyId),
      `Mobile-only game ${mobileOnlyId} should not clutter Desktop catalog`
    );
  }

  // Universal meta profile supports both platforms when includeMeta is true
  const androidWithMeta = getGameProfilesForPlatform('android', { includeMeta: true });
  assert.ok(androidWithMeta.some((g) => g.id === 'all'));

  // Every recommendedDnsId across all profiles must resolve to a real provider in GAMING_DNS_PROVIDERS
  const validDnsIds = new Set(GAMING_DNS_PROVIDERS.map((p) => p.id));
  for (const profile of GAME_PROFILES) {
    assert.ok(Array.isArray(profile.platforms) && profile.platforms.length >= 1);
    assert.ok(
      ['anti_sanction_dns', 'dns_ping_boost', 'vpn_gaming'].includes(profile.optimizationType)
    );
    for (const dnsId of profile.recommendedDnsIds || []) {
      assert.ok(
        validDnsIds.has(dnsId),
        `Profile ${profile.id} references unknown DNS provider id: ${dnsId}`
      );
    }
  }

  // Persian optimization badge labels
  assert.equal(getOptimizationBadgeInfo('dns_ping_boost', 'fa').label, 'بهبود پینگ با DNS');
  assert.equal(getOptimizationBadgeInfo('anti_sanction_dns', 'fa').label, 'ضدتحریم + DNS');
});

test('Android mobile games generate valid sing-box 1.14+ configs and dns_ping_boost enforces zero-proxy DNS-only mode', () => {
  const irancell = getIranIspById('irancell');
  const sampleOutbounds = [
    { id: 'de-1', tag: 'DE-Frankfurt', server_address: '198.51.100.20', server_port: 443, is_online: true },
  ];

  // 1. Non-blocked mobile game (`dns_ping_boost`, e.g., Free Fire & MLBB) MUST NOT force VPN proxy tunneling
  for (const gameId of ['free_fire', 'mlbb', 'efootball_mobile']) {
    const profile = getGameProfileById(gameId, 'android');
    const built = buildHybridGamingSingboxConfig({
      primaryDns: '1.1.1.1',
      secondaryDns: '1.0.0.1',
      gameProfile: profile,
      outbounds: sampleOutbounds,
      ispProfile: irancell,
      platform: 'android',
    });

    assert.equal(built.valid, true, `${gameId} config errors: ${built.errors.join('; ')}`);
    assert.equal(built.mode, 'dns_only');
    assert.equal(built.optimizationType, 'dns_ping_boost');

    const cfg = built.config as Record<string, any>;
    assert.equal(cfg.route.final, 'direct');
    assert.equal(cfg.route.auto_detect_interface, undefined);
    assert.equal(cfg.outbounds.length, 1);
    assert.equal(cfg.outbounds[0].type, 'direct');
    assert.ok(!cfg.outbounds.some((o: any) => o.tag === 'proxy-auto' || o.type === 'socks'));
    assert.ok(cfg.inbounds.every((ib: any) => ib.type !== 'tun'));
    assert.ok(cfg.inbounds.some((ib: any) => ib.type === 'mixed'));
    assert.equal(cfg.dns.final, 'dns-gaming');
    assert.equal(cfg.dns.servers[0].server, '1.1.1.1');
  }

  // 2. Sanctioned mobile game (`anti_sanction_dns`, e.g., PUBG Mobile & COD Mobile) produces valid Android sing-box 1.14+ config
  for (const gameId of ['pubg_mobile', 'cod_mobile', 'brawl_stars']) {
    const profile = getGameProfileById(gameId, 'android');

    const hybridAndroid = buildHybridGamingSingboxConfig({
      primaryDns: '10.202.10.10',
      secondaryDns: '78.157.42.100',
      gameProfile: profile,
      outbounds: sampleOutbounds,
      ispProfile: irancell,
      platform: 'android',
    });
    assert.equal(
      hybridAndroid.valid,
      true,
      `${gameId} hybrid Android config errors: ${hybridAndroid.errors.join('; ')}`
    );
    const hybridCfg = hybridAndroid.config as Record<string, any>;
    assert.equal(hybridCfg.route.auto_detect_interface, undefined);
    assert.ok(hybridCfg.inbounds.every((ib: any) => ib.type !== 'tun'));
    assert.equal(hybridCfg.dns.servers[0].server, '10.202.10.10');

    // Explicit DNS-only mode also works cleanly for anti_sanction_dns games on Android
    const dnsOnlyAndroid = buildDnsOnlyGamingSingboxConfig({
      primaryDns: '10.202.10.10',
      secondaryDns: '78.157.42.100',
      gameProfile: profile,
      ispProfile: irancell,
      platform: 'android',
    });
    assert.equal(dnsOnlyAndroid.valid, true);
    assert.equal(dnsOnlyAndroid.mode, 'dns_only');
    assert.equal((dnsOnlyAndroid.config as Record<string, any>).outbounds.length, 1);
  }

  // 3. Game-aware DNS candidate pool prioritizes game recommendations accurately
  const freeFirePool = buildGameAwareDnsCandidatePool(
    getGameProfileById('free_fire', 'android'),
    irancell,
    null,
    GAMING_DNS_PROVIDERS,
    { includeUdpOnly: true, limit: 12 }
  );
  assert.equal(freeFirePool[0].id, 'cloudflare_gaming');

  const pubgPool = buildGameAwareDnsCandidatePool(
    getGameProfileById('pubg_mobile', 'android'),
    irancell,
    null,
    GAMING_DNS_PROVIDERS,
    { includeUdpOnly: true, limit: 12 }
  );
  assert.equal(pubgPool[0].id, 'radar_game');
});



