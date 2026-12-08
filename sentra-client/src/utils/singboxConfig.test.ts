import assert from 'node:assert/strict';
import test from 'node:test';
import {
  URLTEST_HYSTERESIS_DEFAULTS,
  applyIranBypassRules,
  applyUrltestHysteresis,
  extractSingboxConfig,
  translateNetworkErrorToPersian,
  validateSingbox114Config,
} from './singboxConfig';
import { matchIranIsp } from '../../../shared/iranIsps';
import { buildWireguardGamingSingboxConfig } from './wireguardGamingConfig';
import { getGameProfileById } from '../data/gameProfiles';

test('extractSingboxConfig supports both /api/v1/client/config wrapper and raw /sub/{token} JSON', () => {
  const sampleSingbox114 = {
    log: { level: 'info', timestamp: true },
    dns: {
      servers: [
        { type: 'fakeip', tag: 'dns-fakeip', inet4_range: '198.18.0.0/15', inet6_range: 'fc00::/18' },
        { type: 'https', tag: 'dns-doh', server: '1.1.1.1', server_port: 443, path: '/dns-query', detour: 'Sentra Select' },
        { type: 'local', tag: 'dns-direct' },
      ],
      rules: [{ domain_suffix: ['.ir'], server: 'dns-direct' }],
      final: 'dns-doh',
      strategy: 'prefer_ipv4',
    },
    inbounds: [
      { type: 'tun', tag: 'tun-in', address: ['172.19.0.1/30'], auto_route: true, strict_route: true, stack: 'mixed' },
    ],
    outbounds: [
      { type: 'selector', tag: 'Sentra Select', outbounds: ['direct'], default: 'direct' },
      { type: 'direct', tag: 'direct' },
    ],
    route: {
      auto_detect_interface: true,
      default_domain_resolver: 'dns-direct',
      rules: [
        { action: 'sniff', timeout: '300ms' },
        { protocol: 'dns', action: 'hijack-dns' },
      ],
      final: 'Sentra Select',
    },
  };

  // 1. Wrapped response from POST /api/v1/client/config
  const fromApi = extractSingboxConfig({
    success: true,
    singbox_schema: '1.14+',
    config: sampleSingbox114,
    singbox_config: sampleSingbox114,
  });
  const checkApi = validateSingbox114Config(fromApi);
  assert.equal(checkApi.valid, true);
  assert.equal(checkApi.errors.length, 0);

  // 2. Raw response from GET /sub/{token}?format=singbox
  const fromSub = extractSingboxConfig(sampleSingbox114);
  const checkSub = validateSingbox114Config(fromSub);
  assert.equal(checkSub.valid, true);
  assert.equal(checkSub.errors.length, 0);
});

test('validateSingbox114Config normalizes legacy 1.10 fields into strict sing-box 1.14+ format', () => {
  const legacy = {
    dns: {
      servers: [
        { tag: 'dns-fakeip', address: 'fakeip' },
        { tag: 'dns-remote', address: 'https://1.1.1.1/dns-query', detour: 'Sentra Select' },
        { tag: 'dns-direct', address: 'local' },
      ],
      independent_cache: true,
    },
    inbounds: [
      {
        type: 'tun',
        tag: 'tun-in',
        inet4_address: '172.19.0.1/30',
        sniff: true,
      },
    ],
    outbounds: [
      { type: 'direct', tag: 'direct' },
      { type: 'dns', tag: 'dns-out' },
      { type: 'block', tag: 'block' },
    ],
    route: {
      rules: [
        { protocol: 'dns', outbound: 'dns-out' },
        { ip_version: 6, outbound: 'block' },
      ],
      final: 'direct',
    },
  };

  const result = validateSingbox114Config(legacy);
  assert.equal(result.valid, true);

  const dns = result.config.dns as { servers: Array<Record<string, unknown>>; independent_cache?: unknown };
  assert.equal(dns.independent_cache, undefined);
  assert.equal(dns.servers[0].type, 'fakeip');
  assert.equal(dns.servers[1].type, 'https');
  assert.equal(dns.servers[2].type, 'local');

  const inbounds = result.config.inbounds as Array<Record<string, unknown>>;
  assert.deepEqual(inbounds[0].address, ['172.19.0.1/30']);
  assert.equal(inbounds[0].sniff, undefined);

  const outbounds = result.config.outbounds as Array<Record<string, unknown>>;
  assert.equal(outbounds.length, 1);
  assert.equal(outbounds[0].type, 'direct');

  const route = result.config.route as { rules: Array<Record<string, unknown>> };
  assert.equal(route.rules[0].action, 'hijack-dns');
  assert.equal(route.rules[1].action, 'reject');
});

test('translateNetworkErrorToPersian produces clear Persian errors for network, timeout, and HTTP statuses', () => {
  assert.ok(translateNetworkErrorToPersian(new TypeError('Failed to fetch')).includes('ارتباط با سرور مرکزی سنترا'));
  assert.ok(translateNetworkErrorToPersian(new Error('The operation was aborted')).includes('Timeout'));
  assert.ok(translateNetworkErrorToPersian(null, 401).includes('توکن اشتراک معتبر نیست'));
  assert.ok(translateNetworkErrorToPersian(null, 404).includes('یافت نشد'));
  assert.ok(translateNetworkErrorToPersian(null, 503).includes('503'));
});

test('validateSingbox114Config normalizes legacy Xray-style object tls.fragment into boolean', () => {
  const cfg = {
    inbounds: [{ type: 'tun', tag: 'tun-in', address: ['172.19.0.1/30'] }],
    outbounds: [
      { type: 'selector', tag: 'Sentra Select', outbounds: ['node-1'] },
      { type: 'urltest', tag: 'Sentra Auto', outbounds: ['node-1'] },
      {
        type: 'vless',
        tag: 'node-1',
        server: '203.0.113.10',
        server_port: 443,
        uuid: '11111111-1111-4111-8111-111111111111',
        tls: {
          enabled: true,
          server_name: 'example.com',
          fragment: {
            enabled: true,
            length: '10-30',
            interval: '10-20ms',
          },
        },
      },
      {
        type: 'trojan',
        tag: 'node-2',
        server: '203.0.113.11',
        server_port: 443,
        password: 'pass',
        tls: {
          enabled: true,
          fragment: { enabled: false },
        },
      },
    ],
    route: { final: 'Sentra Select' },
  };

  const result = validateSingbox114Config(cfg);
  assert.equal(result.valid, true);
  const outbounds = result.config.outbounds as Array<Record<string, any>>;
  assert.strictEqual(outbounds[2].tls.fragment, true);
  assert.strictEqual(outbounds[2].tls.fragment_fallback_delay, '500ms');
  assert.strictEqual(outbounds[3].tls.fragment, false);
});

test('validateSingbox114Config strips Android-banned Netlink fields when platform is android while preserving desktop fields', () => {
  const baseCfg = {
    inbounds: [
      {
        type: 'tun',
        tag: 'tun-in',
        interface_name: 'sentra-tun',
        address: ['172.19.0.1/30'],
        auto_route: true,
        strict_route: true,
        stack: 'gvisor',
      },
    ],
    outbounds: [
      { type: 'selector', tag: 'Sentra Select', outbounds: ['direct'], default: 'direct' },
      { type: 'direct', tag: 'direct' },
    ],
    route: {
      auto_detect_interface: true,
      default_interface: 'wlan0',
      default_domain_resolver: 'dns-direct',
      rules: [{ protocol: 'dns', action: 'hijack-dns' }],
      final: 'Sentra Select',
    },
  };

  const androidRes = validateSingbox114Config(baseCfg, { platform: 'android' });
  assert.equal(androidRes.valid, true);
  const androidRoute = androidRes.config.route as Record<string, unknown>;
  const androidInbounds = androidRes.config.inbounds as Array<Record<string, unknown>>;
  assert.equal('auto_detect_interface' in androidRoute, false);
  assert.equal('default_interface' in androidRoute, false);
  assert.equal('auto_route' in androidInbounds[0], false);
  assert.equal('strict_route' in androidInbounds[0], false);
  assert.equal('interface_name' in androidInbounds[0], false);

  const desktopRes = validateSingbox114Config(baseCfg, { platform: 'desktop' });
  assert.equal(desktopRes.valid, true);
  const desktopRoute = desktopRes.config.route as Record<string, unknown>;
  const desktopInbounds = desktopRes.config.inbounds as Array<Record<string, unknown>>;
  assert.equal(desktopRoute.auto_detect_interface, true);
  assert.equal(desktopInbounds[0].auto_route, true);
  assert.equal(desktopInbounds[0].strict_route, true);
  assert.equal(desktopInbounds[0].interface_name, 'sentra-tun');
});

test('validateSingbox114Config enforces urltest hysteresis and toggleable Iran Direct Bypass (geoip-ir remote rule_set)', () => {
  const baseCfg = {
    inbounds: [{ type: 'tun', tag: 'tun-in', address: ['172.19.0.1/30'] }],
    outbounds: [
      { type: 'selector', tag: 'Sentra Select', outbounds: ['Sentra Auto', 'node-1'] },
      { type: 'urltest', tag: 'Sentra Auto', outbounds: ['node-1'] },
      {
        type: 'vless',
        tag: 'node-1',
        server: '203.0.113.10',
        server_port: 443,
        uuid: '11111111-1111-4111-8111-111111111111',
        tls: { enabled: true, server_name: 'example.com' },
      },
      { type: 'direct', tag: 'direct' },
    ],
    route: {
      rules: [{ protocol: 'dns', action: 'hijack-dns' }],
      final: 'Sentra Select',
    },
  };

  // Hysteresis applied automatically on urltest
  const withBypass = validateSingbox114Config(baseCfg, { bypassIranSites: true });
  assert.equal(withBypass.valid, true, withBypass.errors.join('; '));

  const outbounds = withBypass.config.outbounds as Array<Record<string, any>>;
  const urltest = outbounds.find((o) => o.type === 'urltest');
  assert.equal(urltest.interval, URLTEST_HYSTERESIS_DEFAULTS.interval);
  assert.equal(urltest.tolerance, URLTEST_HYSTERESIS_DEFAULTS.tolerance);
  assert.equal(urltest.interrupt_exist_connections, false);

  // Iran bypass ON -> injects remote binary geoip-ir rule_set & direct rules (zero deprecated inline geoip:)
  const routeOn = withBypass.config.route as Record<string, any>;
  assert.ok(Array.isArray(routeOn.rule_set));
  const geoipIr = routeOn.rule_set.find((rs: any) => rs.tag === 'geoip-ir');
  assert.ok(geoipIr);
  assert.equal(geoipIr.type, 'remote');
  assert.equal(geoipIr.format, 'binary');
  assert.ok(
    routeOn.rules.some(
      (r: any) =>
        (r.rule_set === 'geoip-ir' || (Array.isArray(r.rule_set) && r.rule_set.includes('geoip-ir'))) &&
        r.outbound === 'direct'
    )
  );
  assert.ok(routeOn.rules.some((r: any) => Array.isArray(r.domain_suffix) && r.domain_suffix.includes('.ir') && r.outbound === 'direct'));
  assert.equal(JSON.stringify(withBypass.config).includes('"geoip":'), false);

  // Iran bypass OFF -> removes geoip-ir rule_set & direct Iran rules cleanly
  const withoutBypass = applyIranBypassRules(structuredClone(withBypass.config), false);
  const routeOff = withoutBypass.route as Record<string, any>;
  assert.equal((routeOff.rule_set || []).some((rs: any) => rs.tag === 'geoip-ir'), false);
  assert.equal(
    (routeOff.rules || []).some(
      (r: any) => r.rule_set === 'geoip-ir' || (Array.isArray(r.rule_set) && r.rule_set.includes('geoip-ir'))
    ),
    false
  );

  // Standalone applyUrltestHysteresis helper check
  const hystOnly = applyUrltestHysteresis({
    outbounds: [{ type: 'urltest', tag: 'Auto', outbounds: ['node-1'] }],
  });
  const autoOb = (hystOnly.outbounds as Array<Record<string, any>>)[0];
  assert.equal(autoOb.interval, '3m');
  assert.equal(autoOb.tolerance, 80);
  assert.equal(autoOb.interrupt_exist_connections, false);

  // ISP-specific tuning: MCI (mobile) enables boolean tls.fragment while Shatel (fixed) removes it
  const mciProfile = matchIranIsp({ asn: 197207 }).profile;
  const shatelProfile = matchIranIsp({ asn: 31549 }).profile;
  const mciValidated = validateSingbox114Config(baseCfg, {
    ispProfile: mciProfile,
    bypassIranSites: true,
  });
  assert.equal(mciValidated.valid, true, mciValidated.errors.join('; '));
  const mciVless = (mciValidated.config.outbounds as Array<Record<string, any>>).find(
    (o) => o.tag === 'node-1'
  );
  assert.strictEqual(mciVless?.tls?.fragment, true);

  const shatelValidated = validateSingbox114Config(mciValidated.config, {
    ispProfile: shatelProfile,
    bypassIranSites: true,
  });
  assert.equal(shatelValidated.valid, true, shatelValidated.errors.join('; '));
  const shatelVless = (shatelValidated.config.outbounds as Array<Record<string, any>>).find(
    (o) => o.tag === 'node-1'
  );
  assert.equal('fragment' in (shatelVless?.tls || {}), false);
});

test('buildWireguardGamingSingboxConfig emits valid sing-box 1.14+ WireGuard config with carrier MTU and Desktop process_name isolation', () => {
  const node = {
    id: 7,
    name: 'WG Bahrain Pro',
    region: 'BH',
    endpoint: '185.20.30.40:51820',
    public_key: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=',
    private_key_or_template: 'BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=',
    allowed_ips: '0.0.0.0/0, ::/0',
    mtu: 1320,
    supported_games: ['valorant', 'cs2'],
  };
  const cs2 = getGameProfileById('cs2');
  const mci = matchIranIsp({ asn: 197207 }).profile;
  const shatel = matchIranIsp({ asn: 31549 }).profile;

  // Desktop + MCI mobile -> MTU 1280 + cs2.exe process_name rule + route.final === 'direct'
  const desktopMci = buildWireguardGamingSingboxConfig({
    node,
    gameProfile: cs2,
    ispProfile: mci,
    primaryDns: '10.202.10.10',
    platform: 'desktop',
  });
  assert.equal(desktopMci.valid, true, desktopMci.errors.join('; '));
  const wgOutbound = (desktopMci.config.outbounds as Array<Record<string, any>>).find(
    (o) => o.type === 'wireguard'
  );
  assert.ok(wgOutbound);
  assert.equal(wgOutbound.mtu, 1280);
  const desktopRoute = desktopMci.config.route as Record<string, any>;
  assert.equal(desktopRoute.final, 'direct');
  assert.ok(
    desktopRoute.rules.some(
      (r: any) => Array.isArray(r.process_name) && r.process_name.includes('cs2.exe') && r.outbound === 'wg-gaming-out'
    )
  );

  // Android + Shatel fixed -> MTU 1380 + zero process_name rules + Netlink fields stripped
  const androidShatel = buildWireguardGamingSingboxConfig({
    node,
    gameProfile: cs2,
    ispProfile: shatel,
    primaryDns: '10.202.10.10',
    platform: 'android',
  });
  assert.equal(androidShatel.valid, true, androidShatel.errors.join('; '));
  const androidWg = (androidShatel.config.outbounds as Array<Record<string, any>>).find(
    (o) => o.type === 'wireguard'
  );
  assert.equal(androidWg?.mtu, 1380);
  const androidRoute = androidShatel.config.route as Record<string, any>;
  assert.equal('auto_detect_interface' in androidRoute, false);
  assert.equal(
    androidRoute.rules.some((r: any) => 'process_name' in r),
    false
  );
});




