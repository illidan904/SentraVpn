import {
  type IranIspProfile,
  applyIspTuningToSingboxConfig,
} from '../../../shared/iranIsps.js';

export { applyIspTuningToSingboxConfig };

export interface SingboxConfigValidationResult {
  valid: boolean;
  errors: string[];
  config: Record<string, unknown>;
}

export interface SingboxNormalizeOptions {
  platform?: 'desktop' | 'android';
  ispProfile?: IranIspProfile | null;
  applyHysteresis?: boolean;
  bypassIranSites?: boolean;
}

export const URLTEST_HYSTERESIS_DEFAULTS = {
  interval: '3m',
  tolerance: 80,
  interrupt_exist_connections: false,
} as const;

export const IRAN_BYPASS_DOMAINS = [
  '.ir',
  '.gov.ir',
  '.co.ir',
  '.shaparak.ir',
  '.bmi.ir',
  '.bankmellat.ir',
  '.mellatbank.ir',
  '.tejaratbank.ir',
  '.banksepah.ir',
  '.saderatbank.ir',
  '.bankmelli.ir',
  '.parsian-bank.ir',
  '.pasargadbank.ir',
  '.samanbank.ir',
  '.digikala.com',
  '.snapp.ir',
  '.divar.ir',
  '.aparat.com',
  '.torob.com',
  '.bazar.ir',
] as const;

export const IRAN_BYPASS_KEYWORDS = ['shaparak', 'bankmellat', 'tejaratbank'] as const;

export const IRAN_GEOIP_RULE_SET = {
  tag: 'geoip-ir',
  type: 'remote',
  format: 'binary',
  url: 'https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-ir.srs',
} as const;

/**
 * Enforces hysteresis failover on `urltest` selectors (`interval: "3m"`, `tolerance: 80`,
 * `interrupt_exist_connections: false`) so active voice calls, streams, and gaming sessions
 * never flap between similar-latency nodes.
 */
export function applyUrltestHysteresis(
  rawConfig: Record<string, unknown>
): Record<string, unknown> {
  const config = structuredClone(rawConfig);
  if (!Array.isArray(config.outbounds)) return config;
  config.outbounds = config.outbounds.map((ob) => {
    if (!ob || typeof ob !== 'object' || Array.isArray(ob)) return ob;
    const rec = { ...(ob as Record<string, unknown>) };
    if (String(rec.type || '').toLowerCase() === 'urltest') {
      rec.interval = URLTEST_HYSTERESIS_DEFAULTS.interval;
      rec.tolerance = URLTEST_HYSTERESIS_DEFAULTS.tolerance;
      rec.interrupt_exist_connections = URLTEST_HYSTERESIS_DEFAULTS.interrupt_exist_connections;
    }
    return rec;
  });
  return config;
}

function isIranBypassRouteRule(rule: unknown): boolean {
  if (!rule || typeof rule !== 'object' || Array.isArray(rule)) return false;
  const r = rule as Record<string, unknown>;
  if (r.rule_set === 'geoip-ir') return true;
  if (Array.isArray(r.rule_set) && r.rule_set.includes('geoip-ir')) return true;
  if (Array.isArray(r.domain_suffix) && r.domain_suffix.includes('.ir')) return true;
  if (
    Array.isArray(r.domain_keyword) &&
    (r.domain_keyword.includes('shaparak') || r.domain_keyword.includes('bank'))
  ) {
    return true;
  }
  return false;
}

/**
 * Enables or disables direct bypass for Iranian domestic sites, banks, and `geoip-ir`
 * using strict sing-box 1.14+ `rule_set` (remote binary `.srs`) without deprecated inline `geoip:`.
 */
export function applyIranBypassRules(
  rawConfig: Record<string, unknown>,
  enabled: boolean
): Record<string, unknown> {
  const config = structuredClone(rawConfig);
  const route =
    config.route && typeof config.route === 'object' && !Array.isArray(config.route)
      ? (config.route as Record<string, unknown>)
      : null;

  if (!route) return config;

  const existingRuleSets = Array.isArray(route.rule_set)
    ? (route.rule_set as Array<Record<string, unknown>>)
    : [];
  const existingRules = Array.isArray(route.rules)
    ? (route.rules as Array<Record<string, unknown>>)
    : [];

  if (!enabled) {
    route.rule_set = existingRuleSets.filter((rs) => rs?.tag !== 'geoip-ir');
    if ((route.rule_set as unknown[]).length === 0) {
      delete route.rule_set;
    }
    route.rules = existingRules.filter((r) => !(r?.outbound === 'direct' && isIranBypassRouteRule(r)));

    if (config.dns && typeof config.dns === 'object' && !Array.isArray(config.dns)) {
      const dns = config.dns as Record<string, unknown>;
      if (Array.isArray(dns.rules)) {
        dns.rules = dns.rules.filter((r) => !isIranBypassRouteRule(r));
      }
    }
    return config;
  }

  // Ensure remote binary geoip-ir rule_set is registered
  const hasGeoipIrSet = existingRuleSets.some((rs) => rs?.tag === 'geoip-ir');
  const nextRuleSets = hasGeoipIrSet
    ? existingRuleSets
    : [
        ...existingRuleSets,
        {
          ...IRAN_GEOIP_RULE_SET,
          ...(typeof route.final === 'string' && route.final !== 'direct'
            ? { download_detour: route.final }
            : {}),
        },
      ];
  route.rule_set = nextRuleSets;

  const hasIrDomainRule = existingRules.some(
    (r) => r?.outbound === 'direct' && Array.isArray(r.domain_suffix) && r.domain_suffix.includes('.ir')
  );
  const hasGeoipRule = existingRules.some(
    (r) =>
      r?.outbound === 'direct' &&
      (r.rule_set === 'geoip-ir' || (Array.isArray(r.rule_set) && r.rule_set.includes('geoip-ir')))
  );

  const appended: Array<Record<string, unknown>> = [];
  if (!hasIrDomainRule) {
    appended.push({
      domain_suffix: [...IRAN_BYPASS_DOMAINS],
      outbound: 'direct',
    });
  }
  if (!hasGeoipRule) {
    appended.push({
      rule_set: 'geoip-ir',
      outbound: 'direct',
    });
  }
  if (appended.length > 0) {
    route.rules = [...existingRules, ...appended];
  }

  return config;
}

/**
 * Removes Netlink-dependent fields (`route.auto_detect_interface`, `route.default_interface`,
 * and `inbounds[*].auto_route`, `strict_route`, `interface_name`) that fail on unrooted Android.
 */
export function stripAndroidNetlinkFields(
  rawConfig: Record<string, unknown>
): Record<string, unknown> {
  const config = structuredClone(rawConfig);
  if (config.route && typeof config.route === 'object' && !Array.isArray(config.route)) {
    const route = config.route as Record<string, unknown>;
    delete route.auto_detect_interface;
    delete route.default_interface;
  }
  if (Array.isArray(config.inbounds)) {
    config.inbounds = config.inbounds.map((ib) => {
      if (!ib || typeof ib !== 'object' || Array.isArray(ib)) return ib;
      const obj = { ...(ib as Record<string, unknown>) };
      delete obj.auto_route;
      delete obj.strict_route;
      delete obj.interface_name;
      return obj;
    });
  }
  return config;
}

/**
 * Translates raw Fetch / Network / HTTP errors into clear Persian user-facing messages.
 */
export function translateNetworkErrorToPersian(error: unknown, statusCode?: number): string {
  if (typeof statusCode === 'number') {
    if (statusCode === 401) {
      return 'نشست کاربری یا توکن اشتراک معتبر نیست. لطفاً دوباره وارد حساب خود شوید.';
    }
    if (statusCode === 402 || statusCode === 429) {
      return 'سهمیه مصرفی یا تعداد درخواست‌های شما به سقف مجاز رسیده است.';
    }
    if (statusCode === 403) {
      return 'اشتراک شما غیرفعال است یا دسترسی به این حالت برای پلن فعلی مجاز نیست.';
    }
    if (statusCode === 404) {
      return 'لینک اشتراک یا سرویس درخواستی در سرور یافت نشد.';
    }
    if (statusCode >= 500) {
      return `سرور مرکزی سنترا موقتاً با خطا مواجه شد (کد ${statusCode}). لطفاً لحظاتی دیگر دوباره تلاش کنید.`;
    }
  }

  const raw = error instanceof Error ? error.message : String(error ?? '');
  const lower = raw.toLowerCase();

  if (
    lower.includes('abort') ||
    lower.includes('timeout') ||
    lower.includes('timed out')
  ) {
    return 'پاسخ‌دهی سرور سنترا بیش از حد طول کشید (Timeout). لطفاً اتصال اینترنت خود را بررسی کرده و دوباره تلاش کنید.';
  }

  if (
    lower.includes('failed to fetch') ||
    lower.includes('networkerror') ||
    lower.includes('load failed') ||
    lower.includes('err_name_not_resolved') ||
    lower.includes('econnrefused') ||
    lower.includes('network request failed')
  ) {
    return 'ارتباط با سرور مرکزی سنترا برقرار نشد. لطفاً اتصال اینترنت یا تنظیمات DNS دستگاه خود را بررسی کنید.';
  }

  if (lower.includes('unexpected token') || lower.includes('json')) {
    return 'پاسخ دریافتی از سرور سنترا قالب معتبر JSON نداشت. لطفاً دوباره تلاش کنید.';
  }

  // Return original message if it is already Persian or meaningful
  if (/[\u0600-\u06FF]/.test(raw) && raw.trim().length > 0) {
    return raw.trim();
  }

  return 'خطایی در ارتباط با سرور مرکزی سنترا رخ داد. لطفاً اتصال اینترنت خود را بررسی کنید.';
}

/**
 * Extracts the sing-box JSON configuration object from either:
 * - POST /api/v1/client/config response (`{ singbox_config, config }`)
 * - GET /sub/{token}?format=singbox raw JSON response (`{ log, dns, inbounds, outbounds, route }`)
 */
export function extractSingboxConfig(payload: unknown): Record<string, unknown> {
  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
    throw new Error('ساختار پیکربندی دریافتی از سرور نامعتبر است.');
  }

  const record = payload as Record<string, unknown>;
  const nested = record.singbox_config ?? record.config;
  if (nested && typeof nested === 'object' && !Array.isArray(nested)) {
    return structuredClone(nested as Record<string, unknown>);
  }

  if (Array.isArray(record.outbounds) || record.route) {
    return structuredClone(record);
  }

  throw new Error('پیکربندی sing-box در پاسخ سرور یافت نشد.');
}

/**
 * Normalizes a sing-box configuration object to strict sing-box 1.14+ schema:
 * - Removes deprecated `dns.independent_cache` and legacy `dns.fakeip` block
 * - Migrates TUN `inet4_address`/`inet6_address` to `address` array and removes legacy inbound `sniff`
 * - Replaces deprecated `dns-out` outbound and `{ protocol: "dns", outbound: "dns-out" }` with `action: "hijack-dns"`
 * - Removes deprecated `block` outbound and replaces `{ outbound: "block" }` with `action: "reject"`
 */
export function normalizeToSingbox114(
  rawConfig: Record<string, unknown>,
  options?: SingboxNormalizeOptions
): Record<string, unknown> {
  const config = structuredClone(rawConfig);

  // 1. Normalize DNS block
  if (config.dns && typeof config.dns === 'object' && !Array.isArray(config.dns)) {
    const dns = config.dns as Record<string, unknown>;
    delete dns.independent_cache;
    const legacyFakeip = dns.fakeip as
      | { enabled?: boolean; inet4_range?: string; inet6_range?: string }
      | undefined;
    delete dns.fakeip;

    if (Array.isArray(dns.servers)) {
      dns.servers = dns.servers
        .filter((srv): srv is Record<string, unknown> => Boolean(srv && typeof srv === 'object'))
        .map((srv) => {
          if (typeof srv.type === 'string' && srv.type.length > 0) {
            return srv;
          }
          const addr = String(srv.address || '').trim();
          const tag = String(srv.tag || 'dns-server');
          if (addr === 'fakeip') {
            return {
              type: 'fakeip',
              tag,
              inet4_range: legacyFakeip?.inet4_range || '198.18.0.0/15',
              inet6_range: legacyFakeip?.inet6_range || 'fc00::/18',
            };
          }
          if (addr === 'local') {
            return { type: 'local', tag };
          }
          if (addr.startsWith('https://')) {
            try {
              const u = new URL(addr);
              return {
                type: 'https',
                tag,
                server: u.hostname,
                server_port: u.port ? Number(u.port) : 443,
                path: u.pathname || '/dns-query',
                ...(srv.detour ? { detour: srv.detour } : {}),
              };
            } catch {
              return { type: 'https', tag, server: '1.1.1.1', server_port: 443, path: '/dns-query' };
            }
          }
          if (addr.startsWith('udp://')) {
            const host = addr.slice('udp://'.length).split(':')[0] || '1.1.1.1';
            return {
              type: 'udp',
              tag,
              server: host,
              server_port: 53,
              ...(srv.detour ? { detour: srv.detour } : {}),
            };
          }
          return srv;
        });
    }
  }

  // 2. Normalize TUN inbounds
  if (Array.isArray(config.inbounds)) {
    config.inbounds = config.inbounds.map((ib) => {
      if (!ib || typeof ib !== 'object' || Array.isArray(ib)) return ib;
      const obj = { ...(ib as Record<string, unknown>) };
      if (obj.type === 'tun') {
        if (!Array.isArray(obj.address)) {
          const addrs: string[] = [];
          if (typeof obj.inet4_address === 'string') addrs.push(obj.inet4_address);
          if (typeof obj.inet6_address === 'string') addrs.push(obj.inet6_address);
          if (addrs.length > 0) obj.address = addrs;
        }
        delete obj.inet4_address;
        delete obj.inet6_address;
        delete obj.sniff;
        delete obj.sniff_override_destination;
      }
      return obj;
    });
  }

  // 3. Remove deprecated dns / block outbounds & normalize tls.fragment to boolean
  if (Array.isArray(config.outbounds)) {
    config.outbounds = config.outbounds
      .filter((ob) => {
        if (!ob || typeof ob !== 'object' || Array.isArray(ob)) return false;
        const t = String((ob as Record<string, unknown>).type || '').toLowerCase();
        return t !== 'dns' && t !== 'block';
      })
      .map((ob) => {
        const cloned = { ...(ob as Record<string, unknown>) };
        if (cloned.tls && typeof cloned.tls === 'object' && !Array.isArray(cloned.tls)) {
          const tls = { ...(cloned.tls as Record<string, unknown>) };
          if ('fragment' in tls) {
            const frag = tls.fragment;
            if (typeof frag === 'boolean') {
              // already valid
            } else if (frag && typeof frag === 'object' && !Array.isArray(frag)) {
              const fragObj = frag as Record<string, unknown>;
              const enabled = typeof fragObj.enabled === 'boolean' ? fragObj.enabled : true;
              tls.fragment = enabled;
              if (enabled && typeof tls.fragment_fallback_delay !== 'string') {
                tls.fragment_fallback_delay = '500ms';
              }
            } else if (typeof frag === 'string') {
              const lower = frag.trim().toLowerCase();
              if (lower === 'true' || lower === '1') {
                tls.fragment = true;
              } else if (lower === 'false' || lower === '0') {
                tls.fragment = false;
              } else {
                delete tls.fragment;
              }
            } else {
              delete tls.fragment;
            }
          }
          if ('record_fragment' in tls && typeof tls.record_fragment !== 'boolean') {
            if (
              tls.record_fragment &&
              typeof tls.record_fragment === 'object' &&
              !Array.isArray(tls.record_fragment)
            ) {
              const recObj = tls.record_fragment as Record<string, unknown>;
              tls.record_fragment = typeof recObj.enabled === 'boolean' ? recObj.enabled : true;
            } else {
              delete tls.record_fragment;
            }
          }
          if ('fragment_fallback_delay' in tls && typeof tls.fragment_fallback_delay !== 'string') {
            delete tls.fragment_fallback_delay;
          }
          cloned.tls = tls;
        }
        return cloned;
      });
  }

  // 4. Normalize route rules to 1.14+ actions
  if (config.route && typeof config.route === 'object' && !Array.isArray(config.route)) {
    const route = config.route as Record<string, unknown>;
    if (Array.isArray(route.rules)) {
      route.rules = route.rules.map((rule) => {
        if (!rule || typeof rule !== 'object' || Array.isArray(rule)) return rule;
        const r = { ...(rule as Record<string, unknown>) };
        if (r.outbound === 'dns-out' || (r.protocol === 'dns' && !r.action)) {
          delete r.outbound;
          r.action = 'hijack-dns';
        } else if (r.outbound === 'block') {
          delete r.outbound;
          r.action = 'reject';
        }
        return r;
      });
    }
  }

  let tuned = options?.ispProfile
    ? applyIspTuningToSingboxConfig(config, options.ispProfile)
    : config;

  if (options?.applyHysteresis !== false) {
    tuned = applyUrltestHysteresis(tuned);
  }

  if (typeof options?.bypassIranSites === 'boolean') {
    tuned = applyIranBypassRules(tuned, options.bypassIranSites);
  }

  if (options?.platform === 'android') {
    return stripAndroidNetlinkFields(tuned);
  }

  return tuned;
}

/**
 * Validates that a sing-box configuration strictly conforms to sing-box 1.14+ requirements.
 */
export function validateSingbox114Config(
  rawConfig: Record<string, unknown>,
  options?: SingboxNormalizeOptions
): SingboxConfigValidationResult {
  const config = normalizeToSingbox114(rawConfig, options);
  const errors: string[] = [];

  if (!Array.isArray(config.outbounds) || config.outbounds.length === 0) {
    errors.push('لیست outbounds در پیکربندی sing-box خالی است.');
  } else {
    for (const ob of config.outbounds) {
      if (!ob || typeof ob !== 'object') continue;
      const obRec = ob as Record<string, unknown>;
      const type = String(obRec.type || '');
      if (type === 'dns' || type === 'block') {
        errors.push(`نوع outbound منسوخ‌شده (${type}) در sing-box 1.14+ مجاز نیست.`);
      }
      if (obRec.tls && typeof obRec.tls === 'object' && !Array.isArray(obRec.tls)) {
        const tls = obRec.tls as Record<string, unknown>;
        if ('fragment' in tls && typeof tls.fragment !== 'boolean') {
          errors.push('فیلد tls.fragment در sing-box باید از نوع boolean باشد.');
        }
      }
    }
  }

  if (!config.route || typeof config.route !== 'object') {
    errors.push('بخش route در پیکربندی sing-box وجود ندارد.');
  }

  if (config.dns && typeof config.dns === 'object') {
    const dns = config.dns as Record<string, unknown>;
    if ('independent_cache' in dns) {
      errors.push('فیلد منسوخ‌شده dns.independent_cache در sing-box 1.14+ مجاز نیست.');
    }
    if (Array.isArray(dns.servers)) {
      for (const srv of dns.servers) {
        if (!srv || typeof srv !== 'object' || typeof (srv as Record<string, unknown>).type !== 'string') {
          errors.push('سرورهای DNS در sing-box 1.14+ باید دارای فیلد type باشند.');
          break;
        }
      }
    }
  }

  return {
    valid: errors.length === 0,
    errors,
    config,
  };
}
