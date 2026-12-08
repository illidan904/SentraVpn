/**
 * Complete 60-Provider Public & Gaming DNS Registry across PacketRaft, ExitLag, and DNS Jumper.
 * Categories:
 *  - "anti-sanction": PacketRaft & Iranian Gaming / Anti-Sanction Presets (11)
 *  - "gaming-pro": ExitLag & Pro Gaming Anycast Presets (13)
 *  - "global-fast": Global Fast & Unfiltered DNS Jumper Servers (20)
 *  - "security-family": Malware Blocking & Family-Safe DNS Jumper Servers (16)
 */

export type GamingDnsCategory =
  | 'anti-sanction'
  | 'gaming-pro'
  | 'global-fast'
  | 'security-family';

export type GamingDnsSourceTag =
  | 'PacketRaft'
  | 'ExitLag'
  | 'DNS Jumper'
  | 'Custom';

export interface GamingDnsProvider {
  id: string;
  name: string;
  primary: string;
  secondary: string;
  ipv6Primary?: string | null;
  ipv6Secondary?: string | null;
  doh: string | null;
  category: GamingDnsCategory;
  sourceTag: GamingDnsSourceTag;
  region: string;
  supportsAntiSanction: boolean;
  isCustom?: boolean;
  ispHint: { en: string; fa: string };
  description: { en: string; fa: string };
}

export const CUSTOM_GAMING_DNS_STORAGE_KEY = 'sentra_gaming_custom_dns_v1';

const IPV4_PART_RE = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$/;

/**
 * Strictly validates an IPv4 address literal (non-loopback, non-unspecified, non-multicast).
 */
export function isValidDnsIpv4(raw: string): boolean {
  const clean = String(raw || '').trim();
  const parts = clean.split('.');
  if (parts.length !== 4 || !parts.every((p) => IPV4_PART_RE.test(p))) {
    return false;
  }
  const nums = parts.map(Number);
  if (nums[0] === 0 || nums[0] === 127 || nums[0] >= 224) {
    return false;
  }
  if (clean === '255.255.255.255') {
    return false;
  }
  return true;
}

const IPV6_HEX_GROUP_RE = /^[0-9a-fA-F]{1,4}$/;

/**
 * Strictly validates an IPv6 address literal (non-loopback `::1`, non-unspecified `::`).
 */
export function isValidDnsIpv6(raw: string): boolean {
  const clean = String(raw || '').trim();
  if (!clean || !clean.includes(':') || clean.includes(':::')) return false;
  if (clean === '::' || clean === '::1') return false;
  const doubleColonParts = clean.split('::');
  if (doubleColonParts.length > 2) return false;
  if (doubleColonParts.length === 2) {
    const left = doubleColonParts[0] ? doubleColonParts[0].split(':') : [];
    const right = doubleColonParts[1] ? doubleColonParts[1].split(':') : [];
    if (left.length + right.length >= 8) return false;
    return [...left, ...right].every((g) => IPV6_HEX_GROUP_RE.test(g));
  }
  const groups = clean.split(':');
  return groups.length === 8 && groups.every((g) => IPV6_HEX_GROUP_RE.test(g));
}

export const GAMING_DNS_PROVIDERS: GamingDnsProvider[] = [
  // =========================================================================
  // A. PacketRaft & Iranian Gaming / Anti-Sanction Presets (11 Providers)
  // =========================================================================
  {
    id: 'radar_game',
    name: 'Radar Game',
    primary: '10.202.10.10',
    secondary: '10.202.10.11',
    doh: null,
    category: 'anti-sanction',
    sourceTag: 'PacketRaft',
    region: 'IR · Gaming',
    supportsAntiSanction: true,
    ispHint: { en: 'EA FC, Valorant, Warzone · All ISPs', fa: 'EA FC، ولورانت و وارزون · همه اپراتورها' },
    description: {
      en: 'Specialized Iranian gaming & anti-sanction DNS with dedicated game server routing.',
      fa: 'DNS تخصصی گیمینگ و رفع تحریم ایران برای کاهش پینگ در EA FC، ولورانت و وارزون.',
    },
  },
  {
    id: 'electro',
    name: 'Electro',
    primary: '78.157.42.100',
    secondary: '78.157.42.101',
    doh: null,
    category: 'anti-sanction',
    sourceTag: 'PacketRaft',
    region: 'IR · Gaming',
    supportsAntiSanction: true,
    ispHint: { en: 'Console & PC Gaming · Anti-Sanction', fa: 'کنسول و پی‌سی گیمینگ · رفع تحریم' },
    description: {
      en: 'Popular anti-sanction gaming DNS tuned for PC, PlayStation, and Xbox lobbies.',
      fa: 'DNS محبوب گیمینگ و رفع تحریم بهینه‌شده برای کامپیوتر و کنسول‌های بازی.',
    },
  },
  {
    id: 'shecan_free',
    name: 'Shecan Free',
    primary: '178.22.122.100',
    secondary: '185.51.200.2',
    doh: 'https://free.shecan.ir/dns-query',
    category: 'anti-sanction',
    sourceTag: 'PacketRaft',
    region: 'IR · Anti-Sanction',
    supportsAntiSanction: true,
    ispHint: { en: 'Launchers & Stores · DoH', fa: 'لانچرها و استورها · پشتیبانی DoH' },
    description: {
      en: 'Reliable Iranian anti-sanction resolver with DoH support for Epic, EA, and Steam logins.',
      fa: 'سرویس رفع تحریم پایدار با پشتیبانی از DoH برای ورود به لانچرهای بازی و استورها.',
    },
  },
  {
    id: 'dns_403',
    name: '403.online',
    primary: '10.202.10.202',
    secondary: '10.202.10.102',
    doh: 'https://dns.403.online/dns-query',
    category: 'anti-sanction',
    sourceTag: 'PacketRaft',
    region: 'IR · Anti-Sanction',
    supportsAntiSanction: true,
    ispHint: { en: 'Gaming & Dev Anti-Sanction · DoH', fa: 'گیمینگ و رفع تحریم توسعه‌دهندگان · DoH' },
    description: {
      en: 'Fast domestic anti-sanction resolver with public DoH for gaming services and registries.',
      fa: 'سرویس رفع تحریم سریع با پشتیبانی از DoH برای سرویس‌های گیمینگ و دانلود آپدیت‌ها.',
    },
  },
  {
    id: 'shelter',
    name: 'Shelter',
    primary: '94.103.125.157',
    secondary: '94.103.125.158',
    doh: null,
    category: 'anti-sanction',
    sourceTag: 'PacketRaft',
    region: 'IR · Gaming',
    supportsAntiSanction: true,
    ispHint: { en: 'MCI / TCI · Call of Duty & EA FC', fa: 'همراه اول و مخابرات · Call of Duty و EA FC' },
    description: {
      en: 'Anti-sanction gaming resolver tuned for MCI, TCI, and Warzone/EA FC matchmaking.',
      fa: 'بهینه‌شده برای اینترنت همراه اول و مخابرات و مچ‌میکینگ Call of Duty و EA FC.',
    },
  },
  {
    id: 'begzar',
    name: 'Begzar',
    primary: '185.55.226.26',
    secondary: '185.55.225.25',
    doh: null,
    category: 'anti-sanction',
    sourceTag: 'PacketRaft',
    region: 'IR · Anti-Sanction',
    supportsAntiSanction: true,
    ispHint: { en: 'Anti-Sanction & Game Launchers', fa: 'رفع تحریم و لانچرهای بازی' },
    description: {
      en: 'Clean Iranian anti-sanction DNS effective for Battle.net, Riot, and EA launchers.',
      fa: 'DNS رفع تحریم مناسب برای باز کردن لانچرهای Riot، Battle.net و EA App.',
    },
  },
  {
    id: 'lagzero',
    name: 'LagZero',
    primary: '95.38.132.153',
    secondary: '95.38.132.152',
    doh: null,
    category: 'anti-sanction',
    sourceTag: 'PacketRaft',
    region: 'IR · Gaming',
    supportsAntiSanction: true,
    ispHint: { en: 'Low Jitter PC Gaming', fa: 'کاهش جیتر در بازی‌های پی‌سی' },
    description: {
      en: 'Route-aware Iranian gaming DNS focused on stable frame pacing and low jitter.',
      fa: 'DNS تخصصی با تمرکز بر ثبات مسیر و کاهش نوسان پینگ (جیتر) در بازی‌های آنلاین.',
    },
  },
  {
    id: 'lagslayer',
    name: 'LagSlayer',
    primary: '5.160.132.221',
    secondary: '5.160.132.222',
    doh: null,
    category: 'anti-sanction',
    sourceTag: 'PacketRaft',
    region: 'IR · Gaming',
    supportsAntiSanction: true,
    ispHint: { en: 'Packet Loss & Disconnect Reduction', fa: 'کاهش پکت‌لاس و قطعی میانه بازی' },
    description: {
      en: 'Gaming resolver targeting reduced packet loss and fewer mid-match disconnects.',
      fa: 'بهینه‌شده برای کاهش پکت‌لاس و جلوگیری از دیسکانکت شدن در وسط بازی.',
    },
  },
  {
    id: 'server_ir',
    name: 'Server.ir Cloud',
    primary: '194.104.158.48',
    secondary: '194.104.158.78',
    doh: null,
    category: 'anti-sanction',
    sourceTag: 'PacketRaft',
    region: 'IR · Cloud',
    supportsAntiSanction: true,
    ispHint: { en: 'Cloud Anti-Sanction Routing', fa: 'مسیر ابری رفع تحریم' },
    description: {
      en: 'Cloud-backed Iranian anti-sanction resolver hosted on high-capacity domestic nodes.',
      fa: 'سرویس رفع تحریم ابری میزبانی‌شده روی زیرساخت پرظرفیت داخلی.',
    },
  },
  {
    id: 'hostiran',
    name: 'HostIran',
    primary: '172.29.0.100',
    secondary: '172.29.2.100',
    doh: null,
    category: 'anti-sanction',
    sourceTag: 'PacketRaft',
    region: 'IR · Domestic',
    supportsAntiSanction: true,
    ispHint: { en: 'Stable Domestic Anti-Sanction', fa: 'رفع تحریم پایدار داخلی' },
    description: {
      en: 'Domestic anti-sanction resolver providing reliable local peering responses.',
      fa: 'سرویس رفع تحریم داخلی با پاسخ‌دهی پایدار روی شبکه‌های خانگی و ثابت.',
    },
  },
  {
    id: 'shatel_gaming',
    name: 'Shatel Gaming',
    primary: '85.15.1.14',
    secondary: '85.15.1.15',
    doh: null,
    category: 'anti-sanction',
    sourceTag: 'PacketRaft',
    region: 'IR · Shatel',
    supportsAntiSanction: true,
    ispHint: { en: 'Best for Shatel ISP Users', fa: 'بهترین گزینه برای کاربران شاتل' },
    description: {
      en: 'Shatel on-net resolver delivering ultra-low first-hop DNS latency for Shatel ISPs.',
      fa: 'سرور اختصاصی شبکه شاتل با کمترین تاخیر برای مشترکین ADSL و شاتل‌موبایل.',
    },
  },

  // =========================================================================
  // B. ExitLag & Pro Gaming Anycast Presets (13 Providers)
  // =========================================================================
  {
    id: 'cloudflare_gaming',
    name: 'Cloudflare Gaming Edge',
    primary: '1.1.1.1',
    secondary: '1.0.0.1',
    doh: 'https://cloudflare-dns.com/dns-query',
    category: 'gaming-pro',
    sourceTag: 'ExitLag',
    region: 'Global Anycast Edge',
    supportsAntiSanction: false,
    ispHint: { en: 'ExitLag Primary Anycast · Lowest DNS Ping', fa: 'انی‌کست اصلی ExitLag · کمترین تاخیر DNS' },
    description: {
      en: 'Ultra-low-latency Cloudflare Anycast edge resolver recommended for international game lobbies.',
      fa: 'سرور انی‌کست پرسرعت کلودفلر پیشنهادی ExitLag برای لابی‌ها و سرورهای بین‌المللی.',
    },
  },
  {
    id: 'cloudflare_secondary_edge',
    name: 'Cloudflare Secondary Edge',
    primary: '162.159.36.1',
    secondary: '162.159.46.1',
    doh: null,
    category: 'gaming-pro',
    sourceTag: 'ExitLag',
    region: 'Global Anycast Alt',
    supportsAntiSanction: false,
    ispHint: { en: 'Alternate Cloudflare PoP Routing', fa: 'مسیر جایگزین کلودفلر برای پینگ پایدار' },
    description: {
      en: 'Alternate Cloudflare Anycast prefix providing distinct BGP edge paths when 1.1.1.1 saturates.',
      fa: 'پیشوند جایگزین کلودفلر با مسیر BGP متفاوت برای زمانی که 1.1.1.1 شلوغ است.',
    },
  },
  {
    id: 'google',
    name: 'Google Public DNS',
    primary: '8.8.8.8',
    secondary: '8.8.4.4',
    doh: 'https://dns.google/dns-query',
    category: 'gaming-pro',
    sourceTag: 'ExitLag',
    region: 'Global · ECS Steering',
    supportsAntiSanction: false,
    ispHint: { en: 'Accurate Game CDN Steering', fa: 'مسیریابی دقیق نزدیک‌ترین سرور بازی' },
    description: {
      en: 'EDNS-client-subnet aware global resolver matching nearest game matchmaking relays.',
      fa: 'سرویس جهانی گوگل با مسیریابی دقیق به نزدیک‌ترین کلاستر سرورهای بازی.',
    },
  },
  {
    id: 'level3_gaming_1',
    name: 'Level3 / Lumen Gaming 1',
    primary: '4.2.2.1',
    secondary: '4.2.2.2',
    doh: null,
    category: 'gaming-pro',
    sourceTag: 'ExitLag',
    region: 'Global Tier-1 · 4.2.2.1/2',
    supportsAntiSanction: false,
    ispHint: { en: 'Fast Legacy Tier-1 Backbone', fa: 'بک‌بون سریع و کلاسیک 4.2.2.1 و 4.2.2.2' },
    description: {
      en: 'Zero-filtering Tier-1 anycast backbone pair (4.2.2.1 / 4.2.2.2) favored for FPS routing.',
      fa: 'زوج آی‌پی بدون فیلتر بک‌بون 4.2.2.1 و 4.2.2.2 با تاخیر پایین در بازی‌های شوتر.',
    },
  },
  {
    id: 'level3_gaming_2',
    name: 'Level3 / Lumen Gaming 2',
    primary: '4.2.2.3',
    secondary: '4.2.2.4',
    doh: null,
    category: 'gaming-pro',
    sourceTag: 'ExitLag',
    region: 'Global Tier-1 · 4.2.2.3/4',
    supportsAntiSanction: false,
    ispHint: { en: 'Backup Tier-1 Anycast 4.2.2.3/4', fa: 'مسیر جایگزین بک‌بون 4.2.2.3 و 4.2.2.4' },
    description: {
      en: 'Secondary Lumen backbone anycast resolver pair for direct EU/NA peering.',
      fa: 'زوج جایگزین انی‌کست لومن برای اتصال مستقیم به سرورهای اروپا و آمریکا.',
    },
  },
  {
    id: 'level3_gaming_3',
    name: 'Level3 / Lumen Gaming 3',
    primary: '4.2.2.5',
    secondary: '4.2.2.6',
    doh: null,
    category: 'gaming-pro',
    sourceTag: 'ExitLag',
    region: 'Global Tier-1 · 4.2.2.5/6',
    supportsAntiSanction: false,
    ispHint: { en: 'Extended Tier-1 Anycast 4.2.2.5/6', fa: 'انی‌کست پرسرعت 4.2.2.5 و 4.2.2.6' },
    description: {
      en: 'Third Lumen/Level3 global anycast pair bypassing congested ISP default resolvers.',
      fa: 'سومین زوج انی‌کست بک‌بون جهانی برای عبور از مسیرهای شلوغ اپراتورها.',
    },
  },
  {
    id: 'level3_primary',
    name: 'Level3 / Lumen Primary',
    primary: '209.244.0.3',
    secondary: '209.244.0.4',
    doh: null,
    category: 'gaming-pro',
    sourceTag: 'ExitLag',
    region: 'Global Tier-1 Core',
    supportsAntiSanction: false,
    ispHint: { en: 'Lumen Primary Backbone DNS', fa: 'هسته اصلی بک‌بون Tier-1 لومن' },
    description: {
      en: 'Primary recursive backbone endpoint operated by Lumen / Level3 Communications.',
      fa: 'سرویس اصلی شبکه بک‌بون Tier-1 لومن با پاسخ‌دهی مستقیم و پایدار.',
    },
  },
  {
    id: 'gcore',
    name: 'Gcore Middle East / EU',
    primary: '95.85.95.85',
    secondary: '2.56.220.2',
    doh: null,
    category: 'gaming-pro',
    sourceTag: 'ExitLag',
    region: 'ME · EU Gaming Edge',
    supportsAntiSanction: false,
    ispHint: { en: 'High-Speed Game Hosting Edge', fa: 'شبکه اج پرسرعت گیمینگ خاورمیانه و اروپا' },
    description: {
      en: 'Low-latency Middle East & European gaming cloud edge DNS operated by Gcore.',
      fa: 'DNS شبکه اج جهانی Gcore با مسیر بسیار سریع به سرورهای خاورمیانه و اروپا.',
    },
  },
  {
    id: 'quad9_unfiltered',
    name: 'Quad9 Unfiltered (Gaming)',
    primary: '9.9.9.10',
    secondary: '149.112.112.10',
    doh: null,
    category: 'gaming-pro',
    sourceTag: 'ExitLag',
    region: 'Global · Unfiltered',
    supportsAntiSanction: false,
    ispHint: { en: 'Zero-Blocklist Quad9 Anycast', fa: 'نسخه بدون فیلتر Quad9 ویژه بازی' },
    description: {
      en: 'Unfiltered Quad9 endpoint with no blocklist interference for anti-cheat and game APIs.',
      fa: 'نسخه بدون بلاک‌لیست Quad9 برای سازگاری کامل با آنتی‌چیت و سرویس‌های بازی.',
    },
  },
  {
    id: 'dns_sb',
    name: 'DNS.SB Global Anycast',
    primary: '185.222.222.222',
    secondary: '45.11.45.11',
    doh: 'https://doh.dns.sb/dns-query',
    category: 'gaming-pro',
    sourceTag: 'ExitLag',
    region: 'Global · Zero-Log Anycast',
    supportsAntiSanction: false,
    ispHint: { en: 'Privacy Anycast + Fast DoH', fa: 'انی‌کست سریع بدون لاگ + DoH' },
    description: {
      en: 'Independent anycast DNS with strong European and Asian peering and fast DoH.',
      fa: 'سرویس انی‌کست مستقل با مسیر سریع در اروپا و آسیا و پشتیبانی از DoH.',
    },
  },
  {
    id: 'dnspod_tencent',
    name: 'DNSPod / Tencent Gaming',
    primary: '119.29.29.29',
    secondary: '182.254.116.116',
    doh: null,
    category: 'gaming-pro',
    sourceTag: 'ExitLag',
    region: 'Asia · PUBG / Tencent',
    supportsAntiSanction: false,
    ispHint: { en: 'Best for PUBG / Tencent Servers', fa: 'بهترین گزینه برای پابجی و سرورهای تنسنت' },
    description: {
      en: 'Tencent-backed Anycast DNS ideal for PUBG Mobile, Arena Breakout, and Asian clusters.',
      fa: 'سرور اختصاصی تنسنت مناسب برای پابجی موبایل و کلاسترهای آسیایی.',
    },
  },
  {
    id: 'alidns',
    name: 'AliDNS Asia / ME',
    primary: '223.5.5.5',
    secondary: '223.6.6.6',
    doh: null,
    category: 'gaming-pro',
    sourceTag: 'ExitLag',
    region: 'Asia / Middle East Edge',
    supportsAntiSanction: false,
    ispHint: { en: 'Alibaba Cloud Gaming Anycast', fa: 'شبکه ابری علی‌بابا · آسیا و منطقه' },
    description: {
      en: 'High-capacity Alibaba Cloud public DNS tuned for Middle East & Asian mobile gaming.',
      fa: 'سرویس پرظرفیت علی‌بابا کلود مناسب بازی‌های سرور خاورمیانه و آسیا.',
    },
  },
  {
    id: 'iij_tokyo',
    name: 'IIJ Public DNS (Asia/Tokyo)',
    primary: '103.2.57.5',
    secondary: '103.2.57.6',
    doh: null,
    category: 'gaming-pro',
    sourceTag: 'ExitLag',
    region: 'Asia · Tokyo Backbone',
    supportsAntiSanction: false,
    ispHint: { en: 'Japan / East Asia Gaming Route', fa: 'مسیر مستقیم توکیو و شرق آسیا' },
    description: {
      en: 'Japanese Tier-1 carrier public resolver operated by Internet Initiative Japan.',
      fa: 'سرویس اپراتوری Tier-1 ژاپن مناسب بازی‌های سرور توکیو و شرق آسیا.',
    },
  },

  // =========================================================================
  // C. Full DNS Jumper Public & Security Registry (36 Providers)
  // =========================================================================
  {
    id: 'quad9_secure',
    name: 'Quad9 Secure',
    primary: '9.9.9.9',
    secondary: '149.112.112.112',
    doh: 'https://dns.quad9.net/dns-query',
    category: 'security-family',
    sourceTag: 'DNS Jumper',
    region: 'Global · EU/ME',
    supportsAntiSanction: false,
    ispHint: { en: 'Threat Blocking · Clean EU/ME Routes', fa: 'مسدودسازی تهدیدات · مسیر تمیز اروپا' },
    description: {
      en: 'Security-focused anycast resolver with strong European and Middle East peering.',
      fa: 'سرویس امنیتی انی‌کست با مسیر پایدار به سرورهای اروپا و خاورمیانه.',
    },
  },
  {
    id: 'opendns',
    name: 'Cisco OpenDNS',
    primary: '208.67.222.222',
    secondary: '208.67.220.220',
    doh: 'https://doh.opendns.com/dns-query',
    category: 'global-fast',
    sourceTag: 'DNS Jumper',
    region: 'Global Anycast',
    supportsAntiSanction: false,
    ispHint: { en: 'High Uptime · Consistent Routing', fa: 'آپتایم بالا و مسیریابی یکنواخت' },
    description: {
      en: 'Enterprise-grade global DNS with consistent resolution across EU and ME PoPs.',
      fa: 'زیرساخت جهانی سیسکو با پاسخ‌دهی یکنواخت برای سرورهای اروپا و خاورمیانه.',
    },
  },
  {
    id: 'opendns_family',
    name: 'Cisco OpenDNS FamilyShield',
    primary: '208.67.222.123',
    secondary: '208.67.220.123',
    doh: null,
    category: 'security-family',
    sourceTag: 'DNS Jumper',
    region: 'Global Anycast',
    supportsAntiSanction: false,
    ispHint: { en: 'FamilyShield Content Filter', fa: 'فیلتر محتوای خانوادگی سیسکو' },
    description: {
      en: 'Cisco FamilyShield resolver blocking adult sites and phishing automatically.',
      fa: 'سرویس FamilyShield سیسکو برای محافظت خانواده و مقابله با فیشینگ.',
    },
  },
  {
    id: 'cloudflare_malware',
    name: 'Cloudflare Malware Block',
    primary: '1.1.1.2',
    secondary: '1.0.0.2',
    doh: null,
    category: 'security-family',
    sourceTag: 'DNS Jumper',
    region: 'Global Anycast',
    supportsAntiSanction: false,
    ispHint: { en: 'Malware Blocking · Fast Anycast', fa: 'مسدودسازی بدافزار · انی‌کست سریع' },
    description: {
      en: 'Cloudflare anycast DNS with automatic malware domain filtering.',
      fa: 'DNS انی‌کست کلودفلر با مسدودسازی خودکار دامنه‌های مخرب.',
    },
  },
  {
    id: 'cloudflare_family',
    name: 'Cloudflare Family',
    primary: '1.1.1.3',
    secondary: '1.0.0.3',
    doh: null,
    category: 'security-family',
    sourceTag: 'DNS Jumper',
    region: 'Global Anycast',
    supportsAntiSanction: false,
    ispHint: { en: 'Malware + Adult Content Filter', fa: 'فیلتر بدافزار + محتوای خانواده' },
    description: {
      en: 'Cloudflare anycast DNS filtering both malware and adult domains.',
      fa: 'DNS خانوادگی کلودفلر با محافظت هم‌زمان در برابر بدافزار و محتوای نامناسب.',
    },
  },
  {
    id: 'verisign',
    name: 'Verisign Public',
    primary: '64.6.64.6',
    secondary: '64.6.65.6',
    doh: null,
    category: 'global-fast',
    sourceTag: 'DNS Jumper',
    region: 'Global · DNSSEC',
    supportsAntiSanction: false,
    ispHint: { en: 'High Stability · Fast Game Updates', fa: 'پایداری بالا · دانلود سریع آپدیت‌ها' },
    description: {
      en: 'DNSSEC-validating public DNS backed by Verisign global anycast.',
      fa: 'سرویس عمومی وری‌ساین با تایید DNSSEC و پایداری بسیار بالا.',
    },
  },
  {
    id: 'neustar_ultra',
    name: 'Neustar UltraDNS',
    primary: '156.154.70.1',
    secondary: '156.154.71.1',
    doh: null,
    category: 'global-fast',
    sourceTag: 'DNS Jumper',
    region: 'Global · Security Anycast',
    supportsAntiSanction: false,
    ispHint: { en: 'Reliable Unfiltered Resolution', fa: 'تفکیک سریع و بدون محدودیت' },
    description: {
      en: 'Unfiltered Neustar Security Services recursive DNS.',
      fa: 'سرویس بدون فیلتر Neustar با سرعت بالا در تفکیک دامنه‌ها.',
    },
  },
  {
    id: 'neustar_threat',
    name: 'Neustar Threat Protection',
    primary: '156.154.70.2',
    secondary: '156.154.71.2',
    doh: null,
    category: 'security-family',
    sourceTag: 'DNS Jumper',
    region: 'Global · Security',
    supportsAntiSanction: false,
    ispHint: { en: 'Phishing & Malware Block', fa: 'مسدودسازی فیشینگ و بدافزار' },
    description: {
      en: 'Neustar threat-filtering DNS blocking malicious domains at query time.',
      fa: 'محافظت بلادرنگ در برابر فیشینگ، بدافزار و دامنه‌های آلوده.',
    },
  },
  {
    id: 'comodo',
    name: 'Comodo Secure DNS',
    primary: '8.26.56.26',
    secondary: '8.20.247.20',
    doh: null,
    category: 'security-family',
    sourceTag: 'DNS Jumper',
    region: 'Global · Security',
    supportsAntiSanction: false,
    ispHint: { en: 'Web Threat Shield', fa: 'سپر امنیتی وب کومودو' },
    description: {
      en: 'Real-time threat intelligence DNS blocking malware and spyware domains.',
      fa: 'سرویس امنیتی کومودو برای جلوگیری از اتصال به سایت‌های مخرب.',
    },
  },
  {
    id: 'norton',
    name: 'Norton ConnectSafe',
    primary: '199.85.126.10',
    secondary: '199.85.127.10',
    doh: null,
    category: 'security-family',
    sourceTag: 'DNS Jumper',
    region: 'Global · Security',
    supportsAntiSanction: false,
    ispHint: { en: 'Malware & Scam Protection', fa: 'محافظت ضدبدافزار نورتون' },
    description: {
      en: 'Classic Norton security DNS policy A (malicious & phishing protection).',
      fa: 'DNS امنیتی نورتون با فیلتر خودکار سایت‌های مخرب و کلاهبرداری.',
    },
  },
  {
    id: 'safedns',
    name: 'SafeDNS',
    primary: '195.46.39.39',
    secondary: '195.46.39.40',
    doh: null,
    category: 'security-family',
    sourceTag: 'DNS Jumper',
    region: 'Global · EU/RU',
    supportsAntiSanction: false,
    ispHint: { en: 'Cloud Security Filter', fa: 'فیلترینگ ابری امنیتی' },
    description: {
      en: 'Anycast cloud-filtered DNS providing malware and botnet defense.',
      fa: 'سرویس ابری SafeDNS با محافظت در برابر بات‌نت و بدافزارها.',
    },
  },
  {
    id: 'cleanbrowsing_security',
    name: 'CleanBrowsing Security',
    primary: '185.228.168.9',
    secondary: '185.228.169.9',
    doh: null,
    category: 'security-family',
    sourceTag: 'DNS Jumper',
    region: 'Global Anycast',
    supportsAntiSanction: false,
    ispHint: { en: 'Phishing & Malware Only', fa: 'فقط مسدودسازی بدافزار و فیشینگ' },
    description: {
      en: 'CleanBrowsing security filter blocking spam, malware, and phishing domains.',
      fa: 'محافظت امنیتی بدون سانسور محتوا در برابر فیشینگ و بدافزار.',
    },
  },
  {
    id: 'cleanbrowsing_adult',
    name: 'CleanBrowsing Adult Filter',
    primary: '185.228.168.10',
    secondary: '185.228.169.10',
    doh: null,
    category: 'security-family',
    sourceTag: 'DNS Jumper',
    region: 'Global Anycast',
    supportsAntiSanction: false,
    ispHint: { en: 'Adult + Security Filter', fa: 'فیلتر محتوای بزرگسالان + امنیتی' },
    description: {
      en: 'Blocks adult content along with malicious and phishing domains.',
      fa: 'مسدودسازی محتوای بزرگسالان همراه با محافظت ضدبدافزار.',
    },
  },
  {
    id: 'cleanbrowsing_family',
    name: 'CleanBrowsing Family',
    primary: '185.228.168.168',
    secondary: '185.228.169.168',
    doh: null,
    category: 'security-family',
    sourceTag: 'DNS Jumper',
    region: 'Global Anycast',
    supportsAntiSanction: false,
    ispHint: { en: 'Strict Kid-Safe Mode', fa: 'حالت کاملاً ایمن کودک و خانواده' },
    description: {
      en: 'Enforces safe search and blocks adult, proxy, and malicious domains.',
      fa: 'اجبار جستجوی ایمن و مسدودسازی محتوای نامناسب برای خانواده.',
    },
  },
  {
    id: 'alternate_dns',
    name: 'Alternate DNS',
    primary: '76.76.19.19',
    secondary: '76.223.122.150',
    doh: null,
    category: 'global-fast',
    sourceTag: 'DNS Jumper',
    region: 'Global Anycast',
    supportsAntiSanction: false,
    ispHint: { en: 'Fast Ad & Telemetry Trim', fa: 'سریع با کاهش تبلیغات مزاحم' },
    description: {
      en: 'Lightweight public DNS minimizing ad redirects while keeping game routing snappy.',
      fa: 'DNS سبک برای حذف ریدایرکت‌های تبلیغاتی بدون افت سرعت بازی.',
    },
  },
  {
    id: 'adguard_default',
    name: 'AdGuard Default',
    primary: '94.140.14.14',
    secondary: '94.140.15.15',
    doh: 'https://dns.adguard-dns.com/dns-query',
    category: 'security-family',
    sourceTag: 'DNS Jumper',
    region: 'Global · AdBlock',
    supportsAntiSanction: false,
    ispHint: { en: 'Ads + Trackers Blocked · DoH', fa: 'حذف تبلیغات و ردیاب‌ها · DoH' },
    description: {
      en: 'AdGuard DNS filtering trackers, banners, and phishing domains cleanly.',
      fa: 'مسدودسازی تبلیغات و ردیاب‌ها در کل سیستم بدون نیاز به افزونه.',
    },
  },
  {
    id: 'adguard_unfiltered',
    name: 'AdGuard Unfiltered',
    primary: '94.140.14.140',
    secondary: '94.140.14.141',
    doh: 'https://unfiltered.adguard-dns.com/dns-query',
    category: 'global-fast',
    sourceTag: 'DNS Jumper',
    region: 'Global · Unfiltered',
    supportsAntiSanction: false,
    ispHint: { en: 'Zero Blocking · Anti-Cheat Safe', fa: 'بدون فیلتر · سازگار با آنتی‌چیت' },
    description: {
      en: 'Pure unfiltered AdGuard endpoint so game telemetry and anti-cheat never break.',
      fa: 'نسخه بدون مسدودسازی ادگارد برای عملکرد بی‌نقص آنتی‌چیت و سرورهای بازی.',
    },
  },
  {
    id: 'adguard_family',
    name: 'AdGuard Family',
    primary: '94.140.14.15',
    secondary: '94.140.15.16',
    doh: null,
    category: 'security-family',
    sourceTag: 'DNS Jumper',
    region: 'Global · Family',
    supportsAntiSanction: false,
    ispHint: { en: 'Ads + Adult + SafeSearch', fa: 'حذف تبلیغات + خانواده + جستجوی ایمن' },
    description: {
      en: 'Blocks ads, trackers, and adult sites with SafeSearch enforced.',
      fa: 'ترکیب حذف تبلیغات و فیلترینگ محتوای نامناسب برای سیستم‌های خانگی.',
    },
  },
  {
    id: 'controld_unfiltered',
    name: 'Control D Unfiltered',
    primary: '76.76.2.0',
    secondary: '76.76.10.0',
    doh: 'https://freedns.controld.com/p0',
    category: 'global-fast',
    sourceTag: 'DNS Jumper',
    region: 'Global · Unfiltered',
    supportsAntiSanction: false,
    ispHint: { en: 'Fast p0 Anycast + DoH', fa: 'انی‌کست سریع p0 بدون فیلتر' },
    description: {
      en: 'Fast anycast p0 unfiltered DNS operated on global low-latency PoPs.',
      fa: 'سرویس سریع و بدون فیلتر p0 روی زیرساخت انی‌کست جهانی.',
    },
  },
  {
    id: 'controld_malware',
    name: 'Control D Malware',
    primary: '76.76.2.1',
    secondary: '76.76.10.1',
    doh: null,
    category: 'security-family',
    sourceTag: 'DNS Jumper',
    region: 'Global · Security',
    supportsAntiSanction: false,
    ispHint: { en: 'p1 Malware Filter', fa: 'فیلتر ضدبدافزار p1' },
    description: {
      en: 'Control D p1 resolver filtering malware and phishing endpoints.',
      fa: 'سرویس Control D p1 برای مسدودسازی سایت‌های مخرب و فیشینگ.',
    },
  },
  {
    id: 'nextdns',
    name: 'NextDNS Public',
    primary: '45.90.28.190',
    secondary: '45.90.30.190',
    doh: 'https://dns.nextdns.io',
    category: 'global-fast',
    sourceTag: 'DNS Jumper',
    region: 'Global Ultra-Low Hop',
    supportsAntiSanction: false,
    ispHint: { en: 'Ultra-Low Hop Anycast + DoH', fa: 'کمترین هاپ انی‌کست + DoH' },
    description: {
      en: 'Modern ultra-low-latency anycast network with minimal hop distance.',
      fa: 'شبکه مدرن انی‌کست با حداقل هاپ و پشتیبانی کامل از DoH.',
    },
  },
  {
    id: 'mullvad',
    name: 'Mullvad Public DNS',
    primary: '194.242.2.2',
    secondary: '193.19.108.2',
    doh: 'https://dns.mullvad.net/dns-query',
    category: 'global-fast',
    sourceTag: 'DNS Jumper',
    region: 'Europe · Zero-Log',
    supportsAntiSanction: false,
    ispHint: { en: 'Zero-Log EU Privacy + DoH', fa: 'بدون ثبت لاگ اروپا + DoH' },
    description: {
      en: 'Strict no-logging European DNS operated by Mullvad in Sweden.',
      fa: 'سرویس اروپایی کاملاً بدون لاگ در سوئد با پشتیبانی از DoH.',
    },
  },
  {
    id: 'libredns',
    name: 'LibreDNS',
    primary: '116.202.176.26',
    secondary: '147.135.76.183',
    doh: 'https://doh.libredns.gr/dns-query',
    category: 'global-fast',
    sourceTag: 'DNS Jumper',
    region: 'Europe · Germany/GR',
    supportsAntiSanction: false,
    ispHint: { en: 'Uncensored EU Peering + DoH', fa: 'پیرینگ مستقیم آلمان و اروپا + DoH' },
    description: {
      en: 'Community-run uncensored German/European resolver with public DoH.',
      fa: 'سرویس مستقل اروپایی میزبانی‌شده در آلمان بدون سانسور و با پشتیبانی DoH.',
    },
  },
  {
    id: 'uncensoreddns',
    name: 'UncensoredDNS',
    primary: '91.239.100.100',
    secondary: '89.233.43.71',
    doh: null,
    category: 'global-fast',
    sourceTag: 'DNS Jumper',
    region: 'Europe · Denmark',
    supportsAntiSanction: false,
    ispHint: { en: 'Nordic Anycast Direct', fa: 'انی‌کست مستقیم شمال اروپا' },
    description: {
      en: 'Long-running unfiltered Danish DNS resolver without logging or censorship.',
      fa: 'سرویس بدون سانسور و بدون لاگ دانمارکی برای اتصال مستقیم به اروپا.',
    },
  },
  {
    id: 'wikimedia_dns',
    name: 'Wikimedia DNS',
    primary: '185.71.138.138',
    secondary: '185.71.138.139',
    doh: null,
    category: 'global-fast',
    sourceTag: 'DNS Jumper',
    region: 'Global · No-Log',
    supportsAntiSanction: false,
    ispHint: { en: 'Non-Profit Unfiltered Resolver', fa: 'سرویس غیرانتفاعی و بدون فیلتر ویکی‌مدیا' },
    description: {
      en: 'Privacy-preserving public DNS operated by the Wikimedia Foundation.',
      fa: 'DNS عمومی بدون ثبت اطلاعات کاربران تحت مدیریت بنیاد ویکی‌مدیا.',
    },
  },
  {
    id: 'cira_canadian_shield',
    name: 'CIRA Canadian Shield',
    primary: '149.112.121.10',
    secondary: '149.112.122.10',
    doh: null,
    category: 'security-family',
    sourceTag: 'DNS Jumper',
    region: 'Global · Security',
    supportsAntiSanction: false,
    ispHint: { en: 'Malware & Phishing Protection', fa: 'محافظت امنیتی CIRA' },
    description: {
      en: 'Private protected DNS shielding against malware and phishing hosts.',
      fa: 'سرویس امنیتی حافظ حریم خصوصی برای جلوگیری از دامنه‌های مخرب.',
    },
  },
  {
    id: 'hurricane_electric',
    name: 'Hurricane Electric',
    primary: '74.82.42.42',
    secondary: '2001:470:20::2',
    doh: null,
    category: 'global-fast',
    sourceTag: 'DNS Jumper',
    region: 'Global Tier-1 IPv4/IPv6',
    supportsAntiSanction: false,
    ispHint: { en: 'HE.net Tier-1 Anycast', fa: 'بک‌بون جهانی HE.net' },
    description: {
      en: 'Carrier-grade Tier-1 resolver operated directly by Hurricane Electric.',
      fa: 'سرویس اپراتوری Tier-1 متعلق به شبکه جهانی Hurricane Electric.',
    },
  },
  {
    id: 'dns_watch',
    name: 'DNS.Watch',
    primary: '84.200.69.80',
    secondary: '84.200.70.40',
    doh: null,
    category: 'global-fast',
    sourceTag: 'DNS Jumper',
    region: 'Europe · Germany',
    supportsAntiSanction: false,
    ispHint: { en: 'Fast German Direct DNS', fa: 'پینگ پایین آلمان و فرانکفورت' },
    description: {
      en: 'Zero-censorship German resolver offering direct routes toward EU game servers.',
      fa: 'سرور سریع آلمانی برای مسیرهای مستقیم به سرورهای فرانکفورت و اروپا.',
    },
  },
  {
    id: 'freenom_world',
    name: 'Freenom World',
    primary: '80.80.80.80',
    secondary: '80.80.81.81',
    doh: null,
    category: 'global-fast',
    sourceTag: 'DNS Jumper',
    region: 'Global Anycast',
    supportsAntiSanction: false,
    ispHint: { en: 'Anonymous Fast Anycast', fa: 'انی‌کست سریع و ناشناس' },
    description: {
      en: 'High-speed anonymous global anycast resolver.',
      fa: 'سرویس انی‌کست جهانی سریع با تمرکز بر حریم خصوصی.',
    },
  },
  {
    id: 'ntt_global',
    name: 'NTT Global',
    primary: '129.250.35.250',
    secondary: '129.250.35.251',
    doh: null,
    category: 'global-fast',
    sourceTag: 'DNS Jumper',
    region: 'ME / Asia Tier-1',
    supportsAntiSanction: false,
    ispHint: { en: 'Middle East & Asia Tier-1 Routing', fa: 'مسیریابی قوی خاورمیانه و آسیا' },
    description: {
      en: 'Tier-1 backbone resolver delivering clean Dubai, Singapore, and Tokyo routes.',
      fa: 'سرویس بک‌بون Tier-1 با مسیرهای مستقیم به دبی، سنگاپور و آسیا.',
    },
  },
  {
    id: 'yandex_basic',
    name: 'Yandex Basic',
    primary: '77.88.8.8',
    secondary: '77.88.8.1',
    doh: null,
    category: 'global-fast',
    sourceTag: 'DNS Jumper',
    region: 'RU / CIS Anycast',
    supportsAntiSanction: false,
    ispHint: { en: 'Fast CIS / Regional Anycast', fa: 'سریع در منطقه و سرورهای روسیه/اروپا' },
    description: {
      en: 'Unfiltered Yandex DNS with low regional ping toward Eurasia and Eastern Europe.',
      fa: 'سرویس بدون فیلتر یاندکس با پینگ پایین در مسیرهای اوراسیا و شرق اروپا.',
    },
  },
  {
    id: 'yandex_safe',
    name: 'Yandex Safe',
    primary: '77.88.8.88',
    secondary: '77.88.8.2',
    doh: null,
    category: 'security-family',
    sourceTag: 'DNS Jumper',
    region: 'RU / CIS Security',
    supportsAntiSanction: false,
    ispHint: { en: 'Botnet & Fraud Protection', fa: 'محافظت در برابر بدافزار و فیشینگ' },
    description: {
      en: 'Yandex DNS tier blocking fraudulent and virus-hosting sites.',
      fa: 'نسخه امن یاندکس برای جلوگیری از دسترسی به سایت‌های آلوده و فیشینگ.',
    },
  },
  {
    id: 'yandex_family',
    name: 'Yandex Family',
    primary: '77.88.8.7',
    secondary: '77.88.8.3',
    doh: null,
    category: 'security-family',
    sourceTag: 'DNS Jumper',
    region: 'RU / CIS Family',
    supportsAntiSanction: false,
    ispHint: { en: 'Family Filter + SafeSearch', fa: 'فیلتر خانواده + جستجوی ایمن' },
    description: {
      en: 'Yandex family resolver filtering adult websites and infected hosts.',
      fa: 'نسخه خانوادگی یاندکس با فیلتر محتوای بزرگسالان و بدافزار.',
    },
  },
  {
    id: 'dns_114',
    name: '114DNS',
    primary: '114.114.114.114',
    secondary: '114.114.115.115',
    doh: null,
    category: 'global-fast',
    sourceTag: 'DNS Jumper',
    region: 'Asia Global',
    supportsAntiSanction: false,
    ispHint: { en: 'Asia Regional Public Resolver', fa: 'سرویس عمومی آسیا' },
    description: {
      en: 'Widely deployed Asian public DNS resolver included in the DNS Jumper registry.',
      fa: 'سرویس عمومی شناخته‌شده آسیا در فهرست استاندارد DNS Jumper.',
    },
  },
  {
    id: 'puntcat',
    name: 'puntCAT',
    primary: '109.69.8.51',
    secondary: '2a00:1508:0:4::9',
    doh: null,
    category: 'global-fast',
    sourceTag: 'DNS Jumper',
    region: 'Europe · Spain/EU',
    supportsAntiSanction: false,
    ispHint: { en: 'Unfiltered Western EU Resolver', fa: 'سرور بدون فیلتر جنوب غرب اروپا' },
    description: {
      en: 'Open European recursive resolver operated by Fundació puntCAT.',
      fa: 'سرویس عمومی اروپایی بدون فیلتر با مسیر مستقیم به سرورهای غرب اروپا.',
    },
  },
  {
    id: 'swiss_privacy',
    name: 'Swiss Privacy Foundation',
    primary: '77.109.148.136',
    secondary: '77.109.148.137',
    doh: null,
    category: 'global-fast',
    sourceTag: 'DNS Jumper',
    region: 'Europe · Switzerland',
    supportsAntiSanction: false,
    ispHint: { en: 'Swiss Zero-Log Direct Resolver', fa: 'سرور سوئیس بدون ثبت لاگ' },
    description: {
      en: 'Swiss-hosted uncensored public DNS prioritizing user privacy.',
      fa: 'سرویس عمومی بدون سانسور میزبانی‌شده در سوئیس با حفظ کامل حریم خصوصی.',
    },
  },
];

/**
 * Curated IPv6 resolver pairs for dual-stack / IPv6-capable operators (e.g. Irancell & MCI).
 */
export const GAMING_DNS_IPV6_MAP: Readonly<Record<string, { primary: string; secondary: string }>> = {
  cloudflare_gaming: { primary: '2606:4700:4700::1111', secondary: '2606:4700:4700::1001' },
  cloudflare_secondary_edge: { primary: '2606:4700:4700::1001', secondary: '2606:4700:4700::1111' },
  cloudflare_malware: { primary: '2606:4700:4700::1112', secondary: '2606:4700:4700::1002' },
  cloudflare_family: { primary: '2606:4700:4700::1113', secondary: '2606:4700:4700::1003' },
  google: { primary: '2001:4860:4860::8888', secondary: '2001:4860:4860::8844' },
  quad9_secure: { primary: '2620:fe::fe', secondary: '2620:fe::9' },
  quad9_unfiltered: { primary: '2620:fe::10', secondary: '2620:fe::fe:10' },
  nextdns: { primary: '2a07:a8c0::', secondary: '2a07:a8c1::' },
  adguard_default: { primary: '2a10:50c0::ad1:ff', secondary: '2a10:50c0::ad2:ff' },
  adguard_unfiltered: { primary: '2a10:50c0::1:ff', secondary: '2a10:50c0::2:ff' },
  adguard_family: { primary: '2a10:50c0::bad1:ff', secondary: '2a10:50c0::bad2:ff' },
  controld_unfiltered: { primary: '2606:1a40::', secondary: '2606:1a40:1::' },
  controld_malware: { primary: '2606:1a40::1', secondary: '2606:1a40:1::1' },
  opendns: { primary: '2620:119:35::35', secondary: '2620:119:53::53' },
  opendns_family: { primary: '2620:119:35::123', secondary: '2620:119:53::123' },
  mullvad: { primary: '2a07:e340::2', secondary: '2a07:e340::3' },
  dns_sb: { primary: '2a09::', secondary: '2a11::' },
  cleanbrowsing_security: { primary: '2a0d:2a00:1::2', secondary: '2a0d:2a00:2::2' },
  cleanbrowsing_adult: { primary: '2a0d:2a00:1::1', secondary: '2a0d:2a00:2::1' },
  cleanbrowsing_family: { primary: '2a0d:2a00:1::', secondary: '2a0d:2a00:2::' },
  yandex_basic: { primary: '2a02:6b8::feed:0ff', secondary: '2a02:6b8:0:1::feed:0ff' },
  yandex_safe: { primary: '2a02:6b8::feed:bad', secondary: '2a02:6b8:0:1::feed:bad' },
  yandex_family: { primary: '2a02:6b8::feed:a11', secondary: '2a02:6b8:0:1::feed:a11' },
  alidns: { primary: '2400:3200::1', secondary: '2400:3200:baba::1' },
  puntcat: { primary: '2a00:1508:0:4::9', secondary: '2a00:1508:0:4::9' },
};

// Attach verified IPv6 pairs directly onto built-in provider objects
for (const provider of GAMING_DNS_PROVIDERS) {
  const v6 = GAMING_DNS_IPV6_MAP[provider.id];
  provider.ipv6Primary = v6?.primary ?? null;
  provider.ipv6Secondary = v6?.secondary ?? null;
}

export const GAMING_DNS_COUNTS = {
  all: GAMING_DNS_PROVIDERS.length,
  antiSanction: GAMING_DNS_PROVIDERS.filter((p) => p.category === 'anti-sanction').length,
  gamingPro: GAMING_DNS_PROVIDERS.filter((p) => p.category === 'gaming-pro').length,
  globalFast: GAMING_DNS_PROVIDERS.filter((p) => p.category === 'global-fast').length,
  securityFamily: GAMING_DNS_PROVIDERS.filter((p) => p.category === 'security-family').length,
  dnsJumperAll: GAMING_DNS_PROVIDERS.filter((p) => p.sourceTag === 'DNS Jumper').length,
  ipv6Supported: GAMING_DNS_PROVIDERS.filter((p) => Boolean(p.ipv6Primary)).length,
};

const VALID_CUSTOM_CATEGORIES = new Set<GamingDnsCategory>([
  'anti-sanction',
  'gaming-pro',
  'global-fast',
  'security-family',
]);

/**
 * Load user-saved custom DNS providers from localStorage safely.
 */
export function loadCustomGamingDns(): GamingDnsProvider[] {
  if (typeof localStorage === 'undefined') return [];
  try {
    const raw = localStorage.getItem(CUSTOM_GAMING_DNS_STORAGE_KEY);
    if (!raw) return [];
    const parsed: unknown = JSON.parse(raw);
    if (!Array.isArray(parsed)) return [];
    return parsed
      .filter(
        (item): item is Record<string, unknown> =>
          Boolean(item) &&
          typeof item === 'object' &&
          typeof (item as Record<string, unknown>).id === 'string' &&
          typeof (item as Record<string, unknown>).name === 'string' &&
          isValidDnsIpv4(String((item as Record<string, unknown>).primary || ''))
      )
      .map((item) => {
        const rawCat = String(item.category || '') as GamingDnsCategory;
        const category: GamingDnsCategory = VALID_CUSTOM_CATEGORIES.has(rawCat)
          ? rawCat
          : 'global-fast';
        const primary = String(item.primary).trim();
        const secondaryRaw = String(item.secondary || '').trim();
        return {
          id: String(item.id),
          name: String(item.name).trim().slice(0, 48) || `Custom (${primary})`,
          primary,
          secondary: isValidDnsIpv4(secondaryRaw) ? secondaryRaw : '',
          ipv6Primary: null,
          ipv6Secondary: null,
          doh: null,
          category,
          sourceTag: 'Custom' as const,
          region: 'Custom',
          supportsAntiSanction: category === 'anti-sanction',
          isCustom: true,
          ispHint: { en: 'User Custom DNS', fa: 'DNS اختصاصی کاربر' },
          description: {
            en: 'Saved custom DNS resolver tested alongside built-in providers.',
            fa: 'DNS اختصاصی ذخیره‌شده برای تست هم‌زمان با لیست پیش‌فرض.',
          },
        };
      });
  } catch {
    return [];
  }
}

/**
 * Persist custom DNS list to localStorage.
 */
export function saveCustomGamingDns(customList: GamingDnsProvider[]): void {
  if (typeof localStorage === 'undefined') return;
  try {
    const compact = customList.map((item) => ({
      id: item.id,
      name: item.name,
      primary: item.primary,
      secondary: item.secondary || '',
      category: item.category,
    }));
    localStorage.setItem(CUSTOM_GAMING_DNS_STORAGE_KEY, JSON.stringify(compact));
  } catch {
    // ignore storage errors
  }
}

/**
 * Validate and create a new custom Gaming DNS entry, persisting to localStorage.
 */
export function addCustomGamingDns(input: {
  name?: string;
  primary: string;
  secondary?: string;
  category?: GamingDnsCategory;
}):
  | { ok: true; provider: GamingDnsProvider; list: GamingDnsProvider[] }
  | { ok: false; error: string } {
  const primary = String(input?.primary || '').trim();
  const secondary = String(input?.secondary || '').trim();
  if (!isValidDnsIpv4(primary)) {
    return { ok: false, error: 'INVALID_PRIMARY_IP' };
  }
  if (secondary && !isValidDnsIpv4(secondary)) {
    return { ok: false, error: 'INVALID_SECONDARY_IP' };
  }
  const existing = loadCustomGamingDns();
  if (
    existing.some((p) => p.primary === primary) ||
    GAMING_DNS_PROVIDERS.some((p) => p.primary === primary)
  ) {
    return { ok: false, error: 'DUPLICATE_DNS_IP' };
  }
  const cleanName = String(input?.name || '').trim().slice(0, 48) || `Custom ${primary}`;
  const category: GamingDnsCategory =
    input?.category && VALID_CUSTOM_CATEGORIES.has(input.category)
      ? input.category
      : 'global-fast';

  const provider: GamingDnsProvider = {
    id: `custom_${Date.now()}_${Math.random().toString(36).slice(2, 6)}`,
    name: cleanName,
    primary,
    secondary,
    ipv6Primary: null,
    ipv6Secondary: null,
    doh: null,
    category,
    sourceTag: 'Custom',
    region: 'Custom',
    supportsAntiSanction: category === 'anti-sanction',
    isCustom: true,
    ispHint: { en: 'User Custom DNS', fa: 'DNS اختصاصی کاربر' },
    description: {
      en: 'Saved custom DNS resolver tested alongside built-in providers.',
      fa: 'DNS اختصاصی ذخیره‌شده برای تست هم‌زمان با لیست پیش‌فرض.',
    },
  };
  const next = [provider, ...existing];
  saveCustomGamingDns(next);
  return { ok: true, provider, list: next };
}

/**
 * Remove a custom DNS entry by ID.
 */
export function removeCustomGamingDns(id: string): GamingDnsProvider[] {
  const next = loadCustomGamingDns().filter((p) => p.id !== id);
  saveCustomGamingDns(next);
  return next;
}

export default GAMING_DNS_PROVIDERS;
