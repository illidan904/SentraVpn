export type OpenBridgeApp = 'hiddify' | 'singbox';

export const OPEN_BRIDGE_TOKEN_RE = /^[A-Za-z0-9_-]{8,128}$/;

export const FREE_SUB_PROFILE_TITLE = 'SentraVPN Free';
export const FREE_SUB_WEB_PAGE_URL = 'https://t.me/sentraconnect_bot';

const STORE_LINKS: Record<OpenBridgeApp, { label: string; ios: string; other: string }> = {
  hiddify: {
    label: 'Hiddify',
    ios: 'https://apps.apple.com/app/hiddify-proxy-vpn/id6596777532',
    other: 'https://github.com/hiddify/hiddify-app/releases/latest',
  },
  singbox: {
    label: 'sing-box',
    ios: 'https://apps.apple.com/app/sing-box-vt/id6673731168',
    other: 'https://github.com/SagerNet/sing-box/releases/latest',
  },
};

function escapeHtml(value: string): string {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function safeJsLiteral(value: string): string {
  return JSON.stringify(String(value ?? ''))
    .replace(/</g, '\\u003c')
    .replace(/>/g, '\\u003e')
    .replace(/&/g, '\\u0026')
    .replace(/\u2028/g, '\\u2028')
    .replace(/\u2029/g, '\\u2029');
}

export function normalizeOpenBridgeApp(raw: string): OpenBridgeApp | null {
  const normalized = (raw || '').trim().toLowerCase();
  if (normalized === 'hiddify' || normalized === 'singbox') {
    return normalized;
  }
  return null;
}

export function isValidOpenBridgeToken(raw: string): boolean {
  return OPEN_BRIDGE_TOKEN_RE.test((raw || '').trim());
}

export const STATIC_FREE_SHARD_COUNT = 20;

export interface StaticFreeShardUrls {
  shard: number;
  hiddifySubUrl: string;
  singboxSubUrl: string;
  iosSubUrl: string;
  hiddifyOpenUrl: string;
  singboxOpenUrl: string;
}

/**
 * Computes a deterministic shard index in `[0, shardCount - 1]` using FNV-1a 32-bit hashing.
 */
export function computeFreeUserShardIndex(
  userIdOrSeed: string | number,
  shardCount: number = STATIC_FREE_SHARD_COUNT
): number {
  const safeCount =
    Number.isInteger(shardCount) && shardCount > 0 ? shardCount : STATIC_FREE_SHARD_COUNT;
  const input = String(userIdOrSeed ?? '').trim() || '0';
  let hash = 0x811c9dc5;
  for (let i = 0; i < input.length; i++) {
    hash ^= input.charCodeAt(i);
    hash = Math.imul(hash, 0x01000193);
  }
  return (hash >>> 0) % safeCount;
}

/**
 * Validates and normalizes `STATIC_EDGE_BASE_URL` (must be strict HTTPS with no credentials).
 */
export function normalizeStaticEdgeBaseUrl(raw?: string | null): string | null {
  const trimmed = String(raw || '').trim();
  if (!trimmed || trimmed.length > 256) return null;
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== 'https:') return null;
    if (parsed.username || parsed.password) return null;
    const host = parsed.hostname.toLowerCase();
    if (!host || !host.includes('.') || host === 'localhost' || host.endsWith('.local')) {
      return null;
    }
    return parsed.origin.replace(/\/+$/, '');
  } catch {
    return null;
  }
}

/**
 * Builds Cloudflare Pages static edge URLs for a Free-tier user assigned deterministically
 * to one of 20 shards (`s0`..`s19`), eliminating Cloudflare Worker invocations.
 */
export function buildStaticFreeShardUrls(
  staticBaseUrl: string,
  userIdOrSeed: string | number
): StaticFreeShardUrls | null {
  const base = normalizeStaticEdgeBaseUrl(staticBaseUrl);
  if (!base) return null;
  const shard = computeFreeUserShardIndex(userIdOrSeed, STATIC_FREE_SHARD_COUNT);
  const hiddifySubUrl = `${base}/free/hiddify/s${shard}.txt`;
  const singboxSubUrl = `${base}/free/singbox/s${shard}.json`;
  const iosSubUrl = `${base}/free/ios/s${shard}.json`;
  const encodedName = encodeURIComponent(FREE_SUB_PROFILE_TITLE);
  return {
    shard,
    hiddifySubUrl,
    singboxSubUrl,
    iosSubUrl,
    hiddifyOpenUrl: `${base}/open.html?app=hiddify&sub=${encodeURIComponent(hiddifySubUrl)}&name=${encodedName}`,
    singboxOpenUrl: `${base}/open.html?app=singbox&sub=${encodeURIComponent(singboxSubUrl)}&name=${encodedName}`,
  };
}

export function buildOpenBridgeLinks(
  origin: string,
  app: OpenBridgeApp,
  token: string
): { subUrl: string; deepLink: string } {
  const safeOrigin = normalizeStaticEdgeBaseUrl(origin);
  const cleanToken = (token || '').trim();
  if (!safeOrigin) {
    throw new Error('Invalid bridge origin');
  }
  if (!OPEN_BRIDGE_TOKEN_RE.test(cleanToken)) {
    throw new Error('Invalid open bridge token');
  }
  const encodedToken = encodeURIComponent(cleanToken);
  const profileFragment = encodeURIComponent(FREE_SUB_PROFILE_TITLE);

  if (app === 'hiddify') {
    const subUrl = `${safeOrigin}/sub/${encodedToken}`;
    return {
      subUrl,
      deepLink: `hiddify://import/${subUrl}#${profileFragment}`,
    };
  }

  const subUrl = `${safeOrigin}/sub/${encodedToken}?format=singbox`;
  return {
    subUrl,
    deepLink: `sing-box://import-remote-profile?url=${encodeURIComponent(subUrl)}#${profileFragment}`,
  };
}

function isSafeOpenDeepLink(deepLink: string): boolean {
  return (
    deepLink.startsWith('hiddify://import/https://') ||
    deepLink.startsWith('sing-box://import-remote-profile?url=https%3A%2F%2F')
  );
}

const BRIDGE_PAGE_CSS = [
  ':root{color-scheme:dark}*{box-sizing:border-box}',
  'body{margin:0;min-height:100vh;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Tahoma,sans-serif;background:radial-gradient(circle at top,#132145,#090e1c 68%);color:#f8fafc;display:flex;align-items:center;justify-content:center;padding:20px}',
  '.card{width:100%;max-width:440px;background:rgba(17,25,45,.96);border:1px solid rgba(148,163,184,.22);border-radius:18px;padding:22px 18px;text-align:center}',
  '.badge{display:inline-block;font-size:12px;font-weight:700;color:#7dd3fc;background:rgba(14,165,233,.14);border:1px solid rgba(56,189,248,.28);border-radius:8px;padding:4px 10px;margin-bottom:12px}',
  'h1{font-size:19px;margin:0 0 8px}p{font-size:13px;line-height:1.7;color:#cbd5e1;margin:0 0 16px}',
  '.btn{display:flex;align-items:center;justify-content:center;width:100%;min-height:44px;border-radius:10px;font-size:14px;font-weight:700;text-decoration:none;cursor:pointer;border:none;margin-bottom:8px}',
  '.btn-primary{background:linear-gradient(135deg,#0284c7,#2563eb);color:#fff}',
  '.btn-secondary{background:#1e293b;color:#e2e8f0;border:1px solid rgba(148,163,184,.28)}',
  '.sub-box{margin:12px 0 14px;padding:10px;background:#090e1c;border:1px solid rgba(148,163,184,.2);border-radius:8px;font-family:ui-monospace,monospace;font-size:12px;color:#93c5fd;word-break:break-all;direction:ltr;text-align:left}',
  '.downloads{display:flex;gap:8px;margin-top:10px}.downloads a{flex:1;padding:9px 6px;border-radius:8px;background:#0f172a;border:1px solid rgba(148,163,184,.2);color:#94a3b8;text-decoration:none;font-size:12px;font-weight:600}',
  '.hint{font-size:12px;color:#94a3b8;margin:12px 0 0}',
].join('');

export function renderOpenBridgeHtmlResponse(params: {
  app: OpenBridgeApp;
  subUrl: string;
  deepLink: string;
}): Response {
  const meta = STORE_LINKS[params.app];
  const validSubUrl = params.subUrl.startsWith('https://') ? params.subUrl : '';
  const validDeepLink = isSafeOpenDeepLink(params.deepLink) ? params.deepLink : FREE_SUB_WEB_PAGE_URL;
  const safeDeepLinkHref = escapeHtml(validDeepLink);
  const safeSubUrlText = escapeHtml(validSubUrl);
  const jsDeepLink = safeJsLiteral(validDeepLink);
  const jsSubUrl = safeJsLiteral(validSubUrl);

  const html = `<!DOCTYPE html>
<html lang="fa" dir="rtl">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover" />
<meta name="referrer" content="no-referrer" />
<title>افزودن خودکار ${FREE_SUB_PROFILE_TITLE} به ${meta.label}</title>
<style>${BRIDGE_PAGE_CSS}</style>
</head>
<body>
<main class="card">
  <div class="badge">${FREE_SUB_PROFILE_TITLE} · آپدیت خودکار ۶ ساعته</div>
  <h1>در حال باز کردن ${meta.label}...</h1>
  <p>لینک اشتراک شما در حال انتقال به <strong>${meta.label}</strong> است.</p>
  <a class="btn btn-primary" href="${safeDeepLinkHref}" rel="noopener noreferrer">باز کردن در ${meta.label}</a>
  <button type="button" class="btn btn-secondary" id="copy-sub-btn">کپی لینک اشتراک خودآپدیت</button>
  <div class="sub-box" id="sub-url-box">${safeSubUrlText}</div>
  <div class="downloads">
    <a href="${escapeHtml(meta.ios)}" target="_blank" rel="noopener noreferrer">دانلود آیفون</a>
    <a href="${escapeHtml(meta.other)}" target="_blank" rel="noopener noreferrer">دانلود اندروید / دسکتاپ</a>
  </div>
  <p class="hint">پشتیبانی: @sentraconnect_bot</p>
</main>
<script>
(function(){
  var deepLink = ${jsDeepLink};
  var subUrl = ${jsSubUrl};
  var btn = document.getElementById('copy-sub-btn');
  if (btn) {
    btn.addEventListener('click', function () {
      var done = function () {
        btn.textContent = 'لینک اشتراک کپی شد';
        setTimeout(function () { btn.textContent = 'کپی لینک اشتراک خودآپدیت'; }, 2200);
      };
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(subUrl).then(done).catch(done);
      } else {
        done();
      }
    });
  }
  if (deepLink.indexOf('hiddify://import/https://') === 0 || deepLink.indexOf('sing-box://import-remote-profile?url=https%3A%2F%2F') === 0) {
    window.location.replace(deepLink);
  }
})();
</script>
</body>
</html>`;

  return new Response(html, {
    status: 200,
    headers: {
      'Content-Type': 'text/html; charset=utf-8',
      'Cache-Control': 'no-store',
      'X-Content-Type-Options': 'nosniff',
      'Referrer-Policy': 'no-referrer',
    },
  });
}
