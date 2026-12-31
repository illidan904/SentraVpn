export type OpenBridgeApp = 'hiddify' | 'singbox';

export const OPEN_BRIDGE_TOKEN_RE = /^[A-Za-z0-9_-]{8,128}$/;

export const FREE_SUB_PROFILE_TITLE = 'SentraVPN Free';
export const FREE_SUB_WEB_PAGE_URL = 'https://t.me/sentraconnect_bot';

const HIDDIFY_IOS_STORE_URL = 'https://apps.apple.com/app/hiddify-proxy-vpn/id6596777532';
const SINGBOX_IOS_STORE_URL = 'https://apps.apple.com/app/sing-box-vt/id6673731168';
const HIDDIFY_RELEASES_URL = 'https://github.com/hiddify/hiddify-app/releases/latest';
const SINGBOX_RELEASES_URL = 'https://github.com/SagerNet/sing-box/releases/latest';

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
  const safeCount = Number.isInteger(shardCount) && shardCount > 0 ? shardCount : STATIC_FREE_SHARD_COUNT;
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
  const safeOrigin = origin.replace(/\/+$/, '');
  const encodedToken = encodeURIComponent(token.trim());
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

export function renderOpenBridgeHtmlResponse(params: {
  app: OpenBridgeApp;
  subUrl: string;
  deepLink: string;
}): Response {
  const isHiddify = params.app === 'hiddify';
  const appLabel = isHiddify ? 'Hiddify' : 'sing-box';
  const storeUrl = isHiddify ? HIDDIFY_IOS_STORE_URL : SINGBOX_IOS_STORE_URL;
  const releasesUrl = isHiddify ? HIDDIFY_RELEASES_URL : SINGBOX_RELEASES_URL;
  const safeDeepLinkHref = escapeHtml(params.deepLink);
  const safeSubUrlText = escapeHtml(params.subUrl);
  const jsDeepLink = safeJsLiteral(params.deepLink);
  const jsSubUrl = safeJsLiteral(params.subUrl);

  const html = `<!DOCTYPE html>
<html lang="fa" dir="rtl">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover" />
  <title>افزودن خودکار اشتراک SentraVPN Free به ${appLabel}</title>
  <style>
    :root { color-scheme: dark; }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      min-height: 100vh;
      font-family: -apple-system, BlinkMacSystemFont, "SF Pro Text", "Segoe UI", Tahoma, sans-serif;
      background: radial-gradient(circle at top, #132145 0%, #090e1c 68%);
      color: #f8fafc;
      display: flex;
      align-items: center;
      justify-content: center;
      padding: 20px;
    }
    .card {
      width: 100%;
      max-width: 460px;
      background: rgba(17, 25, 45, 0.96);
      border: 1px solid rgba(148, 163, 184, 0.22);
      border-radius: 20px;
      padding: 24px 20px;
      box-shadow: 0 24px 48px rgba(0, 0, 0, 0.45);
      text-align: center;
    }
    .badge {
      display: inline-block;
      font-size: 12px;
      font-weight: 700;
      color: #7dd3fc;
      background: rgba(14, 165, 233, 0.14);
      border: 1px solid rgba(56, 189, 248, 0.28);
      border-radius: 10px;
      padding: 4px 12px;
      margin-bottom: 14px;
    }
    h1 { font-size: 20px; margin: 0 0 10px; line-height: 1.45; }
    p { font-size: 13.5px; line-height: 1.75; color: #cbd5e1; margin: 0 0 18px; }
    .btn {
      display: flex;
      align-items: center;
      justify-content: center;
      width: 100%;
      min-height: 46px;
      border-radius: 12px;
      font-size: 14.5px;
      font-weight: 700;
      text-decoration: none;
      cursor: pointer;
      border: none;
      margin-bottom: 10px;
      transition: opacity 0.15s ease;
    }
    .btn:active { opacity: 0.85; }
    .btn-primary {
      background: linear-gradient(135deg, #0284c7, #2563eb);
      color: #ffffff;
    }
    .btn-secondary {
      background: rgba(30, 41, 59, 0.92);
      color: #e2e8f0;
      border: 1px solid rgba(148, 163, 184, 0.28);
    }
    .sub-box {
      margin: 14px 0 16px;
      padding: 10px 12px;
      background: rgba(9, 14, 28, 0.85);
      border: 1px solid rgba(148, 163, 184, 0.2);
      border-radius: 10px;
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      font-size: 12px;
      color: #93c5fd;
      word-break: break-all;
      direction: ltr;
      text-align: left;
    }
    .downloads {
      display: flex;
      gap: 8px;
      margin-top: 12px;
    }
    .downloads a {
      flex: 1;
      padding: 10px 8px;
      border-radius: 10px;
      background: rgba(15, 23, 42, 0.8);
      border: 1px solid rgba(148, 163, 184, 0.2);
      color: #94a3b8;
      text-decoration: none;
      font-size: 12.5px;
      font-weight: 600;
    }
    .hint {
      font-size: 12px;
      color: #94a3b8;
      margin-top: 14px;
      margin-bottom: 0;
    }
  </style>
</head>
<body>
  <main class="card">
    <div class="badge">SentraVPN Free · آپدیت خودکار ساعتی</div>
    <h1>در حال باز کردن ${appLabel}...</h1>
    <p>لینک اشتراک نامحدود و خودآپدیت شما در حال انتقال به برنامه <strong>${appLabel}</strong> است. اگر برنامه به‌صورت خودکار باز نشد، دکمه زیر را لمس کنید.</p>
    <a class="btn btn-primary" href="${safeDeepLinkHref}" rel="noopener noreferrer">باز کردن در ${appLabel}</a>
    <button type="button" class="btn btn-secondary" id="copy-sub-btn">📋 کپی لینک اشتراک خودآپدیت</button>
    <div class="sub-box" id="sub-url-box">${safeSubUrlText}</div>
    <div class="downloads">
      <a href="${escapeHtml(storeUrl)}" target="_blank" rel="noopener noreferrer">دانلود آیفون (App Store)</a>
      <a href="${escapeHtml(releasesUrl)}" target="_blank" rel="noopener noreferrer">دانلود اندروید / دسکتاپ</a>
    </div>
    <p class="hint">پشتیبانی و بروزرسانی: @sentraconnect_bot</p>
  </main>
  <script>
    (function () {
      var deepLink = ${jsDeepLink};
      var subUrl = ${jsSubUrl};
      var copyBtn = document.getElementById('copy-sub-btn');
      if (copyBtn) {
        copyBtn.addEventListener('click', function () {
          var markCopied = function () {
            copyBtn.textContent = '✅ لینک اشتراک کپی شد';
            setTimeout(function () {
              copyBtn.textContent = '📋 کپی لینک اشتراک خودآپدیت';
            }, 2200);
          };
          if (navigator.clipboard && navigator.clipboard.writeText) {
            navigator.clipboard.writeText(subUrl).then(markCopied).catch(function () {
              fallbackCopy(subUrl, markCopied);
            });
          } else {
            fallbackCopy(subUrl, markCopied);
          }
        });
      }
      function fallbackCopy(text, done) {
        var el = document.createElement('textarea');
        el.value = text;
        el.setAttribute('readonly', '');
        el.style.position = 'fixed';
        el.style.opacity = '0';
        document.body.appendChild(el);
        el.select();
        try { document.execCommand('copy'); } catch (_) {}
        document.body.removeChild(el);
        done();
      }
      window.location.replace(deepLink);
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
