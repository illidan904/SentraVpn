import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import {
  GITHUB_LATEST_RELEASE_API_URL,
  GITHUB_LATEST_RELEASE_PAGE_URL,
  getLatestGithubRelease,
  isAllowedGithubDownloadUrl,
  normalizeReleaseVersion,
  parseGithubReleasePayload,
  resetGithubReleaseCacheForTests,
  sanitizeDownloadFilename,
} from '../githubReleases.ts';
import {
  setEdgeCacheOverrideForTests,
  resetEdgeOriginForTests,
} from '../edgeCache.ts';
import { routeRequest } from '../routes.ts';
import { handleTelegramWebhook } from '../telegramWebhook.ts';
import { resetAllWorkerCachesForTests } from '../workerCache.ts';
import type { Env } from '../types.ts';

function createInMemoryEdgeCache(): {
  cache: Cache;
  entries: Map<string, Response>;
  putCount: () => number;
} {
  const entries = new Map<string, Response>();
  let puts = 0;

  const cache = {
    async match(request: RequestInfo | URL): Promise<Response | undefined> {
      const key = typeof request === 'string' ? request : request instanceof URL ? request.toString() : request.url;
      const found = entries.get(key);
      return found ? found.clone() : undefined;
    },
    async put(request: RequestInfo | URL, response: Response): Promise<void> {
      const key = typeof request === 'string' ? request : request instanceof URL ? request.toString() : request.url;
      puts += 1;
      entries.set(key, response.clone());
    },
    async delete(request: RequestInfo | URL): Promise<boolean> {
      const key = typeof request === 'string' ? request : request instanceof URL ? request.toString() : request.url;
      return entries.delete(key);
    },
  } as unknown as Cache;

  return {
    cache,
    entries,
    putCount: () => puts,
  };
}

function createSqliteD1(): { db: D1Database; sqlite: DatabaseSync } {
  const sqlite = new DatabaseSync(':memory:');
  const schemaPath = path.resolve(import.meta.dirname, '../../schema.sql');
  const schemaSql = fs.readFileSync(schemaPath, 'utf8');
  for (const stmt of schemaSql.split(';').map((s) => s.trim()).filter(Boolean)) {
    sqlite.exec(stmt);
  }

  const db = {
    prepare(query: string) {
      let params: unknown[] = [];
      const stmtObj = {
        bind(...args: unknown[]) {
          params = args;
          return stmtObj;
        },
        async first<T = Record<string, unknown>>() {
          const row = sqlite.prepare(query).get(...(params as never[])) as T | undefined;
          return row ?? null;
        },
        async all<T = Record<string, unknown>>() {
          if (/^\s*SELECT/i.test(query)) {
            const rows = sqlite.prepare(query).all(...(params as never[])) as T[];
            return { success: true, results: rows, meta: { changes: 0 } };
          }
          const info = sqlite.prepare(query).run(...(params as never[]));
          return {
            success: true,
            results: [] as T[],
            meta: { last_row_id: Number(info.lastInsertRowid), changes: Number(info.changes) },
          };
        },
        async run() {
          const info = sqlite.prepare(query).run(...(params as never[]));
          return {
            success: true,
            meta: { last_row_id: Number(info.lastInsertRowid), changes: Number(info.changes) },
          };
        },
      };
      return stmtObj;
    },
    async batch<T = Record<string, unknown>>(stmts: Array<{ all: () => Promise<unknown> }>) {
      const results = [];
      for (const s of stmts) {
        results.push(await s.all());
      }
      return results as Array<D1Result<T>>;
    },
  } as unknown as D1Database;

  return { db, sqlite };
}

test('parseGithubReleasePayload prioritizes arm64/universal .apk and .exe/.msi assets while blocking unsafe URLs', () => {
  const parsedArm64 = parseGithubReleasePayload({
    tag_name: 'v1.0.14',
    published_at: '2026-12-01T09:15:00Z',
    html_url: 'https://github.com/illidan904/SentraVpn/releases/tag/v1.0.14',
    body: 'Improved Android stability and faster iOS updates.',
    assets: [
      {
        name: 'SentraVPN-Android-armeabi-v7a.apk',
        browser_download_url:
          'https://github.com/illidan904/SentraVpn/releases/download/v1.0.14/SentraVPN-Android-armeabi-v7a.apk',
        size: 30 * 1024 * 1024,
      },
      {
        name: 'SentraVPN-Android-Universal.apk',
        browser_download_url:
          'https://github.com/illidan904/SentraVpn/releases/download/v1.0.14/SentraVPN-Android-Universal.apk',
        size: 52 * 1024 * 1024,
      },
      {
        name: 'SentraVPN-Android-arm64-v8a.apk',
        browser_download_url:
          'https://github.com/illidan904/SentraVpn/releases/download/v1.0.14/SentraVPN-Android-arm64-v8a.apk',
        size: 41.5 * 1024 * 1024,
      },
      {
        name: 'SentraVPN-Windows-x64.msi',
        browser_download_url:
          'https://github.com/illidan904/SentraVpn/releases/download/v1.0.14/SentraVPN-Windows-x64.msi',
        size: 21 * 1024 * 1024,
      },
      {
        name: 'SentraVPN-Windows-Setup-x64.exe',
        browser_download_url:
          'https://github.com/illidan904/SentraVpn/releases/download/v1.0.14/SentraVPN-Windows-Setup-x64.exe',
        size: 18.4 * 1024 * 1024,
      },
      // Unsafe/untrusted SSRF URLs must be ignored
      {
        name: 'evil-arm64.apk',
        browser_download_url: 'http://169.254.169.254/latest/meta-data/evil.apk',
        size: 1024,
      },
    ],
  });

  assert.ok(parsedArm64);
  assert.equal(parsedArm64.version, '1.0.14');
  assert.equal(parsedArm64.publishedAt, '2026-12-01T09:15:00Z');
  assert.equal(parsedArm64.androidFilename, 'SentraVPN-Android-arm64-v8a.apk');
  assert.equal(parsedArm64.androidSizeMb, 41.5);
  assert.equal(parsedArm64.windowsFilename, 'SentraVPN-Windows-Setup-x64.exe');
  assert.equal(parsedArm64.windowsSizeMb, 18.4);
  assert.equal(parsedArm64.isFallback, false);

  // When arm64 is absent, universal .apk and .msi are picked properly
  const parsedUniversalMsi = parseGithubReleasePayload({
    tag_name: 'v1.0.15',
    published_at: '2026-12-02T10:00:00Z',
    assets: [
      {
        name: 'SentraVPN-Android-x86.apk',
        browser_download_url:
          'https://github.com/illidan904/SentraVpn/releases/download/v1.0.15/SentraVPN-Android-x86.apk',
        size: 25 * 1024 * 1024,
      },
      {
        name: 'SentraVPN-Android-Universal.apk',
        browser_download_url:
          'https://github.com/illidan904/SentraVpn/releases/download/v1.0.15/SentraVPN-Android-Universal.apk',
        size: 48 * 1024 * 1024,
      },
      {
        name: 'SentraVPN-Installer.msi',
        browser_download_url:
          'https://github.com/illidan904/SentraVpn/releases/download/v1.0.15/SentraVPN-Installer.msi',
        size: 22 * 1024 * 1024,
      },
    ],
  });

  assert.ok(parsedUniversalMsi);
  assert.equal(parsedUniversalMsi.androidFilename, 'SentraVPN-Android-Universal.apk');
  assert.equal(parsedUniversalMsi.windowsFilename, 'SentraVPN-Installer.msi');

  // Security helper checks
  assert.equal(isAllowedGithubDownloadUrl('http://github.com/illidan904/SentraVpn/releases/latest'), false);
  assert.equal(isAllowedGithubDownloadUrl('https://github.com/otheruser/otherrepo/releases/download/v1/a.apk'), false);
  assert.equal(isAllowedGithubDownloadUrl('https://127.0.0.1/a.apk'), false);
  assert.equal(normalizeReleaseVersion('v1.0.39'), '1.0.39');
  assert.equal(normalizeReleaseVersion('  V1.0.39  '), '1.0.39');
  assert.equal(normalizeReleaseVersion('1.0.39'), '1.0.39');
  assert.equal(
    sanitizeDownloadFilename('../../bad\r\nname"x.apk', 'fallback.apk'),
    'bad-name-x.apk'
  );
});

test('getLatestGithubRelease sends User-Agent + optional GITHUB_TOKEN, caches 600s in caches.default, and falls back on errors', async () => {
  resetGithubReleaseCacheForTests();
  resetEdgeOriginForTests();
  const memEdge = createInMemoryEdgeCache();
  setEdgeCacheOverrideForTests(memEdge.cache);

  const originalFetch = globalThis.fetch;
  let fetchCount = 0;
  let seenUserAgent: string | null = null;
  let seenAuth: string | null = null;

  globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
    assert.equal(url, GITHUB_LATEST_RELEASE_API_URL);
    fetchCount += 1;
    const hdrs = new Headers(init?.headers);
    seenUserAgent = hdrs.get('User-Agent');
    seenAuth = hdrs.get('Authorization');

    return new Response(
      JSON.stringify({
        tag_name: 'v1.0.14',
        published_at: '2026-12-01T08:00:00Z',
        html_url: 'https://github.com/illidan904/SentraVpn/releases/tag/v1.0.14',
        body: 'Latest build',
        assets: [
          {
            name: 'SentraVPN-Android-arm64-v8a.apk',
            browser_download_url:
              'https://github.com/illidan904/SentraVpn/releases/download/v1.0.14/SentraVPN-Android-arm64-v8a.apk',
            size: 40 * 1024 * 1024,
          },
          {
            name: 'SentraVPN-Windows-Setup-x64.exe',
            browser_download_url:
              'https://github.com/illidan904/SentraVpn/releases/download/v1.0.14/SentraVPN-Windows-Setup-x64.exe',
            size: 20 * 1024 * 1024,
          },
        ],
      }),
      { status: 200, headers: { 'Content-Type': 'application/json' } }
    );
  }) as typeof fetch;

  const env = {
    PUBLIC_BASE_URL: 'https://pol.cyberservice.sbs',
    GITHUB_TOKEN: 'ghp_test_token_value',
  } as unknown as Env;

  try {
    const first = await getLatestGithubRelease(env);
    assert.equal(first.version, '1.0.14');
    assert.equal(first.androidSizeMb, 40);
    assert.equal(first.windowsSizeMb, 20);
    assert.equal(seenUserAgent, 'SentraVPN-Worker');
    assert.equal(seenAuth, 'Bearer ghp_test_token_value');
    assert.equal(fetchCount, 1);
    assert.equal(memEdge.putCount(), 1);

    // Verify Cache-Control max-age=600 stored in caches.default
    const cachedResp = Array.from(memEdge.entries.values())[0];
    assert.equal(cachedResp?.headers.get('Cache-Control'), 'public, max-age=600');

    // Second call must hit caches.default without calling GitHub API again
    const second = await getLatestGithubRelease(env);
    assert.equal(second.version, '1.0.14');
    assert.equal(fetchCount, 1);

    // Simulate GitHub temporary failure with empty cache -> returns fallback URL
    memEdge.entries.clear();
    globalThis.fetch = (async () => new Response('Rate limited', { status: 503 })) as typeof fetch;
    const fallback = await getLatestGithubRelease(env);
    assert.equal(fallback.isFallback, true);
    assert.equal(fallback.androidUrl, GITHUB_LATEST_RELEASE_PAGE_URL);
    assert.equal(fallback.windowsUrl, GITHUB_LATEST_RELEASE_PAGE_URL);
  } finally {
    globalThis.fetch = originalFetch;
    setEdgeCacheOverrideForTests(undefined);
    resetGithubReleaseCacheForTests();
  }
});

test('GET /api/v1/download/:platform streams APK & EXE with Content-Disposition, rejects invalid platforms, and redirects on fallback', async () => {
  resetGithubReleaseCacheForTests();
  const { db, sqlite } = createSqliteD1();
  const memEdge = createInMemoryEdgeCache();
  setEdgeCacheOverrideForTests(memEdge.cache);
  const originalFetch = globalThis.fetch;

  const seenFetches: Array<{ url: string; redirect?: RequestRedirect }> = [];
  const fakeApkBytes = new Uint8Array([0x50, 0x4b, 0x03, 0x04, 0x01, 0x02, 0x03]);
  const fakeExeBytes = new Uint8Array([0x4d, 0x5a, 0x90, 0x00, 0x03, 0x00]);

  globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
    seenFetches.push({ url, redirect: init?.redirect });

    if (url === GITHUB_LATEST_RELEASE_API_URL) {
      return new Response(
        JSON.stringify({
          tag_name: 'v1.0.14',
          published_at: '2026-12-01T12:00:00Z',
          assets: [
            {
              name: 'SentraVPN-Android-arm64-v8a.apk',
              browser_download_url:
                'https://github.com/illidan904/SentraVpn/releases/download/v1.0.14/SentraVPN-Android-arm64-v8a.apk',
              size: 42 * 1024 * 1024,
            },
            {
              name: 'SentraVPN-Windows-Setup-x64.exe',
              browser_download_url:
                'https://github.com/illidan904/SentraVpn/releases/download/v1.0.14/SentraVPN-Windows-Setup-x64.exe',
              size: 19 * 1024 * 1024,
            },
          ],
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } }
      );
    }

    if (url.endsWith('.apk')) {
      return new Response(fakeApkBytes, {
        status: 200,
        headers: {
          'Content-Type': 'application/vnd.android.package-archive',
          'Content-Length': String(fakeApkBytes.byteLength),
        },
      });
    }

    if (url.endsWith('.exe')) {
      return new Response(fakeExeBytes, {
        status: 200,
        headers: {
          'Content-Type': 'application/octet-stream',
          'Content-Length': String(fakeExeBytes.byteLength),
        },
      });
    }

    return new Response('Not Found', { status: 404 });
  }) as typeof fetch;

  const env = {
    DB: db,
    PUBLIC_BASE_URL: 'https://pol.cyberservice.sbs',
  } as unknown as Env;

  try {
    // 1. Invalid platform -> 400
    const badPlatform = await routeRequest(
      new Request('https://pol.cyberservice.sbs/api/v1/download/macos'),
      env
    );
    assert.equal(badPlatform.status, 400);

    // 2. Android APK stream
    const apkResp = await routeRequest(
      new Request('https://pol.cyberservice.sbs/api/v1/download/android'),
      env
    );
    assert.equal(apkResp.status, 200);
    assert.equal(
      apkResp.headers.get('Content-Disposition'),
      'attachment; filename="SentraVPN-Android-arm64-v8a.apk"'
    );
    assert.equal(apkResp.headers.get('X-Content-Type-Options'), 'nosniff');
    assert.equal(apkResp.headers.get('X-Sentra-Release-Version'), '1.0.14');
    assert.equal(apkResp.headers.get('Content-Length'), String(fakeApkBytes.byteLength));
    const apkOut = new Uint8Array(await apkResp.arrayBuffer());
    assert.deepEqual(apkOut, fakeApkBytes);

    // 3. Windows EXE stream (uses redirect: "follow" and hits cached release)
    const exeResp = await routeRequest(
      new Request('https://pol.cyberservice.sbs/api/v1/download/windows'),
      env
    );
    assert.equal(exeResp.status, 200);
    assert.equal(
      exeResp.headers.get('Content-Disposition'),
      'attachment; filename="SentraVPN-Windows-Setup-x64.exe"'
    );
    const exeOut = new Uint8Array(await exeResp.arrayBuffer());
    assert.deepEqual(exeOut, fakeExeBytes);

    const assetFetchCalls = seenFetches.filter((f) => f.url.endsWith('.apk') || f.url.endsWith('.exe'));
    assert.equal(assetFetchCalls.length, 2);
    assert.equal(assetFetchCalls[0].redirect, 'follow');
    assert.equal(assetFetchCalls[1].redirect, 'follow');

    // 4. Fallback when GitHub Releases API is down -> 302 redirect to releases/latest page
    memEdge.entries.clear();
    globalThis.fetch = (async () => new Response('Service Unavailable', { status: 503 })) as typeof fetch;
    const fallbackResp = await routeRequest(
      new Request('https://pol.cyberservice.sbs/api/v1/download/android'),
      env
    );
    assert.equal(fallbackResp.status, 302);
    assert.equal(fallbackResp.headers.get('Location'), GITHUB_LATEST_RELEASE_PAGE_URL);
  } finally {
    globalThis.fetch = originalFetch;
    setEdgeCacheOverrideForTests(undefined);
    resetGithubReleaseCacheForTests();
    sqlite.close();
  }
});

test('Telegram bot Download menu, /api/v1/bootstrap latest_release, and miniapp/index.html expose latest GitHub Release via pol.cyberservice.sbs proxy', async () => {
  resetAllWorkerCachesForTests();
  resetGithubReleaseCacheForTests();
  const { db, sqlite } = createSqliteD1();
  const memEdge = createInMemoryEdgeCache();
  setEdgeCacheOverrideForTests(memEdge.cache);

  const originalFetch = globalThis.fetch;
  const tgCalls: Array<{ method: string; body: Record<string, unknown> }> = [];

  globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
    if (url === GITHUB_LATEST_RELEASE_API_URL) {
      return new Response(
        JSON.stringify({
          tag_name: 'v1.0.14',
          published_at: '2026-12-01T14:30:00Z',
          html_url: 'https://github.com/illidan904/SentraVpn/releases/tag/v1.0.14',
          body: 'New release notes',
          assets: [
            {
              name: 'SentraVPN-Android-arm64-v8a.apk',
              browser_download_url:
                'https://github.com/illidan904/SentraVpn/releases/download/v1.0.14/SentraVPN-Android-arm64-v8a.apk',
              size: 44_564_480, // 42.5 MB
            },
            {
              name: 'SentraVPN-Windows-Setup-x64.exe',
              browser_download_url:
                'https://github.com/illidan904/SentraVpn/releases/download/v1.0.14/SentraVPN-Windows-Setup-x64.exe',
              size: 19_084_083, // 18.2 MB
            },
          ],
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } }
      );
    }

    const method = url.split('/').pop() || '';
    const body = JSON.parse(String(init?.body || '{}')) as Record<string, unknown>;
    tgCalls.push({ method, body });
    return new Response(JSON.stringify({ ok: true, result: { message_id: 501 } }), {
      status: 200,
      headers: { 'Content-Type': 'application/json' },
    });
  }) as typeof fetch;

  const env = {
    DB: db,
    TELEGRAM_BOT_TOKEN: '123456:TEST_TOKEN',
    PUBLIC_BASE_URL: 'https://pol.cyberservice.sbs',
  } as unknown as Env;

  try {
    // 1. Telegram user clicks "📥 دانلود اپلیکیشن"
    const whResp = await handleTelegramWebhook(
      new Request('https://pol.cyberservice.sbs/api/v1/telegram/webhook', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          update_id: 1001,
          message: {
            message_id: 10,
            chat: { id: 600100, type: 'private' },
            from: { id: 600100, first_name: 'Parsa', username: 'parsa_test' },
            text: '📥 دانلود اپلیکیشن',
          },
        }),
      }),
      env
    );
    assert.equal(whResp.status, 200);

    const msgCall = tgCalls.find((c) => c.method === 'sendMessage');
    assert.ok(msgCall);
    const msgText = String(msgCall.body.text || '');
    assert.ok(msgText.includes('v1.0.14'));
    assert.ok(msgText.includes('2026-12-01'));
    assert.ok(msgText.includes('42.5 MB'));
    assert.ok(msgText.includes('18.2 MB'));

    const buttons = (
      msgCall.body.reply_markup as {
        inline_keyboard: Array<Array<{ text: string; url?: string; callback_data?: string }>>;
      }
    ).inline_keyboard.flat();

    const androidBtn = buttons.find((b) => b.url === 'https://pol.cyberservice.sbs/api/v1/download/android');
    const windowsBtn = buttons.find((b) => b.url === 'https://pol.cyberservice.sbs/api/v1/download/windows');
    const iosBtn = buttons.find((b) => b.callback_data === 'ios_connect_guide');

    assert.ok(androidBtn);
    assert.equal(androidBtn.text, '🤖 دانلود نسخه اندروید (v1.0.14 - 42.5 MB)');
    assert.ok(windowsBtn);
    assert.equal(windowsBtn.text, '💻 دانلود نسخه ویندوز (v1.0.14 - 18.2 MB)');
    assert.ok(iosBtn);
    assert.ok(iosBtn.text.includes('اتصال آیفون'));

    // 2. /api/v1/bootstrap exposes latest_release
    const bootResp = await routeRequest(
      new Request('https://pol.cyberservice.sbs/api/v1/bootstrap'),
      env
    );
    assert.equal(bootResp.status, 200);
    const bootJson = (await bootResp.json()) as {
      latest_release?: {
        version: string;
        published_at: string;
        android_url: string;
        android_size_mb: number;
        windows_url: string;
        windows_size_mb: number;
      };
    };
    assert.ok(bootJson.latest_release);
    assert.equal(bootJson.latest_release.version, '1.0.14');
    assert.equal(bootJson.latest_release.published_at, '2026-12-01T14:30:00Z');
    assert.equal(bootJson.latest_release.android_url, 'https://pol.cyberservice.sbs/api/v1/download/android');
    assert.equal(bootJson.latest_release.android_size_mb, 42.5);
    assert.equal(bootJson.latest_release.windows_url, 'https://pol.cyberservice.sbs/api/v1/download/windows');
    assert.equal(bootJson.latest_release.windows_size_mb, 18.2);

    // 3. miniapp/index.html safely binds latest_release and proxy download URLs
    const miniAppPath = path.resolve(import.meta.dirname, '../../../miniapp/index.html');
    const html = fs.readFileSync(miniAppPath, 'utf8');
    assert.equal(html.includes('innerHTML'), false);
    assert.ok(html.includes('https://pol.cyberservice.sbs/api/v1/download/android'));
    assert.ok(html.includes('https://pol.cyberservice.sbs/api/v1/download/windows'));
    assert.ok(html.includes('data.latest_release'));
  } finally {
    globalThis.fetch = originalFetch;
    setEdgeCacheOverrideForTests(undefined);
    resetGithubReleaseCacheForTests();
    resetAllWorkerCachesForTests();
    sqlite.close();
  }
});
