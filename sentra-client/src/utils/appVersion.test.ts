import assert from 'node:assert/strict';
import test from 'node:test';
import { SENTRA_CLIENT_VERSION } from '../constants';
import { resolveBannerUpdate } from '../components/UpdateBanner';
import { checkDesktopUpdaterManifest } from '../services/api';
import {
  compareSemver,
  getCachedRuntimeAppVersion,
  isNewerVersion,
  normalizeVersion,
  parseSemverParts,
  resetRuntimeAppVersionCacheForTests,
  resolveRuntimeAppVersion,
} from './appVersion';

test('normalizeVersion strips leading v/V prefixes and surrounding whitespace', () => {
  assert.equal(normalizeVersion('v1.0.39'), '1.0.39');
  assert.equal(normalizeVersion('  V1.0.39  '), '1.0.39');
  assert.equal(normalizeVersion('vv1.0.39'), '1.0.39');
  assert.equal(normalizeVersion('1.0.39'), '1.0.39');
  assert.equal(normalizeVersion(''), '');
  assert.equal(normalizeVersion(null), '');
  assert.equal(normalizeVersion(undefined), '');
});

test('isNewerVersion strictly enforces latest > current across normalized semver values', () => {
  // Core regression cases preventing false "New version available" banners
  assert.equal(isNewerVersion('v1.0.39', '1.0.39'), false);
  assert.equal(isNewerVersion('1.0.39', '1.0.39'), false);
  assert.equal(isNewerVersion('1.0.38', '1.0.39'), false);
  assert.equal(isNewerVersion('v1.0.40', '1.0.39'), true);

  // Additional semver ordering & edge cases
  assert.equal(isNewerVersion('  V1.0.39  ', 'v1.0.39'), false);
  assert.equal(isNewerVersion('v1.0.10', '1.0.9'), true);
  assert.equal(isNewerVersion('1.1.0', '1.0.99'), true);
  assert.equal(isNewerVersion('2.0.0', '1.99.99'), true);
  assert.equal(isNewerVersion('1.0.9', '1.0.10'), false);
  assert.equal(isNewerVersion('', '1.0.39'), false);
  assert.equal(isNewerVersion('invalid', '1.0.39'), false);

  assert.deepEqual(parseSemverParts('v1.0.39-beta.1'), [1, 0, 39]);
  assert.equal(compareSemver('v1.0.40', '1.0.39'), 1);
  assert.equal(compareSemver('v1.0.39', '1.0.39'), 0);
  assert.equal(compareSemver('1.0.38', '1.0.39'), -1);
});

test('resolveBannerUpdate suppresses false update banners for same or older versions and normalizes newer versions', () => {
  const url = 'https://github.com/illidan904/SentraVpn/releases/tag/v1.0.39';

  assert.equal(resolveBannerUpdate({ version: 'v1.0.39', url }, null, '1.0.39'), null);
  assert.equal(resolveBannerUpdate({ version: '1.0.39', url }, null, '1.0.39'), null);
  assert.equal(resolveBannerUpdate({ version: '1.0.38', url }, null, '1.0.39'), null);

  assert.equal(
    resolveBannerUpdate(
      null,
      {
        version: 'v1.0.39',
        release_url: url,
      },
      '1.0.39'
    ),
    null
  );

  const newerFromUpdate = resolveBannerUpdate(
    {
      version: 'v1.0.40',
      url: 'https://github.com/illidan904/SentraVpn/releases/tag/v1.0.40',
      changelogFa: 'رفع باگ‌ها و بهبود پایداری',
    },
    null,
    '1.0.39'
  );
  assert.ok(newerFromUpdate);
  assert.equal(newerFromUpdate.version, '1.0.40');
  assert.equal(newerFromUpdate.forceUpdate, false);

  const newerFromBootstrap = resolveBannerUpdate(
    null,
    {
      version: 'v1.0.40',
      release_url: 'https://github.com/illidan904/SentraVpn/releases/tag/v1.0.40',
    },
    '1.0.39'
  );
  assert.ok(newerFromBootstrap);
  assert.equal(newerFromBootstrap.version, '1.0.40');
});

test('resolveRuntimeAppVersion falls back cleanly to build-time SENTRA_CLIENT_VERSION outside Tauri', async () => {
  resetRuntimeAppVersionCacheForTests();
  const resolved = await resolveRuntimeAppVersion();
  assert.equal(resolved, SENTRA_CLIENT_VERSION);
  assert.equal(getCachedRuntimeAppVersion(), SENTRA_CLIENT_VERSION);

  resetRuntimeAppVersionCacheForTests('v1.0.39');
  assert.equal(getCachedRuntimeAppVersion(), '1.0.39');
  resetRuntimeAppVersionCacheForTests();
});

test('checkDesktopUpdaterManifest returns null unless latest.json version is strictly newer than installed version', async () => {
  const originalFetch = globalThis.fetch;
  const originalWindow = (globalThis as { window?: unknown }).window;
  (globalThis as { window?: unknown }).window = {
    __TAURI_INTERNALS__: { invoke: async () => null },
  };

  globalThis.fetch = (async () =>
    new Response(
      JSON.stringify({
        version: '1.0.39',
        notes: 'Release 1.0.39',
        platforms: {
          'windows-x86_64': {
            url: 'https://github.com/illidan904/SentraVpn/releases/download/v1.0.39/SentraVPN-Windows-Setup-x64.exe',
          },
        },
      }),
      { status: 200, headers: { 'Content-Type': 'application/json' } }
    )) as typeof fetch;

  try {
    // Same version -> must NOT trigger banner
    assert.equal(await checkDesktopUpdaterManifest('1.0.39'), null);
    assert.equal(await checkDesktopUpdaterManifest('v1.0.39'), null);
    // Installed newer than manifest -> must NOT trigger banner
    assert.equal(await checkDesktopUpdaterManifest('1.0.40'), null);
    // Installed older than manifest -> returns normalized update payload
    const update = await checkDesktopUpdaterManifest('1.0.38');
    assert.ok(update);
    assert.equal(update.version, '1.0.39');
  } finally {
    globalThis.fetch = originalFetch;
    if (originalWindow === undefined) {
      delete (globalThis as { window?: unknown }).window;
    } else {
      (globalThis as { window?: unknown }).window = originalWindow;
    }
  }
});
