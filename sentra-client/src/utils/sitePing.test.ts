import assert from 'node:assert/strict';
import test from 'node:test';
import {
  PRESET_PING_SITES,
  classifySitePingStatus,
  formatSitePingDisplay,
  normalizeSitePingUrl,
} from './sitePing.ts';

test('normalizeSitePingUrl prepends https:// for bare domains and accepts valid URLs', () => {
  const bare = normalizeSitePingUrl('chatgpt.com');
  assert.equal(bare.ok, true);
  if (bare.ok) {
    assert.equal(bare.url, 'https://chatgpt.com/');
  }

  const full = normalizeSitePingUrl('https://www.binance.com/en');
  assert.equal(full.ok, true);
  if (full.ok) {
    assert.equal(full.url, 'https://www.binance.com/en');
  }
});

test('normalizeSitePingUrl blocks non-http schemes, credentials, and private/local hosts', () => {
  const disallowed = [
    '',
    'file:///etc/passwd',
    'javascript:alert(1)',
    'ftp://example.com',
    'https://user:pass@example.com',
    'http://localhost:3000',
    'http://127.0.0.1:2080',
    'http://169.254.169.254/latest/meta-data',
    'http://10.0.0.1',
    'http://192.168.1.5',
    'intranet',
  ];
  for (const input of disallowed) {
    const res = normalizeSitePingUrl(input);
    assert.equal(res.ok, false, `Expected ${input} to be rejected`);
  }
});

test('classifySitePingStatus and formatSitePingDisplay match exact status categories', () => {
  assert.deepEqual(classifySitePingStatus(200), { category: 'reachable', ok: true });
  assert.deepEqual(classifySitePingStatus(302), { category: 'reachable', ok: true });
  assert.deepEqual(classifySitePingStatus(403), { category: 'restricted', ok: false });
  assert.deepEqual(classifySitePingStatus(451), { category: 'restricted', ok: false });
  assert.deepEqual(classifySitePingStatus(503), { category: 'unreachable', ok: false });
  assert.deepEqual(classifySitePingStatus(null), { category: 'unreachable', ok: false });

  assert.equal(
    formatSitePingDisplay(
      {
        url: 'https://gemini.google.com',
        ok: true,
        status_code: 200,
        latency_ms: 180,
        category: 'reachable',
        message: '',
      },
      'fa'
    ),
    '✅ قابل دسترس (180 ms)'
  );
  assert.equal(
    formatSitePingDisplay(
      {
        url: 'https://www.binance.com',
        ok: false,
        status_code: 403,
        latency_ms: 210,
        category: 'restricted',
        message: '',
      },
      'fa'
    ),
    '⚠️ محدودیت IP/تحریم (HTTP 403)'
  );
  assert.equal(
    formatSitePingDisplay(
      {
        url: 'https://www.tradingview.com',
        ok: false,
        status_code: null,
        latency_ms: null,
        category: 'unreachable',
        message: '',
      },
      'fa'
    ),
    '❌ عدم دسترسی / تایم‌اوت'
  );

  assert.deepEqual(
    PRESET_PING_SITES.map((s) => s.id),
    ['gemini', 'tradingview', 'binance', 'youtube']
  );
});
