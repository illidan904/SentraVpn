import assert from 'node:assert/strict';
import test from 'node:test';
import { formatReleaseBannerSummary } from '../components/UpdateBanner';
import { localizeAuthError } from '../i18n/translations';
import { ApiRequestError, runConnectionDoctorChecks } from '../services/api';
import type { LiveOutboundNode } from '../types/sentra';

test('formatReleaseBannerSummary strips headings, bold, inline code, links, bullets, and newlines cleanly', () => {
  const rawMarkdown = [
    '## 🛡️ SentraVPN v1.0.18',
    '### 📱 Android & Windows',
    '- **Fixed** `device_id` persistence across upgrades',
    '1. Improved [Connection Doctor](https://pol.cyberservice.sbs) & _Core_ stability',
    '> Enjoy faster routing!',
  ].join('\n');

  const summary = formatReleaseBannerSummary(rawMarkdown);
  assert.equal(summary.includes('#'), false);
  assert.equal(summary.includes('**'), false);
  assert.equal(summary.includes('`'), false);
  assert.equal(summary.includes('https://'), false);
  assert.equal(summary.includes('\n'), false);
  assert.match(summary, /SentraVPN v1\.0\.18/);
  assert.match(summary, /Fixed device_id persistence across upgrades/);
  assert.match(summary, /Improved Connection Doctor & Core stability/);
});

test('localizeAuthError returns English errors when lang=en and Persian errors when lang=fa', () => {
  const persianCodeErr = new ApiRequestError('کد اتصال ۸ رقمی نامعتبر یا منقضی شده است.', {
    status: 401,
    code: 'EXPIRED_CONNECT_CODE',
  });
  assert.equal(
    localizeAuthError(persianCodeErr, 'en', 'otpFailed'),
    'Invalid or expired 8-digit connect code.'
  );
  assert.equal(
    localizeAuthError(persianCodeErr, 'fa', 'otpFailed'),
    'کد اتصال ۸ رقمی نامعتبر یا منقضی شده است.'
  );

  // Even without a structured code, raw Persian backend error text is never leaked to EN UI
  const rawPersianErr = new Error('نام کاربری یا رمز عبور اشتباه است.');
  assert.equal(localizeAuthError(rawPersianErr, 'en', 'authFailed'), 'Incorrect username or password.');
  assert.equal(localizeAuthError(rawPersianErr, 'fa', 'authFailed'), 'نام کاربری یا رمز عبور اشتباه است.');

  // Unknown raw Persian fallback still stays English when lang === 'en'
  const unknownPersianErr = new Error('خطای غیرمنتظره در پایگاه داده');
  assert.equal(localizeAuthError(unknownPersianErr, 'en', 'otpFailed'), 'Connect code verification failed.');
});

test('runConnectionDoctorChecks uses Edge/Core-verified node latency in Web mode instead of socket Timeout', async () => {
  const originalFetch = globalThis.fetch;
  globalThis.fetch = (async () =>
    new Response(JSON.stringify({ success: true }), {
      status: 200,
      headers: { 'Content-Type': 'application/json' },
    })) as typeof fetch;

  const sampleOutbounds: LiveOutboundNode[] = [
    {
      id: 'donated_1',
      db_id: 1,
      name: 'Sentra | Germany #1',
      tag: 'de-1',
      protocol: 'vless',
      category: 'web_browsing',
      country_code: 'DE',
      country_name: 'Germany 🇩🇪',
      flag: '🇩🇪',
      latency_ms: 82,
      health_score: 98,
      is_official: true,
      is_online: true,
      server_address: 'de.example.com',
      server_port: 443,
    },
    {
      id: 'donated_2',
      db_id: 2,
      name: 'Sentra | Netherlands #2',
      tag: 'nl-2',
      protocol: 'hy2',
      category: 'web_browsing',
      country_code: 'NL',
      country_name: 'Netherlands 🇳🇱',
      flag: '🇳🇱',
      latency_ms: 118,
      health_score: 94,
      is_official: false,
      is_online: true,
      server_address: 'nl.example.com',
      server_port: 8443,
    },
  ];

  try {
    const report = await runConnectionDoctorChecks(sampleOutbounds);
    assert.equal(report.core.webPreview, true);
    assert.equal(report.nodes.webVerified, true);
    assert.equal(report.nodes.ok, true);
    assert.equal(report.nodes.testedCount, 2);
    assert.equal(report.nodes.reachableCount, 2);
    assert.equal(report.nodes.bestName, 'Sentra | Germany #1');
    assert.equal(report.nodes.bestLatencyMs, 82);
  } finally {
    globalThis.fetch = originalFetch;
  }
});
