import fs from 'node:fs';
import path from 'node:path';
import { test, expect } from '@playwright/test';

const TEST_CONNECT_CODE = (process.env.SENTRA_TEST_CODE || '80281109').trim();
const QA_BYPASS_SECRET = (process.env.QA_BYPASS_SECRET || '').trim();
const WORKER_API_BASE = (process.env.QA_WORKER_BASE_URL || 'https://pol.cyberservice.sbs').replace(/\/+$/, '');
const RAW_MARKDOWN_PATTERN = /#{2,}|\*\*|```|`/;
const PERSIAN_SCRIPT_PATTERN = /[\u0600-\u06FF]/;
const TIMEOUT_TEXT_PATTERN = /\btimed\s*out\b|\btimeout\b|تایم‌اوت|تایم\s*اوت/i;
const DIAGNOSTICS_PATH = path.resolve(process.cwd(), 'test-results', 'failure-diagnostics.json');

/** @type {Map<string, ReturnType<typeof createDiagnosticsBucket>>} */
const activeDiagnostics = new Map();

function createDiagnosticsBucket() {
  return {
    pageErrors: [],
    consoleErrors: [],
    failedRequests: [],
    httpErrors: [],
    serverErrors5xx: [],
  };
}

/**
 * Attaches internal listeners for uncaught page errors, console errors,
 * failed network requests, and >=400 / >=500 HTTP responses.
 */
function trackDiagnostics(page, testId) {
  const bucket = createDiagnosticsBucket();
  activeDiagnostics.set(testId, bucket);

  page.on('pageerror', (err) => {
    bucket.pageErrors.push(err instanceof Error ? err.message : String(err));
  });

  page.on('console', (msg) => {
    if (msg.type() === 'error') {
      const text = msg.text();
      if (bucket.consoleErrors.length < 30) {
        bucket.consoleErrors.push(text.slice(0, 400));
      }
    }
  });

  page.on('requestfailed', (req) => {
    if (bucket.failedRequests.length < 30) {
      bucket.failedRequests.push({
        url: req.url().slice(0, 300),
        method: req.method(),
        failure: req.failure()?.errorText || 'request_failed',
      });
    }
  });

  page.on('response', (res) => {
    const status = res.status();
    const url = res.url().slice(0, 300);
    if (status >= 400 && bucket.httpErrors.length < 30) {
      bucket.httpErrors.push({ url, status });
    }
    if (status >= 500 && bucket.serverErrors5xx.length < 30) {
      bucket.serverErrors5xx.push({ url, status });
    }
  });

  return bucket;
}

function appendFailureDiagnostic(entry) {
  try {
    fs.mkdirSync(path.dirname(DIAGNOSTICS_PATH), { recursive: true });
    let existing = { generated_at: new Date().toISOString(), failures: [] };
    if (fs.existsSync(DIAGNOSTICS_PATH)) {
      try {
        const parsed = JSON.parse(fs.readFileSync(DIAGNOSTICS_PATH, 'utf8'));
        if (parsed && Array.isArray(parsed.failures)) {
          existing = parsed;
        }
      } catch {
        // Re-initialize malformed diagnostics file
      }
    }
    existing.generated_at = new Date().toISOString();
    existing.failures.push(entry);
    fs.writeFileSync(DIAGNOSTICS_PATH, JSON.stringify(existing, null, 2), 'utf8');
  } catch {
    // Non-fatal diagnostic persistence failure
  }
}

/**
 * Waits for the splash screen to clear and the AuthView controls to render.
 */
async function waitForAuthReady(page) {
  await page.goto('./', { waitUntil: 'domcontentloaded' });
  await page.getByTestId('auth-lang-en').waitFor({ state: 'visible', timeout: 25000 });
}

async function loginWithTestCode(page) {
  await waitForAuthReady(page);

  const enButton = page.getByTestId('auth-lang-en');
  await enButton.click();
  await expect(enButton).toHaveAttribute('aria-checked', 'true');

  if (QA_BYPASS_SECRET) {
    await page.setExtraHTTPHeaders({
      'X-QA-Bypass-Secret': QA_BYPASS_SECRET,
    });
  }

  try {
    await page.locator('#auth-otp').fill(TEST_CONNECT_CODE);
    await page.locator('main form button[type="submit"]').click();

    const sidebarNav = page.locator('aside nav');
    await expect(sidebarNav).toBeVisible({ timeout: 25000 });
    return sidebarNav;
  } finally {
    if (QA_BYPASS_SECRET) {
      await page.setExtraHTTPHeaders({});
    }
  }
}

test.beforeAll(() => {
  try {
    if (fs.existsSync(DIAGNOSTICS_PATH)) {
      fs.unlinkSync(DIAGNOSTICS_PATH);
    }
  } catch {
    // ignore
  }
});

test.afterEach(async ({ page: _page }, testInfo) => {
  const bucket = activeDiagnostics.get(testInfo.testId);
  activeDiagnostics.delete(testInfo.testId);

  if (testInfo.status !== testInfo.expectedStatus) {
    appendFailureDiagnostic({
      title: testInfo.title,
      status: testInfo.status,
      expected_status: testInfo.expectedStatus,
      duration_ms: testInfo.duration,
      error: testInfo.error?.message ? String(testInfo.error.message).slice(0, 1200) : 'Unknown test failure',
      page_errors: bucket?.pageErrors || [],
      console_errors: bucket?.consoleErrors || [],
      failed_requests: bucket?.failedRequests || [],
      http_errors: bucket?.httpErrors || [],
      server_errors_5xx: bucket?.serverErrors5xx || [],
      recorded_at: new Date().toISOString(),
    });
  }
});

test.describe('Sentra Web Synthetic QA Health', () => {
  test('1. Initial load clears splash screen and Update Banner contains no raw Markdown', async ({
    page,
  }, testInfo) => {
    const diag = trackDiagnostics(page, testInfo.testId);

    await waitForAuthReady(page);
    await expect(page.getByTestId('auth-tab-connect-code')).toBeVisible();

    await page.waitForLoadState('networkidle', { timeout: 6000 }).catch(() => {});

    const updateBanner = page.getByTestId('update-banner');
    if (await updateBanner.isVisible().catch(() => false)) {
      const bannerText = (await updateBanner.innerText()).trim();
      expect(bannerText.length).toBeGreaterThan(0);
      expect(bannerText).not.toMatch(RAW_MARKDOWN_PATTERN);
    }

    expect(diag.pageErrors).toEqual([]);
    expect(diag.serverErrors5xx).toEqual([]);
  });

  test('2. Invalid connect code in English mode renders localized English error without Persian fallback', async ({
    page,
  }, testInfo) => {
    const diag = trackDiagnostics(page, testInfo.testId);

    await waitForAuthReady(page);

    const enButton = page.getByTestId('auth-lang-en');
    await enButton.click();
    await expect(enButton).toHaveAttribute('aria-checked', 'true');

    const connectCodeTab = page.getByTestId('auth-tab-connect-code');
    if ((await connectCodeTab.getAttribute('aria-selected')) !== 'true') {
      await connectCodeTab.click();
    }

    await page.locator('#auth-otp').fill('00000000');
    await page.locator('main form button[type="submit"]').click();

    const errorAlert = page.locator('main [role="alert"]');
    await expect(errorAlert).toBeVisible({ timeout: 15000 });

    const errorText = (await errorAlert.innerText()).trim();
    expect(errorText.length).toBeGreaterThan(0);
    expect(errorText).toMatch(/invalid|expired|connect code|failed/i);
    expect(errorText).not.toContain('کد اتصال ۸ رقمی نامعتبر');
    expect(errorText).not.toMatch(PERSIAN_SCRIPT_PATTERN);

    expect(diag.pageErrors).toEqual([]);
    expect(diag.serverErrors5xx).toEqual([]);
  });

  test('3. Authenticated dashboard, Connected Devices, Connection Doctor, and Web-mode pings stay healthy', async ({
    page,
  }, testInfo) => {
    const diag = trackDiagnostics(page, testInfo.testId);
    const sidebarNav = await loginWithTestCode(page);

    const topHeader = page.locator('header');
    await expect(topHeader).toBeVisible();
    await expect(topHeader).toContainText(/\d+(\.\d+)?\s*(B|KB|MB|GB|TB)\s*\//i, {
      timeout: 20000,
    });

    const updateBanner = page.getByTestId('update-banner');
    if (await updateBanner.isVisible().catch(() => false)) {
      const bannerText = (await updateBanner.innerText()).trim();
      expect(bannerText).not.toMatch(RAW_MARKDOWN_PATTERN);
    }

    // Navigate to Settings -> verify Connected Devices & Current Device badge
    await sidebarNav.locator('button', { hasText: /Settings/i }).click();
    await expect(page.getByRole('heading', { name: /Connected Devices/i })).toBeVisible();

    const currentDeviceRow = page.getByTestId('current-device-row');
    await expect(currentDeviceRow).toBeVisible({ timeout: 15000 });
    await expect(currentDeviceRow.getByTestId('current-device-badge')).toContainText(
      /Current Device/i
    );
    await expect(page.getByTestId('device-remove-error')).toHaveCount(0);

    // Run Connection Doctor and confirm no timeout error on Active Nodes Ping
    const runDoctorBtn = page.getByTestId('connection-doctor-run-btn');
    await expect(runDoctorBtn).toBeVisible();
    await runDoctorBtn.click();

    const doctorResults = page.getByTestId('connection-doctor-results');
    await expect(doctorResults).toBeVisible({ timeout: 25000 });
    const doctorText = (await doctorResults.innerText()).trim();
    expect(doctorText.length).toBeGreaterThan(0);
    expect(doctorText).not.toMatch(TIMEOUT_TEXT_PATTERN);

    // Navigate to Servers & Profiles -> trigger Test All and check Web-mode Core-verified latencies
    await sidebarNav.locator('button', { hasText: /Servers/i }).click();

    const outboundsList = page.getByTestId('outbounds-list');
    await expect(outboundsList).toBeVisible({ timeout: 20000 });

    const outboundCards = page.getByTestId('outbound-card');
    const cardCount = await outboundCards.count();
    expect(cardCount).toBeGreaterThan(0);

    const testAllBtn = page.getByTestId('test-all-btn');
    await expect(testAllBtn).toBeEnabled();
    await testAllBtn.click();
    await expect(testAllBtn).toBeEnabled({ timeout: 20000 });

    const verifiedBadges = outboundsList.getByTestId('verified-by-core-badge');
    const verifiedCount = await verifiedBadges.count();
    expect(verifiedCount).toBeGreaterThan(0);

    let latencyCardCount = 0;
    for (let i = 0; i < cardCount; i += 1) {
      const cardText = await outboundCards.nth(i).innerText();
      expect(cardText).not.toMatch(TIMEOUT_TEXT_PATTERN);
      if (/\d+\s*ms/i.test(cardText)) {
        latencyCardCount += 1;
      }
    }
    expect(latencyCardCount).toBeGreaterThan(0);

    expect(diag.pageErrors).toEqual([]);
    expect(diag.serverErrors5xx).toEqual([]);
  });

  test('4. Worker ISP intelligence API & Gaming Mode (60+ DNS table, analyzer, Hybrid split-tunnel) work cleanly', async ({
    page,
    request,
  }, testInfo) => {
    const diag = trackDiagnostics(page, testInfo.testId);

    // A. Verify Worker ISP detection API returns 10 Iranian operators + recommendations
    const ispRes = await request.get(`${WORKER_API_BASE}/api/network/isp?game_id=valorant`);
    expect(ispRes.ok()).toBeTruthy();
    const ispJson = await ispRes.json();
    expect(ispJson.success).toBe(true);
    expect(Array.isArray(ispJson.available_isps)).toBe(true);
    expect(ispJson.available_isps.length).toBe(10);
    expect(Array.isArray(ispJson.recommendations)).toBe(true);
    expect(ispJson.recommendations.length).toBeGreaterThan(0);

    const mciRes = await request.get(`${WORKER_API_BASE}/api/network/isp?isp_id=mci`);
    expect(mciRes.ok()).toBeTruthy();
    const mciJson = await mciRes.json();
    expect(mciJson.id).toBe('mci');
    expect(mciJson.tuning?.tlsFragment).toBe(true);

    // B. Authenticate and exercise Gaming Mode UI
    await loginWithTestCode(page);

    const gamingTab = page.getByTestId('nav-tab-gaming');
    await expect(gamingTab).toBeVisible();
    await gamingTab.click();

    await expect(page.getByTestId('gaming-view')).toBeVisible({ timeout: 15000 });
    await expect(page.getByTestId('gaming-isp-badge')).toBeVisible();

    const ispSelect = page.getByTestId('gaming-isp-select');
    await expect(ispSelect).toBeVisible();
    const ispOptionCount = await ispSelect.locator('option').count();
    expect(ispOptionCount).toBeGreaterThanOrEqual(11);

    const dnsTable = page.getByTestId('gaming-dns-table');
    await expect(dnsTable).toBeVisible();
    const dnsRowCount = await dnsTable.locator('[data-testid^="gaming-dns-row-"]').count();
    expect(dnsRowCount).toBeGreaterThanOrEqual(60);

    const analyzeBtn = page.getByTestId('gaming-analyze-btn');
    await expect(analyzeBtn).toBeEnabled();
    await analyzeBtn.click();
    await expect(analyzeBtn).toBeEnabled({ timeout: 25000 });

    await expect(page.getByTestId('gaming-best-match-card')).toBeVisible({ timeout: 15000 });

    const hybridToggle = page.getByTestId('gaming-hybrid-toggle');
    await expect(hybridToggle).toBeVisible();
    await hybridToggle.click();
    await expect(page.getByTestId('gaming-hybrid-routes')).toBeVisible({ timeout: 10000 });

    expect(diag.pageErrors).toEqual([]);
    expect(diag.serverErrors5xx).toEqual([]);
  });

  test('5. Multi-ISP config validation (mobile & fixed operators) produces valid sing-box 1.14+ configs with hysteresis & Iran bypass', async ({
    page,
    request,
  }, testInfo) => {
    const diag = trackDiagnostics(page, testInfo.testId);

    // Verify mobile (MCI, Irancell) and fixed (TCI, Shatel) ISP intelligence profiles from Worker
    const ispExpectations = [
      { id: 'mci', type: 'mobile', tlsFragment: true },
      { id: 'irancell', type: 'mobile', tlsFragment: true },
      { id: 'tci', type: 'fixed', tlsFragment: true },
      { id: 'shatel', type: 'fixed', tlsFragment: false },
    ];

    for (const expected of ispExpectations) {
      const res = await request.get(`${WORKER_API_BASE}/api/network/isp?isp_id=${expected.id}`);
      expect(res.ok(), `ISP API failed for ${expected.id}`).toBeTruthy();
      const body = await res.json();
      expect(body.id).toBe(expected.id);
      expect(body.type).toBe(expected.type);
      expect(body.tuning?.tlsFragment).toBe(expected.tlsFragment);
      const recommendedDns = body.recommended_dns_ids ?? body.recommended_dns ?? body.recommendedDns;
      expect(Array.isArray(recommendedDns)).toBe(true);
      expect(recommendedDns.length).toBeGreaterThan(0);
    }

    const sidebarNav = await loginWithTestCode(page);

    // Confirm Iran Direct Bypass toggle is enabled by default in Settings
    await sidebarNav.locator('button', { hasText: /Settings/i }).click();
    const iranBypassSwitch = page.getByTestId('iran-bypass-switch');
    await expect(iranBypassSwitch).toBeVisible({ timeout: 15000 });
    await expect(iranBypassSwitch).toHaveAttribute('aria-checked', 'true');

    // Open Gaming Mode, enable Hybrid Gaming Mode, and validate exported sing-box 1.14+ JSON across all 4 ISPs
    await page.getByTestId('nav-tab-gaming').click();
    await expect(page.getByTestId('gaming-view')).toBeVisible({ timeout: 15000 });

    const hybridToggle = page.getByTestId('gaming-hybrid-toggle');
    if ((await hybridToggle.getAttribute('aria-checked')) !== 'true') {
      await hybridToggle.click();
    }
    await expect(page.getByTestId('gaming-hybrid-export-btn')).toBeVisible({ timeout: 10000 });

    // Capture clipboard writes cleanly in browser context
    await page.evaluate(() => {
      window.__sentraLastCopiedConfig = '';
      try {
        Object.defineProperty(navigator, 'clipboard', {
          configurable: true,
          value: {
            writeText: async (text) => {
              window.__sentraLastCopiedConfig = String(text || '');
            },
          },
        });
      } catch {
        if (navigator.clipboard) {
          navigator.clipboard.writeText = async (text) => {
            window.__sentraLastCopiedConfig = String(text || '');
          };
        }
      }
    });

    const ispSelect = page.getByTestId('gaming-isp-select');
    const exportBtn = page.getByTestId('gaming-hybrid-export-btn');

    for (const expected of ispExpectations) {
      await ispSelect.selectOption(expected.id);
      await exportBtn.click();

      const rawJson = await page.evaluate(() => window.__sentraLastCopiedConfig || '');
      expect(rawJson.length, `Empty Hybrid config exported for ${expected.id}`).toBeGreaterThan(100);

      const parsed = JSON.parse(rawJson);
      expect(parsed.dns).toBeTruthy();
      expect(Array.isArray(parsed.outbounds)).toBe(true);
      expect(parsed.route).toBeTruthy();

      // Hysteresis check on urltest selector
      const urltest = parsed.outbounds.find((o) => o && o.type === 'urltest');
      if (urltest) {
        expect(urltest.interval).toBe('3m');
        expect(urltest.tolerance).toBe(80);
        expect(urltest.interrupt_exist_connections).toBe(false);
      }

      // sing-box 1.14+ TLS fragment must strictly be boolean (never object)
      for (const ob of parsed.outbounds) {
        if (ob?.tls && ob.tls.fragment !== undefined) {
          expect(typeof ob.tls.fragment).toBe('boolean');
        }
      }

      // sing-box 1.14+ Iran direct bypass uses remote binary rule_set (no deprecated inline geoip/geosite)
      const ruleSets = Array.isArray(parsed.route?.rule_set) ? parsed.route.rule_set : [];
      const iranRuleSet = ruleSets.find((rs) => rs?.tag === 'geoip-ir');
      expect(iranRuleSet, `Missing geoip-ir rule_set for ${expected.id}`).toBeTruthy();
      expect(iranRuleSet.type).toBe('remote');
      expect(iranRuleSet.format).toBe('binary');

      for (const rule of parsed.route?.rules || []) {
        expect(rule.geoip, 'Deprecated inline geoip field detected').toBeUndefined();
        expect(rule.geosite, 'Deprecated inline geosite field detected').toBeUndefined();
      }
    }

    expect(diag.pageErrors).toEqual([]);
    expect(diag.serverErrors5xx).toEqual([]);
  });

  test('6. Offline cached profile fallback (sentra_cached_profile_v1) renders cleanly when Worker API is unreachable', async ({
    page,
  }, testInfo) => {
    const diag = trackDiagnostics(page, testInfo.testId);

    // Pre-seed persisted session + sentra_cached_profile_v1 prior to page load
    await page.addInitScript(() => {
      try {
        localStorage.setItem('sentra_lang', 'en');
        localStorage.setItem(
          'sentra_session_v2',
          JSON.stringify({
            auth_token: 'qa-offline-session-token',
            subscription_token: 'qa-offline-sub-token',
            connect_code: '80281109',
            plan_tier: 'pro',
            username: 'qa_offline_user',
            tier: 'pro',
            expires_at: new Date(Date.now() + 30 * 86400 * 1000).toISOString(),
          })
        );
        localStorage.setItem(
          'sentra_cached_profile_v1',
          JSON.stringify({
            version: 1,
            cachedAt: new Date().toISOString(),
            lastWorkingEndpoint: 'https://pol.cyberservice.sbs',
            ispDetectedAt: new Date().toISOString(),
            ispProfile: {
              id: 'irancell',
              nameEn: 'Irancell',
              nameFa: 'ایرانسل',
              type: 'mobile',
              asns: [44244],
              tuning: {
                tlsFragment: true,
                fragmentLength: '10-30',
                fragmentInterval: '10-20',
                preferredProtocol: 'vless-reality',
                mux: false,
                mtu: 1280,
              },
              recommendedDnsIds: ['radar-game', 'electro', 'shecan-free'],
            },
            outbounds: [
              {
                id: 'offline-de-1',
                db_id: 9001,
                name: 'Germany Offline Cache 01',
                tag: 'offline-de-1',
                protocol: 'vless',
                category: 'web_browsing',
                country_code: 'DE',
                country_name: 'Germany',
                flag: '🇩🇪',
                latency_ms: 82,
                health_score: 97,
                is_official: true,
                is_online: true,
                server_address: '93.184.216.34',
                server_port: 443,
                uri: 'vless://11111111-2222-4333-8444-555555555555@93.184.216.34:443?security=reality&sni=www.microsoft.com&pbk=abcdefghijklmnopqrstuvwxyz0123456789ABCD&sid=1a#DE-Offline-1',
              },
              {
                id: 'offline-fi-2',
                db_id: 9002,
                name: 'Finland Offline Cache 02',
                tag: 'offline-fi-2',
                protocol: 'vless',
                category: 'web_browsing',
                country_code: 'FI',
                country_name: 'Finland',
                flag: '🇫🇮',
                latency_ms: 94,
                health_score: 95,
                is_official: true,
                is_online: true,
                server_address: '93.184.216.35',
                server_port: 443,
                uri: 'vless://11111111-2222-4333-8444-555555555555@93.184.216.35:443?security=reality&sni=www.cloudflare.com&pbk=abcdefghijklmnopqrstuvwxyz0123456789ABCD&sid=2b#FI-Offline-2',
              },
            ],
            singboxConfig: {
              log: { level: 'warn' },
              outbounds: [
                {
                  type: 'urltest',
                  tag: 'Sentra Auto',
                  outbounds: ['offline-de-1', 'offline-fi-2'],
                  interval: '3m',
                  tolerance: 80,
                  interrupt_exist_connections: false,
                },
                { type: 'direct', tag: 'direct' },
              ],
            },
          })
        );
      } catch {
        // ignore
      }
    });

    // Simulate total Worker/mirror network outage
    await page.route('**/*', (route) => {
      const url = route.request().url();
      if (
        url.includes('cyberservice.sbs') ||
        url.includes('/api/') ||
        url.includes('endpoints.json') ||
        url.includes('api.github.com/repos/')
      ) {
        return route.abort('failed');
      }
      return route.continue();
    });

    await page.goto('./?autostart=1', { waitUntil: 'domcontentloaded' });

    const sidebarNav = page.locator('aside nav');
    await expect(sidebarNav).toBeVisible({ timeout: 20000 });

    // Verify cached outbounds render in Servers & Profiles even while Worker API is offline
    await sidebarNav.locator('button', { hasText: /Servers/i }).click();
    const outboundsList = page.getByTestId('outbounds-list');
    await expect(outboundsList).toBeVisible({ timeout: 15000 });
    const cachedCards = page.getByTestId('outbound-card');
    expect(await cachedCards.count()).toBeGreaterThanOrEqual(2);

    // Verify Gaming Mode hydrates cached ISP profile cleanly while offline
    await page.getByTestId('nav-tab-gaming').click();
    await expect(page.getByTestId('gaming-view')).toBeVisible({ timeout: 15000 });
    await expect(page.getByTestId('gaming-isp-badge')).toBeVisible();
    await expect(page.getByTestId('gaming-dns-table')).toBeVisible();

    expect(diag.pageErrors).toEqual([]);
  });
});

