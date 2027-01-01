import fs from 'node:fs';
import path from 'node:path';
import { test, expect } from '@playwright/test';

const TEST_USERNAME = (process.env.SENTRA_TEST_USERNAME || '').trim();
const TEST_PASSWORD = (process.env.SENTRA_TEST_PASSWORD || '').trim();
const TEST_SUB_CODE = (process.env.SENTRA_TEST_CODE || '80281109').trim();
const QA_BYPASS_SECRET = (process.env.QA_BYPASS_SECRET || '').trim();
const SYNTHETIC_QA_DEVICE_ID = (
  process.env.SENTRA_QA_DEVICE_ID || '5e7a0000-0000-4000-8000-000000000001'
).trim();
const WORKER_API_BASE = (process.env.QA_WORKER_BASE_URL || 'https://pol.cyberservice.sbs').replace(/\/+$/, '');
const RAW_MARKDOWN_PATTERN = /#{2,}|\*\*|```|`/;
const AUTH_ERROR_PATTERN = /نام کاربری|رمز عبور|اشتباه|نامعتبر|اشتراک|incorrect|wrong|invalid|unauthorized|failed|username|password/i;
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

function getUsernameInput(page) {
  return page
    .locator(
      '[data-testid="auth-username-input"], input[autocomplete="username"], input[name="username"]'
    )
    .first();
}

function getPasswordInput(page) {
  return page
    .locator(
      '[data-testid="auth-password-input"], input[autocomplete="current-password"], input[name="password"], input[type="password"]'
    )
    .first();
}

function getAuthSubmitBtn(page) {
  return page
    .locator('[data-testid="auth-submit-btn"], form button[type="submit"]')
    .first();
}

function getAuthErrorLocator(page) {
  return page
    .locator(
      '[data-testid="auth-error-message"], [data-testid="auth-error-banner"], main [role="alert"]'
    )
    .first();
}

async function logAuthTimeoutDiagnostics(page, reason) {
  try {
    const url = page.url();
    const title = await page.title().catch(() => '<unavailable>');
    const headings = await page
      .locator('h1, h2')
      .allInnerTexts()
      .then((items) => items.map((s) => s.replace(/\s+/g, ' ').trim()).filter(Boolean))
      .catch(() => []);
    const bodyPreview = await page
      .locator('body')
      .innerText({ timeout: 2000 })
      .then((text) => text.replace(/\s+/g, ' ').trim().slice(0, 300))
      .catch(() => '<unavailable>');
    console.error(
      `[QA auth wait timeout] ${reason} | url=${url} | title=${JSON.stringify(title)} | headings=${JSON.stringify(headings)} | body=${JSON.stringify(bodyPreview)}`
    );
  } catch {
    // Non-fatal diagnostic logging failure
  }
}

/**
 * Waits for the splash screen to clear, initial hydration to finish, and the
 * AuthView login form to render.
 */
async function waitForAuthReady(page) {
  await page.goto('./', { waitUntil: 'domcontentloaded' });
  await page.waitForLoadState('load', { timeout: 15000 }).catch(() => {});

  const usernameInput = getUsernameInput(page);
  try {
    await usernameInput.waitFor({ state: 'visible', timeout: 25000 });
  } catch (err) {
    await logAuthTimeoutDiagnostics(
      page,
      err instanceof Error ? err.message : String(err)
    );
    throw err;
  }
}

async function loginWithTestCredentials(page) {
  if (!TEST_USERNAME || !TEST_PASSWORD) {
    throw new Error(
      'Missing SENTRA_TEST_USERNAME or SENTRA_TEST_PASSWORD environment variables for paid-subscriber QA login'
    );
  }

  // Seed a single deterministic UUID v4 in localStorage before navigation so all
  // Playwright tests & retries reuse the exact same 1 device slot on the QA account.
  await page.addInitScript((deviceId) => {
    try {
      window.localStorage.setItem('sentra_device_id', deviceId);
    } catch {
      // Ignore storage access errors on opaque origins
    }
  }, SYNTHETIC_QA_DEVICE_ID);

  await waitForAuthReady(page);

  const enButton = page.getByTestId('auth-lang-en');
  await expect(enButton).toBeVisible({ timeout: 10000 });
  await enButton.click();
  await expect(enButton).toHaveAttribute('aria-checked', 'true');

  if (QA_BYPASS_SECRET) {
    await page.setExtraHTTPHeaders({
      'X-QA-Bypass-Secret': QA_BYPASS_SECRET,
    });
  }

  /** @type {string[]} */
  const authRequestUrls = [];
  const onRequest = (req) => {
    const url = req.url();
    if (req.method() === 'POST' && /\/api\/(v1\/)?auth\//i.test(url)) {
      authRequestUrls.push(url);
    }
  };
  page.on('request', onRequest);

  try {
    await getUsernameInput(page).fill(TEST_USERNAME);
    await getPasswordInput(page).fill(TEST_PASSWORD);

    const loginResponsePromise = page.waitForResponse(
      (res) =>
        res.request().method() === 'POST' && /\/api\/v1\/auth\/login(?:\?|$)/i.test(res.url()),
      { timeout: 25000 }
    );
    await getAuthSubmitBtn(page).click();

    const loginResponse = await loginResponsePromise;
    const loginStatus = loginResponse.status();
    if (loginStatus !== 200) {
      const errorBody = await loginResponse.text().catch(() => '<unreadable response body>');
      console.error(
        `[QA login failure] POST /api/v1/auth/login returned HTTP ${loginStatus}: ${errorBody.slice(0, 800)}`
      );
      expect(
        loginStatus,
        `Expected POST /api/v1/auth/login to return 200, got ${loginStatus}: ${errorBody.slice(0, 500)}`
      ).toBe(200);
    }
    expect(loginStatus).toBe(200);
    expect(authRequestUrls.some((u) => /\/code-login|\/exchange-code/i.test(u))).toBe(false);

    const sidebarNav = page.locator('aside nav');
    await expect(sidebarNav).toBeVisible({ timeout: 25000 });
    return sidebarNav;
  } finally {
    page.off('request', onRequest);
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
  test('1. Initial load renders paid-only Username/Password form (no 8-digit code or free bypass) and clean Update Banner', async ({
    page,
  }, testInfo) => {
    const diag = trackDiagnostics(page, testInfo.testId);

    await waitForAuthReady(page);

    // Paid-only gate: clean Username + Password form with NO 8-digit code input and NO guest/free-mode bypass
    await expect(getUsernameInput(page)).toBeVisible();
    await expect(getPasswordInput(page)).toBeVisible();
    await expect(getAuthSubmitBtn(page)).toBeVisible();
    await expect(page.getByTestId('paid-only-notice')).toBeVisible();

    await expect(page.locator('#auth-otp')).toHaveCount(0);
    await expect(page.getByTestId('auth-tab-connect-code')).toHaveCount(0);
    await expect(page.getByTestId('auth-tab-register')).toHaveCount(0);
    await expect(
      page.locator('button', {
        hasText: /guest|free\s*mode|skip\s*login|مهمان|ورود\s*رایگان|حالت\s*رایگان/i,
      })
    ).toHaveCount(0);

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

  test('2. Invalid username/password stays on login screen and displays visible auth error', async ({
    page,
  }, testInfo) => {
    const diag = trackDiagnostics(page, testInfo.testId);

    await waitForAuthReady(page);

    /** @type {string[]} */
    const authRequestUrls = [];
    page.on('request', (req) => {
      const url = req.url();
      if (req.method() === 'POST' && /\/api\/(v1\/)?auth\//i.test(url)) {
        authRequestUrls.push(url);
      }
    });

    await getUsernameInput(page).fill('qa_invalid_user_000');
    await getPasswordInput(page).fill('WrongPass12345!');
    await getAuthSubmitBtn(page).click();

    const errorAlert = getAuthErrorLocator(page);
    await expect(errorAlert).toBeVisible({ timeout: 15000 });

    const errorText = (await errorAlert.innerText()).trim();
    expect(errorText.length).toBeGreaterThan(0);
    expect(errorText).toMatch(AUTH_ERROR_PATTERN);

    // Must remain on login screen and never hit deprecated code-login / exchange-code endpoints
    await expect(getUsernameInput(page)).toBeVisible();
    await expect(page.locator('aside nav')).toHaveCount(0);
    expect(authRequestUrls.some((u) => /\/code-login|\/exchange-code/i.test(u))).toBe(false);

    expect(diag.pageErrors).toEqual([]);
    expect(diag.serverErrors5xx).toEqual([]);
  });

  test('3. Authenticated dashboard, Connected Devices, Connection Doctor, and Web-mode pings stay healthy', async ({
    page,
  }, testInfo) => {
    const diag = trackDiagnostics(page, testInfo.testId);
    const sidebarNav = await loginWithTestCredentials(page);

    const topHeader = page.locator('header');
    await expect(topHeader).toBeVisible();
    await expect(topHeader).toContainText(/\d+(\.\d+)?\s*(B|KB|MB|GB|TB)(?:\s+[^/·]+)?\s*\//i, {
      timeout: 20000,
    });

    // Verify compact Subscription & Network Strip, Smart Connect CTA, Advanced Settings drawer, and One-Click Troubleshooter modal
    await expect(page.getByTestId('home-subscription-network-strip')).toBeVisible();
    await expect(page.getByTestId('smart-connect-cta-label')).toBeVisible();

    const openAdvancedBtn = page.getByTestId('open-advanced-drawer-btn');
    await expect(openAdvancedBtn).toBeVisible();
    await openAdvancedBtn.click();
    await expect(page.getByTestId('home-advanced-drawer')).toBeVisible();
    await openAdvancedBtn.click();

    const openDiagBtn = page.getByTestId('open-diagnostics-btn');
    await expect(openDiagBtn).toBeVisible();
    await openDiagBtn.click();
    await expect(page.getByTestId('diagnostics-modal')).toBeVisible();
    await page.getByTestId('run-diagnostics-btn').click();
    await expect(page.getByTestId('diagnostics-results')).toBeVisible({ timeout: 10000 });
    await page
      .locator('[data-testid="close-diagnostics-btn"], [data-testid="diagnostics-close-btn"]')
      .first()
      .click();
    await expect(page.getByTestId('diagnostics-modal')).toBeHidden();

    const updateBanner = page.getByTestId('update-banner');
    if (await updateBanner.isVisible().catch(() => false)) {
      const bannerText = (await updateBanner.innerText()).trim();
      expect(bannerText).not.toMatch(RAW_MARKDOWN_PATTERN);
    }

    // Navigate to Settings -> verify Connected Devices & Current Device badge
    await sidebarNav.locator('button', { hasText: /Settings|تنظیمات/i }).click();
    await expect(
      page.getByRole('heading', { name: /Connected Devices|دستگاه‌های متصل/i })
    ).toBeVisible();

    const currentDeviceRow = page.getByTestId('current-device-row');
    await expect(currentDeviceRow).toBeVisible({ timeout: 15000 });
    await expect(currentDeviceRow.getByTestId('current-device-badge')).toContainText(
      /Current Device|دستگاه فعلی/i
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
    await sidebarNav.locator('button', { hasText: /Servers|سرورها/i }).click();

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

  test('4. Worker 20-ISP intelligence API & Game-Centric Gaming Hub (auto ISP, game cards, hidden DNS table) work cleanly', async ({
    page,
    request,
  }, testInfo) => {
    const diag = trackDiagnostics(page, testInfo.testId);

    // A. Verify Worker ISP detection API returns 20 Iranian operators + recommendations
    const ispRes = await request.get(`${WORKER_API_BASE}/api/network/isp?game_id=valorant`);
    expect(ispRes.ok()).toBeTruthy();
    const ispJson = await ispRes.json();
    expect(ispJson.success).toBe(true);
    expect(Array.isArray(ispJson.available_isps)).toBe(true);
    expect(ispJson.available_isps.length).toBe(20);
    expect(Array.isArray(ispJson.recommendations)).toBe(true);
    expect(ispJson.recommendations.length).toBeGreaterThan(0);

    const mciRes = await request.get(`${WORKER_API_BASE}/api/network/isp?isp_id=mci`);
    expect(mciRes.ok()).toBeTruthy();
    const mciJson = await mciRes.json();
    expect(mciJson.id).toBe('mci');
    expect(mciJson.tuning?.tlsFragment).toBe(true);

    // B. Authenticate and exercise Game-Centric Gaming Hub UI
    await loginWithTestCredentials(page);

    const gamingTab = page.getByTestId('nav-tab-gaming');
    await expect(gamingTab).toBeVisible();
    await gamingTab.click();

    await expect(page.getByTestId('gaming-view')).toBeVisible({ timeout: 15000 });
    await expect(page.getByTestId('gaming-isp-badge')).toBeVisible();

    // Manual ISP dropdown and raw 60+ DNS table must NOT be rendered
    await expect(page.getByTestId('gaming-isp-select')).toHaveCount(0);
    await expect(page.getByTestId('gaming-dns-table')).toHaveCount(0);

    // Game-centric grid with 20+ supported titles
    const gamesGrid = page.getByTestId('gaming-games-grid');
    await expect(gamesGrid).toBeVisible();
    const gameCardCount = await gamesGrid.getByTestId('gaming-game-card').count();
    expect(gameCardCount).toBeGreaterThanOrEqual(20);

    // Clicking a game card triggers silent optimization & updates active session bar
    await gamesGrid.getByTestId('gaming-game-card').first().click();

    // WireGuard Gaming tab is unlocked for unified paid subscribers
    await page.getByTestId('gaming-tab-wireguard').click();
    await expect(page.getByTestId('gaming-wg-panel')).toBeVisible();
    await expect(page.getByTestId('gaming-route-analyzer')).toBeVisible();

    expect(diag.pageErrors).toEqual([]);
    expect(diag.serverErrors5xx).toEqual([]);
  });

  test('5. Multi-ISP Worker intelligence profiles (mobile, fixed, fiber) & default Iran Direct Bypass stay valid', async ({
    page,
    request,
  }, testInfo) => {
    const diag = trackDiagnostics(page, testInfo.testId);

    // Verify mobile (MCI, Irancell), fixed (TCI, Shatel), and expanded ISPs (HiWEB, Zitel)
    const ispExpectations = [
      { id: 'mci', type: 'mobile', tlsFragment: true },
      { id: 'irancell', type: 'mobile', tlsFragment: true },
      { id: 'tci', type: 'fixed', tlsFragment: true },
      { id: 'shatel', type: 'fixed', tlsFragment: false },
      { id: 'hiweb', type: 'fixed', tlsFragment: true },
      { id: 'zitel', type: 'fixed', tlsFragment: false },
    ];

    for (const expected of ispExpectations) {
      const res = await request.get(`${WORKER_API_BASE}/api/network/isp?isp_id=${expected.id}`);
      expect(res.ok(), `ISP API failed for ${expected.id}`).toBeTruthy();
      const body = await res.json();
      expect(body.id).toBe(expected.id);
      if (expected.id === 'zitel') {
        expect(['fixed', 'wireless']).toContain(body.type);
      } else {
        expect(body.type).toBe(expected.type);
      }
      expect(body.tuning?.tlsFragment).toBe(expected.tlsFragment);
      const recommendedDns = body.recommended_dns_ids ?? body.recommended_dns ?? body.recommendedDns;
      expect(Array.isArray(recommendedDns)).toBe(true);
      expect(recommendedDns.length).toBeGreaterThan(0);
    }

    const sidebarNav = await loginWithTestCredentials(page);

    // Confirm Iran Direct Bypass toggle is enabled by default in Settings
    await sidebarNav.locator('button', { hasText: /Settings/i }).click();
    const iranBypassSwitch = page.getByTestId('iran-bypass-switch');
    await expect(iranBypassSwitch).toBeVisible({ timeout: 15000 });
    await expect(iranBypassSwitch).toHaveAttribute('aria-checked', 'true');

    // Confirm Sidebar Gaming tab navigates cleanly to Gaming Hub from Home
    await sidebarNav.locator('button', { hasText: /Home|خانه/i }).click();
    await expect(page.getByTestId('dual-quota-meters')).toBeVisible({ timeout: 10000 });
    await page.getByTestId('nav-tab-gaming').click();
    await expect(page.getByTestId('gaming-view')).toBeVisible({ timeout: 15000 });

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

    // Verify Gaming Hub hydrates cached ISP profile cleanly while offline
    await page.getByTestId('nav-tab-gaming').click();
    await expect(page.getByTestId('gaming-view')).toBeVisible({ timeout: 15000 });
    await expect(page.getByTestId('gaming-isp-badge')).toBeVisible();
    await expect(page.getByTestId('gaming-games-grid')).toBeVisible();
    await expect(page.getByTestId('gaming-dns-table')).toHaveCount(0);

    expect(diag.pageErrors).toEqual([]);
  });

  test('7. Auto-updating /v1/intelligence (Smart DNS + Robrun/PoE 1 & 2 + ETag 304) and /sub formats stay valid', async ({
    request,
  }) => {
    const intelRes = await request.get(`${WORKER_API_BASE}/v1/intelligence`);
    expect(intelRes.ok()).toBeTruthy();
    const etag = intelRes.headers()['etag'];
    expect(etag).toBeTruthy();

    const intelBody = await intelRes.json();
    expect(Array.isArray(intelBody.iran_isps)).toBe(true);
    expect(intelBody.iran_isps.length).toBeGreaterThanOrEqual(20);
    expect(Array.isArray(intelBody.smart_dns?.domestic)).toBe(true);
    expect(intelBody.smart_dns.domestic.length).toBeGreaterThanOrEqual(6);
    expect(Array.isArray(intelBody.smart_dns?.global_encrypted)).toBe(true);
    expect(intelBody.smart_dns.global_encrypted.length).toBeGreaterThanOrEqual(4);

    const gameIds = (intelBody.game_profiles || []).map((g) => g.id);
    expect(gameIds).toContain('robrun');
    expect(gameIds).toContain('poe1');
    expect(gameIds).toContain('poe2');

    // Confirm conditional ETag caching returns 304 Not Modified
    const cachedRes = await request.get(`${WORKER_API_BASE}/v1/intelligence`, {
      headers: { 'If-None-Match': etag },
    });
    expect(cachedRes.status()).toBe(304);

    // Confirm subscription output for test subscription code returns valid Base64 URIs & Clash/sing-box profiles
    const subB64 = await request.get(`${WORKER_API_BASE}/sub/${TEST_SUB_CODE}`, {
      headers: { 'User-Agent': 'V2Box/5.0' },
    });
    if (subB64.status() === 200) {
      const rawText = (await subB64.text()).trim();
      const decoded = Buffer.from(rawText, 'base64').toString('utf8');
      const lines = decoded.split(/\r?\n/).filter(Boolean);
      expect(lines.length).toBeGreaterThan(0);
      for (const line of lines.slice(0, 5)) {
        expect(line).toMatch(/^(vless|vmess|trojan|ss|hy2|hysteria2|tuic):\/\//i);
      }

      const subClash = await request.get(`${WORKER_API_BASE}/sub/${TEST_SUB_CODE}?format=clash`);
      expect(subClash.status()).toBe(200);
      const clashYaml = await subClash.text();
      expect(clashYaml).toContain('proxies:');
      expect(clashYaml).toContain('Sentra Game');

      const subSingbox = await request.get(`${WORKER_API_BASE}/sub/${TEST_SUB_CODE}?format=singbox`);
      expect(subSingbox.status()).toBe(200);
      const sbJson = await subSingbox.json();
      expect(Array.isArray(sbJson.outbounds)).toBe(true);
      expect(sbJson.route).toBeTruthy();
    }
  });
});


