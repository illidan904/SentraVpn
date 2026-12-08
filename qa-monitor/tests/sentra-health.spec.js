import fs from 'node:fs';
import path from 'node:path';
import { test, expect } from '@playwright/test';

const TEST_CONNECT_CODE = (process.env.SENTRA_TEST_CODE || '80281109').trim();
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
  };
}

/**
 * Attaches internal listeners for uncaught page errors, console errors,
 * failed network requests, and >=400 HTTP responses.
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
    if (status >= 400 && bucket.httpErrors.length < 30) {
      bucket.httpErrors.push({
        url: res.url().slice(0, 300),
        status,
      });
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

  await page.locator('#auth-otp').fill(TEST_CONNECT_CODE);
  await page.locator('main form button[type="submit"]').click();

  const sidebarNav = page.locator('aside nav');
  await expect(sidebarNav).toBeVisible({ timeout: 25000 });
  return sidebarNav;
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
  });
});
