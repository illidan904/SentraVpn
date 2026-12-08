import fs from 'node:fs';
import path from 'node:path';

const rawDsn = (process.env.SENTRY_DSN || '').trim();
const DIAGNOSTICS_PATH = path.resolve(process.cwd(), 'test-results', 'failure-diagnostics.json');

if (!rawDsn) {
  console.log('SENTRY_DSN is not configured; skipping Sentry synthetic QA notification.');
  process.exit(0);
}

function parseSentryDsn(dsn) {
  const parsed = new URL(dsn);
  const publicKey = parsed.username;
  const projectId = parsed.pathname.replace(/^\/+/, '').split('/')[0];
  if (!publicKey || !projectId || !parsed.host) {
    throw new Error('Invalid SENTRY_DSN format');
  }
  return {
    endpoint: `${parsed.protocol}//${parsed.host}/api/${projectId}/store/`,
    publicKey,
  };
}

function buildRunUrl() {
  const serverUrl = process.env.GITHUB_SERVER_URL || 'https://github.com';
  const repo = process.env.GITHUB_REPOSITORY || '';
  const runId = process.env.GITHUB_RUN_ID || '';
  if (repo && runId) {
    return `${serverUrl}/${repo}/actions/runs/${runId}`;
  }
  return undefined;
}

function loadFailureDiagnostics() {
  try {
    if (!fs.existsSync(DIAGNOSTICS_PATH)) return null;
    const raw = fs.readFileSync(DIAGNOSTICS_PATH, 'utf8');
    const parsed = JSON.parse(raw);
    if (!parsed || !Array.isArray(parsed.failures)) return null;
    return parsed;
  } catch {
    return null;
  }
}

async function main() {
  let storeInfo;
  try {
    storeInfo = parseSentryDsn(rawDsn);
  } catch (err) {
    console.warn(`Unable to parse SENTRY_DSN (${err instanceof Error ? err.message : 'invalid URL'}).`);
    process.exit(0);
  }

  const targetUrl = process.env.TARGET_URL || 'https://illidan904.github.io/SentraVpn/';
  const runUrl = buildRunUrl();
  const diagnostics = loadFailureDiagnostics();
  const failures = diagnostics?.failures || [];

  const failedTitles = failures.map((f) => String(f.title || 'Unknown test')).filter(Boolean);
  const firstFailure = failures[0] || null;
  const consoleErrors = failures.flatMap((f) => f.console_errors || []).slice(0, 20);
  const failedRequests = failures.flatMap((f) => f.failed_requests || []).slice(0, 20);
  const httpErrors = failures.flatMap((f) => f.http_errors || []).slice(0, 20);
  const serverErrors5xx = failures
    .flatMap((f) => f.server_errors_5xx || (f.http_errors || []).filter((e) => Number(e?.status) >= 500))
    .slice(0, 20);
  const pageErrors = failures.flatMap((f) => f.page_errors || []).slice(0, 20);

  const formattedMessage =
    failedTitles.length > 0
      ? `Synthetic QA failed (${failedTitles.length} test(s)): ${failedTitles.join(' | ').slice(0, 220)}`
      : `Synthetic QA Monitor failed against ${targetUrl}`;

  const payload = {
    event_id: crypto.randomUUID().replace(/-/g, ''),
    timestamp: new Date().toISOString(),
    level: 'error',
    platform: 'node',
    environment: 'production',
    logger: 'sentra.synthetic-qa',
    tags: {
      monitor: 'synthetic-qa',
      target: 'github-pages',
      workflow: process.env.GITHUB_WORKFLOW || 'Synthetic QA Monitor',
      event_name: process.env.GITHUB_EVENT_NAME || 'unknown',
      failure_count: String(failures.length),
      has_5xx_errors: serverErrors5xx.length > 0 ? 'true' : 'false',
      ...(firstFailure?.title ? { failed_test: String(firstFailure.title).slice(0, 120) } : {}),
    },
    message: {
      formatted: formattedMessage,
    },
    extra: {
      target_url: targetUrl,
      repository: process.env.GITHUB_REPOSITORY || 'unknown',
      ref: process.env.GITHUB_REF_NAME || 'unknown',
      sha: process.env.GITHUB_SHA || 'unknown',
      run_id: process.env.GITHUB_RUN_ID || 'local',
      run_url: runUrl,
      failures: failures.slice(0, 10),
      page_errors: pageErrors,
      console_errors: consoleErrors,
      failed_requests: failedRequests,
      http_errors: httpErrors,
      server_errors_5xx: serverErrors5xx,
    },
  };

  try {
    const res = await fetch(storeInfo.endpoint, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Sentry-Auth': `Sentry sentry_version=7, sentry_key=${storeInfo.publicKey}, sentry_client=sentra-synthetic-qa/1.1.0`,
      },
      body: JSON.stringify(payload),
    });

    if (!res.ok) {
      console.warn(`Sentry store API returned HTTP ${res.status}`);
      process.exit(0);
    }

    console.log('Sent enriched synthetic QA failure event to Sentry.');
  } catch (err) {
    console.warn(
      `Failed to send Sentry event: ${err instanceof Error ? err.message : 'network error'}`
    );
    process.exit(0);
  }
}

await main();
