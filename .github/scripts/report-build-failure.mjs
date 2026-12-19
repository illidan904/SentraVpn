#!/usr/bin/env node
/**
 * SentraVPN CI Build Failure Reporter (AI-Ready)
 *
 * Executed on `if: failure()` in `.github/workflows/release-clients.yml` for
 * `android-build`, `windows-build`, `health-checks`, and `release-publish`.
 *
 * Delivery priority:
 *  1. Sentra Worker `/api/v1/errors/report` (with `X-Quality-Secret`) -> routes
 *     automatically to the D1-configured Telegram Logs Topic + Sentry + Turso.
 *  2. Direct Telegram Bot API fallback (`TELEGRAM_BOT_TOKEN` + `TELEGRAM_CHAT_ID`,
 *     with optional `TELEGRAM_LOG_TOPIC_ID`) if Worker reporting is unavailable or
 *     `QUALITY_ENGINE_SECRET` is not configured.
 */

import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';

const BUILD_PLATFORM = (process.env.BUILD_PLATFORM || 'github-actions').trim();
const WORKFLOW_FILE = (process.env.WORKFLOW_FILE || '.github/workflows/release-clients.yml').trim();
const ERROR_NAME = (process.env.ERROR_NAME || 'ClientBuildFailure').trim();
const FAILURE_FILE_REF = (process.env.FAILURE_FILE_REF || '').trim();
const STEP_TRACKER_FILE = (process.env.STEP_TRACKER_FILE || '').trim();
const BUILD_LOG_FILE = (process.env.BUILD_LOG_FILE || '').trim();
const RELEASE_TAG = (process.env.RELEASE_TAG || process.env.APP_VERSION || 'unknown').trim();
const GITHUB_SHA = (process.env.GITHUB_SHA || '').trim();
const GITHUB_REF_NAME = (process.env.GITHUB_REF_NAME || '').trim();
const GITHUB_REPOSITORY = (process.env.GITHUB_REPOSITORY || '').trim();
const GITHUB_RUN_ID = (process.env.GITHUB_RUN_ID || '').trim();
const GITHUB_SERVER_URL = (process.env.GITHUB_SERVER_URL || 'https://github.com').trim();
const GITHUB_STEP_SUMMARY = (process.env.GITHUB_STEP_SUMMARY || '').trim();

const SENTRA_WORKER_URL = (
  process.env.SENTRA_WORKER_URL || 'https://pol.cyberservice.sbs'
)
  .trim()
  .replace(/\/+$/, '');
const QUALITY_ENGINE_SECRET = (process.env.QUALITY_ENGINE_SECRET || '').trim();
const TELEGRAM_BOT_TOKEN = (process.env.TELEGRAM_BOT_TOKEN || '').trim();
const TELEGRAM_CHAT_ID = (process.env.TELEGRAM_CHAT_ID || '').trim();
const TELEGRAM_LOG_TOPIC_ID = (process.env.TELEGRAM_LOG_TOPIC_ID || '').trim();

function escapeHtml(input) {
  return String(input || '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;');
}

function scrubSecrets(text) {
  let out = String(text || '');
  const runtimeSecrets = [
    QUALITY_ENGINE_SECRET,
    TELEGRAM_BOT_TOKEN,
    process.env.GH_TOKEN || '',
    process.env.GITHUB_TOKEN || '',
    process.env.ANDROID_KEYSTORE_PASSWORD || '',
    process.env.ANDROID_KEY_PASSWORD || '',
    process.env.SENTRY_DSN_CLIENT || '',
  ].filter((s) => typeof s === 'string' && s.trim().length >= 6);

  for (const secret of runtimeSecrets.sort((a, b) => b.length - a.length)) {
    out = out.split(secret).join('[REDACTED]');
  }

  out = out.replace(/\bbot\d{6,14}:[A-Za-z0-9_-]{20,}\b/g, 'bot[REDACTED]');
  out = out.replace(/\b\d{6,14}:[A-Za-z0-9_-]{20,}\b/g, '[REDACTED]');
  out = out.replace(/(Bearer\s+)[A-Za-z0-9._~+/=-]{8,}/gi, '$1[REDACTED]');
  out = out.replace(/(storePassword|keyPassword)\s*=\s*\S+/gi, '$1=[REDACTED]');
  return out;
}

function getLastCommitSummary() {
  const shortSha = GITHUB_SHA ? GITHUB_SHA.slice(0, 8) : 'unknown';
  try {
    const subject = execFileSync('git', ['log', '-1', '--pretty=%s'], {
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'ignore'],
    })
      .trim()
      .replace(/[\r\n]+/g, ' ')
      .slice(0, 140);
    return subject ? `${shortSha} - ${subject}` : shortSha;
  } catch {
    return shortSha;
  }
}

function readFailedStep() {
  if (STEP_TRACKER_FILE && fs.existsSync(STEP_TRACKER_FILE)) {
    try {
      const content = fs.readFileSync(STEP_TRACKER_FILE, 'utf8').trim();
      if (content) return content.slice(0, 160);
    } catch {
      // ignore read errors
    }
  }
  return process.env.FAILED_STEP || `${BUILD_PLATFORM} step`;
}

const MAX_EXCERPT_CHARS = 1700;

const GRADLE_NOISE_FRAME_RE = /^\s*at\s+(?:org\.gradle\.(?:launcher\.(?:daemon|cli|exec)|internal\.(?:dispatch|concurrent|operations|work|build|buildtree|execution|id|invocation|remote|serialize|session|classpath|reflect)|execution\.(?:plan|taskgraph)|api\.internal\.tasks\.execution|initialization)\.|java\.base\/(?:java\.util\.concurrent|jdk\.internal\.reflect|java\.lang\.Thread\.run))/;

const COMPILER_ERROR_RE =
  /(?:^e:\s+(?:file:\/\/|\/|[A-Za-z]:\\|\S+:\d+)|^error(?:\[E\d+\]|\s+TS\d+)?:|\berror:\s+(?!\(.*ignored\))|FAILED\s*$)/;

const ANDROID_LINT_ERROR_RE =
  /(?::\s*(?:Error|Fatal):\s+.*\[[A-Za-z][A-Za-z0-9_]+\]|^\[[A-Za-z][A-Za-z0-9_]+\]$)/;

function unescapeXmlEntities(str) {
  return String(str || '')
    .replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'")
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&amp;/g, '&');
}

function parseXmlAttr(tag, name) {
  const re = new RegExp(`\\b${name}="([^"]*)"`);
  const match = tag.match(re);
  return match ? unescapeXmlEntities(match[1]) : '';
}

function extractLintXmlErrors() {
  const candidateDirs = [
    (process.env.LINT_REPORT_DIR || '').trim(),
    'sentra-client/src-tauri/gen/android/app/build/reports',
    BUILD_LOG_FILE ? path.dirname(BUILD_LOG_FILE) : '',
  ].filter(Boolean);

  const xmlFiles = [];
  for (const dir of candidateDirs) {
    try {
      if (!fs.existsSync(dir)) continue;
      for (const entry of fs.readdirSync(dir)) {
        if (/^lint-results-.*\.xml$/i.test(entry)) {
          xmlFiles.push(path.join(dir, entry));
        }
      }
    } catch {
      // ignore directory errors
    }
  }

  const issues = [];
  const seen = new Set();
  for (const xmlPath of xmlFiles) {
    let xml = '';
    try {
      xml = fs.readFileSync(xmlPath, 'utf8');
    } catch {
      continue;
    }
    const issueBlocks = xml.matchAll(/<issue\b([^>]*)>([\s\S]*?)<\/issue>/g);
    for (const match of issueBlocks) {
      const attrs = match[1];
      const body = match[2];
      const severity = parseXmlAttr(attrs, 'severity');
      if (severity !== 'Error' && severity !== 'Fatal') continue;

      const id = parseXmlAttr(attrs, 'id') || 'UnknownLintIssue';
      const message = parseXmlAttr(attrs, 'message');
      const locMatch = body.match(/<location\b([^>]*)\/?>/);
      let locStr = 'unknown';
      if (locMatch) {
        const file = parseXmlAttr(locMatch[1], 'file');
        const line = parseXmlAttr(locMatch[1], 'line');
        const col = parseXmlAttr(locMatch[1], 'column');
        if (file) {
          const shortFile = file.replace(/^.*?\/sentra-client\//, 'sentra-client/');
          locStr = line ? `${shortFile}:${line}${col ? `:${col}` : ''}` : shortFile;
        }
      }

      const formatted = `${locStr}: ${severity}: ${message} [${id}]`;
      if (!seen.has(formatted)) {
        seen.add(formatted);
        issues.push(formatted);
        if (issues.length >= 20) return issues;
      }
    }
  }
  return issues;
}

function isGradleNoiseFrame(line) {
  return GRADLE_NOISE_FRAME_RE.test(line);
}

function truncatePreservingStart(text, maxLen = MAX_EXCERPT_CHARS) {
  if (text.length <= maxLen) return text;
  const suffix = '\n...[truncated]';
  return `${text.slice(0, Math.max(0, maxLen - suffix.length))}${suffix}`;
}

function extractFailureExcerpt(raw) {
  const allLines = String(raw || '')
    .split(/\r?\n/)
    .map((l) => l.trimEnd());
  const nonEmptyLines = allLines.filter((l) => l.trim().length > 0);

  const picked = [];
  const seen = new Set();
  const pushUnique = (line) => {
    const trimmed = line.trimEnd();
    if (!trimmed.trim()) return;
    if (seen.has(trimmed)) return;
    seen.add(trimmed);
    picked.push(trimmed);
  };

  let summary = '';

  // 1. Capture Android Lint Error lines directly from Gradle stdout
  const stdoutLintErrors = [];
  for (let i = 0; i < allLines.length; i += 1) {
    const line = allLines[i];
    const trimmed = line.trim();
    if (!trimmed || isGradleNoiseFrame(line)) continue;
    if (ANDROID_LINT_ERROR_RE.test(trimmed)) {
      stdoutLintErrors.push(line);
      // Include up to 2 compact source/caret lines if they follow the Lint error
      for (let j = i + 1; j < Math.min(allLines.length, i + 3); j += 1) {
        const next = allLines[j];
        const nextTrimmed = next.trim();
        if (!nextTrimmed || nextTrimmed.startsWith('* ') || nextTrimmed.startsWith('Explanation for issues')) break;
        if (ANDROID_LINT_ERROR_RE.test(nextTrimmed)) break;
        if (next.startsWith('    ') || /^~+$/.test(nextTrimmed) || /\^/.test(nextTrimmed)) {
          stdoutLintErrors.push(next);
        }
      }
      if (stdoutLintErrors.length >= 40) break;
    }
  }

  // 2. Parse lint-results-*.xml when present (authoritative structured Error/Fatal list)
  const xmlLintErrors = extractLintXmlErrors();

  if (nonEmptyLines.length === 0 && xmlLintErrors.length === 0) {
    return { excerpt: 'Build log file is empty.', summary: '' };
  }

  const hasGradleFailure = nonEmptyLines.some(
    (l) =>
      l.includes('FAILURE: Build failed with an exception') ||
      l.includes('* What went wrong:') ||
      l.includes('Execution failed for task') ||
      l.startsWith('Caused by:')
  );

  // 3. Capture high-signal compiler / lint error lines (e.g. Kotlin `e: file://...`, Java `error:`, Rust `error[E...]`)
  const compilerLines = [];
  for (const line of nonEmptyLines) {
    if (isGradleNoiseFrame(line)) continue;
    if (COMPILER_ERROR_RE.test(line.trim())) {
      compilerLines.push(line);
      if (compilerLines.length >= 15) break;
    }
  }

  // Prioritize concrete Android Lint Error/Fatal issues at the top of the report
  if (xmlLintErrors.length > 0) {
    pushUnique('Android Lint Errors (from lint-results-*.xml):');
    for (const lintErr of xmlLintErrors) {
      if (!summary) summary = lintErr.slice(0, 220);
      pushUnique(lintErr);
    }
  } else if (stdoutLintErrors.length > 0) {
    pushUnique('Android Lint Errors:');
    for (const lintErr of stdoutLintErrors) {
      if (!summary && ANDROID_LINT_ERROR_RE.test(lintErr.trim())) {
        summary = lintErr.trim().slice(0, 220);
      }
      pushUnique(lintErr);
    }
  }

  // 4. Extract Gradle exception blocks (* What went wrong:, Execution failed for task, Caused by:)
  if (hasGradleFailure) {
    let inWhatWentWrong = false;
    let inCausedBy = false;
    let causedByExtraLines = 0;

    for (let i = 0; i < allLines.length; i += 1) {
      const line = allLines[i];
      const trimmed = line.trim();
      if (!trimmed) {
        if (inWhatWentWrong) inWhatWentWrong = false;
        continue;
      }

      if (trimmed.startsWith('FAILURE: Build failed with an exception')) {
        inWhatWentWrong = false;
        inCausedBy = false;
        pushUnique(line);
        continue;
      }

      if (trimmed.startsWith('* What went wrong:')) {
        inWhatWentWrong = true;
        inCausedBy = false;
        pushUnique(line);
        continue;
      }

      if (trimmed.startsWith('* Try:') || trimmed.startsWith('* Exception is:') || trimmed.startsWith('* Get more help')) {
        inWhatWentWrong = false;
        inCausedBy = false;
        continue;
      }

      if (inWhatWentWrong) {
        if (isGradleNoiseFrame(line) || /^\s*at\s+/.test(line) || trimmed.startsWith('BUILD FAILED')) {
          inWhatWentWrong = false;
          continue;
        }
        pushUnique(line);
        if (!summary && trimmed.startsWith('>')) {
          summary = trimmed.replace(/^>\s*/, '').slice(0, 220);
        } else if (!summary && trimmed.startsWith('Execution failed for task')) {
          summary = trimmed.slice(0, 220);
        }
        continue;
      }

      if (trimmed.startsWith('Execution failed for task')) {
        pushUnique(line);
        if (!summary) summary = trimmed.slice(0, 220);
        for (let j = i + 1; j < Math.min(allLines.length, i + 6); j += 1) {
          const next = allLines[j];
          const nextTrimmed = next.trim();
          if (!nextTrimmed || nextTrimmed.startsWith('* ')) break;
          if (nextTrimmed.startsWith('>') || !nextTrimmed.startsWith('at ')) {
            pushUnique(next);
            if (!summary && nextTrimmed.startsWith('>')) {
              summary = nextTrimmed.replace(/^>\s*/, '').slice(0, 220);
            }
          }
        }
        continue;
      }

      if (trimmed.startsWith('Caused by:')) {
        inCausedBy = true;
        causedByExtraLines = 0;
        pushUnique(line);
        if (!summary) summary = trimmed.slice(0, 220);
        continue;
      }

      if (inCausedBy) {
        if (isGradleNoiseFrame(line)) {
          continue;
        }
        if (causedByExtraLines < 3) {
          pushUnique(line);
          causedByExtraLines += 1;
        } else {
          inCausedBy = false;
        }
      }
    }
  }

  // 5. Append compiler / lint error lines right after (or before if no Gradle header)
  for (const line of compilerLines) {
    if (!summary && (line.trim().startsWith('e:') || line.trim().startsWith('error'))) {
      summary = line.trim().slice(0, 220);
    }
    pushUnique(line);
  }

  if (picked.length > 0) {
    const cleaned = scrubSecrets(picked.join('\n'));
    return {
      excerpt: truncatePreservingStart(cleaned, MAX_EXCERPT_CHARS),
      summary: scrubSecrets(summary),
    };
  }

  // 6. Fallback: last 45 non-noise lines
  const filteredTail = nonEmptyLines.filter((l) => !isGradleNoiseFrame(l));
  const fallbackSource = (filteredTail.length > 0 ? filteredTail : nonEmptyLines).slice(-45);
  const cleaned = scrubSecrets(fallbackSource.join('\n'));
  return {
    excerpt: cleaned.length > MAX_EXCERPT_CHARS ? `...\n${cleaned.slice(-MAX_EXCERPT_CHARS)}` : cleaned,
    summary: '',
  };
}

function readBuildLogTail() {
  if (!BUILD_LOG_FILE || !fs.existsSync(BUILD_LOG_FILE)) {
    const xmlLintErrors = extractLintXmlErrors();
    if (xmlLintErrors.length > 0) {
      return {
        excerpt: truncatePreservingStart(
          scrubSecrets(`Android Lint Errors (from lint-results-*.xml):\n${xmlLintErrors.join('\n')}`),
          MAX_EXCERPT_CHARS
        ),
        summary: scrubSecrets(xmlLintErrors[0].slice(0, 220)),
      };
    }
    return {
      excerpt: 'No captured build log file found; inspect GitHub Actions run logs via run_url.',
      summary: '',
    };
  }
  try {
    const raw = fs.readFileSync(BUILD_LOG_FILE, 'utf8');
    return extractFailureExcerpt(raw);
  } catch (err) {
    return {
      excerpt: `Failed to read build log file: ${err instanceof Error ? err.message : String(err)}`,
      summary: '',
    };
  }
}

function buildAiReadyBlock({ failedStep, commitSummary, runUrl, logTail, errorSummary, timestamp }) {
  const errorMessage = errorSummary
    ? `Job "${BUILD_PLATFORM}" failed at step "${failedStep}": ${errorSummary}`
    : `Job "${BUILD_PLATFORM}" failed at step "${failedStep}"`;
  const lines = [
    '=== SENTRAVPN ERROR REPORT (AI-READY) ===',
    `platform: ${BUILD_PLATFORM}`,
    `appVersion: ${RELEASE_TAG}`,
    `timestamp: ${timestamp}`,
    `moduleOrFile: ${WORKFLOW_FILE} (${BUILD_PLATFORM})`,
    `actionOrRoute: ${failedStep}`,
    `errorName: ${ERROR_NAME}`,
    `errorMessage: ${errorMessage}`,
    'context:',
    `  build_platform: ${BUILD_PLATFORM}`,
    `  workflow_file: ${WORKFLOW_FILE}`,
    `  failed_step: ${failedStep}`,
  ];
  if (FAILURE_FILE_REF) {
    lines.push(`  file_reference: ${FAILURE_FILE_REF}`);
  }
  lines.push(
    `  commit: ${commitSummary}`,
    `  ref: ${GITHUB_REF_NAME || 'unknown'}`,
    `  run_url: ${runUrl}`,
    'stackTrace:',
    logTail
  );
  return lines.join('\n');
}

async function sendViaWorker({ failedStep, commitSummary, runUrl, logTail, errorSummary, timestamp }) {
  if (!QUALITY_ENGINE_SECRET || !SENTRA_WORKER_URL) {
    return false;
  }

  const primaryPlatform =
    BUILD_PLATFORM === 'android-build' || BUILD_PLATFORM === 'windows-build'
      ? BUILD_PLATFORM
      : 'github-actions';
  const candidatePlatforms =
    primaryPlatform === 'github-actions'
      ? ['github-actions']
      : [primaryPlatform, 'github-actions'];

  for (const platform of candidatePlatforms) {
    const payload = {
      platform,
      appVersion: RELEASE_TAG,
      timestamp,
      moduleOrFile: `${WORKFLOW_FILE} (${BUILD_PLATFORM})`,
      actionOrRoute: `${BUILD_PLATFORM} :: ${failedStep}`,
      errorName: `${BUILD_PLATFORM}_FAILURE`,
      errorMessage: errorSummary
        ? `Job failed on ${BUILD_PLATFORM} during step "${failedStep}": ${errorSummary}`
        : `Job failed on ${BUILD_PLATFORM} during step "${failedStep}"`,
      stackTrace: logTail,
      context: {
        build_platform: BUILD_PLATFORM,
        workflow_file: WORKFLOW_FILE,
        failed_step: failedStep,
        ...(FAILURE_FILE_REF ? { file_reference: FAILURE_FILE_REF } : {}),
        commit: commitSummary,
        ref: GITHUB_REF_NAME || 'unknown',
        run_url: runUrl,
      },
    };

    try {
      const resp = await fetch(`${SENTRA_WORKER_URL}/api/v1/errors/report`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Quality-Secret': QUALITY_ENGINE_SECRET,
        },
        body: JSON.stringify(payload),
      });
      if (resp.ok) {
        console.log(
          `[BuildErrorReporter] Reported ${BUILD_PLATFORM} failure to Sentra Worker logs topic (platform=${platform}).`
        );
        return true;
      }
      if (resp.status === 400 && platform !== 'github-actions') {
        console.warn(
          `[BuildErrorReporter] Worker rejected platform="${platform}" with HTTP 400; retrying with "github-actions".`
        );
        continue;
      }
      console.warn(
        `[BuildErrorReporter] Worker error endpoint returned HTTP ${resp.status}; trying Telegram fallback.`
      );
      return false;
    } catch (err) {
      console.warn(
        `[BuildErrorReporter] Worker request failed: ${err instanceof Error ? err.message : String(err)}`
      );
      return false;
    }
  }

  return false;
}

async function sendDirectTelegram({ failedStep, aiBlock }) {
  if (!TELEGRAM_BOT_TOKEN || !TELEGRAM_CHAT_ID) {
    console.warn(
      '[BuildErrorReporter] TELEGRAM_BOT_TOKEN or TELEGRAM_CHAT_ID not configured; skipping direct Telegram alert.'
    );
    return false;
  }

  const header =
    `🚨 <b>گزارش خطای بیلد SentraVPN</b> | ⚙️ <code>${escapeHtml(BUILD_PLATFORM)}</code>\n` +
    `📌 <b>مرحله ناموفق:</b> <code>${escapeHtml(failedStep)}</code>\n` +
    `📋 <i>برای دیباگ مستقیم در AI Studio روی کادر زیر ضربه بزنید تا کپی شود:</i>\n\n`;

  const maxCodeLen = Math.max(400, 3900 - header.length - '<pre><code></code></pre>'.length);
  let escapedBody = escapeHtml(aiBlock);
  if (escapedBody.length > maxCodeLen) {
    escapedBody = `${escapeHtml(aiBlock.slice(0, Math.floor(maxCodeLen * 0.8)))}\n...[truncated]`;
  }

  const body = {
    chat_id: TELEGRAM_CHAT_ID,
    text: `${header}<pre><code>${escapedBody}</code></pre>`,
    parse_mode: 'HTML',
    disable_web_page_preview: true,
  };
  if (TELEGRAM_LOG_TOPIC_ID && /^\d+$/.test(TELEGRAM_LOG_TOPIC_ID)) {
    body.message_thread_id = Number(TELEGRAM_LOG_TOPIC_ID);
  }

  try {
    const resp = await fetch(`https://api.telegram.org/bot${TELEGRAM_BOT_TOKEN}/sendMessage`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    });
    if (resp.ok) {
      console.log(`[BuildErrorReporter] Sent AI-ready ${BUILD_PLATFORM} failure report directly to Telegram.`);
      return true;
    }
    console.warn(`[BuildErrorReporter] Telegram sendMessage returned HTTP ${resp.status}.`);
    return false;
  } catch (err) {
    console.warn(
      `[BuildErrorReporter] Telegram fallback failed: ${err instanceof Error ? err.message : String(err)}`
    );
    return false;
  }
}

async function main() {
  const timestamp = new Date().toISOString();
  const failedStep = readFailedStep();
  const commitSummary = getLastCommitSummary();
  const runUrl =
    GITHUB_REPOSITORY && GITHUB_RUN_ID
      ? `${GITHUB_SERVER_URL}/${GITHUB_REPOSITORY}/actions/runs/${GITHUB_RUN_ID}`
      : 'unavailable';
  const { excerpt: logTail, summary: errorSummary } = readBuildLogTail();
  const aiBlock = buildAiReadyBlock({ failedStep, commitSummary, runUrl, logTail, errorSummary, timestamp });

  console.log('\n' + aiBlock + '\n');

  if (GITHUB_STEP_SUMMARY) {
    try {
      const summaryMarkdown = `\n### 🚨 SentraVPN AI-Ready Failure Report (\`${BUILD_PLATFORM}\`)\n\n\`\`\`text\n${aiBlock}\n\`\`\`\n`;
      fs.appendFileSync(GITHUB_STEP_SUMMARY, summaryMarkdown, 'utf8');
    } catch (summaryErr) {
      console.warn(
        `[BuildErrorReporter] Could not write GITHUB_STEP_SUMMARY: ${summaryErr instanceof Error ? summaryErr.message : String(summaryErr)}`
      );
    }
  }

  const deliveredByWorker = await sendViaWorker({
    failedStep,
    commitSummary,
    runUrl,
    logTail,
    errorSummary,
    timestamp,
  });

  if (!deliveredByWorker) {
    await sendDirectTelegram({ failedStep, aiBlock });
  }
}

main().catch((err) => {
  console.warn('[BuildErrorReporter] Non-fatal reporter error:', err);
});
