#!/usr/bin/env node
/**
 * SentraVPN Release Sync Script (Telegram + Cloudflare Worker D1)
 *
 * Executed at the end of `.github/workflows/release-clients.yml` after
 * publishing the GitHub Release for Android & Windows binaries.
 *
 * Responsibilities:
 *  1. Locate the compiled Android & Windows binaries in `RELEASE_DIR`
 *     (default: `release-dist`).
 *  2. Upload each binary (< 48 MiB) to Telegram via `sendDocument` when
 *     `TELEGRAM_BOT_TOKEN` and `TELEGRAM_RELEASE_CHANNEL_ID` are configured,
 *     capturing `result.document.file_id` for instant zero-egress bot delivery.
 *  3. Sync `{ platform, version, github_url, telegram_file_id }` to Sentra
 *     Cloudflare Worker (`POST /api/v1/releases/sync`) using `X-Quality-Secret`.
 *
 * Designed to run cleanly on Node.js 22+ with zero external dependencies and
 * degrade gracefully (warnings instead of hard crashes) if optional secrets
 * are omitted or a binary exceeds Telegram's 50 MB Bot API ceiling.
 */

import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

export const MAX_TELEGRAM_BYTES = 48 * 1024 * 1024; // 48 MiB safe ceiling under Telegram 50 MB Bot API limit
const DEFAULT_WORKER_URL = 'https://sentra-core.kziepr.workers.dev';
const DEFAULT_TELEGRAM_API_BASE = 'https://api.telegram.org';

const PLATFORM_TARGETS = [
  {
    platform: 'android',
    label: 'Android',
    primaryFile: 'SentraVPN-Android-Universal.apk',
    telegramFallbackFile: 'SentraVPN-Android-ARMv8.apk',
  },
  {
    platform: 'windows',
    label: 'Windows x64',
    primaryFile: 'SentraVPN-Windows-Setup-x64.exe',
    telegramFallbackFile: 'SentraVPN-Windows-Portable-x64.zip',
  },
];

export function scrubSecrets(input, secrets = []) {
  let text = String(input ?? '');
  for (const secret of secrets.filter((s) => typeof s === 'string' && s.trim().length >= 6)) {
    text = text.split(secret).join('[REDACTED]');
  }
  text = text.replace(/\bbot\d{6,14}:[A-Za-z0-9_-]{20,}\b/g, 'bot[REDACTED]');
  text = text.replace(/(Bearer\s+)[A-Za-z0-9._~+/=-]{8,}/gi, '$1[REDACTED]');
  return text;
}

export function normalizeReleaseTag(rawTag, fallbackPkgPath = 'sentra-client/package.json') {
  let tag = String(rawTag || '').trim().replace(/^refs\/tags\//, '');
  if (!tag && fs.existsSync(fallbackPkgPath)) {
    try {
      const pkg = JSON.parse(fs.readFileSync(fallbackPkgPath, 'utf8'));
      if (pkg?.version) {
        tag = String(pkg.version).trim();
      }
    } catch {
      // ignore fallback read errors
    }
  }
  if (!tag) return '';
  return tag.startsWith('v') ? tag : `v${tag}`;
}

export function buildGithubDownloadUrl(githubRepo, releaseTag, fileName) {
  const cleanRepo = String(githubRepo || '').trim().replace(/^\/+|\/+$/g, '');
  if (!cleanRepo || !cleanRepo.includes('/')) {
    throw new Error(`Invalid GITHUB_REPO value: "${githubRepo || ''}"`);
  }
  const encodedTag = encodeURIComponent(releaseTag);
  const encodedFile = encodeURIComponent(fileName);
  return `https://github.com/${cleanRepo}/releases/download/${encodedTag}/${encodedFile}`;
}

export function resolvePlatformAsset(releaseDir, target) {
  const primaryPath = path.join(releaseDir, target.primaryFile);
  const fallbackPath = target.telegramFallbackFile
    ? path.join(releaseDir, target.telegramFallbackFile)
    : null;

  let githubFileName = target.primaryFile;
  let githubFilePath = primaryPath;
  let githubFileSize = 0;

  if (fs.existsSync(primaryPath)) {
    githubFileSize = fs.statSync(primaryPath).size;
  } else if (fallbackPath && fs.existsSync(fallbackPath)) {
    githubFileName = target.telegramFallbackFile;
    githubFilePath = fallbackPath;
    githubFileSize = fs.statSync(fallbackPath).size;
  }

  // Pick the best file for Telegram upload (< 48 MiB)
  let telegramFileName = null;
  let telegramFilePath = null;
  let telegramFileSize = 0;

  if (githubFileSize > 0 && githubFileSize < MAX_TELEGRAM_BYTES) {
    telegramFileName = githubFileName;
    telegramFilePath = githubFilePath;
    telegramFileSize = githubFileSize;
  } else if (fallbackPath && fs.existsSync(fallbackPath)) {
    const fbSize = fs.statSync(fallbackPath).size;
    if (fbSize > 0 && fbSize < MAX_TELEGRAM_BYTES) {
      telegramFileName = target.telegramFallbackFile;
      telegramFilePath = fallbackPath;
      telegramFileSize = fbSize;
    }
  }

  return {
    githubFileName,
    githubFilePath,
    githubFileSize,
    telegramFileName,
    telegramFilePath,
    telegramFileSize,
  };
}

async function uploadToTelegram({
  telegramApiBase,
  botToken,
  chatId,
  topicId,
  filePath,
  fileName,
  caption,
  secrets,
}) {
  const form = new FormData();
  form.append('chat_id', chatId);
  if (topicId && /^\d+$/.test(topicId)) {
    form.append('message_thread_id', topicId);
  }
  form.append('caption', caption);

  const blob =
    typeof fs.openAsBlob === 'function'
      ? await fs.openAsBlob(filePath)
      : new Blob([fs.readFileSync(filePath)]);
  form.append('document', blob, fileName);

  const endpoint = `${telegramApiBase.replace(/\/+$/, '')}/bot${botToken}/sendDocument`;
  const resp = await fetch(endpoint, {
    method: 'POST',
    body: form,
    signal: AbortSignal.timeout(120_000),
  });

  const rawText = await resp.text();
  let parsed = null;
  try {
    parsed = JSON.parse(rawText);
  } catch {
    // non-JSON response
  }

  if (!resp.ok || !parsed?.ok) {
    const desc = parsed?.description || rawText.slice(0, 240) || `HTTP ${resp.status}`;
    throw new Error(scrubSecrets(`Telegram sendDocument failed (${resp.status}): ${desc}`, secrets));
  }

  const fileId = parsed?.result?.document?.file_id;
  if (typeof fileId !== 'string' || !fileId.trim()) {
    throw new Error('Telegram sendDocument succeeded but did not return result.document.file_id');
  }
  return fileId.trim();
}

async function syncToWorker({
  workerBase,
  qualitySecret,
  payload,
  secrets,
}) {
  const endpoint = `${workerBase.replace(/\/+$/, '')}/api/v1/releases/sync`;
  let lastError = null;

  for (let attempt = 1; attempt <= 2; attempt += 1) {
    try {
      const resp = await fetch(endpoint, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Quality-Secret': qualitySecret,
        },
        body: JSON.stringify(payload),
        signal: AbortSignal.timeout(30_000),
      });

      const bodyText = await resp.text();
      if (resp.ok) {
        try {
          return JSON.parse(bodyText);
        } catch {
          return { success: true };
        }
      }

      const safeSnippet = scrubSecrets(bodyText.slice(0, 240), secrets);
      lastError = new Error(`Worker /api/v1/releases/sync returned HTTP ${resp.status}: ${safeSnippet}`);
      if (resp.status < 500 || attempt === 2) {
        throw lastError;
      }
    } catch (err) {
      lastError = err instanceof Error ? err : new Error(String(err));
      if (attempt === 2) {
        throw new Error(scrubSecrets(lastError.message, secrets));
      }
    }

    await new Promise((resolve) => setTimeout(resolve, 2000));
  }

  throw lastError || new Error('Worker sync failed');
}

export async function syncReleases(options = {}) {
  const env = options.env || process.env;
  const dryRun =
    Boolean(options.dryRun) ||
    env.DRY_RUN === '1' ||
    env.DRY_RUN === 'true' ||
    process.argv.includes('--dry-run');

  const releaseDir = path.resolve(options.releaseDir || env.RELEASE_DIR || 'release-dist');
  const releaseTag = normalizeReleaseTag(options.releaseTag || env.RELEASE_TAG || env.APP_VERSION);
  const githubRepo = String(options.githubRepo || env.GITHUB_REPO || env.GITHUB_REPOSITORY || '').trim();
  const workerBase = String(
    options.workerBase || env.SENTRA_API_BASE_URL || env.SENTRA_WORKER_URL || DEFAULT_WORKER_URL
  )
    .trim()
    .replace(/\/+$/, '');
  const telegramApiBase = String(
    options.telegramApiBase || env.TELEGRAM_API_BASE_URL || DEFAULT_TELEGRAM_API_BASE
  )
    .trim()
    .replace(/\/+$/, '');

  const qualitySecret = String(options.qualitySecret ?? env.QUALITY_ENGINE_SECRET ?? '').trim();
  const telegramBotToken = String(options.telegramBotToken ?? env.TELEGRAM_BOT_TOKEN ?? '').trim();
  const telegramChatId = String(
    options.telegramChatId ??
      env.TELEGRAM_RELEASE_CHANNEL_ID ??
      env.ADMIN_TELEGRAM_ID ??
      env.ADMIN_CHAT_ID ??
      ''
  ).trim();
  const telegramTopicId = String(options.telegramTopicId ?? env.TELEGRAM_RELEASE_TOPIC_ID ?? '').trim();

  const secrets = [qualitySecret, telegramBotToken].filter(Boolean);

  if (!releaseTag) {
    console.warn('::warning::RELEASE_TAG is empty and could not be resolved; skipping release sync.');
    return { synced: [], skipped: true, reason: 'missing_release_tag' };
  }

  if (!githubRepo) {
    console.warn('::warning::GITHUB_REPO is not configured; skipping release sync.');
    return { synced: [], skipped: true, reason: 'missing_github_repo' };
  }

  if (!fs.existsSync(releaseDir)) {
    console.warn(`::warning::Release directory not found (${releaseDir}); skipping release sync.`);
    return { synced: [], skipped: true, reason: 'missing_release_dir' };
  }

  const results = [];

  for (const target of PLATFORM_TARGETS) {
    const asset = resolvePlatformAsset(releaseDir, target);
    const githubUrl = buildGithubDownloadUrl(githubRepo, releaseTag, asset.githubFileName);

    if (asset.githubFileSize === 0) {
      console.warn(
        `::warning::[ReleaseSync] Binary for ${target.platform} (${target.primaryFile}) was not found or is empty in ${releaseDir}.`
      );
    } else {
      const sizeMb = (asset.githubFileSize / (1024 * 1024)).toFixed(2);
      console.log(
        `[ReleaseSync] ${target.platform}: ${asset.githubFileName} (${sizeMb} MiB) -> ${githubUrl}`
      );
    }

    let telegramFileId = null;

    if (dryRun) {
      console.log(
        `[ReleaseSync][dry-run] Would upload ${asset.telegramFileName || 'none'} to Telegram and sync ${target.platform} (${releaseTag}) to ${workerBase}/api/v1/releases/sync.`
      );
      results.push({
        platform: target.platform,
        version: releaseTag,
        github_url: githubUrl,
        telegram_file_id: null,
        worker_synced: false,
        dry_run: true,
      });
      continue;
    }

    if (telegramBotToken && telegramChatId) {
      if (asset.telegramFilePath && asset.telegramFileName) {
        const tgSizeMb = (asset.telegramFileSize / (1024 * 1024)).toFixed(2);
        const caption = `SentraVPN ${releaseTag} (${target.label})\n${asset.telegramFileName}`;
        try {
          console.log(
            `[ReleaseSync] Uploading ${asset.telegramFileName} (${tgSizeMb} MiB) to Telegram...`
          );
          telegramFileId = await uploadToTelegram({
            telegramApiBase,
            botToken: telegramBotToken,
            chatId: telegramChatId,
            topicId: telegramTopicId,
            filePath: asset.telegramFilePath,
            fileName: asset.telegramFileName,
            caption,
            secrets,
          });
          console.log(`[ReleaseSync] Uploaded ${target.platform} to Telegram (file_id captured).`);
        } catch (err) {
          console.warn(
            `::warning::[ReleaseSync] Telegram upload skipped/failed for ${target.platform}: ${
              err instanceof Error ? err.message : String(err)
            }`
          );
        }
      } else if (asset.githubFileSize >= MAX_TELEGRAM_BYTES) {
        const sizeMb = (asset.githubFileSize / (1024 * 1024)).toFixed(2);
        console.warn(
          `::warning::[ReleaseSync] ${asset.githubFileName} is ${sizeMb} MiB (>= 48 MiB); skipping Telegram upload and syncing GitHub URL only.`
        );
      }
    } else {
      console.warn(
        `::warning::[ReleaseSync] TELEGRAM_BOT_TOKEN or TELEGRAM_RELEASE_CHANNEL_ID not configured; syncing GitHub URL only for ${target.platform}.`
      );
    }

    let workerSynced = false;
    if (!qualitySecret) {
      console.warn(
        `::warning::[ReleaseSync] QUALITY_ENGINE_SECRET not configured; skipping Worker /api/v1/releases/sync for ${target.platform}.`
      );
    } else {
      const payload = {
        platform: target.platform,
        version: releaseTag,
        github_url: githubUrl,
        telegram_file_id: telegramFileId,
      };
      try {
        await syncToWorker({
          workerBase,
          qualitySecret,
          payload,
          secrets,
        });
        workerSynced = true;
        console.log(
          `[ReleaseSync] Synced ${target.platform} (${releaseTag}) to Sentra Worker D1 (telegram_file_id=${
            telegramFileId ? 'present' : 'null'
          }).`
        );
      } catch (err) {
        console.warn(
          `::warning::[ReleaseSync] Worker /api/v1/releases/sync failed for ${target.platform}: ${
            err instanceof Error ? err.message : String(err)
          }`
        );
      }
    }

    results.push({
      platform: target.platform,
      version: releaseTag,
      github_url: githubUrl,
      telegram_file_id: telegramFileId,
      worker_synced: workerSynced,
    });
  }

  return { synced: results, skipped: false };
}

const isDirectExecution =
  process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href;

if (isDirectExecution) {
  syncReleases().catch((err) => {
    console.warn(
      `::warning::[ReleaseSync] Non-fatal sync error: ${
        err instanceof Error ? err.message : String(err)
      }`
    );
    process.exitCode = 0;
  });
}
