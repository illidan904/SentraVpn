#!/usr/bin/env node
/**
 * SentraVPN Automated Cloudflare Subdomain Rotation & `endpoints.json` Updater
 *
 * Standalone Node.js ESM script (zero external dependencies; uses native `fetch` & `crypto`).
 *
 * Required environment variables:
 *   - CF_API_TOKEN           Cloudflare API token with Zone:DNS:Edit & Workers Routes:Edit
 *   - CF_ZONES               JSON array of `[{"zone_id":"...","domain":"example.com"}]`
 *
 * Optional environment variables:
 *   - WORKER_SCRIPT_NAME     Cloudflare Worker name (default: `sentra-core`)
 *   - CF_ACCOUNT_ID          Cloudflare Account ID (enables Workers Custom Domains API when provided)
 *   - ENDPOINTS_FILE         Path to endpoints manifest (default: `endpoints.json`)
 *   - TELEGRAM_BOT_TOKEN     Bot token for admin confirmation alert
 *   - TELEGRAM_ADMIN_CHAT_ID Numeric admin Telegram chat ID for confirmation alert
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

const INNOCUOUS_PREFIXES = ['cdn', 'api', 'edge', 'static', 'assets', 'sync', 'media', 'cloud'];
const MAX_FALLBACK_BACKUPS = 2;
const HEALTH_POLL_ATTEMPTS = 18;
const HEALTH_POLL_INTERVAL_MS = 5000;
const CF_API_BASE = 'https://api.cloudflare.com/client/v4';

export function validateZoneEntry(entry) {
  if (!entry || typeof entry !== 'object') return null;
  const zoneId = String(entry.zone_id || '').trim();
  const domain = String(entry.domain || '')
    .trim()
    .toLowerCase()
    .replace(/^https?:\/\//, '')
    .replace(/\/.*$/, '')
    .replace(/\.+$/, '');

  if (!/^[0-9a-f]{32}$/i.test(zoneId)) {
    return null;
  }
  if (
    !domain ||
    domain.length > 200 ||
    !/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/.test(domain)
  ) {
    return null;
  }
  return { zone_id: zoneId, domain };
}

export function parseZonesEnv(rawZones) {
  const parsed = JSON.parse(String(rawZones || '[]'));
  if (!Array.isArray(parsed)) {
    throw new Error('CF_ZONES must be a JSON array of {"zone_id","domain"} objects.');
  }
  const valid = parsed.map(validateZoneEntry).filter(Boolean);
  if (valid.length === 0) {
    throw new Error('CF_ZONES contains no valid Cloudflare zone entries.');
  }
  return valid;
}

export function pickNextZone(zones, currentPrimaryUrl) {
  if (!Array.isArray(zones) || zones.length === 0) {
    throw new Error('At least one valid zone is required.');
  }
  if (zones.length === 1) return zones[0];

  let currentHost = '';
  try {
    currentHost = new URL(String(currentPrimaryUrl || '')).hostname.toLowerCase();
  } catch {
    currentHost = '';
  }

  const alternateZones = zones.filter(
    (z) => currentHost !== z.domain && !currentHost.endsWith(`.${z.domain}`)
  );
  const pool = alternateZones.length > 0 ? alternateZones : zones;
  return pool[crypto.randomInt(pool.length)];
}

export function generateSubdomain(domain) {
  const prefix = INNOCUOUS_PREFIXES[crypto.randomInt(INNOCUOUS_PREFIXES.length)];
  const suffix = crypto.randomBytes(4).toString('hex').slice(0, 6);
  return `${prefix}-${suffix}.${domain}`;
}

export function updateEndpointsManifestObject(currentManifest, newPrimaryOrigin, nowIso) {
  const normalizedNew = String(newPrimaryOrigin || '').trim().replace(/\/+$/, '');
  if (!normalizedNew.startsWith('https://')) {
    throw new Error('New primary endpoint must be an https:// origin.');
  }

  const prevPrimary =
    typeof currentManifest?.primary_api === 'string'
      ? currentManifest.primary_api.trim().replace(/\/+$/, '')
      : '';
  const prevFallbacks = Array.isArray(currentManifest?.fallback_apis)
    ? currentManifest.fallback_apis
        .map((u) => (typeof u === 'string' ? u.trim().replace(/\/+$/, '') : ''))
        .filter((u) => u.startsWith('https://'))
    : [];

  const nextFallbacks = [];
  const pushBackup = (url) => {
    if (!url || url === normalizedNew || nextFallbacks.includes(url)) return;
    if (nextFallbacks.length < MAX_FALLBACK_BACKUPS) {
      nextFallbacks.push(url);
    }
  };

  if (prevPrimary.startsWith('https://')) {
    pushBackup(prevPrimary);
  }
  for (const fb of prevFallbacks) {
    pushBackup(fb);
  }

  return {
    schema_version:
      Number.isInteger(currentManifest?.schema_version) && currentManifest.schema_version >= 1
        ? currentManifest.schema_version
        : 1,
    updated_at: nowIso || new Date().toISOString().replace(/\.\d{3}Z$/, 'Z'),
    primary_api: normalizedNew,
    fallback_apis: nextFallbacks,
    min_supported_version:
      typeof currentManifest?.min_supported_version === 'string' &&
      currentManifest.min_supported_version.trim()
        ? currentManifest.min_supported_version.trim()
        : '1.0.15',
  };
}

function escapeHtml(text) {
  return String(text ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;');
}

async function cfRequest(token, endpointPath, init = {}) {
  const resp = await fetch(`${CF_API_BASE}${endpointPath}`, {
    ...init,
    headers: {
      Authorization: `Bearer ${token}`,
      'Content-Type': 'application/json',
      ...(init.headers || {}),
    },
    signal: AbortSignal.timeout(15_000),
  });
  const data = await resp.json().catch(() => ({}));
  if (!resp.ok || data.success === false) {
    const errDetail = Array.isArray(data.errors)
      ? data.errors.map((e) => `${e.code ?? ''}:${e.message ?? ''}`).join('; ')
      : `HTTP ${resp.status}`;
    throw new Error(`Cloudflare API ${endpointPath} failed: ${errDetail}`);
  }
  return data;
}

async function createProxiedAaaaRecord(token, zoneId, hostname) {
  await cfRequest(token, `/zones/${zoneId}/dns_records`, {
    method: 'POST',
    body: JSON.stringify({
      type: 'AAAA',
      name: hostname,
      content: '100::',
      ttl: 1,
      proxied: true,
    }),
  });
}

async function attachWorkerToHostname(token, zoneId, hostname, workerScriptName, accountId) {
  if (accountId && /^[0-9a-f]{32}$/i.test(accountId)) {
    try {
      await cfRequest(token, `/accounts/${accountId}/workers/domains`, {
        method: 'PUT',
        body: JSON.stringify({
          environment: 'production',
          hostname,
          service: workerScriptName,
          zone_id: zoneId,
        }),
      });
      return 'custom-domain';
    } catch (err) {
      console.warn(
        `[RotateDomain] Workers Custom Domain attachment fell back to Worker Route: ${err instanceof Error ? err.message : String(err)}`
      );
    }
  }

  await cfRequest(token, `/zones/${zoneId}/workers/routes`, {
    method: 'POST',
    body: JSON.stringify({
      pattern: `${hostname}/*`,
      script: workerScriptName,
    }),
  });
  return 'worker-route';
}

async function waitForHealthReady(origin) {
  const healthUrl = `${origin}/api/v1/health`;
  for (let attempt = 1; attempt <= HEALTH_POLL_ATTEMPTS; attempt += 1) {
    try {
      const resp = await fetch(healthUrl, {
        method: 'GET',
        headers: { Accept: 'application/json', 'Cache-Control': 'no-cache' },
        signal: AbortSignal.timeout(6_000),
      });
      if (resp.ok) {
        const body = await resp.json().catch(() => null);
        if (body && body.status === 'ok') {
          return true;
        }
      }
      console.log(`[RotateDomain] Health probe ${attempt}/${HEALTH_POLL_ATTEMPTS} returned HTTP ${resp.status}...`);
    } catch (err) {
      console.log(
        `[RotateDomain] Health probe ${attempt}/${HEALTH_POLL_ATTEMPTS} waiting for edge SSL (${err instanceof Error ? err.message : String(err)})...`
      );
    }
    if (attempt < HEALTH_POLL_ATTEMPTS) {
      await new Promise((r) => setTimeout(r, HEALTH_POLL_INTERVAL_MS));
    }
  }
  return false;
}

async function notifyTelegramAdmin(botToken, chatId, newOrigin, fallbacks) {
  if (!botToken || !chatId) return;
  const fallbackLines =
    fallbacks.length > 0
      ? fallbacks.map((u) => `• <code>${escapeHtml(u)}</code>`).join('\n')
      : '• (none)';
  const text =
    `🔄 <b>SentraVPN Domain Rotated Successfully</b>\n\n` +
    `✅ <b>Active Primary:</b> <code>${escapeHtml(newOrigin)}</code>\n` +
    `🛡️ <b>Backup Domains:</b>\n${fallbackLines}\n\n` +
    `📡 Health check <code>/api/v1/health</code> verified (200 OK) and <code>endpoints.json</code> updated.`;

  const resp = await fetch(`https://api.telegram.org/bot${botToken}/sendMessage`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      chat_id: chatId,
      text,
      parse_mode: 'HTML',
      disable_web_page_preview: true,
    }),
    signal: AbortSignal.timeout(10_000),
  });
  if (!resp.ok) {
    console.warn(`[RotateDomain] Telegram confirmation returned HTTP ${resp.status}.`);
  }
}

async function main() {
  const cfToken = (process.env.CF_API_TOKEN || '').trim();
  const rawZones = (process.env.CF_ZONES || '').trim();
  const workerScriptName = (process.env.WORKER_SCRIPT_NAME || 'sentra-core').trim();
  const accountId = (process.env.CF_ACCOUNT_ID || process.env.CLOUDFLARE_ACCOUNT_ID || '').trim();
  const endpointsPath = path.resolve(process.cwd(), process.env.ENDPOINTS_FILE || 'endpoints.json');

  if (!cfToken) {
    throw new Error('Missing CF_API_TOKEN environment variable.');
  }
  const zones = parseZonesEnv(rawZones);

  const currentManifest = fs.existsSync(endpointsPath)
    ? JSON.parse(fs.readFileSync(endpointsPath, 'utf8'))
    : { schema_version: 1, primary_api: '', fallback_apis: [], min_supported_version: '1.0.15' };

  const targetZone = pickNextZone(zones, currentManifest.primary_api);
  const newHostname = generateSubdomain(targetZone.domain);
  const newOrigin = `https://${newHostname}`;

  console.log(`[RotateDomain] Provisioning proxied AAAA DNS record for ${newHostname}...`);
  await createProxiedAaaaRecord(cfToken, targetZone.zone_id, newHostname);

  console.log(`[RotateDomain] Attaching Worker "${workerScriptName}" to ${newHostname}...`);
  const bindMode = await attachWorkerToHostname(
    cfToken,
    targetZone.zone_id,
    newHostname,
    workerScriptName,
    accountId
  );
  console.log(`[RotateDomain] Attached via ${bindMode}. Waiting for TLS & /api/v1/health...`);

  const healthy = await waitForHealthReady(newOrigin);
  if (!healthy) {
    throw new Error(`New domain ${newOrigin}/api/v1/health did not become healthy in time; aborting endpoints.json update.`);
  }

  const nextManifest = updateEndpointsManifestObject(currentManifest, newOrigin);
  const tmpPath = `${endpointsPath}.tmp`;
  fs.writeFileSync(tmpPath, `${JSON.stringify(nextManifest, null, 2)}\n`, 'utf8');
  fs.renameSync(tmpPath, endpointsPath);
  console.log(`[RotateDomain] Updated ${endpointsPath} -> primary_api=${nextManifest.primary_api}`);

  const botToken = (process.env.TELEGRAM_BOT_TOKEN || '').trim();
  const adminChatId = (
    process.env.TELEGRAM_ADMIN_CHAT_ID ||
    process.env.ADMIN_CHAT_ID ||
    process.env.ADMIN_TELEGRAM_ID ||
    ''
  ).trim();
  await notifyTelegramAdmin(botToken, adminChatId, nextManifest.primary_api, nextManifest.fallback_apis);
}

const isMain =
  process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href;

if (isMain) {
  main().catch((err) => {
    console.error(`[RotateDomain] Fatal error: ${err instanceof Error ? err.message : String(err)}`);
    process.exit(1);
  });
}
