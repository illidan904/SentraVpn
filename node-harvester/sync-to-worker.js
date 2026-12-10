#!/usr/bin/env node
/**
 * Stage 3 — Historical Scoring & Push to Cloudflare Worker
 *
 * 1. Scores passing nodes using `score = 100 - (avg_latency * 0.08) - (jitter * 0.15) + speed_bonus`.
 * 2. Selects the Top 25 highest-scoring nodes.
 * 3. Sends them via authenticated `POST <WORKER_BASE_URL>/api/admin/sync-harvested-nodes`
 *    using `HARVESTER_SECRET`.
 * 4. Generates JSON & Markdown summary reports for GitHub Actions.
 */

import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { computeCompositeScore } from './tester.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const DEFAULT_WORKER_BASE_URL = 'https://pol.cyberservice.sbs';
const DEFAULT_TOP_LIMIT = 40;
export const LOW_YIELD_THRESHOLD = 5;

export function parseSentryDsn(dsn) {
  const raw = String(dsn || '').trim();
  if (!raw) return null;
  const parsed = new URL(raw);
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

export function buildGithubRunUrl(env = process.env) {
  const serverUrl = env.GITHUB_SERVER_URL || 'https://github.com';
  const repo = env.GITHUB_REPOSITORY || '';
  const runId = env.GITHUB_RUN_ID || '';
  if (repo && runId) {
    return `${serverUrl}/${repo}/actions/runs/${runId}`;
  }
  return undefined;
}

export async function sendHarvesterLowYieldAlert({
  report,
  sentryDsn = process.env.SENTRY_DSN || '',
  runUrl = buildGithubRunUrl(),
  lowYieldThreshold = LOW_YIELD_THRESHOLD,
  fetchImpl = fetch,
} = {}) {
  const rawDsn = String(sentryDsn || '').trim();
  if (!rawDsn) {
    return { sent: false, reason: 'missing_dsn' };
  }

  let storeInfo;
  try {
    storeInfo = parseSentryDsn(rawDsn);
  } catch (err) {
    console.warn(
      `[Harvester Stage 3] Skipping low-yield Sentry alert: ${err instanceof Error ? err.message : 'invalid DSN'}`
    );
    return { sent: false, reason: 'invalid_dsn' };
  }

  const passedCount = Number(report?.passed_count ?? 0);
  const sourcesSucceeded = Number(report?.sources_succeeded ?? 0);
  const sourcesTotal = Number(report?.sources_total ?? 0);
  const sourceStats = Array.isArray(report?.source_stats) ? report.source_stats : [];
  const failedSources = sourceStats
    .filter((s) => s && s.ok === false)
    .map((s) => ({
      id: s.id || s.url || 'unknown',
      error: s.error || 'fetch_failed',
    }));
  const zeroYieldSources = sourceStats
    .filter((s) => s && (s.ok === false || Number(s.parsed ?? s.count ?? 0) === 0))
    .map((s) => ({
      id: s.id || s.url || 'unknown',
      name: s.name || s.id || 'unknown',
      priority: s.priority ?? null,
      error: s.error || (Number(s.parsed ?? s.count ?? 0) === 0 ? 'zero_valid_nodes' : 'fetch_failed'),
    }));

  const eventId =
    typeof globalThis.crypto?.randomUUID === 'function'
      ? globalThis.crypto.randomUUID().replace(/-/g, '')
      : `${Date.now().toString(16)}${Math.random().toString(16).slice(2)}`.padEnd(32, '0').slice(0, 32);

  const zeroYieldSuffix =
    zeroYieldSources.length > 0
      ? ` | 0-yield repos: ${zeroYieldSources.map((z) => z.id).join(', ')}`
      : '';

  const payload = {
    event_id: eventId,
    timestamp: new Date().toISOString(),
    level: 'warning',
    platform: 'node',
    environment: 'production',
    logger: 'sentra.node-harvester',
    tags: {
      component: 'node-harvester',
      alert_type: 'low_yield',
      passed_count: String(passedCount),
      low_yield_threshold: String(lowYieldThreshold),
      sources_succeeded: `${sourcesSucceeded}/${sourcesTotal}`,
      zero_yield_sources_count: String(zeroYieldSources.length),
    },
    message: {
      formatted: `Node Harvester low yield: only ${passedCount} node(s) passed all 4 strict gates (threshold: ${lowYieldThreshold})${zeroYieldSuffix}`,
    },
    extra: {
      passed_count: passedCount,
      threshold: lowYieldThreshold,
      raw_parsed_count: Number(report?.raw_parsed_count ?? 0),
      unique_count: Number(report?.unique_count ?? 0),
      capped_count: Number(report?.capped_count ?? 0),
      tested_count: Number(report?.tested_count ?? 0),
      failed_count: Number(report?.failed_count ?? 0),
      sources_total: sourcesTotal,
      sources_succeeded: sourcesSucceeded,
      failed_sources: failedSources.slice(0, 20),
      zero_yield_sources: zeroYieldSources.slice(0, 20),
      source_stats: sourceStats.slice(0, 30),
      gate_failures: report?.gate_failures || {},
      worker_status: report?.worker_status || 'pending',
      run_url: runUrl,
    },
  };

  try {
    const res = await fetchImpl(storeInfo.endpoint, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Sentry-Auth': `Sentry sentry_version=7, sentry_key=${storeInfo.publicKey}, sentry_client=sentra-node-harvester/1.0.0`,
      },
      body: JSON.stringify(payload),
      signal: AbortSignal.timeout(12_000),
    });

    if (!res.ok) {
      console.warn(`[Harvester Stage 3] Sentry low-yield alert returned HTTP ${res.status}`);
      return { sent: false, reason: `http_${res.status}` };
    }

    console.warn(
      `[Harvester Stage 3] Sent low-yield warning to Sentry (${passedCount} < ${lowYieldThreshold} passing nodes).`
    );
    return { sent: true, reason: 'ok' };
  } catch (err) {
    console.warn(
      `[Harvester Stage 3] Failed to send low-yield Sentry alert: ${err instanceof Error ? err.message : 'network error'}`
    );
    return { sent: false, reason: 'network_error' };
  }
}

export function rankTopHarvestedNodes(passedNodes, topLimit = DEFAULT_TOP_LIMIT) {
  const scored = (Array.isArray(passedNodes) ? passedNodes : [])
    .filter((n) => n && n.outbound && Number.isFinite(Number(n.avg_latency_ms)))
    .map((n) => {
      const avgLatencyMs = Math.max(1, Math.round(Number(n.avg_latency_ms)));
      const jitterMs = Math.max(0, Math.round(Number(n.jitter_ms || 0)));
      const packetLossPct = Math.max(0, Math.min(100, Math.round(Number(n.packet_loss_pct || 0))));
      const speedMbps = Math.max(0, Number(n.speed_mbps || 0));
      const { speedBonus, score } = computeCompositeScore({
        avgLatencyMs,
        jitterMs,
        packetLossPct,
        speedMbps,
      });

      return {
        fingerprint_sha256: n.fingerprint_sha256 || null,
        source_id: n.source_id || null,
        country_code: String(n.country_code || 'XX').trim().toUpperCase() || 'XX',
        protocol: String(n.outbound.type || '').trim().toLowerCase(),
        server_address: String(n.outbound.server || '').trim(),
        server_port: Number(n.outbound.server_port || 443),
        avg_latency_ms: avgLatencyMs,
        jitter_ms: jitterMs,
        packet_loss_pct: packetLossPct,
        speed_mbps: speedMbps,
        speed_bonus: speedBonus,
        quality_score: score,
        quality_tier: n.quality_tier || 'singbox_verified',
        outbound_json: n.outbound,
        raw_link: n.raw_link || null,
        verified_at: n.verified_at || new Date().toISOString(),
      };
    });

  // Sort primarily by lowest packet loss, then lowest measured latency, then highest composite score
  scored.sort((a, b) => {
    if (a.packet_loss_pct !== b.packet_loss_pct) return a.packet_loss_pct - b.packet_loss_pct;
    if (a.avg_latency_ms !== b.avg_latency_ms) return a.avg_latency_ms - b.avg_latency_ms;
    if (b.quality_score !== a.quality_score) return b.quality_score - a.quality_score;
    return a.jitter_ms - b.jitter_ms;
  });

  return scored.slice(0, Math.max(1, topLimit));
}

export function buildPipelineSummaryMarkdown(report) {
  const lines = [
    '### Sentra Zero-Cost Node Harvester Report',
    '',
    '| Metric | Value |',
    '| --- | ---: |',
    `| Sources Succeeded | ${report.sources_succeeded ?? 0} / ${report.sources_total ?? 0} |`,
    `| Total Harvested | ${report.raw_parsed_count ?? 0} |`,
    `| Unique Valid Candidates | ${report.unique_count ?? report.tested_count ?? 0} |`,
    `| Strictly Passed (All 4 Gates) | ${report.passed_count ?? 0} |`,
    `| Synced Top Nodes | ${report.synced_count ?? 0} |`,
    `| Worker Response | ${report.worker_status ?? 'dry-run'} |`,
    '',
  ];

  if ((report.passed_count ?? 0) < LOW_YIELD_THRESHOLD) {
    lines.push(
      `> Warning: Low harvester yield (${report.passed_count ?? 0} < ${LOW_YIELD_THRESHOLD} passing nodes). Sentry warning dispatched: ${report.low_yield_alert_sent ? 'yes' : 'no'}.`,
      ''
    );
  }

  if (Array.isArray(report.source_stats) && report.source_stats.length > 0) {
    const topBySource = new Map();
    if (Array.isArray(report.top_nodes)) {
      for (const node of report.top_nodes) {
        if (node?.source_id) {
          topBySource.set(node.source_id, (topBySource.get(node.source_id) || 0) + 1);
        }
      }
    }

    lines.push('#### Per-Source Yield');
    lines.push('');
    lines.push('| Source | Priority | Status | Valid Parsed | Unique Kept | Synced Top |');
    lines.push('| --- | :---: | --- | ---: | ---: | ---: |');
    for (const src of report.source_stats) {
      if (!src) continue;
      const srcLabel = src.name ? `${src.name} (\`${src.id}\`)` : `\`${src.id || 'unknown'}\``;
      const priority = src.priority ?? '-';
      const parsed = Number(src.parsed ?? src.count ?? 0);
      const uniqueKept = Number(src.unique_contributed ?? parsed);
      const syncedTop = topBySource.get(src.id) || 0;
      const status = src.ok === false ? `Failed (${src.error || 'error'})` : parsed === 0 ? 'Empty (0)' : 'OK';
      lines.push(`| ${srcLabel} | ${priority} | ${status} | ${parsed} | ${uniqueKept} | ${syncedTop} |`);
    }
    lines.push('');
  }

  if (Array.isArray(report.top_nodes) && report.top_nodes.length > 0) {
    lines.push('#### Top Verified Nodes');
    lines.push('');
    lines.push('| # | Country | Protocol | Latency | Jitter | Speed | Score |');
    lines.push('| --- | --- | --- | ---: | ---: | ---: | ---: |');
    report.top_nodes.forEach((node, idx) => {
      const hasReality = Boolean(node.outbound_json?.tls?.reality?.enabled);
      const protoLabel =
        node.protocol === 'vless' && hasReality ? 'VLESS-Reality' : node.protocol.toUpperCase();
      lines.push(
        `| ${idx + 1} | ${node.country_code} | ${protoLabel} | ${node.avg_latency_ms}ms | ${node.jitter_ms}ms | ${node.speed_mbps} Mbps | ${node.quality_score} |`
      );
    });
    lines.push('');
  }

  return lines.join('\n');
}

export async function syncHarvestedNodesToWorker({
  verifiedData,
  workerBaseUrl =
    process.env.WORKER_URL ||
    process.env.WORKER_BASE_URL ||
    process.env.SENTRA_WORKER_URL ||
    DEFAULT_WORKER_BASE_URL,
  harvesterSecret = process.env.HARVESTER_SECRET || process.env.QUALITY_SECRET || '',
  sentryDsn = process.env.SENTRY_DSN || '',
  runUrl = buildGithubRunUrl(),
  lowYieldThreshold = LOW_YIELD_THRESHOLD,
  topLimit = Number(process.env.HARVESTER_TOP_LIMIT || DEFAULT_TOP_LIMIT),
  dryRun = process.env.HARVESTER_DRY_RUN === '1',
  fetchImpl = fetch,
} = {}) {
  const passedNodes = Array.isArray(verifiedData?.passed_nodes) ? verifiedData.passed_nodes : [];
  const topNodes = rankTopHarvestedNodes(passedNodes, topLimit);

  const reportBase = {
    synced_at: new Date().toISOString(),
    sources_total: verifiedData?.harvested_summary?.sources_total ?? 0,
    sources_succeeded: verifiedData?.harvested_summary?.sources_succeeded ?? 0,
    source_stats: Array.isArray(verifiedData?.harvested_summary?.source_stats)
      ? verifiedData.harvested_summary.source_stats
      : [],
    raw_parsed_count: verifiedData?.harvested_summary?.raw_parsed_count ?? 0,
    duplicate_count: verifiedData?.harvested_summary?.duplicate_count ?? 0,
    unique_count: verifiedData?.harvested_summary?.unique_count ?? verifiedData?.tested_count ?? 0,
    capped_count: verifiedData?.harvested_summary?.capped_count ?? 0,
    zero_yield_sources: Array.isArray(verifiedData?.harvested_summary?.zero_yield_sources)
      ? verifiedData.harvested_summary.zero_yield_sources
      : [],
    tested_count: verifiedData?.tested_count ?? 0,
    passed_count: passedNodes.length,
    singbox_passed_count:
      verifiedData?.singbox_passed_count ?? verifiedData?.strict_passed_count ?? passedNodes.length,
    strict_passed_count: verifiedData?.strict_passed_count ?? passedNodes.length,
    fallback_tcp_count:
      verifiedData?.fallback_tcp_count ?? verifiedData?.fallback_passed_count ?? 0,
    fallback_passed_count: verifiedData?.fallback_passed_count ?? 0,
    fallback_triggered: Boolean(verifiedData?.fallback_triggered),
    failed_count: verifiedData?.failed_count ?? 0,
    gate_failures: verifiedData?.gate_failures ?? {},
    synced_count: topNodes.length,
    top_nodes: topNodes,
  };

  if (dryRun) {
    return {
      ...reportBase,
      ok: true,
      worker_status: 'dry-run',
      worker_response: null,
      low_yield_alert_sent: false,
    };
  }

  const isLowYield = passedNodes.length < lowYieldThreshold;

  if (!String(workerBaseUrl || '').trim()) {
    const errMsg = '[Harvester Stage 3] ERROR: WORKER_URL is missing. Set WORKER_URL secret to sync nodes.';
    console.error(errMsg);
    throw new Error(errMsg);
  }
  if (!String(harvesterSecret || '').trim()) {
    const errMsg =
      '[Harvester Stage 3] ERROR: HARVESTER_SECRET is missing. Set HARVESTER_SECRET secret to push verified nodes to Cloudflare Worker.';
    console.error(errMsg);
    throw new Error(errMsg);
  }

  if (topNodes.length === 0) {
    console.warn('[Harvester Stage 3] Zero passing nodes to sync; skipping Worker push to preserve active pool.');
    let lowYieldAlertSent = false;
    if (isLowYield) {
      const alertResult = await sendHarvesterLowYieldAlert({
        report: { ...reportBase, worker_status: 'skipped_empty' },
        sentryDsn,
        runUrl,
        lowYieldThreshold,
        fetchImpl,
      });
      lowYieldAlertSent = alertResult.sent;
    }
    return {
      ...reportBase,
      ok: true,
      worker_status: 'skipped_empty',
      worker_response: null,
      low_yield_alert_sent: lowYieldAlertSent,
    };
  }

  const endpoint = `${workerBaseUrl.replace(/\/+$/, '')}/api/admin/sync-harvested-nodes`;
  const res = await fetchImpl(endpoint, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${harvesterSecret}`,
      'X-Harvester-Secret': harvesterSecret,
    },
    body: JSON.stringify({
      runner: 'github-actions-node-harvester',
      checked_at: reportBase.synced_at,
      nodes: topNodes,
    }),
    signal: AbortSignal.timeout(25_000),
  });

  const bodyText = await res.text();
  let parsedBody = null;
  try {
    parsedBody = JSON.parse(bodyText);
  } catch {
    parsedBody = { raw: bodyText };
  }

  if (!res.ok) {
    throw new Error(`Worker sync failed (${res.status}): ${bodyText.slice(0, 400)}`);
  }

  let lowYieldAlertSent = false;
  if (isLowYield) {
    const alertResult = await sendHarvesterLowYieldAlert({
      report: { ...reportBase, worker_status: `HTTP ${res.status}` },
      sentryDsn,
      runUrl,
      lowYieldThreshold,
      fetchImpl,
    });
    lowYieldAlertSent = alertResult.sent;
  }

  return {
    ...reportBase,
    ok: true,
    worker_status: `HTTP ${res.status}`,
    worker_response: parsedBody,
    low_yield_alert_sent: lowYieldAlertSent,
  };
}

function parseCliArg(flag) {
  const idx = process.argv.indexOf(flag);
  if (idx !== -1 && process.argv[idx + 1]) return process.argv[idx + 1];
  return null;
}

async function main() {
  const inPath =
    parseCliArg('--in') ||
    process.env.HARVESTER_VERIFIED_FILE ||
    path.join(__dirname, 'verified.json');
  const reportJsonPath =
    parseCliArg('--report-json') ||
    process.env.HARVESTER_REPORT_JSON ||
    path.join(__dirname, 'report.json');
  const reportMdPath =
    parseCliArg('--report-md') ||
    process.env.HARVESTER_REPORT_MD ||
    path.join(__dirname, 'report.md');

  const verifiedData = JSON.parse(await fs.readFile(inPath, 'utf8'));
  const report = await syncHarvestedNodesToWorker({ verifiedData });
  const markdown = buildPipelineSummaryMarkdown(report);

  await fs.writeFile(reportJsonPath, JSON.stringify(report, null, 2), 'utf8');
  await fs.writeFile(reportMdPath, markdown, 'utf8');

  if (process.env.GITHUB_STEP_SUMMARY) {
    await fs.appendFile(process.env.GITHUB_STEP_SUMMARY, `${markdown}\n`, 'utf8');
  }

  console.log(
    `[Harvester Stage 3] Synced ${report.synced_count} top nodes (from ${report.passed_count} passing / ${report.raw_parsed_count} harvested) -> ${report.worker_status}`
  );
}

const isDirectExecution =
  typeof process.argv[1] === 'string' &&
  import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href;

if (isDirectExecution) {
  main().catch((err) => {
    console.error('[Harvester Stage 3] Fatal error:', err);
    process.exitCode = 1;
  });
}
