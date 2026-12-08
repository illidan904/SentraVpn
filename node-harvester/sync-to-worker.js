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
const DEFAULT_TOP_LIMIT = 25;

export function rankTopHarvestedNodes(passedNodes, topLimit = DEFAULT_TOP_LIMIT) {
  const scored = (Array.isArray(passedNodes) ? passedNodes : [])
    .filter((n) => n && n.outbound && Number.isFinite(Number(n.avg_latency_ms)))
    .map((n) => {
      const avgLatencyMs = Math.max(1, Math.round(Number(n.avg_latency_ms)));
      const jitterMs = Math.max(0, Math.round(Number(n.jitter_ms || 0)));
      const speedMbps = Math.max(0, Number(n.speed_mbps || 0));
      const { speedBonus, score } = computeCompositeScore({
        avgLatencyMs,
        jitterMs,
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
        speed_mbps: speedMbps,
        speed_bonus: speedBonus,
        quality_score: score,
        outbound_json: n.outbound,
        raw_link: n.raw_link || null,
        verified_at: n.verified_at || new Date().toISOString(),
      };
    });

  scored.sort((a, b) => {
    if (b.quality_score !== a.quality_score) return b.quality_score - a.quality_score;
    if (a.avg_latency_ms !== b.avg_latency_ms) return a.avg_latency_ms - b.avg_latency_ms;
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
  workerBaseUrl = process.env.WORKER_BASE_URL || process.env.SENTRA_WORKER_URL || DEFAULT_WORKER_BASE_URL,
  harvesterSecret = process.env.HARVESTER_SECRET || process.env.QUALITY_SECRET || '',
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
    raw_parsed_count: verifiedData?.harvested_summary?.raw_parsed_count ?? 0,
    duplicate_count: verifiedData?.harvested_summary?.duplicate_count ?? 0,
    unique_count: verifiedData?.harvested_summary?.unique_count ?? verifiedData?.tested_count ?? 0,
    tested_count: verifiedData?.tested_count ?? 0,
    passed_count: passedNodes.length,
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
    };
  }

  if (!harvesterSecret) {
    throw new Error('HARVESTER_SECRET is required to push verified nodes to Cloudflare Worker.');
  }

  if (topNodes.length === 0) {
    console.warn('[Harvester Stage 3] Zero passing nodes to sync; skipping Worker push to preserve active pool.');
    return {
      ...reportBase,
      ok: true,
      worker_status: 'skipped_empty',
      worker_response: null,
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

  return {
    ...reportBase,
    ok: true,
    worker_status: `HTTP ${res.status}`,
    worker_response: parsedBody,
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
