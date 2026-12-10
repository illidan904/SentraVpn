#!/usr/bin/env node
/**
 * Sentra Node Harvester — Unified 3-Stage Runner
 *
 * Stage 1: Harvest & deduplicate public feeds from `sources.json`, drop bogon/insecure configs,
 *          prioritize VLESS-Reality & Hysteria2, cap up to 300 top candidates.
 * Stage 2: Test candidates in parallel batches of 20 using real `sing-box` binary
 *          (3-round stability, latency/jitter, anti-sanction/clean exit IP, throughput),
 *          with automatic adaptive fallback (>= 2/3 rounds, <= 950ms) if < 10 pass strict mode.
 * Stage 3: Rank top 30 passing nodes and push via authenticated POST /api/admin/sync-harvested-nodes.
 */

import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { harvestNodes } from './harvest.js';
import { runStressTests } from './tester.js';
import {
  buildPipelineSummaryMarkdown,
  syncHarvestedNodesToWorker,
} from './sync-to-worker.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const DEFAULT_MAX_TEST_CANDIDATES = 300;
const DEFAULT_BATCH_SIZE = 40;
const DEFAULT_TOP_LIMIT = 40;
const DEFAULT_WORKER_URL = 'https://pol.cyberservice.sbs';

function parseCliFlagValue(argv, flag) {
  const idx = argv.indexOf(flag);
  if (idx !== -1 && argv[idx + 1]) return argv[idx + 1];
  return null;
}

export function resolvePipelineOptions(argv = process.argv.slice(2), env = process.env) {
  const dryRun = argv.includes('--dry-run') || env.HARVESTER_DRY_RUN === '1';
  const maxCandidatesRaw = Number(
    parseCliFlagValue(argv, '--max-candidates') ||
      env.HARVESTER_MAX_TEST_CANDIDATES ||
      DEFAULT_MAX_TEST_CANDIDATES
  );
  const topLimitRaw = Number(
    parseCliFlagValue(argv, '--top') ||
      env.HARVESTER_TOP_LIMIT ||
      DEFAULT_TOP_LIMIT
  );
  const batchSizeRaw = Number(env.HARVESTER_BATCH_SIZE || DEFAULT_BATCH_SIZE);

  return {
    dryRun,
    sourcesPath: parseCliFlagValue(argv, '--sources') || env.HARVESTER_SOURCES_FILE || undefined,
    maxCandidates: Number.isFinite(maxCandidatesRaw) && maxCandidatesRaw > 0
      ? Math.round(maxCandidatesRaw)
      : DEFAULT_MAX_TEST_CANDIDATES,
    topLimit: Number.isFinite(topLimitRaw) && topLimitRaw > 0
      ? Math.round(topLimitRaw)
      : DEFAULT_TOP_LIMIT,
    batchSize: Number.isFinite(batchSizeRaw) && batchSizeRaw > 0
      ? Math.round(batchSizeRaw)
      : DEFAULT_BATCH_SIZE,
    workerUrl: (
      env.WORKER_URL ||
      env.WORKER_BASE_URL ||
      env.SENTRA_WORKER_URL ||
      DEFAULT_WORKER_URL
    ).trim(),
    harvesterSecret: (
      env.HARVESTER_SECRET ||
      env.QUALITY_SECRET ||
      env.QUALITY_ENGINE_SECRET ||
      ''
    ).trim(),
    sentryDsn: (env.SENTRY_DSN || '').trim(),
    reportJsonPath:
      parseCliFlagValue(argv, '--report-json') ||
      env.HARVESTER_REPORT_JSON ||
      path.join(__dirname, 'report.json'),
    reportMdPath:
      parseCliFlagValue(argv, '--report-md') ||
      env.HARVESTER_REPORT_MD ||
      path.join(__dirname, 'report.md'),
  };
}

export async function runHarvesterPipeline(options = {}) {
  const resolved = {
    ...resolvePipelineOptions([], process.env),
    ...options,
  };

  if (!resolved.dryRun) {
    if (!resolved.workerUrl) {
      const msg = '[Harvester Pipeline] ERROR: Missing WORKER_URL environment variable.';
      console.error(msg);
      throw new Error(msg);
    }
    if (!resolved.harvesterSecret) {
      const msg = '[Harvester Pipeline] ERROR: Missing HARVESTER_SECRET environment variable.';
      console.error(msg);
      throw new Error(msg);
    }
  }

  // Stage 1: Harvest & Deduplicate
  const harvestResult = await harvestNodes({
    sourcesPath: resolved.sourcesPath,
    maxCandidates: resolved.maxCandidates,
    fetchImpl: options.fetchImpl,
  });

  // Stage 2: Fast Parallel sing-box Probing (Batches of 40) + Zero-Empty-Pool TCP/TLS Fallback
  const stressRunner = options.runStressTestsFn || runStressTests;
  const testResult = await stressRunner(harvestResult.candidates, {
    maxCandidates: resolved.maxCandidates,
    batchSize: resolved.batchSize,
    fallbackMaxTotal: resolved.topLimit,
    singboxBin: options.singboxBin,
    probeFn: options.probeFn,
    tcpFallbackProbeFn: options.tcpFallbackProbeFn,
    adaptiveFallback: options.adaptiveFallback !== false,
    fallbackMinStrict: options.fallbackMinStrict,
    maxLatencyMs: options.maxLatencyMs,
    probeTimeoutMs: options.probeTimeoutMs,
  });

  const verifiedData = {
    harvested_summary: {
      harvested_at: harvestResult.harvested_at,
      sources_total: harvestResult.sources_total,
      sources_succeeded: harvestResult.sources_succeeded,
      raw_parsed_count: harvestResult.raw_parsed_count,
      duplicate_count: harvestResult.duplicate_count,
      unique_count: harvestResult.unique_count,
      capped_count: harvestResult.capped_count,
      source_stats: harvestResult.source_stats,
      zero_yield_sources: harvestResult.zero_yield_sources,
    },
    ...testResult,
  };

  // Stage 3: Rank Top 40 & Sync to Cloudflare Worker
  const report = await syncHarvestedNodesToWorker({
    verifiedData,
    workerBaseUrl: resolved.workerUrl,
    harvesterSecret: resolved.harvesterSecret,
    sentryDsn: resolved.sentryDsn,
    topLimit: resolved.topLimit,
    dryRun: resolved.dryRun,
    fetchImpl: options.syncFetchImpl || options.fetchImpl,
  });

  const markdown = buildPipelineSummaryMarkdown(report);
  const summaryLine =
    `Harvested: ${report.raw_parsed_count} | ` +
    `Tested: ${report.tested_count} | ` +
    `Passed sing-box: ${report.singbox_passed_count} | ` +
    `Fallback TCP: ${report.fallback_tcp_count} | ` +
    `Synced to Worker: ${report.worker_status}`;

  if (options.writeReports !== false) {
    await fs.writeFile(resolved.reportJsonPath, JSON.stringify(report, null, 2), 'utf8');
    await fs.writeFile(resolved.reportMdPath, markdown, 'utf8');
    if (process.env.GITHUB_STEP_SUMMARY) {
      await fs.appendFile(process.env.GITHUB_STEP_SUMMARY, `${markdown}\n`, 'utf8');
    }
  }

  return {
    report,
    markdown,
    summaryLine,
    harvestResult,
    testResult,
  };
}

async function main() {
  const opts = resolvePipelineOptions(process.argv.slice(2), process.env);
  const { summaryLine } = await runHarvesterPipeline(opts);
  console.log(summaryLine);
}

const isDirectExecution =
  typeof process.argv[1] === 'string' &&
  import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href;

if (isDirectExecution) {
  main().catch((err) => {
    console.error('[Harvester Pipeline] Fatal error:', err instanceof Error ? err.message : err);
    process.exitCode = 1;
  });
}
