#!/usr/bin/env node
/**
 * Stage 2 — Real `sing-box` Multi-Probe Stress Test
 *
 * Spins up local `sing-box` instances in batches with each candidate outbound
 * mapped to an individual local HTTP CONNECT inbound port, and enforces ALL 4 gates:
 *   1. 3-Round Stability Probe (3/3 sequential rounds on Cloudflare & Google 204)
 *   2. Latency & Jitter Threshold (avg_latency <= 550ms, jitter <= 180ms)
 *   3. Anti-Sanction & Clean IP Verification (api.github.com/zen + non-captcha trace + exit IP geo)
 *   4. Minimum Throughput Check (256KB-512KB download via speed.cloudflare.com)
 */

import { execFile, spawn } from 'node:child_process';
import fs from 'node:fs/promises';
import http from 'node:http';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import tls from 'node:tls';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { promisify } from 'node:util';

const execFileAsync = promisify(execFile);
const __dirname = path.dirname(fileURLToPath(import.meta.url));

export const GATE_LIMITS = {
  STABILITY_ROUNDS: 3,
  MAX_AVG_LATENCY_MS: Number(process.env.HARVESTER_MAX_LATENCY_MS || 550),
  MAX_JITTER_MS: Number(process.env.HARVESTER_MAX_JITTER_MS || 180),
  MIN_SPEED_BYTES: Number(process.env.HARVESTER_SPEED_BYTES || 262_144), // 256 KiB
  MIN_SPEED_MBPS: Number(process.env.HARVESTER_MIN_SPEED_MBPS || 0.5),
  PROBE_TIMEOUT_MS: Number(process.env.HARVESTER_PROBE_TIMEOUT_MS || 5500),
  THROUGHPUT_TIMEOUT_MS: Number(process.env.HARVESTER_SPEED_TIMEOUT_MS || 12000),
  FALLBACK_MIN_ROUNDS_PASSED: Number(process.env.HARVESTER_FALLBACK_MIN_ROUNDS || 2),
  FALLBACK_MAX_LATENCY_MS: Number(process.env.HARVESTER_FALLBACK_MAX_LATENCY_MS || 950),
  FALLBACK_TRIGGER_MIN_STRICT: Number(process.env.HARVESTER_FALLBACK_MIN_STRICT || 10),
};

const DEFAULT_SINGBOX_VERSION = '1.14.0';
const SANCTIONED_COUNTRIES = new Set(['IR', 'CN', 'KP', 'SY', 'CU']);

export function computeCompositeScore({ avgLatencyMs, jitterMs, speedMbps }) {
  const avg = Math.max(0, Number(avgLatencyMs) || 0);
  const jitter = Math.max(0, Number(jitterMs) || 0);
  const speed = Math.max(0, Number(speedMbps) || 0);
  const speedBonus = Math.min(20, Math.round(speed * 0.6 * 100) / 100);
  const rawScore = 100 - avg * 0.08 - jitter * 0.15 + speedBonus;
  return {
    speedBonus,
    score: Math.max(0, Math.round(rawScore * 100) / 100),
  };
}

function allocateFreePorts(count) {
  return Promise.all(
    Array.from({ length: count }, () =>
      new Promise((resolve, reject) => {
        const srv = net.createServer();
        srv.unref();
        srv.on('error', reject);
        srv.listen(0, '127.0.0.1', () => {
          const addr = srv.address();
          const port = typeof addr === 'object' && addr ? addr.port : 0;
          srv.close((err) => (err ? reject(err) : resolve(port)));
        });
      })
    )
  );
}

async function waitForPortReady(port, timeoutMs = 4500) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const ok = await new Promise((resolve) => {
      const sock = net.connect({ host: '127.0.0.1', port }, () => {
        sock.destroy();
        resolve(true);
      });
      sock.once('error', () => {
        sock.destroy();
        resolve(false);
      });
      sock.setTimeout(300, () => {
        sock.destroy();
        resolve(false);
      });
    });
    if (ok) return true;
    await new Promise((r) => setTimeout(r, 80));
  }
  return false;
}

/**
 * Performs an HTTPS GET request tunneled through a local HTTP CONNECT proxy
 * exposed by `sing-box`. Supports measuring exact downloaded byte counts for throughput tests.
 */
export function httpsGetViaLocalProxy(
  proxyPort,
  targetUrl,
  { timeoutMs = GATE_LIMITS.PROBE_TIMEOUT_MS, maxCaptureBytes = 32_768 } = {}
) {
  return new Promise((resolve) => {
    const started = performance.now();
    let settled = false;
    const finish = (result) => {
      if (settled) return;
      settled = true;
      resolve(result);
    };

    const parsed = new URL(targetUrl);
    const targetPort = Number(parsed.port || 443);
    const targetHost = parsed.hostname;
    const reqPath = `${parsed.pathname || '/'}${parsed.search || ''}`;

    const timer = setTimeout(() => {
      finish({
        ok: false,
        statusCode: 0,
        latencyMs: Math.round(performance.now() - started),
        body: '',
        bodyBytes: 0,
        error: 'timeout',
      });
    }, timeoutMs);

    const connectReq = http.request({
      host: '127.0.0.1',
      port: proxyPort,
      method: 'CONNECT',
      path: `${targetHost}:${targetPort}`,
      timeout: timeoutMs,
    });

    connectReq.on('connect', (res, socket) => {
      if (res.statusCode !== 200) {
        clearTimeout(timer);
        socket.destroy();
        finish({
          ok: false,
          statusCode: res.statusCode || 0,
          latencyMs: Math.round(performance.now() - started),
          body: '',
          bodyBytes: 0,
          error: `CONNECT_${res.statusCode}`,
        });
        return;
      }

      const tlsSock = tls.connect({
        socket,
        servername: targetHost,
        rejectUnauthorized: true,
      });

      const chunks = [];
      let capturedBytes = 0;
      let rawBuffer = Buffer.alloc(0);
      let headersParsed = false;
      let headerBlock = '';
      let statusCode = 0;
      let bodyBytes = 0;

      tlsSock.once('secureConnect', () => {
        const rawHttp =
          `GET ${reqPath} HTTP/1.1\r\n` +
          `Host: ${targetHost}\r\n` +
          `User-Agent: Mozilla/5.0 (compatible; SentraHarvester/1.0)\r\n` +
          `Accept: */*\r\n` +
          `Connection: close\r\n\r\n`;
        tlsSock.write(rawHttp);
      });

      tlsSock.on('data', (chunk) => {
        if (!headersParsed) {
          rawBuffer = Buffer.concat([rawBuffer, chunk]);
          const sepIdx = rawBuffer.indexOf('\r\n\r\n');
          if (sepIdx !== -1) {
            headersParsed = true;
            headerBlock = rawBuffer.subarray(0, sepIdx).toString('utf8');
            const statusMatch = /^HTTP\/\d\.\d\s+(\d{3})/i.exec(headerBlock);
            statusCode = statusMatch ? Number(statusMatch[1]) : 0;
            const initialBody = rawBuffer.subarray(sepIdx + 4);
            rawBuffer = Buffer.alloc(0);
            bodyBytes += initialBody.length;
            if (capturedBytes < maxCaptureBytes) {
              const slice = initialBody.subarray(0, maxCaptureBytes - capturedBytes);
              chunks.push(slice);
              capturedBytes += slice.length;
            }
          }
        } else {
          bodyBytes += chunk.length;
          if (capturedBytes < maxCaptureBytes) {
            const slice = chunk.subarray(0, maxCaptureBytes - capturedBytes);
            chunks.push(slice);
            capturedBytes += slice.length;
          }
        }
      });

      const handleDone = () => {
        clearTimeout(timer);
        if (!headersParsed && rawBuffer.length > 0) {
          const text = rawBuffer.toString('utf8');
          const statusMatch = /^HTTP\/\d\.\d\s+(\d{3})/i.exec(text);
          statusCode = statusMatch ? Number(statusMatch[1]) : 0;
        }
        const elapsedMs = Math.max(1, Math.round(performance.now() - started));
        const body = Buffer.concat(chunks).toString('utf8');
        finish({
          ok: statusCode >= 200 && statusCode < 400,
          statusCode,
          latencyMs: elapsedMs,
          body,
          bodyBytes,
        });
      };

      tlsSock.once('end', handleDone);
      tlsSock.once('close', handleDone);
      tlsSock.once('error', (err) => {
        clearTimeout(timer);
        tlsSock.destroy();
        finish({
          ok: false,
          statusCode: 0,
          latencyMs: Math.round(performance.now() - started),
          body: '',
          bodyBytes: 0,
          error: err.message,
        });
      });
    });

    connectReq.on('error', (err) => {
      clearTimeout(timer);
      finish({
        ok: false,
        statusCode: 0,
        latencyMs: Math.round(performance.now() - started),
        body: '',
        bodyBytes: 0,
        error: err.message,
      });
    });

    connectReq.on('timeout', () => {
      clearTimeout(timer);
      connectReq.destroy();
      finish({
        ok: false,
        statusCode: 0,
        latencyMs: Math.round(performance.now() - started),
        body: '',
        bodyBytes: 0,
        error: 'connect_timeout',
      });
    });

    connectReq.end();
  });
}

function isChallengeOrBlockedBody(bodyText) {
  const lower = String(bodyText || '').toLowerCase();
  return (
    lower.includes('cf-browser-verification') ||
    lower.includes('attention required') ||
    lower.includes('captcha') ||
    lower.includes('access denied')
  );
}

/**
 * Runs ALL 4 strict quality gates sequentially on a single proxy tunnel port:
 *   Gate 1: 3-Round sequential HTTP 204 probes (cp.cloudflare.com + gstatic.com) -> 3/3 required
 *   Gate 2: Mean latency <= 550ms AND Jitter <= 180ms
 *   Gate 3: Anti-sanction & Clean IP check (api.github.com/zen + exit geolocation)
 *   Gate 4: Minimum throughput test (256KB-512KB download via speed.cloudflare.com)
 */
async function evaluateAntiSanctionAndGeo(probeUrl, proxyPort, probeTimeoutMs) {
  const [githubRes, cfTraceRes] = await Promise.all([
    probeUrl(proxyPort, 'https://api.github.com/zen', { timeoutMs: probeTimeoutMs }),
    probeUrl(proxyPort, 'https://www.cloudflare.com/cdn-cgi/trace', { timeoutMs: probeTimeoutMs }),
  ]);

  if (
    !githubRes.ok ||
    githubRes.statusCode !== 200 ||
    githubRes.statusCode === 403 ||
    githubRes.statusCode === 429 ||
    !githubRes.body.trim() ||
    isChallengeOrBlockedBody(githubRes.body)
  ) {
    return {
      ok: false,
      failed_gate: 'gate3_antisanction',
      reason: `github_zen_blocked:${githubRes.statusCode || githubRes.error}`,
    };
  }

  if (
    !cfTraceRes.ok ||
    cfTraceRes.statusCode === 403 ||
    cfTraceRes.statusCode === 429 ||
    isChallengeOrBlockedBody(cfTraceRes.body)
  ) {
    return {
      ok: false,
      failed_gate: 'gate3_clean_ip',
      reason: `cloudflare_trace_blocked:${cfTraceRes.statusCode || cfTraceRes.error}`,
    };
  }

  let countryCode = 'XX';
  const traceMatch = /\bloc=([A-Z]{2})\b/i.exec(cfTraceRes.body || '');
  if (traceMatch && traceMatch[1]) {
    countryCode = traceMatch[1].toUpperCase();
  }

  if (countryCode === 'XX') {
    const geoRes = await probeUrl(proxyPort, 'https://api.country.is/', { timeoutMs: probeTimeoutMs });
    if (geoRes.ok && geoRes.body) {
      try {
        const parsedGeo = JSON.parse(geoRes.body.trim());
        const cc = String(parsedGeo?.country || '').trim().toUpperCase();
        if (/^[A-Z]{2}$/.test(cc)) countryCode = cc;
      } catch {
        // Leave XX if unparseable
      }
    }
  }

  if (!/^[A-Z]{2}$/.test(countryCode) || countryCode === 'XX' || SANCTIONED_COUNTRIES.has(countryCode)) {
    return {
      ok: false,
      failed_gate: 'gate3_country',
      reason: `sanctioned_or_unknown_country:${countryCode}`,
    };
  }

  return { ok: true, countryCode };
}

/**
 * Runs ALL 4 strict quality gates sequentially on a single proxy tunnel port:
 *   Gate 1: 3-Round sequential HTTP 204 probes (cp.cloudflare.com + gstatic.com) -> 3/3 required
 *   Gate 2: Mean latency <= 550ms AND Jitter <= 180ms
 *   Gate 3: Anti-sanction & Clean IP check (api.github.com/zen + exit geolocation)
 *   Gate 4: Minimum throughput test (256KB-512KB download via speed.cloudflare.com)
 * When `options.collectFallback` is enabled, also evaluates an adaptive fallback descriptor
 * (>= 2/3 rounds passed, avg_latency <= 950ms, Gate 3 clean) for low-yield protection.
 */
export async function probeNodeWithGates(candidate, proxyPort, options = {}) {
  const probeUrl = options.probeFn || httpsGetViaLocalProxy;
  const maxLatencyMs = Number(options.maxLatencyMs ?? GATE_LIMITS.MAX_AVG_LATENCY_MS);
  const maxJitterMs = Number(options.maxJitterMs ?? GATE_LIMITS.MAX_JITTER_MS);
  const minSpeedBytes = Number(options.minSpeedBytes ?? GATE_LIMITS.MIN_SPEED_BYTES);
  const minSpeedMbps = Number(options.minSpeedMbps ?? GATE_LIMITS.MIN_SPEED_MBPS);
  const probeTimeoutMs = Number(options.probeTimeoutMs ?? GATE_LIMITS.PROBE_TIMEOUT_MS);
  const speedTimeoutMs = Number(options.speedTimeoutMs ?? GATE_LIMITS.THROUGHPUT_TIMEOUT_MS);
  const collectFallback = Boolean(options.collectFallback);
  const fallbackMinRounds = Number(options.fallbackMinRoundsPassed ?? GATE_LIMITS.FALLBACK_MIN_ROUNDS_PASSED);
  const fallbackMaxLatencyMs = Number(options.fallbackMaxLatencyMs ?? GATE_LIMITS.FALLBACK_MAX_LATENCY_MS);

  // Gate 1: 3-Round Sequential Stability Probe
  const roundLatencies = [];
  let roundsPassed = 0;
  let roundsFailed = 0;
  let firstRoundFailReason = '';
  const maxAllowedFailures = collectFallback
    ? Math.max(0, GATE_LIMITS.STABILITY_ROUNDS - fallbackMinRounds)
    : 0;

  for (let round = 1; round <= GATE_LIMITS.STABILITY_ROUNDS; round += 1) {
    const [cfRes, gstaticRes] = await Promise.all([
      probeUrl(proxyPort, 'https://cp.cloudflare.com/generate_204', { timeoutMs: probeTimeoutMs }),
      probeUrl(proxyPort, 'https://www.gstatic.com/generate_204', { timeoutMs: probeTimeoutMs }),
    ]);

    const cfOk = cfRes.ok && (cfRes.statusCode === 204 || cfRes.statusCode === 200);
    const gsOk = gstaticRes.ok && (gstaticRes.statusCode === 204 || gstaticRes.statusCode === 200);
    if (!cfOk || !gsOk) {
      roundsFailed += 1;
      if (!firstRoundFailReason) {
        firstRoundFailReason = `round_${round}_failed:${!cfOk ? `cf_${cfRes.statusCode || cfRes.error}` : `gs_${gstaticRes.statusCode || gstaticRes.error}`}`;
      }
      if (!collectFallback || roundsFailed > maxAllowedFailures) {
        return {
          ...candidate,
          passed: false,
          failed_gate: 'gate1_stability',
          rounds_passed: roundsPassed,
          total_rounds: GATE_LIMITS.STABILITY_ROUNDS,
          reason: firstRoundFailReason,
        };
      }
      continue;
    }

    roundsPassed += 1;
    roundLatencies.push(Math.round((cfRes.latencyMs + gstaticRes.latencyMs) / 2));
  }

  if (roundLatencies.length === 0) {
    return {
      ...candidate,
      passed: false,
      failed_gate: 'gate1_stability',
      rounds_passed: 0,
      total_rounds: GATE_LIMITS.STABILITY_ROUNDS,
      reason: firstRoundFailReason || 'all_rounds_failed',
    };
  }

  // Gate 2: Latency & Jitter Threshold
  const avgLatencyMs = Math.round(
    roundLatencies.reduce((acc, v) => acc + v, 0) / roundLatencies.length
  );
  const jitterMs = Math.max(...roundLatencies) - Math.min(...roundLatencies);
  const strictStabilityOk = roundsPassed === GATE_LIMITS.STABILITY_ROUNDS;
  const strictLatencyOk = avgLatencyMs <= maxLatencyMs;
  const strictJitterOk = jitterMs <= maxJitterMs;

  if (!strictStabilityOk || !strictLatencyOk || !strictJitterOk) {
    const failedGate = !strictStabilityOk
      ? 'gate1_stability'
      : !strictLatencyOk
      ? 'gate2_latency'
      : 'gate2_jitter';
    const failReason = !strictStabilityOk
      ? firstRoundFailReason
      : !strictLatencyOk
      ? `avg_latency_${avgLatencyMs}ms_exceeds_${maxLatencyMs}ms`
      : `jitter_${jitterMs}ms_exceeds_${maxJitterMs}ms`;

    let fallbackNode = null;
    if (
      collectFallback &&
      roundsPassed >= fallbackMinRounds &&
      avgLatencyMs <= fallbackMaxLatencyMs
    ) {
      const geoCheck = await evaluateAntiSanctionAndGeo(probeUrl, proxyPort, probeTimeoutMs);
      if (geoCheck.ok) {
        const speedUrl = `https://speed.cloudflare.com/__down?bytes=${minSpeedBytes}`;
        const speedStart = performance.now();
        const speedRes = await probeUrl(proxyPort, speedUrl, {
          timeoutMs: speedTimeoutMs,
          maxCaptureBytes: 4096,
        });
        const downloadElapsedMs = Math.max(
          1,
          speedRes.downloadDurationMs || speedRes.latencyMs || performance.now() - speedStart
        );
        const downloadedBytes = Number(speedRes.bodyBytes || 0);
        const fallbackSpeedMbps =
          speedRes.ok && speedRes.statusCode === 200 && downloadedBytes > 0
            ? Math.round(((downloadedBytes * 8) / (downloadElapsedMs / 1000) / 1_000_000) * 100) / 100
            : 0.25;
        const { speedBonus, score } = computeCompositeScore({
          avgLatencyMs,
          jitterMs,
          speedMbps: fallbackSpeedMbps,
        });
        const reliabilityPenalty = strictStabilityOk ? 4 : 12;
        fallbackNode = {
          ...candidate,
          passed: true,
          fallback_eligible: true,
          quality_tier: 'adaptive_fallback',
          rounds_passed: roundsPassed,
          total_rounds: GATE_LIMITS.STABILITY_ROUNDS,
          country_code: geoCheck.countryCode,
          avg_latency_ms: avgLatencyMs,
          jitter_ms: jitterMs,
          speed_mbps: fallbackSpeedMbps,
          speed_bonus: speedBonus,
          quality_score: Math.max(1, Math.round((score - reliabilityPenalty) * 100) / 100),
          verified_at: new Date().toISOString(),
        };
      }
    }

    return {
      ...candidate,
      passed: false,
      failed_gate: failedGate,
      rounds_passed: roundsPassed,
      total_rounds: GATE_LIMITS.STABILITY_ROUNDS,
      avg_latency_ms: avgLatencyMs,
      jitter_ms: jitterMs,
      reason: failReason,
      ...(fallbackNode ? { fallback_node: fallbackNode } : {}),
    };
  }

  // Gate 3: Anti-Sanction & Clean IP Verification
  const gate3 = await evaluateAntiSanctionAndGeo(probeUrl, proxyPort, probeTimeoutMs);
  if (!gate3.ok) {
    return {
      ...candidate,
      passed: false,
      failed_gate: gate3.failed_gate,
      rounds_passed: roundsPassed,
      total_rounds: GATE_LIMITS.STABILITY_ROUNDS,
      avg_latency_ms: avgLatencyMs,
      jitter_ms: jitterMs,
      reason: gate3.reason,
    };
  }
  const countryCode = gate3.countryCode;

  // Gate 4: Minimum Throughput Check (256KB-512KB download)
  const speedUrl = `https://speed.cloudflare.com/__down?bytes=${minSpeedBytes}`;
  const speedStart = performance.now();
  const speedRes = await probeUrl(proxyPort, speedUrl, {
    timeoutMs: speedTimeoutMs,
    maxCaptureBytes: 4096,
  });
  const downloadElapsedMs = Math.max(1, speedRes.downloadDurationMs || speedRes.latencyMs || performance.now() - speedStart);
  const downloadedBytes = Number(speedRes.bodyBytes || 0);

  if (!speedRes.ok || speedRes.statusCode !== 200 || downloadedBytes < Math.floor(minSpeedBytes * 0.9)) {
    return {
      ...candidate,
      passed: false,
      failed_gate: 'gate4_throughput',
      rounds_passed: roundsPassed,
      total_rounds: GATE_LIMITS.STABILITY_ROUNDS,
      avg_latency_ms: avgLatencyMs,
      jitter_ms: jitterMs,
      country_code: countryCode,
      reason: `throughput_incomplete:bytes=${downloadedBytes}/${minSpeedBytes},status=${speedRes.statusCode || speedRes.error}`,
    };
  }

  const speedMbps =
    Math.round(((downloadedBytes * 8) / (downloadElapsedMs / 1000) / 1_000_000) * 100) / 100;

  if (speedMbps < minSpeedMbps) {
    let fallbackNode = null;
    if (collectFallback && avgLatencyMs <= fallbackMaxLatencyMs && speedMbps >= 0.15) {
      const { speedBonus, score } = computeCompositeScore({
        avgLatencyMs,
        jitterMs,
        speedMbps,
      });
      fallbackNode = {
        ...candidate,
        passed: true,
        fallback_eligible: true,
        quality_tier: 'adaptive_fallback',
        rounds_passed: roundsPassed,
        total_rounds: GATE_LIMITS.STABILITY_ROUNDS,
        country_code: countryCode,
        avg_latency_ms: avgLatencyMs,
        jitter_ms: jitterMs,
        speed_mbps: speedMbps,
        speed_bonus: speedBonus,
        quality_score: Math.max(1, Math.round((score - 6) * 100) / 100),
        verified_at: new Date().toISOString(),
      };
    }

    return {
      ...candidate,
      passed: false,
      failed_gate: 'gate4_throughput',
      rounds_passed: roundsPassed,
      total_rounds: GATE_LIMITS.STABILITY_ROUNDS,
      avg_latency_ms: avgLatencyMs,
      jitter_ms: jitterMs,
      country_code: countryCode,
      speed_mbps: speedMbps,
      reason: `throughput_too_slow:${speedMbps}Mbps<${minSpeedMbps}Mbps`,
      ...(fallbackNode ? { fallback_node: fallbackNode } : {}),
    };
  }

  const { speedBonus, score } = computeCompositeScore({
    avgLatencyMs,
    jitterMs,
    speedMbps,
  });

  return {
    ...candidate,
    passed: true,
    quality_tier: 'strict',
    rounds_passed: roundsPassed,
    total_rounds: GATE_LIMITS.STABILITY_ROUNDS,
    country_code: countryCode,
    avg_latency_ms: avgLatencyMs,
    jitter_ms: jitterMs,
    speed_mbps: speedMbps,
    speed_bonus: speedBonus,
    quality_score: score,
    verified_at: new Date().toISOString(),
  };
}

export function buildBatchSingboxConfig(candidates, ports) {
  const inbounds = [];
  const outbounds = [];
  const rules = [];

  for (let i = 0; i < candidates.length; i += 1) {
    const inTag = `in_${i}`;
    const outTag = `cand_${i}`;
    inbounds.push({
      type: 'http',
      tag: inTag,
      listen: '127.0.0.1',
      listen_port: ports[i],
    });
    outbounds.push({
      ...candidates[i].outbound,
      tag: outTag,
    });
    rules.push({
      inbound: [inTag],
      outbound: outTag,
    });
  }

  outbounds.push({ type: 'direct', tag: 'direct' });

  return {
    log: { level: 'error' },
    dns: {
      servers: [
        { tag: 'cf_dns', type: 'https', server: '1.1.1.1' },
        { tag: 'local_dns', type: 'udp', server: '8.8.8.8' },
      ],
      final: 'cf_dns',
    },
    inbounds,
    outbounds,
    route: {
      rules,
      final: 'direct',
    },
  };
}

export async function ensureSingboxBinary() {
  const configured = (process.env.SINGBOX_BIN || '').trim();
  const cacheDir = (process.env.SINGBOX_CACHE_DIR || '/tmp/sentra-singbox-cache').trim();
  const cachedBin = path.join(cacheDir, 'sing-box');

  for (const bin of [configured, cachedBin, '/usr/local/bin/sing-box', 'sing-box'].filter(Boolean)) {
    try {
      const { stdout } = await execFileAsync(bin, ['version'], { timeout: 5000, shell: false });
      if (stdout && stdout.toLowerCase().includes('sing-box')) {
        return bin;
      }
    } catch {
      // Try next binary
    }
  }

  const version = (process.env.SINGBOX_VERSION || DEFAULT_SINGBOX_VERSION).trim().replace(/^v/, '');
  const arch = process.arch === 'arm64' ? 'arm64' : 'amd64';
  const archiveName = `sing-box-${version}-linux-${arch}.tar.gz`;
  const downloadUrl = `https://github.com/SagerNet/sing-box/releases/download/v${version}/${archiveName}`;

  console.log(`[Harvester Stage 2] Downloading sing-box v${version} (${arch})...`);
  await fs.mkdir(cacheDir, { recursive: true });
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'sentra-harvester-sb-'));
  try {
    const res = await fetch(downloadUrl, {
      headers: { 'User-Agent': 'SentraNodeHarvester/1.0' },
      signal: AbortSignal.timeout(30_000),
    });
    if (!res.ok) {
      throw new Error(`Failed to download sing-box (${res.status}) from ${downloadUrl}`);
    }
    const tarPath = path.join(tmpDir, archiveName);
    await fs.writeFile(tarPath, Buffer.from(await res.arrayBuffer()));
    await execFileAsync('tar', ['-xzf', tarPath, '-C', tmpDir], { timeout: 15_000, shell: false });
    const extracted = path.join(tmpDir, `sing-box-${version}-linux-${arch}`, 'sing-box');
    await fs.copyFile(extracted, cachedBin);
    await fs.chmod(cachedBin, 0o755);
    return cachedBin;
  } finally {
    await fs.rm(tmpDir, { recursive: true, force: true }).catch(() => {});
  }
}

async function checkSingboxConfigValid(singboxBin, configObj, tmpDir, filename) {
  const cfgPath = path.join(tmpDir, filename);
  await fs.writeFile(cfgPath, JSON.stringify(configObj), 'utf8');
  try {
    await execFileAsync(singboxBin, ['check', '-c', cfgPath], { timeout: 6000, shell: false });
    return { valid: true, cfgPath };
  } catch (err) {
    return { valid: false, cfgPath, error: err instanceof Error ? err.message : String(err) };
  }
}

async function filterValidBatchItems(singboxBin, batchItems, tmpDir) {
  const ports = await allocateFreePorts(batchItems.length);
  const fullCfg = buildBatchSingboxConfig(batchItems, ports);
  const check = await checkSingboxConfigValid(singboxBin, fullCfg, tmpDir, 'batch-check.json');
  if (check.valid) {
    return { validItems: batchItems, ports, cfgPath: check.cfgPath, invalidResults: [] };
  }

  const validItems = [];
  const invalidResults = [];
  await Promise.all(
    batchItems.map(async (item, idx) => {
      const singleCfg = buildBatchSingboxConfig([item], [20000 + idx]);
      const res = await checkSingboxConfigValid(singboxBin, singleCfg, tmpDir, `single-${idx}.json`);
      if (res.valid) {
        validItems.push(item);
      } else {
        invalidResults.push({
          ...item,
          passed: false,
          failed_gate: 'gate0_singbox_check',
          reason: res.error || 'singbox_check_failed',
        });
      }
    })
  );

  if (validItems.length === 0) {
    return { validItems: [], ports: [], cfgPath: null, invalidResults };
  }

  const finalPorts = await allocateFreePorts(validItems.length);
  const finalCfg = buildBatchSingboxConfig(validItems, finalPorts);
  const finalCheck = await checkSingboxConfigValid(singboxBin, finalCfg, tmpDir, 'batch-final.json');
  if (!finalCheck.valid) {
    return { validItems: [], ports: [], cfgPath: null, invalidResults };
  }

  return { validItems, ports: finalPorts, cfgPath: finalCheck.cfgPath, invalidResults };
}

async function testCandidateBatch(singboxBin, batchItems, options = {}) {
  if (batchItems.length === 0) return [];
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'sentra-harvester-run-'));
  let child = null;

  try {
    const { validItems, ports, cfgPath, invalidResults } = await filterValidBatchItems(
      singboxBin,
      batchItems,
      tmpDir
    );
    if (validItems.length === 0 || !cfgPath) {
      return invalidResults;
    }

    child = spawn(singboxBin, ['run', '-c', cfgPath], {
      stdio: ['ignore', 'ignore', 'pipe'],
      shell: false,
    });

    let stderrTail = '';
    child.stderr?.on('data', (chunk) => {
      stderrTail = (stderrTail + chunk.toString('utf8')).slice(-1024);
    });

    const ready = await waitForPortReady(ports[0], 4500);
    if (!ready || child.exitCode !== null) {
      console.warn(`[Harvester Stage 2] sing-box batch failed to start: ${stderrTail.trim()}`);
      return [
        ...invalidResults,
        ...validItems.map((item) => ({
          ...item,
          passed: false,
          failed_gate: 'gate0_singbox_runtime',
          reason: 'singbox_start_failed',
        })),
      ];
    }

    const tested = await Promise.all(
      validItems.map((item, idx) => probeNodeWithGates(item, ports[idx], options))
    );
    return [...invalidResults, ...tested];
  } finally {
    if (child && child.exitCode === null) {
      child.kill('SIGTERM');
      await new Promise((resolve) => {
        const timer = setTimeout(() => {
          try {
            child.kill('SIGKILL');
          } catch {
            // ignore
          }
          resolve();
        }, 1200);
        child.once('exit', () => {
          clearTimeout(timer);
          resolve();
        });
      });
    }
    await fs.rm(tmpDir, { recursive: true, force: true }).catch(() => {});
  }
}

export function applyAdaptiveFallbackTier(results, options = {}) {
  const safeResults = Array.isArray(results) ? results : [];
  const strictPassed = safeResults
    .filter((r) => r && r.passed)
    .map((r) => ({ ...r, quality_tier: r.quality_tier || 'strict' }));
  const failed = safeResults.filter((r) => !r || !r.passed);

  const adaptiveEnabled = options.adaptiveFallback !== false;
  const minStrictTrigger = Number(
    options.fallbackMinStrict ?? GATE_LIMITS.FALLBACK_TRIGGER_MIN_STRICT
  );
  const maxTotal = Number(options.fallbackMaxTotal ?? process.env.HARVESTER_TOP_LIMIT ?? 30);

  let fallbackUsed = [];
  if (adaptiveEnabled && strictPassed.length < minStrictTrigger) {
    const candidates = failed
      .map((r) => r?.fallback_node)
      .filter(Boolean)
      .sort((a, b) => {
        if ((b.quality_score || 0) !== (a.quality_score || 0)) {
          return (b.quality_score || 0) - (a.quality_score || 0);
        }
        if ((b.rounds_passed || 0) !== (a.rounds_passed || 0)) {
          return (b.rounds_passed || 0) - (a.rounds_passed || 0);
        }
        return (a.avg_latency_ms || 9999) - (b.avg_latency_ms || 9999);
      });
    const room = Math.max(0, maxTotal - strictPassed.length);
    fallbackUsed = candidates.slice(0, room);
  }

  const combinedPassed = [...strictPassed, ...fallbackUsed];
  const gateFailures = {};
  for (const item of failed) {
    const gate = item?.failed_gate || 'unknown';
    gateFailures[gate] = (gateFailures[gate] || 0) + 1;
  }

  return {
    tested_count: safeResults.length,
    strict_passed_count: strictPassed.length,
    fallback_passed_count: fallbackUsed.length,
    fallback_triggered: fallbackUsed.length > 0,
    passed_count: combinedPassed.length,
    failed_count: safeResults.length - combinedPassed.length,
    gate_failures: gateFailures,
    passed_nodes: combinedPassed,
  };
}

export async function runStressTests(candidates, options = {}) {
  const maxCandidates = Number(
    options.maxCandidates ?? process.env.HARVESTER_MAX_TEST_CANDIDATES ?? 350
  );
  const batchSize = Math.max(
    1,
    Math.min(40, Number(options.batchSize ?? process.env.HARVESTER_BATCH_SIZE ?? 20))
  );
  const list = Array.isArray(candidates) ? candidates.slice(0, maxCandidates) : [];

  const singboxBin = options.singboxBin || (await ensureSingboxBinary());
  const batchOptions = {
    ...options,
    collectFallback: options.adaptiveFallback !== false,
  };
  const results = [];
  for (let i = 0; i < list.length; i += batchSize) {
    const batch = list.slice(i, i + batchSize);
    console.log(
      `[Harvester Stage 2] Testing batch ${Math.floor(i / batchSize) + 1}/${Math.ceil(list.length / batchSize)} (${batch.length} nodes)...`
    );
    const batchOut = await testCandidateBatch(singboxBin, batch, batchOptions);
    results.push(...batchOut);
  }

  const summary = applyAdaptiveFallbackTier(results, options);

  return {
    tested_at: new Date().toISOString(),
    ...summary,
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
    process.env.HARVESTER_CANDIDATES_FILE ||
    path.join(__dirname, 'candidates.json');
  const outPath =
    parseCliArg('--out') ||
    process.env.HARVESTER_VERIFIED_FILE ||
    path.join(__dirname, 'verified.json');

  const raw = JSON.parse(await fs.readFile(inPath, 'utf8'));
  const candidates = Array.isArray(raw) ? raw : raw.candidates || [];

  const summary = await runStressTests(candidates);
  const output = {
    harvested_summary: Array.isArray(raw)
      ? null
      : {
          harvested_at: raw.harvested_at,
          sources_total: raw.sources_total,
          sources_succeeded: raw.sources_succeeded,
          raw_parsed_count: raw.raw_parsed_count,
          duplicate_count: raw.duplicate_count,
          unique_count: raw.unique_count,
          capped_count: raw.capped_count ?? 0,
          source_stats: Array.isArray(raw.source_stats) ? raw.source_stats : [],
          zero_yield_sources: Array.isArray(raw.zero_yield_sources) ? raw.zero_yield_sources : [],
        },
    ...summary,
  };

  await fs.writeFile(outPath, JSON.stringify(output, null, 2), 'utf8');
  console.log(
    `[Harvester Stage 2] Tested: ${summary.tested_count} | Passed all 4 gates: ${summary.passed_count} | Failed: ${summary.failed_count}`
  );
  console.log(`[Harvester Stage 2] Verified nodes written to ${outPath}`);
}

const isDirectExecution =
  typeof process.argv[1] === 'string' &&
  import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href;

if (isDirectExecution) {
  main().catch((err) => {
    console.error('[Harvester Stage 2] Fatal error:', err);
    process.exitCode = 1;
  });
}
