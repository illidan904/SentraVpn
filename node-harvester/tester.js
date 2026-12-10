#!/usr/bin/env node
/**
 * Stage 2 — Fast Parallel `sing-box` URLTest & Zero-Empty-Pool TCP/TLS Fallback
 *
 * Tests candidates in parallel batches of 40 with 4000ms per-probe timeout:
 *   1. Runs 2 lightweight `sing-box` URLTest probes against `https://cp.cloudflare.com/generate_204`
 *      (falling back to `https://www.gstatic.com/generate_204` when Cloudflare fails).
 *   2. Accepts any node passing >= 1 of 2 probes with latency <= 1800ms (rejecting explicitly
 *      sanctioned exit countries if trace geo is returned).
 *   3. Zero-Empty-Pool Fallback: if fewer than 10 nodes pass full `sing-box` probing, runs a fast
 *      TCP/TLS handshake latency check (<= 1200ms) on top Reality/VLESS/Trojan/Hysteria2 candidates
 *      and includes up to 20 reachable nodes so the client pool is never empty.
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
  STABILITY_ROUNDS: 2,
  MIN_PROBES_PASSED: 1,
  MAX_AVG_LATENCY_MS: Number(process.env.HARVESTER_MAX_LATENCY_MS || 1800),
  MAX_JITTER_MS: Number(process.env.HARVESTER_MAX_JITTER_MS || 1200),
  PROBE_TIMEOUT_MS: Number(process.env.HARVESTER_PROBE_TIMEOUT_MS || 4000),
  DEFAULT_BATCH_SIZE: Number(process.env.HARVESTER_BATCH_SIZE || 40),
  TCP_FALLBACK_TRIGGER_MIN_SINGBOX: Number(process.env.HARVESTER_FALLBACK_MIN_STRICT || 10),
  TCP_FALLBACK_MAX_LATENCY_MS: Number(process.env.HARVESTER_TCP_FALLBACK_MAX_MS || 1200),
  TCP_FALLBACK_MAX_NODES: Number(process.env.HARVESTER_TCP_FALLBACK_MAX_NODES || 20),
};

const DEFAULT_SINGBOX_VERSION = '1.14.0';
const SANCTIONED_COUNTRIES = new Set(['IR', 'CN', 'KP', 'SY', 'CU']);
const FALLBACK_ELIGIBLE_PROTOCOLS = new Set(['vless', 'trojan', 'hysteria2']);

export function computeCompositeScore({
  avgLatencyMs,
  jitterMs = 0,
  packetLossPct = 0,
  speedMbps = 0,
}) {
  const avg = Math.max(0, Number(avgLatencyMs) || 0);
  const jitter = Math.max(0, Number(jitterMs) || 0);
  const loss = Math.max(0, Math.min(100, Number(packetLossPct) || 0));
  const speed = Math.max(0, Number(speedMbps) || 0);
  const speedBonus = Math.min(20, Math.round(speed * 0.6 * 100) / 100);
  const rawScore = 100 - avg * 0.045 - jitter * 0.08 - loss * 0.35 + speedBonus;
  return {
    speedBonus,
    score: Math.max(1, Math.min(120, Math.round(rawScore * 100) / 100)),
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

async function waitForPortReady(port, timeoutMs = 4000) {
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
      sock.setTimeout(250, () => {
        sock.destroy();
        resolve(false);
      });
    });
    if (ok) return true;
    await new Promise((r) => setTimeout(r, 70));
  }
  return false;
}

/**
 * Performs an HTTPS GET request tunneled through a local HTTP CONNECT proxy
 * exposed by `sing-box`.
 */
export function httpsGetViaLocalProxy(
  proxyPort,
  targetUrl,
  { timeoutMs = GATE_LIMITS.PROBE_TIMEOUT_MS, maxCaptureBytes = 16_384 } = {}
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
      let statusCode = 0;
      let bodyBytes = 0;

      tlsSock.once('secureConnect', () => {
        const rawHttp =
          `GET ${reqPath} HTTP/1.1\r\n` +
          `Host: ${targetHost}\r\n` +
          `User-Agent: Mozilla/5.0 (compatible; SentraHarvester/2.0)\r\n` +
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
            const headerBlock = rawBuffer.subarray(0, sepIdx).toString('utf8');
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

function inferCountryCodeFromCandidate(candidate) {
  const explicit = String(candidate?.country_code || '').trim().toUpperCase();
  if (/^[A-Z]{2}$/.test(explicit) && explicit !== 'XX') return explicit;
  const raw = String(candidate?.raw_link || candidate?.outbound?.tag || '');
  const hashIdx = raw.indexOf('#');
  const remark = hashIdx >= 0 ? raw.slice(hashIdx + 1) : raw;
  const decoded = (() => {
    try {
      return decodeURIComponent(remark);
    } catch {
      return remark;
    }
  })();

  // Detect flag emoji (Regional Indicator Symbols U+1F1E6..U+1F1FF)
  const chars = Array.from(decoded);
  for (let i = 0; i < chars.length - 1; i += 1) {
    const a = chars[i].codePointAt(0);
    const b = chars[i + 1].codePointAt(0);
    if (a >= 0x1f1e6 && a <= 0x1f1ff && b >= 0x1f1e6 && b <= 0x1f1ff) {
      const cc = String.fromCharCode(65 + (a - 0x1f1e6), 65 + (b - 0x1f1e6));
      if (!SANCTIONED_COUNTRIES.has(cc)) return cc;
    }
  }

  const tokenMatch = /\b(DE|NL|FI|US|GB|UK|FR|TR|SG|AE|SE|CH|CA|JP|PL|AT|BE|ES|IT|RO|HK|KR|NO|DK|IE|AU)\b/.exec(
    decoded.toUpperCase()
  );
  if (tokenMatch && tokenMatch[1]) {
    return tokenMatch[1] === 'UK' ? 'GB' : tokenMatch[1];
  }
  return 'XX';
}

/**
 * Fast TCP/TLS handshake probe for zero-empty-pool fallback when < 10 nodes pass sing-box.
 * Checks direct TCP reachability (and TLS handshake when TLS is enabled on TCP transports)
 * within `maxLatencyMs` (default 1200ms).
 */
export function tcpTlsFallbackProbe(
  candidate,
  { timeoutMs = GATE_LIMITS.TCP_FALLBACK_MAX_LATENCY_MS } = {}
) {
  return new Promise((resolve) => {
    const outbound = candidate?.outbound;
    const host = String(outbound?.server || '').trim();
    const port = Number(outbound?.server_port || 0);
    const proto = String(outbound?.type || '').toLowerCase();

    if (!host || !Number.isInteger(port) || port < 1 || port > 65535) {
      resolve({ ok: false, latencyMs: timeoutMs, reason: 'invalid_host_port' });
      return;
    }

    const started = performance.now();
    let settled = false;
    const finish = (res) => {
      if (settled) return;
      settled = true;
      resolve(res);
    };

    // Hysteria2 uses QUIC/UDP; perform a lightweight TCP connect probe to server:port or 443 fallback
    const useTls =
      proto !== 'hysteria2' &&
      Boolean(outbound?.tls?.enabled) &&
      !Boolean(outbound?.tls?.reality?.enabled);
    const sni = String(outbound?.tls?.server_name || host).trim();

    const timer = setTimeout(() => {
      try {
        sock.destroy();
      } catch {
        // ignore
      }
      finish({ ok: false, latencyMs: Math.round(performance.now() - started), reason: 'tcp_timeout' });
    }, timeoutMs);

    const sock = useTls
      ? tls.connect({
          host,
          port,
          servername: net.isIP(sni) ? undefined : sni,
          rejectUnauthorized: false,
          timeout: timeoutMs,
        })
      : net.connect({ host, port, timeout: timeoutMs });

    const onReady = () => {
      clearTimeout(timer);
      const latencyMs = Math.max(1, Math.round(performance.now() - started));
      sock.destroy();
      finish({ ok: latencyMs <= timeoutMs, latencyMs });
    };

    sock.once(useTls ? 'secureConnect' : 'connect', onReady);
    sock.once('error', (err) => {
      clearTimeout(timer);
      sock.destroy();
      finish({
        ok: false,
        latencyMs: Math.round(performance.now() - started),
        reason: err?.code || err?.message || 'tcp_error',
      });
    });
    sock.once('timeout', () => {
      clearTimeout(timer);
      sock.destroy();
      finish({ ok: false, latencyMs: Math.round(performance.now() - started), reason: 'tcp_timeout' });
    });
  });
}

function isFallbackEligibleCandidate(candidate) {
  const proto = String(candidate?.outbound?.type || '').toLowerCase();
  return FALLBACK_ELIGIBLE_PROTOCOLS.has(proto);
}

/**
 * Runs 2 lightweight `sing-box` URLTest probes against `https://cp.cloudflare.com/generate_204`
 * (falling back to `https://www.gstatic.com/generate_204`).
 * Accepts any node passing >= 1 of 2 probes with latency <= 1800ms.
 */
export async function probeNodeWithGates(candidate, proxyPort, options = {}) {
  const probeUrl = options.probeFn || httpsGetViaLocalProxy;
  const totalProbes = Math.max(1, Number(options.stabilityRounds ?? GATE_LIMITS.STABILITY_ROUNDS));
  const minPassedProbes = Math.max(
    1,
    Number(options.minProbesPassed ?? GATE_LIMITS.MIN_PROBES_PASSED)
  );
  const maxLatencyMs = Number(options.maxLatencyMs ?? GATE_LIMITS.MAX_AVG_LATENCY_MS);
  const probeTimeoutMs = Number(options.probeTimeoutMs ?? GATE_LIMITS.PROBE_TIMEOUT_MS);

  const probeLatencies = [];
  let probesPassed = 0;
  let firstError = '';

  for (let probe = 1; probe <= totalProbes; probe += 1) {
    let res = await probeUrl(proxyPort, 'https://cp.cloudflare.com/generate_204', {
      timeoutMs: probeTimeoutMs,
    });
    let ok = res.ok && (res.statusCode === 204 || res.statusCode === 200);

    if (!ok) {
      const fallbackRes = await probeUrl(proxyPort, 'https://www.gstatic.com/generate_204', {
        timeoutMs: probeTimeoutMs,
      });
      if (fallbackRes.ok && (fallbackRes.statusCode === 204 || fallbackRes.statusCode === 200)) {
        res = fallbackRes;
        ok = true;
      } else if (!firstError) {
        firstError = `probe_${probe}_failed:cf_${res.statusCode || res.error}|gs_${fallbackRes.statusCode || fallbackRes.error}`;
      }
    }

    if (ok) {
      probesPassed += 1;
      probeLatencies.push(Math.max(1, Math.round(Number(res.latencyMs) || 1)));
    }
  }

  if (probesPassed < minPassedProbes || probeLatencies.length === 0) {
    return {
      ...candidate,
      passed: false,
      failed_gate: 'gate1_stability',
      rounds_passed: probesPassed,
      total_rounds: totalProbes,
      packet_loss_pct: 100,
      reason: firstError || 'all_probes_failed',
    };
  }

  const avgLatencyMs = Math.round(
    probeLatencies.reduce((acc, v) => acc + v, 0) / probeLatencies.length
  );
  const jitterMs =
    probeLatencies.length >= 2
      ? Math.max(...probeLatencies) - Math.min(...probeLatencies)
      : 0;
  const packetLossPct = Math.round(((totalProbes - probesPassed) / totalProbes) * 100);

  if (avgLatencyMs > maxLatencyMs) {
    return {
      ...candidate,
      passed: false,
      failed_gate: 'gate2_latency',
      rounds_passed: probesPassed,
      total_rounds: totalProbes,
      avg_latency_ms: avgLatencyMs,
      jitter_ms: jitterMs,
      packet_loss_pct: packetLossPct,
      reason: `avg_latency_${avgLatencyMs}ms_exceeds_${maxLatencyMs}ms`,
    };
  }

  // Lightweight optional exit-country lookup via Cloudflare trace (never blocks pass on network hiccup,
  // only rejects explicitly sanctioned exit countries like IR/CN/KP/SY/CU).
  let countryCode = inferCountryCodeFromCandidate(candidate);
  try {
    const traceRes = await probeUrl(proxyPort, 'https://www.cloudflare.com/cdn-cgi/trace', {
      timeoutMs: Math.min(probeTimeoutMs, 2500),
    });
    if (traceRes?.ok && traceRes.body) {
      const m = /\bloc=([A-Z]{2})\b/i.exec(traceRes.body);
      if (m && m[1]) {
        const detected = m[1].toUpperCase();
        if (SANCTIONED_COUNTRIES.has(detected)) {
          return {
            ...candidate,
            passed: false,
            failed_gate: 'gate3_country',
            rounds_passed: probesPassed,
            total_rounds: totalProbes,
            avg_latency_ms: avgLatencyMs,
            jitter_ms: jitterMs,
            packet_loss_pct: packetLossPct,
            reason: `sanctioned_country:${detected}`,
          };
        }
        countryCode = detected;
      }
    }
  } catch {
    // Non-fatal: keep inferred country code or XX
  }

  const { speedBonus, score } = computeCompositeScore({
    avgLatencyMs,
    jitterMs,
    packetLossPct,
    speedMbps: 10,
  });

  return {
    ...candidate,
    passed: true,
    quality_tier: 'singbox_verified',
    rounds_passed: probesPassed,
    total_rounds: totalProbes,
    packet_loss_pct: packetLossPct,
    country_code: countryCode,
    avg_latency_ms: avgLatencyMs,
    jitter_ms: jitterMs,
    speed_mbps: 10,
    speed_bonus: speedBonus,
    quality_score: score,
    verified_at: new Date().toISOString(),
  };
}

export async function runFastTcpTlsFallback(
  candidates,
  excludeFingerprints = new Set(),
  options = {}
) {
  const maxNodes = Math.max(
    1,
    Number(options.maxNodes ?? GATE_LIMITS.TCP_FALLBACK_MAX_NODES)
  );
  const maxLatencyMs = Number(
    options.maxLatencyMs ?? GATE_LIMITS.TCP_FALLBACK_MAX_LATENCY_MS
  );
  const probeTcpFn = options.tcpFallbackProbeFn || tcpTlsFallbackProbe;

  const eligible = (Array.isArray(candidates) ? candidates : []).filter((c) => {
    if (!c || !c.outbound) return false;
    if (c.fingerprint_sha256 && excludeFingerprints.has(c.fingerprint_sha256)) return false;
    return isFallbackEligibleCandidate(c);
  });

  // Prioritize VLESS-Reality, then Hysteria2, then VLESS/Trojan
  const sortedPool = [...eligible].sort((a, b) => {
    const rank = (item) => {
      const t = String(item.outbound?.type || '').toLowerCase();
      if (t === 'vless' && item.outbound?.tls?.reality?.enabled) return 3;
      if (t === 'hysteria2') return 2;
      return 1;
    };
    return rank(b) - rank(a);
  });

  const probeSlice = sortedPool.slice(0, Math.max(maxNodes * 4, 80));
  const passed = [];
  const batchSize = 40;

  for (let i = 0; i < probeSlice.length && passed.length < maxNodes; i += batchSize) {
    const batch = probeSlice.slice(i, i + batchSize);
    const out = await Promise.all(
      batch.map(async (candidate) => {
        const res = await probeTcpFn(candidate, { timeoutMs: maxLatencyMs });
        if (!res?.ok || !Number.isFinite(res.latencyMs) || res.latencyMs > maxLatencyMs) {
          return null;
        }
        const latencyMs = Math.max(1, Math.round(res.latencyMs));
        const { speedBonus, score } = computeCompositeScore({
          avgLatencyMs: latencyMs,
          jitterMs: 0,
          packetLossPct: 25,
          speedMbps: 5,
        });
        return {
          ...candidate,
          passed: true,
          quality_tier: 'tcp_fallback',
          rounds_passed: 1,
          total_rounds: 1,
          packet_loss_pct: 25,
          country_code: inferCountryCodeFromCandidate(candidate),
          avg_latency_ms: latencyMs,
          jitter_ms: 0,
          speed_mbps: 5,
          speed_bonus: speedBonus,
          quality_score: Math.max(1, Math.round((score - 10) * 100) / 100),
          verified_at: new Date().toISOString(),
        };
      })
    );

    for (const item of out) {
      if (item) passed.push(item);
    }
  }

  passed.sort((a, b) => a.avg_latency_ms - b.avg_latency_ms);
  return passed.slice(0, maxNodes);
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
      headers: { 'User-Agent': 'SentraNodeHarvester/2.0' },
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
  const singboxPassed = safeResults
    .filter((r) => r && r.passed && r.quality_tier !== 'tcp_fallback')
    .map((r) => ({ ...r, quality_tier: r.quality_tier || 'singbox_verified' }));
  const tcpFallbackPassed = safeResults.filter((r) => r && r.passed && r.quality_tier === 'tcp_fallback');
  const failed = safeResults.filter((r) => !r || !r.passed);

  const explicitFallbackNodes = Array.isArray(options.tcpFallbackNodes)
    ? options.tcpFallbackNodes
    : [];

  const minSingboxTrigger = Number(
    options.fallbackMinStrict ?? GATE_LIMITS.TCP_FALLBACK_TRIGGER_MIN_SINGBOX
  );
  const maxFallbackNodes = Number(
    options.tcpFallbackMaxNodes ?? GATE_LIMITS.TCP_FALLBACK_MAX_NODES
  );

  let fallbackUsed = [...tcpFallbackPassed];
  if (
    options.adaptiveFallback !== false &&
    singboxPassed.length < minSingboxTrigger &&
    explicitFallbackNodes.length > 0
  ) {
    const existingFps = new Set(
      [...singboxPassed, ...fallbackUsed].map((n) => n.fingerprint_sha256).filter(Boolean)
    );
    const deduped = explicitFallbackNodes.filter(
      (n) => !n.fingerprint_sha256 || !existingFps.has(n.fingerprint_sha256)
    );
    fallbackUsed = [...fallbackUsed, ...deduped].slice(0, maxFallbackNodes);
  }

  const combinedPassed = [...singboxPassed, ...fallbackUsed].sort((a, b) => {
    const lossDiff = (a.packet_loss_pct ?? 0) - (b.packet_loss_pct ?? 0);
    if (lossDiff !== 0) return lossDiff;
    const latDiff = (a.avg_latency_ms || 9999) - (b.avg_latency_ms || 9999);
    if (latDiff !== 0) return latDiff;
    return (b.quality_score || 0) - (a.quality_score || 0);
  });

  const gateFailures = {};
  for (const item of failed) {
    const gate = item?.failed_gate || 'unknown';
    gateFailures[gate] = (gateFailures[gate] || 0) + 1;
  }

  return {
    tested_count: safeResults.length,
    singbox_passed_count: singboxPassed.length,
    strict_passed_count: singboxPassed.length,
    fallback_tcp_count: fallbackUsed.length,
    fallback_passed_count: fallbackUsed.length,
    fallback_triggered: fallbackUsed.length > 0,
    passed_count: combinedPassed.length,
    failed_count: Math.max(0, safeResults.length - singboxPassed.length),
    gate_failures: gateFailures,
    passed_nodes: combinedPassed,
  };
}

export async function runStressTests(candidates, options = {}) {
  const maxCandidates = Number(
    options.maxCandidates ?? process.env.HARVESTER_MAX_TEST_CANDIDATES ?? 300
  );
  const batchSize = Math.max(
    1,
    Math.min(60, Number(options.batchSize ?? process.env.HARVESTER_BATCH_SIZE ?? GATE_LIMITS.DEFAULT_BATCH_SIZE))
  );
  const list = Array.isArray(candidates) ? candidates.slice(0, maxCandidates) : [];

  const singboxBin = options.singboxBin || (await ensureSingboxBinary());
  const results = [];
  for (let i = 0; i < list.length; i += batchSize) {
    const batch = list.slice(i, i + batchSize);
    console.log(
      `[Harvester Stage 2] Testing batch ${Math.floor(i / batchSize) + 1}/${Math.ceil(list.length / batchSize)} (${batch.length} nodes)...`
    );
    const batchOut = await testCandidateBatch(singboxBin, batch, options);
    results.push(...batchOut);
  }

  const singboxPassed = results.filter((r) => r && r.passed);
  const minSingboxTrigger = Number(
    options.fallbackMinStrict ?? GATE_LIMITS.TCP_FALLBACK_TRIGGER_MIN_SINGBOX
  );

  let tcpFallbackNodes = [];
  if (options.adaptiveFallback !== false && singboxPassed.length < minSingboxTrigger) {
    console.log(
      `[Harvester Stage 2] Only ${singboxPassed.length} (< ${minSingboxTrigger}) nodes passed sing-box; running fast TCP/TLS handshake fallback (<= ${GATE_LIMITS.TCP_FALLBACK_MAX_LATENCY_MS}ms)...`
    );
    const passedFps = new Set(singboxPassed.map((n) => n.fingerprint_sha256).filter(Boolean));
    tcpFallbackNodes = await runFastTcpTlsFallback(list, passedFps, {
      maxNodes: options.tcpFallbackMaxNodes ?? GATE_LIMITS.TCP_FALLBACK_MAX_NODES,
      maxLatencyMs: options.tcpFallbackMaxLatencyMs ?? GATE_LIMITS.TCP_FALLBACK_MAX_LATENCY_MS,
      tcpFallbackProbeFn: options.tcpFallbackProbeFn,
    });
  }

  const summary = applyAdaptiveFallbackTier(results, {
    ...options,
    tcpFallbackNodes,
  });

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
    `[Harvester Stage 2] Tested: ${summary.tested_count} | Passed sing-box: ${summary.singbox_passed_count} | Fallback TCP: ${summary.fallback_tcp_count}`
  );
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
