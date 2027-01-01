package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

var (
	probeTargets = []string{
		"http://cp.cloudflare.com/generate_204",
	}
	sanctionedCountries = map[string]bool{
		"IR": true,
		"CN": true,
		"KP": true,
		"SY": true,
		"CU": true,
	}
)

func DefaultProbeOptions() ProbeOptions {
	return ProbeOptions{
		Workers:           64,
		BatchSize:         60,
		ProbeTimeoutMs:    5000,
		MaxLatencyMs:      800,
		FallbackThreshold: 10,
		FallbackMaxNodes:  20,
		FallbackTimeoutMs: 800,
		TopN:              200,
		AllowFallback:     false,
	}
}

// EvaluateProbeQuality enforces the SentraVPN harvester quality gate:
// probe passes, average latency <= MaxLatencyMs (default 800ms), and non-sanctioned country.
func EvaluateProbeQuality(latenciesMs []int, totalRounds int, countryCode string, maxLatencyMs int, proto string, tier string) (TestedNode, bool) {
	code := strings.ToUpper(strings.TrimSpace(countryCode))
	if len(code) != 2 {
		code = "XX"
	}
	if sanctionedCountries[code] {
		return TestedNode{CountryCode: code, Passed: false}, false
	}
	if len(latenciesMs) == 0 || totalRounds <= 0 {
		return TestedNode{CountryCode: code, Passed: false}, false
	}

	sum := 0
	minL := latenciesMs[0]
	maxL := latenciesMs[0]
	for _, l := range latenciesMs {
		if l < 1 {
			l = 1
		}
		sum += l
		if l < minL {
			minL = l
		}
		if l > maxL {
			maxL = l
		}
	}
	avg := int(math.Round(float64(sum) / float64(len(latenciesMs))))
	if maxLatencyMs <= 0 {
		maxLatencyMs = 800
	}
	if avg > maxLatencyMs {
		return TestedNode{AvgLatencyMs: avg, CountryCode: code, Passed: false}, false
	}

	jitter := maxL - minL
	lossPct := math.Round((float64(totalRounds-len(latenciesMs))/float64(totalRounds))*1000) / 10
	speedMbps := estimateSpeedMbps(avg, tier)
	speedBonus := math.Min(10, speedMbps*0.6)
	protoBonus := 0.0
	switch proto {
	case "vless":
		protoBonus = 6.0
	case "hysteria2":
		protoBonus = 5.0
	case "tuic":
		protoBonus = 4.0
	case "trojan":
		protoBonus = 2.0
	case "shadowsocks":
		protoBonus = 2.0
	}

	score := 100.0 - (float64(avg) / 22.0) - (float64(jitter) / 35.0) - (lossPct * 0.45) + speedBonus + protoBonus
	if tier == "tcp_tls_fallback" {
		score -= 18.0
	}
	if score < 1 {
		score = 1
	}
	if score > 100 {
		score = 100
	}
	score = math.Round(score*10) / 10

	return TestedNode{
		AvgLatencyMs:  avg,
		JitterMs:      jitter,
		PacketLossPct: lossPct,
		SpeedMbps:     speedMbps,
		SpeedBonus:    math.Round(speedBonus*10) / 10,
		QualityScore:  score,
		QualityTier:   tier,
		CountryCode:   code,
		VerifiedAt:    time.Now().UTC().Format(time.RFC3339),
		Passed:        true,
	}, true
}

func estimateSpeedMbps(avgMs int, tier string) float64 {
	if tier == "tcp_tls_fallback" {
		return 4.0
	}
	switch {
	case avgMs <= 180:
		return 15.0
	case avgMs <= 350:
		return 11.0
	case avgMs <= 700:
		return 7.5
	case avgMs <= 1200:
		return 4.5
	default:
		return 2.5
	}
}

// RankTestedNodes sorts verified nodes strictly by tier (singbox_verified first),
// packet loss ascending, average latency ascending, and quality score descending.
func RankTestedNodes(nodes []TestedNode, topN int) []TestedNode {
	copied := make([]TestedNode, 0, len(nodes))
	for _, n := range nodes {
		if n.Passed && !sanctionedCountries[strings.ToUpper(n.CountryCode)] {
			copied = append(copied, n)
		}
	}

	sort.Slice(copied, func(i, j int) bool {
		tierI := 0
		if copied[i].QualityTier != "singbox_verified" {
			tierI = 1
		}
		tierJ := 0
		if copied[j].QualityTier != "singbox_verified" {
			tierJ = 1
		}
		if tierI != tierJ {
			return tierI < tierJ
		}
		if copied[i].PacketLossPct != copied[j].PacketLossPct {
			return copied[i].PacketLossPct < copied[j].PacketLossPct
		}
		if copied[i].AvgLatencyMs != copied[j].AvgLatencyMs {
			return copied[i].AvgLatencyMs < copied[j].AvgLatencyMs
		}
		return copied[i].QualityScore > copied[j].QualityScore
	})

	if topN > 0 && len(copied) > topN {
		copied = copied[:topN]
	}
	return copied
}

// ProbeCandidates runs concurrent sing-box verification in batches, falling back to
// fast parallel TCP/TLS probing when fewer than opts.FallbackThreshold nodes pass.
func ProbeCandidates(ctx context.Context, singboxBin string, candidates []Candidate, opts ProbeOptions) ([]TestedNode, ProbeMetrics) {
	metrics := ProbeMetrics{TotalCandidates: len(candidates)}
	if len(candidates) == 0 {
		return nil, metrics
	}
	if opts.Workers < 8 {
		opts.Workers = 64
	}
	if opts.BatchSize < 10 {
		opts.BatchSize = 60
	}
	if opts.ProbeTimeoutMs <= 0 {
		opts.ProbeTimeoutMs = 5000
	}
	if opts.MaxLatencyMs <= 0 {
		opts.MaxLatencyMs = 800
	}
	if opts.FallbackThreshold <= 0 {
		opts.FallbackThreshold = 10
	}
	if opts.FallbackMaxNodes <= 0 {
		opts.FallbackMaxNodes = 20
	}
	if opts.FallbackTimeoutMs <= 0 {
		opts.FallbackTimeoutMs = opts.MaxLatencyMs
	}
	if opts.TopN <= 0 {
		opts.TopN = 200
	}

	var passed []TestedNode
	passedFPs := make(map[string]bool)
	var sanctionedCount atomic.Int64

	if singboxBin != "" {
		if _, err := exec.LookPath(singboxBin); err == nil {
			for start := 0; start < len(candidates); start += opts.BatchSize {
				if ctx.Err() != nil {
					break
				}
				end := start + opts.BatchSize
				if end > len(candidates) {
					end = len(candidates)
				}
				batch := candidates[start:end]
				batchPassed := probeBatchWithSingbox(ctx, singboxBin, batch, opts, &sanctionedCount)
				for _, node := range batchPassed {
					passed = append(passed, node)
					passedFPs[node.Fingerprint] = true
				}
			}
		}
	}

	metrics.SingboxPassed = len(passed)
	metrics.SanctionedBlocked = int(sanctionedCount.Load())

	// Only run TCP/TLS fallback when explicitly enabled or when no sing-box binary is configured (e.g., unit tests).
	if (singboxBin == "" || opts.AllowFallback) && len(passed) < opts.FallbackThreshold {
		metrics.FallbackTriggered = true
		var remaining []Candidate
		for _, c := range candidates {
			if !passedFPs[c.Fingerprint] {
				remaining = append(remaining, c)
			}
		}
		fallbackNodes := probeTCPTLSFallback(ctx, remaining, opts)
		metrics.FallbackPassed = len(fallbackNodes)
		passed = append(passed, fallbackNodes...)
	}

	ranked := RankTestedNodes(passed, opts.TopN)
	metrics.RankedCount = len(ranked)
	return ranked, metrics
}

func startSingboxBatch(
	ctx context.Context,
	singboxBin string,
	tmpPrefix string,
	cfgName string,
	inPrefix string,
	outPrefix string,
	rawOutbounds []map[string]any,
) (int, context.Context, func(), bool) {
	noop := func() {}
	basePort, err := reserveBasePort(len(rawOutbounds))
	if err != nil {
		return 0, ctx, noop, false
	}
	tmpDir, err := os.MkdirTemp("", tmpPrefix)
	if err != nil {
		return 0, ctx, noop, false
	}

	inbounds := make([]map[string]any, 0, len(rawOutbounds))
	outbounds := make([]map[string]any, 0, len(rawOutbounds)+1)
	rules := make([]map[string]any, 0, len(rawOutbounds))
	for i, rawOB := range rawOutbounds {
		inTag := fmt.Sprintf("%s-%d", inPrefix, i)
		outTag := fmt.Sprintf("%s-%d", outPrefix, i)
		inbounds = append(inbounds, map[string]any{
			"type":        "http",
			"tag":         inTag,
			"listen":      "127.0.0.1",
			"listen_port": basePort + i,
		})
		obCopy := cloneMap(rawOB)
		obCopy["tag"] = outTag
		outbounds = append(outbounds, obCopy)
		rules = append(rules, map[string]any{
			"inbound":  []string{inTag},
			"outbound": outTag,
		})
	}
	outbounds = append(outbounds, map[string]any{"type": "direct", "tag": "direct"})

	cfg := map[string]any{
		"log":       map[string]any{"level": "error"},
		"inbounds":  inbounds,
		"outbounds": outbounds,
		"route": map[string]any{
			"rules": rules,
			"final": "direct",
		},
	}
	cfgPath := filepath.Join(tmpDir, cfgName)
	cfgBytes, err := json.Marshal(cfg)
	if err != nil || os.WriteFile(cfgPath, cfgBytes, 0o600) != nil {
		_ = os.RemoveAll(tmpDir)
		return 0, ctx, noop, false
	}
	if err := exec.CommandContext(ctx, singboxBin, "check", "-c", cfgPath).Run(); err != nil {
		_ = os.RemoveAll(tmpDir)
		return 0, ctx, noop, false
	}

	runCtx, cancel := context.WithCancel(ctx)
	cmd := exec.CommandContext(runCtx, singboxBin, "run", "-c", cfgPath)
	if err := cmd.Start(); err != nil {
		cancel()
		_ = os.RemoveAll(tmpDir)
		return 0, ctx, noop, false
	}
	cleanup := func() {
		cancel()
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		_ = cmd.Wait()
		_ = os.RemoveAll(tmpDir)
	}
	if !waitForPortReady(fmt.Sprintf("127.0.0.1:%d", basePort), 3*time.Second) {
		cleanup()
		return 0, ctx, noop, false
	}
	return basePort, runCtx, cleanup, true
}

func newLocalProxyClient(port int, timeoutMs int) (*http.Client, *http.Transport) {
	proxyURL, _ := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", port))
	dur := time.Duration(timeoutMs) * time.Millisecond
	transport := &http.Transport{
		Proxy:                 http.ProxyURL(proxyURL),
		DisableKeepAlives:     true,
		TLSHandshakeTimeout:   dur,
		ResponseHeaderTimeout: dur,
	}
	client := &http.Client{Transport: transport, Timeout: dur}
	return client, transport
}

func probeHTTPTargetOnce(ctx context.Context, client *http.Client, targetURL string) (int, bool) {
	start := time.Now()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return 0, false
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, false
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 256))
	_ = resp.Body.Close()
	if resp.StatusCode == http.StatusNoContent || (resp.StatusCode >= 200 && resp.StatusCode < 400) {
		elapsed := int(time.Since(start).Milliseconds())
		if elapsed < 1 {
			elapsed = 1
		}
		return elapsed, true
	}
	return 0, false
}

func probeBatchWithSingbox(ctx context.Context, singboxBin string, batch []Candidate, opts ProbeOptions, sanctionedCount *atomic.Int64) []TestedNode {
	rawOutbounds := make([]map[string]any, len(batch))
	for i, c := range batch {
		rawOutbounds[i] = c.Outbound
	}
	basePort, runCtx, cleanup, ok := startSingboxBatch(
		ctx,
		singboxBin,
		"sentra-harvester-go-*",
		"batch.json",
		"in",
		"node",
		rawOutbounds,
	)
	if !ok {
		return nil
	}
	defer cleanup()

	type job struct {
		idx  int
		port int
		cand Candidate
	}

	jobs := make(chan job, len(batch))
	for i, c := range batch {
		jobs <- job{idx: i, port: basePort + i, cand: c}
	}
	close(jobs)

	var (
		mu      sync.Mutex
		wg      sync.WaitGroup
		results []TestedNode
	)

	workers := opts.Workers
	if workers > len(batch) {
		workers = len(batch)
	}
	if workers < 1 {
		workers = 1
	}

	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range jobs {
				if runCtx.Err() != nil {
					return
				}
				client, transport := newLocalProxyClient(j.port, opts.ProbeTimeoutMs)

				var latencies []int
				for _, target := range probeTargets {
					if elapsed, passed := probeHTTPTargetOnce(runCtx, client, target); passed {
						latencies = append(latencies, elapsed)
					}
				}

				if len(latencies) == 0 {
					transport.CloseIdleConnections()
					continue
				}

				country := j.cand.CountryHint
				if !opts.SkipGeoTrace {
					if traced := detectProxyCountry(runCtx, client); traced != "" {
						country = traced
					}
				}
				transport.CloseIdleConnections()

				if sanctionedCountries[strings.ToUpper(country)] {
					sanctionedCount.Add(1)
					continue
				}

				evaluated, ok := EvaluateProbeQuality(
					latencies,
					len(probeTargets),
					country,
					opts.MaxLatencyMs,
					j.cand.Protocol,
					"singbox_verified",
				)
				if !ok {
					continue
				}
				evaluated.Candidate = j.cand
				evaluated.Outbound = SanitizeOutbound(j.cand.Outbound)
				if evaluated.Outbound != nil {
					evaluated.Outbound["tag"] = formatTestedOutboundTag(country, j.cand, evaluated.AvgLatencyMs)
				}
				mu.Lock()
				results = append(results, evaluated)
				mu.Unlock()
			}
		}()
	}

	wg.Wait()
	return results
}

func detectProxyCountry(ctx context.Context, client *http.Client) string {
	traceCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(traceCtx, http.MethodGet, "https://www.cloudflare.com/cdn-cgi/trace", nil)
	if err != nil {
		return ""
	}
	resp, err := client.Do(req)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 2048))
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(body), "\n") {
		if strings.HasPrefix(line, "loc=") {
			loc := strings.ToUpper(strings.TrimSpace(strings.TrimPrefix(line, "loc=")))
			if len(loc) == 2 {
				return loc
			}
		}
	}
	return ""
}

// probeTCPTLSFallback performs fast concurrent TCP + TLS handshakes when sing-box yields < 10 nodes.
func probeTCPTLSFallback(ctx context.Context, candidates []Candidate, opts ProbeOptions) []TestedNode {
	if len(candidates) == 0 || opts.FallbackMaxNodes <= 0 {
		return nil
	}

	jobs := make(chan Candidate, len(candidates))
	for _, c := range candidates {
		jobs <- c
	}
	close(jobs)

	var (
		mu      sync.Mutex
		wg      sync.WaitGroup
		results []TestedNode
	)

	workers := opts.Workers
	if workers > len(candidates) {
		workers = len(candidates)
	}
	if workers < 1 {
		workers = 1
	}

	timeout := time.Duration(opts.FallbackTimeoutMs) * time.Millisecond

	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			dialer := &net.Dialer{Timeout: timeout}
			for c := range jobs {
				if ctx.Err() != nil {
					return
				}
				mu.Lock()
				if len(results) >= opts.FallbackMaxNodes {
					mu.Unlock()
					return
				}
				mu.Unlock()

				if sanctionedCountries[strings.ToUpper(c.CountryHint)] {
					continue
				}

				addr := net.JoinHostPort(c.Server, fmt.Sprintf("%d", c.Port))
				start := time.Now()
				conn, err := dialer.DialContext(ctx, "tcp", addr)
				if err != nil {
					continue
				}

				if c.Protocol != "hysteria2" && c.Protocol != "tuic" && c.SNI != "" {
					_ = conn.SetDeadline(time.Now().Add(timeout))
					tlsConn := tls.Client(conn, &tls.Config{
						ServerName:         c.SNI,
						InsecureSkipVerify: true,
					})
					if err := tlsConn.Handshake(); err != nil {
						_ = tlsConn.Close()
						continue
					}
					_ = tlsConn.Close()
				} else {
					_ = conn.Close()
				}

				elapsed := int(time.Since(start).Milliseconds())
				if elapsed < 1 {
					elapsed = 1
				}
				if elapsed > opts.FallbackTimeoutMs {
					continue
				}

				evaluated, ok := EvaluateProbeQuality(
					[]int{elapsed},
					1,
					c.CountryHint,
					opts.FallbackTimeoutMs,
					c.Protocol,
					"tcp_tls_fallback",
				)
				if !ok {
					continue
				}
				evaluated.Candidate = c
				evaluated.Outbound = SanitizeOutbound(c.Outbound)
				if evaluated.Outbound != nil {
					evaluated.Outbound["tag"] = formatTestedOutboundTag(evaluated.CountryCode, c, evaluated.AvgLatencyMs)
				}

				mu.Lock()
				if len(results) < opts.FallbackMaxNodes {
					results = append(results, evaluated)
				}
				mu.Unlock()
			}
		}()
	}

	wg.Wait()
	return results
}

func reserveBasePort(count int) (int, error) {
	if count < 1 {
		count = 1
	}
	for base := 31000; base <= 45000; base += count + 10 {
		ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", base))
		if err == nil {
			_ = ln.Close()
			return base, nil
		}
	}
	return 0, fmt.Errorf("unable to reserve local port range for batch size %d", count)
}

func waitForPortReady(addr string, maxWait time.Duration) bool {
	deadline := time.Now().Add(maxWait)
	for time.Now().Before(deadline) {
		conn, err := net.DialTimeout("tcp", addr, 150*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			return true
		}
		time.Sleep(80 * time.Millisecond)
	}
	return false
}

func cloneMap(src map[string]any) map[string]any {
	dst := make(map[string]any, len(src))
	for k, v := range src {
		dst[k] = v
	}
	return dst
}

func formatTestedOutboundTag(countryCode string, cand Candidate, avgLatencyMs int) string {
	code := strings.ToUpper(strings.TrimSpace(countryCode))
	if len(code) != 2 {
		code = "XX"
	}
	latency := avgLatencyMs
	if latency < 1 {
		latency = 1
	}
	if cand.SourceChannel != "" {
		return fmt.Sprintf("%s-%s-%dms-@%s", code, cand.Protocol, latency, cand.SourceChannel)
	}
	if cand.SourceID != "" {
		return fmt.Sprintf("%s-%s-%dms-%s", code, cand.Protocol, latency, cand.SourceID)
	}
	return fmt.Sprintf("%s-%s-%dms", code, cand.Protocol, latency)
}
