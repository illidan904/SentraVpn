package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	MaxGamingUDPNodes      = 30
	MaxGamingJitterMs      = 20
	GamingProbeRounds      = 5
	GamingProbeSpacingMs   = 110
	MaxGamingCandidatePool = 60
)

// gamingPriorityRegionRank maps optimal Iran gaming destinations to priority rank (lower is better).
var gamingPriorityRegionRank = map[string]int{
	"DE": 1,
	"AE": 2,
	"TR": 3,
	"NL": 4,
	"FI": 5,
	"BH": 6,
	"QA": 7,
	"OM": 8,
	"SE": 9,
}

type gamingBatchItem struct {
	nodeIdx    int
	regionRank int
	isPriority bool
}

// IsGamingUDPProtocol returns true only for UDP-native low-jitter gaming proxy protocols.
func IsGamingUDPProtocol(proto string) bool {
	switch strings.ToLower(strings.TrimSpace(proto)) {
	case "wireguard", "hysteria2", "tuic":
		return true
	default:
		return false
	}
}

// GamingRegionPriority returns the Iran gaming region rank (1..9) and true if prioritized.
func GamingRegionPriority(countryCode string) (int, bool) {
	code := strings.ToUpper(strings.TrimSpace(countryCode))
	rank, ok := gamingPriorityRegionRank[code]
	return rank, ok
}

// GamingProbeResult holds the outcome of a 5-probe consecutive UDP gaming latency test.
type GamingProbeResult struct {
	AvgPingMs     int
	JitterMs      int
	PacketLossPct float64
	GamingReady   bool
	Score         float64
	Region        string
}

// EvaluateGamingUDPProbes computes avg_ping_ms, mean consecutive jitter_ms, packet_loss_pct,
// and gaming_ready qualification (strictly requiring 0% loss and jitter_ms <= 20ms).
func EvaluateGamingUDPProbes(latenciesMs []int, totalProbes int, countryCode string) GamingProbeResult {
	region := strings.ToUpper(strings.TrimSpace(countryCode))
	if len(region) != 2 {
		region = "XX"
	}
	if totalProbes <= 0 || len(latenciesMs) == 0 || sanctionedCountries[region] {
		return GamingProbeResult{
			PacketLossPct: 100.0,
			GamingReady:   false,
			Score:         999999,
			Region:        region,
		}
	}

	cleaned := make([]int, len(latenciesMs))
	sum := 0
	for i, l := range latenciesMs {
		if l < 1 {
			l = 1
		}
		cleaned[i] = l
		sum += l
	}

	avgPing := int(math.Round(float64(sum) / float64(len(cleaned))))

	jitter := 0
	if len(cleaned) >= 2 {
		diffSum := 0
		for i := 1; i < len(cleaned); i++ {
			d := cleaned[i] - cleaned[i-1]
			if d < 0 {
				d = -d
			}
			diffSum += d
		}
		jitter = int(math.Round(float64(diffSum) / float64(len(cleaned)-1)))
	}

	lost := totalProbes - len(cleaned)
	if lost < 0 {
		lost = 0
	}
	lossPct := math.Round((float64(lost)/float64(totalProbes))*1000) / 10
	gamingReady := len(cleaned) == totalProbes && lossPct == 0 && jitter <= MaxGamingJitterMs
	score := float64(avgPing) + float64(jitter)*2.0 + lossPct*20.0

	return GamingProbeResult{
		AvgPingMs:     avgPing,
		JitterMs:      jitter,
		PacketLossPct: lossPct,
		GamingReady:   gamingReady,
		Score:         math.Round(score*10) / 10,
		Region:        region,
	}
}

// GamingNodeProbeFunc performs a multi-round latency probe on a candidate node and returns
// successful RTT samples in milliseconds along with the total rounds attempted.
type GamingNodeProbeFunc func(ctx context.Context, node TestedNode, rounds int) ([]int, int)

func selectGamingUDPCandidates(nodes []TestedNode) []gamingBatchItem {
	var items []gamingBatchItem
	for i, n := range nodes {
		if !n.Passed || !IsGamingUDPProtocol(n.Protocol) {
			continue
		}
		if sanctionedCountries[strings.ToUpper(strings.TrimSpace(n.CountryCode))] {
			continue
		}
		rank, isPrio := GamingRegionPriority(n.CountryCode)
		if !isPrio {
			rank = 99
		}
		items = append(items, gamingBatchItem{
			nodeIdx:    i,
			regionRank: rank,
			isPriority: isPrio,
		})
	}

	// Prioritize Iran gaming regions first, then lowest baseline latency
	sort.Slice(items, func(i, j int) bool {
		if items[i].isPriority != items[j].isPriority {
			return items[i].isPriority
		}
		if items[i].regionRank != items[j].regionRank {
			return items[i].regionRank < items[j].regionRank
		}
		return nodes[items[i].nodeIdx].AvgLatencyMs < nodes[items[j].nodeIdx].AvgLatencyMs
	})

	if len(items) > MaxGamingCandidatePool {
		items = items[:MaxGamingCandidatePool]
	}
	return items
}

// QualifyGamingUDPNodesWithProber runs the dedicated 5-probe gaming UDP qualification pass
// using a caller-supplied prober (deterministic in tests, sing-box backed in production).
// It preserves all input nodes and annotates up to MaxGamingUDPNodes (30) verified
// low-jitter UDP gaming nodes (`IsGamingUDP = true`, `GamingReady = true`, `GamingRegion`).
func QualifyGamingUDPNodesWithProber(ctx context.Context, nodes []TestedNode, prober GamingNodeProbeFunc) ([]TestedNode, int) {
	if len(nodes) == 0 || prober == nil {
		return nodes, 0
	}

	udpCandidates := selectGamingUDPCandidates(nodes)
	if len(udpCandidates) == 0 {
		return nodes, 0
	}

	type qualifiedEntry struct {
		idx        int
		isPriority bool
		regionRank int
		result     GamingProbeResult
	}

	var qualified []qualifiedEntry
	for _, cand := range udpCandidates {
		if ctx.Err() != nil {
			break
		}
		samples, totalRounds := prober(ctx, nodes[cand.nodeIdx], GamingProbeRounds)
		if totalRounds <= 0 {
			totalRounds = GamingProbeRounds
		}
		res := EvaluateGamingUDPProbes(samples, totalRounds, nodes[cand.nodeIdx].CountryCode)
		if res.GamingReady {
			qualified = append(qualified, qualifiedEntry{
				idx:        cand.nodeIdx,
				isPriority: cand.isPriority,
				regionRank: cand.regionRank,
				result:     res,
			})
		}
	}

	// Rank qualified gaming UDP nodes: priority Iran gaming regions first, then lowest (avg_ping + jitter*2)
	sort.Slice(qualified, func(i, j int) bool {
		if qualified[i].isPriority != qualified[j].isPriority {
			return qualified[i].isPriority
		}
		if qualified[i].result.Score != qualified[j].result.Score {
			return qualified[i].result.Score < qualified[j].result.Score
		}
		if qualified[i].regionRank != qualified[j].regionRank {
			return qualified[i].regionRank < qualified[j].regionRank
		}
		return qualified[i].result.AvgPingMs < qualified[j].result.AvgPingMs
	})

	if len(qualified) > MaxGamingUDPNodes {
		qualified = qualified[:MaxGamingUDPNodes]
	}

	updated := make([]TestedNode, len(nodes))
	copy(updated, nodes)
	for _, q := range qualified {
		n := &updated[q.idx]
		n.AvgLatencyMs = q.result.AvgPingMs
		n.JitterMs = q.result.JitterMs
		n.PacketLossPct = q.result.PacketLossPct
		n.IsGamingUDP = true
		n.GamingReady = true
		n.GamingRegion = q.result.Region
	}

	return updated, len(qualified)
}

// QualifyGamingUDPNodes runs a dedicated 5-round sing-box latency/jitter verification pass
// over WireGuard, Hysteria2, and TUIC nodes to populate up to 30 verified low-jitter UDP gaming nodes.
func QualifyGamingUDPNodes(ctx context.Context, singboxBin string, nodes []TestedNode, opts ProbeOptions) ([]TestedNode, int) {
	if len(nodes) == 0 || strings.TrimSpace(singboxBin) == "" {
		return nodes, 0
	}
	if _, err := exec.LookPath(singboxBin); err != nil {
		return nodes, 0
	}

	items := selectGamingUDPCandidates(nodes)
	if len(items) == 0 {
		return nodes, 0
	}

	samplesByFP := probeGamingUDPSingboxBatch(ctx, singboxBin, nodes, items, opts)
	if len(samplesByFP) == 0 {
		return nodes, 0
	}

	return QualifyGamingUDPNodesWithProber(ctx, nodes, func(_ context.Context, node TestedNode, _ int) ([]int, int) {
		if s, ok := samplesByFP[node.Fingerprint]; ok {
			return s, GamingProbeRounds
		}
		return nil, GamingProbeRounds
	})
}

func probeGamingUDPSingboxBatch(
	ctx context.Context,
	singboxBin string,
	nodes []TestedNode,
	items []gamingBatchItem,
	opts ProbeOptions,
) map[string][]int {
	basePort, err := reserveBasePort(len(items))
	if err != nil {
		return nil
	}

	tmpDir, err := os.MkdirTemp("", "sentra-gaming-udp-*")
	if err != nil {
		return nil
	}
	defer os.RemoveAll(tmpDir)

	inbounds := make([]map[string]any, 0, len(items))
	outbounds := make([]map[string]any, 0, len(items)+1)
	rules := make([]map[string]any, 0, len(items))

	for i, item := range items {
		node := nodes[item.nodeIdx]
		inTag := fmt.Sprintf("g-in-%d", i)
		outTag := fmt.Sprintf("g-out-%d", i)
		port := basePort + i

		inbounds = append(inbounds, map[string]any{
			"type":        "http",
			"tag":         inTag,
			"listen":      "127.0.0.1",
			"listen_port": port,
		})

		obCopy := cloneMap(node.Outbound)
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

	cfgPath := filepath.Join(tmpDir, "gaming-batch.json")
	cfgBytes, err := json.Marshal(cfg)
	if err != nil {
		return nil
	}
	if err := os.WriteFile(cfgPath, cfgBytes, 0o600); err != nil {
		return nil
	}

	if err := exec.CommandContext(ctx, singboxBin, "check", "-c", cfgPath).Run(); err != nil {
		return nil
	}

	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	cmd := exec.CommandContext(runCtx, singboxBin, "run", "-c", cfgPath)
	if err := cmd.Start(); err != nil {
		return nil
	}
	defer func() {
		cancel()
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		_ = cmd.Wait()
	}()

	if !waitForPortReady(fmt.Sprintf("127.0.0.1:%d", basePort), 3*time.Second) {
		return nil
	}

	probeTimeoutMs := opts.ProbeTimeoutMs
	if probeTimeoutMs <= 0 || probeTimeoutMs > 2500 {
		probeTimeoutMs = 2500
	}

	type job struct {
		port int
		fp   string
	}
	jobs := make(chan job, len(items))
	for i, item := range items {
		jobs <- job{port: basePort + i, fp: nodes[item.nodeIdx].Fingerprint}
	}
	close(jobs)

	workers := opts.Workers
	if workers < 1 {
		workers = 16
	}
	if workers > len(items) {
		workers = len(items)
	}

	var (
		mu      sync.Mutex
		wg      sync.WaitGroup
		results = make(map[string][]int, len(items))
	)

	targetURL := probeTargets[0]

	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range jobs {
				if runCtx.Err() != nil {
					return
				}
				proxyURL, _ := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", j.port))
				transport := &http.Transport{
					Proxy:                 http.ProxyURL(proxyURL),
					DisableKeepAlives:     true,
					TLSHandshakeTimeout:   time.Duration(probeTimeoutMs) * time.Millisecond,
					ResponseHeaderTimeout: time.Duration(probeTimeoutMs) * time.Millisecond,
				}
				client := &http.Client{
					Transport: transport,
					Timeout:   time.Duration(probeTimeoutMs) * time.Millisecond,
				}

				samples := make([]int, 0, GamingProbeRounds)
				for round := 0; round < GamingProbeRounds; round++ {
					if runCtx.Err() != nil {
						break
					}
					if round > 0 {
						time.Sleep(time.Duration(GamingProbeSpacingMs) * time.Millisecond)
					}
					start := time.Now()
					req, err := http.NewRequestWithContext(runCtx, http.MethodGet, targetURL, nil)
					if err != nil {
						continue
					}
					resp, err := client.Do(req)
					if err != nil {
						continue
					}
					_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 256))
					_ = resp.Body.Close()
					if resp.StatusCode == http.StatusNoContent || (resp.StatusCode >= 200 && resp.StatusCode < 400) {
						elapsed := int(time.Since(start).Milliseconds())
						if elapsed < 1 {
							elapsed = 1
						}
						samples = append(samples, elapsed)
					}
				}
				transport.CloseIdleConnections()

				if len(samples) > 0 {
					mu.Lock()
					results[j.fp] = samples
					mu.Unlock()
				}
			}
		}()
	}

	wg.Wait()
	return results
}
