package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

const HarvesterRunnerID = "github-actions-node-harvester-go"

// BuildSyncPayload converts ranked TestedNodes into the exact JSON payload expected by
// cloudflare-worker/src/harvestedNodesSync.ts (`POST /api/admin/sync-harvested-nodes`).
func BuildSyncPayload(nodes []TestedNode) SyncPayload {
	items := make([]SyncNodePayload, 0, len(nodes))
	now := time.Now().UTC().Format(time.RFC3339)

	for _, n := range nodes {
		verifiedAt := n.VerifiedAt
		if verifiedAt == "" {
			verifiedAt = now
		}
		country := strings.ToUpper(strings.TrimSpace(n.CountryCode))
		if len(country) != 2 {
			country = "XX"
		}
		items = append(items, SyncNodePayload{
			FingerprintSHA256: n.Fingerprint,
			SourceID:          n.SourceID,
			CountryCode:       country,
			Protocol:          n.Protocol,
			ServerAddress:     n.Server,
			ServerPort:        n.Port,
			AvgLatencyMs:      n.AvgLatencyMs,
			JitterMs:          n.JitterMs,
			PacketLossPct:     n.PacketLossPct,
			SpeedMbps:         n.SpeedMbps,
			SpeedBonus:        n.SpeedBonus,
			QualityScore:      n.QualityScore,
			QualityTier:       n.QualityTier,
			OutboundJSON:      n.Outbound,
			RawLink:           n.RawLink,
			VerifiedAt:        verifiedAt,
		})
	}

	return SyncPayload{
		Runner:    HarvesterRunnerID,
		CheckedAt: now,
		Nodes:     items,
	}
}

// SyncHarvestedNodes posts verified top nodes to Cloudflare Worker `/api/admin/sync-harvested-nodes`.
func SyncHarvestedNodes(ctx context.Context, workerURL, secret string, nodes []TestedNode) (*SyncResponse, error) {
	base := strings.TrimRight(strings.TrimSpace(workerURL), "/")
	if base == "" {
		return nil, fmt.Errorf("missing WORKER_URL")
	}
	cleanSecret := strings.TrimSpace(secret)
	if cleanSecret == "" {
		return nil, fmt.Errorf("missing HARVESTER_SECRET")
	}

	endpoint := base + "/api/admin/sync-harvested-nodes"
	payload := BuildSyncPayload(nodes)
	bodyBytes, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("marshal sync payload: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(bodyBytes))
	if err != nil {
		return nil, fmt.Errorf("create sync request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+cleanSecret)
	req.Header.Set("X-Harvester-Secret", cleanSecret)
	req.Header.Set("User-Agent", "SentraVPN-Harvester-Go/2.0")

	client := &http.Client{Timeout: 25 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("POST %s: %w", endpoint, err)
	}
	defer resp.Body.Close()

	respBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	result := &SyncResponse{
		StatusCode: resp.StatusCode,
		RawBody:    strings.TrimSpace(string(respBytes)),
	}
	_ = json.Unmarshal(respBytes, result)

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return result, fmt.Errorf("worker sync rejected with HTTP %d: %s", resp.StatusCode, result.RawBody)
	}
	result.OK = true
	return result, nil
}

// RenderMarkdownReport builds a concise CI summary table for GITHUB_STEP_SUMMARY and artifacts.
func RenderMarkdownReport(summary PipelineSummary, topNodes []TestedNode) string {
	var b strings.Builder
	b.WriteString("## SentraVPN Go Node Harvester Report\n\n")
	b.WriteString(fmt.Sprintf("- **Runner**: `%s`\n", summary.Runner))
	b.WriteString(fmt.Sprintf("- **Checked At**: `%s`\n", summary.CheckedAt))
	b.WriteString(fmt.Sprintf("- **Duration**: `%dms`\n", summary.DurationMs))
	b.WriteString(fmt.Sprintf("- **Candidates Tested**: `%d`\n", summary.Metrics.TotalCandidates))
	b.WriteString(fmt.Sprintf("- **sing-box Verified**: `%d`\n", summary.Metrics.SingboxPassed))
	b.WriteString(fmt.Sprintf("- **TCP/TLS Fallback**: `%v` (`%d` passed)\n", summary.Metrics.FallbackTriggered, summary.Metrics.FallbackPassed))
	b.WriteString(fmt.Sprintf("- **Sanctioned Blocked**: `%d`\n", summary.Metrics.SanctionedBlocked))
	b.WriteString(fmt.Sprintf("- **Top Ranked Synced**: `%d` (synced=%v, HTTP=%d)\n\n", summary.TopNodesCount, summary.Synced, summary.SyncHTTPCode))

	if len(topNodes) > 0 {
		b.WriteString("| # | Country | Protocol | Latency | Loss | Score | Tier |\n")
		b.WriteString("|---|---------|----------|---------|------|-------|------|\n")
		limit := len(topNodes)
		if limit > 15 {
			limit = 15
		}
		for i := 0; i < limit; i++ {
			n := topNodes[i]
			b.WriteString(fmt.Sprintf("| %d | %s | `%s` | %dms | %.1f%% | %.1f | `%s` |\n",
				i+1, n.CountryCode, n.Protocol, n.AvgLatencyMs, n.PacketLossPct, n.QualityScore, n.QualityTier))
		}
	}
	return b.String()
}

func WriteReports(jsonPath, mdPath string, summary PipelineSummary, topNodes []TestedNode) {
	if jsonPath != "" {
		if data, err := json.MarshalIndent(summary, "", "  "); err == nil {
			_ = os.WriteFile(jsonPath, data, 0o644)
		}
	}
	md := RenderMarkdownReport(summary, topNodes)
	if mdPath != "" {
		_ = os.WriteFile(mdPath, []byte(md), 0o644)
	}
	if summaryPath := strings.TrimSpace(os.Getenv("GITHUB_STEP_SUMMARY")); summaryPath != "" {
		if f, err := os.OpenFile(summaryPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644); err == nil {
			_, _ = f.WriteString(md + "\n")
			_ = f.Close()
		}
	}
}
