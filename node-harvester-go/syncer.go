package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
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
		srcType := n.SourceType
		if srcType == "" {
			if n.SourceChannel != "" {
				srcType = "telegram"
			} else {
				srcType = "feed"
			}
		}
		items = append(items, SyncNodePayload{
			FingerprintSHA256: n.Fingerprint,
			SourceID:          n.SourceID,
			SourceType:        srcType,
			SourceChannel:     n.SourceChannel,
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
			OutboundJSON:      SanitizeOutbound(n.Outbound),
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
		b.WriteString("| # | Country | Protocol | Source | Latency | Loss | Score | Tier |\n")
		b.WriteString("|---|---------|----------|--------|---------|------|-------|------|\n")
		limit := len(topNodes)
		if limit > 15 {
			limit = 15
		}
		for i := 0; i < limit; i++ {
			n := topNodes[i]
			srcLabel := n.SourceID
			if n.SourceChannel != "" {
				srcLabel = "@" + n.SourceChannel
			}
			b.WriteString(fmt.Sprintf("| %d | %s | `%s` | `%s` | %dms | %.1f%% | %.1f | `%s` |\n",
				i+1, n.CountryCode, n.Protocol, srcLabel, n.AvgLatencyMs, n.PacketLossPct, n.QualityScore, n.QualityTier))
		}
	}
	return b.String()
}

// FetchRemoteTelegramChannels loads dynamic Telegram channel configs from Turso HTTP /v2/pipeline
// (if TURSO_DATABASE_URL + TURSO_AUTH_TOKEN are set) or Worker GET /api/admin/telegram-sources.
func FetchRemoteTelegramChannels(ctx context.Context, workerURL, harvesterSecret, tursoURL, tursoToken string) []TelegramChannelConfig {
	if channels, ok := fetchTelegramChannelsFromTurso(ctx, tursoURL, tursoToken); ok {
		return channels
	}
	base := strings.TrimRight(strings.TrimSpace(workerURL), "/")
	secret := strings.TrimSpace(harvesterSecret)
	if base == "" || secret == "" {
		return nil
	}

	reqCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, base+"/api/admin/telegram-sources?all=1", nil)
	if err != nil {
		return nil
	}
	req.Header.Set("Authorization", "Bearer "+secret)
	req.Header.Set("X-Harvester-Secret", secret)
	req.Header.Set("User-Agent", "SentraVPN-Harvester-Go/2.0")

	resp, err := (&http.Client{Timeout: 10 * time.Second}).Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil
	}

	var parsed struct {
		OK       bool                    `json:"ok"`
		Channels []TelegramChannelConfig `json:"channels"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 256*1024)).Decode(&parsed); err != nil || !parsed.OK {
		return nil
	}
	return parsed.Channels
}

func fetchTelegramChannelsFromTurso(ctx context.Context, rawURL, authToken string) ([]TelegramChannelConfig, bool) {
	u := strings.TrimSpace(rawURL)
	tok := strings.TrimSpace(authToken)
	if u == "" || tok == "" {
		return nil, false
	}
	if strings.HasPrefix(strings.ToLower(u), "libsql://") {
		u = "https://" + u[len("libsql://"):]
	}
	u = strings.TrimRight(u, "/") + "/v2/pipeline"

	reqBody := map[string]any{
		"requests": []map[string]any{
			{
				"type": "execute",
				"stmt": map[string]any{
					"sql": "SELECT username, display_name, enabled, priority, max_nodes FROM telegram_sources ORDER BY priority ASC, username ASC",
				},
			},
			{"type": "close"},
		},
	}
	payload, err := json.Marshal(reqBody)
	if err != nil {
		return nil, false
	}

	reqCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, u, bytes.NewReader(payload))
	if err != nil {
		return nil, false
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+tok)

	resp, err := (&http.Client{Timeout: 8 * time.Second}).Do(req)
	if err != nil {
		return nil, false
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, false
	}

	var hrana struct {
		Results []struct {
			Type     string `json:"type"`
			Response struct {
				Result struct {
					Rows [][]struct {
						Type  string `json:"type"`
						Value any    `json:"value"`
					} `json:"rows"`
				} `json:"result"`
			} `json:"response"`
		} `json:"results"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 256*1024)).Decode(&hrana); err != nil {
		return nil, false
	}
	if len(hrana.Results) == 0 || hrana.Results[0].Type != "ok" {
		return nil, false
	}

	rows := hrana.Results[0].Response.Result.Rows
	out := make([]TelegramChannelConfig, 0, len(rows))
	for _, row := range rows {
		if len(row) < 5 {
			continue
		}
		username := hranaString(row[0].Value)
		if username == "" {
			continue
		}
		displayName := hranaString(row[1].Value)
		enabled := hranaInt(row[2].Value, 1) == 1
		priority := hranaInt(row[3].Value, 1)
		maxNodes := hranaInt(row[4].Value, 150)
		out = append(out, TelegramChannelConfig{
			Username:    username,
			Name:        displayName,
			DisplayName: displayName,
			Enabled:     enabled,
			Priority:    priority,
			MaxNodes:    maxNodes,
		})
	}
	return out, true
}

func hranaString(v any) string {
	if s, ok := v.(string); ok {
		return strings.TrimSpace(s)
	}
	return ""
}

func hranaInt(v any, fallback int) int {
	switch t := v.(type) {
	case float64:
		return int(t)
	case string:
		if n, err := strconv.Atoi(strings.TrimSpace(t)); err == nil {
			return n
		}
	}
	return fallback
}

// ReportTelegramSourceStats sends best-effort scrape telemetry for Telegram channels to Worker.
func ReportTelegramSourceStats(ctx context.Context, workerURL, secret string, stats []SourceStat, checkedAt string) {
	base := strings.TrimRight(strings.TrimSpace(workerURL), "/")
	cleanSecret := strings.TrimSpace(secret)
	if base == "" || cleanSecret == "" {
		return
	}

	type channelUpdate struct {
		Username         string `json:"username"`
		Enabled          bool   `json:"enabled"`
		LastScrapedAt    string `json:"last_scraped_at"`
		LastStatus       string `json:"last_status"`
		LastFetchedCount int    `json:"last_fetched_count"`
	}
	var updates []channelUpdate
	for _, st := range stats {
		if st.SourceType != "telegram" || st.SourceChannel == "" {
			continue
		}
		statusLabel := st.Status
		if st.Error != "" {
			statusLabel = st.Status + ": " + st.Error
		}
		if len(statusLabel) > 120 {
			statusLabel = statusLabel[:120]
		}
		updates = append(updates, channelUpdate{
			Username:         st.SourceChannel,
			Enabled:          true,
			LastScrapedAt:    checkedAt,
			LastStatus:       statusLabel,
			LastFetchedCount: st.Fetched,
		})
	}
	if len(updates) == 0 {
		return
	}

	body, err := json.Marshal(map[string]any{"channels": updates})
	if err != nil {
		return
	}
	reqCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, base+"/api/admin/telegram-sources", bytes.NewReader(body))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+cleanSecret)
	req.Header.Set("X-Harvester-Secret", cleanSecret)
	resp, err := (&http.Client{Timeout: 8 * time.Second}).Do(req)
	if err == nil {
		_ = resp.Body.Close()
	}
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
