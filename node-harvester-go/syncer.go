package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	HarvesterRunnerID      = "github-actions-node-harvester-go"
	TursoBatchChunkSize    = 20
	TursoStalePruneHours   = 48
	MaxStaticSnapshotNodes = 50
)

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
		sanitized := SanitizeOutbound(n.Outbound)
		rawLink := strings.TrimSpace(n.RawLink)
		if rawLink == "" {
			rawLink = BuildCanonicalRawLinkFromOutbound(sanitized, fmt.Sprintf("Sentra-%s-%s", country, strings.ToUpper(n.Protocol)))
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
			OutboundJSON:      sanitized,
			RawLink:           rawLink,
			VerifiedAt:        verifiedAt,
			IsGamingUDP:       n.IsGamingUDP,
			GamingRegion:      n.GamingRegion,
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

func normalizeTursoPipelineURL(rawURL string) (string, bool) {
	u := strings.TrimSpace(rawURL)
	if u == "" {
		return "", false
	}
	if strings.HasPrefix(strings.ToLower(u), "libsql://") {
		u = "https://" + u[len("libsql://"):]
	}
	if !strings.HasPrefix(strings.ToLower(u), "https://") && !strings.HasPrefix(strings.ToLower(u), "http://") {
		return "", false
	}
	return strings.TrimRight(u, "/") + "/v2/pipeline", true
}

func hranaArg(v any) map[string]any {
	switch t := v.(type) {
	case nil:
		return map[string]any{"type": "null"}
	case string:
		return map[string]any{"type": "text", "value": t}
	case int:
		return map[string]any{"type": "integer", "value": strconv.Itoa(t)}
	case int64:
		return map[string]any{"type": "integer", "value": strconv.FormatInt(t, 10)}
	case float64:
		if math.IsNaN(t) || math.IsInf(t, 0) {
			return map[string]any{"type": "float", "value": 0.0}
		}
		return map[string]any{"type": "float", "value": t}
	default:
		return map[string]any{"type": "text", "value": fmt.Sprint(t)}
	}
}

// BuildTursoBatchPipelineRequest constructs a single Hrana /v2/pipeline HTTP payload
// wrapping chunked multi-row upserts (20 rows/stmt) and >48h stale deletion in BEGIN...COMMIT.
func BuildTursoBatchPipelineRequest(nodes []TestedNode, checkedAt, staleCutoffISO string) (map[string]any, int) {
	requests := make([]map[string]any, 0, (len(nodes)/TursoBatchChunkSize)+5)
	requests = append(requests, map[string]any{
		"type": "execute",
		"stmt": map[string]any{"sql": "BEGIN"},
	})

	chunks := 0
	for start := 0; start < len(nodes); start += TursoBatchChunkSize {
		end := start + TursoBatchChunkSize
		if end > len(nodes) {
			end = len(nodes)
		}
		chunk := nodes[start:end]
		if len(chunk) == 0 {
			continue
		}
		chunks++

		placeholders := make([]string, 0, len(chunk))
		args := make([]map[string]any, 0, len(chunk)*25)
		for i, n := range chunk {
			country := strings.ToUpper(strings.TrimSpace(n.CountryCode))
			if len(country) != 2 {
				country = "XX"
			}
			sanitized := SanitizeOutbound(n.Outbound)
			cfgBytes, _ := json.Marshal(sanitized)
			cfgJSON := string(cfgBytes)
			if cfgJSON == "" || cfgJSON == "null" {
				cfgJSON = "{}"
			}
			tag := fmt.Sprintf("hv-%s-%s-%d", strings.ToLower(country), strings.ToLower(n.Protocol), start+i+1)
			displayName := fmt.Sprintf("Sentra | %s %s (%dms)", country, strings.ToUpper(n.Protocol), n.AvgLatencyMs)
			srcType := strings.TrimSpace(n.SourceType)
			if srcType == "" {
				if n.SourceChannel != "" {
					srcType = "telegram"
				} else {
					srcType = "feed"
				}
			}
			verifiedAt := strings.TrimSpace(n.VerifiedAt)
			if verifiedAt == "" {
				verifiedAt = checkedAt
			}
			var rawLink any
			if trimmed := strings.TrimSpace(n.RawLink); trimmed != "" {
				rawLink = trimmed
			} else if built := BuildCanonicalRawLinkFromOutbound(sanitized, displayName); built != "" {
				rawLink = built
			}
			var srcID any
			if strings.TrimSpace(n.SourceID) != "" {
				srcID = strings.TrimSpace(n.SourceID)
			}
			var srcChannel any
			if strings.TrimSpace(n.SourceChannel) != "" {
				srcChannel = strings.TrimSpace(n.SourceChannel)
			}
			qualityInt := int(math.Round(n.QualityScore))
			if qualityInt < 0 {
				qualityInt = 0
			} else if qualityInt > 100 {
				qualityInt = 100
			}
			speedScore := int(math.Round(math.Min(100, math.Max(0, n.SpeedMbps*5))))
			if speedScore == 0 {
				speedScore = 50
			}

			allowGaming := 0
			if n.IsGamingUDP {
				allowGaming = 1
			}

			placeholders = append(placeholders, `(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'active', 1, 0, 1, 1, ?, 0, ?, ?, ?)`)
			rowVals := []any{
				n.Fingerprint,
				tag,
				displayName,
				displayName,
				n.Protocol,
				n.Server,
				n.Port,
				cfgJSON,
				cfgJSON,
				rawLink,
				country,
				country,
				srcID,
				srcType,
				srcChannel,
				n.AvgLatencyMs,
				n.AvgLatencyMs,
				n.JitterMs,
				n.SpeedMbps,
				speedScore,
				qualityInt,
				qualityInt,
				allowGaming,
				verifiedAt,
				verifiedAt,
				checkedAt,
			}
			for _, rv := range rowVals {
				args = append(args, hranaArg(rv))
			}
		}

		sql := fmt.Sprintf(`INSERT INTO harvested_nodes (
			fingerprint_sha256, tag, label, display_name, protocol,
			server_address, server_port, config_json, compiled_outbound_json,
			raw_link, country_code, country_name, source_id, source_type, source_channel,
			latency_ms, avg_latency_ms, jitter_ms, speed_mbps, speed_score,
			quality_score, health_score,
			status, consecutive_passes, consecutive_failures,
			allow_web, allow_download, allow_gaming, allow_static_ip,
			last_verified_at, last_online_at, last_checked_at
		) VALUES %s
		ON CONFLICT(fingerprint_sha256) DO UPDATE SET
			tag = excluded.tag,
			label = excluded.label,
			display_name = excluded.display_name,
			config_json = excluded.config_json,
			compiled_outbound_json = excluded.compiled_outbound_json,
			raw_link = COALESCE(excluded.raw_link, harvested_nodes.raw_link),
			source_id = COALESCE(excluded.source_id, harvested_nodes.source_id),
			source_type = COALESCE(excluded.source_type, harvested_nodes.source_type),
			source_channel = COALESCE(excluded.source_channel, harvested_nodes.source_channel),
			latency_ms = excluded.latency_ms,
			avg_latency_ms = excluded.avg_latency_ms,
			jitter_ms = excluded.jitter_ms,
			speed_mbps = excluded.speed_mbps,
			speed_score = excluded.speed_score,
			quality_score = excluded.quality_score,
			health_score = excluded.health_score,
			allow_gaming = excluded.allow_gaming,
			status = 'active',
			consecutive_passes = harvested_nodes.consecutive_passes + 1,
			consecutive_failures = 0,
			last_verified_at = excluded.last_verified_at,
			last_online_at = excluded.last_online_at,
			last_checked_at = excluded.last_checked_at,
			offline_since = NULL,
			updated_at = CURRENT_TIMESTAMP`, strings.Join(placeholders, ", "))

		requests = append(requests, map[string]any{
			"type": "execute",
			"stmt": map[string]any{
				"sql":  sql,
				"args": args,
			},
		})
	}

	// Hard-prune nodes older than 48 hours to keep Turso storage compact and free-tier safe.
	requests = append(requests, map[string]any{
		"type": "execute",
		"stmt": map[string]any{
			"sql":  "DELETE FROM harvested_nodes WHERE COALESCE(last_verified_at, last_checked_at, updated_at) < ?",
			"args": []map[string]any{hranaArg(staleCutoffISO)},
		},
	})
	requests = append(requests, map[string]any{
		"type": "execute",
		"stmt": map[string]any{"sql": "COMMIT"},
	})
	requests = append(requests, map[string]any{"type": "close"})

	return map[string]any{"requests": requests}, chunks
}

// SyncNodesToTursoBatched writes all verified nodes and prunes >48h stale nodes in a single
// Turso Hrana /v2/pipeline transaction to minimize round-trips and stay within free-tier limits.
func SyncNodesToTursoBatched(ctx context.Context, rawURL, authToken string, nodes []TestedNode, checkedAt string) TursoSyncResult {
	pipelineURL, ok := normalizeTursoPipelineURL(rawURL)
	tok := strings.TrimSpace(authToken)
	if !ok || tok == "" {
		return TursoSyncResult{OK: false, Error: "missing Turso credentials"}
	}

	baseTime, err := time.Parse(time.RFC3339, strings.TrimSpace(checkedAt))
	if err != nil {
		baseTime = time.Now().UTC()
		checkedAt = baseTime.Format(time.RFC3339)
	}
	staleCutoffISO := baseTime.Add(-TursoStalePruneHours * time.Hour).Format(time.RFC3339)
	reqBody, chunkCount := BuildTursoBatchPipelineRequest(nodes, checkedAt, staleCutoffISO)
	payload, err := json.Marshal(reqBody)
	if err != nil {
		return TursoSyncResult{OK: false, Error: fmt.Sprintf("marshal turso batch: %v", err)}
	}

	reqCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, pipelineURL, bytes.NewReader(payload))
	if err != nil {
		return TursoSyncResult{OK: false, Error: fmt.Sprintf("create turso request: %v", err)}
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+tok)

	resp, err := (&http.Client{Timeout: 20 * time.Second}).Do(req)
	if err != nil {
		return TursoSyncResult{OK: false, Error: fmt.Sprintf("turso pipeline request failed: %v", err)}
	}
	defer resp.Body.Close()

	res := TursoSyncResult{
		BatchedChunks:  chunkCount,
		UpsertedCount:  len(nodes),
		HTTPStatusCode: resp.StatusCode,
	}
	respBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 512*1024))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		res.Error = fmt.Sprintf("turso HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(respBytes)))
		return res
	}

	var parsed struct {
		Results []struct {
			Type  string `json:"type"`
			Error *struct {
				Message string `json:"message"`
			} `json:"error,omitempty"`
			Response struct {
				Result struct {
					AffectedRowCount int `json:"affected_row_count"`
				} `json:"result"`
			} `json:"response"`
		} `json:"results"`
	}
	if err := json.Unmarshal(respBytes, &parsed); err != nil {
		res.Error = fmt.Sprintf("decode turso response: %v", err)
		return res
	}

	for _, r := range parsed.Results {
		if r.Type == "error" {
			msg := "unknown hrana error"
			if r.Error != nil && r.Error.Message != "" {
				msg = r.Error.Message
			}
			res.Error = msg
			return res
		}
	}

	// DELETE statement is positioned right after BEGIN + chunkCount INSERTs.
	deleteIdx := 1 + chunkCount
	if deleteIdx < len(parsed.Results) {
		res.StaleDeleted = parsed.Results[deleteIdx].Response.Result.AffectedRowCount
	}
	res.OK = true
	return res
}

// SelectDiverseSnapshotNodes picks up to maxNodes lowest-latency healthy nodes balanced across countries.
func SelectDiverseSnapshotNodes(nodes []TestedNode, maxNodes int) []TestedNode {
	if maxNodes <= 0 {
		maxNodes = MaxStaticSnapshotNodes
	}
	if len(nodes) == 0 {
		return nil
	}

	sorted := make([]TestedNode, len(nodes))
	copy(sorted, nodes)
	sort.SliceStable(sorted, func(i, j int) bool {
		if sorted[i].AvgLatencyMs != sorted[j].AvgLatencyMs {
			return sorted[i].AvgLatencyMs < sorted[j].AvgLatencyMs
		}
		return sorted[i].QualityScore > sorted[j].QualityScore
	})

	buckets := make(map[string][]TestedNode)
	countryOrder := make([]string, 0)
	for _, n := range sorted {
		cc := strings.ToUpper(strings.TrimSpace(n.CountryCode))
		if len(cc) != 2 {
			cc = "XX"
		}
		if _, exists := buckets[cc]; !exists {
			countryOrder = append(countryOrder, cc)
		}
		buckets[cc] = append(buckets[cc], n)
	}

	selected := make([]TestedNode, 0, maxNodes)
	for round := 0; len(selected) < maxNodes; round++ {
		added := false
		for _, cc := range countryOrder {
			if len(selected) >= maxNodes {
				break
			}
			list := buckets[cc]
			if round < len(list) {
				selected = append(selected, list[round])
				added = true
			}
		}
		if !added {
			break
		}
	}
	return selected
}

// BuildStaticNodesSnapshot constructs a sanitized fallback nodes-snapshot.json payload capped at maxNodes.
func BuildStaticNodesSnapshot(nodes []TestedNode, checkedAt string, maxNodes int) StaticNodesSnapshot {
	if strings.TrimSpace(checkedAt) == "" {
		checkedAt = time.Now().UTC().Format(time.RFC3339)
	}
	diverse := SelectDiverseSnapshotNodes(nodes, maxNodes)
	entries := make([]SnapshotNodeEntry, 0, len(diverse))
	for i, n := range diverse {
		cc := strings.ToUpper(strings.TrimSpace(n.CountryCode))
		if len(cc) != 2 {
			cc = "XX"
		}
		verifiedAt := strings.TrimSpace(n.VerifiedAt)
		if verifiedAt == "" {
			verifiedAt = checkedAt
		}
		shortFP := n.Fingerprint
		if len(shortFP) > 12 {
			shortFP = shortFP[:12]
		}
		id := fmt.Sprintf("snap_%s_%d", shortFP, i+1)
		tag := fmt.Sprintf("snap-%s-%s-%d", strings.ToLower(cc), strings.ToLower(n.Protocol), i+1)
		entries = append(entries, SnapshotNodeEntry{
			ID:            id,
			Name:          fmt.Sprintf("Sentra | %s #%d", cc, i+1),
			Tag:           tag,
			Protocol:      strings.ToLower(strings.TrimSpace(n.Protocol)),
			CountryCode:   cc,
			ServerAddress: n.Server,
			ServerPort:    n.Port,
			LatencyMs:     n.AvgLatencyMs,
			JitterMs:      n.JitterMs,
			QualityScore:  n.QualityScore,
			QualityTier:   n.QualityTier,
			IsOnline:      true,
			VerifiedAt:    verifiedAt,
			OutboundJSON:  SanitizeOutbound(n.Outbound),
		})
	}
	return StaticNodesSnapshot{
		SchemaVersion: 1,
		Runner:        HarvesterRunnerID,
		UpdatedAt:     checkedAt,
		TotalNodes:    len(entries),
		Nodes:         entries,
	}
}

// WriteStaticNodesSnapshot persists a formatted StaticNodesSnapshot JSON file to disk.
func WriteStaticNodesSnapshot(outPath string, snapshot StaticNodesSnapshot) error {
	cleanPath := strings.TrimSpace(outPath)
	if cleanPath == "" {
		return nil
	}
	data, err := json.MarshalIndent(snapshot, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal static snapshot: %w", err)
	}
	return os.WriteFile(cleanPath, data, 0o644)
}
