package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// PurgeConfig configures a full node purge across Turso, Upstash Redis, and Cloudflare Worker.
type PurgeConfig struct {
	TursoURL         string
	TursoToken       string
	UpstashURL       string
	UpstashToken     string
	WorkerURL        string
	WorkerSecret     string
	HTTPClient       *http.Client
}

// PurgeResult summarizes the outcome of a full node purge across every storage and cache tier.
type PurgeResult struct {
	Purged                bool     `json:"purged"`
	DeletedRows           int      `json:"deleted_rows"`
	TursoDeletedNodes     int      `json:"turso_deleted_nodes"`
	TursoDeletedHistory   int      `json:"turso_deleted_history"`
	UpstashKeysDeleted    int      `json:"upstash_keys_deleted"`
	WorkerPurged          bool     `json:"worker_purged"`
	WorkerDeletedRows     int      `json:"worker_deleted_rows"`
	Timestamp             string   `json:"timestamp"`
	Warnings              []string `json:"warnings,omitempty"`
}

var upstashPurgePatterns = []string{
	"cache:nodes:*",
	"cache:sub:*",
	"cache:compiled:*",
	"cache:isp:*",
	"cache:intel:*",
}

// PurgeAll deletes all node & health history rows from Turso, flushes Upstash Redis
// node/subscription cache keys, bumps cache:sub:version, and optionally invokes the
// Cloudflare Worker POST /admin/nodes/purge endpoint to clear D1, KV, L1 RAM, and Edge Cache.
func PurgeAll(ctx context.Context, cfg PurgeConfig) (*PurgeResult, error) {
	client := cfg.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 20 * time.Second}
	}

	res := &PurgeResult{
		Purged:    false,
		Timestamp: time.Now().UTC().Format(time.RFC3339),
	}

	didAny := false
	var firstErr error

	// 1. Purge Turso tables (harvested_nodes & harvester_run_history) in one parameterized transaction.
	if pipelineURL, ok := normalizeTursoPipelineURL(cfg.TursoURL); ok && strings.TrimSpace(cfg.TursoToken) != "" {
		didAny = true
		nodesDel, histDel, err := purgeTursoTables(ctx, client, pipelineURL, strings.TrimSpace(cfg.TursoToken))
		if err != nil {
			res.Warnings = append(res.Warnings, "turso: "+err.Error())
			if firstErr == nil {
				firstErr = err
			}
		} else {
			res.TursoDeletedNodes = nodesDel
			res.TursoDeletedHistory = histDel
			res.DeletedRows += nodesDel + histDel
		}
	}

	// 2. Flush Upstash Redis node/subscription keys and bump cache:sub:version.
	if strings.TrimSpace(cfg.UpstashURL) != "" && strings.TrimSpace(cfg.UpstashToken) != "" {
		didAny = true
		deletedKeys, err := flushUpstashNodeCaches(ctx, client, strings.TrimSpace(cfg.UpstashURL), strings.TrimSpace(cfg.UpstashToken))
		if err != nil {
			res.Warnings = append(res.Warnings, "upstash: "+err.Error())
			if firstErr == nil {
				firstErr = err
			}
		} else {
			res.UpstashKeysDeleted = deletedKeys
		}
	}

	// 3. Invoke Worker POST /admin/nodes/purge to clear D1 + KV + L1 RAM + Cloudflare Edge Cache.
	if strings.TrimSpace(cfg.WorkerURL) != "" && strings.TrimSpace(cfg.WorkerSecret) != "" {
		didAny = true
		wDeleted, err := callWorkerAdminPurge(ctx, client, strings.TrimSpace(cfg.WorkerURL), strings.TrimSpace(cfg.WorkerSecret))
		if err != nil {
			res.Warnings = append(res.Warnings, "worker: "+err.Error())
			if firstErr == nil {
				firstErr = err
			}
		} else {
			res.WorkerPurged = true
			res.WorkerDeletedRows = wDeleted
			// Avoid double-counting Turso rows if Worker also purged Turso.
			if res.TursoDeletedNodes == 0 && wDeleted > 0 {
				res.DeletedRows += wDeleted
			}
		}
	}

	if !didAny {
		return res, fmt.Errorf("no purge targets configured (set TURSO_DATABASE_URL+TURSO_AUTH_TOKEN, UPSTASH_REDIS_REST_URL+UPSTASH_REDIS_REST_TOKEN, or WORKER_URL+ADMIN_SECRET)")
	}

	if firstErr != nil && !res.WorkerPurged && res.TursoDeletedNodes == 0 && res.UpstashKeysDeleted == 0 {
		return res, firstErr
	}

	res.Purged = true
	return res, firstErr
}

func purgeTursoTables(ctx context.Context, client *http.Client, pipelineURL, authToken string) (int, int, error) {
	reqBody := map[string]any{
		"requests": []map[string]any{
			{"type": "execute", "stmt": map[string]any{"sql": "BEGIN"}},
			{"type": "execute", "stmt": map[string]any{"sql": "SELECT COUNT(*) FROM harvested_nodes"}},
			{"type": "execute", "stmt": map[string]any{"sql": "DELETE FROM harvested_nodes"}},
			{"type": "execute", "stmt": map[string]any{"sql": "DELETE FROM harvester_run_history"}},
			{"type": "execute", "stmt": map[string]any{"sql": "COMMIT"}},
			{"type": "close"},
		},
	}
	payload, err := json.Marshal(reqBody)
	if err != nil {
		return 0, 0, fmt.Errorf("marshal turso purge: %w", err)
	}

	reqCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, pipelineURL, bytes.NewReader(payload))
	if err != nil {
		return 0, 0, fmt.Errorf("build turso purge request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+authToken)

	resp, err := client.Do(req)
	if err != nil {
		return 0, 0, fmt.Errorf("turso purge HTTP failed: %w", err)
	}
	defer resp.Body.Close()

	respBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return 0, 0, fmt.Errorf("turso HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(respBytes)))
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
					Rows             [][]struct {
						Value any `json:"value"`
					} `json:"rows"`
				} `json:"result"`
			} `json:"response"`
		} `json:"results"`
	}
	if err := json.Unmarshal(respBytes, &parsed); err != nil {
		return 0, 0, fmt.Errorf("decode turso purge response: %w", err)
	}

	for idx, r := range parsed.Results {
		if r.Type == "error" {
			// Ignore missing harvester_run_history table (stmt index 3), fail on harvested_nodes errors.
			if idx == 3 && r.Error != nil && strings.Contains(strings.ToLower(r.Error.Message), "no such table") {
				continue
			}
			msg := "unknown hrana error"
			if r.Error != nil && r.Error.Message != "" {
				msg = r.Error.Message
			}
			return 0, 0, fmt.Errorf("turso statement %d failed: %s", idx, msg)
		}
	}

	nodesDeleted := 0
	if len(parsed.Results) > 2 {
		nodesDeleted = parsed.Results[2].Response.Result.AffectedRowCount
	}
	if nodesDeleted == 0 && len(parsed.Results) > 1 && len(parsed.Results[1].Response.Result.Rows) > 0 && len(parsed.Results[1].Response.Result.Rows[0]) > 0 {
		nodesDeleted = hranaInt(parsed.Results[1].Response.Result.Rows[0][0].Value, 0)
	}
	histDeleted := 0
	if len(parsed.Results) > 3 && parsed.Results[3].Type == "ok" {
		histDeleted = parsed.Results[3].Response.Result.AffectedRowCount
	}
	return nodesDeleted, histDeleted, nil
}

func upstashCommand(ctx context.Context, client *http.Client, baseURL, token string, cmd []any) (any, error) {
	body, err := json.Marshal(cmd)
	if err != nil {
		return nil, err
	}
	reqCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, strings.TrimRight(baseURL, "/"), bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")

	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	respBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 512*1024))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("upstash HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(respBytes)))
	}
	var parsed struct {
		Result any    `json:"result"`
		Error  string `json:"error,omitempty"`
	}
	if err := json.Unmarshal(respBytes, &parsed); err != nil {
		return nil, err
	}
	if parsed.Error != "" {
		return nil, fmt.Errorf("upstash error: %s", parsed.Error)
	}
	return parsed.Result, nil
}

func flushUpstashNodeCaches(ctx context.Context, client *http.Client, baseURL, token string) (int, error) {
	totalDeleted := 0
	for _, pattern := range upstashPurgePatterns {
		cursor := "0"
		for round := 0; round < 10; round++ {
			raw, err := upstashCommand(ctx, client, baseURL, token, []any{"SCAN", cursor, "MATCH", pattern, "COUNT", 100})
			if err != nil {
				return totalDeleted, err
			}
			pair, ok := raw.([]any)
			if !ok || len(pair) < 2 {
				break
			}
			nextCursor := strings.TrimSpace(fmt.Sprint(pair[0]))
			rawKeys, _ := pair[1].([]any)
			if len(rawKeys) > 0 {
				delCmd := make([]any, 0, len(rawKeys)+1)
				delCmd = append(delCmd, "DEL")
				for _, k := range rawKeys {
					if ks, ok := k.(string); ok && strings.TrimSpace(ks) != "" {
						delCmd = append(delCmd, ks)
					}
				}
				if len(delCmd) > 1 {
					delRes, err := upstashCommand(ctx, client, baseURL, token, delCmd)
					if err == nil {
						switch n := delRes.(type) {
						case float64:
							totalDeleted += int(n)
						case string:
							if parsedInt, convErr := strconv.Atoi(n); convErr == nil {
								totalDeleted += parsedInt
							}
						default:
							totalDeleted += len(delCmd) - 1
						}
					}
				}
			}
			cursor = nextCursor
			if cursor == "" || cursor == "0" {
				break
			}
		}
	}

	// Atomically bump subscription cache version to invalidate any in-flight readers.
	_, _ = upstashCommand(ctx, client, baseURL, token, []any{"INCR", "cache:sub:version"})
	return totalDeleted, nil
}

func callWorkerAdminPurge(ctx context.Context, client *http.Client, workerURL, secret string) (int, error) {
	endpoint := strings.TrimRight(workerURL, "/") + "/admin/nodes/purge"
	reqCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, endpoint, bytes.NewReader([]byte(`{"reason":"harvester_cli_purge_all"}`)))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+secret)
	req.Header.Set("X-Admin-Secret", secret)
	req.Header.Set("User-Agent", "SentraVPN-Harvester-Go/2.0")

	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()

	respBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 128*1024))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return 0, fmt.Errorf("worker purge HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(respBytes)))
	}
	var parsed struct {
		Purged      bool `json:"purged"`
		DeletedRows int  `json:"deleted_rows"`
	}
	if err := json.Unmarshal(respBytes, &parsed); err != nil {
		return 0, err
	}
	if !parsed.Purged {
		return 0, fmt.Errorf("worker returned purged=false")
	}
	return parsed.DeletedRows, nil
}
