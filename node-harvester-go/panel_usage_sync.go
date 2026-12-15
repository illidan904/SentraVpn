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
	"sync"
	"time"
)

type PanelUsageSyncConfig struct {
	TursoURL              string
	TursoToken            string
	UpstashURL            string
	UpstashToken          string
	VaultKey              string
	HTTPClient            *http.Client
	AllowLoopbackForTests bool
}

type PanelUsageSyncResult struct {
	PanelsPolled      int      `json:"panels_polled"`
	AccountsPolled    int      `json:"accounts_polled"`
	AccountsUpdated   int      `json:"accounts_updated"`
	QuotaExceededMarked int    `json:"quota_exceeded_marked"`
	FailedAccounts    int      `json:"failed_accounts"`
	Timestamp         string   `json:"timestamp"`
	Warnings          []string `json:"warnings,omitempty"`
}

type tursoDonatedPanelRecord struct {
	ID                   int64
	PanelType            PanelType
	BaseURL              string
	EncryptedCredentials string
	Status               string
}

type tursoProvisionedAccountRecord struct {
	ID                   int64
	PanelID              int64
	SubToken             string
	RemoteUsernameOrUUID string
	QuotaBytes           int64
	ExpireAt             string
	Status               string
}

// SyncProvisionedAccountsUsage polls real byte counters directly from each active
// donated panel for all active provisioned_accounts, persists updates to Turso,
// marks quota_exceeded accounts, and caches fresh snapshots in Upstash Redis.
func SyncProvisionedAccountsUsage(ctx context.Context, cfg PanelUsageSyncConfig) (*PanelUsageSyncResult, error) {
	client := cfg.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 15 * time.Second}
	}

	res := &PanelUsageSyncResult{
		Timestamp: time.Now().UTC().Format(time.RFC3339),
	}

	pipelineURL, ok := normalizeTursoPipelineURL(cfg.TursoURL)
	if !ok || strings.TrimSpace(cfg.TursoToken) == "" {
		return res, fmt.Errorf("TURSO_DATABASE_URL and TURSO_AUTH_TOKEN are required for panel usage sync")
	}
	if len(strings.TrimSpace(cfg.VaultKey)) < 16 {
		return res, fmt.Errorf("PANEL_VAULT_KEY is required for panel usage sync")
	}

	panels, accounts, err := fetchActivePanelsAndAccountsFromTurso(ctx, client, pipelineURL, strings.TrimSpace(cfg.TursoToken))
	if err != nil {
		return res, err
	}

	panelMap := make(map[int64]tursoDonatedPanelRecord, len(panels))
	for _, p := range panels {
		panelMap[p.ID] = p
	}
	res.PanelsPolled = len(panels)

	type syncUpdate struct {
		accountID int64
		subToken  string
		upBytes   int64
		downBytes int64
		quota     int64
		status    string
		expireAt  string
	}

	var (
		mu      sync.Mutex
		wg      sync.WaitGroup
		sem     = make(chan struct{}, 8)
		updates []syncUpdate
	)

	// Cache initialized adapters per panel to avoid repeated logins
	adapterMu := sync.Mutex{}
	adapters := map[int64]PanelAdapter{}
	getAdapter := func(p tursoDonatedPanelRecord) (PanelAdapter, error) {
		adapterMu.Lock()
		defer adapterMu.Unlock()
		if existing, ok := adapters[p.ID]; ok {
			return existing, nil
		}
		creds, err := DecryptPanelCredentials(p.EncryptedCredentials, cfg.VaultKey)
		if err != nil {
			return nil, err
		}
		adapter, err := NewPanelAdapter(p.PanelType, p.BaseURL, creds, client, cfg.AllowLoopbackForTests)
		if err != nil {
			return nil, err
		}
		if err := adapter.Authenticate(ctx); err != nil {
			return nil, err
		}
		adapters[p.ID] = adapter
		return adapter, nil
	}

	now := time.Now().UTC()
	for _, acc := range accounts {
		panel, exists := panelMap[acc.PanelID]
		if !exists {
			continue
		}
		res.AccountsPolled++
		wg.Add(1)
		sem <- struct{}{}
		go func(a tursoProvisionedAccountRecord, p tursoDonatedPanelRecord) {
			defer wg.Done()
			defer func() { <-sem }()

			adapter, err := getAdapter(p)
			if err != nil {
				mu.Lock()
				res.FailedAccounts++
				res.Warnings = append(res.Warnings, fmt.Sprintf("panel %d auth failed", p.ID))
				mu.Unlock()
				return
			}

			usage, err := adapter.GetUserUsage(ctx, a.RemoteUsernameOrUUID)
			if err != nil {
				mu.Lock()
				res.FailedAccounts++
				res.Warnings = append(res.Warnings, fmt.Sprintf("account %d usage poll failed", a.ID))
				mu.Unlock()
				return
			}

			nextStatus := a.Status
			total := usage.UploadBytes + usage.DownloadBytes
			expAt := a.ExpireAt
			if usage.ExpireAt != "" {
				expAt = usage.ExpireAt
			}
			if a.QuotaBytes > 0 && total >= a.QuotaBytes {
				nextStatus = "quota_exceeded"
			} else if parsedExp, err := time.Parse(time.RFC3339, expAt); err == nil && !parsedExp.After(now) {
				nextStatus = "expired"
			} else if !usage.Active {
				nextStatus = "revoked"
			}

			mu.Lock()
			if nextStatus == "quota_exceeded" {
				res.QuotaExceededMarked++
			}
			updates = append(updates, syncUpdate{
				accountID: a.ID,
				subToken:  a.SubToken,
				upBytes:   usage.UploadBytes,
				downBytes: usage.DownloadBytes,
				quota:     a.QuotaBytes,
				status:    nextStatus,
				expireAt:  expAt,
			})
			mu.Unlock()
		}(acc, panel)
	}
	wg.Wait()

	if len(updates) == 0 {
		return res, nil
	}

	// Batch persist all usage updates to Turso in a single parameterized pipeline request
	syncedAt := time.Now().UTC().Format(time.RFC3339)
	requests := make([]map[string]any, 0, len(updates)+3)
	requests = append(requests, map[string]any{"type": "execute", "stmt": map[string]any{"sql": "BEGIN"}})
	for _, u := range updates {
		requests = append(requests, map[string]any{
			"type": "execute",
			"stmt": map[string]any{
				"sql": "UPDATE provisioned_accounts SET used_upload_bytes = ?, used_download_bytes = ?, status = ?, expire_at = ?, last_synced_at = ? WHERE id = ?",
				"args": []map[string]any{
					{"type": "integer", "value": strconv.FormatInt(u.upBytes, 10)},
					{"type": "integer", "value": strconv.FormatInt(u.downBytes, 10)},
					{"type": "text", "value": u.status},
					{"type": "text", "value": u.expireAt},
					{"type": "text", "value": syncedAt},
					{"type": "integer", "value": strconv.FormatInt(u.accountID, 10)},
				},
			},
		})
	}
	requests = append(requests,
		map[string]any{"type": "execute", "stmt": map[string]any{"sql": "COMMIT"}},
		map[string]any{"type": "close"},
	)

	payload, _ := json.Marshal(map[string]any{"requests": requests})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, pipelineURL, bytes.NewReader(payload))
	if err != nil {
		return res, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(cfg.TursoToken))
	resp, err := client.Do(req)
	if err != nil {
		return res, fmt.Errorf("turso usage update failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return res, fmt.Errorf("turso usage update HTTP %d", resp.StatusCode)
	}
	res.AccountsUpdated = len(updates)

	// Push fresh usage snapshots to Upstash Redis when configured
	if strings.TrimSpace(cfg.UpstashURL) != "" && strings.TrimSpace(cfg.UpstashToken) != "" {
		for _, u := range updates {
			snapBytes, _ := json.Marshal(map[string]any{
				"used_upload_bytes":   u.upBytes,
				"used_download_bytes": u.downBytes,
				"quota_bytes":         u.quota,
				"status":              u.status,
				"expire_at":           u.expireAt,
				"last_synced_at":      syncedAt,
			})
			_, _ = upstashCommand(ctx, client, strings.TrimSpace(cfg.UpstashURL), strings.TrimSpace(cfg.UpstashToken), []any{
				"SET", "cache:prov:usage:" + u.subToken, string(snapBytes), "EX", 300,
			})
		}
	}

	return res, nil
}

func fetchActivePanelsAndAccountsFromTurso(
	ctx context.Context,
	client *http.Client,
	pipelineURL, authToken string,
) ([]tursoDonatedPanelRecord, []tursoProvisionedAccountRecord, error) {
	reqBody := map[string]any{
		"requests": []map[string]any{
			{
				"type": "execute",
				"stmt": map[string]any{
					"sql": "SELECT id, panel_type, base_url, encrypted_credentials, status FROM donated_panels WHERE status = 'active'",
				},
			},
			{
				"type": "execute",
				"stmt": map[string]any{
					"sql": "SELECT id, panel_id, sub_token, remote_username_or_uuid, quota_bytes, expire_at, status FROM provisioned_accounts WHERE status = 'active'",
				},
			},
			{"type": "close"},
		},
	}
	payload, _ := json.Marshal(reqBody)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, pipelineURL, bytes.NewReader(payload))
	if err != nil {
		return nil, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+authToken)
	resp, err := client.Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4*1024*1024))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, nil, fmt.Errorf("turso fetch panels/accounts HTTP %d", resp.StatusCode)
	}

	var parsed struct {
		Results []struct {
			Type     string `json:"type"`
			Response struct {
				Result struct {
					Rows [][]struct {
						Value any `json:"value"`
					} `json:"rows"`
				} `json:"result"`
			} `json:"response"`
		} `json:"results"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return nil, nil, err
	}

	var panels []tursoDonatedPanelRecord
	if len(parsed.Results) > 0 && parsed.Results[0].Type == "ok" {
		for _, r := range parsed.Results[0].Response.Result.Rows {
			if len(r) < 5 {
				continue
			}
			panels = append(panels, tursoDonatedPanelRecord{
				ID:                   int64(hranaInt(r[0].Value, 0)),
				PanelType:            PanelType(strings.TrimSpace(fmt.Sprint(r[1].Value))),
				BaseURL:              strings.TrimSpace(fmt.Sprint(r[2].Value)),
				EncryptedCredentials: strings.TrimSpace(fmt.Sprint(r[3].Value)),
				Status:               strings.TrimSpace(fmt.Sprint(r[4].Value)),
			})
		}
	}

	var accounts []tursoProvisionedAccountRecord
	if len(parsed.Results) > 1 && parsed.Results[1].Type == "ok" {
		for _, r := range parsed.Results[1].Response.Result.Rows {
			if len(r) < 7 {
				continue
			}
			accounts = append(accounts, tursoProvisionedAccountRecord{
				ID:                   int64(hranaInt(r[0].Value, 0)),
				PanelID:              int64(hranaInt(r[1].Value, 0)),
				SubToken:             strings.TrimSpace(fmt.Sprint(r[2].Value)),
				RemoteUsernameOrUUID: strings.TrimSpace(fmt.Sprint(r[3].Value)),
				QuotaBytes:           int64(hranaInt(r[4].Value, 0)),
				ExpireAt:             strings.TrimSpace(fmt.Sprint(r[5].Value)),
				Status:               strings.TrimSpace(fmt.Sprint(r[6].Value)),
			})
		}
	}

	return panels, accounts, nil
}
