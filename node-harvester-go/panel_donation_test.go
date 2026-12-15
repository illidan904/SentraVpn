package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestGoAES256GCMVaultAndNonDestructiveGuard(t *testing.T) {
	key := "go-unit-test-aes-256-gcm-panel-vault-key-2026!"
	creds := PanelCredentials{
		Username: "admin",
		Password: "MySecretPassword#1",
		APIKey:   "hid-api-key-999",
	}

	enc, err := EncryptPanelCredentials(creds, key)
	if err != nil {
		t.Fatalf("EncryptPanelCredentials failed: %v", err)
	}
	if !strings.HasPrefix(enc, "v1:") || strings.Contains(enc, "MySecretPassword") {
		t.Fatalf("unexpected encrypted format: %s", enc)
	}

	dec, err := DecryptPanelCredentials(enc, key)
	if err != nil {
		t.Fatalf("DecryptPanelCredentials failed: %v", err)
	}
	if dec.Username != creds.Username || dec.Password != creds.Password || dec.APIKey != creds.APIKey {
		t.Fatalf("decrypted credentials mismatch: %+v", dec)
	}

	if _, err := DecryptPanelCredentials(enc, "wrong-vault-key-should-fail-12345"); err == nil {
		t.Fatal("expected decryption failure with wrong key")
	}

	forbiddenURLs := []string{
		"https://panel.example.com/api/core/config",
		"https://panel.example.com/panel/api/inbounds/add",
		"https://panel.example.com/panel/api/inbounds/update/1",
		"https://panel.example.com/api/v2/admin/apply/",
		"https://panel.example.com/api/server/restart",
	}
	for _, raw := range forbiddenURLs {
		u, _ := url.Parse(raw)
		if err := AssertNonDestructivePanelRequest("POST", u); err == nil {
			t.Fatalf("expected non-destructive guard to reject %s", raw)
		}
	}
}

func TestGoPanelAdaptersAndUsageSync(t *testing.T) {
	ctx := context.Background()

	// Mock 3x-ui server verifying limitIp=3, totalGB=20GiB, zero destructive endpoints, and getClientTraffics
	xuiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "apply") || strings.Contains(r.URL.Path, "restart") {
			t.Fatalf("forbidden destructive endpoint called: %s", r.URL.Path)
		}
		switch {
		case r.URL.Path == "/login" && r.Method == http.MethodPost:
			http.SetCookie(w, &http.Cookie{Name: "3x-ui", Value: "session123"})
			_, _ = w.Write([]byte(`{"success":true}`))
		case r.URL.Path == "/panel/api/inbounds/list" && r.Method == http.MethodGet:
			_, _ = w.Write([]byte(`{"success":true,"obj":[{"id":5,"remark":"DE-VLESS","enable":true,"protocol":"vless","port":443}]}`))
		case r.URL.Path == "/panel/api/inbounds/addClient" && r.Method == http.MethodPost:
			var body struct {
				ID       int    `json:"id"`
				Settings string `json:"settings"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body.ID != 5 {
				t.Fatalf("expected inbound id 5, got %d", body.ID)
			}
			var settings struct {
				Clients []map[string]any `json:"clients"`
			}
			_ = json.Unmarshal([]byte(body.Settings), &settings)
			if int(settings.Clients[0]["limitIp"].(float64)) != 3 {
				t.Fatalf("expected limitIp=3, got %v", settings.Clients[0]["limitIp"])
			}
			if int64(settings.Clients[0]["totalGB"].(float64)) != 20*GiBBytes {
				t.Fatalf("expected totalGB=20GiB, got %v", settings.Clients[0]["totalGB"])
			}
			_, _ = w.Write([]byte(`{"success":true}`))
		case strings.HasPrefix(r.URL.Path, "/panel/api/inbounds/getClientTraffics/"):
			_, _ = w.Write([]byte(`{"success":true,"obj":{"up":5368709120,"down":18253611008,"total":21474836480,"expiryTime":1893456000000,"enable":true}}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer xuiSrv.Close()

	adapter, err := NewPanelAdapter(PanelTypeThreeXUI, xuiSrv.URL, PanelCredentials{Username: "admin", Password: "pw"}, xuiSrv.Client(), true)
	if err != nil {
		t.Fatalf("NewPanelAdapter failed: %v", err)
	}
	prov, err := adapter.ProvisionUser(ctx, ProvisionUserRequest{
		SentraUserID: "tg_999",
		TierSlug:     "gaming",
		TierQuotaGB:  20,
		DurationDays: 30,
		MaxDevices:   3,
	})
	if err != nil {
		t.Fatalf("ProvisionUser failed: %v", err)
	}

	usage, err := adapter.GetUserUsage(ctx, prov.RemoteID)
	if err != nil {
		t.Fatalf("GetUserUsage failed: %v", err)
	}
	if usage.TotalBytes != 5368709120+18253611008 {
		t.Fatalf("unexpected total usage: %d", usage.TotalBytes)
	}

	// Mock Turso + Upstash for SyncProvisionedAccountsUsage and verify quota_exceeded marking
	vaultKey := "sync-unit-test-panel-vault-key-2026!!"
	encCreds, _ := EncryptPanelCredentials(PanelCredentials{Username: "admin", Password: "pw"}, vaultKey)

	tursoCalls := 0
	var lastUpdateSQL string
	tursoSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tursoCalls++
		if tursoCalls == 1 {
			resp := map[string]any{
				"results": []any{
					map[string]any{
						"type": "ok",
						"response": map[string]any{
							"result": map[string]any{
								"rows": [][]map[string]any{
									{
										{"value": "1"},
										{"value": "3x-ui"},
										{"value": xuiSrv.URL},
										{"value": encCreds},
										{"value": "active"},
									},
								},
							},
						},
					},
					map[string]any{
						"type": "ok",
						"response": map[string]any{
							"result": map[string]any{
								"rows": [][]map[string]any{
									{
										{"value": "42"},
										{"value": "1"},
										{"value": "sp_go_test_token"},
										{"value": prov.RemoteID},
										{"value": "21474836480"},
										{"value": "2030-01-01T00:00:00Z"},
										{"value": "active"},
									},
								},
							},
						},
					},
				},
			}
			_ = json.NewEncoder(w).Encode(resp)
			return
		}
		var bodyBytes map[string]any
		_ = json.NewDecoder(r.Body).Decode(&bodyBytes)
		raw, _ := json.Marshal(bodyBytes)
		lastUpdateSQL = string(raw)
		_, _ = w.Write([]byte(`{"results":[{"type":"ok"}]}`))
	}))
	defer tursoSrv.Close()

	upstashSetCalled := false
	upstashSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstashSetCalled = true
		_, _ = w.Write([]byte(`{"result":"OK"}`))
	}))
	defer upstashSrv.Close()

	syncRes, err := SyncProvisionedAccountsUsage(ctx, PanelUsageSyncConfig{
		TursoURL:              tursoSrv.URL,
		TursoToken:            "test-turso-token",
		UpstashURL:            upstashSrv.URL,
		UpstashToken:          "test-upstash-token",
		VaultKey:              vaultKey,
		HTTPClient:            tursoSrv.Client(),
		AllowLoopbackForTests: true,
	})
	if err != nil {
		t.Fatalf("SyncProvisionedAccountsUsage failed: %v", err)
	}
	if syncRes.AccountsUpdated != 1 || syncRes.QuotaExceededMarked != 1 {
		t.Fatalf("expected 1 updated & 1 quota_exceeded, got %+v", syncRes)
	}
	if !strings.Contains(lastUpdateSQL, "quota_exceeded") {
		t.Fatalf("expected quota_exceeded in Turso update payload: %s", lastUpdateSQL)
	}
	if !upstashSetCalled {
		t.Fatal("expected Upstash usage cache SET to be called")
	}
}
