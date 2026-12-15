package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

const GiBBytes int64 = 1073741824

type PanelType string

const (
	PanelTypePasarGuard PanelType = "pasarguard"
	PanelTypeThreeXUI   PanelType = "3x-ui"
	PanelTypeMarzban    PanelType = "marzban"
	PanelTypeHiddify    PanelType = "hiddify"
)

type PanelInboundSummary struct {
	ID       string `json:"id"`
	Tag      string `json:"tag"`
	Protocol string `json:"protocol"`
	Port     int    `json:"port,omitempty"`
	Enabled  bool   `json:"enabled"`
}

type PanelUserUsage struct {
	UploadBytes   int64  `json:"upload_bytes"`
	DownloadBytes int64  `json:"download_bytes"`
	TotalBytes    int64  `json:"total_bytes"`
	ExpireAt      string `json:"expire_at,omitempty"`
	Active        bool   `json:"active"`
}

type ProvisionUserRequest struct {
	SentraUserID string
	TierSlug     string
	TierQuotaGB  float64
	DurationDays int
	MaxDevices   int
}

type ProvisionedRemoteUser struct {
	RemoteID     string
	RemoteSubURL string
	ExpireAt     string
	QuotaBytes   int64
	MaxDevices   int
}

// PanelAdapter defines the strictly non-destructive interface for all 4 supported VPN panels.
type PanelAdapter interface {
	PanelType() PanelType
	Authenticate(ctx context.Context) error
	ListExistingInbounds(ctx context.Context) ([]PanelInboundSummary, error)
	ProvisionUser(ctx context.Context, req ProvisionUserRequest) (*ProvisionedRemoteUser, error)
	GetUserUsage(ctx context.Context, remoteID string) (*PanelUserUsage, error)
	RevokeUser(ctx context.Context, remoteID string) error
}

type panelHTTPClient struct {
	client       *http.Client
	allowLoopback bool
}

func newPanelHTTPClient(client *http.Client, allowLoopback bool) *panelHTTPClient {
	if client == nil {
		client = &http.Client{Timeout: 12 * time.Second}
	}
	return &panelHTTPClient{client: client, allowLoopback: allowLoopback}
}

func (p *panelHTTPClient) do(ctx context.Context, method, rawURL string, headers map[string]string, body io.Reader) (*http.Response, error) {
	u, err := ValidatePanelExternalURL(rawURL, p.allowLoopback)
	if err != nil {
		return nil, err
	}
	if err := AssertNonDestructivePanelRequest(method, u); err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), body)
	if err != nil {
		return nil, err
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	return p.client.Do(req)
}

func randomHex(nBytes int) string {
	b := make([]byte, nBytes)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func randomUUIDv4() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	h := hex.EncodeToString(b)
	return fmt.Sprintf("%s-%s-%s-%s-%s", h[0:8], h[8:12], h[12:16], h[16:20], h[20:32])
}

func clampMaxDevices(n int) int {
	if n <= 0 || n > 3 {
		return 3
	}
	return n
}

func parseMarzbanInboundsGo(raw []byte) ([]PanelInboundSummary, map[string][]string, map[string]map[string]any) {
	var summaries []PanelInboundSummary
	inboundsMap := map[string][]string{}
	proxiesMap := map[string]map[string]any{}

	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err != nil {
		return summaries, inboundsMap, proxiesMap
	}

	if arr, ok := obj["inbounds"].([]any); ok {
		for _, item := range arr {
			m, ok := item.(map[string]any)
			if !ok {
				continue
			}
			proto := strings.ToLower(strings.TrimSpace(fmt.Sprint(m["protocol"])))
			if proto == "" || proto == "<nil>" {
				proto = "vless"
			}
			tag := strings.TrimSpace(fmt.Sprint(m["tag"]))
			if tag == "" || tag == "<nil>" {
				continue
			}
			summaries = append(summaries, PanelInboundSummary{ID: tag, Tag: tag, Protocol: proto, Enabled: true})
			inboundsMap[proto] = append(inboundsMap[proto], tag)
			if _, exists := proxiesMap[proto]; !exists {
				if proto == "vless" {
					proxiesMap[proto] = map[string]any{"flow": ""}
				} else {
					proxiesMap[proto] = map[string]any{}
				}
			}
		}
		return summaries, inboundsMap, proxiesMap
	}

	for protoKey, val := range obj {
		list, ok := val.([]any)
		if !ok {
			continue
		}
		proto := strings.ToLower(protoKey)
		for _, item := range list {
			m, ok := item.(map[string]any)
			if !ok {
				continue
			}
			tag := strings.TrimSpace(fmt.Sprint(m["tag"]))
			if tag == "" || tag == "<nil>" {
				continue
			}
			summaries = append(summaries, PanelInboundSummary{ID: tag, Tag: tag, Protocol: proto, Enabled: true})
			inboundsMap[proto] = append(inboundsMap[proto], tag)
			if _, exists := proxiesMap[proto]; !exists {
				if proto == "vless" {
					proxiesMap[proto] = map[string]any{"flow": ""}
				} else {
					proxiesMap[proto] = map[string]any{}
				}
			}
		}
	}
	return summaries, inboundsMap, proxiesMap
}

// ============================================================================
// 1. PasarGuard Adapter
// ============================================================================
type PasarGuardAdapter struct {
	baseURL string
	creds   PanelCredentials
	http    *panelHTTPClient
	token   string
}

func (a *PasarGuardAdapter) PanelType() PanelType { return PanelTypePasarGuard }

func (a *PasarGuardAdapter) Authenticate(ctx context.Context) error {
	if a.token != "" || (a.creds.APIKey != "" && a.creds.Username == "") {
		return nil
	}
	form := url.Values{}
	form.Set("username", a.creds.Username)
	form.Set("password", a.creds.Password)
	form.Set("grant_type", "password")
	resp, err := a.http.do(ctx, http.MethodPost, a.baseURL+"/api/admin/token", map[string]string{
		"Content-Type": "application/x-www-form-urlencoded",
		"Accept":       "application/json",
	}, strings.NewReader(form.Encode()))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("pasarguard auth HTTP %d", resp.StatusCode)
	}
	var parsed struct {
		AccessToken string `json:"access_token"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 128*1024)).Decode(&parsed); err != nil {
		return err
	}
	if parsed.AccessToken == "" {
		return errors.New("pasarguard auth missing access_token")
	}
	a.token = parsed.AccessToken
	return nil
}

func (a *PasarGuardAdapter) authHeaders() map[string]string {
	if a.creds.APIKey != "" && a.token == "" {
		return map[string]string{"X-Api-Key": a.creds.APIKey, "Accept": "application/json"}
	}
	return map[string]string{"Authorization": "Bearer " + a.token, "Accept": "application/json"}
}

func (a *PasarGuardAdapter) ListExistingInbounds(ctx context.Context) ([]PanelInboundSummary, error) {
	if err := a.Authenticate(ctx); err != nil {
		return nil, err
	}
	resp, err := a.http.do(ctx, http.MethodGet, a.baseURL+"/api/inbounds", a.authHeaders(), nil)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("pasarguard inbounds HTTP %d", resp.StatusCode)
	}
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 512*1024))
	summaries, _, _ := parseMarzbanInboundsGo(raw)
	return summaries, nil
}

func (a *PasarGuardAdapter) ProvisionUser(ctx context.Context, req ProvisionUserRequest) (*ProvisionedRemoteUser, error) {
	if err := a.Authenticate(ctx); err != nil {
		return nil, err
	}
	inbResp, err := a.http.do(ctx, http.MethodGet, a.baseURL+"/api/inbounds", a.authHeaders(), nil)
	if err != nil {
		return nil, err
	}
	defer inbResp.Body.Close()
	rawInb, _ := io.ReadAll(io.LimitReader(inbResp.Body, 512*1024))
	summaries, inboundsMap, proxiesMap := parseMarzbanInboundsGo(rawInb)
	if len(summaries) == 0 {
		return nil, errors.New("pasarguard has no existing inbounds")
	}
	maxDev := clampMaxDevices(req.MaxDevices)
	quotaBytes := int64(req.TierQuotaGB * float64(GiBBytes))
	days := req.DurationDays
	if days <= 0 {
		days = 30
	}
	expireUnix := time.Now().UTC().Add(time.Duration(days) * 24 * time.Hour).Unix()
	username := fmt.Sprintf("st_%s_%s", req.TierSlug, randomHex(4))

	payload := map[string]any{
		"username":                  username,
		"status":                    "active",
		"data_limit":                quotaBytes,
		"data_limit_reset_strategy": "no_reset",
		"expire":                    expireUnix,
		"hwid_device_limit":         maxDev,
		"device_limit":              maxDev,
		"proxies":                   proxiesMap,
		"inbounds":                  inboundsMap,
	}
	body, _ := json.Marshal(payload)
	headers := a.authHeaders()
	headers["Content-Type"] = "application/json"
	resp, err := a.http.do(ctx, http.MethodPost, a.baseURL+"/api/user", headers, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("pasarguard provision HTTP %d", resp.StatusCode)
	}
	var created struct {
		Username        string `json:"username"`
		SubscriptionURL string `json:"subscription_url"`
	}
	_ = json.NewDecoder(io.LimitReader(resp.Body, 256*1024)).Decode(&created)
	if created.Username != "" {
		username = created.Username
	}
	subURL := created.SubscriptionURL
	if subURL == "" {
		subURL = a.baseURL + "/sub/" + url.PathEscape(username)
	} else if strings.HasPrefix(subURL, "/") {
		subURL = a.baseURL + subURL
	}
	return &ProvisionedRemoteUser{
		RemoteID:     username,
		RemoteSubURL: subURL,
		ExpireAt:     time.Unix(expireUnix, 0).UTC().Format(time.RFC3339),
		QuotaBytes:   quotaBytes,
		MaxDevices:   maxDev,
	}, nil
}

func (a *PasarGuardAdapter) GetUserUsage(ctx context.Context, remoteID string) (*PanelUserUsage, error) {
	if err := a.Authenticate(ctx); err != nil {
		return nil, err
	}
	resp, err := a.http.do(ctx, http.MethodGet, a.baseURL+"/api/user/"+url.PathEscape(remoteID), a.authHeaders(), nil)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("pasarguard usage HTTP %d", resp.StatusCode)
	}
	var data struct {
		UsedTraffic     int64  `json:"used_traffic"`
		UploadTraffic   int64  `json:"upload_traffic"`
		DownloadTraffic int64  `json:"download_traffic"`
		Expire          int64  `json:"expire"`
		Status          string `json:"status"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 256*1024)).Decode(&data); err != nil {
		return nil, err
	}
	up := data.UploadTraffic
	down := data.DownloadTraffic
	if down == 0 && data.UsedTraffic > up {
		down = data.UsedTraffic - up
	}
	exp := ""
	if data.Expire > 0 {
		exp = time.Unix(data.Expire, 0).UTC().Format(time.RFC3339)
	}
	return &PanelUserUsage{
		UploadBytes:   up,
		DownloadBytes: down,
		TotalBytes:    up + down,
		ExpireAt:      exp,
		Active:        strings.EqualFold(data.Status, "active") || data.Status == "",
	}, nil
}

func (a *PasarGuardAdapter) RevokeUser(ctx context.Context, remoteID string) error {
	if err := a.Authenticate(ctx); err != nil {
		return err
	}
	resp, err := a.http.do(ctx, http.MethodDelete, a.baseURL+"/api/user/"+url.PathEscape(remoteID), a.authHeaders(), nil)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 && resp.StatusCode != 404 {
		return fmt.Errorf("pasarguard revoke HTTP %d", resp.StatusCode)
	}
	return nil
}

// ============================================================================
// 2. 3x-ui Adapter
// ============================================================================
type ThreeXUIAdapter struct {
	baseURL string
	creds   PanelCredentials
	http    *panelHTTPClient
	cookie  string
}

func (a *ThreeXUIAdapter) PanelType() PanelType { return PanelTypeThreeXUI }

func (a *ThreeXUIAdapter) Authenticate(ctx context.Context) error {
	if a.cookie != "" {
		return nil
	}
	form := url.Values{}
	form.Set("username", a.creds.Username)
	form.Set("password", a.creds.Password)
	resp, err := a.http.do(ctx, http.MethodPost, a.baseURL+"/login", map[string]string{
		"Content-Type": "application/x-www-form-urlencoded",
		"Accept":       "application/json",
	}, strings.NewReader(form.Encode()))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("3x-ui login HTTP %d", resp.StatusCode)
	}
	var parts []string
	for _, c := range resp.Cookies() {
		parts = append(parts, c.Name+"="+c.Value)
	}
	if len(parts) == 0 {
		return errors.New("3x-ui login missing session cookie")
	}
	a.cookie = strings.Join(parts, "; ")
	return nil
}

func (a *ThreeXUIAdapter) cookieHeaders() map[string]string {
	return map[string]string{"Cookie": a.cookie, "Accept": "application/json"}
}

func (a *ThreeXUIAdapter) ListExistingInbounds(ctx context.Context) ([]PanelInboundSummary, error) {
	if err := a.Authenticate(ctx); err != nil {
		return nil, err
	}
	resp, err := a.http.do(ctx, http.MethodGet, a.baseURL+"/panel/api/inbounds/list", a.cookieHeaders(), nil)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("3x-ui list inbounds HTTP %d", resp.StatusCode)
	}
	var parsed struct {
		Success bool `json:"success"`
		Obj     []struct {
			ID       int    `json:"id"`
			Remark   string `json:"remark"`
			Enable   bool   `json:"enable"`
			Protocol string `json:"protocol"`
			Port     int    `json:"port"`
		} `json:"obj"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1024*1024)).Decode(&parsed); err != nil {
		return nil, err
	}
	var out []PanelInboundSummary
	for _, inb := range parsed.Obj {
		if !inb.Enable {
			continue
		}
		out = append(out, PanelInboundSummary{
			ID:       fmt.Sprint(inb.ID),
			Tag:      inb.Remark,
			Protocol: strings.ToLower(inb.Protocol),
			Port:     inb.Port,
			Enabled:  true,
		})
	}
	return out, nil
}

func (a *ThreeXUIAdapter) ProvisionUser(ctx context.Context, req ProvisionUserRequest) (*ProvisionedRemoteUser, error) {
	inbounds, err := a.ListExistingInbounds(ctx)
	if err != nil {
		return nil, err
	}
	if len(inbounds) == 0 {
		return nil, errors.New("3x-ui has no enabled inbounds")
	}
	maxDev := clampMaxDevices(req.MaxDevices)
	quotaBytes := int64(req.TierQuotaGB * float64(GiBBytes))
	days := req.DurationDays
	if days <= 0 {
		days = 30
	}
	expiryMs := time.Now().UTC().Add(time.Duration(days) * 24 * time.Hour).UnixMilli()
	email := fmt.Sprintf("st_%s_%s", req.TierSlug, randomHex(4))
	subID := randomHex(8)
	clientUUID := randomUUIDv4()
	inb := inbounds[0]

	clientObj := map[string]any{
		"email":      email,
		"limitIp":    maxDev,
		"totalGB":    quotaBytes,
		"expiryTime": expiryMs,
		"enable":     true,
		"subId":      subID,
		"reset":      0,
	}
	clientKey := clientUUID
	switch inb.Protocol {
	case "trojan", "shadowsocks":
		pw := randomHex(12)
		clientObj["password"] = pw
		clientKey = pw
	default:
		clientObj["id"] = clientUUID
	}
	settingsBytes, _ := json.Marshal(map[string]any{"clients": []any{clientObj}})
	var inboundInt int
	_, _ = fmt.Sscan(inb.ID, &inboundInt)
	bodyBytes, _ := json.Marshal(map[string]any{
		"id":       inboundInt,
		"settings": string(settingsBytes),
	})
	headers := a.cookieHeaders()
	headers["Content-Type"] = "application/json"
	resp, err := a.http.do(ctx, http.MethodPost, a.baseURL+"/panel/api/inbounds/addClient", headers, bytes.NewReader(bodyBytes))
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("3x-ui addClient HTTP %d", resp.StatusCode)
	}
	parsedBase, _ := url.Parse(a.baseURL)
	origin := parsedBase.Scheme + "://" + parsedBase.Host
	return &ProvisionedRemoteUser{
		RemoteID:     fmt.Sprintf("%s|%s|%s", email, inb.ID, clientKey),
		RemoteSubURL: origin + "/sub/" + subID,
		ExpireAt:     time.UnixMilli(expiryMs).UTC().Format(time.RFC3339),
		QuotaBytes:   quotaBytes,
		MaxDevices:   maxDev,
	}, nil
}

func (a *ThreeXUIAdapter) GetUserUsage(ctx context.Context, remoteID string) (*PanelUserUsage, error) {
	if err := a.Authenticate(ctx); err != nil {
		return nil, err
	}
	email := strings.Split(remoteID, "|")[0]
	resp, err := a.http.do(ctx, http.MethodGet, a.baseURL+"/panel/api/inbounds/getClientTraffics/"+url.PathEscape(email), a.cookieHeaders(), nil)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("3x-ui getClientTraffics HTTP %d", resp.StatusCode)
	}
	var parsed struct {
		Success bool `json:"success"`
		Obj     *struct {
			Up         int64 `json:"up"`
			Down       int64 `json:"down"`
			Total      int64 `json:"total"`
			ExpiryTime int64 `json:"expiryTime"`
			Enable     bool  `json:"enable"`
		} `json:"obj"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 256*1024)).Decode(&parsed); err != nil {
		return nil, err
	}
	if parsed.Obj == nil {
		return nil, errors.New("3x-ui traffic obj is nil")
	}
	exp := ""
	if parsed.Obj.ExpiryTime > 0 {
		exp = time.UnixMilli(parsed.Obj.ExpiryTime).UTC().Format(time.RFC3339)
	}
	return &PanelUserUsage{
		UploadBytes:   parsed.Obj.Up,
		DownloadBytes: parsed.Obj.Down,
		TotalBytes:    parsed.Obj.Up + parsed.Obj.Down,
		ExpireAt:      exp,
		Active:        parsed.Obj.Enable,
	}, nil
}

func (a *ThreeXUIAdapter) RevokeUser(ctx context.Context, remoteID string) error {
	if err := a.Authenticate(ctx); err != nil {
		return err
	}
	parts := strings.Split(remoteID, "|")
	if len(parts) < 3 {
		return errors.New("invalid 3x-ui remoteID format")
	}
	resp, err := a.http.do(ctx, http.MethodPost, fmt.Sprintf("%s/panel/api/inbounds/%s/delClient/%s", a.baseURL, url.PathEscape(parts[1]), url.PathEscape(parts[2])), a.cookieHeaders(), nil)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return fmt.Errorf("3x-ui delClient HTTP %d", resp.StatusCode)
	}
	return nil
}

// ============================================================================
// 3. Marzban Adapter
// ============================================================================
type MarzbanAdapter struct {
	baseURL string
	creds   PanelCredentials
	http    *panelHTTPClient
	token   string
}

func (a *MarzbanAdapter) PanelType() PanelType { return PanelTypeMarzban }

func (a *MarzbanAdapter) Authenticate(ctx context.Context) error {
	if a.token != "" {
		return nil
	}
	form := url.Values{}
	form.Set("username", a.creds.Username)
	form.Set("password", a.creds.Password)
	form.Set("grant_type", "password")
	resp, err := a.http.do(ctx, http.MethodPost, a.baseURL+"/api/admin/token", map[string]string{
		"Content-Type": "application/x-www-form-urlencoded",
		"Accept":       "application/json",
	}, strings.NewReader(form.Encode()))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("marzban auth HTTP %d", resp.StatusCode)
	}
	var parsed struct {
		AccessToken string `json:"access_token"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 128*1024)).Decode(&parsed); err != nil {
		return err
	}
	if parsed.AccessToken == "" {
		return errors.New("marzban auth missing access_token")
	}
	a.token = parsed.AccessToken
	return nil
}

func (a *MarzbanAdapter) bearerHeaders() map[string]string {
	return map[string]string{"Authorization": "Bearer " + a.token, "Accept": "application/json"}
}

func (a *MarzbanAdapter) ListExistingInbounds(ctx context.Context) ([]PanelInboundSummary, error) {
	if err := a.Authenticate(ctx); err != nil {
		return nil, err
	}
	resp, err := a.http.do(ctx, http.MethodGet, a.baseURL+"/api/inbounds", a.bearerHeaders(), nil)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("marzban inbounds HTTP %d", resp.StatusCode)
	}
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 512*1024))
	summaries, _, _ := parseMarzbanInboundsGo(raw)
	return summaries, nil
}

func (a *MarzbanAdapter) ProvisionUser(ctx context.Context, req ProvisionUserRequest) (*ProvisionedRemoteUser, error) {
	if err := a.Authenticate(ctx); err != nil {
		return nil, err
	}
	inbResp, err := a.http.do(ctx, http.MethodGet, a.baseURL+"/api/inbounds", a.bearerHeaders(), nil)
	if err != nil {
		return nil, err
	}
	defer inbResp.Body.Close()
	rawInb, _ := io.ReadAll(io.LimitReader(inbResp.Body, 512*1024))
	summaries, inboundsMap, proxiesMap := parseMarzbanInboundsGo(rawInb)
	if len(summaries) == 0 {
		return nil, errors.New("marzban has no existing inbounds")
	}
	quotaBytes := int64(req.TierQuotaGB * float64(GiBBytes))
	days := req.DurationDays
	if days <= 0 {
		days = 30
	}
	expireUnix := time.Now().UTC().Add(time.Duration(days) * 24 * time.Hour).Unix()
	username := fmt.Sprintf("st_%s_%s", req.TierSlug, randomHex(4))

	payload := map[string]any{
		"username":                  username,
		"status":                    "active",
		"data_limit":                quotaBytes,
		"data_limit_reset_strategy": "no_reset",
		"expire":                    expireUnix,
		"proxies":                   proxiesMap,
		"inbounds":                  inboundsMap,
	}
	body, _ := json.Marshal(payload)
	headers := a.bearerHeaders()
	headers["Content-Type"] = "application/json"
	resp, err := a.http.do(ctx, http.MethodPost, a.baseURL+"/api/user", headers, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("marzban provision HTTP %d", resp.StatusCode)
	}
	var created struct {
		Username        string `json:"username"`
		SubscriptionURL string `json:"subscription_url"`
	}
	_ = json.NewDecoder(io.LimitReader(resp.Body, 256*1024)).Decode(&created)
	if created.Username != "" {
		username = created.Username
	}
	subURL := created.SubscriptionURL
	if subURL == "" {
		subURL = a.baseURL + "/sub/" + url.PathEscape(username)
	} else if strings.HasPrefix(subURL, "/") {
		subURL = a.baseURL + subURL
	}
	return &ProvisionedRemoteUser{
		RemoteID:     username,
		RemoteSubURL: subURL,
		ExpireAt:     time.Unix(expireUnix, 0).UTC().Format(time.RFC3339),
		QuotaBytes:   quotaBytes,
		MaxDevices:   clampMaxDevices(req.MaxDevices),
	}, nil
}

func (a *MarzbanAdapter) GetUserUsage(ctx context.Context, remoteID string) (*PanelUserUsage, error) {
	if err := a.Authenticate(ctx); err != nil {
		return nil, err
	}
	resp, err := a.http.do(ctx, http.MethodGet, a.baseURL+"/api/user/"+url.PathEscape(remoteID), a.bearerHeaders(), nil)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("marzban usage HTTP %d", resp.StatusCode)
	}
	var data struct {
		UsedTraffic int64  `json:"used_traffic"`
		Expire      int64  `json:"expire"`
		Status      string `json:"status"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 256*1024)).Decode(&data); err != nil {
		return nil, err
	}
	exp := ""
	if data.Expire > 0 {
		exp = time.Unix(data.Expire, 0).UTC().Format(time.RFC3339)
	}
	return &PanelUserUsage{
		UploadBytes:   0,
		DownloadBytes: data.UsedTraffic,
		TotalBytes:    data.UsedTraffic,
		ExpireAt:      exp,
		Active:        strings.EqualFold(data.Status, "active") || data.Status == "",
	}, nil
}

func (a *MarzbanAdapter) RevokeUser(ctx context.Context, remoteID string) error {
	if err := a.Authenticate(ctx); err != nil {
		return err
	}
	resp, err := a.http.do(ctx, http.MethodDelete, a.baseURL+"/api/user/"+url.PathEscape(remoteID), a.bearerHeaders(), nil)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 && resp.StatusCode != 404 {
		return fmt.Errorf("marzban revoke HTTP %d", resp.StatusCode)
	}
	return nil
}

// ============================================================================
// 4. Hiddify Manager Adapter
// ============================================================================
var uuidSegmentRe = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

type HiddifyAdapter struct {
	baseURL string
	apiKey  string
	http    *panelHTTPClient
}

func (a *HiddifyAdapter) PanelType() PanelType { return PanelTypeHiddify }

func (a *HiddifyAdapter) apiHeaders() map[string]string {
	return map[string]string{"Hiddify-API-Key": a.apiKey, "Accept": "application/json"}
}

func (a *HiddifyAdapter) Authenticate(ctx context.Context) error {
	if strings.TrimSpace(a.apiKey) == "" {
		return errors.New("hiddify api key is required")
	}
	resp, err := a.http.do(ctx, http.MethodGet, a.baseURL+"/api/v2/panel/info/", a.apiHeaders(), nil)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("hiddify panel info HTTP %d", resp.StatusCode)
	}
	return nil
}

func (a *HiddifyAdapter) ListExistingInbounds(ctx context.Context) ([]PanelInboundSummary, error) {
	if err := a.Authenticate(ctx); err != nil {
		return nil, err
	}
	return []PanelInboundSummary{
		{ID: "hiddify_1", Tag: "hiddify-vless", Protocol: "vless", Enabled: true},
		{ID: "hiddify_2", Tag: "hiddify-trojan", Protocol: "trojan", Enabled: true},
		{ID: "hiddify_3", Tag: "hiddify-hysteria2", Protocol: "hysteria2", Enabled: true},
	}, nil
}

func (a *HiddifyAdapter) ProvisionUser(ctx context.Context, req ProvisionUserRequest) (*ProvisionedRemoteUser, error) {
	if err := a.Authenticate(ctx); err != nil {
		return nil, err
	}
	days := req.DurationDays
	if days <= 0 {
		days = 30
	}
	payload := map[string]any{
		"name":           fmt.Sprintf("st_%s_%s", req.TierSlug, randomHex(4)),
		"usage_limit_GB": req.TierQuotaGB,
		"package_days":   days,
		"mode":           "no_reset",
		"enable":         true,
	}
	body, _ := json.Marshal(payload)
	headers := a.apiHeaders()
	headers["Content-Type"] = "application/json"
	resp, err := a.http.do(ctx, http.MethodPost, a.baseURL+"/api/v2/admin/user/", headers, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("hiddify provision HTTP %d", resp.StatusCode)
	}
	var created struct {
		UUID    string `json:"uuid"`
		SubLink string `json:"sub_link"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 256*1024)).Decode(&created); err != nil {
		return nil, err
	}
	if created.UUID == "" {
		return nil, errors.New("hiddify response missing uuid")
	}
	parsedBase, _ := url.Parse(a.baseURL)
	origin := parsedBase.Scheme + "://" + parsedBase.Host
	subURL := created.SubLink
	if subURL == "" {
		subURL = origin + "/" + created.UUID + "/all.txt"
	}
	return &ProvisionedRemoteUser{
		RemoteID:     created.UUID,
		RemoteSubURL: subURL,
		ExpireAt:     time.Now().UTC().Add(time.Duration(days) * 24 * time.Hour).Format(time.RFC3339),
		QuotaBytes:   int64(req.TierQuotaGB * float64(GiBBytes)),
		MaxDevices:   clampMaxDevices(req.MaxDevices),
	}, nil
}

func (a *HiddifyAdapter) GetUserUsage(ctx context.Context, remoteID string) (*PanelUserUsage, error) {
	if err := a.Authenticate(ctx); err != nil {
		return nil, err
	}
	resp, err := a.http.do(ctx, http.MethodGet, a.baseURL+"/api/v2/admin/user/"+url.PathEscape(remoteID)+"/", a.apiHeaders(), nil)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("hiddify usage HTTP %d", resp.StatusCode)
	}
	var data struct {
		CurrentUsageGB float64 `json:"current_usage_GB"`
		UsageLimitGB   float64 `json:"usage_limit_GB"`
		PackageDays    int     `json:"package_days"`
		StartDate      string  `json:"start_date"`
		Enable         *bool   `json:"enable"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 256*1024)).Decode(&data); err != nil {
		return nil, err
	}
	usedBytes := int64(data.CurrentUsageGB * float64(GiBBytes))
	active := true
	if data.Enable != nil {
		active = *data.Enable
	}
	return &PanelUserUsage{
		UploadBytes:   0,
		DownloadBytes: usedBytes,
		TotalBytes:    usedBytes,
		Active:        active,
	}, nil
}

func (a *HiddifyAdapter) RevokeUser(ctx context.Context, remoteID string) error {
	if err := a.Authenticate(ctx); err != nil {
		return err
	}
	resp, err := a.http.do(ctx, http.MethodDelete, a.baseURL+"/api/v2/admin/user/"+url.PathEscape(remoteID)+"/", a.apiHeaders(), nil)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 && resp.StatusCode != 404 {
		return fmt.Errorf("hiddify revoke HTTP %d", resp.StatusCode)
	}
	return nil
}

// NewPanelAdapter instantiates a non-destructive PanelAdapter for the given panel type.
func NewPanelAdapter(panelType PanelType, baseURL string, creds PanelCredentials, client *http.Client, allowLoopbackForTests bool) (PanelAdapter, error) {
	cleanBase := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	hc := newPanelHTTPClient(client, allowLoopbackForTests)
	switch panelType {
	case PanelTypePasarGuard:
		return &PasarGuardAdapter{baseURL: cleanBase, creds: creds, http: hc}, nil
	case PanelTypeThreeXUI:
		return &ThreeXUIAdapter{baseURL: cleanBase, creds: creds, http: hc}, nil
	case PanelTypeMarzban:
		return &MarzbanAdapter{baseURL: cleanBase, creds: creds, http: hc}, nil
	case PanelTypeHiddify:
		apiKey := creds.APIKey
		if apiKey == "" {
			apiKey = creds.AdminUUID
		}
		if apiKey == "" {
			apiKey = creds.Password
		}
		return &HiddifyAdapter{baseURL: cleanBase, apiKey: apiKey, http: hc}, nil
	default:
		return nil, fmt.Errorf("unsupported panel type: %s", panelType)
	}
}
