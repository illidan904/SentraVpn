package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"sort"
	"strings"
	"time"
)

// SmartDNSResolverEntry describes a domestic or global encrypted resolver.
type SmartDNSResolverEntry struct {
	ID            string   `json:"id"`
	Name          string   `json:"name"`
	Address       string   `json:"address"`
	Protocol      string   `json:"protocol"`
	Role          string   `json:"role"`
	Detour        string   `json:"detour"`
	PreferredISPs []string `json:"preferred_isps,omitempty"`
}

// SmartDNSPool holds domestic direct resolvers and global encrypted proxy resolvers.
type SmartDNSPool struct {
	Domestic        []SmartDNSResolverEntry `json:"domestic"`
	GlobalEncrypted []SmartDNSResolverEntry `json:"global_encrypted"`
}

// IranianISPEntry maps an Iranian ISP slug to known ASNs and preferred low-ping domestic DNS.
type IranianISPEntry struct {
	ID               string `json:"id"`
	Name             string `json:"name"`
	ASNs             []int  `json:"asns"`
	PreferredDNS     string `json:"preferred_dns"`
	FallbackDNS      string `json:"fallback_dns"`
	AntiDpiFragment  bool   `json:"anti_dpi_fragment"`
}

// GameRoutingProfile defines first-class low-jitter routing rules for a game title.
type GameRoutingProfile struct {
	ID             string   `json:"id"`
	Name           string   `json:"name"`
	Category       string   `json:"category"`
	SteamAppID     string   `json:"steam_app_id,omitempty"`
	OutboundTag    string   `json:"outbound_tag"`
	UDPRelay       bool     `json:"udp_relay"`
	Domains        []string `json:"domains"`
	DomainSuffixes []string `json:"domain_suffixes"`
	DomainKeywords []string `json:"domain_keywords"`
	IPCIDRs        []string `json:"ip_cidrs"`
	TCPPorts       []string `json:"tcp_ports"`
	UDPPorts       []string `json:"udp_ports"`
	ProcessNames   []string `json:"process_names"`
}

// IntelligenceSnapshot is the canonical auto-updating payload served at GET /v1/intelligence.
type IntelligenceSnapshot struct {
	SchemaVersion int                  `json:"schema_version"`
	Version       string               `json:"version"`
	UpdatedAt     string               `json:"updated_at"`
	Source        string               `json:"source"`
	IranCIDRs     []string             `json:"iran_cidrs"`
	IranISPs      []IranianISPEntry    `json:"iran_isps"`
	SmartDNS      SmartDNSPool         `json:"smart_dns"`
	GameProfiles  []GameRoutingProfile `json:"game_profiles"`
}

// IntelligenceSyncConfig controls where updated intelligence snapshots are persisted.
type IntelligenceSyncConfig struct {
	TursoURL     string
	TursoToken   string
	WorkerURL    string
	WorkerSecret string
	OutPath      string
	SkipFetch    bool
	HTTPClient   *http.Client
}

// IntelligenceSyncResult reports the outcome of --update-intelligence.
type IntelligenceSyncResult struct {
	OK               bool   `json:"ok"`
	Version          string `json:"version"`
	UpdatedAt        string `json:"updated_at"`
	IranCIDRCount    int    `json:"iran_cidr_count"`
	ISPCount         int    `json:"isp_count"`
	GameProfileCount int    `json:"game_profile_count"`
	TursoUpdated     bool   `json:"turso_updated"`
	WorkerUpdated    bool   `json:"worker_updated"`
	FileWritten      string `json:"file_written,omitempty"`
	Warnings         []string `json:"warnings,omitempty"`
}

var baselineIranCIDRs = []string{
	"2.144.0.0/14",
	"2.176.0.0/12",
	"5.22.0.0/17",
	"5.52.0.0/16",
	"5.106.0.0/16",
	"5.112.0.0/12",
	"5.160.0.0/16",
	"5.200.0.0/16",
	"5.208.0.0/13",
	"5.216.0.0/13",
	"31.2.128.0/17",
	"31.56.0.0/14",
	"37.98.0.0/16",
	"37.137.0.0/16",
	"37.156.0.0/16",
	"37.254.0.0/15",
	"46.32.0.0/19",
	"46.100.0.0/16",
	"46.209.0.0/16",
	"46.224.0.0/15",
	"78.38.0.0/15",
	"78.157.32.0/19",
	"79.127.0.0/17",
	"80.191.0.0/16",
	"81.31.160.0/20",
	"85.15.0.0/18",
	"85.133.128.0/17",
	"85.185.0.0/16",
	"89.165.0.0/17",
	"91.98.0.0/15",
	"91.133.128.0/17",
	"92.242.192.0/19",
	"93.110.0.0/16",
	"94.182.0.0/15",
	"95.38.0.0/16",
	"95.82.0.0/17",
	"109.125.128.0/18",
	"109.162.128.0/17",
	"151.232.0.0/13",
	"151.240.0.0/13",
	"176.65.192.0/18",
	"178.22.120.0/21",
	"178.131.0.0/16",
	"185.51.200.0/22",
	"185.143.232.0/22",
	"188.158.0.0/15",
	"188.208.0.0/14",
	"188.212.0.0/15",
	"194.225.0.0/16",
	"217.218.0.0/15",
}

var iranCIDRFeedURLs = []string{
	"https://www.ipdeny.com/ipblocks/data/aggregated/ir-aggregated.zone",
	"https://raw.githubusercontent.com/herrbischoff/country-ip-blocks/master/ipv4/ir.cidr",
}

func defaultSmartDNSPool() SmartDNSPool {
	return SmartDNSPool{
		Domestic: []SmartDNSResolverEntry{
			{ID: "shecan-primary", Name: "Shecan Primary", Address: "178.22.122.100", Protocol: "udp", Role: "domestic", Detour: "direct", PreferredISPs: []string{"mci", "tci", "shatel", "asiatech", "parsonline", "mobinnet", "zi-tel", "hiweb"}},
			{ID: "shecan-secondary", Name: "Shecan Secondary", Address: "185.51.200.2", Protocol: "udp", Role: "domestic", Detour: "direct", PreferredISPs: []string{"mci", "tci", "shatel", "pishgaman", "sabanet"}},
			{ID: "radar-primary", Name: "Radar Game Primary", Address: "10.202.10.10", Protocol: "udp", Role: "domestic", Detour: "direct", PreferredISPs: []string{"irancell", "rightel", "shatel-mobile", "shuttle"}},
			{ID: "radar-secondary", Name: "Radar Game Secondary", Address: "10.202.10.11", Protocol: "udp", Role: "domestic", Detour: "direct", PreferredISPs: []string{"irancell", "rightel", "shatel-mobile"}},
			{ID: "electro-primary", Name: "Electro Primary", Address: "78.157.42.100", Protocol: "udp", Role: "domestic", Detour: "direct", PreferredISPs: []string{"irancell", "asiatech", "parsonline", "afranet", "fanava", "respina"}},
			{ID: "electro-secondary", Name: "Electro Secondary", Address: "78.157.42.101", Protocol: "udp", Role: "domestic", Detour: "direct", PreferredISPs: []string{"irancell", "asiatech", "parsonline", "afranet"}},
		},
		GlobalEncrypted: []SmartDNSResolverEntry{
			{ID: "cloudflare-doh", Name: "Cloudflare DoH", Address: "https://1.1.1.1/dns-query", Protocol: "https", Role: "global", Detour: "Sentra Auto"},
			{ID: "quad9-doh", Name: "Quad9 DoH", Address: "https://9.9.9.9/dns-query", Protocol: "https", Role: "global", Detour: "Sentra Auto"},
			{ID: "google-doh", Name: "Google DoH", Address: "https://8.8.8.8/dns-query", Protocol: "https", Role: "global", Detour: "Sentra Auto"},
			{ID: "adguard-dns", Name: "AdGuard DNS", Address: "94.140.14.14", Protocol: "udp", Role: "global", Detour: "Sentra Auto"},
		},
	}
}

func defaultIranianISPs() []IranianISPEntry {
	return []IranianISPEntry{
		{ID: "mci", Name: "MCI (Hamrah-e Aval)", ASNs: []int{197207}, PreferredDNS: "178.22.122.100", FallbackDNS: "185.51.200.2", AntiDpiFragment: true},
		{ID: "irancell", Name: "MTN Irancell", ASNs: []int{44244}, PreferredDNS: "10.202.10.10", FallbackDNS: "78.157.42.100", AntiDpiFragment: true},
		{ID: "tci", Name: "TCI (Mokhaberat)", ASNs: []int{58224, 12880}, PreferredDNS: "178.22.122.100", FallbackDNS: "185.51.200.2", AntiDpiFragment: true},
		{ID: "rightel", Name: "Rightel", ASNs: []int{57218}, PreferredDNS: "10.202.10.10", FallbackDNS: "178.22.122.100", AntiDpiFragment: true},
		{ID: "shatel", Name: "Shatel", ASNs: []int{31549}, PreferredDNS: "178.22.122.100", FallbackDNS: "78.157.42.100", AntiDpiFragment: false},
		{ID: "shatel-mobile", Name: "Shatel Mobile", ASNs: []int{205647}, PreferredDNS: "10.202.10.10", FallbackDNS: "178.22.122.100", AntiDpiFragment: true},
		{ID: "asiatech", Name: "Asiatech", ASNs: []int{43754}, PreferredDNS: "78.157.42.100", FallbackDNS: "178.22.122.100", AntiDpiFragment: false},
		{ID: "parsonline", Name: "ParsOnline", ASNs: []int{16322}, PreferredDNS: "78.157.42.100", FallbackDNS: "178.22.122.100", AntiDpiFragment: false},
		{ID: "mobinnet", Name: "MobinNet", ASNs: []int{50810}, PreferredDNS: "178.22.122.100", FallbackDNS: "10.202.10.10", AntiDpiFragment: true},
		{ID: "hiweb", Name: "HiWEB", ASNs: []int{25184}, PreferredDNS: "178.22.122.100", FallbackDNS: "185.51.200.2", AntiDpiFragment: false},
		{ID: "pishgaman", Name: "Pishgaman", ASNs: []int{48159}, PreferredDNS: "185.51.200.2", FallbackDNS: "178.22.122.100", AntiDpiFragment: false},
		{ID: "sabanet", Name: "SabaNet", ASNs: []int{41689}, PreferredDNS: "185.51.200.2", FallbackDNS: "78.157.42.100", AntiDpiFragment: false},
		{ID: "afranet", Name: "Afranet", ASNs: []int{25124}, PreferredDNS: "78.157.42.100", FallbackDNS: "78.157.42.101", AntiDpiFragment: false},
		{ID: "fanava", Name: "Fanava", ASNs: []int{39074}, PreferredDNS: "78.157.42.100", FallbackDNS: "178.22.122.100", AntiDpiFragment: false},
		{ID: "respina", Name: "Respina", ASNs: []int{42337}, PreferredDNS: "78.157.42.100", FallbackDNS: "185.51.200.2", AntiDpiFragment: false},
		{ID: "zi-tel", Name: "Zitel", ASNs: []int{56402}, PreferredDNS: "178.22.122.100", FallbackDNS: "78.157.42.100", AntiDpiFragment: false},
		{ID: "datak", Name: "Datak", ASNs: []int{24631}, PreferredDNS: "178.22.122.100", FallbackDNS: "185.51.200.2", AntiDpiFragment: false},
		{ID: "arvan", Name: "ArvanCloud / Domestic Edge", ASNs: []int{202468}, PreferredDNS: "178.22.122.100", FallbackDNS: "78.157.42.100", AntiDpiFragment: false},
		{ID: "taliya", Name: "Taliya", ASNs: []int{39308}, PreferredDNS: "10.202.10.10", FallbackDNS: "178.22.122.100", AntiDpiFragment: true},
		{ID: "shuttle", Name: "Shuttle / Wireless", ASNs: []int{208137}, PreferredDNS: "10.202.10.10", FallbackDNS: "10.202.10.11", AntiDpiFragment: false},
	}
}

func defaultGameRoutingProfiles() []GameRoutingProfile {
	return []GameRoutingProfile{
		{
			ID:          "robrun",
			Name:        "Robrun",
			Category:    "Action / Multiplayer",
			OutboundTag: "Sentra Game",
			UDPRelay:    true,
			Domains: []string{
				"robrun.com",
				"play.robrun.com",
				"api.robrun.com",
				"auth.robrun.com",
				"matchmaking.robrun.com",
				"cdn.robrun.com",
				"robrun.gg",
				"api.robrun.gg",
			},
			DomainSuffixes: []string{
				"robrun.com",
				"robrun.gg",
				"robrun.io",
				"robrun-game.com",
				"robruncdn.com",
			},
			DomainKeywords: []string{"robrun"},
			IPCIDRs:        []string{},
			TCPPorts:       []string{"443", "8443", "7777:7850"},
			UDPPorts:       []string{"7777:7850", "27000:27100", "30000:30100"},
			ProcessNames:   []string{"Robrun.exe", "RobrunClient.exe", "RobrunLauncher.exe", "robrun"},
		},
		{
			ID:          "poe1",
			Name:        "Path of Exile",
			Category:    "ARPG",
			SteamAppID:  "238960",
			OutboundTag: "Sentra Game",
			UDPRelay:    true,
			Domains: []string{
				"pathofexile.com",
				"www.pathofexile.com",
				"api.pathofexile.com",
				"login.pathofexile.com",
				"patch.poecdn.com",
				"web.poecdn.com",
				"grindinggear.com",
			},
			DomainSuffixes: []string{
				"pathofexile.com",
				"poecdn.com",
				"grindinggear.com",
			},
			DomainKeywords: []string{"pathofexile", "poecdn", "grindinggear"},
			IPCIDRs:        []string{},
			TCPPorts:       []string{"6112", "12995", "20481:20499", "3724"},
			UDPPorts:       []string{"6112", "20481:20499"},
			ProcessNames:   []string{"PathOfExile.exe", "PathOfExileSteam.exe", "PathOfExile_x64.exe", "PathOfExile_x64Steam.exe"},
		},
		{
			ID:          "poe2",
			Name:        "Path of Exile 2",
			Category:    "ARPG",
			SteamAppID:  "2694490",
			OutboundTag: "Sentra Game",
			UDPRelay:    true,
			Domains: []string{
				"pathofexile2.com",
				"www.pathofexile2.com",
				"api.pathofexile2.com",
				"login.pathofexile2.com",
				"patch2.poecdn.com",
				"cdn.pathofexile2.com",
				"pathofexile.com",
				"grindinggear.com",
			},
			DomainSuffixes: []string{
				"pathofexile2.com",
				"pathofexile.com",
				"poecdn.com",
				"grindinggear.com",
			},
			DomainKeywords: []string{"pathofexile2", "pathofexile", "poecdn", "grindinggear"},
			IPCIDRs:        []string{},
			TCPPorts:       []string{"6112", "12995", "20481:20499", "3724"},
			UDPPorts:       []string{"6112", "20481:20499"},
			ProcessNames:   []string{"PathOfExile2.exe", "PathOfExile2Steam.exe", "PathOfExile2_x64.exe", "PathOfExile2_x64Steam.exe"},
		},
	}
}

// ParseAndValidateCIDRs filters raw newline-delimited CIDR feed text, returning
// unique canonical IPv4/IPv6 CIDR strings validated via net.ParseCIDR.
func ParseAndValidateCIDRs(raw string, maxEntries int) []string {
	seen := make(map[string]struct{})
	out := make([]string, 0, 256)
	scanner := bufio.NewScanner(strings.NewReader(raw))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if idx := strings.IndexAny(line, " \t#,"); idx > 0 {
			line = strings.TrimSpace(line[:idx])
		}
		_, ipNet, err := net.ParseCIDR(line)
		if err != nil || ipNet == nil {
			continue
		}
		canonical := ipNet.String()
		if _, exists := seen[canonical]; exists {
			continue
		}
		seen[canonical] = struct{}{}
		out = append(out, canonical)
		if maxEntries > 0 && len(out) >= maxEntries {
			break
		}
	}
	sort.Strings(out)
	return out
}

func fetchIranCIDRs(ctx context.Context, client *http.Client) ([]string, string) {
	for _, feedURL := range iranCIDRFeedURLs {
		reqCtx, cancel := context.WithTimeout(ctx, 12*time.Second)
		req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, feedURL, nil)
		if err != nil {
			cancel()
			continue
		}
		req.Header.Set("User-Agent", "SentraVPN-Intelligence-Updater/1.0")
		resp, err := client.Do(req)
		if err != nil {
			cancel()
			continue
		}
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, 2*1024*1024))
		_ = resp.Body.Close()
		cancel()
		if readErr != nil || resp.StatusCode < 200 || resp.StatusCode >= 300 {
			continue
		}
		cidrs := ParseAndValidateCIDRs(string(body), 500)
		if len(cidrs) >= 30 {
			return cidrs, feedURL
		}
	}
	fallback := make([]string, len(baselineIranCIDRs))
	copy(fallback, baselineIranCIDRs)
	sort.Strings(fallback)
	return fallback, "built-in-baseline"
}

// BuildIntelligenceSnapshot builds a versioned, checksummed IntelligenceSnapshot containing
// Iranian direct CIDRs, Iranian ISP ASN mappings, Smart DNS pools, and Robrun + PoE 1 & 2 rules.
func BuildIntelligenceSnapshot(ctx context.Context, client *http.Client, skipFetch bool, now time.Time) IntelligenceSnapshot {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if client == nil {
		client = &http.Client{Timeout: 12 * time.Second}
	}

	var cidrs []string
	source := "built-in-baseline"
	if skipFetch {
		cidrs = make([]string, len(baselineIranCIDRs))
		copy(cidrs, baselineIranCIDRs)
		sort.Strings(cidrs)
	} else {
		cidrs, source = fetchIranCIDRs(ctx, client)
	}

	snap := IntelligenceSnapshot{
		SchemaVersion: 1,
		UpdatedAt:     now.UTC().Format(time.RFC3339),
		Source:        source,
		IranCIDRs:     cidrs,
		IranISPs:      defaultIranianISPs(),
		SmartDNS:      defaultSmartDNSPool(),
		GameProfiles:  defaultGameRoutingProfiles(),
	}

	// Deterministic content hash version tag (e.g. 2026.12.15-a1b2c3d4)
	hashInput, _ := json.Marshal(struct {
		IranCIDRs    []string             `json:"iran_cidrs"`
		IranISPs     []IranianISPEntry    `json:"iran_isps"`
		SmartDNS     SmartDNSPool         `json:"smart_dns"`
		GameProfiles []GameRoutingProfile `json:"game_profiles"`
	}{
		IranCIDRs:    snap.IranCIDRs,
		IranISPs:     snap.IranISPs,
		SmartDNS:     snap.SmartDNS,
		GameProfiles: snap.GameProfiles,
	})
	sum := sha256.Sum256(hashInput)
	snap.Version = fmt.Sprintf("%s-%s", now.UTC().Format("2006.01.02"), hex.EncodeToString(sum[:4]))
	return snap
}

// SyncIntelligenceToTurso upserts the IntelligenceSnapshot into Turso's intelligence_snapshots table.
func SyncIntelligenceToTurso(ctx context.Context, client *http.Client, rawURL, authToken string, snap IntelligenceSnapshot) error {
	pipelineURL, ok := normalizeTursoPipelineURL(rawURL)
	tok := strings.TrimSpace(authToken)
	if !ok || tok == "" {
		return fmt.Errorf("missing Turso credentials")
	}
	if client == nil {
		client = &http.Client{Timeout: 15 * time.Second}
	}

	payloadJSON, err := json.Marshal(snap)
	if err != nil {
		return fmt.Errorf("marshal intelligence snapshot: %w", err)
	}
	etag := `"` + snap.Version + `"`

	reqBody := map[string]any{
		"requests": []map[string]any{
			{
				"type": "execute",
				"stmt": map[string]any{
					"sql": `CREATE TABLE IF NOT EXISTS intelligence_snapshots (
						id TEXT PRIMARY KEY,
						version TEXT NOT NULL,
						etag TEXT NOT NULL,
						payload_json TEXT NOT NULL,
						updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
					)`,
				},
			},
			{
				"type": "execute",
				"stmt": map[string]any{
					"sql": `INSERT INTO intelligence_snapshots (id, version, etag, payload_json, updated_at)
						VALUES ('latest', ?, ?, ?, ?)
						ON CONFLICT(id) DO UPDATE SET
							version = excluded.version,
							etag = excluded.etag,
							payload_json = excluded.payload_json,
							updated_at = excluded.updated_at`,
					"args": []map[string]any{
						hranaArg(snap.Version),
						hranaArg(etag),
						hranaArg(string(payloadJSON)),
						hranaArg(snap.UpdatedAt),
					},
				},
			},
			{"type": "close"},
		},
	}

	rawReq, err := json.Marshal(reqBody)
	if err != nil {
		return err
	}
	reqCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, pipelineURL, bytes.NewReader(rawReq))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+tok)

	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("turso intelligence upsert HTTP failed: %w", err)
	}
	defer resp.Body.Close()

	respBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 128*1024))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("turso intelligence HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(respBytes)))
	}
	return nil
}

func pushIntelligenceToWorker(ctx context.Context, client *http.Client, workerURL, secret string, snap IntelligenceSnapshot) error {
	endpoint := strings.TrimRight(workerURL, "/") + "/api/admin/intelligence"
	body, err := json.Marshal(snap)
	if err != nil {
		return err
	}
	reqCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+secret)
	req.Header.Set("X-Admin-Secret", secret)
	req.Header.Set("User-Agent", "SentraVPN-Intelligence-Updater/1.0")

	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		respBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
		return fmt.Errorf("worker intelligence HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(respBytes)))
	}
	return nil
}

// RunIntelligenceUpdate fetches/builds the latest routing intelligence snapshot and persists it
// to Turso, Worker (optional), and a static fallback JSON file (optional).
func RunIntelligenceUpdate(ctx context.Context, cfg IntelligenceSyncConfig) (*IntelligenceSyncResult, error) {
	client := cfg.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 15 * time.Second}
	}

	snap := BuildIntelligenceSnapshot(ctx, client, cfg.SkipFetch, time.Now().UTC())
	res := &IntelligenceSyncResult{
		OK:               true,
		Version:          snap.Version,
		UpdatedAt:        snap.UpdatedAt,
		IranCIDRCount:    len(snap.IranCIDRs),
		ISPCount:         len(snap.IranISPs),
		GameProfileCount: len(snap.GameProfiles),
	}

	if strings.TrimSpace(cfg.TursoURL) != "" && strings.TrimSpace(cfg.TursoToken) != "" {
		if err := SyncIntelligenceToTurso(ctx, client, cfg.TursoURL, cfg.TursoToken, snap); err != nil {
			res.Warnings = append(res.Warnings, "turso: "+err.Error())
		} else {
			res.TursoUpdated = true
		}
	}

	if strings.TrimSpace(cfg.WorkerURL) != "" && strings.TrimSpace(cfg.WorkerSecret) != "" {
		if err := pushIntelligenceToWorker(ctx, client, strings.TrimSpace(cfg.WorkerURL), strings.TrimSpace(cfg.WorkerSecret), snap); err != nil {
			res.Warnings = append(res.Warnings, "worker: "+err.Error())
		} else {
			res.WorkerUpdated = true
		}
	}

	if outPath := strings.TrimSpace(cfg.OutPath); outPath != "" {
		pretty, err := json.MarshalIndent(snap, "", "  ")
		if err != nil {
			return res, fmt.Errorf("marshal intelligence JSON: %w", err)
		}
		if err := os.WriteFile(outPath, append(pretty, '\n'), 0o644); err != nil {
			return res, fmt.Errorf("write intelligence file %s: %w", outPath, err)
		}
		res.FileWritten = outPath
	}

	return res, nil
}
