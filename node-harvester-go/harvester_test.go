package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestParseAndFilterProxyURIs(t *testing.T) {
	realityURI := "vless://11111111-1111-1111-1111-111111111111@198.51.100.20:443?security=reality&sni=www.microsoft.com&pbk=AbCdEf123456&sid=12ab&fp=chrome#DE-Frankfurt"
	cand, ok := ParseProxyURI(realityURI, "soroush-reality", 1)
	if !ok {
		t.Fatalf("expected valid VLESS Reality URI to parse")
	}
	if cand.Protocol != "vless" || cand.Port != 443 || cand.CountryHint != "DE" {
		t.Fatalf("unexpected candidate fields: %+v", cand)
	}
	if cand.PriorityScore < 60 {
		t.Fatalf("expected Reality priority boost, got %d", cand.PriorityScore)
	}

	// Reject bare non-TLS VLESS
	bareVLESS := "vless://11111111-1111-1111-1111-111111111111@198.51.100.20:80?security=none#Insecure"
	if _, ok := ParseProxyURI(bareVLESS, "test", 2); ok {
		t.Fatalf("expected non-TLS VLESS to be rejected")
	}

	// Reject private/bogon IPs (SSRF protection)
	for _, bad := range []string{
		"trojan://secret@127.0.0.1:443?sni=example.com#Local",
		"trojan://secret@10.0.0.5:443?sni=example.com#RFC1918",
		"trojan://secret@192.168.1.10:443?sni=example.com#LAN",
		"trojan://secret@169.254.169.254:443?sni=example.com#Meta",
		"hy2://pass@100.64.0.1:443?sni=example.com#CGNAT",
	} {
		if _, ok := ParseProxyURI(bad, "test", 2); ok {
			t.Fatalf("expected bogon/private URI to be rejected: %s", bad)
		}
	}

	// Hysteria2 & TUIC
	hy2, ok := ParseProxyURI("hy2://hunter2@203.0.113.40:8443?sni=cdn.example.com#NL-Amsterdam", "soroush-hysteria", 1)
	if !ok || hy2.Protocol != "hysteria2" || hy2.CountryHint != "NL" {
		t.Fatalf("expected valid hy2 candidate, got ok=%v cand=%+v", ok, hy2)
	}

	tuic, ok := ParseProxyURI("tuic://22222222-2222-2222-2222-222222222222:pass@203.0.113.41:443?sni=edge.example.com#FI-Helsinki", "soroush-hysteria", 1)
	if !ok || tuic.Protocol != "tuic" || tuic.CountryHint != "FI" {
		t.Fatalf("expected valid tuic candidate, got ok=%v cand=%+v", ok, tuic)
	}
}

func TestExtractBase64SingboxAndClashYAML(t *testing.T) {
	src := SourceConfig{ID: "mixed-feed", Priority: 1, Enabled: true}

	// Base64 subscription
	rawLines := "trojan://pass123@198.51.100.30:443?sni=cdn.example.net#FR-Paris\n"
	b64 := base64.StdEncoding.EncodeToString([]byte(rawLines))
	fromB64 := ExtractCandidatesFromPayload(src, b64)
	if len(fromB64) != 1 || fromB64[0].Protocol != "trojan" {
		t.Fatalf("expected 1 trojan from base64, got %d", len(fromB64))
	}

	// sing-box JSON
	sbJSON := `{"outbounds":[{"type":"hysteria2","tag":"SE-Stockholm","server":"198.51.100.31","server_port":443,"password":"pw","tls":{"enabled":true,"server_name":"edge.se.example.com"}}]}`
	fromJSON := ExtractCandidatesFromPayload(src, sbJSON)
	if len(fromJSON) != 1 || fromJSON[0].CountryHint != "SE" {
		t.Fatalf("expected 1 hy2 from sing-box JSON, got %+v", fromJSON)
	}

	// Clash YAML
	clashYAML := "proxies:\n  - {name: 'DE-Edge', type: trojan, server: 198.51.100.32, port: 443, password: 'pw2', sni: 'edge.de.example.com'}\n"
	fromClash := ExtractCandidatesFromPayload(src, clashYAML)
	if len(fromClash) != 1 || fromClash[0].Server != "198.51.100.32" {
		t.Fatalf("expected 1 trojan from Clash YAML, got %+v", fromClash)
	}
}

func TestDeduplicationAndPriorityOrdering(t *testing.T) {
	u1 := "vless://11111111-1111-1111-1111-111111111111@198.51.100.20:443?security=reality&sni=www.microsoft.com&pbk=PUB1&sid=ab#DE"
	u2 := "trojan://secret@198.51.100.21:443?sni=example.com#NL"

	c1Low, _ := ParseProxyURI(u1, "low-prio", 2)
	c1High, _ := ParseProxyURI(u1, "high-prio", 1)
	c2, _ := ParseProxyURI(u2, "high-prio", 1)

	deduped := DeduplicateAndCap([]Candidate{*c1Low, *c2, *c1High}, 10)
	if len(deduped) != 2 {
		t.Fatalf("expected 2 unique candidates, got %d", len(deduped))
	}
	if deduped[0].Protocol != "vless" || deduped[0].SourceID != "high-prio" {
		t.Fatalf("expected Reality high-priority node first, got %+v", deduped[0])
	}
}

func TestQualityGatesSanctionedGeoAndRanking(t *testing.T) {
	// 1/2 probes pass under 1800ms -> PASS
	n1, ok := EvaluateProbeQuality([]int{420}, 2, "DE", 1800, "vless", "singbox_verified")
	if !ok || n1.PacketLossPct != 50.0 {
		t.Fatalf("expected 1/2 probe pass with 50%% loss, got ok=%v node=%+v", ok, n1)
	}

	// Latency > 1800ms -> REJECT
	if _, ok := EvaluateProbeQuality([]int{1950, 2100}, 2, "DE", 1800, "vless", "singbox_verified"); ok {
		t.Fatalf("expected >1800ms node to fail quality gate")
	}

	// Sanctioned countries -> REJECT
	for _, cc := range []string{"IR", "CN", "KP", "SY", "CU"} {
		if _, ok := EvaluateProbeQuality([]int{80, 90}, 2, cc, 1800, "vless", "singbox_verified"); ok {
			t.Fatalf("expected sanctioned country %s to be rejected", cc)
		}
	}

	// Ranking prioritizes singbox_verified, then lower loss, then lower latency
	nFast, _ := EvaluateProbeQuality([]int{95, 105}, 2, "DE", 1800, "vless", "singbox_verified")
	nFallback, _ := EvaluateProbeQuality([]int{40}, 1, "NL", 1200, "vless", "tcp_tls_fallback")
	ranked := RankTestedNodes([]TestedNode{nFallback, n1, nFast}, 40)
	if len(ranked) != 3 || ranked[0].AvgLatencyMs != 100 || ranked[2].QualityTier != "tcp_tls_fallback" {
		t.Fatalf("unexpected ranking order: %+v", ranked)
	}
}

func TestFallbackTriggeredAndWorkerSyncContract(t *testing.T) {
	// Start local TCP listener so TCP fallback passes deterministically without external network
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			_ = conn.Close()
		}
	}()
	tcpAddr := ln.Addr().(*net.TCPAddr)

	cand := Candidate{
		Fingerprint: "abc123fingerprint",
		SourceID:    "unit-test",
		Protocol:    "hysteria2",
		Server:      "127.0.0.1",
		Port:        tcpAddr.Port,
		CountryHint: "DE",
		Outbound:    map[string]any{"type": "hysteria2", "server": "127.0.0.1", "server_port": tcpAddr.Port},
		RawLink:     "hy2://pw@127.0.0.1:443#DE",
	}

	opts := DefaultProbeOptions()
	opts.Workers = 4
	opts.FallbackThreshold = 10
	opts.FallbackTimeoutMs = 1200

	// Pass empty singboxBin so sing-box yields 0 and fallback triggers cleanly
	ranked, metrics := ProbeCandidates(context.Background(), "", []Candidate{cand}, opts)
	if !metrics.FallbackTriggered || metrics.FallbackPassed != 1 || len(ranked) != 1 {
		t.Fatalf("expected fallback to verify 1 node, metrics=%+v ranked=%d", metrics, len(ranked))
	}

	// Verify POST /api/admin/sync-harvested-nodes contract
	var receivedAuth, receivedHeader string
	var receivedBody SyncPayload
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/api/admin/sync-harvested-nodes" {
			t.Errorf("unexpected route: %s %s", r.Method, r.URL.Path)
		}
		receivedAuth = r.Header.Get("Authorization")
		receivedHeader = r.Header.Get("X-Harvester-Secret")
		if err := json.NewDecoder(r.Body).Decode(&receivedBody); err != nil {
			t.Errorf("decode body: %v", err)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true,"synced_count":1,"active_count":1}`))
	}))
	defer srv.Close()

	resp, err := SyncHarvestedNodes(context.Background(), srv.URL, "top-secret-token", ranked)
	if err != nil || !resp.OK || resp.SyncedCount != 1 {
		t.Fatalf("sync failed: resp=%+v err=%v", resp, err)
	}
	if receivedAuth != "Bearer top-secret-token" || receivedHeader != "top-secret-token" {
		t.Fatalf("auth headers mismatch: auth=%q header=%q", receivedAuth, receivedHeader)
	}
	if receivedBody.Runner != HarvesterRunnerID || len(receivedBody.Nodes) != 1 || receivedBody.Nodes[0].FingerprintSHA256 != "abc123fingerprint" {
		t.Fatalf("sync body mismatch: %+v", receivedBody)
	}
}

func TestTelegramWebPreviewScrapingAndSanitization(t *testing.T) {
	previewURL, username, ok := NormalizeTelegramPreviewURL("@MeliProxyy")
	if !ok || username != "meliproxyy" || previewURL != "https://t.me/s/meliproxyy" {
		t.Fatalf("unexpected telegram URL normalization: ok=%v user=%q url=%q", ok, username, previewURL)
	}

	rawHTML := `
	<html><body>
	<div class="tgme_widget_message_text js-message_text" dir="auto">
		Fresh nodes:<br/>
		<code>vless://11111111-1111-1111-1111-111111111111@198.51.100.77:443?security=reality&amp;sni=www.microsoft.com&amp;pbk=PUBKEY123&amp;sid=aa&amp;dns=8.8.8.8#DE-Node</code><br/>
		ss://YWVzLTEyOC1nY206c2VjcmV0QDE5OC41MS41MDAuNTA6ODM4OA==#NL-SS<br/>
		ss://YWVzLTEyOC1nY206c2VjcmV0@198.51.100.88:8388/?plugin=v2ray-plugin%3Bmode%3Dwebsocket#DE-SS
	</div>
	</body></html>`

	src := SourceConfig{
		ID:            "tg:meliproxyy",
		URL:           "https://t.me/s/meliproxyy",
		SourceType:    "telegram",
		SourceChannel: "meliproxyy",
		Priority:      1,
		Enabled:       true,
	}
	extracted := ExtractCandidatesFromTelegramHTML(src, rawHTML, 50)
	if len(extracted) != 2 {
		t.Fatalf("expected 2 valid nodes (vless + valid ss, skipping invalid IP 500), got %d: %+v", len(extracted), extracted)
	}

	vlessCand := extracted[0]
	if vlessCand.Protocol != "vless" || vlessCand.SourceType != "telegram" || vlessCand.SourceChannel != "meliproxyy" {
		t.Fatalf("unexpected vless telegram metadata: %+v", vlessCand)
	}
	if strings.Contains(vlessCand.RawLink, "dns=") {
		t.Fatalf("expected unsafe dns= query parameter to be stripped from raw link: %s", vlessCand.RawLink)
	}

	ssCand := extracted[1]
	if ssCand.Protocol != "shadowsocks" || ssCand.Server != "198.51.100.88" || ssCand.Port != 8388 {
		t.Fatalf("unexpected SIP002 shadowsocks candidate: %+v", ssCand)
	}
	if ssCand.Outbound["plugin"] != "v2ray-plugin" {
		t.Fatalf("expected parsed shadowsocks plugin, got %+v", ssCand.Outbound)
	}
}

func TestStrictDedupSanitizationAnd800MsThreshold(t *testing.T) {
	// Strict dedup by protocol + host + port + credential even if SNI/fragment differ
	c1, ok1 := ParseProxyURI("vless://11111111-1111-1111-1111-111111111111@198.51.100.90:443?security=tls&sni=a.example.com#TagA", "tg:meliproxyy", 1)
	c2, ok2 := ParseProxyURI("vless://11111111-1111-1111-1111-111111111111@198.51.100.90:443?security=tls&sni=b.example.com#TagB", "other", 2)
	if !ok1 || !ok2 {
		t.Fatalf("expected both VLESS URIs to parse")
	}
	if c1.Fingerprint != c2.Fingerprint {
		t.Fatalf("expected identical fingerprint for same protocol+host+port+credential: %s vs %s", c1.Fingerprint, c2.Fingerprint)
	}
	deduped := DeduplicateAndCap([]Candidate{*c2, *c1}, 10)
	if len(deduped) != 1 || deduped[0].SourceID != "tg:meliproxyy" {
		t.Fatalf("expected strict deduplication keeping higher-priority candidate, got %+v", deduped)
	}

	// SanitizeOutbound strips unsafe DNS/routing overrides from sing-box JSON
	sbJSON := `{"outbounds":[{"type":"shadowsocks","tag":"DE-SS","server":"198.51.100.91","server_port":8388,"method":"aes-256-gcm","password":"pw","dns":{"servers":["1.1.1.1"]},"domain_resolver":"custom-dns","route":{"final":"block"}}]}`
	parsedJSON := ExtractCandidatesFromPayload(SourceConfig{ID: "tg:meliproxyy", SourceType: "telegram", SourceChannel: "meliproxyy", Priority: 1}, sbJSON)
	if len(parsedJSON) != 1 {
		t.Fatalf("expected 1 sanitized shadowsocks candidate, got %d", len(parsedJSON))
	}
	for _, forbidden := range []string{"dns", "domain_resolver", "route"} {
		if _, exists := parsedJSON[0].Outbound[forbidden]; exists {
			t.Fatalf("expected forbidden field %q to be stripped from outbound", forbidden)
		}
	}

	// Legacy ss:// parsing & weak cipher rejection
	legacyB64 := base64.StdEncoding.EncodeToString([]byte("chacha20-ietf-poly1305:mysecret@203.0.113.99:9000"))
	ssLegacy, ok := ParseProxyURI("ss://"+legacyB64+"#FI-Legacy", "tg:meliproxyy", 1)
	if !ok || ssLegacy.Protocol != "shadowsocks" || ssLegacy.CountryHint != "FI" {
		t.Fatalf("expected legacy ss:// to parse, got ok=%v cand=%+v", ok, ssLegacy)
	}
	weakB64 := base64.StdEncoding.EncodeToString([]byte("none:pw@203.0.113.99:9000"))
	if _, ok := ParseProxyURI("ss://"+weakB64+"#Weak", "test", 1); ok {
		t.Fatalf("expected cipher 'none' ss:// URI to be rejected")
	}

	// Strict 800ms latency gate & 5s default timeout
	defOpts := DefaultProbeOptions()
	if defOpts.ProbeTimeoutMs != 5000 || defOpts.MaxLatencyMs != 800 {
		t.Fatalf("unexpected default probe options: %+v", defOpts)
	}
	if _, ok := EvaluateProbeQuality([]int{850}, 1, "DE", 800, "vless", "singbox_verified"); ok {
		t.Fatalf("expected >800ms node to be rejected")
	}
	if n, ok := EvaluateProbeQuality([]int{320}, 1, "DE", 800, "shadowsocks", "singbox_verified"); !ok || n.AvgLatencyMs != 320 {
		t.Fatalf("expected 320ms shadowsocks node to pass, got ok=%v node=%+v", ok, n)
	}

	// MergeTelegramChannels allows Turso dynamic toggle to disable a channel from sources.json
	merged := MergeTelegramChannels(
		[]TelegramChannelConfig{{Username: "meliproxyy", Enabled: true, Priority: 1}},
		[]TelegramChannelConfig{{Username: "meliproxyy", Enabled: false, Priority: 1}, {Username: "channel_b", Enabled: true, Priority: 2}},
		"",
	)
	if len(merged) != 2 || merged[0].Username != "meliproxyy" || merged[0].Enabled || !merged[1].Enabled {
		t.Fatalf("unexpected merged telegram channels: %+v", merged)
	}
}

func TestHostAndIPValidationAcrossProtocols(t *testing.T) {
	validHosts := []string{
		"198.51.100.77",
		"[2001:db8::1]",
		"2001:db8::1",
		"edge.example.com",
		"sub-1.vpn-node.org",
	}
	for _, h := range validHosts {
		if !isValidNodeHost(h) {
			t.Fatalf("expected valid host %q to be accepted", h)
		}
	}

	invalidHosts := []string{
		"",
		"   ",
		"198.51.500.50",
		"999.999.999.999",
		"1.2.3",
		"1.2.3.4.5",
		"0.0.0.0",
		"127.0.0.1",
		"[::1]",
		"[::]",
		"224.0.0.1",
		"[ff02::1]",
		"not-a-domain",
		"example.123",
		"-bad.example.com",
		"bad..example.com",
		"[2001:db8::1",
		"bad host.com",
		"bad\nhost.com",
		"router.local",
	}
	for _, h := range invalidHosts {
		if isValidNodeHost(h) {
			t.Fatalf("expected invalid host %q to be rejected", h)
		}
	}

	// Ensure malformed dotted-quad IP is rejected across all 6 proxy URI schemes
	badSSLegacy := base64.StdEncoding.EncodeToString([]byte("aes-128-gcm:secret@198.51.500.50:8388"))
	badVMessJSON := base64.StdEncoding.EncodeToString([]byte(`{"v":"2","ps":"DE","add":"198.51.500.50","port":"443","id":"11111111-1111-1111-1111-111111111111","net":"tcp","tls":"tls","sni":"example.com"}`))
	for _, uri := range []string{
		"ss://" + badSSLegacy + "#BadSS",
		"vless://11111111-1111-1111-1111-111111111111@198.51.500.50:443?security=tls&sni=example.com#BadVLESS",
		"vmess://" + badVMessJSON,
		"trojan://secret@198.51.500.50:443?sni=example.com#BadTrojan",
		"hy2://secret@198.51.500.50:443?sni=example.com#BadHy2",
		"tuic://11111111-1111-1111-1111-111111111111:secret@198.51.500.50:443?sni=example.com#BadTUIC",
	} {
		if _, ok := ParseProxyURI(uri, "test", 1); ok {
			t.Fatalf("expected malformed host URI to be rejected: %s", uri)
		}
	}
}

func TestTursoBatchedPipelineAnd48hStalePruning(t *testing.T) {
	nodes := make([]TestedNode, 0, 25)
	for i := 0; i < 25; i++ {
		nodes = append(nodes, TestedNode{
			Candidate: Candidate{
				Fingerprint: fmt.Sprintf("fp_%02d_abcdef", i),
				SourceID:    "tg:meliproxyy",
				SourceType:  "telegram",
				Protocol:    "vless",
				Server:      fmt.Sprintf("198.51.100.%d", i+1),
				Port:        443,
				Outbound: map[string]any{
					"type":   "vless",
					"server": fmt.Sprintf("198.51.100.%d", i+1),
					"dns":    map[string]any{"servers": []string{"1.1.1.1"}},
				},
			},
			AvgLatencyMs: 60 + i,
			QualityScore: 95,
			QualityTier:  "singbox_verified",
			CountryCode:  "DE",
			VerifiedAt:   "2026-12-12T04:00:00Z",
			Passed:       true,
		})
	}

	var receivedAuth string
	var reqCount int
	var capturedSQL []string
	var capturedDeleteArg string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reqCount++
		receivedAuth = r.Header.Get("Authorization")
		if r.URL.Path != "/v2/pipeline" {
			t.Errorf("expected /v2/pipeline, got %s", r.URL.Path)
		}
		var payload struct {
			Requests []struct {
				Type string `json:"type"`
				Stmt struct {
					SQL  string `json:"sql"`
					Args []struct {
						Type  string `json:"type"`
						Value any    `json:"value"`
					} `json:"args"`
				} `json:"stmt"`
			} `json:"requests"`
		}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Errorf("decode hrana payload: %v", err)
		}
		for _, item := range payload.Requests {
			if item.Type == "execute" {
				capturedSQL = append(capturedSQL, item.Stmt.SQL)
				if strings.HasPrefix(item.Stmt.SQL, "DELETE FROM harvested_nodes") && len(item.Stmt.Args) == 1 {
					if s, ok := item.Stmt.Args[0].Value.(string); ok {
						capturedDeleteArg = s
					} else {
						capturedDeleteArg = fmt.Sprint(item.Stmt.Args[0].Value)
					}
				}
			}
		}
		w.Header().Set("Content-Type", "application/json")
		// BEGIN + 2 INSERT chunks + DELETE (3 affected rows) + COMMIT + close
		_, _ = w.Write([]byte(`{"results":[
			{"type":"ok","response":{"result":{"affected_row_count":0}}},
			{"type":"ok","response":{"result":{"affected_row_count":20}}},
			{"type":"ok","response":{"result":{"affected_row_count":5}}},
			{"type":"ok","response":{"result":{"affected_row_count":3}}},
			{"type":"ok","response":{"result":{"affected_row_count":0}}},
			{"type":"ok","response":{"result":{"affected_row_count":0}}}
		]}`))
	}))
	defer srv.Close()

	res := SyncNodesToTursoBatched(context.Background(), srv.URL, "turso-secret", nodes, "2026-12-12T04:00:00Z")
	if !res.OK {
		t.Fatalf("expected Turso batch sync OK, got %+v", res)
	}
	if reqCount != 1 {
		t.Fatalf("expected single HTTP /v2/pipeline request, got %d", reqCount)
	}
	if receivedAuth != "Bearer turso-secret" {
		t.Fatalf("unexpected auth header: %q", receivedAuth)
	}
	if res.BatchedChunks != 2 || res.UpsertedCount != 25 || res.StaleDeleted != 3 {
		t.Fatalf("unexpected Turso sync counts: %+v", res)
	}
	if len(capturedSQL) != 5 || capturedSQL[0] != "BEGIN" || capturedSQL[len(capturedSQL)-1] != "COMMIT" {
		t.Fatalf("expected BEGIN, 2x INSERT, DELETE, COMMIT; got %d stmts", len(capturedSQL))
	}
	if capturedDeleteArg != "2026-12-10T04:00:00Z" {
		t.Fatalf("expected exact 48h stale cutoff 2026-12-10T04:00:00Z, got %q", capturedDeleteArg)
	}
}

func TestBuildStaticNodesSnapshotCapAndDiversity(t *testing.T) {
	countries := []string{"DE", "NL", "FI", "US", "JP"}
	nodes := make([]TestedNode, 0, 70)
	for i := 0; i < 70; i++ {
		cc := countries[i%len(countries)]
		if i < 40 {
			cc = "DE"
		}
		nodes = append(nodes, TestedNode{
			Candidate: Candidate{
				Fingerprint: fmt.Sprintf("snapfp_%03d_xyz", i),
				Protocol:    "vless",
				Server:      fmt.Sprintf("203.0.113.%d", (i%250)+1),
				Port:        443,
				Outbound: map[string]any{
					"type":   "vless",
					"server": fmt.Sprintf("203.0.113.%d", (i%250)+1),
					"dns":    map[string]any{"servers": []string{"8.8.8.8"}},
					"route":  map[string]any{"final": "direct"},
				},
			},
			AvgLatencyMs: 30 + i,
			QualityScore: 98,
			QualityTier:  "singbox_verified",
			CountryCode:  cc,
			VerifiedAt:   "2026-12-12T04:00:00Z",
			Passed:       true,
		})
	}

	snap := BuildStaticNodesSnapshot(nodes, "2026-12-12T04:00:00Z", MaxStaticSnapshotNodes)
	if snap.SchemaVersion != 1 || snap.TotalNodes != 50 || len(snap.Nodes) != 50 {
		t.Fatalf("expected capped 50-node snapshot, got schema=%d total=%d len=%d", snap.SchemaVersion, snap.TotalNodes, len(snap.Nodes))
	}
	seenCountries := make(map[string]bool)
	for _, n := range snap.Nodes {
		seenCountries[n.CountryCode] = true
		if _, hasDNS := n.OutboundJSON["dns"]; hasDNS {
			t.Fatalf("expected dns to be stripped from snapshot outbound: %+v", n.OutboundJSON)
		}
		if _, hasRoute := n.OutboundJSON["route"]; hasRoute {
			t.Fatalf("expected route to be stripped from snapshot outbound: %+v", n.OutboundJSON)
		}
	}
	if len(seenCountries) < 4 {
		t.Fatalf("expected diverse country selection in snapshot, got %+v", seenCountries)
	}
}

func TestBuildCanonicalRawLinkPreservesRealityTransportAndShadowsocks(t *testing.T) {
	realityOB := map[string]any{
		"type":        "vless",
		"tag":         "DE Frankfurt #1",
		"server":      "198.51.100.77",
		"server_port": 443,
		"uuid":        "11111111-1111-1111-1111-111111111111",
		"flow":        "xtls-rprx-vision",
		"tls": map[string]any{
			"enabled":     true,
			"server_name": "www.microsoft.com",
			"utls":        map[string]any{"enabled": true, "fingerprint": "chrome"},
			"reality":     map[string]any{"enabled": true, "public_key": "MyPubKeyABC123", "short_id": "deadbeef"},
		},
		"transport": map[string]any{
			"type":    "ws",
			"path":    "/sentra-ws",
			"headers": map[string]any{"Host": "cdn.example.net"},
		},
	}
	vlessURI := BuildCanonicalRawLinkFromOutbound(realityOB, "fallback")
	for _, want := range []string{
		"vless://11111111-1111-1111-1111-111111111111@198.51.100.77:443?",
		"security=reality",
		"pbk=MyPubKeyABC123",
		"sid=deadbeef",
		"fp=chrome",
		"sni=www.microsoft.com",
		"flow=xtls-rprx-vision",
		"type=ws",
		"path=%2Fsentra-ws",
		"host=cdn.example.net",
		"#DE+Frankfurt+%231",
	} {
		if !strings.Contains(vlessURI, want) {
			t.Fatalf("expected VLESS URI to contain %q, got %q", want, vlessURI)
		}
	}

	// Malformed Reality missing public_key must be rejected
	brokenReality := map[string]any{
		"type":        "vless",
		"server":      "198.51.100.78",
		"server_port": 443,
		"uuid":        "11111111-1111-1111-1111-111111111111",
		"tls": map[string]any{
			"enabled":     true,
			"server_name": "www.microsoft.com",
			"reality":     map[string]any{"enabled": true, "public_key": ""},
		},
	}
	if got := BuildCanonicalRawLinkFromOutbound(brokenReality, "bad"); got != "" {
		t.Fatalf("expected malformed Reality outbound to return empty URI, got %q", got)
	}

	// Shadowsocks must encode method:password
	ssOB := map[string]any{
		"type":        "shadowsocks",
		"tag":         "NL-SS",
		"server":      "198.51.100.79",
		"server_port": 8388,
		"method":      "chacha20-ietf-poly1305",
		"password":    "hunter2",
	}
	ssURI := BuildCanonicalRawLinkFromOutbound(ssOB, "fallback")
	wantCred := base64.StdEncoding.EncodeToString([]byte("chacha20-ietf-poly1305:hunter2"))
	if !strings.HasPrefix(ssURI, "ss://"+wantCred+"@198.51.100.79:8388#") {
		t.Fatalf("expected Shadowsocks URI with base64(method:password), got %q", ssURI)
	}
}

func TestPurgeAllDeletesTursoUpstashAndWorker(t *testing.T) {
	var tursoSQLs []string
	tursoSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Requests []struct {
				Stmt struct {
					SQL string `json:"sql"`
				} `json:"stmt"`
			} `json:"requests"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		for _, req := range body.Requests {
			if req.Stmt.SQL != "" {
				tursoSQLs = append(tursoSQLs, req.Stmt.SQL)
			}
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"results":[{"type":"ok","response":{"result":{}}},{"type":"ok","response":{"result":{"rows":[[{"type":"integer","value":"12"}]]}}},{"type":"ok","response":{"result":{"affected_row_count":12}}},{"type":"ok","response":{"result":{"affected_row_count":4}}},{"type":"ok","response":{"result":{}}}]}`))
	}))
	defer tursoSrv.Close()

	upstashCalls := 0
	upstashSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstashCalls++
		var cmd []any
		_ = json.NewDecoder(r.Body).Decode(&cmd)
		w.Header().Set("Content-Type", "application/json")
		if len(cmd) > 0 && cmd[0] == "SCAN" {
			_, _ = w.Write([]byte(`{"result":["0",["cache:nodes:v1","cache:sub:all"]]}`))
			return
		}
		if len(cmd) > 0 && cmd[0] == "DEL" {
			_, _ = w.Write([]byte(`{"result":2}`))
			return
		}
		_, _ = w.Write([]byte(`{"result":1}`))
	}))
	defer upstashSrv.Close()

	workerCalled := false
	workerSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/admin/nodes/purge" || r.Header.Get("Authorization") != "Bearer test-admin-secret" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		workerCalled = true
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"purged":true,"deleted_rows":12}`))
	}))
	defer workerSrv.Close()

	res, err := PurgeAll(context.Background(), PurgeConfig{
		TursoURL:     tursoSrv.URL,
		TursoToken:   "turso-tok",
		UpstashURL:   upstashSrv.URL,
		UpstashToken: "upstash-tok",
		WorkerURL:    workerSrv.URL,
		WorkerSecret: "test-admin-secret",
	})
	if err != nil {
		t.Fatalf("PurgeAll returned unexpected error: %v", err)
	}
	if !res.Purged || res.TursoDeletedNodes != 12 || res.TursoDeletedHistory != 4 || !workerCalled || upstashCalls == 0 {
		t.Fatalf("unexpected PurgeAll result: %+v (workerCalled=%v, upstashCalls=%d)", res, workerCalled, upstashCalls)
	}
	if len(tursoSQLs) < 4 {
		t.Fatalf("expected transactional Turso DELETE statements, got %+v", tursoSQLs)
	}
}

func TestBuildAndSyncIntelligenceSnapshot(t *testing.T) {
	snap := BuildIntelligenceSnapshot(context.Background(), nil, true, time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC))
	if snap.SchemaVersion != 1 || snap.Version == "" {
		t.Fatalf("unexpected snapshot metadata: %+v", snap)
	}
	if len(snap.IranISPs) != 20 {
		t.Fatalf("expected 20 Iranian ISPs, got %d", len(snap.IranISPs))
	}
	if len(snap.SmartDNS.Domestic) != 6 || len(snap.SmartDNS.GlobalEncrypted) != 4 {
		t.Fatalf("expected 6 domestic and 4 global Smart DNS entries, got %d / %d", len(snap.SmartDNS.Domestic), len(snap.SmartDNS.GlobalEncrypted))
	}
	if len(snap.IranCIDRs) < 40 {
		t.Fatalf("expected >= 40 validated Iranian CIDRs, got %d", len(snap.IranCIDRs))
	}
	for _, cidr := range snap.IranCIDRs {
		if _, _, err := net.ParseCIDR(cidr); err != nil {
			t.Fatalf("invalid CIDR in snapshot: %q (%v)", cidr, err)
		}
	}
	foundGames := map[string]bool{}
	for _, g := range snap.GameProfiles {
		foundGames[g.ID] = true
	}
	for _, reqID := range []string{"robrun", "poe1", "poe2"} {
		if !foundGames[reqID] {
			t.Fatalf("missing dedicated game routing profile %q", reqID)
		}
	}

	tursoHit := false
	tursoSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tursoHit = true
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"results":[{"type":"ok"},{"type":"ok"}]}`))
	}))
	defer tursoSrv.Close()

	if err := SyncIntelligenceToTurso(context.Background(), tursoSrv.Client(), tursoSrv.URL, "tok", snap); err != nil {
		t.Fatalf("SyncIntelligenceToTurso failed: %v", err)
	}
	if !tursoHit {
		t.Fatalf("expected Turso Hrana endpoint to be called")
	}
}

