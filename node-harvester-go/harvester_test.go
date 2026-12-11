package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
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
