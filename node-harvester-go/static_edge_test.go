package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func makeSyntheticTestedNodes(count int) []TestedNode {
	countries := []string{"DE", "NL", "FI", "GB", "FR", "SE", "US", "TR"}
	out := make([]TestedNode, 0, count)
	for i := 0; i < count; i++ {
		cc := countries[i%len(countries)]
		server := fmt.Sprintf("198.51.%d.%d", (i/250)+1, (i%250)+1)
		port := 443 + (i % 10)
		uuid := fmt.Sprintf("11111111-2222-3333-4444-%012d", i+1)
		ob := map[string]any{
			"type":        "vless",
			"tag":         fmt.Sprintf("raw-%d", i+1),
			"server":      server,
			"server_port": port,
			"uuid":        uuid,
			"tls": map[string]any{
				"enabled":     true,
				"server_name": "learn.microsoft.com",
				"utls": map[string]any{
					"enabled":     true,
					"fingerprint": "chrome",
				},
			},
		}
		out = append(out, TestedNode{
			Candidate: Candidate{
				Fingerprint: fmt.Sprintf("fp-%04d", i+1),
				DedupKey:    fmt.Sprintf("vless|%s|%d", server, port),
				SourceID:    "test-feed",
				Protocol:    "vless",
				Server:      server,
				Port:        port,
				Outbound:    ob,
			},
			AvgLatencyMs: 60 + i,
			QualityScore: 98.0 - float64(i)*0.2,
			QualityTier:  "tier1",
			CountryCode:  cc,
			VerifiedAt:   "2026-12-31T00:00:00Z",
			Passed:       true,
		})
	}
	return out
}

func TestPublishStaticEdgeBundle_ShardsHeadersAndIosCap(t *testing.T) {
	tmpRoot := t.TempDir()
	assetsDir := filepath.Join(tmpRoot, "edge-static")
	outDir := filepath.Join(tmpRoot, "edge-dist")

	if err := os.MkdirAll(filepath.Join(assetsDir, "v1"), 0o755); err != nil {
		t.Fatalf("mkdir assetsDir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(assetsDir, "open.html"), []byte("<!doctype html><html>ok</html>"), 0o644); err != nil {
		t.Fatalf("write open.html: %v", err)
	}
	if err := os.WriteFile(filepath.Join(assetsDir, "v1", "intelligence.json"), []byte(`{"success":true,"version":"test"}`), 0o644); err != nil {
		t.Fatalf("write intelligence.json: %v", err)
	}

	nodes := makeSyntheticTestedNodes(120)
	res, err := PublishStaticEdgeBundle(nodes, assetsDir, outDir, "2026-12-31T00:00:00Z")
	if err != nil {
		t.Fatalf("PublishStaticEdgeBundle failed: %v", err)
	}
	if res.ShardCount != StaticEdgeShardCount {
		t.Fatalf("expected %d shards, got %d", StaticEdgeShardCount, res.ShardCount)
	}
	if res.PoolSize != 120 {
		t.Fatalf("expected pool size 120, got %d", res.PoolSize)
	}
	if res.CopiedAssets != 2 {
		t.Fatalf("expected 2 copied static assets, got %d", res.CopiedAssets)
	}

	uniqueHiddifyPayloads := make(map[string]struct{}, StaticEdgeShardCount)

	for s := 0; s < StaticEdgeShardCount; s++ {
		// 1) Hiddify base64 URI shard
		hidBytes, err := os.ReadFile(filepath.Join(outDir, "free", "hiddify", fmt.Sprintf("s%d.txt", s)))
		if err != nil {
			t.Fatalf("read hiddify shard s%d: %v", s, err)
		}
		rawEncoded := strings.TrimSpace(string(hidBytes))
		if rawEncoded == "" {
			t.Fatalf("hiddify shard s%d is empty", s)
		}
		uniqueHiddifyPayloads[rawEncoded] = struct{}{}

		decoded, err := base64.StdEncoding.DecodeString(rawEncoded)
		if err != nil {
			t.Fatalf("decode hiddify base64 s%d: %v", s, err)
		}
		lines := strings.Split(strings.TrimSpace(string(decoded)), "\n")
		if len(lines) != StaticEdgeTargetNodesPerShard {
			t.Fatalf("shard s%d expected %d URIs, got %d", s, StaticEdgeTargetNodesPerShard, len(lines))
		}
		for _, line := range lines {
			if !strings.HasPrefix(line, "vless://") {
				t.Fatalf("shard s%d unexpected URI line: %s", s, line)
			}
		}

		// 2) sing-box full JSON shard
		sbBytes, err := os.ReadFile(filepath.Join(outDir, "free", "singbox", fmt.Sprintf("s%d.json", s)))
		if err != nil {
			t.Fatalf("read singbox shard s%d: %v", s, err)
		}
		var sbCfg struct {
			Outbounds []map[string]any `json:"outbounds"`
			Route     struct {
				Final string           `json:"final"`
				Rules []map[string]any `json:"rules"`
			} `json:"route"`
		}
		if err := json.Unmarshal(sbBytes, &sbCfg); err != nil {
			t.Fatalf("invalid singbox JSON s%d: %v", s, err)
		}
		if sbCfg.Route.Final != "SentraVPN" {
			t.Fatalf("shard s%d expected route.final=SentraVPN, got %q", s, sbCfg.Route.Final)
		}
		concreteCount := 0
		hasSelector := false
		hasUrltest := false
		hasDirect := false
		for _, ob := range sbCfg.Outbounds {
			switch asString(ob["type"]) {
			case "selector":
				hasSelector = true
			case "urltest":
				hasUrltest = true
			case "direct":
				hasDirect = true
			case "vless", "vmess", "trojan", "hysteria2", "tuic", "shadowsocks":
				concreteCount++
			}
		}
		if !hasSelector || !hasUrltest || !hasDirect {
			t.Fatalf("shard s%d missing core outbounds (selector=%v urltest=%v direct=%v)", s, hasSelector, hasUrltest, hasDirect)
		}
		if concreteCount != StaticEdgeTargetNodesPerShard {
			t.Fatalf("singbox shard s%d expected %d concrete proxies, got %d", s, StaticEdgeTargetNodesPerShard, concreteCount)
		}

		// 3) iOS OOM-safe sing-box JSON shard (<= 18 nodes)
		iosBytes, err := os.ReadFile(filepath.Join(outDir, "free", "ios", fmt.Sprintf("s%d.json", s)))
		if err != nil {
			t.Fatalf("read ios shard s%d: %v", s, err)
		}
		var iosCfg struct {
			Outbounds []map[string]any `json:"outbounds"`
		}
		if err := json.Unmarshal(iosBytes, &iosCfg); err != nil {
			t.Fatalf("invalid ios JSON s%d: %v", s, err)
		}
		iosConcrete := 0
		for _, ob := range iosCfg.Outbounds {
			switch asString(ob["type"]) {
			case "vless", "vmess", "trojan", "hysteria2", "tuic", "shadowsocks":
				iosConcrete++
			}
		}
		if iosConcrete == 0 || iosConcrete > StaticEdgeIosMaxNodes {
			t.Fatalf("ios shard s%d expected 1..%d concrete proxies, got %d", s, StaticEdgeIosMaxNodes, iosConcrete)
		}
	}

	if len(uniqueHiddifyPayloads) != StaticEdgeShardCount {
		t.Fatalf("expected %d distinct shard payloads, got %d", StaticEdgeShardCount, len(uniqueHiddifyPayloads))
	}

	// Verify _headers
	headersBytes, err := os.ReadFile(filepath.Join(outDir, "_headers"))
	if err != nil {
		t.Fatalf("read _headers: %v", err)
	}
	headersText := string(headersBytes)
	requiredDirectives := []string{
		"/free/*",
		"Subscription-Userinfo: upload=0; download=0; total=0; expire=0",
		"Profile-Update-Interval: 6",
		"Profile-Title: base64:U2VudHJhVlBOIEZyZWU=",
		"Profile-Web-Page-Url: https://t.me/sentraconnect_bot",
		"Cache-Control: public, max-age=300",
		"Access-Control-Allow-Origin: *",
		"/v1/intelligence.json",
		"Cache-Control: public, max-age=1800",
	}
	for _, directive := range requiredDirectives {
		if !strings.Contains(headersText, directive) {
			t.Fatalf("_headers missing directive %q", directive)
		}
	}

	// Verify copied static assets
	if _, err := os.Stat(filepath.Join(outDir, "open.html")); err != nil {
		t.Fatalf("expected copied open.html in outDir: %v", err)
	}
	if _, err := os.Stat(filepath.Join(outDir, "v1", "intelligence.json")); err != nil {
		t.Fatalf("expected copied v1/intelligence.json in outDir: %v", err)
	}
}
