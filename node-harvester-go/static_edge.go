package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	StaticEdgeShardCount          = 20
	StaticEdgeAnchorCount         = 5
	StaticEdgeMaxPoolNodes        = 200
	StaticEdgeTargetNodesPerShard = 25
	StaticEdgeIosMaxNodes         = 18
)

var staticIranDirectDomains = []string{
	".ir",
	".gov.ir",
	".co.ir",
	".bankmellat.ir",
	".bmi.ir",
	".shaparak.ir",
	".digikala.com",
	".snapp.ir",
	".divar.ir",
	".aparat.com",
	".torob.com",
	".bazar.ir",
	"shaparak.ir",
	"divar.ir",
	"digikala.com",
	"snapp.ir",
	"tamin.ir",
	"bmi.ir",
	"bki.ir",
	"mellatbank.ir",
	"tejaratbank.ir",
	"banksepah.ir",
	"saderatbank.ir",
	"bankmelli.ir",
	"parsian-bank.ir",
	"pasargadbank.ir",
	"samanbank.ir",
}

// StaticEdgePublishResult summarizes generated Cloudflare Pages static edge artifacts.
type StaticEdgePublishResult struct {
	OutDir         string `json:"out_dir"`
	PoolSize       int    `json:"pool_size"`
	ShardCount     int    `json:"shard_count"`
	IosMaxNodes    int    `json:"ios_max_nodes"`
	CopiedAssets   int    `json:"copied_assets"`
	HeadersWritten bool   `json:"headers_written"`
	GeneratedAt    string `json:"generated_at"`
}

// BuildStaticEdgeHeadersContent returns the Cloudflare Pages _headers rules for
// zero-Worker Free subscription shards and static intelligence JSON.
func BuildStaticEdgeHeadersContent() string {
	return strings.Join([]string{
		"/free/*",
		"  Subscription-Userinfo: upload=0; download=0; total=0; expire=0",
		"  Profile-Update-Interval: 6",
		"  Profile-Title: base64:U2VudHJhVlBOIEZyZWU=",
		"  Profile-Web-Page-Url: https://t.me/sentraconnect_bot",
		"  Cache-Control: public, max-age=300",
		"  Access-Control-Allow-Origin: *",
		"",
		"/v1/intelligence.json",
		"  Content-Type: application/json; charset=utf-8",
		"  Cache-Control: public, max-age=1800",
		"  Access-Control-Allow-Origin: *",
		"",
		"/open.html",
		"  Content-Type: text/html; charset=utf-8",
		"  Cache-Control: public, max-age=1800",
		"  X-Content-Type-Options: nosniff",
		"  Referrer-Policy: no-referrer",
		"",
	}, "\n")
}

// PublishStaticEdgeBundle builds 20 deterministic Free-tier shards across Hiddify URI,
// sing-box JSON, and iOS OOM-safe sing-box JSON formats, copies static assets from
// staticAssetsDir (e.g. edge-static/), and emits Cloudflare Pages _headers.
func PublishStaticEdgeBundle(
	nodes []TestedNode,
	staticAssetsDir string,
	outDir string,
	checkedAt string,
) (*StaticEdgePublishResult, error) {
	cleanOut := strings.TrimSpace(outDir)
	if cleanOut == "" {
		return nil, fmt.Errorf("static edge outDir is required")
	}

	pool := prepareStaticEdgePool(nodes, StaticEdgeMaxPoolNodes)
	if len(pool) == 0 {
		return nil, fmt.Errorf("no valid nodes available for static edge bundle")
	}

	hiddifyDir := filepath.Join(cleanOut, "free", "hiddify")
	singboxDir := filepath.Join(cleanOut, "free", "singbox")
	iosDir := filepath.Join(cleanOut, "free", "ios")

	for _, dir := range []string{hiddifyDir, singboxDir, iosDir} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return nil, fmt.Errorf("create dir %s: %w", dir, err)
		}
	}

	shards := BuildStaticEdgeShards(pool, StaticEdgeShardCount, StaticEdgeAnchorCount, StaticEdgeTargetNodesPerShard)
	for shardIdx, shardNodes := range shards {
		hiddifyPayload := BuildHiddifyBase64Payload(shardNodes)
		if err := os.WriteFile(filepath.Join(hiddifyDir, fmt.Sprintf("s%d.txt", shardIdx)), []byte(hiddifyPayload), 0o644); err != nil {
			return nil, fmt.Errorf("write hiddify shard s%d: %w", shardIdx, err)
		}

		singboxCfg := BuildStaticSingboxProfile(shardNodes, false)
		singboxBytes, err := json.Marshal(singboxCfg)
		if err != nil {
			return nil, fmt.Errorf("marshal singbox shard s%d: %w", shardIdx, err)
		}
		if err := os.WriteFile(filepath.Join(singboxDir, fmt.Sprintf("s%d.json", shardIdx)), singboxBytes, 0o644); err != nil {
			return nil, fmt.Errorf("write singbox shard s%d: %w", shardIdx, err)
		}

		iosNodes := shardNodes
		if len(iosNodes) > StaticEdgeIosMaxNodes {
			iosNodes = iosNodes[:StaticEdgeIosMaxNodes]
		}
		iosCfg := BuildStaticSingboxProfile(iosNodes, true)
		iosBytes, err := json.Marshal(iosCfg)
		if err != nil {
			return nil, fmt.Errorf("marshal ios shard s%d: %w", shardIdx, err)
		}
		if err := os.WriteFile(filepath.Join(iosDir, fmt.Sprintf("s%d.json", shardIdx)), iosBytes, 0o644); err != nil {
			return nil, fmt.Errorf("write ios shard s%d: %w", shardIdx, err)
		}
	}

	copiedAssets := 0
	resolvedAssetsDir := resolveStaticAssetsDir(staticAssetsDir)
	if resolvedAssetsDir != "" {
		count, err := copyDirContents(resolvedAssetsDir, cleanOut)
		if err != nil {
			return nil, fmt.Errorf("copy static assets from %s: %w", resolvedAssetsDir, err)
		}
		copiedAssets = count
	}

	headersPath := filepath.Join(cleanOut, "_headers")
	if err := os.WriteFile(headersPath, []byte(BuildStaticEdgeHeadersContent()), 0o644); err != nil {
		return nil, fmt.Errorf("write _headers: %w", err)
	}

	ts := strings.TrimSpace(checkedAt)
	if ts == "" {
		ts = time.Now().UTC().Format(time.RFC3339)
	}

	return &StaticEdgePublishResult{
		OutDir:         cleanOut,
		PoolSize:       len(pool),
		ShardCount:     len(shards),
		IosMaxNodes:    StaticEdgeIosMaxNodes,
		CopiedAssets:   copiedAssets,
		HeadersWritten: true,
		GeneratedAt:    ts,
	}, nil
}

// BuildStaticEdgeShards creates shardCount deterministic shards. Each shard includes up to
// anchorCount top-healthiest anchor nodes plus a distinct rotated slice of the remaining pool
// so total size reaches targetPerShard (when pool size allows).
func BuildStaticEdgeShards(
	pool []TestedNode,
	shardCount int,
	anchorCount int,
	targetPerShard int,
) [][]TestedNode {
	if shardCount <= 0 {
		shardCount = StaticEdgeShardCount
	}
	if anchorCount < 0 {
		anchorCount = 0
	}
	if targetPerShard < 1 {
		targetPerShard = StaticEdgeTargetNodesPerShard
	}
	if len(pool) == 0 {
		return make([][]TestedNode, shardCount)
	}

	if anchorCount > len(pool) {
		anchorCount = len(pool)
	}
	if anchorCount > targetPerShard {
		anchorCount = targetPerShard
	}

	anchors := pool[:anchorCount]
	rest := pool[anchorCount:]
	extraTarget := targetPerShard - len(anchors)
	if extraTarget > len(rest) {
		extraTarget = len(rest)
	}

	shards := make([][]TestedNode, shardCount)
	restLen := len(rest)

	// Compute a stride that distributes rotated windows cleanly across the full remaining pool.
	stride := 1
	if restLen >= shardCount {
		stride = restLen / shardCount
		if stride < 1 {
			stride = 1
		}
	}

	for s := 0; s < shardCount; s++ {
		shard := make([]TestedNode, 0, len(anchors)+extraTarget)
		seen := make(map[string]struct{}, len(anchors)+extraTarget)

		for _, a := range anchors {
			key := staticNodeIdentityKey(a)
			seen[key] = struct{}{}
			shard = append(shard, a)
		}

		if restLen > 0 && extraTarget > 0 {
			start := (s * stride) % restLen
			// Walk deterministically with a coprime/unit step to guarantee distinct slices per shard.
			for offset := 0; offset < restLen && len(shard) < len(anchors)+extraTarget; offset++ {
				cand := rest[(start+offset)%restLen]
				key := staticNodeIdentityKey(cand)
				if _, dup := seen[key]; dup {
					continue
				}
				seen[key] = struct{}{}
				shard = append(shard, cand)
			}
		}

		shards[s] = shard
	}

	return shards
}

// BuildHiddifyBase64Payload renders a standard base64-encoded URI subscription list
// (VLESS/VMess/Trojan/Hysteria2/TUIC/Shadowsocks) for Hiddify / v2rayNG / Streisand.
func BuildHiddifyBase64Payload(nodes []TestedNode) string {
	lines := make([]string, 0, len(nodes))
	countryCounters := make(map[string]int, len(nodes))

	for _, n := range nodes {
		country := normalizeStaticCountryCode(n.CountryCode)
		countryCounters[country]++
		tag := fmt.Sprintf("Sentra %s #%d", country, countryCounters[country])

		sanitized := SanitizeOutbound(n.Outbound)
		var uri string
		if len(sanitized) > 0 {
			cloned := cloneOutboundMap(sanitized)
			cloned["tag"] = tag
			uri = strings.TrimSpace(BuildCanonicalRawLinkFromOutbound(cloned, tag))
		}
		if uri == "" {
			uri = strings.TrimSpace(n.RawLink)
		}
		if uri != "" {
			lines = append(lines, uri)
		}
	}

	if len(lines) == 0 {
		return ""
	}
	return base64.StdEncoding.EncodeToString([]byte(strings.Join(lines, "\n")))
}

// BuildStaticSingboxProfile builds a clean sing-box 1.12+/1.14+ JSON profile with
// Auto-Best urltest, SentraVPN selector, Iran direct bypass, and loop-free split DNS.
func BuildStaticSingboxProfile(nodes []TestedNode, iosSafe bool) map[string]any {
	limit := len(nodes)
	if iosSafe && limit > StaticEdgeIosMaxNodes {
		limit = StaticEdgeIosMaxNodes
	}

	countryCounters := make(map[string]int, limit)
	outboundTags := make([]string, 0, limit)
	concreteOutbounds := make([]map[string]any, 0, limit)

	for i := 0; i < limit; i++ {
		n := nodes[i]
		sanitized := SanitizeOutbound(n.Outbound)
		if len(sanitized) == 0 {
			continue
		}
		if strings.TrimSpace(asString(sanitized["type"])) == "" || strings.TrimSpace(asString(sanitized["server"])) == "" {
			continue
		}
		country := normalizeStaticCountryCode(n.CountryCode)
		countryCounters[country]++
		tag := fmt.Sprintf("%s #%d", country, countryCounters[country])

		cloned := cloneOutboundMap(sanitized)
		cloned["tag"] = tag
		outboundTags = append(outboundTags, tag)
		concreteOutbounds = append(concreteOutbounds, cloned)
	}

	if len(outboundTags) == 0 {
		fallbackTag := "Global #1"
		outboundTags = append(outboundTags, fallbackTag)
		concreteOutbounds = append(concreteOutbounds, map[string]any{
			"type": "direct",
			"tag":  fallbackTag,
		})
	}

	selectorOutbounds := make([]string, 0, len(outboundTags)+2)
	selectorOutbounds = append(selectorOutbounds, "Auto-Best")
	selectorOutbounds = append(selectorOutbounds, outboundTags...)
	selectorOutbounds = append(selectorOutbounds, "direct")

	outbounds := make([]map[string]any, 0, len(concreteOutbounds)+3)
	outbounds = append(outbounds,
		map[string]any{
			"type":                        "urltest",
			"tag":                         "Auto-Best",
			"outbounds":                   outboundTags,
			"url":                         "https://www.gstatic.com/generate_204",
			"interval":                    "3m",
			"tolerance":                   80,
			"interrupt_exist_connections": false,
		},
		map[string]any{
			"type":      "selector",
			"tag":       "SentraVPN",
			"outbounds": selectorOutbounds,
			"default":   "Auto-Best",
		},
	)
	outbounds = append(outbounds, concreteOutbounds...)
	outbounds = append(outbounds, map[string]any{
		"type": "direct",
		"tag":  "direct",
	})

	tunMTU := 1400
	if iosSafe {
		tunMTU = 1380
	}

	return map[string]any{
		"log": map[string]any{
			"level":     "info",
			"timestamp": true,
		},
		"dns": map[string]any{
			"servers": []map[string]any{
				{
					"type":        "fakeip",
					"tag":         "dns-fakeip",
					"inet4_range": "198.18.0.0/15",
					"inet6_range": "fc00::/18",
				},
				{
					"type":        "https",
					"tag":         "dns-doh",
					"server":      "1.1.1.1",
					"server_port": 443,
					"path":        "/dns-query",
					"detour":      "SentraVPN",
				},
				{
					"type": "local",
					"tag":  "dns-direct",
				},
			},
			"rules": []map[string]any{
				{
					"domain_suffix": staticIranDirectDomains,
					"server":        "dns-direct",
				},
				{
					"clash_mode": "Direct",
					"server":     "dns-direct",
				},
				{
					"clash_mode": "Global",
					"server":     "dns-fakeip",
				},
				{
					"query_type": []string{"A", "AAAA"},
					"server":     "dns-fakeip",
				},
			},
			"final":    "dns-doh",
			"strategy": "prefer_ipv4",
		},
		"inbounds": []map[string]any{
			{
				"type":          "tun",
				"tag":           "tun-in",
				"inet4_address": "172.19.0.1/30",
				"mtu":           tunMTU,
				"auto_route":    true,
				"strict_route":  true,
				"stack":         "system",
			},
		},
		"outbounds": outbounds,
		"route": map[string]any{
			"auto_detect_interface":   true,
			"default_domain_resolver": "dns-direct",
			"rules": []map[string]any{
				{
					"action":  "sniff",
					"timeout": "300ms",
				},
				{
					"protocol": "dns",
					"action":   "hijack-dns",
				},
				{
					"ip_is_private": true,
					"outbound":      "direct",
				},
				{
					"domain_suffix": staticIranDirectDomains,
					"outbound":      "direct",
				},
				{
					"clash_mode": "Direct",
					"outbound":   "direct",
				},
				{
					"clash_mode": "Global",
					"outbound":   "SentraVPN",
				},
			},
			"final": "SentraVPN",
		},
	}
}

func prepareStaticEdgePool(nodes []TestedNode, maxPool int) []TestedNode {
	if maxPool <= 0 {
		maxPool = StaticEdgeMaxPoolNodes
	}
	seen := make(map[string]struct{}, len(nodes))
	pool := make([]TestedNode, 0, minInt(len(nodes), maxPool))
	for _, n := range nodes {
		sanitized := SanitizeOutbound(n.Outbound)
		if len(sanitized) == 0 && strings.TrimSpace(n.RawLink) == "" {
			continue
		}
		key := staticNodeIdentityKey(n)
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		pool = append(pool, n)
		if len(pool) >= maxPool {
			break
		}
	}
	return pool
}

func staticNodeIdentityKey(n TestedNode) string {
	if fp := strings.TrimSpace(n.Fingerprint); fp != "" {
		return "fp:" + fp
	}
	if dk := strings.TrimSpace(n.DedupKey); dk != "" {
		return "dk:" + dk
	}
	return fmt.Sprintf("addr:%s:%s:%d", strings.ToLower(strings.TrimSpace(n.Protocol)), strings.TrimSpace(n.Server), n.Port)
}

func normalizeStaticCountryCode(raw string) string {
	cc := strings.ToUpper(strings.TrimSpace(raw))
	if len(cc) != 2 {
		return "XX"
	}
	return cc
}

func cloneOutboundMap(src map[string]any) map[string]any {
	dst := make(map[string]any, len(src))
	for k, v := range src {
		dst[k] = v
	}
	return dst
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func resolveStaticAssetsDir(explicit string) string {
	candidates := []string{}
	if trimmed := strings.TrimSpace(explicit); trimmed != "" {
		candidates = append(candidates, trimmed)
	} else {
		candidates = append(candidates, "edge-static", filepath.Join("..", "edge-static"))
	}
	for _, c := range candidates {
		info, err := os.Stat(c)
		if err == nil && info.IsDir() {
			return c
		}
	}
	return ""
}

func copyDirContents(srcDir, dstDir string) (int, error) {
	copied := 0
	err := filepath.WalkDir(srcDir, func(path string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(srcDir, path)
		if err != nil {
			return err
		}
		if rel == "." {
			return nil
		}
		target := filepath.Join(dstDir, rel)
		if d.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return err
		}
		if err := copySingleFile(path, target); err != nil {
			return err
		}
		copied++
		return nil
	})
	return copied, err
}

func copySingleFile(srcPath, dstPath string) error {
	in, err := os.Open(srcPath)
	if err != nil {
		return err
	}
	defer in.Close()

	out, err := os.Create(dstPath)
	if err != nil {
		return err
	}
	defer out.Close()

	if _, err := io.Copy(out, in); err != nil {
		return err
	}
	return out.Close()
}
