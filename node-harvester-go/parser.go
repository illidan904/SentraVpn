package main

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

var (
	uriExtractRE   = regexp.MustCompile(`(?i)(?:vless|vmess|trojan|hy2|hysteria2|tuic)://[^\s"'<>]+`)
	countryTagRE   = regexp.MustCompile(`\b(DE|NL|FI|US|GB|FR|TR|SG|AE|SE|CH|CA|JP|PL|AT|BE|ES|IT|RO|HK|KR|NO|DK|IE|AU)\b`)
	validHostChars = regexp.MustCompile(`^[a-zA-Z0-9.-]+$`)
)

func LoadSourcesManifest(path string) (*SourcesManifest, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read sources manifest %s: %w", path, err)
	}
	var manifest SourcesManifest
	if err := json.Unmarshal(raw, &manifest); err != nil {
		return nil, fmt.Errorf("parse sources manifest %s: %w", path, err)
	}
	if manifest.Defaults.TimeoutMs <= 0 {
		manifest.Defaults.TimeoutMs = 10000
	}
	if manifest.Defaults.MaxBodyBytes <= 0 {
		manifest.Defaults.MaxBodyBytes = 2 * 1024 * 1024
	}
	if manifest.Defaults.MaxNodesPerSource <= 0 {
		manifest.Defaults.MaxNodesPerSource = 150
	}
	if manifest.Defaults.MaxCandidates <= 0 {
		manifest.Defaults.MaxCandidates = 300
	}
	return &manifest, nil
}

// FetchAllSources fetches all enabled proxy feeds concurrently using a goroutine pool.
func FetchAllSources(ctx context.Context, manifest *SourcesManifest, workers int) ([]Candidate, []SourceStat) {
	if workers < 4 {
		workers = 8
	}
	var enabled []SourceConfig
	for _, s := range manifest.Sources {
		if s.Enabled && strings.HasPrefix(strings.ToLower(strings.TrimSpace(s.URL)), "https://") {
			enabled = append(enabled, s)
		}
	}

	timeout := time.Duration(manifest.Defaults.TimeoutMs) * time.Millisecond
	client := &http.Client{Timeout: timeout}

	jobs := make(chan SourceConfig, len(enabled))
	for _, s := range enabled {
		jobs <- s
	}
	close(jobs)

	var (
		mu         sync.Mutex
		wg         sync.WaitGroup
		candidates []Candidate
		stats      []SourceStat
	)

	poolSize := workers
	if poolSize > len(enabled) {
		poolSize = len(enabled)
	}
	if poolSize < 1 {
		return nil, nil
	}

	for i := 0; i < poolSize; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for src := range jobs {
				req, err := http.NewRequestWithContext(ctx, http.MethodGet, src.URL, nil)
				if err != nil {
					mu.Lock()
					stats = append(stats, SourceStat{SourceID: src.ID, Status: "error", Error: err.Error()})
					mu.Unlock()
					continue
				}
				req.Header.Set("User-Agent", "SentraVPN-Harvester-Go/2.0")

				resp, err := client.Do(req)
				if err != nil {
					mu.Lock()
					stats = append(stats, SourceStat{SourceID: src.ID, Status: "error", Error: err.Error()})
					mu.Unlock()
					continue
				}
				body, readErr := io.ReadAll(io.LimitReader(resp.Body, int64(manifest.Defaults.MaxBodyBytes)))
				_ = resp.Body.Close()

				if readErr != nil || resp.StatusCode < 200 || resp.StatusCode >= 300 {
					errText := fmt.Sprintf("HTTP %d", resp.StatusCode)
					if readErr != nil {
						errText = readErr.Error()
					}
					mu.Lock()
					stats = append(stats, SourceStat{SourceID: src.ID, Status: "error", Error: errText})
					mu.Unlock()
					continue
				}

				extracted := ExtractCandidatesFromPayload(src, string(body))
				limit := src.MaxNodes
				if limit <= 0 {
					limit = manifest.Defaults.MaxNodesPerSource
				}
				if len(extracted) > limit {
					extracted = extracted[:limit]
				}

				mu.Lock()
				candidates = append(candidates, extracted...)
				stats = append(stats, SourceStat{SourceID: src.ID, Status: "ok", Fetched: len(extracted)})
				mu.Unlock()
			}
		}()
	}

	wg.Wait()
	return candidates, stats
}

// ExtractCandidatesFromPayload parses sing-box JSON, Base64 blobs, Clash YAML proxies, and proxy URIs.
func ExtractCandidatesFromPayload(src SourceConfig, raw string) []Candidate {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil
	}

	var out []Candidate

	// 1. Try sing-box JSON format (`{ "outbounds": [...] }` or JSON array of outbounds)
	if strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") {
		if parsed := parseSingboxJSONPayload(trimmed, src); len(parsed) > 0 {
			return parsed
		}
	}

	// 2. Try Base64 decoding when payload has no obvious scheme prefix
	decoded := trimmed
	if !strings.Contains(trimmed, "://") && !strings.Contains(trimmed, "proxies:") {
		if b, ok := tryDecodeBase64(trimmed); ok && strings.Contains(b, "://") {
			decoded = b
		}
	}

	// 3. Try Clash YAML `proxies:` block if present
	if strings.Contains(decoded, "proxies:") && !strings.Contains(decoded, "://") {
		out = append(out, parseClashYAMLProxies(decoded, src)...)
	}

	// 4. Extract all proxy URIs (vless, vmess, trojan, hy2, hysteria2, tuic)
	matches := uriExtractRE.FindAllString(decoded, -1)
	for _, match := range matches {
		cleaned := strings.TrimRight(match, ".,;)")
		if c, ok := ParseProxyURI(cleaned, src.ID, src.Priority); ok {
			out = append(out, *c)
		}
	}

	return out
}

func tryDecodeBase64(input string) (string, bool) {
	compact := strings.Map(func(r rune) rune {
		if r == '\n' || r == '\r' || r == ' ' || r == '\t' {
			return -1
		}
		return r
	}, input)
	if len(compact) < 16 {
		return "", false
	}
	encodings := []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	}
	for _, enc := range encodings {
		if b, err := enc.DecodeString(compact); err == nil && len(b) > 0 {
			return string(b), true
		}
	}
	return "", false
}

// IsDisallowedHost rejects loopback, private RFC1918, CGNAT, link-local, multicast, and internal hostnames.
func IsDisallowedHost(host string) bool {
	h := strings.TrimSpace(strings.Trim(host, "[]"))
	if h == "" || len(h) > 253 {
		return true
	}
	if ip := net.ParseIP(h); ip != nil {
		if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() ||
			ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
			return true
		}
		if v4 := ip.To4(); v4 != nil {
			// Reject 0.0.0.0/8, 100.64.0.0/10 (CGNAT), 192.0.2.0/24, 198.18.0.0/15, 240.0.0.0/4
			if v4[0] == 0 || v4[0] >= 224 {
				return true
			}
			if v4[0] == 100 && (v4[1]&0xc0) == 64 {
				return true
			}
			if v4[0] == 198 && (v4[1] == 18 || v4[1] == 19) {
				return true
			}
		}
		return false
	}

	lower := strings.ToLower(strings.TrimSuffix(h, "."))
	if !strings.Contains(lower, ".") || !validHostChars.MatchString(lower) {
		return true
	}
	if lower == "localhost" ||
		strings.HasSuffix(lower, ".localhost") ||
		strings.HasSuffix(lower, ".local") ||
		strings.HasSuffix(lower, ".internal") ||
		strings.HasSuffix(lower, ".lan") ||
		strings.HasSuffix(lower, ".arpa") {
		return true
	}
	return false
}

func extractCountryHint(fragment string) string {
	decoded, err := url.QueryUnescape(fragment)
	if err != nil {
		decoded = fragment
	}
	upper := strings.ToUpper(decoded)
	if m := countryTagRE.FindStringSubmatch(upper); len(m) == 2 {
		return m[1]
	}
	return "XX"
}

func computeDedupFingerprint(protocol, server string, port int, secret, sni, path string) (string, string) {
	dedupKey := fmt.Sprintf("%s|%s|%d|%s|%s|%s",
		strings.ToLower(strings.TrimSpace(protocol)),
		strings.ToLower(strings.TrimSpace(server)),
		port,
		strings.TrimSpace(secret),
		strings.ToLower(strings.TrimSpace(sni)),
		strings.TrimSpace(path),
	)
	sum := sha256.Sum256([]byte(dedupKey))
	return dedupKey, hex.EncodeToString(sum[:])
}

func scoreProtocolPriority(protocol string, hasReality bool, sourcePriority int) int {
	base := 10
	switch protocol {
	case "vless":
		if hasReality {
			base = 55
		} else {
			base = 28
		}
	case "hysteria2":
		base = 46
	case "tuic":
		base = 40
	case "trojan":
		base = 30
	case "vmess":
		base = 18
	}
	if sourcePriority == 1 {
		base += 10
	} else if sourcePriority == 2 {
		base += 5
	}
	return base
}

// ParseProxyURI validates and translates a proxy URI into a sing-box 1.14+ Candidate.
func ParseProxyURI(raw string, sourceID string, sourcePriority int) (*Candidate, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || len(trimmed) > 4096 {
		return nil, false
	}

	lower := strings.ToLower(trimmed)
	switch {
	case strings.HasPrefix(lower, "vless://"):
		return parseVLESSURI(trimmed, sourceID, sourcePriority)
	case strings.HasPrefix(lower, "vmess://"):
		return parseVMessURI(trimmed, sourceID, sourcePriority)
	case strings.HasPrefix(lower, "trojan://"):
		return parseTrojanURI(trimmed, sourceID, sourcePriority)
	case strings.HasPrefix(lower, "hy2://") || strings.HasPrefix(lower, "hysteria2://"):
		return parseHysteria2URI(trimmed, sourceID, sourcePriority)
	case strings.HasPrefix(lower, "tuic://"):
		return parseTUICURI(trimmed, sourceID, sourcePriority)
	default:
		return nil, false
	}
}

func parseVLESSURI(raw, sourceID string, sourcePriority int) (*Candidate, bool) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, false
	}
	uuid := strings.TrimSpace(u.User.Username())
	host := strings.TrimSpace(u.Hostname())
	port, err := strconv.Atoi(u.Port())
	if uuid == "" || IsDisallowedHost(host) || err != nil || port < 1 || port > 65535 {
		return nil, false
	}

	q := u.Query()
	security := strings.ToLower(strings.TrimSpace(q.Get("security")))
	netType := strings.ToLower(strings.TrimSpace(q.Get("type")))
	if netType == "" {
		netType = "tcp"
	}
	sni := strings.TrimSpace(q.Get("sni"))
	if sni == "" {
		sni = strings.TrimSpace(q.Get("peer"))
	}
	if sni == "" && net.ParseIP(host) == nil {
		sni = host
	}
	pbk := strings.TrimSpace(q.Get("pbk"))
	sid := strings.TrimSpace(q.Get("sid"))
	fp := strings.TrimSpace(q.Get("fp"))
	if fp == "" {
		fp = "chrome"
	}
	flow := strings.TrimSpace(q.Get("flow"))
	path := strings.TrimSpace(q.Get("path"))
	wsHost := strings.TrimSpace(q.Get("host"))
	serviceName := strings.TrimSpace(q.Get("serviceName"))

	isReality := security == "reality" && pbk != ""
	isTLS := security == "tls" || isReality
	// Filter out unencrypted/non-TLS VLESS nodes
	if !isTLS {
		return nil, false
	}
	if isReality && sni == "" {
		return nil, false
	}

	tlsObj := map[string]any{
		"enabled":     true,
		"server_name": sni,
		"utls": map[string]any{
			"enabled":     true,
			"fingerprint": fp,
		},
	}
	if isReality {
		tlsObj["reality"] = map[string]any{
			"enabled":    true,
			"public_key": pbk,
			"short_id":   sid,
		}
	}

	outbound := map[string]any{
		"type":        "vless",
		"server":      host,
		"server_port": port,
		"uuid":        uuid,
		"tls":         tlsObj,
	}
	if flow != "" && (netType == "tcp" || netType == "") {
		outbound["flow"] = flow
	}

	switch netType {
	case "ws":
		if path == "" {
			path = "/"
		}
		transport := map[string]any{"type": "ws", "path": path}
		if wsHost != "" {
			transport["headers"] = map[string]any{"Host": wsHost}
		}
		outbound["transport"] = transport
	case "grpc":
		if serviceName == "" {
			serviceName = path
		}
		outbound["transport"] = map[string]any{
			"type":         "grpc",
			"service_name": serviceName,
		}
		path = serviceName
	}

	dedupKey, fpHash := computeDedupFingerprint("vless", host, port, uuid, sni, path)
	return &Candidate{
		Fingerprint:   fpHash,
		DedupKey:      dedupKey,
		SourceID:      sourceID,
		Protocol:      "vless",
		Server:        host,
		Port:          port,
		SNI:           sni,
		Path:          path,
		PriorityScore: scoreProtocolPriority("vless", isReality, sourcePriority),
		CountryHint:   extractCountryHint(u.Fragment),
		Outbound:      outbound,
		RawLink:       raw,
	}, true
}

func parseVMessURI(raw, sourceID string, sourcePriority int) (*Candidate, bool) {
	b64Part := strings.TrimSpace(raw[len("vmess://"):])
	if idx := strings.IndexByte(b64Part, '#'); idx >= 0 {
		b64Part = b64Part[:idx]
	}
	decoded, ok := tryDecodeBase64(b64Part)
	if !ok {
		return nil, false
	}
	var payload map[string]any
	if err := json.Unmarshal([]byte(decoded), &payload); err != nil {
		return nil, false
	}

	host := strings.TrimSpace(asString(payload["add"]))
	port := asInt(payload["port"])
	uuid := strings.TrimSpace(asString(payload["id"]))
	tlsMode := strings.ToLower(strings.TrimSpace(asString(payload["tls"])))
	netType := strings.ToLower(strings.TrimSpace(asString(payload["net"])))
	sni := strings.TrimSpace(asString(payload["sni"]))
	if sni == "" {
		sni = strings.TrimSpace(asString(payload["host"]))
	}
	if sni == "" && net.ParseIP(host) == nil {
		sni = host
	}
	path := strings.TrimSpace(asString(payload["path"]))
	scy := strings.ToLower(strings.TrimSpace(asString(payload["scy"])))
	if scy == "" {
		scy = "auto"
	}
	// Require TLS and reject weak/none ciphers
	if tlsMode != "tls" || scy == "none" || uuid == "" || IsDisallowedHost(host) || port < 1 || port > 65535 {
		return nil, false
	}

	outbound := map[string]any{
		"type":        "vmess",
		"server":      host,
		"server_port": port,
		"uuid":        uuid,
		"security":    scy,
		"alter_id":    0,
		"tls": map[string]any{
			"enabled":     true,
			"server_name": sni,
		},
	}
	if netType == "ws" {
		if path == "" {
			path = "/"
		}
		transport := map[string]any{"type": "ws", "path": path}
		if wsHost := strings.TrimSpace(asString(payload["host"])); wsHost != "" {
			transport["headers"] = map[string]any{"Host": wsHost}
		}
		outbound["transport"] = transport
	} else if netType == "grpc" {
		outbound["transport"] = map[string]any{"type": "grpc", "service_name": path}
	}

	dedupKey, fpHash := computeDedupFingerprint("vmess", host, port, uuid, sni, path)
	return &Candidate{
		Fingerprint:   fpHash,
		DedupKey:      dedupKey,
		SourceID:      sourceID,
		Protocol:      "vmess",
		Server:        host,
		Port:          port,
		SNI:           sni,
		Path:          path,
		PriorityScore: scoreProtocolPriority("vmess", false, sourcePriority),
		CountryHint:   extractCountryHint(asString(payload["ps"])),
		Outbound:      outbound,
		RawLink:       raw,
	}, true
}

func parseTrojanURI(raw, sourceID string, sourcePriority int) (*Candidate, bool) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, false
	}
	password := strings.TrimSpace(u.User.Username())
	host := strings.TrimSpace(u.Hostname())
	port, err := strconv.Atoi(u.Port())
	if password == "" || IsDisallowedHost(host) || err != nil || port < 1 || port > 65535 {
		return nil, false
	}

	q := u.Query()
	sni := strings.TrimSpace(q.Get("sni"))
	if sni == "" {
		sni = strings.TrimSpace(q.Get("peer"))
	}
	if sni == "" && net.ParseIP(host) == nil {
		sni = host
	}
	netType := strings.ToLower(strings.TrimSpace(q.Get("type")))
	path := strings.TrimSpace(q.Get("path"))

	outbound := map[string]any{
		"type":        "trojan",
		"server":      host,
		"server_port": port,
		"password":    password,
		"tls": map[string]any{
			"enabled":     true,
			"server_name": sni,
		},
	}
	if netType == "ws" {
		if path == "" {
			path = "/"
		}
		outbound["transport"] = map[string]any{"type": "ws", "path": path}
	} else if netType == "grpc" {
		svc := strings.TrimSpace(q.Get("serviceName"))
		if svc == "" {
			svc = path
		}
		outbound["transport"] = map[string]any{"type": "grpc", "service_name": svc}
		path = svc
	}

	dedupKey, fpHash := computeDedupFingerprint("trojan", host, port, password, sni, path)
	return &Candidate{
		Fingerprint:   fpHash,
		DedupKey:      dedupKey,
		SourceID:      sourceID,
		Protocol:      "trojan",
		Server:        host,
		Port:          port,
		SNI:           sni,
		Path:          path,
		PriorityScore: scoreProtocolPriority("trojan", false, sourcePriority),
		CountryHint:   extractCountryHint(u.Fragment),
		Outbound:      outbound,
		RawLink:       raw,
	}, true
}

func parseHysteria2URI(raw, sourceID string, sourcePriority int) (*Candidate, bool) {
	normalized := raw
	if strings.HasPrefix(strings.ToLower(normalized), "hy2://") {
		normalized = "hysteria2://" + normalized[len("hy2://"):]
	}
	u, err := url.Parse(normalized)
	if err != nil {
		return nil, false
	}
	password := strings.TrimSpace(u.User.Username())
	if p, ok := u.User.Password(); ok && p != "" {
		password = password + ":" + p
	}
	host := strings.TrimSpace(u.Hostname())
	port, err := strconv.Atoi(u.Port())
	if password == "" || IsDisallowedHost(host) || err != nil || port < 1 || port > 65535 {
		return nil, false
	}

	q := u.Query()
	sni := strings.TrimSpace(q.Get("sni"))
	if sni == "" && net.ParseIP(host) == nil {
		sni = host
	}
	insecure := q.Get("insecure") == "1" || strings.EqualFold(q.Get("insecure"), "true")

	outbound := map[string]any{
		"type":        "hysteria2",
		"server":      host,
		"server_port": port,
		"password":    password,
		"tls": map[string]any{
			"enabled":     true,
			"server_name": sni,
			"insecure":    insecure,
		},
	}
	if obfs := strings.TrimSpace(q.Get("obfs")); obfs != "" {
		outbound["obfs"] = map[string]any{
			"type":     obfs,
			"password": strings.TrimSpace(q.Get("obfs-password")),
		}
	}

	dedupKey, fpHash := computeDedupFingerprint("hysteria2", host, port, password, sni, "")
	return &Candidate{
		Fingerprint:   fpHash,
		DedupKey:      dedupKey,
		SourceID:      sourceID,
		Protocol:      "hysteria2",
		Server:        host,
		Port:          port,
		SNI:           sni,
		Path:          "",
		PriorityScore: scoreProtocolPriority("hysteria2", false, sourcePriority),
		CountryHint:   extractCountryHint(u.Fragment),
		Outbound:      outbound,
		RawLink:       raw,
	}, true
}

func parseTUICURI(raw, sourceID string, sourcePriority int) (*Candidate, bool) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, false
	}
	uuid := strings.TrimSpace(u.User.Username())
	password, _ := u.User.Password()
	host := strings.TrimSpace(u.Hostname())
	port, err := strconv.Atoi(u.Port())
	if uuid == "" || IsDisallowedHost(host) || err != nil || port < 1 || port > 65535 {
		return nil, false
	}

	q := u.Query()
	sni := strings.TrimSpace(q.Get("sni"))
	if sni == "" && net.ParseIP(host) == nil {
		sni = host
	}
	cc := strings.TrimSpace(q.Get("congestion_control"))
	if cc == "" {
		cc = "bbr"
	}

	outbound := map[string]any{
		"type":               "tuic",
		"server":             host,
		"server_port":        port,
		"uuid":               uuid,
		"password":           password,
		"congestion_control": cc,
		"tls": map[string]any{
			"enabled":     true,
			"server_name": sni,
			"alpn":        []string{"h3"},
		},
	}

	dedupKey, fpHash := computeDedupFingerprint("tuic", host, port, uuid+":"+password, sni, "")
	return &Candidate{
		Fingerprint:   fpHash,
		DedupKey:      dedupKey,
		SourceID:      sourceID,
		Protocol:      "tuic",
		Server:        host,
		Port:          port,
		SNI:           sni,
		Path:          "",
		PriorityScore: scoreProtocolPriority("tuic", false, sourcePriority),
		CountryHint:   extractCountryHint(u.Fragment),
		Outbound:      outbound,
		RawLink:       raw,
	}, true
}

func parseSingboxJSONPayload(trimmed string, src SourceConfig) []Candidate {
	var rawOutbounds []map[string]any
	if strings.HasPrefix(trimmed, "{") {
		var doc map[string]any
		if err := json.Unmarshal([]byte(trimmed), &doc); err != nil {
			return nil
		}
		arr, ok := doc["outbounds"].([]any)
		if !ok {
			return nil
		}
		for _, item := range arr {
			if m, ok := item.(map[string]any); ok {
				rawOutbounds = append(rawOutbounds, m)
			}
		}
	} else {
		var arr []map[string]any
		if err := json.Unmarshal([]byte(trimmed), &arr); err != nil {
			return nil
		}
		rawOutbounds = arr
	}

	var out []Candidate
	for _, ob := range rawOutbounds {
		proto := strings.ToLower(strings.TrimSpace(asString(ob["type"])))
		if proto != "vless" && proto != "vmess" && proto != "trojan" && proto != "hysteria2" && proto != "tuic" {
			continue
		}
		host := strings.TrimSpace(asString(ob["server"]))
		port := asInt(ob["server_port"])
		if IsDisallowedHost(host) || port < 1 || port > 65535 {
			continue
		}
		tlsMap, _ := ob["tls"].(map[string]any)
		if tlsMap == nil || tlsMap["enabled"] != true {
			continue
		}
		sni := strings.TrimSpace(asString(tlsMap["server_name"]))
		secret := asString(ob["uuid"])
		if secret == "" {
			secret = asString(ob["password"])
		}
		if secret == "" {
			continue
		}
		hasReality := false
		if r, ok := tlsMap["reality"].(map[string]any); ok && r["enabled"] == true {
			hasReality = true
		}
		path := ""
		if tr, ok := ob["transport"].(map[string]any); ok {
			path = asString(tr["path"])
			if path == "" {
				path = asString(tr["service_name"])
			}
		}

		dedupKey, fpHash := computeDedupFingerprint(proto, host, port, secret, sni, path)
		rawLink := buildCanonicalRawLink(proto, host, port, secret, sni, path, asString(ob["tag"]))
		out = append(out, Candidate{
			Fingerprint:   fpHash,
			DedupKey:      dedupKey,
			SourceID:      src.ID,
			Protocol:      proto,
			Server:        host,
			Port:          port,
			SNI:           sni,
			Path:          path,
			PriorityScore: scoreProtocolPriority(proto, hasReality, src.Priority),
			CountryHint:   extractCountryHint(asString(ob["tag"])),
			Outbound:      ob,
			RawLink:       rawLink,
		})
	}
	return out
}

// parseClashYAMLProxies extracts inline JSON-style or indented YAML proxy items under `proxies:`.
func parseClashYAMLProxies(raw string, src SourceConfig) []Candidate {
	var out []Candidate
	lines := strings.Split(raw, "\n")
	for _, line := range lines {
		t := strings.TrimSpace(line)
		if !strings.HasPrefix(t, "- {") || !strings.HasSuffix(t, "}") {
			continue
		}
		inner := strings.TrimSuffix(strings.TrimPrefix(t, "- {"), "}")
		fields := make(map[string]string)
		for _, pair := range strings.Split(inner, ",") {
			kv := strings.SplitN(pair, ":", 2)
			if len(kv) != 2 {
				continue
			}
			k := strings.ToLower(strings.Trim(strings.TrimSpace(kv[0]), `"'`))
			v := strings.Trim(strings.TrimSpace(kv[1]), `"'`)
			fields[k] = v
		}
		proto := fields["type"]
		host := fields["server"]
		port, err := strconv.Atoi(fields["port"])
		if err != nil || port < 1 || port > 65535 || IsDisallowedHost(host) {
			continue
		}
		sni := fields["servername"]
		if sni == "" {
			sni = fields["sni"]
		}
		if proto == "hysteria2" && fields["password"] != "" {
			uri := fmt.Sprintf("hysteria2://%s@%s:%d?sni=%s#%s",
				url.QueryEscape(fields["password"]), host, port, url.QueryEscape(sni), url.QueryEscape(fields["name"]))
			if c, ok := parseHysteria2URI(uri, src.ID, src.Priority); ok {
				out = append(out, *c)
			}
		} else if proto == "trojan" && fields["password"] != "" {
			uri := fmt.Sprintf("trojan://%s@%s:%d?sni=%s#%s",
				url.QueryEscape(fields["password"]), host, port, url.QueryEscape(sni), url.QueryEscape(fields["name"]))
			if c, ok := parseTrojanURI(uri, src.ID, src.Priority); ok {
				out = append(out, *c)
			}
		} else if proto == "vless" && fields["uuid"] != "" && (fields["tls"] == "true" || fields["public-key"] != "") {
			sec := "tls"
			extra := ""
			if fields["public-key"] != "" {
				sec = "reality"
				extra = "&pbk=" + url.QueryEscape(fields["public-key"]) + "&sid=" + url.QueryEscape(fields["short-id"])
			}
			uri := fmt.Sprintf("vless://%s@%s:%d?security=%s&sni=%s%s#%s",
				url.QueryEscape(fields["uuid"]), host, port, sec, url.QueryEscape(sni), extra, url.QueryEscape(fields["name"]))
			if c, ok := parseVLESSURI(uri, src.ID, src.Priority); ok {
				out = append(out, *c)
			}
		}
	}
	return out
}

func buildCanonicalRawLink(proto, host string, port int, secret, sni, path, tag string) string {
	frag := url.QueryEscape(tag)
	if frag == "" {
		frag = "SentraVPN"
	}
	switch proto {
	case "hysteria2":
		return fmt.Sprintf("hysteria2://%s@%s:%d?sni=%s#%s", url.QueryEscape(secret), host, port, url.QueryEscape(sni), frag)
	case "trojan":
		return fmt.Sprintf("trojan://%s@%s:%d?sni=%s#%s", url.QueryEscape(secret), host, port, url.QueryEscape(sni), frag)
	case "tuic":
		return fmt.Sprintf("tuic://%s@%s:%d?sni=%s#%s", url.QueryEscape(secret), host, port, url.QueryEscape(sni), frag)
	default:
		return fmt.Sprintf("%s://%s@%s:%d?security=tls&sni=%s&path=%s#%s",
			proto, url.QueryEscape(secret), host, port, url.QueryEscape(sni), url.QueryEscape(path), frag)
	}
}

// DeduplicateAndCap strictly deduplicates candidates by SHA-256 fingerprint, keeping the highest
// priority entry, sorts by priority descending, and caps to maxCandidates.
func DeduplicateAndCap(candidates []Candidate, maxCandidates int) []Candidate {
	byFP := make(map[string]Candidate, len(candidates))
	for _, c := range candidates {
		if existing, ok := byFP[c.Fingerprint]; !ok || c.PriorityScore > existing.PriorityScore {
			byFP[c.Fingerprint] = c
		}
	}

	unique := make([]Candidate, 0, len(byFP))
	for _, c := range byFP {
		unique = append(unique, c)
	}

	sort.Slice(unique, func(i, j int) bool {
		if unique[i].PriorityScore != unique[j].PriorityScore {
			return unique[i].PriorityScore > unique[j].PriorityScore
		}
		return unique[i].Fingerprint < unique[j].Fingerprint
	})

	if maxCandidates > 0 && len(unique) > maxCandidates {
		unique = unique[:maxCandidates]
	}
	return unique
}

func asString(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}

func asInt(v any) int {
	switch n := v.(type) {
	case float64:
		return int(n)
	case int:
		return n
	case string:
		i, _ := strconv.Atoi(strings.TrimSpace(n))
		return i
	default:
		return 0
	}
}
