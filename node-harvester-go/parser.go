package main

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html"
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
	"unicode"
)

const browserUserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"

var (
	uriExtractRE     = regexp.MustCompile(`(?i)(?:vless|vmess|trojan|ss|hy2|hysteria2|tuic)://[^\s"'<>]+`)
	countryTagRE     = regexp.MustCompile(`\b(DE|NL|FI|US|GB|FR|TR|SG|AE|SE|CH|CA|JP|PL|AT|BE|ES|IT|RO|HK|KR|NO|DK|IE|AU)\b`)
	digitsAndDotsRE  = regexp.MustCompile(`^[0-9.]+$`)
	validDNSLabelRE  = regexp.MustCompile(`^[a-z0-9-]+$`)
	allDigitsRE      = regexp.MustCompile(`^[0-9]+$`)
	tgUsernameRE     = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9_]{3,31}$`)
	tgMessageBlockRE = regexp.MustCompile(`(?is)<div[^>]*class="[^"]*tgme_widget_message_text[^"]*"[^>]*>(.*?)</div>`)
	htmlBreakRE      = regexp.MustCompile(`(?i)<(?:br\s*/?|/p|/div|/li|/pre|/code|/tr)\b[^>]*>`)
	htmlTagRE        = regexp.MustCompile(`<[^>]+>`)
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
	if manifest.TelegramDefaults.DelayMs <= 0 {
		manifest.TelegramDefaults.DelayMs = 1200
	}
	if manifest.TelegramDefaults.MaxMessages <= 0 {
		manifest.TelegramDefaults.MaxMessages = 50
	}
	return &manifest, nil
}

// NormalizeTelegramUsername extracts and validates a public Telegram channel username.
func NormalizeTelegramUsername(raw string) (string, bool) {
	cleaned := strings.TrimSpace(raw)
	lower := strings.ToLower(cleaned)
	for _, prefix := range []string{"https://t.me/s/", "http://t.me/s/", "https://t.me/", "http://t.me/", "t.me/s/", "t.me/"} {
		if strings.HasPrefix(lower, prefix) {
			cleaned = cleaned[len(prefix):]
			break
		}
	}
	cleaned = strings.TrimLeft(cleaned, "@")
	if idx := strings.IndexAny(cleaned, "/?#"); idx >= 0 {
		cleaned = cleaned[:idx]
	}
	cleaned = strings.ToLower(strings.TrimSpace(cleaned))
	if !tgUsernameRE.MatchString(cleaned) {
		return "", false
	}
	return cleaned, true
}

// NormalizeTelegramPreviewURL builds the canonical public Telegram web preview URL (`https://t.me/s/<username>`).
func NormalizeTelegramPreviewURL(raw string) (string, string, bool) {
	username, ok := NormalizeTelegramUsername(raw)
	if !ok {
		return "", "", false
	}
	return "https://t.me/s/" + username, username, true
}

// ExtractTelegramPreviewText parses `tgme_widget_message_text` message blocks from Telegram web preview HTML,
// converts breaks to newlines, strips HTML tags, and unescapes HTML entities (`&amp;`, etc.).
func ExtractTelegramPreviewText(rawHTML string, maxMessages int) string {
	matches := tgMessageBlockRE.FindAllStringSubmatch(rawHTML, -1)
	if len(matches) == 0 {
		return ""
	}
	start := 0
	if maxMessages > 0 && len(matches) > maxMessages {
		start = len(matches) - maxMessages
	}
	var b strings.Builder
	for _, m := range matches[start:] {
		if len(m) < 2 {
			continue
		}
		block := htmlBreakRE.ReplaceAllString(m[1], "\n")
		block = htmlTagRE.ReplaceAllString(block, "")
		block = html.UnescapeString(block)
		b.WriteString(block)
		b.WriteByte('\n')
	}
	return b.String()
}

// FetchAllSources fetches all enabled proxy feeds concurrently and public Telegram channels politely.
func FetchAllSources(ctx context.Context, manifest *SourcesManifest, workers int) ([]Candidate, []SourceStat) {
	if workers < 4 {
		workers = 8
	}
	var enabled []SourceConfig
	for _, s := range manifest.Sources {
		if s.Enabled && strings.HasPrefix(strings.ToLower(strings.TrimSpace(s.URL)), "https://") {
			if s.SourceType == "" {
				s.SourceType = "feed"
			}
			enabled = append(enabled, s)
		}
	}

	timeout := time.Duration(manifest.Defaults.TimeoutMs) * time.Millisecond
	client := &http.Client{Timeout: timeout}

	var (
		mu         sync.Mutex
		wg         sync.WaitGroup
		candidates []Candidate
		stats      []SourceStat
	)

	if len(manifest.TelegramChannels) > 0 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			tgCandidates, tgStats := FetchTelegramChannels(ctx, manifest, client)
			mu.Lock()
			candidates = append(candidates, tgCandidates...)
			stats = append(stats, tgStats...)
			mu.Unlock()
		}()
	}

	jobs := make(chan SourceConfig, len(enabled))
	for _, s := range enabled {
		jobs <- s
	}
	close(jobs)

	poolSize := workers
	if poolSize > len(enabled) {
		poolSize = len(enabled)
	}

	for i := 0; i < poolSize; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for src := range jobs {
				req, err := http.NewRequestWithContext(ctx, http.MethodGet, src.URL, nil)
				if err != nil {
					mu.Lock()
					stats = append(stats, SourceStat{SourceID: src.ID, SourceType: src.SourceType, Status: "error", Error: err.Error()})
					mu.Unlock()
					continue
				}
				req.Header.Set("User-Agent", "SentraVPN-Harvester-Go/2.0")

				resp, err := client.Do(req)
				if err != nil {
					mu.Lock()
					stats = append(stats, SourceStat{SourceID: src.ID, SourceType: src.SourceType, Status: "error", Error: err.Error()})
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
					stats = append(stats, SourceStat{SourceID: src.ID, SourceType: src.SourceType, Status: "error", Error: errText})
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
				stats = append(stats, SourceStat{SourceID: src.ID, SourceType: src.SourceType, Status: "ok", Fetched: len(extracted)})
				mu.Unlock()
			}
		}()
	}

	wg.Wait()
	return candidates, stats
}

// FetchTelegramChannels scrapes enabled `https://t.me/s/<channel>` web previews sequentially
// with a realistic browser User-Agent and polite intervals between requests.
func FetchTelegramChannels(ctx context.Context, manifest *SourcesManifest, client *http.Client) ([]Candidate, []SourceStat) {
	if manifest == nil || len(manifest.TelegramChannels) == 0 {
		return nil, nil
	}
	if client == nil {
		timeout := time.Duration(manifest.Defaults.TimeoutMs) * time.Millisecond
		if timeout <= 0 {
			timeout = 10 * time.Second
		}
		client = &http.Client{Timeout: timeout}
	}

	channels := make([]TelegramChannelConfig, 0, len(manifest.TelegramChannels))
	for _, ch := range manifest.TelegramChannels {
		if ch.Enabled {
			channels = append(channels, ch)
		}
	}
	sort.Slice(channels, func(i, j int) bool {
		if channels[i].Priority != channels[j].Priority {
			return channels[i].Priority < channels[j].Priority
		}
		return channels[i].Username < channels[j].Username
	})

	delay := time.Duration(manifest.TelegramDefaults.DelayMs) * time.Millisecond
	if delay <= 0 {
		delay = 1200 * time.Millisecond
	}
	maxBody := manifest.Defaults.MaxBodyBytes
	if maxBody <= 0 {
		maxBody = 2 * 1024 * 1024
	}

	var (
		candidates []Candidate
		stats      []SourceStat
	)

	for idx, ch := range channels {
		if ctx.Err() != nil {
			break
		}
		if idx > 0 {
			timer := time.NewTimer(delay)
			select {
			case <-ctx.Done():
				timer.Stop()
				return candidates, stats
			case <-timer.C:
			}
		}

		previewURL, username, ok := NormalizeTelegramPreviewURL(ch.Username)
		if !ok {
			stats = append(stats, SourceStat{
				SourceID:      "tg:" + ch.Username,
				SourceType:    "telegram",
				SourceChannel: ch.Username,
				Status:        "error",
				Error:         "invalid telegram channel username",
			})
			continue
		}

		src := SourceConfig{
			ID:            "tg:" + username,
			Name:          ch.Name,
			URL:           previewURL,
			Format:        "telegram-html",
			SourceType:    "telegram",
			SourceChannel: username,
			Priority:      ch.Priority,
			Enabled:       true,
			MaxNodes:      ch.MaxNodes,
		}
		if src.Priority <= 0 {
			src.Priority = 1
		}

		req, err := http.NewRequestWithContext(ctx, http.MethodGet, previewURL, nil)
		if err != nil {
			stats = append(stats, SourceStat{
				SourceID:      src.ID,
				SourceType:    "telegram",
				SourceChannel: username,
				Status:        "error",
				Error:         err.Error(),
			})
			continue
		}
		req.Header.Set("User-Agent", browserUserAgent)
		req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
		req.Header.Set("Accept-Language", "en-US,en;q=0.9")

		resp, err := client.Do(req)
		if err != nil {
			stats = append(stats, SourceStat{
				SourceID:      src.ID,
				SourceType:    "telegram",
				SourceChannel: username,
				Status:        "error",
				Error:         err.Error(),
			})
			continue
		}
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, int64(maxBody)))
		_ = resp.Body.Close()

		if readErr != nil || resp.StatusCode < 200 || resp.StatusCode >= 300 {
			errText := fmt.Sprintf("HTTP %d", resp.StatusCode)
			if readErr != nil {
				errText = readErr.Error()
			}
			stats = append(stats, SourceStat{
				SourceID:      src.ID,
				SourceType:    "telegram",
				SourceChannel: username,
				Status:        "error",
				Error:         errText,
			})
			continue
		}

		extracted := ExtractCandidatesFromTelegramHTML(src, string(body), manifest.TelegramDefaults.MaxMessages)
		limit := src.MaxNodes
		if limit <= 0 {
			limit = manifest.Defaults.MaxNodesPerSource
		}
		if limit > 0 && len(extracted) > limit {
			extracted = extracted[:limit]
		}
		candidates = append(candidates, extracted...)
		stats = append(stats, SourceStat{
			SourceID:      src.ID,
			SourceType:    "telegram",
			SourceChannel: username,
			Status:        "ok",
			Fetched:       len(extracted),
		})
	}

	return candidates, stats
}

// ExtractCandidatesFromTelegramHTML parses Telegram public web preview HTML, strips tags,
// unescapes HTML entities, and extracts unique supported proxy URIs tagged with channel metadata.
func ExtractCandidatesFromTelegramHTML(src SourceConfig, rawHTML string, maxMessages int) []Candidate {
	text := ExtractTelegramPreviewText(rawHTML, maxMessages)
	if strings.TrimSpace(text) == "" {
		return nil
	}
	if src.SourceType == "" {
		src.SourceType = "telegram"
	}
	if src.SourceChannel == "" {
		if _, ch, ok := NormalizeTelegramPreviewURL(src.URL); ok {
			src.SourceChannel = ch
		}
	}
	return ExtractCandidatesFromPayload(src, text)
}

// ExtractCandidatesFromPayload parses sing-box JSON, Base64 blobs, Clash YAML proxies, Telegram HTML, and proxy URIs.
func ExtractCandidatesFromPayload(src SourceConfig, raw string) []Candidate {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil
	}
	if src.SourceType == "" {
		src.SourceType = "feed"
	}

	// If HTML from Telegram web preview was passed directly, extract message text first
	if strings.Contains(trimmed, "tgme_widget_message_text") {
		if tgText := ExtractTelegramPreviewText(trimmed, 0); strings.TrimSpace(tgText) != "" {
			trimmed = tgText
			if src.SourceType == "feed" {
				src.SourceType = "telegram"
			}
		}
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

	// 4. Extract all proxy URIs (vless, vmess, trojan, ss, hy2, hysteria2, tuic)
	matches := uriExtractRE.FindAllString(decoded, -1)
	for _, match := range matches {
		cleaned := strings.TrimRight(match, ".,;)\u200b\u200c\u200d\ufeff")
		if c, ok := ParseProxyURI(cleaned, src.ID, src.Priority); ok {
			c.SourceType = src.SourceType
			if src.SourceChannel != "" {
				c.SourceChannel = src.SourceChannel
			}
			out = append(out, *c)
		}
	}

	return out
}

func tryDecodeBase64(input string) (string, bool) {
	return tryDecodeBase64MinLen(input, 16)
}

func tryDecodeBase64MinLen(input string, minLen int) (string, bool) {
	compact := strings.Map(func(r rune) rune {
		if r == '\n' || r == '\r' || r == ' ' || r == '\t' {
			return -1
		}
		return r
	}, input)
	if len(compact) < minLen {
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

// isValidNodeHost strictly validates public IPv4/IPv6 addresses and DNS domain names,
// rejecting malformed dotted-quad strings (e.g., 198.51.500.50), control/whitespace characters,
// all-numeric TLDs, loopback/private/link-local/multicast/unspecified IPs, and internal hostnames.
func isValidNodeHost(host string) bool {
	trimmed := strings.TrimSpace(host)
	if trimmed == "" {
		return false
	}
	for _, r := range trimmed {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return false
		}
	}

	cleanHost := trimmed
	if strings.HasPrefix(cleanHost, "[") || strings.HasSuffix(cleanHost, "]") {
		if !strings.HasPrefix(cleanHost, "[") || !strings.HasSuffix(cleanHost, "]") {
			return false
		}
		cleanHost = cleanHost[1 : len(cleanHost)-1]
		if cleanHost == "" || strings.ContainsAny(cleanHost, "[]") {
			return false
		}
	}
	if len(cleanHost) == 0 || len(cleanHost) > 253 {
		return false
	}

	if strings.Contains(cleanHost, ":") || digitsAndDotsRE.MatchString(cleanHost) {
		ip := net.ParseIP(cleanHost)
		if ip == nil {
			return false
		}
		if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() ||
			ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
			return false
		}
		if v4 := ip.To4(); v4 != nil {
			// Reject 0.0.0.0/8, 100.64.0.0/10 (CGNAT), 192.0.2.0/24, 198.18.0.0/15, 224.0.0.0/4+
			if v4[0] == 0 || v4[0] >= 224 {
				return false
			}
			if v4[0] == 100 && (v4[1]&0xc0) == 64 {
				return false
			}
			if v4[0] == 198 && (v4[1] == 18 || v4[1] == 19) {
				return false
			}
		}
		return true
	}

	lower := strings.ToLower(strings.TrimSuffix(cleanHost, "."))
	if lower == "" || len(lower) > 253 || !strings.Contains(lower, ".") {
		return false
	}
	if lower == "localhost" ||
		strings.HasSuffix(lower, ".localhost") ||
		strings.HasSuffix(lower, ".local") ||
		strings.HasSuffix(lower, ".internal") ||
		strings.HasSuffix(lower, ".lan") ||
		strings.HasSuffix(lower, ".arpa") {
		return false
	}

	labels := strings.Split(lower, ".")
	if len(labels) < 2 {
		return false
	}
	for _, label := range labels {
		if len(label) < 1 || len(label) > 63 {
			return false
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		if !validDNSLabelRE.MatchString(label) {
			return false
		}
	}
	if allDigitsRE.MatchString(labels[len(labels)-1]) {
		return false
	}
	return true
}

// IsDisallowedHost rejects invalid hosts, loopback, private RFC1918, CGNAT, link-local, multicast, and internal hostnames.
func IsDisallowedHost(host string) bool {
	return !isValidNodeHost(host)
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

var unsafeOutboundFields = []string{
	"dns",
	"dns_server",
	"dns_servers",
	"domain_resolver",
	"domain_strategy",
	"resolver",
	"route",
	"routing",
	"inbounds",
	"outbounds",
	"experimental",
	"detour",
}

var unsafeQueryParams = []string{
	"dns",
	"dns_server",
	"dns_servers",
	"domain_resolver",
	"resolver",
	"route",
	"routing",
	"detour",
	"outbound",
}

// SanitizeOutbound strips any custom DNS, resolver, routing, or experimental overrides
// injected by untrusted public proxy configs.
func SanitizeOutbound(outbound map[string]any) map[string]any {
	if outbound == nil {
		return nil
	}
	cleaned := make(map[string]any, len(outbound))
	for k, v := range outbound {
		cleaned[k] = v
	}
	for _, key := range unsafeOutboundFields {
		delete(cleaned, key)
	}
	return cleaned
}

// SanitizeProxyURI strips unsafe query parameters (such as dns=, resolver=, route=, detour=) from raw proxy URIs.
func SanitizeProxyURI(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	if u.RawQuery == "" {
		return raw
	}
	q := u.Query()
	changed := false
	for _, key := range unsafeQueryParams {
		if q.Has(key) {
			q.Del(key)
			changed = true
		}
	}
	if !changed {
		return raw
	}
	u.RawQuery = q.Encode()
	return u.String()
}

// computeDedupFingerprint computes the canonical endpoint key (`protocol|host|port|credential`) and SHA-256 hash.
func computeDedupFingerprint(protocol, server string, port int, credential string) (string, string) {
	dedupKey := fmt.Sprintf("%s|%s|%d|%s",
		strings.ToLower(strings.TrimSpace(protocol)),
		strings.ToLower(strings.TrimSpace(server)),
		port,
		strings.TrimSpace(credential),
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
	case "shadowsocks":
		base = 24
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
	case strings.HasPrefix(lower, "ss://"):
		return parseShadowsocksURI(trimmed, sourceID, sourcePriority)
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

	dedupKey, fpHash := computeDedupFingerprint("vless", host, port, uuid)
	return &Candidate{
		Fingerprint:   fpHash,
		DedupKey:      dedupKey,
		SourceID:      sourceID,
		SourceType:    "feed",
		Protocol:      "vless",
		Server:        host,
		Port:          port,
		SNI:           sni,
		Path:          path,
		PriorityScore: scoreProtocolPriority("vless", isReality, sourcePriority),
		CountryHint:   extractCountryHint(u.Fragment),
		Outbound:      SanitizeOutbound(outbound),
		RawLink:       SanitizeProxyURI(raw),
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

	dedupKey, fpHash := computeDedupFingerprint("vmess", host, port, uuid)
	return &Candidate{
		Fingerprint:   fpHash,
		DedupKey:      dedupKey,
		SourceID:      sourceID,
		SourceType:    "feed",
		Protocol:      "vmess",
		Server:        host,
		Port:          port,
		SNI:           sni,
		Path:          path,
		PriorityScore: scoreProtocolPriority("vmess", false, sourcePriority),
		CountryHint:   extractCountryHint(asString(payload["ps"])),
		Outbound:      SanitizeOutbound(outbound),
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

	dedupKey, fpHash := computeDedupFingerprint("trojan", host, port, password)
	return &Candidate{
		Fingerprint:   fpHash,
		DedupKey:      dedupKey,
		SourceID:      sourceID,
		SourceType:    "feed",
		Protocol:      "trojan",
		Server:        host,
		Port:          port,
		SNI:           sni,
		Path:          path,
		PriorityScore: scoreProtocolPriority("trojan", false, sourcePriority),
		CountryHint:   extractCountryHint(u.Fragment),
		Outbound:      SanitizeOutbound(outbound),
		RawLink:       SanitizeProxyURI(raw),
	}, true
}

func parseShadowsocksURI(raw, sourceID string, sourcePriority int) (*Candidate, bool) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, false
	}

	var method, password, host string
	var port int
	var pluginRaw string

	// Check SIP002 format: ss://userinfo@host:port/?plugin=...#tag
	if u.Host != "" && u.User != nil && u.User.Username() != "" {
		host = strings.TrimSpace(u.Hostname())
		p, pErr := strconv.Atoi(u.Port())
		if pErr != nil {
			return nil, false
		}
		port = p

		if pw, hasPw := u.User.Password(); hasPw {
			method = strings.ToLower(strings.TrimSpace(u.User.Username()))
			password = pw
		} else if decodedUserInfo, ok := tryDecodeBase64MinLen(u.User.Username(), 4); ok {
			parts := strings.SplitN(decodedUserInfo, ":", 2)
			if len(parts) == 2 {
				method = strings.ToLower(strings.TrimSpace(parts[0]))
				password = parts[1]
			}
		}
		pluginRaw = strings.TrimSpace(u.Query().Get("plugin"))
	} else {
		// Legacy ss://BASE64(method:password@host:port)#tag
		body := strings.TrimSpace(raw[len("ss://"):])
		if idx := strings.IndexByte(body, '#'); idx >= 0 {
			body = body[:idx]
		}
		decoded, ok := tryDecodeBase64MinLen(body, 8)
		if !ok {
			return nil, false
		}
		atIdx := strings.LastIndexByte(decoded, '@')
		if atIdx <= 0 {
			return nil, false
		}
		userInfo := decoded[:atIdx]
		hostPort := decoded[atIdx+1:]
		credParts := strings.SplitN(userInfo, ":", 2)
		if len(credParts) != 2 {
			return nil, false
		}
		method = strings.ToLower(strings.TrimSpace(credParts[0]))
		password = credParts[1]
		h, portStr, splitErr := net.SplitHostPort(hostPort)
		if splitErr != nil {
			return nil, false
		}
		host = strings.TrimSpace(h)
		p, pErr := strconv.Atoi(portStr)
		if pErr != nil {
			return nil, false
		}
		port = p
	}

	if method == "" || method == "none" || method == "plain" || password == "" ||
		IsDisallowedHost(host) || port < 1 || port > 65535 {
		return nil, false
	}

	outbound := map[string]any{
		"type":        "shadowsocks",
		"server":      host,
		"server_port": port,
		"method":      method,
		"password":    password,
	}
	if pluginRaw != "" {
		pluginParts := strings.SplitN(pluginRaw, ";", 2)
		if pName := strings.TrimSpace(pluginParts[0]); pName != "" {
			outbound["plugin"] = pName
			if len(pluginParts) == 2 && strings.TrimSpace(pluginParts[1]) != "" {
				outbound["plugin_opts"] = strings.TrimSpace(pluginParts[1])
			}
		}
	}

	dedupKey, fpHash := computeDedupFingerprint("shadowsocks", host, port, method+":"+password)
	return &Candidate{
		Fingerprint:   fpHash,
		DedupKey:      dedupKey,
		SourceID:      sourceID,
		SourceType:    "feed",
		Protocol:      "shadowsocks",
		Server:        host,
		Port:          port,
		SNI:           "",
		Path:          "",
		PriorityScore: scoreProtocolPriority("shadowsocks", false, sourcePriority),
		CountryHint:   extractCountryHint(u.Fragment),
		Outbound:      SanitizeOutbound(outbound),
		RawLink:       SanitizeProxyURI(raw),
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

	dedupKey, fpHash := computeDedupFingerprint("hysteria2", host, port, password)
	return &Candidate{
		Fingerprint:   fpHash,
		DedupKey:      dedupKey,
		SourceID:      sourceID,
		SourceType:    "feed",
		Protocol:      "hysteria2",
		Server:        host,
		Port:          port,
		SNI:           sni,
		Path:          "",
		PriorityScore: scoreProtocolPriority("hysteria2", false, sourcePriority),
		CountryHint:   extractCountryHint(u.Fragment),
		Outbound:      SanitizeOutbound(outbound),
		RawLink:       SanitizeProxyURI(raw),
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

	dedupKey, fpHash := computeDedupFingerprint("tuic", host, port, uuid+":"+password)
	return &Candidate{
		Fingerprint:   fpHash,
		DedupKey:      dedupKey,
		SourceID:      sourceID,
		SourceType:    "feed",
		Protocol:      "tuic",
		Server:        host,
		Port:          port,
		SNI:           sni,
		Path:          "",
		PriorityScore: scoreProtocolPriority("tuic", false, sourcePriority),
		CountryHint:   extractCountryHint(u.Fragment),
		Outbound:      SanitizeOutbound(outbound),
		RawLink:       SanitizeProxyURI(raw),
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
	srcType := src.SourceType
	if srcType == "" {
		srcType = "feed"
	}
	for _, ob := range rawOutbounds {
		proto := strings.ToLower(strings.TrimSpace(asString(ob["type"])))
		if proto != "vless" && proto != "vmess" && proto != "trojan" && proto != "shadowsocks" && proto != "hysteria2" && proto != "tuic" {
			continue
		}
		host := strings.TrimSpace(asString(ob["server"]))
		port := asInt(ob["server_port"])
		if IsDisallowedHost(host) || port < 1 || port > 65535 {
			continue
		}
		tlsMap, _ := ob["tls"].(map[string]any)
		if proto != "shadowsocks" {
			if tlsMap == nil || tlsMap["enabled"] != true {
				continue
			}
		}
		sni := ""
		if tlsMap != nil {
			sni = strings.TrimSpace(asString(tlsMap["server_name"]))
		}
		secret := asString(ob["uuid"])
		if secret == "" {
			secret = asString(ob["password"])
		}
		if secret == "" {
			continue
		}
		cred := secret
		if proto == "shadowsocks" {
			method := strings.ToLower(strings.TrimSpace(asString(ob["method"])))
			if method == "" || method == "none" || method == "plain" {
				continue
			}
			cred = method + ":" + secret
		}
		hasReality := false
		if tlsMap != nil {
			if r, ok := tlsMap["reality"].(map[string]any); ok && r["enabled"] == true {
				hasReality = true
				if strings.TrimSpace(asString(r["public_key"])) == "" || sni == "" {
					continue
				}
			}
		}
		path := ""
		if tr, ok := ob["transport"].(map[string]any); ok {
			path = asString(tr["path"])
			if path == "" {
				path = asString(tr["service_name"])
			}
		}

		sanitizedOutbound := SanitizeOutbound(ob)
		dedupKey, fpHash := computeDedupFingerprint(proto, host, port, cred)
		rawLink := BuildCanonicalRawLinkFromOutbound(sanitizedOutbound, asString(ob["tag"]))
		if rawLink == "" {
			continue
		}
		out = append(out, Candidate{
			Fingerprint:   fpHash,
			DedupKey:      dedupKey,
			SourceID:      src.ID,
			SourceType:    srcType,
			SourceChannel: src.SourceChannel,
			Protocol:      proto,
			Server:        host,
			Port:          port,
			SNI:           sni,
			Path:          path,
			PriorityScore: scoreProtocolPriority(proto, hasReality, src.Priority),
			CountryHint:   extractCountryHint(asString(ob["tag"])),
			Outbound:      sanitizedOutbound,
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
				if src.SourceType != "" {
					c.SourceType = src.SourceType
				}
				if src.SourceChannel != "" {
					c.SourceChannel = src.SourceChannel
				}
				out = append(out, *c)
			}
		} else if proto == "trojan" && fields["password"] != "" {
			uri := fmt.Sprintf("trojan://%s@%s:%d?sni=%s#%s",
				url.QueryEscape(fields["password"]), host, port, url.QueryEscape(sni), url.QueryEscape(fields["name"]))
			if c, ok := parseTrojanURI(uri, src.ID, src.Priority); ok {
				if src.SourceType != "" {
					c.SourceType = src.SourceType
				}
				if src.SourceChannel != "" {
					c.SourceChannel = src.SourceChannel
				}
				out = append(out, *c)
			}
		} else if proto == "ss" && fields["cipher"] != "" && fields["password"] != "" {
			userInfo := base64.RawURLEncoding.EncodeToString([]byte(fields["cipher"] + ":" + fields["password"]))
			uri := fmt.Sprintf("ss://%s@%s:%d#%s", userInfo, host, port, url.QueryEscape(fields["name"]))
			if c, ok := parseShadowsocksURI(uri, src.ID, src.Priority); ok {
				if src.SourceType != "" {
					c.SourceType = src.SourceType
				}
				if src.SourceChannel != "" {
					c.SourceChannel = src.SourceChannel
				}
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
				if src.SourceType != "" {
					c.SourceType = src.SourceType
				}
				if src.SourceChannel != "" {
					c.SourceChannel = src.SourceChannel
				}
				out = append(out, *c)
			}
		}
	}
	return out
}

// MergeTelegramChannels combines channels from sources.json, dynamic Turso/Worker sources, and optional CSV overrides.
func MergeTelegramChannels(base []TelegramChannelConfig, dynamic []TelegramChannelConfig, overrideCSV string) []TelegramChannelConfig {
	byUser := make(map[string]TelegramChannelConfig)
	for _, ch := range base {
		if u, ok := NormalizeTelegramUsername(ch.Username); ok {
			ch.Username = u
			if ch.Priority <= 0 {
				ch.Priority = 1
			}
			if ch.MaxNodes <= 0 {
				ch.MaxNodes = 150
			}
			byUser[u] = ch
		}
	}
	for _, ch := range dynamic {
		if u, ok := NormalizeTelegramUsername(ch.Username); ok {
			ch.Username = u
			if ch.Name == "" && ch.DisplayName != "" {
				ch.Name = ch.DisplayName
			}
			if ch.Priority <= 0 {
				ch.Priority = 1
			}
			if ch.MaxNodes <= 0 {
				ch.MaxNodes = 150
			}
			byUser[u] = ch
		}
	}
	if strings.TrimSpace(overrideCSV) != "" {
		merged := make([]TelegramChannelConfig, 0)
		seen := make(map[string]bool)
		for _, part := range strings.Split(overrideCSV, ",") {
			if u, ok := NormalizeTelegramUsername(part); ok && !seen[u] {
				seen[u] = true
				if existing, exists := byUser[u]; exists {
					existing.Enabled = true
					merged = append(merged, existing)
				} else {
					merged = append(merged, TelegramChannelConfig{
						Username: u,
						Enabled:  true,
						Priority: 1,
						MaxNodes: 150,
					})
				}
			}
		}
		return merged
	}
	out := make([]TelegramChannelConfig, 0, len(byUser))
	for _, ch := range byUser {
		out = append(out, ch)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Priority != out[j].Priority {
			return out[i].Priority < out[j].Priority
		}
		return out[i].Username < out[j].Username
	})
	return out
}

func formatHostForURI(host string) string {
	trimmed := strings.TrimSpace(host)
	if strings.Contains(trimmed, ":") && !strings.HasPrefix(trimmed, "[") {
		return "[" + trimmed + "]"
	}
	return trimmed
}

func extractTransportHost(tr map[string]any) string {
	if tr == nil {
		return ""
	}
	if headers, ok := tr["headers"].(map[string]any); ok {
		for _, key := range []string{"Host", "host"} {
			if h := strings.TrimSpace(asString(headers[key])); h != "" {
				return h
			}
		}
	}
	if h := strings.TrimSpace(asString(tr["host"])); h != "" {
		return h
	}
	if arr, ok := tr["host"].([]any); ok && len(arr) > 0 {
		if h := strings.TrimSpace(asString(arr[0])); h != "" {
			return h
		}
	}
	return ""
}

func extractALPNCSV(tlsMap map[string]any) string {
	if tlsMap == nil {
		return ""
	}
	rawALPN, ok := tlsMap["alpn"]
	if !ok {
		return ""
	}
	switch v := rawALPN.(type) {
	case []string:
		parts := make([]string, 0, len(v))
		for _, s := range v {
			if t := strings.TrimSpace(s); t != "" {
				parts = append(parts, t)
			}
		}
		return strings.Join(parts, ",")
	case []any:
		parts := make([]string, 0, len(v))
		for _, item := range v {
			if t := strings.TrimSpace(asString(item)); t != "" {
				parts = append(parts, t)
			}
		}
		return strings.Join(parts, ",")
	case string:
		return strings.TrimSpace(v)
	default:
		return ""
	}
}

// BuildCanonicalRawLinkFromOutbound constructs a standard-compliant proxy URI from a
// sing-box outbound object, preserving Reality (pbk, sid, fp, sni, flow), transport
// (ws/grpc/httpupgrade path, host, serviceName), Shadowsocks method:password, VMess JSON,
// Hysteria2 obfs, TUIC credentials, IPv6 brackets, and URL-encoded remarks.
// Returns "" if the outbound is missing mandatory fields or fails validation.
func BuildCanonicalRawLinkFromOutbound(ob map[string]any, fallbackTag string) string {
	if ob == nil {
		return ""
	}
	proto := strings.ToLower(strings.TrimSpace(asString(ob["type"])))
	host := strings.TrimSpace(asString(ob["server"]))
	port := asInt(ob["server_port"])
	if IsDisallowedHost(host) || port < 1 || port > 65535 {
		return ""
	}

	tag := strings.TrimSpace(asString(ob["tag"]))
	if tag == "" {
		tag = strings.TrimSpace(fallbackTag)
	}
	if tag == "" {
		tag = "SentraVPN"
	}
	frag := url.QueryEscape(tag)
	hostURI := formatHostForURI(host)

	tlsMap, _ := ob["tls"].(map[string]any)
	tlsEnabled := tlsMap != nil && tlsMap["enabled"] == true
	sni := ""
	fp := ""
	realityEnabled := false
	pbk := ""
	sid := ""
	insecure := false
	if tlsMap != nil {
		sni = strings.TrimSpace(asString(tlsMap["server_name"]))
		insecure = tlsMap["insecure"] == true
		if utls, ok := tlsMap["utls"].(map[string]any); ok {
			fp = strings.TrimSpace(asString(utls["fingerprint"]))
		}
		if reality, ok := tlsMap["reality"].(map[string]any); ok && reality["enabled"] == true {
			realityEnabled = true
			pbk = strings.TrimSpace(asString(reality["public_key"]))
			sid = strings.TrimSpace(asString(reality["short_id"]))
		}
	}
	alpn := extractALPNCSV(tlsMap)

	trMap, _ := ob["transport"].(map[string]any)
	trType := ""
	trPath := ""
	trHost := ""
	trServiceName := ""
	if trMap != nil {
		trType = strings.ToLower(strings.TrimSpace(asString(trMap["type"])))
		trPath = strings.TrimSpace(asString(trMap["path"]))
		trHost = extractTransportHost(trMap)
		trServiceName = strings.TrimSpace(asString(trMap["service_name"]))
	}

	switch proto {
	case "vless":
		uuid := strings.TrimSpace(asString(ob["uuid"]))
		if uuid == "" {
			return ""
		}
		if realityEnabled && (pbk == "" || sni == "") {
			return ""
		}
		q := url.Values{}
		q.Set("encryption", "none")
		if realityEnabled {
			q.Set("security", "reality")
			q.Set("pbk", pbk)
			if sid != "" {
				q.Set("sid", sid)
			}
			if fp == "" {
				fp = "chrome"
			}
			q.Set("fp", fp)
		} else if tlsEnabled {
			q.Set("security", "tls")
			if fp != "" {
				q.Set("fp", fp)
			}
			if insecure {
				q.Set("allowInsecure", "1")
			}
		} else {
			return ""
		}
		if sni != "" {
			q.Set("sni", sni)
		}
		if flow := strings.TrimSpace(asString(ob["flow"])); flow != "" {
			q.Set("flow", flow)
		}
		if alpn != "" {
			q.Set("alpn", alpn)
		}
		if trType == "" {
			q.Set("type", "tcp")
		} else {
			q.Set("type", trType)
		}
		if trPath != "" {
			q.Set("path", trPath)
		}
		if trHost != "" {
			q.Set("host", trHost)
		}
		if trServiceName != "" {
			q.Set("serviceName", trServiceName)
		}
		return fmt.Sprintf("vless://%s@%s:%d?%s#%s", url.PathEscape(uuid), hostURI, port, q.Encode(), frag)

	case "trojan":
		password := strings.TrimSpace(asString(ob["password"]))
		if password == "" {
			return ""
		}
		q := url.Values{}
		q.Set("security", "tls")
		if sni != "" {
			q.Set("sni", sni)
		}
		if fp != "" {
			q.Set("fp", fp)
		}
		if alpn != "" {
			q.Set("alpn", alpn)
		}
		if insecure {
			q.Set("allowInsecure", "1")
		}
		if trType != "" {
			q.Set("type", trType)
		} else {
			q.Set("type", "tcp")
		}
		if trPath != "" {
			q.Set("path", trPath)
		}
		if trHost != "" {
			q.Set("host", trHost)
		}
		if trServiceName != "" {
			q.Set("serviceName", trServiceName)
		}
		return fmt.Sprintf("trojan://%s@%s:%d?%s#%s", url.PathEscape(password), hostURI, port, q.Encode(), frag)

	case "hysteria2":
		password := strings.TrimSpace(asString(ob["password"]))
		if password == "" {
			return ""
		}
		q := url.Values{}
		if sni != "" {
			q.Set("sni", sni)
		}
		if alpn != "" {
			q.Set("alpn", alpn)
		}
		if insecure {
			q.Set("insecure", "1")
		}
		if obfs, ok := ob["obfs"].(map[string]any); ok {
			if obfsType := strings.TrimSpace(asString(obfs["type"])); obfsType != "" {
				q.Set("obfs", obfsType)
				if obfsPw := strings.TrimSpace(asString(obfs["password"])); obfsPw != "" {
					q.Set("obfs-password", obfsPw)
				}
			}
		}
		return fmt.Sprintf("hysteria2://%s@%s:%d?%s#%s", url.PathEscape(password), hostURI, port, q.Encode(), frag)

	case "tuic":
		uuid := strings.TrimSpace(asString(ob["uuid"]))
		password := strings.TrimSpace(asString(ob["password"]))
		if uuid == "" || password == "" {
			return ""
		}
		q := url.Values{}
		if sni != "" {
			q.Set("sni", sni)
		}
		if cc := strings.TrimSpace(asString(ob["congestion_control"])); cc != "" {
			q.Set("congestion_control", cc)
		}
		if udpMode := strings.TrimSpace(asString(ob["udp_relay_mode"])); udpMode != "" {
			q.Set("udp_relay_mode", udpMode)
		}
		if alpn != "" {
			q.Set("alpn", alpn)
		}
		if insecure {
			q.Set("allow_insecure", "1")
		}
		return fmt.Sprintf("tuic://%s:%s@%s:%d?%s#%s", url.PathEscape(uuid), url.PathEscape(password), hostURI, port, q.Encode(), frag)

	case "shadowsocks":
		method := strings.ToLower(strings.TrimSpace(asString(ob["method"])))
		password := strings.TrimSpace(asString(ob["password"]))
		if method == "" || method == "none" || method == "plain" || password == "" {
			return ""
		}
		userInfo := base64.StdEncoding.EncodeToString([]byte(method + ":" + password))
		return fmt.Sprintf("ss://%s@%s:%d#%s", userInfo, hostURI, port, frag)

	case "vmess":
		uuid := strings.TrimSpace(asString(ob["uuid"]))
		if uuid == "" {
			return ""
		}
		netType := trType
		if netType == "" {
			netType = "tcp"
		}
		tlsStr := ""
		if tlsEnabled {
			tlsStr = "tls"
		}
		scy := strings.TrimSpace(asString(ob["security"]))
		if scy == "" {
			scy = "auto"
		}
		vmessPayload := map[string]any{
			"v":    "2",
			"ps":   tag,
			"add":  host,
			"port": strconv.Itoa(port),
			"id":   uuid,
			"aid":  strconv.Itoa(asInt(ob["alter_id"])),
			"scy":  scy,
			"net":  netType,
			"type": "none",
			"host": trHost,
			"path": trPath,
			"tls":  tlsStr,
			"sni":  sni,
			"fp":   fp,
		}
		if trServiceName != "" && trPath == "" {
			vmessPayload["path"] = trServiceName
		}
		rawJSON, err := json.Marshal(vmessPayload)
		if err != nil {
			return ""
		}
		return "vmess://" + base64.StdEncoding.EncodeToString(rawJSON)

	default:
		return ""
	}
}

func buildCanonicalRawLink(proto, host string, port int, secret, sni, path, tag string) string {
	ob := map[string]any{
		"type":        strings.ToLower(strings.TrimSpace(proto)),
		"server":      host,
		"server_port": port,
		"tag":         tag,
	}
	switch strings.ToLower(strings.TrimSpace(proto)) {
	case "vless", "vmess":
		ob["uuid"] = secret
		ob["tls"] = map[string]any{"enabled": true, "server_name": sni}
		if strings.TrimSpace(path) != "" {
			ob["transport"] = map[string]any{"type": "ws", "path": path}
		}
	case "trojan", "hysteria2":
		ob["password"] = secret
		ob["tls"] = map[string]any{"enabled": true, "server_name": sni}
		if strings.TrimSpace(path) != "" {
			ob["transport"] = map[string]any{"type": "ws", "path": path}
		}
	case "tuic":
		parts := strings.SplitN(secret, ":", 2)
		if len(parts) == 2 {
			ob["uuid"] = parts[0]
			ob["password"] = parts[1]
		} else {
			ob["uuid"] = secret
			ob["password"] = secret
		}
		ob["tls"] = map[string]any{"enabled": true, "server_name": sni}
	case "shadowsocks":
		parts := strings.SplitN(secret, ":", 2)
		if len(parts) == 2 {
			ob["method"] = parts[0]
			ob["password"] = parts[1]
		} else {
			ob["method"] = "aes-256-gcm"
			ob["password"] = secret
		}
	}
	return BuildCanonicalRawLinkFromOutbound(ob, tag)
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
