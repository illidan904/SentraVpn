package main

// SourcesManifest mirrors node-harvester/sources.json.
type SourcesManifest struct {
	Version     int            `json:"version"`
	Description string         `json:"description"`
	Defaults    SourceDefaults `json:"defaults"`
	Sources     []SourceConfig `json:"sources"`
}

type SourceDefaults struct {
	TimeoutMs         int `json:"timeoutMs"`
	MaxBodyBytes      int `json:"maxBodyBytes"`
	MaxNodesPerSource int `json:"maxNodesPerSource"`
	MaxCandidates     int `json:"maxCandidates"`
}

type SourceConfig struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	URL      string `json:"url"`
	Format   string `json:"format"`
	Priority int    `json:"priority"`
	Enabled  bool   `json:"enabled"`
	MaxNodes int    `json:"max_nodes"`
}

type SourceStat struct {
	SourceID string `json:"source_id"`
	Status   string `json:"status"`
	Fetched  int    `json:"fetched"`
	Error    string `json:"error,omitempty"`
}

// Candidate represents a validated, deduplicated proxy node ready for probing.
type Candidate struct {
	Fingerprint   string         `json:"fingerprint_sha256"`
	DedupKey      string         `json:"dedup_key"`
	SourceID      string         `json:"source_id"`
	Protocol      string         `json:"protocol"`
	Server        string         `json:"server_address"`
	Port          int            `json:"server_port"`
	SNI           string         `json:"sni"`
	Path          string         `json:"path"`
	PriorityScore int            `json:"priority_score"`
	CountryHint   string         `json:"country_hint"`
	Outbound      map[string]any `json:"outbound_json"`
	RawLink       string         `json:"raw_link"`
}

// TestedNode represents a candidate after sing-box or fast TCP/TLS probing.
type TestedNode struct {
	Candidate
	AvgLatencyMs  int     `json:"avg_latency_ms"`
	JitterMs      int     `json:"jitter_ms"`
	PacketLossPct float64 `json:"packet_loss_pct"`
	SpeedMbps     float64 `json:"speed_mbps"`
	SpeedBonus    float64 `json:"speed_bonus"`
	QualityScore  float64 `json:"quality_score"`
	QualityTier   string  `json:"quality_tier"`
	CountryCode   string  `json:"country_code"`
	VerifiedAt    string  `json:"verified_at"`
	Passed        bool    `json:"passed"`
}

// SyncNodePayload matches cloudflare-worker/src/harvestedNodesSync.ts.
type SyncNodePayload struct {
	FingerprintSHA256 string         `json:"fingerprint_sha256"`
	SourceID          string         `json:"source_id"`
	CountryCode       string         `json:"country_code"`
	Protocol          string         `json:"protocol"`
	ServerAddress     string         `json:"server_address"`
	ServerPort        int            `json:"server_port"`
	AvgLatencyMs      int            `json:"avg_latency_ms"`
	JitterMs          int            `json:"jitter_ms"`
	PacketLossPct     float64        `json:"packet_loss_pct"`
	SpeedMbps         float64        `json:"speed_mbps"`
	SpeedBonus        float64        `json:"speed_bonus"`
	QualityScore      float64        `json:"quality_score"`
	QualityTier       string         `json:"quality_tier"`
	OutboundJSON      map[string]any `json:"outbound_json"`
	RawLink           string         `json:"raw_link"`
	VerifiedAt        string         `json:"verified_at"`
}

type SyncPayload struct {
	Runner    string            `json:"runner"`
	CheckedAt string            `json:"checked_at"`
	Nodes     []SyncNodePayload `json:"nodes"`
}

type SyncResponse struct {
	OK           bool   `json:"ok"`
	StatusCode   int    `json:"status_code"`
	SyncedCount  int    `json:"synced_count,omitempty"`
	ActiveCount  int    `json:"active_count,omitempty"`
	RawBody      string `json:"raw_body,omitempty"`
}

type ProbeOptions struct {
	Workers            int
	BatchSize          int
	ProbeTimeoutMs     int
	MaxLatencyMs       int
	FallbackThreshold  int
	FallbackMaxNodes   int
	FallbackTimeoutMs  int
	TopN               int
	SkipGeoTrace       bool
}

type ProbeMetrics struct {
	TotalCandidates   int `json:"total_candidates"`
	SingboxPassed     int `json:"singbox_passed"`
	FallbackTriggered bool `json:"fallback_triggered"`
	FallbackPassed    int `json:"fallback_passed"`
	SanctionedBlocked int `json:"sanctioned_blocked"`
	RankedCount       int `json:"ranked_count"`
}

type PipelineSummary struct {
	Runner        string        `json:"runner"`
	CheckedAt     string        `json:"checked_at"`
	DurationMs    int64         `json:"duration_ms"`
	SourcesTotal  int           `json:"sources_total"`
	SourceStats   []SourceStat  `json:"source_stats"`
	Metrics       ProbeMetrics  `json:"metrics"`
	Synced        bool          `json:"synced"`
	SyncHTTPCode  int           `json:"sync_http_code,omitempty"`
	TopNodesCount int           `json:"top_nodes_count"`
}
