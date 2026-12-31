package main

// SourcesManifest mirrors node-harvester-go/sources.json.
type SourcesManifest struct {
	Version          int                     `json:"version"`
	Description      string                  `json:"description"`
	Defaults         SourceDefaults          `json:"defaults"`
	TelegramDefaults TelegramDefaults        `json:"telegram_defaults"`
	TelegramChannels []TelegramChannelConfig `json:"telegram_channels"`
	Sources          []SourceConfig          `json:"sources"`
}

type SourceDefaults struct {
	TimeoutMs         int `json:"timeoutMs"`
	MaxBodyBytes      int `json:"maxBodyBytes"`
	MaxNodesPerSource int `json:"maxNodesPerSource"`
	MaxCandidates     int `json:"maxCandidates"`
}

type TelegramDefaults struct {
	DelayMs     int `json:"delayMs"`
	MaxMessages int `json:"maxMessages"`
}

type TelegramChannelConfig struct {
	Username    string `json:"username"`
	Name        string `json:"name,omitempty"`
	DisplayName string `json:"display_name,omitempty"`
	Enabled     bool   `json:"enabled"`
	Priority    int    `json:"priority"`
	MaxNodes    int    `json:"max_nodes"`
}

type SourceConfig struct {
	ID            string `json:"id"`
	Name          string `json:"name"`
	URL           string `json:"url"`
	Format        string `json:"format"`
	SourceType    string `json:"source_type,omitempty"`
	SourceChannel string `json:"source_channel,omitempty"`
	Priority      int    `json:"priority"`
	Enabled       bool   `json:"enabled"`
	MaxNodes      int    `json:"max_nodes"`
}

type SourceStat struct {
	SourceID      string `json:"source_id"`
	SourceType    string `json:"source_type,omitempty"`
	SourceChannel string `json:"source_channel,omitempty"`
	Status        string `json:"status"`
	Fetched       int    `json:"fetched"`
	Error         string `json:"error,omitempty"`
}

// Candidate represents a validated, deduplicated proxy node ready for probing.
type Candidate struct {
	Fingerprint   string         `json:"fingerprint_sha256"`
	DedupKey      string         `json:"dedup_key"`
	SourceID      string         `json:"source_id"`
	SourceType    string         `json:"source_type"`
	SourceChannel string         `json:"source_channel,omitempty"`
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
	IsGamingUDP   bool    `json:"is_gaming_udp,omitempty"`
	GamingReady   bool    `json:"gaming_ready,omitempty"`
	GamingRegion  string  `json:"gaming_region,omitempty"`
}

// SyncNodePayload matches cloudflare-worker/src/harvestedNodesSync.ts.
type SyncNodePayload struct {
	FingerprintSHA256 string         `json:"fingerprint_sha256"`
	SourceID          string         `json:"source_id"`
	SourceType        string         `json:"source_type,omitempty"`
	SourceChannel     string         `json:"source_channel,omitempty"`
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
	IsGamingUDP       bool           `json:"is_gaming_udp,omitempty"`
	GamingRegion      string         `json:"gaming_region,omitempty"`
}

type SyncPayload struct {
	Runner    string            `json:"runner"`
	CheckedAt string            `json:"checked_at"`
	Nodes     []SyncNodePayload `json:"nodes"`
}

type SyncResponse struct {
	OK          bool   `json:"ok"`
	StatusCode  int    `json:"status_code"`
	SyncedCount int    `json:"synced_count,omitempty"`
	ActiveCount int    `json:"active_count,omitempty"`
	RawBody     string `json:"raw_body,omitempty"`
}

type ProbeOptions struct {
	Workers           int
	BatchSize         int
	ProbeTimeoutMs    int
	MaxLatencyMs      int
	FallbackThreshold int
	FallbackMaxNodes  int
	FallbackTimeoutMs int
	TopN              int
	SkipGeoTrace      bool
	AllowFallback     bool
}

type ProbeMetrics struct {
	TotalCandidates   int `json:"total_candidates"`
	SingboxPassed     int `json:"singbox_passed"`
	FallbackTriggered bool `json:"fallback_triggered"`
	FallbackPassed    int `json:"fallback_passed"`
	SanctionedBlocked  int  `json:"sanctioned_blocked"`
	RankedCount        int  `json:"ranked_count"`
	GamingUDPQualified int  `json:"gaming_udp_qualified"`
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

// TursoSyncResult summarizes a batched Hrana /v2/pipeline transaction upsert + 48h stale prune.
type TursoSyncResult struct {
	OK             bool   `json:"ok"`
	BatchedChunks  int    `json:"batched_chunks"`
	UpsertedCount  int    `json:"upserted_count"`
	StaleDeleted   int    `json:"stale_deleted"`
	HTTPStatusCode int    `json:"http_status_code,omitempty"`
	Error          string `json:"error,omitempty"`
}

// SnapshotNodeEntry is a sanitized, compact node record written to static fallback nodes-snapshot.json.
type SnapshotNodeEntry struct {
	ID            string         `json:"id"`
	Name          string         `json:"name"`
	Tag           string         `json:"tag"`
	Protocol      string         `json:"protocol"`
	CountryCode   string         `json:"country_code"`
	ServerAddress string         `json:"server_address"`
	ServerPort    int            `json:"server_port"`
	LatencyMs     int            `json:"latency_ms"`
	JitterMs      int            `json:"jitter_ms"`
	QualityScore  float64        `json:"quality_score"`
	QualityTier   string         `json:"quality_tier"`
	IsOnline      bool           `json:"is_online"`
	VerifiedAt    string         `json:"verified_at"`
	OutboundJSON  map[string]any `json:"outbound_json,omitempty"`
}

// StaticNodesSnapshot represents the GitHub/CDN/R2 static fallback nodes-snapshot.json payload.
type StaticNodesSnapshot struct {
	SchemaVersion int                 `json:"schema_version"`
	Runner        string              `json:"runner"`
	UpdatedAt     string              `json:"updated_at"`
	TotalNodes    int                 `json:"total_nodes"`
	Nodes         []SnapshotNodeEntry `json:"nodes"`
}
