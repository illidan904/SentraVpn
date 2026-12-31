package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"
)

func firstNonEmptyEnv(keys ...string) string {
	for _, k := range keys {
		if v := strings.TrimSpace(os.Getenv(k)); v != "" {
			return v
		}
	}
	return ""
}

func main() {
	var (
		sourcesPath        = flag.String("sources", "sources.json", "Path to sources.json manifest")
		maxCandidates      = flag.Int("max-candidates", 500, "Maximum deduplicated candidates to probe")
		topN               = flag.Int("top", 200, "Maximum top-ranked nodes to sync to Worker")
		workers            = flag.Int("workers", 64, "Concurrent goroutine workers for probing")
		batchSize          = flag.Int("batch-size", 60, "Candidates per sing-box verification batch")
		probeTimeoutMs     = flag.Int("probe-timeout-ms", 5000, "Per-probe HTTP timeout in milliseconds")
		maxLatencyMs       = flag.Int("max-latency-ms", 800, "Maximum acceptable average latency in milliseconds")
		telegramDelayMs    = flag.Int("telegram-delay-ms", 1200, "Polite delay in milliseconds between Telegram channel preview fetches")
		channelsCSV        = flag.String("channels", "", "Optional comma-separated Telegram channel usernames override")
		allowFallback      = flag.Bool("allow-fallback", false, "Allow TCP/TLS fallback when sing-box passes < 10 nodes")
		singboxBin         = flag.String("singbox-bin", "", "Path to sing-box binary (defaults to SINGBOX_BIN or sing-box in PATH)")
		reportJSON         = flag.String("report-json", "", "Optional output path for JSON summary report")
		reportMD           = flag.String("report-md", "", "Optional output path for Markdown summary report")
		snapshotOut        = flag.String("snapshot-out", "", "Optional output path for static fallback nodes-snapshot.json (max 50 diverse nodes)")
		staticOut          = flag.String("static-out", "", "Optional output directory for Cloudflare Pages static edge bundle (defaults to STATIC_EDGE_OUT_DIR)")
		staticAssetsDir    = flag.String("static-assets", "", "Optional static assets directory to copy into static-out (defaults to edge-static or ../edge-static)")
		purgeAll           = flag.Bool("purge-all", false, "Purge all existing nodes from Turso, Upstash Redis, and Cloudflare Worker caches")
		updateIntelligence = flag.Bool("update-intelligence", false, "Refresh ISP CIDRs, Smart DNS, and Game Server routing intelligence")
		intelligenceOut    = flag.String("intelligence-out", "", "Optional output path for static fallback intelligence-snapshot.json")
		syncPanelUsage     = flag.Bool("sync-panel-usage", false, "Poll real traffic counters from all active donated panels and sync to Turso/Upstash")
		dryRun             = flag.Bool("dry-run", false, "Harvest and probe without POSTing to Worker")
	)
	flag.Parse()

	workerURL := firstNonEmptyEnv("WORKER_URL", "WORKER_BASE_URL", "SENTRA_WORKER_URL")
	harvesterSecret := firstNonEmptyEnv("ADMIN_SECRET", "HARVESTER_SECRET", "QUALITY_SECRET", "QUALITY_ENGINE_SECRET")
	tursoURL := firstNonEmptyEnv("TURSO_DATABASE_URL")
	tursoToken := firstNonEmptyEnv("TURSO_AUTH_TOKEN")
	upstashURL := firstNonEmptyEnv("UPSTASH_REDIS_REST_URL")
	upstashToken := firstNonEmptyEnv("UPSTASH_REDIS_REST_TOKEN")
	panelVaultKey := firstNonEmptyEnv("PANEL_VAULT_KEY")

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()

	if *syncPanelUsage {
		syncRes, err := SyncProvisionedAccountsUsage(ctx, PanelUsageSyncConfig{
			TursoURL:     tursoURL,
			TursoToken:   tursoToken,
			UpstashURL:   upstashURL,
			UpstashToken: upstashToken,
			VaultKey:     panelVaultKey,
		})
		outBytes, _ := json.MarshalIndent(syncRes, "", "  ")
		fmt.Println(string(outBytes))
		if err != nil {
			fmt.Fprintf(os.Stderr, "ERROR: sync-panel-usage failed: %v\n", err)
			os.Exit(1)
		}
		return
	}

	if *purgeAll {
		purgeRes, err := PurgeAll(ctx, PurgeConfig{
			TursoURL:     tursoURL,
			TursoToken:   tursoToken,
			UpstashURL:   upstashURL,
			UpstashToken: upstashToken,
			WorkerURL:    workerURL,
			WorkerSecret: harvesterSecret,
		})
		outBytes, _ := json.MarshalIndent(purgeRes, "", "  ")
		fmt.Println(string(outBytes))
		if err != nil {
			fmt.Fprintf(os.Stderr, "ERROR: purge-all encountered error: %v\n", err)
			if purgeRes == nil || !purgeRes.Purged {
				os.Exit(1)
			}
		}
		return
	}

	if *updateIntelligence {
		intelRes, err := RunIntelligenceUpdate(ctx, IntelligenceSyncConfig{
			TursoURL:     tursoURL,
			TursoToken:   tursoToken,
			WorkerURL:    workerURL,
			WorkerSecret: harvesterSecret,
			OutPath:      *intelligenceOut,
			SkipFetch:    *dryRun,
		})
		outBytes, _ := json.MarshalIndent(intelRes, "", "  ")
		fmt.Println(string(outBytes))
		if err != nil {
			fmt.Fprintf(os.Stderr, "ERROR: update-intelligence failed: %v\n", err)
			os.Exit(1)
		}
		return
	}

	if !*dryRun {
		if workerURL == "" {
			fmt.Fprintln(os.Stderr, "ERROR: WORKER_URL (or WORKER_BASE_URL / SENTRA_WORKER_URL) is required unless --dry-run is set.")
			os.Exit(1)
		}
		if harvesterSecret == "" {
			fmt.Fprintln(os.Stderr, "ERROR: HARVESTER_SECRET (or QUALITY_SECRET / QUALITY_ENGINE_SECRET) is required unless --dry-run is set.")
			os.Exit(1)
		}
	}

	resolvedSingbox := strings.TrimSpace(*singboxBin)
	if resolvedSingbox == "" {
		resolvedSingbox = firstNonEmptyEnv("SINGBOX_BIN")
	}
	if resolvedSingbox == "" {
		resolvedSingbox = "sing-box"
	}

	started := time.Now()

	manifest, err := LoadSourcesManifest(*sourcesPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "ERROR: %v\n", err)
		os.Exit(1)
	}

	if *telegramDelayMs > 0 {
		manifest.TelegramDefaults.DelayMs = *telegramDelayMs
	}

	resolvedChannelsCSV := strings.TrimSpace(*channelsCSV)
	if resolvedChannelsCSV == "" {
		resolvedChannelsCSV = firstNonEmptyEnv("TELEGRAM_CHANNELS")
	}
	remoteChannels := FetchRemoteTelegramChannels(ctx, workerURL, harvesterSecret, tursoURL, tursoToken)
	manifest.TelegramChannels = MergeTelegramChannels(manifest.TelegramChannels, remoteChannels, resolvedChannelsCSV)

	fmt.Printf("[sentra-harvester-go] Fetching %d feeds + %d Telegram channels...\n",
		len(manifest.Sources), len(manifest.TelegramChannels))
	rawCandidates, sourceStats := FetchAllSources(ctx, manifest, *workers)
	capLimit := *maxCandidates
	if capLimit <= 0 {
		capLimit = manifest.Defaults.MaxCandidates
	}
	candidates := DeduplicateAndCap(rawCandidates, capLimit)
	fmt.Printf("[sentra-harvester-go] Extracted %d raw candidates -> %d unique prioritized candidates.\n",
		len(rawCandidates), len(candidates))

	probeOpts := DefaultProbeOptions()
	probeOpts.Workers = *workers
	probeOpts.BatchSize = *batchSize
	probeOpts.ProbeTimeoutMs = *probeTimeoutMs
	probeOpts.MaxLatencyMs = *maxLatencyMs
	probeOpts.TopN = *topN
	probeOpts.AllowFallback = *allowFallback

	topNodes, metrics := ProbeCandidates(ctx, resolvedSingbox, candidates, probeOpts)
	topNodes, metrics.GamingUDPQualified = QualifyGamingUDPNodes(ctx, resolvedSingbox, topNodes, probeOpts)
	fmt.Printf("[sentra-harvester-go] Probe complete: sing-box=%d, fallback=%d (triggered=%v), sanctioned=%d, ranked=%d, gaming_udp=%d.\n",
		metrics.SingboxPassed, metrics.FallbackPassed, metrics.FallbackTriggered, metrics.SanctionedBlocked, len(topNodes), metrics.GamingUDPQualified)

	checkedAt := time.Now().UTC().Format(time.RFC3339)
	summary := PipelineSummary{
		Runner:        HarvesterRunnerID,
		CheckedAt:     checkedAt,
		DurationMs:    time.Since(started).Milliseconds(),
		SourcesTotal:  len(manifest.Sources) + len(manifest.TelegramChannels),
		SourceStats:   sourceStats,
		Metrics:       metrics,
		TopNodesCount: len(topNodes),
	}

	if !*dryRun {
		ReportTelegramSourceStats(ctx, workerURL, harvesterSecret, sourceStats, checkedAt)
	}

	if strings.TrimSpace(*snapshotOut) != "" && len(topNodes) > 0 {
		snapshot := BuildStaticNodesSnapshot(topNodes, checkedAt, MaxStaticSnapshotNodes)
		if err := WriteStaticNodesSnapshot(*snapshotOut, snapshot); err != nil {
			fmt.Fprintf(os.Stderr, "[sentra-harvester-go] WARN: Failed to write static snapshot %s: %v\n", *snapshotOut, err)
		} else {
			fmt.Printf("[sentra-harvester-go] Wrote static fallback snapshot (%d diverse nodes) to %s.\n", snapshot.TotalNodes, *snapshotOut)
		}
	}

	resolvedStaticOut := strings.TrimSpace(*staticOut)
	if resolvedStaticOut == "" {
		resolvedStaticOut = firstNonEmptyEnv("STATIC_EDGE_OUT_DIR")
	}
	if resolvedStaticOut != "" && len(topNodes) > 0 {
		staticRes, err := PublishStaticEdgeBundle(topNodes, strings.TrimSpace(*staticAssetsDir), resolvedStaticOut, checkedAt)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[sentra-harvester-go] WARN: Failed to publish static edge bundle to %s: %v\n", resolvedStaticOut, err)
		} else {
			fmt.Printf("[sentra-harvester-go] Published static edge bundle (%d pool nodes -> %d shards, %d static asset(s)) to %s.\n",
				staticRes.PoolSize, staticRes.ShardCount, staticRes.CopiedAssets, staticRes.OutDir)
		}
	}

	if !*dryRun && len(topNodes) > 0 && tursoURL != "" && tursoToken != "" {
		tursoRes := SyncNodesToTursoBatched(ctx, tursoURL, tursoToken, topNodes, checkedAt)
		if tursoRes.OK {
			fmt.Printf("[sentra-harvester-go] Turso batch sync OK: %d nodes in %d chunk(s), pruned %d stale (>48h) node(s).\n",
				tursoRes.UpsertedCount, tursoRes.BatchedChunks, tursoRes.StaleDeleted)
		} else {
			fmt.Fprintf(os.Stderr, "[sentra-harvester-go] WARN: Turso batch sync skipped/failed: %s\n", tursoRes.Error)
		}
	}

	if !*dryRun && len(topNodes) > 0 {
		syncResp, err := SyncHarvestedNodes(ctx, workerURL, harvesterSecret, topNodes)
		if syncResp != nil {
			summary.SyncHTTPCode = syncResp.StatusCode
		}
		if err != nil {
			WriteReports(*reportJSON, *reportMD, summary, topNodes)
			fmt.Fprintf(os.Stderr, "ERROR: Worker sync failed: %v\n", err)
			os.Exit(1)
		}
		summary.Synced = true
		fmt.Printf("[sentra-harvester-go] Synced %d verified nodes to Worker (HTTP %d).\n",
			len(topNodes), summary.SyncHTTPCode)
	} else if !*dryRun && len(topNodes) == 0 {
		fmt.Fprintln(os.Stderr, "[sentra-harvester-go] WARN: Zero nodes passed probing; skipping Worker sync to preserve existing pool.")
	}

	WriteReports(*reportJSON, *reportMD, summary, topNodes)
}
