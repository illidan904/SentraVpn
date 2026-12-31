use rand::Rng;
use reqwest::header::{HeaderMap, HeaderValue};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{OnceLock, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tracing::{info, warn};

pub const CLIENT_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const SUPPORTED_PROTOCOLS_HEADER: &str = "vless,vmess,trojan,ss,hy2,tuic";

pub const DEFAULT_PRIMARY_API_BASE: &str = "https://pol.cyberservice.sbs";
pub const DEFAULT_SECONDARY_API_BASE: &str = "https://sentra-core.kziepr.workers.dev";

pub const ENDPOINTS_MANIFEST_URLS: &[&str] = &[
    "https://cdn.jsdelivr.net/gh/illidan904/SentraVpn@main/endpoints.json",
    "https://raw.githubusercontent.com/illidan904/SentraVpn/main/endpoints.json",
];

pub const STATIC_NODES_SNAPSHOT_URLS: &[&str] = &[
    "https://cdn.jsdelivr.net/gh/illidan904/SentraVpn@main/nodes-snapshot.json",
    "https://raw.githubusercontent.com/illidan904/SentraVpn/main/nodes-snapshot.json",
];

const ENDPOINTS_TTL_SECS: u64 = 15 * 60;
const MAX_FALLBACK_APIS: usize = 8;
pub const EMBEDDED_BRIDGE_FALLBACK_DNS_HOST: Option<&str> = option_env!("BRIDGE_FALLBACK_DNS_HOST");
pub const DEFAULT_BRIDGE_FALLBACK_DNS_HOST: &str = "sentravpn.com";

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct EndpointsManifest {
    #[serde(default)]
    pub schema_version: u32,
    #[serde(default)]
    pub updated_at: String,
    #[serde(default)]
    pub primary_api: String,
    #[serde(default)]
    pub fallback_apis: Vec<String>,
    #[serde(default)]
    pub backup_api_urls: Vec<String>,
    #[serde(default)]
    pub min_supported_version: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ControlPlaneStatus {
    pub source: String, // "primary" | "fallback_mirror" | "jsdelivr_mirror" | "local_cache" | "sentra_bridge" | "supabase_aws"
    pub active_url: String,
    pub is_fallback: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct CachedEndpointsState {
    #[serde(default, alias = "working_api")]
    active_api_base: Option<String>,
    #[serde(default)]
    primary_api: Option<String>,
    #[serde(default)]
    fallback_apis: Vec<String>,
    #[serde(default)]
    backup_api_urls: Vec<String>,
    #[serde(default)]
    fetched_at_secs: u64,
    #[serde(default)]
    control_plane_source: Option<String>,
}

static RESOLVER_STATE: OnceLock<RwLock<CachedEndpointsState>> = OnceLock::new();

pub struct ApiEndpointResolver;

impl ApiEndpointResolver {
    fn now_unix_secs() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    }

    fn cache_file_path() -> PathBuf {
        crate::auth::AuthManager::app_data_dir().join("endpoints_cache.json")
    }

    /// Returns true if an HTTP status warrants immediate domain failover (HTTP 429, 1027 quota, or any 5xx).
    pub fn should_failover_status(status: reqwest::StatusCode) -> bool {
        let code = status.as_u16();
        status == reqwest::StatusCode::TOO_MANY_REQUESTS || code == 1027 || status.is_server_error()
    }

    /// Computes exponential backoff (base 250ms, capped at 4000ms) with +/-20% randomized jitter.
    pub fn compute_backoff_with_jitter_ms(attempt: usize) -> u64 {
        let shift = (attempt as u32).min(4);
        let base_ms = 250u64.saturating_mul(1u64 << shift).min(4000);
        let spread = ((base_ms as f64) * 0.2).round() as i64;
        if spread <= 0 {
            return base_ms;
        }
        let delta = rand::thread_rng().gen_range(-spread..=spread);
        (base_ms as i64 + delta).max(50) as u64
    }

    /// Applies +/-20% randomized jitter to a background polling interval in seconds.
    pub fn compute_jittered_interval_secs(base_secs: u64) -> u64 {
        let safe_base = base_secs.max(1);
        let spread = ((safe_base as f64) * 0.2).round() as i64;
        if spread <= 0 {
            return safe_base;
        }
        let delta = rand::thread_rng().gen_range(-spread..=spread);
        (safe_base as i64 + delta).max(1) as u64
    }

    /// Builds a standard `reqwest::Client` carrying SentraVPN compatibility and capability
    /// headers (`X-Client-Version`, `X-App-Version`, `X-Supported-Protocols`, `X-Sentra-Client`)
    /// on all outgoing control-plane requests.
    pub fn build_control_plane_client(
        connect_secs: u64,
        timeout_secs: u64,
    ) -> Result<reqwest::Client, reqwest::Error> {
        let mut headers = HeaderMap::new();
        if let Ok(val) = HeaderValue::from_str(CLIENT_VERSION) {
            headers.insert("X-Client-Version", val.clone());
            headers.insert("X-App-Version", val);
        }
        headers.insert(
            "X-Supported-Protocols",
            HeaderValue::from_static(SUPPORTED_PROTOCOLS_HEADER),
        );
        if let Ok(ua_val) = HeaderValue::from_str(&format!("SentraVPN/{}", CLIENT_VERSION)) {
            headers.insert("X-Sentra-Client", ua_val);
        }

        reqwest::Client::builder()
            .default_headers(headers)
            .connect_timeout(Duration::from_secs(connect_secs.max(1)))
            .timeout(Duration::from_secs(timeout_secs.max(1)))
            .build()
    }

    fn is_blocked_api_host(raw_host: &str) -> bool {
        let host = raw_host
            .trim()
            .trim_start_matches('[')
            .trim_end_matches(']')
            .trim_end_matches('.')
            .to_ascii_lowercase();
        if host.is_empty() || host.len() > 253 || !host.contains('.') {
            return true;
        }
        if host == "localhost"
            || host == "0.0.0.0"
            || host == "metadata.google.internal"
            || host.ends_with(".localhost")
            || host.ends_with(".local")
            || host.ends_with(".internal")
            || host.ends_with(".lan")
            || host.ends_with(".localdomain")
            || host.ends_with(".arpa")
        {
            return true;
        }
        if let Ok(ip) = host.parse::<std::net::Ipv4Addr>() {
            let [a, b, _, _] = ip.octets();
            if a == 0
                || a == 10
                || a == 127
                || (a == 169 && b == 254)
                || (a == 172 && (16..=31).contains(&b))
                || (a == 192 && b == 168)
                || (a == 100 && (64..=127).contains(&b))
                || a >= 224
            {
                return true;
            }
        }
        false
    }

    /// Validates that a URL from `endpoints.json` is strictly HTTPS, has no embedded credentials,
    /// and points to a public non-private host, returning its normalized origin.
    pub fn validate_safe_api_origin(raw: &str) -> Option<String> {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.len() > 256 {
            return None;
        }
        let parsed = reqwest::Url::parse(trimmed).ok()?;
        if parsed.scheme() != "https" {
            return None;
        }
        if !parsed.username().is_empty() || parsed.password().is_some() {
            return None;
        }
        let host = parsed.host_str()?;
        if Self::is_blocked_api_host(host) {
            return None;
        }
        let origin = match parsed.port() {
            Some(port) => format!("https://{}:{}", host.to_ascii_lowercase(), port),
            None => format!("https://{}", host.to_ascii_lowercase()),
        };
        Some(origin)
    }

    /// Validates a backup API base URL (e.g. Supabase Edge Function URL with path prefix
    /// such as `https://<ref>.supabase.co/functions/v1/sentra-backup`). Enforces HTTPS,
    /// no embedded credentials, no query/fragment, and public non-private host while
    /// preserving the normalized pathname.
    pub fn validate_safe_backup_api_base_url(raw: &str) -> Option<String> {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.len() > 512 {
            return None;
        }
        let lower_trimmed = trimmed.to_ascii_lowercase();
        if trimmed.contains("..")
            || trimmed.contains('\\')
            || lower_trimmed.contains("%2e")
            || lower_trimmed.contains("%5c")
        {
            return None;
        }
        let parsed = reqwest::Url::parse(trimmed).ok()?;
        if parsed.scheme() != "https" {
            return None;
        }
        if !parsed.username().is_empty() || parsed.password().is_some() {
            return None;
        }
        if parsed.query().is_some() || parsed.fragment().is_some() {
            return None;
        }
        let host = parsed.host_str()?;
        if Self::is_blocked_api_host(host) {
            return None;
        }
        let path = parsed.path();
        if path.contains("..") || path.contains('\\') || path.contains("//") {
            return None;
        }
        let normalized_path = path.trim_end_matches('/');
        let base = match parsed.port() {
            Some(port) => format!("https://{}:{}{}", host.to_ascii_lowercase(), port, normalized_path),
            None => format!("https://{}{}", host.to_ascii_lowercase(), normalized_path),
        };
        Some(base)
    }

    pub fn is_supabase_backup_url(url: &str) -> bool {
        let lower = url.trim().to_ascii_lowercase();
        lower.contains(".supabase.co") || lower.contains("/sentra-backup")
    }

    fn state_lock() -> &'static RwLock<CachedEndpointsState> {
        RESOLVER_STATE.get_or_init(|| {
            let path = Self::cache_file_path();
            let initial = fs::read_to_string(&path)
                .ok()
                .and_then(|raw| serde_json::from_str::<CachedEndpointsState>(&raw).ok())
                .map(|mut st| {
                    st.active_api_base = st
                        .active_api_base
                        .as_deref()
                        .and_then(Self::validate_safe_api_origin);
                    st.primary_api = st
                        .primary_api
                        .as_deref()
                        .and_then(Self::validate_safe_api_origin);
                    st.fallback_apis = st
                        .fallback_apis
                        .iter()
                        .filter_map(|u| Self::validate_safe_api_origin(u))
                        .take(MAX_FALLBACK_APIS)
                        .collect();
                    st.backup_api_urls = st
                        .backup_api_urls
                        .iter()
                        .filter_map(|u| Self::validate_safe_backup_api_base_url(u))
                        .take(MAX_FALLBACK_APIS)
                        .collect();
                    st
                })
                .unwrap_or_default();
            RwLock::new(initial)
        })
    }

    fn persist(state: &CachedEndpointsState) {
        if let Ok(serialized) = serde_json::to_string_pretty(state) {
            let _ = fs::write(Self::cache_file_path(), serialized);
        }
    }

    /// Returns the currently persisted active API origin (or default primary).
    pub fn active_base_url() -> String {
        Self::ordered_base_urls()
            .into_iter()
            .next()
            .unwrap_or_else(|| DEFAULT_PRIMARY_API_BASE.to_string())
    }

    /// Returns deduplicated, priority-ordered API origins:
    /// env overrides -> cached `active_api_base` -> manifest `primary_api` -> `fallback_apis` -> primary -> secondary Worker.
    pub fn ordered_base_urls() -> Vec<String> {
        let mut urls: Vec<String> = Vec::new();
        for env_key in ["SENTRA_API_BASE_URL", "VITE_API_BASE_URL"] {
            if let Ok(raw) = std::env::var(env_key) {
                let trimmed = raw.trim().trim_end_matches('/');
                if !trimmed.is_empty()
                    && !trimmed.contains("localhost")
                    && !trimmed.contains("127.0.0.1")
                    && !urls.iter().any(|u| u == trimmed)
                {
                    urls.push(trimmed.to_string());
                }
            }
        }

        if let Ok(guard) = Self::state_lock().read() {
            if let Some(active) = &guard.active_api_base {
                if !urls.iter().any(|u| u == active) {
                    urls.push(active.clone());
                }
            }
            if let Some(primary) = &guard.primary_api {
                if !urls.iter().any(|u| u == primary) {
                    urls.push(primary.clone());
                }
            }
            for fb in &guard.fallback_apis {
                if !urls.iter().any(|u| u == fb) {
                    urls.push(fb.clone());
                }
            }
        }

        if !urls.iter().any(|u| u == DEFAULT_PRIMARY_API_BASE) {
            urls.push(DEFAULT_PRIMARY_API_BASE.to_string());
        }
        if !urls.iter().any(|u| u == DEFAULT_SECONDARY_API_BASE) {
            urls.push(DEFAULT_SECONDARY_API_BASE.to_string());
        }
        if let Ok(guard) = Self::state_lock().read() {
            for backup in &guard.backup_api_urls {
                if !urls.iter().any(|u| u == backup) {
                    urls.push(backup.clone());
                }
            }
        }
        urls
    }

    /// Classifies an active API/mirror URL into a control-plane source category.
    pub fn classify_control_plane_source(url: &str) -> String {
        let lower = url.trim().to_ascii_lowercase();
        if lower.starts_with("sentra-bridge://") || lower.contains("dns_txt") {
            "sentra_bridge".to_string()
        } else if Self::is_supabase_backup_url(&lower) {
            "supabase_aws".to_string()
        } else if lower.contains("cdn.jsdelivr.net") {
            "jsdelivr_mirror".to_string()
        } else if lower == "local_cache" {
            "local_cache".to_string()
        } else if lower.trim_end_matches('/') == DEFAULT_PRIMARY_API_BASE {
            "primary".to_string()
        } else {
            "fallback_mirror".to_string()
        }
    }

    /// Updates the tracked active control-plane source without altering API origins.
    pub fn record_control_plane_source(source: &str) {
        if let Ok(mut guard) = Self::state_lock().write() {
            guard.control_plane_source = Some(source.to_string());
        }
    }

    /// Returns the currently active control-plane source and URL for UI blackout indicators.
    pub fn get_control_plane_status() -> ControlPlaneStatus {
        let active_url = Self::active_base_url();
        let source = Self::state_lock()
            .read()
            .ok()
            .and_then(|g| g.control_plane_source.clone())
            .unwrap_or_else(|| Self::classify_control_plane_source(&active_url));
        let is_fallback = source != "primary";
        ControlPlaneStatus {
            source,
            active_url,
            is_fallback,
        }
    }

    /// Persists a verified healthy domain as `active_api_base`.
    /// For AWS/Supabase backup URLs, records `supabase_aws` without pinning over Cloudflare primary.
    pub fn mark_working(base_url: &str) {
        if Self::is_supabase_backup_url(base_url) {
            if Self::validate_safe_backup_api_base_url(base_url).is_some() {
                Self::record_control_plane_source("supabase_aws");
            }
            return;
        }
        let Some(safe) = Self::validate_safe_api_origin(base_url) else {
            return;
        };
        let source = Self::classify_control_plane_source(&safe);
        if let Ok(mut guard) = Self::state_lock().write() {
            if guard.active_api_base.as_deref() == Some(safe.as_str())
                && guard.control_plane_source.as_deref() == Some(source.as_str())
            {
                return;
            }
            guard.active_api_base = Some(safe);
            guard.control_plane_source = Some(source);
            Self::persist(&guard);
        }
    }

    /// Checks whether a host belongs to any currently trusted dynamic API origin.
    pub fn is_trusted_host(raw_host: &str) -> bool {
        let needle = raw_host.trim().to_ascii_lowercase();
        if needle.is_empty() {
            return false;
        }
        for url in Self::ordered_base_urls() {
            if let Ok(parsed) = reqwest::Url::parse(&url) {
                if parsed
                    .host_str()
                    .map(|h| h.to_ascii_lowercase())
                    .as_deref()
                    == Some(needle.as_str())
                {
                    return true;
                }
            }
        }
        false
    }

    /// Probes `<candidate>/api/v1/health` expecting HTTP 200 OK.
    pub async fn probe_health(client: &reqwest::Client, base_url: &str) -> bool {
        let health_url = format!("{}/api/v1/health", base_url.trim_end_matches('/'));
        match client
            .get(&health_url)
            .header("Accept", "application/json")
            .header("Cache-Control", "no-cache")
            .send()
            .await
        {
            Ok(resp) if resp.status().is_success() => true,
            _ => false,
        }
    }

    /// Fetches `endpoints.json` from GitHub Raw (with jsDelivr mirror fallback),
    /// probes `<candidate>/api/v1/health` on failover, and persists the first healthy domain.
    pub async fn refresh_from_github(force: bool) -> Result<Vec<String>, String> {
        let now = Self::now_unix_secs();
        if !force {
            if let Ok(guard) = Self::state_lock().read() {
                if guard.fetched_at_secs > 0
                    && now.saturating_sub(guard.fetched_at_secs) < ENDPOINTS_TTL_SECS
                {
                    return Ok(Self::ordered_base_urls());
                }
            }
        }

        let client = Self::build_control_plane_client(4, 6)
            .map_err(|e| format!("Failed to build ApiEndpointResolver HTTP client: {}", e))?;

        let mut fetched_primary: Option<String> = None;
        let mut fetched_fallbacks: Vec<String> = Vec::new();
        let mut fetched_backups: Vec<String> = Vec::new();

        for &manifest_url in ENDPOINTS_MANIFEST_URLS {
            let req_url = if force {
                format!("{}?t={}", manifest_url, now / 60)
            } else {
                manifest_url.to_string()
            };

            let resp = match client
                .get(&req_url)
                .header("Accept", "application/json")
                .header("Cache-Control", "no-cache")
                .send()
                .await
            {
                Ok(r) if r.status().is_success() => r,
                Ok(r) => {
                    warn!(
                        "Endpoints manifest {} returned HTTP {}",
                        manifest_url,
                        r.status()
                    );
                    continue;
                }
                Err(e) => {
                    warn!("Failed to fetch endpoints manifest {}: {}", manifest_url, e);
                    continue;
                }
            };

            let manifest = match resp.json::<EndpointsManifest>().await {
                Ok(m) if m.schema_version >= 1 => m,
                Ok(_) => continue,
                Err(e) => {
                    warn!("Failed to parse endpoints manifest {}: {}", manifest_url, e);
                    continue;
                }
            };

            let primary_opt = Self::validate_safe_api_origin(&manifest.primary_api);
            let mut fallbacks: Vec<String> = Vec::new();
            for fb in &manifest.fallback_apis {
                if fallbacks.len() >= MAX_FALLBACK_APIS {
                    break;
                }
                if let Some(safe) = Self::validate_safe_api_origin(fb) {
                    if primary_opt.as_deref() != Some(safe.as_str()) && !fallbacks.contains(&safe) {
                        fallbacks.push(safe);
                    }
                }
            }

            let effective_primary = primary_opt.or_else(|| {
                if fallbacks.is_empty() {
                    None
                } else {
                    Some(fallbacks.remove(0))
                }
            });

            let mut backups: Vec<String> = Vec::new();
            for bk in &manifest.backup_api_urls {
                if backups.len() >= MAX_FALLBACK_APIS {
                    break;
                }
                if let Some(safe) = Self::validate_safe_backup_api_base_url(bk) {
                    if !backups.contains(&safe) {
                        backups.push(safe);
                    }
                }
            }

            if let Some(primary) = effective_primary {
                fetched_primary = Some(primary);
                fetched_fallbacks = fallbacks;
                fetched_backups = backups;
                info!("Fetched endpoints.json manifest from {}", manifest_url);
                break;
            }
        }

        if let Some(primary) = fetched_primary {
            let mut candidates: Vec<String> = vec![primary.clone()];
            for fb in &fetched_fallbacks {
                if !candidates.contains(fb) {
                    candidates.push(fb.clone());
                }
            }

            let mut healthy_active: Option<String> = None;
            if force {
                for candidate in &candidates {
                    if Self::probe_health(&client, candidate).await {
                        healthy_active = Some(candidate.clone());
                        info!(
                            "ApiEndpointResolver verified healthy domain via /api/v1/health: {}",
                            candidate
                        );
                        break;
                    }
                }
            }

            if let Ok(mut guard) = Self::state_lock().write() {
                let next_active = healthy_active.or_else(|| {
                    guard
                        .active_api_base
                        .as_ref()
                        .filter(|w| candidates.contains(w))
                        .cloned()
                });
                guard.primary_api = Some(primary);
                guard.fallback_apis = fetched_fallbacks;
                guard.backup_api_urls = fetched_backups;
                guard.active_api_base = next_active;
                guard.fetched_at_secs = now;
                Self::persist(&guard);
            }
        }

        Ok(Self::ordered_base_urls())
    }

    /// On network/DNS/TLS/429/5xx failure, fetches `endpoints.json` from GitHub Raw,
    /// probes `<candidate>/api/v1/health`, persists the first healthy domain, and returns
    /// any untried origins for immediate request retry.
    pub async fn discover_untried_fallback_urls(attempted: &[String]) -> Vec<String> {
        let refreshed = Self::refresh_from_github(true)
            .await
            .unwrap_or_else(|_| Self::ordered_base_urls());
        refreshed
            .into_iter()
            .filter(|u| !attempted.iter().any(|a| a == u))
            .collect()
    }

    fn extract_nodes_array(payload: &serde_json::Value) -> Option<Vec<serde_json::Value>> {
        if let Some(arr) = payload.as_array() {
            if !arr.is_empty() {
                return Some(arr.clone());
            }
        }
        for key in ["nodes", "outbounds"] {
            if let Some(arr) = payload.get(key).and_then(|v| v.as_array()) {
                if !arr.is_empty() {
                    return Some(arr.clone());
                }
            }
        }
        None
    }

    /// Fetches healthy public proxy nodes with full multi-domain failover, HTTP 429/5xx
    /// exponential backoff + jitter, static `nodes-snapshot.json` CDN fallback, and
    /// local `cached_nodes.json` offline persistence.
    pub async fn fetch_public_nodes_with_failover(
        app_dir: &Path,
    ) -> Result<Vec<serde_json::Value>, String> {
        let client = Self::build_control_plane_client(5, 10)
            .map_err(|e| format!("Failed to initialize nodes HTTP client: {}", e))?;

        let mut attempted: Vec<String> = Self::ordered_base_urls();
        let mut attempt_idx = 0usize;

        for base_url in &attempted {
            for path in ["/nodes", "/api/v1/nodes/snapshot"] {
                let url = format!("{}{}", base_url.trim_end_matches('/'), path);
                match client.get(&url).header("Accept", "application/json").send().await {
                    Ok(resp) if resp.status().is_success() => {
                        if let Ok(json) = resp.json::<serde_json::Value>().await {
                            if let Some(nodes) = Self::extract_nodes_array(&json) {
                                Self::mark_working(base_url);
                                let _ = crate::config_manager::ConfigManager::save_cached_nodes(
                                    app_dir, &nodes, base_url,
                                );
                                return Ok(nodes);
                            }
                        }
                    }
                    Ok(resp) if Self::should_failover_status(resp.status()) => {
                        warn!(
                            "Public nodes endpoint {} returned HTTP {}; backing off before failover...",
                            url,
                            resp.status()
                        );
                        let backoff_ms = Self::compute_backoff_with_jitter_ms(attempt_idx);
                        attempt_idx = attempt_idx.saturating_add(1);
                        tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
                        break;
                    }
                    Ok(_) => continue,
                    Err(e) => {
                        warn!("Failed fetching {}: {}", url, e);
                        let backoff_ms = Self::compute_backoff_with_jitter_ms(attempt_idx);
                        attempt_idx = attempt_idx.saturating_add(1);
                        tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
                        break;
                    }
                }
            }
        }

        // Dynamic fallback discovery via GitHub/CDN endpoints.json
        for base_url in Self::discover_untried_fallback_urls(&attempted).await {
            attempted.push(base_url.clone());
            let url = format!("{}/nodes", base_url.trim_end_matches('/'));
            if let Ok(resp) = client.get(&url).header("Accept", "application/json").send().await {
                if resp.status().is_success() {
                    if let Ok(json) = resp.json::<serde_json::Value>().await {
                        if let Some(nodes) = Self::extract_nodes_array(&json) {
                            Self::mark_working(&base_url);
                            let _ = crate::config_manager::ConfigManager::save_cached_nodes(
                                app_dir, &nodes, &base_url,
                            );
                            return Ok(nodes);
                        }
                    }
                }
            }
        }

        // Static JSON fallback mirrors (GitHub Raw / jsDelivr)
        for &snapshot_url in STATIC_NODES_SNAPSHOT_URLS {
            if let Ok(resp) = client
                .get(snapshot_url)
                .header("Accept", "application/json")
                .send()
                .await
            {
                if resp.status().is_success() {
                    if let Ok(json) = resp.json::<serde_json::Value>().await {
                        if let Some(nodes) = Self::extract_nodes_array(&json) {
                            Self::record_control_plane_source(&Self::classify_control_plane_source(
                                snapshot_url,
                            ));
                            let _ = crate::config_manager::ConfigManager::save_cached_nodes(
                                app_dir,
                                &nodes,
                                snapshot_url,
                            );
                            return Ok(nodes);
                        }
                    }
                }
            }
        }

        // Emergency DNS TXT fallback (`_bridge.<domain>`) with strict Ed25519 signature check
        if let Ok((_raw_blob, bridge_payload)) = Self::resolve_bridge_fallback_via_dns_txt(None).await {
            let mut dns_nodes: Vec<serde_json::Value> = Vec::new();
            for entry in &bridge_payload.nodes {
                if let Ok(val) = serde_json::to_value(entry) {
                    dns_nodes.push(serde_json::json!({
                        "id": entry.tag,
                        "tag": entry.tag,
                        "name": entry.tag,
                        "protocol": entry.protocol,
                        "server_address": entry.server,
                        "server_port": entry.port,
                        "raw_uri": entry.uri,
                        "outbound": val.get("outbound").cloned().unwrap_or(serde_json::Value::Null),
                        "source": "dns_txt_bridge"
                    }));
                }
            }
            if !dns_nodes.is_empty() {
                Self::record_control_plane_source("sentra_bridge");
                let _ = crate::config_manager::ConfigManager::save_cached_nodes(
                    app_dir,
                    &dns_nodes,
                    "dns_txt:_bridge",
                );
                return Ok(dns_nodes);
            }
        }

        // Offline local cache fallback
        if let Some(cached) = crate::config_manager::ConfigManager::load_cached_nodes(app_dir) {
            if !cached.nodes.is_empty() {
                Self::record_control_plane_source("local_cache");
                warn!(
                    "Serving {} offline cached nodes from cached_nodes.json (source={})",
                    cached.nodes.len(),
                    cached.source
                );
                return Ok(cached.nodes);
            }
        }

        Err("امکان دریافت لیست سرورها از منابع اصلی، پشتیبان و کش محلی وجود ندارد.".to_string())
    }

    pub fn resolve_bridge_dns_host(domain_override: Option<&str>) -> String {
        if let Some(d) = domain_override.map(str::trim).filter(|s| !s.is_empty()) {
            return d.to_string();
        }
        if let Ok(d) = std::env::var("BRIDGE_FALLBACK_DNS_HOST") {
            let trimmed = d.trim();
            if !trimmed.is_empty() {
                return trimmed.to_string();
            }
        }
        if let Some(embedded) = EMBEDDED_BRIDGE_FALLBACK_DNS_HOST {
            let trimmed = embedded.trim();
            if !trimmed.is_empty() {
                return trimmed.to_string();
            }
        }
        DEFAULT_BRIDGE_FALLBACK_DNS_HOST.to_string()
    }

    /// Performs emergency raw UDP DNS TXT bootstrap (`_bridge.<domain>`) when HTTPS endpoints are blocked.
    pub async fn resolve_bridge_fallback_via_dns_txt(
        pubkey_override: Option<&str>,
    ) -> Result<(String, crate::bridge::OfflineBridgePayload), String> {
        let host = Self::resolve_bridge_dns_host(None);
        crate::bridge::fetch_bridge_via_dns_txt(&host, pubkey_override).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failover_triggers_on_429_and_5xx_only() {
        assert!(ApiEndpointResolver::should_failover_status(
            reqwest::StatusCode::TOO_MANY_REQUESTS
        ));
        assert!(ApiEndpointResolver::should_failover_status(
            reqwest::StatusCode::BAD_GATEWAY
        ));
        assert!(ApiEndpointResolver::should_failover_status(
            reqwest::StatusCode::SERVICE_UNAVAILABLE
        ));
        assert!(!ApiEndpointResolver::should_failover_status(
            reqwest::StatusCode::OK
        ));
        assert!(!ApiEndpointResolver::should_failover_status(
            reqwest::StatusCode::UNAUTHORIZED
        ));
        assert!(!ApiEndpointResolver::should_failover_status(
            reqwest::StatusCode::BAD_REQUEST
        ));
    }

    #[test]
    fn jittered_interval_stays_within_plus_minus_20_percent() {
        for _ in 0..50 {
            let jittered = ApiEndpointResolver::compute_jittered_interval_secs(300);
            assert!(
                (240..=360).contains(&jittered),
                "Jittered 300s interval out of +-20% bounds: {}",
                jittered
            );
        }
    }

    #[test]
    fn ordered_base_urls_includes_secondary_worker_fallback() {
        let urls = ApiEndpointResolver::ordered_base_urls();
        assert!(urls.iter().any(|u| u == DEFAULT_PRIMARY_API_BASE));
        assert!(urls.iter().any(|u| u == DEFAULT_SECONDARY_API_BASE));
    }

    #[test]
    fn endpoints_manifest_tolerates_unknown_and_missing_fields() {
        let raw = r#"{
            "schema_version": 2,
            "primary_api": "https://pol.cyberservice.sbs",
            "future_rollout_flag": true,
            "canary_weights": [1, 2, 3]
        }"#;
        let parsed: EndpointsManifest =
            serde_json::from_str(raw).expect("manifest must deserialize safely");
        assert_eq!(parsed.schema_version, 2);
        assert_eq!(parsed.primary_api, "https://pol.cyberservice.sbs");
        assert!(parsed.fallback_apis.is_empty());
    }

    #[test]
    fn jsdelivr_mirror_is_prioritized_before_github_raw() {
        assert!(ENDPOINTS_MANIFEST_URLS[0].contains("cdn.jsdelivr.net"));
        assert!(ENDPOINTS_MANIFEST_URLS[1].contains("raw.githubusercontent.com"));
        assert!(STATIC_NODES_SNAPSHOT_URLS[0].contains("cdn.jsdelivr.net"));
        assert!(STATIC_NODES_SNAPSHOT_URLS[1].contains("raw.githubusercontent.com"));
        assert_eq!(
            ApiEndpointResolver::classify_control_plane_source(DEFAULT_PRIMARY_API_BASE),
            "primary"
        );
        assert_eq!(
            ApiEndpointResolver::classify_control_plane_source(ENDPOINTS_MANIFEST_URLS[0]),
            "jsdelivr_mirror"
        );
        assert_eq!(
            ApiEndpointResolver::classify_control_plane_source("sentra-bridge://v1/abc"),
            "sentra_bridge"
        );
        assert_eq!(
            ApiEndpointResolver::classify_control_plane_source(
                "https://abc123.supabase.co/functions/v1/sentra-backup"
            ),
            "supabase_aws"
        );
    }

    #[test]
    fn backup_api_url_preserves_path_and_blocks_unsafe_inputs() {
        assert_eq!(
            ApiEndpointResolver::validate_safe_backup_api_base_url(
                "https://abc123.supabase.co/functions/v1/sentra-backup/"
            ),
            Some("https://abc123.supabase.co/functions/v1/sentra-backup".to_string())
        );
        assert_eq!(
            ApiEndpointResolver::validate_safe_backup_api_base_url(
                "http://abc123.supabase.co/functions/v1/sentra-backup"
            ),
            None
        );
        assert_eq!(
            ApiEndpointResolver::validate_safe_backup_api_base_url(
                "https://127.0.0.1/functions/v1/sentra-backup"
            ),
            None
        );
        assert_eq!(
            ApiEndpointResolver::validate_safe_backup_api_base_url(
                "https://abc123.supabase.co/functions/v1/sentra-backup?foo=bar"
            ),
            None
        );
        assert_eq!(
            ApiEndpointResolver::validate_safe_backup_api_base_url(
                "https://user:pass@abc123.supabase.co/functions/v1/sentra-backup"
            ),
            None
        );
    }
}
