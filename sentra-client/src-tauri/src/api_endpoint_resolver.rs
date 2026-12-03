use serde::{Deserialize, Serialize};
use std::fs;
use std::path::PathBuf;
use std::sync::{OnceLock, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};
use tracing::{info, warn};

pub const DEFAULT_PRIMARY_API_BASE: &str = "https://pol.cyberservice.sbs";

pub const ENDPOINTS_MANIFEST_URLS: &[&str] = &[
    "https://raw.githubusercontent.com/illidan904/SentraVpn/main/endpoints.json",
    "https://cdn.jsdelivr.net/gh/illidan904/SentraVpn@main/endpoints.json",
];

const ENDPOINTS_TTL_SECS: u64 = 15 * 60;
const MAX_FALLBACK_APIS: usize = 8;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EndpointsManifest {
    pub schema_version: u32,
    #[serde(default)]
    pub updated_at: String,
    pub primary_api: String,
    #[serde(default)]
    pub fallback_apis: Vec<String>,
    #[serde(default)]
    pub min_supported_version: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct CachedEndpointsState {
    #[serde(alias = "working_api")]
    active_api_base: Option<String>,
    primary_api: Option<String>,
    fallback_apis: Vec<String>,
    fetched_at_secs: u64,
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
    /// env overrides -> cached `active_api_base` -> manifest `primary_api` -> `fallback_apis` -> default.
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
        urls
    }

    /// Persists a verified healthy domain as `active_api_base`.
    pub fn mark_working(base_url: &str) {
        let Some(safe) = Self::validate_safe_api_origin(base_url) else {
            return;
        };
        if let Ok(mut guard) = Self::state_lock().write() {
            if guard.active_api_base.as_deref() == Some(safe.as_str()) {
                return;
            }
            guard.active_api_base = Some(safe);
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

        let client = reqwest::Client::builder()
            .connect_timeout(std::time::Duration::from_secs(4))
            .timeout(std::time::Duration::from_secs(6))
            .build()
            .map_err(|e| format!("Failed to build ApiEndpointResolver HTTP client: {}", e))?;

        let mut fetched_primary: Option<String> = None;
        let mut fetched_fallbacks: Vec<String> = Vec::new();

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
                    warn!("Endpoints manifest {} returned HTTP {}", manifest_url, r.status());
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

            if let Some(primary) = effective_primary {
                fetched_primary = Some(primary);
                fetched_fallbacks = fallbacks;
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

            // Probe `<candidate>/api/v1/health` to find and persist the first healthy domain
            let mut healthy_active: Option<String> = None;
            if force {
                for candidate in &candidates {
                    if Self::probe_health(&client, candidate).await {
                        healthy_active = Some(candidate.clone());
                        info!("ApiEndpointResolver verified healthy domain via /api/v1/health: {}", candidate);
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
                guard.active_api_base = next_active;
                guard.fetched_at_secs = now;
                Self::persist(&guard);
            }
        }

        Ok(Self::ordered_base_urls())
    }

    /// On network/DNS/TLS/timeout failure, fetches `endpoints.json` from GitHub Raw,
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
}
