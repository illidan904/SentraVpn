use crate::process_util::NoWindowCommandExt;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU32, Ordering};
use tracing::{info, warn};

pub const LAST_KNOWN_GOOD_CONFIG_FILE: &str = "last_known_good_config.json";
pub const LAST_VALID_CONFIG_FILE: &str = "last_valid_config.json";
pub const CANDIDATE_CONFIG_FILE: &str = "candidate_config.json";
pub const FALLBACK_SYSPROXY_CONFIG_FILE: &str = "fallback_sysproxy_config.json";
pub const CACHED_NODES_FILE: &str = "cached_nodes.json";
pub const FALLBACK_SYSTEM_PROXY_PORT: u16 = 2080;
pub const FALLBACK_SYSTEM_PROXY_ADDR: &str = "127.0.0.1:2080";
pub const STABILITY_WINDOW_SECS: u64 = 5;

pub const LOCAL_SUPPORTED_PROTOCOLS: &[&str] = &[
    "vless",
    "vmess",
    "trojan",
    "shadowsocks",
    "ss",
    "hysteria2",
    "hy2",
    "tuic",
    "socks",
    "http",
];

pub const LOCAL_SUPPORTED_TRANSPORTS: &[&str] = &[
    "",
    "tcp",
    "ws",
    "grpc",
    "http",
    "httpupgrade",
    "quic",
];

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct CachedNodesEnvelope {
    #[serde(default)]
    pub updated_at: String,
    #[serde(default)]
    pub source: String,
    #[serde(default)]
    pub nodes: Vec<Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct RuntimeParams {
    pub mixed_port: u16,
    pub mtu: u16,
    pub tun2socks_loglevel: String,
    pub clash_api_port: u16,
    pub telemetry_interval_sec: u64,
}

impl Default for RuntimeParams {
    fn default() -> Self {
        Self {
            mixed_port: if cfg!(target_os = "android") { 20808 } else { FALLBACK_SYSTEM_PROXY_PORT },
            mtu: if cfg!(target_os = "android") { 1500 } else { 1400 },
            tun2socks_loglevel: "warn".to_string(),
            clash_api_port: 9090,
            telemetry_interval_sec: 60,
        }
    }
}

static TUN_SESSION_COUNTER: AtomicU32 = AtomicU32::new(0);

#[cfg(target_os = "android")]
const IS_ANDROID_TARGET: bool = true;
#[cfg(not(target_os = "android"))]
const IS_ANDROID_TARGET: bool = false;

pub const IR_SPLIT_DOMAIN_SUFFIXES: &[&str] = &[
    ".ir",
    ".bankmellat.ir",
    ".bmi.ir",
    ".shaparak.ir",
    ".digikala.com",
    ".snapp.ir",
    ".divar.ir",
    ".aparat.com",
];

pub const IR_SPLIT_DOMAIN_KEYWORDS: &[&str] = &["bank", "shaparak"];

pub const DEFAULT_DOMESTIC_DNS_SERVER: &str = "178.22.122.100";
pub const GAME_ROUTING_OUTBOUND_TAG: &str = "Sentra Game";

pub const DEDICATED_GAME_DOMAIN_SUFFIXES: &[&str] = &[
    "robrun.com",
    "robrun.gg",
    "robrun.io",
    "robrun-game.com",
    "robruncdn.com",
    "pathofexile.com",
    "pathofexile2.com",
    "poecdn.com",
    "grindinggear.com",
];

pub const DEDICATED_GAME_DOMAIN_KEYWORDS: &[&str] = &[
    "robrun",
    "pathofexile",
    "pathofexile2",
    "poecdn",
    "grindinggear",
];

pub const DEDICATED_GAME_PORTS: &[u16] = &[6112, 12995, 3724];
pub const DEDICATED_GAME_PORT_RANGES: &[&str] = &[
    "7777:7850",
    "20481:20499",
    "27000:27100",
    "30000:30100",
];

pub struct ConfigManager;

impl ConfigManager {
    /// Fetch dynamic Sing-box v1.14+ configuration from Cloudflare Worker backend
    /// using the official `/api/v1/client/config` endpoint with `X-Sentra-Client`.
    pub async fn fetch_or_fallback(
        token: &str,
        backend_url: &str,
        split_tunneling: bool,
    ) -> anyhow::Result<Value> {
        let client = crate::api_endpoint_resolver::ApiEndpointResolver::build_control_plane_client(
            5, 10,
        )?;

        let mut candidate_urls: Vec<String> = Vec::new();
        let primary_trimmed = backend_url.trim().trim_end_matches('/');
        if !primary_trimmed.is_empty() {
            candidate_urls.push(primary_trimmed.to_string());
        }
        for u in crate::api_endpoint_resolver::ApiEndpointResolver::ordered_base_urls() {
            if !candidate_urls.iter().any(|existing| existing == &u) {
                candidate_urls.push(u);
            }
        }

        let mut fetched_config: Option<Value> = None;
        for (idx, base) in candidate_urls.iter().enumerate() {
            let config_url = format!("{}/api/v1/client/config", base.trim_end_matches('/'));
            info!(
                "Requesting dynamic sing-box 1.14+ configuration from {}...",
                config_url
            );

            let response = client
                .post(&config_url)
                .header("X-Subscription-Token", token)
                .json(&json!({
                    "token": token,
                    "device_id": "sentra-desktop-local",
                    "os": if cfg!(target_os = "android") { "android" } else { "windows" }
                }))
                .send()
                .await;

            match response {
                Ok(resp) if resp.status().is_success() => {
                    info!("Successfully fetched dynamic configuration from {}.", base);
                    crate::api_endpoint_resolver::ApiEndpointResolver::mark_working(base);
                    let raw: Value = resp.json().await?;
                    fetched_config = Some(
                        raw.get("singbox_config")
                            .or_else(|| raw.get("config"))
                            .cloned()
                            .unwrap_or(raw),
                    );
                    break;
                }
                Ok(resp)
                    if crate::api_endpoint_resolver::ApiEndpointResolver::should_failover_status(
                        resp.status(),
                    ) =>
                {
                    warn!(
                        "Backend {} returned status {}; failing over with backoff.",
                        base,
                        resp.status()
                    );
                    let wait_ms =
                        crate::api_endpoint_resolver::ApiEndpointResolver::compute_backoff_with_jitter_ms(idx);
                    tokio::time::sleep(std::time::Duration::from_millis(wait_ms)).await;
                }
                Ok(resp) => {
                    warn!(
                        "Backend returned status {}. Falling back to local sing-box 1.14+ template.",
                        resp.status()
                    );
                    break;
                }
                Err(e) => {
                    warn!("Failed to reach backend {} ({}); trying fallback.", base, e);
                }
            }
        }

        let mut config_json: Value = fetched_config.unwrap_or_else(Self::get_local_fallback_template);

        Self::apply_iran_split_tunneling(&mut config_json, split_tunneling);
        Self::ensure_top5_urltest_failover(&mut config_json, "web_browsing", None);
        #[cfg(target_os = "windows")]
        Self::apply_unique_tun_interface_name(&mut config_json);
        Self::sanitize_singbox_config(&mut config_json);
        Ok(config_json)
    }

    /// Generates a unique Windows TUN adapter name per session (e.g. `sentra-tun-<pid>`)
    /// so stale Wintun adapters from crashed or prior sessions never cause
    /// `create adapter: Cannot create a file when that file already exists` collisions.
    pub fn unique_tun_interface_name() -> String {
        let seq = TUN_SESSION_COUNTER.fetch_add(1, Ordering::Relaxed);
        if seq == 0 {
            format!("sentra-tun-{}", std::process::id())
        } else {
            format!("sentra-tun-{}-{}", std::process::id(), seq)
        }
    }

    /// Assigns a unique `interface_name` to every `"type": "tun"` inbound in the sing-box config.
    pub fn apply_unique_tun_interface_name(config: &mut Value) -> String {
        let iface_name = Self::unique_tun_interface_name();
        if let Some(inbounds) = config.get_mut("inbounds").and_then(|v| v.as_array_mut()) {
            for ib in inbounds.iter_mut() {
                if ib.get("type").and_then(|t| t.as_str()) == Some("tun") {
                    ib["interface_name"] = json!(iface_name);
                }
            }
        }
        iface_name
    }

    /// Returns true if the sing-box configuration contains at least one `"type": "tun"` inbound.
    pub fn has_tun_inbound(config: &Value) -> bool {
        config
            .get("inbounds")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .any(|ib| ib.get("type").and_then(|t| t.as_str()) == Some("tun"))
            })
            .unwrap_or(false)
    }

    /// Rebuilds a sing-box configuration without any `tun` inbound, replacing it with a
    /// local `mixed` inbound (`127.0.0.1:{active_proxy_port}`, `set_system_proxy: true`)
    /// so connectivity remains uninterrupted when Wintun adapter creation fails or when
    /// System Proxy mode is selected.
    pub fn convert_config_to_system_proxy_fallback(
        config: &Value,
        active_proxy_port: u16,
        active_clash_port: u16,
    ) -> Value {
        let mut fallback = config.clone();
        Self::normalize_routing_and_dns(
            &mut fallback,
            "system_proxy",
            active_proxy_port,
            active_clash_port,
            cfg!(target_os = "windows"),
        );
        fallback
    }

    /// Removes Netlink-dependent routing and TUN fields (`route.auto_detect_interface`,
    /// `route.default_interface`, and inbound `auto_route`, `strict_route`, `interface_name`)
    /// that trigger `NETLINK_ROUTE` syscalls banned on unrooted Android devices.
    pub fn strip_android_netlink_fields(config: &mut Value) {
        if let Some(route) = config.get_mut("route").and_then(|r| r.as_object_mut()) {
            route.remove("auto_detect_interface");
            route.remove("default_interface");
        }
        if let Some(inbounds) = config.get_mut("inbounds").and_then(|i| i.as_array_mut()) {
            for ib in inbounds.iter_mut() {
                if let Some(obj) = ib.as_object_mut() {
                    obj.remove("auto_route");
                    obj.remove("strict_route");
                    obj.remove("interface_name");
                }
            }
        }
    }

    /// Configures sing-box `inbounds` according to the active routing mode (`system_proxy`,
    /// `proxy`, or `tunnel`) and dynamic `active_proxy_port`.
    pub fn configure_routing_inbounds(
        config: &mut Value,
        routing_mode: &str,
        active_proxy_port: u16,
        is_windows: bool,
    ) {
        Self::configure_routing_inbounds_for_target(
            config,
            routing_mode,
            active_proxy_port,
            is_windows,
            IS_ANDROID_TARGET,
        );
    }

    /// Platform-parameterized inbound configurator used by both production code (via
    /// `IS_ANDROID_TARGET`) and cross-platform unit tests.
    pub fn configure_routing_inbounds_for_target(
        config: &mut Value,
        routing_mode: &str,
        active_proxy_port: u16,
        is_windows: bool,
        is_android: bool,
    ) {
        let mode_norm = routing_mode.trim().to_ascii_lowercase();
        let port = if active_proxy_port > 0 {
            active_proxy_port
        } else {
            FALLBACK_SYSTEM_PROXY_PORT
        };

        if mode_norm == "system_proxy" || mode_norm == "system proxy" {
            // Keep `set_system_proxy: false` so Rust's `sysproxy.rs` is the single source of truth
            // for HKCU Internet Settings (`ProxyEnable`, `ProxyServer`, `ProxyOverride`) + WinINet
            // refresh, preventing conflicting double writes and stale registry state on exit.
            config["inbounds"] = json!([
                {
                    "type": "mixed",
                    "tag": "mixed-in",
                    "listen": "127.0.0.1",
                    "listen_port": port,
                    "set_system_proxy": false
                }
            ]);
            return;
        }

        if mode_norm == "proxy" {
            config["inbounds"] = json!([
                {
                    "type": "mixed",
                    "tag": "mixed-in",
                    "listen": "127.0.0.1",
                    "listen_port": port,
                    "set_system_proxy": false
                }
            ]);
            return;
        }

        // Android unrooted native sing-box cannot open /dev/net/tun directly; use local `mixed`
        // inbound bridged to VpnService TUN FD via `libtun2socks.so`, with zero Netlink/TUN fields.
        if is_android {
            config["inbounds"] = json!([
                {
                    "type": "mixed",
                    "tag": "mixed-in",
                    "listen": "127.0.0.1",
                    "listen_port": port,
                    "set_system_proxy": false
                }
            ]);
            return;
        }

        // Tunnel (TUN) mode on desktop/Windows: enforce modern sing-box TUN schema with gvisor stack.
        let mut inbounds = config
            .get("inbounds")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();

        let mut has_tun = false;
        let mut has_mixed = false;
        for ib in inbounds.iter_mut() {
            let ib_type = ib.get("type").and_then(|t| t.as_str()).unwrap_or("");
            let ib_tag = ib.get("tag").and_then(|t| t.as_str()).unwrap_or("");
            if ib_type == "tun" {
                has_tun = true;
                ib["auto_route"] = json!(true);
                ib["strict_route"] = json!(true);
                if is_windows {
                    ib["stack"] = json!("gvisor");
                }
                if ib.get("address").is_none() {
                    ib["address"] = json!(["172.19.0.1/30"]);
                }
                if let Some(obj) = ib.as_object_mut() {
                    obj.remove("inet4_address");
                    obj.remove("inet6_address");
                    obj.remove("sniff");
                    obj.remove("sniff_override_destination");
                }
            } else if ib_type == "mixed" && ib_tag != "lan-share-in" {
                has_mixed = true;
                ib["tag"] = json!("mixed-in");
                ib["listen"] = json!("127.0.0.1");
                ib["listen_port"] = json!(port);
                ib["set_system_proxy"] = json!(false);
            }
        }

        if !has_tun {
            let stack = if is_windows { "gvisor" } else { "mixed" };
            let tun_inbound = json!({
                "type": "tun",
                "tag": "tun-in",
                "interface_name": "sentra-tun",
                "address": ["172.19.0.1/30"],
                "mtu": 1400,
                "auto_route": true,
                "strict_route": true,
                "stack": stack
            });
            inbounds.insert(0, tun_inbound);
        }

        if !has_mixed {
            inbounds.push(json!({
                "type": "mixed",
                "tag": "mixed-in",
                "listen": "127.0.0.1",
                "listen_port": port,
                "set_system_proxy": false
            }));
        }

        config["inbounds"] = Value::Array(inbounds);
    }

    /// Resolves the active proxy outbound tag guaranteed to exist in `config["outbounds"]`.
    pub fn resolve_active_proxy_tag(config: &Value) -> String {
        let Some(outbounds) = config.get("outbounds").and_then(|o| o.as_array()) else {
            return "direct".to_string();
        };

        let existing_tags: std::collections::HashSet<&str> = outbounds
            .iter()
            .filter_map(|ob| ob.get("tag").and_then(|t| t.as_str()))
            .filter(|t| !t.is_empty())
            .collect();

        let is_proxy_outbound = |tag: &str| -> bool {
            outbounds.iter().any(|ob| {
                let t = ob.get("tag").and_then(|v| v.as_str()).unwrap_or("");
                let ty = ob.get("type").and_then(|v| v.as_str()).unwrap_or("");
                t == tag && !matches!(ty, "direct" | "block" | "dns" | "")
            })
        };

        // 1. Respect existing route.final if it points to a real non-direct proxy outbound
        if let Some(current_final) = config
            .get("route")
            .and_then(|r| r.get("final"))
            .and_then(|f| f.as_str())
        {
            if existing_tags.contains(current_final) && is_proxy_outbound(current_final) {
                return current_final.to_string();
            }
        }

        // 2. Prefer well-known active selector/urltest tags
        for preferred in ["proxy-auto", "Sentra Select", "auto", "Sentra Auto"] {
            if existing_tags.contains(preferred) && is_proxy_outbound(preferred) {
                return preferred.to_string();
            }
        }

        // 3. Fall back to any selector, urltest, or concrete proxy outbound
        for wanted_type in ["selector", "urltest"] {
            if let Some(tag) = outbounds.iter().find_map(|ob| {
                let ty = ob.get("type").and_then(|v| v.as_str()).unwrap_or("");
                let t = ob.get("tag").and_then(|v| v.as_str()).unwrap_or("");
                if ty == wanted_type && !t.is_empty() {
                    Some(t.to_string())
                } else {
                    None
                }
            }) {
                return tag;
            }
        }

        if let Some(tag) = outbounds.iter().find_map(|ob| {
            let ty = ob.get("type").and_then(|v| v.as_str()).unwrap_or("");
            let t = ob.get("tag").and_then(|v| v.as_str()).unwrap_or("");
            if !t.is_empty() && !matches!(ty, "direct" | "block" | "dns" | "") {
                Some(t.to_string())
            } else {
                None
            }
        }) {
            return tag;
        }

        "direct".to_string()
    }

    /// End-to-end sing-box 1.12+/1.14+ routing, inbound, DNS, and Clash API normalizer:
    /// - Configures `inbounds` (`mixed` on `active_proxy_port` for System Proxy, or Windows `gvisor` TUN)
    /// - Sets `route.auto_detect_interface = true` on desktop (and strips Netlink fields on Android)
    /// - Guarantees `route.final` matches an existing active outbound
    /// - Routes default remote DNS (`https://1.1.1.1/dns-query`) through `detour: <active_proxy_tag>`
    ///   while preserving `dns-direct` for `default_domain_resolver` & Iranian split-tunneling
    /// - Enables local Clash API on `127.0.0.1:{active_clash_port}` for live traffic telemetry
    pub fn normalize_routing_and_dns(
        config: &mut Value,
        routing_mode: &str,
        active_proxy_port: u16,
        active_clash_port: u16,
        is_windows: bool,
    ) {
        Self::normalize_routing_and_dns_for_target(
            config,
            routing_mode,
            active_proxy_port,
            active_clash_port,
            is_windows,
            IS_ANDROID_TARGET,
        );
    }

    /// Platform-parameterized routing/DNS normalizer used by `normalize_routing_and_dns`
    /// and unit tests covering both Android and Windows targets.
    pub fn normalize_routing_and_dns_for_target(
        config: &mut Value,
        routing_mode: &str,
        active_proxy_port: u16,
        active_clash_port: u16,
        is_windows: bool,
        is_android: bool,
    ) {
        let mode_norm = routing_mode.trim().to_ascii_lowercase();
        let is_proxy_mode =
            mode_norm == "system_proxy" || mode_norm == "system proxy" || mode_norm == "proxy";

        // 1. Configure inbounds according to routing mode & dynamic free proxy port
        Self::configure_routing_inbounds_for_target(
            config,
            routing_mode,
            active_proxy_port,
            is_windows,
            is_android,
        );

        // 2. Ensure `outbounds` has a `direct` outbound and strip legacy `type: "dns"` outbound
        if let Some(outbounds) = config.get_mut("outbounds").and_then(|o| o.as_array_mut()) {
            outbounds.retain(|ob| ob.get("type").and_then(|t| t.as_str()) != Some("dns"));
            let has_direct = outbounds
                .iter()
                .any(|ob| ob.get("tag").and_then(|t| t.as_str()) == Some("direct"));
            if !has_direct {
                outbounds.push(json!({ "type": "direct", "tag": "direct" }));
            }
        }

        let active_proxy_tag = Self::resolve_active_proxy_tag(config);
        let valid_outbound_tags: std::collections::HashSet<String> = config
            .get("outbounds")
            .and_then(|o| o.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|ob| ob.get("tag").and_then(|t| t.as_str()).map(|s| s.to_string()))
                    .collect()
            })
            .unwrap_or_default();

        // 3. Normalize `dns` servers & rules so remote DNS detours via the active proxy outbound
        if !config.get("dns").map(|d| d.is_object()).unwrap_or(false) {
            config["dns"] = json!({});
        }
        if let Some(dns) = config.get_mut("dns").and_then(|d| d.as_object_mut()) {
            let mut servers = dns
                .get("servers")
                .and_then(|s| s.as_array())
                .cloned()
                .unwrap_or_default();

            if is_proxy_mode || is_android {
                servers.retain(|s| {
                    s.get("type").and_then(|t| t.as_str()) != Some("fakeip")
                        && s.get("tag").and_then(|t| t.as_str()) != Some("dns-fakeip")
                });
            }

            let domestic_dns_ip = crate::gaming_dns::get_preferred_domestic_dns_ip();
            let mut has_remote_dns = false;
            let mut has_direct_dns = false;
            let mut has_local_fallback = false;
            let mut primary_remote_tag = String::new();

            for s in servers.iter_mut() {
                let tag = s
                    .get("tag")
                    .and_then(|t| t.as_str())
                    .unwrap_or("")
                    .to_string();
                let ty = s
                    .get("type")
                    .and_then(|t| t.as_str())
                    .unwrap_or("")
                    .to_string();

                if tag == "dns-direct" {
                    has_direct_dns = true;
                    if let Some(obj) = s.as_object_mut() {
                        obj.remove("detour");
                        // Upgrade poisoned OS `local` resolver on dns-direct to low-ping Iranian UDP DNS
                        if ty == "local" {
                            obj.insert("type".to_string(), json!("udp"));
                            obj.insert("server".to_string(), json!(domestic_dns_ip));
                            obj.insert("server_port".to_string(), json!(53));
                        }
                    }
                    continue;
                }

                if tag == "dns-local" || ty == "local" {
                    has_local_fallback = true;
                    if let Some(obj) = s.as_object_mut() {
                        obj.remove("detour");
                    }
                    continue;
                }

                if ty != "fakeip" {
                    has_remote_dns = true;
                    if primary_remote_tag.is_empty() {
                        primary_remote_tag = tag.clone();
                    }
                    if let Some(obj) = s.as_object_mut() {
                        if active_proxy_tag != "direct" {
                            obj.insert("detour".to_string(), json!(active_proxy_tag));
                        } else {
                            obj.remove("detour");
                        }
                    }
                }
            }

            if !has_remote_dns {
                let mut doh = json!({
                    "type": "https",
                    "tag": "dns-doh",
                    "server": "1.1.1.1",
                    "server_port": 443,
                    "path": "/dns-query"
                });
                if active_proxy_tag != "direct" {
                    doh["detour"] = json!(active_proxy_tag);
                }
                servers.insert(0, doh);
                primary_remote_tag = "dns-doh".to_string();
            }

            if !has_direct_dns {
                servers.push(json!({
                    "type": "udp",
                    "tag": "dns-direct",
                    "server": domestic_dns_ip,
                    "server_port": 53
                }));
            }

            if !has_local_fallback {
                servers.push(json!({
                    "type": "local",
                    "tag": "dns-local"
                }));
            }

            let valid_dns_tags: std::collections::HashSet<String> = servers
                .iter()
                .filter_map(|s| s.get("tag").and_then(|t| t.as_str()).map(|v| v.to_string()))
                .collect();

            dns.insert("servers".to_string(), Value::Array(servers));

            let mut dns_rules = dns
                .get("rules")
                .and_then(|r| r.as_array())
                .cloned()
                .unwrap_or_default();
            dns_rules.retain(|rule| {
                let Some(srv) = rule.get("server").and_then(|v| v.as_str()) else {
                    return true;
                };
                valid_dns_tags.contains(srv)
            });
            dns.insert("rules".to_string(), Value::Array(dns_rules));

            let current_dns_final = dns.get("final").and_then(|v| v.as_str()).unwrap_or("");
            if current_dns_final.is_empty() || !valid_dns_tags.contains(current_dns_final) {
                let fallback_final = if !primary_remote_tag.is_empty() {
                    primary_remote_tag
                } else {
                    "dns-direct".to_string()
                };
                dns.insert("final".to_string(), json!(fallback_final));
            }
            if !dns.contains_key("strategy") {
                dns.insert("strategy".to_string(), json!("prefer_ipv4"));
            }
        }

        // 4. Normalize `route`: auto_detect_interface, default_domain_resolver, valid final, modern DNS rules
        if !config.get("route").map(|r| r.is_object()).unwrap_or(false) {
            config["route"] = json!({});
        }
        if let Some(route) = config.get_mut("route").and_then(|r| r.as_object_mut()) {
            if is_android {
                route.remove("auto_detect_interface");
                route.remove("default_interface");
            } else {
                route.insert("auto_detect_interface".to_string(), json!(true));
            }
            route.insert("default_domain_resolver".to_string(), json!("dns-direct"));
            route.insert("final".to_string(), json!(active_proxy_tag));

            let raw_rules = route
                .get("rules")
                .and_then(|r| r.as_array())
                .cloned()
                .unwrap_or_default();

            let mut cleaned_rules: Vec<Value> = Vec::with_capacity(raw_rules.len() + 3);
            let mut has_sniff = false;
            let mut has_hijack_dns = false;
            let mut has_private_direct = false;

            for mut rule in raw_rules {
                if let Some(obj) = rule.as_object_mut() {
                    obj.remove("geosite");
                    obj.remove("geoip");

                    // Convert legacy `outbound: "dns-out"` or bare `protocol: "dns"` into modern `action: "hijack-dns"`
                    if obj.get("outbound").and_then(|v| v.as_str()) == Some("dns-out")
                        || (obj.get("protocol").and_then(|v| v.as_str()) == Some("dns")
                            && !obj.contains_key("action"))
                    {
                        obj.remove("outbound");
                        obj.insert("protocol".to_string(), json!("dns"));
                        obj.insert("action".to_string(), json!("hijack-dns"));
                    }

                    // Ensure no rule references a non-existent outbound tag
                    if let Some(ob_tag) = obj.get("outbound").and_then(|v| v.as_str()).map(|s| s.to_string()) {
                        if !valid_outbound_tags.contains(&ob_tag) {
                            if ob_tag == "direct" {
                                continue;
                            }
                            obj.insert("outbound".to_string(), json!(active_proxy_tag));
                        }
                    }

                    if obj.get("action").and_then(|v| v.as_str()) == Some("sniff") {
                        has_sniff = true;
                    }
                    if obj.get("action").and_then(|v| v.as_str()) == Some("hijack-dns") {
                        has_hijack_dns = true;
                    }
                    if obj.get("ip_is_private").and_then(|v| v.as_bool()) == Some(true)
                        && obj.get("outbound").and_then(|v| v.as_str()) == Some("direct")
                    {
                        has_private_direct = true;
                    }
                }
                cleaned_rules.push(rule);
            }

            if !has_private_direct {
                cleaned_rules.insert(0, json!({ "ip_is_private": true, "outbound": "direct" }));
            }
            if !has_hijack_dns {
                cleaned_rules.insert(0, json!({ "protocol": "dns", "action": "hijack-dns" }));
            }
            if !has_sniff {
                cleaned_rules.insert(0, json!({ "action": "sniff", "timeout": "300ms" }));
            }

            route.insert("rules".to_string(), Value::Array(cleaned_rules));
        }

        // 5. Enable local Clash API on dynamic free `active_clash_port` (loopback-only)
        let clash_port = if active_clash_port > 0 {
            active_clash_port
        } else {
            9090
        };
        if !config
            .get("experimental")
            .map(|e| e.is_object())
            .unwrap_or(false)
        {
            config["experimental"] = json!({});
        }
        if let Some(exp) = config.get_mut("experimental").and_then(|e| e.as_object_mut()) {
            exp.insert(
                "clash_api".to_string(),
                json!({
                    "external_controller": format!("127.0.0.1:{}", clash_port)
                }),
            );
            if is_proxy_mode || is_android {
                if let Some(cache_file) = exp.get_mut("cache_file").and_then(|c| c.as_object_mut()) {
                    cache_file.insert("store_fakeip".to_string(), json!(false));
                }
            }
        }

        Self::sanitize_singbox_config(config);
        if is_android {
            Self::strip_android_netlink_fields(config);
        }
    }

    /// Injects dedicated low-jitter game routing for Robrun and Path of Exile 1 & 2
    /// routed through `Sentra Game` (a fast-tolerance `urltest` outbound) while keeping
    /// `.ir` / Iranian traffic on `direct`.
    pub fn apply_dedicated_game_routing(config: &mut Value, enabled: bool) {
        let concrete_tags: Vec<String> = config
            .get("outbounds")
            .and_then(|o| o.as_array())
            .map(|arr| {
                arr.iter()
                    .filter(|ob| {
                        let ty = ob.get("type").and_then(|v| v.as_str()).unwrap_or("");
                        let tag = ob.get("tag").and_then(|v| v.as_str()).unwrap_or("");
                        !tag.starts_with("domestic-relay-")
                            && !matches!(ty, "selector" | "urltest" | "direct" | "block" | "dns" | "")
                    })
                    .filter_map(|ob| ob.get("tag").and_then(|v| v.as_str()).map(|s| s.to_string()))
                    .filter(|t| !t.is_empty())
                    .take(5)
                    .collect()
            })
            .unwrap_or_default();

        if !enabled || concrete_tags.is_empty() {
            if let Some(rules) = config
                .get_mut("route")
                .and_then(|r| r.get_mut("rules"))
                .and_then(|r| r.as_array_mut())
            {
                rules.retain(|r| {
                    r.get("outbound").and_then(|v| v.as_str()) != Some(GAME_ROUTING_OUTBOUND_TAG)
                });
            }
            return;
        }

        // Ensure `Sentra Game` low-jitter urltest outbound exists
        if let Some(outbounds) = config.get_mut("outbounds").and_then(|o| o.as_array_mut()) {
            let mut found_game_outbound = false;
            for ob in outbounds.iter_mut() {
                if ob.get("tag").and_then(|v| v.as_str()) == Some(GAME_ROUTING_OUTBOUND_TAG) {
                    ob["type"] = json!("urltest");
                    ob["outbounds"] = json!(concrete_tags);
                    ob["url"] = json!("https://www.gstatic.com/generate_204");
                    ob["interval"] = json!("1m");
                    ob["tolerance"] = json!(15);
                    found_game_outbound = true;
                    break;
                }
            }
            if !found_game_outbound {
                let insert_pos = outbounds
                    .iter()
                    .position(|ob| ob.get("type").and_then(|v| v.as_str()) == Some("urltest"))
                    .map(|i| i + 1)
                    .unwrap_or(0);
                outbounds.insert(
                    insert_pos,
                    json!({
                        "type": "urltest",
                        "tag": GAME_ROUTING_OUTBOUND_TAG,
                        "outbounds": concrete_tags,
                        "url": "https://www.gstatic.com/generate_204",
                        "interval": "1m",
                        "tolerance": 15
                    }),
                );
            }
        }

        // Inject Robrun & Path of Exile 1/2 domain + port rules right after IR split-tunnel rules
        if let Some(rules) = config
            .get_mut("route")
            .and_then(|r| r.get_mut("rules"))
            .and_then(|r| r.as_array_mut())
        {
            rules.retain(|r| {
                r.get("outbound").and_then(|v| v.as_str()) != Some(GAME_ROUTING_OUTBOUND_TAG)
            });

            let insert_idx = rules
                .iter()
                .take_while(|r| {
                    r.get("action").and_then(|a| a.as_str()) == Some("sniff")
                        || r.get("action").and_then(|a| a.as_str()) == Some("hijack-dns")
                        || r.get("ip_is_private").and_then(|v| v.as_bool()) == Some(true)
                        || r.get("action").and_then(|a| a.as_str()) == Some("reject")
                        || r.get("outbound").and_then(|o| o.as_str()) == Some("direct")
                })
                .count();

            let game_rules = vec![
                json!({
                    "domain_suffix": DEDICATED_GAME_DOMAIN_SUFFIXES,
                    "domain_keyword": DEDICATED_GAME_DOMAIN_KEYWORDS,
                    "outbound": GAME_ROUTING_OUTBOUND_TAG
                }),
                json!({
                    "network": ["tcp", "udp"],
                    "port": DEDICATED_GAME_PORTS,
                    "port_range": DEDICATED_GAME_PORT_RANGES,
                    "outbound": GAME_ROUTING_OUTBOUND_TAG
                }),
            ];

            for (offset, rule) in game_rules.into_iter().enumerate() {
                rules.insert(insert_idx + offset, rule);
            }
        }
    }

    fn is_ir_split_rule(rule: &Value, target_key: &str, target_val: &str) -> bool {
        if rule.get(target_key).and_then(|v| v.as_str()) != Some(target_val) {
            return false;
        }
        let has_ir_suffix = rule
            .get("domain_suffix")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter().any(|item| {
                    item.as_str()
                        .map(|s| {
                            let l = s.to_ascii_lowercase();
                            l == ".ir"
                                || l.ends_with(".ir")
                                || l.contains("shaparak")
                                || l.contains("digikala")
                                || l.contains("aparat")
                                || l.contains("snapp")
                                || l.contains("divar")
                        })
                        .unwrap_or(false)
                })
            })
            .unwrap_or(false);
        let has_ir_keyword = rule
            .get("domain_keyword")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter().any(|item| {
                    item.as_str()
                        .map(|s| {
                            let l = s.to_ascii_lowercase();
                            l == "bank" || l == "shaparak"
                        })
                        .unwrap_or(false)
                })
            })
            .unwrap_or(false);
        has_ir_suffix || has_ir_keyword
    }

    /// Applies or removes modern sing-box 1.12+/1.14+ Iranian Split Tunneling rules
    /// strictly using `domain_suffix` and `domain_keyword` (NEVER deprecated `geosite`/`geoip`).
    pub fn apply_iran_split_tunneling(config: &mut Value, enabled: bool) {
        // Strip any deprecated geosite/geoip fields from route.rules and dns.rules
        if let Some(rules) = config
            .get_mut("route")
            .and_then(|r| r.get_mut("rules"))
            .and_then(|r| r.as_array_mut())
        {
            for rule in rules.iter_mut() {
                if let Some(obj) = rule.as_object_mut() {
                    obj.remove("geosite");
                    obj.remove("geoip");
                }
            }
            rules.retain(|rule| !Self::is_ir_split_rule(rule, "outbound", "direct"));

            if enabled {
                let insert_idx = rules
                    .iter()
                    .take_while(|r| {
                        r.get("action").and_then(|a| a.as_str()) == Some("sniff")
                            || r.get("action").and_then(|a| a.as_str()) == Some("hijack-dns")
                            || r.get("ip_is_private").and_then(|v| v.as_bool()) == Some(true)
                            || r.get("action").and_then(|a| a.as_str()) == Some("reject")
                    })
                    .count();
                rules.insert(
                    insert_idx,
                    json!({
                        "domain_suffix": IR_SPLIT_DOMAIN_SUFFIXES,
                        "domain_keyword": IR_SPLIT_DOMAIN_KEYWORDS,
                        "outbound": "direct"
                    }),
                );
            }
        }

        let has_dns_direct = config
            .get("dns")
            .and_then(|d| d.get("servers"))
            .and_then(|s| s.as_array())
            .map(|servers| {
                servers
                    .iter()
                    .any(|s| s.get("tag").and_then(|t| t.as_str()) == Some("dns-direct"))
            })
            .unwrap_or(false);

        if let Some(dns_rules) = config
            .get_mut("dns")
            .and_then(|d| d.get_mut("rules"))
            .and_then(|r| r.as_array_mut())
        {
            for rule in dns_rules.iter_mut() {
                if let Some(obj) = rule.as_object_mut() {
                    obj.remove("geosite");
                    obj.remove("geoip");
                }
            }
            dns_rules.retain(|rule| !Self::is_ir_split_rule(rule, "server", "dns-direct"));

            if enabled && has_dns_direct {
                dns_rules.insert(
                    0,
                    json!({
                        "domain_suffix": IR_SPLIT_DOMAIN_SUFFIXES,
                        "domain_keyword": IR_SPLIT_DOMAIN_KEYWORDS,
                        "server": "dns-direct"
                    }),
                );
            }
        }
    }

    /// Ensures up to Top 5 proxy nodes for the selected country/pool are wired into a
    /// `urltest` automatic failover outbound (`https://www.gstatic.com/generate_204`,
    /// interval `2m`, tolerance `80`; gaming mode keeps `1m`/`15`).
    pub fn ensure_top5_urltest_failover(
        config: &mut Value,
        selected_mode: &str,
        selected_location: Option<&str>,
    ) {
        let Some(outbounds) = config.get_mut("outbounds").and_then(|o| o.as_array_mut()) else {
            return;
        };

        let is_concrete_proxy = |ob: &Value| -> bool {
            let ob_type = ob.get("type").and_then(|t| t.as_str()).unwrap_or("");
            let tag = ob.get("tag").and_then(|t| t.as_str()).unwrap_or("");
            !tag.is_empty()
                && !tag.starts_with("domestic-relay-")
                && !matches!(
                    ob_type,
                    "selector" | "urltest" | "direct" | "block" | "dns" | ""
                )
        };

        let all_proxy_tags: Vec<String> = outbounds
            .iter()
            .filter(|ob| is_concrete_proxy(ob))
            .filter_map(|ob| ob.get("tag").and_then(|t| t.as_str()).map(|s| s.to_string()))
            .collect();

        if all_proxy_tags.is_empty() {
            return;
        }

        let loc_filter = selected_location
            .map(|s| s.trim().to_ascii_uppercase())
            .filter(|s| !s.is_empty() && s != "AUTO");

        let mut selected_tags: Vec<String> = if let Some(ref loc) = loc_filter {
            let matched: Vec<String> = all_proxy_tags
                .iter()
                .filter(|tag| {
                    let upper = tag.to_ascii_uppercase();
                    upper.contains(loc.as_str())
                })
                .take(5)
                .cloned()
                .collect();
            if matched.is_empty() {
                all_proxy_tags.iter().take(5).cloned().collect()
            } else {
                matched
            }
        } else {
            all_proxy_tags.iter().take(5).cloned().collect()
        };

        selected_tags.dedup();
        if selected_tags.is_empty() {
            return;
        }

        let keep_set: std::collections::HashSet<&str> =
            selected_tags.iter().map(|s| s.as_str()).collect();

        // Retain non-concrete outbounds + Top-5 selected concrete proxy nodes
        outbounds.retain(|ob| {
            if !is_concrete_proxy(ob) {
                return true;
            }
            ob.get("tag")
                .and_then(|t| t.as_str())
                .map(|tag| keep_set.contains(tag))
                .unwrap_or(false)
        });

        let (interval, tolerance) = if selected_mode == "gaming" {
            ("1m", 15u64)
        } else {
            ("2m", 80u64)
        };

        let mut urltest_tag: Option<String> = None;
        for ob in outbounds.iter_mut() {
            if ob.get("type").and_then(|t| t.as_str()) == Some("urltest") {
                let tag = ob
                    .get("tag")
                    .and_then(|t| t.as_str())
                    .unwrap_or("Sentra Auto")
                    .to_string();
                ob["outbounds"] = json!(selected_tags);
                ob["url"] = json!("https://www.gstatic.com/generate_204");
                ob["interval"] = json!(interval);
                ob["tolerance"] = json!(tolerance);
                urltest_tag = Some(tag);
                break;
            }
        }

        let resolved_urltest_tag = if let Some(existing_tag) = urltest_tag {
            existing_tag
        } else {
            let new_tag = "Sentra Auto".to_string();
            let insert_pos = outbounds
                .iter()
                .position(|ob| ob.get("type").and_then(|t| t.as_str()) == Some("selector"))
                .map(|i| i + 1)
                .unwrap_or(0);
            outbounds.insert(
                insert_pos,
                json!({
                    "type": "urltest",
                    "tag": new_tag,
                    "outbounds": selected_tags,
                    "url": "https://www.gstatic.com/generate_204",
                    "interval": interval,
                    "tolerance": tolerance
                }),
            );
            new_tag
        };

        // Ensure selector outbound includes the urltest failover tag + valid concrete nodes
        for ob in outbounds.iter_mut() {
            if ob.get("type").and_then(|t| t.as_str()) == Some("selector") {
                let mut next_list: Vec<String> = vec![resolved_urltest_tag.clone()];
                for tag in &selected_tags {
                    if !next_list.contains(tag) {
                        next_list.push(tag.clone());
                    }
                }
                if let Some(existing_arr) = ob.get("outbounds").and_then(|v| v.as_array()) {
                    for item in existing_arr {
                        if let Some(s) = item.as_str() {
                            if (s == "direct" || keep_set.contains(s)) && !next_list.iter().any(|x| x == s) {
                                next_list.push(s.to_string());
                            }
                        }
                    }
                }
                ob["outbounds"] = json!(next_list);
                let current_default = ob.get("default").and_then(|v| v.as_str()).unwrap_or("");
                if !next_list.iter().any(|x| x == current_default) {
                    ob["default"] = json!(resolved_urltest_tag);
                }
            }
        }
    }

    /// Checks whether a single sing-box outbound object is supported by this local client core.
    /// Prevents crashes from unknown future protocols (e.g. `anytls`, `wireguard`, custom transports)
    /// or incomplete credentials before handing the config to `sing-box`.
    pub fn is_outbound_compatible(outbound: &Value) -> bool {
        let Some(obj) = outbound.as_object() else {
            return false;
        };
        let ob_type = obj
            .get("type")
            .and_then(|v| v.as_str())
            .map(|s| s.trim().to_ascii_lowercase())
            .unwrap_or_default();

        if matches!(ob_type.as_str(), "selector" | "urltest" | "direct" | "block" | "dns") {
            return true;
        }

        if !LOCAL_SUPPORTED_PROTOCOLS.contains(&ob_type.as_str()) {
            return false;
        }

        let server_ok = obj
            .get("server")
            .and_then(|v| v.as_str())
            .map(|s| !s.trim().is_empty())
            .unwrap_or(false);
        let port_ok = obj
            .get("server_port")
            .and_then(|v| v.as_u64())
            .map(|p| (1..=65535).contains(&p))
            .unwrap_or(false);
        if !server_ok || !port_ok {
            return false;
        }

        let cred_ok = match ob_type.as_str() {
            "vless" | "vmess" | "tuic" => obj
                .get("uuid")
                .and_then(|v| v.as_str())
                .map(|s| !s.trim().is_empty())
                .unwrap_or(false),
            "trojan" | "hysteria2" | "hy2" | "shadowsocks" | "ss" => obj
                .get("password")
                .and_then(|v| v.as_str())
                .map(|s| !s.trim().is_empty())
                .unwrap_or(false),
            "socks" | "http" => {
                let tag = obj.get("tag").and_then(|v| v.as_str()).unwrap_or("");
                tag == "lan-bridge-proxy" || tag == "webrtc-bridge-forwarder"
            }
            _ => false,
        };
        if !cred_ok {
            return false;
        }

        if let Some(transport) = obj.get("transport").and_then(|v| v.as_object()) {
            let t_type = transport
                .get("type")
                .and_then(|v| v.as_str())
                .map(|s| s.trim().to_ascii_lowercase())
                .unwrap_or_default();
            if !LOCAL_SUPPORTED_TRANSPORTS.contains(&t_type.as_str()) {
                return false;
            }
        }

        true
    }

    /// Silently removes incompatible proxy outbounds from a sing-box configuration before writing
    /// it to disk or launching the core, pruning dangling references from `selector`/`urltest`
    /// groups and falling back `default`/`route.final` to the next healthy compatible node.
    /// Returns the number of removed outbounds.
    pub fn filter_compatible_singbox_outbounds(config: &mut Value) -> usize {
        let Some(raw_outbounds) = config
            .get("outbounds")
            .and_then(|o| o.as_array())
            .cloned()
        else {
            return 0;
        };

        let mut removed_tags: std::collections::HashSet<String> = std::collections::HashSet::new();
        let mut kept: Vec<Value> = Vec::with_capacity(raw_outbounds.len());

        for ob in raw_outbounds {
            if Self::is_outbound_compatible(&ob) {
                kept.push(ob);
            } else {
                let tag = ob
                    .get("tag")
                    .and_then(|v| v.as_str())
                    .unwrap_or("unnamed")
                    .to_string();
                let ty = ob
                    .get("type")
                    .and_then(|v| v.as_str())
                    .unwrap_or("unknown");
                warn!(
                    "CoreGuard: skipping incompatible outbound [{}] (type={})",
                    tag, ty
                );
                if !tag.is_empty() {
                    removed_tags.insert(tag);
                }
            }
        }

        let removed_count = removed_tags.len();
        if removed_count == 0 {
            return 0;
        }

        let valid_tags: std::collections::HashSet<String> = kept
            .iter()
            .filter_map(|ob| {
                ob.get("tag")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
                    .map(|s| s.to_string())
            })
            .collect();

        for ob in kept.iter_mut() {
            let ob_type = ob
                .get("type")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            if ob_type == "selector" || ob_type == "urltest" {
                let mut filtered_list: Vec<String> = ob
                    .get("outbounds")
                    .and_then(|v| v.as_array())
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|item| item.as_str())
                            .filter(|tag| !removed_tags.contains(*tag) && valid_tags.contains(*tag))
                            .map(|s| s.to_string())
                            .collect()
                    })
                    .unwrap_or_default();
                if filtered_list.is_empty() && valid_tags.contains("direct") {
                    filtered_list.push("direct".to_string());
                }
                ob["outbounds"] = json!(filtered_list);

                if ob_type == "selector" {
                    let cur_default = ob.get("default").and_then(|v| v.as_str()).unwrap_or("");
                    if !cur_default.is_empty() && !filtered_list.iter().any(|t| t == cur_default) {
                        if let Some(next_tag) = filtered_list.first().cloned() {
                            ob["default"] = json!(next_tag);
                        } else if let Some(obj) = ob.as_object_mut() {
                            obj.remove("default");
                        }
                    }
                }
            }
        }

        config["outbounds"] = Value::Array(kept);

        let next_active = Self::resolve_active_proxy_tag(config);
        if let Some(route) = config.get_mut("route").and_then(|r| r.as_object_mut()) {
            let cur_final = route.get("final").and_then(|v| v.as_str()).unwrap_or("");
            if !cur_final.is_empty() && !valid_tags.contains(cur_final) {
                route.insert("final".to_string(), json!(next_active));
            }
        }

        removed_count
    }

    /// Normalizes outbound TLS fields to strictly match sing-box 1.12+ / 1.14+ Go structs.
    /// Specifically converts any legacy Xray-style `tls.fragment` object (`{ "enabled": true, ... }`)
    /// into a boolean (`true`/`false`) so `sing-box check` never fails with:
    /// `cannot unmarshal object into Go struct field OutboundTLSOptions.tls.fragment of type bool`.
    pub fn sanitize_singbox_config(config: &mut Value) {
        #[cfg(target_os = "android")]
        Self::strip_android_netlink_fields(config);

        Self::filter_compatible_singbox_outbounds(config);

        let Some(outbounds) = config.get_mut("outbounds").and_then(|o| o.as_array_mut()) else {
            return;
        };

        for ob in outbounds {
            crate::hiddify_parity::normalize_hiddify_outbound(ob);
            let Some(tls) = ob.get_mut("tls").and_then(|t| t.as_object_mut()) else {
                continue;
            };

            if let Some(frag) = tls.get("fragment").cloned() {
                match frag {
                    Value::Bool(_) => {}
                    Value::Object(obj) => {
                        let enabled = obj
                            .get("enabled")
                            .and_then(|v| v.as_bool())
                            .unwrap_or(true);
                        tls.insert("fragment".to_string(), Value::Bool(enabled));
                        if enabled
                            && !tls
                                .get("fragment_fallback_delay")
                                .map(|v| v.is_string())
                                .unwrap_or(false)
                        {
                            tls.insert("fragment_fallback_delay".to_string(), json!("500ms"));
                        }
                    }
                    Value::String(s) => {
                        let lower = s.trim().to_ascii_lowercase();
                        if lower == "true" || lower == "1" {
                            tls.insert("fragment".to_string(), Value::Bool(true));
                        } else if lower == "false" || lower == "0" {
                            tls.insert("fragment".to_string(), Value::Bool(false));
                        } else {
                            tls.remove("fragment");
                        }
                    }
                    _ => {
                        tls.remove("fragment");
                    }
                }
            }

            if let Some(rec_frag) = tls.get("record_fragment").cloned() {
                match rec_frag {
                    Value::Bool(_) => {}
                    Value::Object(obj) => {
                        let enabled = obj
                            .get("enabled")
                            .and_then(|v| v.as_bool())
                            .unwrap_or(true);
                        tls.insert("record_fragment".to_string(), Value::Bool(enabled));
                    }
                    _ => {
                        tls.remove("record_fragment");
                    }
                }
            }

            if let Some(delay) = tls.get("fragment_fallback_delay") {
                if !delay.is_string() {
                    tls.remove("fragment_fallback_delay");
                }
            }
        }
    }

    /// Validates required sing-box 1.14+ top-level structure (`inbounds`, `outbounds`, `route`)
    /// and ensures at least one concrete outbound exists before launching the core.
    pub fn validate_singbox_structure(config: &Value) -> Result<(), String> {
        let obj = config
            .as_object()
            .ok_or_else(|| "ساختار کانفیگ sing-box باید یک آبجکت JSON معتبر باشد.".to_string())?;

        let inbounds = obj
            .get("inbounds")
            .and_then(|v| v.as_array())
            .ok_or_else(|| "بخش الزامی inbounds در کانفیگ sing-box یافت نشد.".to_string())?;
        if inbounds.is_empty() {
            return Err("آرایه inbounds در کانفیگ sing-box خالی است.".to_string());
        }

        let outbounds = obj
            .get("outbounds")
            .and_then(|v| v.as_array())
            .ok_or_else(|| "بخش الزامی outbounds در کانفیگ sing-box یافت نشد.".to_string())?;
        if outbounds.is_empty() {
            return Err("آرایه outbounds در کانفیگ sing-box خالی است.".to_string());
        }

        let has_usable_outbound = outbounds.iter().any(|ob| {
            ob.get("type")
                .and_then(|t| t.as_str())
                .map(|t| !matches!(t, "selector" | "urltest" | "block" | "dns"))
                .unwrap_or(false)
        });
        if !has_usable_outbound {
            return Err("هیچ نود اوتباند فعالی در کانفیگ sing-box یافت نشد.".to_string());
        }

        if !obj.get("route").map(|r| r.is_object()).unwrap_or(false) {
            return Err("بخش الزامی route در کانفیگ sing-box یافت نشد.".to_string());
        }

        Ok(())
    }

    /// Deep pre-connection validator for sing-box 1.12+/1.14+ configs on both Desktop and Android.
    /// Catches broken outbounds, invalid ports/credentials, missing Reality keys, object tls.fragment,
    /// multiplex+flow conflicts, dangling DNS/route tags, deprecated geosite/geoip/dns-out, and
    /// Android Netlink/FakeIP incompatibilities BEFORE invoking `sing-box` or Android VpnService.
    pub fn validate_pre_connection_config(
        config: &Value,
        is_android: bool,
    ) -> Result<(), Vec<String>> {
        let mut errors: Vec<String> = Vec::new();
        let Some(root) = config.as_object() else {
            return Err(vec!["config root must be a JSON object".to_string()]);
        };

        // 1. Validate inbounds
        let mut has_tun = false;
        let Some(inbounds) = root.get("inbounds").and_then(|v| v.as_array()) else {
            errors.push("missing required `inbounds` array".to_string());
            return Err(errors);
        };
        if inbounds.is_empty() {
            errors.push("`inbounds` array is empty".to_string());
        }
        for (idx, ib) in inbounds.iter().enumerate() {
            let ib_type = ib.get("type").and_then(|v| v.as_str()).unwrap_or("");
            if ib_type == "tun" {
                has_tun = true;
                if is_android {
                    errors.push(format!(
                        "inbounds[{}]: `tun` inbound is banned on unrooted Android (must use `mixed` + tun2socks)",
                        idx
                    ));
                }
            }
            if is_android {
                for banned in ["auto_route", "strict_route", "interface_name"] {
                    if ib.get(banned).is_some() {
                        errors.push(format!(
                            "inbounds[{}]: Netlink field `{}` is forbidden on Android",
                            idx, banned
                        ));
                    }
                }
            }
        }

        // 2. Validate outbounds
        let mut outbound_tags: std::collections::HashSet<String> = std::collections::HashSet::new();
        let mut concrete_proxy_count = 0usize;
        if let Some(outbounds) = root.get("outbounds").and_then(|v| v.as_array()) {
            if outbounds.is_empty() {
                errors.push("`outbounds` array is empty".to_string());
            }
            for (idx, ob) in outbounds.iter().enumerate() {
                let Some(obj) = ob.as_object() else {
                    errors.push(format!("outbounds[{}] must be an object", idx));
                    continue;
                };
                let tag = obj.get("tag").and_then(|v| v.as_str()).unwrap_or("").trim();
                let ty = obj
                    .get("type")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .trim()
                    .to_ascii_lowercase();
                if !tag.is_empty() {
                    outbound_tags.insert(tag.to_string());
                } else {
                    errors.push(format!("outbounds[{}] (type={}) is missing `tag`", idx, ty));
                }
                if ty == "dns" {
                    errors.push(format!(
                        "outbounds[{}] ({}): legacy `type: dns` outbound is removed in sing-box 1.12+",
                        idx, tag
                    ));
                    continue;
                }
                if matches!(ty.as_str(), "selector" | "urltest" | "direct" | "block" | "") {
                    continue;
                }
                concrete_proxy_count += 1;

                let server = obj.get("server").and_then(|v| v.as_str()).unwrap_or("").trim();
                let is_intentional_webrtc_loopback =
                    tag == "webrtc-bridge-forwarder" && ty == "socks" && server == "127.0.0.1";
                if server.is_empty()
                    || (!is_intentional_webrtc_loopback
                        && (server == "127.0.0.1"
                            || server == "0.0.0.0"
                            || server.eq_ignore_ascii_case("localhost")))
                {
                    errors.push(format!(
                        "outbounds[{}] ({}): invalid or loopback server `{}`",
                        idx, tag, server
                    ));
                }
                let port = obj.get("server_port").and_then(|v| v.as_u64()).unwrap_or(0);
                if !(1..=65535).contains(&port) {
                    errors.push(format!(
                        "outbounds[{}] ({}): invalid server_port {}",
                        idx, tag, port
                    ));
                }

                // Credentials check
                match ty.as_str() {
                    "vless" | "vmess" | "tuic" => {
                        if obj.get("uuid").and_then(|v| v.as_str()).unwrap_or("").trim().is_empty() {
                            errors.push(format!("outbounds[{}] ({}): missing `uuid`", idx, tag));
                        }
                    }
                    "trojan" | "hysteria2" | "hy2" | "shadowsocks" | "ss" => {
                        if obj.get("password").and_then(|v| v.as_str()).unwrap_or("").trim().is_empty() {
                            errors.push(format!("outbounds[{}] ({}): missing `password`", idx, tag));
                        }
                    }
                    _ => {}
                }

                // TLS / Reality / fragment / multiplex+flow checks
                if let Some(tls) = obj.get("tls").and_then(|v| v.as_object()) {
                    if let Some(frag) = tls.get("fragment") {
                        if !frag.is_boolean() {
                            errors.push(format!(
                                "outbounds[{}] ({}): `tls.fragment` must be a boolean in sing-box 1.12+",
                                idx, tag
                            ));
                        }
                    }
                    if let Some(reality) = tls.get("reality").and_then(|v| v.as_object()) {
                        if reality.get("enabled").and_then(|v| v.as_bool()) == Some(true) {
                            let pbk = reality
                                .get("public_key")
                                .and_then(|v| v.as_str())
                                .unwrap_or("")
                                .trim();
                            if pbk.is_empty() {
                                errors.push(format!(
                                    "outbounds[{}] ({}): Reality enabled without `public_key`",
                                    idx, tag
                                ));
                            }
                            let utls_enabled = tls
                                .get("utls")
                                .and_then(|v| v.get("enabled"))
                                .and_then(|v| v.as_bool())
                                == Some(true);
                            if !utls_enabled {
                                errors.push(format!(
                                    "outbounds[{}] ({}): Reality requires `tls.utls.enabled = true`",
                                    idx, tag
                                ));
                            }
                        }
                    }
                }
                let has_flow = !obj.get("flow").and_then(|v| v.as_str()).unwrap_or("").trim().is_empty();
                let has_mux = obj
                    .get("multiplex")
                    .and_then(|v| v.get("enabled"))
                    .and_then(|v| v.as_bool())
                    == Some(true);
                if has_flow && has_mux {
                    errors.push(format!(
                        "outbounds[{}] ({}): XTLS `flow` cannot be combined with `multiplex.enabled`",
                        idx, tag
                    ));
                }
            }
        } else {
            errors.push("missing required `outbounds` array".to_string());
        }

        if concrete_proxy_count == 0 && !outbound_tags.contains("direct") {
            errors.push("no usable concrete proxy or direct outbound found".to_string());
        }

        // 3. Validate DNS
        let mut dns_tags: std::collections::HashSet<String> = std::collections::HashSet::new();
        if let Some(dns) = root.get("dns").and_then(|v| v.as_object()) {
            if let Some(servers) = dns.get("servers").and_then(|v| v.as_array()) {
                if servers.is_empty() {
                    errors.push("`dns.servers` array is empty".to_string());
                }
                for (idx, srv) in servers.iter().enumerate() {
                    let s_tag = srv.get("tag").and_then(|v| v.as_str()).unwrap_or("").trim();
                    let s_type = srv.get("type").and_then(|v| v.as_str()).unwrap_or("").trim();
                    if !s_tag.is_empty() {
                        dns_tags.insert(s_tag.to_string());
                    }
                    if (is_android || !has_tun) && (s_type == "fakeip" || s_tag == "dns-fakeip") {
                        errors.push(format!(
                            "dns.servers[{}]: `fakeip` is incompatible with Android/mixed-only inbound",
                            idx
                        ));
                    }
                    if let Some(detour) = srv.get("detour").and_then(|v| v.as_str()) {
                        if !detour.is_empty() && !outbound_tags.contains(detour) {
                            errors.push(format!(
                                "dns.servers[{}] ({}): detour `{}` does not exist in outbounds",
                                idx, s_tag, detour
                            ));
                        }
                    }
                }
            }
            if let Some(dns_final) = dns.get("final").and_then(|v| v.as_str()) {
                if !dns_final.is_empty() && !dns_tags.is_empty() && !dns_tags.contains(dns_final) {
                    errors.push(format!(
                        "dns.final `{}` does not exist in dns.servers",
                        dns_final
                    ));
                }
            }
        }

        // 4. Validate route
        if let Some(route) = root.get("route").and_then(|v| v.as_object()) {
            if is_android {
                if route.contains_key("auto_detect_interface") {
                    errors.push("route.auto_detect_interface is forbidden on Android".to_string());
                }
                if route.contains_key("default_interface") {
                    errors.push("route.default_interface is forbidden on Android".to_string());
                }
            }
            if let Some(route_final) = route.get("final").and_then(|v| v.as_str()) {
                if !route_final.is_empty() && !outbound_tags.contains(route_final) {
                    errors.push(format!(
                        "route.final `{}` does not exist in outbounds",
                        route_final
                    ));
                }
            } else {
                errors.push("route.final is missing".to_string());
            }
            if let Some(resolver) = route.get("default_domain_resolver").and_then(|v| v.as_str()) {
                if !resolver.is_empty() && !dns_tags.is_empty() && !dns_tags.contains(resolver) {
                    errors.push(format!(
                        "route.default_domain_resolver `{}` does not exist in dns.servers",
                        resolver
                    ));
                }
            }
            if let Some(rules) = route.get("rules").and_then(|v| v.as_array()) {
                for (idx, rule) in rules.iter().enumerate() {
                    if rule.get("geosite").is_some() || rule.get("geoip").is_some() {
                        errors.push(format!(
                            "route.rules[{}]: deprecated geosite/geoip field found",
                            idx
                        ));
                    }
                    if let Some(ob) = rule.get("outbound").and_then(|v| v.as_str()) {
                        if ob == "dns-out" {
                            errors.push(format!(
                                "route.rules[{}]: legacy `outbound: dns-out` must use `action: hijack-dns`",
                                idx
                            ));
                        } else if !ob.is_empty() && !outbound_tags.contains(ob) {
                            errors.push(format!(
                                "route.rules[{}]: outbound `{}` does not exist in outbounds",
                                idx, ob
                            ));
                        }
                    }
                }
            }
        } else {
            errors.push("missing required `route` object".to_string());
        }

        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors)
        }
    }

    /// Executes `sing-box check -c <config_path>` synchronously before launching the sidecar
    /// so invalid or deprecated schemas are rejected prior to tearing down connectivity.
    pub fn run_singbox_check(bin_path: &Path, config_path: &Path) -> Result<(), String> {
        let mut cmd = Command::new(bin_path);
        cmd.arg("check").arg("-c").arg(config_path).hide_console_window();

        let output = cmd
            .output()
            .map_err(|e| format!("خطا در اجرای sing-box check: {}", e))?;

        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();

        if !output.status.success() {
            let detail = if !stderr.is_empty() {
                stderr
            } else if !stdout.is_empty() {
                stdout
            } else {
                format!("exit code {:?}", output.status.code())
            };
            return Err(format!("sing-box check failed: {}", detail));
        }

        Ok(())
    }

    pub fn candidate_path(dir: &Path) -> PathBuf {
        dir.join(CANDIDATE_CONFIG_FILE)
    }

    pub fn last_known_good_path(dir: &Path) -> PathBuf {
        dir.join(LAST_KNOWN_GOOD_CONFIG_FILE)
    }

    pub fn last_valid_config_path(dir: &Path) -> PathBuf {
        dir.join(LAST_VALID_CONFIG_FILE)
    }

    pub fn fallback_sysproxy_path(dir: &Path) -> PathBuf {
        dir.join(FALLBACK_SYSPROXY_CONFIG_FILE)
    }

    pub fn cached_nodes_path(dir: &Path) -> PathBuf {
        dir.join(CACHED_NODES_FILE)
    }

    /// Persists the most recently fetched healthy node pool to `cached_nodes.json` in `app_data_dir()`
    /// so startup and control-plane outages seamlessly serve known-good servers.
    pub fn save_cached_nodes(
        dir: &Path,
        nodes: &[Value],
        source: &str,
    ) -> anyhow::Result<PathBuf> {
        let _ = fs::create_dir_all(dir);
        let path = Self::cached_nodes_path(dir);
        let envelope = CachedNodesEnvelope {
            updated_at: chrono::Utc::now().to_rfc3339(),
            source: source.to_string(),
            nodes: nodes.to_vec(),
        };
        let serialized = serde_json::to_string_pretty(&envelope)?;
        fs::write(&path, serialized)?;
        info!("Persisted {} healthy nodes to {:?}", nodes.len(), path);
        Ok(path)
    }

    /// Loads previously persisted `cached_nodes.json` (returns `None` if absent or malformed).
    pub fn load_cached_nodes(dir: &Path) -> Option<CachedNodesEnvelope> {
        let path = Self::cached_nodes_path(dir);
        let raw = fs::read_to_string(path).ok()?;
        serde_json::from_str::<CachedNodesEnvelope>(&raw).ok()
    }

    /// Parses server-driven `runtime_params` from `/api/v1/client/config` with safe clamping.
    pub fn parse_runtime_params(envelope: &Value) -> RuntimeParams {
        let mut params = RuntimeParams::default();
        let Some(rp) = envelope.get("runtime_params").and_then(|v| v.as_object()) else {
            return params;
        };

        if let Some(p) = rp.get("mixed_port").and_then(|v| v.as_u64()) {
            if (1024..=65535).contains(&p) {
                params.mixed_port = p as u16;
            }
        }
        if let Some(mtu) = rp.get("mtu").and_then(|v| v.as_u64()) {
            if (1200..=1500).contains(&mtu) {
                params.mtu = mtu as u16;
            }
        }
        if let Some(level) = rp.get("tun2socks_loglevel").and_then(|v| v.as_str()) {
            let norm = level.trim().to_ascii_lowercase();
            if matches!(norm.as_str(), "debug" | "info" | "warn" | "error" | "silent") {
                params.tun2socks_loglevel = norm;
            }
        }
        if let Some(cport) = rp.get("clash_api_port").and_then(|v| v.as_u64()) {
            if (1024..=65535).contains(&cport) {
                params.clash_api_port = cport as u16;
            }
        }
        if let Some(interval) = rp.get("telemetry_interval_sec").and_then(|v| v.as_u64()) {
            params.telemetry_interval_sec = interval.clamp(15, 600);
        }

        params
    }

    /// Persists the full server-driven config envelope (`singbox_config` + `runtime_params` + `config_hash`)
    /// to `last_valid_config.json` for offline / restricted-network fallback.
    pub fn save_last_valid_config(dir: &Path, envelope: &Value) -> anyhow::Result<PathBuf> {
        let _ = fs::create_dir_all(dir);
        let path = Self::last_valid_config_path(dir);
        let content = serde_json::to_string_pretty(envelope)?;
        fs::write(&path, content)?;
        info!("Persisted server-driven config envelope to {:?}", path);
        Ok(path)
    }

    /// Loads `last_valid_config.json` when the backend is temporarily unreachable.
    pub fn load_last_valid_config(dir: &Path) -> Option<Value> {
        let path = Self::last_valid_config_path(dir);
        let raw = fs::read_to_string(path).ok()?;
        serde_json::from_str::<Value>(&raw).ok()
    }

    /// Stages a newly fetched config into `candidate_config.json` without overwriting
    /// `last_known_good_config.json`.
    pub fn stage_candidate_config(dir: &Path, config: &Value) -> anyhow::Result<PathBuf> {
        let _ = fs::create_dir_all(dir);
        let path = Self::candidate_path(dir);
        Self::save_config(config, &path)?;
        Ok(path)
    }

    /// Promotes verified `candidate_config.json` to `last_known_good_config.json`
    /// ONLY after the core has started cleanly and remained stable for 5 seconds.
    pub fn promote_candidate_to_last_known_good(dir: &Path) -> anyhow::Result<PathBuf> {
        let candidate = Self::candidate_path(dir);
        let last_good = Self::last_known_good_path(dir);
        let content = fs::read_to_string(&candidate)?;
        fs::write(&last_good, &content)?;
        info!("Promoted verified candidate_config.json -> {:?}", last_good);
        Ok(last_good)
    }

    /// Save configuration to client cache path (always sanitizing sing-box schema invariants)
    pub fn save_config(config: &Value, path: &Path) -> anyhow::Result<()> {
        let mut sanitized = config.clone();
        Self::sanitize_singbox_config(&mut sanitized);
        let content = serde_json::to_string_pretty(&sanitized)?;
        fs::write(path, content)?;
        info!("Saved sing-box configuration to {:?}", path);
        Ok(())
    }

    /// Local embedded fallback Sing-box v1.14+ template (Zero-VPS compatible)
    fn get_local_fallback_template() -> Value {
        let cfg = json!({
            "log": {
                "level": "info",
                "timestamp": true
            },
            "dns": {
                "servers": [
                    {
                        "type": "fakeip",
                        "tag": "dns-fakeip",
                        "inet4_range": "198.18.0.0/15",
                        "inet6_range": "fc00::/18"
                    },
                    {
                        "type": "https",
                        "tag": "dns-doh",
                        "server": "1.1.1.1",
                        "server_port": 443,
                        "path": "/dns-query",
                        "detour": "Sentra Select"
                    },
                    {
                        "type": "local",
                        "tag": "dns-direct"
                    }
                ],
                "rules": [
                    {
                        "domain_suffix": IR_SPLIT_DOMAIN_SUFFIXES,
                        "domain_keyword": IR_SPLIT_DOMAIN_KEYWORDS,
                        "server": "dns-direct"
                    },
                    { "clash_mode": "Direct", "server": "dns-direct" },
                    { "clash_mode": "Global", "server": "dns-fakeip" },
                    { "query_type": ["A", "AAAA"], "server": "dns-fakeip" }
                ],
                "final": "dns-doh",
                "strategy": "prefer_ipv4"
            },
            "inbounds": [
                {
                    "type": "tun",
                    "tag": "tun-in",
                    "interface_name": "sentra-tun",
                    "address": ["172.19.0.1/30", "fdfe:dcba:9876::1/126"],
                    "mtu": 9000,
                    "auto_route": true,
                    "strict_route": true,
                    "stack": "gvisor"
                }
            ],
            "outbounds": [
                {
                    "type": "selector",
                    "tag": "Sentra Select",
                    "outbounds": ["direct"],
                    "default": "direct"
                },
                { "type": "direct", "tag": "direct" }
            ],
            "route": {
                "auto_detect_interface": true,
                "default_domain_resolver": "dns-direct",
                "rules": [
                    { "action": "sniff", "timeout": "300ms" },
                    { "protocol": "dns", "action": "hijack-dns" },
                    { "ip_is_private": true, "outbound": "direct" },
                    {
                        "domain_suffix": IR_SPLIT_DOMAIN_SUFFIXES,
                        "domain_keyword": IR_SPLIT_DOMAIN_KEYWORDS,
                        "outbound": "direct"
                    },
                    { "clash_mode": "Direct", "outbound": "direct" },
                    { "clash_mode": "Global", "outbound": "Sentra Select" }
                ],
                "final": "Sentra Select"
            }
        });
        #[cfg(target_os = "android")]
        {
            let mut cfg = cfg;
            Self::strip_android_netlink_fields(&mut cfg);
            cfg
        }
        #[cfg(not(target_os = "android"))]
        {
            cfg
        }
    }

    /// Converts an offline bridge entry (`BridgeOutboundEntry` JSON or raw sing-box outbound)
    /// into a sanitized sing-box v1.14+ outbound object.
    pub fn bridge_entry_to_singbox_outbound(entry: &Value, forced_tag: Option<&str>) -> Option<Value> {
        let mut outbound = if let Some(inner) = entry.get("outbound").filter(|v| v.is_object()) {
            inner.clone()
        } else if entry.get("type").and_then(|v| v.as_str()).is_some()
            && entry.get("server").and_then(|v| v.as_str()).is_some()
        {
            entry.clone()
        } else if let Some(uri) = entry.get("uri").and_then(|v| v.as_str()) {
            Self::parse_proxy_uri_to_outbound(uri)?
        } else {
            return None;
        };

        let obj = outbound.as_object_mut()?;
        if let Some(tag) = forced_tag {
            obj.insert("tag".to_string(), json!(tag));
        } else if !obj.get("tag").and_then(|v| v.as_str()).map(|s| !s.is_empty()).unwrap_or(false) {
            let fallback_tag = entry
                .get("tag")
                .and_then(|v| v.as_str())
                .filter(|s| !s.trim().is_empty())
                .unwrap_or("bridge-node");
            obj.insert("tag".to_string(), json!(fallback_tag));
        }
        Some(outbound)
    }

    fn parse_proxy_uri_to_outbound(raw_uri: &str) -> Option<Value> {
        let trimmed = raw_uri.trim();
        if trimmed.is_empty() {
            return None;
        }
        if let Some(b64) = trimmed.strip_prefix("vmess://") {
            use base64::Engine as _;
            let decoded = base64::engine::general_purpose::STANDARD
                .decode(b64.trim())
                .or_else(|_| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(b64.trim()))
                .ok()?;
            let v: Value = serde_json::from_slice(&decoded).ok()?;
            let server = v.get("add").and_then(|x| x.as_str())?;
            let port = v
                .get("port")
                .and_then(|x| x.as_u64().or_else(|| x.as_str().and_then(|s| s.parse().ok())))?
                as u16;
            let uuid = v.get("id").and_then(|x| x.as_str())?;
            let tag = v.get("ps").and_then(|x| x.as_str()).unwrap_or("bridge-vmess");
            let mut ob = json!({
                "type": "vmess",
                "tag": tag,
                "server": server,
                "server_port": port,
                "uuid": uuid,
                "security": "auto"
            });
            if v.get("tls").and_then(|x| x.as_str()) == Some("tls") {
                let sni = v
                    .get("sni")
                    .and_then(|x| x.as_str())
                    .filter(|s| !s.trim().is_empty())
                    .or_else(|| v.get("host").and_then(|x| x.as_str()).filter(|s| !s.trim().is_empty()))
                    .unwrap_or(server);
                let mut tls = json!({
                    "enabled": true,
                    "server_name": sni,
                    "utls": { "enabled": true, "fingerprint": "chrome" }
                });
                if let Some(alpn_str) = v.get("alpn").and_then(|x| x.as_str()).filter(|s| !s.trim().is_empty()) {
                    let alpn: Vec<String> = alpn_str
                        .split(',')
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .collect();
                    if !alpn.is_empty() {
                        tls["alpn"] = json!(alpn);
                    }
                }
                ob["tls"] = tls;
            }
            if v.get("net").and_then(|x| x.as_str()) == Some("ws") {
                let path = v.get("path").and_then(|x| x.as_str()).unwrap_or("/");
                let mut tr = json!({ "type": "ws", "path": path });
                if let Some(ws_host) = v.get("host").and_then(|x| x.as_str()).filter(|s| !s.trim().is_empty()) {
                    tr["headers"] = json!({ "Host": ws_host });
                }
                ob["transport"] = tr;
            }
            crate::hiddify_parity::normalize_hiddify_outbound(&mut ob);
            return Some(ob);
        }

        let parsed = reqwest::Url::parse(trimmed).ok()?;
        let scheme = parsed.scheme().to_ascii_lowercase();
        let host = parsed.host_str()?.to_string();
        let port = parsed.port().unwrap_or(443);
        let tag = if let Some(frag) = parsed.fragment() {
            let clean = frag.trim();
            if clean.is_empty() {
                format!("bridge-{}", scheme)
            } else {
                clean.to_string()
            }
        } else {
            format!("bridge-{}", scheme)
        };
        let query: std::collections::HashMap<String, String> = parsed
            .query_pairs()
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect();

        match scheme.as_str() {
            "vless" => {
                let uuid = parsed.username();
                if uuid.is_empty() {
                    return None;
                }
                let packet_encoding = query
                    .get("packetEncoding")
                    .or_else(|| query.get("packet_encoding"))
                    .filter(|s| !s.trim().is_empty())
                    .cloned()
                    .unwrap_or_else(|| "xudp".to_string());
                let mut ob = json!({
                    "type": "vless",
                    "tag": tag,
                    "server": host,
                    "server_port": port,
                    "uuid": uuid,
                    "packet_encoding": packet_encoding
                });
                if let Some(flow) = query.get("flow").filter(|s| !s.trim().is_empty()) {
                    ob["flow"] = json!(flow.trim());
                }
                let sec = query.get("security").map(|s| s.as_str()).unwrap_or("");
                if sec == "tls" || sec == "reality" {
                    let sni = query
                        .get("sni")
                        .filter(|s| !s.trim().is_empty())
                        .cloned()
                        .unwrap_or_else(|| host.clone());
                    let fp = query
                        .get("fp")
                        .filter(|s| !s.trim().is_empty())
                        .cloned()
                        .unwrap_or_else(|| "chrome".to_string());
                    let mut tls = json!({
                        "enabled": true,
                        "server_name": sni,
                        "utls": { "enabled": true, "fingerprint": fp }
                    });
                    if let Some(alpn_raw) = query.get("alpn").filter(|s| !s.trim().is_empty()) {
                        let alpn: Vec<String> = alpn_raw
                            .split(',')
                            .map(|s| s.trim().to_string())
                            .filter(|s| !s.is_empty())
                            .collect();
                        if !alpn.is_empty() {
                            tls["alpn"] = json!(alpn);
                        }
                    }
                    if sec == "reality" {
                        let pbk = query.get("pbk").cloned().unwrap_or_default();
                        let sid = query.get("sid").cloned().unwrap_or_default();
                        tls["reality"] = json!({
                            "enabled": true,
                            "public_key": pbk,
                            "short_id": sid
                        });
                    }
                    ob["tls"] = tls;
                }
                if let Some(net) = query.get("type").map(|s| s.as_str()) {
                    if net == "ws" || net == "httpupgrade" {
                        let path = query.get("path").map(|s| s.as_str()).unwrap_or("/");
                        let mut tr = json!({ "type": net, "path": path });
                        if let Some(ws_host) = query.get("host").filter(|s| !s.trim().is_empty()) {
                            tr["headers"] = json!({ "Host": ws_host });
                        }
                        ob["transport"] = tr;
                    } else if net == "grpc" {
                        let svc = query.get("serviceName").map(|s| s.as_str()).unwrap_or("grpc");
                        ob["transport"] = json!({ "type": "grpc", "service_name": svc });
                    }
                }
                crate::hiddify_parity::normalize_hiddify_outbound(&mut ob);
                Some(ob)
            }
            "trojan" => {
                let password = parsed.username();
                if password.is_empty() {
                    return None;
                }
                let sni = query
                    .get("sni")
                    .filter(|s| !s.trim().is_empty())
                    .cloned()
                    .unwrap_or_else(|| host.clone());
                let fp = query
                    .get("fp")
                    .filter(|s| !s.trim().is_empty())
                    .cloned()
                    .unwrap_or_else(|| "chrome".to_string());
                let mut tls = json!({
                    "enabled": true,
                    "server_name": sni,
                    "utls": { "enabled": true, "fingerprint": fp }
                });
                if let Some(alpn_raw) = query.get("alpn").filter(|s| !s.trim().is_empty()) {
                    let alpn: Vec<String> = alpn_raw
                        .split(',')
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .collect();
                    if !alpn.is_empty() {
                        tls["alpn"] = json!(alpn);
                    }
                }
                let mut ob = json!({
                    "type": "trojan",
                    "tag": tag,
                    "server": host,
                    "server_port": port,
                    "password": password,
                    "tls": tls
                });
                if query.get("type").map(|s| s.as_str()) == Some("ws") {
                    let path = query.get("path").map(|s| s.as_str()).unwrap_or("/");
                    let mut tr = json!({ "type": "ws", "path": path });
                    if let Some(ws_host) = query.get("host").filter(|s| !s.trim().is_empty()) {
                        tr["headers"] = json!({ "Host": ws_host });
                    }
                    ob["transport"] = tr;
                }
                crate::hiddify_parity::normalize_hiddify_outbound(&mut ob);
                Some(ob)
            }
            "hy2" | "hysteria2" => {
                let password = parsed.username();
                if password.is_empty() {
                    return None;
                }
                let sni = query
                    .get("sni")
                    .filter(|s| !s.is_empty())
                    .cloned()
                    .unwrap_or_else(|| host.clone());
                Some(json!({
                    "type": "hysteria2",
                    "tag": tag,
                    "server": host,
                    "server_port": port,
                    "password": password,
                    "tls": { "enabled": true, "server_name": sni }
                }))
            }
            "socks" | "socks5" => {
                let mut ob = json!({
                    "type": "socks",
                    "tag": tag,
                    "server": host,
                    "server_port": port,
                    "version": "5"
                });
                if !parsed.username().is_empty() {
                    ob["username"] = json!(parsed.username());
                }
                if let Some(pass) = parsed.password() {
                    ob["password"] = json!(pass);
                }
                Some(ob)
            }
            "http" | "https" => {
                let mut ob = json!({
                    "type": "http",
                    "tag": tag,
                    "server": host,
                    "server_port": port
                });
                if !parsed.username().is_empty() {
                    ob["username"] = json!(parsed.username());
                }
                if let Some(pass) = parsed.password() {
                    ob["password"] = json!(pass);
                }
                Some(ob)
            }
            _ => None,
        }
    }

    /// Injects verified domestic transit relays (`"domestic-relay-0"`, ...) and chains all
    /// foreign exit outbounds via `"detour": "domestic-relay-0"`, while strictly keeping
    /// `domestic-relay-*` excluded from `Sentra Select`, `Sentra Auto`, and `Sentra Game`.
    pub fn apply_domestic_relay_chain(config: &mut Value, relays: &[Value]) {
        if relays.is_empty() {
            return;
        }

        let mut normalized_relays: Vec<Value> = Vec::new();
        for (idx, item) in relays.iter().enumerate() {
            let forced_tag = format!("domestic-relay-{}", idx);
            if let Some(mut ob) = Self::bridge_entry_to_singbox_outbound(item, Some(&forced_tag)) {
                if let Some(obj) = ob.as_object_mut() {
                    obj.remove("detour");
                }
                normalized_relays.push(ob);
            }
        }
        if normalized_relays.is_empty() {
            return;
        }

        let primary_relay_tag = normalized_relays[0]
            .get("tag")
            .and_then(|v| v.as_str())
            .unwrap_or("domestic-relay-0")
            .to_string();

        let Some(outbounds) = config.get_mut("outbounds").and_then(|v| v.as_array_mut()) else {
            return;
        };

        outbounds.retain(|ob| {
            !ob.get("tag")
                .and_then(|t| t.as_str())
                .map(|t| t.starts_with("domestic-relay-"))
                .unwrap_or(false)
        });

        for ob in outbounds.iter_mut() {
            let ty = ob.get("type").and_then(|t| t.as_str()).unwrap_or("");
            let tag = ob.get("tag").and_then(|t| t.as_str()).unwrap_or("").to_string();
            if matches!(ty, "selector" | "urltest") {
                if let Some(arr) = ob.get_mut("outbounds").and_then(|v| v.as_array_mut()) {
                    arr.retain(|item| {
                        !item
                            .as_str()
                            .map(|s| s.starts_with("domestic-relay-"))
                            .unwrap_or(false)
                    });
                }
                if ob
                    .get("default")
                    .and_then(|d| d.as_str())
                    .map(|s| s.starts_with("domestic-relay-"))
                    .unwrap_or(false)
                {
                    if let Some(first_tag) = ob
                        .get("outbounds")
                        .and_then(|v| v.as_array())
                        .and_then(|arr| arr.first())
                        .and_then(|v| v.as_str())
                        .map(|s| s.to_string())
                    {
                        ob["default"] = json!(first_tag);
                    }
                }
            } else if !matches!(ty, "direct" | "block" | "dns" | "")
                && !tag.starts_with("domestic-relay-")
                && tag != "lan-bridge-proxy"
                && tag != "webrtc-bridge-forwarder"
            {
                ob["detour"] = json!(primary_relay_tag);
            }
        }

        let insert_idx = outbounds
            .iter()
            .position(|ob| ob.get("tag").and_then(|t| t.as_str()) == Some("direct"))
            .unwrap_or(outbounds.len());
        for (offset, relay_ob) in normalized_relays.into_iter().enumerate() {
            outbounds.insert(insert_idx + offset, relay_ob);
        }
    }

    /// Injects or strips the authenticated LAN/Hotspot `mixed` inbound (`"lan-share-in"`).
    pub fn inject_lan_share_inbound(config: &mut Value, lan_info: &crate::bridge::LanShareInfo) {
        if !config.get("inbounds").map(|v| v.is_array()).unwrap_or(false) {
            config["inbounds"] = json!([]);
        }
        let Some(inbounds) = config.get_mut("inbounds").and_then(|v| v.as_array_mut()) else {
            return;
        };
        inbounds.retain(|ib| ib.get("tag").and_then(|t| t.as_str()) != Some("lan-share-in"));
        if lan_info.enabled && lan_info.port > 0 && !lan_info.username.trim().is_empty() && !lan_info.password.trim().is_empty() {
            inbounds.push(crate::bridge::build_lan_mixed_inbound(
                lan_info.port,
                &lan_info.username,
                &lan_info.password,
            ));
        }
    }

    /// Builds a complete sing-box config from offline signed bridge nodes and optional domestic relays.
    pub fn build_offline_bridge_singbox_config(
        relays: &[Value],
        nodes: &[Value],
        relay_mode: bool,
        split_tunneling: bool,
        routing_mode: &str,
        proxy_port: u16,
        clash_port: u16,
    ) -> Result<Value, String> {
        let mut exit_outbounds: Vec<Value> = Vec::new();
        let mut seen_tags: std::collections::HashSet<String> = std::collections::HashSet::new();

        for (idx, item) in nodes.iter().enumerate() {
            let mut ob = Self::bridge_entry_to_singbox_outbound(item, None)
                .ok_or_else(|| format!("نود آفلاین شماره {} قابل تبدیل به outbound نیست.", idx + 1))?;
            let raw_tag = ob
                .get("tag")
                .and_then(|t| t.as_str())
                .unwrap_or("")
                .trim()
                .to_string();
            let safe_tag = if raw_tag.is_empty()
                || raw_tag.starts_with("domestic-relay-")
                || seen_tags.contains(&raw_tag)
            {
                format!("bridge-node-{}", idx + 1)
            } else {
                raw_tag
            };
            seen_tags.insert(safe_tag.clone());
            ob["tag"] = json!(safe_tag);
            exit_outbounds.push(ob);
        }

        if exit_outbounds.is_empty() {
            return Err("هیچ سرور خروجی معتبری در بسته آفلاین یافت نشد.".to_string());
        }

        let tags: Vec<String> = exit_outbounds
            .iter()
            .filter_map(|o| o.get("tag").and_then(|t| t.as_str()).map(|s| s.to_string()))
            .collect();
        let mut selector_tags = vec!["Sentra Auto".to_string()];
        selector_tags.extend(tags.iter().cloned());
        selector_tags.push("direct".to_string());

        let mut outbounds = vec![
            json!({
                "type": "selector",
                "tag": "Sentra Select",
                "outbounds": selector_tags,
                "default": "Sentra Auto"
            }),
            json!({
                "type": "urltest",
                "tag": "Sentra Auto",
                "outbounds": tags,
                "url": "https://www.gstatic.com/generate_204",
                "interval": "2m",
                "tolerance": 80
            }),
        ];
        outbounds.extend(exit_outbounds);
        outbounds.push(json!({ "type": "direct", "tag": "direct" }));

        let mut cfg = Self::get_local_fallback_template();
        cfg["outbounds"] = Value::Array(outbounds);
        Self::apply_iran_split_tunneling(&mut cfg, split_tunneling);
        Self::ensure_top5_urltest_failover(&mut cfg, "web_browsing", None);
        if relay_mode && !relays.is_empty() {
            Self::apply_domestic_relay_chain(&mut cfg, relays);
        }
        Self::normalize_routing_and_dns(
            &mut cfg,
            routing_mode,
            proxy_port,
            clash_port,
            cfg!(target_os = "windows"),
        );
        Self::apply_dedicated_game_routing(&mut cfg, true);
        Self::sanitize_singbox_config(&mut cfg);
        Ok(cfg)
    }

    /// Builds a complete sing-box config forwarding all international traffic through a neighbor
    /// device's authenticated LAN/Hotspot SOCKS5 proxy (`sentra-lan://v1/...`).
    pub fn build_lan_proxy_singbox_config(
        target: &crate::bridge::LanBridgeTarget,
        split_tunneling: bool,
        routing_mode: &str,
        proxy_port: u16,
        clash_port: u16,
    ) -> Value {
        let mut cfg = Self::get_local_fallback_template();
        cfg["outbounds"] = json!([
            {
                "type": "selector",
                "tag": "Sentra Select",
                "outbounds": ["lan-bridge-proxy", "direct"],
                "default": "lan-bridge-proxy"
            },
            {
                "type": "socks",
                "tag": "lan-bridge-proxy",
                "server": target.ip,
                "server_port": target.port,
                "username": target.u,
                "password": target.p,
                "version": "5"
            },
            { "type": "direct", "tag": "direct" }
        ]);
        Self::apply_iran_split_tunneling(&mut cfg, split_tunneling);
        Self::normalize_routing_and_dns(
            &mut cfg,
            routing_mode,
            proxy_port,
            clash_port,
            cfg!(target_os = "windows"),
        );
        Self::sanitize_singbox_config(&mut cfg);
        cfg
    }

    /// Builds a complete sing-box config forwarding all international traffic through the local
    /// WebRTC Volunteer Peer SOCKS5 multiplexer (`127.0.0.1:<local_socks_port>`).
    pub fn build_webrtc_peer_singbox_config(
        local_socks_port: u16,
        split_tunneling: bool,
        routing_mode: &str,
        proxy_port: u16,
        clash_port: u16,
    ) -> Value {
        let mut cfg = Self::get_local_fallback_template();
        cfg["outbounds"] = json!([
            {
                "type": "selector",
                "tag": "Sentra Select",
                "outbounds": ["webrtc-bridge-forwarder", "direct"],
                "default": "webrtc-bridge-forwarder"
            },
            {
                "type": "socks",
                "tag": "webrtc-bridge-forwarder",
                "server": "127.0.0.1",
                "server_port": local_socks_port,
                "version": "5"
            },
            { "type": "direct", "tag": "direct" }
        ]);
        Self::apply_iran_split_tunneling(&mut cfg, split_tunneling);
        Self::normalize_routing_and_dns(
            &mut cfg,
            routing_mode,
            proxy_port,
            clash_port,
            cfg!(target_os = "windows"),
        );
        Self::sanitize_singbox_config(&mut cfg);
        cfg
    }

    /// Builds a Windows/Android gaming sing-box 1.14+ configuration with configurable
    /// per-game process tunneling (`per_game_tunnel = true` routes ONLY game processes +
    /// auth domains through `game_tag` and sets `route.final = "direct"`; `per_game_tunnel = false`
    /// sets `route.final = game_tag`) and dynamic discovered line MTU (`custom_mtu`).
    pub fn build_per_game_wireguard_config_with_options(
        gaming_outbound: Value,
        process_names: &[String],
        auth_domains: &[String],
        anti_sanction_dns_ip: Option<&str>,
        per_game_tunnel: bool,
        custom_mtu: Option<u16>,
        ports: (u16, u16),
    ) -> Value {
        let (proxy_port, clash_port) = ports;
        let effective_mtu = custom_mtu.map(|m| m.clamp(1280, 1420)).unwrap_or(1280);
        let mut game_ob = gaming_outbound;
        let game_tag = game_ob
            .get("tag")
            .and_then(|v| v.as_str())
            .filter(|s| !s.trim().is_empty())
            .unwrap_or("sentra-gaming-wg")
            .to_string();
        if let Some(obj) = game_ob.as_object_mut() {
            obj.insert("tag".to_string(), json!(game_tag));
            if obj.get("type").and_then(|v| v.as_str()) == Some("wireguard") {
                obj.insert("mtu".to_string(), json!(effective_mtu));
            }
        }

        let clean_processes: Vec<String> = process_names
            .iter()
            .map(|p| p.trim().to_string())
            .filter(|p| !p.is_empty())
            .collect();
        let clean_domains: Vec<String> = auth_domains
            .iter()
            .map(|d| d.trim().trim_start_matches('.').to_string())
            .filter(|d| !d.is_empty())
            .collect();
        let dns_ip = anti_sanction_dns_ip
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .unwrap_or("10.202.10.10");

        let mut route_rules: Vec<Value> = vec![
            json!({ "protocol": "dns", "action": "hijack-dns" }),
            json!({ "ip_is_private": true, "outbound": "direct" }),
        ];

        let use_per_game_split =
            per_game_tunnel && (!clean_processes.is_empty() || !clean_domains.is_empty());

        if use_per_game_split {
            if !clean_processes.is_empty() {
                route_rules.push(json!({
                    "process_name": clean_processes,
                    "outbound": game_tag
                }));
            }
            if !clean_domains.is_empty() {
                route_rules.push(json!({
                    "domain_suffix": clean_domains,
                    "outbound": game_tag
                }));
            }
        }

        let mut dns_rules: Vec<Value> = Vec::new();
        if !clean_domains.is_empty() {
            dns_rules.push(json!({
                "domain_suffix": clean_domains,
                "server": "dns-gaming"
            }));
        }

        let route_final = if use_per_game_split {
            "direct"
        } else {
            game_tag.as_str()
        };

        let mut cfg = json!({
            "log": { "level": "warn", "timestamp": true },
            "dns": {
                "servers": [
                    {
                        "type": "udp",
                        "tag": "dns-gaming",
                        "server": dns_ip,
                        "server_port": 53
                    },
                    {
                        "type": "local",
                        "tag": "dns-direct"
                    }
                ],
                "rules": dns_rules,
                "final": "dns-direct",
                "strategy": "prefer_ipv4"
            },
            "inbounds": [
                {
                    "type": "tun",
                    "tag": "tun-in",
                    "interface_name": "sentra-game-tun",
                    "address": ["172.19.0.1/30"],
                    "mtu": effective_mtu,
                    "auto_route": true,
                    "strict_route": true,
                    "stack": "system",
                    "endpoint_independent_nat": true,
                    "udp_timeout": "5m"
                },
                {
                    "type": "mixed",
                    "tag": "mixed-in",
                    "listen": "127.0.0.1",
                    "listen_port": proxy_port,
                    "set_system_proxy": false
                }
            ],
            "outbounds": [
                game_ob,
                { "type": "direct", "tag": "direct" }
            ],
            "route": {
                "auto_detect_interface": true,
                "default_domain_resolver": "dns-direct",
                "rules": route_rules,
                "final": route_final
            },
            "experimental": {
                "clash_api": {
                    "external_controller": format!("127.0.0.1:{}", clash_port)
                }
            }
        });

        #[cfg(target_os = "android")]
        Self::strip_android_netlink_fields(&mut cfg);
        Self::sanitize_singbox_config(&mut cfg);
        cfg
    }

    /// Backwards-compatible per-game process tunneling builder (defaults to `per_game_tunnel = true`
    /// and default MTU `1280`).
    pub fn build_per_game_wireguard_config(
        gaming_outbound: Value,
        process_names: &[String],
        auth_domains: &[String],
        anti_sanction_dns_ip: Option<&str>,
        proxy_port: u16,
        clash_port: u16,
    ) -> Value {
        Self::build_per_game_wireguard_config_with_options(
            gaming_outbound,
            process_names,
            auth_domains,
            anti_sanction_dns_ip,
            true,
            None,
            (proxy_port, clash_port),
        )
    }

    /// Builds a Zero-Ping Auth-Only Anti-Sanction sing-box 1.14+ configuration:
    /// resolves/routes ONLY sanction-blocked auth & lobby domains (`auth.riotgames.com`,
    /// `epicgames.com`, `ea.com`, `pathofexile2.com`, etc.) via the winning anti-sanction DNS
    /// (and optional lightweight auth proxy), while `route.final = "direct"` ensures 100% of
    /// actual gameplay UDP packets go directly over the user's ISP with 0ms added VPN latency.
    pub fn build_auth_only_anti_sanction_config(
        auth_domains: &[String],
        anti_sanction_dns_ip: &str,
        optional_auth_outbound: Option<Value>,
        proxy_port: u16,
        clash_port: u16,
    ) -> Value {
        let clean_domains: Vec<String> = auth_domains
            .iter()
            .map(|d| d.trim().trim_start_matches('.').to_string())
            .filter(|d| !d.is_empty())
            .collect();
        let dns_ip = if anti_sanction_dns_ip.trim().is_empty() {
            "10.202.10.10"
        } else {
            anti_sanction_dns_ip.trim()
        };

        let mut outbounds: Vec<Value> = Vec::new();
        let auth_outbound_tag = if let Some(mut ob) = optional_auth_outbound {
            let tag = ob
                .get("tag")
                .and_then(|v| v.as_str())
                .filter(|s| !s.trim().is_empty())
                .unwrap_or("sentra-auth-bypass")
                .to_string();
            if let Some(obj) = ob.as_object_mut() {
                obj.insert("tag".to_string(), json!(tag));
            }
            outbounds.push(ob);
            Some(tag)
        } else {
            None
        };
        outbounds.push(json!({ "type": "direct", "tag": "direct" }));

        let mut route_rules: Vec<Value> = vec![
            json!({ "protocol": "dns", "action": "hijack-dns" }),
            json!({ "ip_is_private": true, "outbound": "direct" }),
        ];

        if !clean_domains.is_empty() {
            if let Some(ref tag) = auth_outbound_tag {
                route_rules.push(json!({
                    "domain_suffix": clean_domains,
                    "network": "tcp",
                    "outbound": tag
                }));
            }
        }

        let mut dns_rules: Vec<Value> = Vec::new();
        if !clean_domains.is_empty() {
            dns_rules.push(json!({
                "domain_suffix": clean_domains,
                "server": "dns-anti-sanction"
            }));
        }

        let mut cfg = json!({
            "log": { "level": "warn", "timestamp": true },
            "dns": {
                "servers": [
                    {
                        "type": "udp",
                        "tag": "dns-anti-sanction",
                        "server": dns_ip,
                        "server_port": 53
                    },
                    {
                        "type": "local",
                        "tag": "dns-direct"
                    }
                ],
                "rules": dns_rules,
                "final": "dns-direct",
                "strategy": "prefer_ipv4"
            },
            "inbounds": [
                {
                    "type": "tun",
                    "tag": "tun-in",
                    "interface_name": "sentra-dns-tun",
                    "address": ["172.19.0.1/30"],
                    "mtu": 1280,
                    "auto_route": true,
                    "strict_route": true,
                    "stack": "system",
                    "endpoint_independent_nat": true,
                    "udp_timeout": "5m"
                },
                {
                    "type": "mixed",
                    "tag": "mixed-in",
                    "listen": "127.0.0.1",
                    "listen_port": proxy_port,
                    "set_system_proxy": false
                }
            ],
            "outbounds": outbounds,
            "route": {
                "auto_detect_interface": true,
                "default_domain_resolver": "dns-direct",
                "rules": route_rules,
                "final": "direct"
            },
            "experimental": {
                "clash_api": {
                    "external_controller": format!("127.0.0.1:{}", clash_port)
                }
            }
        });

        #[cfg(target_os = "android")]
        Self::strip_android_netlink_fields(&mut cfg);
        Self::sanitize_singbox_config(&mut cfg);
        cfg
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_singbox_config_converts_object_tls_fragment_to_bool() {
        let mut cfg = json!({
            "inbounds": [{ "type": "tun", "tag": "tun-in" }],
            "outbounds": [
                { "type": "selector", "tag": "Sentra Select", "outbounds": ["node-1"] },
                { "type": "urltest", "tag": "Sentra Auto", "outbounds": ["node-1"] },
                {
                    "type": "vless",
                    "tag": "node-1",
                    "server": "1.2.3.4",
                    "server_port": 443,
                    "uuid": "11111111-1111-1111-1111-111111111111",
                    "tls": {
                        "enabled": true,
                        "server_name": "example.com",
                        "fragment": {
                            "enabled": true,
                            "length": "10-30",
                            "interval": "10-20ms"
                        }
                    }
                },
                {
                    "type": "trojan",
                    "tag": "node-2",
                    "server": "1.2.3.5",
                    "server_port": 443,
                    "password": "test-password",
                    "tls": {
                        "enabled": true,
                        "fragment": { "enabled": false }
                    }
                }
            ],
            "route": { "final": "Sentra Select" }
        });

        ConfigManager::sanitize_singbox_config(&mut cfg);

        let outbounds = cfg["outbounds"].as_array().unwrap();
        assert_eq!(outbounds[2]["tls"]["fragment"], Value::Bool(true));
        assert_eq!(outbounds[2]["tls"]["fragment_fallback_delay"], json!("500ms"));
        assert_eq!(outbounds[3]["tls"]["fragment"], Value::Bool(false));
    }

    #[test]
    fn apply_iran_split_tunneling_adds_and_strips_modern_rules_without_deprecated_geosite() {
        let mut cfg = ConfigManager::get_local_fallback_template();
        cfg["route"]["rules"]
            .as_array_mut()
            .unwrap()
            .push(json!({ "geosite": "ir", "outbound": "direct" }));

        ConfigManager::apply_iran_split_tunneling(&mut cfg, true);
        let route_rules = cfg["route"]["rules"].as_array().unwrap();
        assert!(route_rules.iter().all(|r| r.get("geosite").is_none() && r.get("geoip").is_none()));
        let direct_ir = route_rules
            .iter()
            .find(|r| r.get("outbound").and_then(|v| v.as_str()) == Some("direct") && r.get("domain_suffix").is_some())
            .expect("missing IR direct route rule");
        assert!(direct_ir["domain_suffix"].as_array().unwrap().contains(&json!(".bankmellat.ir")));
        assert!(direct_ir["domain_suffix"].as_array().unwrap().contains(&json!(".aparat.com")));
        assert_eq!(direct_ir["domain_keyword"], json!(["bank", "shaparak"]));

        let dns_rules = cfg["dns"]["rules"].as_array().unwrap();
        let dns_ir = dns_rules
            .iter()
            .find(|r| r.get("server").and_then(|v| v.as_str()) == Some("dns-direct") && r.get("domain_suffix").is_some())
            .expect("missing IR dns-direct rule");
        assert_eq!(dns_ir["domain_keyword"], json!(["bank", "shaparak"]));

        // Disabling split tunneling removes both route and dns bypass rules
        ConfigManager::apply_iran_split_tunneling(&mut cfg, false);
        assert!(cfg["route"]["rules"]
            .as_array()
            .unwrap()
            .iter()
            .all(|r| r.get("domain_suffix").is_none()));
        assert!(cfg["dns"]["rules"]
            .as_array()
            .unwrap()
            .iter()
            .all(|r| r.get("domain_suffix").is_none()));
    }

    #[test]
    fn ensure_top5_urltest_failover_caps_nodes_and_sets_gstatic_urltest() {
        let mut cfg = json!({
            "inbounds": [{ "type": "tun", "tag": "tun-in" }],
            "outbounds": [
                { "type": "selector", "tag": "Sentra Select", "outbounds": ["DE-1"] },
                { "type": "vless", "tag": "DE-1", "server": "1.1.1.1", "server_port": 443, "uuid": "11111111-1111-1111-1111-111111111111" },
                { "type": "vless", "tag": "DE-2", "server": "1.1.1.2", "server_port": 443, "uuid": "11111111-1111-1111-1111-111111111112" },
                { "type": "vless", "tag": "DE-3", "server": "1.1.1.3", "server_port": 443, "uuid": "11111111-1111-1111-1111-111111111113" },
                { "type": "vless", "tag": "DE-4", "server": "1.1.1.4", "server_port": 443, "uuid": "11111111-1111-1111-1111-111111111114" },
                { "type": "vless", "tag": "DE-5", "server": "1.1.1.5", "server_port": 443, "uuid": "11111111-1111-1111-1111-111111111115" },
                { "type": "vless", "tag": "DE-6", "server": "1.1.1.6", "server_port": 443, "uuid": "11111111-1111-1111-1111-111111111116" },
                { "type": "direct", "tag": "direct" }
            ],
            "route": { "final": "Sentra Select" }
        });

        ConfigManager::ensure_top5_urltest_failover(&mut cfg, "web_browsing", Some("DE"));

        let outbounds = cfg["outbounds"].as_array().unwrap();
        let urltest = outbounds
            .iter()
            .find(|o| o.get("type").and_then(|t| t.as_str()) == Some("urltest"))
            .expect("urltest failover outbound must exist");
        assert_eq!(urltest["url"], json!("https://www.gstatic.com/generate_204"));
        assert_eq!(urltest["interval"], json!("2m"));
        assert_eq!(urltest["tolerance"], json!(80));
        assert_eq!(urltest["outbounds"].as_array().unwrap().len(), 5);
        assert!(!urltest["outbounds"].as_array().unwrap().contains(&json!("DE-6")));
    }

    #[test]
    fn unique_tun_name_and_system_proxy_fallback_work_cleanly() {
        let mut cfg = ConfigManager::get_local_fallback_template();
        let name1 = ConfigManager::apply_unique_tun_interface_name(&mut cfg);
        assert!(name1.starts_with(&format!("sentra-tun-{}", std::process::id())));
        assert_eq!(cfg["inbounds"][0]["interface_name"], json!(name1));
        assert!(ConfigManager::has_tun_inbound(&cfg));

        let name2 = ConfigManager::apply_unique_tun_interface_name(&mut cfg);
        assert_ne!(name1, name2);

        let fallback = ConfigManager::convert_config_to_system_proxy_fallback(&cfg, 2088, 9095);
        assert!(!ConfigManager::has_tun_inbound(&fallback));
        let inbounds = fallback["inbounds"].as_array().unwrap();
        assert_eq!(inbounds.len(), 1);
        assert_eq!(inbounds[0]["type"], json!("mixed"));
        assert_eq!(inbounds[0]["tag"], json!("mixed-in"));
        assert_eq!(inbounds[0]["listen"], json!("127.0.0.1"));
        assert_eq!(inbounds[0]["listen_port"], json!(2088));
        assert_eq!(inbounds[0]["set_system_proxy"], json!(false));
        assert_eq!(
            fallback["experimental"]["clash_api"]["external_controller"],
            json!("127.0.0.1:9095")
        );
    }

    #[test]
    fn normalize_routing_and_dns_fixes_final_tag_auto_detect_gvisor_and_clash_api() {
        let mut cfg = json!({
            "inbounds": [
                {
                    "type": "tun",
                    "tag": "tun-in",
                    "address": ["172.19.0.1/30"],
                    "stack": "mixed"
                }
            ],
            "outbounds": [
                { "type": "urltest", "tag": "proxy-auto", "outbounds": ["node-1"] },
                { "type": "vless", "tag": "node-1", "server": "1.2.3.4", "server_port": 443, "uuid": "11111111-1111-1111-1111-111111111111" },
                { "type": "direct", "tag": "direct" }
            ],
            "dns": {
                "servers": [
                    { "type": "https", "tag": "dns-doh", "server": "1.1.1.1", "server_port": 443, "path": "/dns-query", "detour": "missing-tag" },
                    { "type": "local", "tag": "dns-direct" }
                ],
                "final": "dns-doh"
            },
            "route": {
                "rules": [
                    { "protocol": "dns", "outbound": "dns-out" }
                ],
                "final": "non-existent-tag"
            }
        });

        ConfigManager::normalize_routing_and_dns(&mut cfg, "tunnel", 2180, 9190, true);

        assert_eq!(cfg["route"]["auto_detect_interface"], json!(true));
        assert_eq!(cfg["route"]["final"], json!("proxy-auto"));
        assert_eq!(cfg["dns"]["servers"][0]["detour"], json!("proxy-auto"));
        assert_eq!(cfg["inbounds"][0]["stack"], json!("gvisor"));
        assert_eq!(cfg["inbounds"][0]["auto_route"], json!(true));
        assert_eq!(cfg["inbounds"][0]["strict_route"], json!(true));
        assert_eq!(cfg["inbounds"][1]["type"], json!("mixed"));
        assert_eq!(cfg["inbounds"][1]["listen_port"], json!(2180));
        assert_eq!(cfg["inbounds"][1]["set_system_proxy"], json!(false));
        assert_eq!(
            cfg["experimental"]["clash_api"]["external_controller"],
            json!("127.0.0.1:9190")
        );
        let rules = cfg["route"]["rules"].as_array().unwrap();
        assert!(rules
            .iter()
            .any(|r| r.get("action").and_then(|v| v.as_str()) == Some("hijack-dns")));
    }

    #[test]
    fn android_config_omits_netlink_route_and_tun_fields_while_windows_keeps_them() {
        let base_cfg = json!({
            "inbounds": [
                {
                    "type": "tun",
                    "tag": "tun-in",
                    "interface_name": "sentra-tun",
                    "address": ["172.19.0.1/30"],
                    "auto_route": true,
                    "strict_route": true,
                    "stack": "mixed"
                }
            ],
            "outbounds": [
                { "type": "urltest", "tag": "proxy-auto", "outbounds": ["node-1"] },
                { "type": "vless", "tag": "node-1", "server": "1.2.3.4", "server_port": 443, "uuid": "11111111-1111-1111-1111-111111111111" },
                { "type": "direct", "tag": "direct" }
            ],
            "dns": {
                "servers": [
                    { "type": "https", "tag": "dns-doh", "server": "1.1.1.1", "server_port": 443, "path": "/dns-query" },
                    { "type": "local", "tag": "dns-direct" }
                ],
                "final": "dns-doh"
            },
            "route": {
                "auto_detect_interface": true,
                "default_interface": "wlan0",
                "rules": [],
                "final": "proxy-auto"
            }
        });

        // Android target must NEVER emit Netlink-triggering fields or `tun` inbounds
        let mut android_cfg = base_cfg.clone();
        ConfigManager::normalize_routing_and_dns_for_target(
            &mut android_cfg,
            "tunnel",
            2180,
            9190,
            false,
            true,
        );
        assert!(android_cfg["route"].get("auto_detect_interface").is_none());
        assert!(android_cfg["route"].get("default_interface").is_none());
        let android_inbounds = android_cfg["inbounds"].as_array().unwrap();
        assert_eq!(android_inbounds.len(), 1);
        assert_eq!(android_inbounds[0]["type"], json!("mixed"));
        assert_eq!(android_inbounds[0]["listen_port"], json!(2180));
        for ib in android_inbounds {
            assert_ne!(ib.get("type").and_then(|v| v.as_str()), Some("tun"));
            assert!(ib.get("auto_route").is_none());
            assert!(ib.get("strict_route").is_none());
            assert!(ib.get("interface_name").is_none());
        }

        // Windows desktop target preserves auto_detect_interface, auto_route, strict_route, and gvisor stack
        let mut windows_cfg = base_cfg;
        ConfigManager::normalize_routing_and_dns_for_target(
            &mut windows_cfg,
            "tunnel",
            2180,
            9190,
            true,
            false,
        );
        assert_eq!(windows_cfg["route"]["auto_detect_interface"], json!(true));
        assert_eq!(windows_cfg["inbounds"][0]["auto_route"], json!(true));
        assert_eq!(windows_cfg["inbounds"][0]["strict_route"], json!(true));
        assert_eq!(windows_cfg["inbounds"][0]["interface_name"], json!("sentra-tun"));
        assert_eq!(windows_cfg["inbounds"][0]["stack"], json!("gvisor"));
    }

    #[test]
    fn core_guard_skips_incompatible_outbounds_and_updates_selector_and_route_final() {
        let mut cfg = json!({
            "inbounds": [{ "type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": 2080 }],
            "outbounds": [
                {
                    "type": "selector",
                    "tag": "Sentra Select",
                    "outbounds": ["future-anytls", "bad-transport", "good-vless", "direct"],
                    "default": "future-anytls"
                },
                {
                    "type": "urltest",
                    "tag": "Sentra Auto",
                    "outbounds": ["future-anytls", "bad-transport", "good-vless"]
                },
                {
                    "type": "anytls",
                    "tag": "future-anytls",
                    "server": "1.2.3.4",
                    "server_port": 443,
                    "password": "secret"
                },
                {
                    "type": "vless",
                    "tag": "bad-transport",
                    "server": "1.2.3.5",
                    "server_port": 443,
                    "uuid": "11111111-1111-1111-1111-111111111111",
                    "transport": { "type": "xhttp" }
                },
                {
                    "type": "vless",
                    "tag": "good-vless",
                    "server": "1.2.3.6",
                    "server_port": 443,
                    "uuid": "11111111-1111-1111-1111-111111111111",
                    "transport": { "type": "ws" }
                },
                { "type": "direct", "tag": "direct" }
            ],
            "route": { "final": "future-anytls" }
        });

        let removed = ConfigManager::filter_compatible_singbox_outbounds(&mut cfg);
        assert_eq!(removed, 2);

        let outbounds = cfg["outbounds"].as_array().unwrap();
        assert!(!outbounds.iter().any(|o| o["tag"] == json!("future-anytls")));
        assert!(!outbounds.iter().any(|o| o["tag"] == json!("bad-transport")));
        assert!(outbounds.iter().any(|o| o["tag"] == json!("good-vless")));

        let selector = outbounds.iter().find(|o| o["tag"] == json!("Sentra Select")).unwrap();
        assert_eq!(selector["outbounds"], json!(["good-vless", "direct"]));
        assert_eq!(selector["default"], json!("good-vless"));

        let urltest = outbounds.iter().find(|o| o["tag"] == json!("Sentra Auto")).unwrap();
        assert_eq!(urltest["outbounds"], json!(["good-vless"]));

        assert_eq!(cfg["route"]["final"], json!("Sentra Select"));
    }

    #[test]
    fn cached_nodes_roundtrip_and_unknown_field_tolerance() {
        let tmp_dir = std::env::temp_dir().join(format!("sentra_cached_nodes_test_{}", std::process::id()));
        let nodes = vec![
            json!({ "id": "donated_1", "protocol": "vless", "server_address": "1.2.3.4", "server_port": 443 }),
            json!({ "id": "donated_2", "protocol": "trojan", "server_address": "1.2.3.5", "server_port": 443 }),
        ];
        ConfigManager::save_cached_nodes(&tmp_dir, &nodes, "https://pol.cyberservice.sbs")
            .expect("save cached_nodes.json");
        let loaded = ConfigManager::load_cached_nodes(&tmp_dir).expect("load cached_nodes.json");
        assert_eq!(loaded.nodes.len(), 2);
        assert_eq!(loaded.source, "https://pol.cyberservice.sbs");

        let future_json = r#"{"nodes": [], "new_api_field": 42}"#;
        let parsed: CachedNodesEnvelope = serde_json::from_str(future_json).expect("schema tolerant");
        assert!(parsed.nodes.is_empty());
        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn core_guard_strips_outbounds_missing_credentials_without_panicking() {
        let mut cfg = json!({
            "inbounds": [{ "type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": 2080 }],
            "outbounds": [
                {
                    "type": "selector",
                    "tag": "Sentra Select",
                    "outbounds": [
                        "missing-vless-uuid",
                        "empty-vmess-uuid",
                        "missing-tuic-uuid",
                        "missing-trojan-pass",
                        "blank-hy2-pass",
                        "missing-ss-pass",
                        "valid-ss",
                        "direct"
                    ],
                    "default": "missing-vless-uuid"
                },
                {
                    "type": "urltest",
                    "tag": "Sentra Auto",
                    "outbounds": ["missing-vless-uuid", "valid-ss"]
                },
                { "type": "vless", "tag": "missing-vless-uuid", "server": "1.2.3.4", "server_port": 443 },
                { "type": "vmess", "tag": "empty-vmess-uuid", "server": "1.2.3.5", "server_port": 443, "uuid": "" },
                { "type": "tuic", "tag": "missing-tuic-uuid", "server": "1.2.3.6", "server_port": 443 },
                { "type": "trojan", "tag": "missing-trojan-pass", "server": "1.2.3.7", "server_port": 443 },
                { "type": "hysteria2", "tag": "blank-hy2-pass", "server": "1.2.3.8", "server_port": 443, "password": "   " },
                { "type": "shadowsocks", "tag": "missing-ss-pass", "server": "1.2.3.9", "server_port": 8388, "method": "aes-256-gcm" },
                { "type": "shadowsocks", "tag": "valid-ss", "server": "1.2.3.10", "server_port": 8388, "method": "aes-256-gcm", "password": "ss-secret" },
                { "type": "direct", "tag": "direct" }
            ],
            "route": { "final": "missing-vless-uuid" }
        });

        let removed = ConfigManager::filter_compatible_singbox_outbounds(&mut cfg);
        assert_eq!(removed, 6);

        let outbounds = cfg["outbounds"].as_array().unwrap();
        assert_eq!(outbounds.len(), 4);
        assert!(outbounds.iter().any(|o| o["tag"] == json!("valid-ss")));
        assert!(outbounds.iter().any(|o| o["tag"] == json!("direct")));

        let selector = outbounds.iter().find(|o| o["tag"] == json!("Sentra Select")).unwrap();
        assert_eq!(selector["outbounds"], json!(["valid-ss", "direct"]));
        assert_eq!(selector["default"], json!("valid-ss"));
        assert_eq!(cfg["route"]["final"], json!("Sentra Select"));

        // Verify empty proxy set after stripping does not panic in sanitize_singbox_config
        let mut all_malformed = json!({
            "inbounds": [{ "type": "mixed", "tag": "mixed-in" }],
            "outbounds": [
                { "type": "selector", "tag": "Sentra Select", "outbounds": ["bad-vless", "direct"], "default": "bad-vless" },
                { "type": "vless", "tag": "bad-vless", "server": "1.2.3.4", "server_port": 443 },
                { "type": "direct", "tag": "direct" }
            ],
            "route": { "final": "bad-vless" }
        });
        ConfigManager::sanitize_singbox_config(&mut all_malformed);
        let remaining = all_malformed["outbounds"].as_array().unwrap();
        assert_eq!(remaining.len(), 2);
        assert_eq!(remaining[0]["outbounds"], json!(["direct"]));
        assert_eq!(remaining[0]["default"], json!("direct"));
    }

    #[test]
    fn android_normalization_strips_fakeip_upgrades_dns_direct_and_passes_pre_connection_validator() {
        let mut cfg = json!({
            "inbounds": [
                {
                    "type": "tun",
                    "tag": "tun-in",
                    "interface_name": "sentra-tun",
                    "auto_route": true,
                    "strict_route": true
                }
            ],
            "outbounds": [
                { "type": "urltest", "tag": "Sentra Auto", "outbounds": ["node-1"] },
                {
                    "type": "vless",
                    "tag": "node-1",
                    "server": "198.51.100.42",
                    "server_port": 443,
                    "uuid": "11111111-1111-1111-1111-111111111111",
                    "tls": {
                        "enabled": true,
                        "server_name": "www.microsoft.com",
                        "utls": { "enabled": true, "fingerprint": "chrome" },
                        "reality": { "enabled": true, "public_key": "valid-pbk-1234", "short_id": "12ab" }
                    }
                },
                { "type": "direct", "tag": "direct" }
            ],
            "dns": {
                "servers": [
                    { "type": "fakeip", "tag": "dns-fakeip", "inet4_range": "198.18.0.0/15" },
                    { "type": "https", "tag": "dns-doh", "server": "1.1.1.1", "server_port": 443, "path": "/dns-query" },
                    { "type": "local", "tag": "dns-direct" }
                ],
                "rules": [
                    { "query_type": ["A", "AAAA"], "server": "dns-fakeip" }
                ],
                "final": "dns-fakeip"
            },
            "route": {
                "auto_detect_interface": true,
                "rules": [],
                "final": "Sentra Auto"
            },
            "experimental": {
                "cache_file": { "enabled": true, "store_fakeip": true }
            }
        });

        ConfigManager::normalize_routing_and_dns_for_target(&mut cfg, "tunnel", 20808, 9090, false, true);
        ConfigManager::apply_dedicated_game_routing(&mut cfg, true);

        // Android must NOT contain fakeip servers or rules
        let dns_servers = cfg["dns"]["servers"].as_array().unwrap();
        assert!(dns_servers.iter().all(|s| s["type"] != json!("fakeip") && s["tag"] != json!("dns-fakeip")));
        assert_eq!(cfg["experimental"]["cache_file"]["store_fakeip"], json!(false));

        // dns-direct must be upgraded from poisoned `local` to low-ping domestic UDP DNS
        let dns_direct = dns_servers.iter().find(|s| s["tag"] == json!("dns-direct")).unwrap();
        assert_eq!(dns_direct["type"], json!("udp"));
        assert!(dns_direct["server"].as_str().unwrap_or("").contains('.'));

        // Robrun & Path of Exile 1/2 rules routed via Sentra Game
        let route_rules = cfg["route"]["rules"].as_array().unwrap();
        let game_domain_rule = route_rules
            .iter()
            .find(|r| r.get("outbound") == Some(&json!(GAME_ROUTING_OUTBOUND_TAG)) && r.get("domain_suffix").is_some())
            .expect("missing dedicated game domain routing rule");
        let suffixes = game_domain_rule["domain_suffix"].as_array().unwrap();
        assert!(suffixes.contains(&json!("robrun.com")));
        assert!(suffixes.contains(&json!("pathofexile.com")));
        assert!(suffixes.contains(&json!("pathofexile2.com")));

        // Deep pre-connection validator passes cleanly for Android
        assert!(ConfigManager::validate_pre_connection_config(&cfg, true).is_ok());
    }

    #[test]
    fn pre_connection_validator_catches_broken_reality_multiplex_conflict_and_android_fakeip() {
        let broken = json!({
            "inbounds": [{ "type": "tun", "tag": "tun-in", "auto_route": true }],
            "outbounds": [
                {
                    "type": "vless",
                    "tag": "broken-reality",
                    "server": "127.0.0.1",
                    "server_port": 0,
                    "uuid": "",
                    "flow": "xtls-rprx-vision",
                    "multiplex": { "enabled": true },
                    "tls": {
                        "enabled": true,
                        "fragment": { "enabled": true },
                        "reality": { "enabled": true, "public_key": "" }
                    }
                }
            ],
            "dns": {
                "servers": [{ "type": "fakeip", "tag": "dns-fakeip" }],
                "final": "missing-dns"
            },
            "route": {
                "auto_detect_interface": true,
                "rules": [{ "geosite": "ir", "outbound": "dns-out" }],
                "final": "missing-outbound"
            }
        });

        let errs = ConfigManager::validate_pre_connection_config(&broken, true)
            .expect_err("broken Android config must fail pre-connection validation");
        let joined = errs.join(" | ");
        assert!(joined.contains("`tun` inbound is banned"));
        assert!(joined.contains("invalid or loopback server"));
        assert!(joined.contains("Reality enabled without `public_key`"));
        assert!(joined.contains("cannot be combined with `multiplex.enabled`"));
        assert!(joined.contains("`fakeip` is incompatible"));
        assert!(joined.contains("deprecated geosite/geoip"));
    }

    #[test]
    fn domestic_relay_chain_sets_detour_and_excludes_relay_from_exit_selectors() {
        let mut cfg = json!({
            "inbounds": [{ "type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": 2080 }],
            "outbounds": [
                { "type": "selector", "tag": "Sentra Select", "outbounds": ["Sentra Auto", "DE-1", "direct"], "default": "Sentra Auto" },
                { "type": "urltest", "tag": "Sentra Auto", "outbounds": ["DE-1"], "url": "https://www.gstatic.com/generate_204", "interval": "2m", "tolerance": 80 },
                { "type": "vless", "tag": "DE-1", "server": "198.51.100.10", "server_port": 443, "uuid": "11111111-1111-4111-8111-111111111111" },
                { "type": "direct", "tag": "direct" }
            ],
            "route": { "rules": [], "final": "Sentra Select" }
        });

        let relays = vec![json!({
            "type": "trojan",
            "tag": "domestic-relay-0",
            "server": "185.10.20.30",
            "server_port": 443,
            "password": "relay-password"
        })];

        ConfigManager::apply_domestic_relay_chain(&mut cfg, &relays);
        let obs = cfg["outbounds"].as_array().unwrap();
        let exit = obs.iter().find(|o| o["tag"] == json!("DE-1")).unwrap();
        assert_eq!(exit["detour"], json!("domestic-relay-0"));

        let relay = obs.iter().find(|o| o["tag"] == json!("domestic-relay-0")).unwrap();
        assert!(relay.get("detour").is_none());

        let auto_obs = obs.iter().find(|o| o["tag"] == json!("Sentra Auto")).unwrap()["outbounds"]
            .as_array()
            .unwrap();
        assert!(!auto_obs.contains(&json!("domestic-relay-0")));
    }

    #[test]
    fn inject_lan_share_inbound_adds_authenticated_mixed_inbound() {
        let mut cfg = json!({
            "inbounds": [{ "type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": 2080 }],
            "outbounds": [{ "type": "direct", "tag": "direct" }],
            "route": { "rules": [], "final": "direct" }
        });
        let info = crate::bridge::LanShareInfo {
            enabled: true,
            ip: "192.168.1.44".to_string(),
            port: 41234,
            username: "sentra-test".to_string(),
            password: "PassWord123".to_string(),
            qr_payload: "sentra-lan://v1/test".to_string(),
            peers_count: 0,
        };
        ConfigManager::inject_lan_share_inbound(&mut cfg, &info);
        let inbounds = cfg["inbounds"].as_array().unwrap();
        let lan_ib = inbounds.iter().find(|i| i["tag"] == json!("lan-share-in")).unwrap();
        assert_eq!(lan_ib["listen"], json!("0.0.0.0"));
        assert_eq!(lan_ib["listen_port"], json!(41234));
        assert_eq!(lan_ib["users"][0]["username"], json!("sentra-test"));
        assert_eq!(lan_ib["users"][0]["password"], json!("PassWord123"));
    }

    #[test]
    fn parse_proxy_uri_hiddify_parity_splits_ws_ed_and_preserves_vless_reality_utls() {
        let ws_uri = "vless://11111111-2222-4333-8444-555555555555@cdn.example.org:443?security=tls&sni=cdn.example.org&alpn=h2,http/1.1&fp=randomized&type=ws&host=cdn.example.org&path=%2Fws%3Fed%3D2048#DE-WS";
        let ws_ob = ConfigManager::parse_proxy_uri_to_outbound(ws_uri).expect("valid vless ws uri");
        assert_eq!(ws_ob["type"], json!("vless"));
        assert_eq!(ws_ob["packet_encoding"], json!("xudp"));
        assert_eq!(ws_ob["transport"]["path"], json!("/ws"));
        assert_eq!(ws_ob["transport"]["max_early_data"], json!(2048));
        assert_eq!(
            ws_ob["transport"]["early_data_header_name"],
            json!("Sec-WebSocket-Protocol")
        );
        assert_eq!(ws_ob["tls"]["alpn"], json!(["h2", "http/1.1"]));
        assert_eq!(ws_ob["tls"]["utls"]["enabled"], json!(true));
        assert_eq!(ws_ob["tls"]["utls"]["fingerprint"], json!("chrome"));

        let reality_uri = "vless://11111111-2222-4333-8444-555555555555@198.51.100.20:443?security=reality&flow=xtls-rprx-vision&sni=www.microsoft.com&pbk=MyRealityPubKey&sid=ab12&type=tcp#DE-Reality";
        let reality_ob =
            ConfigManager::parse_proxy_uri_to_outbound(reality_uri).expect("valid vless reality uri");
        assert_eq!(reality_ob["flow"], json!("xtls-rprx-vision"));
        assert_eq!(reality_ob["packet_encoding"], json!("xudp"));
        assert_eq!(reality_ob["tls"]["server_name"], json!("www.microsoft.com"));
        assert_eq!(
            reality_ob["tls"]["reality"]["public_key"],
            json!("MyRealityPubKey")
        );
        assert_eq!(reality_ob["tls"]["reality"]["short_id"], json!("ab12"));
        assert_eq!(reality_ob["tls"]["utls"]["enabled"], json!(true));
        assert_eq!(reality_ob["tls"]["utls"]["fingerprint"], json!("chrome"));

        // Verify full config containing both outbounds passes sing-box structural & pre-connection validation
        let mut cfg = json!({
            "inbounds": [{
                "type": "mixed",
                "tag": "mixed-in",
                "listen": "127.0.0.1",
                "listen_port": 2080,
                "set_system_proxy": false
            }],
            "outbounds": [
                { "type": "selector", "tag": "Sentra Select", "outbounds": ["auto", "DE-WS", "DE-Reality", "direct"], "default": "auto" },
                ws_ob,
                reality_ob,
                { "type": "direct", "tag": "direct" }
            ],
            "dns": {
                "servers": [
                    { "type": "https", "tag": "dns-doh", "server": "1.1.1.1", "server_port": 443, "path": "/dns-query", "detour": "Sentra Select" },
                    { "type": "udp", "tag": "dns-direct", "server": "1.1.1.1", "server_port": 53 }
                ],
                "rules": [],
                "final": "dns-doh"
            },
            "route": {
                "auto_detect_interface": true,
                "rules": [{ "protocol": "dns", "action": "hijack-dns" }],
                "final": "Sentra Select"
            }
        });
        crate::hiddify_parity::ensure_hiddify_auto_urltest_failover(&mut cfg, "web_browsing", None, None);
        ConfigManager::sanitize_singbox_config(&mut cfg);
        assert!(ConfigManager::validate_singbox_structure(&cfg).is_ok());
        assert!(ConfigManager::validate_pre_connection_config(&cfg, false).is_ok());
    }

    #[test]
    fn per_game_wireguard_config_routes_only_game_processes_with_direct_final_and_low_jitter_tun() {
        let wg_outbound = json!({
            "type": "wireguard",
            "tag": "sentra-gaming-wg",
            "server": "162.159.192.1",
            "server_port": 2408,
            "local_address": ["172.16.0.2/32"],
            "private_key": "test-private-key",
            "peer_public_key": "test-peer-pub-key"
        });
        let cfg = ConfigManager::build_per_game_wireguard_config(
            wg_outbound,
            &[
                "VALORANT-Win64-Shipping.exe".to_string(),
                "RiotClientServices.exe".to_string(),
            ],
            &["auth.riotgames.com".to_string()],
            Some("78.157.42.100"),
            2080,
            9090,
        );

        assert_eq!(cfg["route"]["final"], json!("direct"));
        let rules = cfg["route"]["rules"].as_array().unwrap();
        let proc_rule = rules
            .iter()
            .find(|r| r.get("process_name").is_some())
            .expect("must include per-game process_name route rule");
        assert_eq!(proc_rule["outbound"], json!("sentra-gaming-wg"));
        assert!(proc_rule["process_name"]
            .as_array()
            .unwrap()
            .contains(&json!("VALORANT-Win64-Shipping.exe")));

        #[cfg(not(target_os = "android"))]
        {
            let tun = cfg["inbounds"]
                .as_array()
                .unwrap()
                .iter()
                .find(|i| i["type"] == json!("tun"))
                .expect("windows per-game tun inbound");
            assert_eq!(tun["endpoint_independent_nat"], json!(true));
            assert_eq!(tun["mtu"], json!(1280));
            assert_eq!(tun["udp_timeout"], json!("5m"));
        }
    }

    #[test]
    fn auth_only_anti_sanction_config_keeps_gameplay_udp_100_percent_direct() {
        let cfg = ConfigManager::build_auth_only_anti_sanction_config(
            &[
                "auth.riotgames.com".to_string(),
                "epicgames.com".to_string(),
            ],
            "10.202.10.10",
            None,
            2080,
            9090,
        );

        assert_eq!(cfg["route"]["final"], json!("direct"));
        let dns_rules = cfg["dns"]["rules"].as_array().unwrap();
        let auth_dns_rule = dns_rules
            .iter()
            .find(|r| r["server"] == json!("dns-anti-sanction"))
            .expect("must route auth_domains to anti-sanction DNS");
        assert!(auth_dns_rule["domain_suffix"]
            .as_array()
            .unwrap()
            .contains(&json!("auth.riotgames.com")));
        assert_eq!(cfg["dns"]["final"], json!("dns-direct"));
    }

    #[test]
    fn per_game_wireguard_options_apply_custom_mtu_and_full_tunnel_toggle() {
        let wg_outbound = json!({
            "type": "wireguard",
            "tag": "sentra-gaming-wg",
            "server": "162.159.192.1",
            "server_port": 2408,
            "local_address": ["172.16.0.2/32"],
            "private_key": "test-private-key",
            "peer_public_key": "test-peer-pub-key"
        });

        let split_cfg = ConfigManager::build_per_game_wireguard_config_with_options(
            wg_outbound.clone(),
            &["cs2.exe".to_string()],
            &["api.steampowered.com".to_string()],
            Some("10.202.10.10"),
            true,
            Some(1412),
            (2080, 9090),
        );
        assert_eq!(split_cfg["route"]["final"], json!("direct"));
        assert_eq!(split_cfg["outbounds"][0]["mtu"], json!(1412));
        #[cfg(not(target_os = "android"))]
        {
            let tun = split_cfg["inbounds"]
                .as_array()
                .unwrap()
                .iter()
                .find(|i| i["type"] == json!("tun"))
                .expect("tun inbound");
            assert_eq!(tun["mtu"], json!(1412));
        }

        let full_cfg = ConfigManager::build_per_game_wireguard_config_with_options(
            wg_outbound,
            &["cs2.exe".to_string()],
            &["api.steampowered.com".to_string()],
            Some("10.202.10.10"),
            false,
            Some(1360),
            (2080, 9090),
        );
        assert_eq!(full_cfg["route"]["final"], json!("sentra-gaming-wg"));
        assert_eq!(full_cfg["outbounds"][0]["mtu"], json!(1360));
    }
}


