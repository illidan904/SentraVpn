use crate::local_proxy::LocalProxyService;
use crate::state::{AppState, ConnectionStatus};
use crate::sysproxy;
use crate::telemetry::TelemetryService;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tauri::{AppHandle, Emitter};
use tokio::sync::Mutex;
use tracing::{info, warn};

#[cfg(not(target_os = "android"))]
use crate::process_util::NoWindowCommandExt;
#[cfg(not(target_os = "android"))]
use std::process::Stdio;
#[cfg(not(target_os = "android"))]
use tauri::Manager;
#[cfg(not(target_os = "android"))]
use tokio::process::{Child, Command};

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct UnsyncedTraffic {
    pub token: String,
    pub device_id: String,
    pub mode: String,
    pub delta_upload_bytes: u64,
    pub delta_download_bytes: u64,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct UsageSyncResponse {
    #[serde(default)]
    pub ok: bool,
    #[serde(default)]
    pub used_bytes: u64,
    #[serde(default)]
    pub quota_bytes: u64,
    #[serde(default)]
    pub remaining_bytes: i64,
    #[serde(default)]
    pub quota_exceeded: bool,
    #[serde(default)]
    pub account_rev: Option<u64>,
}

pub fn generate_session_uuid() -> String {
    let mut bytes: [u8; 16] = rand::random();
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        bytes[0], bytes[1], bytes[2], bytes[3],
        bytes[4], bytes[5],
        bytes[6], bytes[7],
        bytes[8], bytes[9],
        bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15]
    )
}

pub fn normalize_connect_code(raw: &str) -> String {
    raw.chars()
        .filter_map(|c| match c {
            '0'..='9' => Some(c),
            '\u{06F0}'..='\u{06F9}' => char::from_u32('0' as u32 + (c as u32 - 0x06F0)),
            '\u{0660}'..='\u{0669}' => char::from_u32('0' as u32 + (c as u32 - 0x0660)),
            _ => None,
        })
        .collect()
}

pub fn is_valid_connect_code(code: &str) -> bool {
    let normalized = normalize_connect_code(code);
    normalized.len() == 8 && normalized.bytes().all(|b| b.is_ascii_digit())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsageSyncTracker {
    pub session_id: String,
    pub seq: u64,
    pub last_synced_bytes: u64,
}

impl UsageSyncTracker {
    pub fn new(session_id: String) -> Self {
        Self {
            session_id,
            seq: 0,
            last_synced_bytes: 0,
        }
    }

    pub fn prepare_sync(&mut self, current_session_bytes: u64) -> Option<(String, u64, u64)> {
        let delta = current_session_bytes.saturating_sub(self.last_synced_bytes);
        if delta == 0 {
            return None;
        }
        self.seq = self.seq.saturating_add(1);
        Some((self.session_id.clone(), self.seq, delta))
    }

    pub fn mark_ack(&mut self, current_session_bytes: u64) {
        if current_session_bytes > self.last_synced_bytes {
            self.last_synced_bytes = current_session_bytes;
        }
    }
}

/// Checks if `preferred` TCP port on `127.0.0.1` is free; if occupied by another process,
/// requests an ephemeral free port from the OS via `("127.0.0.1", 0)`, closes the probe socket,
/// and returns the available port number.
pub fn find_available_port(preferred: u16) -> u16 {
    if preferred > 0 {
        if let Ok(listener) = std::net::TcpListener::bind(("127.0.0.1", preferred)) {
            drop(listener);
            return preferred;
        }
    }
    if let Ok(listener) = std::net::TcpListener::bind(("127.0.0.1", 0)) {
        if let Ok(addr) = listener.local_addr() {
            let free_port = addr.port();
            drop(listener);
            return free_port;
        }
    }
    preferred
}

#[cfg(not(target_os = "android"))]
async fn wait_for_local_port_ready(port: u16, max_wait_ms: u64) -> bool {
    if port == 0 {
        return false;
    }
    let deadline = std::time::Instant::now() + std::time::Duration::from_millis(max_wait_ms);
    let addr = format!("127.0.0.1:{}", port);
    while std::time::Instant::now() < deadline {
        if let Ok(Ok(_stream)) = tokio::time::timeout(
            std::time::Duration::from_millis(120),
            tokio::net::TcpStream::connect(&addr),
        )
        .await
        {
            return true;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    false
}

pub struct VpnManager {
    #[cfg(not(target_os = "android"))]
    child_process: Arc<Mutex<Option<Child>>>,
    is_running: Arc<AtomicBool>,
    is_reconnecting: Arc<AtomicBool>,
    local_proxy: Arc<Mutex<Option<LocalProxyService>>>,
    usage_tracker: Arc<Mutex<Option<UsageSyncTracker>>>,
    active_singbox_config: Arc<Mutex<Option<Value>>>,
    active_session_mode: Arc<Mutex<String>>,
    active_session_server: Arc<Mutex<String>>,
    gaming_ladder: Arc<Mutex<crate::gaming_fallback::GamingFallbackLadder>>,
    volunteer_bridge: Arc<Mutex<Option<crate::bridge::BridgeRuntimeHandle>>>,
    peer_bridge: Arc<Mutex<Option<crate::bridge::BridgeRuntimeHandle>>>,
}

impl Drop for VpnManager {
    fn drop(&mut self) {
        let _ = sysproxy::disable_system_proxy();
    }
}

impl Default for VpnManager {
    fn default() -> Self {
        Self::new()
    }
}

impl VpnManager {
    pub fn new() -> Self {
        Self {
            #[cfg(not(target_os = "android"))]
            child_process: Arc::new(Mutex::new(None)),
            is_running: Arc::new(AtomicBool::new(false)),
            is_reconnecting: Arc::new(AtomicBool::new(false)),
            local_proxy: Arc::new(Mutex::new(None)),
            usage_tracker: Arc::new(Mutex::new(None)),
            active_singbox_config: Arc::new(Mutex::new(None)),
            active_session_mode: Arc::new(Mutex::new(String::new())),
            active_session_server: Arc::new(Mutex::new(String::new())),
            gaming_ladder: Arc::new(Mutex::new(
                crate::gaming_fallback::GamingFallbackLadder::default(),
            )),
            volunteer_bridge: Arc::new(Mutex::new(None)),
            peer_bridge: Arc::new(Mutex::new(None)),
        }
    }

    pub async fn get_gaming_fallback_snapshot(
        &self,
    ) -> crate::gaming_fallback::GamingFallbackSnapshot {
        self.gaming_ladder.lock().await.snapshot()
    }

    pub async fn set_gaming_fallback_tier_lock(
        &self,
        locked: Option<crate::gaming_fallback::GamingFallbackTier>,
    ) -> crate::gaming_fallback::GamingFallbackSnapshot {
        let mut ladder = self.gaming_ladder.lock().await;
        ladder.set_locked_tier(locked);
        ladder.snapshot()
    }

    /// Performs a clean soft-restart of the currently active sing-box session to flush
    /// stale QUIC / WireGuard / Hysteria2 / TUIC UDP sockets immediately.
    pub async fn soft_restart_active_session(
        &self,
        app_handle: AppHandle,
        app_state: AppState,
    ) -> Result<bool, String> {
        let existing_cfg = self.active_singbox_config.lock().await.clone();
        let Some(cfg) = existing_cfg else {
            return Ok(false);
        };
        let mode_label = {
            let m = self.active_session_mode.lock().await;
            if m.is_empty() {
                "gaming_wireguard".to_string()
            } else {
                m.clone()
            }
        };
        let server_label = {
            let s = self.active_session_server.lock().await;
            if s.is_empty() {
                "Sentra Gaming".to_string()
            } else {
                s.clone()
            }
        };

        self.start_custom_singbox_config_with_apps(
            app_handle,
            app_state,
            cfg,
            &mode_label,
            &server_label,
            Vec::new(),
        )
        .await?;
        Ok(true)
    }

    #[cfg(desktop)]
    async fn is_os_network_reachable() -> bool {
        for addr in ["1.1.1.1:443", "8.8.8.8:53"] {
            if let Ok(Ok(_)) = tokio::time::timeout(
                std::time::Duration::from_millis(1200),
                tokio::net::TcpStream::connect(addr),
            )
            .await
            {
                return true;
            }
        }
        false
    }

    #[cfg(desktop)]
    async fn probe_gaming_udp_health(proxy_port: u16, clash_port: u16) -> (bool, Option<u32>) {
        let started = std::time::Instant::now();
        let clash_ok = match reqwest::Client::builder()
            .timeout(std::time::Duration::from_millis(1500))
            .build()
        {
            Ok(client) => matches!(
                client
                    .get(format!("http://127.0.0.1:{}/version", clash_port))
                    .send()
                    .await,
                Ok(resp) if resp.status().is_success()
            ),
            Err(_) => false,
        };
        if !clash_ok {
            return (false, None);
        }

        let proxy_url = format!("http://127.0.0.1:{}", proxy_port);
        let Ok(proxy) = reqwest::Proxy::all(&proxy_url) else {
            return (false, None);
        };
        let Ok(client) = reqwest::Client::builder()
            .proxy(proxy)
            .timeout(std::time::Duration::from_millis(2200))
            .build()
        else {
            return (false, None);
        };
        if let Ok(resp) = client
            .get("https://cp.cloudflare.com/generate_204")
            .send()
            .await
        {
            let status = resp.status().as_u16();
            if status == 204 || (200..400).contains(&status) {
                let elapsed = started.elapsed().as_millis().min(u32::MAX as u128) as u32;
                return (true, Some(elapsed));
            }
        }
        (false, None)
    }

    /// Spawns a lightweight 8-second stale-UDP / QUIC watchdog for active gaming sessions
    /// (`gaming_wireguard`, `hysteria2`, `tuic`, `warp`). On 2 consecutive misses while OS
    /// network is up: first performs a soft-restart to flush stale UDP sockets; if the same
    /// tier fails again within 45s, escalates one rung down `GamingFallbackLadder` and emits
    /// the `gaming-fallback-transition` Tauri event.
    #[cfg(desktop)]
    pub fn spawn_gaming_stale_udp_watchdog(
        self: Arc<Self>,
        app_handle: AppHandle,
        app_state: AppState,
    ) {
        tauri::async_runtime::spawn(async move {
            let mut tracker = crate::gaming_fallback::StaleUdpWatchdogTracker::default();
            let mut interval = tokio::time::interval(std::time::Duration::from_secs(
                crate::gaming_fallback::STALE_UDP_PROBE_INTERVAL_SECS,
            ));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

            loop {
                interval.tick().await;

                let (is_connected, proxy_port, clash_port) = {
                    let s = app_state.lock().await;
                    (
                        matches!(s.status, ConnectionStatus::Connected),
                        s.active_proxy_port,
                        s.active_clash_port,
                    )
                };
                if !is_connected {
                    tracker.reset();
                    continue;
                }

                let active_mode = self.active_session_mode.lock().await.clone();
                if !crate::gaming_fallback::is_udp_gaming_mode(&active_mode) {
                    tracker.reset();
                    continue;
                }

                let (probe_ok, latency_ms) =
                    Self::probe_gaming_udp_health(proxy_port, clash_port).await;
                if !probe_ok && !Self::is_os_network_reachable().await {
                    // Underlying OS network is down — wait for network recovery instead of thrashing tiers.
                    continue;
                }

                let now_secs = crate::gaming_fallback::now_unix_secs();
                let action = {
                    let mut ladder = self.gaming_ladder.lock().await;
                    tracker.record_probe(probe_ok, now_secs, &mut ladder, latency_ms)
                };

                match action {
                    crate::gaming_fallback::StaleUdpWatchdogAction::Healthy
                    | crate::gaming_fallback::StaleUdpWatchdogAction::WarningFirstMiss { .. }
                    | crate::gaming_fallback::StaleUdpWatchdogAction::HoldAtMaxTier { .. } => {}
                    crate::gaming_fallback::StaleUdpWatchdogAction::SoftRestartSession { tier } => {
                        warn!(
                            "[GamingWatchdog] 2 consecutive stale-UDP probes failed on {:?}; soft-restarting gaming core...",
                            tier
                        );
                        {
                            let mut s = app_state.lock().await;
                            s.logs.push(format!(
                                "[WARN] [GamingWatchdog] Stale UDP detected on {:?}; performing soft-restart.",
                                tier
                            ));
                        }
                        let _ = self
                            .soft_restart_active_session(app_handle.clone(), app_state.clone())
                            .await;
                    }
                    crate::gaming_fallback::StaleUdpWatchdogAction::EscalateTier(event) => {
                        warn!(
                            "[GamingWatchdog] Escalating gaming fallback ladder: {:?} -> {:?} ({})",
                            event.from_tier, event.to_tier, event.reason
                        );
                        {
                            let mut s = app_state.lock().await;
                            s.logs.push(format!(
                                "[INFO] [GamingFallback] {} ({:?} -> {:?})",
                                event.message_fa, event.from_tier, event.to_tier
                            ));
                        }
                        let _ = app_handle.emit("gaming-fallback-transition", &event);

                        if event.to_tier == crate::gaming_fallback::GamingFallbackTier::TcpRealityRescue {
                            *self.active_session_mode.lock().await =
                                "gaming_tcp_rescue".to_string();
                            let _ = self
                                .stop_vpn(app_handle.clone(), app_state.clone())
                                .await;
                            let _ = self
                                .start_vpn(app_handle.clone(), app_state.clone())
                                .await;
                        } else {
                            let _ = self
                                .soft_restart_active_session(app_handle.clone(), app_state.clone())
                                .await;
                        }
                    }
                }
            }
        });
    }

    pub async fn start_volunteer_bridge(
        &self,
        target_host: &str,
        target_port: u16,
        allowlist: &[crate::bridge::AllowedRelayTarget],
        daily_cap_gb: u8,
        max_mbps: u8,
    ) -> Result<crate::bridge::VolunteerBridgeStats, String> {
        if let Some(prev) = self.volunteer_bridge.lock().await.take() {
            prev.stop();
        }
        let handle = crate::bridge::start_volunteer_bridge_service(
            target_host,
            target_port,
            allowlist,
            daily_cap_gb,
            max_mbps,
        )
        .await?;

        let stats = crate::bridge::VolunteerBridgeStats {
            enabled: true,
            is_paused_quota: false,
            active_peers: 0,
            bytes_relayed_today: 0,
            daily_cap_gb: handle.daily_cap_gb,
            max_mbps: handle.max_mbps,
            target_host: handle
                .target
                .as_ref()
                .map(|t| t.host.clone())
                .unwrap_or_default(),
            target_port: handle.target.as_ref().map(|t| t.port).unwrap_or(0),
            ws_port: handle.ws_port,
            ws_token: handle.ws_token.clone(),
        };
        *self.volunteer_bridge.lock().await = Some(handle);
        Ok(stats)
    }

    pub async fn stop_volunteer_bridge(&self) {
        if let Some(prev) = self.volunteer_bridge.lock().await.take() {
            prev.stop();
        }
    }

    pub async fn get_volunteer_bridge_stats(&self) -> crate::bridge::VolunteerBridgeStats {
        let guard = self.volunteer_bridge.lock().await;
        let Some(ref handle) = *guard else {
            return crate::bridge::VolunteerBridgeStats::default();
        };
        let (enabled, paused, peers, relayed) = if let Some(ref q) = handle.quota {
            (
                q.enabled.load(Ordering::Relaxed),
                q.paused_quota.load(Ordering::Relaxed),
                q.active_peers.load(Ordering::Relaxed),
                q.bytes_relayed_today.load(Ordering::Relaxed),
            )
        } else {
            (false, false, 0, 0)
        };
        crate::bridge::VolunteerBridgeStats {
            enabled,
            is_paused_quota: paused,
            active_peers: peers,
            bytes_relayed_today: relayed,
            daily_cap_gb: handle.daily_cap_gb,
            max_mbps: handle.max_mbps,
            target_host: handle
                .target
                .as_ref()
                .map(|t| t.host.clone())
                .unwrap_or_default(),
            target_port: handle.target.as_ref().map(|t| t.port).unwrap_or(0),
            ws_port: handle.ws_port,
            ws_token: handle.ws_token.clone(),
        }
    }

    pub async fn start_peer_webrtc_forwarder(&self) -> Result<(u16, u16, String), String> {
        if let Some(prev) = self.peer_bridge.lock().await.take() {
            prev.stop();
        }
        let handle = crate::bridge::start_peer_webrtc_forwarder().await?;
        let info = (handle.local_socks_port, handle.ws_port, handle.ws_token.clone());
        *self.peer_bridge.lock().await = Some(handle);
        Ok(info)
    }

    pub async fn query_lan_peers_count(&self, app_state: &AppState) -> u32 {
        let clash_port = {
            let s = app_state.lock().await;
            s.active_clash_port
        };
        if clash_port == 0 {
            return 0;
        }
        let Ok(client) = reqwest::Client::builder()
            .no_proxy()
            .timeout(std::time::Duration::from_millis(800))
            .build()
        else {
            return 0;
        };
        let url = format!("http://127.0.0.1:{}/connections", clash_port);
        let Ok(resp) = client.get(&url).send().await else {
            return 0;
        };
        let Ok(val) = resp.json::<Value>().await else {
            return 0;
        };
        let Some(conns) = val.get("connections").and_then(|c| c.as_array()) else {
            return 0;
        };
        let mut unique_ips = std::collections::HashSet::new();
        for c in conns {
            let meta = c.get("metadata");
            let inbound = meta
                .and_then(|m| m.get("inboundTag").or_else(|| m.get("inboundName")))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let src_ip = meta
                .and_then(|m| m.get("sourceIP"))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            if inbound.contains("lan-share-in")
                || (!src_ip.is_empty() && src_ip != "127.0.0.1" && src_ip != "::1")
            {
                let key = if src_ip.is_empty() {
                    c.get("id").and_then(|v| v.as_str()).unwrap_or("").to_string()
                } else {
                    src_ip.to_string()
                };
                if !key.is_empty() {
                    unique_ips.insert(key);
                }
            }
        }
        unique_ips.len() as u32
    }

    /// Launches or reloads a custom/offline/LAN/WebRTC sing-box configuration cleanly
    /// on Desktop or Android without requiring control-plane `/api/v1/client/config`.
    pub async fn start_custom_singbox_config(
        &self,
        app_handle: AppHandle,
        app_state: AppState,
        base_cfg: Value,
        mode_label: &str,
        server_label: &str,
    ) -> Result<(), String> {
        self.start_custom_singbox_config_with_apps(
            app_handle,
            app_state,
            base_cfg,
            mode_label,
            server_label,
            Vec::new(),
        )
        .await
    }

    pub async fn start_custom_singbox_config_with_apps(
        &self,
        app_handle: AppHandle,
        app_state: AppState,
        mut base_cfg: Value,
        mode_label: &str,
        server_label: &str,
        allowed_packages: Vec<String>,
    ) -> Result<(), String> {
        if self.is_running.load(Ordering::SeqCst) {
            self.is_running.store(false, Ordering::SeqCst);
            #[cfg(target_os = "android")]
            {
                use tauri_plugin_sentra_vpn::SentraVpnPluginExt;
                let _ = app_handle.sentra_vpn().disconnect();
                tokio::time::sleep(std::time::Duration::from_millis(250)).await;
            }
            #[cfg(not(target_os = "android"))]
            {
                self.cleanup_network_and_core().await;
            }
        }

        self.is_running.store(true, Ordering::SeqCst);

        let active_proxy_port = if cfg!(target_os = "android") {
            20808
        } else {
            find_available_port(2080)
        };
        let active_clash_port = if cfg!(target_os = "android") {
            9090
        } else {
            let cand = find_available_port(9090);
            if cand == active_proxy_port {
                find_available_port(0)
            } else {
                cand
            }
        };

        let (routing_mode, split, auto_reconnect, relay_mode, imported_relays, lan_share_opt) = {
            let mut s = app_state.lock().await;
            s.user_wants_connected = true;
            s.active_proxy_port = active_proxy_port;
            s.active_clash_port = active_clash_port;
            s.local_http_port = active_proxy_port;
            s.status = ConnectionStatus::Connecting;
            s.metrics = crate::state::TelemetryMetrics::default();
            (
                s.routing_mode.clone(),
                s.split_tunneling,
                s.auto_reconnect,
                s.relay_mode,
                s.imported_bridge_relays.clone(),
                s.lan_share.clone(),
            )
        };

        if relay_mode
            && !imported_relays.is_empty()
            && mode_label != "lan_bridge"
            && mode_label != "webrtc_peer"
        {
            crate::config_manager::ConfigManager::apply_domestic_relay_chain(
                &mut base_cfg,
                &imported_relays,
            );
        }

        crate::config_manager::ConfigManager::normalize_routing_and_dns(
            &mut base_cfg,
            &routing_mode,
            active_proxy_port,
            active_clash_port,
            cfg!(target_os = "windows"),
        );
        crate::config_manager::ConfigManager::apply_dedicated_game_routing(&mut base_cfg, true);

        if let Some(ref lan) = lan_share_opt {
            if lan.enabled {
                crate::config_manager::ConfigManager::inject_lan_share_inbound(&mut base_cfg, lan);
            }
        }

        #[cfg(target_os = "windows")]
        if crate::config_manager::ConfigManager::has_tun_inbound(&base_cfg) {
            let _ = crate::config_manager::ConfigManager::apply_unique_tun_interface_name(
                &mut base_cfg,
            );
        }

        *self.active_singbox_config.lock().await = Some(base_cfg.clone());
        *self.active_session_mode.lock().await = mode_label.to_string();
        *self.active_session_server.lock().await = server_label.to_string();
        {
            let mut ladder = self.gaming_ladder.lock().await;
            ladder.reset_for_session(
                crate::gaming_fallback::GamingFallbackTier::from_mode_label(mode_label),
            );
        }
        TelemetryService::emit_status_change(&app_handle, "Connecting", mode_label, None);

        #[cfg(target_os = "android")]
        {
            use tauri_plugin_sentra_vpn::SentraVpnPluginExt;
            let mut android_cfg = base_cfg.clone();
            crate::config_manager::ConfigManager::strip_android_netlink_fields(&mut android_cfg);
            let config_str = serde_json::to_string(&android_cfg).unwrap_or_default();
            let custom_mtu_opt = {
                let s = app_state.lock().await;
                s.custom_mtu
            };
            let tun_mtu = if mode_label.starts_with("gaming") {
                custom_mtu_opt
                    .map(|m| m.clamp(1280, 1420) as i32)
                    .unwrap_or(1280)
            } else {
                1500
            };
            match app_handle.sentra_vpn().connect_with_runtime_params_and_apps(
                config_str,
                split,
                mode_label.to_string(),
                server_label.to_string(),
                auto_reconnect,
                active_proxy_port,
                tun_mtu,
                "warn".to_string(),
                active_clash_port,
                allowed_packages,
            ) {
                Ok(_) => {
                    let mut s = app_state.lock().await;
                    s.status = ConnectionStatus::Connected;
                    s.connected_since = Some(Utc::now());
                    s.logs.push(format!(
                        "[INFO] [Bridge] Android VpnService active ({}).",
                        server_label
                    ));
                    TelemetryService::emit_status_change(&app_handle, "Connected", mode_label, None);
                    return Ok(());
                }
                Err(e) => {
                    self.is_running.store(false, Ordering::SeqCst);
                    let mut s = app_state.lock().await;
                    s.status = ConnectionStatus::Disconnected;
                    s.logs.push(format!("[ERROR] [Bridge] {}", e));
                    TelemetryService::emit_status_change(&app_handle, "Disconnected", mode_label, Some(&e));
                    return Err(e);
                }
            }
        }

        #[cfg(not(target_os = "android"))]
        {
            let _ = allowed_packages;
            let _ = (split, auto_reconnect, server_label);
            let app_dir = crate::auth::AuthManager::app_data_dir();
            let _ = fs::create_dir_all(&app_dir);
            let candidate_path = crate::config_manager::ConfigManager::candidate_path(&app_dir);
            crate::config_manager::ConfigManager::stage_candidate_config(&app_dir, &base_cfg)
                .map_err(|e| {
                    self.is_running.store(false, Ordering::SeqCst);
                    format!("خطا در ذخیره پیکربندی: {}", e)
                })?;

            let Some(bin_path) = Self::locate_singbox_binary(Some(&app_handle)) else {
                self.is_running.store(false, Ordering::SeqCst);
                let mut s = app_state.lock().await;
                s.status = ConnectionStatus::Disconnected;
                return Err("هسته sing-box یافت نشد.".to_string());
            };

            if let Err(errs) = crate::config_manager::ConfigManager::validate_pre_connection_config(&base_cfg, false) {
                self.is_running.store(false, Ordering::SeqCst);
                let mut s = app_state.lock().await;
                s.status = ConnectionStatus::Disconnected;
                return Err(format!("Pre-connection check failed: {}", errs.join("; ")));
            }
            if let Err(check_err) = crate::config_manager::ConfigManager::run_singbox_check(&bin_path, &candidate_path) {
                self.is_running.store(false, Ordering::SeqCst);
                let mut s = app_state.lock().await;
                s.status = ConnectionStatus::Disconnected;
                return Err(check_err);
            }

            let has_tun = crate::config_manager::ConfigManager::has_tun_inbound(&base_cfg);
            let tun_error_flag = Arc::new(AtomicBool::new(false));
            let mut switched_sysproxy = false;

            let mut child = Self::spawn_singbox_process(&bin_path, &candidate_path).map_err(|e| {
                self.is_running.store(false, Ordering::SeqCst);
                format!("خطا در اجرای sing-box: {}", e)
            })?;
            let recent_stderr = Arc::new(tokio::sync::Mutex::new(Vec::new()));
            TelemetryService::spawn_process_log_streamer_with_diagnostics(
                &mut child,
                app_handle.clone(),
                Arc::clone(&self.is_running),
                Some(Arc::clone(&tun_error_flag)),
                Some(app_state.clone()),
                Some(Arc::clone(&recent_stderr)),
            );

            let mut early_tun_failed = false;
            if has_tun {
                for _ in 0..8 {
                    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                    if let Ok(Some(_)) = child.try_wait() {
                        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                        if tun_error_flag.load(Ordering::SeqCst) || cfg!(target_os = "windows") {
                            early_tun_failed = true;
                        }
                        break;
                    }
                }
            }

            if early_tun_failed {
                let fb_child = Self::try_spawn_sysproxy_fallback(
                    &bin_path,
                    &app_dir,
                    &base_cfg,
                    active_proxy_port,
                    active_clash_port,
                    &app_handle,
                    &app_state,
                    &self.is_running,
                )
                .await?;
                switched_sysproxy = true;
                *self.child_process.lock().await = Some(fb_child);
                let mut s = app_state.lock().await;
                s.routing_mode = "system_proxy".to_string();
            } else {
                if let Err(verify_err) = Self::verify_desktop_singbox_proxy_ready(
                    &mut child,
                    active_proxy_port,
                    &recent_stderr,
                    &app_state,
                    &app_handle,
                )
                .await
                {
                    let _ = child.kill().await;
                    let _ = child.wait().await;
                    self.is_running.store(false, Ordering::SeqCst);
                    let _ = sysproxy::disable_system_proxy();
                    {
                        let mut s = app_state.lock().await;
                        s.status = ConnectionStatus::Disconnected;
                        s.logs.push(format!("[ERROR] [Verify] {}", verify_err));
                    }
                    TelemetryService::emit_status_change(
                        &app_handle,
                        "Disconnected",
                        mode_label,
                        Some(&verify_err),
                    );
                    return Err(verify_err);
                }
                *self.child_process.lock().await = Some(child);
            }

            let mode_norm = routing_mode.trim().to_ascii_lowercase();
            let wants_sysproxy = switched_sysproxy || mode_norm == "system_proxy" || mode_norm == "system proxy";
            let proxy_addr = format!("127.0.0.1:{}", active_proxy_port);
            if wants_sysproxy && !switched_sysproxy {
                if let Err(e) = sysproxy::enable_system_proxy(&proxy_addr) {
                    let mut s = app_state.lock().await;
                    s.logs.push(format!("[WARN] [SystemProxy] {}", e));
                }
            } else if !wants_sysproxy {
                let _ = sysproxy::disable_system_proxy();
            }

            {
                let mut s = app_state.lock().await;
                s.status = ConnectionStatus::Connected;
                s.connected_since = Some(Utc::now());
                s.logs.push(format!("[INFO] [Bridge] Tunnel connected via {}.", server_label));
            }
            TelemetryService::emit_status_change(&app_handle, "Connected", mode_label, None);
            Ok(())
        }
    }

    pub async fn reload_active_tunnel_with_lan_share(
        &self,
        app_handle: AppHandle,
        app_state: AppState,
    ) -> Result<(), String> {
        let existing_cfg = {
            let guard = self.active_singbox_config.lock().await;
            guard.clone()
        }
        .ok_or_else(|| "پیکربندی فعال برای بازنشانی اشتراک محلی در دسترس نیست.".to_string())?;

        self.start_custom_singbox_config(
            app_handle,
            app_state,
            existing_cfg,
            "lan_share_reload",
            "LAN Share Reload",
        )
        .await
    }

    #[cfg(not(target_os = "android"))]
    fn spawn_singbox_process(bin_path: &std::path::Path, cfg_path: &std::path::Path) -> std::io::Result<Child> {
        let mut command = Command::new(bin_path);
        command
            .arg("run")
            .arg("-c")
            .arg(cfg_path)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .hide_console_window();
        command.spawn()
    }

    /// Best-effort silent cleanup of sing-box core processes (including zombies) and Windows
    /// system/WinHTTP proxy settings. Never throws or flashes console windows.
    pub async fn cleanup_network_and_core(&self) {
        #[cfg(not(target_os = "android"))]
        {
            let mut child_lock = self.child_process.lock().await;
            if let Some(mut child) = child_lock.take() {
                let _ = child.kill().await;
                let _ = child.wait().await;
            }
            drop(child_lock);

            if let Some(mut srv) = self.local_proxy.lock().await.take() {
                srv.stop();
            }

            #[cfg(target_os = "windows")]
            {
                let _ = std::process::Command::new("taskkill")
                    .args(["/F", "/IM", "sing-box.exe", "/T"])
                    .hide_console_window()
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
            }

            let _ = sysproxy::disable_system_proxy();
        }
    }

    #[cfg(not(target_os = "android"))]
    async fn verify_desktop_singbox_proxy_ready(
        child: &mut Child,
        active_proxy_port: u16,
        recent_stderr: &Arc<tokio::sync::Mutex<Vec<String>>>,
        app_state: &AppState,
        app_handle: &AppHandle,
    ) -> Result<u64, String> {
        let format_stderr_suffix = |lines: &[String]| -> String {
            let tail: Vec<&str> = lines
                .iter()
                .rev()
                .take(5)
                .rev()
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
                .collect();
            if tail.is_empty() {
                String::new()
            } else {
                format!(" | sing-box stderr: {}", tail.join(" ; "))
            }
        };

        // 1. Wait up to 3s for local mixed inbound port while ensuring sing-box stays alive
        let mut port_open = false;
        let deadline = std::time::Instant::now() + std::time::Duration::from_millis(3000);
        let addr = format!("127.0.0.1:{}", active_proxy_port);
        while std::time::Instant::now() < deadline {
            if let Ok(Some(status)) = child.try_wait() {
                tokio::time::sleep(std::time::Duration::from_millis(80)).await;
                let lines = recent_stderr.lock().await.clone();
                return Err(format!(
                    "sing-box exited with code {}{}",
                    status,
                    format_stderr_suffix(&lines)
                ));
            }
            if tokio::net::TcpStream::connect(&addr).await.is_ok() {
                port_open = true;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }

        if !port_open {
            if let Ok(Some(status)) = child.try_wait() {
                tokio::time::sleep(std::time::Duration::from_millis(80)).await;
                let lines = recent_stderr.lock().await.clone();
                return Err(format!(
                    "sing-box exited with code {}{}",
                    status,
                    format_stderr_suffix(&lines)
                ));
            }
            let lines = recent_stderr.lock().await.clone();
            return Err(format!(
                "proxy port 127.0.0.1:{} refused / failed to bind within 3s{}",
                active_proxy_port,
                format_stderr_suffix(&lines)
            ));
        }

        // 2. Real end-to-end HTTP check THROUGH http://127.0.0.1:<port> (up to 2 attempts so
        // initial urltest racing across top-15 nodes has time to pick a live node).
        let mut last_err = String::new();
        for attempt in 1..=2u8 {
            if let Ok(Some(status)) = child.try_wait() {
                tokio::time::sleep(std::time::Duration::from_millis(80)).await;
                let lines = recent_stderr.lock().await.clone();
                return Err(format!(
                    "sing-box exited with code {} before proxy check{}",
                    status,
                    format_stderr_suffix(&lines)
                ));
            }

            match crate::hiddify_parity::verify_http_proxy_connectivity(active_proxy_port, 6).await {
                Ok(latency_ms) => {
                    let ok_msg = format!(
                        "[INFO] [Verify] Real proxy connectivity verified via 127.0.0.1:{} (gstatic generate_204 -> 204 in {}ms, attempt {}).",
                        active_proxy_port, latency_ms, attempt
                    );
                    {
                        let mut s = app_state.lock().await;
                        s.logs.push(ok_msg.clone());
                    }
                    TelemetryService::emit_log(app_handle, "INFO", &ok_msg);
                    return Ok(latency_ms);
                }
                Err(e) => {
                    last_err = e;
                    if attempt == 1 {
                        tokio::time::sleep(std::time::Duration::from_millis(400)).await;
                    }
                }
            }
        }

        if let Ok(Some(status)) = child.try_wait() {
            tokio::time::sleep(std::time::Duration::from_millis(80)).await;
            let lines = recent_stderr.lock().await.clone();
            return Err(format!(
                "sing-box exited with code {} during proxy verification{}",
                status,
                format_stderr_suffix(&lines)
            ));
        }

        let lines = recent_stderr.lock().await.clone();
        Err(format!("{}{}", last_err, format_stderr_suffix(&lines)))
    }

    #[cfg(not(target_os = "android"))]
    #[allow(clippy::too_many_arguments)]
    async fn try_spawn_sysproxy_fallback(
        bin_path: &std::path::Path,
        app_dir: &std::path::Path,
        base_sb_cfg: &Value,
        active_proxy_port: u16,
        active_clash_port: u16,
        app_handle: &AppHandle,
        app_state: &AppState,
        running_arc: &Arc<AtomicBool>,
    ) -> Result<Child, String> {
        let fallback_cfg =
            crate::config_manager::ConfigManager::convert_config_to_system_proxy_fallback(
                base_sb_cfg,
                active_proxy_port,
                active_clash_port,
            );
        let fallback_path = crate::config_manager::ConfigManager::fallback_sysproxy_path(app_dir);
        crate::config_manager::ConfigManager::save_config(&fallback_cfg, &fallback_path)
            .map_err(|e| format!("خطا در ذخیره کانفیگ پشتیبان System Proxy: {}", e))?;
        if let Err(check_err) =
            crate::config_manager::ConfigManager::run_singbox_check(bin_path, &fallback_path)
        {
            let mut s = app_state.lock().await;
            s.logs.push(format!("[ERROR] [PreFlight] {}", check_err));
            return Err(check_err);
        }

        let mut child = Self::spawn_singbox_process(bin_path, &fallback_path)
            .map_err(|e| format!("خطا در اجرای sing-box در حالت System Proxy: {}", e))?;
        let recent_stderr = Arc::new(tokio::sync::Mutex::new(Vec::new()));
        TelemetryService::spawn_process_log_streamer_with_diagnostics(
            &mut child,
            app_handle.clone(),
            Arc::clone(running_arc),
            None,
            Some(app_state.clone()),
            Some(Arc::clone(&recent_stderr)),
        );
        if let Err(verify_err) = Self::verify_desktop_singbox_proxy_ready(
            &mut child,
            active_proxy_port,
            &recent_stderr,
            app_state,
            app_handle,
        )
        .await
        {
            let _ = child.kill().await;
            let _ = child.wait().await;
            let _ = sysproxy::disable_system_proxy();
            return Err(verify_err);
        }
        let proxy_addr = format!("127.0.0.1:{}", active_proxy_port);
        sysproxy::enable_system_proxy(&proxy_addr)?;
        Ok(child)
    }

    /// Return path to local crash-safe unsynced traffic persistence file
    pub fn unsynced_traffic_file() -> PathBuf {
        crate::auth::AuthManager::app_data_dir().join("unsynced_traffic.json")
    }

    /// Send pending unsynced traffic from previous abnormal termination (Crash-Safe Sync)
    pub async fn sync_pending_traffic() {
        let path = Self::unsynced_traffic_file();
        if !path.exists() {
            return;
        }

        if let Ok(content) = fs::read_to_string(&path) {
            if let Ok(unsynced) = serde_json::from_str::<UnsyncedTraffic>(&content) {
                if unsynced.delta_upload_bytes > 0 || unsynced.delta_download_bytes > 0 {
                    info!(
                        "Crash-safe recovery: Syncing {} bytes up, {} bytes down to server...",
                        unsynced.delta_upload_bytes, unsynced.delta_download_bytes
                    );
                    let client = match crate::api_endpoint_resolver::ApiEndpointResolver::build_control_plane_client(3, 4) {
                        Ok(c) => c,
                        Err(_) => return,
                    };

                    for base_url in crate::auth::get_backend_urls() {
                        let url = format!("{}/api/v1/client/heartbeat", base_url);
                        let res = client
                            .post(&url)
                            .header("X-Subscription-Token", &unsynced.token)
                            .json(&json!({
                                "device_id": unsynced.device_id,
                                "mode": unsynced.mode,
                                "delta_upload_bytes": unsynced.delta_upload_bytes,
                                "delta_download_bytes": unsynced.delta_download_bytes
                            }))
                            .send()
                            .await;

                        if let Ok(resp) = res {
                            if resp.status().is_success() {
                                info!("Crash-safe traffic sync successfully acknowledged by backend.");
                                let _ = fs::remove_file(&path);
                                break;
                            }
                        }
                    }
                } else {
                    let _ = fs::remove_file(&path);
                }
            }
        }
    }

    /// Locate OpenVPN binary on the system (Sidecar path, environment, or system PATH) - Desktop Only
    #[cfg(not(target_os = "android"))]
    pub fn locate_openvpn_binary(app_handle: Option<&AppHandle>) -> Option<PathBuf> {
        if let Ok(p) = std::env::var("OPENVPN_BINARY_PATH") {
            let path = PathBuf::from(p);
            if path.exists() {
                return Some(path);
            }
        }

        if let Some(_app) = app_handle {
            let candidate = PathBuf::from("binaries").join(format!("openvpn-{}", std::env::consts::ARCH));
            if candidate.exists() {
                return Some(candidate);
            }
            let candidate_exe = PathBuf::from("binaries").join("openvpn.exe");
            if candidate_exe.exists() {
                return Some(candidate_exe);
            }
        }

        let candidates = [
            "openvpn.exe",
            "openvpn",
            "C:\\Program Files\\OpenVPN\\bin\\openvpn.exe",
            "C:\\Program Files (x86)\\OpenVPN\\bin\\openvpn.exe",
        ];
        for name in &candidates {
            let path = PathBuf::from(name);
            if path.exists() {
                return Some(path);
            }
            if let Ok(output) = std::process::Command::new("where.exe")
                .arg(name)
                .hide_console_window()
                .output()
            {
                if output.status.success() {
                    let stdout = String::from_utf8_lossy(&output.stdout);
                    if let Some(first_line) = stdout.lines().next() {
                        let p = PathBuf::from(first_line.trim());
                        if p.exists() {
                            return Some(p);
                        }
                    }
                }
            }
        }

        None
    }

    /// Locate sing-box binary on Windows/Desktop (env var, exe directory for NSIS & Portable, resource dir, or PATH)
    #[cfg(not(target_os = "android"))]
    pub fn locate_singbox_binary(app_handle: Option<&AppHandle>) -> Option<PathBuf> {
        // 1. Check SING_BOX_PATH env var
        if let Ok(p) = std::env::var("SING_BOX_PATH") {
            let path = PathBuf::from(p);
            if path.exists() {
                return Some(path);
            }
        }

        // 2. Check next to the running executable (Tauri NSIS Setup & Windows Portable ZIP layout)
        if let Ok(exe_path) = std::env::current_exe() {
            if let Some(exe_dir) = exe_path.parent() {
                let exe_candidates = [
                    exe_dir.join("sing-box.exe"),
                    exe_dir.join("sing-box"),
                    exe_dir.join("sing-box-x86_64-pc-windows-msvc.exe"),
                    exe_dir.join("binaries").join("sing-box.exe"),
                    exe_dir.join("binaries").join("sing-box-x86_64-pc-windows-msvc.exe"),
                ];
                for candidate in exe_candidates {
                    if candidate.exists() {
                        return Some(candidate);
                    }
                }
            }
        }

        // 3. Check Tauri bundled resource directory
        if let Some(app) = app_handle {
            if let Ok(res_dir) = app.path().resource_dir() {
                let res_candidates = [
                    res_dir.join("sing-box.exe"),
                    res_dir.join("sing-box"),
                    res_dir.join("binaries").join("sing-box.exe"),
                    res_dir.join("binaries").join("sing-box-x86_64-pc-windows-msvc.exe"),
                ];
                for candidate in res_candidates {
                    if candidate.exists() {
                        return Some(candidate);
                    }
                }
            }
        }

        // 4. Check relative binaries directory (dev environment)
        let dev_candidates = [
            PathBuf::from("binaries").join("sing-box-x86_64-pc-windows-msvc.exe"),
            PathBuf::from("binaries").join("sing-box.exe"),
            PathBuf::from("binaries").join(format!("sing-box-{}", std::env::consts::ARCH)),
        ];
        for candidate in dev_candidates {
            if candidate.exists() {
                return Some(candidate);
            }
        }

        // 5. Check system PATH via where.exe (Windows)
        let candidates = ["sing-box.exe", "sing-box"];
        for name in &candidates {
            if let Ok(output) = std::process::Command::new("where.exe")
                .arg(name)
                .hide_console_window()
                .output()
            {
                if output.status.success() {
                    let stdout = String::from_utf8_lossy(&output.stdout);
                    if let Some(first_line) = stdout.lines().next() {
                        let path = PathBuf::from(first_line.trim());
                        if path.exists() {
                            return Some(path);
                        }
                    }
                }
            }
        }

        None
    }

    /// Fetch live client config from backend API (Shared Desktop & Android) — zero mock fallback
    #[allow(clippy::too_many_arguments)]
    pub async fn fetch_or_compile_config(
        token: &str,
        connect_code: Option<&str>,
        selected_mode: &str,
        selected_protocol: &str,
        split_tunneling: bool,
        anti_dpi: &crate::state::AntiDpiSettings,
        selected_location: Option<&str>,
        dns_config: &crate::state::DnsConfig,
        use_warp: bool,
        selected_outbound_id: Option<&str>,
        personal_uri: Option<&str>,
        preferred_warp_endpoint: Option<&str>,
        gaming_node_id: Option<&str>,
    ) -> Result<Value, String> {
        let client = crate::api_endpoint_resolver::ApiEndpointResolver::build_control_plane_client(6, 12)
            .map_err(|e| format!("خطا در ساخت کلاینت HTTP: {}", e))?;

        let dev_id = crate::auth::AuthManager::get_or_create_device_id();
        let dev_name = crate::auth::AuthManager::get_device_name();

        let platform_name = if cfg!(target_os = "android") {
            "android"
        } else {
            "windows"
        };
        let app_version = env!("CARGO_PKG_VERSION");

        let normalized_connect_code = connect_code
            .map(normalize_connect_code)
            .filter(|c| c.len() == 8 && c.bytes().all(|b| b.is_ascii_digit()));

        let mut request_body = json!({
            "token": token,
            "device_id": dev_id,
            "device_name": dev_name,
            "os": platform_name,
            "platform": platform_name,
            "app_version": app_version,
            "mode": selected_mode,
            "protocol": selected_protocol,
            "use_warp": if selected_mode == "static_ip" || selected_mode == "gaming" { false } else { use_warp }
        });
        if let Some(ref code_8) = normalized_connect_code {
            request_body["connect_code"] = json!(code_8);
            request_body["code"] = json!(code_8);
        }
        if let Some(loc) = selected_location {
            if !loc.is_empty() && loc != "auto" {
                request_body["location_code"] = json!(loc);
            }
        }
        if let Some(ob_id) = selected_outbound_id {
            if !ob_id.trim().is_empty() {
                request_body["selected_outbound_id"] = json!(ob_id.trim());
            }
        }
        if let Some(uri) = personal_uri {
            if !uri.trim().is_empty() {
                request_body["personal_uri"] = json!(uri.trim());
            }
        }
        if let Some(warp_ep) = preferred_warp_endpoint {
            if !warp_ep.trim().is_empty() {
                request_body["preferred_warp_endpoint"] = json!(warp_ep.trim());
            }
        }
        if let Some(g_node) = gaming_node_id {
            if !g_node.trim().is_empty() {
                request_body["gaming_node_id"] = json!(g_node.trim());
            }
        }

        let cache_key = format!(
            "{}:{}:{}:{}",
            selected_mode,
            selected_location.unwrap_or("auto"),
            preferred_warp_endpoint.unwrap_or(""),
            gaming_node_id.unwrap_or("")
        );
        let cache_path =
            crate::auth::AuthManager::app_data_dir().join("last_healthy_singbox_cache.json");
        let cached_entry: Option<(Option<String>, Value)> = std::fs::read_to_string(&cache_path)
            .ok()
            .and_then(|raw| serde_json::from_str::<Value>(&raw).ok())
            .and_then(|json_val| {
                let stored_key = json_val.get("cache_key").and_then(|k| k.as_str())?;
                if stored_key != cache_key {
                    return None;
                }
                let etag = json_val
                    .get("etag")
                    .and_then(|e| e.as_str())
                    .map(|s| s.to_string());
                let payload = json_val.get("config")?.clone();
                Some((etag, payload))
            });
        let cached_etag = cached_entry.as_ref().and_then(|(e, _)| e.clone());

        let mut config_val_opt: Option<Value> = None;
        let mut last_status = None;
        let mut last_err_body = None;

        let initial_urls = crate::auth::get_backend_urls();
        let mut should_try_github_recovery = true;

        for (idx, base_url) in initial_urls.iter().enumerate() {
            let url = format!("{}/api/v1/client/config", base_url);
            let mut req_builder = client
                .post(&url)
                .header("X-Subscription-Token", token)
                .header("X-Device-Id", &dev_id)
                .header("X-Device-Name", &dev_name)
                .json(&request_body);
            if let Some(ref code_8) = normalized_connect_code {
                req_builder = req_builder.header("X-Connect-Code", code_8);
            }
            if let Some(ref etag) = cached_etag {
                req_builder = req_builder.header("If-None-Match", etag);
            }

            match req_builder.send().await {
                Ok(resp) if resp.status() == reqwest::StatusCode::NOT_MODIFIED => {
                    crate::auth::mark_backend_url_working(base_url);
                    should_try_github_recovery = false;
                    if let Some((_, ref cached_cfg)) = cached_entry {
                        config_val_opt = Some(cached_cfg.clone());
                        break;
                    }
                }
                Ok(resp) if resp.status().is_success() => {
                    crate::auth::mark_backend_url_working(base_url);
                    should_try_github_recovery = false;
                    let resp_etag = resp
                        .headers()
                        .get(reqwest::header::ETAG)
                        .and_then(|v| v.to_str().ok())
                        .map(|s| s.to_string());
                    let parsed = resp
                        .json::<Value>()
                        .await
                        .map_err(|e| format!("پاسخ پیکربندی سرور نامعتبر بود: {}", e))?;
                    let cache_doc = json!({
                        "cache_key": cache_key,
                        "etag": resp_etag,
                        "config": parsed,
                    });
                    if let Ok(serialized) = serde_json::to_string(&cache_doc) {
                        let _ = std::fs::write(&cache_path, serialized);
                    }
                    let _ = crate::config_manager::ConfigManager::save_last_valid_config(
                        &crate::auth::AuthManager::app_data_dir(),
                        &parsed,
                    );
                    config_val_opt = Some(parsed);
                    break;
                }
                Ok(resp)
                    if crate::api_endpoint_resolver::ApiEndpointResolver::should_failover_status(
                        resp.status(),
                    ) || resp.status().as_u16() == 404 =>
                {
                    last_status = Some(resp.status());
                    last_err_body = resp.text().await.ok();
                    warn!(
                        "Config endpoint {} returned {}; backing off before fallback...",
                        base_url,
                        last_status.map(|s| s.as_u16()).unwrap_or(0)
                    );
                    let backoff_ms = crate::api_endpoint_resolver::ApiEndpointResolver::compute_backoff_with_jitter_ms(idx);
                    tokio::time::sleep(std::time::Duration::from_millis(backoff_ms)).await;
                }
                Ok(resp) => {
                    should_try_github_recovery = false;
                    last_status = Some(resp.status());
                    last_err_body = resp.text().await.ok();
                    break;
                }
                Err(e) => {
                    warn!("Failed to reach config endpoint {} ({}). Switching to next fallback...", base_url, e);
                }
            }
        }

        if config_val_opt.is_none() && should_try_github_recovery {
            for base_url in crate::auth::discover_untried_fallback_urls(&initial_urls).await {
                let url = format!("{}/api/v1/client/config", base_url);
                let mut req_builder = client
                    .post(&url)
                    .header("X-Subscription-Token", token)
                    .header("X-Device-Id", &dev_id)
                    .header("X-Device-Name", &dev_name)
                    .header("X-App-Version", app_version)
                    .header("X-Sentra-Client", format!("SentraVPN/{}", env!("CARGO_PKG_VERSION")))
                    .json(&request_body);
                if let Some(ref code_8) = normalized_connect_code {
                    req_builder = req_builder.header("X-Connect-Code", code_8);
                }
                if let Some(ref etag) = cached_etag {
                    req_builder = req_builder.header("If-None-Match", etag);
                }

                match req_builder.send().await {
                    Ok(resp) if resp.status() == reqwest::StatusCode::NOT_MODIFIED => {
                        crate::auth::mark_backend_url_working(&base_url);
                        if let Some((_, ref cached_cfg)) = cached_entry {
                            config_val_opt = Some(cached_cfg.clone());
                            break;
                        }
                    }
                    Ok(resp) if resp.status().is_success() => {
                        crate::auth::mark_backend_url_working(&base_url);
                        let resp_etag = resp
                            .headers()
                            .get(reqwest::header::ETAG)
                            .and_then(|v| v.to_str().ok())
                            .map(|s| s.to_string());
                        let parsed = resp
                            .json::<Value>()
                            .await
                            .map_err(|e| format!("پاسخ پیکربندی سرور نامعتبر بود: {}", e))?;
                        let cache_doc = json!({
                            "cache_key": cache_key,
                            "etag": resp_etag,
                            "config": parsed,
                        });
                        if let Ok(serialized) = serde_json::to_string(&cache_doc) {
                            let _ = std::fs::write(&cache_path, serialized);
                        }
                        let _ = crate::config_manager::ConfigManager::save_last_valid_config(
                            &crate::auth::AuthManager::app_data_dir(),
                            &parsed,
                        );
                        config_val_opt = Some(parsed);
                        break;
                    }
                    Ok(resp) => {
                        last_status = Some(resp.status());
                        last_err_body = resp.text().await.ok();
                    }
                    Err(e) => {
                        warn!("Fallback config endpoint {} failed: {}", base_url, e);
                    }
                }
            }
        }

        let app_data_dir = crate::auth::AuthManager::app_data_dir();
        let last_valid_fallback = || {
            cached_entry
                .as_ref()
                .map(|(_, cfg)| cfg.clone())
                .or_else(|| crate::config_manager::ConfigManager::load_last_valid_config(&app_data_dir))
        };

        let mut config_val = match config_val_opt {
            Some(val) => val,
            None => {
                if let Some(status) = last_status {
                    let err_text = last_err_body.unwrap_or_default();
                    warn!("Backend rejected client config request (HTTP {}): {}", status, err_text);

                    if let Ok(err_json) = serde_json::from_str::<Value>(&err_text) {
                        let code = err_json.get("code").and_then(|c| c.as_str()).unwrap_or("");
                        if code == "MAX_DEVICES_REACHED" {
                            return Err("MAX_DEVICES_REACHED: سقف اتصال هم‌زمان ۳ دستگاه برای این اشتراک تکمیل شده است. لطفاً از بخش مدیریت دستگاه‌ها یکی از دستگاه‌های قبلی را حذف کنید.".to_string());
                        } else if code == "ACCOUNT_SUSPENDED" {
                            let msg = err_json
                                .get("message")
                                .and_then(|m| m.as_str())
                                .unwrap_or("حساب شما به دلیل الگوی مصرف ترافیک غیرعادی موقتاً متوقف شده است. لطفاً با پشتیبانی در ارتباط باشید.");
                            return Err(format!("ACCOUNT_SUSPENDED: {}", msg));
                        }
                        if let Some(msg) = err_json.get("message").or_else(|| err_json.get("error")).and_then(|m| m.as_str()) {
                            return Err(msg.to_string());
                        }
                    }

                    // Fall back to last_valid_config.json on transient 429 / 5xx server outage
                    if crate::api_endpoint_resolver::ApiEndpointResolver::should_failover_status(status) {
                        if let Some(cached_cfg) = last_valid_fallback() {
                            warn!("Using locally cached last_valid_config.json during server outage ({}).", status);
                            cached_cfg
                        } else {
                            return Err(format!("خطا در دریافت تنظیمات اتصال از سرور (HTTP {}).", status));
                        }
                    } else {
                        return Err(format!("خطا در دریافت تنظیمات اتصال از سرور (HTTP {}).", status));
                    }
                } else if let Some(cached_cfg) = last_valid_fallback() {
                    warn!("Backend unreachable; falling back to locally cached last_valid_config.json.");
                    cached_cfg
                } else {
                    return Err("امکان برقراری ارتباط با سرور مرکزی سنترا جهت دریافت پیکربندی اتصال وجود ندارد. اینترنت خود را بررسی کنید.".to_string());
                }
            }
        };

        // Apply client-side split-tunnel, DNS, clash_api & Anti-DPI adjustments to the embedded singbox_config object (or root if raw)
        let custom_dns_for_ovpn = if selected_mode != "static_ip"
            && !dns_config.selected_dns_address.is_empty()
            && dns_config.selected_dns_id != "auto"
        {
            Some(dns_config.selected_dns_address.clone())
        } else {
            None
        };

        {
            let target_sb = if config_val.get("singbox_config").is_some() {
                config_val.get_mut("singbox_config").unwrap()
            } else if config_val.get("config").is_some() {
                config_val.get_mut("config").unwrap()
            } else {
                &mut config_val
            };

            // Only override Sentra Select default if selected_mode matches an actual outbound tag
            if selected_mode != "Sentra Auto" {
                if let Some(outbounds_arr) = target_sb.get_mut("outbounds").and_then(|o| o.as_array_mut()) {
                    let has_matching_tag = outbounds_arr
                        .iter()
                        .any(|item| item.get("tag").and_then(|t| t.as_str()) == Some(selected_mode));
                    if has_matching_tag {
                        for item in outbounds_arr {
                            if item.get("tag").and_then(|t| t.as_str()) == Some("Sentra Select") {
                                item["default"] = json!(selected_mode);
                            }
                        }
                    }
                }
            }

            // Handle Split Tunneling (modern sing-box 1.14+ domain_suffix + domain_keyword, zero geosite/geoip)
            crate::config_manager::ConfigManager::apply_iran_split_tunneling(
                target_sb,
                split_tunneling,
            );
            // Ensure Hiddify-parity top-15 `urltest` (`tag: "auto"`, 3m, tolerance 150) alongside selected node
            crate::hiddify_parity::ensure_hiddify_auto_urltest_failover(
                target_sb,
                selected_mode,
                selected_location,
                selected_outbound_id,
            );

            // Strict Leak Protection for Static IP (sing-box 1.14+ typed DNS & reject rule action)
            if selected_mode == "static_ip" {
                info!("Enforcing Strict Leak Protection for Static IP (sing-box 1.14+: IPv6 rejected, Remote Global DoH).");
                if let Some(dns) = target_sb.get_mut("dns") {
                    dns["servers"] = json!([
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
                    ]);
                    dns["rules"] = json!([]);
                    dns["final"] = json!("dns-doh");
                    dns["strategy"] = json!("ipv4_only");
                    if let Some(obj) = dns.as_object_mut() {
                        obj.remove("independent_cache");
                        obj.remove("fakeip");
                    }
                }
                if let Some(rules) = target_sb
                    .get_mut("route")
                    .and_then(|r| r.get_mut("rules"))
                    .and_then(|r| r.as_array_mut())
                {
                    rules.insert(0, json!({
                        "ip_version": 6,
                        "action": "reject"
                    }));
                }
            } else if selected_mode == "gaming" {
                info!("Applying Ultra-Low-Latency Gaming optimizations (sing-box 1.14+: MTU 1280, Full-Cone NAT, Direct UDP DNS).");
                // 1. Optimize TUN inbound for gaming UDP streams (sing-box 1.14+ `address` array)
                if let Some(inbounds) = target_sb.get_mut("inbounds").and_then(|i| i.as_array_mut()) {
                    for ib in inbounds {
                        if ib.get("type").and_then(|t| t.as_str()) == Some("tun") {
                            ib["address"] = json!(["172.19.0.1/30"]);
                            ib["mtu"] = json!(1280);
                            ib["stack"] = json!("system");
                            ib["endpoint_independent_nat"] = json!(true);
                            ib["udp_timeout"] = json!("5m");
                            #[cfg(not(target_os = "android"))]
                            {
                                ib["strict_route"] = json!(true);
                            }
                            if let Some(obj) = ib.as_object_mut() {
                                obj.remove("inet4_address");
                                obj.remove("inet6_address");
                                obj.remove("sniff");
                                obj.remove("sniff_override_destination");
                                #[cfg(target_os = "android")]
                                {
                                    obj.remove("auto_route");
                                    obj.remove("strict_route");
                                    obj.remove("interface_name");
                                }
                            }
                        }
                    }
                }
                // 2. Tune urltest for tight 15ms jitter tolerance without mid-match flapping
                if let Some(outbounds) = target_sb.get_mut("outbounds").and_then(|o| o.as_array_mut()) {
                    for ob in outbounds {
                        if ob.get("type").and_then(|t| t.as_str()) == Some("urltest") {
                            ob["interval"] = json!("1m");
                            ob["tolerance"] = json!(15);
                        }
                    }
                }
                // 3. Direct IPv4 UDP DNS (sing-box 1.14+ typed servers)
                let gaming_dns_host = custom_dns_for_ovpn
                    .as_deref()
                    .filter(|addr| !addr.starts_with("http"))
                    .map(|addr| addr.trim_start_matches("udp://").split(':').next().unwrap_or("1.1.1.1").to_string())
                    .unwrap_or_else(|| "1.1.1.1".to_string());
                if let Some(dns) = target_sb.get_mut("dns") {
                    dns["servers"] = json!([
                        {
                            "type": "udp",
                            "tag": "dns-remote",
                            "server": gaming_dns_host,
                            "server_port": 53,
                            "detour": "Sentra Select"
                        },
                        {
                            "type": "udp",
                            "tag": "dns-remote-backup",
                            "server": "8.8.8.8",
                            "server_port": 53,
                            "detour": "Sentra Select"
                        },
                        {
                            "type": "local",
                            "tag": "dns-direct"
                        }
                    ]);
                    dns["final"] = json!("dns-remote");
                    dns["strategy"] = json!("ipv4_only");
                    if let Some(obj) = dns.as_object_mut() {
                        obj.remove("independent_cache");
                        obj.remove("fakeip");
                    }
                }
                // 4. Minimize log I/O overhead during gaming
                target_sb["log"] = json!({
                    "level": "warn",
                    "timestamp": true
                });
            } else if let Some(ref dns_addr) = custom_dns_for_ovpn {
                info!("Injecting customized DNS into sing-box 1.14+ profile: {}", dns_addr);
                if let Some(dns) = target_sb.get_mut("dns") {
                    if let Some(servers) = dns.get_mut("servers").and_then(|s| s.as_array_mut()) {
                        for s in servers {
                            let tag = s.get("tag").and_then(|t| t.as_str()).unwrap_or("");
                            if tag == "dns-remote" || tag == "dns-doh" {
                                if let Some(stripped) = dns_addr.strip_prefix("https://") {
                                    let host = stripped.split('/').next().unwrap_or("1.1.1.1");
                                    s["type"] = json!("https");
                                    s["server"] = json!(host);
                                    s["server_port"] = json!(443);
                                    s["path"] = json!("/dns-query");
                                } else {
                                    let host = dns_addr.trim_start_matches("udp://").split(':').next().unwrap_or("1.1.1.1");
                                    s["type"] = json!("udp");
                                    s["server"] = json!(host);
                                    s["server_port"] = json!(53);
                                }
                                if let Some(obj) = s.as_object_mut() {
                                    obj.remove("address");
                                }
                            }
                        }
                    }
                }
            }

            // Ensure experimental.clash_api placeholder exists (overridden with dynamic free port before launch)
            if target_sb.get("experimental").is_none() {
                target_sb["experimental"] = json!({
                    "clash_api": {
                        "external_controller": "127.0.0.1:9090"
                    }
                });
            }

            // Apply Anti-DPI Lab parameters into Sing-box config (bypassed in gaming mode to prevent artificial latency/jitter)
            if selected_mode != "gaming" {
                Self::apply_anti_dpi_settings(target_sb, anti_dpi);
            }
            crate::config_manager::ConfigManager::sanitize_singbox_config(target_sb);
        }

        if let Some(ref dns_addr) = custom_dns_for_ovpn {
            if let Some(ovpn_str) = config_val.get("ovpn_config").and_then(|o| o.as_str()) {
                let mut new_ovpn = ovpn_str.to_string();
                if !dns_addr.starts_with("http") {
                    new_ovpn.push_str(&format!("\ndhcp-option DNS {}\n", dns_addr));
                }
                config_val["ovpn_config"] = json!(new_ovpn);
            }
        }

        Ok(config_val)
    }

    /// Injects Anti-DPI parameters (TLS fragment, MUX padding, DoH Anti-Poisoning, MTU) into Sing-box config
    pub fn apply_anti_dpi_settings(config: &mut Value, anti_dpi: &crate::state::AntiDpiSettings) {
        // 1. TLS Fragment (sing-box 1.12+/1.14+ `OutboundTLSOptions.fragment` is strictly boolean)
        if anti_dpi.tls_fragment || anti_dpi.preset == "severe_filtering" {
            if let Some(outbounds) = config.get_mut("outbounds").and_then(|o| o.as_array_mut()) {
                for ob in outbounds {
                    if let Some(tls) = ob.get_mut("tls").and_then(|t| t.as_object_mut()) {
                        let tls_enabled = tls.get("enabled").and_then(|v| v.as_bool()).unwrap_or(true);
                        if tls_enabled {
                            tls.insert("fragment".to_string(), json!(true));
                            if !tls
                                .get("fragment_fallback_delay")
                                .map(|v| v.is_string())
                                .unwrap_or(false)
                            {
                                tls.insert("fragment_fallback_delay".to_string(), json!("500ms"));
                            }
                            if anti_dpi.preset == "severe_filtering" {
                                tls.insert("record_fragment".to_string(), json!(true));
                            }
                        }
                    }
                }
            }
        }

        // 2. Preserve original outbound multiplex settings: NEVER force-inject `multiplex` (`mux`)
        // onto donated or core nodes that did not explicitly include it in their original config,
        // as forced h2mux severely degrades throughput and breaks direct Reality/Vision flows.
        let _ = anti_dpi.mux_padding;

        // 3. Anti-Poisoning DNS (sing-box 1.14+ typed DNS server fields)
        let doh_server = match anti_dpi.dns_mode.as_str() {
            "google" => Some("8.8.8.8"),
            "quad9" => Some("9.9.9.9"),
            "fakeip" => None,
            _ => Some("1.1.1.1"),
        };

        if let Some(server_ip) = doh_server {
            if let Some(dns) = config.get_mut("dns") {
                if let Some(servers) = dns.get_mut("servers").and_then(|s| s.as_array_mut()) {
                    for s in servers {
                        let tag = s.get("tag").and_then(|t| t.as_str()).unwrap_or("");
                        if tag == "dns-remote" || tag == "dns-doh" {
                            s["type"] = json!("https");
                            s["server"] = json!(server_ip);
                            s["server_port"] = json!(443);
                            s["path"] = json!("/dns-query");
                            if let Some(obj) = s.as_object_mut() {
                                obj.remove("address");
                            }
                        }
                    }
                }
            }
        }

        // 4. MTU
        if anti_dpi.mtu > 0 {
            if let Some(inbounds) = config.get_mut("inbounds").and_then(|i| i.as_array_mut()) {
                for ib in inbounds {
                    if ib.get("type").and_then(|t| t.as_str()) == Some("tun") {
                        ib["mtu"] = json!(anti_dpi.mtu);
                    }
                }
            }
        }

        // 5. National Internet / UDP Disruption preset overrides (sing-box 1.14+ reject action)
        if anti_dpi.preset == "national_disruption" {
            // Force TCP: reject UDP on port 443 (QUIC / HTTP3) so traffic immediately uses TCP
            if let Some(route) = config.get_mut("route") {
                if let Some(rules) = route.get_mut("rules").and_then(|r| r.as_array_mut()) {
                    rules.insert(0, json!({
                        "port": 443,
                        "network": "udp",
                        "action": "reject"
                    }));
                }
            }
        }
    }

    /// Generate complete Sing-box v1.14+ config conforming to PROTOCOL_SPEC.md (Shared Desktop & Android)
    pub fn generate_fallback_config(selected_mode: &str, split_tunneling: bool) -> Value {
        let mut cfg = json!({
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
                    "mtu": 1400,
                    "auto_route": true,
                    "strict_route": true,
                    "stack": "mixed"
                }
            ],
            "outbounds": [
                {
                    "type": "selector",
                    "tag": "Sentra Select",
                    "outbounds": [
                        "direct"
                    ],
                    "default": if selected_mode == "direct" { "direct" } else { "direct" }
                },
                {
                    "type": "direct",
                    "tag": "direct"
                }
            ],
            "route": {
                "auto_detect_interface": true,
                "default_domain_resolver": "dns-direct",
                "rules": [
                    { "action": "sniff", "timeout": "300ms" },
                    { "protocol": "dns", "action": "hijack-dns" },
                    { "ip_is_private": true, "outbound": "direct" },
                    { "clash_mode": "Direct", "outbound": "direct" },
                    { "clash_mode": "Global", "outbound": "Sentra Select" }
                ],
                "final": "Sentra Select"
            }
        });
        crate::config_manager::ConfigManager::apply_iran_split_tunneling(&mut cfg, split_tunneling);
        #[cfg(target_os = "android")]
        crate::config_manager::ConfigManager::strip_android_netlink_fields(&mut cfg);
        cfg
    }

    /// Start VPN connection: routes through Android plugin or Desktop sidecar runner
    pub async fn start_vpn(
        &self,
        app_handle: AppHandle,
        app_state: AppState,
    ) -> Result<(), String> {
        if self.is_running.load(Ordering::SeqCst) {
            warn!("VPN is already running.");
            return Ok(());
        }

        self.is_running.store(true, Ordering::SeqCst);

        let (
            token_opt,
            mode,
            protocol,
            split,
            _sandbox,
            anti_dpi,
            location,
            dns_cfg,
            use_warp,
            routing_mode,
            selected_outbound_id,
            selected_personal_uri,
            preferred_warp_endpoint,
            gaming_node_id,
            auto_reconnect,
            relay_mode,
            imported_relays,
            imported_nodes,
            lan_share_opt,
        ) = {
            let s = app_state.lock().await;
            (
                s.subscription_token.clone(),
                s.selected_mode.clone(),
                s.selected_protocol.clone(),
                s.split_tunneling,
                s.sandbox_loopback,
                s.anti_dpi.clone(),
                s.selected_location.clone(),
                s.dns_config.clone(),
                s.use_warp,
                s.routing_mode.clone(),
                s.selected_outbound_id.clone(),
                s.selected_personal_uri.clone(),
                s.preferred_warp_endpoint.clone(),
                s.gaming_node_id.clone(),
                s.auto_reconnect,
                s.relay_mode,
                s.imported_bridge_relays.clone(),
                s.imported_bridge_nodes.clone(),
                s.lan_share.clone(),
            )
        };

        let token = match token_opt {
            Some(t) if !t.trim().is_empty() => t,
            _ => {
                self.is_running.store(false, Ordering::SeqCst);
                if !imported_nodes.is_empty() {
                    let proxy_port = if cfg!(target_os = "android") { 20808 } else { 2080 };
                    let clash_port = 9090;
                    let offline_cfg = crate::config_manager::ConfigManager::build_offline_bridge_singbox_config(
                        &imported_relays,
                        &imported_nodes,
                        relay_mode,
                        split,
                        &routing_mode,
                        proxy_port,
                        clash_port,
                    )?;
                    return self
                        .start_custom_singbox_config(
                            app_handle,
                            app_state,
                            offline_cfg,
                            "offline_bridge",
                            "Offline Bridge",
                        )
                        .await;
                }
                return Err("برای برقراری اتصال VPN ابتدا وارد حساب کاربری خود شوید.".to_string());
            }
        };

        // Allocate collision-free local proxy & Clash API ports for this session and store in AppState
        let active_proxy_port = find_available_port(2080);
        let mut active_clash_port = find_available_port(9090);
        if active_clash_port == active_proxy_port {
            active_clash_port = find_available_port(0);
        }

        // Mark user intent as connected, save dynamic ports, and reset session traffic metrics
        let connect_code_opt = {
            let mut s = app_state.lock().await;
            s.user_wants_connected = true;
            s.active_proxy_port = active_proxy_port;
            s.active_clash_port = active_clash_port;
            s.local_http_port = active_proxy_port;
            s.metrics = crate::state::TelemetryMetrics::default();
            s.logs.push(format!(
                "[INFO] [Ports] Allocated dynamic local ports -> Proxy: 127.0.0.1:{}, Clash API: 127.0.0.1:{}",
                active_proxy_port, active_clash_port
            ));
            s.connect_code.clone()
        };

        let session_uuid = generate_session_uuid();
        {
            let mut tracker_guard = self.usage_tracker.lock().await;
            *tracker_guard = Some(UsageSyncTracker::new(session_uuid.clone()));
        }

        // Enforce Strict Leak Protection on Static IP (Tunnel mode mandatory)
        if mode == "static_ip" {
            let mut s = app_state.lock().await;
            s.kill_switch = true;
            s.routing_mode = "tunnel".to_string();
            s.logs.push("[SECURITY] Strict Leak Protection engaged for Static IP (Kill-Switch enforced, Tunnel mode locked, IPv6 blocked).".to_string());
        }

        // Enforce Optimal Gaming TUN settings on Windows & Android (WARP off, Tunnel mode preferred)
        if mode == "gaming" {
            let mut s = app_state.lock().await;
            s.use_warp = false;
            s.routing_mode = "tunnel".to_string();
            s.logs.push("[GAMING] Ultra-Low-Latency Gaming engine engaged (MTU 1280, Full-Cone NAT, WARP bypassed, zero DPI/MUX jitter).".to_string());
        }

        // Perform crash-safe synchronization of any pending traffic from previous abnormal exit
        Self::sync_pending_traffic().await;

        // Transition status to Connecting
        {
            let mut state = app_state.lock().await;
            state.status = ConnectionStatus::Connecting;
            state.logs.push(format!(
                "[INFO] [Core] Initiating connection in mode [{}] with protocol [{}] (WARP: {}, Auto-Reconnect: {})...",
                mode,
                protocol,
                if use_warp && mode != "static_ip" && mode != "gaming" { "ON" } else { "OFF" },
                if auto_reconnect { "ON" } else { "OFF" }
            ));
        }

        TelemetryService::emit_status_change(&app_handle, "Connecting", &mode, None);
        TelemetryService::emit_log(
            &app_handle,
            "INFO",
            &format!(
                "[Core] Requesting secure profile for mode [{}] and protocol [{}] (WARP: {}, Auto-Reconnect: {})...",
                mode,
                protocol,
                if use_warp && mode != "static_ip" && mode != "gaming" { "ON" } else { "OFF" },
                if auto_reconnect { "ON" } else { "OFF" }
            ),
        );

        // Fetch / compile live config from Sentra Core
        let config_json = match Self::fetch_or_compile_config(
            &token,
            connect_code_opt.as_deref(),
            &mode,
            &protocol,
            split,
            &anti_dpi,
            Some(&location),
            &dns_cfg,
            use_warp,
            selected_outbound_id.as_deref(),
            selected_personal_uri.as_deref(),
            preferred_warp_endpoint.as_deref(),
            gaming_node_id.as_deref(),
        ).await {
            Ok(cfg) => cfg,
            Err(e) => {
                self.is_running.store(false, Ordering::SeqCst);
                {
                    let mut state = app_state.lock().await;
                    state.status = ConnectionStatus::Disconnected;
                    state.logs.push(format!("[ERROR] [VPN] {}", e));
                }
                TelemetryService::emit_status_change(&app_handle, "Disconnected", &mode, Some(&e));
                TelemetryService::emit_log(&app_handle, "ERROR", &e);
                return Err(e);
            }
        };

        // Parse server-driven runtime_params (zero-reinstall tuning for ports, MTU, tun2socks loglevel)
        let runtime_params = crate::config_manager::ConfigManager::parse_runtime_params(&config_json);
        let active_proxy_port = if cfg!(target_os = "android") {
            runtime_params.mixed_port
        } else {
            find_available_port(runtime_params.mixed_port)
        };
        let active_clash_port = if cfg!(target_os = "android") {
            runtime_params.clash_api_port
        } else {
            let candidate = find_available_port(runtime_params.clash_api_port);
            if candidate == active_proxy_port {
                find_available_port(0)
            } else {
                candidate
            }
        };
        {
            let mut s = app_state.lock().await;
            s.active_proxy_port = active_proxy_port;
            s.active_clash_port = active_clash_port;
            s.local_http_port = active_proxy_port;
            s.logs.push(format!(
                "[INFO] [OTA] Runtime params applied -> mixed_port={}, mtu={}, clash_api_port={}, tun2socks_loglevel={}",
                active_proxy_port,
                runtime_params.mtu,
                active_clash_port,
                runtime_params.tun2socks_loglevel
            ));
        }

        // Save active configs to OS-safe writable app data directory
        let app_dir = crate::auth::AuthManager::app_data_dir();
        let _ = fs::create_dir_all(&app_dir);

        let ovpn_path = app_dir.join("active_sentra.ovpn");
        let candidate_singbox_path = crate::config_manager::ConfigManager::candidate_path(&app_dir);
        let last_good_singbox_path = crate::config_manager::ConfigManager::last_known_good_path(&app_dir);
        let auth_path = app_dir.join("auth.txt");

        let requested_routing_mode = {
            let s = app_state.lock().await;
            s.routing_mode.clone()
        };
        let is_windows_elevated = crate::hiddify_parity::is_windows_elevated();
        let effective_routing_mode =
            crate::hiddify_parity::resolve_effective_desktop_routing_mode(
                &requested_routing_mode,
                cfg!(target_os = "windows"),
                is_windows_elevated,
            );
        if cfg!(target_os = "windows")
            && requested_routing_mode.trim().eq_ignore_ascii_case("tunnel")
            && effective_routing_mode == "system_proxy"
        {
            let mut s = app_state.lock().await;
            s.routing_mode = "system_proxy".to_string();
            s.logs.push(
                "[INFO] [Windows] Non-elevated session detected; defaulting to System Proxy mode (mixed inbound on 127.0.0.1) instead of TUN."
                    .to_string(),
            );
        }

        let mut staged_sb_cfg = config_json
            .get("singbox_config")
            .or_else(|| config_json.get("config"))
            .unwrap_or(&config_json)
            .clone();

        if relay_mode && !imported_relays.is_empty() {
            crate::config_manager::ConfigManager::apply_domestic_relay_chain(
                &mut staged_sb_cfg,
                &imported_relays,
            );
        }

        // Apply dynamic inbounds (mixed on active_proxy_port or Windows gvisor TUN),
        // route.auto_detect_interface, valid route.final, DNS detour, and Clash API port
        crate::config_manager::ConfigManager::normalize_routing_and_dns(
            &mut staged_sb_cfg,
            &effective_routing_mode,
            active_proxy_port,
            active_clash_port,
            cfg!(target_os = "windows"),
        );

        // Apply dedicated low-jitter game routing for Robrun & Path of Exile 1/2
        // while keeping Iranian traffic on direct.
        crate::config_manager::ConfigManager::apply_dedicated_game_routing(&mut staged_sb_cfg, true);

        if let Some(ref lan) = lan_share_opt {
            if lan.enabled {
                crate::config_manager::ConfigManager::inject_lan_share_inbound(
                    &mut staged_sb_cfg,
                    lan,
                );
            }
        }

        #[cfg(target_os = "windows")]
        {
            if crate::config_manager::ConfigManager::has_tun_inbound(&staged_sb_cfg) {
                if anti_dpi.mtu == 0 {
                    if let Some(inbounds) = staged_sb_cfg.get_mut("inbounds").and_then(|i| i.as_array_mut()) {
                        for ib in inbounds.iter_mut() {
                            if ib.get("type").and_then(|t| t.as_str()) == Some("tun") {
                                ib["mtu"] = json!(runtime_params.mtu);
                            }
                        }
                    }
                }
                let unique_iface =
                    crate::config_manager::ConfigManager::apply_unique_tun_interface_name(
                        &mut staged_sb_cfg,
                    );
                info!("Assigned unique Windows TUN adapter name: {}", unique_iface);
            }
        }
        *self.active_singbox_config.lock().await = Some(staged_sb_cfg.clone());
        let sb_cfg = &staged_sb_cfg;
        let candidate_staged = if sb_cfg.get("outbounds").is_some() {
            crate::config_manager::ConfigManager::stage_candidate_config(&app_dir, sb_cfg).is_ok()
        } else {
            false
        };

        if let Some(ovpn_str) = config_json.get("ovpn_config").and_then(|v| v.as_str()) {
            let mut final_ovpn = ovpn_str.to_string();
            if routing_mode == "proxy" || routing_mode == "system_proxy" {
                final_ovpn.push_str("\n# Sentra Client - Proxy Mode (Do not replace system default gateway)\nroute-nopull\n");
            }
            let _ = fs::write(&ovpn_path, final_ovpn);
        }
        if let (Some(u), Some(p)) = (
            config_json.get("auth_username").and_then(|v| v.as_str()),
            config_json.get("auth_password").and_then(|v| v.as_str()),
        ) {
            let _ = fs::write(&auth_path, format!("{}\n{}\n", u, p));
        }

        if protocol == "stealth" {
            let stunnel_path = app_dir.join("stunnel.conf");
            let stunnel_host = config_json.get("stunnel").and_then(|s| s.get("host")).and_then(|h| h.as_str()).unwrap_or("127.0.0.1");
            let stunnel_port = config_json.get("stunnel").and_then(|s| s.get("port")).and_then(|p| p.as_u64()).unwrap_or(443);
            let stunnel_sni = config_json.get("stunnel").and_then(|s| s.get("sni")).and_then(|n| n.as_str()).unwrap_or("web.sentravpn.com");
            let conf_str = format!(
                "client = yes\n[sentra-stealth]\naccept = 127.0.0.1:11940\nconnect = {}:{}\nsni = {}\ncheckHost = {}\n",
                stunnel_host, stunnel_port, stunnel_sni, stunnel_sni
            );
            let _ = fs::write(&stunnel_path, conf_str);
        }

        // =========================================================================
        // 1. Android Platform Execution (VpnService & Native sing-box + tun2socks)
        // =========================================================================
        #[cfg(target_os = "android")]
        {
            use tauri_plugin_sentra_vpn::SentraVpnPluginExt;
            let _ = (
                &candidate_singbox_path,
                &last_good_singbox_path,
                candidate_staged,
                &ovpn_path,
                &auth_path,
            );
            info!("Android platform: Invoking native SentraVpnPlugin with server runtime_params...");
            TelemetryService::emit_log(
                &app_handle,
                "INFO",
                "[Android] Preparing Android VpnService via SentraVpnPlugin...",
            );

            // Use normalized sing-box 1.14+ config JSON (mixed inbound, valid route.final, DNS detour, dynamic Clash API port)
            // and strip Netlink-dependent route/TUN fields banned on unrooted Android.
            let mut singbox_payload = staged_sb_cfg.clone();
            crate::config_manager::ConfigManager::strip_android_netlink_fields(&mut singbox_payload);
            if let Err(validation_errors) =
                crate::config_manager::ConfigManager::validate_pre_connection_config(
                    &singbox_payload,
                    true,
                )
            {
                let summary = validation_errors.join("; ");
                warn!("[Android] Pre-connection config validation warning: {}", summary);
                TelemetryService::emit_log(
                    &app_handle,
                    "WARN",
                    &format!("[Android] Pre-connection config check reported: {}", summary),
                );
            }
            let active_server_label = selected_outbound_id
                .clone()
                .or_else(|| {
                    config_json
                        .get("server_name")
                        .and_then(|v| v.as_str())
                        .map(|s| s.to_string())
                })
                .unwrap_or_else(|| "Sentra Auto".to_string());
            let config_str = serde_json::to_string(&singbox_payload).unwrap_or_default();
            match app_handle.sentra_vpn().connect_with_runtime_params(
                config_str,
                split,
                mode.clone(),
                active_server_label,
                auto_reconnect,
                active_proxy_port,
                runtime_params.mtu,
                runtime_params.tun2socks_loglevel.clone(),
                active_clash_port,
            ) {
                Ok(resp) => {
                    info!("SentraVpnPlugin connect responded: {:?}", resp);
                    let mut state = app_state.lock().await;
                    state.status = ConnectionStatus::Connected;
                    state.connected_since = Some(Utc::now());
                    state.logs.push(format!(
                        "[INFO] [Android] Native VpnService active (mixed={}, mtu={}, tun2socks={}).",
                        active_proxy_port, runtime_params.mtu, runtime_params.tun2socks_loglevel
                    ));
                    TelemetryService::emit_status_change(&app_handle, "Connected", &mode, None);
                }
                Err(e) => {
                    let mut ctx = serde_json::Map::new();
                    ctx.insert("mode".to_string(), json!(mode));
                    ctx.insert("protocol".to_string(), json!(protocol));
                    crate::error_reporter::report_native_error(
                        "sentra-client/src-tauri/src/vpn_manager.rs",
                        "android_vpn_service_start",
                        "AndroidVpnStartError",
                        &e,
                        None,
                        ctx,
                    );
                    let mut state = app_state.lock().await;
                    state.status = ConnectionStatus::Disconnected;
                    state.logs.push(format!("[ERROR] [Android] VpnService failed: {}", e));
                    self.is_running.store(false, Ordering::SeqCst);
                    TelemetryService::emit_status_change(&app_handle, "Disconnected", &mode, Some(&e));
                    return Err(e);
                }
            }
        }

        // =========================================================================
        // 2. Desktop Platform Execution (Sing-box / OpenVPN Sidecar)
        // =========================================================================
        #[cfg(not(target_os = "android"))]
        {
            let singbox_bin = Self::locate_singbox_binary(Some(&app_handle));
            let ovpn_bin = Self::locate_openvpn_binary(Some(&app_handle));
            let prefer_singbox = singbox_bin.is_some();
            let mut switched_to_sysproxy_fallback = false;
            let mut singbox_active = false;

            if prefer_singbox && singbox_bin.is_some() && (candidate_staged || last_good_singbox_path.exists()) {
                let bin_path = singbox_bin.unwrap_or_else(|| PathBuf::from("sing-box.exe"));
                info!("Validating candidate sing-box 1.14+ config before launch: {:?}", bin_path);

                // Stage 1: Deep pre-connection validator + structural JSON check + `sing-box check -c candidate_config.json`
                let precheck_err: Option<String> = if !candidate_staged {
                    Some("candidate_config.json was not staged".to_string())
                } else if let Err(struct_err) = crate::config_manager::ConfigManager::validate_singbox_structure(sb_cfg) {
                    Some(struct_err)
                } else if let Err(val_errs) = crate::config_manager::ConfigManager::validate_pre_connection_config(sb_cfg, false) {
                    Some(format!("Pre-connection config validation failed: {}", val_errs.join("; ")))
                } else if let Err(check_err) = crate::config_manager::ConfigManager::run_singbox_check(&bin_path, &candidate_singbox_path) {
                    Some(check_err)
                } else {
                    None
                };

                let (active_config_path, using_candidate) = if let Some(ref err_detail) = precheck_err {
                    warn!("Candidate sing-box pre-check failed ({}); attempting Auto-Rollback to last_known_good_config.json", err_detail);
                    {
                        let mut state = app_state.lock().await;
                        state.logs.push(format!("[ERROR] [PreFlight] {}", err_detail));
                    }
                    TelemetryService::emit_log(
                        &app_handle,
                        "ERROR",
                        &format!("[PreFlight] sing-box check failed: {}", err_detail),
                    );
                    if last_good_singbox_path.exists() {
                        crate::error_reporter::report_rollback_error(err_detail, &mode, true);
                        let _ = app_handle.emit("singbox-rollback", json!({
                            "error": crate::error_reporter::sanitize_text(err_detail),
                            "mode": mode,
                            "rolledBack": true,
                            "stage": "precheck"
                        }));
                        (last_good_singbox_path.clone(), false)
                    } else {
                        crate::error_reporter::report_rollback_error(err_detail, &mode, false);
                        let _ = app_handle.emit("singbox-rollback", json!({
                            "error": crate::error_reporter::sanitize_text(err_detail),
                            "mode": mode,
                            "rolledBack": false,
                            "stage": "precheck"
                        }));
                        self.is_running.store(false, Ordering::SeqCst);
                        let _ = sysproxy::disable_system_proxy();
                        {
                            let mut state = app_state.lock().await;
                            state.status = ConnectionStatus::Disconnected;
                            state.logs.push(format!("[ERROR] [Auto-Rollback] {}", err_detail));
                        }
                        TelemetryService::emit_status_change(&app_handle, "Disconnected", &mode, Some(err_detail.as_str()));
                        return Err(err_detail.clone());
                    }
                } else {
                    (candidate_singbox_path.clone(), true)
                };

                TelemetryService::emit_log(
                    &app_handle,
                    "INFO",
                    &format!(
                        "[Sidecar] Spawning native sing-box engine from {:?} (config: {:?})",
                        bin_path,
                        active_config_path.file_name().unwrap_or_default()
                    ),
                );

                let has_tun = crate::config_manager::ConfigManager::has_tun_inbound(sb_cfg);
                let tun_error_flag = Arc::new(AtomicBool::new(false));
                let recent_stderr: Arc<tokio::sync::Mutex<Vec<String>>> =
                    Arc::new(tokio::sync::Mutex::new(Vec::new()));

                match Self::spawn_singbox_process(&bin_path, &active_config_path) {
                    Ok(mut child) => {
                        TelemetryService::spawn_process_log_streamer_with_diagnostics(
                            &mut child,
                            app_handle.clone(),
                            Arc::clone(&self.is_running),
                            Some(Arc::clone(&tun_error_flag)),
                            Some(app_state.clone()),
                            Some(Arc::clone(&recent_stderr)),
                        );

                        // Fast startup probe (up to 900ms): immediately catch Wintun `configure tun interface`
                        // errors and seamlessly switch to mixed System Proxy (127.0.0.1:2080) without dropping the user.
                        let mut early_tun_failed = false;
                        if has_tun {
                            for _ in 0..9 {
                                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                                if let Ok(Some(_status)) = child.try_wait() {
                                    // Give stderr reader a brief tick to finish setting tun_error_flag
                                    tokio::time::sleep(std::time::Duration::from_millis(60)).await;
                                    if tun_error_flag.load(Ordering::SeqCst) || cfg!(target_os = "windows") {
                                        early_tun_failed = true;
                                    }
                                    break;
                                }
                            }
                        }

                        if early_tun_failed {
                            warn!(
                                "[TUN Fallback] Wintun / configure tun interface failed; retrying automatically with System Proxy (127.0.0.1:{})...",
                                active_proxy_port
                            );
                            TelemetryService::emit_log(
                                &app_handle,
                                "WARN",
                                &format!(
                                    "[TUN Fallback] خطای ایجاد آداپتور TUN/Wintun شناسایی شد؛ سوئیچ خودکار به حالت System Proxy (127.0.0.1:{})...",
                                    active_proxy_port
                                ),
                            );
                            match Self::try_spawn_sysproxy_fallback(
                                &bin_path,
                                &app_dir,
                                sb_cfg,
                                active_proxy_port,
                                active_clash_port,
                                &app_handle,
                                &app_state,
                                &self.is_running,
                            )
                            .await
                            {
                                Ok(fb_child) => {
                                    switched_to_sysproxy_fallback = true;
                                    singbox_active = true;
                                    {
                                        let mut child_lock = self.child_process.lock().await;
                                        *child_lock = Some(fb_child);
                                    }
                                    {
                                        let mut state = app_state.lock().await;
                                        state.routing_mode = "system_proxy".to_string();
                                        state.status = ConnectionStatus::Connected;
                                        state.connected_since = Some(Utc::now());
                                        state.logs.push(format!(
                                            "[WARN] [TUN Fallback] اتصال به‌صورت خودکار با پراکسی سیستم (127.0.0.1:{}) برقرار شد.",
                                            active_proxy_port
                                        ));
                                    }
                                    TelemetryService::emit_status_change(&app_handle, "Connected", &mode, None);
                                }
                                Err(fb_err) => {
                                    self.is_running.store(false, Ordering::SeqCst);
                                    let _ = sysproxy::disable_system_proxy();
                                    {
                                        let mut state = app_state.lock().await;
                                        state.status = ConnectionStatus::Disconnected;
                                        state.logs.push(format!("[ERROR] [TUN Fallback] {}", fb_err));
                                    }
                                    TelemetryService::emit_status_change(&app_handle, "Disconnected", &mode, Some(&fb_err));
                                    return Err(fb_err);
                                }
                            }
                        } else {
                            // Verify child stays alive, local mixed port binds, and real HTTP 204
                            // probe succeeds through http://127.0.0.1:<port> BEFORE reporting Connected.
                            if let Err(verify_err) = Self::verify_desktop_singbox_proxy_ready(
                                &mut child,
                                active_proxy_port,
                                &recent_stderr,
                                &app_state,
                                &app_handle,
                            )
                            .await
                            {
                                let _ = child.kill().await;
                                let _ = child.wait().await;
                                self.is_running.store(false, Ordering::SeqCst);
                                let _ = sysproxy::disable_system_proxy();
                                {
                                    let mut state = app_state.lock().await;
                                    state.status = ConnectionStatus::Disconnected;
                                    state.logs.push(format!("[ERROR] [Verify] {}", verify_err));
                                }
                                TelemetryService::emit_log(&app_handle, "ERROR", &verify_err);
                                TelemetryService::emit_status_change(
                                    &app_handle,
                                    "Disconnected",
                                    &mode,
                                    Some(&verify_err),
                                );
                                return Err(verify_err);
                            }

                            singbox_active = true;
                            {
                                let mut child_lock = self.child_process.lock().await;
                                *child_lock = Some(child);
                            }
                            {
                                let mut state = app_state.lock().await;
                                state.status = ConnectionStatus::Connected;
                                state.connected_since = Some(Utc::now());
                                state.logs.push(if using_candidate {
                                    "[INFO] [Core] Native sing-box verified & connected with candidate_config.json (5s stability verification active).".to_string()
                                } else {
                                    "[WARN] [Auto-Rollback] Native sing-box verified & connected via last_known_good_config.json.".to_string()
                                });
                            }
                            TelemetryService::emit_status_change(&app_handle, "Connected", &mode, None);

                            // Stage 2: 5-second stability watchdog -> System Proxy fallback on TUN crash,
                            // otherwise promote candidate or auto-rollback on early crash
                            if using_candidate {
                                let child_arc = Arc::clone(&self.child_process);
                                let running_arc = Arc::clone(&self.is_running);
                                let state_arc = Arc::clone(&app_state);
                                let handle_clone = app_handle.clone();
                                let app_dir_clone = app_dir.clone();
                                let bin_clone = bin_path.clone();
                                let last_good_clone = last_good_singbox_path.clone();
                                let mode_clone = mode.clone();
                                let sb_cfg_clone = sb_cfg.clone();
                                let tun_err_clone = Arc::clone(&tun_error_flag);

                                tokio::spawn(async move {
                                    let checks = crate::config_manager::STABILITY_WINDOW_SECS * 4; // 250ms x 20 = 5s
                                    for _ in 0..checks {
                                        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
                                        if !running_arc.load(Ordering::SeqCst) {
                                            return;
                                        }
                                        let crashed_status = {
                                            let mut guard = child_arc.lock().await;
                                            match guard.as_mut() {
                                                Some(proc) => match proc.try_wait() {
                                                    Ok(Some(status)) => Some(format!("sing-box exited prematurely within 5s ({})", status)),
                                                    Err(e) => Some(format!("sing-box wait error within 5s: {}", e)),
                                                    Ok(None) => None,
                                                },
                                                None => return,
                                            }
                                        };

                                        if let Some(crash_reason) = crashed_status {
                                            if has_tun && tun_err_clone.load(Ordering::SeqCst) {
                                                warn!(
                                                    "[TUN Fallback] {} — switching automatically to System Proxy (127.0.0.1:{})",
                                                    crash_reason, active_proxy_port
                                                );
                                                if let Ok(fb_child) = Self::try_spawn_sysproxy_fallback(
                                                    &bin_clone,
                                                    &app_dir_clone,
                                                    &sb_cfg_clone,
                                                    active_proxy_port,
                                                    active_clash_port,
                                                    &handle_clone,
                                                    &state_arc,
                                                    &running_arc,
                                                )
                                                .await
                                                {
                                                    {
                                                        let mut guard = child_arc.lock().await;
                                                        *guard = Some(fb_child);
                                                    }
                                                    {
                                                        let mut state = state_arc.lock().await;
                                                        state.routing_mode = "system_proxy".to_string();
                                                        state.logs.push(format!(
                                                            "[WARN] [TUN Fallback] خطای آداپتور TUN رخ داد؛ اتصال به System Proxy (127.0.0.1:{}) منتقل شد.",
                                                            active_proxy_port
                                                        ));
                                                    }
                                                    TelemetryService::emit_log(
                                                        &handle_clone,
                                                        "WARN",
                                                        &format!(
                                                            "[TUN Fallback] اتصال به‌صورت خودکار به حالت System Proxy (127.0.0.1:{}) منتقل شد.",
                                                            active_proxy_port
                                                        ),
                                                    );
                                                    return;
                                                }
                                            }

                                            warn!("[Auto-Rollback] {} — rolling back to last_known_good_config.json", crash_reason);
                                            let mut rolled_back = false;
                                            if last_good_clone.exists() {
                                                if let Ok(mut rb_child) = Self::spawn_singbox_process(&bin_clone, &last_good_clone) {
                                                    TelemetryService::spawn_process_log_streamer(
                                                        &mut rb_child,
                                                        handle_clone.clone(),
                                                        Arc::clone(&running_arc),
                                                    );
                                                    {
                                                        let mut guard = child_arc.lock().await;
                                                        *guard = Some(rb_child);
                                                    }
                                                    rolled_back = true;
                                                    TelemetryService::emit_log(
                                                        &handle_clone,
                                                        "WARN",
                                                        "[Auto-Rollback] Core crashed within 5s; restored last_known_good_config.json cleanly.",
                                                    );
                                                }
                                            }

                                            crate::error_reporter::report_rollback_error(&crash_reason, &mode_clone, rolled_back);
                                            let _ = handle_clone.emit("singbox-rollback", json!({
                                                "error": crate::error_reporter::sanitize_text(&crash_reason),
                                                "mode": mode_clone,
                                                "rolledBack": rolled_back,
                                                "stage": "stability_5s"
                                            }));

                                            if !rolled_back {
                                                running_arc.store(false, Ordering::SeqCst);
                                                {
                                                    let mut state = state_arc.lock().await;
                                                    state.status = ConnectionStatus::Disconnected;
                                                    state.logs.push(format!("[ERROR] [Auto-Rollback] {}", crash_reason));
                                                }
                                                TelemetryService::emit_status_change(&handle_clone, "Disconnected", &mode_clone, Some(&crash_reason));
                                            }
                                            return;
                                        }
                                    }

                                    // 5 seconds elapsed cleanly with core still running -> promote candidate -> last_known_good_config.json
                                    if running_arc.load(Ordering::SeqCst)
                                        && crate::config_manager::ConfigManager::promote_candidate_to_last_known_good(&app_dir_clone).is_ok()
                                    {
                                        TelemetryService::emit_log(
                                            &handle_clone,
                                            "INFO",
                                            "[Core] Candidate sing-box config passed 5s stability check and promoted to last_known_good_config.json.",
                                        );
                                    }
                                });
                            }
                        }
                    }
                    Err(e) => {
                        let err_msg = format!("خطا در اجرای هسته sing-box: {}", e);
                        let mut rolled_back = false;
                        if using_candidate && last_good_singbox_path.exists() {
                            if let Ok(mut rb_child) = Self::spawn_singbox_process(&bin_path, &last_good_singbox_path) {
                                TelemetryService::spawn_process_log_streamer(
                                    &mut rb_child,
                                    app_handle.clone(),
                                    Arc::clone(&self.is_running),
                                );
                                {
                                    let mut child_lock = self.child_process.lock().await;
                                    *child_lock = Some(rb_child);
                                }
                                rolled_back = true;
                                singbox_active = true;
                                {
                                    let mut state = app_state.lock().await;
                                    state.status = ConnectionStatus::Connected;
                                    state.connected_since = Some(Utc::now());
                                    state.logs.push("[WARN] [Auto-Rollback] Restored last_known_good_config.json after spawn failure.".to_string());
                                }
                                TelemetryService::emit_status_change(&app_handle, "Connected", &mode, None);
                            }
                        }

                        crate::error_reporter::report_rollback_error(&err_msg, &mode, rolled_back);
                        let _ = app_handle.emit("singbox-rollback", json!({
                            "error": crate::error_reporter::sanitize_text(&err_msg),
                            "mode": mode,
                            "rolledBack": rolled_back,
                            "stage": "spawn"
                        }));

                        if !rolled_back {
                            self.is_running.store(false, Ordering::SeqCst);
                            {
                                let mut state = app_state.lock().await;
                                state.status = ConnectionStatus::Disconnected;
                                state.logs.push(format!("[ERROR] [Sidecar] {}", err_msg));
                            }
                            TelemetryService::emit_status_change(&app_handle, "Disconnected", &mode, Some(&err_msg));
                            return Err(err_msg);
                        }
                    }
                }
            } else if ovpn_bin.is_some() && (protocol == "openvpn_udp" || protocol == "openvpn_tcp" || protocol == "stealth") {
                let bin_path = ovpn_bin.unwrap_or_else(|| PathBuf::from("openvpn.exe"));
                info!("Launching native OpenVPN sidecar: {:?}", bin_path);
                TelemetryService::emit_log(
                    &app_handle,
                    "INFO",
                    &format!("[Sidecar] Spawning native OpenVPN engine ({}) from {:?}", protocol, bin_path),
                );

                let mut command = Command::new(&bin_path);
                command.arg("--config").arg(&ovpn_path);
                command.arg("--auth-user-pass").arg(&auth_path);
                command.arg("--verb").arg("3");
                if routing_mode == "proxy" || routing_mode == "system_proxy" {
                    command.arg("--route-nopull");
                }
                command.stdout(Stdio::piped());
                command.stderr(Stdio::piped());
                command.hide_console_window();

                match command.spawn() {
                    Ok(mut child) => {
                        TelemetryService::spawn_process_log_streamer(
                            &mut child,
                            app_handle.clone(),
                            Arc::clone(&self.is_running),
                        );

                        let mut child_lock = self.child_process.lock().await;
                        *child_lock = Some(child);

                        {
                            let mut state = app_state.lock().await;
                            state.status = ConnectionStatus::Connected;
                            state.connected_since = Some(Utc::now());
                            state.logs.push(format!("[INFO] [Core] Native OpenVPN process running. Protocol [{}] active.", protocol));
                        }

                        TelemetryService::emit_status_change(&app_handle, "Connected", &mode, None);
                    }
                    Err(e) => {
                        let err_msg = format!("Failed to start OpenVPN engine: {}", e);
                        self.is_running.store(false, Ordering::SeqCst);
                        let _ = sysproxy::disable_system_proxy();
                        {
                            let mut state = app_state.lock().await;
                            state.status = ConnectionStatus::Disconnected;
                            state.logs.push(format!("[ERROR] [Sidecar] {}", err_msg));
                        }
                        TelemetryService::emit_status_change(&app_handle, "Disconnected", &mode, Some(&err_msg));
                        return Err(err_msg);
                    }
                }
            } else {
                self.is_running.store(false, Ordering::SeqCst);
                let _ = sysproxy::disable_system_proxy();
                let err_msg = "هسته بومی sing-box در پوشه برنامه یافت نشد. لطفاً نسخه رسمی Windows را مجدداً نصب یا اکسترکت کنید.".to_string();
                let mut ctx = serde_json::Map::new();
                ctx.insert("mode".to_string(), json!(mode));
                ctx.insert("protocol".to_string(), json!(protocol));
                crate::error_reporter::report_native_error(
                    "sentra-client/src-tauri/src/vpn_manager.rs",
                    "windows_singbox_locate",
                    "MissingSingboxBinary",
                    &err_msg,
                    None,
                    ctx,
                );
                {
                    let mut state = app_state.lock().await;
                    state.status = ConnectionStatus::Disconnected;
                    state.logs.push(format!("[ERROR] [Sidecar] {}", err_msg));
                }
                TelemetryService::emit_status_change(&app_handle, "Disconnected", &mode, Some(&err_msg));
                return Err(err_msg);
            }

            // Manage Windows System Proxy using sing-box's live dynamic `active_proxy_port`
            let proxy_addr = format!("127.0.0.1:{}", active_proxy_port);
            let mode_norm = effective_routing_mode.trim().to_ascii_lowercase();
            let wants_system_proxy = switched_to_sysproxy_fallback
                || mode_norm == "system_proxy"
                || mode_norm == "system proxy";

            if wants_system_proxy && singbox_active && !switched_to_sysproxy_fallback {
                if let Err(e) = sysproxy::enable_system_proxy(&proxy_addr) {
                    warn!("Failed to set Windows system proxy to {}: {}", proxy_addr, e);
                    {
                        let mut s = app_state.lock().await;
                        s.logs.push(format!(
                            "[ERROR] [SystemProxy] Failed to enable Windows system proxy on {}: {}",
                            proxy_addr, e
                        ));
                    }
                    let mut ctx = serde_json::Map::new();
                    ctx.insert("routing_mode".to_string(), json!(effective_routing_mode));
                    ctx.insert("proxy_addr".to_string(), json!(proxy_addr));
                    crate::error_reporter::report_native_error(
                        "sentra-client/src-tauri/src/vpn_manager.rs",
                        "windows_enable_system_proxy",
                        "WindowsSystemProxyError",
                        &e,
                        None,
                        ctx,
                    );
                } else {
                    let mut s = app_state.lock().await;
                    s.logs.push(format!(
                        "[INFO] [SystemProxy] Windows system proxy enabled on {} (WinINet notified).",
                        proxy_addr
                    ));
                }
            } else if switched_to_sysproxy_fallback && singbox_active {
                let mut s = app_state.lock().await;
                s.logs.push(format!(
                    "[INFO] [SystemProxy] Windows system proxy active on {} via TUN fallback (WinINet notified).",
                    proxy_addr
                ));
            } else if singbox_active && mode_norm == "proxy" {
                let _ = wait_for_local_port_ready(active_proxy_port, 2500).await;
                let _ = sysproxy::disable_system_proxy();
                let mut s = app_state.lock().await;
                s.logs.push(format!(
                    "[INFO] [Proxy] Sing-box local mixed proxy active on {} (System Proxy disabled).",
                    proxy_addr
                ));
            } else if !singbox_active && (mode_norm == "proxy" || wants_system_proxy) {
                match LocalProxyService::start(10808, active_proxy_port).await {
                    Ok(srv) => {
                        let mut lp = self.local_proxy.lock().await;
                        *lp = Some(srv);
                        let mut s = app_state.lock().await;
                        s.logs.push(format!(
                            "[INFO] [Proxy] Local SOCKS5 (127.0.0.1:10808) & HTTP ({}) active.",
                            proxy_addr
                        ));
                    }
                    Err(e) => {
                        warn!("Failed to start in-process local proxy: {}", e);
                        let mut s = app_state.lock().await;
                        s.logs.push(format!("[WARN] [Proxy] Could not start proxy ports: {}", e));
                    }
                }
                if wants_system_proxy {
                    let _ = sysproxy::enable_system_proxy(&proxy_addr);
                } else {
                    let _ = sysproxy::disable_system_proxy();
                }
            } else {
                let _ = sysproxy::disable_system_proxy();
                let mut s = app_state.lock().await;
                s.logs.push(format!(
                    "[INFO] [Tunnel] Full system routing active via virtual TUN adapter (gvisor) + local mixed {}.",
                    proxy_addr
                ));
            }

            // Spawn 1-second live Clash API telemetry poller so speed & `total session` update in real time
            if singbox_active {
                let poll_running = Arc::clone(&self.is_running);
                let poll_handle = app_handle.clone();
                let poll_state = app_state.clone();
                let clash_connections_url =
                    format!("http://127.0.0.1:{}/connections", active_clash_port);

                tokio::spawn(async move {
                    // MUST use `.no_proxy()` so loopback Clash API requests bypass Windows System Proxy
                    let Ok(clash_client) = reqwest::Client::builder()
                        .no_proxy()
                        .timeout(std::time::Duration::from_secs(2))
                        .build()
                    else {
                        return;
                    };

                    let mut last_raw_down: u64 = 0;
                    let mut last_raw_up: u64 = 0;
                    let mut acc_down: u64 = 0;
                    let mut acc_up: u64 = 0;
                    let mut last_tick = std::time::Instant::now();
                    let mut ticker = tokio::time::interval(std::time::Duration::from_secs(1));

                    while poll_running.load(Ordering::SeqCst) {
                        ticker.tick().await;
                        if !poll_running.load(Ordering::SeqCst) {
                            break;
                        }

                        let now = std::time::Instant::now();
                        let elapsed_secs = now.duration_since(last_tick).as_secs_f64().max(0.25);
                        last_tick = now;

                        let mut dl_bps: u64 = 0;
                        let mut ul_bps: u64 = 0;

                        if let Ok(resp) = clash_client.get(&clash_connections_url).send().await {
                            if let Ok(val) = resp.json::<Value>().await {
                                let raw_down = val
                                    .get("downloadTotal")
                                    .and_then(|v| v.as_u64())
                                    .unwrap_or(last_raw_down);
                                let raw_up = val
                                    .get("uploadTotal")
                                    .and_then(|v| v.as_u64())
                                    .unwrap_or(last_raw_up);

                                let delta_down = if raw_down >= last_raw_down {
                                    raw_down - last_raw_down
                                } else {
                                    raw_down
                                };
                                let delta_up = if raw_up >= last_raw_up {
                                    raw_up - last_raw_up
                                } else {
                                    raw_up
                                };

                                last_raw_down = raw_down;
                                last_raw_up = raw_up;
                                acc_down = acc_down.saturating_add(delta_down);
                                acc_up = acc_up.saturating_add(delta_up);

                                dl_bps = ((delta_down as f64) / elapsed_secs).round() as u64;
                                ul_bps = ((delta_up as f64) / elapsed_secs).round() as u64;
                            }
                        }

                        let snapshot = {
                            let mut s = poll_state.lock().await;
                            let uptime = s
                                .connected_since
                                .map(|since| {
                                    Utc::now()
                                        .signed_duration_since(since)
                                        .num_seconds()
                                        .max(0) as u64
                                })
                                .unwrap_or(0);
                            s.metrics.download_speed_bps = dl_bps;
                            s.metrics.upload_speed_bps = ul_bps;
                            s.metrics.total_download_bytes = acc_down;
                            s.metrics.total_upload_bytes = acc_up;
                            s.metrics.uptime_seconds = uptime;
                            s.metrics.clone()
                        };

                        TelemetryService::emit_speed_update(&poll_handle, &snapshot);
                    }
                });
            }
        }

        // =========================================================================
        // 3. Periodic Heartbeat & Idempotent Real-Time Usage Sync (Every 60s)
        // =========================================================================
        let heartbeat_running = Arc::clone(&self.is_running);
        let hb_app_handle = app_handle.clone();
        let hb_app_state = app_state.clone();
        let hb_usage_tracker = Arc::clone(&self.usage_tracker);
        #[cfg(not(target_os = "android"))]
        let hb_local_proxy = Arc::clone(&self.local_proxy);
        #[cfg(not(target_os = "android"))]
        let hb_child_process = Arc::clone(&self.child_process);
        let hb_token = token.clone();
        let hb_connect_code = connect_code_opt.clone();
        let hb_mode = mode.clone();
        let hb_device_id = crate::auth::AuthManager::get_or_create_device_id();

        tokio::spawn(async move {
            let client = match crate::api_endpoint_resolver::ApiEndpointResolver::build_control_plane_client(4, 6) {
                Ok(c) => c,
                Err(_) => return,
            };
            let clash_client = match reqwest::Client::builder()
                .no_proxy()
                .timeout(std::time::Duration::from_secs(3))
                .build()
            {
                Ok(c) => c,
                Err(_) => return,
            };

            let mut last_clash_down: u64 = 0;
            let mut last_clash_up: u64 = 0;
            let mut interval = tokio::time::interval(std::time::Duration::from_secs(60));
            // First tick completes immediately, wait 60s for next tick
            interval.tick().await;

            while heartbeat_running.load(Ordering::SeqCst) {
                interval.tick().await;
                if !heartbeat_running.load(Ordering::SeqCst) {
                    break;
                }

                // Resolve connect_code dynamically in case bootstrap hydrated it after connect
                let active_connect_code = {
                    let s = hb_app_state.lock().await;
                    s.connect_code.clone().or_else(|| hb_connect_code.clone())
                };
                let has_valid_code = active_connect_code
                    .as_deref()
                    .map(is_valid_connect_code)
                    .unwrap_or(false);

                let (cur_down, cur_up, total_session_bytes) = Self::read_current_session_bytes(
                    &clash_client,
                    &hb_app_handle,
                    &hb_app_state,
                )
                .await;

                // 1. Idempotent real-time usage sync via POST /api/v1/telemetry/usage (if 8-digit connect_code exists)
                let mut synced_via_telemetry = false;
                if let Some(ref code_str) = active_connect_code {
                    if is_valid_connect_code(code_str) {
                        synced_via_telemetry = true;
                        if let Some(usage_resp) = Self::flush_usage_delta(
                            &client,
                            &hb_usage_tracker,
                            code_str,
                            total_session_bytes,
                            &hb_app_handle,
                            &hb_app_state,
                        )
                        .await
                        {
                            if usage_resp.quota_exceeded {
                                let msg = "حجم اشتراک شما به پایان رسیده است. اتصال قطع شد.";
                                tracing::warn!("[TelemetryUsage] Quota exceeded for code {}; disconnecting VPN.", code_str);
                                TelemetryService::emit_log(&hb_app_handle, "WARN", &format!("[Quota] {}", msg));

                                heartbeat_running.store(false, Ordering::SeqCst);
                                #[cfg(target_os = "android")]
                                {
                                    use tauri_plugin_sentra_vpn::SentraVpnPluginExt;
                                    let _ = hb_app_handle.sentra_vpn().disconnect();
                                }
                                #[cfg(not(target_os = "android"))]
                                {
                                    let mut child_lock = hb_child_process.lock().await;
                                    if let Some(mut child) = child_lock.take() {
                                        let _ = child.kill().await;
                                        let _ = child.wait().await;
                                    }
                                    drop(child_lock);
                                    if let Some(mut srv) = hb_local_proxy.lock().await.take() {
                                        srv.stop();
                                    }
                                    let _ = sysproxy::disable_system_proxy();
                                }
                                {
                                    let mut s = hb_app_state.lock().await;
                                    s.user_wants_connected = false;
                                    s.status = ConnectionStatus::Disconnected;
                                    s.connected_since = None;
                                    s.metrics = crate::state::TelemetryMetrics::default();
                                    s.logs.push(format!("[DISCONNECT] {}", msg));
                                }
                                let _ = hb_app_handle.emit(
                                    "quota-exceeded",
                                    json!({
                                        "used_bytes": usage_resp.used_bytes,
                                        "quota_bytes": usage_resp.quota_bytes,
                                        "remaining_bytes": usage_resp.remaining_bytes,
                                        "quota_exceeded": true,
                                        "message": msg
                                    }),
                                );
                                TelemetryService::emit_status_change(
                                    &hb_app_handle,
                                    "Disconnected",
                                    "None",
                                    Some(msg),
                                );
                                break;
                            }
                        }
                    }
                }

                // 2. Heartbeat keepalive (only report byte deltas on legacy token-only accounts without connect_code to avoid double-counting)
                let (hb_delta_down, hb_delta_up) = if synced_via_telemetry && has_valid_code {
                    (0u64, 0u64)
                } else {
                    let dd = if cur_down >= last_clash_down {
                        cur_down - last_clash_down
                    } else {
                        0
                    };
                    let du = if cur_up >= last_clash_up {
                        cur_up - last_clash_up
                    } else {
                        0
                    };
                    last_clash_down = cur_down;
                    last_clash_up = cur_up;
                    (dd, du)
                };

                if hb_delta_up > 0 || hb_delta_down > 0 {
                    let unsynced_file = Self::unsynced_traffic_file();
                    let unsynced_data = UnsyncedTraffic {
                        token: hb_token.clone(),
                        device_id: hb_device_id.clone(),
                        mode: hb_mode.clone(),
                        delta_upload_bytes: hb_delta_up,
                        delta_download_bytes: hb_delta_down,
                    };
                    if let Ok(json_str) = serde_json::to_string(&unsynced_data) {
                        let _ = fs::write(&unsynced_file, json_str);
                    }
                }

                let mut hb_success = false;
                for base_url in crate::auth::get_backend_urls() {
                    let url = format!("{}/api/v1/client/heartbeat", base_url);
                    let res = client
                        .post(&url)
                        .header("X-Subscription-Token", &hb_token)
                        .json(&json!({
                            "device_id": hb_device_id,
                            "mode": hb_mode,
                            "delta_upload_bytes": hb_delta_up,
                            "delta_download_bytes": hb_delta_down
                        }))
                        .send()
                        .await;

                    if let Ok(resp) = res {
                        if resp.status().is_success() {
                            let _ = fs::remove_file(Self::unsynced_traffic_file());
                            hb_success = true;

                            if let Ok(verdict) = resp.json::<Value>().await {
                                let action = verdict.get("action").and_then(|a| a.as_str()).unwrap_or("continue");
                                if action == "disconnect" {
                                    let msg = verdict
                                        .get("message")
                                        .and_then(|m| m.as_str())
                                        .unwrap_or("اتصال توسط سرور به پایان رسید.");
                                    let code = verdict.get("code").and_then(|c| c.as_str()).unwrap_or("DISCONNECT");

                                    tracing::warn!("[Heartbeat] Disconnect command received: {} ({})", code, msg);
                                    TelemetryService::emit_log(&hb_app_handle, "WARN", &format!("[Heartbeat] {}", msg));

                                    heartbeat_running.store(false, Ordering::SeqCst);
                                    #[cfg(target_os = "android")]
                                    {
                                        use tauri_plugin_sentra_vpn::SentraVpnPluginExt;
                                        let _ = hb_app_handle.sentra_vpn().disconnect();
                                    }
                                    #[cfg(not(target_os = "android"))]
                                    {
                                        let mut child_lock = hb_child_process.lock().await;
                                        if let Some(mut child) = child_lock.take() {
                                            let _ = child.kill().await;
                                            let _ = child.wait().await;
                                        }
                                        drop(child_lock);
                                        if let Some(mut srv) = hb_local_proxy.lock().await.take() {
                                            srv.stop();
                                        }
                                        let _ = sysproxy::disable_system_proxy();
                                    }
                                    {
                                        let mut s = hb_app_state.lock().await;
                                        s.user_wants_connected = false;
                                        s.status = ConnectionStatus::Disconnected;
                                        s.connected_since = None;
                                        s.logs.push(format!("[DISCONNECT] {}", msg));
                                    }
                                    TelemetryService::emit_status_change(
                                        &hb_app_handle,
                                        "Disconnected",
                                        &hb_mode,
                                        Some(msg),
                                    );
                                    break;
                                } else if action == "continue" {
                                    if let Some(remaining) = verdict.get("remaining_bytes").and_then(|b| b.as_i64()) {
                                        let mut s = hb_app_state.lock().await;
                                        s.remaining_bytes = remaining;
                                    }
                                    let _ = hb_app_handle.emit("subscription-synced", &verdict);
                                }
                            }
                            break;
                        }
                    }
                }

                if !hb_success {
                    tracing::warn!("Heartbeat ping failed across all backend fallback URLs.");
                }
            }
        });

        Ok(())
    }

    async fn read_current_session_bytes(
        clash_client: &reqwest::Client,
        app_handle: &AppHandle,
        app_state: &AppState,
    ) -> (u64, u64, u64) {
        #[cfg(target_os = "android")]
        {
            use tauri_plugin_sentra_vpn::SentraVpnPluginExt;
            if let Ok(status) = app_handle.sentra_vpn().get_status() {
                if status.active_clash_port > 0 {
                    let clash_url =
                        format!("http://127.0.0.1:{}/connections", status.active_clash_port);
                    if let Ok(resp) = clash_client.get(&clash_url).send().await {
                        if let Ok(val) = resp.json::<Value>().await {
                            let d = val.get("downloadTotal").and_then(|v| v.as_u64()).unwrap_or(0);
                            let u = val.get("uploadTotal").and_then(|v| v.as_u64()).unwrap_or(0);
                            if d > 0 || u > 0 {
                                return (d, u, d.saturating_add(u));
                            }
                        }
                    }
                }
                let d = status.total_down_bytes;
                let u = status.total_up_bytes;
                return (d, u, d.saturating_add(u));
            }
            let s = app_state.lock().await;
            let d = s.metrics.total_download_bytes;
            let u = s.metrics.total_upload_bytes;
            (d, u, d.saturating_add(u))
        }

        #[cfg(not(target_os = "android"))]
        {
            let _ = app_handle;
            let (clash_port, fallback_down, fallback_up) = {
                let s = app_state.lock().await;
                (
                    s.active_clash_port,
                    s.metrics.total_download_bytes,
                    s.metrics.total_upload_bytes,
                )
            };
            if clash_port > 0 {
                let clash_url = format!("http://127.0.0.1:{}/connections", clash_port);
                if let Ok(resp) = clash_client.get(&clash_url).send().await {
                    if let Ok(val) = resp.json::<Value>().await {
                        let d = val
                            .get("downloadTotal")
                            .and_then(|v| v.as_u64())
                            .unwrap_or(fallback_down);
                        let u = val
                            .get("uploadTotal")
                            .and_then(|v| v.as_u64())
                            .unwrap_or(fallback_up);
                        return (d, u, d.saturating_add(u));
                    }
                }
            }
            (fallback_down, fallback_up, fallback_down.saturating_add(fallback_up))
        }
    }

    async fn flush_usage_delta(
        http_client: &reqwest::Client,
        usage_tracker: &Arc<Mutex<Option<UsageSyncTracker>>>,
        connect_code: &str,
        current_session_bytes: u64,
        app_handle: &AppHandle,
        app_state: &AppState,
    ) -> Option<UsageSyncResponse> {
        if !is_valid_connect_code(connect_code) || current_session_bytes == 0 {
            return None;
        }

        let mut synced_resp: Option<UsageSyncResponse> = None;
        {
            let mut guard = usage_tracker.lock().await;
            let tracker = guard.as_mut()?;
            let Some((session_id, seq, delta_bytes)) = tracker.prepare_sync(current_session_bytes) else {
                return None;
            };

            let platform = if cfg!(target_os = "android") {
                "android"
            } else {
                "windows"
            };
            let payload = json!({
                "code": connect_code.trim(),
                "session_id": session_id,
                "seq": seq,
                "delta_bytes": delta_bytes,
                "platform": platform
            });

            for base_url in crate::auth::get_backend_urls() {
                let url = format!("{}/api/v1/telemetry/usage", base_url);
                match http_client.post(&url).json(&payload).send().await {
                    Ok(resp) if resp.status().is_success() => {
                        tracker.mark_ack(current_session_bytes);
                        if let Ok(parsed) = resp.json::<UsageSyncResponse>().await {
                            synced_resp = Some(parsed);
                        }
                        break;
                    }
                    Ok(resp) => {
                        warn!(
                            "[TelemetryUsage] POST {} returned HTTP {}; keeping last_synced_bytes={} for retry.",
                            url,
                            resp.status(),
                            tracker.last_synced_bytes
                        );
                    }
                    Err(e) => {
                        warn!(
                            "[TelemetryUsage] Failed reaching {}: {}; keeping last_synced_bytes={} for retry.",
                            url,
                            e,
                            tracker.last_synced_bytes
                        );
                    }
                }
            }
        }

        if let Some(ref parsed) = synced_resp {
            {
                let mut s = app_state.lock().await;
                s.remaining_bytes = parsed.remaining_bytes;
            }
            let _ = app_handle.emit(
                "subscription-synced",
                json!({
                    "source": "telemetry_usage",
                    "used_bytes": parsed.used_bytes,
                    "quota_bytes": parsed.quota_bytes,
                    "remaining_bytes": parsed.remaining_bytes,
                    "quota_exceeded": parsed.quota_exceeded
                }),
            );
        }

        synced_resp
    }

    /// Stop VPN and perform clean network reset (Desktop & Android)
    pub async fn stop_vpn(
        &self,
        app_handle: AppHandle,
        app_state: AppState,
    ) -> Result<(), String> {
        self.stop_vpn_internal(app_handle, app_state, false).await
    }

    /// Internal teardown helper. When `preserve_intent` is true, keeps `user_wants_connected = true`
    /// so an automatic reconnect cycle can cleanly rebuild the tunnel without flipping UI to Disconnected.
    async fn stop_vpn_internal(
        &self,
        app_handle: AppHandle,
        app_state: AppState,
        preserve_intent: bool,
    ) -> Result<(), String> {
        if !preserve_intent {
            let mut state = app_state.lock().await;
            state.user_wants_connected = false;
        }

        // Flush final session usage BEFORE tearing down Clash API / Android VpnService so all final bytes are captured!
        if !preserve_intent && self.is_running.load(Ordering::SeqCst) {
            let connect_code_opt = {
                let s = app_state.lock().await;
                s.connect_code.clone()
            };
            if let Some(ref code_str) = connect_code_opt {
                if is_valid_connect_code(code_str) {
                    if let (Ok(http_client), Ok(clash_client)) = (
                        crate::api_endpoint_resolver::ApiEndpointResolver::build_control_plane_client(3, 4),
                        reqwest::Client::builder()
                            .no_proxy()
                            .timeout(std::time::Duration::from_secs(2))
                            .build(),
                    ) {
                        let (_, _, total_bytes) = Self::read_current_session_bytes(
                            &clash_client,
                            &app_handle,
                            &app_state,
                        )
                        .await;
                        let _ = Self::flush_usage_delta(
                            &http_client,
                            &self.usage_tracker,
                            code_str,
                            total_bytes,
                            &app_handle,
                            &app_state,
                        )
                        .await;
                    }
                }
            }
        }

        // Always guarantee Windows system proxy is reset even if tunnel flag was already cleared
        #[cfg(not(target_os = "android"))]
        {
            let _ = sysproxy::disable_system_proxy();
        }

        if !self.is_running.load(Ordering::SeqCst) {
            return Ok(());
        }

        info!("Stopping VPN and terminating Sing-box engine (preserve_intent={})...", preserve_intent);
        self.is_running.store(false, Ordering::SeqCst);

        // 1. Android stop
        #[cfg(target_os = "android")]
        {
            use tauri_plugin_sentra_vpn::SentraVpnPluginExt;
            info!("Android platform: Stopping VpnService via SentraVpnPlugin...");
            let _ = app_handle.sentra_vpn().disconnect();
        }

        // 2. Desktop stop & full silent cleanup
        #[cfg(not(target_os = "android"))]
        {
            self.cleanup_network_and_core().await;
            info!("Sing-box child process, local proxy, and Windows system proxy cleaned up.");
        }

        {
            let mut tracker_guard = self.usage_tracker.lock().await;
            *tracker_guard = None;
        }
        if !preserve_intent {
            *self.active_singbox_config.lock().await = None;
            if let Some(peer_handle) = self.peer_bridge.lock().await.take() {
                peer_handle.stop();
            }
        }

        // Clean up shared state
        if preserve_intent {
            let mut state = app_state.lock().await;
            state.status = ConnectionStatus::Connecting;
            state.metrics = crate::state::TelemetryMetrics::default();
            state.logs.push("[INFO] [AutoReconnect] Cleared stale tunnel before re-establishing connection.".to_string());
        } else {
            {
                let mut state = app_state.lock().await;
                state.status = ConnectionStatus::Disconnected;
                state.lan_share = None;
                state.connected_since = None;
                state.metrics = crate::state::TelemetryMetrics::default();
                state.logs.push("[INFO] [TUN] Interface [sentra-tun] released safely. System network restored.".to_string());
                state.logs.push("[INFO] [Core] Sentra Connect disconnected cleanly.".to_string());
            }

            TelemetryService::emit_status_change(&app_handle, "Disconnected", "None", None);
            TelemetryService::emit_speed_update(
                &app_handle,
                &crate::state::TelemetryMetrics::default(),
            );
            TelemetryService::emit_log(
                &app_handle,
                "INFO",
                "[Core] Tunnel closed cleanly. Network routing restored.",
            );

            // Flush any pending unsynced usage immediately so Windows/Android/Telegram stay in sync
            Self::sync_pending_traffic().await;
            let _ = app_handle.emit("subscription-synced", json!({ "source": "disconnect" }));
        }

        Ok(())
    }

    /// Re-establish VPN tunnel cleanly after a network switch or wake from sleep.
    /// Uses an atomic guard and bounded exponential backoff (2s, 4s, 8s; max 3 attempts)
    /// and immediately aborts if the user manually disconnects.
    pub async fn reconnect_vpn(
        &self,
        app_handle: AppHandle,
        app_state: AppState,
        reason: &str,
    ) -> Result<(), String> {
        let (should_run, mode) = {
            let s = app_state.lock().await;
            (
                s.auto_reconnect && s.user_wants_connected && s.is_authenticated,
                s.selected_mode.clone(),
            )
        };

        if !should_run {
            return Ok(());
        }

        if self
            .is_reconnecting
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            info!("[AutoReconnect] Reconnect already in progress; coalescing trigger ({}).", reason);
            return Ok(());
        }

        struct ReconnectGuard(Arc<AtomicBool>);
        impl Drop for ReconnectGuard {
            fn drop(&mut self) {
                self.0.store(false, Ordering::SeqCst);
            }
        }
        let _guard = ReconnectGuard(Arc::clone(&self.is_reconnecting));

        info!("[AutoReconnect] Triggered ({}). Re-establishing VPN tunnel...", reason);
        {
            let mut s = app_state.lock().await;
            s.status = ConnectionStatus::Connecting;
            s.logs.push(format!(
                "[INFO] [AutoReconnect] Triggered ({}). Re-establishing VPN connection...",
                reason
            ));
        }
        TelemetryService::emit_status_change(&app_handle, "Connecting", &mode, None);
        TelemetryService::emit_log(
            &app_handle,
            "INFO",
            &format!("[AutoReconnect] Triggered ({}). Re-establishing VPN tunnel...", reason),
        );

        let _ = self
            .stop_vpn_internal(app_handle.clone(), app_state.clone(), true)
            .await;

        // Initial settle delay + exponential retry backoff (seconds)
        let delays_secs: [u64; 3] = [1, 3, 6];
        let mut last_err = String::new();

        for (idx, wait_secs) in delays_secs.iter().enumerate() {
            tokio::time::sleep(std::time::Duration::from_secs(*wait_secs)).await;

            let still_wanted = {
                let s = app_state.lock().await;
                s.auto_reconnect && s.user_wants_connected && s.is_authenticated
            };
            if !still_wanted {
                info!("[AutoReconnect] Aborted because user disconnected or disabled auto-reconnect.");
                return Ok(());
            }

            info!(
                "[AutoReconnect] Attempt {}/{} (reason: {})...",
                idx + 1,
                delays_secs.len(),
                reason
            );
            match self.start_vpn(app_handle.clone(), app_state.clone()).await {
                Ok(()) => {
                    {
                        let mut s = app_state.lock().await;
                        s.logs.push(format!(
                            "[INFO] [AutoReconnect] VPN connection re-established ({}).",
                            reason
                        ));
                    }
                    TelemetryService::emit_log(
                        &app_handle,
                        "INFO",
                        &format!("[AutoReconnect] VPN connection re-established ({}).", reason),
                    );
                    return Ok(());
                }
                Err(e) => {
                    warn!("[AutoReconnect] Attempt {} failed: {}", idx + 1, e);
                    last_err = e;
                }
            }
        }

        {
            let mut s = app_state.lock().await;
            s.status = ConnectionStatus::Disconnected;
            s.logs.push(format!(
                "[WARN] [AutoReconnect] Failed to re-establish VPN after {} attempts: {}",
                delays_secs.len(),
                last_err
            ));
        }
        TelemetryService::emit_status_change(
            &app_handle,
            "Disconnected",
            &mode,
            Some(&last_err),
        );
        Err(last_err)
    }

    /// Background Desktop Watchdog: detects OS sleep/wake via wall-clock jump (>= 15s)
    /// and default route / network interface switches (Wi-Fi <-> Ethernet <-> Hotspot)
    /// using a zero-packet UDP route lookup.
    #[cfg(desktop)]
    pub fn spawn_network_and_wake_watchdog(
        self: &Arc<Self>,
        app_handle: AppHandle,
        app_state: AppState,
    ) {
        let vpn = Arc::clone(self);
        tauri::async_runtime::spawn(async move {
            let mut last_wall = std::time::SystemTime::now();
            let mut last_route_ip = Self::probe_default_route_ip();

            loop {
                tokio::time::sleep(std::time::Duration::from_secs(3)).await;

                let now_wall = std::time::SystemTime::now();
                let wall_jump_secs = now_wall
                    .duration_since(last_wall)
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                last_wall = now_wall;

                let current_route_ip = Self::probe_default_route_ip();
                let route_changed = current_route_ip.is_some() && current_route_ip != last_route_ip;
                last_route_ip = current_route_ip;

                let trigger_reason = if wall_jump_secs >= 15 {
                    Some("device_wake")
                } else if route_changed {
                    Some("network_switch")
                } else {
                    None
                };

                if let Some(reason) = trigger_reason {
                    let should_reconnect = {
                        let s = app_state.lock().await;
                        s.auto_reconnect && s.user_wants_connected && s.is_authenticated
                    };
                    if should_reconnect {
                        let vpn_clone = Arc::clone(&vpn);
                        let handle_clone = app_handle.clone();
                        let state_clone = Arc::clone(&app_state);
                        tauri::async_runtime::spawn(async move {
                            let _ = vpn_clone
                                .reconnect_vpn(handle_clone, state_clone, reason)
                                .await;
                        });
                    }
                }
            }
        });
    }

    #[cfg(desktop)]
    fn probe_default_route_ip() -> Option<std::net::IpAddr> {
        let socket = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
        socket.connect("1.1.1.1:80").ok()?;
        socket.local_addr().ok().map(|addr| addr.ip())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn apply_anti_dpi_settings_preserves_original_outbound_and_never_injects_mux() {
        let mut cfg = json!({
            "inbounds": [{ "type": "tun", "tag": "tun-in", "mtu": 9000 }],
            "outbounds": [
                { "type": "selector", "tag": "Sentra Select", "outbounds": ["node-1"] },
                { "type": "urltest", "tag": "Sentra Auto", "outbounds": ["node-1"] },
                {
                    "type": "vless",
                    "tag": "node-1",
                    "server": "1.2.3.4",
                    "server_port": 443,
                    "uuid": "11111111-2222-3333-4444-555555555555",
                    "tls": {
                        "enabled": true,
                        "server_name": "example.com",
                        "utls": { "enabled": true, "fingerprint": "firefox" }
                    }
                }
            ],
            "route": { "final": "Sentra Select" }
        });

        // Default preset must leave original TLS/Reality/Fingerprint untouched and NEVER inject multiplex
        let default_dpi = crate::state::AntiDpiSettings::default();
        VpnManager::apply_anti_dpi_settings(&mut cfg, &default_dpi);
        crate::config_manager::ConfigManager::sanitize_singbox_config(&mut cfg);

        let ob = &cfg["outbounds"][2];
        assert!(ob.get("multiplex").is_none(), "multiplex must never be injected onto nodes without mux");
        assert!(ob["tls"].get("fragment").is_none(), "default preset must not mutate original TLS settings");
        assert_eq!(ob["tls"]["server_name"], json!("example.com"));
        assert_eq!(ob["tls"]["utls"]["fingerprint"], json!("firefox"));

        // Even with severe_filtering & mux_padding=true, multiplex must still NEVER be force-injected,
        // while explicit tls_fragment emits strictly boolean `fragment: true`
        let explicit_dpi = crate::state::AntiDpiSettings {
            preset: "severe_filtering".to_string(),
            tls_fragment: true,
            mux_padding: true,
            ..Default::default()
        };
        VpnManager::apply_anti_dpi_settings(&mut cfg, &explicit_dpi);
        crate::config_manager::ConfigManager::sanitize_singbox_config(&mut cfg);

        let ob_after = &cfg["outbounds"][2];
        assert!(ob_after.get("multiplex").is_none(), "multiplex must never be injected even under severe_filtering");
        assert_eq!(ob_after["tls"]["fragment"], Value::Bool(true));
        assert!(!ob_after["tls"]["fragment"].is_object());
        assert_eq!(ob_after["tls"]["fragment_fallback_delay"], json!("500ms"));
    }

    #[test]
    fn find_available_port_returns_preferred_or_ephemeral_free_port() {
        let occupied = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("bind occupied port");
        let busy_port = occupied.local_addr().unwrap().port();

        let fallback = find_available_port(busy_port);
        assert_ne!(fallback, 0);
        assert_ne!(fallback, busy_port);

        drop(occupied);
        let free_again = find_available_port(busy_port);
        assert_eq!(free_again, busy_port);
    }

    #[test]
    fn usage_sync_tracker_preserves_unacked_bytes_until_ack_and_increments_seq() {
        let sid = generate_session_uuid();
        assert_eq!(sid.len(), 36);
        assert!(is_valid_connect_code("12345678"));
        assert!(!is_valid_connect_code("1234567"));

        let mut tracker = UsageSyncTracker::new(sid.clone());
        assert_eq!(tracker.prepare_sync(0), None);

        // Tick 1: 1500 bytes, HTTP 200 OK acks
        let p1 = tracker.prepare_sync(1500).unwrap();
        assert_eq!(p1, (sid.clone(), 1, 1500));
        tracker.mark_ack(1500);
        assert_eq!(tracker.last_synced_bytes, 1500);

        // No new traffic -> None
        assert_eq!(tracker.prepare_sync(1500), None);

        // Tick 2: 2600 bytes (delta = 1100), network failure -> DO NOT call mark_ack
        let p2 = tracker.prepare_sync(2600).unwrap();
        assert_eq!(p2, (sid.clone(), 2, 1100));
        assert_eq!(tracker.last_synced_bytes, 1500);

        // Disconnect flush: total reached 3200 -> delta since last ack is 1700 with seq 3
        let p3 = tracker.prepare_sync(3200).unwrap();
        assert_eq!(p3, (sid, 3, 1700));
        tracker.mark_ack(3200);
        assert_eq!(tracker.last_synced_bytes, 3200);
    }
}
