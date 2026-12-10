// ============================================================================
// Sentra Connect - Lightweight Tunnel Watchdog, Silent Auto-Failover & Kill Switch
// Probes active tunnel every 15 seconds while connected; hot-swaps to next
// healthiest node within <2s after 2 consecutive failures and enforces
// opt-in Kill Switch leak protection when enabled.
// ============================================================================

use crate::state::{AppState, ConnectionStatus};
use crate::vpn_manager::VpnManager;
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tauri::Emitter;
use tracing::{info, warn};

pub const WATCHDOG_PROBE_INTERVAL_SECS: u64 = 15;
pub const WATCHDOG_FAILURE_THRESHOLD: u8 = 2;
pub const WATCHDOG_PROBE_TIMEOUT_MS: u64 = 3500;
pub const FAILOVER_TOAST_MESSAGE_FA: &str = "اتصال به صورت خودکار به سرور پایدارتر منتقل شد";

static KILL_SWITCH_FIREWALL_ENGAGED: AtomicBool = AtomicBool::new(false);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WatchdogDecision {
    Healthy,
    WarningFirstFailure { failures: u8 },
    TriggerFailover { next_index: usize },
}

#[derive(Debug, Clone)]
pub struct WatchdogTracker {
    pub consecutive_failures: u8,
    pub active_node_index: usize,
    pub total_failovers: u32,
}

impl Default for WatchdogTracker {
    fn default() -> Self {
        Self {
            consecutive_failures: 0,
            active_node_index: 0,
            total_failovers: 0,
        }
    }
}

impl WatchdogTracker {
    pub fn record_probe(&mut self, probe_ok: bool, pool_len: usize) -> WatchdogDecision {
        if probe_ok {
            self.consecutive_failures = 0;
            return WatchdogDecision::Healthy;
        }

        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
        if self.consecutive_failures >= WATCHDOG_FAILURE_THRESHOLD {
            self.consecutive_failures = 0;
            self.total_failovers = self.total_failovers.saturating_add(1);
            let next_index = if pool_len > 1 {
                (self.active_node_index + 1) % pool_len
            } else {
                0
            };
            self.active_node_index = next_index;
            WatchdogDecision::TriggerFailover { next_index }
        } else {
            WatchdogDecision::WarningFirstFailure {
                failures: self.consecutive_failures,
            }
        }
    }

    pub fn reset(&mut self) {
        self.consecutive_failures = 0;
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FailoverToastPayload {
    pub message: String,
    pub node_tag: String,
    pub method: String,
}

pub fn is_kill_switch_firewall_engaged() -> bool {
    KILL_SWITCH_FIREWALL_ENGAGED.load(Ordering::SeqCst)
}

/// Evaluates whether the system-level Kill Switch should engage on an unexpected drop.
pub fn should_engage_kill_switch(
    kill_switch_enabled: bool,
    user_wants_connected: bool,
    tunnel_alive: bool,
) -> bool {
    kill_switch_enabled && user_wants_connected && !tunnel_alive
}

/// Engages OS-level non-tunnel outbound block rules when Kill Switch is explicitly enabled
/// and the VPN tunnel drops unexpectedly.
pub fn engage_kill_switch_firewall() -> Result<(), String> {
    if KILL_SWITCH_FIREWALL_ENGAGED.swap(true, Ordering::SeqCst) {
        return Ok(());
    }
    info!("[KillSwitch] Engaging leak-protection firewall rules after unexpected tunnel drop.");

    #[cfg(target_os = "windows")]
    {
        use crate::process_util::NoWindowCommandExt;
        use std::process::{Command, Stdio};
        let _ = Command::new("netsh.exe")
            .args([
                "advfirewall",
                "firewall",
                "add",
                "rule",
                "name=SentraVPN_KillSwitch_BlockOut",
                "dir=out",
                "action=block",
                "enable=yes",
                "profile=any",
                "remoteip=0.0.0.0-126.255.255.255,128.0.0.0-255.255.255.255",
            ])
            .hide_console_window()
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .output();
    }

    Ok(())
}

/// Cleanly removes Kill Switch leak-protection rules so normal routing is restored on
/// manual disconnect, tunnel recovery, or application exit.
pub fn disable_kill_switch_firewall() -> Result<(), String> {
    let was_engaged = KILL_SWITCH_FIREWALL_ENGAGED.swap(false, Ordering::SeqCst);
    if was_engaged {
        info!("[KillSwitch] Restoring normal system routing and clearing leak-protection rules.");
    }

    #[cfg(target_os = "windows")]
    {
        use crate::process_util::NoWindowCommandExt;
        use std::process::{Command, Stdio};
        let _ = Command::new("netsh.exe")
            .args([
                "advfirewall",
                "firewall",
                "delete",
                "rule",
                "name=SentraVPN_KillSwitch_BlockOut",
            ])
            .hide_console_window()
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .output();
    }

    Ok(())
}

/// Probes active tunnel health via local loopback HTTP proxy (configured by sing-box)
/// with a strict 3.5-second timeout.
async fn probe_tunnel_connectivity(proxy_port: u16) -> bool {
    let proxy_url = format!("http://127.0.0.1:{}", proxy_port);
    let proxy = match reqwest::Proxy::all(&proxy_url) {
        Ok(p) => p,
        Err(_) => return false,
    };
    let client = match reqwest::Client::builder()
        .proxy(proxy)
        .timeout(Duration::from_millis(WATCHDOG_PROBE_TIMEOUT_MS))
        .build()
    {
        Ok(c) => c,
        Err(_) => return false,
    };

    for probe_url in [
        "https://cp.cloudflare.com/generate_204",
        "https://www.gstatic.com/generate_204",
    ] {
        if let Ok(resp) = client.get(probe_url).send().await {
            let status = resp.status().as_u16();
            if status == 204 || (200..400).contains(&status) {
                return true;
            }
        }
    }
    false
}

/// Queries the local sing-box Clash API (`127.0.0.1:<clash_port>`) and hot-swaps the
/// active selector outbound to the next healthiest candidate within <2 seconds.
async fn try_clash_api_hot_swap(clash_port: u16, target_index: usize) -> Option<String> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_millis(1600))
        .build()
        .ok()?;

    let base = format!("http://127.0.0.1:{}", clash_port);
    let resp = client.get(format!("{}/proxies", base)).send().await.ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let json = resp.json::<serde_json::Value>().await.ok()?;
    let proxies = json.get("proxies")?.as_object()?;

    // Prefer SentraVPN selector group, fallback to proxy/select group
    let selector_name = ["SentraVPN", "proxy", "select"]
        .iter()
        .copied()
        .find(|name| proxies.contains_key(*name))?;
    let selector_obj = proxies.get(selector_name)?.as_object()?;
    let current_now = selector_obj
        .get("now")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let all_nodes: Vec<String> = selector_obj
        .get("all")?
        .as_array()?
        .iter()
        .filter_map(|v| v.as_str().map(String::from))
        .filter(|tag| {
            let lower = tag.to_ascii_lowercase();
            lower != "direct" && lower != "block" && lower != "auto-best" && lower != "auto"
        })
        .collect();

    if all_nodes.is_empty() {
        return None;
    }

    let mut chosen = all_nodes[target_index % all_nodes.len()].clone();
    if chosen == current_now && all_nodes.len() > 1 {
        chosen = all_nodes[(target_index + 1) % all_nodes.len()].clone();
    }

    let put_resp = client
        .put(format!("{}/proxies/{}", base, selector_name))
        .json(&serde_json::json!({ "name": chosen }))
        .send()
        .await
        .ok()?;

    if put_resp.status().is_success() || put_resp.status().as_u16() == 204 {
        Some(chosen)
    } else {
        None
    }
}

/// Spawns the lightweight 15-second tunnel health watchdog on Desktop builds.
#[cfg(desktop)]
pub fn spawn_tunnel_failover_watchdog(
    app_handle: tauri::AppHandle,
    app_state: AppState,
    vpn_manager: Arc<VpnManager>,
) {
    tauri::async_runtime::spawn(async move {
        let mut tracker = WatchdogTracker::default();
        let mut interval = tokio::time::interval(Duration::from_secs(WATCHDOG_PROBE_INTERVAL_SECS));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        loop {
            interval.tick().await;

            let (is_connected, user_wants_connected, kill_switch, proxy_port, clash_port) = {
                let s = app_state.lock().await;
                (
                    matches!(s.status, ConnectionStatus::Connected),
                    s.user_wants_connected,
                    s.kill_switch,
                    s.active_proxy_port,
                    s.active_clash_port,
                )
            };

            if !is_connected {
                tracker.reset();
                if !user_wants_connected && is_kill_switch_firewall_engaged() {
                    let _ = disable_kill_switch_firewall();
                }
                continue;
            }

            let probe_ok = probe_tunnel_connectivity(proxy_port).await;
            if probe_ok {
                if is_kill_switch_firewall_engaged() {
                    let _ = disable_kill_switch_firewall();
                }
                tracker.record_probe(true, 1);
                continue;
            }

            let decision = tracker.record_probe(false, 8);
            match decision {
                WatchdogDecision::Healthy => {}
                WatchdogDecision::WarningFirstFailure { failures } => {
                    warn!(
                        "[Watchdog] Tunnel connectivity probe failed ({}/{}).",
                        failures, WATCHDOG_FAILURE_THRESHOLD
                    );
                }
                WatchdogDecision::TriggerFailover { next_index } => {
                    warn!(
                        "[Watchdog] 2 consecutive tunnel checks failed — executing silent hot-swap (slot={})...",
                        next_index
                    );

                    if should_engage_kill_switch(kill_switch, user_wants_connected, false) {
                        let _ = engage_kill_switch_firewall();
                    }

                    // Fast path (<2s): hot-swap outbound via sing-box Clash API without dropping TUN
                    if let Some(next_tag) = try_clash_api_hot_swap(clash_port, next_index).await {
                        if is_kill_switch_firewall_engaged() {
                            let _ = disable_kill_switch_firewall();
                        }
                        {
                            let mut s = app_state.lock().await;
                            s.logs.push(format!(
                                "[INFO] [Watchdog] Silent hot-swap completed -> {}",
                                next_tag
                            ));
                        }
                        let _ = app_handle.emit(
                            "sentra-failover-toast",
                            FailoverToastPayload {
                                message: FAILOVER_TOAST_MESSAGE_FA.to_string(),
                                node_tag: next_tag,
                                method: "clash_hot_swap".to_string(),
                            },
                        );
                        continue;
                    }

                    // Fallback: restart sing-box cleanly if process exited or Clash API unreachable
                    let _ = vpn_manager
                        .stop_vpn(app_handle.clone(), app_state.clone())
                        .await;
                    if vpn_manager
                        .start_vpn(app_handle.clone(), app_state.clone())
                        .await
                        .is_ok()
                    {
                        if is_kill_switch_firewall_engaged() {
                            let _ = disable_kill_switch_firewall();
                        }
                        let _ = app_handle.emit(
                            "sentra-failover-toast",
                            FailoverToastPayload {
                                message: FAILOVER_TOAST_MESSAGE_FA.to_string(),
                                node_tag: "Auto-Best".to_string(),
                                method: "core_reconnect".to_string(),
                            },
                        );
                    }
                }
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn watchdog_triggers_failover_after_two_consecutive_failures_and_rotates_pool() {
        let mut tracker = WatchdogTracker::default();

        assert_eq!(
            tracker.record_probe(false, 4),
            WatchdogDecision::WarningFirstFailure { failures: 1 }
        );
        assert_eq!(
            tracker.record_probe(false, 4),
            WatchdogDecision::TriggerFailover { next_index: 1 }
        );
        assert_eq!(tracker.total_failovers, 1);

        // Single failure followed by healthy probe must reset consecutive counter
        assert_eq!(
            tracker.record_probe(false, 4),
            WatchdogDecision::WarningFirstFailure { failures: 1 }
        );
        assert_eq!(tracker.record_probe(true, 4), WatchdogDecision::Healthy);
        assert_eq!(tracker.consecutive_failures, 0);

        // Two more failures rotate from slot 1 -> slot 2
        assert_eq!(
            tracker.record_probe(false, 4),
            WatchdogDecision::WarningFirstFailure { failures: 1 }
        );
        assert_eq!(
            tracker.record_probe(false, 4),
            WatchdogDecision::TriggerFailover { next_index: 2 }
        );
    }

    #[test]
    fn kill_switch_engages_only_when_enabled_and_tunnel_drops_unexpectedly() {
        assert!(!should_engage_kill_switch(false, true, false));
        assert!(!should_engage_kill_switch(true, false, false));
        assert!(!should_engage_kill_switch(true, true, true));
        assert!(should_engage_kill_switch(true, true, false));
    }
}
