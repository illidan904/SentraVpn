use crate::state::TelemetryMetrics;
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tauri::{AppHandle, Emitter};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::Child;
use tracing::{info, warn};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogEventPayload {
    pub timestamp: String,
    pub level: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StatusEventPayload {
    pub status: String,
    pub mode: String,
    pub message: Option<String>,
}

pub struct TelemetryService;

impl TelemetryService {
    /// Stream child process stdout and stderr lines asynchronously and emit to Tauri UI
    pub fn spawn_process_log_streamer(
        child: &mut Child,
        app_handle: AppHandle,
        is_running: Arc<AtomicBool>,
    ) {
        Self::spawn_process_log_streamer_with_tun_watcher(child, app_handle, is_running, None);
    }

    /// Stream child process stdout and stderr lines asynchronously while optionally watching
    /// stderr for Windows Wintun / `configure tun interface` startup errors so VpnManager can
    /// immediately fail over to System Proxy mode (`mixed` on `127.0.0.1:2080`).
    pub fn spawn_process_log_streamer_with_tun_watcher(
        child: &mut Child,
        app_handle: AppHandle,
        is_running: Arc<AtomicBool>,
        tun_error_flag: Option<Arc<AtomicBool>>,
    ) {
        Self::spawn_process_log_streamer_with_diagnostics(
            child,
            app_handle,
            is_running,
            tun_error_flag,
            None,
            None,
        );
    }

    /// Stream child process stdout/stderr to Tauri UI events, persist recent lines into
    /// `app_state.logs` (surfaced by `LogsView`), and capture recent stderr lines for
    /// immediate failure diagnosis if `sing-box` exits early or fails proxy verification.
    pub fn spawn_process_log_streamer_with_diagnostics(
        child: &mut Child,
        app_handle: AppHandle,
        is_running: Arc<AtomicBool>,
        tun_error_flag: Option<Arc<AtomicBool>>,
        app_state: Option<crate::state::AppState>,
        recent_stderr: Option<Arc<tokio::sync::Mutex<Vec<String>>>>,
    ) {
        if let Some(stdout) = child.stdout.take() {
            let handle_clone = app_handle.clone();
            let is_running_clone = Arc::clone(&is_running);
            let state_clone = app_state.clone();
            tokio::spawn(async move {
                let mut reader = BufReader::new(stdout).lines();
                while is_running_clone.load(Ordering::SeqCst) {
                    match reader.next_line().await {
                        Ok(Some(line)) => {
                            let payload = LogEventPayload {
                                timestamp: chrono::Local::now().format("%H:%M:%S").to_string(),
                                level: "INFO".to_string(),
                                message: line.clone(),
                            };
                            let _ = handle_clone.emit("telemetry-log", &payload);
                            if let Some(ref st) = state_clone {
                                let mut guard = st.lock().await;
                                guard.logs.push(format!("[CORE] {}", line));
                                if guard.logs.len() > 500 {
                                    let drain_count = guard.logs.len() - 500;
                                    guard.logs.drain(0..drain_count);
                                }
                            }
                            info!("[Sing-box stdout] {}", line);
                        }
                        Ok(None) => break,
                        Err(e) => {
                            warn!("Error reading stdout from sing-box: {}", e);
                            break;
                        }
                    }
                }
            });
        }

        if let Some(stderr) = child.stderr.take() {
            let handle_clone = app_handle;
            let is_running_clone = is_running;
            let state_clone = app_state;
            let stderr_buf = recent_stderr;
            tokio::spawn(async move {
                let mut reader = BufReader::new(stderr).lines();
                while is_running_clone.load(Ordering::SeqCst) {
                    match reader.next_line().await {
                        Ok(Some(line)) => {
                            let lower = line.to_ascii_lowercase();
                            if let Some(ref flag) = tun_error_flag {
                                if lower.contains("configure tun interface")
                                    || lower.contains("create adapter")
                                    || lower.contains("open existing adapter")
                                    || (lower.contains("tun-in") && lower.contains("wintun"))
                                {
                                    flag.store(true, Ordering::SeqCst);
                                }
                            }
                            if let Some(ref buf) = stderr_buf {
                                let mut guard = buf.lock().await;
                                guard.push(line.clone());
                                if guard.len() > 25 {
                                    let drain_count = guard.len() - 25;
                                    guard.drain(0..drain_count);
                                }
                            }
                            if let Some(ref st) = state_clone {
                                let mut guard = st.lock().await;
                                guard.logs.push(format!("[CORE/ERR] {}", line));
                                if guard.logs.len() > 500 {
                                    let drain_count = guard.logs.len() - 500;
                                    guard.logs.drain(0..drain_count);
                                }
                            }
                            let payload = LogEventPayload {
                                timestamp: chrono::Local::now().format("%H:%M:%S").to_string(),
                                level: "WARN".to_string(),
                                message: line.clone(),
                            };
                            let _ = handle_clone.emit("telemetry-log", &payload);
                            warn!("[Sing-box stderr] {}", line);
                            let upper = line.to_uppercase();
                            if upper.contains("FATAL") || upper.contains("ERROR[") || upper.contains("PANIC") {
                                let mut ctx = serde_json::Map::new();
                                ctx.insert("source".to_string(), serde_json::json!("sing-box-stderr"));
                                crate::error_reporter::report_native_error(
                                    "sentra-client/src-tauri/src/telemetry.rs",
                                    "singbox_sidecar_stderr",
                                    "SingboxKernelError",
                                    &line,
                                    None,
                                    ctx,
                                );
                            }
                        }
                        Ok(None) => break,
                        Err(e) => {
                            warn!("Error reading stderr from sing-box: {}", e);
                            break;
                        }
                    }
                }
            });
        }
    }

    /// Emit live speed & total session traffic metrics to UI
    pub fn emit_speed_update(app_handle: &AppHandle, metrics: &TelemetryMetrics) {
        let _ = app_handle.emit("telemetry-speed", metrics);
        let _ = app_handle.emit("vpn-telemetry", metrics);
    }

    /// Emit connection status change to UI
    pub fn emit_status_change(app_handle: &AppHandle, status: &str, mode: &str, msg: Option<&str>) {
        let payload = StatusEventPayload {
            status: status.to_string(),
            mode: mode.to_string(),
            message: msg.map(|s| s.to_string()),
        };
        let _ = app_handle.emit("connection-status-changed", &payload);
    }

    /// Emit a custom log line to UI
    pub fn emit_log(app_handle: &AppHandle, level: &str, message: &str) {
        let payload = LogEventPayload {
            timestamp: chrono::Local::now().format("%H:%M:%S").to_string(),
            level: level.to_string(),
            message: message.to_string(),
        };
        let _ = app_handle.emit("telemetry-log", &payload);
    }
}
