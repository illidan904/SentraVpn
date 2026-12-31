use crate::auth::AuthManager;
use crate::state::{AppState, ClientState};
use crate::vpn_manager::VpnManager;
use std::sync::Arc;
use tauri::{AppHandle, State};
use tracing::info;

#[tauri::command]
pub async fn login_with_credentials(
    username: String,
    password: String,
    state: State<'_, AppState>,
) -> Result<ClientState, String> {
    let session = AuthManager::login_with_credentials(&username, &password).await?;

    let mut app_state = state.lock().await;
    app_state.is_authenticated = true;
    app_state.auth_token = Some(session.auth_token);
    app_state.subscription_token = Some(session.subscription_token);
    app_state.connect_code = session.connect_code.clone();
    app_state.plan_tier = session.plan_tier.clone();
    app_state.tier = session.tier.clone();
    app_state.username = session.username.clone();
    app_state.remaining_bytes = session.remaining_bytes;
    app_state.expires_at = session.expires_at.clone();

    let log_msg = format!(
        "[INFO] [Auth] Logged in as {} (Tier: {})",
        app_state.username, app_state.tier
    );
    app_state.logs.push(log_msg);

    Ok(app_state.clone())
}

#[tauri::command]
pub async fn get_telegram_link_code(state: State<'_, AppState>) -> Result<String, String> {
    let sub_token = {
        let app_state = state.lock().await;
        app_state.subscription_token.clone()
    };

    let token = sub_token.ok_or("برای دریافت کد اتصال ابتدا باید وارد حساب شوید.".to_string())?;
    AuthManager::get_telegram_link_code(&token).await
}

#[tauri::command]
pub async fn get_client_state(state: State<'_, AppState>) -> Result<ClientState, String> {
    let app_state = state.lock().await;
    Ok(app_state.clone())
}

#[tauri::command]
pub async fn connect_vpn(
    app: AppHandle,
    state: State<'_, AppState>,
    vpn: State<'_, Arc<VpnManager>>,
    gaming: State<'_, Arc<crate::gaming_dns::GamingDnsManager>>,
    connect_code: Option<String>,
) -> Result<ClientState, String> {
    info!("Connect VPN requested by UI");
    let _ = gaming.stop_gaming_dns_with_handle(Some(&app), state.inner()).await;
    let proxy_port = crate::vpn_manager::find_available_port(2080);
    let mut clash_port = crate::vpn_manager::find_available_port(9090);
    if clash_port == proxy_port {
        clash_port = crate::vpn_manager::find_available_port(0);
    }
    {
        let mut s = state.lock().await;
        s.active_proxy_port = proxy_port;
        s.active_clash_port = clash_port;
        s.local_http_port = proxy_port;
        if let Some(raw_code) = connect_code.as_deref() {
            let normalized = crate::vpn_manager::normalize_connect_code(raw_code);
            if normalized.len() == 8 && normalized.bytes().all(|b| b.is_ascii_digit()) {
                s.connect_code = Some(normalized);
            }
        }
    }
    vpn.start_vpn(app, state.inner().clone()).await?;
    let app_state = state.lock().await;
    Ok(app_state.clone())
}

#[tauri::command]
pub async fn disconnect_vpn(
    app: AppHandle,
    state: State<'_, AppState>,
    vpn: State<'_, Arc<VpnManager>>,
) -> Result<ClientState, String> {
    info!("Disconnect VPN requested by UI");
    vpn.stop_vpn(app, state.inner().clone()).await?;
    vpn.cleanup_network_and_core().await;
    let app_state = state.lock().await;
    Ok(app_state.clone())
}

#[tauri::command]
pub async fn toggle_sandbox_mode(
    enabled: bool,
    state: State<'_, AppState>,
) -> Result<ClientState, String> {
    let mut app_state = state.lock().await;
    app_state.sandbox_loopback = enabled;
    let msg = format!(
        "[CONFIG] Local Sandbox Loopback Mode set to {}",
        if enabled { "ENABLED (Zero-cost simulation)" } else { "DISABLED (Native Sing-box)" }
    );
    app_state.logs.push(msg);
    Ok(app_state.clone())
}

#[tauri::command]
pub async fn toggle_split_tunneling(
    enabled: bool,
    state: State<'_, AppState>,
) -> Result<ClientState, String> {
    let mut app_state = state.lock().await;
    app_state.split_tunneling = enabled;
    let msg = format!(
        "[CONFIG] Split Tunneling (Bypass *.ir domains) set to {}",
        if enabled { "ENABLED" } else { "DISABLED" }
    );
    app_state.logs.push(msg);
    Ok(app_state.clone())
}

#[cfg(target_os = "windows")]
pub fn is_windows_admin() -> bool {
    use crate::process_util::NoWindowCommandExt;

    std::process::Command::new("net")
        .arg("session")
        .hide_console_window()
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

#[cfg(not(target_os = "windows"))]
pub fn is_windows_admin() -> bool {
    true
}

#[tauri::command]
pub fn check_admin_privileges() -> bool {
    is_windows_admin()
}

#[tauri::command]
pub async fn toggle_tun_mode(
    enabled: bool,
    state: State<'_, AppState>,
) -> Result<ClientState, String> {
    if enabled && !is_windows_admin() {
        return Err("برای فعال‌سازی حالت TUN در ویندوز، اجرای برنامه با دسترسی Administrator الزامی است. لطفاً برنامه را با Run as administrator باز کنید.".to_string());
    }
    let mut app_state = state.lock().await;
    app_state.tun_mode = enabled;
    let msg = format!(
        "[CONFIG] Kernel TUN Mode set to {}",
        if enabled { "ENABLED (sentra-tun adapter)" } else { "DISABLED (System Proxy Default)" }
    );
    app_state.logs.push(msg);
    Ok(app_state.clone())
}

#[tauri::command]
pub async fn toggle_kill_switch(
    enabled: bool,
    state: State<'_, AppState>,
) -> Result<ClientState, String> {
    if !enabled {
        let _ = crate::watchdog::disable_kill_switch_firewall();
    }
    let mut app_state = state.lock().await;
    app_state.kill_switch = enabled;
    let msg = format!(
        "[CONFIG] Kill-Switch security guard set to {}",
        if enabled { "ENABLED" } else { "DISABLED" }
    );
    app_state.logs.push(msg);
    Ok(app_state.clone())
}

#[tauri::command]
pub async fn set_auto_reconnect(
    enabled: bool,
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<ClientState, String> {
    #[cfg(target_os = "android")]
    {
        use tauri_plugin_sentra_vpn::SentraVpnPluginExt;
        let _ = app.sentra_vpn().set_auto_reconnect(enabled);
    }
    #[cfg(not(target_os = "android"))]
    {
        let _ = app;
    }

    let mut app_state = state.lock().await;
    app_state.auto_reconnect = enabled;
    app_state.logs.push(format!(
        "[CONFIG] Auto-Reconnect on network switch & wake set to {}",
        if enabled { "ENABLED" } else { "DISABLED" }
    ));
    Ok(app_state.clone())
}

#[tauri::command]
pub async fn reconnect_vpn(
    reason: Option<String>,
    app: AppHandle,
    state: State<'_, AppState>,
    vpn: State<'_, Arc<VpnManager>>,
) -> Result<ClientState, String> {
    let trigger = reason.unwrap_or_else(|| "network_switch".to_string());
    info!("Reconnect VPN requested (reason: {})", trigger);
    vpn.reconnect_vpn(app, state.inner().clone(), &trigger).await?;
    let app_state = state.lock().await;
    Ok(app_state.clone())
}

#[tauri::command]
pub async fn get_battery_optimization_status(
    app: AppHandle,
) -> Result<tauri_plugin_sentra_vpn::BatteryOptimizationStatusResponse, String> {
    use tauri_plugin_sentra_vpn::SentraVpnPluginExt;
    app.sentra_vpn().get_battery_optimization_status()
}

#[tauri::command]
pub async fn open_battery_optimization_settings(app: AppHandle) -> Result<bool, String> {
    use tauri_plugin_sentra_vpn::SentraVpnPluginExt;
    let res = app.sentra_vpn().open_battery_optimization_settings()?;
    Ok(res.success)
}

#[tauri::command]
pub async fn get_connection_modes(
    token: Option<String>,
) -> Result<serde_json::Value, String> {
    let client = crate::api_endpoint_resolver::ApiEndpointResolver::build_control_plane_client(5, 8)
        .map_err(|e| e.to_string())?;

    for base_url in crate::auth::get_backend_urls() {
        let mut req = client.get(format!("{}/api/v1/client/modes", base_url));
        if let Some(ref t) = token {
            req = req.query(&[("token", t.as_str())]);
        }
        if let Ok(resp) = req.send().await {
            if resp.status().is_success() {
                if let Ok(json) = resp.json::<serde_json::Value>().await {
                    return Ok(json);
                }
            }
        }
    }

    Err("امکان دریافت حالت‌های اتصال از سرور وجود ندارد.".to_string())
}

#[tauri::command]
pub async fn set_connection_mode(
    mode: String,
    state: State<'_, AppState>,
) -> Result<ClientState, String> {
    let normalized_mode = match mode.trim().to_ascii_lowercase().as_str() {
        "browsing" | "web_browsing" | "download" | "static_ip" => "static_ip".to_string(),
        "gaming_dns" => "gaming_dns".to_string(),
        "gaming_wireguard" | "gaming" => "gaming_wireguard".to_string(),
        other => other.to_string(),
    };
    let mut app_state = state.lock().await;
    app_state.selected_mode = normalized_mode.clone();
    if normalized_mode == "static_ip" {
        app_state.routing_mode = "tunnel".to_string();
        app_state.kill_switch = true;
        app_state.logs.push("[SECURITY] در حالت آی‌پی ثابت، برای امنیت حساب‌های مالی فقط حالت Tunnel (همراه با Kill-Switch) فعال است.".to_string());
    }
    let msg = format!("[CONFIG] Connection mode switched to [{}]", normalized_mode);
    app_state.logs.push(msg);
    Ok(app_state.clone())
}

#[tauri::command]
pub async fn set_connection_protocol(
    protocol: String,
    state: State<'_, AppState>,
) -> Result<ClientState, String> {
    let mut app_state = state.lock().await;
    if protocol == "ikev2" && app_state.routing_mode != "tunnel" {
        app_state.routing_mode = "tunnel".to_string();
        app_state.logs.push("[INFO] [Routing] با انتخاب پروتکل IKEv2، حالت مسیریابی به Tunnel تغییر یافت.".to_string());
    }
    app_state.selected_protocol = protocol.clone();
    let msg = format!("[CONFIG] Connection protocol switched to [{}]", protocol);
    app_state.logs.push(msg);
    Ok(app_state.clone())
}

#[tauri::command]
pub async fn set_routing_mode(
    routing_mode: String,
    app_handle: AppHandle,
    state: State<'_, AppState>,
    vpn: State<'_, Arc<VpnManager>>,
) -> Result<ClientState, String> {
    let mode_lower = routing_mode.to_lowercase();
    if mode_lower != "tunnel" && mode_lower != "system_proxy" && mode_lower != "proxy" {
        return Err("حالت مسیریابی نامعتبر است. گزینه‌های مجاز: tunnel, system_proxy, proxy".to_string());
    }

    let is_connected = {
        let mut s = state.lock().await;
        if s.selected_mode == "static_ip" && mode_lower != "tunnel" {
            return Err("در حالت آی‌پی ثابت، برای امنیت حساب‌های مالی فقط حالت Tunnel فعال است.".to_string());
        }

        // IKEv2 compatibility check
        if (mode_lower == "proxy" || mode_lower == "system_proxy") && s.selected_protocol == "ikev2" {
            s.selected_protocol = "openvpn_udp".to_string();
            s.logs.push("[INFO] [Routing] پروتکل IKEv2 فقط از حالت Tunnel پشتیبانی می‌کند. پروتکل به OpenVPN (UDP) تغییر یافت.".to_string());
        }

        s.routing_mode = mode_lower.clone();
        let log_msg = format!("[CONFIG] Network routing mode switched to [{}]", mode_lower);
        s.logs.push(log_msg);

        s.status == crate::state::ConnectionStatus::Connected
    };

    if is_connected {
        tracing::info!("Reconnecting with new routing mode: {}", mode_lower);
        let _ = vpn.stop_vpn(app_handle.clone(), state.inner().clone()).await;
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        let _ = vpn.start_vpn(app_handle, state.inner().clone()).await;
    }

    let s = state.lock().await;
    Ok(s.clone())
}

#[tauri::command]
pub async fn test_api_connection(state: State<'_, AppState>) -> Result<String, String> {
    let client = crate::api_endpoint_resolver::ApiEndpointResolver::build_control_plane_client(4, 6)
        .map_err(|e| e.to_string())?;

    let mut last_error = String::new();
    for base_url in crate::auth::get_backend_urls() {
        let health_url = format!("{}/health", base_url);
        info!("Testing connectivity to Sentra Core API on {}...", health_url);
        let start = std::time::Instant::now();
        match client.get(&health_url).send().await {
            Ok(r) if r.status().is_success() => {
                let duration_ms = start.elapsed().as_millis();
                let mut app_state = state.lock().await;
                let log_entry = format!("[INFO] [API] Sentra Core online at {} (Latency: {}ms)", base_url, duration_ms);
                app_state.logs.push(log_entry);
                return Ok(format!("اتصال به سرور مرکزی برقرار است (تاخیر: {} میلی‌ثانیه)", duration_ms));
            }
            Ok(r) => {
                last_error = format!("HTTP {} از {}", r.status(), base_url);
            }
            Err(e) => {
                last_error = format!("{} ({})", base_url, e);
            }
        }
    }

    let mut app_state = state.lock().await;
    let log_entry = format!("[ERROR] [API] Failed to connect to Sentra Core: {}", last_error);
    app_state.logs.push(log_entry);
    Err(format!("سرور مرکزی سنترا در دسترس نیست ({}).", last_error))
}

#[tauri::command]
pub async fn get_logs(state: State<'_, AppState>) -> Result<Vec<String>, String> {
    let app_state = state.lock().await;
    Ok(app_state.logs.clone())
}

#[tauri::command]
pub async fn clear_logs(state: State<'_, AppState>) -> Result<(), String> {
    let mut app_state = state.lock().await;
    app_state.logs.clear();
    app_state.logs.push("[INFO] [Console] Debug logs cleared by user.".to_string());
    Ok(())
}

#[tauri::command]
pub async fn logout(
    app: AppHandle,
    state: State<'_, AppState>,
    vpn: State<'_, Arc<VpnManager>>,
) -> Result<ClientState, String> {
    let _ = vpn.stop_vpn(app.clone(), state.inner().clone()).await;
    AuthManager::clear_session();
    #[cfg(target_os = "android")]
    {
        use tauri_plugin_sentra_vpn::SentraVpnPluginExt;
        let _ = app.sentra_vpn().clear_session();
    }

    let mut app_state = state.lock().await;
    app_state.is_authenticated = false;
    app_state.auth_token = None;
    app_state.subscription_token = None;
    app_state.username = String::new();
    app_state.tier = String::new();
    app_state.expires_at = None;
    app_state.logs.push("[INFO] [Auth] Session cleared. Returned to login screen.".to_string());

    Ok(app_state.clone())
}

#[tauri::command]
pub async fn get_current_device_id() -> Result<String, String> {
    Ok(AuthManager::get_or_create_device_id())
}

#[tauri::command]
pub async fn get_device_metadata() -> Result<serde_json::Value, String> {
    Ok(serde_json::json!({
        "device_id": AuthManager::get_or_create_device_id(),
        "device_name": AuthManager::get_device_name(),
        "os": if cfg!(target_os = "android") { "android" } else if cfg!(target_os = "macos") { "macos" } else if cfg!(target_os = "linux") { "linux" } else { "windows" },
        "app_version": env!("CARGO_PKG_VERSION"),
    }))
}

#[tauri::command]
pub async fn get_user_devices(
    state: State<'_, AppState>,
) -> Result<serde_json::Value, String> {
    let (state_auth_token, state_sub_token, state_connect_code) = {
        let app_state = state.lock().await;
        (
            app_state.auth_token.clone(),
            app_state.subscription_token.clone(),
            app_state.connect_code.clone(),
        )
    };
    let saved = AuthManager::load_saved_session();
    let sub_token = state_sub_token.or_else(|| saved.as_ref().map(|s| s.subscription_token.clone()));
    let auth_token = state_auth_token
        .or_else(|| saved.as_ref().map(|s| s.auth_token.clone()))
        .or_else(|| sub_token.clone());
    let connect_code = state_connect_code.or_else(|| saved.and_then(|s| s.connect_code));

    if sub_token.is_none() && auth_token.is_none() && connect_code.is_none() {
        return Err("کاربر وارد نشده است.".to_string());
    }

    let client = crate::api_endpoint_resolver::ApiEndpointResolver::build_control_plane_client(5, 8)
        .map_err(|e| e.to_string())?;

    for base_url in crate::auth::get_backend_urls() {
        let mut url = format!("{}/api/v1/client/devices", base_url);
        if let Some(ref code) = connect_code {
            url = format!("{}?connect_code={}", url, code);
        }
        let mut req = client.get(&url);
        if let Some(ref bearer) = auth_token {
            if !bearer.trim().is_empty() {
                req = req.header("Authorization", format!("Bearer {}", bearer.trim()));
            }
        }
        if let Some(ref sub) = sub_token {
            if !sub.trim().is_empty() {
                req = req.header("X-Subscription-Token", sub.trim());
            }
        }
        if let Some(ref code) = connect_code {
            if !code.trim().is_empty() {
                req = req.header("X-Connect-Code", code.trim());
            }
        }

        if let Ok(resp) = req.send().await {
            if resp.status().is_success() {
                if let Ok(json) = resp.json::<serde_json::Value>().await {
                    return Ok(json);
                }
            }
        }
    }

    Err("خطا در دریافت لیست دستگاه‌های متصل از سرور.".to_string())
}

#[tauri::command]
pub async fn replace_user_device(
    old_device_id: String,
    app: AppHandle,
    state: State<'_, AppState>,
    vpn: State<'_, Arc<VpnManager>>,
) -> Result<ClientState, String> {
    info!("Replacing device {} with current device and reconnecting...", old_device_id);
    let _ = remove_user_device(old_device_id, None, None, state.clone()).await?;
    vpn.start_vpn(app, state.inner().clone()).await?;
    let app_state = state.lock().await;
    Ok(app_state.clone())
}

#[tauri::command]
pub async fn remove_user_device(
    device_id: String,
    subscription_code: Option<String>,
    auth_token: Option<String>,
    state: State<'_, AppState>,
) -> Result<serde_json::Value, String> {
    let (state_auth_token, state_sub_token, state_connect_code) = {
        let app_state = state.lock().await;
        (
            app_state.auth_token.clone(),
            app_state.subscription_token.clone(),
            app_state.connect_code.clone(),
        )
    };
    let saved = AuthManager::load_saved_session();

    let sub_token = state_sub_token
        .or_else(|| saved.as_ref().map(|s| s.subscription_token.clone()))
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let bearer_token = auth_token
        .or(state_auth_token)
        .or_else(|| saved.as_ref().map(|s| s.auth_token.clone()))
        .or_else(|| sub_token.clone())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let resolved_code = subscription_code
        .or(state_connect_code)
        .or_else(|| saved.and_then(|s| s.connect_code))
        .map(|c| crate::vpn_manager::normalize_connect_code(&c))
        .filter(|c| c.len() == 8 && c.bytes().all(|b| b.is_ascii_digit()));

    if bearer_token.is_none() && sub_token.is_none() && resolved_code.is_none() {
        return Err("کاربر وارد نشده است.".to_string());
    }

    let client = crate::api_endpoint_resolver::ApiEndpointResolver::build_control_plane_client(5, 8)
        .map_err(|e| e.to_string())?;

    let mut body = serde_json::json!({
        "device_id": device_id,
        "target_device_id": device_id,
    });
    if let Some(ref code) = resolved_code {
        if let Some(obj) = body.as_object_mut() {
            obj.insert("subscription_code".to_string(), serde_json::Value::String(code.clone()));
            obj.insert("connect_code".to_string(), serde_json::Value::String(code.clone()));
        }
    }

    for base_url in crate::auth::get_backend_urls() {
        let url = format!("{}/api/v1/client/devices/remove", base_url);
        let mut req = client.post(&url);
        if let Some(ref bearer) = bearer_token {
            req = req.header("Authorization", format!("Bearer {}", bearer));
        }
        if let Some(ref sub) = sub_token {
            req = req.header("X-Subscription-Token", sub);
        }
        if let Some(ref code) = resolved_code {
            req = req.header("X-Connect-Code", code);
        }

        if let Ok(resp) = req.json(&body).send().await {
            if resp.status().is_success() {
                if let Ok(json) = resp.json::<serde_json::Value>().await {
                    return Ok(json);
                }
            } else if crate::api_endpoint_resolver::ApiEndpointResolver::should_failover_status(resp.status()) {
                continue;
            } else {
                let err_text = resp.text().await.unwrap_or_default();
                let parsed_msg = serde_json::from_str::<serde_json::Value>(&err_text)
                    .ok()
                    .and_then(|v| {
                        v.get("error")
                            .or_else(|| v.get("message"))
                            .and_then(|m| m.as_str())
                            .map(|s| s.to_string())
                    })
                    .unwrap_or(err_text);
                return Err(format!("خطا در حذف دستگاه: {}", parsed_msg));
            }
        }
    }

    Err("عدم ارتباط با سرور برای حذف دستگاه.".to_string())
}

#[tauri::command]
pub async fn check_client_version() -> Result<serde_json::Value, String> {
    let client = crate::api_endpoint_resolver::ApiEndpointResolver::build_control_plane_client(4, 6)
        .map_err(|e| e.to_string())?;

    for base_url in crate::auth::get_backend_urls() {
        for path in ["/api/v1/app/version", "/api/v1/client/version"] {
            let url = format!("{}{}", base_url, path);
            if let Ok(resp) = client.get(&url).send().await {
                if resp.status().is_success() {
                    if let Ok(val) = resp.json::<serde_json::Value>().await {
                        return Ok(val);
                    }
                }
            }
        }
    }

    Err("بررسی نسخه جدید از سرور در دسترس نیست.".to_string())
}

#[tauri::command]
pub async fn install_windows_update(app: AppHandle) -> Result<serde_json::Value, String> {
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    {
        use tauri::Emitter;
        use tauri_plugin_updater::UpdaterExt;

        let updater = app
            .updater()
            .map_err(|e| format!("آپدیت خودکار ویندوز در دسترس نیست: {}", e))?;

        let Some(update) = updater
            .check()
            .await
            .map_err(|e| format!("خطا در بررسی بسته آپدیت ویندوز: {}", e))?
        else {
            let _ = app.emit(
                "app-update-progress",
                serde_json::json!({
                    "platform": "windows",
                    "stage": "up_to_date",
                    "percent": 100
                }),
            );
            return Ok(serde_json::json!({
                "updated": false,
                "status": "up_to_date",
                "message": "نسخه نصب‌شده به‌روز است."
            }));
        };

        let version = update.version.clone();
        let app_progress = app.clone();
        let mut downloaded: u64 = 0;

        let _ = app.emit(
            "app-update-progress",
            serde_json::json!({
                "platform": "windows",
                "stage": "downloading",
                "percent": 0,
                "version": version
            }),
        );

        update
            .download_and_install(
                move |chunk_length, content_length| {
                    downloaded = downloaded.saturating_add(chunk_length as u64);
                    let pct = content_length
                        .filter(|&total| total > 0)
                        .map(|total| ((downloaded.saturating_mul(100)) / total).min(99) as u8)
                        .unwrap_or(0);
                    let _ = app_progress.emit(
                        "app-update-progress",
                        serde_json::json!({
                            "platform": "windows",
                            "stage": "downloading",
                            "percent": pct,
                            "downloaded_bytes": downloaded,
                            "total_bytes": content_length.unwrap_or(0)
                        }),
                    );
                },
                || {},
            )
            .await
            .map_err(|e| format!("دانلود یا نصب آپدیت ویندوز ناموفق بود: {}", e))?;

        let _ = app.emit(
            "app-update-progress",
            serde_json::json!({
                "platform": "windows",
                "stage": "restarting",
                "percent": 100,
                "version": version
            }),
        );

        #[allow(unreachable_code)]
        {
            app.restart();
            Ok(serde_json::json!({
                "updated": true,
                "status": "restarting",
                "version": version
            }))
        }
    }

    #[cfg(any(target_os = "android", target_os = "ios"))]
    {
        let _ = app;
        Err("آپدیت خودکار Tauri فقط برای نسخه دسکتاپ ویندوز است.".to_string())
    }
}

#[tauri::command]
pub async fn refresh_api_endpoints(force: Option<bool>) -> Result<Vec<String>, String> {
    crate::auth::refresh_endpoints_from_github(force.unwrap_or(false)).await
}

#[tauri::command]
pub async fn download_and_install_android_apk(
    app: AppHandle,
    url: Option<String>,
) -> Result<serde_json::Value, String> {
    let default_android_url = format!(
        "{}/api/v1/download/android",
        crate::auth::get_backend_urls()
            .into_iter()
            .next()
            .unwrap_or_else(|| "https://pol.cyberservice.sbs".to_string())
    );
    let target_url = url
        .as_deref()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .unwrap_or(default_android_url.as_str());

    let clean_url = validate_safe_https_url(target_url)?;
    let parsed = reqwest::Url::parse(&clean_url)
        .map_err(|_| "آدرس دانلود فایل آپدیت نامعتبر است.".to_string())?;
    let host = parsed
        .host_str()
        .unwrap_or("")
        .to_ascii_lowercase();
    let allowed_host = host == "pol.cyberservice.sbs"
        || crate::auth::is_trusted_dynamic_api_host(&host)
        || host == "github.com"
        || host == "objects.githubusercontent.com"
        || host == "release-assets.githubusercontent.com";
    if !allowed_host {
        return Err("دامنه لینک دانلود فایل آپدیت مورد تایید نیست.".to_string());
    }

    #[cfg(target_os = "android")]
    {
        use tauri_plugin_sentra_vpn::SentraVpnPluginExt;
        let res = app.sentra_vpn().download_and_install_apk(clean_url)?;
        Ok(serde_json::json!({
            "success": res.success,
            "downloaded_bytes": res.downloaded_bytes,
            "needs_install_permission": res.needs_install_permission
        }))
    }

    #[cfg(not(target_os = "android"))]
    {
        let _ = app;
        Err("نصب خودکار فایل APK فقط روی دستگاه‌های اندروید پشتیبانی می‌شود.".to_string())
    }
}

#[tauri::command]
pub async fn test_anti_dpi_settings(
    settings: crate::state::AntiDpiSettings,
    state: State<'_, AppState>,
) -> Result<serde_json::Value, String> {
    // Save settings into state
    {
        let mut app_state = state.lock().await;
        app_state.anti_dpi = settings.clone();
        app_state.logs.push(format!(
            "[Anti-DPI] Testing settings: Preset={}, MTU={}, DNS={}, Fragment={}",
            settings.preset, settings.mtu, settings.dns_mode, settings.tls_fragment
        ));
    }

    let test_url = match settings.dns_mode.as_str() {
        "google" => "https://dns.google/resolve?name=cloudflare.com",
        "quad9" => "https://dns.quad9.net/dns-query?name=example.com",
        _ => "https://1.1.1.1/cdn-cgi/trace",
    };

    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_millis(3500))
        .build()
        .map_err(|e| e.to_string())?;

    let start = std::time::Instant::now();
    let res = client.get(test_url).send().await;
    let elapsed = start.elapsed().as_millis() as u32;

    match res {
        Ok(resp) if resp.status().is_success() => {
            Ok(serde_json::json!({
                "success": true,
                "ping_ms": elapsed.max(1),
                "status_text": format!("متصل شد ({} ms)", elapsed.max(1)),
                "is_blocked": false
            }))
        }
        _ => Ok(serde_json::json!({
            "success": false,
            "ping_ms": 0,
            "status_text": "عدم پاسخ - تنظیمات ضد DPI را بررسی کنید",
            "is_blocked": true
        })),
    }
}

#[tauri::command]
pub async fn save_anti_dpi_settings(
    settings: crate::state::AntiDpiSettings,
    state: State<'_, AppState>,
) -> Result<ClientState, String> {
    let mut app_state = state.lock().await;
    app_state.anti_dpi = settings;
    app_state.logs.push("[Anti-DPI] Laboratory settings saved.".to_string());
    Ok(app_state.clone())
}

#[tauri::command]
pub async fn set_connection_location(
    location: String,
    state: State<'_, AppState>,
) -> Result<ClientState, String> {
    let mut app_state = state.lock().await;
    app_state.selected_location = location.clone();
    let msg = format!("[LOCATION] Connection location set to [{}]", location);
    app_state.logs.push(msg);
    Ok(app_state.clone())
}

#[tauri::command]
pub async fn get_available_locations(
    token: Option<String>,
) -> Result<serde_json::Value, String> {
    let client = crate::api_endpoint_resolver::ApiEndpointResolver::build_control_plane_client(5, 8)
        .map_err(|e| e.to_string())?;

    for base_url in crate::auth::get_backend_urls() {
        let mut req = client.get(format!("{}/api/v1/client/locations", base_url));
        if let Some(ref t) = token {
            req = req.header("X-Subscription-Token", t);
        }
        if let Ok(resp) = req.send().await {
            if resp.status().is_success() {
                if let Ok(json) = resp.json::<serde_json::Value>().await {
                    return Ok(json);
                }
            }
        }
    }

    Err("خطا در دریافت لیست لوکیشن‌ها از سرور.".to_string())
}

#[tauri::command]
pub async fn ping_dns_servers(
    servers: Vec<crate::state::DnsPingItem>,
) -> Result<Vec<crate::state::DnsPingItem>, String> {
    use std::time::{Duration, Instant};
    use tokio::time::timeout;

    let mut tasks = Vec::new();

    for mut s in servers {
        tasks.push(tokio::spawn(async move {
            let addr = s.address.trim().to_string();
            let start = Instant::now();

            let ping = if addr.starts_with("http://") || addr.starts_with("https://") {
                let client = reqwest::Client::builder()
                    .timeout(Duration::from_millis(3000))
                    .build();
                match client {
                    Ok(c) => {
                        let query_url = if addr.contains('?') {
                            format!("{}&name=cloudflare.com", addr)
                        } else {
                            format!("{}?name=cloudflare.com", addr)
                        };
                        match timeout(Duration::from_millis(3000), c.get(&query_url).send()).await {
                            Ok(Ok(resp)) if resp.status().is_success() || resp.status().as_u16() < 500 => {
                                start.elapsed().as_millis() as i64
                            }
                            _ => -1,
                        }
                    }
                    _ => -1,
                }
            } else {
                let target = if addr.contains(':') { addr.clone() } else { format!("{}:53", addr) };
                let connect_res = timeout(
                    Duration::from_millis(2500),
                    tokio::net::TcpStream::connect(&target)
                ).await;

                match connect_res {
                    Ok(Ok(_)) => start.elapsed().as_millis() as i64,
                    _ => {
                        let udp_res = timeout(Duration::from_millis(1500), async {
                            let socket = tokio::net::UdpSocket::bind("0.0.0.0:0").await?;
                            socket.connect(&target).await?;
                            let dummy_query = [
                                0xaa, 0xbb, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00,
                                0x00, 0x00, 0x00, 0x00, 0x07, b'e', b'x', b'a',
                                b'm', b'p', b'l', b'e', 0x03, b'c', b'o', b'm',
                                0x00, 0x00, 0x01, 0x00, 0x01
                            ];
                            socket.send(&dummy_query).await?;
                            let mut buf = [0u8; 512];
                            socket.recv(&mut buf).await?;
                            Ok::<(), std::io::Error>(())
                        }).await;

                        match udp_res {
                            Ok(Ok(_)) => start.elapsed().as_millis() as i64,
                            _ => -1,
                        }
                    }
                }
            };

            s.ping_ms = ping;
            s
        }));
    }

    let mut results = Vec::new();
    for t in tasks {
        if let Ok(item) = t.await {
            results.push(item);
        }
    }

    results.sort_by(|a, b| {
        match (a.ping_ms >= 0, b.ping_ms >= 0) {
            (true, true) => a.ping_ms.cmp(&b.ping_ms),
            (true, false) => std::cmp::Ordering::Less,
            (false, true) => std::cmp::Ordering::Greater,
            (false, false) => a.name.cmp(&b.name),
        }
    });

    Ok(results)
}

#[tauri::command]
pub async fn save_dns_settings(
    config: crate::state::DnsConfig,
    state: State<'_, AppState>,
) -> Result<ClientState, String> {
    let mut app_state = state.lock().await;
    app_state.dns_config = config;
    app_state.logs.push("[DNS] Smart DNS configuration saved.".to_string());
    Ok(app_state.clone())
}

#[tauri::command]
pub async fn get_dns_settings(
    state: State<'_, AppState>,
) -> Result<crate::state::DnsConfig, String> {
    let app_state = state.lock().await;
    Ok(app_state.dns_config.clone())
}

#[tauri::command]
pub async fn set_use_warp(
    enabled: bool,
    state: State<'_, AppState>,
) -> Result<ClientState, String> {
    let mut app_state = state.lock().await;
    if app_state.selected_mode == "static_ip" {
        app_state.use_warp = false;
        return Ok(app_state.clone());
    }
    app_state.use_warp = enabled;
    app_state.logs.push(format!("[WARP] Cloudflare WARP tunnel set to: {}", if enabled { "روشن (Enabled)" } else { "خاموش (Disabled)" }));
    Ok(app_state.clone())
}

#[tauri::command]
pub async fn fetch_client_bootstrap(
    state: State<'_, AppState>,
) -> Result<serde_json::Value, String> {
    let token_opt = {
        let s = state.lock().await;
        s.subscription_token.clone()
    };
    let token = token_opt.ok_or("نشست فعالی یافت نشد. لطفاً وارد حساب خود شوید.".to_string())?;

    match AuthManager::fetch_bootstrap(&token).await {
        Ok(data) => {
            let mut s = state.lock().await;
            if let Some(sub) = data.get("subscription") {
                if let Some(tier) = sub.get("tier").and_then(|v| v.as_str()) {
                    s.tier = tier.to_string();
                }
                if let Some(rem) = sub.get("remaining_bytes").and_then(|v| v.as_i64()) {
                    s.remaining_bytes = rem;
                }
                if let Some(exp) = sub.get("expires_at").and_then(|v| v.as_str()) {
                    s.expires_at = Some(exp.to_string());
                }
            }
            if let Some(user) = data.get("user") {
                if let Some(uname) = user
                    .get("username")
                    .and_then(|v| v.as_str())
                    .or_else(|| user.get("first_name").and_then(|v| v.as_str()))
                {
                    s.username = uname.to_string();
                }
            }
            if let Some(sub) = data.get("subscription") {
                if let Some(code) = sub.get("connect_code").and_then(|v| v.as_str()) {
                    s.connect_code = Some(code.to_string());
                }
                if let Some(pt) = sub.get("plan_tier").and_then(|v| v.as_str()) {
                    s.plan_tier = Some(pt.to_string());
                }
            }
            let refreshed_session = crate::auth::SessionData {
                auth_token: s
                    .auth_token
                    .clone()
                    .unwrap_or_else(|| format!("jwt_sentra_{}", token)),
                subscription_token: token.clone(),
                connect_code: s.connect_code.clone(),
                plan_tier: s.plan_tier.clone(),
                tier: s.tier.clone(),
                username: s.username.clone(),
                remaining_bytes: s.remaining_bytes,
                expires_at: s.expires_at.clone(),
            };
            let _ = AuthManager::save_session(&refreshed_session);
            let out_count = data
                .get("outbounds")
                .and_then(|v| v.as_array())
                .map(|a| a.len())
                .unwrap_or(0);
            s.logs.push(format!(
                "[INFO] [Sync] Bootstrap synced from server ({} active outbounds).",
                out_count
            ));
            Ok(data)
        }
        Err(err) => {
            if err.starts_with("AUTH_EXPIRED:") {
                AuthManager::clear_session();
                let mut s = state.lock().await;
                s.is_authenticated = false;
                s.auth_token = None;
                s.subscription_token = None;
            }
            Err(err)
        }
    }
}

#[tauri::command]
pub async fn ping_server_node(host: String, port: u16) -> Result<i64, String> {
    Ok(AuthManager::ping_tcp(&host, port).await)
}

#[tauri::command]
pub async fn donate_user_outbound(
    uri: String,
    name: Option<String>,
    note: Option<String>,
    state: State<'_, AppState>,
) -> Result<serde_json::Value, String> {
    let token = {
        let s = state.lock().await;
        s.subscription_token.clone()
    }
    .ok_or("ابتدا وارد حساب کاربری خود شوید.".to_string())?;

    let res = AuthManager::donate_outbound(&token, &uri, name.as_deref(), note.as_deref()).await?;
    let mut s = state.lock().await;
    s.logs.push("[INFO] [Donate] Outbound submitted for admin approval.".to_string());
    Ok(res)
}

#[tauri::command]
pub async fn get_my_donated_outbounds(
    state: State<'_, AppState>,
) -> Result<serde_json::Value, String> {
    let token = {
        let s = state.lock().await;
        s.subscription_token.clone()
    }
    .ok_or("ابتدا وارد حساب کاربری خود شوید.".to_string())?;

    AuthManager::get_my_donations(&token).await
}

#[tauri::command]
pub async fn save_personal_configs(configs_json: String) -> Result<(), String> {
    let path = AuthManager::personal_configs_path();
    std::fs::write(path, configs_json).map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn load_personal_configs() -> Result<String, String> {
    let path = AuthManager::personal_configs_path();
    if !path.exists() {
        return Ok("[]".to_string());
    }
    std::fs::read_to_string(path).map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn set_selected_outbound(
    outbound_id: Option<String>,
    personal_uri: Option<String>,
    state: State<'_, AppState>,
) -> Result<ClientState, String> {
    let mut s = state.lock().await;
    s.selected_outbound_id = outbound_id.clone();
    s.selected_personal_uri = personal_uri;
    s.logs.push(format!(
        "[CONFIG] Active outbound updated: {:?}",
        outbound_id.as_deref().unwrap_or("auto")
    ));
    Ok(s.clone())
}

#[tauri::command]
pub async fn save_persisted_session(
    app: AppHandle,
    session_json: String,
    state: State<'_, AppState>,
) -> Result<bool, String> {
    if let Ok(parsed) = serde_json::from_str::<crate::auth::SessionData>(&session_json) {
        let _ = AuthManager::save_session(&parsed);
        let mut s = state.lock().await;
        s.is_authenticated = true;
        s.auth_token = Some(parsed.auth_token);
        s.subscription_token = Some(parsed.subscription_token);
        s.connect_code = parsed.connect_code;
        s.plan_tier = parsed.plan_tier;
        s.tier = parsed.tier;
        s.username = parsed.username;
        s.remaining_bytes = parsed.remaining_bytes;
        s.expires_at = parsed.expires_at;
    }

    #[cfg(target_os = "android")]
    {
        use tauri_plugin_sentra_vpn::SentraVpnPluginExt;
        app.sentra_vpn().save_session(session_json)?;
    }
    #[cfg(not(target_os = "android"))]
    {
        let _ = app;
    }

    Ok(true)
}

#[tauri::command]
pub async fn load_persisted_session(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<Option<String>, String> {
    #[cfg(target_os = "android")]
    {
        use tauri_plugin_sentra_vpn::SentraVpnPluginExt;
        if let Ok(res) = app.sentra_vpn().load_session() {
            if res.found && !res.payload.trim().is_empty() {
                if let Ok(parsed) = serde_json::from_str::<crate::auth::SessionData>(&res.payload) {
                    let mut s = state.lock().await;
                    s.is_authenticated = true;
                    s.auth_token = Some(parsed.auth_token);
                    s.subscription_token = Some(parsed.subscription_token);
                    s.connect_code = parsed.connect_code;
                    s.plan_tier = parsed.plan_tier;
                    s.tier = parsed.tier;
                    s.username = parsed.username;
                    s.remaining_bytes = parsed.remaining_bytes;
                    s.expires_at = parsed.expires_at;
                }
                return Ok(Some(res.payload));
            }
        }
    }
    #[cfg(not(target_os = "android"))]
    {
        let _ = app;
    }

    if let Some(sess) = AuthManager::load_saved_session() {
        let mut s = state.lock().await;
        s.is_authenticated = true;
        s.auth_token = Some(sess.auth_token.clone());
        s.subscription_token = Some(sess.subscription_token.clone());
        s.connect_code = sess.connect_code.clone();
        s.plan_tier = sess.plan_tier.clone();
        s.tier = sess.tier.clone();
        s.username = sess.username.clone();
        s.remaining_bytes = sess.remaining_bytes;
        s.expires_at = sess.expires_at.clone();
        if let Ok(json_str) = serde_json::to_string(&sess) {
            return Ok(Some(json_str));
        }
    }

    Ok(None)
}

#[tauri::command]
pub async fn clear_persisted_session(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<bool, String> {
    AuthManager::clear_session();
    #[cfg(target_os = "android")]
    {
        use tauri_plugin_sentra_vpn::SentraVpnPluginExt;
        let _ = app.sentra_vpn().clear_session();
    }
    #[cfg(not(target_os = "android"))]
    {
        let _ = app;
    }

    let mut s = state.lock().await;
    s.is_authenticated = false;
    s.auth_token = None;
    s.subscription_token = None;
    s.connect_code = None;
    s.plan_tier = None;
    s.username = String::new();
    s.tier = String::new();
    s.expires_at = None;
    Ok(true)
}

#[tauri::command]
pub async fn fetch_client_state_from_server(
    state: State<'_, AppState>,
) -> Result<serde_json::Value, String> {
    let token = {
        let s = state.lock().await;
        s.subscription_token.clone()
    }
    .ok_or("نشست فعالی یافت نشد. لطفاً وارد حساب خود شوید.".to_string())?;

    AuthManager::fetch_client_sync_state(&token).await
}

#[tauri::command]
pub async fn sync_client_state_to_server(
    payload: serde_json::Value,
    state: State<'_, AppState>,
) -> Result<serde_json::Value, String> {
    let token = {
        let s = state.lock().await;
        s.subscription_token.clone()
    }
    .ok_or("نشست فعالی یافت نشد. لطفاً وارد حساب خود شوید.".to_string())?;

    AuthManager::push_client_sync_state(&token, payload).await
}

#[tauri::command]
pub async fn report_usage_heartbeat(
    mode: Option<String>,
    delta_upload_bytes: i64,
    delta_download_bytes: i64,
    state: State<'_, AppState>,
) -> Result<serde_json::Value, String> {
    let (token, active_mode) = {
        let s = state.lock().await;
        (s.subscription_token.clone(), s.selected_mode.clone())
    };
    let token = token.ok_or("نشست فعالی یافت نشد. لطفاً وارد حساب خود شوید.".to_string())?;
    let device_id = AuthManager::get_or_create_device_id();
    let mode_to_send = mode.unwrap_or(active_mode);

    let verdict = AuthManager::send_usage_heartbeat(
        &token,
        &device_id,
        &mode_to_send,
        delta_upload_bytes,
        delta_download_bytes,
    )
    .await?;

    if let Some(remaining) = verdict.get("remaining_bytes").and_then(|b| b.as_i64()) {
        let mut s = state.lock().await;
        s.remaining_bytes = remaining;
    }

    Ok(verdict)
}

fn validate_safe_https_url(raw: &str) -> Result<String, String> {
    let clean = raw.trim();
    if clean.is_empty() || clean.len() > 2048 {
        return Err("آدرس لینک نامعتبر است.".to_string());
    }
    if !clean.starts_with("https://") {
        return Err("فقط لینک‌های امن https:// مجاز هستند.".to_string());
    }
    if clean.chars().any(|c| {
        c.is_control()
            || c.is_whitespace()
            || matches!(
                c,
                '"' | '\'' | '`' | '&' | '|' | ';' | '<' | '>' | '^' | '%' | '$' | '(' | ')' | '{' | '}' | '\\'
            )
    }) {
        return Err("لینک شامل کاراکترهای غیرمجاز است.".to_string());
    }

    let without_scheme = &clean["https://".len()..];
    let authority = without_scheme.split('/').next().unwrap_or("");
    let host = authority.split(':').next().unwrap_or("");
    if authority.contains('@')
        || host.is_empty()
        || !host.contains('.')
        || !host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
    {
        return Err("دامنه لینک نامعتبر است.".to_string());
    }

    Ok(clean.to_string())
}

#[tauri::command]
pub async fn open_external_url(app: AppHandle, url: String) -> Result<bool, String> {
    let clean_url = validate_safe_https_url(&url)?;
    info!("Opening external URL in system browser: {}", clean_url);

    #[cfg(target_os = "android")]
    {
        use tauri_plugin_sentra_vpn::SentraVpnPluginExt;
        return app
            .sentra_vpn()
            .open_external_url(clean_url)
            .map(|res| res.success);
    }

    #[cfg(target_os = "windows")]
    {
        use crate::process_util::NoWindowCommandExt;
        let _ = &app;
        std::process::Command::new("cmd")
            .args(["/C", "start", "", &clean_url])
            .hide_console_window()
            .spawn()
            .map_err(|e| format!("خطا در باز کردن مرورگر ویندوز: {}", e))?;
        return Ok(true);
    }

    #[cfg(target_os = "macos")]
    {
        let _ = &app;
        std::process::Command::new("open")
            .arg(&clean_url)
            .spawn()
            .map_err(|e| format!("Failed to open browser: {}", e))?;
        return Ok(true);
    }

    #[cfg(all(unix, not(target_os = "macos"), not(target_os = "android")))]
    {
        let _ = &app;
        std::process::Command::new("xdg-open")
            .arg(&clean_url)
            .spawn()
            .map_err(|e| format!("Failed to open browser: {}", e))?;
        return Ok(true);
    }
}

#[tauri::command]
pub async fn check_singbox_health(app: AppHandle) -> Result<serde_json::Value, String> {
    #[cfg(target_os = "android")]
    {
        let _ = &app;
        return Ok(serde_json::json!({
            "ok": true,
            "available": true,
            "version": "libbox (Android)",
            "binaryPath": "embedded-libbox",
            "message": "Android embedded sing-box core (libbox) is ready."
        }));
    }

    #[cfg(not(target_os = "android"))]
    {
        let Some(bin_path) = VpnManager::locate_singbox_binary(Some(&app)) else {
            return Ok(serde_json::json!({
                "ok": false,
                "available": false,
                "version": serde_json::Value::Null,
                "binaryPath": serde_json::Value::Null,
                "message": "هسته sing-box در مسیر برنامه یافت نشد."
            }));
        };

        use crate::process_util::NoWindowCommandExt;
        let mut cmd = std::process::Command::new(&bin_path);
        cmd.arg("version").hide_console_window();

        match cmd.output() {
            Ok(out) if out.status.success() => {
                let stdout = String::from_utf8_lossy(&out.stdout);
                let first_line = stdout
                    .lines()
                    .find(|l| !l.trim().is_empty())
                    .unwrap_or("sing-box")
                    .trim()
                    .to_string();
                Ok(serde_json::json!({
                    "ok": true,
                    "available": true,
                    "version": first_line,
                    "binaryPath": bin_path.to_string_lossy().to_string(),
                    "message": "ok"
                }))
            }
            Ok(out) => {
                let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
                Ok(serde_json::json!({
                    "ok": false,
                    "available": false,
                    "version": serde_json::Value::Null,
                    "binaryPath": bin_path.to_string_lossy().to_string(),
                    "message": if stderr.is_empty() { "sing-box version check failed".to_string() } else { stderr }
                }))
            }
            Err(e) => Ok(serde_json::json!({
                "ok": false,
                "available": false,
                "version": serde_json::Value::Null,
                "binaryPath": bin_path.to_string_lossy().to_string(),
                "message": format!("خطا در اجرای sing-box: {}", e)
            })),
        }
    }
}

#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct SitePingResult {
    pub url: String,
    pub ok: bool,
    pub status_code: Option<u16>,
    pub latency_ms: Option<u64>,
    pub category: String, // "reachable" | "restricted" | "unreachable"
    pub message: String,
}

fn is_disallowed_ipv4(ip: std::net::Ipv4Addr) -> bool {
    let octets = ip.octets();
    ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_broadcast()
        || ip.is_multicast()
        || (octets[0] == 100 && (octets[1] & 0b1100_0000) == 64) // 100.64.0.0/10 CGNAT
        || octets[0] == 0
}

fn is_disallowed_ipv6(ip: std::net::Ipv6Addr) -> bool {
    if let Some(v4) = ip.to_ipv4() {
        return is_disallowed_ipv4(v4);
    }
    let seg0 = ip.segments()[0];
    ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        || (seg0 & 0xfe00) == 0xfc00 // fc00::/7 unique local
        || (seg0 & 0xffc0) == 0xfe80 // fe80::/10 link-local
}

pub fn validate_site_ping_url(raw: &str) -> Result<reqwest::Url, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 1024 {
        return Err("آدرس سایت نامعتبر است.".to_string());
    }
    if trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err("آدرس سایت شامل کاراکتر غیرمجاز است.".to_string());
    }

    let normalized = if trimmed.contains("://") {
        trimmed.to_string()
    } else {
        format!("https://{}", trimmed)
    };

    let parsed = reqwest::Url::parse(&normalized)
        .map_err(|_| "فرمت آدرس سایت معتبر نیست.".to_string())?;

    let scheme = parsed.scheme();
    if scheme != "http" && scheme != "https" {
        return Err("فقط آدرس‌های http و https مجاز هستند.".to_string());
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("آدرس سایت نباید شامل نام کاربری یا رمز عبور باشد.".to_string());
    }

    let host_raw = parsed
        .host_str()
        .ok_or_else(|| "دامنه سایت معتبر نیست.".to_string())?;
    let host_unbracketed = host_raw.trim_start_matches('[').trim_end_matches(']');

    if let Ok(ip) = host_unbracketed.parse::<std::net::IpAddr>() {
        let disallowed = match ip {
            std::net::IpAddr::V4(v4) => is_disallowed_ipv4(v4),
            std::net::IpAddr::V6(v6) => is_disallowed_ipv6(v6),
        };
        if disallowed {
            return Err("آی‌پی‌های محلی و خصوصی قابل تست نیستند.".to_string());
        }
    } else {
        let lower = host_unbracketed.trim_end_matches('.').to_ascii_lowercase();
        if lower.is_empty()
            || !lower.contains('.')
            || lower == "localhost"
            || lower.ends_with(".localhost")
            || lower.ends_with(".local")
            || lower.ends_with(".internal")
            || lower.ends_with(".home.arpa")
        {
            return Err("آدرس‌های داخلی و محلی قابل تست نیستند.".to_string());
        }
    }

    Ok(parsed)
}

pub fn classify_site_ping_status(code: u16) -> (&'static str, bool) {
    if (200..=399).contains(&code) {
        ("reachable", true)
    } else if code == 403 || code == 451 {
        ("restricted", false)
    } else {
        ("unreachable", false)
    }
}

async fn detect_active_local_proxy(
    active_proxy_port: u16,
    routing_mode: &str,
    local_http_port: u16,
) -> Option<String> {
    let mut candidates: Vec<String> = Vec::new();
    let mut push_unique = |port: u16| {
        if port == 0 {
            return;
        }
        let addr = format!("127.0.0.1:{}", port);
        if !candidates.contains(&addr) {
            candidates.push(addr);
        }
    };

    // Always prefer the dynamically allocated sing-box mixed proxy port first
    push_unique(active_proxy_port);
    if routing_mode == "system_proxy" || routing_mode == "proxy" {
        push_unique(local_http_port);
        push_unique(2080);
    } else {
        push_unique(2080);
    }

    for addr in candidates {
        let probe = tokio::time::timeout(
            std::time::Duration::from_millis(150),
            tokio::net::TcpStream::connect(&addr),
        )
        .await;
        if let Ok(Ok(_)) = probe {
            return Some(format!("http://{}", addr));
        }
    }
    None
}

#[tauri::command]
pub async fn check_site_ping(
    url: String,
    state: State<'_, AppState>,
) -> Result<SitePingResult, String> {
    let parsed_url = validate_site_ping_url(&url)?;
    let target_url = parsed_url.to_string();

    let (is_vpn_connected, active_proxy_port, routing_mode, local_http_port) = {
        let s = state.lock().await;
        (
            matches!(s.status, crate::state::ConnectionStatus::Connected),
            s.active_proxy_port,
            s.routing_mode.clone(),
            s.local_http_port,
        )
    };

    let total_timeout = std::time::Duration::from_secs(6);
    let redirect_policy = reqwest::redirect::Policy::custom(|attempt| {
        if attempt.previous().len() >= 5 {
            return attempt.stop();
        }
        if validate_site_ping_url(attempt.url().as_str()).is_err() {
            return attempt.error("Blocked redirect to disallowed host");
        }
        attempt.follow()
    });

    let mut builder = reqwest::Client::builder()
        .timeout(total_timeout)
        .connect_timeout(total_timeout)
        .redirect(redirect_policy)
        .user_agent("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36");

    if is_vpn_connected {
        if let Some(proxy_url) =
            detect_active_local_proxy(active_proxy_port, &routing_mode, local_http_port).await
        {
            if let Ok(proxy) = reqwest::Proxy::all(&proxy_url) {
                builder = builder.proxy(proxy);
            }
        }
    }

    let client = builder.build().map_err(|e| format!("خطا در ساخت کلاینت تست: {}", e))?;

    let start = std::time::Instant::now();
    let head_res = tokio::time::timeout(total_timeout, client.head(parsed_url.clone()).send()).await;

    let final_resp = match head_res {
        Ok(Ok(resp)) => {
            let status = resp.status().as_u16();
            if status == 405 || status == 501 {
                let remaining = total_timeout.saturating_sub(start.elapsed());
                if remaining.as_millis() > 100 {
                    match tokio::time::timeout(
                        remaining,
                        client
                            .get(parsed_url)
                            .header(reqwest::header::RANGE, "bytes=0-0")
                            .send(),
                    )
                    .await
                    {
                        Ok(Ok(get_resp)) => Ok(get_resp),
                        Ok(Err(e)) => Err(e.to_string()),
                        Err(_) => Err("timeout".to_string()),
                    }
                } else {
                    Ok(resp)
                }
            } else {
                Ok(resp)
            }
        }
        Ok(Err(e)) => Err(e.to_string()),
        Err(_) => Err("timeout".to_string()),
    };

    let elapsed_ms = start.elapsed().as_millis().max(1) as u64;

    match final_resp {
        Ok(resp) => {
            let code = resp.status().as_u16();
            drop(resp);
            let (category, ok) = classify_site_ping_status(code);
            let message = match category {
                "reachable" => format!("قابل دسترس ({} ms)", elapsed_ms),
                "restricted" => format!("محدودیت IP/تحریم (HTTP {})", code),
                _ => format!("عدم دسترسی (HTTP {})", code),
            };
            Ok(SitePingResult {
                url: target_url,
                ok,
                status_code: Some(code),
                latency_ms: Some(elapsed_ms),
                category: category.to_string(),
                message,
            })
        }
        Err(_) => Ok(SitePingResult {
            url: target_url,
            ok: false,
            status_code: None,
            latency_ms: None,
            category: "unreachable".to_string(),
            message: "عدم دسترسی / تایم‌اوت".to_string(),
        }),
    }
}

#[tauri::command]
pub async fn probe_gaming_dns(
    dns_ip: String,
    domains: Vec<String>,
    probe_port: u16,
    timeout_ms: Option<u64>,
) -> Result<crate::gaming_dns::GamingDnsProbeResult, String> {
    crate::gaming_dns::probe_gaming_dns_impl(
        &dns_ip,
        domains,
        probe_port,
        timeout_ms.unwrap_or(1400),
    )
    .await
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub async fn apply_gaming_dns(
    provider_id: String,
    provider_name: String,
    primary_dns: String,
    secondary_dns: String,
    game_id: String,
    game_name: String,
    optimization_type: Option<String>,
    app: AppHandle,
    state: State<'_, AppState>,
    gaming: State<'_, Arc<crate::gaming_dns::GamingDnsManager>>,
) -> Result<ClientState, String> {
    let _ = gaming
        .apply_gaming_dns(
            &app,
            state.inner(),
            provider_id,
            provider_name,
            primary_dns,
            secondary_dns,
            game_id,
            game_name,
            optimization_type,
        )
        .await?;
    let s = state.lock().await;
    Ok(s.clone())
}

#[tauri::command]
pub async fn restore_default_dns(
    app: AppHandle,
    state: State<'_, AppState>,
    gaming: State<'_, Arc<crate::gaming_dns::GamingDnsManager>>,
) -> Result<ClientState, String> {
    gaming
        .stop_gaming_dns_with_handle(Some(&app), state.inner())
        .await?;
    let s = state.lock().await;
    Ok(s.clone())
}

#[tauri::command]
pub async fn get_active_gaming_dns(
    state: State<'_, AppState>,
) -> Result<Option<crate::state::ActiveGamingDnsState>, String> {
    let s = state.lock().await;
    Ok(s.active_gaming_dns.clone())
}

#[tauri::command]
pub async fn probe_dns_udp(
    dns_ip: String,
    domains: Vec<String>,
    probe_port: u16,
    timeout_ms: Option<u64>,
) -> Result<crate::gaming_dns::GamingDnsProbeResult, String> {
    probe_gaming_dns(dns_ip, domains, probe_port, timeout_ms).await
}

#[tauri::command]
pub async fn start_singbox_profile(
    app: AppHandle,
    state: State<'_, AppState>,
    vpn: State<'_, Arc<VpnManager>>,
    gaming: State<'_, Arc<crate::gaming_dns::GamingDnsManager>>,
    connect_code: Option<String>,
) -> Result<ClientState, String> {
    connect_vpn(app, state, vpn, gaming, connect_code).await
}

#[tauri::command]
pub async fn stop_singbox_profile(
    app: AppHandle,
    state: State<'_, AppState>,
    vpn: State<'_, Arc<VpnManager>>,
) -> Result<ClientState, String> {
    disconnect_vpn(app, state, vpn).await
}

#[tauri::command]
pub async fn scan_installed_games() -> Result<Vec<crate::game_scanner::DetectedInstalledGame>, String> {
    tokio::task::spawn_blocking(crate::game_scanner::scan_installed_games_sync)
        .await
        .map_err(|e| format!("Failed to scan installed games: {}", e))
}

#[tauri::command]
pub async fn run_connection_diagnostics(
    app: AppHandle,
    state: State<'_, AppState>,
    vpn: State<'_, Arc<VpnManager>>,
) -> Result<crate::diagnostics::ConnectionDiagnosticsReport, String> {
    // Gracefully stop active sing-box session first if currently running
    let _ = vpn.stop_vpn(app, state.inner().clone()).await;
    let report = crate::diagnostics::run_full_diagnostics().await;
    {
        let mut s = state.lock().await;
        s.logs.push(format!(
            "[INFO] [Diagnostics] One-click troubleshooter completed (all_healthy={})",
            report.all_healthy
        ));
    }
    Ok(report)
}

#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct RaceLatencyTarget {
    pub id: String,
    pub host: String,
    pub port: u16,
}

#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct RaceLatencyResult {
    pub id: String,
    pub host: String,
    pub port: u16,
    pub latency_ms: Option<u64>,
    pub reachable: bool,
}

#[tauri::command]
pub fn get_iran_isp_profiles() -> Vec<sentra_core::isp::IranIspProfile> {
    sentra_core::isp::all_iran_isp_profiles()
}

#[tauri::command]
pub fn detect_iran_isp(
    asn: Option<u32>,
    as_organization: Option<String>,
    isp_id: Option<String>,
) -> sentra_core::isp::IspMatchResult {
    sentra_core::isp::resolve_iran_isp_or_adaptive(
        asn,
        as_organization.as_deref(),
        isp_id.as_deref(),
        None,
    )
}

#[tauri::command]
pub fn build_singbox_profile_native(
    request: sentra_core::config_gen::ProfileBuildRequest,
) -> Result<serde_json::Value, String> {
    sentra_core::config_gen::build_singbox_profile(&request)
}

#[tauri::command]
pub async fn race_server_latencies_native(
    targets: Vec<RaceLatencyTarget>,
    timeout_ms: Option<u64>,
) -> Result<Vec<RaceLatencyResult>, String> {
    let clamped_timeout = timeout_ms.unwrap_or(1800).clamp(250, 5000);
    let timeout_dur = std::time::Duration::from_millis(clamped_timeout);
    let semaphore = std::sync::Arc::new(tokio::sync::Semaphore::new(32));

    let mut handles = Vec::with_capacity(targets.len());
    for target in targets {
        let sem = std::sync::Arc::clone(&semaphore);
        handles.push(tokio::spawn(async move {
            let _permit = sem.acquire_owned().await.ok();
            let host = target.host.trim().to_string();
            if host.is_empty() || target.port == 0 {
                return RaceLatencyResult {
                    id: target.id,
                    host,
                    port: target.port,
                    latency_ms: None,
                    reachable: false,
                };
            }

            let start = std::time::Instant::now();
            let res = tokio::time::timeout(
                timeout_dur,
                tokio::net::TcpStream::connect((host.as_str(), target.port)),
            )
            .await;

            match res {
                Ok(Ok(_stream)) => {
                    let ms = start.elapsed().as_millis().max(1) as u64;
                    RaceLatencyResult {
                        id: target.id,
                        host,
                        port: target.port,
                        latency_ms: Some(ms),
                        reachable: true,
                    }
                }
                _ => RaceLatencyResult {
                    id: target.id,
                    host,
                    port: target.port,
                    latency_ms: None,
                    reachable: false,
                },
            }
        }));
    }

    let mut results = Vec::with_capacity(handles.len());
    for handle in handles {
        if let Ok(item) = handle.await {
            results.push(item);
        }
    }

    results.sort_by_key(|r| r.latency_ms.unwrap_or(u64::MAX));
    Ok(results)
}

#[tauri::command]
pub fn fastpath_self_test() -> sentra_core::fastpath::FastPathSelfTestReport {
    sentra_core::fastpath::run_self_test()
}

#[tauri::command]
pub async fn get_cached_nodes() -> Result<crate::config_manager::CachedNodesEnvelope, String> {
    let app_dir = AuthManager::app_data_dir();
    Ok(crate::config_manager::ConfigManager::load_cached_nodes(&app_dir).unwrap_or_default())
}

#[tauri::command]
pub async fn refresh_nodes_pool() -> Result<Vec<serde_json::Value>, String> {
    let app_dir = AuthManager::app_data_dir();
    crate::api_endpoint_resolver::ApiEndpointResolver::fetch_public_nodes_with_failover(&app_dir)
        .await
}

#[tauri::command]
pub async fn race_smart_dns(
    isp_hint: Option<String>,
    timeout_ms: Option<u64>,
) -> Result<crate::gaming_dns::SmartDnsRaceReport, String> {
    Ok(crate::gaming_dns::race_smart_dns_resolvers(
        isp_hint.as_deref(),
        timeout_ms.unwrap_or(1500),
    )
    .await)
}

#[tauri::command]
pub async fn get_routing_intelligence(
    force_refresh: Option<bool>,
) -> Result<crate::gaming_dns::CachedIntelligenceEnvelope, String> {
    let app_dir = AuthManager::app_data_dir();
    if !force_refresh.unwrap_or(false) {
        if let Some(cached) = crate::gaming_dns::load_cached_intelligence(&app_dir) {
            return Ok(cached);
        }
    }
    let urls = crate::api_endpoint_resolver::ApiEndpointResolver::ordered_base_urls();
    crate::gaming_dns::sync_routing_intelligence(&app_dir, &urls).await
}

fn find_free_all_interfaces_port() -> Result<u16, String> {
    let listener = std::net::TcpListener::bind(("0.0.0.0", 0))
        .map_err(|e| format!("خطا در اختصاص پورت شبکه محلی: {}", e))?;
    let port = listener
        .local_addr()
        .map_err(|e| format!("خطا در خواندن پورت شبکه محلی: {}", e))?
        .port();
    drop(listener);
    Ok(port)
}

#[tauri::command]
pub async fn import_offline_bridge_blob(
    blob: String,
    pubkey_override: Option<String>,
    connect_now: Option<bool>,
    app: AppHandle,
    state: State<'_, AppState>,
    vpn: State<'_, Arc<VpnManager>>,
) -> Result<serde_json::Value, String> {
    let payload = crate::bridge::verify_and_parse_bridge_blob(
        &blob,
        pubkey_override.as_deref(),
        None,
    )?;

    let relay_vals: Vec<serde_json::Value> = payload
        .relays
        .iter()
        .filter_map(|r| serde_json::to_value(r).ok())
        .collect();
    let node_vals: Vec<serde_json::Value> = payload
        .nodes
        .iter()
        .filter_map(|n| serde_json::to_value(n).ok())
        .collect();

    let (relay_mode, split, routing_mode, proxy_port, clash_port) = {
        let mut s = state.lock().await;
        s.imported_bridge_relays = relay_vals.clone();
        s.imported_bridge_nodes = node_vals.clone();
        if !relay_vals.is_empty() {
            s.relay_mode = true;
        }
        s.logs.push(format!(
            "[INFO] [Bridge] Verified offline signed bundle (relays={}, nodes={}).",
            relay_vals.len(),
            node_vals.len()
        ));
        (
            s.relay_mode,
            s.split_tunneling,
            s.routing_mode.clone(),
            s.active_proxy_port,
            s.active_clash_port,
        )
    };

    if connect_now.unwrap_or(false) && !node_vals.is_empty() {
        let cfg = crate::config_manager::ConfigManager::build_offline_bridge_singbox_config(
            &relay_vals,
            &node_vals,
            relay_mode,
            split,
            &routing_mode,
            proxy_port,
            clash_port,
        )?;
        vpn.start_custom_singbox_config(
            app,
            state.inner().clone(),
            cfg,
            "offline_bridge",
            "Offline Bridge",
        )
        .await?;
    }

    Ok(serde_json::json!({
        "ok": true,
        "version": payload.version,
        "issued_at": payload.issued_at,
        "expires_at": payload.expires_at,
        "relays_count": relay_vals.len(),
        "nodes_count": node_vals.len(),
        "relay_mode": relay_mode
    }))
}

#[tauri::command]
pub async fn bootstrap_bridge_dns_txt(
    domain: String,
    pubkey_override: Option<String>,
    connect_now: Option<bool>,
    app: AppHandle,
    state: State<'_, AppState>,
    vpn: State<'_, Arc<VpnManager>>,
) -> Result<serde_json::Value, String> {
    let resolved_domain =
        crate::api_endpoint_resolver::ApiEndpointResolver::resolve_bridge_dns_host(Some(&domain));
    let (raw_blob, _payload) =
        crate::bridge::fetch_bridge_via_dns_txt(&resolved_domain, pubkey_override.as_deref()).await?;

    let mut summary = import_offline_bridge_blob(
        raw_blob.clone(),
        pubkey_override,
        connect_now,
        app,
        state,
        vpn,
    )
    .await?;
    if let Some(obj) = summary.as_object_mut() {
        obj.insert("domain".to_string(), serde_json::json!(resolved_domain));
        obj.insert("blob_preview".to_string(), serde_json::json!(raw_blob.chars().take(48).collect::<String>()));
    }
    Ok(summary)
}

#[tauri::command]
pub async fn set_relay_mode(
    enabled: bool,
    state: State<'_, AppState>,
) -> Result<ClientState, String> {
    let mut s = state.lock().await;
    s.relay_mode = enabled;
    s.logs.push(format!(
        "[CONFIG] Domestic relay detour chain set to: {}",
        if enabled { "ON" } else { "OFF" }
    ));
    Ok(s.clone())
}

#[tauri::command]
pub async fn toggle_lan_share(
    enabled: bool,
    app: AppHandle,
    state: State<'_, AppState>,
    vpn: State<'_, Arc<VpnManager>>,
) -> Result<crate::bridge::LanShareInfo, String> {
    if !enabled {
        let was_connected = {
            let mut s = state.lock().await;
            s.lan_share = None;
            s.logs.push("[INFO] [LAN] Local network proxy sharing disabled.".to_string());
            matches!(
                s.status,
                crate::state::ConnectionStatus::Connected
                    | crate::state::ConnectionStatus::Connecting
            )
        };
        if was_connected {
            let _ = vpn
                .reload_active_tunnel_with_lan_share(app, state.inner().clone())
                .await;
        }
        return Ok(crate::bridge::LanShareInfo::default());
    }

    let is_connected = {
        let s = state.lock().await;
        matches!(
            s.status,
            crate::state::ConnectionStatus::Connected
                | crate::state::ConnectionStatus::Connecting
        )
    };
    if !is_connected {
        return Err("برای اشتراک‌گذاری اتصال در شبکه محلی ابتدا VPN را متصل کنید.".to_string());
    }

    let ip = crate::bridge::detect_active_lan_ipv4()?;
    let port = find_free_all_interfaces_port()?;
    let (username, password) = crate::bridge::generate_lan_credentials();
    let qr_payload = crate::bridge::encode_lan_bridge_qr(&ip, port, &username, &password);

    let info = crate::bridge::LanShareInfo {
        enabled: true,
        ip: ip.clone(),
        port,
        username,
        password,
        qr_payload,
        peers_count: 0,
    };

    {
        let mut s = state.lock().await;
        s.lan_share = Some(info.clone());
        s.logs.push(format!(
            "[INFO] [LAN] Authenticated local hotspot bridge ready on {}:{}",
            ip, port
        ));
    }

    vpn.reload_active_tunnel_with_lan_share(app, state.inner().clone())
        .await?;
    Ok(info)
}

#[tauri::command]
pub async fn get_lan_share_status(
    state: State<'_, AppState>,
    vpn: State<'_, Arc<VpnManager>>,
) -> Result<Option<crate::bridge::LanShareInfo>, String> {
    let mut current = {
        let s = state.lock().await;
        s.lan_share.clone()
    };
    if let Some(ref mut info) = current {
        if info.enabled {
            info.peers_count = vpn.query_lan_peers_count(state.inner()).await;
        }
    }
    Ok(current)
}

#[tauri::command]
pub fn parse_lan_bridge_qr(qr_payload: String) -> Result<crate::bridge::LanBridgeTarget, String> {
    crate::bridge::parse_lan_bridge_qr(&qr_payload)
}

#[tauri::command]
pub async fn connect_via_lan_bridge(
    qr_payload: String,
    app: AppHandle,
    state: State<'_, AppState>,
    vpn: State<'_, Arc<VpnManager>>,
) -> Result<ClientState, String> {
    let target = crate::bridge::parse_lan_bridge_qr(&qr_payload)?;
    let (split, routing_mode, proxy_port, clash_port) = {
        let s = state.lock().await;
        (
            s.split_tunneling,
            s.routing_mode.clone(),
            s.active_proxy_port,
            s.active_clash_port,
        )
    };
    let cfg = crate::config_manager::ConfigManager::build_lan_proxy_singbox_config(
        &target,
        split,
        &routing_mode,
        proxy_port,
        clash_port,
    );
    vpn.start_custom_singbox_config(
        app,
        state.inner().clone(),
        cfg,
        "lan_bridge",
        &format!("LAN Bridge ({}:{})", target.ip, target.port),
    )
    .await?;

    let s = state.lock().await;
    Ok(s.clone())
}

#[tauri::command]
pub async fn share_installed_apk(app: AppHandle) -> Result<serde_json::Value, String> {
    #[cfg(target_os = "android")]
    {
        use tauri_plugin_sentra_vpn::SentraVpnPluginExt;
        let res = app.sentra_vpn().share_installed_apk()?;
        Ok(serde_json::json!({
            "success": res.success,
            "file_name": res.file_name,
            "size_bytes": res.size_bytes
        }))
    }
    #[cfg(not(target_os = "android"))]
    {
        let _ = app;
        Err("اشتراک‌گذاری آفلاین فایل نصبی APK فقط در دستگاه اندروید پشتیبانی می‌شود.".to_string())
    }
}

#[tauri::command]
pub async fn start_webrtc_peer_forwarder(
    connect_tunnel: Option<bool>,
    app: AppHandle,
    state: State<'_, AppState>,
    vpn: State<'_, Arc<VpnManager>>,
) -> Result<serde_json::Value, String> {
    let (socks_port, ws_port, ws_token) = vpn.start_peer_webrtc_forwarder().await?;
    if connect_tunnel.unwrap_or(true) {
        let (split, routing_mode, proxy_port, clash_port) = {
            let s = state.lock().await;
            (
                s.split_tunneling,
                s.routing_mode.clone(),
                s.active_proxy_port,
                s.active_clash_port,
            )
        };
        let cfg = crate::config_manager::ConfigManager::build_webrtc_peer_singbox_config(
            socks_port,
            split,
            &routing_mode,
            proxy_port,
            clash_port,
        );
        vpn.start_custom_singbox_config(
            app,
            state.inner().clone(),
            cfg,
            "webrtc_peer",
            "WebRTC Volunteer Bridge",
        )
        .await?;
    }
    Ok(serde_json::json!({
        "socks_port": socks_port,
        "ws_port": ws_port,
        "ws_token": ws_token
    }))
}

#[tauri::command]
pub async fn start_volunteer_relay_bridge(
    target_host: String,
    target_port: u16,
    allowlist: Vec<crate::bridge::AllowedRelayTarget>,
    daily_cap_gb: u8,
    max_mbps: u8,
    vpn: State<'_, Arc<VpnManager>>,
) -> Result<crate::bridge::VolunteerBridgeStats, String> {
    vpn.start_volunteer_bridge(&target_host, target_port, &allowlist, daily_cap_gb, max_mbps)
        .await
}

#[tauri::command]
pub async fn stop_volunteer_relay_bridge(vpn: State<'_, Arc<VpnManager>>) -> Result<bool, String> {
    vpn.stop_volunteer_bridge().await;
    Ok(true)
}

#[tauri::command]
pub async fn get_volunteer_bridge_stats(
    vpn: State<'_, Arc<VpnManager>>,
) -> Result<crate::bridge::VolunteerBridgeStats, String> {
    Ok(vpn.get_volunteer_bridge_stats().await)
}

#[tauri::command]
pub async fn race_gaming_dns(
    game_id: String,
    auth_domains: Vec<String>,
    candidates: Option<Vec<crate::dns_racer::GamingDnsCandidate>>,
    timeout_ms: Option<u64>,
) -> Result<crate::dns_racer::GamingDnsRaceReport, String> {
    Ok(
        crate::dns_racer::race_gaming_dns_native(game_id, auth_domains, candidates, timeout_ms)
            .await,
    )
}

#[tauri::command]
pub async fn analyze_game_routes(
    game_id: String,
    candidate_nodes: Vec<crate::gaming_routes::GameRouteCandidate>,
    direct_targets: Option<Vec<crate::gaming_routes::GameRouteCandidate>>,
    timeout_ms: Option<u64>,
) -> Result<crate::gaming_routes::GameRouteAnalysisReport, String> {
    Ok(crate::gaming_routes::analyze_game_routes_native(
        game_id,
        candidate_nodes,
        direct_targets,
        timeout_ms,
    )
    .await)
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub async fn build_per_game_gaming_config(
    mode: String,
    game_id: Option<String>,
    process_names: Option<Vec<String>>,
    auth_domains: Option<Vec<String>>,
    gaming_outbound: Option<serde_json::Value>,
    gaming_outbound_json: Option<String>,
    anti_sanction_dns: Option<String>,
    per_game_tunnel: Option<bool>,
    custom_mtu: Option<u16>,
    state: State<'_, AppState>,
) -> Result<serde_json::Value, String> {
    let (proxy_port, clash_port, saved_mtu, saved_per_game) = {
        let mut s = state.lock().await;
        if let Some(mtu) = custom_mtu {
            s.custom_mtu = Some(mtu.clamp(1280, 1420));
        }
        if let Some(flag) = per_game_tunnel {
            s.per_game_tunnel = flag;
        }
        if let Some(ref gid) = game_id {
            let trimmed = gid.trim();
            s.active_game_id = if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_string())
            };
        }
        (
            s.active_proxy_port,
            s.active_clash_port,
            s.custom_mtu,
            s.per_game_tunnel,
        )
    };

    let explicit_processes = process_names.unwrap_or_default();
    let effective_processes = crate::game_profiles::resolve_effective_process_names(
        game_id.as_deref(),
        &explicit_processes,
    );

    let mut effective_domains = auth_domains.unwrap_or_default();
    if effective_domains.is_empty() {
        if let Some(profile) = game_id
            .as_deref()
            .and_then(crate::game_profiles::find_game_profile)
        {
            effective_domains = profile.auth_domains;
        }
    }

    let resolved_outbound = match gaming_outbound {
        Some(v) => Some(v),
        None => match gaming_outbound_json.as_deref().map(str::trim) {
            Some(raw) if !raw.is_empty() => Some(
                serde_json::from_str::<serde_json::Value>(raw)
                    .map_err(|e| format!("پیکربندی نود گیمینگ (JSON) نامعتبر است: {}", e))?,
            ),
            _ => None,
        },
    };

    let normalized = mode.trim().to_ascii_lowercase();
    if normalized == "auth_only" || normalized == "gaming_dns" {
        let dns_ip = anti_sanction_dns.as_deref().unwrap_or("10.202.10.10");
        return Ok(
            crate::config_manager::ConfigManager::build_auth_only_anti_sanction_config(
                &effective_domains,
                dns_ip,
                resolved_outbound,
                proxy_port,
                clash_port,
            ),
        );
    }

    let outbound = resolved_outbound.ok_or_else(|| {
        "ساختار نود گیمینگ (gaming_outbound) برای تونل اختصاصی بازی الزامی است.".to_string()
    })?;
    let effective_per_game = per_game_tunnel.unwrap_or(saved_per_game);
    let effective_mtu = custom_mtu.or(saved_mtu);
    Ok(
        crate::config_manager::ConfigManager::build_per_game_wireguard_config_with_options(
            outbound,
            &effective_processes,
            &effective_domains,
            anti_sanction_dns.as_deref(),
            effective_per_game,
            effective_mtu,
            (proxy_port, clash_port),
        ),
    )
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub async fn start_per_game_tunnel(
    config_json: String,
    mode_label: Option<String>,
    server_label: Option<String>,
    game_id: Option<String>,
    per_game_tunnel: Option<bool>,
    allowed_packages: Option<Vec<String>>,
    allowed_game_packages: Option<Vec<String>>,
    app: AppHandle,
    state: State<'_, AppState>,
    vpn: State<'_, Arc<VpnManager>>,
) -> Result<bool, String> {
    let parsed: serde_json::Value = serde_json::from_str(&config_json)
        .map_err(|e| format!("پیکربندی JSON تونل گیمینگ نامعتبر است: {}", e))?;
    let mode = mode_label.unwrap_or_else(|| "gaming_wireguard".to_string());
    let server = server_label.unwrap_or_else(|| "Sentra Gaming".to_string());
    let use_per_game = per_game_tunnel.unwrap_or(true);
    let explicit_pkgs = allowed_game_packages.or(allowed_packages).unwrap_or_default();
    let pkgs = if use_per_game {
        crate::game_profiles::resolve_effective_android_packages(
            game_id.as_deref(),
            &explicit_pkgs,
        )
    } else {
        Vec::new()
    };
    vpn.start_custom_singbox_config_with_apps(
        app,
        state.inner().clone(),
        parsed,
        &mode,
        &server,
        pkgs,
    )
    .await?;
    Ok(true)
}

#[tauri::command]
pub async fn scan_gaming_warp_endpoints(
    warp_private_key: String,
    warp_peer_public_key: String,
    reserved_bytes: Option<Vec<u8>>,
    candidate_endpoints: Option<Vec<String>>,
) -> Result<crate::warp_scanner::WarpEndpointScanReport, String> {
    crate::warp_scanner::scan_gaming_warp_endpoints_native(
        warp_private_key,
        warp_peer_public_key,
        reserved_bytes,
        candidate_endpoints,
    )
    .await
}

#[tauri::command]
pub async fn set_preferred_gaming_route(
    preferred_warp_endpoint: Option<String>,
    gaming_node_id: Option<String>,
    state: State<'_, AppState>,
) -> Result<bool, String> {
    let mut s = state.lock().await;
    s.preferred_warp_endpoint = preferred_warp_endpoint
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty());
    s.gaming_node_id = gaming_node_id
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty());
    Ok(true)
}

#[tauri::command]
pub async fn discover_optimal_line_mtu(
    target_host: Option<String>,
    apply_to_state: Option<bool>,
    state: State<'_, AppState>,
) -> Result<crate::mtu_probe::LineMtuDiscoveryReport, String> {
    let report = crate::mtu_probe::discover_optimal_line_mtu_native(target_host).await?;
    if apply_to_state.unwrap_or(true) {
        let mut s = state.lock().await;
        s.custom_mtu = Some(report.recommended_wg_mtu);
    }
    Ok(report)
}

#[tauri::command]
pub async fn get_windows_net_boost_status() -> Result<crate::windows_net_opt::WindowsNetBoostStatus, String>
{
    let app_dir = crate::auth::AuthManager::app_data_dir();
    Ok(crate::windows_net_opt::get_windows_net_boost_status_native(&app_dir))
}

#[tauri::command]
pub async fn apply_windows_net_boost(
    game_exe_names: Option<Vec<String>>,
) -> Result<crate::windows_net_opt::WindowsNetBoostStatus, String> {
    let app_dir = crate::auth::AuthManager::app_data_dir();
    let names = game_exe_names.unwrap_or_default();
    crate::windows_net_opt::apply_windows_net_boost_native(&app_dir, &names)
}

#[tauri::command]
pub async fn restore_windows_net_boost() -> Result<crate::windows_net_opt::WindowsNetBoostStatus, String>
{
    let app_dir = crate::auth::AuthManager::app_data_dir();
    crate::windows_net_opt::restore_windows_net_boost_native(&app_dir)
}

#[tauri::command]
pub async fn get_curated_game_profiles() -> Result<Vec<crate::game_profiles::CuratedGameProfile>, String>
{
    Ok(crate::game_profiles::list_curated_game_profiles())
}

#[tauri::command]
pub async fn get_gaming_fallback_state(
    vpn: State<'_, Arc<VpnManager>>,
) -> Result<crate::gaming_fallback::GamingFallbackSnapshot, String> {
    Ok(vpn.get_gaming_fallback_snapshot().await)
}

#[tauri::command]
pub async fn set_gaming_fallback_tier_lock(
    locked_tier: Option<crate::gaming_fallback::GamingFallbackTier>,
    vpn: State<'_, Arc<VpnManager>>,
) -> Result<crate::gaming_fallback::GamingFallbackSnapshot, String> {
    Ok(vpn.set_gaming_fallback_tier_lock(locked_tier).await)
}

#[tauri::command]
pub async fn get_control_plane_status() -> Result<crate::api_endpoint_resolver::ControlPlaneStatus, String>
{
    Ok(crate::api_endpoint_resolver::ApiEndpointResolver::get_control_plane_status())
}

#[cfg(test)]
mod site_ping_tests {
    use super::*;

    #[test]
    fn validates_public_urls_and_normalizes_missing_scheme() {
        let u1 = validate_site_ping_url("gemini.google.com").expect("domain without scheme");
        assert_eq!(u1.as_str(), "https://gemini.google.com/");

        let u2 = validate_site_ping_url("https://www.tradingview.com/chart").expect("full https url");
        assert_eq!(u2.scheme(), "https");
        assert_eq!(u2.host_str(), Some("www.tradingview.com"));
    }

    #[test]
    fn blocks_non_http_schemes_and_private_or_metadata_hosts() {
        for bad in [
            "",
            "file:///etc/passwd",
            "javascript:alert(1)",
            "ftp://example.com",
            "https://user:pass@example.com",
            "http://localhost:3000",
            "http://127.0.0.1:2080",
            "http://169.254.169.254/latest/meta-data/",
            "http://10.0.0.1",
            "http://192.168.1.1",
            "http://[::1]/",
            "http://intranet",
        ] {
            assert!(
                validate_site_ping_url(bad).is_err(),
                "Expected URL to be blocked: {}",
                bad
            );
        }
    }

    #[test]
    fn classifies_http_status_codes_correctly() {
        assert_eq!(classify_site_ping_status(200), ("reachable", true));
        assert_eq!(classify_site_ping_status(302), ("reachable", true));
        assert_eq!(classify_site_ping_status(403), ("restricted", false));
        assert_eq!(classify_site_ping_status(451), ("restricted", false));
        assert_eq!(classify_site_ping_status(503), ("unreachable", false));
    }
}

