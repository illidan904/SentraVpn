#[cfg(target_os = "android")]
pub mod android_tun_spawn;
pub mod api_endpoint_resolver;
pub mod auth;
pub mod bridge;
pub mod commands;
pub mod config_manager;
pub mod device_id;
pub mod diagnostics;
pub mod dns_racer;
pub mod error;
pub mod error_reporter;
pub mod game_profiles;
pub mod game_scanner;
pub mod gaming_dns;
pub mod gaming_fallback;
pub mod gaming_routes;
pub mod hiddify_parity;
pub mod local_proxy;
pub mod mtu_probe;
pub mod process_util;
pub mod sandbox;
pub mod state;
pub mod sysproxy;
pub mod telemetry;
pub mod vpn_manager;
pub mod warp_scanner;
pub mod watchdog;
pub mod windows_net_opt;

use auth::AuthManager;
use gaming_dns::GamingDnsManager;
use state::{AppState, ClientState};
use std::sync::Arc;
use tauri::{Emitter, Manager};
use tokio::sync::Mutex;
use tracing::info;
use vpn_manager::VpnManager;

#[cfg(desktop)]
fn setup_desktop_tray(
    app: &tauri::App,
    vpn_manager: Arc<VpnManager>,
    gaming_manager: Arc<GamingDnsManager>,
    app_state: AppState,
) -> tauri::Result<()> {
    use tauri::menu::{Menu, MenuItem};
    use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};

    let open_item = MenuItem::with_id(app, "tray_open", "Open Sentra", true, None::<&str>)?;
    let toggle_item =
        MenuItem::with_id(app, "tray_toggle", "Connect / Disconnect", true, None::<&str>)?;
    let quit_item = MenuItem::with_id(app, "tray_quit", "Quit", true, None::<&str>)?;

    let menu = Menu::with_items(app, &[&open_item, &toggle_item, &quit_item])?;

    let mut builder = TrayIconBuilder::with_id("sentra-tray")
        .menu(&menu)
        .tooltip("Sentra Connect")
        .show_menu_on_left_click(false)
        .on_menu_event(move |app_handle, event| match event.id.as_ref() {
            "tray_open" => {
                if let Some(win) = app_handle.get_webview_window("main") {
                    let _ = win.unminimize();
                    let _ = win.show();
                    let _ = win.set_focus();
                }
            }
            "tray_toggle" => {
                let vpn = Arc::clone(&vpn_manager);
                let gaming = Arc::clone(&gaming_manager);
                let state = Arc::clone(&app_state);
                let handle = app_handle.clone();
                tauri::async_runtime::spawn(async move {
                    let is_active = {
                        let s = state.lock().await;
                        matches!(
                            s.status,
                            state::ConnectionStatus::Connected
                                | state::ConnectionStatus::Connecting
                        )
                    };
                    if is_active {
                        let _ = vpn.stop_vpn(handle, state).await;
                    } else {
                        let _ = gaming.stop_gaming_dns(&state).await;
                        let _ = vpn.start_vpn(handle, state).await;
                    }
                });
            }
            "tray_quit" => {
                info!("Tray Quit triggered: disconnecting VPN & running silent network/core cleanup...");
                let vpn = Arc::clone(&vpn_manager);
                let gaming = Arc::clone(&gaming_manager);
                let state = Arc::clone(&app_state);
                let handle = app_handle.clone();
                tauri::async_runtime::spawn(async move {
                    let _ = gaming.stop_gaming_dns(&state).await;
                    let _ = vpn.stop_vpn(handle.clone(), state).await;
                    vpn.cleanup_network_and_core().await;
                    handle.exit(0);
                });
            }
            _ => {}
        })
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                let app_handle = tray.app_handle();
                if let Some(win) = app_handle.get_webview_window("main") {
                    let _ = win.unminimize();
                    let _ = win.show();
                    let _ = win.set_focus();
                }
            }
        });

    if let Some(icon) = app.default_window_icon().cloned() {
        builder = builder.icon(icon);
    }

    let _tray = builder.build(app)?;
    Ok(())
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "info,sentra_connect=debug".into()),
        )
        .init();

    info!("Initializing Sentra Connect Tauri v2 Application...");
    error_reporter::install_panic_hook();

    // Safe startup reset: Ensure System Proxy is clean if prior run terminated abnormally
    let _ = sysproxy::disable_system_proxy();

    let mut initial_state = ClientState::default();

    // Check for saved persistent session
    if let Some(session) = AuthManager::load_saved_session() {
        info!("Restoring persistent session for user: {}", session.username);
        initial_state.is_authenticated = true;
        initial_state.auth_token = Some(session.auth_token);
        initial_state.subscription_token = Some(session.subscription_token);
        initial_state.connect_code = session.connect_code;
        initial_state.plan_tier = session.plan_tier;
        initial_state.tier = session.tier;
        initial_state.username = session.username;
        initial_state.remaining_bytes = session.remaining_bytes;
        initial_state
            .logs
            .push("[INFO] [Auth] Restored active session from local storage.".to_string());
    }

    let app_state: AppState = Arc::new(Mutex::new(initial_state));
    let vpn_manager = Arc::new(VpnManager::new());
    let gaming_dns_manager = Arc::new(GamingDnsManager::new());

    let vpn_for_tray = Arc::clone(&vpn_manager);
    let gaming_for_tray = Arc::clone(&gaming_dns_manager);
    let state_for_tray = Arc::clone(&app_state);

    let vpn_for_watchdog = Arc::clone(&vpn_manager);
    let state_for_watchdog = Arc::clone(&app_state);

    let vpn_for_close = Arc::clone(&vpn_manager);
    let gaming_for_close = Arc::clone(&gaming_dns_manager);
    let state_for_close = Arc::clone(&app_state);

    let vpn_for_exit = Arc::clone(&vpn_manager);
    let gaming_for_exit = Arc::clone(&gaming_dns_manager);
    let state_for_exit = Arc::clone(&app_state);

    let app = tauri::Builder::default()
        .plugin(tauri_plugin_sentra_vpn::init())
        .manage(app_state)
        .manage(vpn_manager)
        .manage(gaming_dns_manager)
        .setup(move |app| {
            // Startup check: immediately clear any leftover 127.0.0.1:2080 / 10809 proxy from a prior crash
            sysproxy::cleanup_stale_sentra_proxy_on_startup();

            // Non-blocking anti-censorship endpoints.json refresh + cached_nodes preload + +/-20% jittered background node sync
            let nodes_poll_handle = app.handle().clone();
            tauri::async_runtime::spawn(async move {
                let _ = api_endpoint_resolver::ApiEndpointResolver::refresh_from_github(false).await;
                let app_dir = AuthManager::app_data_dir();
                if let Some(cached) = config_manager::ConfigManager::load_cached_nodes(&app_dir) {
                    if !cached.nodes.is_empty() {
                        let _ = nodes_poll_handle.emit("nodes-pool-refreshed", &cached.nodes);
                    }
                }
                loop {
                    if let Ok(nodes) =
                        api_endpoint_resolver::ApiEndpointResolver::fetch_public_nodes_with_failover(
                            &app_dir,
                        )
                        .await
                    {
                        if !nodes.is_empty() {
                            let _ = nodes_poll_handle.emit("nodes-pool-refreshed", &nodes);
                        }
                    }
                    let wait_secs =
                        api_endpoint_resolver::ApiEndpointResolver::compute_jittered_interval_secs(300);
                    tokio::time::sleep(std::time::Duration::from_secs(wait_secs)).await;
                }
            });

            // Non-blocking startup Smart DNS RTT race + periodic /v1/intelligence ETag pull
            let intel_handle = app.handle().clone();
            tauri::async_runtime::spawn(async move {
                let dns_report = gaming_dns::race_smart_dns_resolvers(None, 1500).await;
                let _ = intel_handle.emit("smart-dns-raced", &dns_report);

                let app_dir = AuthManager::app_data_dir();
                loop {
                    let urls = api_endpoint_resolver::ApiEndpointResolver::ordered_base_urls();
                    if let Ok(intel) = gaming_dns::sync_routing_intelligence(&app_dir, &urls).await {
                        let _ = intel_handle.emit("routing-intelligence-updated", &intel);
                    }
                    let wait_secs =
                        api_endpoint_resolver::ApiEndpointResolver::compute_jittered_interval_secs(
                            3600,
                        );
                    tokio::time::sleep(std::time::Duration::from_secs(wait_secs)).await;
                }
            });

            #[cfg(desktop)]
            {
                if let Err(err) = app.handle().plugin(tauri_plugin_updater::Builder::new().build()) {
                    tracing::warn!("Desktop auto-updater plugin not active: {}", err);
                }
                if let Err(err) = setup_desktop_tray(
                    app,
                    vpn_for_tray,
                    gaming_for_tray,
                    state_for_tray,
                ) {
                    tracing::warn!("Failed to initialize System Tray icon: {}", err);
                }
                vpn_for_watchdog.spawn_network_and_wake_watchdog(
                    app.handle().clone(),
                    Arc::clone(&state_for_watchdog),
                );
                Arc::clone(&vpn_for_watchdog).spawn_gaming_stale_udp_watchdog(
                    app.handle().clone(),
                    Arc::clone(&state_for_watchdog),
                );
                watchdog::spawn_tunnel_failover_watchdog(
                    app.handle().clone(),
                    state_for_watchdog,
                    vpn_for_watchdog,
                );
            }
            #[cfg(not(desktop))]
            {
                #[cfg(target_os = "android")]
                {
                    use tauri_plugin_sentra_vpn::SentraVpnPluginExt;
                    match app.sentra_vpn().get_device_identity() {
                        Ok(identity) => {
                            device_id::set_native_device_identity(
                                Some(identity.device_id),
                                Some(identity.device_name),
                            );
                        }
                        Err(err) => {
                            tracing::warn!("Could not hydrate native Android device identity: {}", err);
                        }
                    }
                }
                let _ = (
                    app,
                    vpn_for_tray,
                    gaming_for_tray,
                    state_for_tray,
                    vpn_for_watchdog,
                    state_for_watchdog,
                );
            }
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            commands::login_with_credentials,
            commands::get_telegram_link_code,
            commands::get_client_state,
            commands::connect_vpn,
            commands::disconnect_vpn,
            commands::reconnect_vpn,
            commands::toggle_sandbox_mode,
            commands::toggle_split_tunneling,
            commands::toggle_tun_mode,
            commands::toggle_kill_switch,
            commands::set_auto_reconnect,
            commands::get_battery_optimization_status,
            commands::open_battery_optimization_settings,
            commands::get_connection_modes,
            commands::set_connection_mode,
            commands::set_connection_protocol,
            commands::test_api_connection,
            commands::get_logs,
            commands::clear_logs,
            commands::logout,
            commands::get_current_device_id,
            commands::get_device_metadata,
            commands::get_user_devices,
            commands::remove_user_device,
            commands::replace_user_device,
            commands::check_client_version,
            commands::check_admin_privileges,
            commands::test_anti_dpi_settings,
            commands::save_anti_dpi_settings,
            commands::set_connection_location,
            commands::get_available_locations,
            commands::ping_dns_servers,
            commands::save_dns_settings,
            commands::get_dns_settings,
            commands::set_use_warp,
            commands::set_routing_mode,
            commands::fetch_client_bootstrap,
            commands::ping_server_node,
            commands::donate_user_outbound,
            commands::get_my_donated_outbounds,
            commands::save_personal_configs,
            commands::load_personal_configs,
            commands::set_selected_outbound,
            commands::save_persisted_session,
            commands::load_persisted_session,
            commands::clear_persisted_session,
            commands::fetch_client_state_from_server,
            commands::sync_client_state_to_server,
            commands::report_usage_heartbeat,
            commands::open_external_url,
            commands::check_singbox_health,
            commands::check_site_ping,
            commands::install_windows_update,
            commands::download_and_install_android_apk,
            commands::refresh_api_endpoints,
            commands::probe_gaming_dns,
            commands::probe_dns_udp,
            commands::apply_gaming_dns,
            commands::restore_default_dns,
            commands::get_active_gaming_dns,
            commands::start_singbox_profile,
            commands::stop_singbox_profile,
            commands::scan_installed_games,
            commands::run_connection_diagnostics,
            commands::get_iran_isp_profiles,
            commands::detect_iran_isp,
            commands::build_singbox_profile_native,
            commands::race_server_latencies_native,
            commands::fastpath_self_test,
            commands::get_cached_nodes,
            commands::refresh_nodes_pool,
            commands::race_smart_dns,
            commands::get_routing_intelligence,
            commands::import_offline_bridge_blob,
            commands::bootstrap_bridge_dns_txt,
            commands::set_relay_mode,
            commands::toggle_lan_share,
            commands::get_lan_share_status,
            commands::parse_lan_bridge_qr,
            commands::connect_via_lan_bridge,
            commands::share_installed_apk,
            commands::start_webrtc_peer_forwarder,
            commands::start_volunteer_relay_bridge,
            commands::stop_volunteer_relay_bridge,
            commands::get_volunteer_bridge_stats,
            commands::race_gaming_dns,
            commands::analyze_game_routes,
            commands::build_per_game_gaming_config,
            commands::start_per_game_tunnel,
            commands::scan_gaming_warp_endpoints,
            commands::set_preferred_gaming_route,
            commands::discover_optimal_line_mtu,
            commands::get_windows_net_boost_status,
            commands::apply_windows_net_boost,
            commands::restore_windows_net_boost,
            commands::get_curated_game_profiles,
            commands::get_gaming_fallback_state,
            commands::set_gaming_fallback_tier_lock,
            commands::get_control_plane_status
        ])
        .on_window_event(move |window, event| {
            if let tauri::WindowEvent::CloseRequested { api, .. } = event {
                let vpn = Arc::clone(&vpn_for_close);
                let gaming = Arc::clone(&gaming_for_close);
                let state = Arc::clone(&state_for_close);

                #[cfg(desktop)]
                {
                    let is_active = tauri::async_runtime::block_on(async {
                        let s = state.lock().await;
                        matches!(
                            s.status,
                            state::ConnectionStatus::Connected
                                | state::ConnectionStatus::Connecting
                        )
                    });

                    if is_active {
                        info!("VPN is active on close request: minimizing Sentra Connect to System Tray.");
                        api.prevent_close();
                        let _ = window.hide();
                        return;
                    }
                }
                #[cfg(not(desktop))]
                {
                    let _ = api;
                }

                info!("Window close requested while disconnected. Running silent network/core cleanup...");
                let handle = window.app_handle().clone();
                tauri::async_runtime::block_on(async move {
                    let _ = gaming.stop_gaming_dns(&state).await;
                    let _ = vpn.stop_vpn(handle, state).await;
                    vpn.cleanup_network_and_core().await;
                });
            }
        })
        .build(tauri::generate_context!())
        .expect("error while building Sentra Connect tauri application");

    app.run(move |app_handle, event| match event {
        tauri::RunEvent::ExitRequested { .. } => {
            info!("Application ExitRequested: running silent VPN & Windows proxy cleanup.");
            let vpn = Arc::clone(&vpn_for_exit);
            let gaming = Arc::clone(&gaming_for_exit);
            let state = Arc::clone(&state_for_exit);
            let handle = app_handle.clone();
            tauri::async_runtime::block_on(async move {
                let _ = watchdog::disable_kill_switch_firewall();
                let _ = gaming.stop_gaming_dns(&state).await;
                let _ = vpn.stop_vpn(handle, state).await;
                vpn.cleanup_network_and_core().await;
            });
        }
        tauri::RunEvent::Exit => {
            info!("Application Exit: running final silent disconnect & Windows system proxy reset.");
            let vpn = Arc::clone(&vpn_for_exit);
            let gaming = Arc::clone(&gaming_for_exit);
            let state = Arc::clone(&state_for_exit);
            let handle = app_handle.clone();
            tauri::async_runtime::block_on(async move {
                let _ = watchdog::disable_kill_switch_firewall();
                let _ = gaming.stop_gaming_dns(&state).await;
                let _ = vpn.stop_vpn(handle, state).await;
                vpn.cleanup_network_and_core().await;
            });
        }
        _ => {}
    });
}
