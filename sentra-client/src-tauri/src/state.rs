use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use tokio::sync::Mutex;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ConnectionStatus {
    Disconnected,
    Connecting,
    Connected,
    Error(String),
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct TelemetryMetrics {
    pub download_speed_bps: u64, // Bytes per second
    pub upload_speed_bps: u64,   // Bytes per second
    pub ping_ms: u32,
    pub total_download_bytes: u64,
    pub total_upload_bytes: u64,
    pub uptime_seconds: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AntiDpiSettings {
    pub preset: String, // "normal" | "severe_filtering" | "national_disruption" | "custom"
    pub tls_fragment: bool,
    pub fragment_length: String, // "10-30" or "50-100"
    pub fragment_interval: String, // "10-20ms"
    pub mux_padding: bool,
    pub dns_mode: String, // "cloudflare" | "google" | "quad9" | "fakeip"
    pub mtu: u32, // 1400, 1280, 1200
}

impl Default for AntiDpiSettings {
    fn default() -> Self {
        Self {
            preset: "normal".to_string(),
            tls_fragment: false,
            fragment_length: "10-30".to_string(),
            fragment_interval: "10-20ms".to_string(),
            mux_padding: false,
            dns_mode: "cloudflare".to_string(),
            mtu: 1400,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct CustomDnsEntry {
    pub id: String,
    pub name: String,
    pub address: String, // IPv4 or DoH URL
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct DnsPingItem {
    pub id: String,
    pub name: String,
    pub address: String,
    pub ping_ms: i64,
    pub is_iranian: bool,
    pub is_custom: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct DnsConfig {
    pub selected_dns_id: String,
    pub selected_dns_address: String,
    pub custom_servers: Vec<CustomDnsEntry>,
}

impl Default for DnsConfig {
    fn default() -> Self {
        Self {
            selected_dns_id: "cloudflare".to_string(),
            selected_dns_address: "1.1.1.1".to_string(),
            custom_servers: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ActiveGamingDnsState {
    pub provider_id: String,
    pub provider_name: String,
    pub primary_dns: String,
    pub secondary_dns: String,
    pub game_id: String,
    pub game_name: String,
    pub applied_at: String,
    pub apply_mode: String,
    pub optimization_type: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ClientState {
    pub is_authenticated: bool,
    pub auth_token: Option<String>,
    pub subscription_token: Option<String>,
    #[serde(default)]
    pub connect_code: Option<String>,
    #[serde(default)]
    pub plan_tier: Option<String>,
    pub tier: String,
    pub username: String,
    pub remaining_bytes: i64,
    pub expires_at: Option<String>,
    pub status: ConnectionStatus,
    pub selected_mode: String,
    pub selected_protocol: String,
    pub selected_location: String,
    pub selected_outbound_id: Option<String>,
    pub selected_personal_uri: Option<String>,
    #[serde(default)]
    pub preferred_warp_endpoint: Option<String>,
    #[serde(default)]
    pub gaming_node_id: Option<String>,
    #[serde(default)]
    pub custom_mtu: Option<u16>,
    #[serde(default = "default_per_game_tunnel")]
    pub per_game_tunnel: bool,
    #[serde(default)]
    pub active_game_id: Option<String>,
    pub routing_mode: String, // "tunnel" | "system_proxy" | "proxy"
    pub local_socks5_port: u16,
    pub local_http_port: u16,
    #[serde(default = "default_active_proxy_port")]
    pub active_proxy_port: u16,
    #[serde(default = "default_active_clash_port")]
    pub active_clash_port: u16,
    pub use_warp: bool,
    pub sandbox_loopback: bool,
    pub split_tunneling: bool,
    pub tun_mode: bool,
    pub kill_switch: bool,
    pub auto_reconnect: bool,
    pub user_wants_connected: bool,
    pub anti_dpi: AntiDpiSettings,
    pub dns_config: DnsConfig,
    #[serde(default)]
    pub active_gaming_dns: Option<ActiveGamingDnsState>,
    #[serde(default)]
    pub relay_mode: bool,
    #[serde(default)]
    pub imported_bridge_relays: Vec<serde_json::Value>,
    #[serde(default)]
    pub imported_bridge_nodes: Vec<serde_json::Value>,
    #[serde(default)]
    pub lan_share: Option<crate::bridge::LanShareInfo>,
    pub connected_since: Option<DateTime<Utc>>,
    pub metrics: TelemetryMetrics,
    pub logs: Vec<String>,
}

impl Default for ClientState {
    fn default() -> Self {
        Self {
            is_authenticated: false,
            auth_token: None,
            subscription_token: None,
            connect_code: None,
            plan_tier: None,
            tier: String::new(),
            username: String::new(),
            remaining_bytes: 0,
            expires_at: None,
            status: ConnectionStatus::Disconnected,
            selected_mode: "web_browsing".to_string(),
            selected_protocol: "singbox".to_string(),
            selected_location: "auto".to_string(),
            selected_outbound_id: None,
            selected_personal_uri: None,
            preferred_warp_endpoint: None,
            gaming_node_id: None,
            custom_mtu: None,
            per_game_tunnel: default_per_game_tunnel(),
            active_game_id: None,
            routing_mode: if cfg!(target_os = "windows") {
                "system_proxy".to_string()
            } else {
                "tunnel".to_string()
            },
            local_socks5_port: 10808,
            local_http_port: 10809,
            active_proxy_port: default_active_proxy_port(),
            active_clash_port: default_active_clash_port(),
            use_warp: false,
            sandbox_loopback: false,
            split_tunneling: true,
            tun_mode: false,
            kill_switch: false,
            auto_reconnect: true,
            user_wants_connected: false,
            anti_dpi: AntiDpiSettings::default(),
            dns_config: DnsConfig::default(),
            active_gaming_dns: None,
            relay_mode: false,
            imported_bridge_relays: Vec::new(),
            imported_bridge_nodes: Vec::new(),
            lan_share: None,
            connected_since: None,
            metrics: TelemetryMetrics::default(),
            logs: vec![
                "[INFO] [Core] Sentra Connect engine initialized.".to_string(),
            ],
        }
    }
}

fn default_active_proxy_port() -> u16 {
    2080
}

fn default_active_clash_port() -> u16 {
    9090
}

fn default_per_game_tunnel() -> bool {
    true
}

pub type AppState = Arc<Mutex<ClientState>>;
