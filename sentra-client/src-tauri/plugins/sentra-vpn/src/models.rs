use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectRequest {
    pub config_json: String,
    pub split_tunnel_ir: bool,
    pub mode: String,
    pub server_name: String,
    pub auto_reconnect: bool,
    pub mixed_port: u16,
    pub mtu: u16,
    pub tun2socks_loglevel: String,
    pub clash_api_port: u16,
    #[serde(default)]
    pub allowed_packages: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectResponse {
    pub success: bool,
    pub status: String,
    pub message: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DisconnectResponse {
    pub success: bool,
    pub status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VpnStatusResponse {
    pub is_active: bool,
    pub mode: String,
    #[serde(default)]
    pub active_clash_port: u16,
    pub download_speed_bps: u64,
    pub upload_speed_bps: u64,
    pub total_down_bytes: u64,
    pub total_up_bytes: u64,
    pub uptime_seconds: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionPayloadRequest {
    pub payload: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionSaveResponse {
    pub success: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionLoadResponse {
    pub found: bool,
    pub payload: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AutoReconnectRequest {
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SimpleSuccessResponse {
    pub success: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BatteryOptimizationStatusResponse {
    pub is_android: bool,
    pub is_optimized: bool,
    pub can_open_settings: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OpenExternalUrlRequest {
    pub url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ApkUpdateRequest {
    pub url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApkUpdateResponse {
    pub success: bool,
    #[serde(default)]
    pub downloaded_bytes: u64,
    #[serde(default)]
    pub needs_install_permission: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceIdentityResponse {
    pub device_id: String,
    pub device_name: String,
    #[serde(default)]
    pub os: String,
    #[serde(default)]
    pub app_version: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShareApkResponse {
    pub success: bool,
    #[serde(default)]
    pub file_name: String,
    #[serde(default)]
    pub size_bytes: u64,
}

