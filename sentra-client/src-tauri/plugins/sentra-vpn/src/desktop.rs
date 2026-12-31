use crate::models::*;
use tauri::Runtime;

pub struct SentraVpn<R: Runtime>(std::marker::PhantomData<fn() -> R>);

unsafe impl<R: Runtime> Send for SentraVpn<R> {}
unsafe impl<R: Runtime> Sync for SentraVpn<R> {}

impl<R: Runtime> SentraVpn<R> {
    pub fn new() -> Self {
        Self(std::marker::PhantomData)
    }

    pub fn connect(&self, _config_json: String, _split_tunnel_ir: bool) -> Result<ConnectResponse, String> {
        Ok(ConnectResponse {
            success: true,
            status: "Connected".to_string(),
            message: Some("Desktop mode: Handled via native Sidecar runner".to_string()),
        })
    }

    pub fn disconnect(&self) -> Result<DisconnectResponse, String> {
        Ok(DisconnectResponse {
            success: true,
            status: "Disconnected".to_string(),
        })
    }

    pub fn get_status(&self) -> Result<VpnStatusResponse, String> {
        Ok(VpnStatusResponse {
            is_active: false,
            mode: "Sentra Auto".to_string(),
            active_clash_port: 0,
            download_speed_bps: 0,
            upload_speed_bps: 0,
            total_down_bytes: 0,
            total_up_bytes: 0,
            uptime_seconds: 0,
        })
    }

    pub fn save_session(&self, _payload: String) -> Result<SessionSaveResponse, String> {
        Ok(SessionSaveResponse { success: true })
    }

    pub fn load_session(&self) -> Result<SessionLoadResponse, String> {
        Ok(SessionLoadResponse {
            found: false,
            payload: String::new(),
        })
    }

    pub fn clear_session(&self) -> Result<SessionSaveResponse, String> {
        Ok(SessionSaveResponse { success: true })
    }

    pub fn set_auto_reconnect(&self, _enabled: bool) -> Result<SimpleSuccessResponse, String> {
        Ok(SimpleSuccessResponse { success: true })
    }

    pub fn get_battery_optimization_status(
        &self,
    ) -> Result<BatteryOptimizationStatusResponse, String> {
        Ok(BatteryOptimizationStatusResponse {
            is_android: false,
            is_optimized: false,
            can_open_settings: false,
        })
    }

    pub fn open_battery_optimization_settings(&self) -> Result<SimpleSuccessResponse, String> {
        Ok(SimpleSuccessResponse { success: false })
    }

    pub fn open_external_url(&self, _url: String) -> Result<SimpleSuccessResponse, String> {
        Ok(SimpleSuccessResponse { success: false })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn connect_with_runtime_params(
        &self,
        _config_json: String,
        _split_tunnel_ir: bool,
        _mode: String,
        _server_name: String,
        _auto_reconnect: bool,
        _mixed_port: u16,
        _mtu: u16,
        _tun2socks_loglevel: String,
        _clash_api_port: u16,
    ) -> Result<ConnectResponse, String> {
        self.connect_with_runtime_params_and_apps(
            _config_json,
            _split_tunnel_ir,
            _mode,
            _server_name,
            _auto_reconnect,
            _mixed_port,
            _mtu,
            _tun2socks_loglevel,
            _clash_api_port,
            Vec::new(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn connect_with_runtime_params_and_apps(
        &self,
        _config_json: String,
        _split_tunnel_ir: bool,
        _mode: String,
        _server_name: String,
        _auto_reconnect: bool,
        _mixed_port: u16,
        _mtu: u16,
        _tun2socks_loglevel: String,
        _clash_api_port: u16,
        _allowed_packages: Vec<String>,
    ) -> Result<ConnectResponse, String> {
        Ok(ConnectResponse {
            success: true,
            status: "Connected".to_string(),
            message: Some("Desktop mode: Handled via native Sidecar runner".to_string()),
        })
    }

    pub fn download_and_install_apk(&self, _url: String) -> Result<ApkUpdateResponse, String> {
        Err("In-app APK updater is only available on Android".to_string())
    }

    pub fn get_device_identity(&self) -> Result<DeviceIdentityResponse, String> {
        Err("Desktop device identity is resolved directly in Rust".to_string())
    }

    pub fn share_installed_apk(&self) -> Result<ShareApkResponse, String> {
        Err("اشتراک‌گذاری آفلاین فایل نصبی APK فقط در دستگاه اندروید پشتیبانی می‌شود.".to_string())
    }
}

impl<R: Runtime> Default for SentraVpn<R> {
    fn default() -> Self {
        Self::new()
    }
}
