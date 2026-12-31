use crate::models::*;
use tauri::{
    plugin::{PluginApi, PluginHandle},
    AppHandle, Runtime,
};

#[cfg(target_os = "android")]
const PLUGIN_IDENTIFIER: &str = "com.sentra.connect";

pub fn init<R: Runtime, C: serde::de::DeserializeOwned>(
    _app: &AppHandle<R>,
    api: PluginApi<R, C>,
) -> Result<SentraVpn<R>, Box<dyn std::error::Error>> {
    #[cfg(target_os = "android")]
    {
        let handle = api.register_android_plugin(PLUGIN_IDENTIFIER, "SentraVpnPlugin")?;
        Ok(SentraVpn(handle))
    }
    #[cfg(not(target_os = "android"))]
    {
        let _ = api;
        Err("Mobile VPN plugin is only available on Android platform".into())
    }
}

pub struct SentraVpn<R: Runtime>(
    #[cfg(target_os = "android")]
    PluginHandle<R>,
    #[cfg(not(target_os = "android"))]
    std::marker::PhantomData<R>,
);

impl<R: Runtime> SentraVpn<R> {
    pub fn connect(&self, config_json: String, split_tunnel_ir: bool) -> Result<ConnectResponse, String> {
        self.connect_with_server(
            config_json,
            split_tunnel_ir,
            "Auto".to_string(),
            "Sentra Auto".to_string(),
            true,
        )
    }

    pub fn connect_with_server(
        &self,
        config_json: String,
        split_tunnel_ir: bool,
        mode: String,
        server_name: String,
        auto_reconnect: bool,
    ) -> Result<ConnectResponse, String> {
        self.connect_with_runtime_params(
            config_json,
            split_tunnel_ir,
            mode,
            server_name,
            auto_reconnect,
            20808,
            1500,
            "warn".to_string(),
            9090,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn connect_with_runtime_params(
        &self,
        config_json: String,
        split_tunnel_ir: bool,
        mode: String,
        server_name: String,
        auto_reconnect: bool,
        mixed_port: u16,
        mtu: u16,
        tun2socks_loglevel: String,
        clash_api_port: u16,
    ) -> Result<ConnectResponse, String> {
        self.connect_with_runtime_params_and_apps(
            config_json,
            split_tunnel_ir,
            mode,
            server_name,
            auto_reconnect,
            mixed_port,
            mtu,
            tun2socks_loglevel,
            clash_api_port,
            Vec::new(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn connect_with_runtime_params_and_apps(
        &self,
        config_json: String,
        split_tunnel_ir: bool,
        mode: String,
        server_name: String,
        auto_reconnect: bool,
        mixed_port: u16,
        mtu: u16,
        tun2socks_loglevel: String,
        clash_api_port: u16,
        allowed_packages: Vec<String>,
    ) -> Result<ConnectResponse, String> {
        #[cfg(target_os = "android")]
        {
            self.0
                .run_mobile_plugin(
                    "startVpn",
                    ConnectRequest {
                        config_json,
                        split_tunnel_ir,
                        mode,
                        server_name,
                        auto_reconnect,
                        mixed_port,
                        mtu,
                        tun2socks_loglevel,
                        clash_api_port,
                        allowed_packages,
                    },
                )
                .map_err(|e| e.to_string())
        }
        #[cfg(not(target_os = "android"))]
        {
            let _ = (
                config_json,
                split_tunnel_ir,
                mode,
                server_name,
                auto_reconnect,
                mixed_port,
                mtu,
                tun2socks_loglevel,
                clash_api_port,
                allowed_packages,
            );
            Err("Mobile VPN plugin is only supported on Android".to_string())
        }
    }

    pub fn set_auto_reconnect(&self, enabled: bool) -> Result<SimpleSuccessResponse, String> {
        #[cfg(target_os = "android")]
        {
            self.0
                .run_mobile_plugin("setAutoReconnect", AutoReconnectRequest { enabled })
                .map_err(|e| e.to_string())
        }
        #[cfg(not(target_os = "android"))]
        {
            let _ = enabled;
            Err("Mobile VPN plugin is only supported on Android".to_string())
        }
    }

    pub fn disconnect(&self) -> Result<DisconnectResponse, String> {
        #[cfg(target_os = "android")]
        {
            self.0
                .run_mobile_plugin("stopVpn", ())
                .map_err(|e| e.to_string())
        }
        #[cfg(not(target_os = "android"))]
        {
            Err("Mobile VPN plugin is only supported on Android".to_string())
        }
    }

    pub fn get_status(&self) -> Result<VpnStatusResponse, String> {
        #[cfg(target_os = "android")]
        {
            self.0
                .run_mobile_plugin("getVpnStats", ())
                .map_err(|e| e.to_string())
        }
        #[cfg(not(target_os = "android"))]
        {
            Err("Mobile VPN plugin is only supported on Android".to_string())
        }
    }

    pub fn save_session(&self, payload: String) -> Result<SessionSaveResponse, String> {
        #[cfg(target_os = "android")]
        {
            self.0
                .run_mobile_plugin("saveSession", SessionPayloadRequest { payload })
                .map_err(|e| e.to_string())
        }
        #[cfg(not(target_os = "android"))]
        {
            let _ = payload;
            Err("Android secure storage is only available on mobile".to_string())
        }
    }

    pub fn load_session(&self) -> Result<SessionLoadResponse, String> {
        #[cfg(target_os = "android")]
        {
            self.0
                .run_mobile_plugin("loadSession", ())
                .map_err(|e| e.to_string())
        }
        #[cfg(not(target_os = "android"))]
        {
            Err("Android secure storage is only available on mobile".to_string())
        }
    }

    pub fn clear_session(&self) -> Result<SessionSaveResponse, String> {
        #[cfg(target_os = "android")]
        {
            self.0
                .run_mobile_plugin("clearSession", ())
                .map_err(|e| e.to_string())
        }
        #[cfg(not(target_os = "android"))]
        {
            Err("Android secure storage is only available on mobile".to_string())
        }
    }

    pub fn get_battery_optimization_status(
        &self,
    ) -> Result<BatteryOptimizationStatusResponse, String> {
        #[cfg(target_os = "android")]
        {
            self.0
                .run_mobile_plugin("getBatteryOptimizationStatus", ())
                .map_err(|e| e.to_string())
        }
        #[cfg(not(target_os = "android"))]
        {
            Ok(BatteryOptimizationStatusResponse {
                is_android: false,
                is_optimized: false,
                can_open_settings: false,
            })
        }
    }

    pub fn open_battery_optimization_settings(&self) -> Result<SimpleSuccessResponse, String> {
        #[cfg(target_os = "android")]
        {
            self.0
                .run_mobile_plugin("openBatteryOptimizationSettings", ())
                .map_err(|e| e.to_string())
        }
        #[cfg(not(target_os = "android"))]
        {
            Ok(SimpleSuccessResponse { success: false })
        }
    }

    pub fn open_external_url(&self, url: String) -> Result<SimpleSuccessResponse, String> {
        #[cfg(target_os = "android")]
        {
            self.0
                .run_mobile_plugin("openExternalUrl", OpenExternalUrlRequest { url })
                .map_err(|e| e.to_string())
        }
        #[cfg(not(target_os = "android"))]
        {
            let _ = url;
            Ok(SimpleSuccessResponse { success: false })
        }
    }

    pub fn download_and_install_apk(&self, url: String) -> Result<ApkUpdateResponse, String> {
        #[cfg(target_os = "android")]
        {
            self.0
                .run_mobile_plugin("downloadAndInstallApk", ApkUpdateRequest { url })
                .map_err(|e| e.to_string())
        }
        #[cfg(not(target_os = "android"))]
        {
            let _ = url;
            Err("In-app APK updater is only supported on Android".to_string())
        }
    }

    pub fn get_device_identity(&self) -> Result<DeviceIdentityResponse, String> {
        #[cfg(target_os = "android")]
        {
            self.0
                .run_mobile_plugin("getDeviceIdentity", ())
                .map_err(|e| e.to_string())
        }
        #[cfg(not(target_os = "android"))]
        {
            Err("Native Android device identity is only available on Android".to_string())
        }
    }

    pub fn share_installed_apk(&self) -> Result<ShareApkResponse, String> {
        #[cfg(target_os = "android")]
        {
            self.0
                .run_mobile_plugin("shareInstalledApk", ())
                .map_err(|e| e.to_string())
        }
        #[cfg(not(target_os = "android"))]
        {
            Err("اشتراک‌گذاری آفلاین فایل نصبی APK فقط در نسخه اندروید پشتیبانی می‌شود.".to_string())
        }
    }
}
