use crate::api_endpoint_resolver::ApiEndpointResolver;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::fs;
use std::path::PathBuf;
use tracing::{info, warn};

pub const BACKEND_FALLBACK_URLS: &[&str] = &[
    crate::api_endpoint_resolver::DEFAULT_PRIMARY_API_BASE,
];

pub fn validate_safe_api_origin(raw: &str) -> Option<String> {
    ApiEndpointResolver::validate_safe_api_origin(raw)
}

pub fn mark_backend_url_working(base_url: &str) {
    ApiEndpointResolver::mark_working(base_url);
}

pub fn is_trusted_dynamic_api_host(raw_host: &str) -> bool {
    ApiEndpointResolver::is_trusted_host(raw_host)
}

pub async fn refresh_endpoints_from_github(force: bool) -> Result<Vec<String>, String> {
    ApiEndpointResolver::refresh_from_github(force).await
}

pub async fn discover_untried_fallback_urls(attempted: &[String]) -> Vec<String> {
    ApiEndpointResolver::discover_untried_fallback_urls(attempted).await
}

/// Returns ordered list of backend API base URLs via centralized ApiEndpointResolver.
pub fn get_backend_urls() -> Vec<String> {
    ApiEndpointResolver::ordered_base_urls()
}

#[derive(Debug, Serialize, Deserialize, Clone, Default)]
#[serde(default)]
pub struct SessionData {
    pub auth_token: String,
    pub subscription_token: String,
    pub connect_code: Option<String>,
    pub plan_tier: Option<String>,
    pub tier: String,
    pub username: String,
    pub remaining_bytes: i64,
    pub expires_at: Option<String>,
}

pub struct AuthManager;

impl AuthManager {
    fn build_http_client() -> Result<reqwest::Client, String> {
        ApiEndpointResolver::build_control_plane_client(6, 12)
            .map_err(|e| format!("خطا در ساخت کلاینت ارتباطی HTTP: {}", e))
    }

    /// Return OS-safe persistent application data directory (%APPDATA%/com.sentra.connect on Windows, writable fallback on Android/Linux)
    pub fn app_data_dir() -> PathBuf {
        let base = if cfg!(target_os = "windows") {
            std::env::var_os("APPDATA")
                .or_else(|| std::env::var_os("LOCALAPPDATA"))
                .map(PathBuf::from)
        } else if cfg!(target_os = "android") {
            std::env::var_os("XDG_DATA_HOME")
                .map(PathBuf::from)
                .or_else(|| std::env::var_os("HOME").map(PathBuf::from))
                .or_else(|| std::env::var_os("TMPDIR").map(PathBuf::from))
                .or_else(|| Some(std::env::temp_dir()))
        } else {
            std::env::var_os("XDG_DATA_HOME")
                .map(PathBuf::from)
                .or_else(|| {
                    std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local").join("share"))
                })
        };

        let app_dir = base
            .unwrap_or_else(std::env::temp_dir)
            .join("com.sentra.connect");
        let _ = fs::create_dir_all(&app_dir);
        app_dir
    }

    /// Return the path to the persisted session file in OS AppData
    pub fn session_file_path() -> PathBuf {
        Self::app_data_dir().join("session.json")
    }

    /// Return the path to persisted personal configs file
    pub fn personal_configs_path() -> PathBuf {
        Self::app_data_dir().join("personal_configs.json")
    }

    /// Return persistent hardware-derived unique device identifier (`win-<sha256>` / `and-<sha256>`)
    /// that survives uninstalls, reinstalls, and version upgrades on the same physical device.
    pub fn get_or_create_device_id() -> String {
        crate::device_id::get_persistent_device_id()
    }

    /// Return clean OS-level device name (`COMPUTERNAME` on Windows, `Build.MODEL` on Android).
    pub fn get_device_name() -> String {
        crate::device_id::get_device_name()
    }

    /// Load persisted session from OS AppData (migrating legacy .sentra/session.json if present)
    pub fn load_saved_session() -> Option<SessionData> {
        let path = Self::session_file_path();
        if path.exists() {
            let content = fs::read_to_string(path).ok()?;
            return serde_json::from_str::<SessionData>(&content).ok();
        }
        // Migrate legacy relative .sentra/session.json once if present
        let legacy = std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join(".sentra")
            .join("session.json");
        if legacy.exists() {
            if let Ok(content) = fs::read_to_string(&legacy) {
                if let Ok(sess) = serde_json::from_str::<SessionData>(&content) {
                    let _ = Self::save_session(&sess);
                    return Some(sess);
                }
            }
        }
        None
    }

    /// Save session securely to OS AppData
    pub fn save_session(session: &SessionData) -> Result<(), String> {
        let path = Self::session_file_path();
        let content = serde_json::to_string_pretty(session).map_err(|e| e.to_string())?;
        fs::write(path, content).map_err(|e| e.to_string())?;
        info!("Saved active user session persistently to AppData.");
        Ok(())
    }

    /// Clear persisted session upon explicit logout or revocation
    pub fn clear_session() {
        let path = Self::session_file_path();
        if path.exists() {
            let _ = fs::remove_file(path);
            info!("Local persistent session cleared.");
        }
    }

    fn parse_session_payload(data: &serde_json::Value, fallback_username: &str) -> Result<SessionData, String> {
        let sub_token = data
            .get("subscription")
            .and_then(|s| s.get("token"))
            .and_then(|t| t.as_str())
            .or_else(|| data.get("subscription_token").and_then(|t| t.as_str()))
            .or_else(|| data.get("token").and_then(|t| t.as_str()))
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "پاسخ احراز هویت سرور فاقد توکن معتبر است.".to_string())?
            .to_string();

        let auth_token = data
            .get("access_token")
            .and_then(|v| v.as_str())
            .or_else(|| data.get("auth_token").and_then(|v| v.as_str()))
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| format!("jwt_sentra_{}", sub_token));

        let tier = data
            .get("subscription")
            .and_then(|s| s.get("tier"))
            .and_then(|t| t.as_str())
            .or_else(|| data.get("tier").and_then(|t| t.as_str()))
            .unwrap_or("Sentra Lite")
            .to_string();

        let uname = data
            .get("user")
            .and_then(|u| u.get("username"))
            .and_then(|n| n.as_str())
            .or_else(|| data.get("user").and_then(|u| u.get("first_name")).and_then(|n| n.as_str()))
            .or_else(|| data.get("username").and_then(|n| n.as_str()))
            .unwrap_or(fallback_username)
            .to_string();

        let remaining_bytes = data
            .get("subscription")
            .and_then(|s| s.get("remaining_bytes"))
            .and_then(|b| b.as_i64())
            .unwrap_or(10_737_418_240);

        let expires_at = data
            .get("subscription")
            .and_then(|s| s.get("expires_at"))
            .and_then(|e| e.as_str())
            .map(|s| s.to_string());

        let connect_code = data
            .get("subscription")
            .and_then(|s| s.get("connect_code"))
            .and_then(|c| c.as_str())
            .or_else(|| data.get("connect_code").and_then(|c| c.as_str()))
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);

        let plan_tier = data
            .get("subscription")
            .and_then(|s| s.get("plan_tier"))
            .and_then(|p| p.as_str())
            .or_else(|| data.get("plan_tier").and_then(|p| p.as_str()))
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);

        Ok(SessionData {
            auth_token,
            subscription_token: sub_token,
            connect_code,
            plan_tier,
            tier,
            username: uname,
            remaining_bytes,
            expires_at,
        })
    }

    /// Register a new account with username, password, confirmPassword, and optional email
    pub async fn register_with_credentials(
        username: &str,
        password: &str,
        confirm_password: Option<&str>,
        email: Option<&str>,
    ) -> Result<SessionData, String> {
        let clean_username = username.trim().to_lowercase();

        if clean_username.len() < 3 || clean_username.len() > 24 {
            return Err("نام کاربری باید بین ۳ تا ۲۴ کاراکتر باشد.".to_string());
        }
        if !clean_username.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
            return Err("نام کاربری فقط می‌تواند شامل حروف انگلیسی، اعداد و زیرخط (_) باشد.".to_string());
        }
        if password.len() < 6 {
            return Err("رمز عبور باید حداقل ۶ کاراکتر باشد.".to_string());
        }
        let confirm = confirm_password.unwrap_or(password);
        if confirm != password {
            return Err("رمز عبور و تکرار رمز عبور مطابقت ندارند.".to_string());
        }

        let client = Self::build_http_client()?;

        let dev_id = Self::get_or_create_device_id();
        let dev_name = Self::get_device_name();
        let app_ver = env!("CARGO_PKG_VERSION");

        let mut request_payload = json!({
            "username": clean_username,
            "password": password,
            "confirmPassword": confirm,
            "device_id": dev_id,
            "device_identifier": dev_id,
            "device_name": dev_name,
            "os": if cfg!(target_os = "android") { "android" } else { "windows" },
            "app_version": app_ver,
            "client_version": app_ver
        });
        if let Some(raw_email) = email {
            let clean_email = raw_email.trim().to_lowercase();
            if !clean_email.is_empty() {
                request_payload["email"] = json!(clean_email);
            }
        }

        let mut resp_opt = None;
        let mut last_err = None;
        let initial_urls = get_backend_urls();

        for (idx, base_url) in initial_urls.iter().enumerate() {
            let url = format!("{}/api/v1/auth/register", base_url);
            info!("Registering user via endpoint: {}", url);
            match client.post(&url).json(&request_payload).send().await {
                Ok(resp) => {
                    if ApiEndpointResolver::should_failover_status(resp.status()) {
                        warn!(
                            "Backend {} returned HTTP {} on register; backing off before fallback...",
                            base_url,
                            resp.status()
                        );
                        resp_opt = Some(resp);
                        let backoff_ms = ApiEndpointResolver::compute_backoff_with_jitter_ms(idx);
                        tokio::time::sleep(std::time::Duration::from_millis(backoff_ms)).await;
                        continue;
                    }
                    mark_backend_url_working(base_url);
                    resp_opt = Some(resp);
                    break;
                }
                Err(e) => {
                    warn!("Failed to reach {} on register: {}", base_url, e);
                    last_err = Some(e);
                }
            }
        }

        if resp_opt.as_ref().map(|r| r.status().is_server_error()).unwrap_or(true) {
            for base_url in discover_untried_fallback_urls(&initial_urls).await {
                let url = format!("{}/api/v1/auth/register", base_url);
                info!("Retrying register via GitHub fallback endpoint: {}", url);
                match client.post(&url).json(&request_payload).send().await {
                    Ok(resp) => {
                        if resp.status().is_server_error() {
                            resp_opt = Some(resp);
                            continue;
                        }
                        mark_backend_url_working(&base_url);
                        resp_opt = Some(resp);
                        break;
                    }
                    Err(e) => {
                        last_err = Some(e);
                    }
                }
            }
        }

        match resp_opt {
            Some(resp) if resp.status().is_success() => {
                let data: serde_json::Value = resp
                    .json()
                    .await
                    .map_err(|e| format!("خطا در پردازش پاسخ سرور: {}", e))?;

                let session = Self::parse_session_payload(&data, &clean_username)?;
                let _ = Self::save_session(&session);
                Ok(session)
            }
            Some(resp) => {
                let status = resp.status();
                let err_text = resp.text().await.unwrap_or_default();
                if let Ok(err_json) = serde_json::from_str::<serde_json::Value>(&err_text) {
                    if let Some(msg) = err_json.get("message").and_then(|m| m.as_str()) {
                        return Err(msg.to_string());
                    }
                    if let Some(msg) = err_json.get("error").and_then(|m| m.as_str()) {
                        return Err(msg.to_string());
                    }
                }
                Err(format!("خطا در ثبت‌نام حساب کاربری جدید (کد وضعیت {}).", status.as_u16()))
            }
            None => {
                let err_msg = last_err.map(|e| e.to_string()).unwrap_or_else(|| "سرور پاسخگو نیست".to_string());
                Err(format!("عدم برقراری ارتباط با سرور مرکزی سنترا: لطفاً اتصال اینترنت خود را بررسی کنید ({})", err_msg))
            }
        }
    }

    /// Login directly with username or email and password
    pub async fn login_with_credentials(username: &str, password: &str) -> Result<SessionData, String> {
        let trimmed = username.trim().to_lowercase();
        let clean_username = if trimmed.starts_with('@') && !trimmed[1..].contains('@') {
            trimmed[1..].to_string()
        } else {
            trimmed
        };

        if clean_username.is_empty() || password.is_empty() {
            return Err("لطفاً نام کاربری و رمز عبور خود را وارد نمایید.".to_string());
        }

        let client = Self::build_http_client()?;

        let dev_id = Self::get_or_create_device_id();
        let dev_name = Self::get_device_name();
        let app_ver = env!("CARGO_PKG_VERSION");

        let request_payload = json!({
            "username": clean_username,
            "password": password,
            "device_id": dev_id,
            "device_identifier": dev_id,
            "device_name": dev_name,
            "os": if cfg!(target_os = "android") { "android" } else { "windows" },
            "app_version": app_ver,
            "client_version": app_ver
        });

        let mut resp_opt = None;
        let mut last_err = None;
        let initial_urls = get_backend_urls();

        for (idx, base_url) in initial_urls.iter().enumerate() {
            let url = format!("{}/api/v1/auth/login", base_url);
            info!("Logging in via endpoint: {}", url);
            match client.post(&url).json(&request_payload).send().await {
                Ok(resp) => {
                    if ApiEndpointResolver::should_failover_status(resp.status()) {
                        warn!(
                            "Backend {} returned HTTP {} on login; backing off before fallback...",
                            base_url,
                            resp.status()
                        );
                        resp_opt = Some(resp);
                        let backoff_ms = ApiEndpointResolver::compute_backoff_with_jitter_ms(idx);
                        tokio::time::sleep(std::time::Duration::from_millis(backoff_ms)).await;
                        continue;
                    }
                    mark_backend_url_working(base_url);
                    resp_opt = Some(resp);
                    break;
                }
                Err(e) => {
                    warn!("Failed to reach {} on login: {}", base_url, e);
                    last_err = Some(e);
                }
            }
        }

        if resp_opt
            .as_ref()
            .map(|r| ApiEndpointResolver::should_failover_status(r.status()))
            .unwrap_or(true)
        {
            for base_url in discover_untried_fallback_urls(&initial_urls).await {
                let url = format!("{}/api/v1/auth/login", base_url);
                info!("Retrying login via GitHub fallback endpoint: {}", url);
                match client.post(&url).json(&request_payload).send().await {
                    Ok(resp) => {
                        if resp.status().is_server_error() {
                            resp_opt = Some(resp);
                            continue;
                        }
                        mark_backend_url_working(&base_url);
                        resp_opt = Some(resp);
                        break;
                    }
                    Err(e) => {
                        last_err = Some(e);
                    }
                }
            }
        }

        match resp_opt {
            Some(resp) if resp.status().is_success() => {
                let data: serde_json::Value = resp
                    .json()
                    .await
                    .map_err(|e| format!("خطا در پردازش پاسخ سرور: {}", e))?;

                let session = Self::parse_session_payload(&data, &clean_username)?;
                let _ = Self::save_session(&session);
                Ok(session)
            }
            Some(resp) => {
                let err_text = resp.text().await.unwrap_or_default();
                if let Ok(err_json) = serde_json::from_str::<serde_json::Value>(&err_text) {
                    let code = err_json.get("code").and_then(|c| c.as_str()).unwrap_or("");
                    if code == "MAX_DEVICES_REACHED" {
                        return Err("MAX_DEVICES_REACHED: سقف اتصال هم‌زمان ۳ دستگاه برای این اشتراک تکمیل شده است. لطفاً از بخش مدیریت دستگاه‌ها یکی از دستگاه‌های قبلی را حذف کنید.".to_string());
                    } else if code == "ACCOUNT_SUSPENDED" {
                        let msg = err_json
                            .get("message")
                            .and_then(|m| m.as_str())
                            .unwrap_or("حساب شما موقتاً متوقف شده است.");
                        return Err(format!("ACCOUNT_SUSPENDED: {}", msg));
                    }
                    if let Some(msg) = err_json.get("message").and_then(|m| m.as_str()) {
                        return Err(msg.to_string());
                    }
                    if let Some(msg) = err_json.get("error").and_then(|m| m.as_str()) {
                        return Err(msg.to_string());
                    }
                }
                Err("نام کاربری یا رمز عبور اشتباه است.".to_string())
            }
            None => {
                let err_msg = last_err.map(|e| e.to_string()).unwrap_or_else(|| "سرور پاسخگو نیست".to_string());
                Err(format!("عدم برقراری ارتباط با سرور مرکزی سنترا: لطفاً اتصال اینترنت خود را بررسی کنید ({})", err_msg))
            }
        }
    }

    /// Request a 6-digit link token from the backend to connect this client account to Telegram
    pub async fn get_telegram_link_code(subscription_token: &str) -> Result<String, String> {
        let client = Self::build_http_client()?;

        for base_url in get_backend_urls() {
            let url = format!("{}/api/v1/auth/link-token", base_url);
            let resp_res = client
                .post(&url)
                .header("X-Subscription-Token", subscription_token)
                .send()
                .await;

            if let Ok(resp) = resp_res {
                if resp.status().is_success() {
                    if let Ok(json_val) = resp.json::<serde_json::Value>().await {
                        if let Some(code) = json_val.get("link_code").and_then(|c| c.as_str()) {
                            return Ok(code.to_string());
                        }
                    }
                }
            }
        }

        Err("خطا در تولید کد اتصال موقت تلگرام. لطفاً اتصال اینترنت خود را بررسی نمایید.".to_string())
    }

    /// Validate 8-digit OTP with sentra-core backend or handle sandbox fallback
    pub async fn login_with_code(code: &str) -> Result<SessionData, String> {
        let clean_code = code.trim();
        if clean_code.len() != 8 || !clean_code.chars().all(|c| c.is_ascii_digit()) {
            return Err("کد ورود باید دقیقاً ۸ رقم عددی باشد.".to_string());
        }

        info!("Sending 8-digit auth code [{}] to Sentra Core API...", clean_code);

        let client = Self::build_http_client()?;

        let dev_id = Self::get_or_create_device_id();
        let dev_name = Self::get_device_name();
        let app_ver = env!("CARGO_PKG_VERSION");

        let request_payload = json!({
            "code": clean_code,
            "device_id": dev_id,
            "device_identifier": dev_id,
            "device_name": dev_name,
            "os": if cfg!(target_os = "android") { "android" } else { "windows" },
            "app_version": app_ver,
            "client_version": app_ver
        });

        // Try backend endpoints with automatic fallback + GitHub Raw recovery
        let mut resp_opt = None;
        let mut last_err = None;
        let initial_urls = get_backend_urls();

        for (idx, base_url) in initial_urls.iter().enumerate() {
            let url = format!("{}/api/v1/auth/code-login", base_url);
            info!("Attempting authentication via endpoint: {}", url);
            match client.post(&url).json(&request_payload).send().await {
                Ok(resp) => {
                    if ApiEndpointResolver::should_failover_status(resp.status()) {
                        warn!(
                            "Backend {} returned HTTP {} on code-login; backing off before fallback...",
                            base_url,
                            resp.status()
                        );
                        resp_opt = Some(resp);
                        let backoff_ms = ApiEndpointResolver::compute_backoff_with_jitter_ms(idx);
                        tokio::time::sleep(std::time::Duration::from_millis(backoff_ms)).await;
                        continue;
                    }
                    mark_backend_url_working(base_url);
                    resp_opt = Some(resp);
                    break;
                }
                Err(e) => {
                    warn!("Failed to reach {} ({}). Switching to next fallback endpoint...", base_url, e);
                    last_err = Some(e);
                }
            }
        }

        if resp_opt
            .as_ref()
            .map(|r| ApiEndpointResolver::should_failover_status(r.status()))
            .unwrap_or(true)
        {
            for base_url in discover_untried_fallback_urls(&initial_urls).await {
                let url = format!("{}/api/v1/auth/code-login", base_url);
                info!("Retrying code-login via GitHub fallback endpoint: {}", url);
                match client.post(&url).json(&request_payload).send().await {
                    Ok(resp) => {
                        if resp.status().is_server_error() {
                            resp_opt = Some(resp);
                            continue;
                        }
                        mark_backend_url_working(&base_url);
                        resp_opt = Some(resp);
                        break;
                    }
                    Err(e) => {
                        last_err = Some(e);
                    }
                }
            }
        }

        match resp_opt {
            Some(resp) if resp.status().is_success() => {
                let data: serde_json::Value = resp
                    .json()
                    .await
                    .map_err(|e| format!("خطا در پردازش پاسخ سرور: {}", e))?;

                let session = Self::parse_session_payload(&data, "کاربر")?;
                let _ = Self::save_session(&session);
                Ok(session)
            }
            Some(resp) => {
                let status = resp.status();
                let err_text = resp.text().await.unwrap_or_default();
                warn!("Backend rejected auth code (HTTP {}): {}", status, err_text);

                if let Ok(err_json) = serde_json::from_str::<serde_json::Value>(&err_text) {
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
                    if let Some(msg) = err_json.get("message").and_then(|m| m.as_str()) {
                        return Err(msg.to_string());
                    }
                }

                Err(format!("کد ورود نامعتبر است یا منقضی شده است (HTTP {}).", status))
            }
            None => {
                let err_msg = last_err.map(|e| e.to_string()).unwrap_or_else(|| "Network unreachable".to_string());
                warn!("Could not reach any Sentra Core backend ({}).", err_msg);
                Err("ارتباط با سرور سنترا برقرار نشد. لطفاً اتصال اینترنت خود را بررسی نمایید.".to_string())
            }
        }
    }

    /// Fetch live user profile, subscription, devices, synced client state, and ALL active outbounds from /api/v1/client/bootstrap
    pub async fn fetch_bootstrap(subscription_token: &str) -> Result<serde_json::Value, String> {
        let client = Self::build_http_client()?;
        let device_id = Self::get_or_create_device_id();
        let device_name = Self::get_device_name();
        let app_ver = env!("CARGO_PKG_VERSION");
        let mut last_err = String::new();

        let initial_urls = get_backend_urls();
        for (idx, base_url) in initial_urls.iter().enumerate() {
            let url = format!("{}/api/v1/client/bootstrap", base_url);
            match client
                .get(&url)
                .header("X-Subscription-Token", subscription_token)
                .header("X-Device-Id", &device_id)
                .header("X-Device-Name", &device_name)
                .send()
                .await
            {
                Ok(resp) if resp.status().is_success() => {
                    mark_backend_url_working(base_url);
                    let data: serde_json::Value = resp
                        .json()
                        .await
                        .map_err(|e| format!("خطا در پردازش پاسخ سرور: {}", e))?;
                    if let Some(arr) = data.get("outbounds").and_then(|v| v.as_array()) {
                        if !arr.is_empty() {
                            let _ = crate::config_manager::ConfigManager::save_cached_nodes(
                                &Self::app_data_dir(),
                                arr,
                                base_url,
                            );
                        }
                    }
                    return Ok(data);
                }
                Ok(resp) => {
                    let status = resp.status();
                    let body = resp.text().await.unwrap_or_default();
                    if status.as_u16() == 401 || status.as_u16() == 403 || status.as_u16() == 404 {
                        return Err(format!("AUTH_EXPIRED: {}", body));
                    }
                    last_err = format!("HTTP {} از {}", status, base_url);
                    if ApiEndpointResolver::should_failover_status(status) {
                        let backoff_ms = ApiEndpointResolver::compute_backoff_with_jitter_ms(idx);
                        tokio::time::sleep(std::time::Duration::from_millis(backoff_ms)).await;
                    }
                }
                Err(e) => {
                    last_err = format!("{} ({})", base_url, e);
                }
            }
        }

        for base_url in discover_untried_fallback_urls(&initial_urls).await {
            let url = format!("{}/api/v1/client/bootstrap", base_url);
            if let Ok(resp) = client
                .get(&url)
                .header("X-Subscription-Token", subscription_token)
                .header("X-Device-Id", &device_id)
                .header("X-Device-Name", &device_name)
                .header("X-App-Version", app_ver)
                .send()
                .await
            {
                if resp.status().is_success() {
                    mark_backend_url_working(&base_url);
                    let data: serde_json::Value = resp
                        .json()
                        .await
                        .map_err(|e| format!("خطا در پردازش پاسخ سرور: {}", e))?;
                    return Ok(data);
                }
            }
        }

        Err(format!("خطا در همگام‌سازی اطلاعات از سرور: {}", last_err))
    }

    /// Fetch synced personal configs and client preferences from /api/v1/client/sync-state
    pub async fn fetch_client_sync_state(subscription_token: &str) -> Result<serde_json::Value, String> {
        let client = Self::build_http_client()?;
        let device_id = Self::get_or_create_device_id();
        let mut last_err = String::new();

        for base_url in get_backend_urls() {
            let url = format!("{}/api/v1/client/sync-state", base_url);
            match client
                .get(&url)
                .header("X-Subscription-Token", subscription_token)
                .header("X-Device-Id", &device_id)
                .send()
                .await
            {
                Ok(resp) if resp.status().is_success() => {
                    return resp
                        .json::<serde_json::Value>()
                        .await
                        .map_err(|e| format!("خطا در پردازش پاسخ همگام‌سازی: {}", e));
                }
                Ok(resp) => {
                    let status = resp.status();
                    let body = resp.text().await.unwrap_or_default();
                    if status.as_u16() == 401 || status.as_u16() == 403 {
                        return Err(format!("AUTH_EXPIRED: {}", body));
                    }
                    last_err = format!("HTTP {} از {}", status, base_url);
                }
                Err(e) => {
                    last_err = format!("{} ({})", base_url, e);
                }
            }
        }

        Err(format!("خطا در دریافت وضعیت همگام‌شده: {}", last_err))
    }

    /// Push personal configs and client preferences to /api/v1/client/sync-state
    pub async fn push_client_sync_state(
        subscription_token: &str,
        payload: serde_json::Value,
    ) -> Result<serde_json::Value, String> {
        let client = Self::build_http_client()?;
        let device_id = Self::get_or_create_device_id();
        let mut last_err = String::new();

        for base_url in get_backend_urls() {
            let url = format!("{}/api/v1/client/sync-state", base_url);
            match client
                .put(&url)
                .header("X-Subscription-Token", subscription_token)
                .header("X-Device-Id", &device_id)
                .json(&payload)
                .send()
                .await
            {
                Ok(resp) if resp.status().is_success() => {
                    return resp
                        .json::<serde_json::Value>()
                        .await
                        .map_err(|e| format!("خطا در پردازش پاسخ همگام‌سازی: {}", e));
                }
                Ok(resp) => {
                    let status = resp.status();
                    let body = resp.text().await.unwrap_or_default();
                    if status.as_u16() == 401 || status.as_u16() == 403 {
                        return Err(format!("AUTH_EXPIRED: {}", body));
                    }
                    last_err = format!("HTTP {} از {}", status, base_url);
                }
                Err(e) => {
                    last_err = format!("{} ({})", base_url, e);
                }
            }
        }

        Err(format!("خطا در ذخیره وضعیت همگام‌شده: {}", last_err))
    }

    /// Send a real-time usage/device heartbeat to /api/v1/client/heartbeat
    pub async fn send_usage_heartbeat(
        subscription_token: &str,
        device_id: &str,
        mode: &str,
        delta_upload_bytes: i64,
        delta_download_bytes: i64,
    ) -> Result<serde_json::Value, String> {
        let client = Self::build_http_client()?;
        let payload = json!({
            "device_id": device_id,
            "mode": mode,
            "delta_upload_bytes": delta_upload_bytes.max(0),
            "delta_download_bytes": delta_download_bytes.max(0),
        });
        let mut last_err = String::new();

        for base_url in get_backend_urls() {
            let url = format!("{}/api/v1/client/heartbeat", base_url);
            match client
                .post(&url)
                .header("X-Subscription-Token", subscription_token)
                .header("X-Device-Id", device_id)
                .json(&payload)
                .send()
                .await
            {
                Ok(resp) if resp.status().is_success() => {
                    return resp
                        .json::<serde_json::Value>()
                        .await
                        .map_err(|e| format!("خطا در پردازش پاسخ مصرف: {}", e));
                }
                Ok(resp) => {
                    let status = resp.status();
                    let body = resp.text().await.unwrap_or_default();
                    if status.as_u16() == 401 || status.as_u16() == 403 {
                        return Err(format!("AUTH_EXPIRED: {}", body));
                    }
                    last_err = format!("HTTP {} از {}", status, base_url);
                }
                Err(e) => {
                    last_err = format!("{} ({})", base_url, e);
                }
            }
        }

        Err(format!("خطا در ارسال گزارش مصرف به سرور: {}", last_err))
    }

    /// Submit a personal proxy URI as a community-donated outbound for Admin Telegram review
    pub async fn donate_outbound(
        subscription_token: &str,
        uri: &str,
        name: Option<&str>,
        note: Option<&str>,
    ) -> Result<serde_json::Value, String> {
        let client = Self::build_http_client()?;
        let payload = json!({
            "uri": uri,
            "name": name,
            "note": note,
        });

        let mut last_err = String::new();
        for base_url in get_backend_urls() {
            let url = format!("{}/api/v1/client/outbounds/donate", base_url);
            match client
                .post(&url)
                .header("X-Subscription-Token", subscription_token)
                .json(&payload)
                .send()
                .await
            {
                Ok(resp) if resp.status().is_success() => {
                    return resp
                        .json::<serde_json::Value>()
                        .await
                        .map_err(|e| format!("خطا در پردازش پاسخ سرور: {}", e));
                }
                Ok(resp) => {
                    let status = resp.status();
                    let body = resp.text().await.unwrap_or_default();
                    if let Ok(v) = serde_json::from_str::<serde_json::Value>(&body) {
                        if let Some(m) = v.get("message").or_else(|| v.get("error")).and_then(|x| x.as_str()) {
                            return Err(m.to_string());
                        }
                    }
                    return Err(format!("خطا در ثبت اوتباند اهدایی (HTTP {}).", status));
                }
                Err(e) => {
                    last_err = e.to_string();
                }
            }
        }

        Err(format!("عدم ارتباط با سرور سنترا: {}", last_err))
    }

    /// Fetch the authenticated user's submitted outbound donations and reward status
    pub async fn get_my_donations(subscription_token: &str) -> Result<serde_json::Value, String> {
        let client = Self::build_http_client()?;
        let mut last_err = String::new();

        for base_url in get_backend_urls() {
            let url = format!("{}/api/v1/client/outbounds/my-donations", base_url);
            match client
                .get(&url)
                .header("X-Subscription-Token", subscription_token)
                .send()
                .await
            {
                Ok(resp) if resp.status().is_success() => {
                    return resp
                        .json::<serde_json::Value>()
                        .await
                        .map_err(|e| format!("خطا در پردازش پاسخ سرور: {}", e));
                }
                Ok(resp) => {
                    last_err = format!("HTTP {}", resp.status());
                }
                Err(e) => {
                    last_err = e.to_string();
                }
            }
        }

        Err(format!("خطا در دریافت لیست اوتباندهای اهدایی: {}", last_err))
    }

    /// Measure real TCP connect latency to a target host:port in milliseconds (-1 if unreachable)
    pub async fn ping_tcp(host: &str, port: u16) -> i64 {
        let target = format!("{}:{}", host.trim(), port);
        let start = std::time::Instant::now();
        match tokio::time::timeout(
            std::time::Duration::from_millis(3000),
            tokio::net::TcpStream::connect(&target),
        )
        .await
        {
            Ok(Ok(_)) => start.elapsed().as_millis().max(1) as i64,
            _ => -1,
        }
    }
}
