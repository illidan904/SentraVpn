// ============================================================================
// Sentra Connect - Windows System Proxy & WinINet Manager (Zero Console Popups)
// ============================================================================

#[cfg(target_os = "windows")]
const SENTRA_LOCAL_PROXY_MARKERS: &[&str] = &["127.0.0.1:2080", "127.0.0.1:10809"];

#[cfg(target_os = "windows")]
pub fn enable_system_proxy(proxy_addr: &str) -> Result<(), String> {
    use crate::process_util::NoWindowCommandExt;
    use std::process::{Command, Stdio};

    tracing::info!("Configuring Windows System Proxy to: {}", proxy_addr);

    // 1. Set ProxyEnable = 1 (DWORD)
    let out1 = Command::new("reg.exe")
        .args([
            "add",
            r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings",
            "/v",
            "ProxyEnable",
            "/t",
            "REG_DWORD",
            "/d",
            "1",
            "/f",
        ])
        .hide_console_window()
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .output();

    if let Err(e) = out1 {
        tracing::error!("Failed to execute reg.exe for ProxyEnable: {}", e);
    }

    // 2. Set ProxyServer = proxy_addr (REG_SZ)
    let out2 = Command::new("reg.exe")
        .args([
            "add",
            r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings",
            "/v",
            "ProxyServer",
            "/t",
            "REG_SZ",
            "/d",
            proxy_addr,
            "/f",
        ])
        .hide_console_window()
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .output();

    if let Err(e) = out2 {
        tracing::error!("Failed to execute reg.exe for ProxyServer: {}", e);
    }

    // 3. Set ProxyOverride = "<local>;localhost;127.*;10.*;172.16.*;192.168.*"
    let _ = Command::new("reg.exe")
        .args([
            "add",
            r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings",
            "/v",
            "ProxyOverride",
            "/t",
            "REG_SZ",
            "/d",
            "<local>;localhost;127.*;10.*;172.16.*;192.168.*",
            "/f",
        ])
        .hide_console_window()
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .output();

    // 4. Notify WinINet system subsystem
    notify_wininet();

    Ok(())
}

#[cfg(target_os = "windows")]
pub fn disable_system_proxy() -> Result<(), String> {
    use crate::process_util::NoWindowCommandExt;
    use std::process::{Command, Stdio};

    tracing::info!("Disabling Windows System Proxy (ProxyEnable=0) & resetting WinHTTP...");

    let out = Command::new("reg.exe")
        .args([
            "add",
            r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings",
            "/v",
            "ProxyEnable",
            "/t",
            "REG_DWORD",
            "/d",
            "0",
            "/f",
        ])
        .hide_console_window()
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .output();

    if let Err(e) = out {
        tracing::error!("Failed to execute reg.exe to disable ProxyEnable: {}", e);
    }

    // Clear ProxyServer if it points to Sentra's local HTTP/mixed proxy so apps never stall
    if let Ok(query_out) = Command::new("reg.exe")
        .args([
            "query",
            r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings",
            "/v",
            "ProxyServer",
        ])
        .hide_console_window()
        .stderr(Stdio::null())
        .output()
    {
        let stdout = String::from_utf8_lossy(&query_out.stdout);
        if SENTRA_LOCAL_PROXY_MARKERS.iter().any(|m| stdout.contains(m)) {
            let _ = Command::new("reg.exe")
                .args([
                    "delete",
                    r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings",
                    "/v",
                    "ProxyServer",
                    "/f",
                ])
                .hide_console_window()
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .output();
        }
    }

    // Reset system-wide WinHTTP proxy silently
    let _ = Command::new("netsh.exe")
        .args(["winhttp", "reset", "proxy"])
        .hide_console_window()
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .output();

    // Notify WinINet system subsystem immediately
    notify_wininet();

    Ok(())
}

/// Startup safety check: if a previous crash/power-loss left Windows System Proxy
/// pointing at Sentra's local ports (127.0.0.1:2080 or 127.0.0.1:10809), clear it silently.
#[cfg(target_os = "windows")]
pub fn cleanup_stale_sentra_proxy_on_startup() {
    use crate::process_util::NoWindowCommandExt;
    use std::process::{Command, Stdio};

    let has_stale_sentra_proxy = Command::new("reg.exe")
        .args([
            "query",
            r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings",
            "/v",
            "ProxyServer",
        ])
        .hide_console_window()
        .stderr(Stdio::null())
        .output()
        .map(|out| {
            let stdout = String::from_utf8_lossy(&out.stdout);
            SENTRA_LOCAL_PROXY_MARKERS.iter().any(|m| stdout.contains(m))
        })
        .unwrap_or(false);

    if has_stale_sentra_proxy {
        tracing::warn!(
            "Detected leftover Sentra Windows System Proxy (127.0.0.1:2080 / 10809) from an unclean shutdown; resetting..."
        );
        let _ = disable_system_proxy();
    }
}

#[cfg(target_os = "windows")]
fn notify_wininet() {
    use std::os::raw::c_void;

    const INTERNET_OPTION_SETTINGS_CHANGED: u32 = 39;
    const INTERNET_OPTION_REFRESH: u32 = 37;

    #[link(name = "wininet")]
    extern "system" {
        fn InternetSetOptionW(
            h_internet: *mut c_void,
            dw_option: u32,
            lp_buffer: *mut c_void,
            dw_buffer_length: u32,
        ) -> i32;
    }

    unsafe {
        let res1 = InternetSetOptionW(
            std::ptr::null_mut(),
            INTERNET_OPTION_SETTINGS_CHANGED,
            std::ptr::null_mut(),
            0,
        );
        let res2 = InternetSetOptionW(
            std::ptr::null_mut(),
            INTERNET_OPTION_REFRESH,
            std::ptr::null_mut(),
            0,
        );
        tracing::debug!("WinINet refresh notifications sent: ({}, {})", res1, res2);
    }
}

#[cfg(not(target_os = "windows"))]
pub fn enable_system_proxy(_proxy_addr: &str) -> Result<(), String> {
    Ok(())
}

#[cfg(not(target_os = "windows"))]
pub fn disable_system_proxy() -> Result<(), String> {
    Ok(())
}

#[cfg(not(target_os = "windows"))]
pub fn cleanup_stale_sentra_proxy_on_startup() {}
