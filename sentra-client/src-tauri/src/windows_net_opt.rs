//! Reversible One-Click Windows Gaming Network Booster (MMCSS Priority + Per-Game QoS DSCP 46).
//!
//! Safety guarantees:
//! - Strictly checks Windows Administrator privileges before touching Registry or QoS policies.
//! - Saves an immutable snapshot of original registry values to `<app_data_dir>/windows_net_backup.json`
//!   before applying any modifications (never overwrites an existing original backup).
//! - Validates all `.exe` names against `[A-Za-z0-9._-]+\.exe` to eliminate PowerShell/command injection.
//! - Compiles cleanly with zero warnings on Linux and Android targets via clean `#[cfg]` stubs.

use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

pub const WINDOWS_NET_BACKUP_FILE: &str = "windows_net_backup.json";
pub const QOS_POLICY_PREFIX: &str = "SentraVPN_GameQoS_";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WindowsNetRegistryBackup {
    pub network_throttling_index: Option<u32>,
    pub system_responsiveness: Option<u32>,
    pub applied_qos_policies: Vec<String>,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WindowsNetBoostStatus {
    pub supported: bool,
    pub is_admin: bool,
    pub applied: bool,
    pub requires_admin: bool,
    pub has_backup: bool,
    pub active_qos_policies: Vec<String>,
    pub message: String,
}

/// Strictly validates a Windows executable filename (e.g. `VALORANT-Win64-Shipping.exe`)
/// to prevent path traversal or PowerShell/command injection.
pub fn is_valid_windows_exe_name(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.len() < 5 || trimmed.len() > 64 || trimmed.contains("..") {
        return false;
    }
    let Some(stem) = trimmed
        .len()
        .checked_sub(4)
        .and_then(|end| trimmed.get(..end))
    else {
        return false;
    };
    if stem.is_empty() || !trimmed.to_ascii_lowercase().ends_with(".exe") {
        return false;
    }
    if !stem
        .as_bytes()
        .first()
        .is_some_and(|b| b.is_ascii_alphanumeric())
    {
        return false;
    }
    stem.bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-')
}

pub fn is_valid_qos_policy_name(raw: &str) -> bool {
    let Some(suffix) = raw.strip_prefix(QOS_POLICY_PREFIX) else {
        return false;
    };
    !suffix.is_empty() && suffix.len() <= 6 && suffix.bytes().all(|b| b.is_ascii_digit())
}

/// Filters and deduplicates caller-provided `.exe` names into a bounded, safe list.
pub fn sanitize_windows_exe_names(raw_names: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for raw in raw_names {
        let trimmed = raw.trim();
        if is_valid_windows_exe_name(trimmed)
            && !out.iter().any(|existing| existing.eq_ignore_ascii_case(trimmed))
        {
            out.push(trimmed.to_string());
            if out.len() >= 12 {
                break;
            }
        }
    }
    out
}

pub fn backup_file_path(app_data_dir: &Path) -> PathBuf {
    app_data_dir.join(WINDOWS_NET_BACKUP_FILE)
}

pub fn load_backup(app_data_dir: &Path) -> Option<WindowsNetRegistryBackup> {
    let path = backup_file_path(app_data_dir);
    let raw = fs::read_to_string(path).ok()?;
    serde_json::from_str::<WindowsNetRegistryBackup>(&raw).ok()
}

pub fn save_backup_if_absent(
    app_data_dir: &Path,
    snapshot: &WindowsNetRegistryBackup,
) -> Result<WindowsNetRegistryBackup, String> {
    let path = backup_file_path(app_data_dir);
    if let Some(mut existing) = load_backup(app_data_dir) {
        // Preserve original registry values; only update tracked QoS policy names.
        for policy in &snapshot.applied_qos_policies {
            if !existing.applied_qos_policies.contains(policy) {
                existing.applied_qos_policies.push(policy.clone());
            }
        }
        let body = serde_json::to_string_pretty(&existing)
            .map_err(|e| format!("Failed to serialize Windows network backup: {}", e))?;
        fs::write(&path, body)
            .map_err(|e| format!("Failed to update Windows network backup: {}", e))?;
        return Ok(existing);
    }

    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let body = serde_json::to_string_pretty(snapshot)
        .map_err(|e| format!("Failed to serialize Windows network backup: {}", e))?;
    fs::write(&path, body)
        .map_err(|e| format!("Failed to write Windows network backup: {}", e))?;
    Ok(snapshot.clone())
}

pub fn remove_backup(app_data_dir: &Path) -> Result<(), String> {
    let path = backup_file_path(app_data_dir);
    if path.exists() {
        fs::remove_file(path)
            .map_err(|e| format!("Failed to remove Windows network backup: {}", e))?;
    }
    Ok(())
}

#[cfg(target_os = "windows")]
mod platform {
    use super::*;
    use crate::process_util::NoWindowCommandExt;
    use chrono::Utc;
    use std::process::{Command, Stdio};

    const MMCSS_REG_KEY: &str =
        r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile";

    fn query_reg_dword(value_name: &str) -> Option<u32> {
        let out = Command::new("reg.exe")
            .args(["query", MMCSS_REG_KEY, "/v", value_name])
            .hide_console_window()
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        let text = String::from_utf8_lossy(&out.stdout);
        for line in text.lines() {
            if line.to_ascii_lowercase().contains(&value_name.to_ascii_lowercase()) {
                for token in line.split_whitespace().rev() {
                    if let Some(hex) = token
                        .strip_prefix("0x")
                        .or_else(|| token.strip_prefix("0X"))
                    {
                        if let Ok(parsed) = u32::from_str_radix(hex, 16) {
                            return Some(parsed);
                        }
                    } else if let Ok(parsed) = token.parse::<u32>() {
                        return Some(parsed);
                    }
                }
            }
        }
        None
    }

    fn set_reg_dword(value_name: &str, value: u32) -> Result<(), String> {
        let hex = format!("0x{:x}", value);
        let out = Command::new("reg.exe")
            .args([
                "add",
                MMCSS_REG_KEY,
                "/v",
                value_name,
                "/t",
                "REG_DWORD",
                "/d",
                &hex,
                "/f",
            ])
            .hide_console_window()
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .output()
            .map_err(|e| format!("reg.exe execution failed: {}", e))?;
        if !out.status.success() {
            return Err(format!(
                "Failed to set {} in MMCSS registry: {}",
                value_name,
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
        Ok(())
    }

    fn delete_reg_value(value_name: &str) {
        let _ = Command::new("reg.exe")
            .args(["delete", MMCSS_REG_KEY, "/v", value_name, "/f"])
            .hide_console_window()
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .output();
    }

    fn run_powershell_with_env(script: &'static str, envs: &[(&str, &str)]) -> Result<(), String> {
        let mut cmd = Command::new("powershell.exe");
        cmd.args([
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            script,
        ]);
        for (k, v) in envs {
            cmd.env(k, v);
        }
        let out = cmd
            .hide_console_window()
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .output()
            .map_err(|e| format!("PowerShell execution failed: {}", e))?;
        if !out.status.success() {
            return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
        }
        Ok(())
    }

    fn run_powershell(script: &'static str) -> Result<(), String> {
        run_powershell_with_env(script, &[])
    }

    pub fn get_status(app_data_dir: &Path) -> WindowsNetBoostStatus {
        let is_admin = crate::commands::is_windows_admin();
        let backup = load_backup(app_data_dir);
        let throttling = query_reg_dword("NetworkThrottlingIndex");
        let responsiveness = query_reg_dword("SystemResponsiveness");
        let mmcss_optimized = throttling == Some(0xffff_ffff) && responsiveness == Some(0);
        let policies = backup
            .as_ref()
            .map(|b| b.applied_qos_policies.clone())
            .unwrap_or_default();
        let applied = mmcss_optimized || !policies.is_empty();

        WindowsNetBoostStatus {
            supported: true,
            is_admin,
            applied,
            requires_admin: !is_admin,
            has_backup: backup.is_some(),
            active_qos_policies: policies,
            message: if !is_admin {
                "برای فعال‌سازی بهینه‌ساز شبکه ویندوز، برنامه را با دسترسی Administrator اجرا کنید."
                    .to_string()
            } else if applied {
                "بهینه‌ساز شبکه ویندوز (MMCSS و QoS DSCP 46) فعال است.".to_string()
            } else {
                "آماده بهینه‌سازی MMCSS و اولویت‌بندی بسته‌های بازی (QoS DSCP 46).".to_string()
            },
        }
    }

    pub fn apply_boost(
        app_data_dir: &Path,
        game_exe_names: &[String],
    ) -> Result<WindowsNetBoostStatus, String> {
        if !crate::commands::is_windows_admin() {
            return Ok(WindowsNetBoostStatus {
                supported: true,
                is_admin: false,
                applied: false,
                requires_admin: true,
                has_backup: load_backup(app_data_dir).is_some(),
                active_qos_policies: Vec::new(),
                message: "اجرای با دسترسی Administrator برای تغییر MMCSS و QoS الزامی است."
                    .to_string(),
            });
        }

        let safe_exes = sanitize_windows_exe_names(game_exe_names);
        let mut policy_names: Vec<String> = Vec::new();
        for (idx, _exe) in safe_exes.iter().enumerate() {
            policy_names.push(format!("{}{}", QOS_POLICY_PREFIX, idx + 1));
        }

        // 1. Persist original values BEFORE modifying Windows registry.
        let snapshot = WindowsNetRegistryBackup {
            network_throttling_index: query_reg_dword("NetworkThrottlingIndex"),
            system_responsiveness: query_reg_dword("SystemResponsiveness"),
            applied_qos_policies: policy_names.clone(),
            created_at: Utc::now().to_rfc3339(),
        };
        let saved = save_backup_if_absent(app_data_dir, &snapshot)?;

        // 2. Apply MMCSS Gaming Priority tweaks.
        set_reg_dword("NetworkThrottlingIndex", 0xffff_ffff)?;
        set_reg_dword("SystemResponsiveness", 0)?;

        // 3. Remove previous SentraVPN_GameQoS_* policies and apply clean DSCP 46 rules.
        let _ = run_powershell(
            "Get-NetQosPolicy -Name 'SentraVPN_GameQoS_*' -ErrorAction SilentlyContinue | Remove-NetQosPolicy -Confirm:$false -ErrorAction SilentlyContinue",
        );

        const CREATE_QOS_SCRIPT: &str = "New-NetQosPolicy -Name $env:SENTRA_QOS_NAME -AppPathNameMatchCondition $env:SENTRA_QOS_APP -IPProtocolMatchCondition Both -DSCPAction 46 -NetworkProfile All -ErrorAction Stop | Out-Null";
        let mut created_policies: Vec<String> = Vec::new();
        for (idx, exe) in safe_exes.iter().enumerate() {
            let policy_name = format!("{}{}", QOS_POLICY_PREFIX, idx + 1);
            if !is_valid_windows_exe_name(exe) || !is_valid_qos_policy_name(&policy_name) {
                continue;
            }
            if run_powershell_with_env(
                CREATE_QOS_SCRIPT,
                &[("SENTRA_QOS_NAME", &policy_name), ("SENTRA_QOS_APP", exe)],
            )
            .is_ok()
            {
                created_policies.push(policy_name);
            }
        }

        Ok(WindowsNetBoostStatus {
            supported: true,
            is_admin: true,
            applied: true,
            requires_admin: false,
            has_backup: true,
            active_qos_policies: if created_policies.is_empty() {
                saved.applied_qos_policies
            } else {
                created_policies
            },
            message: "بهینه‌ساز شبکه ویندوز (MMCSS + QoS DSCP 46) با موفقیت اعمال شد.".to_string(),
        })
    }

    pub fn restore_boost(app_data_dir: &Path) -> Result<WindowsNetBoostStatus, String> {
        if !crate::commands::is_windows_admin() {
            return Ok(WindowsNetBoostStatus {
                supported: true,
                is_admin: false,
                applied: false,
                requires_admin: true,
                has_backup: load_backup(app_data_dir).is_some(),
                active_qos_policies: Vec::new(),
                message: "برای بازگردانی تنظیمات شبکه ویندوز، دسترسی Administrator لازم است."
                    .to_string(),
            });
        }

        let backup = load_backup(app_data_dir);
        if let Some(ref snap) = backup {
            match snap.network_throttling_index {
                Some(val) => set_reg_dword("NetworkThrottlingIndex", val)?,
                None => delete_reg_value("NetworkThrottlingIndex"),
            }
            match snap.system_responsiveness {
                Some(val) => set_reg_dword("SystemResponsiveness", val)?,
                None => delete_reg_value("SystemResponsiveness"),
            }
        } else {
            // Standard Windows defaults if backup was manually cleared
            set_reg_dword("NetworkThrottlingIndex", 10)?;
            set_reg_dword("SystemResponsiveness", 20)?;
        }

        let _ = run_powershell(
            "Get-NetQosPolicy -Name 'SentraVPN_GameQoS_*' -ErrorAction SilentlyContinue | Remove-NetQosPolicy -Confirm:$false -ErrorAction SilentlyContinue",
        );
        let _ = remove_backup(app_data_dir);

        Ok(WindowsNetBoostStatus {
            supported: true,
            is_admin: true,
            applied: false,
            requires_admin: false,
            has_backup: false,
            active_qos_policies: Vec::new(),
            message: "تنظیمات شبکه ویندوز با موفقیت به حالت پیش‌فرض بازگردانی شد.".to_string(),
        })
    }
}

#[cfg(not(target_os = "windows"))]
mod platform {
    use super::*;

    pub fn get_status(_app_data_dir: &Path) -> WindowsNetBoostStatus {
        WindowsNetBoostStatus {
            supported: false,
            is_admin: false,
            applied: false,
            requires_admin: false,
            has_backup: false,
            active_qos_policies: Vec::new(),
            message: "Windows network booster is only available on Windows desktop.".to_string(),
        }
    }

    pub fn apply_boost(
        app_data_dir: &Path,
        _game_exe_names: &[String],
    ) -> Result<WindowsNetBoostStatus, String> {
        Ok(get_status(app_data_dir))
    }

    pub fn restore_boost(app_data_dir: &Path) -> Result<WindowsNetBoostStatus, String> {
        Ok(get_status(app_data_dir))
    }
}

pub fn get_windows_net_boost_status_native(app_data_dir: &Path) -> WindowsNetBoostStatus {
    platform::get_status(app_data_dir)
}

pub fn apply_windows_net_boost_native(
    app_data_dir: &Path,
    game_exe_names: &[String],
) -> Result<WindowsNetBoostStatus, String> {
    platform::apply_boost(app_data_dir, game_exe_names)
}

pub fn restore_windows_net_boost_native(
    app_data_dir: &Path,
) -> Result<WindowsNetBoostStatus, String> {
    platform::restore_boost(app_data_dir)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exe_name_validator_blocks_powershell_injection_and_paths() {
        assert!(is_valid_windows_exe_name("VALORANT-Win64-Shipping.exe"));
        assert!(is_valid_windows_exe_name("cs2.exe"));
        assert!(is_valid_windows_exe_name("PathOfExile2_x64.exe"));

        for malicious in [
            "",
            "cs2.exe; Start-Process calc",
            "cs2.exe' -PassThru; whoami #",
            r"C:\Games\cs2.exe",
            "../cs2.exe",
            "League of Legends.exe",
            "-flag.exe",
            "notanexe.bat",
            "$(whoami).exe",
            "cs2..exe",
            ".hidden.exe",
        ] {
            assert!(
                !is_valid_windows_exe_name(malicious),
                "expected malicious exe name to be rejected: {}",
                malicious
            );
        }
        assert!(is_valid_qos_policy_name("SentraVPN_GameQoS_1"));
        assert!(!is_valid_qos_policy_name("SentraVPN_GameQoS_1;calc"));
        assert!(!is_valid_qos_policy_name("OtherPrefix_1"));
    }

    #[test]
    fn backup_serialization_preserves_original_values_without_overwriting() {
        let dir = std::env::temp_dir().join(format!(
            "sentra_win_net_opt_test_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");

        let original = WindowsNetRegistryBackup {
            network_throttling_index: Some(10),
            system_responsiveness: Some(20),
            applied_qos_policies: vec!["SentraVPN_GameQoS_1".to_string()],
            created_at: "2026-01-01T00:00:00Z".to_string(),
        };
        save_backup_if_absent(&dir, &original).expect("initial save");

        // Second save must NOT overwrite original registry values (10, 20)
        let second = WindowsNetRegistryBackup {
            network_throttling_index: Some(0xffff_ffff),
            system_responsiveness: Some(0),
            applied_qos_policies: vec!["SentraVPN_GameQoS_2".to_string()],
            created_at: "2026-01-02T00:00:00Z".to_string(),
        };
        let merged = save_backup_if_absent(&dir, &second).expect("second save");
        assert_eq!(merged.network_throttling_index, Some(10));
        assert_eq!(merged.system_responsiveness, Some(20));
        assert_eq!(
            merged.applied_qos_policies,
            vec!["SentraVPN_GameQoS_1", "SentraVPN_GameQoS_2"]
        );

        remove_backup(&dir).expect("remove backup");
        assert!(load_backup(&dir).is_none());
        let _ = fs::remove_dir_all(&dir);
    }
}
