//! Automatic Path / Line MTU Discovery for Iranian PPPoE / 4G / LTE / Fiber lines.
//! Runs a fast binary search (max 6 steps, < 2s) over IP MTU 1280..=1500 using DF probes
//! and computes an optimal WireGuard / TUN MTU without fragmentation loss.

use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr};
use std::process::{Command, Stdio};

#[cfg(target_os = "windows")]
use crate::process_util::NoWindowCommandExt;

pub const DEFAULT_MTU_TARGET_PRIMARY: &str = "1.1.1.1";
pub const DEFAULT_MTU_TARGET_FALLBACK: &str = "8.8.8.8";
pub const MIN_LINE_IP_MTU: u16 = 1280;
pub const MAX_LINE_IP_MTU: u16 = 1500;
pub const WG_HEADER_OVERHEAD_BYTES: u16 = 80;
pub const MIN_RECOMMENDED_WG_MTU: u16 = 1280;
pub const MAX_RECOMMENDED_WG_MTU: u16 = 1420;
pub const ICMP_IP_HEADER_BYTES: u16 = 28;
pub const MAX_BINARY_SEARCH_STEPS: usize = 6;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LineMtuDiscoveryReport {
    pub discovered_ip_mtu: u16,
    pub recommended_wg_mtu: u16,
    pub target_host: String,
    pub steps_executed: u8,
    pub probe_supported: bool,
}

/// Computes the safe WireGuard/TUN MTU from a discovered IP line MTU:
/// `(discovered_ip_mtu - 80).clamp(1280, 1420)`.
pub fn compute_recommended_wg_mtu(discovered_ip_mtu: u16) -> u16 {
    discovered_ip_mtu
        .saturating_sub(WG_HEADER_OVERHEAD_BYTES)
        .clamp(MIN_RECOMMENDED_WG_MTU, MAX_RECOMMENDED_WG_MTU)
}

/// Validates a caller-supplied MTU probe target so OS ping flags or private/loopback
/// targets can never be injected.
pub fn validate_mtu_probe_target(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 253 {
        return Err("Invalid MTU probe target host.".to_string());
    }
    if trimmed.starts_with('-') || trimmed.starts_with('.') || trimmed.ends_with('.') {
        return Err("MTU probe target host has invalid leading or trailing characters.".to_string());
    }

    if let Ok(ip) = trimmed.parse::<Ipv4Addr>() {
        let [a, b, _, _] = ip.octets();
        let is_non_public = a == 0
            || a == 10
            || a == 127
            || (a == 169 && b == 254)
            || (a == 172 && (16..=31).contains(&b))
            || (a == 192 && b == 168)
            || (a == 100 && (64..=127).contains(&b))
            || a >= 224;
        if is_non_public {
            return Err("Private or non-routable IPv4 targets are not allowed for MTU probing.".to_string());
        }
        return Ok(ip.to_string());
    }

    let lower = trimmed.to_ascii_lowercase();
    if !lower.contains('.')
        || lower == "localhost"
        || lower.ends_with(".local")
        || lower.ends_with(".internal")
    {
        return Err("MTU probe target must be a public IPv4 or public hostname.".to_string());
    }
    let all_valid = lower
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-');
    if !all_valid {
        return Err("MTU probe target contains disallowed characters.".to_string());
    }
    Ok(lower)
}

fn is_public_ip(addr: &IpAddr) -> bool {
    match addr {
        IpAddr::V4(ip) => {
            let [a, b, _, _] = ip.octets();
            !(a == 0
                || a == 10
                || a == 127
                || (a == 169 && b == 254)
                || (a == 172 && (16..=31).contains(&b))
                || (a == 192 && b == 168)
                || (a == 100 && (64..=127).contains(&b))
                || a >= 224)
        }
        IpAddr::V6(ip) => {
            if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() {
                return false;
            }
            let first = ip.segments()[0];
            // Reject ULA (fc00::/7) and link-local (fe80::/10)
            !((first & 0xfe00) == 0xfc00 || (first & 0xffc0) == 0xfe80)
        }
    }
}

/// Strictly parses `target_host` as a public `IpAddr`, falling back to `1.1.1.1`
/// so arbitrary strings or flags can never reach OS `ping`.
pub fn resolve_safe_ping_ip(raw: &str) -> IpAddr {
    raw.trim()
        .parse::<IpAddr>()
        .ok()
        .filter(is_public_ip)
        .unwrap_or(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)))
}

/// Generic 6-step binary search over IP MTU `[1280, 1500]`.
/// Returns `(discovered_ip_mtu, steps_executed, any_probe_succeeded)`.
pub fn binary_search_ip_mtu<F>(mut probe_ip_mtu: F) -> (u16, u8, bool)
where
    F: FnMut(u16) -> bool,
{
    // First test the upper bound (1500) as step 1; standard Ethernet/Fiber lines succeed immediately.
    let mut steps: u8 = 1;
    if probe_ip_mtu(MAX_LINE_IP_MTU) {
        return (MAX_LINE_IP_MTU, steps, true);
    }

    let mut low: u16 = MIN_LINE_IP_MTU;
    let mut high: u16 = MAX_LINE_IP_MTU - 1;
    let mut best: u16 = MIN_LINE_IP_MTU;
    let mut any_ok = false;

    while low <= high && (steps as usize) < MAX_BINARY_SEARCH_STEPS {
        let mid = low + (high - low) / 2;
        steps = steps.saturating_add(1);
        if probe_ip_mtu(mid) {
            any_ok = true;
            best = mid;
            low = mid.saturating_add(1);
        } else {
            if mid <= MIN_LINE_IP_MTU {
                break;
            }
            high = mid.saturating_sub(1);
        }
    }

    (best, steps, any_ok)
}

#[cfg(target_os = "windows")]
fn run_df_ping_probe(target: &str, ip_mtu: u16) -> bool {
    let safe_ip = resolve_safe_ping_ip(target).to_string();
    let payload_size = ip_mtu.saturating_sub(ICMP_IP_HEADER_BYTES);
    let payload_str = payload_size.to_string();
    let output = Command::new("ping.exe")
        .args(["-n", "1", "-w", "450", "-f", "-l", &payload_str, &safe_ip])
        .hide_console_window()
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output();

    match output {
        Ok(out) if out.status.success() => {
            let stdout = String::from_utf8_lossy(&out.stdout).to_ascii_lowercase();
            !stdout.contains("packet needs to be fragmented")
                && !stdout.contains("100% loss")
                && (stdout.contains("ttl=") || stdout.contains("reply from"))
        }
        _ => false,
    }
}

#[cfg(not(target_os = "windows"))]
fn run_df_ping_probe(target: &str, ip_mtu: u16) -> bool {
    let safe_ip = resolve_safe_ping_ip(target).to_string();
    let payload_size = ip_mtu.saturating_sub(ICMP_IP_HEADER_BYTES);
    let payload_str = payload_size.to_string();
    let output = Command::new("ping")
        .args(["-c", "1", "-W", "1", "-M", "do", "-s", &payload_str, &safe_ip])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .output();

    matches!(output, Ok(out) if out.status.success())
}

/// Discovers the optimal line IP MTU and WireGuard/TUN MTU asynchronously on a blocking pool.
pub async fn discover_optimal_line_mtu_native(
    target_host: Option<String>,
) -> Result<LineMtuDiscoveryReport, String> {
    let validated_override = match target_host.as_deref().map(str::trim) {
        Some(raw) if !raw.is_empty() => Some(validate_mtu_probe_target(raw)?),
        _ => None,
    };

    tokio::task::spawn_blocking(move || {
        let candidates: Vec<String> = match validated_override {
            Some(host) => vec![host],
            None => vec![
                DEFAULT_MTU_TARGET_PRIMARY.to_string(),
                DEFAULT_MTU_TARGET_FALLBACK.to_string(),
            ],
        };

        let mut chosen_target = candidates[0].clone();
        let mut final_mtu = MIN_LINE_IP_MTU;
        let mut final_steps: u8 = 0;
        let mut probe_supported = false;

        for candidate in &candidates {
            let (discovered, steps, any_ok) =
                binary_search_ip_mtu(|ip_mtu| run_df_ping_probe(candidate, ip_mtu));
            chosen_target = candidate.clone();
            final_mtu = discovered;
            final_steps = steps;
            probe_supported = any_ok;
            if any_ok {
                break;
            }
        }

        let recommended_wg_mtu = compute_recommended_wg_mtu(final_mtu);
        LineMtuDiscoveryReport {
            discovered_ip_mtu: final_mtu,
            recommended_wg_mtu,
            target_host: chosen_target,
            steps_executed: final_steps,
            probe_supported,
        }
    })
    .await
    .map_err(|e| format!("MTU discovery task failed: {}", e))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn binary_search_finds_standard_1500_in_single_step() {
        let (mtu, steps, ok) = binary_search_ip_mtu(|size| size <= 1500);
        assert_eq!(mtu, 1500);
        assert_eq!(steps, 1);
        assert!(ok);
        assert_eq!(compute_recommended_wg_mtu(mtu), 1420);
    }

    #[test]
    fn binary_search_finds_pppoe_1492_within_six_steps() {
        let (mtu, steps, ok) = binary_search_ip_mtu(|size| size <= 1492);
        assert!(ok);
        assert!(steps <= MAX_BINARY_SEARCH_STEPS as u8);
        assert!((1484..=1492).contains(&mtu), "unexpected mtu={}", mtu);
        let wg = compute_recommended_wg_mtu(mtu);
        assert!((1404..=1412).contains(&wg));
    }

    #[test]
    fn binary_search_falls_back_safely_to_1280_when_icmp_blocked() {
        let (mtu, steps, ok) = binary_search_ip_mtu(|_| false);
        assert_eq!(mtu, 1280);
        assert!(!ok);
        assert!(steps <= MAX_BINARY_SEARCH_STEPS as u8);
        assert_eq!(compute_recommended_wg_mtu(mtu), 1280);
    }

    #[test]
    fn target_validator_blocks_injection_and_private_ips() {
        assert_eq!(validate_mtu_probe_target("1.1.1.1").unwrap(), "1.1.1.1");
        assert_eq!(validate_mtu_probe_target("8.8.8.8").unwrap(), "8.8.8.8");
        assert_eq!(
            validate_mtu_probe_target("one.one.one.one").unwrap(),
            "one.one.one.one"
        );
        for bad in [
            "",
            "-t 1.1.1.1",
            "1.1.1.1 & calc.exe",
            "127.0.0.1",
            "192.168.1.1",
            "10.0.0.1",
            "169.254.169.254",
            "localhost",
        ] {
            assert!(
                validate_mtu_probe_target(bad).is_err(),
                "expected bad host to fail: {}",
                bad
            );
        }
    }

    #[test]
    fn resolve_safe_ping_ip_falls_back_to_cloudflare_dns() {
        assert_eq!(resolve_safe_ping_ip("8.8.8.8").to_string(), "8.8.8.8");
        assert_eq!(resolve_safe_ping_ip("1.1.1.1").to_string(), "1.1.1.1");
        assert_eq!(resolve_safe_ping_ip("one.one.one.one").to_string(), "1.1.1.1");
        assert_eq!(resolve_safe_ping_ip("127.0.0.1").to_string(), "1.1.1.1");
        assert_eq!(resolve_safe_ping_ip("1.1.1.1 & calc.exe").to_string(), "1.1.1.1");
        assert_eq!(resolve_safe_ping_ip("-t").to_string(), "1.1.1.1");
    }
}
