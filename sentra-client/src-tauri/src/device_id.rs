#[cfg(target_os = "windows")]
use crate::process_util::NoWindowCommandExt;
#[cfg(any(target_os = "windows", target_os = "android", target_os = "macos"))]
use std::process::Command;
use std::sync::RwLock;

const HARDWARE_SALT_WINDOWS: &str = "sentra-hw-v1:windows:";
#[cfg(target_os = "android")]
const HARDWARE_SALT_ANDROID: &str = "sentra-hw-v1:android:";
#[cfg(not(any(target_os = "windows", target_os = "android")))]
const HARDWARE_SALT_UNIX: &str = "sentra-hw-v1:unix:";

static NATIVE_DEVICE_ID: RwLock<Option<String>> = RwLock::new(None);
static NATIVE_DEVICE_NAME: RwLock<Option<String>> = RwLock::new(None);

/// Pure-Rust FIPS 180-4 SHA-256 returning lowercase 64-char hex digest.
/// Zero external crate dependencies and safe across Windows, Android, Linux, and macOS.
pub fn sha256_hex(input: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];

    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    let bit_len = (input.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity((input.len() + 9).div_ceil(64) * 64);
    padded.extend_from_slice(input);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0x00);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.chunks_exact(64) {
        let mut w = [0u32; 64];
        for (slot, word_bytes) in w.iter_mut().take(16).zip(chunk.chunks_exact(4)) {
            *slot = u32::from_be_bytes([
                word_bytes[0],
                word_bytes[1],
                word_bytes[2],
                word_bytes[3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for (&k_i, &w_i) in K.iter().zip(w.iter()) {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(k_i)
                .wrapping_add(w_i);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    use std::fmt::Write as _;
    let mut hex = String::with_capacity(64);
    for word in h {
        let _ = write!(&mut hex, "{:08x}", word);
    }
    hex
}

/// Sanitize a human-readable device name to safe printable characters (max 64 chars).
pub fn sanitize_device_name(raw: &str, fallback: &str) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|c| !c.is_control())
        .collect::<String>()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        fallback.to_string()
    } else {
        trimmed.chars().take(64).collect()
    }
}

/// Called during Android Tauri plugin initialization so Rust immediately uses the
/// native Kotlin `Settings.Secure.ANDROID_ID`-derived `and-<sha256>` identifier and `Build.MODEL`.
pub fn set_native_device_identity(device_id: Option<String>, device_name: Option<String>) {
    if let Some(id) = device_id {
        let clean = id.trim().to_string();
        if clean.len() >= 8 {
            if let Ok(mut guard) = NATIVE_DEVICE_ID.write() {
                *guard = Some(clean);
            }
        }
    }
    if let Some(name) = device_name {
        let clean = sanitize_device_name(&name, "");
        if !clean.is_empty() {
            if let Ok(mut guard) = NATIVE_DEVICE_NAME.write() {
                *guard = Some(clean);
            }
        }
    }
}

/// Parse `MachineGuid` output from `reg.exe query "HKLM\SOFTWARE\Microsoft\Cryptography" /v MachineGuid`.
pub fn parse_windows_machine_guid_output(stdout: &str) -> Option<String> {
    for line in stdout.lines() {
        let trimmed = line.trim();
        if trimmed.to_ascii_lowercase().starts_with("machineguid") {
            let parts: Vec<&str> = trimmed.split_whitespace().collect();
            if let Some(last) = parts.last() {
                let candidate = last.trim();
                if candidate.len() >= 8 && !candidate.eq_ignore_ascii_case("REG_SZ") {
                    return Some(candidate.to_ascii_lowercase());
                }
            }
        }
    }
    None
}

#[cfg(target_os = "windows")]
fn read_windows_machine_guid() -> Option<String> {
    let output = Command::new("reg")
        .args([
            "query",
            r"HKLM\SOFTWARE\Microsoft\Cryptography",
            "/v",
            "MachineGuid",
        ])
        .hide_console_window()
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    parse_windows_machine_guid_output(&stdout)
}

#[cfg(target_os = "windows")]
fn read_windows_fallback_fingerprint() -> String {
    // Fallback 1: SMBIOS/Hardware UUID via PowerShell-free wmic or CIM if available
    if let Ok(output) = Command::new("wmic")
        .args(["csproduct", "get", "uuid"])
        .hide_console_window()
        .output()
    {
        if output.status.success() {
            let stdout = String::from_utf8_lossy(&output.stdout);
            for line in stdout.lines() {
                let trimmed = line.trim();
                if !trimmed.is_empty()
                    && !trimmed.eq_ignore_ascii_case("uuid")
                    && trimmed.len() >= 12
                {
                    return format!("smbios:{}", trimmed.to_ascii_lowercase());
                }
            }
        }
    }

    // Fallback 2: Deterministic OS environment fingerprint (hostname + CPU + drive)
    let computer = std::env::var("COMPUTERNAME").unwrap_or_default();
    let processor = std::env::var("PROCESSOR_IDENTIFIER").unwrap_or_default();
    let cores = std::env::var("NUMBER_OF_PROCESSORS").unwrap_or_default();
    let drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".to_string());
    let combined = format!(
        "env:{}:{}:{}:{}",
        computer.trim().to_ascii_lowercase(),
        processor.trim().to_ascii_lowercase(),
        cores.trim(),
        drive.trim().to_ascii_lowercase()
    );
    combined
}

#[cfg(target_os = "android")]
fn read_android_fallback_fingerprint() -> String {
    let read_prop = |prop: &str| -> String {
        Command::new("getprop")
            .arg(prop)
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .unwrap_or_default()
    };

    let brand = read_prop("ro.product.brand");
    let model = read_prop("ro.product.model");
    let device = read_prop("ro.product.device");
    let fp = read_prop("ro.build.fingerprint");
    format!(
        "prop:{}:{}:{}:{}",
        brand.to_ascii_lowercase(),
        model.to_ascii_lowercase(),
        device.to_ascii_lowercase(),
        fp.to_ascii_lowercase()
    )
}

#[cfg(not(any(target_os = "windows", target_os = "android")))]
fn read_unix_machine_id() -> String {
    for path in ["/etc/machine-id", "/var/lib/dbus/machine-id"] {
        if let Ok(content) = std::fs::read_to_string(path) {
            let trimmed = content.trim();
            if trimmed.len() >= 8 {
                return trimmed.to_ascii_lowercase();
            }
        }
    }

    #[cfg(target_os = "macos")]
    {
        if let Ok(output) = Command::new("ioreg")
            .args(["-rd1", "-c", "IOPlatformExpertDevice"])
            .output()
        {
            if output.status.success() {
                let stdout = String::from_utf8_lossy(&output.stdout);
                for line in stdout.lines() {
                    if line.contains("IOPlatformUUID") {
                        if let Some(val) = line.split('"').nth(3) {
                            if val.len() >= 8 {
                                return val.trim().to_ascii_lowercase();
                            }
                        }
                    }
                }
            }
        }
    }

    let host = std::env::var("HOSTNAME")
        .or_else(|_| std::env::var("HOST"))
        .unwrap_or_else(|_| "sentra-unix-host".to_string());
    let user = std::env::var("USER").unwrap_or_default();
    format!(
        "host:{}:{}",
        host.trim().to_ascii_lowercase(),
        user.trim().to_ascii_lowercase()
    )
}

/// Derive a deterministic hardware-anchored SHA-256 device ID that remains identical
/// across app uninstalls, reinstalls, and version upgrades on the same physical machine.
pub fn derive_windows_device_id(raw_machine_id: &str) -> String {
    let normalized = raw_machine_id.trim().to_ascii_lowercase();
    let digest = sha256_hex(format!("{}{}", HARDWARE_SALT_WINDOWS, normalized).as_bytes());
    format!("win-{}", &digest[..32])
}

/// Return the persistent hardware-derived device ID (`win-...`, `and-...`, or `dev-...`).
pub fn get_persistent_device_id() -> String {
    if let Ok(guard) = NATIVE_DEVICE_ID.read() {
        if let Some(ref cached) = *guard {
            if !cached.is_empty() {
                return cached.clone();
            }
        }
    }

    let computed = compute_platform_device_id();

    // Only cache permanently when not awaiting Android Kotlin plugin hydration,
    // or cache computed value (set_native_device_identity can still overwrite on Android).
    if let Ok(mut guard) = NATIVE_DEVICE_ID.write() {
        if guard.is_none() {
            *guard = Some(computed.clone());
        }
    }
    computed
}

fn compute_platform_device_id() -> String {
    #[cfg(target_os = "windows")]
    {
        let raw = read_windows_machine_guid().unwrap_or_else(read_windows_fallback_fingerprint);
        return derive_windows_device_id(&raw);
    }

    #[cfg(target_os = "android")]
    {
        let raw = read_android_fallback_fingerprint();
        let digest = sha256_hex(format!("{}{}", HARDWARE_SALT_ANDROID, raw).as_bytes());
        return format!("and-{}", &digest[..32]);
    }

    #[cfg(not(any(target_os = "windows", target_os = "android")))]
    {
        let raw = read_unix_machine_id();
        let digest = sha256_hex(format!("{}{}", HARDWARE_SALT_UNIX, raw).as_bytes());
        let prefix = if cfg!(target_os = "macos") { "mac" } else { "lin" };
        format!("{}-{}", prefix, &digest[..32])
    }
}

/// Return a clean human-readable device name (`COMPUTERNAME` on Windows, `Build.MODEL` on Android).
pub fn get_device_name() -> String {
    if let Ok(guard) = NATIVE_DEVICE_NAME.read() {
        if let Some(ref cached) = *guard {
            if !cached.is_empty() {
                return cached.clone();
            }
        }
    }

    #[cfg(target_os = "windows")]
    {
        let raw = std::env::var("COMPUTERNAME")
            .or_else(|_| std::env::var("HOSTNAME"))
            .unwrap_or_else(|_| "Windows PC".to_string());
        let name = sanitize_device_name(&raw, "Windows PC");
        if let Ok(mut guard) = NATIVE_DEVICE_NAME.write() {
            *guard = Some(name.clone());
        }
        return name;
    }

    #[cfg(target_os = "android")]
    {
        let model = Command::new("getprop")
            .arg("ro.product.model")
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .unwrap_or_default();
        return sanitize_device_name(&model, "Android Device");
    }

    #[cfg(not(any(target_os = "windows", target_os = "android")))]
    {
        let raw = std::env::var("HOSTNAME")
            .or_else(|_| std::env::var("HOST"))
            .unwrap_or_else(|_| "Sentra Client".to_string());
        let name = sanitize_device_name(&raw, "Sentra Client");
        if let Ok(mut guard) = NATIVE_DEVICE_NAME.write() {
            *guard = Some(name.clone());
        }
        name
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_matches_nist_vector() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn parses_windows_registry_machine_guid() {
        let sample = "\r\nHKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Cryptography\r\n    MachineGuid    REG_SZ    8A4B3C2D-1111-2222-3333-444455556666\r\n";
        let guid = parse_windows_machine_guid_output(sample).expect("guid parsed");
        assert_eq!(guid, "8a4b3c2d-1111-2222-3333-444455556666");
        let id1 = derive_windows_device_id(&guid);
        let id2 = derive_windows_device_id("8A4B3C2D-1111-2222-3333-444455556666");
        assert_eq!(id1, id2);
        assert!(id1.starts_with("win-"));
        assert_eq!(id1.len(), 36);
    }
}
