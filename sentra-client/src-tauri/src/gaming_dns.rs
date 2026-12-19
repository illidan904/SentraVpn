use crate::config_manager::ConfigManager;
#[cfg(not(target_os = "android"))]
use crate::process_util::NoWindowCommandExt;
use crate::state::{ActiveGamingDnsState, AppState};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
#[cfg(not(target_os = "android"))]
use std::process::Stdio;
use std::sync::{Arc, OnceLock, RwLock};
use std::time::{Duration, Instant};
use tauri::AppHandle;
#[cfg(not(target_os = "android"))]
use tokio::process::{Child, Command};
use tokio::sync::Mutex;
use tracing::{info, warn};

pub const INTELLIGENCE_CACHE_FILE: &str = "intelligence_cache.json";

#[derive(Debug, Clone, Copy)]
pub struct SmartDnsEndpoint {
    pub id: &'static str,
    pub name: &'static str,
    pub address: &'static str,
    pub protocol: &'static str, // "udp" | "https"
    pub role: &'static str,     // "domestic" | "global"
}

pub const SMART_DNS_DOMESTIC_RESOLVERS: &[SmartDnsEndpoint] = &[
    SmartDnsEndpoint { id: "shecan-primary", name: "Shecan Primary", address: "178.22.122.100", protocol: "udp", role: "domestic" },
    SmartDnsEndpoint { id: "shecan-secondary", name: "Shecan Secondary", address: "185.51.200.2", protocol: "udp", role: "domestic" },
    SmartDnsEndpoint { id: "radar-primary", name: "Radar Game Primary", address: "10.202.10.10", protocol: "udp", role: "domestic" },
    SmartDnsEndpoint { id: "radar-secondary", name: "Radar Game Secondary", address: "10.202.10.11", protocol: "udp", role: "domestic" },
    SmartDnsEndpoint { id: "electro-primary", name: "Electro Primary", address: "78.157.42.100", protocol: "udp", role: "domestic" },
    SmartDnsEndpoint { id: "electro-secondary", name: "Electro Secondary", address: "78.157.42.101", protocol: "udp", role: "domestic" },
];

pub const SMART_DNS_GLOBAL_ENCRYPTED_RESOLVERS: &[SmartDnsEndpoint] = &[
    SmartDnsEndpoint { id: "cloudflare-doh", name: "Cloudflare DoH", address: "https://1.1.1.1/dns-query", protocol: "https", role: "global" },
    SmartDnsEndpoint { id: "quad9-doh", name: "Quad9 DoH", address: "https://9.9.9.9/dns-query", protocol: "https", role: "global" },
    SmartDnsEndpoint { id: "google-doh", name: "Google DoH", address: "https://8.8.8.8/dns-query", protocol: "https", role: "global" },
    SmartDnsEndpoint { id: "adguard-dns", name: "AdGuard DNS", address: "94.140.14.14", protocol: "udp", role: "global" },
];

static PREFERRED_DOMESTIC_DNS: OnceLock<RwLock<String>> = OnceLock::new();

fn preferred_domestic_dns_lock() -> &'static RwLock<String> {
    PREFERRED_DOMESTIC_DNS
        .get_or_init(|| RwLock::new(crate::config_manager::DEFAULT_DOMESTIC_DNS_SERVER.to_string()))
}

pub fn get_preferred_domestic_dns_ip() -> String {
    preferred_domestic_dns_lock()
        .read()
        .map(|g| g.clone())
        .unwrap_or_else(|_| crate::config_manager::DEFAULT_DOMESTIC_DNS_SERVER.to_string())
}

pub fn set_preferred_domestic_dns_ip(ip: &str) {
    if validate_dns_ipv4(ip).is_ok() {
        if let Ok(mut guard) = preferred_domestic_dns_lock().write() {
            *guard = ip.trim().to_string();
        }
    }
}

pub fn preferred_domestic_dns_for_isp(isp_hint: Option<&str>) -> &'static str {
    let norm = isp_hint
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if norm.contains("irancell") || norm.contains("mtn") || norm.contains("rightel") || norm.contains("shatel-mobile") {
        "10.202.10.10"
    } else if norm.contains("asiatech") || norm.contains("parsonline") || norm.contains("afranet") || norm.contains("respina") {
        "78.157.42.100"
    } else if norm.contains("pishgaman") || norm.contains("sabanet") {
        "185.51.200.2"
    } else {
        // MCI, TCI/Mokhaberat, Shatel, MobinNet, HiWEB, Zitel, default
        "178.22.122.100"
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SmartDnsRaceEntry {
    pub id: String,
    pub name: String,
    pub address: String,
    pub protocol: String,
    pub role: String,
    pub latency_ms: Option<u32>,
    pub reachable: bool,
    pub poisoned: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SmartDnsRaceReport {
    pub isp_hint: Option<String>,
    pub best_domestic: String,
    pub best_global: String,
    pub domestic_ranked: Vec<SmartDnsRaceEntry>,
    pub global_ranked: Vec<SmartDnsRaceEntry>,
    pub raced_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct CachedIntelligenceEnvelope {
    #[serde(default)]
    pub etag: String,
    #[serde(default)]
    pub fetched_at: String,
    #[serde(default)]
    pub source_url: String,
    #[serde(default)]
    pub snapshot: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GamingDnsProbeResult {
    pub dns_ip: String,
    pub dns_latency_ms: Option<u32>,
    pub resolved_ips: Vec<String>,
    pub is_poisoned: bool,
    pub block_reason: Option<String>,
    pub game_ping_ms: Option<u32>,
    pub jitter_ms: Option<u32>,
    pub packet_loss_pct: u32,
    pub samples_ms: Vec<u32>,
    pub sanction_status: String, // "passed" | "blocked" | "timeout"
}

pub fn validate_dns_ipv4(raw: &str) -> Result<Ipv4Addr, String> {
    let clean = raw.trim();
    let ip: Ipv4Addr = clean
        .parse()
        .map_err(|_| format!("آی‌پی DNS نامعتبر است: {}", clean))?;
    if ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() || ip.is_broadcast() {
        return Err(format!("آی‌پی DNS مجاز نیست: {}", clean));
    }
    Ok(ip)
}

pub fn validate_optional_secondary_ip(raw: &str) -> Result<Option<IpAddr>, String> {
    let clean = raw.trim();
    if clean.is_empty() {
        return Ok(None);
    }
    let ip: IpAddr = clean
        .parse()
        .map_err(|_| format!("آی‌پی DNS دوم نامعتبر است: {}", clean))?;
    match ip {
        IpAddr::V4(v4) => {
            if v4.is_unspecified()
                || v4.is_loopback()
                || v4.is_multicast()
                || v4.is_broadcast()
            {
                return Err(format!("آی‌پی DNS دوم مجاز نیست: {}", clean));
            }
        }
        IpAddr::V6(v6) => {
            if v6.is_unspecified() || v6.is_loopback() || v6.is_multicast() {
                return Err(format!("آی‌پی DNS دوم نامعتبر است: {}", clean));
            }
        }
    }
    Ok(Some(ip))
}

pub fn validate_probe_hostname(raw: &str) -> Result<String, String> {
    let clean = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    if clean.is_empty() || clean.len() > 253 || !clean.contains('.') {
        return Err(format!("دامنه نامعتبر است: {}", raw));
    }
    for label in clean.split('.') {
        if label.is_empty()
            || label.len() > 63
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            || label.starts_with('-')
            || label.ends_with('-')
        {
            return Err(format!("برچسب دامنه نامعتبر است: {}", raw));
        }
    }
    Ok(clean)
}

pub fn classify_poisoned_answer_ipv4(ip: Ipv4Addr) -> Option<&'static str> {
    let oct = ip.octets();
    if oct[0] == 10 && oct[1] == 10 && oct[2] == 34 {
        return Some("sinkhole_10_10_34");
    }
    if ip.is_unspecified() || ip.is_loopback() {
        return Some("sinkhole_loopback");
    }
    if ip.is_link_local() || (oct[0] == 192 && oct[1] == 168) {
        return Some("sinkhole_private");
    }
    if ip.is_multicast() || ip.is_broadcast() {
        return Some("sinkhole_invalid");
    }
    None
}

pub fn build_dns_a_query(tx_id: u16, domain: &str) -> Result<Vec<u8>, String> {
    let clean = validate_probe_hostname(domain)?;
    let mut packet = Vec::with_capacity(64);

    // RFC 1035 Header (12 bytes)
    packet.extend_from_slice(&tx_id.to_be_bytes());
    packet.extend_from_slice(&0x0100u16.to_be_bytes()); // Standard query, Recursion Desired
    packet.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT = 1
    packet.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT = 0
    packet.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT = 0
    packet.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT = 0

    for label in clean.split('.') {
        packet.push(label.len() as u8);
        packet.extend_from_slice(label.as_bytes());
    }
    packet.push(0); // Root label
    packet.extend_from_slice(&1u16.to_be_bytes()); // QTYPE = A (1)
    packet.extend_from_slice(&1u16.to_be_bytes()); // QCLASS = IN (1)

    Ok(packet)
}

fn skip_dns_name(packet: &[u8], start_offset: usize) -> Option<usize> {
    let mut idx = start_offset;
    let mut hops = 0u8;
    while idx < packet.len() {
        hops = hops.saturating_add(1);
        if hops > 64 {
            return None;
        }
        let len = packet[idx];
        if len == 0 {
            return Some(idx + 1);
        }
        if (len & 0xC0) == 0xC0 {
            if idx + 1 >= packet.len() {
                return None;
            }
            return Some(idx + 2);
        }
        if (len & 0xC0) != 0 {
            return None;
        }
        let advance = 1 + (len as usize);
        if idx + advance > packet.len() {
            return None;
        }
        idx += advance;
    }
    None
}

pub fn parse_dns_a_response(
    packet: &[u8],
    expected_tx_id: u16,
) -> Result<(u8, Vec<Ipv4Addr>), String> {
    if packet.len() < 12 {
        return Err("پاسخ DNS ناقص است.".to_string());
    }
    let rx_id = u16::from_be_bytes([packet[0], packet[1]]);
    if rx_id != expected_tx_id {
        return Err("شناسه بسته DNS هم‌خوان نیست.".to_string());
    }

    let rcode = packet[3] & 0x0F;
    let qdcount = u16::from_be_bytes([packet[4], packet[5]]);
    let ancount = u16::from_be_bytes([packet[6], packet[7]]);

    let mut offset = 12usize;
    for _ in 0..qdcount {
        offset = skip_dns_name(packet, offset)
            .ok_or_else(|| "ساختار Question در پاسخ DNS نامعتبر است.".to_string())?;
        if offset + 4 > packet.len() {
            return Err("طول Question در پاسخ DNS نامعتبر است.".to_string());
        }
        offset += 4; // QTYPE + QCLASS
    }

    let mut ips = Vec::new();
    for _ in 0..ancount {
        offset = match skip_dns_name(packet, offset) {
            Some(next) => next,
            None => break,
        };
        if offset + 10 > packet.len() {
            break;
        }
        let rtype = u16::from_be_bytes([packet[offset], packet[offset + 1]]);
        let rclass = u16::from_be_bytes([packet[offset + 2], packet[offset + 3]]);
        let rdlength = u16::from_be_bytes([packet[offset + 8], packet[offset + 9]]) as usize;
        offset += 10;
        if offset + rdlength > packet.len() {
            break;
        }
        if rtype == 1 && rclass == 1 && rdlength == 4 {
            ips.push(Ipv4Addr::new(
                packet[offset],
                packet[offset + 1],
                packet[offset + 2],
                packet[offset + 3],
            ));
        }
        offset += rdlength;
    }

    Ok((rcode, ips))
}

async fn query_single_domain_udp(
    dns_ip: Ipv4Addr,
    domain: &str,
    timeout_ms: u64,
) -> Result<(u32, u8, Vec<Ipv4Addr>), &'static str> {
    let tx_id: u16 = rand::random();
    let query_bytes = build_dns_a_query(tx_id, domain).map_err(|_| "invalid_domain")?;
    let timeout_dur = Duration::from_millis(timeout_ms);

    let fut = async {
        let socket = tokio::net::UdpSocket::bind("0.0.0.0:0")
            .await
            .map_err(|_| "socket_bind_failed")?;
        socket
            .connect((dns_ip, 53))
            .await
            .map_err(|_| "socket_connect_failed")?;
        let started = Instant::now();
        socket
            .send(&query_bytes)
            .await
            .map_err(|_| "udp_send_failed")?;
        let mut buf = [0u8; 1024];
        let len = socket
            .recv(&mut buf)
            .await
            .map_err(|_| "udp_recv_failed")?;
        let elapsed_ms = started.elapsed().as_millis().max(1) as u32;
        let (rcode, ips) =
            parse_dns_a_response(&buf[..len], tx_id).map_err(|_| "dns_parse_failed")?;
        Ok::<(u32, u8, Vec<Ipv4Addr>), &'static str>((elapsed_ms, rcode, ips))
    };

    match tokio::time::timeout(timeout_dur, fut).await {
        Ok(res) => res,
        Err(_) => Err("dns_timeout"),
    }
}

async fn probe_game_server_tcp_4(
    target_ip: Ipv4Addr,
    port: u16,
    timeout_ms: u64,
) -> (Option<u32>, Option<u32>, u32, Vec<u32>) {
    const TOTAL_SAMPLES: usize = 4;
    let timeout_dur = Duration::from_millis(timeout_ms);
    let effective_port = if port == 0 { 443 } else { port };
    let mut samples: Vec<u32> = Vec::with_capacity(TOTAL_SAMPLES);

    for idx in 0..TOTAL_SAMPLES {
        let started = Instant::now();
        let conn = tokio::time::timeout(
            timeout_dur,
            tokio::net::TcpStream::connect((target_ip, effective_port)),
        )
        .await;
        if let Ok(Ok(stream)) = conn {
            drop(stream);
            samples.push(started.elapsed().as_millis().max(1) as u32);
        }
        if idx + 1 < TOTAL_SAMPLES {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }

    if samples.is_empty() {
        return (None, None, 100, samples);
    }

    let sum: u64 = samples.iter().map(|&v| v as u64).sum();
    let avg = ((sum as f64) / (samples.len() as f64)).round() as u32;

    let jitter = if samples.len() >= 2 {
        let diffs: u64 = samples
            .windows(2)
            .map(|w| w[0].abs_diff(w[1]) as u64)
            .sum();
        ((diffs as f64) / ((samples.len() - 1) as f64)).round() as u32
    } else {
        0
    };

    let lost = TOTAL_SAMPLES.saturating_sub(samples.len());
    let loss_pct = (((lost as f64) / (TOTAL_SAMPLES as f64)) * 100.0).round() as u32;

    (Some(avg), Some(jitter), loss_pct, samples)
}

pub async fn probe_gaming_dns_impl(
    dns_ip_raw: &str,
    domains: Vec<String>,
    probe_port: u16,
    timeout_ms: u64,
) -> Result<GamingDnsProbeResult, String> {
    let dns_ip = validate_dns_ipv4(dns_ip_raw)?;
    let clamped_timeout = timeout_ms.clamp(400, 5000);

    let valid_domains: Vec<String> = domains
        .into_iter()
        .filter_map(|d| validate_probe_hostname(&d).ok())
        .take(3)
        .collect();

    if valid_domains.is_empty() {
        return Err("حداقل یک دامنه معتبر برای تست لازم است.".to_string());
    }

    let mut handles = Vec::with_capacity(valid_domains.len());
    for dom in valid_domains {
        handles.push(tokio::spawn(async move {
            query_single_domain_udp(dns_ip, &dom, clamped_timeout).await
        }));
    }

    let mut dns_latencies: Vec<u32> = Vec::new();
    let mut resolved_ips_v4: Vec<Ipv4Addr> = Vec::new();
    let mut poisoned = false;
    let mut block_reason: Option<String> = None;
    let mut had_timeout = false;

    for h in handles {
        match h.await {
            Ok(Ok((lat_ms, rcode, ips))) => {
                dns_latencies.push(lat_ms);
                if rcode == 3 {
                    poisoned = true;
                    block_reason.get_or_insert_with(|| "nxdomain".to_string());
                    continue;
                }
                if rcode != 0 {
                    poisoned = true;
                    block_reason.get_or_insert_with(|| format!("dns_rcode_{}", rcode));
                    continue;
                }
                for ip in ips {
                    if let Some(reason) = classify_poisoned_answer_ipv4(ip) {
                        poisoned = true;
                        block_reason.get_or_insert_with(|| reason.to_string());
                    }
                    if !resolved_ips_v4.contains(&ip) {
                        resolved_ips_v4.push(ip);
                    }
                }
            }
            Ok(Err(err_code)) => {
                if err_code == "dns_timeout" || err_code == "udp_recv_failed" {
                    had_timeout = true;
                    block_reason.get_or_insert_with(|| err_code.to_string());
                } else {
                    poisoned = true;
                    block_reason.get_or_insert_with(|| err_code.to_string());
                }
            }
            Err(_) => {
                had_timeout = true;
                block_reason.get_or_insert_with(|| "task_join_error".to_string());
            }
        }
    }

    let avg_dns_ms = if dns_latencies.is_empty() {
        None
    } else {
        let sum: u64 = dns_latencies.iter().map(|&x| x as u64).sum();
        Some(((sum as f64) / (dns_latencies.len() as f64)).round() as u32)
    };

    let resolved_strings: Vec<String> = resolved_ips_v4.iter().map(|ip| ip.to_string()).collect();

    if poisoned {
        return Ok(GamingDnsProbeResult {
            dns_ip: dns_ip.to_string(),
            dns_latency_ms: avg_dns_ms,
            resolved_ips: resolved_strings,
            is_poisoned: true,
            block_reason,
            game_ping_ms: None,
            jitter_ms: None,
            packet_loss_pct: 100,
            samples_ms: Vec::new(),
            sanction_status: "blocked".to_string(),
        });
    }

    let Some(first_ip) = resolved_ips_v4.first().copied() else {
        return Ok(GamingDnsProbeResult {
            dns_ip: dns_ip.to_string(),
            dns_latency_ms: avg_dns_ms,
            resolved_ips: resolved_strings,
            is_poisoned: false,
            block_reason: block_reason.or_else(|| {
                Some(if had_timeout {
                    "dns_timeout".to_string()
                } else {
                    "empty_a_records".to_string()
                })
            }),
            game_ping_ms: None,
            jitter_ms: None,
            packet_loss_pct: 100,
            samples_ms: Vec::new(),
            sanction_status: "timeout".to_string(),
        });
    };

    let (game_ping_ms, jitter_ms, packet_loss_pct, samples_ms) =
        probe_game_server_tcp_4(first_ip, probe_port, clamped_timeout).await;

    Ok(GamingDnsProbeResult {
        dns_ip: dns_ip.to_string(),
        dns_latency_ms: avg_dns_ms,
        resolved_ips: resolved_strings,
        is_poisoned: false,
        block_reason: None,
        game_ping_ms,
        jitter_ms,
        packet_loss_pct,
        samples_ms,
        sanction_status: if game_ping_ms.is_some() {
            "passed".to_string()
        } else {
            "timeout".to_string()
        },
    })
}

pub fn build_gaming_dns_singbox_config(
    primary_ip: Ipv4Addr,
    secondary_ip: Option<IpAddr>,
    tun_interface_name: &str,
    is_windows: bool,
) -> Value {
    let mut servers = vec![json!({
        "type": "udp",
        "tag": "dns-gaming-primary",
        "server": primary_ip.to_string()
    })];
    if let Some(sec) = secondary_ip {
        if sec != IpAddr::V4(primary_ip) {
            servers.push(json!({
                "type": "udp",
                "tag": "dns-gaming-secondary",
                "server": sec.to_string()
            }));
        }
    }

    let stack = if is_windows { "gvisor" } else { "mixed" };

    json!({
        "log": {
            "level": "warn",
            "timestamp": true
        },
        "dns": {
            "servers": servers,
            "final": "dns-gaming-primary",
            "strategy": "prefer_ipv4"
        },
        "inbounds": [
            {
                "type": "tun",
                "tag": "tun-gaming-dns",
                "interface_name": tun_interface_name,
                "address": ["172.19.0.1/30"],
                "mtu": 1400,
                "auto_route": true,
                "strict_route": true,
                "stack": stack
            }
        ],
        "outbounds": [
            {
                "type": "direct",
                "tag": "direct"
            }
        ],
        "route": {
            "auto_detect_interface": true,
            "default_domain_resolver": "dns-gaming-primary",
            "final": "direct",
            "rules": [
                { "action": "sniff", "timeout": "300ms" },
                { "protocol": "dns", "action": "hijack-dns" },
                { "ip_is_private": true, "outbound": "direct" }
            ]
        }
    })
}

/// Builds a pure DNS-only direct sing-box 1.14+ config for Android VpnService (`gaming_dns_only` mode).
/// Contains ZERO Netlink/TUN fields and ZERO proxy outbounds so mobile game traffic never incurs
/// VPN tunneling latency overhead while all DNS queries resolve through the fastest benchmarked Gaming DNS.
pub fn build_android_gaming_dns_singbox_config(
    primary_ip: Ipv4Addr,
    secondary_ip: Option<IpAddr>,
    mixed_port: u16,
) -> Value {
    let mut servers = vec![json!({
        "type": "udp",
        "tag": "dns-gaming-primary",
        "server": primary_ip.to_string(),
        "server_port": 53
    })];
    if let Some(sec) = secondary_ip {
        if sec != IpAddr::V4(primary_ip) {
            servers.push(json!({
                "type": "udp",
                "tag": "dns-gaming-secondary",
                "server": sec.to_string(),
                "server_port": 53
            }));
        }
    }

    let safe_port = if mixed_port >= 1024 { mixed_port } else { 2080 };

    json!({
        "log": {
            "level": "warn",
            "timestamp": true
        },
        "dns": {
            "servers": servers,
            "final": "dns-gaming-primary",
            "strategy": "prefer_ipv4"
        },
        "inbounds": [
            {
                "type": "mixed",
                "tag": "mixed-in",
                "listen": "127.0.0.1",
                "listen_port": safe_port,
                "set_system_proxy": false
            }
        ],
        "outbounds": [
            {
                "type": "direct",
                "tag": "direct"
            }
        ],
        "route": {
            "default_domain_resolver": "dns-gaming-primary",
            "final": "direct",
            "rules": [
                { "action": "sniff", "timeout": "300ms" },
                { "protocol": "dns", "action": "hijack-dns" },
                { "ip_is_private": true, "outbound": "direct" }
            ]
        }
    })
}

fn normalize_optimization_type(raw: Option<String>) -> String {
    match raw.as_deref().map(str::trim) {
        Some("dns_ping_boost") => "dns_ping_boost".to_string(),
        Some("vpn_gaming") => "vpn_gaming".to_string(),
        _ => "anti_sanction_dns".to_string(),
    }
}

pub struct GamingDnsManager {
    #[cfg(not(target_os = "android"))]
    child_process: Arc<Mutex<Option<Child>>>,
}

impl Default for GamingDnsManager {
    fn default() -> Self {
        Self::new()
    }
}

impl GamingDnsManager {
    pub fn new() -> Self {
        Self {
            #[cfg(not(target_os = "android"))]
            child_process: Arc::new(Mutex::new(None)),
        }
    }

    pub fn config_path() -> PathBuf {
        crate::auth::AuthManager::app_data_dir().join("gaming_dns_config.json")
    }

    /// Safely flushes the OS DNS resolver cache without shell interpolation so
    /// stale/poisoned ISP DNS records are immediately cleared when activating or restoring Gaming DNS.
    #[cfg(not(target_os = "android"))]
    pub async fn flush_os_dns_cache() -> bool {
        #[cfg(target_os = "windows")]
        {
            let mut cmd = Command::new("ipconfig");
            cmd.arg("/flushdns")
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .hide_console_window();
            return tokio::time::timeout(Duration::from_secs(3), cmd.status())
                .await
                .ok()
                .and_then(|r| r.ok())
                .map(|s| s.success())
                .unwrap_or(false);
        }
        #[cfg(target_os = "macos")]
        {
            let mut cmd = Command::new("dscacheutil");
            cmd.arg("-flushcache")
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            return tokio::time::timeout(Duration::from_secs(3), cmd.status())
                .await
                .ok()
                .and_then(|r| r.ok())
                .map(|s| s.success())
                .unwrap_or(false);
        }
        #[cfg(target_os = "linux")]
        {
            let mut cmd = Command::new("resolvectl");
            cmd.arg("flush-caches")
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            return tokio::time::timeout(Duration::from_secs(3), cmd.status())
                .await
                .ok()
                .and_then(|r| r.ok())
                .map(|s| s.success())
                .unwrap_or(false);
        }
    }

    pub async fn stop_gaming_dns(&self, app_state: &AppState) -> Result<(), String> {
        self.stop_gaming_dns_with_handle(None, app_state).await
    }

    pub async fn stop_gaming_dns_with_handle(
        &self,
        app_handle: Option<&AppHandle>,
        app_state: &AppState,
    ) -> Result<(), String> {
        #[cfg(not(target_os = "android"))]
        let mut flushed = false;

        #[cfg(not(target_os = "android"))]
        {
            let _ = app_handle;
            let mut guard = self.child_process.lock().await;
            if let Some(mut child) = guard.take() {
                let _ = child.kill().await;
                let _ = child.wait().await;
            }
            drop(guard);
            let cfg_path = Self::config_path();
            if cfg_path.exists() {
                let _ = std::fs::remove_file(&cfg_path);
            }
            flushed = Self::flush_os_dns_cache().await;
        }

        #[cfg(target_os = "android")]
        {
            let had_active_dns = {
                let s = app_state.lock().await;
                s.active_gaming_dns.is_some()
            };
            if had_active_dns {
                if let Some(handle) = app_handle {
                    use tauri_plugin_sentra_vpn::SentraVpnPluginExt;
                    let _ = handle.sentra_vpn().disconnect();
                }
            }
        }

        let mut s = app_state.lock().await;
        if let Some(prev) = s.active_gaming_dns.take() {
            #[cfg(not(target_os = "android"))]
            s.logs.push(format!(
                "[DNS] Restored default DNS (disconnected {}){}.",
                prev.provider_name,
                if flushed { " & flushed OS DNS cache" } else { "" }
            ));
            #[cfg(target_os = "android")]
            s.logs.push(format!(
                "[DNS] Restored default Android DNS (disconnected {}).",
                prev.provider_name
            ));
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn apply_gaming_dns(
        &self,
        app_handle: &AppHandle,
        app_state: &AppState,
        provider_id: String,
        provider_name: String,
        primary_dns: String,
        secondary_dns: String,
        game_id: String,
        game_name: String,
        optimization_type: Option<String>,
    ) -> Result<ActiveGamingDnsState, String> {
        let primary_v4 = validate_dns_ipv4(&primary_dns)?;
        let secondary_opt = validate_optional_secondary_ip(&secondary_dns)?;
        let normalized_opt_type = normalize_optimization_type(optimization_type);

        let (active_proxy_port, active_clash_port) = {
            let s = app_state.lock().await;
            if matches!(
                s.status,
                crate::state::ConnectionStatus::Connected | crate::state::ConnectionStatus::Connecting
            ) {
                return Err(
                    "برای اعمال DNS مستقیم گیمینگ، ابتدا اتصال فعلی VPN را قطع کنید."
                        .to_string(),
                );
            }
            (s.active_proxy_port, s.active_clash_port)
        };

        #[cfg(target_os = "android")]
        {
            use tauri_plugin_sentra_vpn::SentraVpnPluginExt;

            // Tear down any previous DNS-only session so SentraVpnService reloads the fresh DNS server cleanly.
            let had_prev = {
                let s = app_state.lock().await;
                s.active_gaming_dns.is_some()
            };
            if had_prev {
                let _ = self.stop_gaming_dns_with_handle(Some(app_handle), app_state).await;
                tokio::time::sleep(Duration::from_millis(160)).await;
            }

            let mut android_cfg = build_android_gaming_dns_singbox_config(
                primary_v4,
                secondary_opt,
                active_proxy_port,
            );
            ConfigManager::strip_android_netlink_fields(&mut android_cfg);
            let config_str = serde_json::to_string(&android_cfg)
                .map_err(|e| format!("خطا در ساخت پیکربندی DNS گیمینگ اندروید: {}", e))?;

            let clean_provider_name = provider_name.trim().to_string();
            let clean_game_name = game_name.trim().to_string();
            let server_label = format!("Gaming DNS · {} ({})", clean_provider_name, clean_game_name);

            app_handle
                .sentra_vpn()
                .connect_with_runtime_params(
                    config_str,
                    false,
                    "gaming_dns_only".to_string(),
                    server_label,
                    false,
                    active_proxy_port,
                    1500,
                    "warn".to_string(),
                    active_clash_port,
                )
                .map_err(|e| format!("خطا در فعال‌سازی DNS گیمینگ اندروید: {}", e))?;

            let sec_display = secondary_opt
                .map(|ip| ip.to_string())
                .unwrap_or_default();

            let active = ActiveGamingDnsState {
                provider_id: provider_id.trim().to_string(),
                provider_name: clean_provider_name,
                primary_dns: primary_v4.to_string(),
                secondary_dns: sec_display,
                game_id: game_id.trim().to_string(),
                game_name: clean_game_name,
                applied_at: Utc::now().to_rfc3339(),
                apply_mode: "android_dns_only".to_string(),
                optimization_type: normalized_opt_type,
            };

            info!(
                "Android Gaming DNS applied in zero-tunnel DNS-only mode: {} ({} / {}) for {} [{}]",
                active.provider_name,
                active.primary_dns,
                active.secondary_dns,
                active.game_name,
                active.optimization_type
            );

            {
                let mut s = app_state.lock().await;
                s.dns_config.selected_dns_address = primary_v4.to_string();
                s.active_gaming_dns = Some(active.clone());
                s.logs.push(format!(
                    "[DNS] [Android Gaming DNS-Only] Applied {} ({} / {}) for {} ({}).",
                    active.provider_name,
                    active.primary_dns,
                    if active.secondary_dns.is_empty() {
                        "-"
                    } else {
                        &active.secondary_dns
                    },
                    active.game_name,
                    active.optimization_type
                ));
            }

            Ok(active)
        }

        #[cfg(not(target_os = "android"))]
        {
            let _ = (active_proxy_port, active_clash_port);
            #[cfg(target_os = "windows")]
            {
                if !crate::commands::is_windows_admin() {
                    return Err(
                        "برای اعمال خودکار DNS گیمینگ روی ویندوز، برنامه را با Run as administrator اجرا کنید یا آی‌پی‌ها را در تنظیمات آداپتور شبکه وارد نمایید."
                            .to_string(),
                    );
                }
            }

            let bin_path = crate::vpn_manager::VpnManager::locate_singbox_binary(Some(app_handle))
                .ok_or_else(|| {
                    "هسته sing-box برای اعمال DNS-only TUN یافت نشد.".to_string()
                })?;

            // Stop any existing Gaming DNS session before starting the new one
            self.stop_gaming_dns(app_state).await?;

            let iface_name = if cfg!(target_os = "linux") {
                format!("sgdns-{}", std::process::id() % 100000)
            } else {
                format!("{}-gdns", ConfigManager::unique_tun_interface_name())
            };
            let cfg = build_gaming_dns_singbox_config(
                primary_v4,
                secondary_opt,
                &iface_name,
                cfg!(target_os = "windows"),
            );
            ConfigManager::validate_singbox_structure(&cfg)?;

            let cfg_dir = crate::auth::AuthManager::app_data_dir();
            let _ = std::fs::create_dir_all(&cfg_dir);
            let cfg_path = Self::config_path();
            ConfigManager::save_config(&cfg, &cfg_path)
                .map_err(|e| format!("خطا در ذخیره پیکربندی DNS گیمینگ: {}", e))?;

            ConfigManager::run_singbox_check(&bin_path, &cfg_path)?;

            let mut cmd = Command::new(&bin_path);
            cmd.arg("run")
                .arg("-c")
                .arg(&cfg_path)
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .hide_console_window();

            let mut child = cmd
                .spawn()
                .map_err(|e| format!("خطا در اجرای هسته DNS گیمینگ: {}", e))?;

            tokio::time::sleep(Duration::from_millis(450)).await;
            if let Ok(Some(exit_status)) = child.try_wait() {
                warn!(
                    "Gaming DNS sing-box TUN exited immediately with status: {}",
                    exit_status
                );
                let _ = std::fs::remove_file(&cfg_path);
                return Err(
                    "ایجاد آداپتور DNS گیمینگ با خطا مواجه شد. دسترسی Administrator را بررسی کنید."
                        .to_string(),
                );
            }

            {
                let mut guard = self.child_process.lock().await;
                *guard = Some(child);
            }

            // Immediately flush OS DNS cache so games pick up the newly applied anti-sanction DNS
            let flushed = Self::flush_os_dns_cache().await;

            let sec_display = secondary_opt
                .map(|ip| ip.to_string())
                .unwrap_or_default();

            let active = ActiveGamingDnsState {
                provider_id: provider_id.trim().to_string(),
                provider_name: provider_name.trim().to_string(),
                primary_dns: primary_v4.to_string(),
                secondary_dns: sec_display.clone(),
                game_id: game_id.trim().to_string(),
                game_name: game_name.trim().to_string(),
                applied_at: Utc::now().to_rfc3339(),
                apply_mode: "singbox_tun".to_string(),
                optimization_type: normalized_opt_type,
            };

            info!(
                "Gaming DNS applied via sing-box direct DNS hijack: {} ({} / {}) [{}], dns_flushed={}",
                active.provider_name,
                active.primary_dns,
                active.secondary_dns,
                active.optimization_type,
                flushed
            );

            {
                let mut s = app_state.lock().await;
                s.dns_config.selected_dns_address = primary_v4.to_string();
                s.active_gaming_dns = Some(active.clone());
                s.logs.push(format!(
                    "[DNS] [Gaming] Applied {} ({} / {}) for {} ({}){}.",
                    active.provider_name,
                    active.primary_dns,
                    if active.secondary_dns.is_empty() {
                        "-"
                    } else {
                        &active.secondary_dns
                    },
                    active.game_name,
                    active.optimization_type,
                    if flushed { " (OS DNS cache flushed)" } else { "" }
                ));
            }

            Ok(active)
        }
    }
}

/// Races all 6 Iranian domestic direct DNS resolvers and 4 global encrypted resolvers in parallel,
/// filtering out poisoned (`10.10.34.x` / loopback) responses, updates the active low-ping domestic
/// DNS winner used by `ConfigManager`, and returns the full ranked report.
pub async fn race_smart_dns_resolvers(
    isp_hint: Option<&str>,
    timeout_ms: u64,
) -> SmartDnsRaceReport {
    let clamped_timeout = timeout_ms.clamp(400, 3500);
    let isp_default = preferred_domestic_dns_for_isp(isp_hint).to_string();

    let mut domestic_tasks = tokio::task::JoinSet::new();
    for entry in SMART_DNS_DOMESTIC_RESOLVERS {
        let ep = *entry;
        domestic_tasks.spawn(async move {
            let Ok(ip) = ep.address.parse::<Ipv4Addr>() else {
                return SmartDnsRaceEntry {
                    id: ep.id.to_string(),
                    name: ep.name.to_string(),
                    address: ep.address.to_string(),
                    protocol: ep.protocol.to_string(),
                    role: ep.role.to_string(),
                    latency_ms: None,
                    reachable: false,
                    poisoned: false,
                };
            };
            match query_single_domain_udp(ip, "www.google.com", clamped_timeout).await {
                Ok((lat, rcode, ips)) => {
                    let poisoned = rcode != 0
                        || ips.is_empty()
                        || ips.iter().any(|addr| classify_poisoned_answer_ipv4(*addr).is_some());
                    SmartDnsRaceEntry {
                        id: ep.id.to_string(),
                        name: ep.name.to_string(),
                        address: ep.address.to_string(),
                        protocol: ep.protocol.to_string(),
                        role: ep.role.to_string(),
                        latency_ms: Some(lat),
                        reachable: !poisoned,
                        poisoned,
                    }
                }
                Err(_) => SmartDnsRaceEntry {
                    id: ep.id.to_string(),
                    name: ep.name.to_string(),
                    address: ep.address.to_string(),
                    protocol: ep.protocol.to_string(),
                    role: ep.role.to_string(),
                    latency_ms: None,
                    reachable: false,
                    poisoned: false,
                },
            }
        });
    }

    let mut global_tasks = tokio::task::JoinSet::new();
    for entry in SMART_DNS_GLOBAL_ENCRYPTED_RESOLVERS {
        let ep = *entry;
        global_tasks.spawn(async move {
            if ep.protocol == "udp" {
                if let Ok(ip) = ep.address.parse::<Ipv4Addr>() {
                    match query_single_domain_udp(ip, "www.google.com", clamped_timeout).await {
                        Ok((lat, rcode, ips)) => {
                            let poisoned = rcode != 0
                                || ips.iter().any(|addr| classify_poisoned_answer_ipv4(*addr).is_some());
                            return SmartDnsRaceEntry {
                                id: ep.id.to_string(),
                                name: ep.name.to_string(),
                                address: ep.address.to_string(),
                                protocol: ep.protocol.to_string(),
                                role: ep.role.to_string(),
                                latency_ms: Some(lat),
                                reachable: !poisoned && !ips.is_empty(),
                                poisoned,
                            };
                        }
                        Err(_) => {}
                    }
                }
            } else {
                // HTTPS DoH TCP-443 handshake RTT probe
                let host = ep
                    .address
                    .trim_start_matches("https://")
                    .split('/')
                    .next()
                    .unwrap_or("1.1.1.1");
                if let Ok(ip) = host.parse::<Ipv4Addr>() {
                    let started = Instant::now();
                    if let Ok(Ok(stream)) = tokio::time::timeout(
                        Duration::from_millis(clamped_timeout),
                        tokio::net::TcpStream::connect((ip, 443)),
                    )
                    .await
                    {
                        drop(stream);
                        return SmartDnsRaceEntry {
                            id: ep.id.to_string(),
                            name: ep.name.to_string(),
                            address: ep.address.to_string(),
                            protocol: ep.protocol.to_string(),
                            role: ep.role.to_string(),
                            latency_ms: Some(started.elapsed().as_millis().max(1) as u32),
                            reachable: true,
                            poisoned: false,
                        };
                    }
                }
            }
            SmartDnsRaceEntry {
                id: ep.id.to_string(),
                name: ep.name.to_string(),
                address: ep.address.to_string(),
                protocol: ep.protocol.to_string(),
                role: ep.role.to_string(),
                latency_ms: None,
                reachable: false,
                poisoned: false,
            }
        });
    }

    let mut domestic_ranked = Vec::with_capacity(SMART_DNS_DOMESTIC_RESOLVERS.len());
    while let Some(res) = domestic_tasks.join_next().await {
        if let Ok(entry) = res {
            domestic_ranked.push(entry);
        }
    }
    domestic_ranked.sort_by_key(|e| {
        if e.reachable {
            (0u8, e.latency_ms.unwrap_or(9999))
        } else {
            (1u8, e.latency_ms.unwrap_or(9999))
        }
    });

    let mut global_ranked = Vec::with_capacity(SMART_DNS_GLOBAL_ENCRYPTED_RESOLVERS.len());
    while let Some(res) = global_tasks.join_next().await {
        if let Ok(entry) = res {
            global_ranked.push(entry);
        }
    }
    global_ranked.sort_by_key(|e| {
        if e.reachable {
            (0u8, e.latency_ms.unwrap_or(9999))
        } else {
            (1u8, e.latency_ms.unwrap_or(9999))
        }
    });

    let best_domestic = domestic_ranked
        .iter()
        .find(|e| e.reachable && !e.poisoned)
        .map(|e| e.address.clone())
        .unwrap_or(isp_default);

    set_preferred_domestic_dns_ip(&best_domestic);

    let best_global = global_ranked
        .iter()
        .find(|e| e.reachable && !e.poisoned)
        .map(|e| e.address.clone())
        .unwrap_or_else(|| "https://1.1.1.1/dns-query".to_string());

    SmartDnsRaceReport {
        isp_hint: isp_hint.map(|s| s.to_string()),
        best_domestic,
        best_global,
        domestic_ranked,
        global_ranked,
        raced_at: Utc::now().to_rfc3339(),
    }
}

pub fn load_cached_intelligence(app_dir: &Path) -> Option<CachedIntelligenceEnvelope> {
    let path = app_dir.join(INTELLIGENCE_CACHE_FILE);
    let raw = std::fs::read_to_string(path).ok()?;
    serde_json::from_str::<CachedIntelligenceEnvelope>(&raw).ok()
}

pub fn save_cached_intelligence(
    app_dir: &Path,
    envelope: &CachedIntelligenceEnvelope,
) -> Result<(), String> {
    let _ = std::fs::create_dir_all(app_dir);
    let path = app_dir.join(INTELLIGENCE_CACHE_FILE);
    let data = serde_json::to_string_pretty(envelope)
        .map_err(|e| format!("serialize intelligence cache: {}", e))?;
    std::fs::write(path, data).map_err(|e| format!("write intelligence cache: {}", e))
}

/// Pulls `GET /v1/intelligence` using conditional `If-None-Match` ETag headers so the client
/// continuously updates Iranian ISP rules, Smart DNS pools, and Robrun/PoE routing rules
/// without requiring an app update or redundant bandwidth.
pub async fn sync_routing_intelligence(
    app_dir: &Path,
    base_urls: &[String],
) -> Result<CachedIntelligenceEnvelope, String> {
    let existing = load_cached_intelligence(app_dir);
    let existing_etag = existing.as_ref().map(|c| c.etag.clone()).unwrap_or_default();

    let client = crate::api_endpoint_resolver::ApiEndpointResolver::build_control_plane_client(
        5, 10,
    )
    .map_err(|e| format!("build intelligence HTTP client: {}", e))?;

    for base in base_urls {
        let clean = base.trim().trim_end_matches('/');
        if clean.is_empty() {
            continue;
        }
        let url = format!("{}/v1/intelligence", clean);
        let mut req = client.get(&url);
        if !existing_etag.is_empty() {
            req = req.header("If-None-Match", &existing_etag);
        }

        match req.send().await {
            Ok(resp) if resp.status() == reqwest::StatusCode::NOT_MODIFIED => {
                if let Some(mut cached) = existing {
                    cached.fetched_at = Utc::now().to_rfc3339();
                    let _ = save_cached_intelligence(app_dir, &cached);
                    return Ok(cached);
                }
            }
            Ok(resp) if resp.status().is_success() => {
                let etag = resp
                    .headers()
                    .get("etag")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_string();
                if let Ok(snapshot) = resp.json::<Value>().await {
                    let envelope = CachedIntelligenceEnvelope {
                        etag,
                        fetched_at: Utc::now().to_rfc3339(),
                        source_url: url,
                        snapshot,
                    };
                    let _ = save_cached_intelligence(app_dir, &envelope);
                    return Ok(envelope);
                }
            }
            Ok(resp) => {
                warn!("Intelligence endpoint {} returned HTTP {}", url, resp.status());
            }
            Err(e) => {
                warn!("Intelligence endpoint {} unreachable: {}", url, e);
            }
        }
    }

    if let Some(cached) = existing {
        return Ok(cached);
    }

    Err("Unable to fetch routing intelligence from any control-plane endpoint".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_and_allows_iranian_gaming_dns_ips_while_blocking_loopback() {
        assert!(validate_dns_ipv4("10.202.10.10").is_ok());
        assert!(validate_dns_ipv4("172.29.0.100").is_ok());
        assert!(validate_dns_ipv4("1.1.1.1").is_ok());
        assert!(validate_dns_ipv4("127.0.0.1").is_err());
        assert!(validate_dns_ipv4("0.0.0.0").is_err());
        assert!(validate_dns_ipv4("not-an-ip").is_err());
    }

    #[test]
    fn detects_sinkholed_answer_ips() {
        assert_eq!(
            classify_poisoned_answer_ipv4(Ipv4Addr::new(10, 10, 34, 35)),
            Some("sinkhole_10_10_34")
        );
        assert_eq!(
            classify_poisoned_answer_ipv4(Ipv4Addr::new(127, 0, 0, 1)),
            Some("sinkhole_loopback")
        );
        assert_eq!(
            classify_poisoned_answer_ipv4(Ipv4Addr::new(0, 0, 0, 0)),
            Some("sinkhole_loopback")
        );
        assert_eq!(
            classify_poisoned_answer_ipv4(Ipv4Addr::new(104, 18, 22, 1)),
            None
        );
    }

    #[test]
    fn builds_and_parses_rfc1035_dns_a_packets() {
        let query = build_dns_a_query(0x1234, "auth.riotgames.com").expect("valid query");
        assert_eq!(&query[0..2], &[0x12, 0x34]);

        // Mock minimal DNS response with 1 compressed pointer answer -> 104.18.22.1
        let mut resp = query.clone();
        resp[2] = 0x81;
        resp[3] = 0x80; // RCODE 0
        resp[7] = 0x01; // ANCOUNT = 1
        resp.extend_from_slice(&[
            0xC0, 0x0C, // Name pointer to QNAME at offset 12
            0x00, 0x01, // TYPE A
            0x00, 0x01, // CLASS IN
            0x00, 0x00, 0x00, 0x3C, // TTL 60
            0x00, 0x04, // RDLENGTH 4
            104, 18, 22, 1,
        ]);

        let (rcode, ips) = parse_dns_a_response(&resp, 0x1234).expect("valid response");
        assert_eq!(rcode, 0);
        assert_eq!(ips, vec![Ipv4Addr::new(104, 18, 22, 1)]);
    }

    #[test]
    fn smart_dns_catalog_contains_all_curated_domestic_and_global_resolvers() {
        let domestic_ips: Vec<&str> = SMART_DNS_DOMESTIC_RESOLVERS.iter().map(|r| r.address).collect();
        for expected in [
            "178.22.122.100",
            "185.51.200.2",
            "10.202.10.10",
            "10.202.10.11",
            "78.157.42.100",
            "78.157.42.101",
        ] {
            assert!(domestic_ips.contains(&expected), "missing domestic DNS {}", expected);
        }

        let global_addrs: Vec<&str> = SMART_DNS_GLOBAL_ENCRYPTED_RESOLVERS
            .iter()
            .map(|r| r.address)
            .collect();
        for expected in [
            "https://1.1.1.1/dns-query",
            "https://9.9.9.9/dns-query",
            "https://8.8.8.8/dns-query",
            "94.140.14.14",
        ] {
            assert!(global_addrs.contains(&expected), "missing global DNS {}", expected);
        }

        assert_eq!(preferred_domestic_dns_for_isp(Some("MTN Irancell")), "10.202.10.10");
        assert_eq!(preferred_domestic_dns_for_isp(Some("Asiatech")), "78.157.42.100");
        assert_eq!(preferred_domestic_dns_for_isp(Some("MCI")), "178.22.122.100");
    }

    #[test]
    fn intelligence_cache_roundtrip_preserves_etag_and_snapshot() {
        let tmp_dir = std::env::temp_dir().join(format!("sentra_intel_test_{}", std::process::id()));
        let envelope = CachedIntelligenceEnvelope {
            etag: "\"2026.12.15-abcd1234\"".to_string(),
            fetched_at: "2026-12-15T00:00:00Z".to_string(),
            source_url: "https://api.sentravpn.ir/v1/intelligence".to_string(),
            snapshot: json!({ "version": "2026.12.15-abcd1234", "game_profiles": [{ "id": "robrun" }, { "id": "poe1" }, { "id": "poe2" }] }),
        };
        save_cached_intelligence(&tmp_dir, &envelope).expect("save intelligence cache");
        let loaded = load_cached_intelligence(&tmp_dir).expect("load intelligence cache");
        assert_eq!(loaded.etag, envelope.etag);
        assert_eq!(loaded.snapshot["version"], json!("2026.12.15-abcd1234"));
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn builds_android_dns_only_config_without_netlink_or_proxy_overhead() {
        let cfg = build_android_gaming_dns_singbox_config(
            Ipv4Addr::new(1, 1, 1, 1),
            Some(IpAddr::V4(Ipv4Addr::new(1, 0, 0, 1))),
            2080,
        );
        assert_eq!(cfg["route"]["final"], json!("direct"));
        assert!(cfg["route"].get("auto_detect_interface").is_none());
        let outbounds = cfg["outbounds"].as_array().expect("outbounds array");
        assert_eq!(outbounds.len(), 1);
        assert_eq!(outbounds[0]["type"], json!("direct"));
        let inbounds = cfg["inbounds"].as_array().expect("inbounds array");
        assert_eq!(inbounds.len(), 1);
        assert_eq!(inbounds[0]["type"], json!("mixed"));
        assert_eq!(inbounds[0]["listen_port"], json!(2080));
        let dns_servers = cfg["dns"]["servers"].as_array().expect("dns servers");
        assert_eq!(dns_servers.len(), 2);
        assert_eq!(dns_servers[0]["server"], json!("1.1.1.1"));
        assert_eq!(dns_servers[1]["server"], json!("1.0.0.1"));
    }
}
