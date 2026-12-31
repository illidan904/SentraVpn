use base64::engine::general_purpose::{STANDARD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine as _;
use ed25519_dalek::{Signature, VerifyingKey};
use flate2::read::{DeflateDecoder, GzDecoder};
use flate2::write::DeflateEncoder;
use flate2::Compression;
use rand::Rng;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{broadcast, mpsc, Mutex};
use tracing::info;

pub const SENTRA_BRIDGE_PREFIX: &str = "sentra-bridge://v1/";
pub const SENTRA_LAN_PREFIX: &str = "sentra-lan://v1/";
pub const SENTRA_SDP_PREFIX: &str = "sentra-sdp://v1/";
const MAX_DECOMPRESSED_BRIDGE_BYTES: usize = 128 * 1024;

/// Optional compile-time embedded Ed25519 verifying key (public key only — NEVER embed a private key).
pub const EMBEDDED_BRIDGE_PUBLIC_KEY: Option<&str> = option_env!("BRIDGE_SIGNING_PUBLIC_KEY");
pub const DEFAULT_BRIDGE_PUBLIC_KEY_HEX: &str = "";

pub const DEFAULT_BRIDGE_DNS_SERVERS: &[&str] = &[
    "178.22.122.100:53",
    "185.51.200.2:53",
    "10.202.10.202:53",
    "1.1.1.1:53",
    "8.8.8.8:53",
];

// ============================================================================
// Phase 1: Ed25519 Signed Offline Bridge Blobs & Raw UDP DNS TXT Bootstrap
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BridgeOutboundEntry {
    pub tag: String,
    pub protocol: String,
    pub server: String,
    pub port: u16,
    #[serde(default)]
    pub uri: Option<String>,
    #[serde(default)]
    pub outbound: Option<Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OfflineBridgePayload {
    pub version: u32,
    pub issued_at: i64,
    pub expires_at: i64,
    #[serde(default)]
    pub relays: Vec<BridgeOutboundEntry>,
    #[serde(default)]
    pub nodes: Vec<BridgeOutboundEntry>,
}

fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn decode_hex(input: &str) -> Result<Vec<u8>, String> {
    let clean = input.trim().trim_start_matches("0x").trim_start_matches("0X");
    if clean.len() % 2 != 0 || !clean.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("کد هگز کلید عمومی نامعتبر است.".to_string());
    }
    let mut out = Vec::with_capacity(clean.len() / 2);
    for idx in (0..clean.len()).step_by(2) {
        let byte = u8::from_str_radix(&clean[idx..idx + 2], 16)
            .map_err(|_| "کد هگز کلید عمومی نامعتبر است.".to_string())?;
        out.push(byte);
    }
    Ok(out)
}

fn decode_b64_flexible(input: &str) -> Result<Vec<u8>, String> {
    let trimmed = input.trim();
    let no_pad = trimmed.trim_end_matches('=');
    if let Ok(v) = URL_SAFE_NO_PAD.decode(no_pad) {
        return Ok(v);
    }
    if let Ok(v) = URL_SAFE.decode(trimmed) {
        return Ok(v);
    }
    STANDARD
        .decode(trimmed)
        .map_err(|_| "کدگذاری Base64 در بسته آفلاین معتبر نیست.".to_string())
}

pub fn parse_ed25519_public_key(raw_key: &str) -> Result<VerifyingKey, String> {
    let mut trimmed = raw_key.trim().to_string();
    if trimmed.contains("-----BEGIN") {
        trimmed = trimmed
            .lines()
            .filter(|l| !l.trim_start().starts_with("-----"))
            .collect::<Vec<_>>()
            .join("");
    }
    if trimmed.is_empty() {
        return Err("کلید عمومی امضای بسته آفلاین (BRIDGE_SIGNING_PUBLIC_KEY) تنظیم نشده است.".to_string());
    }

    let raw_bytes = if trimmed.len() >= 64
        && trimmed
            .trim_start_matches("0x")
            .trim_start_matches("0X")
            .bytes()
            .all(|b| b.is_ascii_hexdigit())
    {
        decode_hex(&trimmed)?
    } else {
        decode_b64_flexible(&trimmed)?
    };

    const SPKI_PREFIX: [u8; 12] = [
        0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
    ];

    let key_bytes: [u8; 32] = if raw_bytes.len() == 32 {
        raw_bytes
            .try_into()
            .map_err(|_| "طول کلید عمومی نامعتبر است.".to_string())?
    } else if raw_bytes.len() == 44 && raw_bytes.starts_with(&SPKI_PREFIX) {
        raw_bytes[12..44]
            .try_into()
            .map_err(|_| "طول کلید SPKI نامعتبر است.".to_string())?
    } else {
        return Err("فرمت کلید عمومی Ed25519 پشتیبانی نمی‌شود (باید ۳۲ بایت باشد).".to_string());
    };

    VerifyingKey::from_bytes(&key_bytes)
        .map_err(|_| "کلید عمومی Ed25519 نامعتبر است.".to_string())
}

pub fn resolve_bridge_public_key(override_key: Option<&str>) -> Result<VerifyingKey, String> {
    if let Some(k) = override_key.map(str::trim).filter(|s| !s.is_empty()) {
        return parse_ed25519_public_key(k);
    }
    if let Ok(k) = std::env::var("BRIDGE_SIGNING_PUBLIC_KEY") {
        let trimmed = k.trim();
        if !trimmed.is_empty() {
            return parse_ed25519_public_key(trimmed);
        }
    }
    if let Some(embedded) = EMBEDDED_BRIDGE_PUBLIC_KEY {
        let trimmed = embedded.trim();
        if !trimmed.is_empty() {
            return parse_ed25519_public_key(trimmed);
        }
    }
    if !DEFAULT_BRIDGE_PUBLIC_KEY_HEX.trim().is_empty() {
        return parse_ed25519_public_key(DEFAULT_BRIDGE_PUBLIC_KEY_HEX);
    }
    Err("کلید عمومی BRIDGE_SIGNING_PUBLIC_KEY تنظیم نشده است.".to_string())
}

fn decompress_bounded(bytes: &[u8]) -> Result<Vec<u8>, String> {
    let try_deflate = || -> Result<Vec<u8>, String> {
        let dec = DeflateDecoder::new(bytes);
        let mut out = Vec::new();
        dec.take((MAX_DECOMPRESSED_BRIDGE_BYTES + 1) as u64)
            .read_to_end(&mut out)
            .map_err(|_| "خطا در فشرده‌گشایی داده deflate-raw.".to_string())?;
        if out.len() > MAX_DECOMPRESSED_BRIDGE_BYTES {
            return Err("حجم بسته آفلاین بیش از حد مجاز است.".to_string());
        }
        Ok(out)
    };

    if let Ok(out) = try_deflate() {
        return Ok(out);
    }

    let dec = GzDecoder::new(bytes);
    let mut out = Vec::new();
    dec.take((MAX_DECOMPRESSED_BRIDGE_BYTES + 1) as u64)
        .read_to_end(&mut out)
        .map_err(|_| "فشرده‌گشایی داده بسته آفلاین ناموفق بود.".to_string())?;
    if out.len() > MAX_DECOMPRESSED_BRIDGE_BYTES {
        return Err("حجم بسته آفلاین بیش از حد مجاز است.".to_string());
    }
    Ok(out)
}

/// Verifies Ed25519 signature STRICTLY BEFORE decompression, then checks expiry and parses JSON.
pub fn verify_and_parse_bridge_blob(
    raw_blob: &str,
    pubkey_override: Option<&str>,
    now_override: Option<i64>,
) -> Result<OfflineBridgePayload, String> {
    let trimmed = raw_blob.trim();
    let Some(body) = trimmed.strip_prefix(SENTRA_BRIDGE_PREFIX) else {
        return Err("کد آفلاین نامعتبر است (باید با sentra-bridge://v1/ شروع شود).".to_string());
    };

    let mut parts = body.split('.');
    let payload_b64 = parts.next().unwrap_or("");
    let sig_b64 = parts.next().unwrap_or("");
    if payload_b64.is_empty() || sig_b64.is_empty() || parts.next().is_some() {
        return Err("ساختار داده و امضا در کد آفلاین ناقص است.".to_string());
    }

    let sig_bytes = decode_b64_flexible(sig_b64)?;
    let sig_arr: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| "طول امضای Ed25519 نامعتبر است.".to_string())?;
    let signature = Signature::from_bytes(&sig_arr);
    let verifying_key = resolve_bridge_public_key(pubkey_override)?;

    // SECURITY CRITICAL: Verify signature over `<payload_b64>` BEFORE decoding/decompressing.
    verifying_key
        .verify_strict(payload_b64.as_bytes(), &signature)
        .map_err(|_| "امضای دیجیتال کد آفلاین نامعتبر یا دستکاری شده است.".to_string())?;

    let compressed = decode_b64_flexible(payload_b64)?;
    let json_bytes = decompress_bounded(&compressed)?;
    let payload: OfflineBridgePayload = serde_json::from_slice(&json_bytes)
        .map_err(|_| "ساختار JSON بسته آفلاین معتبر نیست.".to_string())?;

    if payload.version != 1 {
        return Err("نسخه بسته آفلاین پشتیبانی نمی‌شود.".to_string());
    }

    let now = now_override.unwrap_or_else(now_unix_secs);
    if payload.expires_at <= now {
        return Err("اعتبار زمانی این بسته آفلاین به پایان رسیده است.".to_string());
    }

    Ok(payload)
}

pub fn normalize_bridge_dns_domain(raw_domain: &str) -> Result<String, String> {
    let clean = raw_domain.trim().trim_end_matches('.').to_ascii_lowercase();
    if clean.is_empty() || clean.len() > 250 || !clean.contains('.') {
        return Err("دامنه بازیابی DNS نامعتبر است.".to_string());
    }
    if clean.starts_with("_bridge.") {
        Ok(clean)
    } else {
        Ok(format!("_bridge.{}", clean))
    }
}

/// Encodes a standard RFC 1035 UDP DNS query packet for `QTYPE = TXT (16)`, `QCLASS = IN (1)`.
pub fn encode_dns_txt_query(tx_id: u16, domain: &str) -> Result<Vec<u8>, String> {
    let clean = domain.trim().trim_end_matches('.');
    if clean.is_empty() || clean.len() > 253 {
        return Err("نام دامنه DNS معتبر نیست.".to_string());
    }

    let mut packet = Vec::with_capacity(64);
    packet.extend_from_slice(&tx_id.to_be_bytes());
    packet.extend_from_slice(&0x0100u16.to_be_bytes()); // RD = 1
    packet.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT = 1
    packet.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT = 0
    packet.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT = 0
    packet.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT = 0

    for label in clean.split('.') {
        let bytes = label.as_bytes();
        if bytes.is_empty() || bytes.len() > 63 {
            return Err("برچسب نام دامنه DNS نامعتبر است.".to_string());
        }
        packet.push(bytes.len() as u8);
        packet.extend_from_slice(bytes);
    }
    packet.push(0); // Root label
    packet.extend_from_slice(&16u16.to_be_bytes()); // QTYPE = TXT
    packet.extend_from_slice(&1u16.to_be_bytes()); // QCLASS = IN
    Ok(packet)
}

fn skip_dns_name(packet: &[u8], start: usize) -> Result<usize, String> {
    let mut pos = start;
    let mut jumps = 0usize;
    loop {
        if pos >= packet.len() || jumps > 32 {
            return Err("پاسخ DNS ناقص یا نامعتبر است.".to_string());
        }
        let len = packet[pos];
        if (len & 0xC0) == 0xC0 {
            if pos + 1 >= packet.len() {
                return Err("اشاره‌گر فشرده DNS نامعتبر است.".to_string());
            }
            return Ok(pos + 2);
        }
        if len == 0 {
            return Ok(pos + 1);
        }
        pos += 1 + (len as usize);
        jumps += 1;
    }
}

/// Parses an RFC 1035 DNS UDP response packet and concatenates multi-chunk TXT strings.
pub fn parse_dns_txt_response(packet: &[u8], expected_tx_id: u16) -> Result<Vec<String>, String> {
    if packet.len() < 12 {
        return Err("طول پاسخ DNS کوتاه‌تر از ۱۲ بایت است.".to_string());
    }
    let tx_id = u16::from_be_bytes([packet[0], packet[1]]);
    if tx_id != expected_tx_id {
        return Err("شناسه تراکنش DNS مطابقت ندارد.".to_string());
    }
    let flags = u16::from_be_bytes([packet[2], packet[3]]);
    if (flags & 0x8000) == 0 {
        return Err("بسته دریافتی پاسخ DNS نیست.".to_string());
    }
    let rcode = flags & 0x000F;
    if rcode != 0 {
        return Err(format!("سرور DNS خطای کد {} برگرداند.", rcode));
    }

    let qdcount = u16::from_be_bytes([packet[4], packet[5]]) as usize;
    let ancount = u16::from_be_bytes([packet[6], packet[7]]) as usize;

    let mut pos = 12usize;
    for _ in 0..qdcount {
        pos = skip_dns_name(packet, pos)?;
        if pos + 4 > packet.len() {
            return Err("بخش Question در پاسخ DNS ناقص است.".to_string());
        }
        pos += 4;
    }

    let mut records = Vec::new();
    for _ in 0..ancount {
        pos = skip_dns_name(packet, pos)?;
        if pos + 10 > packet.len() {
            return Err("هدر Answer در پاسخ DNS ناقص است.".to_string());
        }
        let rtype = u16::from_be_bytes([packet[pos], packet[pos + 1]]);
        let rdlength = u16::from_be_bytes([packet[pos + 8], packet[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlength > packet.len() {
            return Err("طول RDATA در پاسخ DNS نامعتبر است.".to_string());
        }

        if rtype == 16 {
            let rdata_end = pos + rdlength;
            let mut txt_pos = pos;
            let mut joined = Vec::new();
            while txt_pos < rdata_end {
                let chunk_len = packet[txt_pos] as usize;
                txt_pos += 1;
                if txt_pos + chunk_len > rdata_end {
                    return Err("رشته TXT در پاسخ DNS ناقص است.".to_string());
                }
                joined.extend_from_slice(&packet[txt_pos..txt_pos + chunk_len]);
                txt_pos += chunk_len;
            }
            if let Ok(s) = String::from_utf8(joined) {
                if !s.trim().is_empty() {
                    records.push(s.trim().to_string());
                }
            }
        }
        pos += rdlength;
    }

    Ok(records)
}

/// Queries DNS TXT records (`_bridge.<domain>`) over raw UDP across domestic and public DNS servers,
/// then verifies the Ed25519 signature of any retrieved `sentra-bridge://v1/...` record.
pub async fn fetch_bridge_via_dns_txt(
    domain_or_record: &str,
    pubkey_override: Option<&str>,
) -> Result<(String, OfflineBridgePayload), String> {
    let fqdn = normalize_bridge_dns_domain(domain_or_record)?;
    let tx_id: u16 = rand::thread_rng().gen();
    let query_bytes = encode_dns_txt_query(tx_id, &fqdn)?;

    let mut last_err = "هیچ رکورد معتبر _bridge در DNS یافت نشد.".to_string();
    for server in DEFAULT_BRIDGE_DNS_SERVERS {
        let Ok(sock) = UdpSocket::bind("0.0.0.0:0").await else {
            continue;
        };
        if sock.connect(server).await.is_err() {
            continue;
        }
        if sock.send(&query_bytes).await.is_err() {
            continue;
        }
        let mut buf = vec![0u8; 4096];
        let recv_res = tokio::time::timeout(Duration::from_millis(2400), sock.recv(&mut buf)).await;
        let Ok(Ok(n)) = recv_res else {
            continue;
        };
        match parse_dns_txt_response(&buf[..n], tx_id) {
            Ok(txt_records) => {
                for txt in txt_records {
                    let candidate = txt.trim().trim_matches('"').to_string();
                    if !candidate.starts_with(SENTRA_BRIDGE_PREFIX) {
                        continue;
                    }
                    match verify_and_parse_bridge_blob(&candidate, pubkey_override, None) {
                        Ok(payload) => return Ok((candidate, payload)),
                        Err(e) => last_err = e,
                    }
                }
            }
            Err(e) => {
                last_err = e;
            }
        }
    }

    Err(last_err)
}

// ============================================================================
// Phase 2: Local Network (LAN / Hotspot) QR Bridge
// ============================================================================

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct LanShareInfo {
    pub enabled: bool,
    pub ip: String,
    pub port: u16,
    pub username: String,
    pub password: String,
    pub qr_payload: String,
    pub peers_count: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LanBridgeTarget {
    pub v: u8,
    pub ip: String,
    pub port: u16,
    pub u: String,
    pub p: String,
    #[serde(default = "default_lan_proto")]
    pub proto: String,
}

fn default_lan_proto() -> String {
    "socks".to_string()
}

pub fn is_excluded_lan_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, _, _] = ip.octets();
    ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        || ip.is_broadcast()
        || (a == 169 && b == 254) // APIPA link-local
        || (a == 172 && b == 19)  // sing-box TUN 172.19.0.0/16
        || a >= 224
}

/// Detects the active non-loopback, non-TUN LAN/Hotspot IPv4 address of this device.
pub fn detect_active_lan_ipv4() -> Result<String, String> {
    let probe_targets = [
        "192.168.1.1:80",
        "172.20.10.1:80",
        "10.0.0.1:80",
        "192.168.43.1:80",
        "8.8.8.8:80",
    ];
    for target in probe_targets {
        if let Ok(sock) = std::net::UdpSocket::bind("0.0.0.0:0") {
            if sock.connect(target).is_ok() {
                if let Ok(local) = sock.local_addr() {
                    if let IpAddr::V4(v4) = local.ip() {
                        if !is_excluded_lan_ipv4(v4) {
                            return Ok(v4.to_string());
                        }
                    }
                }
            }
        }
    }

    Err("آدرس IP شبکه محلی (Wi-Fi یا Hotspot) شناسایی نشد. لطفاً به وای‌فای یا هات‌اسپات متصل شوید.".to_string())
}

pub fn generate_lan_credentials() -> (String, String) {
    const ALPHA: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
    const PASS_CHARS: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghjkmnpqrstuvwxyz23456789";
    let mut rng = rand::thread_rng();
    let user_suffix: String = (0..6)
        .map(|_| ALPHA[rng.gen_range(0..ALPHA.len())] as char)
        .collect();
    let pass: String = (0..16)
        .map(|_| PASS_CHARS[rng.gen_range(0..PASS_CHARS.len())] as char)
        .collect();
    (format!("sentra-{}", user_suffix), pass)
}

pub fn encode_lan_bridge_qr(ip: &str, port: u16, username: &str, password: &str) -> String {
    let payload = LanBridgeTarget {
        v: 1,
        ip: ip.trim().to_string(),
        port,
        u: username.to_string(),
        p: password.to_string(),
        proto: "socks".to_string(),
    };
    let json = serde_json::to_vec(&payload).unwrap_or_default();
    format!("{}{}", SENTRA_LAN_PREFIX, URL_SAFE_NO_PAD.encode(json))
}

pub fn parse_lan_bridge_qr(raw: &str) -> Result<LanBridgeTarget, String> {
    let trimmed = raw.trim();
    let Some(b64) = trimmed.strip_prefix(SENTRA_LAN_PREFIX) else {
        return Err("کد شبکه محلی باید با sentra-lan://v1/ شروع شود.".to_string());
    };
    let decoded = decode_b64_flexible(b64)?;
    let target: LanBridgeTarget = serde_json::from_slice(&decoded)
        .map_err(|_| "اطلاعات JSON داخل QR شبکه محلی معتبر نیست.".to_string())?;

    if target.v != 1 {
        return Err("نسخه QR شبکه محلی پشتیبانی نمی‌شود.".to_string());
    }
    let ip_v4: Ipv4Addr = target
        .ip
        .trim()
        .parse()
        .map_err(|_| "آدرس IP شبکه محلی نامعتبر است.".to_string())?;
    if is_excluded_lan_ipv4(ip_v4) {
        return Err("آدرس IP داخل QR نمی‌تواند لوپ‌بک یا TUN باشد.".to_string());
    }
    if target.port == 0 {
        return Err("پورت پروکسی شبکه محلی نامعتبر است.".to_string());
    }
    if target.u.trim().is_empty() || target.p.trim().is_empty() {
        return Err("نام کاربری یا رمز عبور پروکسی محلی خالی است.".to_string());
    }

    Ok(target)
}

/// Builds a sing-box `mixed` inbound bound on `0.0.0.0:<port>` with mandatory authentication.
pub fn build_lan_mixed_inbound(port: u16, username: &str, password: &str) -> Value {
    json!({
        "type": "mixed",
        "tag": "lan-share-in",
        "listen": "0.0.0.0",
        "listen_port": port,
        "users": [
            {
                "username": username,
                "password": password
            }
        ],
        "set_system_proxy": false
    })
}

// ============================================================================
// Phase 3: Volunteer Bridge Mode ("همیار اتصال") & WebRTC Loopback Multiplexer
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AllowedRelayTarget {
    pub id: String,
    pub host: String,
    pub port: u16,
    pub protocol: String,
    pub label: String,
}

impl Default for AllowedRelayTarget {
    fn default() -> Self {
        Self {
            id: String::new(),
            host: String::new(),
            port: 443,
            protocol: "vless".to_string(),
            label: String::new(),
        }
    }
}

pub fn is_private_or_loopback_host(raw_host: &str) -> bool {
    let host = raw_host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if host.is_empty() {
        return true;
    }
    if host == "localhost"
        || host == "0.0.0.0"
        || host == "::"
        || host == "::1"
        || host.ends_with(".localhost")
        || host.ends_with(".local")
        || host.ends_with(".internal")
        || host.ends_with(".lan")
        || host.ends_with(".localdomain")
    {
        return true;
    }
    if let Ok(v4) = host.parse::<Ipv4Addr>() {
        let [a, b, _, _] = v4.octets();
        return v4.is_loopback()
            || v4.is_unspecified()
            || v4.is_private()
            || (a == 169 && b == 254)
            || (a == 100 && (64..=127).contains(&b))
            || a >= 224;
    }
    if let Ok(v6) = host.parse::<std::net::Ipv6Addr>() {
        let seg0 = v6.segments()[0];
        return v6.is_loopback()
            || v6.is_unspecified()
            || (seg0 & 0xfe00) == 0xfc00
            || (seg0 & 0xffc0) == 0xfe80;
    }
    false
}

/// Strictly validates that a requested Volunteer relay destination belongs to the signed/approved
/// `allowed_relay_targets` allowlist and is a public non-loopback endpoint.
pub fn validate_volunteer_relay_target(
    host: &str,
    port: u16,
    allowlist: &[AllowedRelayTarget],
) -> Result<AllowedRelayTarget, String> {
    let clean_host = host.trim().to_ascii_lowercase();
    if clean_host.is_empty() || port == 0 || is_private_or_loopback_host(&clean_host) {
        return Err("مقصد رله همیار نمی‌تواند لوپ‌بک یا IP شبکه داخلی باشد.".to_string());
    }
    for item in allowlist {
        let allowed_host = item.host.trim().to_ascii_lowercase();
        if !is_private_or_loopback_host(&allowed_host)
            && allowed_host == clean_host
            && item.port == port
        {
            return Ok(item.clone());
        }
    }
    Err(format!(
        "مقصد {}:{} در فهرست سرورهای مجاز SentraVPN (allowed_relay_targets) نیست.",
        host, port
    ))
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct VolunteerBridgeStats {
    pub enabled: bool,
    pub is_paused_quota: bool,
    pub active_peers: u32,
    pub bytes_relayed_today: u64,
    pub daily_cap_gb: u8,
    pub max_mbps: u8,
    pub target_host: String,
    pub target_port: u16,
    pub ws_port: u16,
    pub ws_token: String,
}

pub struct VolunteerBridgeQuotaState {
    pub enabled: AtomicBool,
    pub paused_quota: AtomicBool,
    pub active_peers: AtomicU32,
    pub bytes_relayed_today: AtomicU64,
    pub daily_cap_bytes: AtomicU64,
    pub max_mbps: AtomicU64,
}

impl VolunteerBridgeQuotaState {
    pub fn new(daily_cap_gb: u8, max_mbps: u8) -> Self {
        let clamped_gb = (daily_cap_gb as u64).clamp(1, 20);
        let clamped_mbps = (max_mbps as u64).clamp(2, 20);
        Self {
            enabled: AtomicBool::new(true),
            paused_quota: AtomicBool::new(false),
            active_peers: AtomicU32::new(0),
            bytes_relayed_today: AtomicU64::new(0),
            daily_cap_bytes: AtomicU64::new(clamped_gb * 1024 * 1024 * 1024),
            max_mbps: AtomicU64::new(clamped_mbps),
        }
    }

    pub fn record_bytes_and_check_cap(&self, delta: u64) -> bool {
        let next = self
            .bytes_relayed_today
            .fetch_add(delta, Ordering::Relaxed)
            .saturating_add(delta);
        let cap = self.daily_cap_bytes.load(Ordering::Relaxed);
        if next >= cap {
            self.paused_quota.store(true, Ordering::SeqCst);
            self.enabled.store(false, Ordering::SeqCst);
            return false;
        }
        true
    }
}

pub struct BridgeRuntimeHandle {
    pub shutdown_tx: broadcast::Sender<()>,
    pub quota: Option<Arc<VolunteerBridgeQuotaState>>,
    pub target: Option<AllowedRelayTarget>,
    pub local_socks_port: u16,
    pub ws_port: u16,
    pub ws_token: String,
    pub daily_cap_gb: u8,
    pub max_mbps: u8,
}

impl BridgeRuntimeHandle {
    pub fn stop(&self) {
        if let Some(ref q) = self.quota {
            q.enabled.store(false, Ordering::SeqCst);
        }
        let _ = self.shutdown_tx.send(());
    }
}

// ============================================================================
// Minimal Pure-Rust RFC 3174 SHA-1 & RFC 6455 WebSocket Binary Multiplexer
// ============================================================================

fn sha1_digest(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = data.to_vec();
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 80];
        for (slot, word_bytes) in w.iter_mut().take(16).zip(chunk.chunks_exact(4)) {
            *slot = u32::from_be_bytes([
                word_bytes[0],
                word_bytes[1],
                word_bytes[2],
                word_bytes[3],
            ]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (h[0], h[1], h[2], h[3], h[4]);
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A827999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDCu32),
                _ => (b ^ c ^ d, 0xCA62C1D6u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }

    let mut out = [0u8; 20];
    for (idx, word) in h.iter().enumerate() {
        out[idx * 4..idx * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

pub fn compute_websocket_accept(client_key: &str) -> String {
    let combined = format!("{}258EAFA5-E914-47DA-95CA-C5AB0DC85B11", client_key.trim());
    STANDARD.encode(sha1_digest(combined.as_bytes()))
}

async fn write_ws_frame<W: AsyncWriteExt + Unpin>(
    writer: &mut W,
    opcode: u8,
    payload: &[u8],
) -> Result<(), String> {
    let mut header = Vec::with_capacity(10);
    header.push(0x80 | (opcode & 0x0F));
    if payload.len() <= 125 {
        header.push(payload.len() as u8);
    } else if payload.len() <= u16::MAX as usize {
        header.push(126);
        header.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    } else {
        header.push(127);
        header.extend_from_slice(&(payload.len() as u64).to_be_bytes());
    }
    writer
        .write_all(&header)
        .await
        .map_err(|e| format!("WS header write error: {}", e))?;
    if !payload.is_empty() {
        writer
            .write_all(payload)
            .await
            .map_err(|e| format!("WS payload write error: {}", e))?;
    }
    writer
        .flush()
        .await
        .map_err(|e| format!("WS flush error: {}", e))
}

async fn read_ws_frame<R: AsyncReadExt + Unpin>(reader: &mut R) -> Result<(u8, Vec<u8>), String> {
    let mut head = [0u8; 2];
    reader
        .read_exact(&mut head)
        .await
        .map_err(|e| format!("WS read EOF: {}", e))?;
    let opcode = head[0] & 0x0F;
    let masked = (head[1] & 0x80) != 0;
    let mut len = (head[1] & 0x7F) as usize;
    if len == 126 {
        let mut ext = [0u8; 2];
        reader
            .read_exact(&mut ext)
            .await
            .map_err(|e| format!("WS len16 error: {}", e))?;
        len = u16::from_be_bytes(ext) as usize;
    } else if len == 127 {
        let mut ext = [0u8; 8];
        reader
            .read_exact(&mut ext)
            .await
            .map_err(|e| format!("WS len64 error: {}", e))?;
        len = u64::from_be_bytes(ext) as usize;
    }
    if len > 2 * 1024 * 1024 {
        return Err("WS frame too large".to_string());
    }
    let mut mask = [0u8; 4];
    if masked {
        reader
            .read_exact(&mut mask)
            .await
            .map_err(|e| format!("WS mask error: {}", e))?;
    }
    let mut payload = vec![0u8; len];
    if len > 0 {
        reader
            .read_exact(&mut payload)
            .await
            .map_err(|e| format!("WS payload error: {}", e))?;
        if masked {
            for (i, b) in payload.iter_mut().enumerate() {
                *b ^= mask[i % 4];
            }
        }
    }
    Ok((opcode, payload))
}

async fn perform_ws_handshake(
    stream: TcpStream,
    expected_token: &str,
) -> Result<(tokio::net::tcp::OwnedReadHalf, tokio::net::tcp::OwnedWriteHalf), String> {
    let mut buf_reader = BufReader::new(stream);
    let mut request_line = String::new();
    buf_reader
        .read_line(&mut request_line)
        .await
        .map_err(|e| format!("WS request read error: {}", e))?;

    let path_token_ok = request_line.contains(&format!("token={}", expected_token));
    let mut ws_key: Option<String> = None;
    loop {
        let mut line = String::new();
        let n = buf_reader
            .read_line(&mut line)
            .await
            .map_err(|e| format!("WS header read error: {}", e))?;
        if n == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((name, val)) = line.split_once(':') {
            if name.trim().eq_ignore_ascii_case("Sec-WebSocket-Key") {
                ws_key = Some(val.trim().to_string());
            }
        }
    }

    let mut raw_stream = buf_reader.into_inner();
    if !path_token_ok {
        let _ = raw_stream
            .write_all(b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n")
            .await;
        return Err("Unauthorized loopback WebSocket connection".to_string());
    }
    let Some(key) = ws_key else {
        let _ = raw_stream
            .write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
            .await;
        return Err("Missing Sec-WebSocket-Key".to_string());
    };

    let accept = compute_websocket_accept(&key);
    let response = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {}\r\n\r\n",
        accept
    );
    raw_stream
        .write_all(response.as_bytes())
        .await
        .map_err(|e| format!("WS handshake reply failed: {}", e))?;
    Ok(raw_stream.into_split())
}

const FRAME_OPEN: u8 = 0x01;
const FRAME_DATA: u8 = 0x02;
const FRAME_CLOSE: u8 = 0x03;

fn encode_mux_frame(conn_id: u32, cmd: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(5 + payload.len());
    out.extend_from_slice(&conn_id.to_be_bytes());
    out.push(cmd);
    if !payload.is_empty() {
        out.extend_from_slice(payload);
    }
    out
}

/// Starts Volunteer Bridge local WebSocket multiplexer that accepts multiplexed DataChannel
/// frames from the WebView `RTCPeerConnection` and forwards TCP streams STRICTLY ONLY to
/// the validated `AllowedRelayTarget` (`allowed_relay_targets` allowlist), while enforcing
/// daily GB quota and Mbps bandwidth caps.
pub async fn start_volunteer_bridge_service(
    target_host: &str,
    target_port: u16,
    allowlist: &[AllowedRelayTarget],
    daily_cap_gb: u8,
    max_mbps: u8,
) -> Result<BridgeRuntimeHandle, String> {
    let verified_target = validate_volunteer_relay_target(target_host, target_port, allowlist)?;
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|e| format!("خطا در باز کردن پورت لوپ‌بک همیار اتصال: {}", e))?;
    let ws_port = listener
        .local_addr()
        .map_err(|e| format!("WS addr error: {}", e))?
        .port();
    let (_, ws_token) = generate_lan_credentials();

    let (shutdown_tx, _) = broadcast::channel(4);
    let quota = Arc::new(VolunteerBridgeQuotaState::new(daily_cap_gb, max_mbps));
    let mut rx_shutdown = shutdown_tx.subscribe();
    let expected_token = ws_token.clone();
    let target_clone = verified_target.clone();
    let quota_clone = Arc::clone(&quota);
    let shutdown_tx_clone = shutdown_tx.clone();

    tokio::spawn(async move {
        info!(
            "Volunteer Bridge WS multiplexer bound on 127.0.0.1:{} -> strict target {}:{}",
            ws_port, target_clone.host, target_clone.port
        );
        loop {
            tokio::select! {
                _ = rx_shutdown.recv() => break,
                accepted = listener.accept() => {
                    let Ok((stream, _)) = accepted else { break };
                    let tok = expected_token.clone();
                    let tgt = target_clone.clone();
                    let q = Arc::clone(&quota_clone);
                    let stx = shutdown_tx_clone.clone();
                    tokio::spawn(async move {
                        let Ok((mut ws_read, mut ws_write)) = perform_ws_handshake(stream, &tok).await else {
                            return;
                        };
                        q.active_peers.fetch_add(1, Ordering::Relaxed);
                        let (ws_out_tx, mut ws_out_rx) = mpsc::channel::<Vec<u8>>(128);
                        let conns: Arc<Mutex<HashMap<u32, mpsc::Sender<Vec<u8>>>>> =
                            Arc::new(Mutex::new(HashMap::new()));

                        let writer_q = Arc::clone(&q);
                        let mut writer_stop = stx.subscribe();
                        let writer_task = tokio::spawn(async move {
                            loop {
                                tokio::select! {
                                    _ = writer_stop.recv() => break,
                                    maybe_frame = ws_out_rx.recv() => {
                                        let Some(frame) = maybe_frame else { break };
                                        let payload_bytes = frame.len().saturating_sub(5) as u64;
                                        if payload_bytes > 0 && !writer_q.record_bytes_and_check_cap(payload_bytes) {
                                            let _ = write_ws_frame(&mut ws_write, 0x08, b"QUOTA").await;
                                            break;
                                        }
                                        let mbps = writer_q.max_mbps.load(Ordering::Relaxed).max(1);
                                        if payload_bytes > 256 {
                                            let delay_us = (payload_bytes * 8 * 1_000_000) / (mbps * 1_000_000);
                                            if delay_us > 100 {
                                                tokio::time::sleep(Duration::from_micros(delay_us.min(250_000))).await;
                                            }
                                        }
                                        if write_ws_frame(&mut ws_write, 0x02, &frame).await.is_err() {
                                            break;
                                        }
                                    }
                                }
                            }
                        });

                        let mut reader_stop = stx.subscribe();
                        loop {
                            let frame = tokio::select! {
                                _ = reader_stop.recv() => break,
                                res = read_ws_frame(&mut ws_read) => match res {
                                    Ok(f) => f,
                                    Err(_) => break,
                                }
                            };
                            let (opcode, data) = frame;
                            if opcode == 0x08 {
                                break;
                            }
                            if opcode == 0x09 || opcode == 0x0A {
                                continue;
                            }
                            if opcode != 0x02 || data.len() < 5 {
                                continue;
                            }
                            let conn_id = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
                            let cmd = data[4];
                            let body = &data[5..];

                            if !q.enabled.load(Ordering::Relaxed) || q.paused_quota.load(Ordering::Relaxed) {
                                break;
                            }

                            match cmd {
                                FRAME_OPEN => {
                                    if is_private_or_loopback_host(&tgt.host) {
                                        let _ = ws_out_tx.try_send(encode_mux_frame(conn_id, FRAME_CLOSE, &[]));
                                        continue;
                                    }
                                    let (tcp_in_tx, mut tcp_in_rx) = mpsc::channel::<Vec<u8>>(64);
                                    conns.lock().await.insert(conn_id, tcp_in_tx);
                                    let dial_host = tgt.host.clone();
                                    let dial_port = tgt.port;
                                    let out_tx = ws_out_tx.clone();
                                    let q_conn = Arc::clone(&q);
                                    let conns_ref = Arc::clone(&conns);
                                    tokio::spawn(async move {
                                        let Ok(Ok(tcp)) = tokio::time::timeout(
                                            Duration::from_secs(6),
                                            TcpStream::connect((dial_host.as_str(), dial_port)),
                                        ).await else {
                                            conns_ref.lock().await.remove(&conn_id);
                                            let _ = out_tx.send(encode_mux_frame(conn_id, FRAME_CLOSE, &[])).await;
                                            return;
                                        };
                                        let (mut tr, mut tw) = tcp.into_split();
                                        let out_tx_r = out_tx.clone();
                                        let read_task = tokio::spawn(async move {
                                            let mut buf = vec![0u8; 16384];
                                            loop {
                                                match tr.read(&mut buf).await {
                                                    Ok(0) | Err(_) => break,
                                                    Ok(n) => {
                                                        if out_tx_r.send(encode_mux_frame(conn_id, FRAME_DATA, &buf[..n])).await.is_err() {
                                                            break;
                                                        }
                                                    }
                                                }
                                            }
                                            let _ = out_tx_r.send(encode_mux_frame(conn_id, FRAME_CLOSE, &[])).await;
                                        });
                                        while let Some(chunk) = tcp_in_rx.recv().await {
                                            if !q_conn.record_bytes_and_check_cap(chunk.len() as u64) {
                                                break;
                                            }
                                            if tw.write_all(&chunk).await.is_err() {
                                                break;
                                            }
                                        }
                                        read_task.abort();
                                        conns_ref.lock().await.remove(&conn_id);
                                    });
                                }
                                FRAME_DATA => {
                                    let tx_opt = conns.lock().await.get(&conn_id).cloned();
                                    if let Some(tx) = tx_opt {
                                        let _ = tx.send(body.to_vec()).await;
                                    }
                                }
                                FRAME_CLOSE => {
                                    conns.lock().await.remove(&conn_id);
                                }
                                _ => {}
                            }
                        }
                        writer_task.abort();
                        conns.lock().await.clear();
                        q.active_peers.fetch_sub(1, Ordering::Relaxed);
                    });
                }
            }
        }
    });

    Ok(BridgeRuntimeHandle {
        shutdown_tx,
        quota: Some(quota),
        target: Some(verified_target),
        local_socks_port: 0,
        ws_port,
        ws_token,
        daily_cap_gb: daily_cap_gb.clamp(1, 20),
        max_mbps: max_mbps.clamp(2, 20),
    })
}

/// Starts Peer WebRTC Forwarder: binds a loopback SOCKS5 port (`local_socks_port`) for `sing-box`
/// AND a loopback WebSocket server (`ws_port`) bridged to WebView `RTCPeerConnection` DataChannel.
pub async fn start_peer_webrtc_forwarder() -> Result<BridgeRuntimeHandle, String> {
    let socks_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|e| format!("خطا در باز کردن پورت SOCKS5 پل همتا: {}", e))?;
    let local_socks_port = socks_listener
        .local_addr()
        .map_err(|e| format!("SOCKS addr error: {}", e))?
        .port();

    let ws_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|e| format!("خطا در باز کردن پورت WebSocket پل همتا: {}", e))?;
    let ws_port = ws_listener
        .local_addr()
        .map_err(|e| format!("WS addr error: {}", e))?
        .port();

    let (_, ws_token) = generate_lan_credentials();
    let (shutdown_tx, _) = broadcast::channel(4);

    let ws_outbound: Arc<Mutex<Option<mpsc::Sender<Vec<u8>>>>> = Arc::new(Mutex::new(None));
    let peer_conns: Arc<Mutex<HashMap<u32, mpsc::Sender<Vec<u8>>>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let next_conn_id = Arc::new(AtomicU32::new(1));

    // Task 1: Accept authenticated WebSocket from WebView RTCPeerConnection
    let expected_token = ws_token.clone();
    let ws_out_slot = Arc::clone(&ws_outbound);
    let peer_conns_ws = Arc::clone(&peer_conns);
    let mut rx_ws_stop = shutdown_tx.subscribe();
    let stx_ws = shutdown_tx.clone();
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = rx_ws_stop.recv() => break,
                accepted = ws_listener.accept() => {
                    let Ok((stream, _)) = accepted else { break };
                    let tok = expected_token.clone();
                    let out_slot = Arc::clone(&ws_out_slot);
                    let conns = Arc::clone(&peer_conns_ws);
                    let mut stop_w = stx_ws.subscribe();
                    tokio::spawn(async move {
                        let Ok((mut ws_read, mut ws_write)) = perform_ws_handshake(stream, &tok).await else {
                            return;
                        };
                        let (tx, mut rx) = mpsc::channel::<Vec<u8>>(128);
                        *out_slot.lock().await = Some(tx);

                        let writer = tokio::spawn(async move {
                            loop {
                                tokio::select! {
                                    _ = stop_w.recv() => break,
                                    maybe = rx.recv() => {
                                        let Some(frame) = maybe else { break };
                                        if write_ws_frame(&mut ws_write, 0x02, &frame).await.is_err() {
                                            break;
                                        }
                                    }
                                }
                            }
                        });

                        while let Ok((opcode, data)) = read_ws_frame(&mut ws_read).await {
                            if opcode == 0x08 {
                                break;
                            }
                            if opcode != 0x02 || data.len() < 5 {
                                continue;
                            }
                            let conn_id = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
                            let cmd = data[4];
                            let body = &data[5..];
                            match cmd {
                                FRAME_DATA => {
                                    let tx_opt = conns.lock().await.get(&conn_id).cloned();
                                    if let Some(ch) = tx_opt {
                                        let _ = ch.send(body.to_vec()).await;
                                    }
                                }
                                FRAME_CLOSE => {
                                    conns.lock().await.remove(&conn_id);
                                }
                                _ => {}
                            }
                        }
                        writer.abort();
                        *out_slot.lock().await = None;
                        conns.lock().await.clear();
                    });
                }
            }
        }
    });

    // Task 2: Accept SOCKS5 connections from sing-box and multiplex over WebSocket -> RTCDataChannel
    let ws_out_socks = Arc::clone(&ws_outbound);
    let peer_conns_socks = Arc::clone(&peer_conns);
    let mut rx_socks_stop = shutdown_tx.subscribe();
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = rx_socks_stop.recv() => break,
                accepted = socks_listener.accept() => {
                    let Ok((mut sock, _)) = accepted else { break };
                    let out_slot = Arc::clone(&ws_out_socks);
                    let conns = Arc::clone(&peer_conns_socks);
                    let id_gen = Arc::clone(&next_conn_id);
                    tokio::spawn(async move {
                        let mut greet = [0u8; 2];
                        if sock.read_exact(&mut greet).await.is_err() || greet[0] != 0x05 {
                            return;
                        }
                        let mut methods = vec![0u8; greet[1] as usize];
                        if sock.read_exact(&mut methods).await.is_err() {
                            return;
                        }
                        if sock.write_all(&[0x05, 0x00]).await.is_err() {
                            return;
                        }
                        let mut req_head = [0u8; 4];
                        if sock.read_exact(&mut req_head).await.is_err() || req_head[1] != 0x01 {
                            let _ = sock.write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await;
                            return;
                        }
                        let skip_addr = match req_head[3] {
                            0x01 => {
                                let mut b = [0u8; 6];
                                sock.read_exact(&mut b).await.is_ok()
                            }
                            0x03 => {
                                let mut len_b = [0u8; 1];
                                if sock.read_exact(&mut len_b).await.is_err() {
                                    false
                                } else {
                                    let mut rest = vec![0u8; (len_b[0] as usize) + 2];
                                    sock.read_exact(&mut rest).await.is_ok()
                                }
                            }
                            0x04 => {
                                let mut b = [0u8; 18];
                                sock.read_exact(&mut b).await.is_ok()
                            }
                            _ => false,
                        };
                        if !skip_addr {
                            return;
                        }

                        let ws_tx_opt = out_slot.lock().await.clone();
                        let Some(ws_tx) = ws_tx_opt else {
                            let _ = sock.write_all(&[0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await;
                            return;
                        };
                        if sock.write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await.is_err() {
                            return;
                        }

                        let conn_id = id_gen.fetch_add(1, Ordering::Relaxed);
                        let (in_tx, mut in_rx) = mpsc::channel::<Vec<u8>>(64);
                        conns.lock().await.insert(conn_id, in_tx);
                        if ws_tx.send(encode_mux_frame(conn_id, FRAME_OPEN, &[])).await.is_err() {
                            conns.lock().await.remove(&conn_id);
                            return;
                        }

                        let (mut sr, mut sw) = sock.into_split();
                        let ws_tx_r = ws_tx.clone();
                        let read_loop = tokio::spawn(async move {
                            let mut buf = vec![0u8; 16384];
                            loop {
                                match sr.read(&mut buf).await {
                                    Ok(0) | Err(_) => break,
                                    Ok(n) => {
                                        if ws_tx_r.send(encode_mux_frame(conn_id, FRAME_DATA, &buf[..n])).await.is_err() {
                                            break;
                                        }
                                    }
                                }
                            }
                            let _ = ws_tx_r.send(encode_mux_frame(conn_id, FRAME_CLOSE, &[])).await;
                        });
                        while let Some(chunk) = in_rx.recv().await {
                            if sw.write_all(&chunk).await.is_err() {
                                break;
                            }
                        }
                        read_loop.abort();
                        conns.lock().await.remove(&conn_id);
                    });
                }
            }
        }
    });

    Ok(BridgeRuntimeHandle {
        shutdown_tx,
        quota: None,
        target: None,
        local_socks_port,
        ws_port,
        ws_token,
        daily_cap_gb: 0,
        max_mbps: 0,
    })
}

pub fn encode_compact_sdp(sdp: &str) -> Result<String, String> {
    let mut enc = DeflateEncoder::new(Vec::new(), Compression::best());
    enc.write_all(sdp.trim().as_bytes())
        .map_err(|e| format!("خطا در فشرده‌سازی SDP: {}", e))?;
    let compressed = enc
        .finish()
        .map_err(|e| format!("خطا در تکمیل فشرده‌سازی SDP: {}", e))?;
    Ok(format!("{}{}", SENTRA_SDP_PREFIX, URL_SAFE_NO_PAD.encode(compressed)))
}

pub fn decode_compact_sdp(code: &str) -> Result<String, String> {
    let trimmed = code.trim();
    let Some(b64) = trimmed.strip_prefix(SENTRA_SDP_PREFIX) else {
        return Err("کد SDP دستی باید با sentra-sdp://v1/ شروع شود.".to_string());
    };
    let compressed = decode_b64_flexible(b64)?;
    let raw = decompress_bounded(&compressed)?;
    String::from_utf8(raw).map_err(|_| "متن SDP معتبر نیست.".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    fn hex_encode(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{:02x}", b)).collect()
    }

    fn sign_test_blob(payload: &OfflineBridgePayload, seed: [u8; 32]) -> (String, String) {
        let signing_key = SigningKey::from_bytes(&seed);
        let pub_hex = hex_encode(signing_key.verifying_key().as_bytes());

        let json = serde_json::to_vec(payload).expect("serialize payload");
        let mut enc = DeflateEncoder::new(Vec::new(), Compression::default());
        enc.write_all(&json).expect("write deflate");
        let compressed = enc.finish().expect("finish deflate");
        let payload_b64 = URL_SAFE_NO_PAD.encode(compressed);
        let sig = signing_key.sign(payload_b64.as_bytes());
        let sig_b64 = URL_SAFE_NO_PAD.encode(sig.to_bytes());
        (
            format!("{}{}.{}", SENTRA_BRIDGE_PREFIX, payload_b64, sig_b64),
            pub_hex,
        )
    }

    #[test]
    fn bridge_blob_ed25519_verifies_and_rejects_tampered_or_expired() {
        let seed = [7u8; 32];
        let now = 1_750_000_000i64;
        let payload = OfflineBridgePayload {
            version: 1,
            issued_at: now - 60,
            expires_at: now + 3600,
            relays: vec![BridgeOutboundEntry {
                tag: "domestic-relay-0".to_string(),
                protocol: "vless".to_string(),
                server: "185.10.10.10".to_string(),
                port: 443,
                uri: Some("vless://11111111-1111-4111-8111-111111111111@185.10.10.10:443#IR".to_string()),
                outbound: None,
            }],
            nodes: vec![BridgeOutboundEntry {
                tag: "DE-Exit-0".to_string(),
                protocol: "trojan".to_string(),
                server: "198.51.100.5".to_string(),
                port: 443,
                uri: None,
                outbound: Some(json!({
                    "type": "trojan",
                    "tag": "DE-Exit-0",
                    "server": "198.51.100.5",
                    "server_port": 443,
                    "password": "secret"
                })),
            }],
        };

        let (blob, pub_hex) = sign_test_blob(&payload, seed);
        let verified = verify_and_parse_bridge_blob(&blob, Some(&pub_hex), Some(now))
            .expect("valid signed blob should verify");
        assert_eq!(verified.relays.len(), 1);
        assert_eq!(verified.nodes.len(), 1);

        // Tamper one byte in payload
        let mut chars: Vec<char> = blob.chars().collect();
        let idx = SENTRA_BRIDGE_PREFIX.len() + 4;
        chars[idx] = if chars[idx] == 'A' { 'B' } else { 'A' };
        let tampered: String = chars.into_iter().collect();
        assert!(
            verify_and_parse_bridge_blob(&tampered, Some(&pub_hex), Some(now)).is_err(),
            "tampered payload must fail Ed25519 verification"
        );

        // Expired blob rejected
        assert!(
            verify_and_parse_bridge_blob(&blob, Some(&pub_hex), Some(now + 7200)).is_err(),
            "expired bridge blob must be rejected"
        );
    }

    #[test]
    fn dns_txt_query_and_multichunk_response_parser_roundtrip() {
        let tx_id = 0x4219u16;
        let query = encode_dns_txt_query(tx_id, "_bridge.example.com").expect("encode query");
        assert!(query.len() > 16);
        assert_eq!(u16::from_be_bytes([query[0], query[1]]), tx_id);

        // Build synthetic DNS TXT response with 2 chunks in one TXT RR
        let part1 = b"sentra-bridge://v1/abc";
        let part2 = b"def.sig123";
        let rdata_len = (1 + part1.len() + 1 + part2.len()) as u16;
        let mut resp = Vec::new();
        resp.extend_from_slice(&tx_id.to_be_bytes());
        resp.extend_from_slice(&0x8180u16.to_be_bytes()); // Response, NOERROR
        resp.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
        resp.extend_from_slice(&1u16.to_be_bytes()); // ANCOUNT=1
        resp.extend_from_slice(&0u16.to_be_bytes());
        resp.extend_from_slice(&0u16.to_be_bytes());
        // Copy question from query[12..]
        resp.extend_from_slice(&query[12..]);
        // Answer with pointer 0xC00C
        resp.extend_from_slice(&[0xC0, 0x0C]);
        resp.extend_from_slice(&16u16.to_be_bytes()); // TXT
        resp.extend_from_slice(&1u16.to_be_bytes()); // IN
        resp.extend_from_slice(&60u32.to_be_bytes()); // TTL
        resp.extend_from_slice(&rdata_len.to_be_bytes());
        resp.push(part1.len() as u8);
        resp.extend_from_slice(part1);
        resp.push(part2.len() as u8);
        resp.extend_from_slice(part2);

        let parsed = parse_dns_txt_response(&resp, tx_id).expect("parse TXT response");
        assert_eq!(parsed, vec!["sentra-bridge://v1/abcdef.sig123".to_string()]);
    }

    #[test]
    fn lan_qr_roundtrip_and_authenticated_mixed_inbound() {
        let qr = encode_lan_bridge_qr("192.168.43.1", 31245, "sentra-abc123", "StrongPass99");
        assert!(qr.starts_with(SENTRA_LAN_PREFIX));

        let decoded = parse_lan_bridge_qr(&qr).expect("parse LAN QR");
        assert_eq!(decoded.ip, "192.168.43.1");
        assert_eq!(decoded.port, 31245);
        assert_eq!(decoded.u, "sentra-abc123");
        assert_eq!(decoded.p, "StrongPass99");

        // Reject loopback or TUN IPs inside LAN QR
        let bad_qr = encode_lan_bridge_qr("127.0.0.1", 1080, "u", "p");
        assert!(parse_lan_bridge_qr(&bad_qr).is_err());
        let tun_qr = encode_lan_bridge_qr("172.19.0.1", 1080, "u", "p");
        assert!(parse_lan_bridge_qr(&tun_qr).is_err());

        let inbound = build_lan_mixed_inbound(31245, "sentra-abc123", "StrongPass99");
        assert_eq!(inbound["listen"], "0.0.0.0");
        assert_eq!(inbound["users"][0]["username"], "sentra-abc123");
        assert_eq!(inbound["users"][0]["password"], "StrongPass99");
    }

    #[test]
    fn volunteer_relay_strictly_enforces_allowlist_and_quota_cap() {
        let allowlist = vec![AllowedRelayTarget {
            id: "relay-1".to_string(),
            host: "198.51.100.77".to_string(),
            port: 443,
            protocol: "vless".to_string(),
            label: "Edge-1".to_string(),
        }];

        assert!(validate_volunteer_relay_target("198.51.100.77", 443, &allowlist).is_ok());
        assert!(validate_volunteer_relay_target("8.8.8.8", 443, &allowlist).is_err());
        assert!(validate_volunteer_relay_target("127.0.0.1", 443, &allowlist).is_err());
        assert!(validate_volunteer_relay_target("192.168.1.50", 443, &allowlist).is_err());

        let quota = VolunteerBridgeQuotaState::new(1, 5);
        let one_gib = 1024 * 1024 * 1024u64;
        assert!(quota.record_bytes_and_check_cap(one_gib / 2));
        assert!(!quota.paused_quota.load(Ordering::SeqCst));
        assert!(!quota.record_bytes_and_check_cap(one_gib / 2));
        assert!(quota.paused_quota.load(Ordering::SeqCst));
        assert!(!quota.enabled.load(Ordering::SeqCst));
    }

    #[test]
    fn rfc6455_sha1_accept_key_matches_standard_vector() {
        let accept = compute_websocket_accept("dGhlIHNhbXBsZSBub25jZQ==");
        assert_eq!(accept, "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");
    }
}
