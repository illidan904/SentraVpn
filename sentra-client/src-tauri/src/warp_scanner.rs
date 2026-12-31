//! Local Cross-Platform Cloudflare WARP Endpoint Scanner (Windows & Android)
//!
//! Performs genuine 148-byte WireGuard Type-1 Handshake Initiation probes
//! (`Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s` with Cloudflare WARP's 3-byte `reserved`
//! client_id embedded in header bytes `[1..4]`). Cloudflare WARP silently drops
//! arbitrary UDP packets, so only endpoints replying with a valid WireGuard Type-2
//! Handshake Response (92 bytes) or Type-3 Cookie Reply (64 bytes) qualify.
//!
//! Two-stage fast & ISP-safe scan (~2-3s total):
//! - Stage A (Discovery): sample 36 distinct `ip:port` endpoints with concurrency 16
//!   (1 probe each, 1000ms timeout).
//! - Stage B (Precision Jitter & Loss): top 6 fastest responsive endpoints receive 4
//!   additional sequential UDP probes (total 5 probes/finalist, 120ms spacing, 1200ms
//!   timeout) to compute `avg_ping_ms`, `jitter_ms`, `packet_loss_pct`, and composite
//!   `score = avg_ping_ms + (jitter_ms * 2.0) + (packet_loss_pct * 20.0)`.

use base64::Engine;
use blake2::{Blake2s256, Blake2sMac};
use rand::seq::SliceRandom;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::net::UdpSocket;
use tokio::sync::Semaphore;
use x25519_dalek::{PublicKey, StaticSecret};

const WG_CONSTRUCTION: &[u8] = b"Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s";
const WG_IDENTIFIER: &[u8] = b"WireGuard v1 zx2c4 Jason@zx2c4.com";
const WG_LABEL_MAC1: &[u8] = b"mac1----";

/// Curated Cloudflare WARP /24 IPv4 prefixes known to serve WireGuard endpoints.
pub const WARP_CIDR_PREFIXES: [[u8; 3]; 7] = [
    [162, 159, 192],
    [162, 159, 193],
    [162, 159, 195],
    [188, 114, 96],
    [188, 114, 97],
    [188, 114, 98],
    [188, 114, 99],
];

/// Standard & alternate Cloudflare WARP UDP ports resilient against ISP port throttling.
pub const WARP_UDP_PORTS: [u16; 9] = [2408, 500, 1701, 4500, 894, 908, 854, 859, 946];

const STAGE_A_SAMPLE_SIZE: usize = 36;
const STAGE_A_CONCURRENCY: usize = 16;
const STAGE_A_TIMEOUT_MS: u64 = 1000;
const STAGE_B_FINALISTS: usize = 6;
const STAGE_B_EXTRA_PROBES: usize = 4;
const STAGE_B_SPACING_MS: u64 = 120;
const STAGE_B_TIMEOUT_MS: u64 = 1200;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WarpScannedEndpoint {
    pub endpoint: String,
    pub ip: String,
    pub port: u16,
    pub avg_ping_ms: f64,
    pub min_ping_ms: f64,
    pub max_ping_ms: f64,
    pub jitter_ms: f64,
    pub packet_loss_pct: f64,
    pub score: f64,
    pub probes_sent: usize,
    pub probes_received: usize,
    pub response_type: u8,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WarpEndpointScanReport {
    pub scanned_count: usize,
    pub responsive_count: usize,
    pub udp_blocked: bool,
    pub best_endpoint: Option<String>,
    pub endpoints: Vec<WarpScannedEndpoint>,
    pub duration_ms: u64,
}

/// Decodes a standard base64-encoded 32-byte WireGuard Curve25519 key.
pub fn decode_wg_key_base64(raw: &str) -> Result<[u8; 32], String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("WireGuard key is empty".to_string());
    }
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(trimmed)
        .map_err(|e| format!("Invalid base64 WireGuard key: {}", e))?;
    if bytes.len() != 32 {
        return Err(format!(
            "Invalid WireGuard key length: expected 32 bytes, got {}",
            bytes.len()
        ));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

/// Parses optional 3-byte WARP `reserved` client_id (defaults to `[0, 0, 0]`).
pub fn normalize_reserved_bytes(reserved: Option<&[u8]>) -> [u8; 3] {
    match reserved {
        Some(slice) if slice.len() >= 3 => [slice[0], slice[1], slice[2]],
        _ => [0, 0, 0],
    }
}

fn blake2s_256(parts: &[&[u8]]) -> [u8; 32] {
    let mut hasher = <Blake2s256 as blake2::Digest>::new();
    for part in parts {
        <Blake2s256 as blake2::Digest>::update(&mut hasher, part);
    }
    let digest = <Blake2s256 as blake2::Digest>::finalize(hasher);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// Standard RFC 2104 HMAC-BLAKE2s256 (64-byte block size) used by WireGuard KDF1/KDF2.
fn hmac_blake2s(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut key_block = [0u8; 64];
    if key.len() > 64 {
        let hashed = blake2s_256(&[key]);
        key_block[..32].copy_from_slice(&hashed);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for ((i_byte, o_byte), &k_byte) in ipad.iter_mut().zip(opad.iter_mut()).zip(key_block.iter()) {
        *i_byte ^= k_byte;
        *o_byte ^= k_byte;
    }

    let inner = blake2s_256(&[&ipad, data]);
    blake2s_256(&[&opad, &inner])
}

fn kdf1(chaining_key: &[u8; 32], input: &[u8]) -> [u8; 32] {
    let tau0 = hmac_blake2s(chaining_key, input);
    hmac_blake2s(&tau0, &[0x01])
}

fn kdf2(chaining_key: &[u8; 32], input: &[u8]) -> ([u8; 32], [u8; 32]) {
    let tau0 = hmac_blake2s(chaining_key, input);
    let tau1 = hmac_blake2s(&tau0, &[0x01]);
    let mut tau1_plus_2 = [0u8; 33];
    tau1_plus_2[..32].copy_from_slice(&tau1);
    tau1_plus_2[32] = 0x02;
    let tau2 = hmac_blake2s(&tau0, &tau1_plus_2);
    (tau1, tau2)
}

fn aead_chacha20poly1305_zero_nonce(
    key: &[u8; 32],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, String> {
    use chacha20poly1305::aead::Payload;
    use chacha20poly1305::{ChaCha20Poly1305, Nonce};

    let cipher = <ChaCha20Poly1305 as chacha20poly1305::aead::KeyInit>::new_from_slice(key)
        .map_err(|_| "Invalid ChaCha20-Poly1305 key".to_string())?;
    let nonce = Nonce::from_slice(&[0u8; 12]);
    <ChaCha20Poly1305 as chacha20poly1305::aead::Aead>::encrypt(
        &cipher,
        nonce,
        Payload { msg: plaintext, aad },
    )
    .map_err(|_| "WireGuard handshake AEAD encryption failed".to_string())
}

/// Computes WireGuard MAC1: keyed BLAKE2s-128(key = BLAKE2s-256("mac1----" || peer_pub), msg = packet[0..116]).
pub fn compute_wireguard_mac1(peer_public_key: &[u8; 32], msg_prefix: &[u8]) -> [u8; 16] {
    use blake2::digest::consts::U16;

    let mac1_key = blake2s_256(&[WG_LABEL_MAC1, peer_public_key]);
    let mut mac = <Blake2sMac<U16> as blake2::digest::KeyInit>::new_from_slice(&mac1_key)
        .expect("32-byte key is valid for Blake2sMac");
    <Blake2sMac<U16> as blake2::digest::Mac>::update(&mut mac, msg_prefix);
    let result = <Blake2sMac<U16> as blake2::digest::Mac>::finalize(mac).into_bytes();
    let mut out = [0u8; 16];
    out.copy_from_slice(&result);
    out
}

/// Encodes a UNIX timestamp into WireGuard's 12-byte TAI64N format.
pub fn encode_tai64n(unix_secs: u64, nanos: u32) -> [u8; 12] {
    let mut out = [0u8; 12];
    // TAI64 epoch offset (2^62 + 10 leap-second baseline)
    let tai_secs = 0x4000_0000_0000_000au64.saturating_add(unix_secs);
    out[0..8].copy_from_slice(&tai_secs.to_be_bytes());
    out[8..12].copy_from_slice(&nanos.to_be_bytes());
    out
}

/// Deterministic core builder for a 148-byte WireGuard Type-1 Handshake Initiation packet
/// with Cloudflare WARP's 3-byte `reserved` client_id at bytes `[1..4]`.
pub fn build_wireguard_handshake_initiation_deterministic(
    static_private_bytes: &[u8; 32],
    peer_public_bytes: &[u8; 32],
    ephemeral_private_bytes: &[u8; 32],
    reserved: [u8; 3],
    sender_index: u32,
    tai64n: [u8; 12],
) -> Result<[u8; 148], String> {
    let static_priv = StaticSecret::from(*static_private_bytes);
    let static_pub = PublicKey::from(&static_priv);
    let peer_pub = PublicKey::from(*peer_public_bytes);

    let ephemeral_priv = StaticSecret::from(*ephemeral_private_bytes);
    let ephemeral_pub = PublicKey::from(&ephemeral_priv);

    // 1. Initialize Noise_IKpsk2 chaining key & hash
    let ck = blake2s_256(&[WG_CONSTRUCTION]);
    let mut h = blake2s_256(&[&ck, WG_IDENTIFIER]);
    h = blake2s_256(&[&h, peer_pub.as_bytes()]);

    // 2. Mix ephemeral public key
    let ck = kdf1(&ck, ephemeral_pub.as_bytes());
    h = blake2s_256(&[&h, ephemeral_pub.as_bytes()]);

    // 3. DH(ephemeral_priv, peer_pub) -> encrypt static public key (48 bytes)
    let es = ephemeral_priv.diffie_hellman(&peer_pub);
    let (ck, key1) = kdf2(&ck, es.as_bytes());
    let encrypted_static =
        aead_chacha20poly1305_zero_nonce(&key1, static_pub.as_bytes(), &h)?;
    if encrypted_static.len() != 48 {
        return Err("Unexpected encrypted_static length".to_string());
    }
    h = blake2s_256(&[&h, &encrypted_static]);

    // 4. DH(static_priv, peer_pub) -> encrypt TAI64N timestamp (28 bytes)
    let ss = static_priv.diffie_hellman(&peer_pub);
    let (_ck, key2) = kdf2(&ck, ss.as_bytes());
    let encrypted_timestamp = aead_chacha20poly1305_zero_nonce(&key2, &tai64n, &h)?;
    if encrypted_timestamp.len() != 28 {
        return Err("Unexpected encrypted_timestamp length".to_string());
    }

    // 5. Assemble 148-byte WireGuard Type-1 Initiation packet
    let mut packet = [0u8; 148];
    packet[0] = 1; // Message Type 1: Handshake Initiation
    packet[1..4].copy_from_slice(&reserved); // Cloudflare WARP 3-byte client_id
    packet[4..8].copy_from_slice(&sender_index.to_le_bytes());
    packet[8..40].copy_from_slice(ephemeral_pub.as_bytes());
    packet[40..88].copy_from_slice(&encrypted_static);
    packet[88..116].copy_from_slice(&encrypted_timestamp);

    let mac1 = compute_wireguard_mac1(peer_public_bytes, &packet[0..116]);
    packet[116..132].copy_from_slice(&mac1);
    // packet[132..148] remains 16 zero bytes (MAC2)

    Ok(packet)
}

/// Builds a fresh 148-byte WireGuard Type-1 Handshake Initiation packet using OS/thread CSPRNG
/// and current system wall-clock TAI64N timestamp.
pub fn build_wireguard_handshake_initiation(
    static_private_bytes: &[u8; 32],
    peer_public_bytes: &[u8; 32],
    reserved: [u8; 3],
) -> Result<[u8; 148], String> {
    let mut rng = rand::thread_rng();
    let mut ephemeral_bytes = [0u8; 32];
    rng.fill_bytes(&mut ephemeral_bytes);
    let sender_index = rng.next_u32();

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_else(|_| Duration::from_secs(1_700_000_000));
    let tai64n = encode_tai64n(now.as_secs(), now.subsec_nanos());

    build_wireguard_handshake_initiation_deterministic(
        static_private_bytes,
        peer_public_bytes,
        &ephemeral_bytes,
        reserved,
        sender_index,
        tai64n,
    )
}

/// Validates whether a UDP datagram is a genuine WireGuard Type-2 Handshake Response (92 bytes)
/// or Type-3 Cookie Reply (64 bytes).
pub fn is_valid_wireguard_response(buf: &[u8]) -> Option<u8> {
    if buf.len() == 92 && buf[0] == 2 {
        Some(2)
    } else if buf.len() == 64 && buf[0] == 3 {
        Some(3)
    } else {
        None
    }
}

/// Checks that a target IP is a publicly routable address (blocks SSRF/loopback/LAN probing).
pub fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            let is_cgnat = octets[0] == 100 && (octets[1] & 0b1100_0000) == 0b0100_0000;
            !(v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_documentation()
                || v4.is_unspecified()
                || v4.is_multicast()
                || is_cgnat)
        }
        IpAddr::V6(v6) => {
            !(v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || ((v6.segments()[0] & 0xfe00) == 0xfc00) // Unique local fc00::/7
                || ((v6.segments()[0] & 0xffc0) == 0xfe80)) // Link-local fe80::/10
        }
    }
}

/// Builds up to `target_count` distinct public `SocketAddr` candidates, prioritizing
/// server-supplied `candidate_endpoints` first and filling remaining slots from curated
/// Cloudflare WARP CIDRs + UDP ports.
pub fn build_warp_candidate_pool(
    candidate_endpoints: Option<&[String]>,
    target_count: usize,
) -> Vec<SocketAddr> {
    let mut pool: Vec<SocketAddr> = Vec::with_capacity(target_count);
    let mut seen: HashSet<SocketAddr> = HashSet::with_capacity(target_count);

    if let Some(provided) = candidate_endpoints {
        for raw in provided {
            if pool.len() >= target_count {
                break;
            }
            if let Ok(addr) = raw.trim().parse::<SocketAddr>() {
                if addr.port() > 0 && is_public_ip(addr.ip()) && seen.insert(addr) {
                    pool.push(addr);
                }
            }
        }
    }

    let mut rng = rand::thread_rng();
    let mut prefixes = WARP_CIDR_PREFIXES.to_vec();
    prefixes.shuffle(&mut rng);

    let mut attempts = 0usize;
    while pool.len() < target_count && attempts < target_count * 12 {
        attempts += 1;
        let prefix = prefixes[attempts % prefixes.len()];
        let host_octet = ((rng.next_u32() % 253) + 1) as u8;
        let port = WARP_UDP_PORTS[(rng.next_u32() as usize) % WARP_UDP_PORTS.len()];
        let ip = IpAddr::V4(Ipv4Addr::new(prefix[0], prefix[1], prefix[2], host_octet));
        let addr = SocketAddr::new(ip, port);
        if seen.insert(addr) {
            pool.push(addr);
        }
    }

    pool
}

/// Computes `avg_ping_ms`, `min_ping_ms`, `max_ping_ms`, `jitter_ms` (mean consecutive absolute diff),
/// `packet_loss_pct`, and composite `score = avg_ping_ms + (jitter_ms * 2.0) + (packet_loss_pct * 20.0)`.
pub fn compute_endpoint_metrics(
    addr: SocketAddr,
    rtt_samples_ms: &[f64],
    total_probes: usize,
    response_type: u8,
) -> Option<WarpScannedEndpoint> {
    if rtt_samples_ms.is_empty() || total_probes == 0 {
        return None;
    }

    let count = rtt_samples_ms.len();
    let sum: f64 = rtt_samples_ms.iter().copied().sum();
    let avg_ping = sum / (count as f64);

    let mut min_ping = f64::INFINITY;
    let mut max_ping = 0.0f64;
    for &s in rtt_samples_ms {
        if s < min_ping {
            min_ping = s;
        }
        if s > max_ping {
            max_ping = s;
        }
    }

    let jitter = if count >= 2 {
        let mut diff_sum = 0.0f64;
        for pair in rtt_samples_ms.windows(2) {
            diff_sum += (pair[1] - pair[0]).abs();
        }
        diff_sum / ((count - 1) as f64)
    } else {
        0.0
    };

    let lost = total_probes.saturating_sub(count);
    let packet_loss_pct = ((lost as f64) / (total_probes as f64)) * 100.0;
    let score = avg_ping + (jitter * 2.0) + (packet_loss_pct * 20.0);

    let round1 = |v: f64| (v * 10.0).round() / 10.0;

    Some(WarpScannedEndpoint {
        endpoint: addr.to_string(),
        ip: addr.ip().to_string(),
        port: addr.port(),
        avg_ping_ms: round1(avg_ping),
        min_ping_ms: round1(min_ping),
        max_ping_ms: round1(max_ping),
        jitter_ms: round1(jitter),
        packet_loss_pct: round1(packet_loss_pct),
        score: round1(score),
        probes_sent: total_probes,
        probes_received: count,
        response_type,
    })
}

/// Sends one genuine 148-byte WireGuard Type-1 Handshake Initiation packet over UDP
/// and waits for a valid Type-2 (92B) or Type-3 (64B) response within `timeout_ms`.
async fn probe_single_warp_endpoint(
    addr: SocketAddr,
    static_private: [u8; 32],
    peer_public: [u8; 32],
    reserved: [u8; 3],
    timeout_ms: u64,
) -> Option<(f64, u8)> {
    let bind_addr = if addr.is_ipv6() {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    };
    let socket = UdpSocket::bind(bind_addr).await.ok()?;
    socket.connect(addr).await.ok()?;

    let packet = build_wireguard_handshake_initiation(&static_private, &peer_public, reserved).ok()?;
    let start = Instant::now();
    socket.send(&packet).await.ok()?;

    let mut recv_buf = [0u8; 256];
    let recv_res = tokio::time::timeout(
        Duration::from_millis(timeout_ms),
        socket.recv(&mut recv_buf),
    )
    .await;

    match recv_res {
        Ok(Ok(n)) => {
            let rtt_ms = start.elapsed().as_secs_f64() * 1000.0;
            let resp_type = is_valid_wireguard_response(&recv_buf[..n])?;
            Some((rtt_ms.max(0.5), resp_type))
        }
        _ => None,
    }
}

/// Executes the two-stage Cloudflare WARP UDP handshake scan (~2-3s total):
/// - Stage A: 36 distinct endpoints, concurrency 16, 1000ms timeout.
/// - Stage B: top 6 fastest responsive endpoints get 4 extra sequential probes
///   (total 5 probes each, 120ms spacing, 1200ms timeout).
pub async fn scan_gaming_warp_endpoints_native(
    warp_private_key: String,
    warp_peer_public_key: String,
    reserved_bytes: Option<Vec<u8>>,
    candidate_endpoints: Option<Vec<String>>,
) -> Result<WarpEndpointScanReport, String> {
    let scan_start = Instant::now();

    let static_private = decode_wg_key_base64(&warp_private_key)?;
    let peer_public = decode_wg_key_base64(&warp_peer_public_key)?;
    let reserved = normalize_reserved_bytes(reserved_bytes.as_deref());

    let candidates = build_warp_candidate_pool(candidate_endpoints.as_deref(), STAGE_A_SAMPLE_SIZE);
    let scanned_count = candidates.len();

    // Stage A: Concurrent Discovery (16 sockets max)
    let semaphore = Arc::new(Semaphore::new(STAGE_A_CONCURRENCY));
    let mut stage_a_handles = Vec::with_capacity(candidates.len());

    for addr in candidates {
        let permit_sem = Arc::clone(&semaphore);
        stage_a_handles.push(tokio::spawn(async move {
            let _permit = permit_sem.acquire_owned().await.ok()?;
            let (rtt_ms, resp_type) = probe_single_warp_endpoint(
                addr,
                static_private,
                peer_public,
                reserved,
                STAGE_A_TIMEOUT_MS,
            )
            .await?;
            Some((addr, rtt_ms, resp_type))
        }));
    }

    let mut stage_a_hits: Vec<(SocketAddr, f64, u8)> = Vec::new();
    for handle in stage_a_handles {
        if let Ok(Some(hit)) = handle.await {
            stage_a_hits.push(hit);
        }
    }

    let responsive_count = stage_a_hits.len();
    if responsive_count == 0 {
        return Ok(WarpEndpointScanReport {
            scanned_count,
            responsive_count: 0,
            udp_blocked: true,
            best_endpoint: None,
            endpoints: Vec::new(),
            duration_ms: scan_start.elapsed().as_millis() as u64,
        });
    }

    // Sort Stage A hits by initial RTT ascending and pick top 6 finalists
    stage_a_hits.sort_by(|a, b| a.1.partial_cmp(&b.1).unwrap_or(std::cmp::Ordering::Equal));
    let finalists = stage_a_hits
        .into_iter()
        .take(STAGE_B_FINALISTS)
        .collect::<Vec<_>>();

    // Stage B: Precision Jitter & Loss (4 additional sequential probes per finalist, 120ms spacing)
    let mut stage_b_handles = Vec::with_capacity(finalists.len());
    for (addr, first_rtt_ms, first_resp_type) in finalists {
        stage_b_handles.push(tokio::spawn(async move {
            let mut rtts = Vec::with_capacity(1 + STAGE_B_EXTRA_PROBES);
            rtts.push(first_rtt_ms);
            let mut last_resp_type = first_resp_type;

            for _ in 0..STAGE_B_EXTRA_PROBES {
                tokio::time::sleep(Duration::from_millis(STAGE_B_SPACING_MS)).await;
                if let Some((rtt, rtype)) = probe_single_warp_endpoint(
                    addr,
                    static_private,
                    peer_public,
                    reserved,
                    STAGE_B_TIMEOUT_MS,
                )
                .await
                {
                    rtts.push(rtt);
                    last_resp_type = rtype;
                }
            }

            compute_endpoint_metrics(addr, &rtts, 1 + STAGE_B_EXTRA_PROBES, last_resp_type)
        }));
    }

    let mut ranked: Vec<WarpScannedEndpoint> = Vec::new();
    for handle in stage_b_handles {
        if let Ok(Some(ep)) = handle.await {
            ranked.push(ep);
        }
    }

    ranked.sort_by(|a, b| {
        a.score
            .partial_cmp(&b.score)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| {
                a.avg_ping_ms
                    .partial_cmp(&b.avg_ping_ms)
                    .unwrap_or(std::cmp::Ordering::Equal)
            })
    });

    let best_endpoint = ranked.first().map(|e| e.endpoint.clone());

    Ok(WarpEndpointScanReport {
        scanned_count,
        responsive_count,
        udp_blocked: false,
        best_endpoint,
        endpoints: ranked,
        duration_ms: scan_start.elapsed().as_millis() as u64,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_valid_148_byte_wireguard_type1_packet_with_reserved_and_deterministic_mac1() {
        let static_priv = [0x11u8; 32];
        let peer_priv = StaticSecret::from([0x22u8; 32]);
        let peer_pub = *PublicKey::from(&peer_priv).as_bytes();
        let ephemeral_priv = [0x33u8; 32];
        let reserved = [0x0a, 0xbc, 0x42];
        let sender_index: u32 = 0x1234_5678;
        let tai64n = encode_tai64n(1_735_689_600, 123_456_789);

        let pkt1 = build_wireguard_handshake_initiation_deterministic(
            &static_priv,
            &peer_pub,
            &ephemeral_priv,
            reserved,
            sender_index,
            tai64n,
        )
        .expect("handshake build succeeds");

        let pkt2 = build_wireguard_handshake_initiation_deterministic(
            &static_priv,
            &peer_pub,
            &ephemeral_priv,
            reserved,
            sender_index,
            tai64n,
        )
        .expect("deterministic rebuild succeeds");

        assert_eq!(pkt1.len(), 148, "WireGuard Type-1 packet must be 148 bytes");
        assert_eq!(pkt1[0], 1, "Message type byte must be 1");
        assert_eq!(
            &pkt1[1..4],
            &reserved,
            "WARP 3-byte reserved client_id must occupy bytes 1..4"
        );
        assert_eq!(
            &pkt1[4..8],
            &sender_index.to_le_bytes(),
            "Sender index must be little-endian at bytes 4..8"
        );
        assert_eq!(pkt1, pkt2, "Deterministic inputs must yield identical packets");

        let expected_mac1 = compute_wireguard_mac1(&peer_pub, &pkt1[0..116]);
        assert_eq!(
            &pkt1[116..132],
            &expected_mac1,
            "MAC1 must equal BLAKE2s-128 keyed by BLAKE2s-256('mac1----' || peer_pub)"
        );
        assert_eq!(
            &pkt1[132..148],
            &[0u8; 16],
            "MAC2 must be 16 zero bytes when no cookie is present"
        );
    }

    #[test]
    fn validates_only_type2_92b_and_type3_64b_responses() {
        let mut type2 = [0u8; 92];
        type2[0] = 2;
        assert_eq!(is_valid_wireguard_response(&type2), Some(2));

        let mut type3 = [0u8; 64];
        type3[0] = 3;
        assert_eq!(is_valid_wireguard_response(&type3), Some(3));

        // Wrong lengths or wrong types must be rejected
        let mut bad_len = [0u8; 91];
        bad_len[0] = 2;
        assert_eq!(is_valid_wireguard_response(&bad_len), None);

        let mut wrong_type = [0u8; 92];
        wrong_type[0] = 4;
        assert_eq!(is_valid_wireguard_response(&wrong_type), None);
    }

    #[test]
    fn ranks_endpoints_by_composite_ping_jitter_and_packet_loss_score() {
        let ep_clean: SocketAddr = "162.159.192.10:2408".parse().unwrap();
        let ep_jittery: SocketAddr = "162.159.193.20:500".parse().unwrap();
        let ep_lossy: SocketAddr = "188.114.96.30:4500".parse().unwrap();

        // Clean: avg = 60.0, consecutive diffs = [2,2,2,2] -> jitter = 2.0, loss = 0% -> score = 64.0
        let clean = compute_endpoint_metrics(ep_clean, &[58.0, 60.0, 62.0, 60.0, 60.0], 5, 2)
            .expect("clean metrics");
        assert_eq!(clean.avg_ping_ms, 60.0);
        assert_eq!(clean.jitter_ms, 1.5);
        assert_eq!(clean.packet_loss_pct, 0.0);
        assert_eq!(clean.score, 63.0);

        // Jittery: lower avg ping (52.0) but huge jitter (30.0) -> score = 52 + 60 = 112.0
        let jittery = compute_endpoint_metrics(ep_jittery, &[37.0, 67.0, 37.0, 67.0, 52.0], 5, 2)
            .expect("jittery metrics");
        assert!(jittery.score > clean.score, "High jitter must rank worse than clean");

        // Lossy: 1 dropped packet out of 5 -> 20% loss -> +400 score penalty
        let lossy = compute_endpoint_metrics(ep_lossy, &[40.0, 40.0, 40.0, 40.0], 5, 2)
            .expect("lossy metrics");
        assert_eq!(lossy.packet_loss_pct, 20.0);
        assert_eq!(lossy.score, 440.0);

        let mut list = vec![lossy, jittery, clean];
        list.sort_by(|a, b| a.score.partial_cmp(&b.score).unwrap());
        assert_eq!(list[0].endpoint, "162.159.192.10:2408");
        assert_eq!(list[1].endpoint, "162.159.193.20:500");
        assert_eq!(list[2].endpoint, "188.114.96.30:4500");
    }

    #[test]
    fn blocks_private_and_loopback_candidates_in_pool() {
        let provided = vec![
            "127.0.0.1:2408".to_string(),
            "10.0.0.5:2408".to_string(),
            "192.168.1.1:500".to_string(),
            "162.159.192.7:2408".to_string(),
        ];
        let pool = build_warp_candidate_pool(Some(&provided), 12);
        assert_eq!(pool.len(), 12);
        assert_eq!(pool[0].to_string(), "162.159.192.7:2408");
        assert!(pool.iter().all(|a| is_public_ip(a.ip())));
    }

    #[test]
    fn blake2s_and_mac1_disambiguated_calls_match_rfc7693_and_vary_with_key() {
        // RFC 7693 BLAKE2s-256("abc") known test vector
        let digest = blake2s_256(&[b"abc"]);
        let expected_abc: [u8; 32] = [
            0x50, 0x8c, 0x5e, 0x8c, 0x32, 0x7c, 0x14, 0xe2, 0xe1, 0xa7, 0x2b, 0xa3, 0x4e, 0xeb,
            0x45, 0x2f, 0x37, 0x45, 0x8b, 0x20, 0x9e, 0xd6, 0x3a, 0x29, 0x4d, 0x99, 0x9b, 0x4c,
            0x86, 0x67, 0x59, 0x82,
        ];
        assert_eq!(digest, expected_abc);

        let peer_a = [0x42u8; 32];
        let peer_b = [0x43u8; 32];
        let mac_a1 = compute_wireguard_mac1(&peer_a, b"wireguard-prefix");
        let mac_a2 = compute_wireguard_mac1(&peer_a, b"wireguard-prefix");
        let mac_b = compute_wireguard_mac1(&peer_b, b"wireguard-prefix");
        assert_eq!(mac_a1, mac_a2);
        assert_ne!(mac_a1, mac_b);
        assert_ne!(mac_a1, [0u8; 16]);
    }
}
