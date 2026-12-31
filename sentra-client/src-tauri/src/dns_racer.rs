use serde::{Deserialize, Serialize};
use std::net::{Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;
use tokio::time::timeout;

/// Default UDP-53 probe timeout per sample (1200ms) so the full race completes within ~2s.
pub const DEFAULT_DNS_RACE_TIMEOUT_MS: u64 = 1200;
/// Samples per DNS candidate against the selected game's auth domains.
pub const DEFAULT_DNS_RACE_SAMPLES: usize = 2;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GamingDnsCandidate {
    pub id: String,
    pub name: String,
    pub primary: String,
    #[serde(default)]
    pub secondary: Option<String>,
    #[serde(default)]
    pub anti_sanction: bool,
    #[serde(default)]
    pub is_iranian_proxy: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GamingDnsRaceResult {
    pub id: String,
    pub name: String,
    pub server_ip: String,
    pub secondary_ip: Option<String>,
    pub anti_sanction: bool,
    pub avg_latency_ms: f64,
    pub jitter_ms: f64,
    pub packet_loss_pct: f64,
    pub poisoned: bool,
    pub reachable: bool,
    pub score: f64,
    pub resolved_ips: Vec<String>,
    pub tested_domain: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GamingDnsRaceReport {
    pub game_id: String,
    pub tested_domains: Vec<String>,
    pub duration_ms: u64,
    pub winner: Option<GamingDnsRaceResult>,
    pub results: Vec<GamingDnsRaceResult>,
}

/// Built-in fallback Iranian anti-sanction & low-latency DNS providers.
pub fn default_gaming_dns_candidates() -> Vec<GamingDnsCandidate> {
    vec![
        GamingDnsCandidate {
            id: "electro".to_string(),
            name: "Electro".to_string(),
            primary: "78.157.42.100".to_string(),
            secondary: Some("78.157.42.101".to_string()),
            anti_sanction: true,
            is_iranian_proxy: true,
        },
        GamingDnsCandidate {
            id: "radar_game".to_string(),
            name: "Radar Game".to_string(),
            primary: "10.202.10.10".to_string(),
            secondary: Some("10.202.10.11".to_string()),
            anti_sanction: true,
            is_iranian_proxy: true,
        },
        GamingDnsCandidate {
            id: "403_online".to_string(),
            name: "403.online".to_string(),
            primary: "10.202.10.202".to_string(),
            secondary: Some("10.202.10.102".to_string()),
            anti_sanction: true,
            is_iranian_proxy: true,
        },
        GamingDnsCandidate {
            id: "shecan".to_string(),
            name: "Shecan".to_string(),
            primary: "178.22.122.100".to_string(),
            secondary: Some("185.51.200.2".to_string()),
            anti_sanction: true,
            is_iranian_proxy: true,
        },
        GamingDnsCandidate {
            id: "begzar".to_string(),
            name: "Begzar".to_string(),
            primary: "185.55.226.26".to_string(),
            secondary: Some("185.55.225.25".to_string()),
            anti_sanction: true,
            is_iranian_proxy: true,
        },
        GamingDnsCandidate {
            id: "shatel_local".to_string(),
            name: "Shatel / Local".to_string(),
            primary: "85.15.1.14".to_string(),
            secondary: Some("85.15.1.15".to_string()),
            anti_sanction: false,
            is_iranian_proxy: false,
        },
        GamingDnsCandidate {
            id: "cloudflare".to_string(),
            name: "Cloudflare".to_string(),
            primary: "1.1.1.1".to_string(),
            secondary: Some("1.0.0.1".to_string()),
            anti_sanction: false,
            is_iranian_proxy: false,
        },
        GamingDnsCandidate {
            id: "google".to_string(),
            name: "Google".to_string(),
            primary: "8.8.8.8".to_string(),
            secondary: Some("8.8.4.4".to_string()),
            anti_sanction: false,
            is_iranian_proxy: false,
        },
    ]
}

/// Checks if an IPv4 returned by DNS is a known Iranian censorship sinkhole / hijack IP
/// (`10.10.34.*`, `0.0.0.0`, `127.0.0.1`), while allowing legitimate Iranian anti-sanction
/// reverse-proxy IPs when `is_iranian_anti_sanction_proxy` is true.
pub fn is_poisoned_ipv4(ip: Ipv4Addr, is_iranian_anti_sanction_proxy: bool) -> bool {
    let octets = ip.octets();

    // Universal censorship / null-route / loopback sinkholes are ALWAYS poisoned
    if ip.is_unspecified() || ip.is_loopback() {
        return true;
    }
    if octets[0] == 10 && octets[1] == 10 && octets[2] == 34 {
        return true;
    }

    // Known Iranian anti-sanction reverse-proxy ranges are expected when querying
    // Iranian anti-sanction DNS servers (Electro, Shecan, Radar Game, 403.online, Begzar).
    let is_known_anti_sanction_proxy_range = (octets[0] == 10 && octets[1] == 202)
        || (octets[0] == 78 && octets[1] == 157 && octets[2] == 42)
        || (octets[0] == 178 && octets[1] == 22 && octets[2] == 122)
        || (octets[0] == 185 && octets[1] == 51 && octets[2] == 200)
        || (octets[0] == 185 && octets[1] == 55 && (octets[2] == 225 || octets[2] == 226));

    if is_known_anti_sanction_proxy_range {
        return !is_iranian_anti_sanction_proxy;
    }

    // Any other RFC1918 private IP returned for a public game auth domain is hijacked/bogus
    if octets[0] == 10
        || (octets[0] == 172 && (16..=31).contains(&octets[1]))
        || (octets[0] == 192 && octets[1] == 168)
    {
        return true;
    }

    false
}

/// Builds a minimal RFC 1035 standard recursive UDP DNS A-record query packet.
pub fn build_dns_a_query_packet(tx_id: u16, domain: &str) -> Result<Vec<u8>, String> {
    let trimmed = domain.trim().trim_end_matches('.');
    if trimmed.is_empty() || trimmed.len() > 253 {
        return Err("Invalid DNS query domain".to_string());
    }

    let mut buf = Vec::with_capacity(64);
    // Header: 12 bytes
    buf.extend_from_slice(&tx_id.to_be_bytes());
    buf.extend_from_slice(&0x0100u16.to_be_bytes()); // Standard query, RD=1
    buf.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT = 1
    buf.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT = 0
    buf.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT = 0
    buf.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT = 0

    // QNAME
    for label in trimmed.split('.') {
        let bytes = label.as_bytes();
        if bytes.is_empty() || bytes.len() > 63 {
            return Err(format!("Invalid DNS label in domain '{}'", domain));
        }
        buf.push(bytes.len() as u8);
        buf.extend_from_slice(bytes);
    }
    buf.push(0); // Root terminator

    // QTYPE = A (1), QCLASS = IN (1)
    buf.extend_from_slice(&1u16.to_be_bytes());
    buf.extend_from_slice(&1u16.to_be_bytes());

    Ok(buf)
}

/// Safely skips over an RFC 1035 DNS name (with compression pointer support and loop guard).
fn skip_dns_name(packet: &[u8], mut offset: usize) -> Option<usize> {
    let mut jumps = 0usize;
    while offset < packet.len() {
        let len = packet[offset];
        if len == 0 {
            return Some(offset + 1);
        }
        if (len & 0xC0) == 0xC0 {
            if offset + 1 >= packet.len() {
                return None;
            }
            return Some(offset + 2);
        }
        let step = (len as usize) + 1;
        if offset + step > packet.len() {
            return None;
        }
        offset += step;
        jumps += 1;
        if jumps > 128 {
            return None;
        }
    }
    None
}

/// Parses an RFC 1035 UDP DNS response and extracts all IPv4 A records matching `expected_tx_id`.
pub fn parse_dns_a_response(packet: &[u8], expected_tx_id: u16) -> Result<Vec<Ipv4Addr>, String> {
    if packet.len() < 12 {
        return Err("DNS response shorter than 12-byte header".to_string());
    }
    let rx_id = u16::from_be_bytes([packet[0], packet[1]]);
    if rx_id != expected_tx_id {
        return Err("DNS transaction ID mismatch".to_string());
    }
    let flags = u16::from_be_bytes([packet[2], packet[3]]);
    let is_response = (flags & 0x8000) != 0;
    if !is_response {
        return Err("DNS packet is not a response".to_string());
    }
    let rcode = flags & 0x000F;
    if rcode != 0 {
        return Err(format!("DNS server returned RCODE={}", rcode));
    }

    let qdcount = u16::from_be_bytes([packet[4], packet[5]]) as usize;
    let ancount = u16::from_be_bytes([packet[6], packet[7]]) as usize;

    let mut offset = 12usize;
    for _ in 0..qdcount {
        offset = skip_dns_name(packet, offset).ok_or("Malformed DNS question name")?;
        if offset + 4 > packet.len() {
            return Err("Truncated DNS question section".to_string());
        }
        offset += 4; // QTYPE + QCLASS
    }

    let mut ips = Vec::new();
    for _ in 0..ancount {
        offset = skip_dns_name(packet, offset).ok_or("Malformed DNS answer name")?;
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
            let ip = Ipv4Addr::new(
                packet[offset],
                packet[offset + 1],
                packet[offset + 2],
                packet[offset + 3],
            );
            ips.push(ip);
        }
        offset += rdlength;
    }

    Ok(ips)
}

/// Composite lower-is-better DNS ranking score.
/// Penalizes high latency, jitter, packet loss, and strongly deprioritizes poisoned resolvers.
pub fn compute_dns_race_score(
    avg_latency_ms: f64,
    jitter_ms: f64,
    packet_loss_pct: f64,
    poisoned: bool,
    anti_sanction: bool,
) -> f64 {
    if poisoned {
        return 100_000.0 + avg_latency_ms;
    }
    let anti_sanction_bonus = if anti_sanction { -6.0 } else { 0.0 };
    let raw = avg_latency_ms + jitter_ms * 1.8 + packet_loss_pct * 25.0 + anti_sanction_bonus;
    (raw.max(0.1) * 100.0).round() / 100.0
}

async fn probe_single_dns_sample(
    server_ip: &str,
    domain: &str,
    tx_id: u16,
    timeout_ms: u64,
) -> Result<(f64, Vec<Ipv4Addr>), String> {
    let parsed_ip: Ipv4Addr = server_ip
        .trim()
        .parse()
        .map_err(|_| format!("Invalid DNS IPv4 '{}'", server_ip))?;
    let target = SocketAddr::from((parsed_ip, 53));
    let query = build_dns_a_query_packet(tx_id, domain)?;

    let socket = UdpSocket::bind("0.0.0.0:0")
        .await
        .map_err(|e| format!("UDP bind failed: {}", e))?;
    let started = Instant::now();

    timeout(Duration::from_millis(timeout_ms), socket.send_to(&query, target))
        .await
        .map_err(|_| "DNS send timeout".to_string())?
        .map_err(|e| format!("UDP send failed: {}", e))?;

    let mut recv_buf = [0u8; 512];
    let (n, _) = timeout(Duration::from_millis(timeout_ms), socket.recv_from(&mut recv_buf))
        .await
        .map_err(|_| "DNS recv timeout".to_string())?
        .map_err(|e| format!("UDP recv failed: {}", e))?;

    let elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;
    let ips = parse_dns_a_response(&recv_buf[..n], tx_id)?;
    Ok((elapsed_ms, ips))
}

async fn evaluate_dns_candidate(
    candidate: GamingDnsCandidate,
    domains: Vec<String>,
    timeout_ms: u64,
    samples_per_server: usize,
) -> GamingDnsRaceResult {
    let primary_domain = domains
        .first()
        .cloned()
        .unwrap_or_else(|| "auth.riotgames.com".to_string());

    let total_samples = samples_per_server.max(1);
    let mut rtts: Vec<f64> = Vec::with_capacity(total_samples);
    let mut all_ips: Vec<Ipv4Addr> = Vec::new();
    let mut failures: usize = 0;

    for sample_idx in 0..total_samples {
        let domain = domains
            .get(sample_idx % domains.len().max(1))
            .cloned()
            .unwrap_or_else(|| primary_domain.clone());
        let tx_id: u16 = rand::random::<u16>().wrapping_add(sample_idx as u16).max(1);
        match probe_single_dns_sample(&candidate.primary, &domain, tx_id, timeout_ms).await {
            Ok((ms, ips)) => {
                rtts.push(ms);
                for ip in ips {
                    if !all_ips.contains(&ip) {
                        all_ips.push(ip);
                    }
                }
            }
            Err(_) => {
                failures += 1;
            }
        }
    }

    let reachable = !rtts.is_empty();
    let packet_loss_pct = ((failures as f64) / (total_samples as f64) * 100.0 * 10.0).round() / 10.0;
    let avg_latency_ms = if reachable {
        let sum: f64 = rtts.iter().sum();
        ((sum / (rtts.len() as f64)) * 10.0).round() / 10.0
    } else {
        timeout_ms as f64
    };

    let jitter_ms = if rtts.len() >= 2 {
        let mut diffs = 0.0f64;
        for w in rtts.windows(2) {
            diffs += (w[1] - w[0]).abs();
        }
        ((diffs / ((rtts.len() - 1) as f64)) * 10.0).round() / 10.0
    } else {
        0.0
    };

    let poisoned = reachable
        && (all_ips.is_empty()
            || all_ips
                .iter()
                .any(|ip| is_poisoned_ipv4(*ip, candidate.is_iranian_proxy)));

    let score = if !reachable {
        999_999.0
    } else {
        compute_dns_race_score(
            avg_latency_ms,
            jitter_ms,
            packet_loss_pct,
            poisoned,
            candidate.anti_sanction,
        )
    };

    GamingDnsRaceResult {
        id: candidate.id,
        name: candidate.name,
        server_ip: candidate.primary,
        secondary_ip: candidate.secondary,
        anti_sanction: candidate.anti_sanction,
        avg_latency_ms,
        jitter_ms,
        packet_loss_pct,
        poisoned,
        reachable,
        score,
        resolved_ips: all_ips.into_iter().map(|ip| ip.to_string()).collect(),
        tested_domain: primary_domain,
    }
}

/// Concurrently races all candidate DNS servers over raw UDP port 53 against the selected
/// game's actual auth domains, flagging hijacked (`10.10.34.*`, `0.0.0.0`, `127.0.0.1`)
/// responses and ranking clean resolvers by latency + jitter + packet loss.
pub async fn race_gaming_dns_native(
    game_id: String,
    auth_domains: Vec<String>,
    candidates: Option<Vec<GamingDnsCandidate>>,
    timeout_ms: Option<u64>,
) -> GamingDnsRaceReport {
    let started = Instant::now();
    let effective_domains: Vec<String> = auth_domains
        .into_iter()
        .map(|d| d.trim().to_string())
        .filter(|d| !d.is_empty())
        .take(3)
        .collect();
    let domains = if effective_domains.is_empty() {
        vec!["auth.riotgames.com".to_string(), "store.steampowered.com".to_string()]
    } else {
        effective_domains
    };

    let pool = match candidates {
        Some(list) if !list.is_empty() => list,
        _ => default_gaming_dns_candidates(),
    };
    let effective_timeout = timeout_ms.unwrap_or(DEFAULT_DNS_RACE_TIMEOUT_MS).clamp(300, 2500);

    let mut handles = Vec::with_capacity(pool.len());
    for cand in pool {
        let d_clone = domains.clone();
        handles.push(tokio::spawn(async move {
            evaluate_dns_candidate(cand, d_clone, effective_timeout, DEFAULT_DNS_RACE_SAMPLES).await
        }));
    }

    let mut results: Vec<GamingDnsRaceResult> = Vec::with_capacity(handles.len());
    for handle in handles {
        if let Ok(item) = handle.await {
            results.push(item);
        }
    }

    results.sort_by(|a, b| {
        a.score
            .partial_cmp(&b.score)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| {
                a.avg_latency_ms
                    .partial_cmp(&b.avg_latency_ms)
                    .unwrap_or(std::cmp::Ordering::Equal)
            })
    });

    let winner = results
        .iter()
        .find(|r| r.reachable && !r.poisoned)
        .cloned()
        .or_else(|| results.first().cloned());

    GamingDnsRaceReport {
        game_id,
        tested_domains: domains,
        duration_ms: started.elapsed().as_millis() as u64,
        winner,
        results,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_and_parses_dns_a_record_packet() {
        let tx_id = 0x42AF;
        let query = build_dns_a_query_packet(tx_id, "auth.riotgames.com").expect("valid query");
        assert_eq!(&query[0..2], &tx_id.to_be_bytes());
        assert_eq!(u16::from_be_bytes([query[4], query[5]]), 1); // QDCOUNT=1

        // Build matching synthetic DNS response with compression pointer 0xC00C + A record 104.16.51.111
        let mut resp = query.clone();
        resp[2] = 0x81; // QR=1, RD=1
        resp[3] = 0x80; // RA=1, RCODE=0
        resp[7] = 0x01; // ANCOUNT=1
        resp.extend_from_slice(&[
            0xC0, 0x0C, // Pointer to QNAME
            0x00, 0x01, // TYPE A
            0x00, 0x01, // CLASS IN
            0x00, 0x00, 0x00, 0x3C, // TTL 60
            0x00, 0x04, // RDLENGTH 4
            104, 16, 51, 111, // IPv4
        ]);

        let parsed = parse_dns_a_response(&resp, tx_id).expect("valid response");
        assert_eq!(parsed, vec![Ipv4Addr::new(104, 16, 51, 111)]);
    }

    #[test]
    fn detects_iranian_dns_hijack_and_allows_verified_anti_sanction_proxy() {
        // 10.10.34.x is ALWAYS poisoned even for Iranian anti-sanction DNS servers
        assert!(is_poisoned_ipv4(Ipv4Addr::new(10, 10, 34, 35), false));
        assert!(is_poisoned_ipv4(Ipv4Addr::new(10, 10, 34, 35), true));
        assert!(is_poisoned_ipv4(Ipv4Addr::new(0, 0, 0, 0), true));
        assert!(is_poisoned_ipv4(Ipv4Addr::new(127, 0, 0, 1), true));

        // Shecan / Electro reverse-proxy IPs are clean when server is marked is_iranian_proxy
        assert!(!is_poisoned_ipv4(Ipv4Addr::new(185, 51, 200, 12), true));
        assert!(!is_poisoned_ipv4(Ipv4Addr::new(78, 157, 42, 100), true));
        assert!(!is_poisoned_ipv4(Ipv4Addr::new(10, 202, 10, 10), true));

        // Clean public IPv4 is never poisoned
        assert!(!is_poisoned_ipv4(Ipv4Addr::new(104, 18, 22, 45), false));
    }

    #[test]
    fn scores_clean_low_jitter_resolvers_ahead_of_poisoned_or_lossy() {
        let clean_fast = compute_dns_race_score(24.0, 2.0, 0.0, false, true);
        let clean_jittery = compute_dns_race_score(24.0, 18.0, 0.0, false, true);
        let clean_lossy = compute_dns_race_score(20.0, 1.0, 50.0, false, true);
        let poisoned_fast = compute_dns_race_score(8.0, 0.5, 0.0, true, true);

        assert!(clean_fast < clean_jittery);
        assert!(clean_jittery < clean_lossy);
        assert!(clean_lossy < poisoned_fast);
    }
}
