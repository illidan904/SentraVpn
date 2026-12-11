//! Authoritative Iranian ISP Network Intelligence Database (20 Major Operators & BGP ASNs)
//!
//! Native Rust counterpart to `shared/iranIsps.js`, ensuring consistent ASN detection,
//! fixed/mobile/wireless classification, safe `adaptive_unknown` fallback (`mtu: 1360`),
//! and `sing-box` 1.14+ TLS fragmentation + protocol prioritization.

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum IranIspType {
    Mobile,
    Fixed,
    Wireless,
    Adaptive,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IranIspTuning {
    pub tls_fragment: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fragment_length: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fragment_interval: Option<String>,
    pub preferred_protocols: Vec<String>,
    pub tcp_keep_alive: String,
    pub mtu: u16,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IranIspProfile {
    pub id: String,
    pub name_en: String,
    pub name_fa: String,
    pub asns: Vec<u32>,
    #[serde(rename = "type")]
    pub isp_type: IranIspType,
    pub network_type: String,
    pub mtu: u16,
    pub dpi_profile: String,
    pub tuning: IranIspTuning,
    pub recommended_dns: Vec<String>,
    pub org_keywords: Vec<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub is_adaptive_fallback: bool,
}

fn is_false(value: &bool) -> bool {
    !*value
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IspMatchResult {
    pub profile: IranIspProfile,
    pub matched_by: String,
    pub asn: Option<u32>,
    pub is_adaptive_fallback: bool,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AdaptiveFallbackInput {
    pub asn: Option<u32>,
    pub as_organization: Option<String>,
    pub prefer_tls_fragment: Option<bool>,
    pub avg_latency_ms: Option<u32>,
    pub packet_loss_pct: Option<u32>,
}

fn vec_str(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| (*s).to_string()).collect()
}

/// Returns all 20 authoritative Iranian ISP profiles with exact ASNs, categories, and DPI tuning.
pub fn all_iran_isp_profiles() -> Vec<IranIspProfile> {
    vec![
        IranIspProfile {
            id: "mci".into(),
            name_en: "MCI / Hamrah-e-Aval".into(),
            name_fa: "همراه اول (MCI)".into(),
            asns: vec![197207],
            isp_type: IranIspType::Mobile,
            network_type: "Mobile".into(),
            mtu: 1380,
            dpi_profile: "Aggressive TLS SNI throttling & heavy UDP shaping on mobile LTE/5G".into(),
            tuning: IranIspTuning {
                tls_fragment: true,
                fragment_length: Some("10-30".into()),
                fragment_interval: Some("10-20".into()),
                preferred_protocols: vec_str(&["vless-reality", "vless-ws-tls"]),
                tcp_keep_alive: "10m".into(),
                mtu: 1380,
            },
            recommended_dns: vec_str(&["shelter", "radar-game", "google", "403-online"]),
            org_keywords: vec_str(&["mobile communication company of iran", "mci", "hamrah", "ir-mci"]),
            is_adaptive_fallback: false,
        },
        IranIspProfile {
            id: "irancell".into(),
            name_en: "Irancell".into(),
            name_fa: "ایرانسل (MTN Irancell)".into(),
            asns: vec![44244],
            isp_type: IranIspType::Mobile,
            network_type: "Mobile / TD-LTE".into(),
            mtu: 1380,
            dpi_profile: "Strict active TLS probing with selective QUIC/UDP allowance".into(),
            tuning: IranIspTuning {
                tls_fragment: true,
                fragment_length: Some("15-40".into()),
                fragment_interval: Some("10-20".into()),
                preferred_protocols: vec_str(&["vless-reality", "trojan", "hysteria2"]),
                tcp_keep_alive: "12m".into(),
                mtu: 1380,
            },
            recommended_dns: vec_str(&["radar-game", "electro", "cloudflare", "shecan"]),
            org_keywords: vec_str(&["irancell", "mtn irancell"]),
            is_adaptive_fallback: false,
        },
        IranIspProfile {
            id: "rightel".into(),
            name_en: "Rightel".into(),
            name_fa: "رایتل (Rightel)".into(),
            asns: vec![57218],
            isp_type: IranIspType::Mobile,
            network_type: "Mobile".into(),
            mtu: 1380,
            dpi_profile: "Tight TLS SNI filtering; clean Hysteria2 & gRPC transport throughput".into(),
            tuning: IranIspTuning {
                tls_fragment: true,
                fragment_length: Some("10-30".into()),
                fragment_interval: Some("15-25".into()),
                preferred_protocols: vec_str(&["hysteria2", "vless-grpc", "vless-reality"]),
                tcp_keep_alive: "10m".into(),
                mtu: 1380,
            },
            recommended_dns: vec_str(&["403-online", "shecan", "quad9-unfiltered", "radar-game"]),
            org_keywords: vec_str(&["rightel"]),
            is_adaptive_fallback: false,
        },
        IranIspProfile {
            id: "shatel-mobile".into(),
            name_en: "Shatel Mobile".into(),
            name_fa: "شاتل موبایل".into(),
            asns: vec![34369],
            isp_type: IranIspType::Mobile,
            network_type: "Mobile".into(),
            mtu: 1400,
            dpi_profile: "Permissive peering on Reality/Trojan/Hysteria2 without aggressive fragment need".into(),
            tuning: IranIspTuning {
                tls_fragment: false,
                fragment_length: None,
                fragment_interval: None,
                preferred_protocols: vec_str(&["vless-reality", "trojan", "hysteria2"]),
                tcp_keep_alive: "15m".into(),
                mtu: 1400,
            },
            recommended_dns: vec_str(&["radar-game", "shatel-gaming", "cloudflare", "electro"]),
            org_keywords: vec_str(&["shatel mobile", "aria shatel mobile"]),
            is_adaptive_fallback: false,
        },
        IranIspProfile {
            id: "mobinnet".into(),
            name_en: "Mobinnet".into(),
            name_fa: "مبین‌نت".into(),
            asns: vec![50810, 47330],
            isp_type: IranIspType::Wireless,
            network_type: "TD-LTE".into(),
            mtu: 1400,
            dpi_profile: "TD-LTE stateful TLS packet inspection requiring medium ClientHello fragmentation".into(),
            tuning: IranIspTuning {
                tls_fragment: true,
                fragment_length: Some("20-50".into()),
                fragment_interval: Some("10-20".into()),
                preferred_protocols: vec_str(&["vless-reality", "vless-ws-tls"]),
                tcp_keep_alive: "15m".into(),
                mtu: 1400,
            },
            recommended_dns: vec_str(&["electro", "shecan", "gcore", "radar-game"]),
            org_keywords: vec_str(&["mobinnet", "mobin net"]),
            is_adaptive_fallback: false,
        },
        IranIspProfile {
            id: "tci".into(),
            name_en: "TCI / Mokhaberat".into(),
            name_fa: "مخابرات ایران (TCI)".into(),
            asns: vec![58224],
            isp_type: IranIspType::Fixed,
            network_type: "ADSL / Fiber".into(),
            mtu: 1420,
            dpi_profile: "Deep fixed-line DPI blocking non-fragmented TLS & unencrypted UDP gaming traffic".into(),
            tuning: IranIspTuning {
                tls_fragment: true,
                fragment_length: Some("10-25".into()),
                fragment_interval: Some("10-20".into()),
                preferred_protocols: vec_str(&["vless-reality", "vless-ws-tls"]),
                tcp_keep_alive: "15m".into(),
                mtu: 1420,
            },
            recommended_dns: vec_str(&["shelter", "shecan", "403-online", "begzar"]),
            org_keywords: vec_str(&["telecommunication company of iran", "tci", "mokhaberat", "dci.ir"]),
            is_adaptive_fallback: false,
        },
        IranIspProfile {
            id: "asiatech".into(),
            name_en: "Asiatech".into(),
            name_fa: "آسیاتک".into(),
            asns: vec![43754, 211421],
            isp_type: IranIspType::Fixed,
            network_type: "ADSL / Fiber".into(),
            mtu: 1440,
            dpi_profile: "Clean fixed-line international peering favoring low-overhead Reality & Hysteria2".into(),
            tuning: IranIspTuning {
                tls_fragment: false,
                fragment_length: None,
                fragment_interval: None,
                preferred_protocols: vec_str(&["vless-reality", "hysteria2", "trojan"]),
                tcp_keep_alive: "15m".into(),
                mtu: 1440,
            },
            recommended_dns: vec_str(&["cloudflare", "radar-game", "level3-1", "electro"]),
            org_keywords: vec_str(&["asiatech", "asia tech"]),
            is_adaptive_fallback: false,
        },
        IranIspProfile {
            id: "shatel".into(),
            name_en: "Shatel".into(),
            name_fa: "شاتل (ثابت)".into(),
            asns: vec![31549],
            isp_type: IranIspType::Fixed,
            network_type: "ADSL / Fiber".into(),
            mtu: 1440,
            dpi_profile: "Low-overhead ADSL/VDSL/FTTH routes with direct Shatel gaming DNS peering".into(),
            tuning: IranIspTuning {
                tls_fragment: false,
                fragment_length: None,
                fragment_interval: None,
                preferred_protocols: vec_str(&["vless-reality", "hysteria2", "trojan"]),
                tcp_keep_alive: "15m".into(),
                mtu: 1440,
            },
            recommended_dns: vec_str(&["shatel-gaming", "radar-game", "cloudflare", "google"]),
            org_keywords: vec_str(&["aria shatel", "shatel"]),
            is_adaptive_fallback: false,
        },
        IranIspProfile {
            id: "parsonline".into(),
            name_en: "ParsOnline".into(),
            name_fa: "پارس آنلاین".into(),
            asns: vec![16322, 60976],
            isp_type: IranIspType::Fixed,
            network_type: "ADSL / Fiber".into(),
            mtu: 1440,
            dpi_profile: "Stable Tier-1 transit routes favoring clean Reality, Trojan & gRPC handshakes".into(),
            tuning: IranIspTuning {
                tls_fragment: false,
                fragment_length: None,
                fragment_interval: None,
                preferred_protocols: vec_str(&["vless-reality", "trojan", "vless-grpc"]),
                tcp_keep_alive: "15m".into(),
                mtu: 1440,
            },
            recommended_dns: vec_str(&["electro", "403-online", "google", "cloudflare"]),
            org_keywords: vec_str(&["parsonline", "pars online"]),
            is_adaptive_fallback: false,
        },
        IranIspProfile {
            id: "sabanet".into(),
            name_en: "Sabanet".into(),
            name_fa: "صبانت".into(),
            asns: vec![39501],
            isp_type: IranIspType::Fixed,
            network_type: "ADSL".into(),
            mtu: 1420,
            dpi_profile: "Regional fixed-line DPI requiring TLS fragmentation and anti-sanction DNS".into(),
            tuning: IranIspTuning {
                tls_fragment: true,
                fragment_length: Some("15-35".into()),
                fragment_interval: Some("10-20".into()),
                preferred_protocols: vec_str(&["vless-reality", "vless-ws-tls"]),
                tcp_keep_alive: "15m".into(),
                mtu: 1420,
            },
            recommended_dns: vec_str(&["shecan", "begzar", "quad9-unfiltered", "403-online"]),
            org_keywords: vec_str(&["sabanet", "saba net", "neda gostar"]),
            is_adaptive_fallback: false,
        },
        IranIspProfile {
            id: "hiweb".into(),
            name_en: "HiWEB".into(),
            name_fa: "های‌وب (HiWEB)".into(),
            asns: vec![25124],
            isp_type: IranIspType::Fixed,
            network_type: "ADSL / TD-LTE".into(),
            mtu: 1420,
            dpi_profile: "Mixed fixed & wireless access with moderate SNI inspection; Reality/WS-TLS resilient".into(),
            tuning: IranIspTuning {
                tls_fragment: true,
                fragment_length: Some("15-35".into()),
                fragment_interval: Some("10-20".into()),
                preferred_protocols: vec_str(&["vless-reality", "vless-ws-tls", "trojan"]),
                tcp_keep_alive: "14m".into(),
                mtu: 1420,
            },
            recommended_dns: vec_str(&["radar-game", "electro", "shecan", "403-online"]),
            org_keywords: vec_str(&["hiweb", "hi web", "dade gostar asr novin"]),
            is_adaptive_fallback: false,
        },
        IranIspProfile {
            id: "zitel".into(),
            name_en: "Zitel".into(),
            name_fa: "زی‌تل (Zitel)".into(),
            asns: vec![202468],
            isp_type: IranIspType::Fixed,
            network_type: "TD-LTE / Fixed Wireless".into(),
            mtu: 1400,
            dpi_profile: "High-bandwidth fixed TD-LTE network favoring clean Reality & Hysteria2 routes".into(),
            tuning: IranIspTuning {
                tls_fragment: false,
                fragment_length: None,
                fragment_interval: None,
                preferred_protocols: vec_str(&["vless-reality", "hysteria2", "trojan"]),
                tcp_keep_alive: "15m".into(),
                mtu: 1400,
            },
            recommended_dns: vec_str(&["radar-game", "cloudflare", "electro", "google"]),
            org_keywords: vec_str(&["zitel", "zi-tel"]),
            is_adaptive_fallback: false,
        },
        IranIspProfile {
            id: "pishgaman".into(),
            name_en: "Pishgaman".into(),
            name_fa: "پیشگامان (Pishgaman)".into(),
            asns: vec![48159],
            isp_type: IranIspType::Fixed,
            network_type: "Fiber / ADSL".into(),
            mtu: 1440,
            dpi_profile: "Nationwide ADSL/FTTH operator with stateful TLS filtering on international links".into(),
            tuning: IranIspTuning {
                tls_fragment: true,
                fragment_length: Some("15-40".into()),
                fragment_interval: Some("10-20".into()),
                preferred_protocols: vec_str(&["vless-reality", "trojan", "vless-ws-tls"]),
                tcp_keep_alive: "15m".into(),
                mtu: 1440,
            },
            recommended_dns: vec_str(&["electro", "radar-game", "shecan", "403-online"]),
            org_keywords: vec_str(&["pishgaman", "pishgaman toseeh"]),
            is_adaptive_fallback: false,
        },
        IranIspProfile {
            id: "fanava".into(),
            name_en: "Fanava".into(),
            name_fa: "فن‌آوا (Fanava)".into(),
            asns: vec![43317],
            isp_type: IranIspType::Fixed,
            network_type: "Fiber / ADSL".into(),
            mtu: 1440,
            dpi_profile: "Fixed ADSL & enterprise fiber transit; smooth Reality and gRPC handshakes".into(),
            tuning: IranIspTuning {
                tls_fragment: true,
                fragment_length: Some("15-35".into()),
                fragment_interval: Some("10-20".into()),
                preferred_protocols: vec_str(&["vless-reality", "vless-grpc", "trojan"]),
                tcp_keep_alive: "15m".into(),
                mtu: 1440,
            },
            recommended_dns: vec_str(&["shecan", "electro", "radar-game", "cloudflare"]),
            org_keywords: vec_str(&["fanava", "fan ava", "fanavagroup"]),
            is_adaptive_fallback: false,
        },
        IranIspProfile {
            id: "afranet".into(),
            name_en: "Afranet".into(),
            name_fa: "افرانت (Afranet)".into(),
            asns: vec![25184],
            isp_type: IranIspType::Fixed,
            network_type: "Fiber".into(),
            mtu: 1450,
            dpi_profile: "Low-jitter business/datacenter fiber peering supporting Reality, Trojan & Hysteria2".into(),
            tuning: IranIspTuning {
                tls_fragment: false,
                fragment_length: None,
                fragment_interval: None,
                preferred_protocols: vec_str(&["vless-reality", "hysteria2", "trojan"]),
                tcp_keep_alive: "15m".into(),
                mtu: 1450,
            },
            recommended_dns: vec_str(&["cloudflare", "radar-game", "google", "electro"]),
            org_keywords: vec_str(&["afranet", "afra net"]),
            is_adaptive_fallback: false,
        },
        IranIspProfile {
            id: "respina".into(),
            name_en: "Respina".into(),
            name_fa: "رسپینا (Respina)".into(),
            asns: vec![42337],
            isp_type: IranIspType::Fixed,
            network_type: "Fiber".into(),
            mtu: 1460,
            dpi_profile: "Dedicated enterprise fiber & low-latency EU peering with minimal packet fragmentation".into(),
            tuning: IranIspTuning {
                tls_fragment: false,
                fragment_length: None,
                fragment_interval: None,
                preferred_protocols: vec_str(&["vless-reality", "trojan", "hysteria2"]),
                tcp_keep_alive: "15m".into(),
                mtu: 1460,
            },
            recommended_dns: vec_str(&["cloudflare", "google", "radar-game", "level3-1"]),
            org_keywords: vec_str(&["respina", "respina networks"]),
            is_adaptive_fallback: false,
        },
        IranIspProfile {
            id: "didehbanet".into(),
            name_en: "Didehbanet".into(),
            name_fa: "دیده‌بان‌نت (Didehbanet)".into(),
            asns: vec![57566],
            isp_type: IranIspType::Wireless,
            network_type: "TD-LTE / ADSL".into(),
            mtu: 1400,
            dpi_profile: "Regional wireless & ADSL operator; benefits from light TLS fragmentation".into(),
            tuning: IranIspTuning {
                tls_fragment: true,
                fragment_length: Some("15-35".into()),
                fragment_interval: Some("10-20".into()),
                preferred_protocols: vec_str(&["vless-reality", "vless-ws-tls", "trojan"]),
                tcp_keep_alive: "14m".into(),
                mtu: 1400,
            },
            recommended_dns: vec_str(&["radar-game", "electro", "403-online", "shecan"]),
            org_keywords: vec_str(&["didehbanet", "didehban", "dideban"]),
            is_adaptive_fallback: false,
        },
        IranIspProfile {
            id: "petiak".into(),
            name_en: "Petiak".into(),
            name_fa: "پتیاک (Petiak)".into(),
            asns: vec![49666],
            isp_type: IranIspType::Wireless,
            network_type: "Fiber / Wireless".into(),
            mtu: 1420,
            dpi_profile: "Point-to-point wireless & fiber gaming ISP with clean international routing".into(),
            tuning: IranIspTuning {
                tls_fragment: false,
                fragment_length: None,
                fragment_interval: None,
                preferred_protocols: vec_str(&["vless-reality", "hysteria2", "trojan"]),
                tcp_keep_alive: "15m".into(),
                mtu: 1420,
            },
            recommended_dns: vec_str(&["radar-game", "cloudflare", "electro", "google"]),
            org_keywords: vec_str(&["petiak", "petyak"]),
            is_adaptive_fallback: false,
        },
        IranIspProfile {
            id: "datak".into(),
            name_en: "Datak".into(),
            name_fa: "داتک (Datak)".into(),
            asns: vec![21341],
            isp_type: IranIspType::Fixed,
            network_type: "ADSL / Fiber".into(),
            mtu: 1440,
            dpi_profile: "Fixed ADSL & corporate fiber links with standard SNI filtering".into(),
            tuning: IranIspTuning {
                tls_fragment: true,
                fragment_length: Some("15-40".into()),
                fragment_interval: Some("10-20".into()),
                preferred_protocols: vec_str(&["vless-reality", "trojan", "vless-ws-tls"]),
                tcp_keep_alive: "15m".into(),
                mtu: 1440,
            },
            recommended_dns: vec_str(&["shecan", "electro", "radar-game", "403-online"]),
            org_keywords: vec_str(&["datak", "datak telecom"]),
            is_adaptive_fallback: false,
        },
        IranIspProfile {
            id: "fdc".into(),
            name_en: "Farabord Dadeh (FDC)".into(),
            name_fa: "فرابرد داده ایرانیان (FDC)".into(),
            asns: vec![50530],
            isp_type: IranIspType::Fixed,
            network_type: "Fiber / ADSL".into(),
            mtu: 1440,
            dpi_profile: "Fixed broadband & fiber transit with moderate DPI; Reality & WS-TLS optimal".into(),
            tuning: IranIspTuning {
                tls_fragment: true,
                fragment_length: Some("15-35".into()),
                fragment_interval: Some("10-20".into()),
                preferred_protocols: vec_str(&["vless-reality", "vless-ws-tls", "trojan"]),
                tcp_keep_alive: "15m".into(),
                mtu: 1440,
            },
            recommended_dns: vec_str(&["electro", "radar-game", "403-online", "cloudflare"]),
            org_keywords: vec_str(&["farabord", "fdc", "farabord dadeh"]),
            is_adaptive_fallback: false,
        },
    ]
}

/// Synthesizes a safe `adaptive_unknown` profile (`mtu: 1360`, adaptive TLS fragmentation)
/// whenever a user's ASN/organization does not match one of the 20 pre-mapped Iranian ISPs.
pub fn build_adaptive_unknown_isp_profile(input: &AdaptiveFallbackInput) -> IranIspProfile {
    let org = input
        .as_organization
        .as_deref()
        .map(str::trim)
        .unwrap_or("");
    let tls_fragment = match input.prefer_tls_fragment {
        Some(v) => v,
        None => !(input.packet_loss_pct == Some(0) && input.avg_latency_ms.is_some_and(|ms| ms < 110)),
    };

    IranIspProfile {
        id: "adaptive_unknown".into(),
        name_en: if org.is_empty() {
            "Adaptive Network Profile".into()
        } else {
            format!("{} (Adaptive)", org)
        },
        name_fa: if org.is_empty() {
            "پروفایل تطبیقی شبکه".into()
        } else {
            format!("{} (پروفایل تطبیقی)", org)
        },
        asns: input.asn.filter(|a| *a > 0).into_iter().collect(),
        isp_type: IranIspType::Adaptive,
        network_type: "Adaptive".into(),
        mtu: 1360,
        dpi_profile: "Dynamic live-probed profile with safe MTU 1360 and adaptive TLS fragmentation".into(),
        tuning: IranIspTuning {
            tls_fragment,
            fragment_length: if tls_fragment { Some("15-35".into()) } else { None },
            fragment_interval: if tls_fragment { Some("10-20".into()) } else { None },
            preferred_protocols: vec_str(&["vless-reality", "vless-ws-tls", "trojan", "hysteria2"]),
            tcp_keep_alive: "12m".into(),
            mtu: 1360,
        },
        recommended_dns: vec_str(&["radar-game", "electro", "shecan", "cloudflare"]),
        org_keywords: Vec::new(),
        is_adaptive_fallback: true,
    }
}

/// Resolves an Iranian ISP profile by ID (`mci`, `hiweb`, `shatel-mobile`, `AS25124`, `adaptive_unknown`).
pub fn get_iran_isp_by_id(id: &str) -> Option<IranIspProfile> {
    let clean = id.trim().to_ascii_lowercase();
    if clean.is_empty() {
        return None;
    }
    if clean == "adaptive_unknown" {
        return Some(build_adaptive_unknown_isp_profile(&AdaptiveFallbackInput::default()));
    }

    let profiles = all_iran_isp_profiles();
    if let Some(exact) = profiles.iter().find(|p| p.id == clean) {
        return Some(exact.clone());
    }

    let compact: String = clean
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '_' && *c != '-')
        .collect();
    if let Some(by_compact) = profiles.iter().find(|p| {
        let candidate: String = p
            .id
            .chars()
            .filter(|c| !c.is_whitespace() && *c != '_' && *c != '-')
            .collect();
        candidate == compact
    }) {
        return Some(by_compact.clone());
    }

    let numeric_part = clean.strip_prefix("as").unwrap_or(&clean);
    if numeric_part.len() >= 3 && numeric_part.chars().all(|c| c.is_ascii_digit()) {
        if let Ok(asn_num) = numeric_part.parse::<u32>() {
            return profiles.into_iter().find(|p| p.asns.contains(&asn_num));
        }
    }

    None
}

/// Matches an exact BGP ASN first, then falls back cleanly to AS organization keywords.
/// Distinguishes sub-brands cleanly (e.g. Shatel Mobile AS34369 vs Shatel Fixed AS31549).
pub fn resolve_iran_isp_or_adaptive(
    asn: Option<u32>,
    as_organization: Option<&str>,
    isp_id_override: Option<&str>,
    prefer_tls_fragment: Option<bool>,
) -> IspMatchResult {
    if let Some(id) = isp_id_override.map(str::trim).filter(|s| !s.is_empty()) {
        if let Some(profile) = get_iran_isp_by_id(id) {
            let is_adaptive = profile.is_adaptive_fallback;
            return IspMatchResult {
                profile,
                matched_by: if is_adaptive {
                    "adaptive_fallback".into()
                } else {
                    "id".into()
                },
                asn,
                is_adaptive_fallback: is_adaptive,
            };
        }
    }

    let profiles = all_iran_isp_profiles();
    let valid_asn = asn.filter(|a| *a > 0);

    if let Some(asn_num) = valid_asn {
        if let Some(by_asn) = profiles.iter().find(|p| p.asns.contains(&asn_num)) {
            return IspMatchResult {
                profile: by_asn.clone(),
                matched_by: "asn".into(),
                asn: Some(asn_num),
                is_adaptive_fallback: false,
            };
        }
    }

    if let Some(org_raw) = as_organization.map(str::trim).filter(|s| !s.is_empty()) {
        let org_lower = org_raw.to_ascii_lowercase();
        for profile in &profiles {
            if profile
                .org_keywords
                .iter()
                .any(|kw| org_lower.contains(kw.as_str()))
            {
                return IspMatchResult {
                    profile: profile.clone(),
                    matched_by: "org".into(),
                    asn: valid_asn,
                    is_adaptive_fallback: false,
                };
            }
        }
    }

    IspMatchResult {
        profile: build_adaptive_unknown_isp_profile(&AdaptiveFallbackInput {
            asn: valid_asn,
            as_organization: as_organization.map(|s| s.to_string()),
            prefer_tls_fragment,
            avg_latency_ms: None,
            packet_loss_pct: None,
        }),
        matched_by: "adaptive_fallback".into(),
        asn: valid_asn,
        is_adaptive_fallback: true,
    }
}

/// Classifies a concrete sing-box outbound object into a normalized protocol key
/// (`vless-reality`, `vless-ws-tls`, `vless-grpc`, `trojan`, `hysteria2`, etc.).
pub fn classify_outbound_protocol_key(outbound: &Value) -> String {
    let Some(obj) = outbound.as_object() else {
        return "unknown".into();
    };
    let ob_type = obj
        .get("type")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();

    if ob_type == "vless" {
        let has_reality = obj
            .get("tls")
            .and_then(|t| t.get("reality"))
            .and_then(|r| r.get("enabled"))
            .and_then(|e| e.as_bool())
            .unwrap_or(false);
        if has_reality {
            return "vless-reality".into();
        }
        let tls_enabled = obj
            .get("tls")
            .and_then(|t| t.get("enabled"))
            .and_then(|e| e.as_bool())
            .unwrap_or(false);
        let transport = obj
            .get("transport")
            .and_then(|t| t.get("type"))
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        if transport == "grpc" {
            return "vless-grpc".into();
        }
        if transport == "ws" && tls_enabled {
            return "vless-ws-tls".into();
        }
        if tls_enabled {
            return "vless-tls".into();
        }
        return "vless".into();
    }

    if ob_type.is_empty() {
        "unknown".into()
    } else {
        ob_type
    }
}

/// Applies an Iranian ISP's tuning rules to a `sing-box` 1.14+ JSON configuration:
/// - Applies ISP-tuned MTU onto TUN inbounds
/// - Sets boolean `tls.fragment` (+ `fragment_fallback_delay`) for high-DPI operators
///   and clears TLS fragmentation overhead for clean operators
/// - Applies `tcp_keep_alive` onto TCP proxy outbounds
/// - Reorders `urltest` outbound lists to prioritize `preferred_protocols`
pub fn apply_isp_tuning_to_singbox_config(config: &mut Value, isp_profile: &IranIspProfile) {
    let tuning = &isp_profile.tuning;

    if let Some(inbounds) = config.get_mut("inbounds").and_then(|v| v.as_array_mut()) {
        for ib in inbounds.iter_mut() {
            if ib.get("type").and_then(|t| t.as_str()) == Some("tun") && tuning.mtu >= 1200 {
                ib["mtu"] = json!(tuning.mtu);
            }
        }
    }

    let Some(outbounds) = config.get_mut("outbounds").and_then(|v| v.as_array_mut()) else {
        return;
    };

    let mut protocol_priority_map: HashMap<String, usize> = HashMap::new();

    for ob in outbounds.iter_mut() {
        let Some(ob_obj) = ob.as_object() else {
            continue;
        };
        let ob_type = ob_obj
            .get("type")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if matches!(
            ob_type.as_str(),
            "selector" | "urltest" | "direct" | "block" | "dns"
        ) {
            continue;
        }

        let proto_key = classify_outbound_protocol_key(ob);
        let rank_idx = tuning
            .preferred_protocols
            .iter()
            .position(|p| p == &proto_key)
            .unwrap_or(999);
        if let Some(tag) = ob.get("tag").and_then(|t| t.as_str()) {
            protocol_priority_map.insert(tag.to_string(), rank_idx);
        }

        if !tuning.tcp_keep_alive.is_empty()
            && !matches!(ob_type.as_str(), "hysteria2" | "tuic" | "wireguard")
        {
            ob["tcp_keep_alive"] = json!(tuning.tcp_keep_alive);
        }

        if !matches!(ob_type.as_str(), "hysteria2" | "tuic" | "wireguard") {
            if let Some(tls) = ob.get_mut("tls").and_then(|t| t.as_object_mut()) {
                if tls.get("enabled").and_then(|v| v.as_bool()) == Some(true) {
                    if tuning.tls_fragment {
                        tls.insert("fragment".into(), Value::Bool(true));
                        if !tls
                            .get("fragment_fallback_delay")
                            .is_some_and(|v| v.is_string())
                        {
                            tls.insert("fragment_fallback_delay".into(), json!("500ms"));
                        }
                    } else {
                        tls.remove("fragment");
                        tls.remove("fragment_fallback_delay");
                        tls.remove("record_fragment");
                    }
                }
            }
        }
    }

    if !tuning.preferred_protocols.is_empty() {
        for ob in outbounds.iter_mut() {
            if ob.get("type").and_then(|v| v.as_str()) != Some("urltest") {
                continue;
            }
            if let Some(arr) = ob.get_mut("outbounds").and_then(|v| v.as_array_mut()) {
                arr.sort_by_key(|item| {
                    item.as_str()
                        .and_then(|tag| protocol_priority_map.get(tag).copied())
                        .unwrap_or(999)
                });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn contains_all_20_iranian_isps_with_exact_categories() {
        let profiles = all_iran_isp_profiles();
        assert_eq!(profiles.len(), 20);

        let tci = get_iran_isp_by_id("tci").expect("tci profile must exist");
        assert_eq!(tci.isp_type, IranIspType::Fixed);
        assert_eq!(tci.asns, vec![58224]);
        assert!(tci.tuning.tls_fragment);

        let hiweb = get_iran_isp_by_id("hiweb").expect("hiweb profile must exist");
        assert_eq!(hiweb.asns, vec![25124]);
        assert_eq!(hiweb.isp_type, IranIspType::Fixed);

        let zitel = get_iran_isp_by_id("zitel").expect("zitel profile must exist");
        assert_eq!(zitel.isp_type, IranIspType::Fixed);
        assert_eq!(zitel.asns, vec![202468]);
    }

    #[test]
    fn distinguishes_shatel_mobile_from_shatel_fixed() {
        let mobile = resolve_iran_isp_or_adaptive(Some(34369), Some("Aria Shatel"), None, None);
        assert_eq!(mobile.profile.id, "shatel-mobile");
        assert_eq!(mobile.matched_by, "asn");

        let fixed = resolve_iran_isp_or_adaptive(Some(31549), Some("Aria Shatel"), None, None);
        assert_eq!(fixed.profile.id, "shatel");
        assert_eq!(fixed.matched_by, "asn");

        let org_mobile =
            resolve_iran_isp_or_adaptive(None, Some("Aria Shatel Mobile Co."), None, None);
        assert_eq!(org_mobile.profile.id, "shatel-mobile");
        assert_eq!(org_mobile.matched_by, "org");
    }

    #[test]
    fn synthesizes_adaptive_unknown_fallback_with_mtu_1360() {
        let res = resolve_iran_isp_or_adaptive(Some(64512), Some("Unknown Local Fiber"), None, None);
        assert!(res.is_adaptive_fallback);
        assert_eq!(res.profile.id, "adaptive_unknown");
        assert_eq!(res.profile.mtu, 1360);
        assert_eq!(res.profile.isp_type, IranIspType::Adaptive);
        assert!(res.profile.tuning.tls_fragment);
    }

    #[test]
    fn applies_isp_tuning_and_reorders_urltest_by_protocol_priority() {
        let rightel = get_iran_isp_by_id("rightel").unwrap();
        let mut config = json!({
            "inbounds": [
                { "type": "tun", "tag": "tun-in", "mtu": 1440 }
            ],
            "outbounds": [
                {
                    "type": "urltest",
                    "tag": "Sentra Auto",
                    "outbounds": ["node-reality", "node-hy2"]
                },
                {
                    "type": "vless",
                    "tag": "node-reality",
                    "tls": { "enabled": true, "reality": { "enabled": true } }
                },
                {
                    "type": "hysteria2",
                    "tag": "node-hy2",
                    "tls": { "enabled": true }
                }
            ]
        });

        apply_isp_tuning_to_singbox_config(&mut config, &rightel);

        assert_eq!(config["inbounds"][0]["mtu"], 1380);
        assert_eq!(config["outbounds"][0]["outbounds"], json!(["node-hy2", "node-reality"]));
        assert_eq!(config["outbounds"][1]["tls"]["fragment"], json!(true));
        assert_eq!(config["outbounds"][1]["tcp_keep_alive"], json!("10m"));
        assert!(config["outbounds"][2]["tls"].get("fragment").is_none());
    }
}
