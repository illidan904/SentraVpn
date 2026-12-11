//! Native `sing-box` 1.14+ JSON Configuration Builder (`sentra-core`)
//!
//! Generates hardened, schema-compliant `sing-box` configurations in Rust:
//! - Desktop TUN (`gvisor` on Windows / `mixed` on Linux/macOS) and System Proxy / Mixed modes
//! - Unrooted Android Netlink-safe `mixed` inbound mode
//! - DoH remote DNS (`https://1.1.1.1/dns-query`) + `dns-direct` local resolver
//! - Iranian split-tunneling (`domain_suffix` / `domain_keyword` + optional remote `geoip-ir` SRS)
//! - Optional Firefox Edge local bridge outbound (`socks` or `http` loopback proxy)
//! - Gaming Mode hybrid DNS + process split-tunneling + UDP game ports + WireGuard tunnel
//! - `urltest` hysteresis (`interrupt_exist_connections: false`) + Iranian ISP DPI tuning

use crate::isp::{apply_isp_tuning_to_singbox_config, get_iran_isp_by_id, IranIspProfile};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::HashSet;

pub const IRAN_BYPASS_DOMAIN_SUFFIXES: &[&str] = &[
    ".ir",
    ".bankmellat.ir",
    ".bmi.ir",
    ".shaparak.ir",
    ".digikala.com",
    ".snapp.ir",
    ".divar.ir",
    ".aparat.com",
];

pub const IRAN_BYPASS_DOMAIN_KEYWORDS: &[&str] = &["bank", "shaparak"];

pub const GEOIP_IR_SRS_URL: &str =
    "https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-ir.srs";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum RoutingMode {
    #[default]
    Tunnel,
    SystemProxy,
    Proxy,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum PlatformTarget {
    #[default]
    Windows,
    Macos,
    Linux,
    Android,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FirefoxBridgeConfig {
    /// Local bridge protocol: `"socks"` or `"http"` (defaults to `"http"`).
    #[serde(default = "default_bridge_protocol")]
    pub protocol: String,
    #[serde(default = "default_loopback_host")]
    pub host: String,
    pub port: u16,
    #[serde(default = "default_firefox_bridge_tag")]
    pub tag: String,
    #[serde(default)]
    pub make_default: bool,
}

fn default_bridge_protocol() -> String {
    "http".into()
}

fn default_loopback_host() -> String {
    "127.0.0.1".into()
}

fn default_firefox_bridge_tag() -> String {
    "firefox-edge-bridge".into()
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct GamingWireGuardConfig {
    pub server: String,
    pub server_port: u16,
    pub local_address: Vec<String>,
    pub private_key: String,
    pub peer_public_key: String,
    #[serde(default)]
    pub pre_shared_key: Option<String>,
    #[serde(default)]
    pub reserved: Option<Vec<u8>>,
    #[serde(default)]
    pub mtu: Option<u16>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct GamingProfileOptions {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub game_processes: Vec<String>,
    #[serde(default)]
    pub game_udp_ports: Vec<u16>,
    #[serde(default)]
    pub gaming_dns_server: Option<String>,
    #[serde(default)]
    pub wireguard: Option<GamingWireGuardConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProfileBuildRequest {
    /// Concrete sing-box outbound objects (`vless`, `trojan`, `hysteria2`, `tuic`, etc.)
    #[serde(default)]
    pub outbounds: Vec<Value>,
    #[serde(default)]
    pub routing_mode: RoutingMode,
    #[serde(default)]
    pub platform: PlatformTarget,
    #[serde(default = "default_proxy_port")]
    pub mixed_port: u16,
    #[serde(default = "default_clash_port")]
    pub clash_api_port: u16,
    #[serde(default = "default_true")]
    pub iran_bypass: bool,
    /// When enabled, attaches the remote `geoip-ir` `.srs` rule_set alongside `.ir` domain rules.
    #[serde(default)]
    pub include_geoip_ir_ruleset: bool,
    #[serde(default)]
    pub isp_id: Option<String>,
    #[serde(default)]
    pub isp_profile: Option<IranIspProfile>,
    #[serde(default)]
    pub firefox_bridge: Option<FirefoxBridgeConfig>,
    #[serde(default)]
    pub gaming: Option<GamingProfileOptions>,
    #[serde(default)]
    pub tun_interface_name: Option<String>,
}

fn default_proxy_port() -> u16 {
    2080
}

fn default_clash_port() -> u16 {
    9090
}

fn default_true() -> bool {
    true
}

impl Default for ProfileBuildRequest {
    fn default() -> Self {
        Self {
            outbounds: Vec::new(),
            routing_mode: RoutingMode::Tunnel,
            platform: PlatformTarget::Windows,
            mixed_port: default_proxy_port(),
            clash_api_port: default_clash_port(),
            iran_bypass: true,
            include_geoip_ir_ruleset: false,
            isp_id: None,
            isp_profile: None,
            firefox_bridge: None,
            gaming: None,
            tun_interface_name: None,
        }
    }
}

/// Builds a complete, hardened `sing-box` 1.14+ JSON configuration from a [`ProfileBuildRequest`].
pub fn build_singbox_profile(req: &ProfileBuildRequest) -> Result<Value, String> {
    let resolved_isp = req
        .isp_profile
        .clone()
        .or_else(|| req.isp_id.as_deref().and_then(get_iran_isp_by_id));

    let mtu: u16 = resolved_isp
        .as_ref()
        .map(|p| p.mtu)
        .unwrap_or(if req.platform == PlatformTarget::Android {
            1500
        } else {
            1400
        });

    let proxy_port = if req.mixed_port > 0 {
        req.mixed_port
    } else if req.platform == PlatformTarget::Android {
        20808
    } else {
        2080
    };
    let clash_port = if req.clash_api_port > 0 {
        req.clash_api_port
    } else {
        9090
    };

    let is_android = req.platform == PlatformTarget::Android;
    let is_windows = req.platform == PlatformTarget::Windows;
    let gaming_enabled = req.gaming.as_ref().is_some_and(|g| g.enabled);

    // 1. Build concrete proxy outbounds
    let mut concrete_outbounds: Vec<Value> = Vec::new();
    let mut concrete_tags: Vec<String> = Vec::new();
    let mut seen_tags: HashSet<String> = HashSet::new();

    for (idx, raw_ob) in req.outbounds.iter().enumerate() {
        let Some(mut obj) = raw_ob.as_object().cloned() else {
            continue;
        };
        let ob_type = obj
            .get("type")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        if ob_type.is_empty()
            || matches!(
                ob_type.as_str(),
                "selector" | "urltest" | "direct" | "block" | "dns"
            )
        {
            continue;
        }
        let tag = obj
            .get("tag")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string())
            .unwrap_or_else(|| format!("sentra-node-{}", idx + 1));

        if seen_tags.insert(tag.clone()) {
            obj.insert("tag".into(), json!(tag));
            sanitize_outbound_tls(&mut obj);
            concrete_tags.push(tag);
            concrete_outbounds.push(Value::Object(obj));
        }
    }

    // 2. Optional Firefox Edge local bridge outbound
    let mut firefox_bridge_tag: Option<String> = None;
    let mut make_firefox_default = false;
    if let Some(bridge) = &req.firefox_bridge {
        if bridge.port > 0 {
            let bridge_type = match bridge.protocol.trim().to_ascii_lowercase().as_str() {
                "socks" | "socks5" => "socks",
                _ => "http",
            };
            let tag = if bridge.tag.trim().is_empty() {
                default_firefox_bridge_tag()
            } else {
                bridge.tag.trim().to_string()
            };
            let host = if bridge.host.trim().is_empty() {
                "127.0.0.1"
            } else {
                bridge.host.trim()
            };

            let mut bridge_ob = json!({
                "type": bridge_type,
                "tag": tag,
                "server": host,
                "server_port": bridge.port
            });
            if bridge_type == "socks" {
                bridge_ob["version"] = json!("5");
            }
            if seen_tags.insert(tag.clone()) {
                concrete_outbounds.push(bridge_ob);
                concrete_tags.push(tag.clone());
            }
            firefox_bridge_tag = Some(tag);
            make_firefox_default = bridge.make_default;
        }
    }

    // 3. Optional Gaming Mode WireGuard outbound
    let mut gaming_wg_tag: Option<String> = None;
    if let Some(gaming) = &req.gaming {
        if gaming.enabled {
            if let Some(wg) = &gaming.wireguard {
                if !wg.server.trim().is_empty() && wg.server_port > 0 && !wg.private_key.is_empty() {
                    let wg_tag = "sentra-gaming-wg".to_string();
                    let wg_mtu = wg.mtu.unwrap_or(mtu.clamp(1280, 1420));
                    let mut wg_obj = json!({
                        "type": "wireguard",
                        "tag": wg_tag,
                        "server": wg.server.trim(),
                        "server_port": wg.server_port,
                        "local_address": if wg.local_address.is_empty() {
                            json!(["10.66.66.2/32"])
                        } else {
                            json!(wg.local_address)
                        },
                        "private_key": wg.private_key,
                        "peer_public_key": wg.peer_public_key,
                        "mtu": wg_mtu
                    });
                    if let Some(psk) = wg.pre_shared_key.as_deref().filter(|s| !s.is_empty()) {
                        wg_obj["pre_shared_key"] = json!(psk);
                    }
                    if let Some(reserved) = &wg.reserved {
                        if !reserved.is_empty() {
                            wg_obj["reserved"] = json!(reserved);
                        }
                    }
                    if seen_tags.insert(wg_tag.clone()) {
                        concrete_outbounds.push(wg_obj);
                    }
                    gaming_wg_tag = Some(wg_tag);
                }
            }
        }
    }

    if concrete_outbounds.is_empty() {
        return Err("At least one concrete proxy outbound or Firefox bridge is required".into());
    }

    // 4. Assemble outbounds array (selector -> urltest with hysteresis -> concrete -> direct)
    let mut outbounds: Vec<Value> = Vec::with_capacity(concrete_outbounds.len() + 3);
    let urltest_tags: Vec<String> = if concrete_tags.is_empty() {
        gaming_wg_tag.iter().cloned().collect()
    } else {
        concrete_tags.clone()
    };

    let (urltest_interval, urltest_tolerance) = if gaming_enabled {
        ("1m", 15u64)
    } else {
        ("2m", 80u64)
    };

    let mut selector_members: Vec<String> = vec!["Sentra Auto".into()];
    for t in &urltest_tags {
        if !selector_members.contains(t) {
            selector_members.push(t.clone());
        }
    }
    if let Some(wg_tag) = &gaming_wg_tag {
        if !selector_members.contains(wg_tag) {
            selector_members.push(wg_tag.clone());
        }
    }
    selector_members.push("direct".into());

    let selector_default = if make_firefox_default {
        firefox_bridge_tag
            .clone()
            .unwrap_or_else(|| "Sentra Auto".into())
    } else {
        "Sentra Auto".into()
    };

    outbounds.push(json!({
        "type": "selector",
        "tag": "Sentra Select",
        "outbounds": selector_members,
        "default": selector_default,
        "interrupt_exist_connections": false
    }));

    outbounds.push(json!({
        "type": "urltest",
        "tag": "Sentra Auto",
        "outbounds": urltest_tags,
        "url": "https://www.gstatic.com/generate_204",
        "interval": urltest_interval,
        "tolerance": urltest_tolerance,
        "interrupt_exist_connections": false
    }));

    outbounds.extend(concrete_outbounds);
    outbounds.push(json!({
        "type": "direct",
        "tag": "direct"
    }));

    // 5. Build Inbounds
    let inbounds = build_inbounds(
        req.routing_mode,
        is_windows,
        is_android,
        proxy_port,
        mtu,
        req.tun_interface_name.as_deref(),
    );

    // 6. Build DNS (DoH detoured through Sentra Select + optional Gaming DNS + dns-direct)
    let mut dns_servers = vec![
        json!({
            "type": "https",
            "tag": "dns-doh",
            "server": "1.1.1.1",
            "server_port": 443,
            "path": "/dns-query",
            "detour": "Sentra Select"
        }),
        json!({
            "type": "local",
            "tag": "dns-direct"
        }),
    ];

    let mut dns_rules: Vec<Value> = Vec::new();
    let mut dns_final = "dns-doh".to_string();

    if let Some(gaming) = &req.gaming {
        if gaming.enabled {
            if let Some(gdns) = gaming
                .gaming_dns_server
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                dns_servers.insert(
                    0,
                    json!({
                        "type": "udp",
                        "tag": "dns-gaming",
                        "server": gdns,
                        "server_port": 53
                    }),
                );
                if !gaming.game_processes.is_empty() {
                    dns_rules.push(json!({
                        "process_name": gaming.game_processes,
                        "server": "dns-gaming"
                    }));
                } else {
                    dns_final = "dns-gaming".into();
                }
            }
        }
    }

    if req.iran_bypass {
        dns_rules.push(json!({
            "domain_suffix": IRAN_BYPASS_DOMAIN_SUFFIXES,
            "domain_keyword": IRAN_BYPASS_DOMAIN_KEYWORDS,
            "server": "dns-direct"
        }));
    }

    // 7. Build Route Rules & optional remote geoip-ir rule_set
    let mut route_rules: Vec<Value> = vec![
        json!({ "action": "sniff", "timeout": "300ms" }),
        json!({ "protocol": "dns", "action": "hijack-dns" }),
        json!({ "ip_is_private": true, "outbound": "direct" }),
    ];

    let mut rule_sets: Vec<Value> = Vec::new();
    if req.iran_bypass {
        route_rules.push(json!({
            "domain_suffix": IRAN_BYPASS_DOMAIN_SUFFIXES,
            "domain_keyword": IRAN_BYPASS_DOMAIN_KEYWORDS,
            "outbound": "direct"
        }));
        if req.include_geoip_ir_ruleset {
            rule_sets.push(json!({
                "tag": "geoip-ir",
                "type": "remote",
                "format": "binary",
                "url": GEOIP_IR_SRS_URL,
                "download_detour": "Sentra Select"
            }));
            route_rules.push(json!({
                "rule_set": ["geoip-ir"],
                "outbound": "direct"
            }));
        }
    }

    if let Some(gaming) = &req.gaming {
        if gaming.enabled {
            let game_outbound = gaming_wg_tag
                .clone()
                .unwrap_or_else(|| "direct".to_string());
            if !gaming.game_processes.is_empty() {
                route_rules.push(json!({
                    "process_name": gaming.game_processes,
                    "outbound": game_outbound
                }));
            }
            if !gaming.game_udp_ports.is_empty() {
                route_rules.push(json!({
                    "network": "udp",
                    "port": gaming.game_udp_ports,
                    "outbound": game_outbound
                }));
            }
        }
    }

    let mut route_obj = Map::new();
    if !is_android {
        route_obj.insert("auto_detect_interface".into(), json!(true));
    }
    route_obj.insert("default_domain_resolver".into(), json!("dns-direct"));
    route_obj.insert("final".into(), json!("Sentra Select"));
    route_obj.insert("rules".into(), Value::Array(route_rules));
    if !rule_sets.is_empty() {
        route_obj.insert("rule_set".into(), Value::Array(rule_sets));
    }

    let mut config = json!({
        "log": {
            "level": "warn",
            "timestamp": true
        },
        "dns": {
            "servers": dns_servers,
            "rules": dns_rules,
            "final": dns_final,
            "strategy": "prefer_ipv4"
        },
        "inbounds": inbounds,
        "outbounds": outbounds,
        "route": Value::Object(route_obj),
        "experimental": {
            "clash_api": {
                "external_controller": format!("127.0.0.1:{}", clash_port)
            }
        }
    });

    if let Some(isp) = &resolved_isp {
        apply_isp_tuning_to_singbox_config(&mut config, isp);
    }

    Ok(config)
}

fn build_inbounds(
    routing_mode: RoutingMode,
    is_windows: bool,
    is_android: bool,
    proxy_port: u16,
    mtu: u16,
    tun_iface: Option<&str>,
) -> Value {
    if is_android || routing_mode == RoutingMode::Proxy {
        return json!([
            {
                "type": "mixed",
                "tag": "mixed-in",
                "listen": "127.0.0.1",
                "listen_port": proxy_port,
                "set_system_proxy": false
            }
        ]);
    }

    if routing_mode == RoutingMode::SystemProxy {
        return json!([
            {
                "type": "mixed",
                "tag": "mixed-in",
                "listen": "127.0.0.1",
                "listen_port": proxy_port,
                "set_system_proxy": true
            }
        ]);
    }

    let stack = if is_windows { "gvisor" } else { "mixed" };
    let iface = tun_iface
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("sentra-tun");

    json!([
        {
            "type": "tun",
            "tag": "tun-in",
            "interface_name": iface,
            "address": ["172.19.0.1/30"],
            "mtu": mtu,
            "auto_route": true,
            "strict_route": true,
            "stack": stack
        },
        {
            "type": "mixed",
            "tag": "mixed-in",
            "listen": "127.0.0.1",
            "listen_port": proxy_port,
            "set_system_proxy": false
        }
    ])
}

fn sanitize_outbound_tls(obj: &mut Map<String, Value>) {
    let Some(tls) = obj.get_mut("tls").and_then(|v| v.as_object_mut()) else {
        return;
    };
    if let Some(frag) = tls.get("fragment").cloned() {
        match frag {
            Value::Bool(_) => {}
            Value::Object(frag_obj) => {
                let enabled = frag_obj
                    .get("enabled")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(true);
                tls.insert("fragment".into(), Value::Bool(enabled));
                if enabled && !tls.get("fragment_fallback_delay").is_some_and(|v| v.is_string()) {
                    tls.insert("fragment_fallback_delay".into(), json!("500ms"));
                }
            }
            _ => {
                tls.remove("fragment");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_vless_reality() -> Value {
        json!({
            "type": "vless",
            "tag": "DE-Frankfurt-Reality",
            "server": "198.51.100.10",
            "server_port": 443,
            "uuid": "11111111-1111-1111-1111-111111111111",
            "tls": {
                "enabled": true,
                "server_name": "www.microsoft.com",
                "reality": {
                    "enabled": true,
                    "public_key": "pub-key-example",
                    "short_id": "abcd"
                }
            }
        })
    }

    #[test]
    fn builds_desktop_tun_config_with_iran_bypass_and_isp_tuning() {
        let req = ProfileBuildRequest {
            outbounds: vec![sample_vless_reality()],
            routing_mode: RoutingMode::Tunnel,
            platform: PlatformTarget::Windows,
            isp_id: Some("mci".into()),
            iran_bypass: true,
            include_geoip_ir_ruleset: true,
            ..Default::default()
        };

        let cfg = build_singbox_profile(&req).expect("config should build");
        assert_eq!(cfg["inbounds"][0]["type"], "tun");
        assert_eq!(cfg["inbounds"][0]["stack"], "gvisor");
        assert_eq!(cfg["inbounds"][0]["mtu"], 1380);
        assert_eq!(cfg["outbounds"][1]["type"], "urltest");
        assert_eq!(cfg["outbounds"][1]["interrupt_exist_connections"], false);
        assert_eq!(cfg["outbounds"][2]["tls"]["fragment"], true);
        assert_eq!(cfg["route"]["rule_set"][0]["tag"], "geoip-ir");
        assert_eq!(cfg["route"]["auto_detect_interface"], true);
    }

    #[test]
    fn builds_android_netlink_free_profile() {
        let req = ProfileBuildRequest {
            outbounds: vec![sample_vless_reality()],
            routing_mode: RoutingMode::Tunnel,
            platform: PlatformTarget::Android,
            ..Default::default()
        };

        let cfg = build_singbox_profile(&req).expect("android config should build");
        assert_eq!(cfg["inbounds"][0]["type"], "mixed");
        assert!(cfg["route"].get("auto_detect_interface").is_none());
    }

    #[test]
    fn wires_firefox_local_bridge_and_gaming_split_tunnel() {
        let req = ProfileBuildRequest {
            outbounds: vec![sample_vless_reality()],
            firefox_bridge: Some(FirefoxBridgeConfig {
                protocol: "http".into(),
                host: "127.0.0.1".into(),
                port: 10808,
                tag: "firefox-edge-de".into(),
                make_default: true,
            }),
            gaming: Some(GamingProfileOptions {
                enabled: true,
                game_processes: vec!["VALORANT-Win64-Shipping.exe".into()],
                game_udp_ports: vec![7000, 7001],
                gaming_dns_server: Some("10.202.10.10".into()),
                wireguard: Some(GamingWireGuardConfig {
                    server: "203.0.113.5".into(),
                    server_port: 51820,
                    local_address: vec!["10.66.66.2/32".into()],
                    private_key: "privkey".into(),
                    peer_public_key: "pubkey".into(),
                    pre_shared_key: None,
                    reserved: None,
                    mtu: Some(1380),
                }),
            }),
            ..Default::default()
        };

        let cfg = build_singbox_profile(&req).expect("hybrid config should build");
        assert_eq!(cfg["outbounds"][0]["default"], "firefox-edge-de");
        assert!(cfg["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .any(|o| o["tag"] == "firefox-edge-de" && o["server_port"] == 10808));
        assert!(cfg["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .any(|o| o["tag"] == "sentra-gaming-wg" && o["type"] == "wireguard"));
        assert_eq!(cfg["dns"]["servers"][0]["tag"], "dns-gaming");
        assert!(cfg["route"]["rules"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["outbound"] == "sentra-gaming-wg"));
    }
}
