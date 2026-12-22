use serde_json::{json, Value};
use std::collections::HashSet;
use std::time::{Duration, Instant};

/// Maximum healthy nodes included in the Hiddify-parity `urltest` (`auto`) outbound.
pub const HIDDIFY_URLTEST_MAX_NODES: usize = 15;
pub const HIDDIFY_URLTEST_TAG: &str = "auto";
pub const HIDDIFY_URLTEST_URL: &str = "https://www.gstatic.com/generate_204";
pub const HIDDIFY_URLTEST_INTERVAL: &str = "3m";
pub const HIDDIFY_URLTEST_TOLERANCE_MS: u64 = 150;
pub const WS_EARLY_DATA_HEADER_NAME: &str = "Sec-WebSocket-Protocol";

/// Splits a WebSocket `path` containing an inline `?ed=<N>` or `&ed=<N>` early-data
/// query parameter into `(clean_path, Some(max_early_data))`, matching exact Hiddify /
/// sing-box behavior while preserving any unrelated query parameters.
pub fn split_ws_early_data(raw_path: &str) -> (String, Option<u64>) {
    let trimmed = raw_path.trim();
    if trimmed.is_empty() {
        return ("/".to_string(), None);
    }

    let Some(q_pos) = trimmed.find('?') else {
        return (trimmed.to_string(), None);
    };

    let base = &trimmed[..q_pos];
    let query = &trimmed[q_pos + 1..];
    let mut kept_pairs: Vec<&str> = Vec::new();
    let mut parsed_ed: Option<u64> = None;

    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let mut split_kv = pair.splitn(2, '=');
        let key = split_kv.next().unwrap_or("");
        let val = split_kv.next().unwrap_or("");
        if key.eq_ignore_ascii_case("ed") {
            if let Ok(ed_val) = val.trim().parse::<u64>() {
                if (1..=65536).contains(&ed_val) {
                    parsed_ed = Some(ed_val);
                    continue;
                }
            }
        }
        kept_pairs.push(pair);
    }

    if parsed_ed.is_none() {
        return (trimmed.to_string(), None);
    }

    let normalized_base = if base.is_empty() { "/" } else { base };
    let clean_path = if kept_pairs.is_empty() {
        normalized_base.to_string()
    } else {
        format!("{}?{}", normalized_base, kept_pairs.join("&"))
    };
    (clean_path, parsed_ed)
}

/// Normalizes a single sing-box concrete outbound to achieve Hiddify parity:
/// 1. WebSocket early data: strips `?ed=<N>` from `transport.path` and sets
///    `max_early_data` + `early_data_header_name: "Sec-WebSocket-Protocol"`.
/// 2. VLESS: preserves `flow` (e.g. `xtls-rprx-vision`), sets `packet_encoding: "xudp"`
///    when absent, and removes conflicting `multiplex` when `flow` is active.
/// 3. TLS / Reality / uTLS: preserves `server_name`, `alpn`, `public_key`, `short_id`
///    and ensures `utls: { enabled: true, fingerprint: "chrome" }` on TCP/TLS protocols
///    (`vless`, `vmess`, `trojan`) whenever `utls` is missing or uses `"randomized"`.
pub fn normalize_hiddify_outbound(outbound: &mut Value) {
    let Some(obj) = outbound.as_object_mut() else {
        return;
    };

    let ob_type = obj
        .get("type")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();

    if matches!(
        ob_type.as_str(),
        "selector" | "urltest" | "direct" | "block" | "dns" | ""
    ) {
        return;
    }

    // 1. WebSocket early data normalization
    if let Some(transport) = obj.get_mut("transport").and_then(|t| t.as_object_mut()) {
        let tr_type = transport
            .get("type")
            .and_then(|v| v.as_str())
            .map(|s| s.trim().to_ascii_lowercase())
            .unwrap_or_default();

        if tr_type == "ws" {
            if let Some(path_str) = transport.get("path").and_then(|v| v.as_str()).map(|s| s.to_string()) {
                let (clean_path, ed_opt) = split_ws_early_data(&path_str);
                if let Some(max_ed) = ed_opt {
                    transport.insert("path".to_string(), json!(clean_path));
                    transport.insert("max_early_data".to_string(), json!(max_ed));
                    let has_header = transport
                        .get("early_data_header_name")
                        .and_then(|v| v.as_str())
                        .map(|s| !s.trim().is_empty())
                        .unwrap_or(false);
                    if !has_header {
                        transport.insert(
                            "early_data_header_name".to_string(),
                            json!(WS_EARLY_DATA_HEADER_NAME),
                        );
                    }
                }
            }

            let existing_ed = transport
                .get("max_early_data")
                .and_then(|v| v.as_u64())
                .unwrap_or(0);
            if existing_ed > 0 {
                let has_header = transport
                    .get("early_data_header_name")
                    .and_then(|v| v.as_str())
                    .map(|s| !s.trim().is_empty())
                    .unwrap_or(false);
                if !has_header {
                    transport.insert(
                        "early_data_header_name".to_string(),
                        json!(WS_EARLY_DATA_HEADER_NAME),
                    );
                }
            }
        }
    }

    // 2. VLESS flow & packet_encoding normalization
    if ob_type == "vless" {
        let has_active_flow = match obj.get("flow").and_then(|v| v.as_str()) {
            Some(f) if !f.trim().is_empty() => {
                let cleaned = f.trim().to_string();
                obj.insert("flow".to_string(), json!(cleaned));
                true
            }
            Some(_) => {
                obj.remove("flow");
                false
            }
            None => false,
        };

        let has_packet_encoding = obj
            .get("packet_encoding")
            .and_then(|v| v.as_str())
            .map(|s| !s.trim().is_empty())
            .unwrap_or(false);
        if !has_packet_encoding {
            obj.insert("packet_encoding".to_string(), json!("xudp"));
        }

        // sing-box forbids combining VLESS Vision `flow` with `multiplex.enabled: true`
        if has_active_flow {
            let mux_enabled = obj
                .get("multiplex")
                .and_then(|m| m.get("enabled"))
                .and_then(|e| e.as_bool())
                .unwrap_or(false);
            if mux_enabled {
                obj.remove("multiplex");
            }
        }
    }

    // 3. TLS / Reality / uTLS & ALPN normalization
    if let Some(tls) = obj.get_mut("tls").and_then(|t| t.as_object_mut()) {
        // Normalize comma-separated string ALPN into JSON array if encountered
        if let Some(alpn_str) = tls.get("alpn").and_then(|v| v.as_str()).map(|s| s.to_string()) {
            let parts: Vec<String> = alpn_str
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            if parts.is_empty() {
                tls.remove("alpn");
            } else {
                tls.insert("alpn".to_string(), json!(parts));
            }
        }

        let tls_enabled = tls
            .get("enabled")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let reality_enabled = tls
            .get("reality")
            .and_then(|r| r.get("enabled"))
            .and_then(|v| v.as_bool())
            .unwrap_or(false);

        // Apply uTLS on TCP-based TLS/Reality protocols (`vless`, `vmess`, `trojan`).
        // QUIC protocols (`hysteria2`, `tuic`) do not use uTLS in sing-box.
        if (tls_enabled || reality_enabled) && matches!(ob_type.as_str(), "vless" | "vmess" | "trojan") {
            let needs_chrome_utls = match tls.get("utls").and_then(|u| u.as_object()) {
                None => true,
                Some(utls_obj) => {
                    let enabled = utls_obj
                        .get("enabled")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false);
                    let fp = utls_obj
                        .get("fingerprint")
                        .and_then(|v| v.as_str())
                        .map(|s| s.trim().to_ascii_lowercase())
                        .unwrap_or_default();
                    !enabled || fp.is_empty() || fp == "randomized" || fp == "random"
                }
            };

            if needs_chrome_utls {
                tls.insert(
                    "utls".to_string(),
                    json!({
                        "enabled": true,
                        "fingerprint": "chrome"
                    }),
                );
            }
        }
    }
}

/// Rewrites every reference to `old_tag` inside `outbounds`, `route`, and `dns` to `new_tag`.
fn rewrite_outbound_tag_references(config: &mut Value, old_tag: &str, new_tag: &str) {
    if old_tag.is_empty() || old_tag == new_tag {
        return;
    }

    if let Some(outbounds) = config.get_mut("outbounds").and_then(|v| v.as_array_mut()) {
        for ob in outbounds.iter_mut() {
            if let Some(arr) = ob.get_mut("outbounds").and_then(|v| v.as_array_mut()) {
                for item in arr.iter_mut() {
                    if item.as_str() == Some(old_tag) {
                        *item = json!(new_tag);
                    }
                }
            }
            if ob.get("default").and_then(|v| v.as_str()) == Some(old_tag) {
                ob["default"] = json!(new_tag);
            }
            if ob.get("detour").and_then(|v| v.as_str()) == Some(old_tag) {
                ob["detour"] = json!(new_tag);
            }
        }
    }

    if let Some(route) = config.get_mut("route").and_then(|v| v.as_object_mut()) {
        if route.get("final").and_then(|v| v.as_str()) == Some(old_tag) {
            route.insert("final".to_string(), json!(new_tag));
        }
        if let Some(rules) = route.get_mut("rules").and_then(|v| v.as_array_mut()) {
            for rule in rules.iter_mut() {
                if rule.get("outbound").and_then(|v| v.as_str()) == Some(old_tag) {
                    rule["outbound"] = json!(new_tag);
                }
            }
        }
    }

    if let Some(servers) = config
        .get_mut("dns")
        .and_then(|d| d.get_mut("servers"))
        .and_then(|s| s.as_array_mut())
    {
        for server in servers.iter_mut() {
            if server.get("detour").and_then(|v| v.as_str()) == Some(old_tag) {
                server["detour"] = json!(new_tag);
            }
        }
    }
}

/// Ensures a Hiddify-style `urltest` failover outbound (`tag: "auto"`, `interval: "3m"`,
/// `tolerance: 150`, `url: "https://www.gstatic.com/generate_204"`) containing up to the
/// top 15 healthy concrete proxy nodes alongside any explicitly selected node.
pub fn ensure_hiddify_auto_urltest_failover(
    config: &mut Value,
    selected_mode: &str,
    selected_location: Option<&str>,
    preferred_node_tag: Option<&str>,
) {
    let Some(outbounds_snapshot) = config.get("outbounds").and_then(|o| o.as_array()) else {
        return;
    };

    let is_concrete_proxy = |ob: &Value| -> bool {
        let ob_type = ob.get("type").and_then(|t| t.as_str()).unwrap_or("");
        let tag = ob.get("tag").and_then(|t| t.as_str()).unwrap_or("");
        !tag.is_empty()
            && !tag.starts_with("domestic-relay-")
            && !matches!(
                ob_type,
                "selector" | "urltest" | "direct" | "block" | "dns" | ""
            )
    };

    let all_proxy_tags: Vec<String> = outbounds_snapshot
        .iter()
        .filter(|ob| is_concrete_proxy(ob))
        .filter_map(|ob| ob.get("tag").and_then(|t| t.as_str()).map(|s| s.to_string()))
        .collect();

    if all_proxy_tags.is_empty() {
        return;
    }

    let loc_filter = selected_location
        .map(|s| s.trim().to_ascii_uppercase())
        .filter(|s| !s.is_empty() && s != "AUTO");

    let mut selected_tags: Vec<String> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();

    // Always preserve an explicitly preferred/selected concrete node first
    if let Some(pref) = preferred_node_tag.map(|s| s.trim()).filter(|s| !s.is_empty()) {
        if all_proxy_tags.iter().any(|t| t == pref) && seen.insert(pref.to_string()) {
            selected_tags.push(pref.to_string());
        }
    }

    if let Some(ref loc) = loc_filter {
        for tag in &all_proxy_tags {
            if selected_tags.len() >= HIDDIFY_URLTEST_MAX_NODES {
                break;
            }
            if tag.to_ascii_uppercase().contains(loc.as_str()) && seen.insert(tag.clone()) {
                selected_tags.push(tag.clone());
            }
        }
    }

    // Backfill up to 15 healthy nodes so urltest always has a resilient failover pool
    for tag in &all_proxy_tags {
        if selected_tags.len() >= HIDDIFY_URLTEST_MAX_NODES {
            break;
        }
        if seen.insert(tag.clone()) {
            selected_tags.push(tag.clone());
        }
    }

    if selected_tags.is_empty() {
        return;
    }

    let (interval, tolerance) = if selected_mode == "gaming" {
        ("1m", 15u64)
    } else {
        (HIDDIFY_URLTEST_INTERVAL, HIDDIFY_URLTEST_TOLERANCE_MS)
    };

    let keep_set: HashSet<String> = selected_tags.iter().cloned().collect();
    let mut renamed_from: Option<String> = None;

    if let Some(outbounds) = config.get_mut("outbounds").and_then(|o| o.as_array_mut()) {
        // Retain non-concrete outbounds + top-15 selected concrete nodes
        outbounds.retain(|ob| {
            if !is_concrete_proxy(ob) {
                return true;
            }
            ob.get("tag")
                .and_then(|t| t.as_str())
                .map(|tag| keep_set.contains(tag))
                .unwrap_or(false)
        });

        let mut updated_existing = false;
        for ob in outbounds.iter_mut() {
            if ob.get("type").and_then(|t| t.as_str()) == Some("urltest") {
                let current_tag = ob
                    .get("tag")
                    .and_then(|t| t.as_str())
                    .unwrap_or("")
                    .to_string();
                if current_tag == "Sentra Game" {
                    continue;
                }
                if !current_tag.is_empty() && current_tag != HIDDIFY_URLTEST_TAG {
                    renamed_from = Some(current_tag);
                }
                ob["tag"] = json!(HIDDIFY_URLTEST_TAG);
                ob["outbounds"] = json!(selected_tags);
                ob["url"] = json!(HIDDIFY_URLTEST_URL);
                ob["interval"] = json!(interval);
                ob["tolerance"] = json!(tolerance);
                ob["interrupt_exist_connections"] = json!(false);
                updated_existing = true;
                break;
            }
        }

        if !updated_existing {
            let insert_pos = outbounds
                .iter()
                .position(|ob| ob.get("type").and_then(|t| t.as_str()) == Some("selector"))
                .map(|i| i + 1)
                .unwrap_or(0);
            outbounds.insert(
                insert_pos,
                json!({
                    "type": "urltest",
                    "tag": HIDDIFY_URLTEST_TAG,
                    "outbounds": selected_tags,
                    "url": HIDDIFY_URLTEST_URL,
                    "interval": interval,
                    "tolerance": tolerance,
                    "interrupt_exist_connections": false
                }),
            );
        }

        // Wire selector outbound so `auto` is always included alongside selected & top-15 nodes
        for ob in outbounds.iter_mut() {
            if ob.get("type").and_then(|t| t.as_str()) == Some("selector") {
                let mut next_list: Vec<String> = vec![HIDDIFY_URLTEST_TAG.to_string()];
                for tag in &selected_tags {
                    if !next_list.contains(tag) {
                        next_list.push(tag.clone());
                    }
                }
                if let Some(existing_arr) = ob.get("outbounds").and_then(|v| v.as_array()) {
                    for item in existing_arr {
                        if let Some(s) = item.as_str() {
                            if (s == "direct" || keep_set.contains(s))
                                && !next_list.iter().any(|x| x == s)
                            {
                                next_list.push(s.to_string());
                            }
                        }
                    }
                }
                ob["outbounds"] = json!(next_list);
                let current_default = ob.get("default").and_then(|v| v.as_str()).unwrap_or("");
                let desired_default = if let Some(pref) =
                    preferred_node_tag.map(|s| s.trim()).filter(|s| !s.is_empty())
                {
                    if next_list.iter().any(|x| x == pref) {
                        pref.to_string()
                    } else {
                        HIDDIFY_URLTEST_TAG.to_string()
                    }
                } else if !current_default.is_empty()
                    && next_list.iter().any(|x| x == current_default)
                {
                    current_default.to_string()
                } else {
                    HIDDIFY_URLTEST_TAG.to_string()
                };
                ob["default"] = json!(desired_default);
            }
        }
    }

    if let Some(old_tag) = renamed_from {
        rewrite_outbound_tag_references(config, &old_tag, HIDDIFY_URLTEST_TAG);
    }
}

/// Checks whether the current Windows process holds Administrator elevation required for
/// Wintun/TUN adapter creation. Returns `true` on non-Windows targets.
pub fn is_windows_elevated() -> bool {
    #[cfg(target_os = "windows")]
    {
        use crate::process_util::NoWindowCommandExt;
        use std::process::Stdio;
        std::process::Command::new("net")
            .arg("session")
            .hide_console_window()
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    }
    #[cfg(not(target_os = "windows"))]
    {
        true
    }
}

/// Resolves the safe effective routing mode on desktop platforms:
/// non-elevated Windows sessions default to `system_proxy` instead of failing on Wintun TUN.
pub fn resolve_effective_desktop_routing_mode(requested_mode: &str, is_windows: bool, elevated: bool) -> String {
    let norm = requested_mode.trim().to_ascii_lowercase();
    if norm == "proxy" {
        return "proxy".to_string();
    }
    if norm == "system_proxy" || norm == "system proxy" {
        return "system_proxy".to_string();
    }
    if is_windows && !elevated {
        return "system_proxy".to_string();
    }
    if norm == "tunnel" || norm == "tun" {
        return "tunnel".to_string();
    }
    if is_windows {
        "system_proxy".to_string()
    } else {
        "tunnel".to_string()
    }
}

/// Verifies real end-to-end proxy connectivity by performing `GET https://www.gstatic.com/generate_204`
/// THROUGH `http://127.0.0.1:<proxy_port>` before reporting `Connected`.
pub async fn verify_http_proxy_connectivity(proxy_port: u16, timeout_secs: u64) -> Result<u64, String> {
    let proxy_url = format!("http://127.0.0.1:{}", proxy_port);
    let proxy = reqwest::Proxy::all(&proxy_url)
        .map_err(|e| format!("invalid local proxy URL {}: {}", proxy_url, e))?;
    let client = reqwest::Client::builder()
        .proxy(proxy)
        .connect_timeout(Duration::from_secs(timeout_secs.clamp(2, 6)))
        .timeout(Duration::from_secs(timeout_secs.max(3)))
        .build()
        .map_err(|e| format!("failed to build HTTP proxy probe client: {}", e))?;

    let started = Instant::now();
    match client.get(HIDDIFY_URLTEST_URL).send().await {
        Ok(resp) => {
            let status = resp.status();
            if status.as_u16() == 204 || status.is_success() {
                Ok(started.elapsed().as_millis() as u64)
            } else {
                Err(format!(
                    "proxy HTTP probe returned status {} via {}",
                    status, proxy_url
                ))
            }
        }
        Err(err) => {
            let detail = err.to_string();
            let lower = detail.to_ascii_lowercase();
            if err.is_timeout() || lower.contains("timed out") {
                Err(format!(
                    "TLS/HTTP handshake timeout via {} (gstatic generate_204 did not respond within {}s)",
                    proxy_url, timeout_secs
                ))
            } else if lower.contains("connection refused") || lower.contains("10061") {
                Err(format!("proxy port {} refused connection", proxy_url))
            } else if lower.contains("tls")
                || lower.contains("handshake")
                || lower.contains("certificate")
                || lower.contains("eof")
            {
                Err(format!("TLS handshake error via {}: {}", proxy_url, detail))
            } else {
                Err(format!("proxy probe failed via {}: {}", proxy_url, detail))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_ws_early_data_extracts_ed_and_preserves_other_query_params() {
        assert_eq!(
            split_ws_early_data("/ws?ed=2048"),
            ("/ws".to_string(), Some(2048))
        );
        assert_eq!(
            split_ws_early_data("?ed=2560"),
            ("/".to_string(), Some(2560))
        );
        assert_eq!(
            split_ws_early_data("/vless-ws?foo=bar&ed=2048&baz=1"),
            ("/vless-ws?foo=bar&baz=1".to_string(), Some(2048))
        );
        assert_eq!(
            split_ws_early_data("/clean-path"),
            ("/clean-path".to_string(), None)
        );
    }

    #[test]
    fn normalize_hiddify_outbound_handles_ws_early_data_vless_reality_and_utls() {
        let mut ws_vless = json!({
            "type": "vless",
            "tag": "DE-WS-1",
            "server": "cdn.example.com",
            "server_port": 443,
            "uuid": "11111111-2222-4333-8444-555555555555",
            "tls": {
                "enabled": true,
                "server_name": "cdn.example.com",
                "alpn": "h2,http/1.1",
                "utls": { "enabled": true, "fingerprint": "randomized" }
            },
            "transport": {
                "type": "ws",
                "path": "/ray?ed=2048",
                "headers": { "Host": "cdn.example.com" }
            }
        });

        normalize_hiddify_outbound(&mut ws_vless);

        assert_eq!(ws_vless["packet_encoding"], json!("xudp"));
        assert_eq!(ws_vless["transport"]["path"], json!("/ray"));
        assert_eq!(ws_vless["transport"]["max_early_data"], json!(2048));
        assert_eq!(
            ws_vless["transport"]["early_data_header_name"],
            json!("Sec-WebSocket-Protocol")
        );
        assert_eq!(ws_vless["tls"]["alpn"], json!(["h2", "http/1.1"]));
        assert_eq!(ws_vless["tls"]["utls"]["enabled"], json!(true));
        assert_eq!(ws_vless["tls"]["utls"]["fingerprint"], json!("chrome"));

        // Reality outbound without utls gets chrome utls and keeps flow/pbk/sid
        let mut reality = json!({
            "type": "vless",
            "tag": "DE-Reality",
            "server": "198.51.100.10",
            "server_port": 443,
            "uuid": "11111111-2222-4333-8444-555555555555",
            "flow": "xtls-rprx-vision",
            "multiplex": { "enabled": true },
            "tls": {
                "enabled": true,
                "server_name": "www.microsoft.com",
                "reality": {
                    "enabled": true,
                    "public_key": "TestPublicKey123456",
                    "short_id": "a1b2"
                }
            }
        });

        normalize_hiddify_outbound(&mut reality);

        assert_eq!(reality["flow"], json!("xtls-rprx-vision"));
        assert_eq!(reality["packet_encoding"], json!("xudp"));
        assert!(reality.get("multiplex").is_none());
        assert_eq!(reality["tls"]["server_name"], json!("www.microsoft.com"));
        assert_eq!(
            reality["tls"]["reality"]["public_key"],
            json!("TestPublicKey123456")
        );
        assert_eq!(reality["tls"]["reality"]["short_id"], json!("a1b2"));
        assert_eq!(reality["tls"]["utls"]["enabled"], json!(true));
        assert_eq!(reality["tls"]["utls"]["fingerprint"], json!("chrome"));
    }

    #[test]
    fn ensure_hiddify_auto_urltest_failover_keeps_top_15_and_auto_tag() {
        let mut outbounds = vec![
            json!({ "type": "selector", "tag": "Sentra Select", "outbounds": ["Sentra Auto", "DE-1"], "default": "Sentra Auto" }),
            json!({ "type": "urltest", "tag": "Sentra Auto", "outbounds": ["DE-1"] }),
        ];
        for i in 1..=20 {
            outbounds.push(json!({
                "type": "vless",
                "tag": format!("DE-{}", i),
                "server": format!("198.51.100.{}", i),
                "server_port": 443,
                "uuid": "11111111-2222-4333-8444-555555555555"
            }));
        }
        outbounds.push(json!({ "type": "direct", "tag": "direct" }));

        let mut cfg = json!({
            "inbounds": [{ "type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": 2080 }],
            "outbounds": outbounds,
            "route": { "rules": [], "final": "Sentra Select" }
        });

        ensure_hiddify_auto_urltest_failover(&mut cfg, "web_browsing", None, Some("DE-18"));

        let obs = cfg["outbounds"].as_array().unwrap();
        let urltest = obs
            .iter()
            .find(|o| o["type"] == json!("urltest"))
            .expect("urltest outbound must exist");
        assert_eq!(urltest["tag"], json!("auto"));
        assert_eq!(urltest["interval"], json!("3m"));
        assert_eq!(urltest["tolerance"], json!(150));
        assert_eq!(urltest["url"], json!("https://www.gstatic.com/generate_204"));
        let ut_nodes = urltest["outbounds"].as_array().unwrap();
        assert_eq!(ut_nodes.len(), 15);
        assert!(ut_nodes.contains(&json!("DE-18")));

        let selector = obs
            .iter()
            .find(|o| o["type"] == json!("selector"))
            .expect("selector must exist");
        assert!(selector["outbounds"].as_array().unwrap().contains(&json!("auto")));
        assert_eq!(selector["default"], json!("DE-18"));
    }

    #[test]
    fn non_elevated_windows_defaults_to_system_proxy() {
        assert_eq!(
            resolve_effective_desktop_routing_mode("tunnel", true, false),
            "system_proxy"
        );
        assert_eq!(
            resolve_effective_desktop_routing_mode("tunnel", true, true),
            "tunnel"
        );
        assert_eq!(
            resolve_effective_desktop_routing_mode("system_proxy", true, true),
            "system_proxy"
        );
    }
}
