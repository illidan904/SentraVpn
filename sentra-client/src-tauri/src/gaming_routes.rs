use serde::{Deserialize, Serialize};
use std::time::{Duration, Instant};
use tokio::net::TcpStream;
use tokio::time::timeout;

/// Number of rapid probes sent to each regional/node endpoint.
pub const ROUTE_PROBE_SAMPLES: usize = 5;
/// Timeout per individual TCP probe (ms).
pub const ROUTE_PROBE_TIMEOUT_MS: u64 = 1200;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GameRouteCandidate {
    pub id: String,
    pub label: String,
    pub host: String,
    pub port: u16,
    #[serde(default)]
    pub region_code: String,
    #[serde(default)]
    pub protocol: String,
    #[serde(default)]
    pub is_warp: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GameRouteProbeResult {
    pub id: String,
    pub label: String,
    pub host: String,
    pub port: u16,
    pub region_code: String,
    pub protocol: String,
    pub is_direct: bool,
    pub is_warp: bool,
    pub reachable: bool,
    pub avg_ping_ms: f64,
    pub min_ping_ms: f64,
    pub jitter_ms: f64,
    pub packet_loss_pct: f64,
    pub composite_score: f64,
    pub samples_ms: Vec<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GameRouteAnalysisReport {
    pub game_id: String,
    pub duration_ms: u64,
    pub direct_baseline: GameRouteProbeResult,
    pub best_route: Option<GameRouteProbeResult>,
    pub ping_delta_ms: f64,
    pub jitter_delta_ms: f64,
    pub loss_delta_pct: f64,
    pub routes: Vec<GameRouteProbeResult>,
}

/// Default regional game server targets used when measuring Direct baseline.
pub fn default_regional_direct_targets() -> Vec<GameRouteCandidate> {
    vec![
        GameRouteCandidate {
            id: "direct_de".to_string(),
            label: "مستقیم — فرانکفورت (EU Central)".to_string(),
            host: "dynamodb.eu-central-1.amazonaws.com".to_string(),
            port: 443,
            region_code: "DE".to_string(),
            protocol: "direct".to_string(),
            is_warp: false,
        },
        GameRouteCandidate {
            id: "direct_ae".to_string(),
            label: "مستقیم — دبی / بحرین (ME)".to_string(),
            host: "dynamodb.me-central-1.amazonaws.com".to_string(),
            port: 443,
            region_code: "AE".to_string(),
            protocol: "direct".to_string(),
            is_warp: false,
        },
        GameRouteCandidate {
            id: "direct_se".to_string(),
            label: "مستقیم — استکهلم (EU North)".to_string(),
            host: "dynamodb.eu-north-1.amazonaws.com".to_string(),
            port: 443,
            region_code: "SE".to_string(),
            protocol: "direct".to_string(),
            is_warp: false,
        },
        GameRouteCandidate {
            id: "direct_tr".to_string(),
            label: "مستقیم — استانبول (TR)".to_string(),
            host: "dynamodb.me-south-1.amazonaws.com".to_string(),
            port: 443,
            region_code: "TR".to_string(),
            protocol: "direct".to_string(),
            is_warp: false,
        },
    ]
}

/// Exact composite gaming route score (lower is better):
/// `avg_ping_ms + (jitter_ms * 2.0) + (packet_loss_pct * 20.0)`
pub fn compute_route_composite_score(
    avg_ping_ms: f64,
    jitter_ms: f64,
    packet_loss_pct: f64,
) -> f64 {
    let score = avg_ping_ms + jitter_ms * 2.0 + packet_loss_pct * 20.0;
    (score * 100.0).round() / 100.0
}

fn calculate_jitter_ms(samples: &[f64]) -> f64 {
    if samples.len() < 2 {
        return 0.0;
    }
    let mut sum_diff = 0.0f64;
    for pair in samples.windows(2) {
        sum_diff += (pair[1] - pair[0]).abs();
    }
    ((sum_diff / ((samples.len() - 1) as f64)) * 10.0).round() / 10.0
}

async fn probe_endpoint_rapid(
    candidate: GameRouteCandidate,
    is_direct: bool,
    samples_count: usize,
    timeout_ms: u64,
) -> GameRouteProbeResult {
    let count = samples_count.max(1);
    let addr = format!("{}:{}", candidate.host.trim(), candidate.port);
    let mut samples: Vec<f64> = Vec::with_capacity(count);
    let mut failures: usize = 0;

    for _ in 0..count {
        let started = Instant::now();
        match timeout(Duration::from_millis(timeout_ms), TcpStream::connect(&addr)).await {
            Ok(Ok(stream)) => {
                let ms = (started.elapsed().as_secs_f64() * 1000.0 * 10.0).round() / 10.0;
                drop(stream);
                samples.push(ms);
            }
            _ => {
                failures += 1;
            }
        }
    }

    let reachable = !samples.is_empty();
    let packet_loss_pct = ((failures as f64) / (count as f64) * 100.0 * 10.0).round() / 10.0;
    let avg_ping_ms = if reachable {
        let sum: f64 = samples.iter().sum();
        ((sum / (samples.len() as f64)) * 10.0).round() / 10.0
    } else {
        timeout_ms as f64
    };
    let min_ping_ms = samples
        .iter()
        .copied()
        .fold(f64::INFINITY, f64::min);
    let min_ping_ms = if min_ping_ms.is_finite() {
        min_ping_ms
    } else {
        timeout_ms as f64
    };
    let jitter_ms = calculate_jitter_ms(&samples);
    let composite_score = if reachable {
        compute_route_composite_score(avg_ping_ms, jitter_ms, packet_loss_pct)
    } else {
        999_999.0
    };

    GameRouteProbeResult {
        id: candidate.id,
        label: candidate.label,
        host: candidate.host,
        port: candidate.port,
        region_code: candidate.region_code,
        protocol: candidate.protocol,
        is_direct,
        is_warp: candidate.is_warp,
        reachable,
        avg_ping_ms,
        min_ping_ms,
        jitter_ms,
        packet_loss_pct,
        composite_score,
        samples_ms: samples,
    }
}

/// Runs a real-time Before/After route analysis for a game:
/// compares Direct regional endpoints (Frankfurt, Dubai/Bahrain, Stockholm, Istanbul)
/// against top candidate gaming nodes (including Clean WARP & low-jitter EU/ME nodes).
pub async fn analyze_game_routes_native(
    game_id: String,
    candidate_nodes: Vec<GameRouteCandidate>,
    direct_targets: Option<Vec<GameRouteCandidate>>,
    timeout_ms: Option<u64>,
) -> GameRouteAnalysisReport {
    let started = Instant::now();
    let effective_timeout = timeout_ms.unwrap_or(ROUTE_PROBE_TIMEOUT_MS).clamp(400, 2500);

    let direct_pool = match direct_targets {
        Some(list) if !list.is_empty() => list,
        _ => default_regional_direct_targets(),
    };

    let mut direct_handles = Vec::with_capacity(direct_pool.len());
    for target in direct_pool {
        direct_handles.push(tokio::spawn(async move {
            probe_endpoint_rapid(target, true, ROUTE_PROBE_SAMPLES, effective_timeout).await
        }));
    }

    let mut node_handles = Vec::with_capacity(candidate_nodes.len());
    for node in candidate_nodes.into_iter().take(8) {
        node_handles.push(tokio::spawn(async move {
            probe_endpoint_rapid(node, false, ROUTE_PROBE_SAMPLES, effective_timeout).await
        }));
    }

    let mut direct_results = Vec::new();
    for h in direct_handles {
        if let Ok(res) = h.await {
            direct_results.push(res);
        }
    }
    direct_results.sort_by(|a, b| {
        a.composite_score
            .partial_cmp(&b.composite_score)
            .unwrap_or(std::cmp::Ordering::Equal)
    });

    let direct_baseline = direct_results
        .first()
        .cloned()
        .unwrap_or_else(|| GameRouteProbeResult {
            id: "direct_fallback".to_string(),
            label: "اتصال مستقیم".to_string(),
            host: "dynamodb.eu-central-1.amazonaws.com".to_string(),
            port: 443,
            region_code: "DE".to_string(),
            protocol: "direct".to_string(),
            is_direct: true,
            is_warp: false,
            reachable: false,
            avg_ping_ms: effective_timeout as f64,
            min_ping_ms: effective_timeout as f64,
            jitter_ms: 0.0,
            packet_loss_pct: 100.0,
            composite_score: 999_999.0,
            samples_ms: vec![],
        });

    let mut node_results = Vec::new();
    for h in node_handles {
        if let Ok(res) = h.await {
            node_results.push(res);
        }
    }
    node_results.sort_by(|a, b| {
        a.composite_score
            .partial_cmp(&b.composite_score)
            .unwrap_or(std::cmp::Ordering::Equal)
    });

    let best_route = node_results
        .iter()
        .find(|r| r.reachable)
        .cloned()
        .or_else(|| node_results.first().cloned());

    let (ping_delta_ms, jitter_delta_ms, loss_delta_pct) = match &best_route {
        Some(best) => (
            ((best.avg_ping_ms - direct_baseline.avg_ping_ms) * 10.0).round() / 10.0,
            ((best.jitter_ms - direct_baseline.jitter_ms) * 10.0).round() / 10.0,
            ((best.packet_loss_pct - direct_baseline.packet_loss_pct) * 10.0).round() / 10.0,
        ),
        None => (0.0, 0.0, 0.0),
    };

    let mut routes = Vec::with_capacity(node_results.len() + direct_results.len());
    routes.extend(node_results);
    routes.extend(direct_results);

    GameRouteAnalysisReport {
        game_id,
        duration_ms: started.elapsed().as_millis() as u64,
        direct_baseline,
        best_route,
        ping_delta_ms,
        jitter_delta_ms,
        loss_delta_pct,
        routes,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn route_composite_score_matches_exact_formula() {
        // avg_ping + (jitter * 2.0) + (loss_pct * 20.0)
        assert_eq!(compute_route_composite_score(62.0, 3.5, 0.0), 69.0);
        assert_eq!(compute_route_composite_score(55.0, 12.0, 2.5), 129.0);
        assert!(
            compute_route_composite_score(62.0, 3.5, 0.0)
                < compute_route_composite_score(55.0, 12.0, 2.5)
        );
    }

    #[test]
    fn calculates_mean_absolute_jitter_across_samples() {
        assert_eq!(calculate_jitter_ms(&[60.0, 64.0, 62.0, 66.0, 62.0]), 3.5);
        assert_eq!(calculate_jitter_ms(&[50.0]), 0.0);
        assert_eq!(calculate_jitter_ms(&[]), 0.0);
    }
}
