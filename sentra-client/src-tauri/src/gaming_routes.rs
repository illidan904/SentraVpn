use crate::dns_racer::{calculate_mean_jitter_ms, compute_rtt_stats};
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

fn direct_target(id: &str, label: &str, host: &str, region_code: &str) -> GameRouteCandidate {
    GameRouteCandidate {
        id: id.to_string(),
        label: label.to_string(),
        host: host.to_string(),
        port: 443,
        region_code: region_code.to_string(),
        protocol: "direct".to_string(),
        is_warp: false,
    }
}

/// Default regional game server targets used when measuring Direct baseline.
pub fn default_regional_direct_targets() -> Vec<GameRouteCandidate> {
    vec![
        direct_target("direct_de", "مستقیم — فرانکفورت (EU Central)", "dynamodb.eu-central-1.amazonaws.com", "DE"),
        direct_target("direct_ae", "مستقیم — دبی / بحرین (ME)", "dynamodb.me-central-1.amazonaws.com", "AE"),
        direct_target("direct_se", "مستقیم — استکهلم (EU North)", "dynamodb.eu-north-1.amazonaws.com", "SE"),
        direct_target("direct_tr", "مستقیم — استانبول (TR)", "dynamodb.me-south-1.amazonaws.com", "TR"),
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

#[cfg(test)]
fn calculate_jitter_ms(samples: &[f64]) -> f64 {
    calculate_mean_jitter_ms(samples)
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

    let (reachable, avg_ping_ms, jitter_ms, packet_loss_pct) =
        compute_rtt_stats(&samples, count, failures, timeout_ms);
    let min_ping_ms = samples
        .iter()
        .copied()
        .reduce(f64::min)
        .unwrap_or(timeout_ms as f64);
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

    let (direct_results, node_results) = tokio::join!(
        run_route_probe_batch(direct_pool, true, effective_timeout),
        run_route_probe_batch(candidate_nodes.into_iter().take(8).collect(), false, effective_timeout),
    );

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

async fn run_route_probe_batch(
    candidates: Vec<GameRouteCandidate>,
    is_direct: bool,
    timeout_ms: u64,
) -> Vec<GameRouteProbeResult> {
    let mut handles = Vec::with_capacity(candidates.len());
    for candidate in candidates {
        handles.push(tokio::spawn(async move {
            probe_endpoint_rapid(candidate, is_direct, ROUTE_PROBE_SAMPLES, timeout_ms).await
        }));
    }
    let mut results = Vec::with_capacity(handles.len());
    for h in handles {
        if let Ok(res) = h.await {
            results.push(res);
        }
    }
    results.sort_by(|a, b| {
        a.composite_score
            .partial_cmp(&b.composite_score)
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    results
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
