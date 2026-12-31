//! Automatic 4-Tier Gaming Anti-Outage Fallback Ladder & QUIC/UDP Stale-Session Watchdog.
//!
//! Deterministic, non-looping fallback ladder:
//! - Tier 1: `SmartDnsZeroPing`  (0ms added latency anti-sanction DNS when eligible)
//! - Tier 2: `WarpWireguard`     (Local-scanned Cloudflare WARP WireGuard + discovered MTU)
//! - Tier 3: `ResilientUdp`      (Low-jitter Hysteria2 / TUIC v5 from regional `udp-pool`)
//! - Tier 4: `TcpRealityRescue`  (Nearest low-latency VLESS Reality TCP rescue outbound)
//!
//! Anti-thrashing guarantees:
//! - Tracks soft-restart timestamps within a 45-second escalation window.
//! - Applies exponential backoff cooldown between escalations so unstable ISPs never ping-pong.
//! - Respects optional manual `locked_tier` chosen by the user.

use serde::{Deserialize, Serialize};
use std::time::{SystemTime, UNIX_EPOCH};

pub const STALE_UDP_PROBE_INTERVAL_SECS: u64 = 8;
pub const STALE_UDP_FAILURE_THRESHOLD: u8 = 2;
pub const ESCALATION_WINDOW_SECS: u64 = 45;
pub const BASE_COOLDOWN_SECS: u64 = 15;
pub const MAX_COOLDOWN_SECS: u64 = 120;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GamingFallbackTier {
    SmartDnsZeroPing,
    WarpWireguard,
    ResilientUdp,
    TcpRealityRescue,
}

impl GamingFallbackTier {
    pub fn next_fallback(self) -> Option<Self> {
        match self {
            Self::SmartDnsZeroPing => Some(Self::WarpWireguard),
            Self::WarpWireguard => Some(Self::ResilientUdp),
            Self::ResilientUdp => Some(Self::TcpRealityRescue),
            Self::TcpRealityRescue => None,
        }
    }

    pub fn display_fa(self) -> &'static str {
        match self {
            Self::SmartDnsZeroPing => "Smart DNS (۰ پینگ)",
            Self::WarpWireguard => "WARP WireGuard",
            Self::ResilientUdp => "Hysteria2 / TUIC",
            Self::TcpRealityRescue => "VLESS Reality (TCP پایدار)",
        }
    }

    pub fn from_mode_label(mode_label: &str) -> Self {
        let lower = mode_label.trim().to_ascii_lowercase();
        if lower.contains("dns") || lower.contains("auth_only") {
            Self::SmartDnsZeroPing
        } else if lower.contains("hysteria") || lower.contains("tuic") || lower.contains("resilient_udp")
        {
            Self::ResilientUdp
        } else if lower.contains("reality") || lower.contains("tcp_rescue") {
            Self::TcpRealityRescue
        } else {
            Self::WarpWireguard
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GamingFallbackTransitionEvent {
    pub from_tier: GamingFallbackTier,
    pub to_tier: GamingFallbackTier,
    pub reason: String,
    pub latency_ms: Option<u32>,
    pub timestamp_ms: u64,
    pub message_fa: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GamingFallbackSnapshot {
    pub active_tier: GamingFallbackTier,
    pub locked_tier: Option<GamingFallbackTier>,
    pub escalation_count: u32,
    pub cooldown_until_secs: u64,
    pub last_transition: Option<GamingFallbackTransitionEvent>,
}

#[derive(Debug, Clone)]
pub struct GamingFallbackLadder {
    pub active_tier: GamingFallbackTier,
    pub locked_tier: Option<GamingFallbackTier>,
    pub escalation_count: u32,
    pub last_escalation_secs: Option<u64>,
    pub cooldown_until_secs: u64,
    pub last_transition: Option<GamingFallbackTransitionEvent>,
}

impl Default for GamingFallbackLadder {
    fn default() -> Self {
        Self::new(GamingFallbackTier::WarpWireguard)
    }
}

impl GamingFallbackLadder {
    pub fn new(initial_tier: GamingFallbackTier) -> Self {
        Self {
            active_tier: initial_tier,
            locked_tier: None,
            escalation_count: 0,
            last_escalation_secs: None,
            cooldown_until_secs: 0,
            last_transition: None,
        }
    }

    pub fn set_active_tier(&mut self, tier: GamingFallbackTier) {
        self.active_tier = self.locked_tier.unwrap_or(tier);
    }

    pub fn set_locked_tier(&mut self, tier: Option<GamingFallbackTier>) {
        self.locked_tier = tier;
        if let Some(locked) = tier {
            self.active_tier = locked;
        }
    }

    pub fn reset_for_session(&mut self, start_tier: GamingFallbackTier) {
        self.active_tier = self.locked_tier.unwrap_or(start_tier);
        self.escalation_count = 0;
        self.last_escalation_secs = None;
        self.cooldown_until_secs = 0;
    }

    /// Computes exponential backoff cooldown in seconds for the given escalation step:
    /// 15s -> 30s -> 60s -> 120s (capped).
    pub fn compute_cooldown_secs(escalation_step: u32) -> u64 {
        let shift = escalation_step.min(3);
        BASE_COOLDOWN_SECS
            .saturating_mul(1u64 << shift)
            .min(MAX_COOLDOWN_SECS)
    }

    /// Attempts to escalate one rung down the deterministic fallback ladder.
    /// Returns `None` if:
    /// - A manual `locked_tier` is active
    /// - Already at Tier 4 (`TcpRealityRescue`)
    /// - Anti-thrashing cooldown has not yet elapsed (`now_secs < cooldown_until_secs`)
    pub fn try_escalate(
        &mut self,
        now_secs: u64,
        reason: &str,
        latency_ms: Option<u32>,
    ) -> Option<GamingFallbackTransitionEvent> {
        if self.locked_tier.is_some() {
            return None;
        }
        if now_secs < self.cooldown_until_secs {
            return None;
        }
        let next_tier = self.active_tier.next_fallback()?;
        let from_tier = self.active_tier;

        let cooldown_secs = Self::compute_cooldown_secs(self.escalation_count);
        self.active_tier = next_tier;
        self.escalation_count = self.escalation_count.saturating_add(1);
        self.last_escalation_secs = Some(now_secs);
        self.cooldown_until_secs = now_secs.saturating_add(cooldown_secs);

        let message_fa = format!(
            "اختلال UDP شناسایی شد ← انتقال خودکار به مسیر پایدار {}",
            next_tier.display_fa()
        );
        let event = GamingFallbackTransitionEvent {
            from_tier,
            to_tier: next_tier,
            reason: reason.to_string(),
            latency_ms,
            timestamp_ms: now_secs.saturating_mul(1000),
            message_fa,
        };
        self.last_transition = Some(event.clone());
        Some(event)
    }

    pub fn snapshot(&self) -> GamingFallbackSnapshot {
        GamingFallbackSnapshot {
            active_tier: self.active_tier,
            locked_tier: self.locked_tier,
            escalation_count: self.escalation_count,
            cooldown_until_secs: self.cooldown_until_secs,
            last_transition: self.last_transition.clone(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StaleUdpWatchdogAction {
    Healthy,
    WarningFirstMiss { misses: u8 },
    SoftRestartSession { tier: GamingFallbackTier },
    EscalateTier(GamingFallbackTransitionEvent),
    HoldAtMaxTier { tier: GamingFallbackTier },
}

#[derive(Debug, Clone, Default)]
pub struct StaleUdpWatchdogTracker {
    pub consecutive_misses: u8,
    pub last_soft_restart_secs: Option<u64>,
    pub last_soft_restart_tier: Option<GamingFallbackTier>,
}

impl StaleUdpWatchdogTracker {
    pub fn reset(&mut self) {
        self.consecutive_misses = 0;
        self.last_soft_restart_secs = None;
        self.last_soft_restart_tier = None;
    }

    /// Evaluates a single 8-second probe outcome against the gaming fallback ladder:
    /// - Healthy probe resets consecutive miss streak.
    /// - 1st miss -> `WarningFirstMiss`
    /// - 2nd consecutive miss:
    ///   1. If this tier has NOT had a soft-restart within the last 45s, perform `SoftRestartSession`
    ///      to flush stale QUIC/UDP sockets immediately.
    ///   2. If this tier ALREADY failed again within 45s of its soft-restart, escalate one rung down
    ///      `GamingFallbackLadder` (up to Tier 4 TCP Reality rescue).
    pub fn record_probe(
        &mut self,
        probe_ok: bool,
        now_secs: u64,
        ladder: &mut GamingFallbackLadder,
        latency_ms: Option<u32>,
    ) -> StaleUdpWatchdogAction {
        if probe_ok {
            self.consecutive_misses = 0;
            return StaleUdpWatchdogAction::Healthy;
        }

        self.consecutive_misses = self.consecutive_misses.saturating_add(1);
        if self.consecutive_misses < STALE_UDP_FAILURE_THRESHOLD {
            return StaleUdpWatchdogAction::WarningFirstMiss {
                misses: self.consecutive_misses,
            };
        }

        // Threshold reached (2 consecutive failed probes)
        self.consecutive_misses = 0;
        let current_tier = ladder.active_tier;

        let failed_again_within_window = self.last_soft_restart_tier == Some(current_tier)
            && self
                .last_soft_restart_secs
                .is_some_and(|ts| now_secs.saturating_sub(ts) <= ESCALATION_WINDOW_SECS);

        if failed_again_within_window {
            if let Some(event) = ladder.try_escalate(
                now_secs,
                "stale_udp_repeated_failure_within_45s",
                latency_ms,
            ) {
                self.last_soft_restart_secs = None;
                self.last_soft_restart_tier = None;
                return StaleUdpWatchdogAction::EscalateTier(event);
            }
            return StaleUdpWatchdogAction::HoldAtMaxTier { tier: current_tier };
        }

        self.last_soft_restart_secs = Some(now_secs);
        self.last_soft_restart_tier = Some(current_tier);
        StaleUdpWatchdogAction::SoftRestartSession { tier: current_tier }
    }
}

pub fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn is_udp_gaming_mode(mode_label: &str) -> bool {
    let lower = mode_label.trim().to_ascii_lowercase();
    lower.contains("gaming_wireguard")
        || lower.contains("wireguard")
        || lower.contains("hysteria")
        || lower.contains("tuic")
        || lower.contains("warp")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escalates_deterministically_from_tier2_to_tier3_to_tier4_without_looping() {
        let mut ladder = GamingFallbackLadder::new(GamingFallbackTier::WarpWireguard);

        let ev1 = ladder
            .try_escalate(100, "udp_throttled", Some(240))
            .expect("Tier 2 -> Tier 3");
        assert_eq!(ev1.from_tier, GamingFallbackTier::WarpWireguard);
        assert_eq!(ev1.to_tier, GamingFallbackTier::ResilientUdp);
        assert!(ev1.message_fa.contains("Hysteria2"));

        // Immediate retry inside 15s cooldown must be blocked (anti-thrashing)
        assert!(ladder.try_escalate(110, "udp_throttled", None).is_none());

        // After 15s cooldown elapsed -> Tier 3 -> Tier 4
        let ev2 = ladder
            .try_escalate(116, "hysteria_blocked", Some(310))
            .expect("Tier 3 -> Tier 4");
        assert_eq!(ev2.from_tier, GamingFallbackTier::ResilientUdp);
        assert_eq!(ev2.to_tier, GamingFallbackTier::TcpRealityRescue);

        // Tier 4 is terminal — must never loop back to Tier 1/2
        assert!(ladder.try_escalate(500, "still_degraded", None).is_none());
        assert_eq!(ladder.active_tier, GamingFallbackTier::TcpRealityRescue);
    }

    #[test]
    fn manual_tier_lock_prevents_automatic_escalation() {
        let mut ladder = GamingFallbackLadder::new(GamingFallbackTier::WarpWireguard);
        ladder.set_locked_tier(Some(GamingFallbackTier::WarpWireguard));

        assert!(ladder.try_escalate(100, "udp_loss", None).is_none());
        assert_eq!(ladder.active_tier, GamingFallbackTier::WarpWireguard);

        ladder.set_locked_tier(None);
        let ev = ladder
            .try_escalate(100, "udp_loss", None)
            .expect("unlock permits escalation");
        assert_eq!(ev.to_tier, GamingFallbackTier::ResilientUdp);
    }

    #[test]
    fn stale_udp_watchdog_soft_restarts_on_two_misses_then_escalates_within_45s() {
        let mut ladder = GamingFallbackLadder::new(GamingFallbackTier::WarpWireguard);
        let mut watchdog = StaleUdpWatchdogTracker::default();

        // 1st miss -> warning only
        assert_eq!(
            watchdog.record_probe(false, 100, &mut ladder, None),
            StaleUdpWatchdogAction::WarningFirstMiss { misses: 1 }
        );
        // 2nd consecutive miss -> soft-restart current tier (flushes stale QUIC/UDP sockets)
        assert_eq!(
            watchdog.record_probe(false, 108, &mut ladder, None),
            StaleUdpWatchdogAction::SoftRestartSession {
                tier: GamingFallbackTier::WarpWireguard
            }
        );

        // Fails 2 more times within 45s window (at t=124, t=132) -> escalates Tier 2 -> Tier 3
        assert_eq!(
            watchdog.record_probe(false, 124, &mut ladder, None),
            StaleUdpWatchdogAction::WarningFirstMiss { misses: 1 }
        );
        match watchdog.record_probe(false, 132, &mut ladder, Some(180)) {
            StaleUdpWatchdogAction::EscalateTier(ev) => {
                assert_eq!(ev.from_tier, GamingFallbackTier::WarpWireguard);
                assert_eq!(ev.to_tier, GamingFallbackTier::ResilientUdp);
                assert_eq!(ev.latency_ms, Some(180));
            }
            other => panic!("expected EscalateTier, got {:?}", other),
        }
    }

    #[test]
    fn single_miss_followed_by_healthy_probe_resets_watchdog() {
        let mut ladder = GamingFallbackLadder::new(GamingFallbackTier::ResilientUdp);
        let mut watchdog = StaleUdpWatchdogTracker::default();

        assert_eq!(
            watchdog.record_probe(false, 200, &mut ladder, None),
            StaleUdpWatchdogAction::WarningFirstMiss { misses: 1 }
        );
        assert_eq!(
            watchdog.record_probe(true, 208, &mut ladder, Some(42)),
            StaleUdpWatchdogAction::Healthy
        );
        assert_eq!(watchdog.consecutive_misses, 0);
    }
}
