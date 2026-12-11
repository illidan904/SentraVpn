//! SentraVPN Native Rust Core Library (`sentra-core`)
//!
//! Houses high-performance, zero-GUI-dependency networking and security primitives:
//! - [`isp`]: 20 Iranian ISP ASN intelligence profiles, adaptive fallback, and sing-box DPI tuning.
//! - [`config_gen`]: Native `sing-box` 1.14+ JSON profile generator (TUN/mixed, Iranian bypass,
//!   Firefox local bridge outbound, Gaming Mode hybrid split-tunneling & WireGuard).
//! - [`fastpath`]: Hardware-accelerated BLAKE3 checksums, ChaCha20-Poly1305 AEAD framing, and
//!   x86_64 AVX2/SSE2 + aarch64 NEON SIMD XOR obfuscation with safe portable scalar fallback.

pub mod config_gen;
pub mod fastpath;
pub mod isp;
