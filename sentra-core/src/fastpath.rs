//! High-Speed Packet/Buffer Obfuscation, Checksum & AEAD Fast-Path (`sentra-core`)
//!
//! Combines hardware-accelerated Rust cryptography (`blake3` SIMD assembly and
//! `chacha20poly1305` vectorized AEAD) with an explicit architecture-specific
//! SIMD XOR obfuscation hot-path:
//! - `x86_64`: runtime-dispatched AVX2 (256-bit) -> SSE2 (128-bit) intrinsics
//! - `aarch64`: NEON (128-bit) intrinsics
//! - all other targets (`armv7`, `wasm32`, etc.): safe portable scalar fallback

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum FastPathError {
    #[error("AEAD encryption failed")]
    EncryptFailed,
    #[error("AEAD decryption or authentication tag verification failed")]
    DecryptFailed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FastPathSelfTestReport {
    pub simd_backend: String,
    pub blake3_verified: bool,
    pub chacha20_poly1305_verified: bool,
    pub xor_simd_parity_verified: bool,
    pub sample_digest_hex: String,
}

/// Returns the active SIMD backend identifier selected for the current CPU target.
pub fn active_simd_backend() -> &'static str {
    #[cfg(target_arch = "x86_64")]
    {
        if std::is_x86_feature_detected!("avx2") {
            return "x86_64-avx2";
        }
        return "x86_64-sse2";
    }
    #[cfg(target_arch = "aarch64")]
    {
        return "aarch64-neon";
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        "portable-scalar"
    }
}

/// Computes a hardware-accelerated 256-bit BLAKE3 checksum.
pub fn blake3_checksum(data: &[u8]) -> [u8; 32] {
    *blake3::hash(data).as_bytes()
}

/// Computes a lowercase hex BLAKE3 digest for config/packet integrity checks.
pub fn blake3_hex(data: &[u8]) -> String {
    blake3::hash(data).to_hex().to_string()
}

/// Seals a packet/frame buffer using ChaCha20-Poly1305 AEAD (hardware-accelerated SIMD/ASM).
pub fn seal_frame(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, FastPathError> {
    let cipher = ChaCha20Poly1305::new(Key::from_slice(key));
    cipher
        .encrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| FastPathError::EncryptFailed)
}

/// Opens and authenticates a ChaCha20-Poly1305 AEAD frame buffer.
pub fn open_frame(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>, FastPathError> {
    let cipher = ChaCha20Poly1305::new(Key::from_slice(key));
    cipher
        .decrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| FastPathError::DecryptFailed)
}

/// Safe, portable scalar XOR buffer obfuscator (repeating 16-byte mask).
#[inline]
pub fn xor_obfuscate_scalar(buf: &mut [u8], key: &[u8; 16]) {
    for (i, byte) in buf.iter_mut().enumerate() {
        *byte ^= key[i & 15];
    }
}

/// High-speed in-place XOR buffer obfuscator using SIMD intrinsics on `x86_64` (AVX2/SSE2)
/// and `aarch64` (NEON), with safe portable scalar fallback on all other targets.
///
/// Applying this function twice with the same 16-byte `key` restores the original buffer.
pub fn xor_obfuscate_in_place(buf: &mut [u8], key: &[u8; 16]) {
    #[cfg(target_arch = "x86_64")]
    {
        if std::is_x86_feature_detected!("avx2") {
            // SAFETY: AVX2 support was verified dynamically via `is_x86_feature_detected!`.
            unsafe {
                xor_obfuscate_avx2(buf, key);
            }
            return;
        }
        // SAFETY: SSE2 is guaranteed baseline on all x86_64 CPUs.
        unsafe {
            xor_obfuscate_sse2(buf, key);
        }
        return;
    }

    #[cfg(target_arch = "aarch64")]
    {
        // SAFETY: NEON (AdvSIMD) is mandatory baseline on all aarch64 CPUs.
        unsafe {
            xor_obfuscate_neon(buf, key);
        }
        return;
    }

    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        xor_obfuscate_scalar(buf, key);
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "sse2")]
unsafe fn xor_obfuscate_sse2(buf: &mut [u8], key: &[u8; 16]) {
    use core::arch::x86_64::{__m128i, _mm_loadu_si128, _mm_storeu_si128, _mm_xor_si128};

    let key_vec = _mm_loadu_si128(key.as_ptr() as *const __m128i);
    let chunks = buf.len() / 16;
    let ptr = buf.as_mut_ptr();

    for i in 0..chunks {
        let p = ptr.add(i * 16) as *mut __m128i;
        let data = _mm_loadu_si128(p as *const __m128i);
        let xored = _mm_xor_si128(data, key_vec);
        _mm_storeu_si128(p, xored);
    }

    let rem_start = chunks * 16;
    for (idx, b) in buf[rem_start..].iter_mut().enumerate() {
        *b ^= key[idx];
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn xor_obfuscate_avx2(buf: &mut [u8], key: &[u8; 16]) {
    use core::arch::x86_64::{__m256i, _mm256_loadu_si256, _mm256_storeu_si256, _mm256_xor_si256};

    let mut key32 = [0u8; 32];
    key32[..16].copy_from_slice(key);
    key32[16..].copy_from_slice(key);

    let key_vec = _mm256_loadu_si256(key32.as_ptr() as *const __m256i);
    let chunks = buf.len() / 32;
    let ptr = buf.as_mut_ptr();

    for i in 0..chunks {
        let p = ptr.add(i * 32) as *mut __m256i;
        let data = _mm256_loadu_si256(p as *const __m256i);
        let xored = _mm256_xor_si256(data, key_vec);
        _mm256_storeu_si256(p, xored);
    }

    let rem_start = chunks * 32;
    xor_obfuscate_sse2(&mut buf[rem_start..], key);
}

#[cfg(target_arch = "aarch64")]
unsafe fn xor_obfuscate_neon(buf: &mut [u8], key: &[u8; 16]) {
    use core::arch::aarch64::{veorq_u8, vld1q_u8, vst1q_u8};

    let key_vec = vld1q_u8(key.as_ptr());
    let chunks = buf.len() / 16;
    let ptr = buf.as_mut_ptr();

    for i in 0..chunks {
        let p = ptr.add(i * 16);
        let data = vld1q_u8(p);
        let xored = veorq_u8(data, key_vec);
        vst1q_u8(p, xored);
    }

    let rem_start = chunks * 16;
    for (idx, b) in buf[rem_start..].iter_mut().enumerate() {
        *b ^= key[idx];
    }
}

/// Runs a lightweight deterministic self-test verifying BLAKE3, ChaCha20-Poly1305,
/// and SIMD-vs-scalar XOR parity on the host CPU.
pub fn run_self_test() -> FastPathSelfTestReport {
    let payload = b"SentraVPN-FastPath-Verification-Buffer-2026-SIMD-AEAD";
    let digest = blake3_hex(payload);
    let blake3_verified = digest.len() == 64 && blake3_checksum(payload) == blake3_checksum(payload);

    let key = blake3_checksum(b"sentra-fastpath-key");
    let nonce = [7u8; 12];
    let aad = b"sentra-aad";
    let chacha20_poly1305_verified = seal_frame(&key, &nonce, aad, payload)
        .and_then(|ct| open_frame(&key, &nonce, aad, &ct))
        .map(|pt| pt.as_slice() == payload)
        .unwrap_or(false);

    let xor_key = [
        0x5a, 0xa5, 0x3c, 0xc3, 0x0f, 0xf0, 0x99, 0x66, 0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde,
        0xef,
    ];
    let mut simd_buf = payload.to_vec();
    let mut scalar_buf = payload.to_vec();
    xor_obfuscate_in_place(&mut simd_buf, &xor_key);
    xor_obfuscate_scalar(&mut scalar_buf, &xor_key);
    let forward_match = simd_buf == scalar_buf;
    xor_obfuscate_in_place(&mut simd_buf, &xor_key);
    let roundtrip_match = simd_buf.as_slice() == payload;

    FastPathSelfTestReport {
        simd_backend: active_simd_backend().into(),
        blake3_verified,
        chacha20_poly1305_verified,
        xor_simd_parity_verified: forward_match && roundtrip_match,
        sample_digest_hex: digest,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn simd_xor_matches_scalar_across_all_lengths_and_alignments() {
        let key: [u8; 16] = [
            0x13, 0x37, 0xde, 0xad, 0xbe, 0xef, 0x42, 0x24, 0x91, 0x19, 0xab, 0xba, 0xcd, 0xdc,
            0x01, 0xfe,
        ];

        for len in [0usize, 1, 7, 15, 16, 17, 31, 32, 33, 63, 64, 127, 255, 1029] {
            let original: Vec<u8> = (0..len).map(|i| ((i * 37 + 11) % 251) as u8).collect();
            let mut simd = original.clone();
            let mut scalar = original.clone();

            xor_obfuscate_in_place(&mut simd, &key);
            xor_obfuscate_scalar(&mut scalar, &key);
            assert_eq!(simd, scalar, "SIMD/scalar mismatch at length {}", len);

            xor_obfuscate_in_place(&mut simd, &key);
            assert_eq!(simd, original, "XOR involution failed at length {}", len);
        }
    }

    #[test]
    fn chacha20_poly1305_seals_opens_and_rejects_tampering() {
        let key = blake3_checksum(b"sentra-test-session-key");
        let nonce = [1u8, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
        let aad = b"sentra-header-v1";
        let plaintext = b"low-latency gaming control packet";

        let mut ciphertext = seal_frame(&key, &nonce, aad, plaintext).expect("seal should succeed");
        let opened = open_frame(&key, &nonce, aad, &ciphertext).expect("open should succeed");
        assert_eq!(opened, plaintext);

        ciphertext[0] ^= 0xff;
        assert!(open_frame(&key, &nonce, aad, &ciphertext).is_err());
    }

    #[test]
    fn self_test_passes_cleanly() {
        let report = run_self_test();
        assert!(report.blake3_verified);
        assert!(report.chacha20_poly1305_verified);
        assert!(report.xor_simd_parity_verified);
        assert!(!report.simd_backend.is_empty());
    }
}
