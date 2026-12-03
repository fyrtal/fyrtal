//! Post-Quantum TLS crypto providers shared across all Fyrtal binaries.
//!
//! Uses `aws-lc-rs` (assembly-accelerated AVX2/NEON ML-KEM & AES-GCM):
//! - [`pqc_mtls_provider`]: **strict Post-Quantum-only** internal mTLS
//!   (`X25519MLKEM768` + `MLKEM1024` key exchange, zero classical-only fallback,
//!   256-bit TLS 1.3 ciphers only: `AES-256-GCM-SHA384` and `CHACHA20-POLY1305`).
//! - [`pqc_public_provider`]: **Post-Quantum-first** public HTTPS / HTTP/3 QUIC /
//!   Console / outbound TLS (`X25519MLKEM768` and `SECP256R1MLKEM768` preferred,
//!   with classical fallback for older public clients).

use std::sync::Arc;

use rustls::crypto::aws_lc_rs::{self, cipher_suite, kx_group};
use rustls::crypto::CryptoProvider;

/// Strict Post-Quantum-only TLS 1.3 crypto provider for internal mTLS
/// (pod-to-pod mesh and agent-to-control-plane).
///
/// Offers `X25519MLKEM768` (preferred) and `MLKEM1024` with zero classical-only
/// key-exchange fallback and 256-bit TLS 1.3 symmetric ciphers only
/// (`TLS13_AES_256_GCM_SHA384`, `TLS13_CHACHA20_POLY1305_SHA256`).
/// Note: internal certificates still use ECDSA P-384/SHA-384 until `rcgen` and
/// `x509-parser` support FIPS 204 ML-DSA X.509 emission; full CNSA 2.0
/// compliance would additionally require ML-KEM-1024-only KEX and ML-DSA-87 certs.
pub fn pqc_mtls_provider() -> Arc<CryptoProvider> {
    let mut provider = aws_lc_rs::default_provider();
    provider.kx_groups = vec![kx_group::X25519MLKEM768, kx_group::MLKEM1024];
    provider.cipher_suites = vec![
        cipher_suite::TLS13_AES_256_GCM_SHA384,
        cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
    ];
    Arc::new(provider)
}

/// Post-Quantum-first crypto provider for public HTTPS, HTTP/3 QUIC, Console,
/// CLI, and outbound internet connections.
///
/// Modern browsers and Cloudflare negotiate `X25519MLKEM768` automatically,
/// while older clients fall back cleanly to `X25519` / `secp256r1`.
pub fn pqc_public_provider() -> Arc<CryptoProvider> {
    let mut provider = aws_lc_rs::default_provider();
    provider.kx_groups = vec![
        kx_group::X25519MLKEM768,
        kx_group::SECP256R1MLKEM768,
        kx_group::X25519,
        kx_group::SECP256R1,
        kx_group::SECP384R1,
    ];
    provider.cipher_suites = vec![
        cipher_suite::TLS13_AES_256_GCM_SHA384,
        cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
        cipher_suite::TLS13_AES_128_GCM_SHA256,
        cipher_suite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
        cipher_suite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
        cipher_suite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
        cipher_suite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
        cipher_suite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
        cipher_suite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
    ];
    Arc::new(provider)
}

/// Installs [`pqc_public_provider`] as the process-wide `rustls` default (idempotent).
pub fn install_public_default_provider() {
    let _ = CryptoProvider::install_default((*pqc_public_provider()).clone());
}

/// Installs [`pqc_mtls_provider`] as the process-wide `rustls` default (idempotent).
/// Used by `fyrtal-agent` so all agent-to-control-plane HTTP/mTLS connections
/// require Post-Quantum key exchange and 256-bit TLS 1.3 ciphers.
pub fn install_mtls_default_provider() {
    let _ = CryptoProvider::install_default((*pqc_mtls_provider()).clone());
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::NamedGroup;

    #[test]
    fn mtls_provider_is_strictly_post_quantum_and_256_bit() {
        let p = pqc_mtls_provider();
        let groups: Vec<NamedGroup> = p.kx_groups.iter().map(|g| g.name()).collect();
        assert_eq!(groups, vec![NamedGroup::X25519MLKEM768, NamedGroup::MLKEM1024]);
        assert_eq!(p.cipher_suites.len(), 2);
        assert!(p.cipher_suites.iter().all(|c| !format!("{:?}", c.suite()).contains("128")));
    }

    #[test]
    fn public_provider_prefers_post_quantum_with_classical_fallback() {
        let p = pqc_public_provider();
        assert_eq!(p.kx_groups[0].name(), NamedGroup::X25519MLKEM768);
        assert!(p.kx_groups.iter().any(|g| g.name() == NamedGroup::X25519));
    }
}
