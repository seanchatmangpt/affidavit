//! `affidavit-transport-gate` — Quarantined `0.20.3` public-edge boundary.
//!
//! Enforces `OpenSSL >= 3.5.6` LTS (or `4.0`/`4.1`, strictly rejecting branch `3.6`),
//! blocks `ECDSA P-256` CA roots on or after `2027-03-15`, and prevents outer edge
//! ciphers from entering internal `AoQ1 v4` / Arrow Blackboard envelopes (`0xEB0A`).

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use affidavit_ring0::RefusalCode;

/// Cutover date after which `ECDSA P-256` CA roots are rejected on the public edge.
pub const P256_CA_CUTOFF: &str = "2027-03-15";

/// Check an OpenSSL version tuple `(major, minor, patch)` against `0.20.3` rules (`0xEB0A`).
pub fn check_openssl_version(major: u32, minor: u32, patch: u32) -> Result<(), RefusalCode> {
    if major == 3 && minor == 6 {
        return Err(RefusalCode::EB0AEdgeTransportViolation);
    }
    if major == 3 && minor == 5 && patch >= 6 {
        return Ok(());
    }
    if major == 4 && (minor == 0 || minor == 1) {
        return Ok(());
    }
    Err(RefusalCode::EB0AEdgeTransportViolation)
}

/// Reject `ECDSA P-256` CA chains on/after `2027-03-15` (`0xEB0A`).
pub fn check_edge_ca_root(date_yyyymmdd: &str, ca_key_alg: &str) -> Result<(), RefusalCode> {
    if date_yyyymmdd.len() != 10 {
        return Err(RefusalCode::E88BInvalidTimestamp);
    }
    let is_p256 = ca_key_alg.eq_ignore_ascii_case("ECDSA-P256")
        || ca_key_alg.eq_ignore_ascii_case("P-256")
        || ca_key_alg.eq_ignore_ascii_case("prime256v1");
    if date_yyyymmdd >= P256_CA_CUTOFF && is_p256 {
        return Err(RefusalCode::EB0AEdgeTransportViolation);
    }
    Ok(())
}

/// Enforce termination of outer `0.20.3` edge TLS before entering internal envelopes (`0xEB0A`).
pub fn check_edge_isolation(outer_tls_terminated: bool, cipher_entering_internal: &str) -> Result<(), RefusalCode> {
    if !outer_tls_terminated {
        return Err(RefusalCode::EB0AEdgeTransportViolation);
    }
    let lower = cipher_entering_internal.to_ascii_lowercase();
    if lower.contains("x25519") || lower.contains("p256") || lower.contains("p-256") || lower.contains("tls_edge") {
        return Err(RefusalCode::EB0AEdgeTransportViolation);
    }
    Ok(())
}
