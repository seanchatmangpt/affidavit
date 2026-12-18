//! `affidavit-transport-gate` — Hardened quarantined `0.20.3` public-edge boundary.
//!
//! Enforces `OpenSSL >= 3.5.6` LTS (or `4.0`/`4.1`, rejecting `LibreSSL`,
//! `BoringSSL`, `wolfSSL`, pre-releases, and branch `3.6`), strict `YYYY-MM-DD`
//! calendar parsing + full `P-256` alias block on/after `2027-03-15`, and positive
//! internal cipher allowlist isolation (`0xEB0A`).

#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![allow(clippy::manual_is_multiple_of)] // MSRV 1.88 compatibility

use affidavit_ring0::RefusalCode;

/// Cutover date after which `ECDSA P-256` CA roots are rejected on the public edge.
pub const P256_CA_CUTOFF: &str = "2027-03-15";

/// Check an OpenSSL version tuple `(major, minor, patch)` against `0.20.3` rules (`0xEB0A`).
pub fn check_openssl_version(major: u32, minor: u32, patch: u32) -> Result<(), RefusalCode> {
    if major == 3 && minor == 5 && patch >= 6 {
        return Ok(());
    }
    if major == 4 && (minor == 0 || minor == 1) {
        return Ok(());
    }
    Err(RefusalCode::EB0AEdgeTransportViolation)
}

/// Parse and validate an `openssl version` output string (rejects `LibreSSL`, pre-releases, `3.6`).
pub fn check_openssl_version_str(text: &str) -> Result<(u32, u32, u32), RefusalCode> {
    let trimmed = text.trim();
    if !trimmed.starts_with("OpenSSL ") {
        return Err(RefusalCode::EB0AEdgeTransportViolation);
    }
    let ver_tok = trimmed
        .split_whitespace()
        .nth(1)
        .ok_or(RefusalCode::EB0AEdgeTransportViolation)?;
    if ver_tok.contains('-') {
        return Err(RefusalCode::EB0AEdgeTransportViolation);
    }
    let mut parts = ver_tok.split('.');
    let maj: u32 = parts
        .next()
        .and_then(|s| s.parse().ok())
        .ok_or(RefusalCode::EB0AEdgeTransportViolation)?;
    let min: u32 = parts
        .next()
        .and_then(|s| s.parse().ok())
        .ok_or(RefusalCode::EB0AEdgeTransportViolation)?;
    let pat: u32 = parts
        .next()
        .and_then(|s| s.parse().ok())
        .ok_or(RefusalCode::EB0AEdgeTransportViolation)?;
    if parts.next().is_some() {
        return Err(RefusalCode::EB0AEdgeTransportViolation);
    }
    check_openssl_version(maj, min, pat)?;
    Ok((maj, min, pat))
}

fn parse_iso_date(s: &str) -> Result<(u32, u32, u32), RefusalCode> {
    let b = s.as_bytes();
    if b.len() != 10 || b.get(4) != Some(&b'-') || b.get(7) != Some(&b'-') {
        return Err(RefusalCode::E88BInvalidTimestamp);
    }
    let y: u32 = s.get(0..4).and_then(|x| x.parse().ok()).ok_or(RefusalCode::E88BInvalidTimestamp)?;
    let m: u32 = s.get(5..7).and_then(|x| x.parse().ok()).ok_or(RefusalCode::E88BInvalidTimestamp)?;
    let d: u32 = s.get(8..10).and_then(|x| x.parse().ok()).ok_or(RefusalCode::E88BInvalidTimestamp)?;
    if !(2020..=2100).contains(&y) || !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return Err(RefusalCode::E88BInvalidTimestamp);
    }
    let max_d = match m {
        2 => {
            let leap = (y % 4 == 0 && y % 100 != 0) || (y % 400 == 0);
            if leap { 29 } else { 28 }
        }
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    };
    if d > max_d {
        return Err(RefusalCode::E88BInvalidTimestamp);
    }
    Ok((y, m, d))
}

fn is_p256_alias(alg: &str) -> bool {
    let norm: String = alg
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '.')
        .map(|c| c.to_ascii_lowercase())
        .collect();
    matches!(
        norm.as_str(),
        "ecdsap256"
            | "p256"
            | "prime256v1"
            | "secp256r1"
            | "es256"
            | "nistp256"
            | "ecdsawithsha256"
            | "1.2.840.10045.3.1.7"
            | "urnoid1.2.840.10045.3.1.7"
    )
}

/// Reject `ECDSA P-256` (and aliases) CA chains on/after `2027-03-15` (`0xEB0A`).
pub fn check_edge_ca_root(date_iso: &str, ca_key_alg: &str) -> Result<(), RefusalCode> {
    let parsed = parse_iso_date(date_iso)?;
    if ca_key_alg.trim().is_empty() {
        return Err(RefusalCode::EB0AEdgeTransportViolation);
    }
    let cutoff = parse_iso_date(P256_CA_CUTOFF)?;
    if parsed >= cutoff && is_p256_alias(ca_key_alg) {
        return Err(RefusalCode::EB0AEdgeTransportViolation);
    }
    Ok(())
}

/// Enforce outer `0.20.3` edge TLS termination and positive internal cipher allowlist (`0xEB0A`).
pub fn check_edge_isolation(
    outer_tls_terminated: bool,
    cipher_entering_internal: &str,
) -> Result<(), RefusalCode> {
    if !outer_tls_terminated {
        return Err(RefusalCode::EB0AEdgeTransportViolation);
    }
    match cipher_entering_internal.trim() {
        "AES-256-GCM" | "AES-256-GMAC" => Ok(()),
        _ => Err(RefusalCode::EB0AEdgeTransportViolation),
    }
}
