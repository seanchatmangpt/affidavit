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

fn parse_strict_ver_triple(ver_tok: &str) -> Result<(u32, u32, u32), RefusalCode> {
    if ver_tok.contains('-') {
        return Err(RefusalCode::EB0AEdgeTransportViolation);
    }
    let mut parts = ver_tok.split('.');
    let parse_digits_u32 = |s: &str| -> Result<u32, RefusalCode> {
        if s.is_empty()
            || !s.bytes().all(|b| b.is_ascii_digit())
            || (s.len() > 1 && s.starts_with('0'))
        {
            return Err(RefusalCode::EB0AEdgeTransportViolation);
        }
        s.parse::<u32>().map_err(|_| RefusalCode::EB0AEdgeTransportViolation)
    };
    let maj = parse_digits_u32(parts.next().ok_or(RefusalCode::EB0AEdgeTransportViolation)?)?;
    let min = parse_digits_u32(parts.next().ok_or(RefusalCode::EB0AEdgeTransportViolation)?)?;
    let pat = parse_digits_u32(parts.next().ok_or(RefusalCode::EB0AEdgeTransportViolation)?)?;
    if parts.next().is_some() {
        return Err(RefusalCode::EB0AEdgeTransportViolation);
    }
    check_openssl_version(maj, min, pat)?;
    Ok((maj, min, pat))
}

/// Parse and validate an `openssl version` output string (rejects newlines, `LibreSSL`,
/// leading zeros, pre-releases, `3.6`, and mismatched `(Library: ...)` versions).
pub fn check_openssl_version_str(text: &str) -> Result<(u32, u32, u32), RefusalCode> {
    let trimmed = text.trim();
    if trimmed.contains('\n') || trimmed.contains('\r') {
        return Err(RefusalCode::EB0AEdgeTransportViolation);
    }
    if !trimmed.starts_with("OpenSSL ") {
        return Err(RefusalCode::EB0AEdgeTransportViolation);
    }
    let ver_tok = trimmed
        .split_whitespace()
        .nth(1)
        .ok_or(RefusalCode::EB0AEdgeTransportViolation)?;
    let cli_ver = parse_strict_ver_triple(ver_tok)?;
    if let Some(lib_idx) = trimmed.find("(Library:") {
        let rest = trimmed
            .get(lib_idx + "(Library:".len()..)
            .ok_or(RefusalCode::EB0AEdgeTransportViolation)?
            .trim_start();
        if !rest.starts_with("OpenSSL ") {
            return Err(RefusalCode::EB0AEdgeTransportViolation);
        }
        let lib_tok = rest
            .split_whitespace()
            .nth(1)
            .ok_or(RefusalCode::EB0AEdgeTransportViolation)?
            .trim_end_matches(')');
        let lib_ver = parse_strict_ver_triple(lib_tok)?;
        if lib_ver != cli_ver {
            return Err(RefusalCode::EB0AEdgeTransportViolation);
        }
    }
    Ok(cli_ver)
}

fn parse_iso_date(s: &str) -> Result<(u32, u32, u32), RefusalCode> {
    let b = s.as_bytes();
    if b.len() != 10 || b.get(4) != Some(&b'-') || b.get(7) != Some(&b'-') {
        return Err(RefusalCode::E88BInvalidTimestamp);
    }
    let parse_iso_part = |part: Option<&str>| -> Result<u32, RefusalCode> {
        let s = part.ok_or(RefusalCode::E88BInvalidTimestamp)?;
        if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
            return Err(RefusalCode::E88BInvalidTimestamp);
        }
        s.parse::<u32>().map_err(|_| RefusalCode::E88BInvalidTimestamp)
    };
    let y = parse_iso_part(s.get(0..4))?;
    let m = parse_iso_part(s.get(5..7))?;
    let d = parse_iso_part(s.get(8..10))?;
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
    norm.contains("p256")
        || norm.contains("prime256")
        || norm.contains("secp256r1")
        || norm.contains("es256")
        || norm.contains("1.2.840.10045.3.1.7")
        || norm == "ecdsawithsha256"
}

fn is_admitted_post_cutoff_ca(alg: &str) -> bool {
    let norm: String = alg
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '.')
        .map(|c| c.to_ascii_lowercase())
        .collect();
    matches!(
        norm.as_str(),
        "ecdsap384"
            | "p384"
            | "secp384r1"
            | "es384"
            | "mldsa87"
            | "mldsa65"
            | "slhdsasha2256s"
            | "rsa3072"
            | "rsa4096"
            | "ed25519"
            | "ed448"
    )
}

/// Reject `ECDSA P-256` (and aliases) and unknown CA algorithms on/after `2027-03-15` (`0xEB0A`).
pub fn check_edge_ca_root(date_iso: &str, ca_key_alg: &str) -> Result<(), RefusalCode> {
    let parsed = parse_iso_date(date_iso)?;
    if ca_key_alg.trim().is_empty() {
        return Err(RefusalCode::EB0AEdgeTransportViolation);
    }
    let cutoff = parse_iso_date(P256_CA_CUTOFF)?;
    if parsed >= cutoff && (is_p256_alias(ca_key_alg) || !is_admitted_post_cutoff_ca(ca_key_alg)) {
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
