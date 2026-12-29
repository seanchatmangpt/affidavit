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

/// Canonical `0.20.1` (`CNSA2-NSS`) profile identifier (`0x0014`).
pub const PROFILE_CNSA2_NSS: u16 = 0x0014;

/// Indicates whether live OpenSSL/TLS termination is wired here (`false`: this crate evaluates declarative policy predicates only).
pub const LIVE_OPENSSL_TERMINATION_WIRED: bool = false;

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
    match cipher_entering_internal {
        "AES-256-GCM" | "AES-256-GMAC" => Ok(()),
        _ => Err(RefusalCode::EB0AEdgeTransportViolation),
    }
}

/// Fail-closed `0x0014` (`cnsa2-nss`) profile and algorithm admission gate.
///
/// Rejects `profile_id == 0` and any non-`0x0014` / unknown `profile_id` with
/// `0xE824` (`RefusalCode::E824ProfileConflict`), then admits only canonical
/// `0x0014` algorithms (`SHA-512`, `AES-256-GCM`, `AES-256-GMAC`, `HKDF-SHA-512`,
/// `ML-KEM-1024`, `ML-DSA-87`, and verify-only `LMS-VERIFY` / `XMSS-VERIFY`).
/// Stateful signing (`0xE822`), NSS-prohibited algorithms (`0xE821`), and all
/// other/unknown/downgraded algorithms (`0xE820`) fail closed.
pub fn admit_cnsa2_nss_profile(profile_id: u16, alg: &str) -> Result<(), RefusalCode> {
    if profile_id != PROFILE_CNSA2_NSS {
        return Err(RefusalCode::E824ProfileConflict);
    }
    match alg {
        "SHA-512"
        | "AES-256-GCM"
        | "AES-256-GMAC"
        | "HKDF-SHA-512"
        | "ML-KEM-1024"
        | "ML-DSA-87"
        | "LMS-VERIFY"
        | "XMSS-VERIFY" => Ok(()),
        "LMS" | "LMS-SIGN" | "XMSS" | "XMSS-SIGN" => Err(RefusalCode::E822NonHsmLmsSigning),
        "SLH-DSA" | "SLH-DSA-SHA2-256s" | "SLH-DSA-SHA2-256f" | "HSS" | "HSS-LMS"
        | "XMSS-MT" | "XMSS^MT" | "HQC-256" => Err(RefusalCode::E821NssProhibited),
        _ => Err(RefusalCode::E820BannedCrypto),
    }
}

fn validate_aosl_header(aosl_header: &[u8; 64]) -> Result<(), RefusalCode> {
    let magic: [u8; 4] = aosl_header
        .get(0..4)
        .and_then(|s| s.try_into().ok())
        .ok_or(RefusalCode::EB10BlackboardAlignment)?;
    if &magic != b"AOSL" {
        return Err(RefusalCode::EB10BlackboardAlignment);
    }

    let flags_arr: [u8; 4] = aosl_header
        .get(4..8)
        .and_then(|s| s.try_into().ok())
        .ok_or(RefusalCode::EB10BlackboardAlignment)?;
    if u32::from_le_bytes(flags_arr) != 1 {
        return Err(RefusalCode::EB10BlackboardAlignment);
    }

    let offset_arr: [u8; 8] = aosl_header
        .get(8..16)
        .and_then(|s| s.try_into().ok())
        .ok_or(RefusalCode::EB10BlackboardAlignment)?;
    let offset = u64::from_le_bytes(offset_arr);
    if offset % 64 != 0 {
        return Err(RefusalCode::EB10BlackboardAlignment);
    }

    let len_arr: [u8; 8] = aosl_header
        .get(16..24)
        .and_then(|s| s.try_into().ok())
        .ok_or(RefusalCode::EB10BlackboardAlignment)?;
    let len = u64::from_le_bytes(len_arr);
    if len == 0 || offset.checked_add(len).is_none() {
        return Err(RefusalCode::EB10BlackboardAlignment);
    }

    let align_arr: [u8; 8] = aosl_header
        .get(24..32)
        .and_then(|s| s.try_into().ok())
        .ok_or(RefusalCode::EB10BlackboardAlignment)?;
    if u64::from_le_bytes(align_arr) != 64 {
        return Err(RefusalCode::EB10BlackboardAlignment);
    }

    let reserved = aosl_header
        .get(32..64)
        .ok_or(RefusalCode::EB10BlackboardAlignment)?;
    if reserved.iter().fold(0u8, |acc, &b| acc | b) != 0 {
        return Err(RefusalCode::EB10BlackboardAlignment);
    }

    Ok(())
}

/// Verify outer `0.20.3` edge TLS termination before validating a 64-byte `AOSL` Arrow Blackboard header.
///
/// Refuses unterminated outer TLS with `0xEB0A` (`RefusalCode::EB0AEdgeTransportViolation`)
/// before inspecting `aosl_header`, then validates the canonical 64-byte `AOSL` header layout
/// (`0xEB10` / `RefusalCode::EB10BlackboardAlignment` on any field, alignment, length, overflow,
/// or reserved-byte violation).
pub fn verify_edge_to_blackboard_handoff(
    is_outer_tls_terminated: bool,
    aosl_header: &[u8; 64],
) -> Result<(), RefusalCode> {
    if !is_outer_tls_terminated {
        return Err(RefusalCode::EB0AEdgeTransportViolation);
    }

    validate_aosl_header(aosl_header)
}

/// Guard the Stage 4 (`Actuate(A2A/MCP)`) boundary with strict fail-closed refusal precedence.
///
/// Evaluates in exact order:
/// 1. `!is_outer_tls_terminated` -> `0xEB0A` (`RefusalCode::EB0AEdgeTransportViolation`)
/// 2. `kappa == 0 || kappa > 3` -> `0xE501` (`RefusalCode::E501BadEnvelope`)
/// 3. `kappa != 1` (`Refuse` = `2` or `Partial` = `3`) -> `0xE812` (`RefusalCode::E812IfrRefusal`)
/// 4. Invalid 64-byte `AOSL` header -> `0xEB10` (`RefusalCode::EB10BlackboardAlignment`)
pub fn verify_actuate_stage_allowed(
    is_outer_tls_terminated: bool,
    kappa: u8,
    aosl_header: &[u8; 64],
) -> Result<(), RefusalCode> {
    if !is_outer_tls_terminated {
        return Err(RefusalCode::EB0AEdgeTransportViolation);
    }
    if kappa == 0 || kappa > 3 {
        return Err(RefusalCode::E501BadEnvelope);
    }
    if kappa != 1 {
        return Err(RefusalCode::E812IfrRefusal);
    }
    validate_aosl_header(aosl_header)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_aosl_header(
        magic: [u8; 4],
        flags: u32,
        offset: u64,
        len: u64,
        align: u64,
        reserved: [u8; 32],
    ) -> [u8; 64] {
        let mut out = [0u8; 64];
        if let Some(s) = out.get_mut(0..4) {
            s.copy_from_slice(&magic);
        }
        if let Some(s) = out.get_mut(4..8) {
            s.copy_from_slice(&flags.to_le_bytes());
        }
        if let Some(s) = out.get_mut(8..16) {
            s.copy_from_slice(&offset.to_le_bytes());
        }
        if let Some(s) = out.get_mut(16..24) {
            s.copy_from_slice(&len.to_le_bytes());
        }
        if let Some(s) = out.get_mut(24..32) {
            s.copy_from_slice(&align.to_le_bytes());
        }
        if let Some(s) = out.get_mut(32..64) {
            s.copy_from_slice(&reserved);
        }
        out
    }

    #[test]
    fn happy_handoff_accepts_canonical_aosl_headers() {
        let valid_min = build_aosl_header(*b"AOSL", 1, 0, 1, 64, [0u8; 32]);
        assert_eq!(verify_edge_to_blackboard_handoff(true, &valid_min), Ok(()));

        let valid_4k = build_aosl_header(*b"AOSL", 1, 192, 4096, 64, [0u8; 32]);
        assert_eq!(verify_edge_to_blackboard_handoff(true, &valid_4k), Ok(()));

        let max_non_overflow =
            build_aosl_header(*b"AOSL", 1, 18_446_744_073_709_551_552, 63, 64, [0u8; 32]);
        assert_eq!(
            verify_edge_to_blackboard_handoff(true, &max_non_overflow),
            Ok(())
        );
    }

    #[test]
    fn unterminated_tls_refused_with_eb0a_before_slab_parse() {
        let valid_4k = build_aosl_header(*b"AOSL", 1, 192, 4096, 64, [0u8; 32]);
        assert_eq!(
            verify_edge_to_blackboard_handoff(false, &valid_4k),
            Err(RefusalCode::EB0AEdgeTransportViolation)
        );

        let all_zero_bad_slab = [0u8; 64];
        assert_eq!(
            verify_edge_to_blackboard_handoff(false, &all_zero_bad_slab),
            Err(RefusalCode::EB0AEdgeTransportViolation)
        );

        let bad_magic = build_aosl_header(*b"XXXX", 0, 32, 0, 32, [1u8; 32]);
        assert_eq!(
            verify_edge_to_blackboard_handoff(false, &bad_magic),
            Err(RefusalCode::EB0AEdgeTransportViolation)
        );
    }

    #[test]
    fn bad_slab_headers_refused_with_eb10() {
        let bad_magic = build_aosl_header(*b"XXXX", 1, 192, 4096, 64, [0u8; 32]);
        assert_eq!(
            verify_edge_to_blackboard_handoff(true, &bad_magic),
            Err(RefusalCode::EB10BlackboardAlignment)
        );

        let flags_zero = build_aosl_header(*b"AOSL", 0, 192, 4096, 64, [0u8; 32]);
        assert_eq!(
            verify_edge_to_blackboard_handoff(true, &flags_zero),
            Err(RefusalCode::EB10BlackboardAlignment)
        );

        let flags_extra_bit = build_aosl_header(*b"AOSL", 3, 192, 4096, 64, [0u8; 32]);
        assert_eq!(
            verify_edge_to_blackboard_handoff(true, &flags_extra_bit),
            Err(RefusalCode::EB10BlackboardAlignment)
        );

        let flags_missing_slab_bit = build_aosl_header(*b"AOSL", 2, 192, 4096, 64, [0u8; 32]);
        assert_eq!(
            verify_edge_to_blackboard_handoff(true, &flags_missing_slab_bit),
            Err(RefusalCode::EB10BlackboardAlignment)
        );

        let unaligned_offset = build_aosl_header(*b"AOSL", 1, 32, 4096, 64, [0u8; 32]);
        assert_eq!(
            verify_edge_to_blackboard_handoff(true, &unaligned_offset),
            Err(RefusalCode::EB10BlackboardAlignment)
        );

        let bad_alignment = build_aosl_header(*b"AOSL", 1, 192, 4096, 32, [0u8; 32]);
        assert_eq!(
            verify_edge_to_blackboard_handoff(true, &bad_alignment),
            Err(RefusalCode::EB10BlackboardAlignment)
        );

        let zero_payload = build_aosl_header(*b"AOSL", 1, 192, 0, 64, [0u8; 32]);
        assert_eq!(
            verify_edge_to_blackboard_handoff(true, &zero_payload),
            Err(RefusalCode::EB10BlackboardAlignment)
        );

        let offset_len_overflow =
            build_aosl_header(*b"AOSL", 1, 18_446_744_073_709_551_552, 64, 64, [0u8; 32]);
        assert_eq!(
            verify_edge_to_blackboard_handoff(true, &offset_len_overflow),
            Err(RefusalCode::EB10BlackboardAlignment)
        );

        let mut reserved_head = [0u8; 32];
        if let Some(first) = reserved_head.get_mut(0) {
            *first = 1;
        }
        let nonzero_reserved_head = build_aosl_header(*b"AOSL", 1, 192, 4096, 64, reserved_head);
        assert_eq!(
            verify_edge_to_blackboard_handoff(true, &nonzero_reserved_head),
            Err(RefusalCode::EB10BlackboardAlignment)
        );

        let mut reserved_tail = [0u8; 32];
        if let Some(last) = reserved_tail.get_mut(31) {
            *last = 1;
        }
        let nonzero_reserved = build_aosl_header(*b"AOSL", 1, 192, 4096, 64, reserved_tail);
        assert_eq!(
            verify_edge_to_blackboard_handoff(true, &nonzero_reserved),
            Err(RefusalCode::EB10BlackboardAlignment)
        );
    }

    #[test]
    fn actuate_stage_allows_terminated_tls_admit_kappa_and_valid_aosl() {
        let valid_min = build_aosl_header(*b"AOSL", 1, 0, 1, 64, [0u8; 32]);
        assert_eq!(verify_actuate_stage_allowed(true, 1, &valid_min), Ok(()));

        let valid_4k = build_aosl_header(*b"AOSL", 1, 192, 4096, 64, [0u8; 32]);
        assert_eq!(verify_actuate_stage_allowed(true, 1, &valid_4k), Ok(()));
    }

    #[test]
    fn actuate_stage_enforces_strict_refusal_precedence() {
        let valid_4k = build_aosl_header(*b"AOSL", 1, 192, 4096, 64, [0u8; 32]);
        let invalid_zero = [0u8; 64];

        // 1) !is_outer_tls_terminated -> EB0A wins over invalid kappa, non-admit kappa, and invalid AOSL.
        for kappa in [0u8, 1, 2, 3, 4, u8::MAX] {
            assert_eq!(
                verify_actuate_stage_allowed(false, kappa, &valid_4k),
                Err(RefusalCode::EB0AEdgeTransportViolation)
            );
            assert_eq!(
                verify_actuate_stage_allowed(false, kappa, &invalid_zero),
                Err(RefusalCode::EB0AEdgeTransportViolation)
            );
        }

        // 2) kappa == 0 || kappa > 3 -> E501 wins over E812 and invalid AOSL.
        for invalid_kappa in [0u8, 4, 5, u8::MAX] {
            assert_eq!(
                verify_actuate_stage_allowed(true, invalid_kappa, &valid_4k),
                Err(RefusalCode::E501BadEnvelope)
            );
            assert_eq!(
                verify_actuate_stage_allowed(true, invalid_kappa, &invalid_zero),
                Err(RefusalCode::E501BadEnvelope)
            );
        }

        // 3) kappa != 1 (Refuse = 2, Partial = 3) -> E812 wins over invalid AOSL.
        for non_admit_kappa in [2u8, 3] {
            assert_eq!(
                verify_actuate_stage_allowed(true, non_admit_kappa, &valid_4k),
                Err(RefusalCode::E812IfrRefusal)
            );
            assert_eq!(
                verify_actuate_stage_allowed(true, non_admit_kappa, &invalid_zero),
                Err(RefusalCode::E812IfrRefusal)
            );
        }

        // 4) Valid TLS + kappa == 1 + invalid AOSL -> EB10.
        let bad_magic = build_aosl_header(*b"XXXX", 1, 192, 4096, 64, [0u8; 32]);
        let bad_flags = build_aosl_header(*b"AOSL", 2, 192, 4096, 64, [0u8; 32]);
        let bad_offset = build_aosl_header(*b"AOSL", 1, 32, 4096, 64, [0u8; 32]);
        let bad_len = build_aosl_header(*b"AOSL", 1, 192, 0, 64, [0u8; 32]);
        let overflow_len =
            build_aosl_header(*b"AOSL", 1, 18_446_744_073_709_551_552, 64, 64, [0u8; 32]);
        let bad_align = build_aosl_header(*b"AOSL", 1, 192, 4096, 32, [0u8; 32]);
        let mut reserved_tail = [0u8; 32];
        if let Some(last) = reserved_tail.get_mut(31) {
            *last = 1;
        }
        let bad_reserved = build_aosl_header(*b"AOSL", 1, 192, 4096, 64, reserved_tail);

        for bad_hdr in [
            invalid_zero,
            bad_magic,
            bad_flags,
            bad_offset,
            bad_len,
            overflow_len,
            bad_align,
            bad_reserved,
        ] {
            assert_eq!(
                verify_actuate_stage_allowed(true, 1, &bad_hdr),
                Err(RefusalCode::EB10BlackboardAlignment)
            );
        }
    }

    #[test]
    fn edge_isolation_rejects_non_canonical_whitespace_fail_closed() {
        assert_eq!(check_edge_isolation(true, "AES-256-GCM"), Ok(()));
        assert_eq!(check_edge_isolation(true, "AES-256-GMAC"), Ok(()));

        for non_canonical in [
            " AES-256-GCM",
            "AES-256-GCM ",
            " AES-256-GCM ",
            "AES-256-GCM\n",
            "\nAES-256-GCM",
            "\tAES-256-GMAC",
            "AES-256-GMAC\r\n",
        ] {
            assert_eq!(
                check_edge_isolation(true, non_canonical),
                Err(RefusalCode::EB0AEdgeTransportViolation)
            );
        }
    }

    #[test]
    fn cnsa2_nss_0x0014_profile_admission_fails_closed() {
        for alg in [
            "SHA-512",
            "AES-256-GCM",
            "AES-256-GMAC",
            "HKDF-SHA-512",
            "ML-KEM-1024",
            "ML-DSA-87",
            "LMS-VERIFY",
            "XMSS-VERIFY",
        ] {
            assert_eq!(admit_cnsa2_nss_profile(0x0014, alg), Ok(()));
        }

        for bad_profile_id in [0u16, 0x0001, 0x0013, 0x0015, u16::MAX] {
            assert_eq!(
                admit_cnsa2_nss_profile(bad_profile_id, "SHA-512"),
                Err(RefusalCode::E824ProfileConflict)
            );
            assert_eq!(
                admit_cnsa2_nss_profile(bad_profile_id, "unknown"),
                Err(RefusalCode::E824ProfileConflict)
            );
        }

        for nss_prohibited in ["SLH-DSA", "SLH-DSA-SHA2-256s", "HSS", "HQC-256"] {
            assert_eq!(
                admit_cnsa2_nss_profile(0x0014, nss_prohibited),
                Err(RefusalCode::E821NssProhibited)
            );
        }

        for stateful_sign in ["LMS", "LMS-SIGN", "XMSS", "XMSS-SIGN"] {
            assert_eq!(
                admit_cnsa2_nss_profile(0x0014, stateful_sign),
                Err(RefusalCode::E822NonHsmLmsSigning)
            );
        }

        for banned_or_unknown in [
            "BLAKE3",
            "ML-DSA-65",
            "ML-KEM-768",
            "x25519mlkem768",
            "FrodoKEM-1344",
            "ECDSA-P256",
            "",
            " SHA-512",
            "unknown-alg",
        ] {
            assert_eq!(
                admit_cnsa2_nss_profile(0x0014, banned_or_unknown),
                Err(RefusalCode::E820BannedCrypto)
            );
        }
    }
}
