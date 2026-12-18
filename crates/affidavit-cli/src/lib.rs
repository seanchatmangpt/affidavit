//! `affidavit-cli` — Unified operator gate library for `affidavit v26.12.18`.
//!
//! Absorbs retired `ctdd_ledger` and `cq` entry points and enforces:
//! - Paper 1 pre-publication redaction gate (`0xEB0F`, `0xE605`)
//! - Projected read-only TOML manifest drift seal (`0xE811`)
//! - Legacy duplicate binary retirement gate (`0xEB0D`)
//! - Ring 0 / WASM boundary fence (`0xEB0E`)
//! - Consumer direct crypto dependency gate (`0xEB09`)
//! - Blackout timestamp fence (`0xE550`)
//! - Unpadded 100-char Base64url `ni:///sha-512;` encoding (`0xE882`)

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use affidavit_ring0::{sha512_digest, RefusalCode};
use affidavit_wire::validate_ni_sha512_uri;

/// Unpadded Base64url alphabet (RFC 4648 §5).
const B64URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// Legacy retired binaries/scripts whose active presence triggers `0xEB0D`.
pub const RETIRED_LEGACY_ARTIFACTS: &[&str] = &[
    "ctdd_ledger",
    "cq",
    "approver_wire_reference.py",
];

/// Fenced-out crates/subsystems forbidden in `affidavit-ring0` or production WASM (`0xEB0E`).
pub const FENCED_OUT_CRATES: &[&str] = &[
    "duckdb",
    "frozen-duckdb",
    "web-sys",
    "dom-sink",
    "serde_json",
    "blake3",
    "ml-dsa-65",
    "ed25519-dalek",
    "bulletproofs",
    "parquet",
    "n09",
];

/// Banned direct crypto dependencies in downstream consumers (`0xEB09`).
pub const BANNED_CONSUMER_CRYPTO_DEPS: &[&str] = &[
    "fips204",
    "fips203",
    "sha2",
    "blake3",
    "ed25519-dalek",
    "ml-dsa",
    "ml-kem",
    "aes-gcm",
    "ring",
    "openssl",
];

/// Compute unpadded Base64url `ni:///sha-512;<86 chars>` (exact length `100`).
#[must_use]
pub fn compute_ni_sha512(data: &[u8]) -> String {
    let digest = *sha512_digest(data).as_bytes();
    let mut out = String::with_capacity(100);
    out.push_str("ni:///sha-512;");
    let mut i = 0usize;
    while i < 64 {
        let b0 = u32::from(digest.get(i).copied().unwrap_or(0));
        let b1 = digest.get(i.saturating_add(1)).copied();
        let b2 = digest.get(i.saturating_add(2)).copied();
        let triple = (b0 << 16) | (u32::from(b1.unwrap_or(0)) << 8) | u32::from(b2.unwrap_or(0));

        let c0 = usize::try_from((triple >> 18) & 0x3F).unwrap_or(0);
        let c1 = usize::try_from((triple >> 12) & 0x3F).unwrap_or(0);
        let c2 = usize::try_from((triple >> 6) & 0x3F).unwrap_or(0);
        let c3 = usize::try_from(triple & 0x3F).unwrap_or(0);

        if let Some(&ch) = B64URL.get(c0) {
            out.push(char::from(ch));
        }
        if let Some(&ch) = B64URL.get(c1) {
            out.push(char::from(ch));
        }
        if b1.is_some() {
            if let Some(&ch) = B64URL.get(c2) {
                out.push(char::from(ch));
            }
        }
        if b2.is_some() {
            if let Some(&ch) = B64URL.get(c3) {
                out.push(char::from(ch));
            }
        }
        i = i.saturating_add(3);
    }
    out
}

/// Check that a projected manifest's `source_graph_sha512` matches the canonical source graph (`0xE811`).
pub fn verify_manifest_seal(
    source_graph_bytes: &[u8],
    manifest_text: &str,
) -> Result<(), RefusalCode> {
    let expected_ni = compute_ni_sha512(source_graph_bytes);
    validate_ni_sha512_uri(&expected_ni)?;
    let needle = format!("source_graph_sha512 = \"{expected_ni}\"");
    if !manifest_text.contains(&needle) {
        return Err(RefusalCode::E811ManifestDrift);
    }
    if manifest_text.contains("foss_steward_exemption_claimed = true")
        || manifest_text.contains("release_face_mode = \"OPEN_SOURCE\"")
    {
        return Err(RefusalCode::EB0FPaperReleaseViolation);
    }
    Ok(())
}

/// Reject active legacy duplicate binaries/scripts (`0xEB0D`).
pub fn check_no_legacy_duplicates(active_bins: &[&str]) -> Result<(), RefusalCode> {
    for &bin in active_bins {
        if RETIRED_LEGACY_ARTIFACTS.iter().any(|&r| bin == r || bin.ends_with(r)) {
            return Err(RefusalCode::EB0DLegacyDuplicateActive);
        }
    }
    Ok(())
}

/// Reject fenced-out crates inside Ring 0 / production WASM dependency lists (`0xEB0E`).
pub fn check_fenced_boundaries(deps: &[&str]) -> Result<(), RefusalCode> {
    for &d in deps {
        let lower = d.to_ascii_lowercase();
        if FENCED_OUT_CRATES.iter().any(|&f| lower == f || lower.contains(f)) {
            return Err(RefusalCode::EB0EFencedCodeBoundary);
        }
    }
    Ok(())
}

/// Reject direct external crypto dependencies inside downstream consumers (`0xEB09`).
pub fn check_consumer_crypto_deps(deps: &[&str]) -> Result<(), RefusalCode> {
    for &d in deps {
        let lower = d.to_ascii_lowercase();
        if BANNED_CONSUMER_CRYPTO_DEPS.iter().any(|&b| lower == b) {
            return Err(RefusalCode::EB09ConsumerDirectCryptoDep);
        }
    }
    Ok(())
}

/// Reject blank nodes (`_:` or `[ ]`) and private HTTP/HTTPS IRIs / `DCAT` (`0xE880`, `0xE881`).
pub fn check_rdf_hygiene(turtle: &str) -> Result<(), RefusalCode> {
    for line in turtle.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('#') {
            continue;
        }
        if trimmed.contains("_:") || trimmed.contains("[]") {
            return Err(RefusalCode::E880BlankNode);
        }
        if trimmed.contains("aleph.fmam.dev") || trimmed.contains("http://www.w3.org/ns/dcat#") {
            return Err(RefusalCode::E881PrivateIriOrDcat);
        }
    }
    Ok(())
}

/// Pre-publication redaction gate for **Paper 1** bundles (`0xEB0F`, `0xE605`).
///
/// Rejects:
/// - `FOSS` steward exemption / `Apache-2.0` / `MIT` license claims on the private impl
/// - Digital encryption source code snippets (`fn `, `pub fn `, `impl `, `unsafe {`)
/// - Defense / `ITAR` / client identifiers (`ITAR`, `osiris`, `STANAG`, `22 CFR 120`)
/// - Unsealed `[TARGET]` benchmark numbers marked as `VERIFIED:` or `MEASURED:` (`0xE605`)
pub fn check_paper_bundle(text: &str) -> Result<(), RefusalCode> {
    let lower = text.to_ascii_lowercase();

    // FOSS / CRA steward exemption block
    if lower.contains("foss_steward_exemption_claimed = true")
        || lower.contains("open-source steward exemption claimed")
        || lower.contains("apache-2.0")
        || lower.contains("mit license")
        || lower.contains("cra art. 24 exemption")
    {
        return Err(RefusalCode::EB0FPaperReleaseViolation);
    }

    // Encryption source code snippet block (15 CFR 742.15(b))
    for marker in [
        "```rust",
        "pub fn mldsa87_sign",
        "pub fn mlkem1024_encaps",
        "pub fn gmac_tag",
        "fn encrypt(",
        "fn decrypt(",
        "impl aead",
    ] {
        if lower.contains(marker) {
            return Err(RefusalCode::EB0FPaperReleaseViolation);
        }
    }

    // Defense / ITAR / client identifier block (22 CFR 120.34)
    for marker in ["itar", "osiris", "stanag", "classified", "secret//noforn"] {
        if lower.contains(marker) {
            return Err(RefusalCode::EB0FPaperReleaseViolation);
        }
    }

    // Unsealed [TARGET] claimed as verified fact (0xE605)
    for line in text.lines() {
        let ll = line.to_ascii_lowercase();
        if ll.contains("[target]") && (ll.contains("verified:") || ll.contains("measured:")) {
            return Err(RefusalCode::E605MockOrSkip);
        }
    }

    Ok(())
}

/// Enforce the Saturday `2026-12-19T00:00:00-08:00` mutation blackout fence (`0xE550`).
pub fn check_blackout_fence(iso_pst: &str, blackout_pst: &str) -> Result<(), RefusalCode> {
    if iso_pst >= blackout_pst {
        Err(RefusalCode::E550BlackoutOrQuorum)
    } else {
        Ok(())
    }
}
