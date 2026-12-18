//! `affidavit-cbom` — Hardened deterministic, secret-free `CycloneDX 1.7` (+ `1.6` compat)
//! CBOM exporter and EU `CRA` 10-year technical-file record generator.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use affidavit_ring0::RefusalCode;
use std::collections::BTreeSet;

/// One cryptographic asset entry recorded in the CBOM.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct CbomAsset {
    /// Unique component name (e.g., `affidavit-crypto-core`).
    pub name: String,
    /// Algorithm or primitive identifier (e.g., `ML-DSA-87`, `SHA-512`).
    pub algorithm: String,
    /// Active binary/artifact SHA-512 digest (128 lowercase hex chars, nonzero).
    pub sha512_hex: String,
    /// Profile OID binding (`urn:oid:1.3.6.1.4.1.0.20.*`).
    pub profile_oid: String,
    /// Conflict flag (must be `false` for clean export).
    pub has_conflict: bool,
}

/// Complete CBOM export bundle.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct CbomExport {
    /// CycloneDX specification version (`"1.7"` or `"1.6"`).
    pub spec_version: String,
    /// Deterministic JSON serialization (sorted by component name).
    pub json: String,
    /// Count of unique assets recorded.
    pub asset_count: usize,
}

fn json_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out
}

fn contains_word_token(haystack_lower: &str, needle: &str) -> bool {
    let hb = haystack_lower.as_bytes();
    let nb = needle.as_bytes();
    let mut i = 0usize;
    while i + nb.len() <= hb.len() {
        if hb.get(i..i + nb.len()) == Some(nb) {
            let before_ok = i == 0 || !hb.get(i - 1).copied().unwrap_or(0).is_ascii_alphanumeric();
            let after_ok = i + nb.len() == hb.len()
                || !hb.get(i + nb.len()).copied().unwrap_or(0).is_ascii_alphanumeric();
            if before_ok && after_ok {
                return true;
            }
        }
        i += 1;
    }
    false
}

fn check_no_banned_or_secret(field: &str) -> Result<(), RefusalCode> {
    let lower = field.to_ascii_lowercase();
    for secret in ["private_key", "private-key", "private key", "privkey", "begin private"] {
        if lower.contains(secret) {
            return Err(RefusalCode::E549SecretSpill);
        }
    }
    if contains_word_token(&lower, "secret") {
        return Err(RefusalCode::E549SecretSpill);
    }
    for banned in [
        "blake3",
        "md5",
        "md-5",
        "sha-1",
        "sha1",
        "ml-dsa-65",
        "ml-dsa-44",
        "ml-kem-512",
        "ml-kem-768",
        "ed25519",
        "bulletproof",
    ] {
        if lower.contains(banned) {
            return Err(RefusalCode::E820BannedCrypto);
        }
    }
    for token in ["rc4", "des", "3des"] {
        if contains_word_token(&lower, token) {
            return Err(RefusalCode::E820BannedCrypto);
        }
    }
    Ok(())
}

/// Validate 100% unique coverage, nonzero digests, and secret/banned-alg hygiene,
/// then emit canonically sorted CycloneDX JSON (`0xEB06` / `0xE549` / `0xE820`).
pub fn export_cbom(
    spec_version: &str,
    expected_components: &[&str],
    assets: &[CbomAsset],
) -> Result<CbomExport, RefusalCode> {
    if (spec_version != "1.7" && spec_version != "1.6") || expected_components.is_empty() {
        return Err(RefusalCode::EB06CbomGap);
    }

    let mut seen_expected = BTreeSet::new();
    for &req in expected_components {
        if req.trim().is_empty() || !seen_expected.insert(req) {
            return Err(RefusalCode::EB06CbomGap);
        }
    }

    let mut seen_names = BTreeSet::new();
    let mut sorted: Vec<&CbomAsset> = Vec::with_capacity(assets.len());
    for a in assets {
        if a.name.trim().is_empty()
            || a.algorithm.trim().is_empty()
            || !a.profile_oid.starts_with("urn:oid:1.3.6.1.4.1.0.20.")
            || !seen_names.insert(a.name.as_str())
        {
            return Err(RefusalCode::EB06CbomGap);
        }
        if a.sha512_hex.len() != 128
            || !a
                .sha512_hex
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            || a.sha512_hex.bytes().all(|b| b == b'0')
        {
            return Err(RefusalCode::EB06CbomGap);
        }
        if a.has_conflict {
            return Err(RefusalCode::EB06CbomGap);
        }
        check_no_banned_or_secret(&a.name)?;
        check_no_banned_or_secret(&a.algorithm)?;
        check_no_banned_or_secret(&a.profile_oid)?;
        sorted.push(a);
    }

    for &req in expected_components {
        if !seen_names.contains(req) {
            return Err(RefusalCode::EB06CbomGap);
        }
    }

    sorted.sort_by(|a, b| a.name.cmp(&b.name));

    let mut json = String::new();
    json.push_str("{\n");
    json.push_str("  \"bomFormat\": \"CycloneDX\",\n");
    json.push_str(&format!("  \"specVersion\": \"{}\",\n", json_escape(spec_version)));
    json.push_str("  \"metadata\": {\n");
    json.push_str("    \"craTechnicalFileRetentionYears\": 10,\n");
    json.push_str("    \"craArt14ActiveSince\": \"2026-09-11\",\n");
    json.push_str("    \"craMainEnforcement\": \"2027-12-11\",\n");
    json.push_str("    \"fossStewardExemptionClaimed\": false,\n");
    json.push_str("    \"gaEligible\": false\n");
    json.push_str("  },\n");
    json.push_str("  \"components\": [\n");
    for (idx, a) in sorted.iter().enumerate() {
        let comma = if idx + 1 < sorted.len() { "," } else { "" };
        json.push_str("    {\n");
        json.push_str("      \"type\": \"cryptographic-asset\",\n");
        json.push_str(&format!("      \"name\": \"{}\",\n", json_escape(&a.name)));
        json.push_str(&format!(
            "      \"cryptoProperties\": {{\"algorithm\": \"{}\", \"profileOid\": \"{}\"}},\n",
            json_escape(&a.algorithm),
            json_escape(&a.profile_oid)
        ));
        json.push_str(&format!(
            "      \"hashes\": [{{\"alg\": \"SHA-512\", \"content\": \"{}\"}}]\n",
            json_escape(&a.sha512_hex)
        ));
        json.push_str(&format!("    }}{comma}\n"));
    }
    json.push_str("  ]\n");
    json.push_str("}\n");

    Ok(CbomExport {
        spec_version: spec_version.to_string(),
        json,
        asset_count: sorted.len(),
    })
}
