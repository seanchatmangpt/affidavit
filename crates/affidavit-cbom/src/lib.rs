//! `affidavit-cbom` — Deterministic, secret-free `CycloneDX 1.7` (+ `1.6` compat)
//! CBOM exporter and EU `CRA` 10-year technical-file record generator.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use affidavit_ring0::RefusalCode;

/// One cryptographic asset entry recorded in the CBOM.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct CbomAsset {
    /// Component name (e.g., `affidavit-crypto-core`).
    pub name: String,
    /// Algorithm or primitive identifier (e.g., `ML-DSA-87`, `SHA-512`).
    pub algorithm: String,
    /// Active binary/artifact SHA-512 digest (128 lowercase hex chars).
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
    /// Deterministic JSON serialization.
    pub json: String,
    /// Count of assets recorded.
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
            c => out.push(c),
        }
    }
    out
}

/// Validate 100% coverage and secret-free rules, then emit CycloneDX JSON (`0xEB06`).
pub fn export_cbom(
    spec_version: &str,
    expected_components: &[&str],
    assets: &[CbomAsset],
) -> Result<CbomExport, RefusalCode> {
    if spec_version != "1.7" && spec_version != "1.6" {
        return Err(RefusalCode::EB06CbomGap);
    }
    for req in expected_components {
        if !assets.iter().any(|a| a.name == *req) {
            return Err(RefusalCode::EB06CbomGap);
        }
    }
    for a in assets {
        if a.sha512_hex.len() != 128
            || !a
                .sha512_hex
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(RefusalCode::EB06CbomGap);
        }
        if a.has_conflict {
            return Err(RefusalCode::EB06CbomGap);
        }
        let lower = a.algorithm.to_ascii_lowercase();
        if lower.contains("secret") || lower.contains("private_key") || lower.contains("blake3") {
            return Err(RefusalCode::E549SecretSpill);
        }
    }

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
    for (idx, a) in assets.iter().enumerate() {
        let comma = if idx + 1 < assets.len() { "," } else { "" };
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
        asset_count: assets.len(),
    })
}
