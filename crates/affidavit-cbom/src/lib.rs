//! `affidavit-cbom` — Deterministic, secret-free `CycloneDX 1.7` / `1.6` CBOM exporter
//! and EU `CRA` 10-year technical-file record generator.
//!
//! Emits schema-conformant top-level `$schema`, `bomFormat`, `specVersion`, deterministic
//! RFC 9562 UUIDv8 `serialNumber`, `version`, `metadata.properties[]`, `components[]`
//! (`library`/`application`/`file` crates separated from `cryptographic-asset` algorithm
//! entries with `assetType: "algorithm"`, `oid`, and `algorithmProperties`), and `dependencies[]`.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use affidavit_ring0::{sha512_digest, RefusalCode};
use std::collections::{BTreeMap, BTreeSet};

/// One cryptographic asset or workspace crate entry recorded in the CBOM.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct CbomAsset {
    /// Unique component name (e.g., `affidavit-crypto-core`).
    pub name: String,
    /// Algorithm label (used by the compact `export_cbom` facade).
    pub algorithm: String,
    /// Active artifact or manifest SHA-512 digest (128 lowercase hex chars, nonzero).
    pub sha512_hex: String,
    /// Profile OID binding (`urn:oid:1.3.6.1.4.1.0.20.*`).
    pub profile_oid: String,
    /// Conflict flag (must be `false` for clean export).
    pub has_conflict: bool,
}

/// Static CycloneDX cryptographic algorithm definition.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct AlgorithmSpec {
    /// Short identifier (e.g., `"ml-dsa-87"`).
    pub id: &'static str,
    /// Canonical human name (e.g., `"ML-DSA-87"`).
    pub name: &'static str,
    /// Official NIST/IANA/RFC OID string.
    pub oid: &'static str,
    /// CycloneDX `primitive` enum (`"hash"`, `"xof"`, `"mac"`, `"kdf"`, `"ae"`, `"signature"`, `"kem"`).
    pub primitive: &'static str,
    /// Optional CycloneDX `mode` (e.g., `"gcm"`).
    pub mode: Option<&'static str>,
    /// Canonical parameter set identifier.
    pub parameter_set: &'static str,
    /// NIST post-quantum security level (`0..=5`).
    pub nist_quantum_level: u8,
    /// CycloneDX `cryptoFunctions` list.
    pub functions: &'static [&'static str],
}

/// Canonical approved algorithm catalog (zero banned/retired algorithms).
pub const ALGORITHM_CATALOG: &[AlgorithmSpec] = &[
    AlgorithmSpec {
        id: "sha-512",
        name: "SHA-512",
        oid: "2.16.840.1.101.3.4.2.3",
        primitive: "hash",
        mode: None,
        parameter_set: "512",
        nist_quantum_level: 5,
        functions: &["digest"],
    },
    AlgorithmSpec {
        id: "sha-256",
        name: "SHA-256",
        oid: "2.16.840.1.101.3.4.2.1",
        primitive: "hash",
        mode: None,
        parameter_set: "256",
        nist_quantum_level: 2,
        functions: &["digest"],
    },
    AlgorithmSpec {
        id: "sha3-256",
        name: "SHA3-256",
        oid: "2.16.840.1.101.3.4.2.8",
        primitive: "hash",
        mode: None,
        parameter_set: "256",
        nist_quantum_level: 2,
        functions: &["digest"],
    },
    AlgorithmSpec {
        id: "sha3-512",
        name: "SHA3-512",
        oid: "2.16.840.1.101.3.4.2.10",
        primitive: "hash",
        mode: None,
        parameter_set: "512",
        nist_quantum_level: 5,
        functions: &["digest"],
    },
    AlgorithmSpec {
        id: "shake-128",
        name: "SHAKE128",
        oid: "2.16.840.1.101.3.4.2.11",
        primitive: "xof",
        mode: None,
        parameter_set: "128",
        nist_quantum_level: 1,
        functions: &["digest"],
    },
    AlgorithmSpec {
        id: "shake-256",
        name: "SHAKE256",
        oid: "2.16.840.1.101.3.4.2.12",
        primitive: "xof",
        mode: None,
        parameter_set: "256",
        nist_quantum_level: 3,
        functions: &["digest"],
    },
    AlgorithmSpec {
        id: "hmac-sha-512",
        name: "HMAC-SHA-512",
        oid: "1.2.840.113549.2.11",
        primitive: "mac",
        mode: None,
        parameter_set: "512",
        nist_quantum_level: 5,
        functions: &["tag"],
    },
    AlgorithmSpec {
        id: "hkdf-sha-512",
        name: "HKDF-SHA-512",
        oid: "1.2.840.113549.1.9.16.3.30",
        primitive: "kdf",
        mode: None,
        parameter_set: "512",
        nist_quantum_level: 5,
        functions: &["keyderive"],
    },
    AlgorithmSpec {
        id: "aes-256-gcm",
        name: "AES-256-GCM",
        oid: "2.16.840.1.101.3.4.1.46",
        primitive: "ae",
        mode: Some("gcm"),
        parameter_set: "256",
        nist_quantum_level: 5,
        functions: &["encrypt", "decrypt", "tag"],
    },
    AlgorithmSpec {
        id: "aes-256-gmac",
        name: "AES-256-GMAC",
        oid: "2.16.840.1.101.3.4.1.46",
        primitive: "mac",
        mode: Some("gcm"),
        parameter_set: "256",
        nist_quantum_level: 5,
        functions: &["tag"],
    },
    AlgorithmSpec {
        id: "ml-dsa-87",
        name: "ML-DSA-87",
        oid: "2.16.840.1.101.3.4.3.19",
        primitive: "signature",
        mode: None,
        parameter_set: "87",
        nist_quantum_level: 5,
        functions: &["keygen", "sign", "verify"],
    },
    AlgorithmSpec {
        id: "ml-kem-1024",
        name: "ML-KEM-1024",
        oid: "2.16.840.1.101.3.4.4.3",
        primitive: "kem",
        mode: None,
        parameter_set: "1024",
        nist_quantum_level: 5,
        functions: &["keygen", "encapsulate", "decapsulate"],
    },
    AlgorithmSpec {
        id: "lms-sha256-m24",
        name: "LMS_SHA256_M24",
        oid: "1.2.840.113549.1.9.16.3.17",
        primitive: "signature",
        mode: None,
        parameter_set: "M24",
        nist_quantum_level: 3,
        functions: &["verify"],
    },
    AlgorithmSpec {
        id: "lms-sha256-m32",
        name: "LMS_SHA256_M32",
        oid: "1.2.840.113549.1.9.16.3.17",
        primitive: "signature",
        mode: None,
        parameter_set: "M32",
        nist_quantum_level: 5,
        functions: &["verify"],
    },
];

/// Detailed component descriptor for schema-conformant CycloneDX 1.7 / 1.6 emission.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct CbomComponentSpec {
    /// Underlying asset record (unique name, SHA-512 digest, profile OID).
    pub asset: CbomAsset,
    /// CycloneDX component type (`"application"`, `"library"`, `"framework"`, or `"file"`).
    pub component_type: &'static str,
    /// Explicit `bom-ref` (e.g., `"pkg:cargo/affidavit-core"` or `"artifact:<file>"`).
    pub bom_ref: String,
    /// Honest digest scope (`"Cargo.toml"` or `"wasm-artifact"`).
    pub hash_scope: &'static str,
    /// Honest posture (`"crypto"`, `"policy-only (no crypto)"`, or `"test-only"`).
    pub crypto_posture: &'static str,
    /// Direct workspace dependency `bom-ref`s.
    pub workspace_deps: Vec<String>,
    /// Algorithm IDs from [`ALGORITHM_CATALOG`] actually used by this component.
    pub algorithm_ids: Vec<&'static str>,
    /// Optional extra property pairs (`(name, value)`).
    pub extra_properties: Vec<(&'static str, &'static str)>,
}

/// Complete CBOM export bundle.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct CbomExport {
    /// CycloneDX specification version (`"1.7"` or `"1.6"`).
    pub spec_version: String,
    /// Deterministic JSON serialization (sorted by component name / `bom-ref`).
    pub json: String,
    /// Count of unique workspace/artifact components recorded.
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
        "aes-128",
        "ecdsa",
        "p-256",
        "secp256r1",
        "chacha20",
        "x25519",
        "bulletproof",
    ] {
        if lower.contains(banned) {
            return Err(RefusalCode::E820BannedCrypto);
        }
    }
    for token in ["rc4", "des", "3des", "rsa"] {
        if contains_word_token(&lower, token) {
            return Err(RefusalCode::E820BannedCrypto);
        }
    }
    Ok(())
}

fn lookup_alg(id: &str) -> Option<&'static AlgorithmSpec> {
    ALGORITHM_CATALOG.iter().find(|a| a.id == id)
}

fn derive_serial_uuid_v8(spec_version: &str, sorted: &[&CbomComponentSpec]) -> String {
    let mut buf = Vec::new();
    buf.extend_from_slice(b"affidavit-cbom/serial/v3\0");
    buf.extend_from_slice(spec_version.as_bytes());
    buf.push(0);
    for c in sorted {
        buf.extend_from_slice(&(c.bom_ref.len() as u32).to_be_bytes());
        buf.extend_from_slice(c.bom_ref.as_bytes());
        buf.extend_from_slice(c.component_type.as_bytes());
        buf.push(0);
        buf.extend_from_slice(c.asset.sha512_hex.as_bytes());
        buf.extend_from_slice(c.asset.profile_oid.as_bytes());
        buf.push(0);
        buf.extend_from_slice(c.hash_scope.as_bytes());
        buf.push(0);
        buf.extend_from_slice(c.crypto_posture.as_bytes());
        buf.push(0);
        for d in &c.workspace_deps {
            buf.extend_from_slice(d.as_bytes());
            buf.push(0);
        }
        for &a in &c.algorithm_ids {
            buf.extend_from_slice(a.as_bytes());
            buf.push(0);
        }
        for &(pk, pv) in &c.extra_properties {
            buf.extend_from_slice(pk.as_bytes());
            buf.push(b'=');
            buf.extend_from_slice(pv.as_bytes());
            buf.push(0);
        }
        buf.push(0xFF);
    }
    let digest = sha512_digest(&buf);
    let b = digest.as_bytes();
    let mut u = [0u8; 16];
    for (dst, src) in u.iter_mut().zip(b.iter().take(16)) {
        *dst = *src;
    }
    // RFC 9562 UUIDv8 (deterministic hash-derived) + variant 10xx.
    if let Some(v) = u.get_mut(6) {
        *v = (*v & 0x0f) | 0x80;
    }
    if let Some(r) = u.get_mut(8) {
        *r = (*r & 0x3f) | 0x80;
    }
    let h = |i: usize| u.get(i).copied().unwrap_or(0);
    format!(
        "urn:uuid:{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        h(0), h(1), h(2), h(3), h(4), h(5), h(6), h(7),
        h(8), h(9), h(10), h(11), h(12), h(13), h(14), h(15)
    )
}

fn validate_asset_common(a: &CbomAsset) -> Result<(), RefusalCode> {
    if a.name.trim().is_empty()
        || a.algorithm.trim().is_empty()
        || !matches!(
            a.profile_oid.as_str(),
            "urn:oid:1.3.6.1.4.1.0.20.1" | "urn:oid:1.3.6.1.4.1.0.20.2"
        )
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
    Ok(())
}

/// Emit schema-conformant `CycloneDX 1.7` / `1.6` CBOM JSON with explicit algorithm
/// catalog entries and verified `dependencies[]` graph (`0xEB06` / `0xE549` / `0xE820`).
///
/// Note: CycloneDX `1.7` currently shares the `1.6` emitter pending offline
/// CycloneDX 1.7 schema bundling.
pub fn export_cbom_v2(
    spec_version: &str,
    expected_components: &[&str],
    specs: &[CbomComponentSpec],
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
    let mut seen_refs = BTreeSet::new();
    let mut sorted: Vec<&CbomComponentSpec> = Vec::with_capacity(specs.len());
    let mut used_algs: BTreeMap<&'static str, &'static AlgorithmSpec> = BTreeMap::new();

    for c in specs {
        validate_asset_common(&c.asset)?;
        if c.bom_ref.trim().is_empty()
            || !seen_names.insert(c.asset.name.as_str())
            || !seen_refs.insert(c.bom_ref.as_str())
        {
            return Err(RefusalCode::EB06CbomGap);
        }
        if !matches!(c.component_type, "application" | "library" | "file" | "framework") {
            return Err(RefusalCode::EB06CbomGap);
        }
        check_no_banned_or_secret(&c.bom_ref)?;
        check_no_banned_or_secret(c.component_type)?;
        check_no_banned_or_secret(c.hash_scope)?;
        check_no_banned_or_secret(c.crypto_posture)?;
        let mut seen_props = BTreeSet::new();
        for &(pk, pv) in &c.extra_properties {
            if !seen_props.insert(pk) {
                return Err(RefusalCode::EB06CbomGap);
            }
            check_no_banned_or_secret(pk)?;
            check_no_banned_or_secret(pv)?;
        }
        if c.crypto_posture == "crypto" && c.algorithm_ids.is_empty() {
            return Err(RefusalCode::EB06CbomGap);
        }
        let mut seen_algs = BTreeSet::new();
        for &alg_id in &c.algorithm_ids {
            if !seen_algs.insert(alg_id) {
                return Err(RefusalCode::EB06CbomGap);
            }
            let alg = lookup_alg(alg_id).ok_or(RefusalCode::EB06CbomGap)?;
            used_algs.insert(alg.id, alg);
        }
        sorted.push(c);
    }

    for &req in expected_components {
        if !seen_names.contains(req) {
            return Err(RefusalCode::EB06CbomGap);
        }
    }

    // Validate all workspace dependency refs resolve to real components and have no self-loops.
    for c in &sorted {
        for dep in &c.workspace_deps {
            if dep == &c.bom_ref || !seen_refs.contains(dep.as_str()) {
                return Err(RefusalCode::EB06CbomGap);
            }
        }
    }

    sorted.sort_by(|a, b| a.asset.name.cmp(&b.asset.name));

    let schema_url = if spec_version == "1.7" {
        "http://cyclonedx.org/schema/bom-1.7.schema.json"
    } else {
        "http://cyclonedx.org/schema/bom-1.6.schema.json"
    };
    let serial = derive_serial_uuid_v8(spec_version, &sorted);

    let mut json = String::new();
    json.push_str("{\n");
    json.push_str(&format!("  \"$schema\": \"{}\",\n", schema_url));
    json.push_str("  \"bomFormat\": \"CycloneDX\",\n");
    json.push_str(&format!("  \"specVersion\": \"{}\",\n", json_escape(spec_version)));
    json.push_str(&format!("  \"serialNumber\": \"{}\",\n", serial));
    json.push_str("  \"version\": 1,\n");
    json.push_str("  \"metadata\": {\n");
    json.push_str("    \"properties\": [\n");
    json.push_str("      {\"name\": \"cra:technical-file-retention-years\", \"value\": \"10\"},\n");
    json.push_str("      {\"name\": \"cra:art14-active-since\", \"value\": \"2026-09-11\"},\n");
    json.push_str("      {\"name\": \"cra:main-enforcement\", \"value\": \"2027-12-11\"},\n");
    json.push_str("      {\"name\": \"cra:foss-steward-exemption-claimed\", \"value\": \"false\"},\n");
    json.push_str("      {\"name\": \"affidavit:ga-eligible\", \"value\": \"false\"}\n");
    json.push_str("    ]\n");
    json.push_str("  },\n");
    json.push_str("  \"components\": [\n");

    let total_components = sorted.len() + used_algs.len();
    let mut emitted = 0usize;

    for c in &sorted {
        emitted += 1;
        let comma = if emitted < total_components { "," } else { "" };
        json.push_str("    {\n");
        json.push_str(&format!("      \"type\": \"{}\",\n", json_escape(c.component_type)));
        json.push_str(&format!("      \"bom-ref\": \"{}\",\n", json_escape(&c.bom_ref)));
        json.push_str(&format!("      \"name\": \"{}\",\n", json_escape(&c.asset.name)));
        json.push_str(&format!(
            "      \"hashes\": [{{\"alg\": \"SHA-512\", \"content\": \"{}\"}}],\n",
            json_escape(&c.asset.sha512_hex)
        ));
        json.push_str("      \"properties\": [\n");
        json.push_str(&format!(
            "        {{\"name\": \"affidavit:profile-oid\", \"value\": \"{}\"}},\n",
            json_escape(&c.asset.profile_oid)
        ));
        json.push_str(&format!(
            "        {{\"name\": \"affidavit:hash-scope\", \"value\": \"{}\"}},\n",
            json_escape(c.hash_scope)
        ));
        let extra_comma = if c.extra_properties.is_empty() { "" } else { "," };
        json.push_str(&format!(
            "        {{\"name\": \"affidavit:crypto-posture\", \"value\": \"{}\"}}{}\n",
            json_escape(c.crypto_posture),
            extra_comma
        ));
        for (pi, (pk, pv)) in c.extra_properties.iter().enumerate() {
            let pcomma = if pi + 1 < c.extra_properties.len() { "," } else { "" };
            json.push_str(&format!(
                "        {{\"name\": \"{}\", \"value\": \"{}\"}}{}\n",
                json_escape(pk),
                json_escape(pv),
                pcomma
            ));
        }
        json.push_str("      ]\n");
        json.push_str(&format!("    }}{comma}\n"));
    }

    for alg in used_algs.values() {
        emitted += 1;
        let comma = if emitted < total_components { "," } else { "" };
        let alg_ref = format!("crypto/algorithm/{}", alg.id);
        let funcs = alg
            .functions
            .iter()
            .map(|f| format!("\"{}\"", json_escape(f)))
            .collect::<Vec<_>>()
            .join(", ");
        let mode_field = match alg.mode {
            Some(m) => format!("\"mode\": \"{}\", ", json_escape(m)),
            None => String::new(),
        };
        json.push_str("    {\n");
        json.push_str("      \"type\": \"cryptographic-asset\",\n");
        json.push_str(&format!("      \"bom-ref\": \"{}\",\n", json_escape(&alg_ref)));
        json.push_str(&format!("      \"name\": \"{}\",\n", json_escape(alg.name)));
        json.push_str("      \"cryptoProperties\": {\n");
        json.push_str("        \"assetType\": \"algorithm\",\n");
        json.push_str(&format!(
            "        \"algorithmProperties\": {{\"primitive\": \"{}\", {}\"parameterSetIdentifier\": \"{}\", \"nistQuantumSecurityLevel\": {}, \"cryptoFunctions\": [{}]}},\n",
            json_escape(alg.primitive),
            mode_field,
            json_escape(alg.parameter_set),
            alg.nist_quantum_level,
            funcs
        ));
        json.push_str(&format!("        \"oid\": \"{}\"\n", json_escape(alg.oid)));
        json.push_str("      }\n");
        json.push_str(&format!("    }}{comma}\n"));
    }

    json.push_str("  ],\n");
    json.push_str("  \"dependencies\": [\n");
    for (idx, c) in sorted.iter().enumerate() {
        let comma = if idx + 1 < sorted.len() { "," } else { "" };
        let mut deps: BTreeSet<String> = c.workspace_deps.iter().cloned().collect();
        for &alg_id in &c.algorithm_ids {
            deps.insert(format!("crypto/algorithm/{alg_id}"));
        }
        let dep_list = deps
            .iter()
            .map(|d| format!("\"{}\"", json_escape(d)))
            .collect::<Vec<_>>()
            .join(", ");
        json.push_str(&format!(
            "    {{\"ref\": \"{}\", \"dependsOn\": [{}]}}{}\n",
            json_escape(&c.bom_ref),
            dep_list,
            comma
        ));
    }
    json.push_str("  ]\n");
    json.push_str("}\n");

    Ok(CbomExport {
        spec_version: spec_version.to_string(),
        json,
        asset_count: sorted.len(),
    })
}

/// Compact backwards-compatible CBOM export facade delegating to [`export_cbom_v2`].
pub fn export_cbom(
    spec_version: &str,
    expected_components: &[&str],
    assets: &[CbomAsset],
) -> Result<CbomExport, RefusalCode> {
    let mut specs = Vec::with_capacity(assets.len());
    for a in assets {
        specs.push(CbomComponentSpec {
            asset: a.clone(),
            component_type: "library",
            bom_ref: format!("pkg:cargo/{}", a.name),
            hash_scope: "caller-supplied",
            crypto_posture: "caller-declared",
            workspace_deps: Vec::new(),
            algorithm_ids: Vec::new(),
            extra_properties: Vec::new(),
        });
    }
    export_cbom_v2(spec_version, expected_components, &specs)
}

/// Phase 0 Arrow Blackboard (`AOSL`) and companion wire-frame contract summary
/// recorded alongside CBOM technical-file artifacts (`0xEB10` alignment fence;
/// non-GA `PAPER_FIRST_PRIVATE_IMPL` posture).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct BlackboardContractSummary {
    /// Canonical 4-byte ASCII magic tag (`"AOSL"`).
    pub magic: &'static str,
    /// Required Apache Arrow Blackboard cache-line alignment in bytes (`64`).
    pub alignment_bytes: usize,
    /// Required Arrow Blackboard slab flag bit (`1`).
    pub flag_arrow_slab: u32,
    /// Companion `AoQ1 v4` header length in bytes (`192`).
    pub aoq1_v4_header_bytes: usize,
    /// Companion `PccfV2` envelope length in bytes (`768`).
    pub pccf_v2_bytes: usize,
    /// Companion `AOD2` archival footer length in bytes (`4800`).
    pub aod2_footer_bytes: usize,
    /// Active release track posture (`"PAPER_FIRST_PRIVATE_IMPL"`).
    pub release_face_mode: &'static str,
    /// General-availability eligibility flag (`false` in Phase 0 / `PARTIAL_ALIVE`).
    pub ga_eligible: bool,
    /// Canonical closed 5-stage autonomic cybernetic loop stage count (`5`).
    pub autonomic_loop_stages: u8,
}

impl BlackboardContractSummary {
    /// Render a deterministic JSON object fragment representing this contract summary.
    pub fn to_json_fragment(&self) -> String {
        format!(
            "{{\"magic\":\"{}\",\"alignment_bytes\":{},\"flag_arrow_slab\":{},\"aoq1_v4_header_bytes\":{},\"pccf_v2_bytes\":{},\"aod2_footer_bytes\":{},\"release_face_mode\":\"{}\",\"ga_eligible\":{},\"autonomic_loop_stages\":{}}}",
            json_escape(self.magic),
            self.alignment_bytes,
            self.flag_arrow_slab,
            self.aoq1_v4_header_bytes,
            self.pccf_v2_bytes,
            self.aod2_footer_bytes,
            json_escape(self.release_face_mode),
            self.ga_eligible,
            self.autonomic_loop_stages
        )
    }
}

/// Return the canonical Phase 0 Arrow Blackboard (`AOSL`) contract summary.
pub const fn phase0_blackboard_contract() -> BlackboardContractSummary {
    BlackboardContractSummary {
        magic: "AOSL",
        alignment_bytes: 64,
        flag_arrow_slab: 1,
        aoq1_v4_header_bytes: 192,
        pccf_v2_bytes: 768,
        aod2_footer_bytes: 4_800,
        release_face_mode: "PAPER_FIRST_PRIVATE_IMPL",
        ga_eligible: false,
        autonomic_loop_stages: 5,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn phase0_blackboard_contract_and_json_fragment_are_canonical() {
        let summary = phase0_blackboard_contract();
        assert_eq!(summary.magic, "AOSL");
        assert_eq!(summary.alignment_bytes, 64);
        assert_eq!(summary.flag_arrow_slab, 1);
        assert_eq!(summary.aoq1_v4_header_bytes, 192);
        assert_eq!(summary.pccf_v2_bytes, 768);
        assert_eq!(summary.aod2_footer_bytes, 4_800);
        assert_eq!(summary.release_face_mode, "PAPER_FIRST_PRIVATE_IMPL");
        assert!(!summary.ga_eligible);
        assert_eq!(summary.autonomic_loop_stages, 5);

        let fragment = summary.to_json_fragment();
        assert_eq!(fragment, summary.to_json_fragment());
        assert_eq!(
            fragment,
            "{\"magic\":\"AOSL\",\"alignment_bytes\":64,\"flag_arrow_slab\":1,\"aoq1_v4_header_bytes\":192,\"pccf_v2_bytes\":768,\"aod2_footer_bytes\":4800,\"release_face_mode\":\"PAPER_FIRST_PRIVATE_IMPL\",\"ga_eligible\":false,\"autonomic_loop_stages\":5}"
        );
    }

    #[test]
    fn blackboard_to_json_fragment_has_exact_keys_no_trailing_comma_and_valid_escaping() {
        let fragment = phase0_blackboard_contract().to_json_fragment();
        assert!(fragment.starts_with('{'));
        assert!(fragment.ends_with('}'));
        assert!(!fragment.contains(",}"));
        assert!(!fragment.contains(",]"));
        assert!(!fragment.contains(",,"));

        let expected_keys = [
            "magic",
            "alignment_bytes",
            "flag_arrow_slab",
            "aoq1_v4_header_bytes",
            "pccf_v2_bytes",
            "aod2_footer_bytes",
            "release_face_mode",
            "ga_eligible",
            "autonomic_loop_stages",
        ];
        let mut last_pos = 0usize;
        for key in expected_keys {
            let needle = format!("\"{key}\":");
            let matches: Vec<_> = fragment.match_indices(&needle).collect();
            assert_eq!(matches.len(), 1, "expected exactly one occurrence of {needle}");
            let pos = matches[0].0;
            assert!(pos > last_pos, "unexpected key ordering for {key}");
            last_pos = pos;
        }
        assert_eq!(fragment.matches(':').count(), expected_keys.len());
        assert_eq!(fragment.matches(',').count(), expected_keys.len() - 1);

        let escaped = BlackboardContractSummary {
            magic: "AO\"\\SL\n",
            alignment_bytes: 64,
            flag_arrow_slab: 1,
            aoq1_v4_header_bytes: 192,
            pccf_v2_bytes: 768,
            aod2_footer_bytes: 4_800,
            release_face_mode: "PAPER\tFIRST\r\x01",
            ga_eligible: false,
            autonomic_loop_stages: 5,
        }
        .to_json_fragment();
        assert!(escaped.contains("\"magic\":\"AO\\\"\\\\SL\\n\""));
        assert!(escaped.contains("\"release_face_mode\":\"PAPER\\tFIRST\\r\\u0001\""));
        assert!(!escaped.contains(",}"));
    }
}
