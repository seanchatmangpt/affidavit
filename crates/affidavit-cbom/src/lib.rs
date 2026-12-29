//! `affidavit-cbom` — Deterministic, secret-free `CycloneDX 1.6` (and `1.7`-labeled) CBOM
//! exporter and EU `CRA` 10-year technical-file record generator.
//!
//! Emits top-level `$schema`, `bomFormat`, `specVersion`, deterministic
//! RFC 9562 UUIDv8 `serialNumber`, `version`, `metadata.properties[]`, `components[]`
//! (`library`/`application`/`file` crates separated from `cryptographic-asset` algorithm
//! entries with `assetType: "algorithm"`, `oid`, and `algorithmProperties`), and `dependencies[]`.
//!
//! Note: [`CYCLONEDX_17_SCHEMA_BUNDLED`] is `false` — no offline CycloneDX `1.7` JSON
//! Schema is bundled yet, so `"1.7"` exports emit the `1.6`-compatible structural layout
//! and explicitly record `affidavit:emitted-schema-version = "1.6"` in metadata.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use affidavit_ring0::{sha512_digest, RefusalCode};
use std::collections::{BTreeMap, BTreeSet};

/// Whether an official offline CycloneDX `1.7` JSON Schema is bundled and enforced.
///
/// Currently `false`: `"1.7"` exports share the `"1.6"` emitter and are NOT validated
/// against a bundled CycloneDX `1.7` schema.
pub const CYCLONEDX_17_SCHEMA_BUNDLED: bool = false;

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
    /// Requested CycloneDX specification version (`"1.7"` or `"1.6"`).
    pub spec_version: String,
    /// Underlying CycloneDX structural schema version actually emitted (`"1.6"`).
    ///
    /// Note: [`CYCLONEDX_17_SCHEMA_BUNDLED`] is `false`, so `"1.7"` requests emit the
    /// `"1.6"`-compatible layout without offline `1.7` schema validation.
    pub emitted_schema_version: String,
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

const OID_CNSA2_NSS: &str = "urn:oid:1.3.6.1.4.1.0.20.1";
const OID_EU_NATO_HYBRID: &str = "urn:oid:1.3.6.1.4.1.0.20.2";

const CNSA2_NSS_ALGORITHM_IDS: &[&str] = &[
    "sha-512",
    "hmac-sha-512",
    "hkdf-sha-512",
    "aes-256-gcm",
    "aes-256-gmac",
    "ml-dsa-87",
    "ml-kem-1024",
    "lms-sha256-m24",
    "lms-sha256-m32",
];

fn is_cnsa2_nss_allowed_alg(id: &str) -> bool {
    CNSA2_NSS_ALGORITHM_IDS.contains(&id)
}

fn has_uppercase_or_whitespace(s: &str) -> bool {
    s.chars().any(|c| c.is_uppercase() || c.is_whitespace())
}

fn compact_ascii_alnum_lower(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c.to_ascii_lowercase());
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
    let compact = compact_ascii_alnum_lower(field);
    for secret in ["private_key", "private-key", "private key", "privkey", "begin private"] {
        if lower.contains(secret) {
            return Err(RefusalCode::E549SecretSpill);
        }
    }
    if compact.contains("privatekey")
        || compact.contains("privkey")
        || compact.contains("beginprivate")
        || contains_word_token(&lower, "secret")
    {
        return Err(RefusalCode::E549SecretSpill);
    }
    for banned in [
        "blake3",
        "md5",
        "md-5",
        "sha-1",
        "sha1",
        "slh-dsa",
        "slh_dsa",
        "sphincs",
        "fips-205",
        "fips205",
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
        "xmss-mt",
        "xmss^mt",
        "hss-lms",
        "hqc-256",
        "frodokem",
        "lms-sign",
        "xmss-sign",
    ] {
        if lower.contains(banned) {
            return Err(RefusalCode::E820BannedCrypto);
        }
    }
    for banned_compact in [
        "blake3",
        "b3sum",
        "md5",
        "sha1",
        "slhdsa",
        "sphincs",
        "fips205",
        "mldsa65",
        "mldsa44",
        "mlkem512",
        "mlkem768",
        "ed25519",
        "aes128",
        "ecdsa",
        "p256",
        "secp256r1",
        "prime256",
        "chacha20",
        "x25519",
        "bulletproof",
        "xmssmt",
        "hsslms",
        "hqc256",
        "frodokem",
        "lmssign",
        "xmsssign",
    ] {
        if compact.contains(banned_compact) {
            return Err(RefusalCode::E820BannedCrypto);
        }
    }
    for token in ["rc4", "des", "3des", "rsa", "hqc", "hss"] {
        if contains_word_token(&lower, token) {
            return Err(RefusalCode::E820BannedCrypto);
        }
    }
    Ok(())
}

fn validate_sha512_hex(sha512_hex: &str) -> Result<(), RefusalCode> {
    check_no_banned_or_secret(sha512_hex)?;
    let compact = compact_ascii_alnum_lower(sha512_hex);
    for banned_digest in [
        "sha256",
        "sha224",
        "sha384",
        "sha3",
        "shake",
        "ripemd",
        "sm3",
        "whirlpool",
    ] {
        if compact.contains(banned_digest) {
            return Err(RefusalCode::E820BannedCrypto);
        }
    }
    let trimmed = sha512_hex.trim();
    if matches!(trimmed.len(), 32 | 40 | 64) && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(RefusalCode::E820BannedCrypto);
    }
    if sha512_hex.len() != 128
        || !sha512_hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        || sha512_hex.bytes().all(|b| b == b'0')
    {
        return Err(RefusalCode::EB06CbomGap);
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
        || !matches!(a.profile_oid.as_str(), OID_CNSA2_NSS | OID_EU_NATO_HYBRID)
    {
        return Err(RefusalCode::EB06CbomGap);
    }
    if a.has_conflict {
        return Err(RefusalCode::EB06CbomGap);
    }
    check_no_banned_or_secret(&a.name)?;
    check_no_banned_or_secret(&a.algorithm)?;
    check_no_banned_or_secret(&a.profile_oid)?;
    validate_sha512_hex(&a.sha512_hex)?;
    if has_uppercase_or_whitespace(&a.name) || a.algorithm.chars().any(char::is_whitespace) {
        return Err(RefusalCode::EB06CbomGap);
    }
    if a.profile_oid == OID_CNSA2_NSS && has_uppercase_or_whitespace(&a.algorithm) {
        return Err(RefusalCode::EB06CbomGap);
    }
    Ok(())
}

/// Emit `CycloneDX 1.6` CBOM JSON (or `1.7`-labeled export sharing the `1.6` emitter)
/// with explicit algorithm catalog entries and verified `dependencies[]` graph
/// (`0xEB06` / `0xE549` / `0xE820`).
///
/// Note: [`CYCLONEDX_17_SCHEMA_BUNDLED`] is `false`. Requests with `spec_version == "1.7"`
/// currently share the `"1.6"` emitter (`emitted_schema_version = "1.6"`) and emit explicit
/// `affidavit:emitted-schema-version` and `affidavit:cyclonedx-1.7-schema-bundled` metadata
/// properties so buyers and auditors are never misled into assuming offline `1.7` schema
/// validation occurred.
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
        check_no_banned_or_secret(req)?;
        if req.trim().is_empty()
            || has_uppercase_or_whitespace(req)
            || !seen_expected.insert(req)
        {
            return Err(RefusalCode::EB06CbomGap);
        }
    }

    let mut seen_names = BTreeSet::new();
    let mut seen_refs = BTreeSet::new();
    let mut sorted: Vec<&CbomComponentSpec> = Vec::with_capacity(specs.len());
    let mut used_algs: BTreeMap<&'static str, &'static AlgorithmSpec> = BTreeMap::new();

    for c in specs {
        validate_asset_common(&c.asset)?;
        check_no_banned_or_secret(&c.bom_ref)?;
        if c.bom_ref.trim().is_empty()
            || has_uppercase_or_whitespace(&c.bom_ref)
            || !seen_names.insert(c.asset.name.as_str())
            || !seen_refs.insert(c.bom_ref.as_str())
        {
            return Err(RefusalCode::EB06CbomGap);
        }
        if !matches!(c.component_type, "application" | "library" | "file" | "framework") {
            return Err(RefusalCode::EB06CbomGap);
        }
        check_no_banned_or_secret(c.component_type)?;
        check_no_banned_or_secret(c.hash_scope)?;
        if c.hash_scope.trim().is_empty() || c.hash_scope.chars().any(char::is_whitespace) {
            return Err(RefusalCode::EB06CbomGap);
        }
        check_no_banned_or_secret(c.crypto_posture)?;
        if c.crypto_posture.trim().is_empty() || c.crypto_posture != c.crypto_posture.trim() {
            return Err(RefusalCode::EB06CbomGap);
        }
        let mut seen_props = BTreeSet::new();
        for &(pk, pv) in &c.extra_properties {
            if !seen_props.insert(pk) {
                return Err(RefusalCode::EB06CbomGap);
            }
            check_no_banned_or_secret(pk)?;
            check_no_banned_or_secret(pv)?;
            if pk.trim().is_empty()
                || has_uppercase_or_whitespace(pk)
                || pv.trim().is_empty()
                || pv != pv.trim()
            {
                return Err(RefusalCode::EB06CbomGap);
            }
            if c.asset.profile_oid == OID_CNSA2_NSS && has_uppercase_or_whitespace(pv) {
                return Err(RefusalCode::EB06CbomGap);
            }
        }
        if c.crypto_posture == "crypto" && c.algorithm_ids.is_empty() {
            return Err(RefusalCode::EB06CbomGap);
        }
        let mut seen_algs = BTreeSet::new();
        for &alg_id in &c.algorithm_ids {
            check_no_banned_or_secret(alg_id)?;
            if has_uppercase_or_whitespace(alg_id) || !seen_algs.insert(alg_id) {
                return Err(RefusalCode::EB06CbomGap);
            }
            if c.asset.profile_oid == OID_CNSA2_NSS && !is_cnsa2_nss_allowed_alg(alg_id) {
                return Err(RefusalCode::E820BannedCrypto);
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
            check_no_banned_or_secret(dep)?;
            if has_uppercase_or_whitespace(dep)
                || dep == &c.bom_ref
                || !seen_refs.contains(dep.as_str())
            {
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
    json.push_str("      {\"name\": \"affidavit:ga-eligible\", \"value\": \"false\"},\n");
    json.push_str("      {\"name\": \"affidavit:emitted-schema-version\", \"value\": \"1.6\"},\n");
    if spec_version == "1.7" {
        json.push_str(
            "      {\"name\": \"affidavit:cyclonedx-1.7-schema-bundled\", \"value\": \"false\"},\n",
        );
        json.push_str(
            "      {\"name\": \"affidavit:cyclonedx-1.7-validation-note\", \"value\": \"shared-1.6-emitter-unvalidated-against-offline-1.7-schema\"}\n",
        );
    } else {
        json.push_str(
            "      {\"name\": \"affidavit:cyclonedx-1.7-schema-bundled\", \"value\": \"false\"}\n",
        );
    }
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
        emitted_schema_version: "1.6".to_string(),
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

    fn cnsa2_asset(name: &str, algorithm: &str, sha512_hex: String) -> CbomAsset {
        CbomAsset {
            name: name.to_string(),
            algorithm: algorithm.to_string(),
            sha512_hex,
            profile_oid: OID_CNSA2_NSS.to_string(),
            has_conflict: false,
        }
    }

    fn valid_sha512_hex() -> String {
        "a1".repeat(64)
    }

    #[test]
    fn cnsa2_nss_0x0014_cbom_positive_canonical_surface() {
        let hex = valid_sha512_hex();
        let asset = cnsa2_asset("affidavit-crypto-core", "ml-dsa-87", hex.clone());
        let res = export_cbom("1.7", &["affidavit-crypto-core"], &[asset]);
        assert!(res.is_ok());

        let specs = vec![
            CbomComponentSpec {
                asset: cnsa2_asset("affidavit-core", "ml-dsa-87", hex.clone()),
                component_type: "library",
                bom_ref: "pkg:cargo/affidavit-core".to_string(),
                hash_scope: "Cargo.toml",
                crypto_posture: "crypto",
                workspace_deps: Vec::new(),
                algorithm_ids: vec![
                    "sha-512",
                    "aes-256-gcm",
                    "aes-256-gmac",
                    "hkdf-sha-512",
                    "hmac-sha-512",
                    "ml-kem-1024",
                    "ml-dsa-87",
                    "lms-sha256-m24",
                    "lms-sha256-m32",
                ],
                extra_properties: vec![("affidavit:default-feature-profile", OID_CNSA2_NSS)],
            },
            CbomComponentSpec {
                asset: cnsa2_asset("affidavit-gatekeeper-wasm", "ml-dsa-87", "b2".repeat(64)),
                component_type: "library",
                bom_ref: "pkg:cargo/affidavit-gatekeeper-wasm".to_string(),
                hash_scope: "Cargo.toml",
                crypto_posture: "crypto",
                workspace_deps: vec!["pkg:cargo/affidavit-core".to_string()],
                algorithm_ids: vec!["ml-dsa-87", "lms-sha256-m32", "sha-512"],
                extra_properties: vec![("affidavit:mldsa-usage", "verify-only")],
            },
        ];
        let v2 = export_cbom_v2(
            "1.7",
            &["affidavit-core", "affidavit-gatekeeper-wasm"],
            &specs,
        );
        assert!(v2.is_ok());
        if let Ok(bundle) = v2 {
            assert_eq!(bundle.asset_count, 2);
            assert!(bundle.json.contains(OID_CNSA2_NSS));
            assert!(bundle.json.contains("crypto/algorithm/ml-dsa-87"));
            assert!(bundle.json.contains("crypto/algorithm/ml-kem-1024"));
        }
    }

    #[test]
    fn cnsa2_nss_0x0014_cbom_rejects_banned_algs_digests_and_noncanonical_tokens() {
        let hex = valid_sha512_hex();

        // Stateless SLH-DSA, ML-DSA-65, ML-KEM-768, and whitespace/case obfuscations -> 0xE820.
        for banned_alg in [
            "slh-dsa",
            "SLH-DSA",
            "SLH-DSA-SHA2-256s",
            "SLH DSA",
            "slh_dsa",
            "sphincs",
            "fips-205",
            "ml-dsa-65",
            "ML-DSA-65",
            "ML DSA 65",
            "ml_dsa_65",
            "mldsa65",
            "ml-kem-768",
            "ML-KEM-768",
            "ML\tKEM\n768",
            "ml_kem_768",
            "mlkem768",
        ] {
            let asset = cnsa2_asset("affidavit-core", banned_alg, hex.clone());
            assert_eq!(
                export_cbom("1.7", &["affidavit-core"], &[asset]),
                Err(RefusalCode::E820BannedCrypto)
            );
        }

        // Banned algorithm_ids in export_cbom_v2 -> 0xE820 (never downgraded to 0xEB06).
        for banned_id in ["slh-dsa", "SLH-DSA", "ml-dsa-65", "ml-kem-768", "blake3"] {
            let spec = CbomComponentSpec {
                asset: cnsa2_asset("affidavit-core", "sha-512", hex.clone()),
                component_type: "library",
                bom_ref: "pkg:cargo/affidavit-core".to_string(),
                hash_scope: "Cargo.toml",
                crypto_posture: "crypto",
                workspace_deps: Vec::new(),
                algorithm_ids: vec![banned_id],
                extra_properties: Vec::new(),
            };
            assert_eq!(
                export_cbom_v2("1.7", &["affidavit-core"], &[spec]),
                Err(RefusalCode::E820BannedCrypto)
            );
        }

        // 0xE820-banned digests (blake3:, sha256:, sha1:, md5:, truncated 64/40/32 hex).
        for banned_digest in [
            format!("blake3:{}", "a".repeat(64)),
            format!("BLAKE3:{}", "a".repeat(64)),
            format!(" blake3:{}", "a".repeat(64)),
            format!("sha256:{}", "a".repeat(64)),
            format!("sha1:{}", "a".repeat(40)),
            format!("md5:{}", "a".repeat(32)),
            "ab".repeat(32),
            "AB".repeat(32),
            "cd".repeat(20),
            "ef".repeat(16),
        ] {
            let asset = cnsa2_asset("affidavit-core", "sha-512", banned_digest);
            assert_eq!(
                export_cbom("1.7", &["affidavit-core"], &[asset]),
                Err(RefusalCode::E820BannedCrypto)
            );
        }

        // Uppercase or whitespace tokens rejected under 0x0014.
        for bad_alg in [
            "SHA-512",
            "ML-DSA-87",
            " sha-512",
            "sha-512 ",
            "ml dsa 87",
            "ml-dsa-87\n",
        ] {
            let asset = cnsa2_asset("affidavit-core", bad_alg, hex.clone());
            assert_eq!(
                export_cbom("1.7", &["affidavit-core"], &[asset]),
                Err(RefusalCode::EB06CbomGap)
            );
        }

        for bad_name in [
            "Affidavit-Core",
            " affidavit-core",
            "affidavit-core ",
            "affidavit core",
            "affidavit-core\t",
        ] {
            let asset = cnsa2_asset(bad_name, "sha-512", hex.clone());
            assert_eq!(
                export_cbom("1.7", &[bad_name], &[asset]),
                Err(RefusalCode::EB06CbomGap)
            );
        }

        // Uppercase or whitespace sha512_hex rejected.
        for bad_hex in [
            "AB".repeat(64),
            format!(" {}", "a".repeat(127)),
            format!("{} ", "a".repeat(127)),
            "00".repeat(64),
        ] {
            let asset = cnsa2_asset("affidavit-core", "sha-512", bad_hex);
            assert_eq!(
                export_cbom("1.7", &["affidavit-core"], &[asset]),
                Err(RefusalCode::EB06CbomGap)
            );
        }

        // Uppercase or whitespace bom_ref / extra_properties rejected under 0x0014.
        let bad_ref_spec = CbomComponentSpec {
            asset: cnsa2_asset("affidavit-core", "sha-512", hex.clone()),
            component_type: "library",
            bom_ref: "pkg:cargo/Affidavit-Core".to_string(),
            hash_scope: "Cargo.toml",
            crypto_posture: "crypto",
            workspace_deps: Vec::new(),
            algorithm_ids: vec!["sha-512"],
            extra_properties: Vec::new(),
        };
        assert_eq!(
            export_cbom_v2("1.7", &["affidavit-core"], &[bad_ref_spec]),
            Err(RefusalCode::EB06CbomGap)
        );

        let bad_prop_spec = CbomComponentSpec {
            asset: cnsa2_asset("affidavit-core", "sha-512", hex),
            component_type: "library",
            bom_ref: "pkg:cargo/affidavit-core".to_string(),
            hash_scope: "Cargo.toml",
            crypto_posture: "crypto",
            workspace_deps: Vec::new(),
            algorithm_ids: vec!["sha-512"],
            extra_properties: vec![("affidavit:mldsa-usage", "Verify Only")],
        };
        assert_eq!(
            export_cbom_v2("1.7", &["affidavit-core"], &[bad_prop_spec]),
            Err(RefusalCode::EB06CbomGap)
        );
    }

    #[test]
    fn cyclonedx_17_vs_16_emission_discloses_unbundled_17_schema() {
        const _: () = assert!(!CYCLONEDX_17_SCHEMA_BUNDLED);

        let asset = cnsa2_asset("affidavit-crypto-core", "ml-dsa-87", valid_sha512_hex());

        let v17 = export_cbom("1.7", &["affidavit-crypto-core"], &[asset.clone()]);
        assert!(v17.is_ok());
        if let Ok(bundle) = v17 {
            assert_eq!(bundle.spec_version, "1.7");
            assert_eq!(bundle.emitted_schema_version, "1.6");
            assert!(bundle
                .json
                .contains("{\"name\": \"affidavit:emitted-schema-version\", \"value\": \"1.6\"}"));
            assert!(bundle.json.contains(
                "{\"name\": \"affidavit:cyclonedx-1.7-schema-bundled\", \"value\": \"false\"}"
            ));
            assert!(bundle.json.contains(
                "{\"name\": \"affidavit:cyclonedx-1.7-validation-note\", \"value\": \"shared-1.6-emitter-unvalidated-against-offline-1.7-schema\"}"
            ));
            assert!(!bundle.json.contains(",\n    ]"));
        }

        let v16 = export_cbom("1.6", &["affidavit-crypto-core"], &[asset]);
        assert!(v16.is_ok());
        if let Ok(bundle) = v16 {
            assert_eq!(bundle.spec_version, "1.6");
            assert_eq!(bundle.emitted_schema_version, "1.6");
            assert!(bundle
                .json
                .contains("{\"name\": \"affidavit:emitted-schema-version\", \"value\": \"1.6\"}"));
            assert!(bundle.json.contains(
                "{\"name\": \"affidavit:cyclonedx-1.7-schema-bundled\", \"value\": \"false\"}"
            ));
            assert!(!bundle
                .json
                .contains("affidavit:cyclonedx-1.7-validation-note"));
            assert!(!bundle.json.contains(",\n    ]"));
        }
    }

    #[test]
    fn export_cbom_v2_refuses_sha256_and_shake128_under_cnsa2_nss() {
        let hex = valid_sha512_hex();
        for non_cnsa2_alg in [
            "sha-256",
            "sha3-256",
            "sha3-512",
            "shake-128",
            "shake-256",
            "slh-dsa",
            "ml-dsa-65",
            "ml-kem-768",
            "ecdsa",
            "ed25519",
            "p-256",
            "p-384",
            "rsa",
            "chacha20",
        ] {
            let spec = CbomComponentSpec {
                asset: cnsa2_asset("affidavit-core", "sha-512", hex.clone()),
                component_type: "library",
                bom_ref: "pkg:cargo/affidavit-core".to_string(),
                hash_scope: "Cargo.toml",
                crypto_posture: "crypto",
                workspace_deps: Vec::new(),
                algorithm_ids: vec!["sha-512", non_cnsa2_alg],
                extra_properties: Vec::new(),
            };
            assert_eq!(
                export_cbom_v2("1.7", &["affidavit-core"], &[spec]),
                Err(RefusalCode::E820BannedCrypto),
                "expected 0xE820 for non-CNSA2-NSS algorithm_id {non_cnsa2_alg}"
            );
        }

        let eu_nato_spec = CbomComponentSpec {
            asset: CbomAsset {
                name: "affidavit-hybrid".to_string(),
                algorithm: "sha-256".to_string(),
                sha512_hex: hex,
                profile_oid: OID_EU_NATO_HYBRID.to_string(),
                has_conflict: false,
            },
            component_type: "library",
            bom_ref: "pkg:cargo/affidavit-hybrid".to_string(),
            hash_scope: "Cargo.toml",
            crypto_posture: "crypto",
            workspace_deps: Vec::new(),
            algorithm_ids: vec!["sha-256", "shake-128"],
            extra_properties: Vec::new(),
        };
        assert!(export_cbom_v2("1.7", &["affidavit-hybrid"], &[eu_nato_spec]).is_ok());
    }
}
