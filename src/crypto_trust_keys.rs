//! Key identity, custody semantics, and the public-key registry for the affidavit cryptographic trust plane.
//
// Consumed query columns (keys.rq): domain_tag, algs, origins, providers.
// Rendered by ggen (affidavit-trust-plane-pack) from the ctp: graph.
// Edit the ontology and re-render; never edit this file by hand.
//
// House law: certify-don't-decide — keys prove identity and custody; they
// never confer authority. Refusals are typed values, never panics.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

/// Trust-plane policy domain tag (ctp:policy-v1 ctp:domainTag).
pub const DOMAIN_TAG: &str = "affidavit.crypto-trust-plane.v1";

/// Asymmetric signature algorithms admitted by the trust plane, rendered from
/// the `ctp:alg-*` individuals in graph order (ordered by `ctp:algorithmName`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AlgorithmId {
    /// ES256 (presence algorithm; classical, never satisfies the PQC floor).
    Es256,
    /// ML-DSA-87 (FIPS 204, CNSA 2.0).
    #[serde(rename = "ML_DSA_87")]
    MlDsa87,
}

impl AlgorithmId {
    /// Canonical algorithm name as declared in the graph (`ctp:algorithmName`).
    pub fn as_str(self) -> &'static str {
        match self {
            AlgorithmId::Es256 => "ES256",
            AlgorithmId::MlDsa87 => "ML-DSA-87",
        }
    }

    /// Fixed public-key length in bytes as declared by the graph
    /// (`ctp:publicKeyLength`).
    pub fn public_key_len(self) -> Option<usize> {
        match self {
            AlgorithmId::Es256 => Some(65),
            AlgorithmId::MlDsa87 => Some(affidavit_core::alg::MLDSA87_PK_LEN),
        }
    }

    /// Assurance profile the algorithm serves under the trust-plane policy.
    pub fn profile(self) -> CryptoProfile {
        match self {
            AlgorithmId::Es256 => CryptoProfile::Classical,
            AlgorithmId::MlDsa87 => CryptoProfile::Pqc,
        }
    }

    /// Every algorithm admitted by the graph, in graph order.
    pub fn all() -> &'static [AlgorithmId] {
        &[AlgorithmId::Es256, AlgorithmId::MlDsa87]
    }
}

/// Assurance profile: classical, post-quantum, or hybrid composition.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CryptoProfile {
    /// Classical cryptography only (e.g. ECDSA P-256).
    Classical,
    /// Composite classical + post-quantum material.
    Hybrid,
    /// Post-quantum only.
    Pqc,
}

impl CryptoProfile {
    /// Variant name; the serde wire form is SCREAMING_SNAKE_CASE.
    pub fn as_str(self) -> &'static str {
        match self {
            CryptoProfile::Classical => "Classical",
            CryptoProfile::Hybrid => "Hybrid",
            CryptoProfile::Pqc => "Pqc",
        }
    }
}

/// Key custody provider kinds, rendered from the graph's key providers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum KeyProviderKind {
    Hsm,
    SecureEnclave,
    Software,
}

impl KeyProviderKind {
    /// Provider kind tag as declared in the graph (`ctp:providerKind`).
    pub fn kind(self) -> &'static str {
        match self {
            KeyProviderKind::Hsm => "HSM",
            KeyProviderKind::SecureEnclave => "SECURE_ENCLAVE",
            KeyProviderKind::Software => "SOFTWARE",
        }
    }

    /// Whether the provider may export key material
    /// (`ctp:keyMaterialExportable`).
    pub fn key_material_exportable(self) -> bool {
        match self {
            KeyProviderKind::Hsm => false,
            KeyProviderKind::SecureEnclave => false,
            KeyProviderKind::Software => true,
        }
    }
}

/// Key-id width in bits (the full SHA-512 fingerprint).
pub const KEY_ID_BITS: usize = 512;

/// Registry-unique 512-bit key identifier: `afk1_` + the full 128 hex
/// characters of the SHA-512 key fingerprint (133 characters total).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct KeyId(pub String);

impl KeyId {
    /// Derives the identifier from a key fingerprint.
    pub fn from_fingerprint(fingerprint: &KeyFingerprint) -> KeyId {
        KeyId(format!("afk1_{}", fingerprint.as_hex()))
    }
}

impl fmt::Display for KeyId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// SHA-512 digest, domain-separated under [`DOMAIN_TAG`], over the canonical
/// key encoding (algorithm name + public-key bytes). Serialized as 128
/// lowercase hex characters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KeyFingerprint(pub [u8; 64]);

impl KeyFingerprint {
    /// Lowercase hex encoding (128 characters).
    pub fn as_hex(&self) -> String {
        hex_encode(&self.0)
    }

    /// Parses 128 non-zero lowercase hex characters; `None` on any other shape.
    pub fn from_hex(text: &str) -> Option<KeyFingerprint> {
        let bytes = text.as_bytes();
        if bytes.len() != 128 {
            return None;
        }
        let mut out = [0u8; 64];
        for (slot, pair) in out.iter_mut().zip(bytes.chunks(2)) {
            let hi = hex_val(*pair.first()?)?;
            let lo = hex_val(*pair.get(1)?)?;
            *slot = (hi << 4) | lo;
        }
        if out.iter().all(|&b| b == 0) {
            return None;
        }
        Some(KeyFingerprint(out))
    }
}

fn hex_val(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    }
}

impl Serialize for KeyFingerprint {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.as_hex())
    }
}

impl<'de> Deserialize<'de> for KeyFingerprint {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        KeyFingerprint::from_hex(&text)
            .ok_or_else(|| serde::de::Error::custom("key fingerprint must be 128 non-zero lowercase hex characters"))
    }
}

/// Who holds custody of a key: a subject, optionally bound to a device and an
/// organization. Identity only — custody never confers authority.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CustodianIdentity {
    pub subject: String,
    pub device: Option<String>,
    pub org: Option<String>,
}

/// How key material entered the registry, rendered from the graph's key
/// origins. Serde is internally tagged on `"kind"` with SCREAMING_SNAKE_CASE
/// values (`GENERATED`, `IMPORTED`, `HARDWARE_ATTESTED`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "SCREAMING_SNAKE_CASE", deny_unknown_fields)]
pub enum KeyOrigin {
    /// Key lives in hardware and was attested by the named device.
    HardwareAttested { device: String },
    /// Key was imported from an external source.
    Imported { source: String },
    /// Key was generated inside the trust plane.
    Generated,
}

/// Public-key bytes as admitted by the registry, one shape per algorithm
/// family, rendered from the graph's algorithms.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum PublicKeyMaterial {
    /// SEC1 encoding of a P-256 point (presence algorithm).
    Es256Sec1(Vec<u8>),
    /// Fixed-length ML-DSA-87 public key (2592 bytes).
    MlDsa87(Vec<u8>),
}

impl PublicKeyMaterial {
    /// The algorithm this material serves.
    pub fn algorithm(&self) -> AlgorithmId {
        match self {
            PublicKeyMaterial::Es256Sec1(_) => AlgorithmId::Es256,
            PublicKeyMaterial::MlDsa87(_) => AlgorithmId::MlDsa87,
        }
    }

    /// Canonical encoded length in bytes: the graph-declared fixed length of
    /// the algorithm family.
    pub fn encoded_len(&self) -> usize {
        match self {
            PublicKeyMaterial::Es256Sec1(_) => 65,
            PublicKeyMaterial::MlDsa87(_) => affidavit_core::alg::MLDSA87_PK_LEN,
        }
    }

    /// Whether the carried buffer has exactly the declared component length.
    pub fn length_ok(&self) -> bool {
        match self {
            PublicKeyMaterial::Es256Sec1(bytes) => bytes.len() == 65,
            PublicKeyMaterial::MlDsa87(bytes) => bytes.len() == affidavit_core::alg::MLDSA87_PK_LEN,
        }
    }

    /// Canonical byte encoding used for fingerprinting: the raw key bytes.
    pub fn canonical_bytes(&self) -> Vec<u8> {
        match self {
            PublicKeyMaterial::Es256Sec1(bytes) => bytes.clone(),
            PublicKeyMaterial::MlDsa87(bytes) => bytes.clone(),
        }
    }
}

/// A registered public key: identity, custody, provenance, and material.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyRecord {
    pub id: KeyId,
    pub algorithm: AlgorithmId,
    pub fingerprint: KeyFingerprint,
    pub custodian: CustodianIdentity,
    pub origin: KeyOrigin,
    pub public_key: PublicKeyMaterial,
    pub created_epoch: u64,
}

/// Fingerprints canonical key bytes under the trust-plane domain tag:
/// SHA-512 digest over `domain_separated(DOMAIN_TAG, [algorithm name, key encoding])`. The
/// fingerprint binds the bytes to the declared algorithm and the domain, so
/// the same bytes under a different algorithm or domain diverge.
pub fn fingerprint_public_key(
    algorithm: AlgorithmId,
    public_key: &PublicKeyMaterial,
) -> KeyFingerprint {
    let encoding = public_key.canonical_bytes();
    // SHA-512 over the domain-separated encoding -- never the pre-image itself
    // (fingerprint law: domain-separated digest, divergence by alg and bytes).
    let fingerprint = crate::crypto_trust_canonical::digest(
        DOMAIN_TAG,
        &[algorithm.as_str().as_bytes(), encoding.as_slice()],
    );
    KeyFingerprint(fingerprint)
}

/// Typed refusals of the key registry. Values, never panics.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RegistryError {
    #[error("duplicate key {0}")]
    Duplicate(KeyId),
    #[error("duplicate fingerprint {0}")]
    DuplicateFingerprint(String),
    #[error("unknown key {0}")]
    Unknown(KeyId),
    /// The record's claimed fields disagree with the material it carries
    /// (algorithm, length, fingerprint, or id not derived from the key bytes).
    #[error("inconsistent key record {id}: {reason}")]
    Inconsistent {
        /// The id the record claimed.
        id: KeyId,
        /// Which derivation law the record violated.
        reason: String,
    },
}

/// Recomputes every derived field of `record` from its key material and
/// refuses on the first disagreement. The registry never trusts a
/// caller-supplied id, fingerprint, or algorithm: identity is a function of
/// the key bytes.
pub fn check_record_consistency(record: &KeyRecord) -> Result<(), RegistryError> {
    let bad = |reason: &str| RegistryError::Inconsistent {
        id: record.id.clone(),
        reason: reason.to_string(),
    };
    if record.public_key.algorithm() != record.algorithm {
        return Err(bad("algorithm does not match the public-key material"));
    }
    if !record.public_key.length_ok() {
        return Err(bad(
            "public key length is not the algorithm's declared length",
        ));
    }
    let derived = fingerprint_public_key(record.algorithm, &record.public_key);
    if derived != record.fingerprint {
        return Err(bad("fingerprint is not derived from the public key"));
    }
    if KeyId::from_fingerprint(&derived) != record.id {
        return Err(bad("key id is not derived from the fingerprint"));
    }
    Ok(())
}

/// The public-key registry: identity-addressed, fingerprint-unique.
pub trait KeyRegistry {
    /// Admits a key record; refuses duplicates by id and by fingerprint.
    fn register(&mut self, record: KeyRecord) -> Result<(), RegistryError>;
    /// Looks a record up by key id.
    fn lookup(&self, id: &KeyId) -> Option<&KeyRecord>;
    /// All records in custody of the given subject.
    fn by_custodian(&self, subject: &str) -> Vec<&KeyRecord>;
    /// Whether the registry holds the given key id.
    fn contains(&self, id: &KeyId) -> bool;
    /// Number of registered keys.
    fn len(&self) -> usize;
    /// Whether the registry holds no keys.
    fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// In-memory [`KeyRegistry`] ordered by [`KeyId`], refusing duplicate ids and
/// duplicate fingerprints (each by its own typed refusal).
#[derive(Debug, Default, Clone)]
pub struct InMemoryKeyRegistry {
    records: BTreeMap<KeyId, KeyRecord>,
    fingerprints: BTreeSet<KeyFingerprint>,
}

impl InMemoryKeyRegistry {
    /// Creates an empty registry.
    pub fn new() -> InMemoryKeyRegistry {
        InMemoryKeyRegistry::default()
    }
}

impl KeyRegistry for InMemoryKeyRegistry {
    fn register(&mut self, record: KeyRecord) -> Result<(), RegistryError> {
        check_record_consistency(&record)?;
        if self.records.contains_key(&record.id) {
            return Err(RegistryError::Duplicate(record.id));
        }
        if self.fingerprints.contains(&record.fingerprint) {
            return Err(RegistryError::DuplicateFingerprint(
                record.fingerprint.as_hex(),
            ));
        }
        self.fingerprints.insert(record.fingerprint);
        self.records.insert(record.id.clone(), record);
        Ok(())
    }

    fn lookup(&self, id: &KeyId) -> Option<&KeyRecord> {
        self.records.get(id)
    }

    fn by_custodian(&self, subject: &str) -> Vec<&KeyRecord> {
        self.records
            .values()
            .filter(|record| record.custodian.subject == subject)
            .collect()
    }

    fn contains(&self, id: &KeyId) -> bool {
        self.records.contains_key(id)
    }

    fn len(&self) -> usize {
        self.records.len()
    }
}

/// Lowercase hex encoding without a hex-crate dependency.
fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto_trust_canonical::digest as canonical_digest;
    use serde_json::to_value;

    /// Builds key material of an algorithm's declared length, salted by `tag`
    /// so distinct test keys never share a fingerprint.
    fn material_for(alg: AlgorithmId, tag: u8) -> PublicKeyMaterial {
        match alg {
            AlgorithmId::Es256 => PublicKeyMaterial::Es256Sec1(vec![tag; 65]),
            AlgorithmId::MlDsa87 => PublicKeyMaterial::MlDsa87(vec![tag; 2592]),
        }
    }

    fn record(subject: &str, alg: AlgorithmId, tag: u8) -> KeyRecord {
        let public_key = material_for(alg, tag);
        let fingerprint = fingerprint_public_key(alg, &public_key);
        KeyRecord {
            id: KeyId::from_fingerprint(&fingerprint),
            algorithm: alg,
            fingerprint,
            custodian: CustodianIdentity {
                subject: subject.to_string(),
                device: None,
                org: None,
            },
            origin: KeyOrigin::Generated,
            public_key,
            created_epoch: 1_700_000_000,
        }
    }

    #[test]
    fn domain_tag_is_rendered_from_the_graph() {
        assert_eq!(DOMAIN_TAG, "affidavit.crypto-trust-plane.v1");
    }

    #[test]
    fn algorithms_are_ordered_by_graph_name_and_unique() {
        let names: Vec<&str> = AlgorithmId::all().iter().map(|a| a.as_str()).collect();
        assert!(!names.is_empty());
        let mut sorted = names.clone();
        sorted.sort_unstable();
        assert_eq!(names, sorted);
        assert!(names.windows(2).all(|w| w[0] != w[1]));
    }

    #[test]
    fn algorithm_id_serde_round_trips_all_variants() {
        for alg in AlgorithmId::all() {
            let json = serde_json::to_string(alg).expect("serialize algorithm");
            let back: AlgorithmId = serde_json::from_str(&json).expect("deserialize algorithm");
            assert_eq!(&back, alg);
        }
    }

    #[test]
    fn es256_wire_form_is_screaming_snake_case() {
        assert_eq!(
            serde_json::to_string(&AlgorithmId::Es256).expect("serialize ES256"),
            "\"ES256\""
        );
    }

    #[test]
    fn profiles_follow_the_pinned_policy() {
        assert_eq!(AlgorithmId::Es256.profile(), CryptoProfile::Classical);
        assert_eq!(AlgorithmId::MlDsa87.profile(), CryptoProfile::Pqc);
    }

    #[test]
    fn ml_dsa_87_names_and_wire_form() {
        assert_eq!(AlgorithmId::MlDsa87.as_str(), "ML-DSA-87");
        assert_eq!(
            serde_json::to_string(&AlgorithmId::MlDsa87).expect("serialize"),
            "\"ML_DSA_87\""
        );
        assert_eq!(
            PublicKeyMaterial::MlDsa87(vec![0; 2592]).algorithm(),
            AlgorithmId::MlDsa87
        );
        assert!(PublicKeyMaterial::MlDsa87(vec![0; 2592]).length_ok());
        assert!(!PublicKeyMaterial::MlDsa87(vec![0; 1952]).length_ok());
    }

    #[test]
    fn crypto_profile_serde_round_trips_and_as_str_matches() {
        for profile in [
            CryptoProfile::Classical,
            CryptoProfile::Hybrid,
            CryptoProfile::Pqc,
        ] {
            let json = serde_json::to_string(&profile).expect("serialize profile");
            let back: CryptoProfile = serde_json::from_str(&json).expect("deserialize profile");
            assert_eq!(back, profile);
            assert_eq!(back.as_str(), profile.as_str());
        }
    }

    #[test]
    fn public_key_len_matches_the_graph() {
        assert_eq!(AlgorithmId::Es256.public_key_len(), Some(65));
        assert_eq!(AlgorithmId::MlDsa87.public_key_len(), Some(2592));
    }

    #[test]
    fn encoded_len_agrees_with_declared_fixed_length() {
        for alg in AlgorithmId::all() {
            let material = material_for(*alg, 1);
            assert_eq!(Some(material.encoded_len()), alg.public_key_len());
        }
    }

    #[test]
    fn public_key_material_reports_its_algorithm() {
        for alg in AlgorithmId::all() {
            assert_eq!(material_for(*alg, 1).algorithm(), *alg);
        }
    }

    #[test]
    fn key_provider_kind_renders_from_the_graph() {
        assert_eq!(KeyProviderKind::Hsm.kind(), "HSM");
        assert!(!KeyProviderKind::Hsm.key_material_exportable());
        let back: KeyProviderKind =
            serde_json::from_str("\"HSM\"").expect("deserialize provider kind");
        assert_eq!(back, KeyProviderKind::Hsm);
        assert_eq!(KeyProviderKind::SecureEnclave.kind(), "SECURE_ENCLAVE");
        assert!(!KeyProviderKind::SecureEnclave.key_material_exportable());
        let back: KeyProviderKind =
            serde_json::from_str("\"SECURE_ENCLAVE\"").expect("deserialize provider kind");
        assert_eq!(back, KeyProviderKind::SecureEnclave);
        assert_eq!(KeyProviderKind::Software.kind(), "SOFTWARE");
        assert!(KeyProviderKind::Software.key_material_exportable());
        let back: KeyProviderKind =
            serde_json::from_str("\"SOFTWARE\"").expect("deserialize provider kind");
        assert_eq!(back, KeyProviderKind::Software);
    }

    #[test]
    fn key_origin_serde_round_trips_all_variants() {
        let origins = [
            KeyOrigin::Generated,
            KeyOrigin::Imported {
                source: "pkcs12://backup".to_string(),
            },
            KeyOrigin::HardwareAttested {
                device: "yubikey-9c".to_string(),
            },
        ];
        for origin in origins {
            let json = serde_json::to_string(&origin).expect("serialize origin");
            let back: KeyOrigin = serde_json::from_str(&json).expect("deserialize origin");
            assert_eq!(back, origin);
        }
    }

    #[test]
    fn key_origin_wire_tags_are_screaming_snake_kinds() {
        assert_eq!(
            to_value(KeyOrigin::Generated).expect("origin value")["kind"],
            "GENERATED"
        );
        assert_eq!(
            to_value(KeyOrigin::Imported {
                source: "s".to_string()
            })
            .expect("origin value")["kind"],
            "IMPORTED"
        );
        assert_eq!(
            to_value(KeyOrigin::HardwareAttested {
                device: "d".to_string()
            })
            .expect("origin value")["kind"],
            "HARDWARE_ATTESTED"
        );
    }

    #[test]
    fn key_record_serde_round_trips() {
        let rec = record("subject-a", AlgorithmId::MlDsa87, 7);
        let json = serde_json::to_string(&rec).expect("serialize record");
        let back: KeyRecord = serde_json::from_str(&json).expect("deserialize record");
        assert_eq!(back, rec);
    }

    #[test]
    fn fingerprint_is_deterministic() {
        let alg = AlgorithmId::Es256;
        let pk = material_for(alg, 1);
        assert_eq!(
            fingerprint_public_key(alg, &pk),
            fingerprint_public_key(alg, &pk)
        );
    }

    #[test]
    fn fingerprint_diverges_by_algorithm_for_same_bytes() {
        let bytes = vec![7u8; 32];
        let es = fingerprint_public_key(
            AlgorithmId::Es256,
            &PublicKeyMaterial::Es256Sec1(bytes.clone()),
        );
        let mldsa =
            fingerprint_public_key(AlgorithmId::MlDsa87, &PublicKeyMaterial::MlDsa87(bytes));
        assert_ne!(es, mldsa);
    }

    #[test]
    fn fingerprint_diverges_by_bytes_for_same_algorithm() {
        let alg = AlgorithmId::Es256;
        let a = fingerprint_public_key(alg, &PublicKeyMaterial::Es256Sec1(vec![1; 33]));
        let b = fingerprint_public_key(alg, &PublicKeyMaterial::Es256Sec1(vec![2; 33]));
        assert_ne!(a, b);
    }

    #[test]
    fn fingerprint_is_domain_separated() {
        let alg = AlgorithmId::Es256;
        let pk = material_for(alg, 1);
        let fingerprint = fingerprint_public_key(alg, &pk);
        let other_domain = canonical_digest(
            "other-domain",
            &[alg.as_str().as_bytes(), pk.canonical_bytes().as_slice()],
        );
        assert_ne!(fingerprint.0, other_domain);
    }

    #[test]
    fn fingerprint_hex_is_128_lowercase_characters() {
        let alg = AlgorithmId::Es256;
        let hex = fingerprint_public_key(alg, &material_for(alg, 1)).as_hex();
        assert_eq!(hex.len(), 128);
        assert!(hex
            .chars()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));
    }

    #[test]
    fn fingerprint_serde_is_hex_and_refuses_bad_shapes() {
        let alg = AlgorithmId::Es256;
        let fp = fingerprint_public_key(alg, &material_for(alg, 1));
        let json = serde_json::to_string(&fp).expect("serialize");
        assert_eq!(json, format!("\"{}\"", fp.as_hex()));
        let back: KeyFingerprint = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(back, fp);
        assert!(serde_json::from_str::<KeyFingerprint>("\"abcd\"").is_err());
        let bad = format!("\"{}\"", "zz".repeat(64));
        assert!(serde_json::from_str::<KeyFingerprint>(&bad).is_err());
        let upper = format!("\"{}\"", fp.as_hex().to_ascii_uppercase());
        assert!(serde_json::from_str::<KeyFingerprint>(&upper).is_err());
        let zeros = format!("\"{}\"", "0".repeat(128));
        assert!(serde_json::from_str::<KeyFingerprint>(&zeros).is_err());
    }

    #[test]
    fn key_id_format_law() {
        let alg = AlgorithmId::Es256;
        let fingerprint = fingerprint_public_key(alg, &material_for(alg, 1));
        let id = KeyId::from_fingerprint(&fingerprint);
        assert!(id.to_string().starts_with("afk1_"));
        assert_eq!(id.to_string().len(), 5 + KEY_ID_BITS / 4);
        assert_eq!(id.to_string().get(5..), Some(fingerprint.as_hex().as_str()));
        assert_eq!(KeyId::from_fingerprint(&fingerprint), id);
    }

    #[test]
    fn register_then_lookup_round_trips() {
        let mut registry = InMemoryKeyRegistry::new();
        let rec = record("subject-a", AlgorithmId::Es256, 1);
        registry.register(rec.clone()).expect("first registration");
        assert!(registry.contains(&rec.id));
        assert_eq!(registry.len(), 1);
        assert!(!registry.is_empty());
        let found = registry.lookup(&rec.id).expect("registered key found");
        assert_eq!(*found, rec);
    }

    #[test]
    fn register_refuses_duplicate_id_by_name() {
        let mut registry = InMemoryKeyRegistry::new();
        let rec = record("subject-a", AlgorithmId::Es256, 1);
        let id = rec.id.clone();
        registry.register(rec.clone()).expect("first registration");
        let err = registry
            .register(rec)
            .expect_err("duplicate id must be refused");
        assert_eq!(err, RegistryError::Duplicate(id));
    }

    #[test]
    fn register_refuses_same_material_under_a_second_kid() {
        let mut registry = InMemoryKeyRegistry::new();
        let first = record("subject-a", AlgorithmId::MlDsa87, 1);
        registry
            .register(first.clone())
            .expect("first registration");
        // One public key under a second id with an arbitrary fingerprint: the
        // fingerprint/id are not derived from the bytes, so the registry
        // refuses before any uniqueness bookkeeping.
        let mut second = record("subject-b", AlgorithmId::MlDsa87, 1);
        second.id = KeyId("afk1_second".to_string());
        second.fingerprint = KeyFingerprint([0xAB; 64]);
        assert!(matches!(
            registry.register(second),
            Err(RegistryError::Inconsistent { .. })
        ));
        // The honest re-registration of the same material is a duplicate.
        let mut again = record("subject-b", AlgorithmId::MlDsa87, 1);
        again.custodian.subject = "subject-b".to_string();
        assert_eq!(
            registry.register(again).expect_err("same material"),
            RegistryError::Duplicate(first.id)
        );
        assert_eq!(registry.len(), 1);
    }

    #[test]
    fn register_refuses_each_inconsistent_derivation() {
        let mut registry = InMemoryKeyRegistry::new();

        let mut squat = record("subject-a", AlgorithmId::Es256, 1);
        squat.id = KeyId("afk1_squatted".to_string());
        assert!(matches!(
            registry.register(squat),
            Err(RegistryError::Inconsistent { .. })
        ));

        let mut bad_fp = record("subject-a", AlgorithmId::Es256, 2);
        bad_fp.fingerprint = KeyFingerprint([7; 64]);
        bad_fp.id = KeyId::from_fingerprint(&bad_fp.fingerprint);
        assert!(matches!(
            registry.register(bad_fp),
            Err(RegistryError::Inconsistent { .. })
        ));

        let mut wrong_alg = record("subject-a", AlgorithmId::Es256, 3);
        wrong_alg.algorithm = AlgorithmId::MlDsa87;
        assert!(matches!(
            registry.register(wrong_alg),
            Err(RegistryError::Inconsistent { .. })
        ));

        let short = PublicKeyMaterial::MlDsa87(vec![9; 1952]);
        let fingerprint = fingerprint_public_key(AlgorithmId::MlDsa87, &short);
        let short_rec = KeyRecord {
            id: KeyId::from_fingerprint(&fingerprint),
            algorithm: AlgorithmId::MlDsa87,
            fingerprint,
            custodian: CustodianIdentity {
                subject: "subject-a".to_string(),
                device: None,
                org: None,
            },
            origin: KeyOrigin::Generated,
            public_key: short,
            created_epoch: 1,
        };
        assert!(matches!(
            registry.register(short_rec),
            Err(RegistryError::Inconsistent { .. })
        ));
        assert!(registry.is_empty());
    }

    #[test]
    fn wire_records_refuse_unknown_members() {
        let rec = record("subject-a", AlgorithmId::MlDsa87, 7);
        let mut value = serde_json::to_value(&rec).expect("to_value");
        value["policy"] = serde_json::Value::String("relaxed".to_string());
        assert!(serde_json::from_value::<KeyRecord>(value).is_err());

        let mut custodian = serde_json::to_value(&rec.custodian).expect("to_value");
        custodian["extra"] = serde_json::Value::Bool(true);
        assert!(serde_json::from_value::<CustodianIdentity>(custodian).is_err());

        let mut origin = serde_json::to_value(KeyOrigin::Imported {
            source: "s".to_string(),
        })
        .expect("to_value");
        origin["extra"] = serde_json::Value::Bool(true);
        assert!(serde_json::from_value::<KeyOrigin>(origin).is_err());
    }

    #[test]
    fn by_custodian_filters_by_subject() {
        let mut registry = InMemoryKeyRegistry::new();
        let a1 = record("subject-a", AlgorithmId::Es256, 1);
        let a2 = record("subject-a", AlgorithmId::MlDsa87, 2);
        let b1 = record("subject-b", AlgorithmId::MlDsa87, 3);
        for rec in [&a1, &a2, &b1] {
            registry.register(rec.clone()).expect("registration");
        }
        let got = registry.by_custodian("subject-a");
        assert_eq!(got.len(), 2);
        assert!(got.iter().all(|rec| rec.custodian.subject == "subject-a"));
        assert!(registry.by_custodian("subject-z").is_empty());
    }

    #[test]
    fn unknown_key_lookups_are_none() {
        let registry = InMemoryKeyRegistry::new();
        let ghost = KeyId("afk1_0000000000000000".to_string());
        assert!(!registry.contains(&ghost));
        assert!(registry.lookup(&ghost).is_none());
        assert_eq!(registry.len(), 0);
        assert!(registry.is_empty());
    }
}
