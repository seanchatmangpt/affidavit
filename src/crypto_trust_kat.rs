//! Known-answer-test (KAT) corpus for the affidavit cryptographic trust plane.
//! Rendered by ggen sync from affidavit-trust-plane-pack (the pack is authoritative; never edit this file).
//!
//! This module is the SINGLE SOURCE OF TRUTH for cross-runtime KAT vectors:
//! every vector is produced by REAL signatures under deterministic seeds, so
//! any runtime — this crate, the WASM target, a foreign-language verifier —
//! can regenerate `generate_corpus()`, export JCS, and byte-compare.
//! Every value is a real computed value: bytes are bytes.
//!
//! Determinism chain (every link graph-bound):
//! - domain tag: `KAT_DOMAIN_TAG` (ctp:policy-v1 ctp:domainTag);
//! - key seeds: first 32 bytes of
//!   `sha512_domain(KAT_DOMAIN_TAG, ["ctp.kat.seed", role, index_be])`;
//! - messages: `sha512_domain(KAT_DOMAIN_TAG, ["ctp.kat.message", index_be])`
//!   (64 bytes);
//! - signing laws: ES256 RFC 6979 deterministic ECDSA (low-s, presence
//!   verifier), ML-DSA-87 pure deterministic signing under context
//!   `KAT_DOMAIN_TAG` (FIPS 204, CNSA 2.0).
//!
//! The retired classical, hybrid and non-CNSA algorithms (Ed25519, ES256K,
//! ES256+ML-DSA-87, ML-DSA-65, SLH-DSA-128s) carry no vector: the registry
//! below is the closed set (ES256 presence vector plus ML-DSA-87; ES256 is
//! not a CNSA 2.0 algorithm), and every registry name is an
//! [`crate::crypto_trust_keys::AlgorithmId`] name.
//!
//! House law: refusals are typed values ([`KatError`]), never panics; every
//! variant witnessed by tests.

// Consumed query columns (kat.rq): domain_tag, envelope_version, algs.

use serde::{Deserialize, Serialize};

use affidavit_core::alg::{MLDSA87_PK_LEN, MLDSA87_SEED_LEN};
use affidavit_core::digest::sha512_domain;
use affidavit_core::pqc::{mldsa87_keygen, mldsa87_sign, mldsa87_verify, SignMode};
use affidavit_core::refuse::Refusal;

use crate::crypto_trust_canonical::jcs;
use crate::crypto_trust_es256::{verify_es256, Es256SigningKey, PUBLIC_KEY_LENGTH};

/// KAT corpus schema version. Bumped ONLY on a wire-incompatible change to
/// [`KatVector`]; every downstream runtime pins it.
pub const KAT_SCHEMA_VERSION: &str = "CTP-KAT-v2";

/// Trust-plane domain tag (`ctp:policy-v1` `ctp:domainTag`) — the digest
/// domain for every seed and message this corpus derives, and the ML-DSA-87
/// signing context.
pub const KAT_DOMAIN_TAG: &str = "affidavit.crypto-trust-plane.v1";

/// Signed-envelope version (`ctp:policy-v1` `ctp:envelopeVersion`): the
/// envelope generation the vectors were produced under. Cross-module equality
/// with `crypto_trust_envelope::ENVELOPE_VERSION` is witnessed by test.
pub const KAT_ENVELOPE_VERSION: &str = "CTP-ENVELOPE-v1";

/// Algorithm registry: `name|rustVariant` per `@@` group, ordered by
/// `ctp:algorithmName`. The corpus carries exactly one vector per registry
/// entry, in this order.
pub const KAT_ALGORITHM_REGISTRY: &str = "ES256|Es256@@ML-DSA-87|MlDsa87";

/// One known-answer vector: a full real signature over a deterministic
/// message under a deterministic key, hex-encoded. Wire form is JCS JSON
/// ([`export_json`]); every field is a lowercase-hex byte string except the
/// identifiers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KatVector {
    /// Stable identifier, `kat-{index:03}-{algorithm}` in registry order.
    pub vector_id: String,
    /// Graph algorithm name (`ctp:algorithmName`), e.g. `"ML-DSA-87"`.
    pub algorithm: String,
    /// Deterministic key seed: 32 bytes (ES256 scalar seed or ML-DSA-87 seed).
    pub seed_hex: String,
    /// Encoded public key: SEC1 uncompressed for ES256, raw encoded for
    /// ML-DSA-87.
    pub public_key_hex: String,
    /// The exact signed message bytes.
    pub message_hex: String,
    /// The exact signature bytes: DER for ES256, raw encoded for ML-DSA-87.
    pub signature_hex: String,
}

/// Counts reported by a fully verified corpus. In the `Ok` case of
/// [`verify_corpus`] the strict law holds `passed == total`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KatReport {
    /// Vectors verified.
    pub total: usize,
    /// Vectors whose signature verified.
    pub passed: usize,
}

/// Typed refusals of the KAT corpus. Values, never panics.
#[derive(Debug, thiserror::Error)]
pub enum KatError {
    /// The vector names an algorithm outside `KAT_ALGORITHM_REGISTRY`.
    #[error("unknown KAT algorithm: {0}")]
    AlgorithmUnknown(String),
    /// A well-formed vector's signature did not verify (strict corpus law:
    /// `verify_corpus` refuses on the first failing vector).
    #[error("KAT vector {vector_id} failed verification")]
    VerificationFailed {
        /// The failing vector's identifier.
        vector_id: String,
    },
    /// A vector's byte strings are not decodable or have lengths the named
    /// algorithm cannot admit.
    #[error("malformed KAT vector {vector_id}")]
    MalformedVector {
        /// The malformed vector's identifier.
        vector_id: String,
    },
    /// The corpus is not exactly one vector per registry entry in registry
    /// order (empty, truncated, repeated or reordered).
    #[error("incomplete KAT corpus: expected {expected} registry vectors, found {found}")]
    IncompleteCorpus {
        /// Registry entry count.
        expected: usize,
        /// Vectors presented.
        found: usize,
    },
    /// JSON (de)serialization refused, or a provider refusal on a signing
    /// path that cannot fire for the pinned deterministic seeds (carried so
    /// `build_vector` is total over the providers' typed errors).
    #[error("kat serialization: {0}")]
    Serialization(String),
}

/// The registry as `(algorithm name, rust variant)` pairs, in graph order.
/// The registry is `name|variant` per `@@` group, so `split_once('|')` cannot
/// fail on an admitted render; the degenerate fallback (the whole group as the
/// name) surfaces in the coverage test instead of being pruned silently.
fn registry_entries() -> impl Iterator<Item = (&'static str, &'static str)> {
    KAT_ALGORITHM_REGISTRY
        .split("@@")
        .map(|group| group.split_once('|').unwrap_or((group, "")))
}

/// Lowercase-hex encoding (the corpus wire form).
fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(HEX[usize::from(b >> 4)] as char);
        s.push(HEX[usize::from(b & 0x0f)] as char);
    }
    s
}

/// Strict lowercase-hex decode; `None` on odd length or a non-hex digit.
fn hex_decode(hex: &str) -> Option<Vec<u8>> {
    if hex.len() & 1 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(hex.len() / 2);
    for pair in hex.as_bytes().chunks_exact(2) {
        let (hi_c, lo_c) = match pair {
            [hi, lo] => (*hi, *lo),
            _ => return None,
        };
        let hi = (hi_c as char).to_digit(16)?;
        let lo = (lo_c as char).to_digit(16)?;
        out.push(((hi << 4) | lo) as u8);
    }
    Some(out)
}

/// Deterministic key seed for `index` and algorithm `role`, domain-separated
/// through SHA-512 under the trust-plane domain tag (first 32 bytes).
fn kat_seed32(index: usize, role: &str) -> [u8; 32] {
    let full = sha512_domain(
        KAT_DOMAIN_TAG.as_bytes(),
        &[
            b"ctp.kat.seed" as &[u8],
            role.as_bytes(),
            &(index as u64).to_be_bytes(),
        ],
    );
    let mut out = [0u8; 32];
    for (dst, src) in out.iter_mut().zip(full.iter()) {
        *dst = *src;
    }
    out
}

/// Deterministic signed message for `index` (64 bytes).
fn kat_message(index: usize) -> Vec<u8> {
    sha512_domain(
        KAT_DOMAIN_TAG.as_bytes(),
        &[b"ctp.kat.message" as &[u8], &(index as u64).to_be_bytes()],
    )
    .to_vec()
}

/// ML-DSA-87 verify mapped to the KAT verdict domain: `Ok(true)` valid,
/// `Ok(false)` well-formed but invalid, `Err(())` structurally inadmissible
/// (wrong key or signature length).
fn mldsa87_verdict(public: &[u8], msg: &[u8], sig: &[u8]) -> Result<bool, ()> {
    match mldsa87_verify(public, msg, KAT_DOMAIN_TAG.as_bytes(), sig) {
        Ok(()) => Ok(true),
        Err(Refusal::BadSignature) => Ok(false),
        Err(_) => Err(()),
    }
}

/// ML-DSA-87 vector parts `(public key, signature)` for `seed` over `message`.
fn mldsa87_parts(
    vector_id: &str,
    seed: &[u8; MLDSA87_SEED_LEN],
    message: &[u8],
) -> Result<([u8; MLDSA87_PK_LEN], Vec<u8>), KatError> {
    let (secret, public) = mldsa87_keygen(seed);
    let signature = mldsa87_sign(
        &secret,
        message,
        KAT_DOMAIN_TAG.as_bytes(),
        SignMode::Deterministic,
    )
    .map_err(|e| KatError::Serialization(format!("{vector_id}: ml-dsa-87 sign refused: {e:?}")))?;
    Ok((public, signature))
}

/// Builds the single vector for `algorithm` at registry position `index`.
/// Deterministic: the same registry always yields the same bytes.
pub fn build_vector(index: usize, algorithm: &str) -> Result<KatVector, KatError> {
    let vector_id = format!("kat-{index:03}-{algorithm}");
    let message = kat_message(index);
    let message_hex = hex_encode(&message);
    let vector = match algorithm {
        "ES256" => {
            let seed = kat_seed32(index, "es256");
            let key = Es256SigningKey::from_seed(&seed).map_err(|e| {
                KatError::Serialization(format!("{vector_id}: es256 seed refused: {e}"))
            })?;
            let signature = key.sign(&message);
            KatVector {
                vector_id: vector_id.clone(),
                algorithm: algorithm.to_string(),
                seed_hex: hex_encode(&seed),
                public_key_hex: hex_encode(&key.public_key_sec1()),
                message_hex,
                signature_hex: hex_encode(&signature),
            }
        }
        "ML-DSA-87" => {
            let seed = kat_seed32(index, "mldsa87");
            let (public, signature) = mldsa87_parts(&vector_id, &seed, &message)?;
            KatVector {
                vector_id: vector_id.clone(),
                algorithm: algorithm.to_string(),
                seed_hex: hex_encode(&seed),
                public_key_hex: hex_encode(&public),
                message_hex,
                signature_hex: hex_encode(&signature),
            }
        }
        other => return Err(KatError::AlgorithmUnknown(other.to_string())),
    };
    Ok(vector)
}

/// Generates the full corpus: exactly one real vector per registry entry, in
/// graph order. Fully deterministic — the same registry always yields
/// byte-identical corpora on any runtime.
pub fn generate_corpus() -> Vec<KatVector> {
    let mut vectors = Vec::new();
    for (index, (algorithm, _variant)) in registry_entries().enumerate() {
        // `Err` is structurally unreachable on the admitted registry:
        // `build_vector` covers exactly the algorithms in
        // `KAT_ALGORITHM_REGISTRY`, and the coverage test refuses any drift.
        // The skipped branch keeps the scan total without panicking.
        if let Ok(vector) = build_vector(index, algorithm) {
            vectors.push(vector);
        }
    }
    vectors
}

/// Verifies one vector: `Ok(true)` when the signature verifies, `Ok(false)`
/// when it is well-formed but does not. Refusals, typed:
/// [`KatError::AlgorithmUnknown`] for an algorithm outside the registry;
/// [`KatError::MalformedVector`] for hex that does not decode or byte lengths
/// the named algorithm cannot admit.
pub fn verify_vector(vector: &KatVector) -> Result<bool, KatError> {
    let malformed = || KatError::MalformedVector {
        vector_id: vector.vector_id.clone(),
    };
    let seed = hex_decode(&vector.seed_hex).ok_or_else(malformed)?;
    let public = hex_decode(&vector.public_key_hex).ok_or_else(malformed)?;
    let message = hex_decode(&vector.message_hex).ok_or_else(malformed)?;
    let signature = hex_decode(&vector.signature_hex).ok_or_else(malformed)?;
    match vector.algorithm.as_str() {
        "ES256" => {
            if seed.len() != 32 || public.len() != PUBLIC_KEY_LENGTH {
                return Err(malformed());
            }
            verify_es256(&public, &message, &signature).map_err(|_| malformed())
        }
        "ML-DSA-87" => {
            if seed.len() != MLDSA87_SEED_LEN {
                return Err(malformed());
            }
            mldsa87_verdict(&public, &message, &signature).map_err(|()| malformed())
        }
        other => Err(KatError::AlgorithmUnknown(other.to_string())),
    }
}

/// Provenance of one vector at registry position `index`: the id, seed and
/// message are the deterministic derivations, and the public key is the one
/// derived from the seed. Without this the seed and key fields are decorative
/// on the verify path.
fn check_provenance(index: usize, vector: &KatVector) -> Result<(), KatError> {
    let malformed = || KatError::MalformedVector {
        vector_id: vector.vector_id.clone(),
    };
    if vector.vector_id != format!("kat-{index:03}-{}", vector.algorithm) {
        return Err(malformed());
    }
    if vector.message_hex != hex_encode(&kat_message(index)) {
        return Err(malformed());
    }
    let seed = hex_decode(&vector.seed_hex).ok_or_else(malformed)?;
    let derived_public = match vector.algorithm.as_str() {
        "ES256" => {
            let seed32 = kat_seed32(index, "es256");
            if seed != seed32 {
                return Err(malformed());
            }
            let key = Es256SigningKey::from_seed(&seed32).map_err(|_| malformed())?;
            hex_encode(&key.public_key_sec1())
        }
        "ML-DSA-87" => {
            let seed32 = kat_seed32(index, "mldsa87");
            if seed != seed32 {
                return Err(malformed());
            }
            let (_secret, public) = mldsa87_keygen(&seed32);
            hex_encode(&public)
        }
        other => return Err(KatError::AlgorithmUnknown(other.to_string())),
    };
    if vector.public_key_hex != derived_public {
        return Err(malformed());
    }
    Ok(())
}

/// Strictly verifies a corpus: EVERY vector must verify, else the first
/// failure is refused with [`KatError::VerificationFailed`] (and malformed or
/// unknown vectors are refused through [`verify_vector`]'s typed errors). In
/// the `Ok` case the report carries the counts with the strict invariant
/// `passed == total`; per-vector granularity is [`verify_vector`].
pub fn verify_corpus(vectors: &[KatVector]) -> Result<KatReport, KatError> {
    // Completeness: exactly one vector per registry entry, in registry order.
    // An empty, truncated, reordered or repeated corpus is refused.
    let expected = registry_entries().count();
    if vectors.len() != expected {
        return Err(KatError::IncompleteCorpus {
            expected,
            found: vectors.len(),
        });
    }
    for (index, ((name, _variant), vector)) in registry_entries().zip(vectors).enumerate() {
        if vector.algorithm != name {
            return Err(KatError::IncompleteCorpus {
                expected,
                found: vectors.len(),
            });
        }
        check_provenance(index, vector)?;
    }
    let mut passed = 0usize;
    for vector in vectors {
        if verify_vector(vector)? {
            passed += 1;
        } else {
            return Err(KatError::VerificationFailed {
                vector_id: vector.vector_id.clone(),
            });
        }
    }
    Ok(KatReport {
        total: vectors.len(),
        passed,
    })
}

/// Canonical JSON (JCS, RFC 8785) export of the corpus — the cross-runtime
/// wire form. Total for this field set: every field is a JSON string, and JCS
/// of a string-only array cannot refuse (the fallbacks are structurally
/// unreachable; the fallible direction is [`import_json`]).
pub fn export_json(corpus: &[KatVector]) -> String {
    let value = serde_json::to_value(corpus).unwrap_or(serde_json::Value::Null);
    jcs(&value).unwrap_or_default()
}

/// Imports a corpus from [`export_json`] JCS bytes. Refused with
/// [`KatError::Serialization`] when the bytes are not JSON or not the corpus
/// shape; content-level integrity (lengths, signatures) is [`verify_corpus`]'s
/// law, not the parser's.
pub fn import_json(s: &str) -> Result<Vec<KatVector>, KatError> {
    let value: serde_json::Value =
        serde_json::from_str(s).map_err(|e| KatError::Serialization(e.to_string()))?;
    serde_json::from_value(value).map_err(|e| KatError::Serialization(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto_trust_canonical::DOMAIN_TAG as PLANE_DOMAIN_TAG;
    use crate::crypto_trust_envelope::ENVELOPE_VERSION as PLANE_ENVELOPE_VERSION;
    use crate::crypto_trust_keys::AlgorithmId;

    /// Registry index of each algorithm (graph order: ORDER BY algorithmName).
    const IDX_ES256: usize = 0;
    const IDX_MLDSA87: usize = 1;

    #[test]
    fn graph_facts_are_rendered() {
        assert_eq!(KAT_SCHEMA_VERSION, "CTP-KAT-v2");
        assert_eq!(KAT_DOMAIN_TAG, PLANE_DOMAIN_TAG);
        assert_eq!(KAT_ENVELOPE_VERSION, PLANE_ENVELOPE_VERSION);
        for (name, variant) in registry_entries() {
            assert!(!name.is_empty(), "registry name must be non-empty");
            assert!(!variant.is_empty(), "registry variant must be non-empty");
        }
    }

    #[test]
    fn registry_names_match_algorithm_ids() {
        for (name, _variant) in registry_entries() {
            assert!(
                AlgorithmId::all().iter().any(|id| id.as_str() == name),
                "registry name {name} must be a registered AlgorithmId"
            );
        }
        assert_eq!(AlgorithmId::Es256.as_str(), "ES256");
    }

    #[test]
    fn registry_is_es256_presence_plus_mldsa87() {
        // ES256 is a presence vector (not CNSA 2.0); ML-DSA-87 is the CNSA set.
        let names: Vec<&str> = registry_entries().map(|(n, _)| n).collect();
        assert_eq!(names, vec!["ES256", "ML-DSA-87"]);
        assert!(
            matches!(
                build_vector(0, "ES256+ML-DSA-87"),
                Err(KatError::AlgorithmUnknown(_))
            ),
            "the hybrid vector is retired"
        );
        let mut sorted = names.clone();
        sorted.sort();
        assert_eq!(names, sorted, "registry must be ordered by algorithm name");
    }

    #[test]
    fn generated_corpus_covers_every_registered_algorithm() {
        let corpus = generate_corpus();
        let registry: Vec<_> = registry_entries().collect();
        assert_eq!(
            corpus.len(),
            registry.len(),
            "corpus must carry exactly one vector per registry entry"
        );
        let mut ids: Vec<_> = corpus.iter().map(|v| v.vector_id.clone()).collect();
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), corpus.len(), "vector ids must be unique");
        for (vector, (name, _)) in corpus.iter().zip(registry.iter()) {
            assert_eq!(
                &vector.algorithm, name,
                "corpus order must follow the registry"
            );
        }
    }

    #[test]
    fn golden_corpus_is_deterministic() {
        let a = export_json(&generate_corpus());
        let b = export_json(&generate_corpus());
        assert!(!a.is_empty(), "corpus must not be empty");
        assert_eq!(a, b, "corpus generation must be byte-deterministic");
    }

    #[test]
    fn corpus_has_declared_byte_lengths() {
        let corpus = generate_corpus();
        let ml = &corpus[IDX_MLDSA87];
        assert_eq!(ml.seed_hex.len(), 2 * MLDSA87_SEED_LEN);
        assert_eq!(ml.public_key_hex.len(), 2 * MLDSA87_PK_LEN);
        assert_eq!(
            ml.signature_hex.len(),
            2 * affidavit_core::alg::MLDSA87_SIG_LEN
        );
        let es = &corpus[IDX_ES256];
        assert_eq!(es.seed_hex.len(), 2 * 32);
        assert_eq!(es.public_key_hex.len(), 2 * PUBLIC_KEY_LENGTH);
        // Messages are SHA-512 outputs.
        for v in &corpus {
            assert_eq!(v.message_hex.len(), 128);
        }
    }

    #[test]
    fn golden_corpus_verifies() {
        let report = verify_corpus(&generate_corpus()).expect("generated corpus must verify");
        assert_eq!(report.total, registry_entries().count());
        assert_eq!(report.passed, report.total, "strict law: passed == total");
        assert!(report.total > 0);
    }

    #[test]
    fn golden_corpus_export_import_roundtrip() {
        let corpus = generate_corpus();
        let json = export_json(&corpus);
        let back = import_json(&json).expect("export must import");
        assert_eq!(back, corpus, "import must restore the corpus exactly");
        assert_eq!(export_json(&back), json, "re-export must be byte-identical");
    }

    /// The exported wire form imports and verifies on its own: a foreign
    /// runtime can ship exactly these bytes and admit them through this
    /// verifier.
    #[test]
    fn exported_wire_form_imports_and_verifies() {
        let vectors = import_json(&export_json(&generate_corpus())).expect("must import");
        let report = verify_corpus(&vectors).expect("must verify");
        assert_eq!(report.total, vectors.len());
        assert_eq!(report.passed, report.total);
    }

    #[test]
    fn tampered_signature_is_typed_verification_failure() {
        let mut corpus = generate_corpus();
        let id = corpus[IDX_MLDSA87].vector_id.clone();
        // Flip a mid-signature hex digit of the ML-DSA-87 signature: the byte
        // string stays the declared length, so the vector is well-formed but
        // false — the granular path.
        let mid = corpus[IDX_MLDSA87].signature_hex.len() / 2;
        let flipped = if corpus[IDX_MLDSA87].signature_hex[mid..].starts_with('0') {
            "1"
        } else {
            "0"
        };
        corpus[IDX_MLDSA87]
            .signature_hex
            .replace_range(mid..mid + 1, flipped);
        assert!(
            matches!(verify_vector(&corpus[IDX_MLDSA87]), Ok(false)),
            "tampered-but-well-formed vector must be Ok(false)"
        );
        // The strict corpus law refuses on the first failing vector.
        match verify_corpus(&corpus) {
            Err(KatError::VerificationFailed { vector_id }) => assert_eq!(vector_id, id),
            other => panic!("expected VerificationFailed, got {other:?}"),
        }
    }

    #[test]
    fn empty_and_truncated_corpora_are_refused() {
        assert!(matches!(
            verify_corpus(&[]),
            Err(KatError::IncompleteCorpus {
                expected: 2,
                found: 0
            })
        ));
        let imported = import_json("[]").expect("empty array parses");
        assert!(matches!(
            verify_corpus(&imported),
            Err(KatError::IncompleteCorpus { .. })
        ));
        let corpus = generate_corpus();
        assert!(matches!(
            verify_corpus(&corpus[IDX_ES256..IDX_ES256 + 1]),
            Err(KatError::IncompleteCorpus { .. })
        ));
        // One vector repeated is not the registry.
        let repeated = vec![corpus[IDX_MLDSA87].clone(), corpus[IDX_MLDSA87].clone()];
        assert!(matches!(
            verify_corpus(&repeated),
            Err(KatError::IncompleteCorpus { .. })
        ));
        // Reordered corpus is refused.
        let reordered = vec![corpus[IDX_MLDSA87].clone(), corpus[IDX_ES256].clone()];
        assert!(matches!(
            verify_corpus(&reordered),
            Err(KatError::IncompleteCorpus { .. })
        ));
    }

    #[test]
    fn decorative_fields_are_bound_to_their_derivation() {
        let corpus = generate_corpus();
        // A foreign public key (another vector's) under the original seed.
        let mut wrong_pk = corpus.clone();
        wrong_pk[IDX_MLDSA87].public_key_hex = {
            let (_s, pk) = mldsa87_keygen(&[7u8; MLDSA87_SEED_LEN]);
            hex_encode(&pk)
        };
        assert!(matches!(
            verify_corpus(&wrong_pk),
            Err(KatError::MalformedVector { .. })
        ));
        // A seed that is not the deterministic derivation.
        let mut wrong_seed = corpus.clone();
        wrong_seed[IDX_ES256].seed_hex = hex_encode(&[9u8; 32]);
        assert!(matches!(
            verify_corpus(&wrong_seed),
            Err(KatError::MalformedVector { .. })
        ));
        // A message that is not kat_message(index).
        let mut wrong_msg = corpus.clone();
        wrong_msg[IDX_MLDSA87].message_hex = hex_encode(&[1u8; 64]);
        assert!(matches!(
            verify_corpus(&wrong_msg),
            Err(KatError::MalformedVector { .. })
        ));
        // A vector id that does not match its position.
        let mut wrong_id = corpus;
        wrong_id[IDX_ES256].vector_id = "kat-009-ES256".to_string();
        assert!(matches!(
            verify_corpus(&wrong_id),
            Err(KatError::MalformedVector { .. })
        ));
    }

    #[test]
    fn unknown_algorithm_is_typed_refusal() {
        let mut corpus = generate_corpus();
        corpus[0].algorithm = "RSA-3072".to_string();
        match verify_vector(&corpus[0]) {
            Err(KatError::AlgorithmUnknown(name)) => assert_eq!(name, "RSA-3072"),
            other => panic!("expected AlgorithmUnknown, got {other:?}"),
        }
        // Retired algorithms are unknown to the CNSA registry.
        for retired in ["ED25519", "ES256K", "ML-DSA-65", "SLH-DSA-SHA2-128s"] {
            assert!(matches!(
                build_vector(0, retired),
                Err(KatError::AlgorithmUnknown(_))
            ));
        }
    }

    #[test]
    fn malformed_vectors_are_typed_refusals() {
        let corpus = generate_corpus();
        // Odd-length hex does not decode.
        let mut odd = corpus[IDX_ES256].clone();
        odd.message_hex.push('0');
        assert!(matches!(
            verify_vector(&odd),
            Err(KatError::MalformedVector { .. })
        ));
        // A public key one byte short of the algorithm's encoded form.
        let mut short_pk = corpus[IDX_MLDSA87].clone();
        short_pk.public_key_hex.pop();
        short_pk.public_key_hex.pop();
        assert!(matches!(
            verify_vector(&short_pk),
            Err(KatError::MalformedVector { .. })
        ));
        // An ML-DSA-87 signature truncated by one byte has the wrong length.
        let mut cut = corpus[IDX_MLDSA87].clone();
        cut.signature_hex = cut.signature_hex[..cut.signature_hex.len() - 2].to_string();
        assert!(matches!(
            verify_vector(&cut),
            Err(KatError::MalformedVector { .. })
        ));
    }

    #[test]
    fn serialization_errors_are_typed() {
        match import_json("not json") {
            Err(KatError::Serialization(_)) => {}
            other => panic!("expected Serialization, got {other:?}"),
        }
        match import_json(r#"[{"vector_id":1}]"#) {
            Err(KatError::Serialization(_)) => {}
            other => panic!("expected Serialization for wrong shape, got {other:?}"),
        }
    }

    #[test]
    fn error_variants_render_typed_messages() {
        assert_eq!(
            KatError::AlgorithmUnknown("ED25519".to_string()).to_string(),
            "unknown KAT algorithm: ED25519"
        );
        assert_eq!(
            KatError::VerificationFailed {
                vector_id: "kat-000-ES256".to_string()
            }
            .to_string(),
            "KAT vector kat-000-ES256 failed verification"
        );
        assert_eq!(
            KatError::MalformedVector {
                vector_id: "kat-000-ES256".to_string()
            }
            .to_string(),
            "malformed KAT vector kat-000-ES256"
        );
        assert_eq!(
            KatError::Serialization("boom".to_string()).to_string(),
            "kat serialization: boom"
        );
    }

    #[test]
    fn seed_derivation_is_domain_separated_and_indexed() {
        assert_ne!(kat_seed32(0, "es256"), kat_seed32(0, "mldsa87"));
        assert_ne!(kat_seed32(0, "es256"), kat_seed32(1, "es256"));
        assert_ne!(kat_message(0), kat_message(1));
        // Domain separation: the same pre-image under another domain diverges.
        let other = sha512_domain(
            b"another.domain",
            &[b"ctp.kat.seed" as &[u8], b"es256", &0u64.to_be_bytes()],
        );
        assert_ne!(kat_seed32(0, "es256")[..], other[..32]);
    }

    #[test]
    fn hex_helpers_roundtrip() {
        let bytes = vec![0x00, 0x0f, 0xf0, 0xff, 0x42];
        let encoded = hex_encode(&bytes);
        assert_eq!(encoded, "000ff0ff42");
        assert_eq!(hex_decode(&encoded).as_deref(), Some(bytes.as_slice()));
        assert!(hex_decode("0").is_none(), "odd length refused");
        assert!(hex_decode("zz").is_none(), "non-hex refused");
    }
}
