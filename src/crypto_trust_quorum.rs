//! k-of-n signature quorum over one envelope signing pre-image for the affidavit
//! cryptographic trust plane (v26.12.8, strict CNSA 2.0: ML-DSA-87 only).
//!
//! SA2A-C3 seam (cryptographic layer): a share set is admitted when at least `k`
//! of its shares verify under DISTINCT registered key ids over the SAME signing
//! input ([`crate::crypto_trust_envelope::SignatureEnvelope::signing_input`] or
//! [`crate::crypto_trust_sa2a::sa2a_signing_input`] bytes; the caller owns the
//! pre-image; this module signs nothing and canonicalizes nothing). Signer
//! independence is structural: every share carries its own `key_id`, the
//! duplicate-kid court refuses any repeated signer, and the registry binds each
//! kid to distinct custodian key material.
//!
//! Refusal-vs-verdict law (the asymmetry, witnessed by tests):
//! - STRUCTURAL violations refuse the whole share set as typed
//!   [`QuorumError`] values: zero threshold, policy ceiling (`KExceedsN`),
//!   share-count ceiling (`TooManyShares`), share-count floor
//!   (`InsufficientShares`), repeated signer (`DuplicateSigner`), non-admitted
//!   algorithm (`AlgorithmRefused`), registry evidence (`Registry`), and an
//!   UNDECODABLE share (`InvalidShare`). A contaminated set is never counted.
//! - A WELL-FORMED signature that does not verify is an observation, not a
//!   refusal: it does not count toward quorum and the engine returns a DECIDED
//!   NEGATIVE ([`QuorumVerdict`] with `satisfied: false`).
//!
//! Signature suite: ML-DSA-87 (FIPS 204, pure) via [`affidavit_core::pqc`], with
//! the fixed context string [`QUORUM_SIGN_CTX`]. No classical, hybrid, or
//! hash-based legs exist in this module.
//!
//! Dual-Device Agreement: [`dual_device_agreement`] compares two independently
//! computed SHA-512 RDFC digests in constant time before round signing and
//! refuses a mismatch as a typed [`DigestDivergence`] (refusal code E521).
//!
//! House law: certify-don't-decide. A satisfied quorum is cryptographic
//! standing per signature set; the plane NEVER grants authority. Refusals are
//! typed values, never panics; no `unwrap`/`expect`/indexing on production paths.

use crate::crypto_trust_keys::{AlgorithmId, KeyId, KeyRecord, KeyRegistry, PublicKeyMaterial};
use crate::crypto_trust_lifecycle::RevocationList;
use affidavit_core::alg::MLDSA87_PK_LEN;
use affidavit_core::pqc::mldsa87_verify;
use affidavit_core::refuse::Refusal;
use std::collections::BTreeSet;
use subtle::ConstantTimeEq;

/// Default quorum threshold (`ctp:quorum-v1` `ctp:quorumDefaultK`).
pub const QUORUM_DEFAULT_K: usize = 2;

/// Policy ceiling on both the quorum threshold and the share count
/// (`ctp:quorum-v1` `ctp:quorumMaxN`): v26.12.8 raises it from 5 to 16.
pub const QUORUM_MAX_N: usize = 16;

/// Trust-plane domain tag (`ctp:policy-v1` `ctp:domainTag`).
pub const DOMAIN_TAG: &str = "affidavit.crypto-trust-plane.v1";

/// ML-DSA-87 context string every quorum share is signed under.
pub const QUORUM_SIGN_CTX: &[u8] = b"affidavit/quorum/v26.12.8";

/// Key-id width in bits (SHA-512 of the framed key material).
pub const QUORUM_KEY_ID_BITS: usize = 512;

/// One signer's share of a quorum: which registered key signed, with what
/// algorithm, and the raw ML-DSA-87 signature bytes (4,627 B) over the common
/// signing input. Unknown wire fields are refused.
#[derive(Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignatureShare {
    /// The registered key id this share claims: one signer, one kid.
    pub key_id: KeyId,
    /// The algorithm the share claims; the registry record must agree.
    pub algorithm: AlgorithmId,
    /// Raw signature bytes over the common signing input.
    pub signature: Vec<u8>,
}

/// Typed refusals of the quorum court. Values, never panics.
#[derive(Debug, thiserror::Error)]
pub enum QuorumError {
    /// `k = 0` is the vacuous quorum and is refused outright.
    #[error("quorum threshold k=0 is vacuous and refused")]
    ZeroThreshold,
    /// The threshold exceeds the policy ceiling.
    #[error("quorum k={k} exceeds n={n}")]
    KExceedsN { k: usize, n: usize },
    /// More shares were presented than the policy ceiling admits.
    #[error("{got} shares presented, policy ceiling is {max}")]
    TooManyShares { got: usize, max: usize },
    /// Fewer shares than the threshold.
    #[error("only {got}/{needed} signatures verifiable")]
    InsufficientShares { got: usize, needed: usize },
    /// A key id (or its key material) repeats.
    #[error("duplicate signer {0}: signer independence violated")]
    DuplicateSigner(String),
    /// Undecodable signature bytes or key material for a share.
    #[error("signature {0} invalid")]
    InvalidShare(String),
    /// A share claims an algorithm outside the admitted set.
    #[error("algorithm {0:?} not admitted by policy")]
    AlgorithmRefused(AlgorithmId),
    /// Registry evidence refusal (miss, algorithm or material mismatch).
    #[error("registry: {0}")]
    Registry(String),
    /// A share names a key on the revocation list in force.
    #[error("key {0} is revoked")]
    Revoked(String),
}

/// The outcome of a quorum adjudication: a DECISION, never an authority grant.
#[derive(Debug, Clone, PartialEq)]
pub struct QuorumVerdict {
    /// Whether the valid-share count met the requested `k`.
    pub satisfied: bool,
    /// Shares that verified under their registered keys.
    pub valid_shares: usize,
    /// Distinct key ids among the valid shares.
    pub distinct_signers: usize,
}

/// The quorum court: a borrowed key registry plus the admitted-algorithm policy.
pub struct QuorumEngine<'a, R: KeyRegistry> {
    registry: &'a R,
    allowed_algorithms: BTreeSet<AlgorithmId>,
    revocations: &'a RevocationList,
}

impl<'a, R: KeyRegistry> QuorumEngine<'a, R> {
    /// Seats the court over `registry` admitting ML-DSA-87 only, under the
    /// revocation list in force. The list is a REQUIRED argument (fail-closed
    /// default): a share naming a revoked key refuses the whole share set as
    /// [`QuorumError::Revoked`], the same flat law
    /// [`crate::crypto_trust_verify::VerificationEngine::verify_envelope`]
    /// applies to single signatures. A caller with no revocation state passes
    /// an empty list explicitly.
    pub fn new(registry: &'a R, revocations: &'a RevocationList) -> QuorumEngine<'a, R> {
        QuorumEngine {
            registry,
            allowed_algorithms: BTreeSet::from([AlgorithmId::MlDsa87]),
            revocations,
        }
    }

    /// Narrows the admitted-algorithm policy (builder form). The set can only
    /// ever shrink the default: any non-ML-DSA-87 member is dropped.
    pub fn with_allowed_algorithms(
        mut self,
        algs: impl IntoIterator<Item = AlgorithmId>,
    ) -> QuorumEngine<'a, R> {
        self.allowed_algorithms = algs
            .into_iter()
            .filter(|alg| *alg == AlgorithmId::MlDsa87)
            .collect();
        self
    }

    /// The admitted-algorithm policy in force.
    pub fn allowed_algorithms(&self) -> &BTreeSet<AlgorithmId> {
        &self.allowed_algorithms
    }

    /// Adjudicates a share set over `signing_input` against threshold `k`.
    ///
    /// Order of admission (first hit wins): zero threshold; policy ceiling on
    /// `k`; share-count ceiling; share-count floor; duplicate-signer court
    /// (constant-time key-id compare); algorithm court; evidence (registry
    /// lookup, algorithm and component-length checks, ML-DSA-87 verification);
    /// verdict.
    pub fn verify_quorum(
        &self,
        signing_input: &[u8],
        shares: &[SignatureShare],
        k: usize,
    ) -> Result<QuorumVerdict, QuorumError> {
        if k == 0 {
            return Err(QuorumError::ZeroThreshold);
        }
        if k > QUORUM_MAX_N {
            return Err(QuorumError::KExceedsN { k, n: QUORUM_MAX_N });
        }
        if shares.len() > QUORUM_MAX_N {
            return Err(QuorumError::TooManyShares {
                got: shares.len(),
                max: QUORUM_MAX_N,
            });
        }
        if k > shares.len() {
            return Err(QuorumError::InsufficientShares {
                got: shares.len(),
                needed: k,
            });
        }
        // Independence court: one signer, one kid, once. Constant-time pairwise
        // compare (n <= QUORUM_MAX_N, so the quadratic cost is bounded).
        let kids: Vec<String> = shares.iter().map(|s| s.key_id.to_string()).collect();
        for (i, a) in kids.iter().enumerate() {
            for b in kids.iter().skip(i + 1) {
                if bool::from(a.as_bytes().ct_eq(b.as_bytes())) {
                    return Err(QuorumError::DuplicateSigner(a.clone()));
                }
            }
        }
        // Algorithm court: policy admission precedes key material.
        for share in shares {
            if !self.allowed_algorithms.contains(&share.algorithm) {
                return Err(QuorumError::AlgorithmRefused(share.algorithm));
            }
        }
        // Evidence: verify each share against the REGISTERED key.
        let mut valid_shares = 0usize;
        let mut valid_signers: BTreeSet<Vec<u8>> = BTreeSet::new();
        // Independence is a property of KEY MATERIAL, not of kid strings: two
        // kids resolving to the same public key are one signer.
        let mut material_seen: BTreeSet<Vec<u8>> = BTreeSet::new();
        for share in shares {
            let Some(record) = self.registry.lookup(&share.key_id) else {
                return Err(QuorumError::Registry(format!(
                    "key {} is not registered",
                    share.key_id
                )));
            };
            if self.revocations.is_revoked(&share.key_id.to_string()) {
                return Err(QuorumError::Revoked(share.key_id.to_string()));
            }
            let material = record.public_key.canonical_bytes();
            if !material_seen.insert(material.clone()) {
                return Err(QuorumError::DuplicateSigner(share.key_id.to_string()));
            }
            if share_verifies(record, share.algorithm, signing_input, &share.signature)? {
                valid_shares += 1;
                valid_signers.insert(material);
            }
        }
        Ok(QuorumVerdict {
            satisfied: valid_shares >= k,
            valid_shares,
            distinct_signers: valid_signers.len(),
        })
    }
}

/// Verifies ONE share against its registered record. `Ok(false)` is the decided
/// "well-formed but wrong" observation; `Err` is reserved for registry-evidence
/// violations and undecodable key/signature bytes.
fn share_verifies(
    record: &KeyRecord,
    claimed: AlgorithmId,
    signing_input: &[u8],
    signature: &[u8],
) -> Result<bool, QuorumError> {
    if record.algorithm != claimed {
        return Err(QuorumError::Registry(format!(
            "key {} is registered as {} but the share claims {}",
            record.id,
            record.algorithm.as_str(),
            claimed.as_str()
        )));
    }
    let kid = record.id.to_string();
    match (&record.public_key, claimed) {
        (PublicKeyMaterial::MlDsa87(pk), AlgorithmId::MlDsa87) => {
            if pk.len() != MLDSA87_PK_LEN {
                return Err(QuorumError::Registry(format!(
                    "key {kid} public key is {} bytes, expected {MLDSA87_PK_LEN}",
                    pk.len()
                )));
            }
            match mldsa87_verify(pk, signing_input, QUORUM_SIGN_CTX, signature) {
                Ok(()) => Ok(true),
                Err(Refusal::BadSignature) => Ok(false),
                Err(_) => Err(QuorumError::InvalidShare(kid)),
            }
        }
        (registered, claimed) => Err(QuorumError::Registry(format!(
            "key {} material serves {} but the share claims {}",
            record.id,
            registered.algorithm().as_str(),
            claimed.as_str()
        ))),
    }
}

/// Typed refusal of the Dual-Device Agreement court: two independently computed
/// SHA-512 RDFC digests disagree, so no round may be signed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DigestDivergence {
    /// Digest computed on device A.
    pub device_a: [u8; 64],
    /// Digest computed on device B.
    pub device_b: [u8; 64],
}

impl DigestDivergence {
    /// The core refusal code this divergence maps to (E521).
    pub fn refusal(&self) -> Refusal {
        Refusal::DigestDivergence
    }
}

impl std::fmt::Display for DigestDivergence {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "digest divergence: device A {} != device B {}",
            hex_lower(&self.device_a),
            hex_lower(&self.device_b)
        )
    }
}

impl std::error::Error for DigestDivergence {}

/// Dual-Device Agreement: compares two independently computed SHA-512 RDFC
/// digests in constant time. Equal digests return the agreed digest; any
/// difference refuses as [`DigestDivergence`]. Must be called (and succeed)
/// before round signing.
pub fn dual_device_agreement(
    device_a: &[u8; 64],
    device_b: &[u8; 64],
) -> Result<[u8; 64], DigestDivergence> {
    if bool::from(device_a.as_slice().ct_eq(device_b.as_slice())) {
        Ok(*device_a)
    } else {
        Err(DigestDivergence {
            device_a: *device_a,
            device_b: *device_b,
        })
    }
}

/// Lowercase hex rendering without a hex-crate dependency.
fn hex_lower(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto_trust_keys::{
        fingerprint_public_key, CustodianIdentity, InMemoryKeyRegistry, KeyOrigin,
    };
    use affidavit_core::digest::sha512;
    use affidavit_core::pqc::{mldsa87_keygen, mldsa87_sign, MlDsa87Secret, SignMode};

    struct Signer {
        sk: MlDsa87Secret,
        kid: KeyId,
    }

    fn signer(registry: &mut InMemoryKeyRegistry, tag: u8, custodian: &str) -> Signer {
        let mut seed = [0x22u8; 32];
        seed[0] = tag;
        let (sk, pk) = mldsa87_keygen(&seed);
        let material = PublicKeyMaterial::MlDsa87(pk.to_vec());
        let fingerprint = fingerprint_public_key(AlgorithmId::MlDsa87, &material);
        let record = KeyRecord {
            id: KeyId::from_fingerprint(&fingerprint),
            algorithm: AlgorithmId::MlDsa87,
            fingerprint,
            custodian: CustodianIdentity {
                subject: custodian.to_string(),
                device: None,
                org: None,
            },
            origin: KeyOrigin::Generated,
            public_key: material,
            created_epoch: 1_700_000_000,
        };
        let kid = record.id.clone();
        registry.register(record).expect("fixture key registers");
        Signer { sk, kid }
    }

    fn share(s: &Signer, input: &[u8]) -> SignatureShare {
        SignatureShare {
            key_id: s.kid.clone(),
            algorithm: AlgorithmId::MlDsa87,
            signature: mldsa87_sign(&s.sk, input, QUORUM_SIGN_CTX, SignMode::Deterministic)
                .expect("fixture signature"),
        }
    }

    const INPUT: &[u8] = b"quorum signing input";

    #[test]
    fn graph_consts_are_rendered() {
        assert_eq!(QUORUM_DEFAULT_K, 2);
        assert_eq!(QUORUM_MAX_N, 16);
        assert_eq!(QUORUM_KEY_ID_BITS, 512);
        assert_eq!(DOMAIN_TAG, "affidavit.crypto-trust-plane.v1");
    }

    #[test]
    fn k_of_n_three_real_signers_satisfy() {
        let mut registry = InMemoryKeyRegistry::new();
        let a = signer(&mut registry, 1, "custodian-a");
        let b = signer(&mut registry, 2, "custodian-b");
        let c = signer(&mut registry, 3, "custodian-c");
        let shares = [share(&a, INPUT), share(&b, INPUT), share(&c, INPUT)];
        let none = RevocationList::default();
        let engine = QuorumEngine::new(&registry, &none);
        let verdict = engine
            .verify_quorum(INPUT, &shares, 2)
            .expect("courts pass");
        assert!(verdict.satisfied);
        assert_eq!(verdict.valid_shares, 3);
        assert_eq!(verdict.distinct_signers, 3);
        assert_eq!(
            engine.verify_quorum(INPUT, &shares, 2).expect("again"),
            verdict
        );
        assert!(
            engine
                .verify_quorum(INPUT, &shares, 3)
                .expect("k=n")
                .satisfied
        );
    }

    #[test]
    fn zero_threshold_refuses() {
        let registry = InMemoryKeyRegistry::new();
        match QuorumEngine::new(&registry, &RevocationList::default()).verify_quorum(INPUT, &[], 0)
        {
            Err(QuorumError::ZeroThreshold) => {}
            other => panic!("expected ZeroThreshold, got {other:?}"),
        }
    }

    #[test]
    fn k_exceeds_n_above_policy_ceiling() {
        let registry = InMemoryKeyRegistry::new();
        let none = RevocationList::default();
        match QuorumEngine::new(&registry, &none).verify_quorum(INPUT, &[], QUORUM_MAX_N + 1) {
            Err(QuorumError::KExceedsN { k, n }) => {
                assert_eq!(k, QUORUM_MAX_N + 1);
                assert_eq!(n, QUORUM_MAX_N);
            }
            other => panic!("expected KExceedsN, got {other:?}"),
        }
    }

    #[test]
    fn too_many_shares_refuses() {
        let mut registry = InMemoryKeyRegistry::new();
        let a = signer(&mut registry, 1, "custodian-a");
        let one = share(&a, INPUT);
        let shares: Vec<SignatureShare> = (0..=QUORUM_MAX_N).map(|_| one.clone()).collect();
        let none = RevocationList::default();
        match QuorumEngine::new(&registry, &none).verify_quorum(INPUT, &shares, 1) {
            Err(QuorumError::TooManyShares { got, max }) => {
                assert_eq!(got, QUORUM_MAX_N + 1);
                assert_eq!(max, QUORUM_MAX_N);
            }
            other => panic!("expected TooManyShares, got {other:?}"),
        }
    }

    #[test]
    fn insufficient_shares_with_exact_counts() {
        let mut registry = InMemoryKeyRegistry::new();
        let a = signer(&mut registry, 1, "custodian-a");
        let none = RevocationList::default();
        match QuorumEngine::new(&registry, &none).verify_quorum(INPUT, &[share(&a, INPUT)], 2) {
            Err(QuorumError::InsufficientShares { got, needed }) => {
                assert_eq!((got, needed), (1, 2));
            }
            other => panic!("expected InsufficientShares, got {other:?}"),
        }
    }

    #[test]
    fn duplicate_signer_same_kid_twice() {
        let mut registry = InMemoryKeyRegistry::new();
        let a = signer(&mut registry, 1, "custodian-a");
        let b = signer(&mut registry, 2, "custodian-b");
        let shares = [
            share(&a, INPUT),
            SignatureShare {
                key_id: a.kid.clone(),
                algorithm: AlgorithmId::MlDsa87,
                signature: share(&b, INPUT).signature,
            },
        ];
        let none = RevocationList::default();
        match QuorumEngine::new(&registry, &none).verify_quorum(INPUT, &shares, 2) {
            Err(QuorumError::DuplicateSigner(kid)) => assert_eq!(kid, a.kid.to_string()),
            other => panic!("expected DuplicateSigner, got {other:?}"),
        }
    }

    #[test]
    fn algorithm_refused_when_policy_is_empty() {
        let mut registry = InMemoryKeyRegistry::new();
        let a = signer(&mut registry, 1, "custodian-a");
        let none = RevocationList::default();
        let engine = QuorumEngine::new(&registry, &none).with_allowed_algorithms([]);
        match engine.verify_quorum(INPUT, &[share(&a, INPUT)], 1) {
            Err(QuorumError::AlgorithmRefused(AlgorithmId::MlDsa87)) => {}
            other => panic!("expected AlgorithmRefused, got {other:?}"),
        }
    }

    #[test]
    fn registry_miss_refuses() {
        let mut other = InMemoryKeyRegistry::new();
        let ghost = signer(&mut other, 0x66, "ghost");
        let registry = InMemoryKeyRegistry::new();
        let none = RevocationList::default();
        match QuorumEngine::new(&registry, &none).verify_quorum(INPUT, &[share(&ghost, INPUT)], 1) {
            Err(QuorumError::Registry(msg)) => assert!(msg.contains(&ghost.kid.to_string())),
            other => panic!("expected Registry, got {other:?}"),
        }
    }

    #[test]
    fn undecodable_signature_length_refuses_invalid_share() {
        let mut registry = InMemoryKeyRegistry::new();
        let a = signer(&mut registry, 1, "custodian-a");
        let shares = [SignatureShare {
            key_id: a.kid.clone(),
            algorithm: AlgorithmId::MlDsa87,
            signature: vec![0u8; 10],
        }];
        let none = RevocationList::default();
        match QuorumEngine::new(&registry, &none).verify_quorum(INPUT, &shares, 1) {
            Err(QuorumError::InvalidShare(kid)) => assert_eq!(kid, a.kid.to_string()),
            other => panic!("expected InvalidShare, got {other:?}"),
        }
    }

    #[test]
    fn decided_negative_for_well_formed_forgery() {
        let mut registry = InMemoryKeyRegistry::new();
        let a = signer(&mut registry, 1, "custodian-a");
        let b = signer(&mut registry, 2, "custodian-b");
        let c = signer(&mut registry, 3, "custodian-c");
        let mut rogue_registry = InMemoryKeyRegistry::new();
        let attacker = signer(&mut rogue_registry, 0xEE, "attacker");
        // Well-formed signature from the attacker, claimed under kid c.
        let forged = SignatureShare {
            key_id: c.kid.clone(),
            algorithm: AlgorithmId::MlDsa87,
            signature: share(&attacker, INPUT).signature,
        };
        let shares = [share(&a, INPUT), share(&b, INPUT), forged];
        let none = RevocationList::default();
        let verdict = QuorumEngine::new(&registry, &none)
            .verify_quorum(INPUT, &shares, 3)
            .expect("courts pass");
        assert_eq!(
            verdict,
            QuorumVerdict {
                satisfied: false,
                valid_shares: 2,
                distinct_signers: 2,
            }
        );
    }

    #[test]
    fn wrong_context_signature_does_not_count() {
        let mut registry = InMemoryKeyRegistry::new();
        let a = signer(&mut registry, 1, "custodian-a");
        let wrong = SignatureShare {
            key_id: a.kid.clone(),
            algorithm: AlgorithmId::MlDsa87,
            signature: mldsa87_sign(&a.sk, INPUT, b"other-ctx", SignMode::Deterministic)
                .expect("sign"),
        };
        let none = RevocationList::default();
        let verdict = QuorumEngine::new(&registry, &none)
            .verify_quorum(INPUT, &[wrong], 1)
            .expect("courts pass");
        assert!(!verdict.satisfied);
        assert_eq!(verdict.valid_shares, 0);
    }

    #[test]
    fn share_serde_round_trips_and_refuses_unknown_fields() {
        let mut registry = InMemoryKeyRegistry::new();
        let a = signer(&mut registry, 1, "custodian-a");
        let s = share(&a, INPUT);
        let json = serde_json::to_string(&s).expect("serialize");
        let back: SignatureShare = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(back.key_id, s.key_id);
        assert_eq!(back.algorithm, s.algorithm);
        assert_eq!(back.signature, s.signature);

        let mut value = serde_json::to_value(&s).expect("to_value");
        value["extra"] = serde_json::Value::Bool(true);
        assert!(serde_json::from_value::<SignatureShare>(value).is_err());
    }

    /// A hand-written registry that performs NO consistency checks, standing
    /// in for any foreign `KeyRegistry` implementation: the engine must hold
    /// signer independence itself, not lean on the registry.
    #[derive(Default)]
    struct LaxRegistry {
        records: Vec<KeyRecord>,
    }

    impl KeyRegistry for LaxRegistry {
        fn register(
            &mut self,
            record: KeyRecord,
        ) -> Result<(), crate::crypto_trust_keys::RegistryError> {
            self.records.push(record);
            Ok(())
        }
        fn lookup(&self, id: &KeyId) -> Option<&KeyRecord> {
            self.records.iter().find(|r| &r.id == id)
        }
        fn by_custodian(&self, subject: &str) -> Vec<&KeyRecord> {
            self.records
                .iter()
                .filter(|r| r.custodian.subject == subject)
                .collect()
        }
        fn contains(&self, id: &KeyId) -> bool {
            self.lookup(id).is_some()
        }
        fn len(&self) -> usize {
            self.records.len()
        }
    }

    #[test]
    fn one_key_under_two_kids_is_one_signer() {
        let mut honest = InMemoryKeyRegistry::new();
        let a = signer(&mut honest, 1, "custodian-a");
        let source = honest.lookup(&a.kid).expect("registered").clone();

        let mut lax = LaxRegistry::default();
        lax.register(source.clone()).expect("lax");
        let mut twin = source;
        twin.id = KeyId("afk1_twin".to_string());
        lax.register(twin).expect("lax");

        let signature = share(&a, INPUT).signature;
        let shares = [
            SignatureShare {
                key_id: a.kid.clone(),
                algorithm: AlgorithmId::MlDsa87,
                signature: signature.clone(),
            },
            SignatureShare {
                key_id: KeyId("afk1_twin".to_string()),
                algorithm: AlgorithmId::MlDsa87,
                signature,
            },
        ];
        let none = RevocationList::default();
        match QuorumEngine::new(&lax, &none).verify_quorum(INPUT, &shares, 2) {
            Err(QuorumError::DuplicateSigner(kid)) => assert_eq!(kid, "afk1_twin"),
            other => panic!("expected DuplicateSigner, got {other:?}"),
        }
    }

    #[test]
    fn revoked_signer_refuses_the_share_set() {
        let mut registry = InMemoryKeyRegistry::new();
        let a = signer(&mut registry, 1, "custodian-a");
        let b = signer(&mut registry, 2, "custodian-b");
        let c = signer(&mut registry, 3, "custodian-c");
        let shares = [share(&a, INPUT), share(&b, INPUT), share(&c, INPUT)];

        let mut revocations = RevocationList::default();
        {
            let clean = QuorumEngine::new(&registry, &revocations);
            assert!(
                clean
                    .verify_quorum(INPUT, &shares, 2)
                    .expect("clean")
                    .satisfied
            );
        }

        revocations.revoke(&c.kid.to_string(), 1_000, "compromised".to_string());
        let engine = QuorumEngine::new(&registry, &revocations);
        match engine.verify_quorum(INPUT, &shares, 2) {
            Err(QuorumError::Revoked(kid)) => assert_eq!(kid, c.kid.to_string()),
            other => panic!("expected Revoked, got {other:?}"),
        }
        // A set that does not name the revoked key is unaffected.
        assert!(
            engine
                .verify_quorum(INPUT, &shares[..2], 2)
                .expect("unrevoked pair")
                .satisfied
        );
    }

    #[test]
    fn dual_device_agreement_accepts_equal_digests() {
        let d = sha512(b"rdfc canonical form");
        assert_eq!(dual_device_agreement(&d, &d).expect("agree"), d);
    }

    #[test]
    fn dual_device_agreement_refuses_divergence_by_type() {
        let a = sha512(b"rdfc canonical form");
        let mut b = a;
        b[63] ^= 0x01;
        match dual_device_agreement(&a, &b) {
            Err(div) => {
                assert_eq!(div.device_a, a);
                assert_eq!(div.device_b, b);
                assert_eq!(div.refusal(), Refusal::DigestDivergence);
                assert_eq!(div.refusal().code(), 0xE521);
                assert!(div.to_string().starts_with("digest divergence"));
            }
            Ok(_) => panic!("divergent digests must refuse"),
        }
    }
}
