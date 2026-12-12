//! Verification engine: envelope + key state -> cryptographic standing for the affidavit
//! cryptographic trust plane (v26.12.8, strict CNSA 2.0: ML-DSA-87 + SHA-512 only).
//! Consumed query columns (verify.rq): min_profile, default_profile, staleness,
//! envelope_version, domain_tag, standings.
//!
//! AUTHORITY BOUNDARY (certify-don't-decide): this engine answers exactly one
//! question: WHO signed WHAT BYTES under WHICH key state. A
//! [`CryptographicStanding::Valid`] verdict is a fact about bytes, keys, and
//! revocation state; it is NEVER a statement that the signed act is
//! authorized. Authorization belongs to the SA2A admission layer, which
//! consumes [`CryptoStandingReceipt`]s as evidence. This module performs no
//! actuation and grants no authority; every refusal is a typed value
//! ([`VerifyRefusal`]), never a panic, and a decided-negative signature check
//! is a verdict ([`CryptographicStanding::Invalid`]), not a refusal.
//!
//! RECEIPT SIGNATURE LAW: a [`CryptoStandingReceipt`] is itself signed. The
//! certification path signs the JCS canonical pre-image of every receipt field
//! except `signature` with an ML-DSA-87 attestation key (FIPS 204 pure,
//! deterministic, context [`RECEIPT_SIGN_CTX`]) and records `signer_kid` (the
//! 512-bit key id derived from the carried public key, never caller-claimed)
//! and `signer_public_key` (2,592 B, so any holder can verify offline). The
//! custom [`serde::Deserialize`] REQUIRES all three fields, refuses unknown
//! fields, and VERIFIES them (kid-binding plus ML-DSA-87 over the reconstructed
//! pre-image) before the receipt can exist in memory.
//!
//! SUBJECT BINDING LAW: [`VerificationEngine::certify_signed`] enforces that
//! the subject string it is handed digests (SHA-512, domain-separated under
//! `DOMAIN_TAG`) to exactly the envelope's `subject_digest`; a mismatch refuses
//! as [`VerifyRefusal::SubjectMismatch`] BEFORE adjudication, so a mis-bound
//! certification never consumes the presentation's nonce.
//!
//! PROFILE LAW: `env.profile` must equal `env.algorithm.profile()`; a declared
//! profile that disagrees with the algorithm's own profile refuses as
//! [`VerifyRefusal::ProfileMismatch`] before the registry is consulted.

use std::cell::RefCell;

use affidavit_core::alg::{key_id as core_key_id, AlgId, MLDSA87_PK_LEN};
use affidavit_core::digest::sha512;
use affidavit_core::pqc::{mldsa87_sign, mldsa87_verify, MlDsa87Secret, SignMode};
use affidavit_core::refuse::Refusal;
use subtle::ConstantTimeEq;

use crate::crypto_trust_canonical::{digest as domain_digest, jcs};
use crate::crypto_trust_envelope::{EnvelopeError, NonceJournal, SignatureEnvelope};
use crate::crypto_trust_keys::{
    AlgorithmId, CryptoProfile, InMemoryKeyRegistry, KeyId, KeyRecord, KeyRegistry,
    PublicKeyMaterial, RegistryError,
};
use crate::crypto_trust_lifecycle::{LifecycleRefusal, RevocationList, NONCE_WINDOW_SECONDS};

/// Trust-plane policy domain tag (ctp:policy-v1 ctp:domainTag).
pub const DOMAIN_TAG: &str = "affidavit.crypto-trust-plane.v1";
/// Minimum assurance profile floor (ctp:policy-v1 ctp:minProfile).
pub const MIN_PROFILE: &str = "PQC";
/// Default assurance profile for newly sealed envelopes (ctp:policy-v1 ctp:defaultProfile).
pub const DEFAULT_PROFILE: &str = "PQC";
/// Maximum seconds a signature's revocation epoch may lag the current epoch
/// (ctp:policy-v1 ctp:maxRevocationStalenessSeconds).
pub const MAX_REVOCATION_STALENESS_SECONDS: u64 = 300;
/// Signed-envelope version law (ctp:policy-v1 ctp:envelopeVersion).
pub const ENVELOPE_VERSION: &str = "CTP-ENVELOPE-v1";
/// Stable profile tag for cryptographic standing receipts.
pub const CRYPTO_STANDING_PROFILE: &str = "affidavit/crypto-standing/v1";
/// ML-DSA-87 context string envelope signatures are verified under.
pub const ENVELOPE_SIGN_CTX: &[u8] = b"affidavit/envelope/v26.12.8";
/// ML-DSA-87 context string standing receipts are signed and verified under.
pub const RECEIPT_SIGN_CTX: &[u8] = b"affidavit/standing-receipt/v26.12.8";

/// Closed result vocabulary of envelope verification, rendered from the
/// `ctp:CryptographicStanding` individuals in graph order
/// (`ctp:standingOrder` 0..7). The serde wire form is SCREAMING_SNAKE_CASE
/// and equals `ctp:standingName`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CryptographicStanding {
    /// VALID: graph order 0.
    Valid,
    /// INVALID: graph order 1.
    Invalid,
    /// EXPIRED: graph order 2.
    Expired,
    /// REVOKED: graph order 3.
    Revoked,
    /// REPLAY_REJECTED: graph order 4.
    ReplayRejected,
    /// UNKNOWN_KEY: graph order 5.
    UnknownKey,
    /// PROFILE_REFUSED: graph order 6.
    ProfileRefused,
    /// MALFORMED: graph order 7.
    Malformed,
}

impl CryptographicStanding {
    /// SCREAMING_SNAKE_CASE standing value as declared in the graph
    /// (`ctp:standingName`); identical to the serde wire form.
    pub fn as_str(self) -> &'static str {
        match self {
            CryptographicStanding::Valid => "VALID",
            CryptographicStanding::Invalid => "INVALID",
            CryptographicStanding::Expired => "EXPIRED",
            CryptographicStanding::Revoked => "REVOKED",
            CryptographicStanding::ReplayRejected => "REPLAY_REJECTED",
            CryptographicStanding::UnknownKey => "UNKNOWN_KEY",
            CryptographicStanding::ProfileRefused => "PROFILE_REFUSED",
            CryptographicStanding::Malformed => "MALFORMED",
        }
    }

    /// Every standing in graph order (`ctp:standingOrder` ascending).
    pub fn all() -> &'static [CryptographicStanding] {
        &[
            CryptographicStanding::Valid,
            CryptographicStanding::Invalid,
            CryptographicStanding::Expired,
            CryptographicStanding::Revoked,
            CryptographicStanding::ReplayRejected,
            CryptographicStanding::UnknownKey,
            CryptographicStanding::ProfileRefused,
            CryptographicStanding::Malformed,
        ]
    }
}

/// The policy a verifier enforces: the admitted audience allowlist, the
/// assurance floor, the admitted algorithm set, the revocation-staleness
/// bound, and the verifier's clock. Policy is data; the caller owns time.
#[derive(Debug, Clone)]
pub struct TrustPolicy {
    /// Audiences this verifier serves: an envelope naming any other audience
    /// is refused ([`VerifyRefusal::AudienceRefused`]) before any key is
    /// consulted. An empty allowlist refuses every presentation.
    pub allowed_audiences: std::collections::BTreeSet<String>,
    /// Signatures under a profile below this floor are refused
    /// ([`VerifyRefusal::ProfileFloor`]).
    pub min_profile: CryptoProfile,
    /// Algorithms whose envelopes are adjudicated at all; anything else is
    /// refused ([`VerifyRefusal::ProfileRefused`]).
    pub allowed: std::collections::BTreeSet<AlgorithmId>,
    /// Revocation-staleness bound in seconds (graph: 300).
    pub max_revocation_staleness_seconds: u64,
    /// The verifier's clock, in seconds since the trust-plane epoch. The
    /// engine never reads wall-clock time.
    pub now: u64,
    /// Policy-epoch floor: an envelope whose signed `policy_epoch` is below
    /// this value is refused ([`VerifyRefusal::PolicyEpochBelowFloor`]).
    /// Graph default 0 (admits every epoch); raise it to retire old epochs.
    pub min_policy_epoch: u64,
    /// Longest admitted validity span (`expires_at - not_before`, seconds). A
    /// longer envelope is refused ([`VerifyRefusal::ValidityTooLong`]), which
    /// bounds how long a replay-journal entry can live. Default `u64::MAX`
    /// (no bound) because sealed receipts legitimately carry long windows;
    /// verifiers that mint short-lived envelopes should set it.
    pub max_validity_seconds: u64,
}

impl TrustPolicy {
    /// Policy rendered from the graph defaults: floor `PQC`, ML-DSA-87 the
    /// only admitted algorithm, the trust-plane audience allowlist admitted,
    /// staleness bound `300`s, clock at 0 (set it before verifying).
    pub fn from_graph_defaults() -> Self {
        TrustPolicy {
            min_profile: CryptoProfile::Pqc,
            allowed: std::collections::BTreeSet::from([AlgorithmId::MlDsa87]),
            allowed_audiences: ["affidavit.cli", "affidavit-notary-local", "affidavit.seal"]
                .into_iter()
                .map(str::to_string)
                .collect(),
            max_revocation_staleness_seconds: MAX_REVOCATION_STALENESS_SECONDS,
            now: 0,
            min_policy_epoch: 0,
            max_validity_seconds: u64::MAX,
        }
    }

    /// The policy with the verifier clock moved to `now`.
    pub fn with_now(mut self, now: u64) -> Self {
        self.now = now;
        self
    }
}

/// Typed refusal of the verification engine. Refusals are data: every variant
/// names the state that PREVENTED adjudication (as opposed to a decided
/// negative, which is [`CryptographicStanding::Invalid`]).
#[derive(Debug, thiserror::Error)]
pub enum VerifyRefusal {
    /// The envelope could not be parsed, or its signed bytes cannot be
    /// reconstructed (non-canonicalizable document).
    #[error("malformed envelope: {0}")]
    MalformedEnvelope(String),
    /// The envelope names a key absent from the registry, the registered
    /// key's algorithm disagrees with the envelope, or the key material on
    /// record does not serve the envelope's algorithm.
    #[error("unknown key {0}")]
    UnknownKey(String),
    /// The key carries a revocation record and the envelope proves awareness
    /// of the current revocation epoch.
    #[error("key {0} is revoked")]
    KeyRevoked(String),
    /// The signature names a revocation epoch older than the current one and
    /// the key's revocation is past the staleness grace.
    #[error("signature under stale revocation epoch for {0}")]
    StaleRevocationEpoch(String),
    /// The envelope's validity window ended before the verifier's clock.
    #[error("envelope expired at {0}")]
    Expired(u64),
    /// The envelope's validity window starts after the verifier's clock.
    #[error("envelope not yet valid at {0}")]
    NotYetValid(u64),
    /// The envelope's signed `policy_epoch` is below the policy floor.
    #[error("policy epoch {got} below floor {floor}")]
    PolicyEpochBelowFloor {
        /// The envelope's policy epoch.
        got: u64,
        /// The policy's floor.
        floor: u64,
    },
    /// The envelope's validity span exceeds the policy's maximum.
    #[error("validity span {span}s exceeds maximum {max}s")]
    ValidityTooLong {
        /// `expires_at - not_before` (saturating).
        span: u64,
        /// The policy's maximum.
        max: u64,
    },
    /// The (kid, nonce) pair was already journaled inside the replay window.
    #[error("nonce replay for key {0}")]
    ReplayRejected(String),
    /// The envelope's algorithm is outside the policy's allowed set.
    #[error("algorithm {0:?} refused by policy")]
    ProfileRefused(crate::crypto_trust_keys::AlgorithmId),
    /// The envelope's audience is outside the policy's allowlist.
    #[error("audience {0:?} refused by policy")]
    AudienceRefused(String),
    /// The envelope's declared profile disagrees with its algorithm's profile.
    #[error("profile mismatch: envelope declares {declared:?}, algorithm requires {expected:?}")]
    ProfileMismatch {
        /// Profile the envelope declares.
        declared: CryptoProfile,
        /// Profile the envelope's algorithm belongs to.
        expected: CryptoProfile,
    },
    /// The envelope's declared assurance profile is below the policy floor.
    #[error("profile violation: {0:?} below policy floor")]
    ProfileFloor(CryptoProfile),
    /// A verification provider refused its inputs (malformed key/signature
    /// encodings) while adjudicating; the signature is NOT decided.
    #[error("provider error: {0}")]
    Provider(String),
    /// Certification was asked to mint over a presentation whose signature
    /// already DECIDED as invalid; a decided negative never becomes a receipt.
    #[error("signature did not verify: decided invalid for key {0}")]
    InvalidSignature(String),
    /// Certification was asked to attribute the verdict to a subject the
    /// envelope does not bind (SHA-512 domain-separated digest differs).
    #[error("subject mismatch: {0}")]
    SubjectMismatch(String),
}

impl From<EnvelopeError> for VerifyRefusal {
    fn from(err: EnvelopeError) -> Self {
        VerifyRefusal::MalformedEnvelope(err.to_string())
    }
}

/// A decided outcome of envelope verification: a standing over an exact key
/// and subject digest. A failed signature check is a DECIDED negative
/// ([`CryptographicStanding::Invalid`]) returned `Ok`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CryptographicVerdict {
    /// The decided cryptographic standing.
    pub standing: CryptographicStanding,
    /// The registry key the envelope named, when adjudication reached the
    /// registry.
    pub key_id: Option<KeyId>,
    /// The subject digest bound inside the signed bytes (SHA-512, 64 B).
    pub subject_digest: Vec<u8>,
}

/// The verification engine: key registry + revocation list + nonce journal +
/// policy. Certification only: it never actuates and never decides
/// authorization. The nonce journal sits behind a `RefCell` because recording
/// a sight of (kid, nonce) is a state transition inside a shared-ref verify.
#[derive(Debug)]
pub struct VerificationEngine {
    registry: InMemoryKeyRegistry,
    revocations: RevocationList,
    nonces: RefCell<NonceJournal>,
    policy: TrustPolicy,
}

impl VerificationEngine {
    /// Assemble an engine over the given trust state.
    pub fn new(
        registry: InMemoryKeyRegistry,
        revocations: RevocationList,
        nonces: NonceJournal,
        policy: TrustPolicy,
    ) -> Self {
        VerificationEngine {
            registry,
            revocations,
            nonces: RefCell::new(nonces),
            policy,
        }
    }

    /// The key registry in force.
    pub fn registry(&self) -> &InMemoryKeyRegistry {
        &self.registry
    }

    /// The revocation list in force (doubles as the revocation-epoch clock).
    pub fn revocations(&self) -> &RevocationList {
        &self.revocations
    }

    /// The verifier clock in force.
    pub fn policy(&self) -> &TrustPolicy {
        &self.policy
    }

    /// The instant `(kid, nonce)` was last journaled, if present.
    pub fn nonce_seen_at(&self, kid: &str, nonce: &[u8; 16]) -> Option<u64> {
        self.nonces.borrow().seen(kid, nonce)
    }

    /// Admit a key record into the registry (refuses duplicates by id and by
    /// fingerprint).
    pub fn register_key(&mut self, record: KeyRecord) -> Result<(), RegistryError> {
        self.registry.register(record)
    }

    /// Revoke `kid` at `at` for `reason`; advances the revocation epoch.
    pub fn revoke_key(&mut self, kid: &str, at: u64, reason: String) {
        self.revocations.revoke(kid, at, reason);
    }

    /// Evict journal entries whose replay window closed against the
    /// verifier's clock; returns the number evicted.
    pub fn prune_nonces(&mut self) -> usize {
        self.nonces
            .borrow_mut()
            .prune(self.policy.now, NONCE_WINDOW_SECONDS)
    }

    /// THE LAW: verify one envelope against key state, in order:
    ///
    /// 0. the signed bytes must reconstruct
    ///    ([`VerifyRefusal::MalformedEnvelope`] otherwise);
    /// 1. window: `now` inside the validity window
    ///    ([`VerifyRefusal::NotYetValid`] / [`VerifyRefusal::Expired`]);
    /// 2. policy: algorithm allowed ([`VerifyRefusal::ProfileRefused`]);
    ///    audience allowlisted ([`VerifyRefusal::AudienceRefused`]);
    ///    `env.profile == env.algorithm.profile()`
    ///    ([`VerifyRefusal::ProfileMismatch`]); profile at/above the floor
    ///    ([`VerifyRefusal::ProfileFloor`]);
    /// 3. registry: key known AND its record agrees with the envelope's
    ///    claims ([`VerifyRefusal::UnknownKey`]);
    /// 4. revocation: epoch freshness
    ///    ([`VerifyRefusal::StaleRevocationEpoch`]), then the flat revocation
    ///    law ([`VerifyRefusal::KeyRevoked`]);
    /// 5. signature: ML-DSA-87 over the envelope's signed bytes. Signature
    ///    validity GATES the journal: a decided INVALID never touches replay
    ///    state (anti-lockout, anti-stuffing);
    /// 6. replay: ONLY a signature-valid presentation records (kid, nonce)
    ///    ([`VerifyRefusal::ReplayRejected`] on a repeat inside the window);
    /// 7. verdict: Valid or Invalid; a decided negative is `Ok`.
    pub fn verify_envelope(
        &self,
        env: &SignatureEnvelope,
        signature: &[u8],
    ) -> Result<CryptographicVerdict, VerifyRefusal> {
        // (0) The signed bytes must reconstruct.
        let signing_input = env.signing_input_checked()?;
        if env.subject_digest.len() != SUBJECT_DIGEST_LEN {
            return Err(VerifyRefusal::MalformedEnvelope(format!(
                "subject_digest is {} bytes, expected {SUBJECT_DIGEST_LEN}",
                env.subject_digest.len()
            )));
        }

        // (1) Validity window.
        env.window_live(self.policy.now).map_err(|err| match err {
            EnvelopeError::NotYetValid(nb) => VerifyRefusal::NotYetValid(nb),
            EnvelopeError::Expired(ex) => VerifyRefusal::Expired(ex),
            other => VerifyRefusal::MalformedEnvelope(other.to_string()),
        })?;

        // (1b) Epoch floor and validity-span bound (policy-gated).
        if env.policy_epoch < self.policy.min_policy_epoch {
            return Err(VerifyRefusal::PolicyEpochBelowFloor {
                got: env.policy_epoch,
                floor: self.policy.min_policy_epoch,
            });
        }
        let span = env.expires_at.saturating_sub(env.not_before);
        if span > self.policy.max_validity_seconds {
            return Err(VerifyRefusal::ValidityTooLong {
                span,
                max: self.policy.max_validity_seconds,
            });
        }

        // (2) Policy.
        if !self.policy.allowed.contains(&env.algorithm) {
            return Err(VerifyRefusal::ProfileRefused(env.algorithm));
        }
        if !self.policy.allowed_audiences.contains(&env.audience) {
            return Err(VerifyRefusal::AudienceRefused(env.audience.clone()));
        }
        let expected_profile = env.algorithm.profile();
        if env.profile != expected_profile {
            return Err(VerifyRefusal::ProfileMismatch {
                declared: env.profile,
                expected: expected_profile,
            });
        }
        if env.profile < self.policy.min_profile {
            return Err(VerifyRefusal::ProfileFloor(env.profile));
        }

        // (3) Registry.
        let kid = env.key_id.to_string();
        let Some(record) = self.registry.lookup(&env.key_id) else {
            return Err(VerifyRefusal::UnknownKey(kid));
        };
        if record.algorithm != env.algorithm {
            return Err(VerifyRefusal::UnknownKey(kid));
        }

        // (4) Revocation.
        if let Err(LifecycleRefusal::Revoked(ref revoked_kid, revoked_at, ref reason)) = self
            .revocations
            .signature_epoch_live(&kid, env.revocation_epoch, self.policy.now)
        {
            return Err(VerifyRefusal::StaleRevocationEpoch(format!(
                "{revoked_kid} revoked at {revoked_at}: {reason}"
            )));
        }
        if self.revocations.is_revoked(&kid) {
            return Err(VerifyRefusal::KeyRevoked(kid));
        }

        // (5) Signature adjudication FIRST.
        let signature_holds =
            verify_signature_bytes(env.algorithm, record, &signing_input, signature)?;

        // (6) Replay defense: signature-valid presentations only.
        let standing = if signature_holds {
            {
                let mut journal = self.nonces.borrow_mut();
                journal.prune(self.policy.now, NONCE_WINDOW_SECONDS);
                // The entry is retained through the envelope's own
                // `expires_at`, not just the 300s acceptance window: a
                // captured envelope valid for longer than the window must not
                // replay once the window lapses.
                journal
                    .record_until(
                        &kid,
                        env.nonce,
                        self.policy.now,
                        NONCE_WINDOW_SECONDS,
                        env.expires_at,
                    )
                    .map_err(|err| VerifyRefusal::ReplayRejected(format!("{kid}: {err}")))?;
            }
            CryptographicStanding::Valid
        } else {
            CryptographicStanding::Invalid
        };
        Ok(CryptographicVerdict {
            standing,
            key_id: Some(env.key_id.clone()),
            subject_digest: env.subject_digest.to_vec(),
        })
    }

    /// Certify a SIGNED [`CryptoStandingReceipt`]: bind the subject, verify
    /// the envelope, then mint a receipt ONLY on a
    /// [`CryptographicStanding::Valid`] verdict, signed with the ML-DSA-87
    /// attestation key `signing` whose public key is `signer_public_key`.
    ///
    /// Laws, in order: (0) SUBJECT BINDING (SHA-512 domain-separated subject
    /// digest equals `env.subject_digest`, checked in constant time, before
    /// any nonce is consumed); (1) the envelope adjudicates, a decided
    /// negative refuses as [`VerifyRefusal::InvalidSignature`]; (2) the mint
    /// signs the receipt pre-image, derives `signer_kid` from the public key,
    /// and self-verifies, so a `signing`/`signer_public_key` mismatch refuses
    /// as [`VerifyRefusal::Provider`].
    pub fn certify_signed(
        &self,
        env: &SignatureEnvelope,
        signature: &[u8],
        subject: &str,
        signing: &MlDsa87Secret,
        signer_public_key: &[u8],
    ) -> Result<CryptoStandingReceipt, VerifyRefusal> {
        let subject_digest = domain_digest(DOMAIN_TAG, &[subject.as_bytes()]);
        let bound: bool = subject_digest
            .as_slice()
            .ct_eq(env.subject_digest.as_slice())
            .into();
        if !bound {
            return Err(VerifyRefusal::SubjectMismatch(format!(
                "subject digests to {}, envelope binds {}",
                hex_lower(&subject_digest),
                hex_lower(&env.subject_digest)
            )));
        }
        // (0b) The minting key pair must be coherent BEFORE the envelope
        // consumes its nonce: a wrong `signing`/`signer_public_key` pair
        // refuses here and leaves the genuine presentation replayable.
        probe_signing_pair(signing, signer_public_key)?;
        let verdict = self.verify_envelope(env, signature)?;
        if verdict.standing != CryptographicStanding::Valid {
            return Err(VerifyRefusal::InvalidSignature(env.key_id.to_string()));
        }
        let signing_input = env.signing_input_checked()?;
        let envelope_commitment = hex_lower(&sha512(&signing_input));
        CryptoStandingReceipt::seal_signed(
            subject,
            &envelope_commitment,
            &env.key_id.to_string(),
            env.algorithm.as_str(),
            verdict.standing,
            self.policy.now,
            signing,
            signer_public_key,
        )
        .map_err(|err| VerifyRefusal::Provider(err.to_string()))
    }
}

/// Length in bytes of a SHA-512 subject digest.
const SUBJECT_DIGEST_LEN: usize = 64;

/// ML-DSA-87 context for the signing-pair coherence probe. Distinct from every
/// protocol context so the probe signature is unusable anywhere else.
const PROBE_SIGN_CTX: &[u8] = b"affidavit/signer-probe/v26.12.8";

/// Proves `signing` is the secret half of `signer_public_key` by signing a
/// fixed probe and verifying it, without touching any replay state.
fn probe_signing_pair(
    signing: &MlDsa87Secret,
    signer_public_key: &[u8],
) -> Result<(), VerifyRefusal> {
    if signer_public_key.len() != MLDSA87_PK_LEN {
        return Err(VerifyRefusal::Provider(format!(
            "signer public key is {} bytes, expected {MLDSA87_PK_LEN}",
            signer_public_key.len()
        )));
    }
    let probe = b"affidavit signer coherence probe";
    let signature = mldsa87_sign(signing, probe, PROBE_SIGN_CTX, SignMode::Deterministic)
        .map_err(|r| VerifyRefusal::Provider(format!("signing probe refused: {}", r.name())))?;
    mldsa87_verify(signer_public_key, probe, PROBE_SIGN_CTX, &signature).map_err(|_| {
        VerifyRefusal::Provider("signing key does not match signer public key".to_string())
    })
}

/// Static signature adjudication over the envelope's signed bytes. The
/// registered public-key material must be ML-DSA-87 exactly; anything else
/// is [`VerifyRefusal::UnknownKey`]. A well-formed signature that does not
/// verify DECIDES invalid (`Ok(false)`); undecodable key or signature bytes
/// are a provider refusal.
fn verify_signature_bytes(
    algorithm: AlgorithmId,
    record: &KeyRecord,
    signing_input: &[u8],
    signature: &[u8],
) -> Result<bool, VerifyRefusal> {
    match (&record.public_key, algorithm) {
        (PublicKeyMaterial::MlDsa87(pk), AlgorithmId::MlDsa87) => {
            if pk.len() != MLDSA87_PK_LEN {
                return Err(VerifyRefusal::Provider(format!(
                    "registered ML-DSA-87 key is {} bytes, expected {MLDSA87_PK_LEN}",
                    pk.len()
                )));
            }
            match mldsa87_verify(pk, signing_input, ENVELOPE_SIGN_CTX, signature) {
                Ok(()) => Ok(true),
                Err(Refusal::BadSignature) => Ok(false),
                Err(other) => Err(VerifyRefusal::Provider(format!(
                    "ML-DSA-87 verify refused: {} (E{:03X})",
                    other.name(),
                    other.code()
                ))),
            }
        }
        #[allow(unreachable_patterns)]
        _ => Err(VerifyRefusal::UnknownKey(record.id.to_string())),
    }
}

/// A sealed cryptographic standing receipt: the receipt-facing projection of
/// a [`CryptographicStanding::Valid`] verdict. Certifies WHO signed WHAT
/// BYTES under WHICH key; evidence only.
///
/// The receipt is itself SIGNED (RECEIPT SIGNATURE LAW, module header). The
/// private `_seal` field prevents external struct-literal construction;
/// deserialization enforces the hash layer AND the signature layer.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[allow(clippy::manual_non_exhaustive)]
pub struct CryptoStandingReceipt {
    /// Receipt profile. Always [`CRYPTO_STANDING_PROFILE`] when minted here.
    pub profile: String,
    /// The subject the signed act is attributed to (custodian claim).
    pub subject: String,
    /// Lowercase-hex SHA-512 commitment over the envelope's signed bytes.
    pub envelope_commitment: String,
    /// The registry key that verified.
    pub key_id: String,
    /// The verifying algorithm's canonical name.
    pub algorithm: String,
    /// The decided cryptographic standing (VALID for minted receipts).
    pub standing: CryptographicStanding,
    /// Verifier-clock second the standing was decided at.
    pub observed_at: u64,
    /// Canonical SHA-512 hash (lowercase hex) over every identity field above.
    pub receipt_hash: String,
    /// The attestation key's 512-bit id (lowercase hex of
    /// `affidavit_core::alg::key_id`), derived from `signer_public_key`.
    pub signer_kid: String,
    /// The signer's ML-DSA-87 public key (2,592 B), carried so any holder can
    /// verify `signature` offline; it MUST derive `signer_kid`.
    pub signer_public_key: Vec<u8>,
    /// ML-DSA-87 (deterministic) signature over the JCS canonical pre-image of
    /// every other field. Deserialize REQUIRES and VERIFIES it.
    pub signature: Vec<u8>,
    #[serde(skip)]
    _seal: (),
}

/// Typed refusal of the standing-receipt boundary.
#[derive(Debug, thiserror::Error)]
pub enum StandingReceiptError {
    /// The stored hash does not match the recomputed canonical hash.
    #[error("receipt hash mismatch: claimed {claimed}, recomputed {recomputed}")]
    ReceiptHashMismatch {
        /// Hash the receipt carries.
        claimed: String,
        /// Hash recomputed from the identity fields.
        recomputed: String,
    },
    /// The receipt's signature does not verify under the carried signer key,
    /// or the carried key does not derive the claimed `signer_kid`.
    #[error("receipt signature invalid for signer {signer_kid}")]
    BadSignature {
        /// The claimed signer key id.
        signer_kid: String,
    },
    /// A receipt field has a shape no minted receipt can carry (foreign
    /// profile, unknown algorithm name, malformed key id, or a non-128-hex
    /// digest), even though its hash and signature are internally consistent.
    #[error("malformed receipt: {0}")]
    Malformed(String),
    /// Canonical serialization of the receipt material failed.
    #[error("serialization: {0}")]
    Serialization(String),
    /// The attestation key could not sign (typed core refusal name).
    #[error("signing refused: {0}")]
    Signing(String),
}

/// The hash material: every receipt field except `receipt_hash` itself.
#[derive(serde::Serialize)]
struct ReceiptMaterial<'a> {
    profile: &'a str,
    subject: &'a str,
    envelope_commitment: &'a str,
    key_id: &'a str,
    algorithm: &'a str,
    standing: CryptographicStanding,
    observed_at: u64,
}

impl CryptoStandingReceipt {
    /// Seal point: computes the canonical receipt hash, SIGNS the canonical
    /// pre-image with the ML-DSA-87 attestation key (deterministic), derives
    /// the signer kid from `signer_public_key`, self-verifies, and freezes the
    /// receipt. `pub(crate)`: only the certification path mints receipts.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn seal_signed(
        subject: &str,
        envelope_commitment: &str,
        key_id: &str,
        algorithm: &str,
        standing: CryptographicStanding,
        observed_at: u64,
        signing: &MlDsa87Secret,
        signer_public_key: &[u8],
    ) -> Result<CryptoStandingReceipt, StandingReceiptError> {
        let signer_kid = derive_signer_kid(signer_public_key);
        let material = ReceiptMaterial {
            profile: CRYPTO_STANDING_PROFILE,
            subject,
            envelope_commitment,
            key_id,
            algorithm,
            standing,
            observed_at,
        };
        let receipt_hash = receipt_material_hash(&material)?;
        let preimage = signed_receipt_preimage(&SignedReceiptMaterial {
            profile: CRYPTO_STANDING_PROFILE,
            subject,
            envelope_commitment,
            key_id,
            algorithm,
            standing,
            observed_at,
            receipt_hash: &receipt_hash,
            signer_kid: &signer_kid,
            signer_public_key,
        })?;
        let signature = mldsa87_sign(
            signing,
            &preimage,
            RECEIPT_SIGN_CTX,
            SignMode::Deterministic,
        )
        .map_err(|r| StandingReceiptError::Signing(r.name().to_string()))?;
        let receipt = CryptoStandingReceipt {
            profile: CRYPTO_STANDING_PROFILE.to_string(),
            subject: subject.to_string(),
            envelope_commitment: envelope_commitment.to_string(),
            key_id: key_id.to_string(),
            algorithm: algorithm.to_string(),
            standing,
            observed_at,
            receipt_hash,
            signer_kid,
            signer_public_key: signer_public_key.to_vec(),
            signature,
            _seal: (),
        };
        // Self-verify: a signing key that does not match the carried public
        // key can never mint a receipt.
        receipt.verify_signature()?;
        Ok(receipt)
    }

    /// Re-audit the receipt in memory: the HASH law AND the SIGNATURE law, the
    /// same two-layer law [`serde::Deserialize`] enforces on the wire.
    pub fn verify(&self) -> Result<(), StandingReceiptError> {
        let material = ReceiptMaterial {
            profile: &self.profile,
            subject: &self.subject,
            envelope_commitment: &self.envelope_commitment,
            key_id: &self.key_id,
            algorithm: &self.algorithm,
            standing: self.standing,
            observed_at: self.observed_at,
        };
        let recomputed = receipt_material_hash(&material)?;
        let hash_ok: bool = recomputed
            .as_bytes()
            .ct_eq(self.receipt_hash.as_bytes())
            .into();
        if !hash_ok {
            return Err(StandingReceiptError::ReceiptHashMismatch {
                claimed: self.receipt_hash.clone(),
                recomputed,
            });
        }
        self.verify_signature()
    }

    /// Field-shape law: only a receipt this module could have minted may load.
    fn check_shape(&self) -> Result<(), StandingReceiptError> {
        let refuse = |what: &str| Err(StandingReceiptError::Malformed(what.to_string()));
        if self.profile != CRYPTO_STANDING_PROFILE {
            return refuse("profile is not the crypto-standing profile");
        }
        if !AlgorithmId::all()
            .iter()
            .any(|alg| alg.as_str() == self.algorithm)
        {
            return refuse("algorithm is not an admitted algorithm name");
        }
        if !is_lower_hex_128(&self.envelope_commitment) {
            return refuse("envelope_commitment is not 128 lowercase hex characters");
        }
        if !is_lower_hex_128(&self.receipt_hash) {
            return refuse("receipt_hash is not 128 lowercase hex characters");
        }
        if !is_lower_hex_128(&self.signer_kid) {
            return refuse("signer_kid is not 128 lowercase hex characters");
        }
        match self.key_id.strip_prefix("afk1_") {
            Some(rest) if is_lower_hex_128(rest) => {}
            _ => return refuse("key_id is not afk1_ followed by 128 lowercase hex characters"),
        }
        Ok(())
    }

    /// The signature law alone: kid-binding plus ML-DSA-87 over the canonical
    /// pre-image. A malformed encoding is a refusal, never a panic.
    fn verify_signature(&self) -> Result<(), StandingReceiptError> {
        let bad = || StandingReceiptError::BadSignature {
            signer_kid: self.signer_kid.clone(),
        };
        self.check_shape()?;
        let preimage = signed_receipt_preimage(&SignedReceiptMaterial {
            profile: &self.profile,
            subject: &self.subject,
            envelope_commitment: &self.envelope_commitment,
            key_id: &self.key_id,
            algorithm: &self.algorithm,
            standing: self.standing,
            observed_at: self.observed_at,
            receipt_hash: &self.receipt_hash,
            signer_kid: &self.signer_kid,
            signer_public_key: &self.signer_public_key,
        })?;
        if self.signer_public_key.len() != MLDSA87_PK_LEN {
            return Err(bad());
        }
        let derived = derive_signer_kid(&self.signer_public_key);
        let kid_ok: bool = derived.as_bytes().ct_eq(self.signer_kid.as_bytes()).into();
        if !kid_ok {
            return Err(bad());
        }
        mldsa87_verify(
            &self.signer_public_key,
            &preimage,
            RECEIPT_SIGN_CTX,
            &self.signature,
        )
        .map_err(|_| bad())
    }
}

/// 512-bit signer key id: lowercase hex of the core key-id construction over
/// the ML-DSA-87 public key.
fn derive_signer_kid(public_key: &[u8]) -> String {
    hex_lower(&core_key_id(AlgId::MlDsa87, public_key))
}

/// SHA-512 over the JCS canonical form of the receipt material, lowercase hex.
fn receipt_material_hash(material: &ReceiptMaterial<'_>) -> Result<String, StandingReceiptError> {
    let value = serde_json::to_value(material)
        .map_err(|err| StandingReceiptError::Serialization(err.to_string()))?;
    let canonical =
        jcs(&value).map_err(|err| StandingReceiptError::Serialization(err.to_string()))?;
    Ok(hex_lower(&sha512(canonical.as_bytes())))
}

/// The signature pre-image: every receipt field except `signature` itself, in
/// JCS canonical form. The signer fields are INSIDE the pre-image.
#[derive(serde::Serialize)]
struct SignedReceiptMaterial<'a> {
    profile: &'a str,
    subject: &'a str,
    envelope_commitment: &'a str,
    key_id: &'a str,
    algorithm: &'a str,
    standing: CryptographicStanding,
    observed_at: u64,
    receipt_hash: &'a str,
    signer_kid: &'a str,
    signer_public_key: &'a [u8],
}

/// JCS canonical bytes of the signature pre-image.
fn signed_receipt_preimage(
    material: &SignedReceiptMaterial<'_>,
) -> Result<Vec<u8>, StandingReceiptError> {
    let value = serde_json::to_value(material)
        .map_err(|err| StandingReceiptError::Serialization(err.to_string()))?;
    let canonical =
        jcs(&value).map_err(|err| StandingReceiptError::Serialization(err.to_string()))?;
    Ok(canonical.into_bytes())
}

/// Exactly 128 lowercase hex characters (a 64-byte digest).
fn is_lower_hex_128(s: &str) -> bool {
    s.len() == 128 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Lowercase-hex rendering of a byte slice (typed-refusal evidence).
fn hex_lower(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

impl<'de> serde::Deserialize<'de> for CryptoStandingReceipt {
    /// The wire law, in order: (1) STRUCTURAL INTEGRITY: every field required,
    /// unknown fields refused, canonical receipt hash reproduces
    /// ([`StandingReceiptError::ReceiptHashMismatch`]); (2) AUTHENTICITY: the
    /// carried key derives `signer_kid` and its ML-DSA-87 signature verifies
    /// over the canonical pre-image ([`StandingReceiptError::BadSignature`]).
    ///
    /// Boundary: this proves INTERNAL consistency under the carried key;
    /// attributing the signer kid to a TRUSTED identity is the registry layer's
    /// job.
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        use serde::de::Error;

        #[derive(serde::Deserialize)]
        #[serde(deny_unknown_fields)]
        struct RawReceipt {
            profile: String,
            subject: String,
            envelope_commitment: String,
            key_id: String,
            algorithm: String,
            standing: CryptographicStanding,
            observed_at: u64,
            receipt_hash: String,
            signer_kid: String,
            signer_public_key: Vec<u8>,
            signature: Vec<u8>,
        }

        let raw = RawReceipt::deserialize(deserializer)?;
        let material = ReceiptMaterial {
            profile: &raw.profile,
            subject: &raw.subject,
            envelope_commitment: &raw.envelope_commitment,
            key_id: &raw.key_id,
            algorithm: &raw.algorithm,
            standing: raw.standing,
            observed_at: raw.observed_at,
        };
        let recomputed = receipt_material_hash(&material).map_err(D::Error::custom)?;
        let hash_ok: bool = recomputed
            .as_bytes()
            .ct_eq(raw.receipt_hash.as_bytes())
            .into();
        if !hash_ok {
            return Err(D::Error::custom(
                StandingReceiptError::ReceiptHashMismatch {
                    claimed: raw.receipt_hash,
                    recomputed,
                },
            ));
        }
        let candidate = CryptoStandingReceipt {
            profile: raw.profile,
            subject: raw.subject,
            envelope_commitment: raw.envelope_commitment,
            key_id: raw.key_id,
            algorithm: raw.algorithm,
            standing: raw.standing,
            observed_at: raw.observed_at,
            receipt_hash: raw.receipt_hash,
            signer_kid: raw.signer_kid,
            signer_public_key: raw.signer_public_key,
            signature: raw.signature,
            _seal: (),
        };
        candidate.verify_signature().map_err(D::Error::custom)?;
        Ok(candidate)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto_trust_keys::{fingerprint_public_key, CustodianIdentity, KeyOrigin};
    use affidavit_core::pqc::mldsa87_keygen;

    /// The verifier clock used across the court.
    const NOW: u64 = 1_700_000_500;

    /// A real ML-DSA-87 fixture: secret, public key bytes, registry record.
    struct Fixture {
        sk: MlDsa87Secret,
        pk: Vec<u8>,
        record: KeyRecord,
    }

    fn fixture(tag: u8) -> Fixture {
        let mut seed = [0x5Cu8; 32];
        seed[0] = tag;
        let (sk, pk) = mldsa87_keygen(&seed);
        let public = PublicKeyMaterial::MlDsa87(pk.to_vec());
        let fingerprint = fingerprint_public_key(AlgorithmId::MlDsa87, &public);
        let record = KeyRecord {
            id: KeyId::from_fingerprint(&fingerprint),
            algorithm: AlgorithmId::MlDsa87,
            fingerprint,
            custodian: CustodianIdentity {
                subject: "subject-a".to_string(),
                device: None,
                org: None,
            },
            origin: KeyOrigin::Generated,
            public_key: public,
            created_epoch: NOW - 1_000,
        };
        Fixture {
            sk,
            pk: pk.to_vec(),
            record,
        }
    }

    /// A fresh, in-window envelope naming `kid`.
    fn envelope(kid: &KeyId, nonce: [u8; 16], revocation_epoch: u64) -> SignatureEnvelope {
        SignatureEnvelope {
            version: crate::crypto_trust_envelope::ENVELOPE_VERSION.to_string(),
            algorithm: AlgorithmId::MlDsa87,
            key_id: kid.clone(),
            profile: CryptoProfile::Pqc,
            policy_epoch: 1,
            revocation_epoch,
            generation: 1,
            nonce,
            not_before: NOW - 1_000,
            expires_at: NOW + 1_000,
            subject_digest: crate::crypto_trust_canonical::digest(
                DOMAIN_TAG,
                &[b"subject-a".as_slice()],
            )
            .to_vec(),
            audience: "affidavit.cli".to_string(),
        }
    }

    fn subject_hex(subject: &str) -> String {
        hex_lower(&crate::crypto_trust_canonical::digest(
            DOMAIN_TAG,
            &[subject.as_bytes()],
        ))
    }

    fn sign_env(fx: &Fixture, env: &SignatureEnvelope) -> Vec<u8> {
        let input = env.signing_input_checked().expect("canonical pre-image");
        mldsa87_sign(&fx.sk, &input, ENVELOPE_SIGN_CTX, SignMode::Deterministic)
            .expect("fixture signature")
    }

    fn engine_with(record: &KeyRecord) -> VerificationEngine {
        let mut registry = InMemoryKeyRegistry::new();
        registry.register(record.clone()).expect("register");
        VerificationEngine::new(
            registry,
            RevocationList::default(),
            NonceJournal::default(),
            TrustPolicy::from_graph_defaults().with_now(NOW),
        )
    }

    fn mint(fx: &Fixture, engine: &VerificationEngine, nonce: u8) -> CryptoStandingReceipt {
        let env = envelope(&fx.record.id, [nonce; 16], 0);
        let sig = sign_env(fx, &env);
        engine
            .certify_signed(&env, &sig, "subject-a", &fx.sk, &fx.pk)
            .expect("mint")
    }

    // -- teeth ------------------------------------------------------------------

    #[test]
    fn valid_signature_verifies_and_certify_mints_a_sealed_receipt() {
        let fx = fixture(1);
        let env = envelope(&fx.record.id, [1u8; 16], 0);
        let signature = sign_env(&fx, &env);

        let verdict = engine_with(&fx.record)
            .verify_envelope(&env, &signature)
            .expect("fresh signature must verify");
        assert_eq!(verdict.standing, CryptographicStanding::Valid);
        assert_eq!(
            verdict.subject_digest.as_slice(),
            env.subject_digest.as_slice()
        );
        assert_eq!(verdict.key_id, Some(fx.record.id.clone()));

        let engine = engine_with(&fx.record);
        let receipt = engine
            .certify_signed(&env, &signature, "subject-a", &fx.sk, &fx.pk)
            .expect("VALID verdict must mint a receipt");
        assert_eq!(receipt.profile, CRYPTO_STANDING_PROFILE);
        assert_eq!(receipt.standing, CryptographicStanding::Valid);
        assert_eq!(receipt.key_id, fx.record.id.to_string());
        assert_eq!(receipt.algorithm, "ML-DSA-87");
        assert_eq!(receipt.observed_at, NOW);
        assert_eq!(receipt.signer_public_key, fx.pk);
        assert_eq!(
            receipt.signer_kid.len(),
            128,
            "512-bit kid as lowercase hex"
        );
        assert_eq!(receipt.receipt_hash.len(), 128, "SHA-512 hex");
        assert_eq!(receipt.envelope_commitment.len(), 128, "SHA-512 hex");
        receipt.verify().expect("minted receipt must re-verify");

        match engine.certify_signed(&env, &signature, "subject-a", &fx.sk, &fx.pk) {
            Err(VerifyRefusal::ReplayRejected(_)) => {}
            other => panic!("second certify must replay-refuse, got {other:?}"),
        }
    }

    #[test]
    fn certification_is_deterministic_across_engines() {
        let fx = fixture(9);
        let a = mint(&fx, &engine_with(&fx.record), 9);
        let b = mint(&fx, &engine_with(&fx.record), 9);
        assert_eq!(a.receipt_hash, b.receipt_hash);
        assert_eq!(a, b);
    }

    #[test]
    fn certify_refuses_a_mismatched_signing_key() {
        let fx = fixture(2);
        let rogue = fixture(3);
        let engine = engine_with(&fx.record);
        let env = envelope(&fx.record.id, [2u8; 16], 0);
        let sig = sign_env(&fx, &env);
        // rogue secret with the legitimate public key: self-verify must refuse.
        match engine.certify_signed(&env, &sig, "subject-a", &rogue.sk, &fx.pk) {
            Err(VerifyRefusal::Provider(_)) => {}
            other => panic!("expected Provider refusal, got {other:?}"),
        }
        // The refusal happened BEFORE the envelope consumed its nonce, so the
        // genuine presentation is still admissible.
        assert_eq!(
            engine.nonce_seen_at(&fx.record.id.to_string(), &env.nonce),
            None
        );
        engine
            .certify_signed(&env, &sig, "subject-a", &fx.sk, &fx.pk)
            .expect("genuine pair still certifies after the refused attempt");
    }

    #[test]
    fn captured_envelope_cannot_replay_after_the_nonce_window_lapses() {
        let fx = fixture(40);
        let mut engine = engine_with(&fx.record);
        // Validity (2000s) far outlives the 300s nonce window.
        let env = envelope(&fx.record.id, [41u8; 16], 0);
        let signature = sign_env(&fx, &env);
        let first = engine.verify_envelope(&env, &signature).expect("fresh");
        assert_eq!(first.standing, CryptographicStanding::Valid);

        engine.policy.now = NOW + NONCE_WINDOW_SECONDS + 1;
        assert!(env.window_live(engine.policy.now).is_ok());
        match engine.verify_envelope(&env, &signature) {
            Err(VerifyRefusal::ReplayRejected(_)) => {}
            other => panic!("expected ReplayRejected past the window, got {other:?}"),
        }
        assert_eq!(engine.prune_nonces(), 0, "entry is retained until expiry");

        // Once the envelope itself has expired the window refusal takes over
        // and the journal entry becomes evictable.
        engine.policy.now = env.expires_at + 1;
        match engine.verify_envelope(&env, &signature) {
            Err(VerifyRefusal::Expired(at)) => assert_eq!(at, env.expires_at),
            other => panic!("expected Expired, got {other:?}"),
        }
        assert_eq!(engine.prune_nonces(), 1);
    }

    #[test]
    fn non_sha512_subject_digest_refuses_as_malformed() {
        let fx = fixture(42);
        let engine = engine_with(&fx.record);
        let mut env = envelope(&fx.record.id, [43u8; 16], 0);
        env.subject_digest.truncate(32);
        let signature = sign_env(&fx, &env);
        match engine.verify_envelope(&env, &signature) {
            Err(VerifyRefusal::MalformedEnvelope(msg)) => assert!(msg.contains("32"), "{msg}"),
            other => panic!("expected MalformedEnvelope, got {other:?}"),
        }
    }

    #[test]
    fn self_signed_receipt_with_foreign_shape_refuses_to_load() {
        let fx = fixture(44);
        let receipt = mint(&fx, &engine_with(&fx.record), 45);
        let mut forgery = receipt.clone();
        forgery.profile = "x".to_string();
        forgery.algorithm = "ES256+ML-DSA-87".to_string();
        forgery.key_id = "victim".to_string();
        forgery.receipt_hash = receipt_material_hash(&ReceiptMaterial {
            profile: &forgery.profile,
            subject: &forgery.subject,
            envelope_commitment: &forgery.envelope_commitment,
            key_id: &forgery.key_id,
            algorithm: &forgery.algorithm,
            standing: forgery.standing,
            observed_at: forgery.observed_at,
        })
        .expect("hash");
        let preimage = signed_receipt_preimage(&SignedReceiptMaterial {
            profile: &forgery.profile,
            subject: &forgery.subject,
            envelope_commitment: &forgery.envelope_commitment,
            key_id: &forgery.key_id,
            algorithm: &forgery.algorithm,
            standing: forgery.standing,
            observed_at: forgery.observed_at,
            receipt_hash: &forgery.receipt_hash,
            signer_kid: &forgery.signer_kid,
            signer_public_key: &forgery.signer_public_key,
        })
        .expect("preimage");
        forgery.signature =
            mldsa87_sign(&fx.sk, &preimage, RECEIPT_SIGN_CTX, SignMode::Deterministic)
                .expect("self-signature");

        // Hash and signature layers are internally consistent...
        let json = serde_json::to_string(&forgery).expect("serialize");
        // ...yet the shape law refuses it.
        let err = serde_json::from_str::<CryptoStandingReceipt>(&json)
            .expect_err("foreign-shape receipt must not load");
        assert!(err.to_string().starts_with("malformed receipt: "), "{err}");
        assert!(matches!(
            forgery.verify(),
            Err(StandingReceiptError::Malformed(_))
        ));
        // The honest receipt still loads.
        receipt.verify().expect("honest receipt re-audits");
    }

    // -- refusals by exact variant -----------------------------------------------

    #[test]
    fn unknown_key_refuses_by_name() {
        let fx = fixture(2);
        let other = fixture(3);
        let mut registry = InMemoryKeyRegistry::new();
        registry.register(other.record).expect("register other");
        let engine = VerificationEngine::new(
            registry,
            RevocationList::default(),
            NonceJournal::default(),
            TrustPolicy::from_graph_defaults().with_now(NOW),
        );
        let env = envelope(&fx.record.id, [2u8; 16], 0);
        match engine.verify_envelope(&env, &[0u8; 8]) {
            Err(VerifyRefusal::UnknownKey(kid)) => assert_eq!(kid, fx.record.id.to_string()),
            other => panic!("expected UnknownKey, got {other:?}"),
        }
    }

    #[test]
    fn revoked_key_refuses_even_when_the_epoch_is_current() {
        let fx = fixture(5);
        let kid = fx.record.id.to_string();
        let mut engine = engine_with(&fx.record);
        engine.revoke_key(&kid, NOW, "compromised".to_string());
        let env = envelope(
            &fx.record.id,
            [6u8; 16],
            engine.revocations().current_epoch(),
        );
        let signature = sign_env(&fx, &env);
        match engine.verify_envelope(&env, &signature) {
            Err(VerifyRefusal::KeyRevoked(refused)) => assert_eq!(refused, kid),
            other => panic!("expected KeyRevoked, got {other:?}"),
        }
    }

    #[test]
    fn stale_revocation_epoch_refuses_past_grace() {
        let fx = fixture(6);
        let kid = fx.record.id.to_string();
        let mut engine = engine_with(&fx.record);
        engine.revoke_key(
            &kid,
            NOW - MAX_REVOCATION_STALENESS_SECONDS - 1,
            "compromised".to_string(),
        );
        let env = envelope(&fx.record.id, [7u8; 16], 0);
        let signature = sign_env(&fx, &env);
        match engine.verify_envelope(&env, &signature) {
            Err(VerifyRefusal::StaleRevocationEpoch(detail)) => {
                assert!(detail.contains(&kid));
                assert!(detail.contains("compromised"));
            }
            other => panic!("expected StaleRevocationEpoch, got {other:?}"),
        }
    }

    #[test]
    fn revocation_at_the_grace_boundary_still_refuses_flat() {
        let fx = fixture(16);
        let kid = fx.record.id.to_string();
        let mut engine = engine_with(&fx.record);
        engine.revoke_key(
            &kid,
            NOW - MAX_REVOCATION_STALENESS_SECONDS,
            "compromised".to_string(),
        );
        let env = envelope(&fx.record.id, [17u8; 16], 0);
        let signature = sign_env(&fx, &env);
        match engine.verify_envelope(&env, &signature) {
            Err(VerifyRefusal::KeyRevoked(refused)) => assert_eq!(refused, kid),
            other => panic!("expected KeyRevoked, got {other:?}"),
        }
    }

    #[test]
    fn expired_envelope_refuses() {
        let fx = fixture(7);
        let engine = engine_with(&fx.record);
        let mut env = envelope(&fx.record.id, [8u8; 16], 0);
        env.expires_at = NOW - 1;
        let signature = sign_env(&fx, &env);
        match engine.verify_envelope(&env, &signature) {
            Err(VerifyRefusal::Expired(at)) => assert_eq!(at, NOW - 1),
            other => panic!("expected Expired, got {other:?}"),
        }
    }

    #[test]
    fn policy_epoch_floor_refuses_old_epochs() {
        let fx = fixture(0x31);
        let mut engine = engine_with(&fx.record);
        engine.policy.min_policy_epoch = 2;
        let env = envelope(&fx.record.id, [0x31; 16], 0); // policy_epoch 1
        let signature = sign_env(&fx, &env);
        match engine.verify_envelope(&env, &signature) {
            Err(VerifyRefusal::PolicyEpochBelowFloor { got: 1, floor: 2 }) => {}
            other => panic!("expected PolicyEpochBelowFloor, got {other:?}"),
        }
        // At the floor the same envelope verifies.
        engine.policy.min_policy_epoch = 1;
        assert_eq!(
            engine
                .verify_envelope(&env, &signature)
                .expect("at floor")
                .standing,
            CryptographicStanding::Valid
        );
    }

    #[test]
    fn validity_span_bound_refuses_long_lived_envelopes() {
        let fx = fixture(0x32);
        let mut engine = engine_with(&fx.record);
        let env = envelope(&fx.record.id, [0x32; 16], 0); // span 2000
        let signature = sign_env(&fx, &env);
        engine.policy.max_validity_seconds = 1_999;
        match engine.verify_envelope(&env, &signature) {
            Err(VerifyRefusal::ValidityTooLong {
                span: 2_000,
                max: 1_999,
            }) => {}
            other => panic!("expected ValidityTooLong, got {other:?}"),
        }
        // A refusal never touches replay state: the same bytes verify once the
        // bound admits them.
        assert!(engine
            .nonce_seen_at(&fx.record.id.to_string(), &[0x32; 16])
            .is_none());
        engine.policy.max_validity_seconds = 2_000;
        assert_eq!(
            engine
                .verify_envelope(&env, &signature)
                .expect("at bound")
                .standing,
            CryptographicStanding::Valid
        );
    }

    #[test]
    fn not_yet_valid_envelope_refuses() {
        let fx = fixture(8);
        let engine = engine_with(&fx.record);
        let mut env = envelope(&fx.record.id, [10u8; 16], 0);
        env.not_before = NOW + 1;
        let signature = sign_env(&fx, &env);
        match engine.verify_envelope(&env, &signature) {
            Err(VerifyRefusal::NotYetValid(nb)) => assert_eq!(nb, NOW + 1),
            other => panic!("expected NotYetValid, got {other:?}"),
        }
    }

    #[test]
    fn nonce_replay_refuses_the_second_presentation() {
        let fx = fixture(10);
        let engine = engine_with(&fx.record);
        let env = envelope(&fx.record.id, [11u8; 16], 0);
        let signature = sign_env(&fx, &env);
        let first = engine.verify_envelope(&env, &signature).expect("fresh");
        assert_eq!(first.standing, CryptographicStanding::Valid);
        match engine.verify_envelope(&env, &signature) {
            Err(VerifyRefusal::ReplayRejected(detail)) => {
                assert!(detail.contains(&fx.record.id.to_string()));
            }
            other => panic!("expected ReplayRejected, got {other:?}"),
        }
        assert_eq!(
            engine.nonce_seen_at(&fx.record.id.to_string(), &env.nonce),
            Some(NOW)
        );
    }

    #[test]
    fn flipped_byte_replay_cannot_lock_out_the_genuine_holder() {
        let fx = fixture(25);
        let engine = engine_with(&fx.record);
        let env = envelope(&fx.record.id, [23u8; 16], 0);
        let genuine = sign_env(&fx, &env);
        let mut forged = genuine.clone();
        if let Some(first) = forged.first_mut() {
            *first ^= 0x01; // c-tilde flip: well-formed, decides false
        }
        let verdict = engine.verify_envelope(&env, &forged).expect("decided");
        assert_eq!(verdict.standing, CryptographicStanding::Invalid);
        assert_eq!(
            engine.nonce_seen_at(&fx.record.id.to_string(), &env.nonce),
            None,
            "a decided INVALID must not journal the nonce"
        );
        let verdict = engine.verify_envelope(&env, &genuine).expect("genuine");
        assert_eq!(verdict.standing, CryptographicStanding::Valid);
        match engine.verify_envelope(&env, &genuine) {
            Err(VerifyRefusal::ReplayRejected(_)) => {}
            other => panic!("expected ReplayRejected for the repeat, got {other:?}"),
        }
    }

    #[test]
    fn algorithm_outside_allowed_set_refuses() {
        let fx = fixture(11);
        let mut policy = TrustPolicy::from_graph_defaults().with_now(NOW);
        policy.allowed = std::collections::BTreeSet::new();
        let mut registry = InMemoryKeyRegistry::new();
        registry.register(fx.record.clone()).expect("register");
        let engine = VerificationEngine::new(
            registry,
            RevocationList::default(),
            NonceJournal::default(),
            policy,
        );
        let env = envelope(&fx.record.id, [12u8; 16], 0);
        let signature = sign_env(&fx, &env);
        match engine.verify_envelope(&env, &signature) {
            Err(VerifyRefusal::ProfileRefused(AlgorithmId::MlDsa87)) => {}
            other => panic!("expected ProfileRefused(MlDsa87), got {other:?}"),
        }
    }

    #[test]
    fn foreign_audience_refuses_even_under_a_lawful_key() {
        let fx = fixture(22);
        let engine = engine_with(&fx.record);
        let mut env = envelope(&fx.record.id, [23u8; 16], 0);
        env.audience = "other-subsystem".to_string();
        let signature = sign_env(&fx, &env);
        match engine.verify_envelope(&env, &signature) {
            Err(VerifyRefusal::AudienceRefused(aud)) => assert_eq!(aud, "other-subsystem"),
            other => panic!("expected AudienceRefused, got {other:?}"),
        }
    }

    #[test]
    fn allowlisted_audience_reaches_adjudication() {
        for audience in ["affidavit.cli", "affidavit-notary-local", "affidavit.seal"] {
            let fx = fixture(23);
            let engine = engine_with(&fx.record);
            let mut env = envelope(&fx.record.id, [24u8; 16], 0);
            env.audience = audience.to_string();
            let signature = sign_env(&fx, &env);
            let verdict = engine
                .verify_envelope(&env, &signature)
                .expect("allowlisted audience must be adjudicated");
            assert_eq!(verdict.standing, CryptographicStanding::Valid);
        }
    }

    #[test]
    fn empty_allowlist_refuses_every_audience() {
        let fx = fixture(24);
        let mut policy = TrustPolicy::from_graph_defaults().with_now(NOW);
        policy.allowed_audiences.clear();
        let mut registry = InMemoryKeyRegistry::new();
        registry.register(fx.record.clone()).expect("register");
        let engine = VerificationEngine::new(
            registry,
            RevocationList::default(),
            NonceJournal::default(),
            policy,
        );
        for audience in ["affidavit.cli", "affidavit-notary-local", "affidavit.seal"] {
            let mut env = envelope(&fx.record.id, [25u8; 16], 0);
            env.audience = audience.to_string();
            let signature = sign_env(&fx, &env);
            match engine.verify_envelope(&env, &signature) {
                Err(VerifyRefusal::AudienceRefused(aud)) => assert_eq!(aud, audience),
                other => panic!("empty allowlist must refuse {audience}, got {other:?}"),
            }
        }
    }

    #[test]
    fn malformed_envelope_refuses_inside_the_law() {
        let fx = fixture(13);
        let engine = engine_with(&fx.record);
        let mut env = envelope(&fx.record.id, [14u8; 16], 0);
        env.policy_epoch = 9_007_199_254_740_993;
        match engine.verify_envelope(&env, b"irrelevant") {
            Err(VerifyRefusal::MalformedEnvelope(_)) => {}
            other => panic!("expected MalformedEnvelope, got {other:?}"),
        }
    }

    // -- decided negatives are verdicts, not refusals -----------------------------

    #[test]
    fn tampered_signature_is_a_decided_invalid_verdict() {
        let fx = fixture(15);
        let engine = engine_with(&fx.record);
        let env = envelope(&fx.record.id, [18u8; 16], 0);
        let mut signature = sign_env(&fx, &env);
        if let Some(first) = signature.first_mut() {
            *first ^= 0x01;
        }
        let verdict = engine.verify_envelope(&env, &signature).expect("decided");
        assert_eq!(verdict.standing, CryptographicStanding::Invalid);
        assert_eq!(verdict.key_id, Some(fx.record.id.clone()));
        assert_eq!(
            engine.nonce_seen_at(&fx.record.id.to_string(), &env.nonce),
            None
        );
    }

    #[test]
    fn wrong_length_signature_refuses_as_provider_error() {
        let fx = fixture(27);
        let engine = engine_with(&fx.record);
        let env = envelope(&fx.record.id, [28u8; 16], 0);
        match engine.verify_envelope(&env, &[0u8; 64]) {
            Err(VerifyRefusal::Provider(_)) => {}
            other => panic!("expected Provider, got {other:?}"),
        }
    }

    #[test]
    fn certify_refuses_a_decided_negative() {
        let fx = fixture(17);
        let engine = engine_with(&fx.record);
        let env = envelope(&fx.record.id, [19u8; 16], 0);
        let mut signature = sign_env(&fx, &env);
        if let Some(first) = signature.first_mut() {
            *first ^= 0x01;
        }
        match engine.certify_signed(&env, &signature, "subject-a", &fx.sk, &fx.pk) {
            Err(VerifyRefusal::InvalidSignature(kid)) => assert_eq!(kid, fx.record.id.to_string()),
            other => panic!("expected InvalidSignature, got {other:?}"),
        }
    }

    // -- the receipt seal law ------------------------------------------------------

    #[test]
    fn tampered_standing_refuses_to_deserialize() {
        let fx = fixture(18);
        let receipt = mint(&fx, &engine_with(&fx.record), 20);
        let mut json = serde_json::to_value(&receipt).expect("serialize");
        json["standing"] = serde_json::Value::String("INVALID".to_string());
        let err = serde_json::from_value::<CryptoStandingReceipt>(json)
            .expect_err("a flipped standing must not load");
        assert!(
            err.to_string()
                .starts_with("receipt hash mismatch: claimed "),
            "{err}"
        );
    }

    #[test]
    fn in_memory_tamper_is_caught_by_variant() {
        let fx = fixture(19);
        let mut receipt = mint(&fx, &engine_with(&fx.record), 21);
        let honest_hash = receipt.receipt_hash.clone();
        receipt.subject = "tampered-subject".to_string();
        match receipt.verify() {
            Err(StandingReceiptError::ReceiptHashMismatch {
                claimed,
                recomputed,
            }) => {
                assert_eq!(claimed, honest_hash);
                assert_ne!(recomputed, honest_hash);
            }
            other => panic!("expected ReceiptHashMismatch, got {other:?}"),
        }
    }

    #[test]
    fn certify_refuses_a_subject_swap_before_adjudication() {
        let fx = fixture(26);
        let engine = engine_with(&fx.record);
        let env = envelope(&fx.record.id, [27u8; 16], 0);
        let signature = sign_env(&fx, &env);
        match engine.certify_signed(&env, &signature, "subject-b", &fx.sk, &fx.pk) {
            Err(VerifyRefusal::SubjectMismatch(detail)) => {
                assert!(detail.contains(&subject_hex("subject-b")), "{detail}");
                assert!(detail.contains(&hex_lower(&env.subject_digest)), "{detail}");
            }
            other => panic!("expected SubjectMismatch, got {other:?}"),
        }
        assert_eq!(
            engine.nonce_seen_at(&fx.record.id.to_string(), &env.nonce),
            None
        );
    }

    #[test]
    fn forged_receipt_with_recomputed_hash_refuses_by_bad_signature() {
        let fx = fixture(28);
        let receipt = mint(&fx, &engine_with(&fx.record), 29);
        let mut forgery = receipt.clone();
        forgery.standing = CryptographicStanding::Invalid;
        forgery.receipt_hash = receipt_material_hash(&ReceiptMaterial {
            profile: &forgery.profile,
            subject: &forgery.subject,
            envelope_commitment: &forgery.envelope_commitment,
            key_id: &forgery.key_id,
            algorithm: &forgery.algorithm,
            standing: forgery.standing,
            observed_at: forgery.observed_at,
        })
        .expect("an attacker can recompute unkeyed hashes");

        let json = serde_json::to_string(&forgery).expect("serialize");
        let err = serde_json::from_str::<CryptoStandingReceipt>(&json)
            .expect_err("a recomputed-hash forgery must not load");
        assert!(
            err.to_string()
                .starts_with("receipt signature invalid for signer "),
            "{err}"
        );
        match forgery.verify() {
            Err(StandingReceiptError::BadSignature { signer_kid }) => {
                assert_eq!(signer_kid, receipt.signer_kid);
            }
            other => panic!("expected BadSignature, got {other:?}"),
        }
    }

    #[test]
    fn tampered_signature_bytes_refuse_by_bad_signature() {
        let fx = fixture(30);
        let receipt = mint(&fx, &engine_with(&fx.record), 31);
        let mut json = serde_json::to_value(&receipt).expect("serialize");
        let first = json["signature"][0].as_u64().expect("signature byte");
        json["signature"][0] = serde_json::Value::from(first ^ 0x01);
        match serde_json::from_value::<CryptoStandingReceipt>(json) {
            Err(err) => assert!(
                err.to_string()
                    .starts_with("receipt signature invalid for signer "),
                "{err}"
            ),
            Ok(_) => panic!("a tampered signature must not load"),
        }
    }

    #[test]
    fn signer_key_substitution_refuses_by_bad_signature() {
        let fx = fixture(32);
        let rogue = fixture(34);
        let receipt = mint(&fx, &engine_with(&fx.record), 33);
        let mut forgery = receipt.clone();
        forgery.signer_public_key = rogue.pk.clone();
        forgery.signer_kid = derive_signer_kid(&rogue.pk);
        assert_eq!(forgery.receipt_hash, receipt.receipt_hash);
        match forgery.verify() {
            Err(StandingReceiptError::BadSignature { signer_kid }) => {
                assert_eq!(signer_kid, forgery.signer_kid);
            }
            other => panic!("expected BadSignature, got {other:?}"),
        }
    }

    #[test]
    fn receipt_without_signature_fields_refuses_to_load() {
        let fx = fixture(35);
        let receipt = mint(&fx, &engine_with(&fx.record), 36);
        let mut json = serde_json::to_value(&receipt)
            .expect("serialize")
            .as_object_mut()
            .expect("object")
            .clone();
        json.remove("signature");
        let err = serde_json::from_value::<CryptoStandingReceipt>(serde_json::Value::Object(json))
            .expect_err("a signature-less receipt must not load");
        assert!(err.to_string().contains("signature"), "{err}");
    }

    #[test]
    fn receipt_with_unknown_field_refuses_to_load() {
        let fx = fixture(37);
        let receipt = mint(&fx, &engine_with(&fx.record), 38);
        let mut json = serde_json::to_value(&receipt).expect("serialize");
        json["extra"] = serde_json::Value::Bool(true);
        assert!(serde_json::from_value::<CryptoStandingReceipt>(json).is_err());
    }

    #[test]
    fn receipt_round_trips_byte_identically() {
        let fx = fixture(20);
        let receipt = mint(&fx, &engine_with(&fx.record), 22);
        let json = serde_json::to_string(&receipt).expect("serialize");
        let back: CryptoStandingReceipt =
            serde_json::from_str(&json).expect("honest receipt loads");
        assert_eq!(back, receipt);
        assert_eq!(serde_json::to_string(&back).expect("re-serialize"), json);
        back.verify().expect("loaded receipt re-audits");
        assert_eq!(back.standing, CryptographicStanding::Valid);
        assert_eq!(back.envelope_commitment.len(), 128);
    }

    // -- graph-projection teeth ----------------------------------------------------

    #[test]
    fn consts_render_pack_ontology() {
        assert_eq!(DOMAIN_TAG, "affidavit.crypto-trust-plane.v1");
        assert_eq!(MIN_PROFILE, "PQC");
        assert_eq!(DEFAULT_PROFILE, "PQC");
        assert_eq!(MAX_REVOCATION_STALENESS_SECONDS, 300);
        assert_eq!(ENVELOPE_VERSION, "CTP-ENVELOPE-v1");
        assert_eq!(
            MAX_REVOCATION_STALENESS_SECONDS,
            crate::crypto_trust_lifecycle::MAX_REVOCATION_STALENESS_SECONDS
        );
        assert_eq!(
            crate::crypto_trust_envelope::ENVELOPE_VERSION,
            ENVELOPE_VERSION
        );
    }

    #[test]
    fn from_graph_defaults_matches_the_graph() {
        let policy = TrustPolicy::from_graph_defaults();
        assert_eq!(policy.min_profile, CryptoProfile::Pqc);
        assert_eq!(policy.max_revocation_staleness_seconds, 300);
        assert_eq!(policy.now, 0);
        assert_eq!(policy.allowed.len(), 1);
        assert!(policy.allowed.contains(&AlgorithmId::MlDsa87));
        assert_eq!(policy.allowed_audiences.len(), 3);
        let timed = TrustPolicy::from_graph_defaults().with_now(NOW);
        assert_eq!(timed.now, NOW);
        assert_eq!(timed.allowed_audiences, policy.allowed_audiences);
    }

    #[test]
    fn standings_are_the_closed_graph_vocabulary_in_order() {
        const EXPECTED: [&str; 8] = [
            "VALID",
            "INVALID",
            "EXPIRED",
            "REVOKED",
            "REPLAY_REJECTED",
            "UNKNOWN_KEY",
            "PROFILE_REFUSED",
            "MALFORMED",
        ];
        let all = CryptographicStanding::all();
        assert_eq!(all.len(), EXPECTED.len());
        for (standing, expected) in all.iter().zip(EXPECTED.iter()) {
            assert_eq!(&standing.as_str(), expected);
        }
    }

    #[test]
    fn standing_serde_round_trips_screaming_snake_for_all_variants() {
        for standing in CryptographicStanding::all() {
            let json = serde_json::to_string(standing).expect("serialize standing");
            assert_eq!(json, format!("\"{}\"", standing.as_str()));
            let back: CryptographicStanding =
                serde_json::from_str(&json).expect("deserialize standing");
            assert_eq!(&back, standing);
        }
    }

    // -- journal hygiene -------------------------------------------------------------

    #[test]
    fn prune_nonces_evicts_expired_entries_and_counts() {
        let fx = fixture(21);
        let kid = fx.record.id.to_string();

        let mut journal = NonceJournal::default();
        journal
            .record(&kid, [1u8; 16], NOW - 400, NONCE_WINDOW_SECONDS)
            .expect("first sight admitted");
        let mut registry = InMemoryKeyRegistry::new();
        registry.register(fx.record.clone()).expect("register");
        let mut engine = VerificationEngine::new(
            registry,
            RevocationList::default(),
            journal,
            TrustPolicy::from_graph_defaults().with_now(NOW),
        );
        assert_eq!(engine.prune_nonces(), 1);
        assert_eq!(engine.nonce_seen_at(&kid, &[1u8; 16]), None);
        assert_eq!(engine.prune_nonces(), 0);

        let mut journal = NonceJournal::default();
        journal
            .record(&kid, [1u8; 16], NOW - 400, NONCE_WINDOW_SECONDS)
            .expect("first sight admitted");
        let mut registry = InMemoryKeyRegistry::new();
        registry.register(fx.record.clone()).expect("register");
        let mut engine = VerificationEngine::new(
            registry,
            RevocationList::default(),
            journal,
            TrustPolicy::from_graph_defaults().with_now(NOW),
        );
        let env = envelope(&fx.record.id, [2u8; 16], 0);
        let signature = sign_env(&fx, &env);
        engine.verify_envelope(&env, &signature).expect("fresh");
        assert_eq!(engine.nonce_seen_at(&kid, &[1u8; 16]), None);
        assert_eq!(engine.nonce_seen_at(&kid, &[2u8; 16]), Some(NOW));
        assert_eq!(engine.prune_nonces(), 0);
    }
}
