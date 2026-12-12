//! Key rotation ceremony and the profile migration law for the affidavit cryptographic trust plane.
// Rendered by ggen sync from affidavit-trust-plane-pack (the pack is authoritative; never edit this file).
//
// Consumed query columns (rotation.rq): migrations, domain_tag.
//
// The migration table below is a GRAPH FACT, not a hardcoded policy: each row
// is one ctp:ProfileMigration individual (from | to | kind).
// [`admission_allowed`] reads only this table — admitting or revoking a
// migration in the ontology changes the ceremony's lawful transitions on the
// next sync. The ceremony gate runs FIRST: an unadmitted profile pair is a
// typed [`RotationError::MigrationRefused`], never a silent success.
//
// Successor-signature law: the NEW key signs the rotation record — the
// successor attests its own takeover. Under strict CNSA 2.0 the successor is
// an ML-DSA-87 (FIPS 204) key; it signs the domain-separated SHA-512 digest of
// the JCS-canonical record-minus-signature under the rotation digest label as
// the FIPS 204 context. The wire form is the raw fixed-length ML-DSA-87
// signature.
//
// House law: refusal-as-value (typed [`RotationError`], never panics); every
// variant witnessed by tests; teeth-before-tamper (the honest round trip is
// proven before each tamper falsifier); no unwrap/expect outside tests.

use crate::crypto_trust_canonical::{digest, jcs};
use crate::crypto_trust_es256::Es256SigningKey;
use crate::crypto_trust_keys::{
    fingerprint_public_key, AlgorithmId, CryptoProfile, KeyId, PublicKeyMaterial,
};
use crate::crypto_trust_pqc::{
    ml_dsa87_from_seed, ml_dsa87_sign, ml_dsa87_verify, ML_DSA_87_SEED_LEN, ML_DSA_87_SIGNATURE_LEN,
};

/// Trust-plane domain tag as bound by rotation.rq (ctp:policy-v1
/// ctp:domainTag). Cross-rule consistency with
/// [`crate::crypto_trust_canonical::DOMAIN_TAG`] is tested; the canonical
/// module remains the single owner of the constant.
pub const ROTATION_DOMAIN_TAG: &str = "affidavit.crypto-trust-plane.v1";

/// Domain-separation label for rotation-record digests: every digest this
/// module computes mixes the trust-plane domain tag AND this label, so a
/// rotation digest can never collide with an envelope, seal, or PQ randomizer
/// digest even over identical bytes. Also the FIPS 204 signing context.
pub const ROTATION_DIGEST_LABEL: &[u8] = b"ctp.rotation.record.v1";

/// The admitted profile migration table, rendered from the graph's
/// ctp:ProfileMigration individuals as (from, to, kind) in the rotation.rq
/// projection order (lexicographic over "from|to|kind"). This table — not a
/// hand-typed list — is the authority [`admission_allowed`] and
/// [`assert_not_downgrade_under`] judge against, so a graph-side migration
/// change breaks the render loudly instead of drifting silently.
///
/// The CLASSICAL -> PQC row is the strict CNSA 2.0 path: the only successor
/// algorithm is ML-DSA-87, so the ES256 -> ML-DSA-87 takeover is direct.
pub const MIGRATIONS: &[(&str, &str, &str)] = &[
    ("CLASSICAL", "HYBRID", "upgrade"),
    ("CLASSICAL", "PQC", "upgrade"),
    ("HYBRID", "CLASSICAL", "downgrade"),
    ("HYBRID", "PQC", "upgrade"),
];

/// The record a rotation ceremony produces: the takeover binding signed BY
/// the successor key. Every field except `successor_signature` is the signed
/// payload — JCS-canonicalized, domain-digested, then covered by the ML-DSA-87
/// successor signature.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct RotationRecord {
    /// Trust-plane id of the retiring key.
    pub old_key_id: String,
    /// Trust-plane id of the successor key (fingerprint of its ML-DSA-87
    /// public key, bound to [`AlgorithmId::MlDsa87`]).
    pub new_key_id: String,
    /// Profile the rotation migrates FROM (rendered profileName form).
    pub from_profile: String,
    /// Profile the rotation migrates TO (rendered profileName form).
    pub to_profile: String,
    /// Epoch seconds at which the takeover was attested.
    pub rotated_at: u64,
    /// Raw ML-DSA-87 signature over the record digest.
    pub successor_signature: Vec<u8>,
}

/// The signed payload of a [`RotationRecord`] (everything but the signature).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct SignedRotationFields {
    old_key_id: String,
    new_key_id: String,
    from_profile: String,
    to_profile: String,
    rotated_at: u64,
}

impl RotationRecord {
    fn signed_fields(&self) -> SignedRotationFields {
        SignedRotationFields {
            old_key_id: self.old_key_id.clone(),
            new_key_id: self.new_key_id.clone(),
            from_profile: self.from_profile.clone(),
            to_profile: self.to_profile.clone(),
            rotated_at: self.rotated_at,
        }
    }
}

/// Typed refusals of the rotation ceremony. Values, never panics.
#[derive(Debug, thiserror::Error)]
pub enum RotationError {
    #[error("migration {0:?} -> {1:?} is not admitted by the profile migration policy")]
    MigrationRefused(CryptoProfile, CryptoProfile),
    #[error("successor signature invalid")]
    SuccessorSignatureInvalid,
    #[error("rotation record tampered")]
    RecordTampered,
    #[error("provider: {0}")]
    Provider(String),
    #[error("serialization: {0}")]
    Serialization(String),
}

/// Domain-separated SHA-512 digest over the JCS-canonical signed fields:
/// `digest(ROTATION_DOMAIN_TAG, [ROTATION_DIGEST_LABEL, jcs(fields)])`.
/// Refusals are typed: a `rotated_at` beyond JCS double precision (> 2^53,
/// the canonical module's certify-don't-coerce law) is
/// [`RotationError::Serialization`], never a silent rounding.
fn rotation_digest(fields: &SignedRotationFields) -> Result<[u8; 64], RotationError> {
    let value =
        serde_json::to_value(fields).map_err(|e| RotationError::Serialization(e.to_string()))?;
    let canonical = jcs(&value).map_err(|e| RotationError::Serialization(e.to_string()))?;
    Ok(digest(
        ROTATION_DOMAIN_TAG,
        &[ROTATION_DIGEST_LABEL, canonical.as_bytes()],
    ))
}

/// The trust-plane key id of an ML-DSA-87 successor public key.
fn successor_key_id(mldsa87_pk: &[u8]) -> String {
    KeyId::from_fingerprint(&fingerprint_public_key(
        AlgorithmId::MlDsa87,
        &PublicKeyMaterial::MlDsa87(mldsa87_pk.to_vec()),
    ))
    .to_string()
}

/// Whether the graph admits migrating `from` -> `to`: true iff a
/// ctp:ProfileMigration row names exactly this pair. Derived from
/// [`MIGRATIONS`] — never hardcoded — so admission is a pure function of the
/// rendered graph facts.
#[must_use]
pub fn admission_allowed(from: CryptoProfile, to: CryptoProfile) -> bool {
    MIGRATIONS.iter().any(|(f, t, _)| {
        f.eq_ignore_ascii_case(from.as_str()) && t.eq_ignore_ascii_case(to.as_str())
    })
}

/// The migration kind the graph records for `from` -> `to`, if the pair is
/// admitted at all.
#[must_use]
fn migration_kind(from: CryptoProfile, to: CryptoProfile) -> Option<&'static str> {
    MIGRATIONS
        .iter()
        .find(|(f, t, _)| {
            f.eq_ignore_ascii_case(from.as_str()) && t.eq_ignore_ascii_case(to.as_str())
        })
        .map(|(_, _, kind)| *kind)
}

/// Admission as a typed result: the single gate every rotation path must pass
/// FIRST. Refusal: [`RotationError::MigrationRefused`] when the graph holds
/// no migration row for the pair.
fn admission_checked(from: CryptoProfile, to: CryptoProfile) -> Result<(), RotationError> {
    if admission_allowed(from, to) {
        Ok(())
    } else {
        Err(RotationError::MigrationRefused(from, to))
    }
}

/// Downgrade policy for [`assert_not_downgrade_under`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MigrationPolicy {
    /// When true (the default), a graph row whose ctp:migrationKind is
    /// "downgrade" is refused even though the graph admits the edge.
    pub strict_upgrades_only: bool,
}

impl Default for MigrationPolicy {
    fn default() -> Self {
        MigrationPolicy {
            strict_upgrades_only: true,
        }
    }
}

/// Downgrade law: refuses `from` -> `to` when the GRAPH marks the migration
/// kind "downgrade" AND the policy's `strict_upgrades_only` flag is set. A
/// pair the graph does not admit at all is not this gate's concern —
/// [`admission_checked`] refuses it first on the rotation path.
pub fn assert_not_downgrade_under(
    from: CryptoProfile,
    to: CryptoProfile,
    policy: &MigrationPolicy,
) -> Result<(), RotationError> {
    if policy.strict_upgrades_only && migration_kind(from, to) == Some("downgrade") {
        Err(RotationError::MigrationRefused(from, to))
    } else {
        Ok(())
    }
}

/// [`assert_not_downgrade_under`] under the default policy
/// (`strict_upgrades_only = true`).
pub fn assert_not_downgrade(from: CryptoProfile, to: CryptoProfile) -> Result<(), RotationError> {
    assert_not_downgrade_under(from, to, &MigrationPolicy::default())
}

/// The rotation ceremony type: admission gate first, then the successor-key
/// signature over the domain-digested record, never the reverse order. The
/// free functions carry the bodies; the type namespaces the ceremony for
/// callers that want the two-step ritual under one name.
pub struct RotationCeremony;

impl RotationCeremony {
    /// CLASSICAL -> PQC rotation ([`rotate_es256_to_mldsa87`]).
    pub fn rotate_es256_to_mldsa87(
        old: &Es256SigningKey,
        successor_seed: &[u8; ML_DSA_87_SEED_LEN],
        at: u64,
    ) -> Result<RotationRecord, RotationError> {
        rotate_es256_to_mldsa87(old, successor_seed, at)
    }

    /// Record verification ([`verify_rotation`]).
    pub fn verify_rotation(
        record: &RotationRecord,
        successor_pk_mldsa87: &[u8],
    ) -> Result<bool, RotationError> {
        verify_rotation(record, successor_pk_mldsa87)
    }
}

/// Rotates a CLASSICAL (ES256) key to a PQC (ML-DSA-87) successor derived
/// from `successor_seed`, at epoch time `at`. Order of judgment:
///
/// 1. Admission FIRST: CLASSICAL -> PQC must be a graph migration row, else
///    [`RotationError::MigrationRefused`] (the table decides, not this
///    function).
/// 2. Successor identity: `new_key_id` is the trust-plane fingerprint of the
///    ML-DSA-87 public key, bound to `AlgorithmId::MlDsa87`.
/// 3. Successor attests takeover: the ML-DSA-87 key signs
///    `digest(ROTATION_DOMAIN_TAG, [ROTATION_DIGEST_LABEL, jcs(fields)])`
///    under [`ROTATION_DIGEST_LABEL`] as the FIPS 204 context.
pub fn rotate_es256_to_mldsa87(
    old: &Es256SigningKey,
    successor_seed: &[u8; ML_DSA_87_SEED_LEN],
    at: u64,
) -> Result<RotationRecord, RotationError> {
    let from = CryptoProfile::Classical;
    let to = CryptoProfile::Pqc;
    admission_checked(from, to)?;

    let successor = ml_dsa87_from_seed(successor_seed);
    let new_key_id = successor_key_id(&successor.public);

    let fields = SignedRotationFields {
        old_key_id: KeyId::from_fingerprint(&old.key_id_fingerprint()).to_string(),
        new_key_id: new_key_id.clone(),
        from_profile: from.as_str().to_ascii_uppercase(),
        to_profile: to.as_str().to_ascii_uppercase(),
        rotated_at: at,
    };
    let record_digest = rotation_digest(&fields)?;
    let signature = ml_dsa87_sign(successor_seed, &record_digest, ROTATION_DIGEST_LABEL)
        .map_err(|e| RotationError::Provider(e.to_string()))?;

    Ok(RotationRecord {
        old_key_id: fields.old_key_id,
        new_key_id,
        from_profile: fields.from_profile,
        to_profile: fields.to_profile,
        rotated_at: fields.rotated_at,
        successor_signature: signature,
    })
}

/// Verifies a rotation record against the successor ML-DSA-87 public key.
/// Order of judgment:
///
/// 1. Identity digest BEFORE the signature check: `new_key_id` must equal the
///    trust-plane fingerprint of the SUPPLIED public key. A mismatch proves
///    the verification key is not this record's successor key —
///    [`RotationError::SuccessorSignatureInvalid`] — before any signature work
///    runs.
/// 2. Shape: the signature must be exactly [`ML_DSA_87_SIGNATURE_LEN`] bytes
///    ([`RotationError::SuccessorSignatureInvalid`] otherwise).
/// 3. Signature check over the recomputed domain digest of the signed fields.
///    With (1) having established the key is the right one, a signature that
///    still fails means the record content no longer matches what the
///    successor signed — [`RotationError::RecordTampered`].
///
/// `Ok(true)` only for a fully verified record; every other outcome is a
/// typed refusal.
pub fn verify_rotation(
    record: &RotationRecord,
    successor_pk_mldsa87: &[u8],
) -> Result<bool, RotationError> {
    // 1. Identity digest check (before any signature work).
    if record.new_key_id != successor_key_id(successor_pk_mldsa87) {
        return Err(RotationError::SuccessorSignatureInvalid);
    }

    // 2. Shape.
    if record.successor_signature.len() != ML_DSA_87_SIGNATURE_LEN {
        return Err(RotationError::SuccessorSignatureInvalid);
    }

    // 3. Signature check over the recomputed digest.
    let record_digest = rotation_digest(&record.signed_fields())?;
    let ok = ml_dsa87_verify(
        successor_pk_mldsa87,
        &record_digest,
        ROTATION_DIGEST_LABEL,
        &record.successor_signature,
    )
    .map_err(|e| RotationError::Provider(e.to_string()))?;
    if ok {
        Ok(true)
    } else {
        Err(RotationError::RecordTampered)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto_trust_canonical::DOMAIN_TAG;

    const OLD_SEED: [u8; 32] = [0x11u8; 32];
    const SUCCESSOR_SEED: [u8; 32] = [0xA5u8; 32];
    const OTHER_SEED: [u8; 32] = [0x3Cu8; 32];
    const AT: u64 = 1_700_000_000;

    fn old_key() -> Es256SigningKey {
        Es256SigningKey::from_seed(&OLD_SEED).expect("valid p256 scalar")
    }

    fn successor_pk() -> Vec<u8> {
        ml_dsa87_from_seed(&SUCCESSOR_SEED).public.clone()
    }

    fn rotated_record() -> RotationRecord {
        rotate_es256_to_mldsa87(&old_key(), &SUCCESSOR_SEED, AT).expect("admitted rotation")
    }

    /// Parses a rendered profileName ("CLASSICAL" | "HYBRID" | "PQC") into
    /// its enum identity; `None` for a name outside the closed lattice.
    #[must_use]
    fn profile_from_name(name: &str) -> Option<CryptoProfile> {
        if name.eq_ignore_ascii_case(CryptoProfile::Classical.as_str()) {
            Some(CryptoProfile::Classical)
        } else if name.eq_ignore_ascii_case(CryptoProfile::Hybrid.as_str()) {
            Some(CryptoProfile::Hybrid)
        } else if name.eq_ignore_ascii_case(CryptoProfile::Pqc.as_str()) {
            Some(CryptoProfile::Pqc)
        } else {
            None
        }
    }

    #[test]
    fn migrations_table_renders_the_graph_facts() {
        assert_eq!(
            MIGRATIONS,
            &[
                ("CLASSICAL", "HYBRID", "upgrade"),
                ("CLASSICAL", "PQC", "upgrade"),
                ("HYBRID", "CLASSICAL", "downgrade"),
                ("HYBRID", "PQC", "upgrade"),
            ]
        );
        assert_eq!(ROTATION_DOMAIN_TAG, DOMAIN_TAG);
    }

    #[test]
    fn admission_is_a_pure_function_of_the_table() {
        let profiles = [
            CryptoProfile::Classical,
            CryptoProfile::Hybrid,
            CryptoProfile::Pqc,
        ];
        for &from in &profiles {
            for &to in &profiles {
                let in_table = MIGRATIONS.iter().any(|(f, t, _)| {
                    profile_from_name(f) == Some(from) && profile_from_name(t) == Some(to)
                });
                assert_eq!(
                    admission_allowed(from, to),
                    in_table,
                    "admission must follow the table for {from:?} -> {to:?}"
                );
            }
        }
        // The strict CNSA 2.0 path: CLASSICAL -> PQC is admitted directly.
        assert!(admission_allowed(
            CryptoProfile::Classical,
            CryptoProfile::Pqc
        ));
        // No way back down from PQC.
        assert!(!admission_allowed(
            CryptoProfile::Pqc,
            CryptoProfile::Classical
        ));
    }

    #[test]
    fn pqc_to_classical_is_migration_refused() {
        let err = admission_checked(CryptoProfile::Pqc, CryptoProfile::Classical)
            .expect_err("PQC -> CLASSICAL is not a graph migration row");
        assert!(
            matches!(
                err,
                RotationError::MigrationRefused(CryptoProfile::Pqc, CryptoProfile::Classical)
            ),
            "got {err:?}"
        );
        assert_eq!(
            err.to_string(),
            "migration Pqc -> Classical is not admitted by the profile migration policy"
        );
    }

    #[test]
    fn downgrade_law_holds_for_every_table_row_under_both_policies() {
        for &(from_name, to_name, kind) in MIGRATIONS {
            let from = profile_from_name(from_name).expect("rendered name is a profile");
            let to = profile_from_name(to_name).expect("rendered name is a profile");
            let strict = MigrationPolicy::default();
            assert!(strict.strict_upgrades_only, "default must be strict");
            let strict_result = assert_not_downgrade_under(from, to, &strict);
            let lax_result = assert_not_downgrade_under(
                from,
                to,
                &MigrationPolicy {
                    strict_upgrades_only: false,
                },
            );
            match kind {
                "upgrade" => {
                    assert!(
                        strict_result.is_ok(),
                        "{from:?} -> {to:?} is an upgrade; strict must admit"
                    );
                    assert!(lax_result.is_ok());
                }
                "downgrade" => {
                    assert!(
                        matches!(
                            strict_result,
                            Err(RotationError::MigrationRefused(a, b)) if a == from && b == to
                        ),
                        "strict must refuse the downgrade row {from:?} -> {to:?}"
                    );
                    assert!(
                        lax_result.is_ok(),
                        "lax policy admits the graph's downgrade row {from:?} -> {to:?}"
                    );
                }
                other => panic!("closed kind vocabulary violated: {other}"),
            }
        }
        // The two-argument convenience applies the default (strict) policy.
        assert!(assert_not_downgrade(CryptoProfile::Hybrid, CryptoProfile::Pqc).is_ok());
        assert!(assert_not_downgrade(CryptoProfile::Hybrid, CryptoProfile::Classical).is_err());
        // A pair the graph does not admit at all is not the downgrade gate's
        // concern (admission_checked refuses it first on the rotation path).
        assert!(assert_not_downgrade(CryptoProfile::Pqc, CryptoProfile::Classical).is_ok());
    }

    #[test]
    fn rotate_then_verify_round_trip() {
        let record = rotated_record();
        let pk = successor_pk();

        assert_eq!(record.from_profile, "CLASSICAL");
        assert_eq!(record.to_profile, "PQC");
        assert_eq!(record.rotated_at, AT);
        assert_eq!(record.successor_signature.len(), ML_DSA_87_SIGNATURE_LEN);
        assert_eq!(
            record.old_key_id,
            KeyId::from_fingerprint(&old_key().key_id_fingerprint()).to_string()
        );
        assert_eq!(record.new_key_id, successor_key_id(&pk));

        assert!(
            verify_rotation(&record, &pk).expect("verify"),
            "the honest round trip must verify before any tamper falsifier"
        );
    }

    #[test]
    fn wrong_successor_pk_is_successor_signature_invalid() {
        let record = rotated_record();
        let wrong = ml_dsa87_from_seed(&OTHER_SEED).public.clone();
        let err = verify_rotation(&record, &wrong)
            .expect_err("record must refuse under a wrong ML-DSA-87 pk");
        assert!(
            matches!(err, RotationError::SuccessorSignatureInvalid),
            "got {err:?}"
        );
    }

    #[test]
    fn truncated_signature_is_successor_signature_invalid() {
        let mut record = rotated_record();
        let pk = successor_pk();
        record
            .successor_signature
            .truncate(ML_DSA_87_SIGNATURE_LEN - 1);
        let err = verify_rotation(&record, &pk)
            .expect_err("bytes shorter than the fixed signature length cannot verify");
        assert!(
            matches!(err, RotationError::SuccessorSignatureInvalid),
            "got {err:?}"
        );
    }

    #[test]
    fn tampered_rotated_at_is_record_tampered() {
        let mut record = rotated_record();
        let pk = successor_pk();
        record.rotated_at ^= 0x01;
        let err = verify_rotation(&record, &pk)
            .expect_err("a flipped timestamp breaks the signed digest");
        assert!(matches!(err, RotationError::RecordTampered), "got {err:?}");
    }

    #[test]
    fn tampered_profile_field_is_record_tampered() {
        let mut record = rotated_record();
        let pk = successor_pk();
        record.to_profile = String::from("HYBRID");
        let err = verify_rotation(&record, &pk)
            .expect_err("a flipped profile field breaks the signed digest");
        assert!(matches!(err, RotationError::RecordTampered), "got {err:?}");
    }

    #[test]
    fn flipped_signature_byte_is_refused() {
        let mut record = rotated_record();
        let pk = successor_pk();
        if let Some(b) = record.successor_signature.get_mut(0) {
            *b ^= 0xFF;
        }
        let err = verify_rotation(&record, &pk).expect_err("a corrupted signature must refuse");
        assert!(
            matches!(
                err,
                RotationError::RecordTampered | RotationError::Provider(_)
            ),
            "got {err:?}"
        );
    }

    #[test]
    fn rotated_at_beyond_jcs_precision_is_a_typed_serialization_refusal() {
        let err = rotate_es256_to_mldsa87(&old_key(), &SUCCESSOR_SEED, u64::MAX)
            .expect_err("2^64-1 exceeds JCS double precision (2^53)");
        assert!(
            matches!(err, RotationError::Serialization(_)),
            "got {err:?}"
        );
    }

    #[test]
    fn provider_and_serialization_variants_render_typed_messages() {
        let pqc = crate::crypto_trust_pqc::PqcError::MalformedSignature;
        assert_eq!(
            RotationError::Provider(pqc.to_string()).to_string(),
            "provider: malformed signature"
        );
        assert_eq!(
            RotationError::Serialization("overflow".to_string()).to_string(),
            "serialization: overflow"
        );
    }

    #[test]
    fn rotation_records_are_deterministic_and_serde_round_trip() {
        let a = rotated_record();
        let b = rotated_record();
        let bytes_a = serde_json::to_vec(&a).expect("serialize record a");
        let bytes_b = serde_json::to_vec(&b).expect("serialize record b");
        assert_eq!(
            bytes_a, bytes_b,
            "deterministic ML-DSA-87 signing gives identical record bytes"
        );
        let back: RotationRecord =
            serde_json::from_str(&serde_json::to_string(&a).expect("to string"))
                .expect("deserialize record");
        assert_eq!(back, a);
        assert!(verify_rotation(&back, &successor_pk()).expect("verify round-tripped record"));
    }

    #[test]
    fn ceremony_namespace_delegates_to_the_free_functions() {
        let record = RotationCeremony::rotate_es256_to_mldsa87(&old_key(), &SUCCESSOR_SEED, AT)
            .expect("ceremony rotate");
        assert!(
            RotationCeremony::verify_rotation(&record, &successor_pk()).expect("ceremony verify")
        );
    }
}
