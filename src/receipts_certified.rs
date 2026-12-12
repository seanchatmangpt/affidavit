//! OPTIONAL certified-receipts upgrade for paid-delivery receipts.
//!
//! Seam contract (ggen-marketplace `affidavit-trust-plane-pack`
//! `HANDWRITTEN.md`): the paid-delivery chain stays the plain SHA-512 fold;
//! this seam adds signatures, never replaces it, and fails OPEN to
//! uncertified: an unsigned record still verifies fold-only.
//!
//! `certify_signed` enforces a SUBJECT BINDING LAW: the subject string is
//! digested as `digest(DOMAIN_TAG, [subject])` (crypto_trust_canonical) and any
//! mismatch with `env.subject_digest` is refused. This seam binds the FULL
//! canonical string `"affidavit-paid-delivery/v1|<subject>|<payload_hash_hex>"`
//! as the certified subject, so the payload hash is inside the subject digest
//! and inside the envelope's signed bytes.

use affidavit_core::alg::MLDSA87_PK_LEN;
use affidavit_core::digest::sha512;
use affidavit_core::pqc::{mldsa87_sign, MlDsa87Secret, SignMode};

use crate::crypto_trust_canonical::digest;
use crate::crypto_trust_envelope::{NonceJournal, SignatureEnvelope, ENVELOPE_VERSION};
use crate::crypto_trust_keys::{
    fingerprint_public_key, AlgorithmId, CryptoProfile, CustodianIdentity, InMemoryKeyRegistry,
    KeyId, KeyOrigin, KeyRecord, KeyRegistry, PublicKeyMaterial, DOMAIN_TAG,
};
use crate::crypto_trust_lifecycle::RevocationList;
use crate::crypto_trust_verify::{
    CryptoStandingReceipt, CryptographicStanding, TrustPolicy, VerificationEngine, VerifyRefusal,
    ENVELOPE_SIGN_CTX,
};

/// Domain prefix of the certified subject string. Versioned: a change to the
/// canonical layout is a new domain, never a silent rewrite.
pub const PAID_DELIVERY_DOMAIN: &str = "affidavit-paid-delivery/v1";

/// The allowlisted trust-plane audience this seam presents under.
pub const CERTIFIED_RECEIPT_AUDIENCE: &str = "affidavit.cli";

/// Envelope validity window in seconds.
pub const VALIDITY_WINDOW_SECONDS: u64 = 600;

/// A certified paid-delivery receipt: the sealed [`CryptoStandingReceipt`]
/// bound to the signed envelope, the ML-DSA-87 (FIPS 204, deterministic)
/// signature over the envelope's canonical bytes, and the verifying key
/// material for offline re-adjudication.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertifiedReceiptEnvelope {
    /// The presented signature envelope (binds subject digest, key, window,
    /// nonce, audience, epochs).
    pub envelope: SignatureEnvelope,
    /// The certified standing receipt minted by
    /// [`VerificationEngine::certify_signed`] — itself signed by the same
    /// attestation key (RECEIPT SIGNATURE LAW).
    pub receipt: CryptoStandingReceipt,
    /// ML-DSA-87 signature over the envelope's canonical bytes under
    /// `ENVELOPE_SIGN_CTX`, lowercase hex.
    pub signature_hex: String,
    /// The signer's ML-DSA-87 public key (2,592 bytes), lowercase hex.
    pub verifying_key_hex: String,
}

/// Certify one paid-delivery payload hash for `subject`.
///
/// Builds a [`SignatureEnvelope`] over the canonical string
/// `"affidavit-paid-delivery/v1|<subject>|<payload_hash_hex>"`, signs it with
/// `signing` (ML-DSA-87, deterministic), then mints the signed standing receipt
/// through the existing [`VerificationEngine::certify_signed`] path over a
/// fresh engine holding that key under the graph-default policy.
///
/// Refuses (as [`VerifyRefusal`]): an empty `subject`
/// ([`VerifyRefusal::SubjectMismatch`], before any key material or nonce is
/// consumed), and any downstream engine refusal (subject mismatch, expired,
/// replay, unknown key, provider error, ...).
///
/// The returned receipt certifies WHO signed WHAT BYTES under WHICH key —
/// evidence only; it never decides authorization or honesty.
pub fn certify_paid_delivery_payload(
    payload_hash_hex: &str,
    subject: &str,
    signing: &MlDsa87Secret,
    signer_public_key: &[u8],
) -> Result<CertifiedReceiptEnvelope, VerifyRefusal> {
    if signer_public_key.len() != MLDSA87_PK_LEN {
        return Err(VerifyRefusal::Provider(format!(
            "signer public key is {} bytes, expected {MLDSA87_PK_LEN}",
            signer_public_key.len()
        )));
    }
    if subject.is_empty() {
        return Err(VerifyRefusal::SubjectMismatch(
            "empty subject refused: a certified receipt must name a subject".to_string(),
        ));
    }
    // AG4 whitespace law: a subject that is only whitespace — or that carries
    // leading/trailing whitespace, which round-trips ambiguously through
    // display/transport — names nobody and refuses like the empty subject.
    if subject.trim() != subject {
        return Err(VerifyRefusal::SubjectMismatch(format!(
            "subject has leading/trailing whitespace (len {}): refused",
            subject.len()
        )));
    }

    let canonical_subject = build_canonical_subject(payload_hash_hex, subject);
    let subject_digest = digest(DOMAIN_TAG, &[canonical_subject.as_bytes()]);

    let public = PublicKeyMaterial::MlDsa87(signer_public_key.to_vec());
    let fingerprint = fingerprint_public_key(AlgorithmId::MlDsa87, &public);
    let key_id = KeyId::from_fingerprint(&fingerprint);

    // Fresh per-presentation nonce. Uniqueness (not secrecy) is the law: reuse
    // is a lawful replay refusal on any engine sharing replay state.
    let nonce = fresh_nonce();

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    let envelope = SignatureEnvelope {
        version: ENVELOPE_VERSION.to_string(),
        algorithm: AlgorithmId::MlDsa87,
        key_id: key_id.clone(),
        profile: CryptoProfile::Pqc,
        policy_epoch: 1,
        revocation_epoch: 0,
        generation: 1,
        nonce,
        not_before: now.saturating_sub(60),
        expires_at: now + VALIDITY_WINDOW_SECONDS,
        subject_digest: subject_digest.to_vec(),
        audience: CERTIFIED_RECEIPT_AUDIENCE.to_string(),
    };

    let signature = mldsa87_sign(
        signing,
        &envelope.signing_input_checked()?,
        ENVELOPE_SIGN_CTX,
        SignMode::Deterministic,
    )
    .map_err(|err| {
        VerifyRefusal::Provider(format!(
            "ML-DSA-87 sign refused: {} (E{:03X})",
            err.name(),
            err.code()
        ))
    })?;

    // Fresh engine per certification: the subject/signature law runs on real
    // trust state (registry + policy + journal), never a bypass.
    let mut registry = InMemoryKeyRegistry::new();
    registry
        .register(KeyRecord {
            id: key_id,
            algorithm: AlgorithmId::MlDsa87,
            fingerprint,
            custodian: CustodianIdentity {
                subject: subject.to_string(),
                device: None,
                org: None,
            },
            origin: KeyOrigin::Generated,
            public_key: public,
            created_epoch: now.saturating_sub(60),
        })
        .map_err(|err| VerifyRefusal::Provider(err.to_string()))?;

    let engine = VerificationEngine::new(
        registry,
        RevocationList::default(),
        NonceJournal::default(),
        TrustPolicy::from_graph_defaults().with_now(now),
    );

    let receipt = engine.certify_signed(
        &envelope,
        &signature,
        &canonical_subject,
        signing,
        signer_public_key,
    )?;

    Ok(CertifiedReceiptEnvelope {
        envelope,
        receipt,
        signature_hex: hex_encode(&signature),
        verifying_key_hex: hex_encode(signer_public_key),
    })
}

/// The certified subject string:
/// `"affidavit-paid-delivery/v1|<subject>|<payload_hash_hex>"`. The payload
/// hash rides INSIDE the subject binding, so a tampered payload hash breaks
/// both the subject-binding law and the signature.
pub fn build_canonical_subject(payload_hash_hex: &str, subject: &str) -> String {
    format!("{PAID_DELIVERY_DOMAIN}|{subject}|{payload_hash_hex}")
}

/// Offline verification companion: re-derive the canonical subject from the
/// CLAIMED `payload_hash_hex`/`subject`, check the subject binding, and
/// re-adjudicate the envelope+signature against a fresh engine holding the
/// carried verifying key. A tampered hash refuses with
/// [`VerifyRefusal::SubjectMismatch`]; a flipped signature byte refuses as a
/// decided invalid.
pub fn verify_certified_paid_delivery(
    certified: &CertifiedReceiptEnvelope,
    payload_hash_hex: &str,
    subject: &str,
) -> Result<(), VerifyRefusal> {
    let canonical_subject = build_canonical_subject(payload_hash_hex, subject);
    let expected_digest = digest(DOMAIN_TAG, &[canonical_subject.as_bytes()]);
    if expected_digest.as_slice() != certified.envelope.subject_digest.as_slice() {
        return Err(VerifyRefusal::SubjectMismatch(
            "payload hash / subject does not match the certified binding".to_string(),
        ));
    }

    // AG4 RECEIPT-ENVELOPE LINKAGE LAW: the carried receipt is re-audited
    // (hash + signature) and must bind THIS envelope — a valid receipt
    // minted over a DIFFERENT envelope must not ride along in the swap.
    let envelope_commitment = hex_encode(&sha512(
        certified
            .envelope
            .signing_input_checked()
            .map_err(|err| VerifyRefusal::Provider(format!("envelope canonicalization: {err}")))?
            .as_slice(),
    ));
    if certified.receipt.envelope_commitment != envelope_commitment
        || certified.receipt.subject != canonical_subject
        || certified.receipt.key_id != certified.envelope.key_id.to_string()
        || certified.receipt.algorithm != certified.envelope.algorithm.as_str()
    {
        return Err(VerifyRefusal::Provider(
            "receipt-envelope linkage mismatch: receipt does not bind this envelope".to_string(),
        ));
    }
    certified
        .receipt
        .verify()
        .map_err(|err| VerifyRefusal::Provider(format!("receipt re-audit: {err}")))?;

    let public_bytes = decode_hex(&certified.verifying_key_hex)
        .ok_or_else(|| VerifyRefusal::Provider("verifying key is not valid hex".to_string()))?;
    let public = PublicKeyMaterial::MlDsa87(public_bytes);
    let fingerprint = fingerprint_public_key(AlgorithmId::MlDsa87, &public);
    let mut registry = InMemoryKeyRegistry::new();
    registry
        .register(KeyRecord {
            id: certified.envelope.key_id.clone(),
            algorithm: AlgorithmId::MlDsa87,
            fingerprint,
            custodian: CustodianIdentity {
                subject: subject.to_string(),
                device: None,
                org: None,
            },
            origin: KeyOrigin::Generated,
            public_key: public,
            created_epoch: certified.envelope.not_before,
        })
        .map_err(|e| VerifyRefusal::Provider(e.to_string()))?;
    // Adjudicate with the clock inside the envelope's own validity window;
    // the engine never guesses time, and the window was minted by the seam.
    let now = certified.envelope.not_before + 61;
    let engine = VerificationEngine::new(
        registry,
        RevocationList::default(),
        NonceJournal::default(),
        TrustPolicy::from_graph_defaults().with_now(now),
    );
    let signature = decode_hex(&certified.signature_hex)
        .ok_or_else(|| VerifyRefusal::Provider("signature is not valid hex".to_string()))?;
    let verdict = engine.verify_envelope(&certified.envelope, &signature)?;
    if verdict.standing != CryptographicStanding::Valid {
        return Err(VerifyRefusal::InvalidSignature(
            certified.envelope.key_id.0.clone(),
        ));
    }
    Ok(())
}

/// 16-byte nonce: SHA-512 over wall-clock nanos, a process-wide counter, the
/// process id, and std's OS-seeded `RandomState` keys; truncated to 16 bytes.
fn fresh_nonce() -> [u8; 16] {
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);

    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let count = COUNTER.fetch_add(1, Ordering::SeqCst);
    let mut h1 = RandomState::new().build_hasher();
    h1.write_u64(count);
    let mut h2 = RandomState::new().build_hasher();
    h2.write_u64(count);
    let pre = [
        &nanos.to_be_bytes()[..],
        &count.to_be_bytes()[..],
        &u64::from(std::process::id()).to_be_bytes()[..],
        &h1.finish().to_be_bytes()[..],
        &h2.finish().to_be_bytes()[..],
    ]
    .concat();
    let d = sha512(&pre);
    let mut nonce = [0u8; 16];
    nonce.copy_from_slice(d.get(..16).unwrap_or(&[0u8; 16]));
    nonce
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(char::from_digit(u32::from(b >> 4), 16).unwrap_or('0'));
        s.push(char::from_digit(u32::from(b & 0x0f), 16).unwrap_or('0'));
    }
    s
}

fn decode_hex(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let bytes = s.as_bytes();
    bytes
        .chunks(2)
        .map(|pair| {
            let hi = char::from(*pair.first()?).to_digit(16)?;
            let lo = char::from(*pair.get(1)?).to_digit(16)?;
            u8::try_from(hi * 16 + lo).ok()
        })
        .collect()
}
