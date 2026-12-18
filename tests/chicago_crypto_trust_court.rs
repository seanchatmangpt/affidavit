//! Outer-boundary Chicago court for the Affidavit cryptographic trust plane
//! (v26.12.8 strict CNSA 2.0: ML-DSA-87 + SHA-512 only; zero mocks).
//!
//! Consolidates the vital 80/20 contract across `affidavit::crypto_trust_*`
//! public seams and the real `affi` CLI binary (`env!("CARGO_BIN_EXE_affi")`):
//! - ML-DSA-87 (FIPS 204) deterministic sign/verify round-trip + tamper mutants;
//! - Retired primitive fail-closed refusal (ES256 `0xE820`, Secure Enclave);
//! - FIPS 180-4 SHA-512 + real ML-DSA-87 KAT corpus round-trip + mutants;
//! - Wire `SignatureEnvelope` round-trip, canonical admission, AG4 duplicate
//!   member refusal, validity window, and nonce replay protection;
//! - `VerificationEngine` standing adjudication, signed `CryptoStandingReceipt`
//!   re-verification on `Deserialize`, and `SealedReceipt` binding;
//! - Doctor crypto self-tests and key-store tamper alarm;
//! - Real `affi` CLI smoke + refusal pairs (`keys generate`, `affi doctor`,
//!   and default-features `REFUSED_UNSUPPORTED` fences).

use std::process::{Command, Output};

use affidavit::chain::ChainAssembler;
use affidavit::crypto_trust_canonical::digest as domain_digest;
use affidavit::crypto_trust_doctor::{
    envelope_law_finding, es256_selftest_finding, pqc_selftest_finding, store_integrity_finding,
};
use affidavit::crypto_trust_enclave::{
    delete_enclave_key, enclave_sign, enclave_verify, generate_enclave_key, EnclaveError,
};
use affidavit::crypto_trust_envelope::{
    EnvelopeError, NonceJournal, SignatureEnvelope, ENVELOPE_VERSION,
};
use affidavit::crypto_trust_es256::{verify_es256, Es256Error, Es256SigningKey};
use affidavit::crypto_trust_kat::{
    build_vector, export_json, import_json, verify_corpus, verify_vector, KatError,
};
use affidavit::crypto_trust_keys::{
    fingerprint_public_key, AlgorithmId, CryptoProfile, CustodianIdentity, InMemoryKeyRegistry,
    KeyId, KeyOrigin, KeyRecord, KeyRegistry, PublicKeyMaterial,
};
use affidavit::crypto_trust_lifecycle::RevocationList;
use affidavit::crypto_trust_pqc::{
    ml_dsa87_from_seed, ml_dsa87_sign, ml_dsa87_verify, PqcError, ML_DSA_87_PUBLIC_KEY_LEN,
    ML_DSA_87_SEED_LEN, ML_DSA_87_SIGNATURE_LEN, PQC_DOMAIN_TAG,
};
use affidavit::crypto_trust_seal::{seal_receipt, subject_digest_of, verify_sealed, SealError};
use affidavit::crypto_trust_store::{KeyStoreFile, STORE_FORMAT};
use affidavit::crypto_trust_verify::{
    CryptoStandingReceipt, CryptographicStanding, TrustPolicy, VerificationEngine, VerifyRefusal,
    DOMAIN_TAG, ENVELOPE_SIGN_CTX,
};
use affidavit::diag::exit_codes;
use affidavit::doctor_check::FindingStatus;
use affidavit::ocel::{build_event, object_ref, SeqCounter};
use affidavit::types::Receipt;
use affidavit_core::digest::sha512;
use affidavit_core::pqc::{mldsa87_keygen, mldsa87_sign, MlDsa87Secret, SignMode};
use serde_json::Value;

const NOW: u64 = 1_700_000_500;
const NOT_BEFORE: u64 = 1_700_000_000;
const EXPIRES_AT: u64 = 1_700_001_000;

fn must<T, E: core::fmt::Debug>(res: Result<T, E>, ctx: &str) -> T {
    match res {
        Ok(v) => v,
        Err(e) => panic!("{ctx}: {e:?}"),
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        let hi = usize::from(b >> 4);
        let lo = usize::from(b & 0x0f);
        if let (Some(&h), Some(&l)) = (DIGITS.get(hi), DIGITS.get(lo)) {
            out.push(char::from(h));
            out.push(char::from(l));
        }
    }
    out
}

fn flip_first_bit(bytes: &[u8]) -> Vec<u8> {
    let mut mutated = bytes.to_vec();
    if let Some(first) = mutated.first_mut() {
        *first ^= 0x01;
    }
    mutated
}

fn flip_first_hex_nibble(hex: &str) -> String {
    let mut chars = hex.chars();
    let replacement = match chars.next() {
        Some('0') => '1',
        Some(_) => '0',
        None => '1',
    };
    let mut out = String::with_capacity(hex.len());
    out.push(replacement);
    out.extend(chars);
    out
}

fn mldsa87_fixture(tag: u8, custodian: &str) -> (MlDsa87Secret, KeyRecord) {
    let mut seed = [0x5Cu8; ML_DSA_87_SEED_LEN];
    if let Some(first) = seed.first_mut() {
        *first = tag;
    }
    let (secret, pk) = mldsa87_keygen(&seed);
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
        created_epoch: NOT_BEFORE,
    };
    (secret, record)
}

fn sample_envelope(key_id: KeyId, nonce_tag: u8, subject_digest: Vec<u8>) -> SignatureEnvelope {
    SignatureEnvelope {
        version: ENVELOPE_VERSION.to_string(),
        algorithm: AlgorithmId::MlDsa87,
        key_id,
        profile: CryptoProfile::Pqc,
        policy_epoch: 1,
        revocation_epoch: 0,
        generation: 1,
        nonce: [nonce_tag; 16],
        not_before: NOT_BEFORE,
        expires_at: EXPIRES_AT,
        subject_digest,
        audience: "affidavit.cli".to_string(),
    }
}

fn sign_envelope(secret: &MlDsa87Secret, env: &SignatureEnvelope) -> Vec<u8> {
    let preimage = must(env.signing_input_checked(), "envelope signing input");
    must(
        mldsa87_sign(secret, &preimage, ENVELOPE_SIGN_CTX, SignMode::Deterministic),
        "ML-DSA-87 envelope sign",
    )
}

fn real_receipt(payload: &[u8]) -> Receipt {
    let mut assembler = ChainAssembler::new();
    let mut counter = SeqCounter::new();
    let event = must(
        build_event(
            "attest.op",
            vec![object_ref("crypto-trust-court", "artifact")],
            payload,
            &mut counter,
        ),
        "build event",
    );
    must(assembler.append(event), "append event");
    assembler.finalize()
}

fn run_affi(cwd: &std::path::Path, args: &[&str]) -> Output {
    must(
        Command::new(env!("CARGO_BIN_EXE_affi"))
            .current_dir(cwd)
            .args(args)
            .output(),
        "spawn affi binary",
    )
}

fn combined_output(out: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

// ---------------------------------------------------------------------------
// Pair 1: Real ML-DSA-87 sign/verify round-trip + tamper & length mutants
// ---------------------------------------------------------------------------

#[test]
fn pair_1_mldsa87_roundtrip_and_tamper_mutants() {
    let seed_a = [0xA5u8; ML_DSA_87_SEED_LEN];
    let seed_b = [0x3Cu8; ML_DSA_87_SEED_LEN];
    let msg = b"chicago crypto-trust court: ML-DSA-87 payload";
    let ctx = PQC_DOMAIN_TAG.as_bytes();

    // Positive: FIPS 204 lengths, deterministic signing, valid verification.
    let kp_a = ml_dsa87_from_seed(&seed_a);
    let kp_b = ml_dsa87_from_seed(&seed_b);
    assert_eq!(kp_a.public.len(), ML_DSA_87_PUBLIC_KEY_LEN);
    assert_eq!(ML_DSA_87_PUBLIC_KEY_LEN, 2592);
    assert_eq!(ML_DSA_87_SIGNATURE_LEN, 4627);
    assert_eq!(ML_DSA_87_SEED_LEN, 32);

    let sig_1 = must(ml_dsa87_sign(&kp_a.seed, msg, ctx), "sign 1");
    let sig_2 = must(ml_dsa87_sign(&kp_a.seed, msg, ctx), "sign 2");
    assert_eq!(sig_1.len(), ML_DSA_87_SIGNATURE_LEN);
    assert_eq!(sig_1, sig_2, "deterministic ML-DSA-87 signatures must match");
    assert!(must(ml_dsa87_verify(&kp_a.public, msg, ctx, &sig_1), "verify"));

    // Negative mutants: 1-bit sig flip, tampered msg, wrong ctx, wrong key, malformed lengths.
    let flipped = flip_first_bit(&sig_1);
    assert!(!must(
        ml_dsa87_verify(&kp_a.public, msg, ctx, &flipped),
        "flipped sig verify"
    ));
    assert!(!must(
        ml_dsa87_verify(&kp_a.public, b"tampered payload", ctx, &sig_1),
        "tampered msg verify"
    ));
    assert!(!must(
        ml_dsa87_verify(&kp_a.public, msg, b"wrong-context", &sig_1),
        "wrong ctx verify"
    ));
    assert!(!must(
        ml_dsa87_verify(&kp_b.public, msg, ctx, &sig_1),
        "cross-key verify"
    ));

    let short_pk = vec![0u8; ML_DSA_87_PUBLIC_KEY_LEN - 1];
    assert!(matches!(
        ml_dsa87_verify(&short_pk, msg, ctx, &sig_1),
        Err(PqcError::MalformedPublicKey)
    ));
    let short_sig = vec![0u8; ML_DSA_87_SIGNATURE_LEN - 1];
    assert!(matches!(
        ml_dsa87_verify(&kp_a.public, msg, ctx, &short_sig),
        Err(PqcError::MalformedSignature)
    ));
}

// ---------------------------------------------------------------------------
// Pair 2: Retired primitives fail closed vs active ML-DSA-87 policy
// ---------------------------------------------------------------------------

#[test]
fn pair_2_retired_primitives_fail_closed_vs_active_mldsa87() {
    // Positive: graph-default policy enforces PQC floor with ML-DSA-87 only.
    let policy = TrustPolicy::from_graph_defaults();
    assert_eq!(policy.min_profile, CryptoProfile::Pqc);
    assert!(policy.allowed.contains(&AlgorithmId::MlDsa87));
    assert!(!policy.allowed.contains(&AlgorithmId::Es256));
    assert_eq!(AlgorithmId::MlDsa87.profile(), CryptoProfile::Pqc);

    // Negative: ES256 refuses every entry point with 0xE820 ALGORITHM_DOWNGRADE.
    let gen_err = match Es256SigningKey::generate() {
        Ok(_) => panic!("ES256 generate must be retired"),
        Err(e) => e,
    };
    assert!(matches!(gen_err, Es256Error::Downgrade));
    assert!(gen_err.to_string().contains("0xE820"));

    assert!(matches!(
        Es256SigningKey::from_seed(&[7u8; 32]),
        Err(Es256Error::Downgrade)
    ));
    assert!(matches!(
        verify_es256(&[0x04u8; 65], b"sample", &[0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01]),
        Err(Es256Error::Downgrade)
    ));

    // Negative: Secure Enclave refuses every entry point with UnsupportedPlatform.
    assert!(matches!(
        generate_enclave_key("court"),
        Err(EnclaveError::UnsupportedPlatform)
    ));
    assert!(matches!(
        enclave_sign("court", b"msg"),
        Err(EnclaveError::UnsupportedPlatform)
    ));
    assert!(matches!(
        enclave_verify(&[0x04u8; 65], b"msg", &[0x30, 0x00]),
        Err(EnclaveError::UnsupportedPlatform)
    ));
    assert!(matches!(
        delete_enclave_key("court"),
        Err(EnclaveError::UnsupportedPlatform)
    ));
}

// ---------------------------------------------------------------------------
// Pair 3: FIPS 180-4 SHA-512 + ML-DSA-87 KAT golden vectors & mutants
// ---------------------------------------------------------------------------

#[test]
fn pair_3_kat_and_fips180_4_golden_vectors_and_mutants() {
    // Positive: FIPS 180-4 SHA-512("abc") golden vector (untruncated 64 B).
    let abc_digest = sha512(b"abc");
    assert_eq!(
        hex_encode(&abc_digest),
        "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a\
         2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
    );

    // Positive: real ML-DSA-87 KAT vector builds, verifies, and round-trips wire JSON.
    let vec_pqc = must(build_vector(1, "ML-DSA-87"), "build ML-DSA-87 KAT vector");
    assert!(must(verify_vector(&vec_pqc), "verify ML-DSA-87 KAT vector"));

    let exported = export_json(std::slice::from_ref(&vec_pqc));
    let imported = must(import_json(&exported), "import KAT json");
    assert_eq!(imported, vec![vec_pqc.clone()]);

    // Negative: mutated signature hex fails verification.
    let mut bad_sig = vec_pqc.clone();
    bad_sig.signature_hex = flip_first_hex_nibble(&bad_sig.signature_hex);
    assert!(!must(
        verify_vector(&bad_sig),
        "mutated KAT signature verify"
    ));

    // Negative: unknown algorithm, malformed hex, truncated corpus, retired ES256 KAT.
    let mut bad_alg = vec_pqc.clone();
    bad_alg.algorithm = "BLAKE3-ED25519".to_string();
    assert!(matches!(
        verify_vector(&bad_alg),
        Err(KatError::AlgorithmUnknown(_))
    ));

    let mut bad_hex = vec_pqc;
    bad_hex.message_hex = "not-hex!".to_string();
    assert!(matches!(
        verify_vector(&bad_hex),
        Err(KatError::MalformedVector { .. })
    ));

    assert!(matches!(
        verify_corpus(&[]),
        Err(KatError::IncompleteCorpus { .. })
    ));

    let retired_es256 = match build_vector(0, "ES256") {
        Ok(_) => panic!("retired ES256 KAT must refuse"),
        Err(e) => e,
    };
    assert!(
        matches!(retired_es256, KatError::Serialization(_))
            && retired_es256.to_string().contains("0xE820"),
        "unexpected ES256 KAT refusal: {retired_es256}"
    );
}

// ---------------------------------------------------------------------------
// Pair 4: Wire SignatureEnvelope canonical round-trip + structural mutants
// ---------------------------------------------------------------------------

#[test]
fn pair_4_envelope_wire_roundtrip_and_structural_mutants() {
    let (_secret, record) = mldsa87_fixture(0x11, "envelope-custodian");
    let subject = domain_digest(DOMAIN_TAG, &[b"envelope-subject"]).to_vec();
    let env = sample_envelope(record.id.clone(), 0x22, subject.clone());

    // Positive: canonical wire round-trip and deterministic signing input.
    let bytes = must(env.to_bytes(), "envelope to_bytes");
    let parsed = must(
        SignatureEnvelope::from_canonical_bytes(&bytes),
        "envelope from_canonical_bytes",
    );
    assert_eq!(parsed, env);

    let pre_1 = must(env.signing_input_checked(), "preimage 1");
    let pre_2 = must(parsed.signing_input_checked(), "preimage 2");
    assert_eq!(pre_1, pre_2);

    let env_other_nonce = sample_envelope(record.id, 0x23, subject);
    let pre_other = must(env_other_nonce.signing_input_checked(), "other preimage");
    assert_ne!(pre_1, pre_other);

    // Negative: non-canonical whitespace refused by from_canonical_bytes.
    let mut padded = bytes.clone();
    padded.push(b'\n');
    assert!(matches!(
        SignatureEnvelope::from_canonical_bytes(&padded),
        Err(EnvelopeError::Malformed(_))
    ));

    // Negative: wrong envelope version refused with WrongVersion.
    let text = must(std::str::from_utf8(&bytes), "canonical utf8");
    let wrong_version = text.replace(ENVELOPE_VERSION, "CTP-ENVELOPE-v0");
    assert!(matches!(
        SignatureEnvelope::from_bytes(wrong_version.as_bytes()),
        Err(EnvelopeError::WrongVersion(_))
    ));

    // Negative: duplicate top-level member (AG4) refused.
    let dup = text.replacen(
        "{",
        "{\"version\":\"CTP-ENVELOPE-v1\",",
        1,
    );
    assert!(matches!(
        SignatureEnvelope::from_bytes(dup.as_bytes()),
        Err(EnvelopeError::Malformed(_))
    ));

    // Negative: escaped top-level member name refused.
    let escaped = text.replacen("\"version\"", "\"ver\\u0073ion\"", 1);
    assert!(matches!(
        SignatureEnvelope::from_bytes(escaped.as_bytes()),
        Err(EnvelopeError::Malformed(_))
    ));

    // Negative: 1-bit flip and truncation refused.
    let flipped = flip_first_bit(&bytes);
    assert!(SignatureEnvelope::from_canonical_bytes(&flipped).is_err());
    let truncated_len = bytes.len() / 2;
    let truncated = match bytes.get(..truncated_len) {
        Some(slice) => slice,
        None => panic!("slice truncated"),
    };
    assert!(matches!(
        SignatureEnvelope::from_bytes(truncated),
        Err(EnvelopeError::Malformed(_))
    ));
}

// ---------------------------------------------------------------------------
// Pair 5: Envelope validity window + nonce replay journal mutants
// ---------------------------------------------------------------------------

#[test]
fn pair_5_envelope_window_and_nonce_replay_mutants() {
    let (_secret, record) = mldsa87_fixture(0x31, "window-custodian");
    let env = sample_envelope(record.id.clone(), 0x44, vec![0xAB; 64]);

    // Positive: inclusive boundaries and interior instant pass.
    must(env.window_live(NOT_BEFORE), "not_before inclusive");
    must(env.window_live(NOW), "interior instant");
    must(env.window_live(EXPIRES_AT), "expires_at inclusive");

    // Negative: strictly outside boundaries fail with typed errors.
    assert!(matches!(
        env.window_live(NOT_BEFORE - 1),
        Err(EnvelopeError::NotYetValid(NOT_BEFORE))
    ));
    assert!(matches!(
        env.window_live(EXPIRES_AT + 1),
        Err(EnvelopeError::Expired(EXPIRES_AT))
    ));

    // Positive: first nonce sight admitted; repeat at window boundary admitted.
    let mut journal = NonceJournal::default();
    let kid = record.id.to_string();
    let nonce = [0x99u8; 16];
    let window = 300;
    must(journal.record(&kid, nonce, NOW, window), "first nonce");
    // Negative: repeat inside window refused.
    assert!(matches!(
        journal.record(&kid, nonce, NOW + window - 1, window),
        Err(EnvelopeError::ReplayRejected(_))
    ));
    // Positive: repeat at exact window boundary re-admitted.
    must(
        journal.record(&kid, nonce, NOW + window, window),
        "boundary restamp",
    );
}

// ---------------------------------------------------------------------------
// Pair 6: VerificationEngine + CryptoStandingReceipt + SealedReceipt mutants
// ---------------------------------------------------------------------------

#[test]
fn pair_6_verification_engine_standing_receipt_and_sealed_receipt_mutants() {
    let (signer_sk, signer_rec) = mldsa87_fixture(0x51, "alice");
    let (attest_sk, attest_rec) = mldsa87_fixture(0x61, "notary");
    let attest_pk = match &attest_rec.public_key {
        PublicKeyMaterial::MlDsa87(pk) => pk.clone(),
        PublicKeyMaterial::Es256Sec1(_) => panic!("expected ML-DSA-87 notary key"),
    };

    let subject_str = "artifact:release-v26.12.8";
    let subject_digest = domain_digest(DOMAIN_TAG, &[subject_str.as_bytes()]).to_vec();
    let env = sample_envelope(signer_rec.id.clone(), 0x71, subject_digest.clone());
    let sig = sign_envelope(&signer_sk, &env);

    let mut registry = InMemoryKeyRegistry::new();
    must(registry.register(signer_rec.clone()), "register signer");
    let policy = TrustPolicy::from_graph_defaults().with_now(NOW);
    let engine = VerificationEngine::new(registry, RevocationList::default(), NonceJournal::default(), policy);

    // Negative before genuine use: 1-bit-flipped sig decides Invalid and does NOT consume nonce.
    let bad_sig = flip_first_bit(&sig);
    let invalid = must(engine.verify_envelope(&env, &bad_sig), "invalid verdict");
    assert_eq!(invalid.standing, CryptographicStanding::Invalid);
    assert!(
        engine.nonce_seen_at(&signer_rec.id.to_string(), &env.nonce).is_none(),
        "invalid signature must not consume nonce"
    );

    // Negative before genuine use: wrong subject refuses SubjectMismatch and does NOT consume nonce.
    assert!(matches!(
        engine.certify_signed(&env, &sig, "artifact:wrong", &attest_sk, &attest_pk),
        Err(VerifyRefusal::SubjectMismatch(_))
    ));
    assert!(engine
        .nonce_seen_at(&signer_rec.id.to_string(), &env.nonce)
        .is_none());

    // Positive: certify_signed succeeds, mints signed receipt, and JSON round-trip re-verifies.
    let receipt = must(
        engine.certify_signed(&env, &sig, subject_str, &attest_sk, &attest_pk),
        "certify_signed valid",
    );
    must(receipt.verify(), "in-memory receipt verify");
    let receipt_json = must(serde_json::to_value(&receipt), "serialize standing receipt");
    let round_tripped: CryptoStandingReceipt =
        must(serde_json::from_value(receipt_json.clone()), "deserialize valid receipt");
    assert_eq!(round_tripped, receipt);

    // Negative: replay of the now-consumed nonce is refused.
    assert!(matches!(
        engine.verify_envelope(&env, &sig),
        Err(VerifyRefusal::ReplayRejected(_))
    ));

    // Negative: 1-bit flip in CryptoStandingReceipt signature refused on Deserialize.
    let mut bad_sig_json = receipt_json.clone();
    if let Some(arr) = bad_sig_json.get_mut("signature").and_then(Value::as_array_mut) {
        if let Some(first) = arr.first_mut() {
            let v = first.as_u64().unwrap_or(0) ^ 1;
            *first = Value::from(v);
        }
    }
    assert!(
        serde_json::from_value::<CryptoStandingReceipt>(bad_sig_json).is_err(),
        "tampered receipt signature must fail Deserialize"
    );

    // Negative: tampered receipt_hash refused on Deserialize.
    let mut bad_hash_json = receipt_json;
    if let Some(h) = bad_hash_json.get("receipt_hash").and_then(Value::as_str) {
        let flipped = flip_first_hex_nibble(h);
        if let Some(slot) = bad_hash_json.get_mut("receipt_hash") {
            *slot = Value::String(flipped);
        }
    }
    assert!(
        serde_json::from_value::<CryptoStandingReceipt>(bad_hash_json).is_err(),
        "tampered receipt hash must fail Deserialize"
    );

    // Negative policy/registry/revocation checks with fresh nonces.
    let unknown_env = sample_envelope(KeyId("afk1_unknown".to_string()), 0x72, subject_digest.clone());
    assert!(matches!(
        engine.verify_envelope(&unknown_env, &sig),
        Err(VerifyRefusal::UnknownKey(_))
    ));

    let mut bad_aud = sample_envelope(signer_rec.id.clone(), 0x73, subject_digest.clone());
    bad_aud.audience = "untrusted.aud".to_string();
    assert!(matches!(
        engine.verify_envelope(&bad_aud, &sig),
        Err(VerifyRefusal::AudienceRefused(_))
    ));

    let mut downgraded = sample_envelope(signer_rec.id.clone(), 0x74, subject_digest.clone());
    downgraded.algorithm = AlgorithmId::Es256;
    downgraded.profile = CryptoProfile::Classical;
    assert!(matches!(
        engine.verify_envelope(&downgraded, &sig),
        Err(VerifyRefusal::ProfileRefused(AlgorithmId::Es256))
    ));

    let mut revoked_registry = InMemoryKeyRegistry::new();
    must(revoked_registry.register(signer_rec.clone()), "register for revocation");
    let mut rev_engine = VerificationEngine::new(
        revoked_registry,
        RevocationList::default(),
        NonceJournal::default(),
        TrustPolicy::from_graph_defaults().with_now(NOW),
    );
    rev_engine.revoke_key(&signer_rec.id.to_string(), NOW - 10, "compromised".to_string());
    let rev_env = sample_envelope(signer_rec.id.clone(), 0x75, subject_digest);
    let rev_sig = sign_envelope(&signer_sk, &rev_env);
    assert!(matches!(
        rev_engine.verify_envelope(&rev_env, &rev_sig),
        Err(VerifyRefusal::KeyRevoked(_)) | Err(VerifyRefusal::StaleRevocationEpoch(_))
    ));

    // SealedReceipt positive round-trip + negative SubjectMismatch mutant.
    let base_receipt = real_receipt(b"seal-payload-a");
    let other_receipt = real_receipt(b"seal-payload-b");
    let seal_digest = must(subject_digest_of(&base_receipt), "seal subject digest").to_vec();
    let seal_env = sample_envelope(signer_rec.id.clone(), 0x76, seal_digest);
    let seal_sig = sign_envelope(&signer_sk, &seal_env);
    let sealed = must(
        seal_receipt(&base_receipt, seal_env.clone(), seal_sig.clone()),
        "seal_receipt",
    );
    let seal_verdict = must(verify_sealed(&sealed, &engine), "verify_sealed");
    assert_eq!(seal_verdict.standing, CryptographicStanding::Valid);
    assert!(matches!(
        seal_receipt(&other_receipt, seal_env, seal_sig),
        Err(SealError::SubjectMismatch)
    ));
}

// ---------------------------------------------------------------------------
// Pair 7: Doctor crypto checks + tampered key-store alarm
// ---------------------------------------------------------------------------

#[test]
fn pair_7_doctor_crypto_checks_and_tamper_alarm() {
    // Positive: active PQC self-test and envelope-law self-test pass.
    let pqc = pqc_selftest_finding();
    assert_eq!(pqc.status, FindingStatus::Ok, "{}", pqc.message);
    let env_law = envelope_law_finding();
    assert_eq!(env_law.status, FindingStatus::Ok, "{}", env_law.message);

    // Positive: absent store file is Ok with note.
    let tmp = must(tempfile::tempdir(), "tempdir");
    let absent = tmp.path().join("absent-keys.json");
    let ok_absent = store_integrity_finding(&absent);
    assert_eq!(ok_absent.status, FindingStatus::Ok);
    assert!(ok_absent.message.contains("no keys admitted"));

    // Negative: tampered store file triggers Fail + TAMPER ALARM.
    let tampered_path = tmp.path().join("tampered-keys.json");
    let tampered = KeyStoreFile {
        format: STORE_FORMAT.to_string(),
        records: Vec::new(),
        checksum: "0".repeat(128),
    };
    let json = must(serde_json::to_string(&tampered), "serialize tampered store");
    must(std::fs::write(&tampered_path, json), "write tampered store");
    let fail_store = store_integrity_finding(&tampered_path);
    assert_eq!(fail_store.status, FindingStatus::Fail);
    assert!(fail_store.message.contains("TAMPER ALARM"), "{}", fail_store.message);

    // Negative: retired ES256 self-test honestly fails with 0xE820 instead of faking green.
    let es256 = es256_selftest_finding();
    assert_eq!(es256.status, FindingStatus::Fail);
    assert!(es256.message.contains("0xE820"), "{}", es256.message);
}

// ---------------------------------------------------------------------------
// Pair 8: Real `affi keys generate` CLI smoke + refusal mutants
// ---------------------------------------------------------------------------

#[test]
fn pair_8_cli_keys_generate_smoke_and_refusals() {
    let tmp = must(tempfile::tempdir(), "tempdir");
    let seed_hex = "ab".repeat(32);

    // Positive: ML-DSA-87 keygen succeeds and never prints the secret seed.
    let ok = run_affi(
        tmp.path(),
        &["keys", "generate", "ml-dsa-87", "alice", "--seed-hex", &seed_hex],
    );
    assert!(ok.status.success(), "{}", combined_output(&ok));
    let stdout = String::from_utf8_lossy(&ok.stdout);
    assert!(!stdout.contains(&seed_hex), "secret seed leaked to stdout");
    let doc: Value = must(serde_json::from_str(&stdout), "parse keys generate JSON");
    assert_eq!(doc.get("alg").and_then(Value::as_str), Some("ml-dsa-87"));
    assert_eq!(doc.get("custodian").and_then(Value::as_str), Some("alice"));
    assert_eq!(
        doc.get("key_id").and_then(Value::as_str).map(str::len),
        Some(128)
    );
    assert_eq!(
        doc.get("pk").and_then(Value::as_str).map(str::len),
        Some(ML_DSA_87_PUBLIC_KEY_LEN * 2)
    );

    // Negative: retired/unsupported/unknown algorithms, empty custodian, missing custody, bad hex.
    for args in [
        &["keys", "generate", "es256-presence", "alice", "--seed-hex", &seed_hex][..],
        &["keys", "generate", "unknown-alg", "alice", "--seed-hex", &seed_hex][..],
        &["keys", "generate", "ml-dsa-87", "", "--seed-hex", &seed_hex][..],
        &["keys", "generate", "ml-dsa-87", "alice"][..],
        &["keys", "generate", "ml-dsa-87", "alice", "--seed-hex", "zz"][..],
    ] {
        let out = run_affi(tmp.path(), args);
        assert!(
            !out.status.success(),
            "expected refusal for {args:?}, got: {}",
            combined_output(&out)
        );
        assert!(
            !String::from_utf8_lossy(&out.stdout).contains("\"pk\""),
            "refused invocation emitted pk for {args:?}"
        );
    }

    let empty_cust = run_affi(
        tmp.path(),
        &["keys", "generate", "ml-dsa-87", "", "--seed-hex", &seed_hex],
    );
    assert!(combined_output(&empty_cust).contains("REFUSED_CUSTODIAN"));

    let no_custody = run_affi(tmp.path(), &["keys", "generate", "ml-dsa-87", "alice"]);
    assert!(combined_output(&no_custody).contains("REFUSED_NO_CUSTODY"));
}

// ---------------------------------------------------------------------------
// Pair 9: Real `affi` CLI doctor + default-features trust-plane refusal fences
// ---------------------------------------------------------------------------

#[test]
fn pair_9_cli_doctor_and_trust_plane_feature_fences() {
    let tmp = must(tempfile::tempdir(), "tempdir");
    let receipts_dir = tmp.path().join("receipts");
    must(std::fs::create_dir_all(&receipts_dir), "mkdir receipts");
    let receipts_str = must(
        receipts_dir.to_str().ok_or("non-utf8 path"),
        "receipts path utf8",
    );
    let missing_dir = tmp.path().join("does-not-exist");
    let missing_str = must(
        missing_dir.to_str().ok_or("non-utf8 path"),
        "missing path utf8",
    );

    // Positive: `affi affi doctor` passes with existing --receipts dir.
    let doc_ok = run_affi(tmp.path(), &["affi", "doctor", "--receipts", receipts_str]);
    assert!(doc_ok.status.success(), "{}", combined_output(&doc_ok));
    assert!(String::from_utf8_lossy(&doc_ok.stdout).contains("genesis-seed-version:"));

    // Negative: `affi affi doctor` fails with IO_ERROR (4) on missing --receipts dir.
    let doc_fail = run_affi(tmp.path(), &["affi", "doctor", "--receipts", missing_str]);
    assert_eq!(doc_fail.status.code(), Some(exit_codes::IO_ERROR));
    assert!(String::from_utf8_lossy(&doc_fail.stdout).contains("receipt-store:"));

    // Fail-closed feature fences on default-features binary (no `crypto-trust` feature).
    for args in [
        &["keys", "list"][..],
        &["envelope", "list"][..],
        &["envelope", "verify", missing_str][..],
        &["evidence", "heads"][..],
    ] {
        let out = run_affi(tmp.path(), args);
        assert!(
            !out.status.success(),
            "expected REFUSED_UNSUPPORTED for {args:?}"
        );
        assert!(
            combined_output(&out).contains("REFUSED_UNSUPPORTED"),
            "missing REFUSED_UNSUPPORTED for {args:?}: {}",
            combined_output(&out)
        );
    }
}
