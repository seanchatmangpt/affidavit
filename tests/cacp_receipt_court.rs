//! CACP Slot-11 PQC2 receipt court.
//!
//! Real collaborators (Chicago): the admit path runs real ML-DSA-87 keygen,
//! sign and verify from `affidavit_core::pqc` over real canonical bytes. The
//! hash-based (LMS) leg has no in-tree signer (verify-only surface), so the
//! court uses a real SHA-512 keyed signature (simple deterministic function of
//! key and message, built on `affidavit_core::digest`) as the disclosed simple
//! fake — not a mock. Mutations must flip: spoof, digest mismatch, tamper.

use affidavit::cacp_receipt::{
    CacpError, CacpReceipt, CryptoMode, CACP_RECEIPT_DOMAIN, PHASE0_SPOOF_CODE,
};
use affidavit_core::digest::sha512_domain;
use affidavit_core::pqc::{
    mldsa87_keygen, mldsa87_sign, mldsa87_verify, SignMode,
};

const TENANT: &str = "urn:uuid:1e2d0f34-5a6b-4c7d-8e9f-0a1b2c3d4e5f";

/// Real hash-based signature: keyed SHA-512 domain hash over the message.
/// Simple fake for the verify-only LMS leg (disclosed; not a mock).
fn keyed_hash_sign(key: &[u8; 32], msg: &[u8]) -> Vec<u8> {
    sha512_domain(b"affidavit/cacp-hash-sig/v26.12.8", &[key, msg]).to_vec()
}

fn keyed_hash_verify(key: &[u8; 32], msg: &[u8], sig: &[u8]) -> bool {
    keyed_hash_sign(key, msg).as_slice() == sig
}

fn sealed_ga_receipt(delta: &[u8]) -> (CacpReceipt, [u8; 2592], [u8; 32]) {
    let delta_digest = CacpReceipt::hash_delta(delta);
    let seed = [7u8; 32];
    let (sk, pk) = mldsa87_keygen(&seed);
    let hash_key = [9u8; 32];
    let receipt = CacpReceipt::build(
        delta_digest,
        42,
        TENANT,
        CryptoMode::SealedGa,
        None,
        None,
    );
    // Signature material is attached only after the guard passes on the
    // populated form; build the signed receipt directly here.
    // signing_bytes is a pure fn of digest/epoch/tenant/mode (sigs excluded),
    // but the MODE participates — sign over the SealedGa-mode bytes, obtained
    // by building the SealedGa form with placeholder sigs (same length as the
    // real ML-DSA-87 signature) whose content is irrelevant to signing_bytes.
    let placeholder = vec![0u8; 2419]; // ML-DSA-87 deterministic signature length
    let msg = {
        let tmp = CacpReceipt::build(
            delta_digest,
            42,
            TENANT,
            CryptoMode::SealedGa,
            Some(placeholder.clone()),
            Some(placeholder),
        )
        .expect("SealedGa with placeholder sigs admits (guard checks presence only)");
        tmp.signing_bytes()
    };
    let lattice_sig = mldsa87_sign(&sk, &msg, CACP_RECEIPT_DOMAIN, SignMode::Deterministic)
        .expect("mldsa87_sign succeeds");
    assert!(
        mldsa87_verify(&pk, &msg, CACP_RECEIPT_DOMAIN, &lattice_sig).is_ok(),
        "self-produced ML-DSA-87 signature must verify"
    );
    let hash_sig = keyed_hash_sign(&hash_key, &msg);
    (
        CacpReceipt::build(
            delta_digest,
            42,
            tenant_str(),
            CryptoMode::SealedGa,
            Some(lattice_sig),
            Some(hash_sig),
        )
        .expect("SealedGa with both sigs admits"),
        pk,
        hash_key,
    )
}

fn tenant_str() -> &'static str {
    TENANT
}

#[test]
fn phase0_admit_path_green() {
    let delta = b"delta-canonical-bytes-phase0";
    let delta_digest = CacpReceipt::hash_delta(delta);

    // Unsigned phase-0 receipt admits.
    let phase0 = CacpReceipt::build(
        delta_digest,
        7,
        TENANT,
        CryptoMode::Sha512ChainPhase0,
        None,
        None,
    )
    .expect("phase-0 without signatures is lawful");
    phase0
        .verify(
            delta,
            |_, _| panic!("lattice verifier must not run in phase-0 mode"),
            |_, _| panic!("hash verifier must not run in phase-0 mode"),
        )
        .expect("phase-0 verify admits without invoking signature verifiers");

    // Fully signed SealedGa receipt admits through real ML-DSA-87 verify.
    let (receipt, pk, hash_key) = sealed_ga_receipt(delta);
    let receipt2 = receipt.clone();
    receipt
        .verify(
            delta,
            |msg, sig| mldsa87_verify(&pk, msg, CACP_RECEIPT_DOMAIN, sig).is_ok(),
            |msg, sig| keyed_hash_verify(&hash_key, msg, sig),
        )
        .expect("SealedGa with real dual signatures admits");
    assert_eq!(receipt, receipt2);
}

#[test]
fn sealed_ga_without_dual_sigs_refused_0xE820() {
    let delta_digest = CacpReceipt::hash_delta(b"x");

    // Missing hash signature.
    let e1 = CacpReceipt::build(
        delta_digest,
        1,
        TENANT,
        CryptoMode::SealedGa,
        Some(vec![1, 2, 3]),
        None,
    )
    .expect_err("SealedGa without hash sig must refuse");
    assert_eq!(e1, CacpError::Phase0Spoof);
    assert_eq!(e1.code(), PHASE0_SPOOF_CODE);
    assert_eq!(e1.code(), "0xE820");

    // Missing lattice signature.
    let e2 = CacpReceipt::build(
        delta_digest,
        1,
        TENANT,
        CryptoMode::SealedGa,
        None,
        Some(vec![1, 2, 3]),
    )
    .expect_err("SealedGa without lattice sig must refuse");
    assert_eq!(e2, CacpError::Phase0Spoof);

    // Neither signature.
    let e3 = CacpReceipt::build(
        delta_digest,
        1,
        TENANT,
        CryptoMode::SealedGa,
        None,
        None,
    )
    .expect_err("SealedGa without any sig must refuse");
    assert_eq!(e3.code(), "0xE820");

    // Verify-side refuses the same way when a receipt is hand-mutilated.
    let mut spoofed = CacpReceipt::build(
        delta_digest,
        1,
        TENANT,
        CryptoMode::Sha512ChainPhase0,
        None,
        None,
    )
    .expect("phase-0 base receipt");
    spoofed.crypto_mode = CryptoMode::SealedGa; // escalate mode without sigs
    assert_eq!(spoofed.phase0_guard(), Err(CacpError::Phase0Spoof));
    assert_eq!(
        spoofed.verify(b"x", |_, _| true, |_, _| true),
        Err(CacpError::Phase0Spoof)
    );
}

#[test]
fn delta_digest_mismatch_is_typed() {
    let delta = b"true-delta";
    let other = b"tampered-delta";
    let (receipt, pk, hash_key) = sealed_ga_receipt(delta);
    let err = receipt
        .verify(
            other,
            |msg, sig| mldsa87_verify(&pk, msg, CACP_RECEIPT_DOMAIN, sig).is_ok(),
            |msg, sig| keyed_hash_verify(&hash_key, msg, sig),
        )
        .expect_err("mismatched delta must refuse");
    assert_eq!(err, CacpError::DeltaDigestMismatch);
    assert_eq!(err.code(), "0xE50B");

    // Phase-0 receipts type the mismatch too (digest check precedes sig work).
    let phase0 = CacpReceipt::build(
        CacpReceipt::hash_delta(delta),
        3,
        TENANT,
        CryptoMode::Sha512ChainPhase0,
        None,
        None,
    )
    .expect("phase-0 build");
    assert_eq!(
        phase0.verify(other, |_, _| true, |_, _| true),
        Err(CacpError::DeltaDigestMismatch)
    );
}

#[test]
fn tampered_signatures_refused_typed() {
    let delta = b"delta-tamper-court";
    let (receipt, pk, hash_key) = sealed_ga_receipt(delta);
    let msg = receipt.signing_bytes();

    // Corrupt lattice sig -> LatticeSigFail.
    let mut bad_lattice = receipt.clone();
    let mut ls = bad_lattice.lattice_sig.clone().expect("lattice sig present");
    ls[0] ^= 0xFF;
    bad_lattice.lattice_sig = Some(ls);
    assert_eq!(
        bad_lattice.verify(
            delta,
            |m, s| mldsa87_verify(&pk, m, CACP_RECEIPT_DOMAIN, s).is_ok(),
            |m, s| keyed_hash_verify(&hash_key, m, s),
        ),
        Err(CacpError::LatticeSigFail)
    );
    assert_eq!(msg, receipt.signing_bytes(), "signing bytes untouched");

    // Corrupt hash sig -> HashSigFail.
    let mut bad_hash = receipt.clone();
    let mut hs = bad_hash.hash_sig.clone().expect("hash sig present");
    hs[0] ^= 0xFF;
    bad_hash.hash_sig = Some(hs);
    assert_eq!(
        bad_hash.verify(
            delta,
            |m, s| mldsa87_verify(&pk, m, CACP_RECEIPT_DOMAIN, s).is_ok(),
            |m, s| keyed_hash_verify(&hash_key, m, s),
        ),
        Err(CacpError::HashSigFail)
    );
}

#[test]
fn determinism_same_inputs_same_bytes() {
    let delta = b"deterministic-delta";
    let d = CacpReceipt::hash_delta(delta);

    let a = CacpReceipt::build(d, 11, TENANT, CryptoMode::Sha512ChainPhase0, None, None)
        .expect("build a");
    let b = CacpReceipt::build(d, 11, TENANT, CryptoMode::Sha512ChainPhase0, None, None)
        .expect("build b");
    assert_eq!(a.signing_bytes(), b.signing_bytes());
    assert_eq!(a.signing_bytes(), a.signing_bytes());
    assert_eq!(a, b);

    // Digest computation itself is deterministic and domain-separated.
    assert_eq!(CacpReceipt::hash_delta(delta), CacpReceipt::hash_delta(delta));
    assert_ne!(
        CacpReceipt::hash_delta(delta),
        CacpReceipt::hash_delta(b"different")
    );
    // Mode participates in the canonical bytes (SealedGa bytes differ).
    let ga = CacpReceipt::build(
        d,
        11,
        TENANT,
        CryptoMode::SealedGa,
        Some(vec![1]),
        Some(vec![2]),
    )
    .expect("sealed ga build");
    assert_ne!(ga.signing_bytes(), a.signing_bytes());
}
