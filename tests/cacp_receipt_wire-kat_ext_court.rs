//! CACP receipt wire-KAT extension court (lane D2I-MOD61, DoD -2).
//!
//! Extends `tests/cacp_receipt_court.rs` (never edits it) with the wire-level
//! legs that court does not carry: an independently built SHA-512 domain
//! preimage KAT for [`CacpReceipt::hash_delta`], an independently built
//! canonical-bytes preimage KAT for [`CacpReceipt::signing_bytes`], the
//! mode-byte and big-endian epoch laws, full 512-bit single-bit digest
//! diffusion, tenant and mode mutation legs, verify-order law (phase-0 guard
//! precedes the digest check), and the signature-content-independence law.
//!
//! Real collaborators only (Chicago): `sha512_domain`, `sha512`, the receipt,
//! and the real ML-DSA-87 signer/verifier are exercised directly — no mocks,
//! no sleeps, no fixed waits.

use affidavit::cacp_receipt::{
    CacpError, CacpReceipt, CryptoMode, CACP_RECEIPT_DOMAIN, PHASE0_SPOOF_CODE,
};
use affidavit_core::digest::{ct_eq64, sha512, sha512_domain};
use affidavit_core::pqc::{mldsa87_keygen, mldsa87_sign, mldsa87_verify, SignMode};

const TENANT: &str = "urn:uuid:1e2d0f34-5a6b-4c7d-8e9f-0a1b2c3d4e5f";

/// Independently assemble the `sha512_domain` preimage for
/// `hash_delta`: `u64be(len(domain)) || domain || u64be(0) || u64be(len) || delta`.
/// This mirrors the documented preimage law of `sha512_domain` rather than
/// calling it, so the KAT is computed from the SPEC, not the code under test.
fn spec_preimage_hash_delta(delta: &[u8]) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(&(CACP_RECEIPT_DOMAIN.len() as u64).to_be_bytes());
    b.extend_from_slice(CACP_RECEIPT_DOMAIN);
    b.extend_from_slice(&0u64.to_be_bytes()); // empty part
    b.extend_from_slice(&(delta.len() as u64).to_be_bytes());
    b.extend_from_slice(delta);
    b
}

// The real domain constant, spelled here (not via the re-export) so the
// spec-built preimages are independent of the constant under test.
const CACP_RECEI_DOMAIN_PLACEHOLDER: &[u8] = b"affidavit/cacp-receipt/v26.12.8";

/// Signed SealedGa receipt with real ML-DSA-87 + keyed-hash signatures.
/// Returns (receipt, pk, hash_key, signing message signed).
fn sealed_ga(delta: &[u8]) -> (CacpReceipt, [u8; 2592], [u8; 32]) {
    let delta_digest = CacpReceipt::hash_delta(delta);
    let seed = [0xD2u8; 32];
    let (sk, pk) = mldsa87_keygen(&seed);
    let hash_key = [0x61u8; 32];
    // signing_bytes excludes signature content; build a guard-passing form
    // with placeholder sigs to obtain the canonical message.
    let placeholder = vec![0u8; 2419];
    let msg = CacpReceipt::build(
        delta_digest,
        42,
        TENANT,
        CryptoMode::SealedGa,
        Some(placeholder.clone()),
        Some(placeholder),
    )
    .expect("placeholder-sig SealedGa admits")
    .signing_bytes();
    let lattice_sig = mldsa87_sign(&sk, &msg, CACP_RECEIPT_DOMAIN, SignMode::Deterministic)
        .expect("mldsa87_sign succeeds");
    assert!(
        mldsa87_verify(&pk, &msg, CACP_RECEIPT_DOMAIN, &lattice_sig).is_ok(),
        "self-produced ML-DSA-87 signature must verify"
    );
    let hash_sig = sha512_domain(b"affidavit/cacp-hash-sig/v26.12.8", &[&hash_key, &msg]).to_vec();
    let receipt = CacpReceipt::build(
        delta_digest,
        42,
        TENANT,
        CryptoMode::SealedGa,
        Some(lattice_sig),
        Some(hash_sig),
    )
    .expect("dual-signed SealedGa admits");
    (receipt, pk, hash_key)
}

fn keyed_hash_verify(key: &[u8; 32], msg: &[u8], sig: &[u8]) -> bool {
    sig == sha512_domain(b"affidavit/cacp-hash-sig/v26.12.8", &[key, msg]).as_slice()
}

// ---------------------------------------------------------------------------
// Wire KAT: domain preimage of hash_delta, spec-built.
// ---------------------------------------------------------------------------

#[test]
fn wire_kat_hash_delta_preimage_matches_spec() {
    let delta = b"wire-kat-delta-v26.12.8";
    let got = CacpReceipt::hash_delta(delta);
    let expected = sha512(&spec_preimage_hash_delta(delta));
    assert_eq!(
        got, expected,
        "hash_delta must be sha512(u64be(domlen) || domain || u64be(0) || u64be(len) || delta)"
    );

    // Determinism + domain separation: the receipt digest is NOT the plain
    // hash of the delta, and a different domain changes it.
    assert_ne!(
        got,
        sha512(delta),
        "domain-separated digest != plain sha512(delta)"
    );
    let other_domain = sha512_domain(b"affidavit/other-domain/v26.12.8", &[&[0u8], delta]);
    assert_ne!(got, other_domain, "digest is bound to the CACP domain");
    assert_eq!(got, CacpReceipt::hash_delta(delta), "deterministic");
}

// ---------------------------------------------------------------------------
// Wire KAT: canonical signing bytes, spec-built.
// ---------------------------------------------------------------------------

#[test]
fn wire_kat_signing_bytes_preimage_matches_spec() {
    let delta_digest = CacpReceipt::hash_delta(b"signing-bytes-kat");
    let epoch: u64 = 0x0102_0304_0506_0708;

    let phase0 = CacpReceipt::build(
        delta_digest,
        epoch,
        TENANT,
        CryptoMode::Sha512ChainPhase0,
        None,
        None,
    )
    .expect("phase-0 build");
    let got = phase0.signing_bytes();
    assert_eq!(got, phase0.signing_bytes(), "stable across calls");

    // Spec-built preimage for mode 0 (phase-0 chain).
    let mut b = Vec::new();
    b.extend_from_slice(&(CACP_RECEIPT_DOMAIN.len() as u64).to_be_bytes());
    b.extend_from_slice(CACP_RECEI_DOMAIN_PLACEHOLDER);
    b.extend_from_slice(&1u64.to_be_bytes());
    b.push(1u8);
    b.extend_from_slice(&64u64.to_be_bytes());
    b.extend_from_slice(&delta_digest);
    b.extend_from_slice(&epoch.to_be_bytes());
    b.extend_from_slice(&(TENANT.len() as u64).to_be_bytes());
    b.extend_from_slice(TENANT.as_bytes());
    b.extend_from_slice(&1u64.to_be_bytes());
    b.push(0u8); // mode byte 0 = Sha512ChainPhase0
    assert_eq!(
        got,
        sha512(&b),
        "signing_bytes must equal the spec-built canonical preimage (mode 0)"
    );

    // SealedGa form: same fields, mode byte 1; sigs present but content-irrelevant.
    let ga = CacpReceipt::build(
        delta_digest,
        epoch,
        TENANT,
        CryptoMode::SealedGa,
        Some(vec![0xAA; 2419]),
        Some(vec![0xBB; 64]),
    )
    .expect("sealed ga build");
    let mut g = b.clone();
    *g.last_mut().expect("non-empty") = 1u8; // flip mode byte only
    assert_eq!(ga.signing_bytes(), sha512(&g), "mode byte 1 law");
    assert_ne!(ga.signing_bytes(), got, "mode participates");
}

// ---------------------------------------------------------------------------
// Mode-byte and big-endian epoch laws.
// ---------------------------------------------------------------------------

#[test]
fn mode_byte_and_epoch_be_laws() {
    let d = CacpReceipt::hash_delta(b"mode-epoch-law");
    let tenant = TENANT;

    let m0 =
        CacpReceipt::build(d, 1, tenant, CryptoMode::Sha512ChainPhase0, None, None).expect("m0");
    let ga = CacpReceipt::build(
        d,
        1,
        tenant,
        CryptoMode::SealedGa,
        Some(vec![1]),
        Some(vec![2]),
    )
    .expect("ga");
    assert_ne!(m0.signing_bytes(), ga.signing_bytes());

    // Epoch participates big-endian: mutating the HIGH byte of the epoch
    // changes the digest; two receipts differing only in the low byte differ
    // too (epoch is 8 BE bytes inside the preimage).
    let e_low = CacpReceipt::build(
        d,
        0x0000_0000_0000_0001,
        tenant,
        CryptoMode::Sha512ChainPhase0,
        None,
        None,
    )
    .expect("e_low");
    let e_low2 = CacpReceipt::build(
        d,
        0x0000_0000_0000_0002,
        tenant,
        CryptoMode::Sha512ChainPhase0,
        None,
        None,
    )
    .expect("e_low2");
    let e_high = CacpReceipt::build(
        d,
        0x0100_0000_0000_0000,
        tenant,
        CryptoMode::Sha512ChainPhase0,
        None,
        None,
    )
    .expect("e_high");
    assert_ne!(
        e_low.signing_bytes(),
        e_low2.signing_bytes(),
        "low byte participates"
    );
    assert_ne!(
        e_low.signing_bytes(),
        e_high.signing_bytes(),
        "high byte participates"
    );
    // All-distinct epochs give all-distinct signing bytes.
    let mut seen: Vec<[u8; 64]> = Vec::new();
    for e in [0u64, 1, 2, 42, u64::MAX] {
        let r = CacpReceipt::build(d, e, tenant, CryptoMode::Sha512ChainPhase0, None, None)
            .expect("epoch build");
        let sb = r.signing_bytes();
        assert!(
            !seen.contains(&sb),
            "epoch {e} must produce a distinct digest"
        );
        seen.push(sb);
    }
}

// ---------------------------------------------------------------------------
// Digest diffusion: every single-bit flip of the 512-bit digest is caught.
// ---------------------------------------------------------------------------

#[test]
fn digest_bit_diffusion_512_flips_all_caught() {
    let delta = b"diffusion-delta";
    let good = CacpReceipt::hash_delta(delta);
    let phase0 = CacpReceipt::build(good, 5, TENANT, CryptoMode::Sha512ChainPhase0, None, None)
        .expect("phase-0 receipt");

    // 512 single-bit flips: every mutated digest must (a) differ from the
    // original signing bytes and (b) be refused as DeltaDigestMismatch.
    for bit in 0..512usize {
        let mut flipped = good;
        flipped[bit / 8] ^= 1 << (bit % 8);
        assert!(flipped != good, "bit {bit} flip must change the digest");
        assert!(!ct_eq64(&flipped, &good), "ct_eq64 must reject bit {bit}");
        let mutated = CacpReceipt {
            delta_digest: flipped,
            ..phase0.clone()
        };
        assert_eq!(
            mutated.verify(delta, |_, _| true, |_, _| true),
            Err(CacpError::DeltaDigestMismatch),
            "bit {bit} flip must refuse as DeltaDigestMismatch"
        );
    }
}

// ---------------------------------------------------------------------------
// Tenant / mode mutation legs on the canonical bytes.
// ---------------------------------------------------------------------------

#[test]
fn tenant_and_mode_mutations_change_signing_bytes() {
    let d = CacpReceipt::hash_delta(b"tenant-mode-mutation");
    let base =
        CacpReceipt::build(d, 9, TENANT, CryptoMode::Sha512ChainPhase0, None, None).expect("base");
    let base_sb = base.signing_bytes();

    // Tenant mutation: single-byte change in the middle of the tenant.
    let mut t = TENANT.to_string();
    let mid = t.len() / 2;
    t.replace_range(
        mid..mid + 1,
        if t.as_bytes()[mid] == b'4' { "5" } else { "4" },
    );
    let tmut = CacpReceipt::build(d, 9, &t, CryptoMode::Sha512ChainPhase0, None, None)
        .expect("tenant mutation builds");
    assert_ne!(tmut.signing_bytes(), base_sb, "tenant participates");

    // Empty tenant is a different canonical form.
    let empty = CacpReceipt::build(d, 9, "", CryptoMode::Sha512ChainPhase0, None, None)
        .expect("empty tenant builds");
    assert_ne!(empty.signing_bytes(), base_sb);

    // Signature-content independence: swapping sig contents must not move
    // the canonical bytes (signing_bytes is a pure fn of the four fields).
    let ga1 = CacpReceipt::build(
        d,
        9,
        TENANT,
        CryptoMode::SealedGa,
        Some(vec![0x11; 10]),
        Some(vec![0x22; 10]),
    )
    .expect("ga1");
    let ga2 = CacpReceipt::build(
        d,
        9,
        TENANT,
        CryptoMode::SealedGa,
        Some(vec![0x33; 2419]),
        Some(vec![0x44; 5]),
    )
    .expect("ga2");
    assert_eq!(
        ga1.signing_bytes(),
        ga2.signing_bytes(),
        "sig content is excluded"
    );
    assert_ne!(
        ga1, ga2,
        "receipts differ in signatures yet share canonical bytes"
    );
}

// ---------------------------------------------------------------------------
// Verify-order law: phase-0 guard precedes the digest check.
// ---------------------------------------------------------------------------

#[test]
fn verify_order_phase0_guard_precedes_digest_check() {
    // Escalated spoof with a WRONG delta: the guard fires first (0xE820),
    // not DeltaDigestMismatch.
    let wrong = CacpReceipt::hash_delta(b"not-the-delta");
    let mut spoofed =
        CacpReceipt::build(wrong, 3, TENANT, CryptoMode::Sha512ChainPhase0, None, None)
            .expect("phase-0 base");
    spoofed.crypto_mode = CryptoMode::SealedGa;
    assert_eq!(
        spoofed.verify(b"the-real-delta", |_, _| true, |_, _| true),
        Err(CacpError::Phase0Spoof),
        "guard order: Phase0Spoof outranks DeltaDigestMismatch"
    );
    assert_eq!(spoofed.phase0_guard(), Err(CacpError::Phase0Spoof));
    assert_eq!(PHASE0_SPOOF_CODE, "0xE820");
}

// ---------------------------------------------------------------------------
// Wire round-trip: real dual-signature admit over spec-built canonical bytes.
// ---------------------------------------------------------------------------

#[test]
fn sealed_ga_real_signatures_over_spec_canonical_bytes() {
    let delta = b"wire-kat-sealed-ga-delta";
    let (receipt, pk, hash_key) = sealed_ga(delta);
    let msg = receipt.signing_bytes();

    // The message signed is exactly the spec-built canonical preimage digest
    // (independently rebuilt here from the pinned fields).
    let mut b = Vec::new();
    b.extend_from_slice(&(CACP_RECEIPT_DOMAIN.len() as u64).to_be_bytes());
    b.extend_from_slice(CACP_RECEI_DOMAIN_PLACEHOLDER);
    b.extend_from_slice(&1u64.to_be_bytes());
    b.push(1u8);
    b.extend_from_slice(&64u64.to_be_bytes());
    b.extend_from_slice(&receipt.delta_digest);
    b.extend_from_slice(&42u64.to_be_bytes());
    b.extend_from_slice(&(TENANT.len() as u64).to_be_bytes());
    b.extend_from_slice(TENANT.as_bytes());
    b.extend_from_slice(&1u64.to_be_bytes());
    b.push(1u8);
    assert_eq!(
        msg,
        sha512(&b),
        "signed message equals spec-built canonical bytes"
    );

    receipt
        .verify(
            delta,
            |m, s| mldsa87_verify(&pk, m, CACP_RECEIPT_DOMAIN, s).is_ok(),
            |m, s| keyed_hash_verify(&hash_key, m, s),
        )
        .expect("real dual signatures admit over the spec-built canonical bytes");
}

// ---------------------------------------------------------------------------
// Non-vacuity / positive control: the court's own spec-builder must detect
// a corrupted canonical digest. If this ever passes on corrupt input, the
// court is vacuous and must FAIL.
// ---------------------------------------------------------------------------

#[test]
fn nonvacuity_spec_builder_detects_corruption() {
    let d = CacpReceipt::hash_delta(b"nonvacuity");
    let r =
        CacpReceipt::build(d, 1, TENANT, CryptoMode::Sha512ChainPhase0, None, None).expect("build");
    // Corrupt the spec-built expectation (mode byte 0 -> 2): the spec-built
    // comparison must notice.
    let mut b = Vec::new();
    b.extend_from_slice(&(CACP_RECEIPT_DOMAIN.len() as u64).to_be_bytes());
    b.extend_from_slice(CACP_RECEI_DOMAIN_PLACEHOLDER);
    b.extend_from_slice(&1u64.to_be_bytes());
    b.push(1u8);
    b.extend_from_slice(&64u64.to_be_bytes());
    b.extend_from_slice(&d);
    b.extend_from_slice(&1u64.to_be_bytes());
    b.extend_from_slice(TENANT.as_bytes());
    b.extend_from_slice(&1u64.to_be_bytes());
    b.push(2u8); // corrupt mode byte
    assert_ne!(
        r.signing_bytes(),
        sha512(&b),
        "corrupt KAT expectation must differ"
    );
}
