//! Format-fence extension court (lane D2I-MOD64, DoD -2) for
//! `src/cacp_receipt.rs`.
//!
//! Covers the fail-closed format fences the sibling courts leave open:
//!
//! - Display literals of the typed refusals (only the `.code()` strings were
//!   pinned before; the human-readable `Display` text drifted silently).
//! - The phase0 guard is presence-only — an EMPTY (zero-length) signature
//!   passes `build`, and the same empty body must then fail the real
//!   signature verification with the typed `0xE821`/`0xE822`, never a spoof
//!   or a pass. (Flips if the guard starts content-checking, or if verify's
//!   `is_some_and` is weakened to skip empty bodies.)
//! - The phase-0 format carries signature material lawfully — sigs present
//!   in `Sha512ChainPhase0` mode admit at `build` AND the verifiers must
//!   still not run (mode, not presence, gates verification).
//! - Whole-digest substitution: replacing the 64-byte `delta_digest` with a
//!   different LAWFUL `hash_delta` digest refuses `0xE50B` (a format fence
//!   distinct from the bitflip court's per-bit legs).
//! - Exact constant pins: the domain string and the spoof code are byte-level
//!   law, not incidental strings.
//!
//! Chicago discipline: real ML-DSA-87 keygen/sign/verify
//! (`affidavit_core::pqc`), the disclosed real keyed-SHA-512 signer for the
//! verify-only LMS leg (same construction as the sibling courts — not a
//! mock), no sleeps. DCAT=false. No build is run by this lane — the
//! coordinator gate compiles and runs it.

use affidavit::cacp_receipt::{CacpError, CacpReceipt, CryptoMode, CACP_RECEIPT_DOMAIN};
use affidavit_core::digest::sha512_domain;
use affidavit_core::pqc::{mldsa87_keygen, mldsa87_sign, mldsa87_verify, SignMode};

const TENANT: &str = "urn:uuid:1e2d0f34-5a6b-4c7d-8e9f-0a1b2c3d4e5f";
const MLD_SIG_LEN: usize = 2419;

/// Real hash-based signature for the verify-only LMS leg: keyed SHA-512
/// domain hash (disclosed simple fake, same construction as the base court).
fn keyed_hash_sign(key: &[u8; 32], msg: &[u8]) -> Vec<u8> {
    sha512_domain(b"affidavit/cacp-hash-sig/v26.12.8", &[key, msg]).to_vec()
}

fn keyed_hash_verify(key: &[u8; 32], msg: &[u8], sig: &[u8]) -> bool {
    keyed_hash_sign(key, msg).as_slice() == sig
}

/// Mint a fully signed `SealedGa` receipt over `delta`; returns the receipt,
/// its verifying public key and the hash key.
fn sealed_ga_receipt(delta: &[u8]) -> (CacpReceipt, [u8; 2592], [u8; 32]) {
    let delta_digest = CacpReceipt::hash_delta(delta);
    let seed = [0x64u8; 32];
    let hash_key = [0x24u8; 32];
    // signing_bytes is a pure function of (digest, epoch, tenant, mode);
    // signature content never participates, so placeholder sigs of the lawful
    // length admit past the presence-only phase0 guard.
    let msg = {
        let placeholder = vec![0u8; MLD_SIG_LEN];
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
    let (sk, pk) = mldsa87_keygen(&seed);
    let lattice_sig = mldsa87_sign(&sk, &msg, CACP_RECEIPT_DOMAIN, SignMode::Deterministic)
        .expect("mldsa87_sign succeeds");
    let hash_sig = keyed_hash_sign(&hash_key, &msg);
    let receipt = CacpReceipt::build(
        delta_digest,
        42,
        TENANT,
        CryptoMode::SealedGa,
        Some(lattice_sig),
        Some(hash_sig),
    )
    .expect("SealedGa with both real sigs admits");
    (receipt, pk, hash_key)
}

/// Every typed refusal's human-readable Display literal is pinned. A
/// warn-and-reword mutation flips this leg.
#[test]
fn d2i64_display_literals_pinned() {
    assert_eq!(
        CacpError::Phase0Spoof.to_string(),
        "cacp phase0 spoof: SealedGa without dual signatures (0xE820)"
    );
    assert_eq!(
        CacpError::DeltaDigestMismatch.to_string(),
        "cacp delta digest mismatch (0xE50B)"
    );
    assert_eq!(
        CacpError::LatticeSigFail.to_string(),
        "cacp lattice signature failed (0xE821)"
    );
    assert_eq!(
        CacpError::HashSigFail.to_string(),
        "cacp hash-based signature failed (0xE822)"
    );
    // Code and Display agree on the embedded code string: every variant's
    // Display carries its own `.code()` substring (self-consistency fence).
    let all = [
        CacpError::Phase0Spoof,
        CacpError::DeltaDigestMismatch,
        CacpError::LatticeSigFail,
        CacpError::HashSigFail,
    ];
    for e in all {
        assert!(
            e.to_string().contains(e.code()),
            "Display for {:?} lost its embedded code {}",
            e,
            e.code()
        );
    }
}

/// Phase0 guard is presence-only at `build`: an EMPTY (zero-length) signature
/// body is lawful shape at construction, and the same empty body is then
/// refused by the REAL signature verification with the typed
/// `0xE821`/`0xE822` — never a pass, never a spoof.
#[test]
fn d2i64_empty_signature_body_admits_build_refused_at_verify() {
    let d = CacpReceipt::hash_delta(b"d2i64-empty-sig-body");
    let receipt = CacpReceipt::build(
        d,
        5,
        TENANT,
        CryptoMode::SealedGa,
        Some(Vec::new()),
        Some(Vec::new()),
    )
    .expect("presence-only guard admits zero-length sig bodies");

    let (pk, hash_key) = {
        let (sk, pk) = mldsa87_keygen(&[0xE1u8; 32]);
        let _ = sk;
        (pk, [0xE2u8; 32])
    };
    let lv = |msg: &[u8], sig: &[u8]| mldsa87_verify(&pk, msg, CACP_RECEIPT_DOMAIN, sig).is_ok();
    let hv = |msg: &[u8], sig: &[u8]| keyed_hash_verify(&hash_key, msg, sig);

    // Delta checks pass, then the lattice verifier runs against the empty
    // body and fails typed.
    let got = receipt.verify(b"d2i64-empty-sig-body", lv, hv);
    assert_eq!(
        got,
        Err(CacpError::LatticeSigFail),
        "empty lattice body refused typed"
    );
    assert_eq!(got.unwrap_err().code(), "0xE821");

    // Symmetry: a receipt whose lattice body is real but whose hash body is
    // empty fails on the HASH leg, proving the empty-body fence is per-leg,
    // not a single shared check.
    let (full_receipt, pk2, hk2) = sealed_ga_receipt(b"d2i64-empty-sig-body");
    let mut mixed = full_receipt;
    mixed.hash_sig = Some(Vec::new());
    let got2 = mixed.verify(
        b"d2i64-empty-sig-body",
        |m, s| mldsa87_verify(&pk2, m, CACP_RECEIPT_DOMAIN, s).is_ok(),
        |m, s| keyed_hash_verify(&hk2, m, s),
    );
    assert_eq!(
        got2,
        Err(CacpError::HashSigFail),
        "empty hash body refused typed"
    );
    assert_eq!(got2.unwrap_err().code(), "0xE822");
}

/// The phase-0 format carries signature material lawfully: sigs present in
/// `Sha512ChainPhase0` mode admit at `build`, and the signature verifiers
/// must still NOT run — the MODE, not signature presence, gates verification.
#[test]
fn d2i64_phase0_mode_with_signatures_present_still_skips_verification() {
    let d = CacpReceipt::hash_delta(b"d2i64-phase0-with-sigs");
    let sigs = (Some(vec![0x11u8; 32]), Some(vec![0x22u8; 32]));

    let receipt = CacpReceipt::build(d, 9, TENANT, CryptoMode::Sha512ChainPhase0, sigs.0, sigs.1)
        .expect("phase-0 admits with sigs present");

    // The verifiers must not run: any invocation is a fence break, so the
    // closures panic (the base court pins this for the None case; here the
    // sigs are PRESENT, proving it is the mode that gates).
    let verdict = receipt.verify(
        b"d2i64-phase0-with-sigs",
        |_, _| panic!("lattice verifier must not run in phase-0 mode"),
        |_, _| panic!("hash verifier must not run in phase-0 mode"),
    );
    assert_eq!(verdict, Ok(()));

    // Digest conservation still holds in this shape: a tampered expected
    // delta is refused typed even with sigs present.
    assert_eq!(
        receipt.verify(b"tampered", |_, _| true, |_, _| true),
        Err(CacpError::DeltaDigestMismatch)
    );
}

/// Whole-digest substitution fence: replacing the 64-byte `delta_digest`
/// with a DIFFERENT LAWFUL `hash_delta` digest (same format, wrong content)
/// refuses `0xE50B`. Distinct from the bitflip court's per-bit legs: both the
/// pristine and the substituted digests are well-formed domain digests.
#[test]
fn d2i64_wholesale_digest_substitution_refused() {
    let delta_true = b"d2i64-wholesale-delta-true";
    let delta_other = b"d2i64-wholesale-delta-other";
    let (receipt, pk, hash_key) = sealed_ga_receipt(delta_true);

    // The substituted receipt keeps every other field identical and swaps in
    // a lawful digest over a different delta.
    let mut substituted = receipt.clone();
    substituted.delta_digest = CacpReceipt::hash_delta(delta_other);
    let lv = |m: &[u8], s: &[u8]| mldsa87_verify(&pk, m, CACP_RECEIPT_DOMAIN, s).is_ok();
    let hv = |m: &[u8], s: &[u8]| keyed_hash_verify(&hash_key, m, s);

    assert_eq!(
        substituted.verify(delta_true, lv, hv),
        Err(CacpError::DeltaDigestMismatch),
        "lawful-format digest substitution must refuse typed"
    );

    // The pristine receipt over its own delta still admits — the fence is
    // keyed to the bound delta, not to digest well-formedness.
    assert_eq!(receipt.verify(delta_true, lv, hv), Ok(()));

    // Substitution direction is symmetric: verify the substituted receipt
    // against ITS delta refuses too — the receipt's signature was minted over
    // the TRUE digest's canonical bytes, and the canonical bytes include the
    // digest, so the lattice leg must fail as well.
    let wrong_base = substituted.verify(delta_other, lv, hv);
    assert_ne!(
        wrong_base,
        Ok(()),
        "signature over true canonical bytes must not admit"
    );
}

/// Exact constant pins: the domain string and the spoof code are byte-level
/// law. A domain rotation or code renumbering flips this leg.
#[test]
fn d2i64_constants_pinned_byte_exact() {
    assert_eq!(
        CACP_RECEIPT_DOMAIN, b"affidavit/cacp-receipt/v26.12.8",
        "receipt domain string rotated"
    );
    assert_eq!(affidavit::cacp_receipt::PHASE0_SPOOF_CODE, "0xE820");
    // Mode discriminants in the canonical bytes: phase-0 = 0, SealedGa = 1.
    let d = CacpReceipt::hash_delta(b"d2i64-mode-discriminants");
    let phase0 = CacpReceipt::build(d, 1, TENANT, CryptoMode::Sha512ChainPhase0, None, None)
        .expect("phase-0 build");
    let ga = CacpReceipt::build(
        d,
        1,
        TENANT,
        CryptoMode::SealedGa,
        Some(vec![1u8]),
        Some(vec![2u8]),
    )
    .expect("sealed ga build");
    let p0 = sha512_domain(
        CACP_RECEIPT_DOMAIN,
        &[&[1u8], &d, &1u64.to_be_bytes(), TENANT.as_bytes(), &[0u8]],
    );
    let p1 = sha512_domain(
        CACP_RECEIPT_DOMAIN,
        &[&[1u8], &d, &1u64.to_be_bytes(), TENANT.as_bytes(), &[1u8]],
    );
    assert_eq!(phase0.signing_bytes(), p0, "phase-0 mode byte is 0");
    assert_eq!(ga.signing_bytes(), p1, "SealedGa mode byte is 1");
}
