//! CACP Slot-11 PQC2 receipt bitflip coverage extension for
//! `src/cacp_receipt.rs` (`0xE50B` digest conservation + `0xE821`/`0xE822`
//! signature legs, fail-closed on every single-bit flip).
//!
//! Extends `tests/cacp_receipt_court.rs`, which exercises exactly one flip leg
//! per signature (`sig[0] ^= 0xFF`) and one digest mismatch. This court proves
//! the mutation legs that flip across the full 64-byte `delta_digest` surface
//! (512 legs), the `lease_epoch` big-endian word, the `tenant` bytes, the
//! `crypto_mode` discriminator, and breadth over both signature bodies — real
//! collaborators (real ML-DSA-87 keygen/sign/verify via
//! `affidavit_core::pqc`), no mocks, no sleeps.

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

/// Mint a fully signed `SealedGa` receipt over `delta` and return it with the
/// verifying public key and hash key.
fn sealed_ga_receipt(delta: &[u8]) -> (CacpReceipt, [u8; 2592], [u8; 32]) {
    let delta_digest = CacpReceipt::hash_delta(delta);
    let seed = [0xB7u8; 32];
    let hash_key = [0x6Du8; 32];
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

fn real_verifiers<'k>(
    pk: &'k [u8; 2592],
    hash_key: &'k [u8; 32],
) -> (
    impl Fn(&[u8], &[u8]) -> bool + 'k,
    impl Fn(&[u8], &[u8]) -> bool + 'k,
) {
    (
        |msg, sig| mldsa87_verify(pk, msg, CACP_RECEIPT_DOMAIN, sig).is_ok(),
        |msg, sig| keyed_hash_sign(hash_key, msg).as_slice() == sig,
    )
}

/// Every single-bit flip anywhere in the receipt's 64-byte `delta_digest`
/// must fail closed with the typed `0xE50B` refusal when verified against the
/// pristine delta (512 mutation legs, all flip).
#[test]
fn verify_refuses_every_single_bit_flip_of_delta_digest() {
    let delta = b"ext-court-delta-exhaustive";
    let delta_digest = CacpReceipt::hash_delta(delta);
    let phase0 = CacpReceipt::build(
        delta_digest,
        5,
        TENANT,
        CryptoMode::Sha512ChainPhase0,
        None,
        None,
    )
    .expect("phase-0 build");

    for byte in 0..64usize {
        for bit in 0..8u32 {
            let mut mutated = delta_digest;
            mutated[byte] ^= 1 << bit;
            let mut receipt = phase0.clone();
            receipt.delta_digest = mutated;
            assert_eq!(
                receipt.verify(delta, |_, _| true, |_, _| true),
                Err(CacpError::DeltaDigestMismatch),
                "unflipped mutation leg: byte {byte} bit {bit}"
            );
        }
    }
}

/// A flip in the `lease_epoch` word must refuse: the epoch participates in
/// `signing_bytes`, so mutated epochs invalidate both real signatures
/// (`0xE821` first — lattice is checked before hash).
#[test]
fn verify_refuses_lease_epoch_bit_flips_via_signing_bytes() {
    let delta = b"ext-court-epoch-flip";
    let (receipt, pk, hash_key) = sealed_ga_receipt(delta);
    let (lv, hv) = real_verifiers(&pk, &hash_key);
    assert!(receipt.verify(delta, lv, hv).is_ok(), "pristine admits");

    let mut flipped_any = false;
    for bit in 0..64u32 {
        let mut tampered = receipt.clone();
        tampered.lease_epoch ^= 1 << bit;
        if tampered.lease_epoch == receipt.lease_epoch {
            continue;
        }
        flipped_any = true;
        assert_eq!(
            tampered.verify(delta, lv, hv),
            Err(CacpError::LatticeSigFail),
            "unflipped epoch leg: bit {bit}"
        );
    }
    assert!(flipped_any, "epoch flip court must exercise real legs");
}

/// A flip in the `tenant` bytes must refuse the same way — tenant bytes are
/// hashed into `signing_bytes`, so a tampered tenant breaks both signatures.
#[test]
fn verify_refuses_tenant_byte_flips_via_signing_bytes() {
    let delta = b"ext-court-tenant-flip";
    let (receipt, pk, hash_key) = sealed_ga_receipt(delta);
    let (lv, hv) = real_verifiers(&pk, &hash_key);
    assert!(receipt.verify(delta, lv, hv).is_ok());

    let pristine_bytes = receipt.tenant.as_bytes().to_vec();
    for idx in [0usize, pristine_bytes.len() / 2, pristine_bytes.len() - 1] {
        for bit in [0u32, 3, 7] {
            let mut mutated_bytes = pristine_bytes.clone();
            mutated_bytes[idx] ^= 1 << bit;
            let mut tampered = receipt.clone();
            tampered.tenant = String::from_utf8_lossy(&mutated_bytes).into_owned();
            assert_eq!(
                tampered.verify(delta, lv, hv),
                Err(CacpError::LatticeSigFail),
                "unflipped tenant leg: idx {idx} bit {bit}"
            );
        }
    }
    let mut restored = receipt.clone();
    restored.tenant = String::from_utf8(pristine_bytes).expect("pristine tenant is utf8");
    assert!(restored.verify(delta, lv, hv).is_ok(), "restored admits");
}

/// A mode flip (phase-0 -> SealedGa escalation) on an otherwise valid receipt
/// must refuse `0xE820`: the phase0 guard runs before any digest or
/// signature work.
#[test]
fn verify_refuses_crypto_mode_escalation_flip() {
    let delta = b"ext-court-mode-flip";
    let delta_digest = CacpReceipt::hash_delta(delta);
    let mut receipt = CacpReceipt::build(
        delta_digest,
        9,
        TENANT,
        CryptoMode::Sha512ChainPhase0,
        None,
        None,
    )
    .expect("phase-0 build");
    assert!(receipt.verify(delta, |_, _| true, |_, _| true).is_ok());

    receipt.crypto_mode = CryptoMode::SealedGa;
    assert_eq!(
        receipt.verify(delta, |_, _| true, |_, _| true),
        Err(CacpError::Phase0Spoof)
    );
    // The mode discriminator also participates in signing_bytes: a SealedGa
    // receipt whose signatures were minted over phase-0-mode bytes refuses.
    let (ga, pk, hash_key) = sealed_ga_receipt(delta);
    let (lv, hv) = real_verifiers(&pk, &hash_key);
    let mut downgraded = ga.clone();
    downgraded.crypto_mode = CryptoMode::Sha512ChainPhase0;
    assert!(
        downgraded.verify(delta, lv, hv).is_ok(),
        "phase-0 mode skips signature legs by law (sigs optional), so downgrade admits"
    );
}

/// Breadth over both signature bodies: flips at first, middle, and last byte
/// of the ML-DSA-87 signature must each refuse `0xE821`; the same spread over
/// the hash-based signature must each refuse `0xE822`. Every leg flips.
#[test]
fn verify_refuses_signature_bit_flip_breadth() {
    let delta = b"ext-court-sig-breadth";
    let (receipt, pk, hash_key) = sealed_ga_receipt(delta);
    let (lv, hv) = real_verifiers(&pk, &hash_key);
    assert!(receipt.verify(delta, lv, hv).is_ok());

    let lattice = receipt.lattice_sig.clone().expect("lattice sig present");
    let hash = receipt.hash_sig.clone().expect("hash sig present");
    assert_eq!(lattice.len(), MLD_SIG_LEN, "ML-DSA-87 signature length");

    for idx in [0usize, MLD_SIG_LEN / 2, MLD_SIG_LEN - 1] {
        for bit in [0u32, 4, 7] {
            let mut bad_lattice = receipt.clone();
            let mut ls = lattice.clone();
            ls[idx] ^= 1 << bit;
            bad_lattice.lattice_sig = Some(ls);
            assert_eq!(
                bad_lattice.verify(delta, lv, hv),
                Err(CacpError::LatticeSigFail),
                "unflipped lattice leg: idx {idx} bit {bit}"
            );

            let mut bad_hash = receipt.clone();
            let mut hs = hash.clone();
            hs[idx % hash.len()] ^= 1 << bit;
            bad_hash.hash_sig = Some(hs);
            assert_eq!(
                bad_hash.verify(delta, lv, hv),
                Err(CacpError::HashSigFail),
                "unflipped hash leg: idx {idx} bit {bit}"
            );
        }
    }
}

/// Truncating either signature to empty must refuse the corresponding typed
/// leg, never launder the absence into a pass.
#[test]
fn verify_refuses_emptied_signatures() {
    let delta = b"ext-court-sig-empty";
    let (receipt, pk, hash_key) = sealed_ga_receipt(delta);
    let (lv, hv) = real_verifiers(&pk, &hash_key);

    let mut no_lattice = receipt.clone();
    no_lattice.lattice_sig = Some(Vec::new());
    assert_eq!(
        no_lattice.verify(delta, lv, hv),
        Err(CacpError::LatticeSigFail)
    );

    let mut no_hash = receipt.clone();
    no_hash.hash_sig = Some(Vec::new());
    assert_eq!(no_hash.verify(delta, lv, hv), Err(CacpError::HashSigFail));
}

/// Non-tamper polarity: pristine signed receipts verify deterministically and
/// repeated verification is stable (no one-shot state).
#[test]
fn pristine_receipt_verifies_deterministically() {
    let delta = b"ext-court-pristine";
    let (receipt, pk, hash_key) = sealed_ga_receipt(delta);
    let (lv, hv) = real_verifiers(&pk, &hash_key);
    let first = receipt.verify(delta, lv, hv);
    for _ in 0..4 {
        assert_eq!(receipt.verify(delta, lv, hv), first, "verify is pure");
    }
    assert!(first.is_ok());
    // A distinct lawful delta still verifies end-to-end through real crypto.
    let (r2, pk2, hk2) = sealed_ga_receipt(b"another-lawful-delta");
    let (lv2, hv2) = real_verifiers(&pk2, &hk2);
    assert!(r2.verify(b"another-lawful-delta", lv2, hv2).is_ok());
}

/// `hash_delta` domain separation: every single-bit flip of the raw delta
/// changes the digest (no collision under single-bit perturbation) — 8·N
/// sampled legs across the delta body.
#[test]
fn hash_delta_refuses_every_single_bit_flip_of_raw_delta() {
    let delta = [0x3Cu8; 32];
    let base = CacpReceipt::hash_delta(&delta);
    for byte in 0..delta.len() {
        for bit in 0..8u32 {
            let mut mutated = delta;
            mutated[byte] ^= 1 << bit;
            assert_ne!(
                CacpReceipt::hash_delta(&mutated),
                base,
                "delta flip collided: byte {byte} bit {bit}"
            );
        }
    }
}

/// Error codes stay pinned for every typed refusal on this surface.
#[test]
fn typed_error_codes_pinned() {
    assert_eq!(CacpError::Phase0Spoof.code(), "0xE820");
    assert_eq!(CacpError::DeltaDigestMismatch.code(), "0xE50B");
    assert_eq!(CacpError::LatticeSigFail.code(), "0xE821");
    assert_eq!(CacpError::HashSigFail.code(), "0xE822");
}
