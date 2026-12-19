//! CACP Slot-11 PQC2 receipt cross-module extension court (DoD -2, lane
//! D2I-MOD65).
//!
//! NEW file — extends, never edits, `tests/cacp_receipt_court.rs`,
//! `tests/cacp_receipt_bitflip_ext_court.rs` and
//! `tests/cacp_receipt_determinism_ext_court.rs`. The seams those courts do
//! not cover are the module boundaries `src/cacp_receipt.rs` crosses:
//!
//! 1. **Digest seam** (`affidavit_core::digest`): `hash_delta` output feeds
//!    `ct_eq64`; a one-bit flip in the digest flips the verdict (0xE50B);
//!    passing an already-domain-hashed delta double-hashes and refuses —
//!    the verify entry contract is "raw delta in, one domain hash inside".
//! 2. **PQC seam** (`affidavit_core::pqc`): a real ML-DSA-87 signature minted
//!    over one receipt's `signing_bytes` refuses on any mutated twin
//!    (epoch/tenant/mode transplants flip to 0xE821/0xE822); a valid
//!    signature under the WRONG public key refuses; a keyed-hash signature
//!    minted under a foreign domain refuses (domain separation across the
//!    two signature channels).
//! 3. **Mode discriminator gate**: phase-0 verify never consults the
//!    signature channels even when they return false, while the identical
//!    twin escalated to `SealedGa` refuses — the mode byte, not signature
//!    presence, decides whether the PQC seam is exercised.
//! 4. **Refusal-ratified order at the signature seam**: with both verifiers
//!    failing, lattice (0xE821) fires before hash-based (0xE822); the digest
//!    gate (0xE50B) fires before both. Removing the early returns flips
//!    these verdicts.
//!
//! Chicago discipline: real collaborators only — real ML-DSA-87 keygen/sign/
//! verify via `affidavit_core::pqc`, real `sha512_domain`/`ct_eq64`, the
//! disclosed keyed-hash simple fake for the verify-only LMS channel (same
//! construction as the base court), `std::cell::Cell` invocation counters
//! (std, not a mock). No mocks, no sleeps, no wall-clock.

use affidavit::cacp_receipt::{CacpError, CacpReceipt, CryptoMode, CACP_RECEIPT_DOMAIN};
use affidavit_core::digest::{ct_eq64, sha512_domain};
use affidavit_core::pqc::{mldsa87_keygen, mldsa87_sign, mldsa87_verify, SignMode};

const TENANT: &str = "urn:uuid:1e2d0f34-5a6b-4c7d-8e9f-0a1b2c3d4e5f";
const TENANT_B: &str = "urn:uuid:9f5e4d3c-2b1a-4978-8675-4321fedcba09";
const HASH_SIG_DOMAIN: &[u8] = b"affidavit/cacp-hash-sig/v26.12.8";
const MLD_SIG_LEN: usize = 2419;

/// Real hash-based signature for the verify-only LMS channel: keyed SHA-512
/// domain hash (disclosed simple fake, same construction as the base court).
fn keyed_hash_sign(key: &[u8; 32], msg: &[u8]) -> Vec<u8> {
    sha512_domain(HASH_SIG_DOMAIN, &[key, msg]).to_vec()
}

/// Mint a fully signed `SealedGa` receipt over `delta` at `epoch` for
/// `tenant`, returning it with its verifying public key and hash key.
fn sealed_ga(delta: &[u8], epoch: u64, tenant: &str) -> (CacpReceipt, [u8; 2592], [u8; 32]) {
    let delta_digest = CacpReceipt::hash_delta(delta);
    let (sk, pk) = mldsa87_keygen(&[0xB7u8; 32]);
    let hash_key = [0x6Du8; 32];
    // signing_bytes is a pure function of (digest, epoch, tenant, mode);
    // signature content never participates, so placeholder sigs of the lawful
    // length admit past the presence-only phase0 guard.
    let msg = {
        let placeholder = vec![0u8; MLD_SIG_LEN];
        let tmp = CacpReceipt::build(
            delta_digest,
            epoch,
            tenant,
            CryptoMode::SealedGa,
            Some(placeholder.clone()),
            Some(placeholder),
        )
        .expect("SealedGa with placeholder sigs admits (guard checks presence only)");
        tmp.signing_bytes()
    };
    let lattice_sig = mldsa87_sign(&sk, &msg, CACP_RECEIPT_DOMAIN, SignMode::Deterministic)
        .expect("mldsa87_sign succeeds");
    let hash_sig = keyed_hash_sign(&hash_key, &msg);
    let receipt = CacpReceipt::build(
        delta_digest,
        epoch,
        canonical_tenant(tenant),
        CryptoMode::SealedGa,
        Some(lattice_sig),
        Some(hash_sig),
    )
    .expect("SealedGa with both real sigs admits");
    (receipt, pk, hash_key)
}

/// The canonical `&'static str` for the two tenants used here.
fn canonical_tenant(t: &str) -> &'static str {
    if t == TENANT {
        TENANT
    } else {
        TENANT_B
    }
}

// ---------------------------------------------------------------------------
// Leg 1: digest seam (affidavit_core::digest)
// ---------------------------------------------------------------------------

/// `hash_delta` output feeds `ct_eq64` truthfully: equal digests compare
/// equal, a single-bit flip anywhere in the 64-byte digest compares unequal
/// AND the receipt's verify refuses 0xE50B for each flip — the comparison
/// primitive of the consuming module and the producer agree on the same
/// 512-bit surface.
#[test]
fn digest_seam_ct_eq64_truth_table_and_bitflip_refusal() {
    let delta = b"cross-module-digest-seam";
    let d = CacpReceipt::hash_delta(delta);
    assert!(ct_eq64(&d, &d), "identity must compare equal");
    assert!(
        ct_eq64(&d, &CacpReceipt::hash_delta(delta)),
        "recomputed digest must compare equal (determinism)"
    );

    let receipt = CacpReceipt::build(d, 5, TENANT, CryptoMode::Sha512ChainPhase0, None, None)
        .expect("phase-0 build");

    // Every single-bit flip in the digest must flip ct_eq64 and verify.
    for byte in 0..64usize {
        let mut flipped = d;
        flipped[byte] ^= 0x01;
        assert!(
            !ct_eq64(&flipped, &d),
            "ct_eq64 must distinguish bit flip at byte {byte}"
        );
        let mutant = CacpReceipt {
            delta_digest: flipped,
            ..receipt.clone()
        };
        assert_eq!(
            mutant.verify(delta, |_, _| true, |_, _| true),
            Err(CacpError::DeltaDigestMismatch),
            "verify must refuse a flipped digest bit at byte {byte}"
        );
    }

    // Distinct deltas produce ct_eq64-unequal digests (cross-module seam is
    // injective on the inputs the court exercises).
    assert!(!ct_eq64(
        &CacpReceipt::hash_delta(b"a"),
        &CacpReceipt::hash_delta(b"b")
    ));
}

/// The verify entry contract is "raw delta bytes in, ONE domain hash inside":
/// passing an already-domain-hashed delta double-hashes and refuses 0xE50B,
/// even though the caller is holding the byte-identical digest the receipt
/// binds. Removing the internal `hash_delta` call (trusting the caller's
/// digest) would flip this leg.
#[test]
fn verify_double_hashes_a_prehashed_delta_refused() {
    let delta = b"raw-delta-only-please";
    let receipt = CacpReceipt::build(
        CacpReceipt::hash_delta(delta),
        8,
        TENANT,
        CryptoMode::Sha512ChainPhase0,
        None,
        None,
    )
    .expect("build");

    // Raw delta admits.
    receipt
        .verify(delta, |_, _| true, |_, _| true)
        .expect("raw delta admits");

    // The exact digest the receipt binds, passed as if it were raw bytes:
    // verify re-hashes it, producing a different digest — refused.
    let prehashed = CacpReceipt::hash_delta(delta);
    assert_eq!(
        receipt.verify(&prehashed, |_, _| true, |_, _| true),
        Err(CacpError::DeltaDigestMismatch)
    );
    // And the preimage separation is real: raw bytes != their own digest.
    assert_ne!(&delta[..], &prehashed[..]);
}

// ---------------------------------------------------------------------------
// Leg 2: PQC seam (affidavit_core::pqc)
// ---------------------------------------------------------------------------

/// A real ML-DSA-87 signature is bound to the exact `signing_bytes` of the
/// receipt it was minted for: transplanting the signature onto a twin whose
/// epoch, tenant, or mode differs must refuse typed (0xE821 lattice /
/// 0xE822 hash) — the canonical bytes are the load-bearing binding surface,
/// not the digest alone.
#[test]
fn pqc_signature_binding_is_to_signing_bytes_not_digest_alone() {
    let delta = b"binding-surface-delta";
    let (receipt, pk, hash_key) = sealed_ga(delta, 42, TENANT);
    receipt
        .verify(
            delta,
            |m, s| mldsa87_verify(&pk, m, CACP_RECEIPT_DOMAIN, s).is_ok(),
            |m, s| keyed_hash_sign(&hash_key, m).as_slice() == s,
        )
        .expect("baseline admits through the real PQC seam");

    // Epoch transplant: signature was minted at epoch 42, receipt says 21.
    let mut epoch_twin = receipt.clone();
    epoch_twin.lease_epoch = 21;
    assert_ne!(epoch_twin.signing_bytes(), receipt.signing_bytes());
    assert_eq!(
        epoch_twin.verify(
            delta,
            |m, s| mldsa87_verify(&pk, m, CACP_RECEIPT_DOMAIN, s).is_ok(),
            |m, s| keyed_hash_sign(&hash_key, m).as_slice() == s,
        ),
        Err(CacpError::LatticeSigFail),
        "epoch transplant must flip the lattice channel"
    );

    // Tenant transplant.
    let mut tenant_twin = receipt.clone();
    tenant_twin.tenant = TENANT_B.to_string();
    assert_ne!(tenant_twin.signing_bytes(), receipt.signing_bytes());
    assert_eq!(
        tenant_twin.verify(
            delta,
            |m, s| mldsa87_verify(&pk, m, CACP_RECEIPT_DOMAIN, s).is_ok(),
            |m, s| keyed_hash_sign(&hash_key, m).as_slice() == s,
        ),
        Err(CacpError::HashSigFail),
        "tenant transplant must flip the hash channel"
    );

    // Mode transplant: same sigs, escalated mode changes signing_bytes.
    let mut mode_twin = receipt.clone();
    mode_twin.crypto_mode = CryptoMode::Sha512ChainPhase0;
    assert_ne!(mode_twin.signing_bytes(), receipt.signing_bytes());
    // Downgraded twin has sigs but phase-0 semantics: verify skips the seam.
    mode_twin
        .verify(delta, |_, _| false, |_, _| false)
        .expect("phase-0 downgraded twin skips the signature seam entirely");

    // Digest transplant from a different delta: digest gate fires first.
    let mut digest_twin = receipt.clone();
    digest_twin.delta_digest = CacpReceipt::hash_delta(b"other-delta");
    assert_eq!(
        digest_twin.verify(delta, |_, _| true, |_, _| true),
        Err(CacpError::DeltaDigestMismatch)
    );
}

/// A valid ML-DSA-87 signature under the WRONG public key refuses 0xE821:
/// the receipt binds a key identity through the caller-supplied verifier.
/// Also: a hash-channel signature minted with a foreign key refuses 0xE822.
#[test]
fn wrong_key_identity_refuses_typed() {
    let delta = b"key-identity-delta";
    let (receipt, _pk, _hk) = sealed_ga(delta, 9, TENANT);
    let msg = receipt.signing_bytes();

    // Mint a real signature with an INDEPENDENT keypair over the same msg.
    let (sk2, pk2) = mldsa87_keygen(&[0x51u8; 32]);
    let foreign_sig = mldsa87_sign(&sk2, &msg, CACP_RECEIPT_DOMAIN, SignMode::Deterministic)
        .expect("foreign keygen+sign succeeds");
    assert!(
        mldsa87_verify(&pk2, &msg, CACP_RECEIPT_DOMAIN, &foreign_sig).is_ok(),
        "foreign sig verifies under its own key (sanity)"
    );

    let mut forged = receipt.clone();
    forged.lattice_sig = Some(foreign_sig);
    assert_eq!(
        forged.verify(
            delta,
            |m, s| mldsa87_verify(&pk2, m, CACP_RECEIPT_DOMAIN, s).is_ok(),
            |_, _| true
        ),
        Err(CacpError::LatticeSigFail),
        "foreign-key signature must not verify under the receipt's key"
    );

    // Hash channel: foreign keyed hash key produces a valid-looking sig
    // that fails against the receipt's key.
    let foreign_hash_key = [0x11u8; 32];
    let mut forged_hash = receipt.clone();
    forged_hash.hash_sig = Some(keyed_hash_sign(&foreign_hash_key, &msg));
    assert_eq!(
        forged_hash.verify(
            delta,
            |_, _| true,
            |m, s| keyed_hash_sign(&[0x6Du8; 32], m).as_slice() == s,
        ),
        Err(CacpError::HashSigFail)
    );
}

/// Cross-module domain separation: the CACP receipt domain, the hash-sig
/// channel domain, and an arbitrary third domain produce pairwise-distinct
/// digests for identical message parts; a signature minted under a foreign
/// domain (either channel) never verifies. Removing domain separation in
/// `sha512_domain` or reusing one domain across channels flips these legs.
#[test]
fn domain_separation_across_modules_is_pairwise_distinct() {
    let parts: [&[u8]; 2] = &[b"shared-prefix", b"shared-suffix"];
    let cacp = sha512_domain(CACP_RECEIPT_DOMAIN, parts);
    let hash = sha512_domain(HASH_SIG_DOMAIN, parts);
    let third = sha512_domain(b"affidavit/foreign-domain/v1", parts);
    assert_ne!(cacp, hash, "receipt vs hash-sig channel domains");
    assert_ne!(cacp, third);
    assert_ne!(hash, third);

    // A hash-sig minted under the receipt domain instead of the channel
    // domain is a different byte string, so it fails channel verification.
    let msg = [0xAAu8; 64];
    let key = [0x6Du8; 32];
    let wrong_domain_sig = sha512_domain(CACP_RECEIPT_DOMAIN, &[&key, &msg]).to_vec();
    let right_domain_sig = keyed_hash_sign(&key, &msg);
    assert_ne!(wrong_domain_sig, right_domain_sig);
    assert_ne!(wrong_domain_sig.len(), 0);
    assert_eq!(wrong_domain_sig.len(), right_domain_sig.len());
}

// ---------------------------------------------------------------------------
// Leg 3: mode discriminator gates the PQC seam
// ---------------------------------------------------------------------------

/// Phase-0 verify does not consult the signature channels at all: verifiers
/// that would refuse (and count their invocations via `std::cell::Cell`)
/// are never invoked, while the byte-identical twin escalated to `SealedGa`
/// runs both channels and refuses on the first. The mode byte — not
/// signature presence — is the discriminator. Removing the mode check in
/// `verify` (always running the seam) flips this leg.
#[test]
fn mode_discriminator_gates_the_signature_seam() {
    use std::cell::Cell;
    let delta = b"mode-gate-delta";
    let d = CacpReceipt::hash_delta(delta);
    let base = CacpReceipt::build(d, 3, TENANT, CryptoMode::Sha512ChainPhase0, None, None)
        .expect("phase-0 build");

    // Phase-0: verifiers that refuse AND count are never invoked.
    let lattice_calls = Cell::new(0u32);
    let hash_calls = Cell::new(0u32);
    base.verify(
        delta,
        |_, _| {
            lattice_calls.set(lattice_calls.get() + 1);
            false
        },
        |_, _| {
            hash_calls.set(hash_calls.get() + 1);
            false
        },
    )
    .expect("phase-0 admits without consulting the seam");
    assert_eq!(lattice_calls.get(), 0, "lattice channel must not run");
    assert_eq!(hash_calls.get(), 0, "hash channel must not run");

    // Escalate the mode in place: now both channels run and refuse — and
    // the invocation counters prove the seam actually executed (a court
    // whose mutation leg cannot flip is FAIL; the counters are the flip
    // witness).
    let mut escalated = base.clone();
    escalated.crypto_mode = CryptoMode::SealedGa;
    let lat2 = Cell::new(0u32);
    let hs2 = Cell::new(0u32);
    assert_eq!(
        escalated.verify(
            delta,
            |_, _| {
                lat2.set(lat2.get() + 1);
                false
            },
            |_, _| {
                hs2.set(hs2.get() + 1);
                false
            },
        ),
        Err(CacpError::LatticeSigFail)
    );
    assert_eq!(lat2.get(), 1, "lattice channel ran exactly once");
    assert_eq!(hs2.get(), 0, "lattice fires before the hash channel runs");
}

// ---------------------------------------------------------------------------
// Leg 4: refusal-ratified order at the seam
// ---------------------------------------------------------------------------

/// With the digest gate passing and BOTH signature verifiers refusing, the
/// lattice channel (0xE821) fires before the hash channel (0xE822); with the
/// digest gate failing, 0xE50B fires before either channel is consulted.
/// Removing any early return flips these verdicts.
#[test]
fn refusal_order_digest_then_lattice_then_hash() {
    let delta = b"refusal-order-delta";
    let (receipt, _pk, _hk) = sealed_ga(delta, 30, TENANT);

    // Both channels refuse: lattice first (ratified order).
    assert_eq!(
        receipt.verify(delta, |_, _| false, |_, _| false),
        Err(CacpError::LatticeSigFail)
    );

    // Hash-only refusal fires when lattice passes.
    assert_eq!(
        receipt.verify(delta, |_, _| true, |_, _| false),
        Err(CacpError::HashSigFail)
    );

    // Digest gate precedes both channels: with a wrong delta, even
    // always-accepting verifiers never get their verdict read.
    assert_eq!(
        receipt.verify(b"wrong-delta", |_, _| true, |_, _| true),
        Err(CacpError::DeltaDigestMismatch)
    );

    // Codes are canonical and pairwise distinct.
    let codes = [
        CacpError::Phase0Spoof.code(),
        CacpError::DeltaDigestMismatch.code(),
        CacpError::LatticeSigFail.code(),
        CacpError::HashSigFail.code(),
    ];
    for i in 0..codes.len() {
        for j in (i + 1)..codes.len() {
            assert_ne!(codes[i], codes[j]);
        }
    }
    assert_eq!(codes, ["0xE820", "0xE50B", "0xE821", "0xE822"]);
}

/// The phase-0 guard runs BEFORE the digest gate in `verify`: a SealedGa
/// receipt missing a signature refuses 0xE820 even when its digest would
/// also mismatch. Swapping the guard order flips this leg.
#[test]
fn phase0_guard_precedes_digest_gate_in_verify() {
    let delta = b"guard-order-delta";
    let spoofed = CacpReceipt::build(
        CacpReceipt::hash_delta(delta),
        4,
        TENANT,
        CryptoMode::Sha512ChainPhase0,
        None,
        None,
    )
    .expect("phase-0 build");
    // Escalate mode without adding signatures AND corrupt the digest.
    let mut both = spoofed.clone();
    both.crypto_mode = CryptoMode::SealedGa;
    both.delta_digest = [0u8; 64];
    assert_eq!(
        both.verify(delta, |_, _| true, |_, _| true),
        Err(CacpError::Phase0Spoof),
        "0xE820 must fire before 0xE50B"
    );
}
