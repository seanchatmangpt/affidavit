//! Doc-truth extension court for `src/cacp_receipt.rs` (lane D2I-MOD66, DoD -2).
//!
//! Every doc comment is a hypothesis; each leg below converts one documented
//! claim into a measured receipt, with mutation legs that flip. Complements
//! (never edits) `tests/cacp_receipt_court.rs` (admit path over real
//! ML-DSA-87), `tests/cacp_receipt_bitflip_ext_court.rs` (exhaustive flip
//! breadth), and `tests/cacp_receipt_determinism_ext_court.rs`
//! (determinism), which already cover the wire legs; this court pins the
//! documented constants, Display literals, guard laws, and the verify
//! contract's message identity and error ordering.
//!
//! Real collaborators only (Chicago): real `affidavit_core::pqc`
//! ML-DSA-87 keygen/sign/verify; the verify-only LMS leg uses the same
//! disclosed keyed-SHA-512 simple fake construction as the base court —
//! not a mock. No sleeps.
//!
//! Co-tenancy: no co-tenant module touched; this is a NEW file in `tests/`.

use affidavit::cacp_receipt::{
    CacpError, CacpReceipt, CryptoMode, CACP_RECEIPT_DOMAIN, PHASE0_SPOOF_CODE,
};
use affidavit_core::digest::sha512_domain;
use affidavit_core::pqc::{mldsa87_keygen, mldsa87_sign, mldsa87_verify, SignMode};

const TENANT: &str = "urn:uuid:1e2d0f34-5a6b-4c7d-8e9f-0a1b2c3d4e5f";

/// Real hash-based signature for the verify-only LMS leg: keyed SHA-512
/// domain hash (disclosed simple fake, same construction as the base court).
fn keyed_hash_sign(key: &[u8; 32], msg: &[u8]) -> Vec<u8> {
    sha512_domain(b"affidavit/cacp-hash-sig/v26.12.8", &[key, msg]).to_vec()
}

/// Independent re-derivation of the documented canonical signing bytes:
/// sha512_domain(domain, [0x01 || delta_digest || u64be(epoch) || tenant ||
/// mode_byte]), mode_byte = 0 (phase0) / 1 (sealedga).
fn rederive_signing_bytes(
    delta_digest: &[u8; 64],
    lease_epoch: u64,
    tenant: &str,
    mode: CryptoMode,
) -> [u8; 64] {
    let mode_byte: u8 = match mode {
        CryptoMode::Sha512ChainPhase0 => 0,
        CryptoMode::SealedGa => 1,
    };
    sha512_domain(
        CACP_RECEIPT_DOMAIN,
        &[
            &[1u8],
            delta_digest,
            &lease_epoch.to_be_bytes(),
            tenant.as_bytes(),
            &[mode_byte],
        ],
    )
}

/// Mint a fully signed `SealedGa` receipt over `delta` with real ML-DSA-87
/// and the keyed-hash fake; returns (receipt, verifying pk, hash key).
fn sealed_ga_receipt(delta: &[u8]) -> (CacpReceipt, [u8; 2592], [u8; 32]) {
    let delta_digest = CacpReceipt::hash_delta(delta);
    let seed = [0xD6u8; 32];
    let (sk, pk) = mldsa87_keygen(&seed);
    let hash_key = [0x71u8; 32];
    let msg = rederive_signing_bytes(&delta_digest, 42, TENANT, CryptoMode::SealedGa);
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
    .expect("sealed GA receipt with both signatures builds");
    (receipt, pk, hash_key)
}

/// Doc claim (module doc + `PHASE0_SPOOF_CODE`): the phase-0 spoof code is
/// exactly the literal "0xE820", surfaced both as the constant and as the
/// `code()` of the typed error, and the Display string is the documented
/// literal.
#[test]
fn doc_truth_phase0_spoof_code_literal() {
    assert_eq!(PHASE0_SPOOF_CODE, "0xE820");
    assert_eq!(CacpError::Phase0Spoof.code(), "0xE820");
    assert_eq!(
        CacpError::Phase0Spoof.to_string(),
        "cacp phase0 spoof: SealedGa without dual signatures (0xE820)"
    );
}

/// Doc claim (`CacpError::code` doc: machine-readable code strings): each
/// variant maps to its documented code and the Display string embeds that
/// exact code (mutation leg: a variant whose Display dropped its code fails).
#[test]
fn doc_truth_error_codes_and_display_literals() {
    let cases = [
        (CacpError::Phase0Spoof, "0xE820"),
        (CacpError::DeltaDigestMismatch, "0xE50B"),
        (CacpError::LatticeSigFail, "0xE821"),
        (CacpError::HashSigFail, "0xE822"),
    ];
    for (e, want) in cases {
        assert_eq!(e.code(), want, "code for {:?}", e);
        assert!(
            e.to_string().contains(want),
            "Display embeds code: {} vs {}",
            e,
            want
        );
    }
}

/// Doc claim (module doc): the domain separator is
/// `affidavit/cacp-receipt/v26.12.8` — byte-pinned; and `hash_delta` computes
/// through `sha512_domain(domain, [&[0u8], delta])`, so the digest is a pure
/// function of the delta alone: deterministic, delta-sensitive (mutation
/// leg), and collision-free over the pinned corpus.
#[test]
fn doc_truth_domain_constant_and_hash_delta_law() {
    assert_eq!(
        CACP_RECEIPT_DOMAIN,
        &b"affidavit/cacp-receipt/v26.12.8"[..],
        "domain separator byte-truth"
    );
    let corpus: Vec<Vec<u8>> = vec![
        b"".to_vec(),
        b"delta-a".to_vec(),
        b"delta-b".to_vec(),
        vec![0u8; 64],
        vec![0xFFu8; 128],
    ];
    for d in &corpus {
        assert_eq!(
            CacpReceipt::hash_delta(d),
            CacpReceipt::hash_delta(d),
            "deterministic for {d:?}"
        );
        assert_eq!(
            CacpReceipt::hash_delta(d),
            sha512_domain(CACP_RECEIPT_DOMAIN, &[&[0u8], d]),
            "hash_delta = sha512_domain(domain, [0x00 || delta])"
        );
    }
    // Mutation leg: single-bit flips in the delta flip the digest.
    let base = CacpReceipt::hash_delta(b"delta-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxx");
    for i in [0usize, 17, 34] {
        let mut d = b"delta-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxx".to_vec();
        d[i] ^= 0x80;
        assert_ne!(
            base,
            CacpReceipt::hash_delta(&d),
            "bit flip at byte {i} must change the delta digest"
        );
    }
    // Distinct corpus entries never collide.
    for (i, a) in corpus.iter().enumerate() {
        for b in corpus.iter().skip(i + 1) {
            assert_ne!(
                CacpReceipt::hash_delta(a),
                CacpReceipt::hash_delta(b),
                "digest collision between {a:?} and {b:?}"
            );
        }
    }
}

/// Doc claim (`signing_bytes`): canonical bytes are a pure function of
/// (delta_digest, lease_epoch, tenant, crypto_mode) — the receipt's own
/// `signing_bytes()` equals the independent re-derivation of the documented
/// preimage, and flipping exactly one component flips the bytes (mutation
/// legs), including the documented mode discriminator (0 vs 1).
#[test]
fn doc_truth_signing_bytes_pure_function_of_tuple() {
    let dd = CacpReceipt::hash_delta(b"d1");

    // Phase-0 receipt is constructible without signatures (guard permits).
    let phase0 = CacpReceipt::build(dd, 42, TENANT, CryptoMode::Sha512ChainPhase0, None, None)
        .expect("phase-0 receipt with no signatures builds");
    assert_eq!(
        phase0.signing_bytes(),
        rederive_signing_bytes(&dd, 42, TENANT, CryptoMode::Sha512ChainPhase0),
        "signing_bytes matches the documented preimage (phase0)"
    );

    let sealed = CacpReceipt::build(
        dd,
        42,
        TENANT,
        CryptoMode::SealedGa,
        Some(vec![0xAA; 32]),
        Some(vec![0xBB; 32]),
    )
    .expect("sealed GA with both signature bodies builds");
    assert_eq!(
        sealed.signing_bytes(),
        rederive_signing_bytes(&dd, 42, TENANT, CryptoMode::SealedGa),
        "signing_bytes matches the documented preimage (sealed GA)"
    );
    // Signature bodies are opaque: they do NOT feed the canonical bytes.
    let sealed_alt = CacpReceipt::build(
        dd,
        42,
        TENANT,
        CryptoMode::SealedGa,
        Some(vec![0xCC; 40]),
        Some(vec![0xDD; 24]),
    )
    .expect("alt signature bodies build");
    assert_eq!(
        sealed.signing_bytes(),
        sealed_alt.signing_bytes(),
        "opaque signature bodies do not feed the canonical bytes"
    );

    // Mutation legs: one-component flips flip the bytes.
    let base = sealed.signing_bytes();
    let mut dd2 = dd;
    dd2[0] ^= 0x01;
    let flip_digest = CacpReceipt::build(
        dd2,
        42,
        TENANT,
        CryptoMode::SealedGa,
        Some(vec![0xAA; 32]),
        Some(vec![0xBB; 32]),
    )
    .expect("flip digest receipt builds");
    assert_ne!(base, flip_digest.signing_bytes(), "delta flip flips bytes");

    let flip_epoch = CacpReceipt::build(
        dd,
        43,
        TENANT,
        CryptoMode::SealedGa,
        Some(vec![0xAA; 32]),
        Some(vec![0xBB; 32]),
    )
    .expect("epoch flip receipt builds");
    assert_ne!(base, flip_epoch.signing_bytes(), "epoch flip flips bytes");

    let flip_tenant = CacpReceipt::build(
        dd,
        42,
        "urn:uuid:ffffffff-ffff-4fff-8fff-ffffffffffff",
        CryptoMode::SealedGa,
        Some(vec![0xAA; 32]),
        Some(vec![0xBB; 32]),
    )
    .expect("tenant flip receipt builds");
    assert_ne!(base, flip_tenant.signing_bytes(), "tenant flip flips bytes");

    assert_ne!(
        phase0.signing_bytes(),
        base,
        "mode discriminator (0 vs 1) flips bytes"
    );
}

/// Doc claim (`phase0_guard` / module doc): "a receipt claiming SealedGa MUST
/// carry both signatures" — missing either (or both) refuses with
/// `Phase0Spoof` (`0xE820`) at construction AND at guard/verify time, while
/// the phase-0 mode permits empty signatures. Mutation legs on each missing
/// side.
#[test]
fn doc_truth_phase0_dual_signature_law() {
    let dd = CacpReceipt::hash_delta(b"guard");
    // SealedGa, neither signature: refused at build.
    assert_eq!(
        CacpReceipt::build(dd, 1, TENANT, CryptoMode::SealedGa, None, None),
        Err(CacpError::Phase0Spoof)
    );
    // SealedGa, lattice only: refused (mutation leg, missing hash side).
    assert_eq!(
        CacpReceipt::build(
            dd,
            1,
            TENANT,
            CryptoMode::SealedGa,
            Some(vec![1, 2, 3]),
            None
        ),
        Err(CacpError::Phase0Spoof)
    );
    // SealedGa, hash only: refused (mutation leg, missing lattice side).
    assert_eq!(
        CacpReceipt::build(
            dd,
            1,
            TENANT,
            CryptoMode::SealedGa,
            None,
            Some(vec![1, 2, 3])
        ),
        Err(CacpError::Phase0Spoof)
    );
    // The guard itself refuses the same way on a hand-assembled struct.
    let open = CacpReceipt::build(dd, 1, TENANT, CryptoMode::Sha512ChainPhase0, None, None)
        .expect("phase0 base builds");
    let mut spoofed = open.clone();
    spoofed.crypto_mode = CryptoMode::SealedGa;
    assert_eq!(spoofed.phase0_guard(), Err(CacpError::Phase0Spoof));
    assert_eq!(
        spoofed.verify(b"guard", |_, _| true, |_, _| true),
        Err(CacpError::Phase0Spoof)
    );
    // Phase-0 mode: signatures optional — Ok.
    assert!(open.phase0_guard().is_ok());
    // Phase-0 with signatures is also lawful (optional, not forbidden).
    let signed_phase0 = CacpReceipt::build(
        dd,
        1,
        TENANT,
        CryptoMode::Sha512ChainPhase0,
        Some(vec![9]),
        Some(vec![8]),
    )
    .expect("phase0 with signatures builds");
    assert!(signed_phase0.phase0_guard().is_ok());
}

/// Doc claim (`verify`): "Re-hashes the expected delta with hash_delta and
/// compares via constant-time ct_eq64" — verify succeeds only when the
/// expected delta hashes to the stored digest; a wrong expected delta refuses
/// with `DeltaDigestMismatch` (0xE50B) before any signature leg runs
/// (mutation leg), and the digest mismatch is detected even in phase-0 mode.
#[test]
fn doc_truth_verify_delta_rehash_law() {
    let delta = b"verified-delta";
    let (receipt, _pk, _hk) = sealed_ga_receipt(delta);
    // Happy path: exact expected delta.
    assert_eq!(receipt.verify(delta, |_, _| true, |_, _| true), Ok(()));
    // Wrong expected delta: 0xE50B.
    assert_eq!(
        receipt.verify(b"other-delta", |_, _| true, |_, _| true),
        Err(CacpError::DeltaDigestMismatch)
    );
    // Ordering: a digest mismatch short-circuits even with verifiers that
    // would fail — the digest error is returned, not a signature error.
    assert_eq!(
        receipt.verify(b"other-delta", |_, _| false, |_, _| false),
        Err(CacpError::DeltaDigestMismatch)
    );
    // Phase-0 with a wrong delta also refuses with 0xE50B (no sig legs run).
    let dd = CacpReceipt::hash_delta(b"phase0-delta");
    let p0 = CacpReceipt::build(dd, 7, TENANT, CryptoMode::Sha512ChainPhase0, None, None)
        .expect("phase0 builds");
    assert_eq!(p0.verify(b"phase0-delta", |_, _| true, |_, _| true), Ok(()));
    assert_eq!(
        p0.verify(b"wrong", |_, _| true, |_, _| true),
        Err(CacpError::DeltaDigestMismatch)
    );
}

/// Doc claim (`verify`): for `SealedGa`, both verifiers receive
/// `(signing_bytes, signature)` — the message handed to the verifiers is
/// exactly the receipt's canonical signing bytes (not the raw delta, not the
/// delta digest), and lattice is checked before hash-based (error ordering
/// 0xE821 before 0xE822). Runs over real ML-DSA-87 keygen/sign/verify.
#[test]
fn doc_truth_verify_message_identity_and_sig_ordering() {
    let delta = b"msg-identity-delta";
    let (receipt, pk, hash_key) = sealed_ga_receipt(delta);
    let expected_msg = receipt.signing_bytes();

    // Real lattice verification over the real signing bytes passes.
    let lattice_ok =
        |msg: &[u8], sig: &[u8]| mldsa87_verify(&pk, msg, CACP_RECEIPT_DOMAIN, sig).is_ok();
    let hash_ok = |msg: &[u8], sig: &[u8]| keyed_hash_sign(&hash_key, msg).as_slice() == sig;
    assert_eq!(receipt.verify(delta, lattice_ok, hash_ok), Ok(()));

    // Message identity: a verifier that only accepts the canonical signing
    // bytes accepts; a verifier that is handed anything else (raw delta,
    // delta digest) fails — proving what verify() actually feeds it.
    let raw_delta = delta.to_vec();
    let dd = CacpReceipt::hash_delta(delta).to_vec();
    assert!(
        !receipt
            .verify(delta, |msg, _| raw_delta.as_slice() == msg, |_, _| true)
            .is_ok(),
        "verify must not hand the raw delta as the message"
    );
    assert!(
        !receipt
            .verify(delta, |msg, _| dd.as_slice() == msg, |_, _| true)
            .is_ok(),
        "verify must not hand the bare delta digest as the message"
    );
    assert!(
        receipt
            .verify(delta, |msg, _| msg == expected_msg.as_slice(), |_, _| true)
            .is_ok(),
        "verify hands exactly signing_bytes() as the message"
    );

    // Ordering: failing lattice with a failing hash returns LatticeSigFail
    // (0xE821), not HashSigFail — lattice is checked first.
    assert_eq!(
        receipt.verify(delta, |_, _| false, |_, _| false),
        Err(CacpError::LatticeSigFail)
    );
    // Mutation leg: a good lattice over a tampered message fails.
    let tampered_msg: [u8; 64] = {
        let mut m = receipt.signing_bytes();
        m[0] ^= 0x01;
        m
    };
    let bad_lattice_sig = mldsa87_sign(
        &mldsa87_keygen(&[0x00u8; 32]).0,
        &tampered_msg,
        CACP_RECEIPT_DOMAIN,
        SignMode::Deterministic,
    )
    .expect("mldsa87_sign succeeds");
    assert_eq!(
        receipt.verify(
            delta,
            |msg, _| { mldsa87_verify(&pk, msg, b"ctx", &bad_lattice_sig).is_ok() },
            |_, _| true
        ),
        Err(CacpError::LatticeSigFail)
    );
}

/// Doc claim (`build`): the tenant is bound verbatim as the `urn:uuid:` string
/// the caller supplied (deterministic binding, no normalization), and two
/// receipts differing only in tenant are distinct while two receipts from the
/// same tuple are equal (PartialEq law on the documented tuple).
#[test]
fn doc_truth_tenant_binding_and_eq_law() {
    let dd = CacpReceipt::hash_delta(b"tenant");
    let a = CacpReceipt::build(dd, 5, TENANT, CryptoMode::Sha512ChainPhase0, None, None)
        .expect("a builds");
    let b = CacpReceipt::build(dd, 5, TENANT, CryptoMode::Sha512ChainPhase0, None, None)
        .expect("b builds");
    assert_eq!(a, b, "same tuple => equal receipts");
    assert_eq!(a.tenant, TENANT, "tenant bound verbatim");
    let c = CacpReceipt::build(
        dd,
        5,
        "urn:uuid:00000000-0000-4000-8000-000000000000",
        CryptoMode::Sha512ChainPhase0,
        None,
        None,
    )
    .expect("c builds");
    assert_ne!(a, c, "different tenant => distinct receipts");
    assert_ne!(a.signing_bytes(), c.signing_bytes());
    let d = CacpReceipt::build(dd, 6, TENANT, CryptoMode::Sha512ChainPhase0, None, None)
        .expect("d builds");
    assert_ne!(a, d, "different epoch => distinct receipts");
}
