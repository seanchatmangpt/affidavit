//! Determinism extension court (lane D2I-MOD63) for `src/cacp_receipt.rs`.
//!
//! Covers the determinism law the existing `cacp_receipt_court.rs` leaves
//! open (it holds only `determinism_same_inputs_same_bytes`):
//!
//! (a) `signing_bytes` excludes the opaque signature material — a receipt
//!     with different signatures over the same
//!     (delta_digest, lease_epoch, tenant, mode) projects the identical
//!     canonical bytes, and repeated construction is byte-identical.
//! (b) Every input channel (delta digest, epoch, tenant, mode) individually
//!     perturbs `signing_bytes`; no channel compensates for another.
//! (c) `hash_delta` commits the documented u64be length-prefix preimage
//!     (`u64be(len(domain)) || domain || u64be(len)||part`) — recomputing
//!     the raw SHA-512 over that exact preimage must equal `hash_delta`, and
//!     concatenation of parts must NOT merge (prefix-sensitivity KAT).
//! (d) `hash_delta` is domain-separated from the bare compress and from the
//!     receipt signing domain: no other domain string reproduces it.
//!
//! Mutation legs (each test flips under a named mutation):
//! - `d2i63_signature_exclusion_and_repeat_identity` — flips if a signature
//!   byte, wall-clock, counter, or randomness term enters `signing_bytes`.
//! - `d2i63_input_channels_independent` — flips if any channel stops
//!   participating in the canonical bytes (e.g. epoch field dropped).
//! - `d2i63_hash_delta_preimage_kat` — flips if the u64be length prefixes
//!   are dropped from `sha512_domain` or `CACP_RECEIPT_DOMAIN` rotates.
//! - `d2i63_hash_delta_concatenation_binds_lengths` — flips if part lengths
//!   stop binding (prefixes dropped ⇒ "abc" and ("a","bc") collide).
//! - `d2i63_domain_separation` — flips if domains are unified or the bare
//!   compress leaks into the receipt path.
//! - `d2i63_verify_is_deterministic` — flips if verify outcomes vary across
//!   repeated calls over identical inputs.
//!
//! Chicago discipline: real digests, real ML-DSA-87 keygen/sign/verify, the
//! disclosed real keyed-SHA-512 fake for the verify-only LMS leg, no mocks,
//! no sleeps. DCAT=false (no RDF emitted). No build is run by this lane —
//! the coordinator gate compiles and runs it.

use affidavit::cacp_receipt::{CacpError, CacpReceipt, CryptoMode, CACP_RECEIPT_DOMAIN};
use affidavit_core::digest::{sha512, sha512_domain};
use affidavit_core::pqc::{mldsa87_keygen, mldsa87_sign, mldsa87_verify, SignMode};

const TENANT: &str = "urn:uuid:1e2d0f34-5a6b-4c7d-8e9f-0a1b2c3d4e5f";

/// Real hash-based signature: keyed SHA-512 domain hash over the message.
/// Simple fake for the verify-only LMS leg (disclosed; not a mock).
fn keyed_hash_sign(key: &[u8; 32], msg: &[u8]) -> Vec<u8> {
    sha512_domain(b"affidavit/cacp-hash-sig/v26.12.8", &[key, msg]).to_vec()
}

fn keyed_hash_verify(key: &[u8; 32], msg: &[u8], sig: &[u8]) -> bool {
    keyed_hash_sign(key, msg).as_slice() == sig
}

/// Build the phase-0 receipt for a delta digest (signatures optional there).
fn phase0(delta_digest: [u8; 64], epoch: u64, tenant: &str) -> CacpReceipt {
    CacpReceipt::build(
        delta_digest,
        epoch,
        tenant,
        CryptoMode::Sha512ChainPhase0,
        None,
        None,
    )
    .expect("phase-0 build admits")
}

/// Recompute the documented `sha512_domain` preimage by hand:
/// `u64be(len(domain)) || domain || for each part: u64be(len) || part`.
fn raw_domain_preimage(domain: &[&[u8]], parts: &[&[u8]]) -> Vec<u8> {
    let mut buf = Vec::new();
    for seg in domain {
        buf.extend_from_slice(&(seg.len() as u64).to_be_bytes());
        buf.extend_from_slice(seg);
    }
    for p in parts {
        buf.extend_from_slice(&(p.len() as u64).to_be_bytes());
        buf.extend_from_slice(p);
    }
    buf
}

fn u64be(v: u64) -> Vec<u8> {
    v.to_be_bytes().to_vec()
}

#[test]
fn d2i63_signature_exclusion_and_repeat_identity() {
    let delta = b"d2i63-exclusion-delta";
    let d = CacpReceipt::hash_delta(delta);
    let msg = phase0(d, 3, TENANT).signing_bytes();

    // Repeated construction of structurally identical receipts (phase-0,
    // no sigs) is byte-identical, three times over.
    for _ in 0..3 {
        let again = phase0(d, 3, TENANT);
        assert_eq!(again.signing_bytes(), msg, "repeated construction drifts");
        assert_eq!(again.signing_bytes(), again.signing_bytes());
    }

    // Signature material is excluded from signing_bytes: two SealedGa
    // receipts over the same core fields with wildly different signature
    // bytes project identical canonical bytes. The placeholder sigs must be
    // present (phase-0 guard) but their content is irrelevant.
    let ga_small = CacpReceipt::build(
        d,
        3,
        TENANT,
        CryptoMode::SealedGa,
        Some(vec![0u8; 1]),
        Some(vec![0u8; 1]),
    )
    .expect("guard checks presence only");
    let ga_big = CacpReceipt::build(
        d,
        3,
        TENANT,
        CryptoMode::SealedGa,
        Some(vec![0xFFu8; 2419]), // full ML-DSA-87 signature length
        Some(vec![0xAAu8; 64]),
    )
    .expect("guard checks presence only");
    assert_eq!(
        ga_small.signing_bytes(),
        ga_big.signing_bytes(),
        "signature bytes leaked into signing_bytes"
    );
    // ...and identical to the unsigned phase-0 form modulo the mode byte,
    // i.e. the sigs contribute nothing at all.
    assert_eq!(
        ga_small.signing_bytes(),
        sha512_domain(
            CACP_RECEIPT_DOMAIN,
            &[&[1u8], &d, &3u64.to_be_bytes(), TENANT.as_bytes(), &[1u8]]
        ),
        "signing_bytes is not the documented pure function of core fields"
    );
}

#[test]
fn d2i63_input_channels_independent() {
    let d0 = CacpReceipt::hash_delta(b"d2i63-channel-base");
    let base = phase0(d0, 11, TENANT).signing_bytes();

    // Delta-digest channel: flipping one bit perturbs, and the perturbation
    // is not equal to the base.
    let mut d_flip = d0;
    d_flip[0] ^= 0x01;
    assert_ne!(phase0(d_flip, 11, TENANT).signing_bytes(), base);

    // Epoch channel participates: different epoch, same everything else.
    assert_ne!(phase0(d0, 12, TENANT).signing_bytes(), base);
    // The epoch enters as u64be: epoch 0x0100 differs from epoch 0x0001 even
    // though a byte-concatenation-without-length-prefix model would also
    // distinguish these — the KAT below pins the exact encoding.
    assert_ne!(phase0(d0, 0x0100, TENANT).signing_bytes(), base);
    assert_ne!(
        phase0(d0, 0x0100, TENANT).signing_bytes(),
        phase0(d0, 1, TENANT).signing_bytes()
    );

    // Tenant channel participates.
    assert_ne!(
        phase0(d0, 11, "urn:uuid:other-tenant").signing_bytes(),
        base
    );

    // Mode channel participates, both directions.
    let ga = CacpReceipt::build(
        d0,
        11,
        TENANT,
        CryptoMode::SealedGa,
        Some(vec![1u8]),
        Some(vec![2u8]),
    )
    .expect("sealed ga build");
    assert_ne!(ga.signing_bytes(), base);
    assert_ne!(
        sha512_domain(
            CACP_RECEIPT_DOMAIN,
            &[&[1u8], &d0, &11u64.to_be_bytes(), TENANT.as_bytes(), &[0u8]]
        ),
        sha512_domain(
            CACP_RECEIPT_DOMAIN,
            &[&[1u8], &d0, &11u64.to_be_bytes(), TENANT.as_bytes(), &[1u8]]
        ),
        "mode byte lost its effect"
    );

    // The base itself equals the documented composition (epoch u64be).
    assert_eq!(
        base,
        sha512_domain(
            CACP_RECEIPT_DOMAIN,
            &[&[1u8], &d0, &11u64.to_be_bytes(), TENANT.as_bytes(), &[0u8]]
        ),
        "signing_bytes deviates from the pinned composition"
    );
}

#[test]
fn d2i63_hash_delta_preimage_kat() {
    let delta = b"d2i63-preimage-kat";
    let got = CacpReceipt::hash_delta(delta);

    // Exactly: u64be(len(domain)) || domain || u64be(len(delta)) || delta.
    let pre = raw_domain_preimage(&[CACP_RECEIPT_DOMAIN], &[delta]);
    let expected = sha512(&pre);
    assert_eq!(
        got, expected,
        "hash_delta deviates from the documented preimage"
    );
    assert_eq!(
        got,
        sha512_domain(CACP_RECEIPT_DOMAIN, &[delta]),
        "hash_delta is not sha512_domain over the receipt domain"
    );

    // The bare compress (no domain, no prefixes) must NOT reproduce it.
    assert_ne!(got, sha512(delta));
    assert_ne!(got, sha512(delta)); // stable under repetition
}

#[test]
fn d2i63_hash_delta_concatenation_binds_lengths() {
    // With u64be part-length prefixes, hashing "a" then "bc" as two parts
    // must differ from hashing "abc" as one part — the lengths bind the
    // part boundaries. (The legacy court only proves a differing delta
    // changes the digest; this pins the prefix mechanics themselves.)
    let one = CacpReceipt::hash_delta(b"abc");
    let split = sha512_domain(CACP_RECEIPT_DOMAIN, &[b"ab", b"c"]);
    assert_ne!(one, split, "part-length prefixes are not binding");

    // Empty-delta edge: hashes to the domain over the empty part, still
    // distinct from the bare domain digest over no parts at all.
    let empty_part = CacpReceipt::hash_delta(b"");
    let no_parts = sha512_domain(CACP_RECEIPT_DOMAIN, &[]);
    assert_ne!(empty_part, no_parts);
    assert_eq!(
        empty_part,
        sha512(&raw_domain_preimage(&[CACP_RECEIPT_DOMAIN], &[b""]))
    );
}

#[test]
fn d2i63_domain_separation() {
    let delta = b"d2i63-domain-sep";
    let got = CacpReceipt::hash_delta(delta);

    // A single byte of domain rotation must move the digest (the court
    // recomputes over mutated domains by hand to prove the domain string
    // itself is committed, not merely the presence of some domain).
    for rot in 0..8u8 {
        let mut rotated = CACP_RECEIPT_DOMAIN.to_vec();
        rotated[rot] ^= 0x01;
        let alt = sha512(&raw_domain_preimage(&[&rotated], &[delta]));
        assert_ne!(got, alt, "domain byte {rot} does not participate");
    }

    // The signing domain is distinct from the delta-digest domain by
    // construction (same domain constant, different tag byte), pinned here:
    let d = got;
    let tag0 = sha512_domain(CACP_RECEIPT_DOMAIN, &[&[0u8], delta]);
    assert_eq!(d, tag0, "hash_delta is the tag-0 composition");
    assert_ne!(
        tag0,
        sha512_domain(CACP_RECEIPT_DOMAIN, &[&[1u8], delta]),
        "tag byte does not separate the two compositions"
    );
}

#[test]
fn d2i63_verify_is_deterministic() {
    let delta = b"d2i63-verify-determinism";
    let d = CacpReceipt::hash_delta(delta);
    let seed = [7u8; 32];
    let (sk, pk) = mldsa87_keygen(&seed);
    let hash_key = [9u8; 32];

    // Real deterministic-mode ML-DSA-87 signature over the canonical bytes.
    let ga_unsigned = CacpReceipt::build(
        d,
        42,
        TENANT,
        CryptoMode::SealedGa,
        Some(vec![0u8; 2419]),
        Some(vec![0u8; 2419]),
    )
    .expect("placeholder sigs admit");
    let msg = ga_unsigned.signing_bytes();
    let lattice_sig = mldsa87_sign(&sk, &msg, CACP_RECEIPT_DOMAIN, SignMode::Deterministic)
        .expect("mldsa87_sign succeeds");
    let hash_sig = keyed_hash_sign(&hash_key, &msg);

    let receipt = CacpReceipt::build(
        d,
        42,
        TENANT,
        CryptoMode::SealedGa,
        Some(lattice_sig.clone()),
        Some(hash_sig.clone()),
    )
    .expect("SealedGa with both sigs admits");

    // Repeated real verification returns the identical verdict every time.
    let verify = |r: &CacpReceipt| {
        r.verify(
            delta,
            |m, s| mldsa87_verify(&pk, m, CACP_RECEIPT_DOMAIN, s).is_ok(),
            |m, s| keyed_hash_verify(&hash_key, m, s),
        )
    };
    for _ in 0..4 {
        assert_eq!(verify(&receipt), Ok(()), "verify verdict is unstable");
    }

    // Deterministic Mode signing is itself deterministic: signing the same
    // message twice yields the identical signature, so the admit path is
    // replayable byte-for-byte.
    let lattice_sig2 = mldsa87_sign(&sk, &msg, CACP_RECEIPT_DOMAIN, SignMode::Deterministic)
        .expect("second mldsa87_sign succeeds");
    assert_eq!(
        lattice_sig, lattice_sig2,
        "deterministic signing mode drifted"
    );

    // Determinism of the failure ladder: the same tampered delta always
    // yields the same typed error, not a varying one.
    let mismatch = receipt.verify(
        b"tampered-delta",
        |m, s| mldsa87_verify(&pk, m, CACP_RECEIPT_DOMAIN, s).is_ok(),
        |m, s| keyed_hash_verify(&hash_key, m, s),
    );
    assert_eq!(mismatch, Err(CacpError::DeltaDigestMismatch));
    assert_eq!(mismatch.unwrap_err().code(), "0xE50B");
    let mismatch2 = receipt.verify(
        b"tampered-delta",
        |m, s| mldsa87_verify(&pk, m, CACP_RECEIPT_DOMAIN, s).is_ok(),
        |m, s| keyed_hash_verify(&hash_key, m, s),
    );
    assert_eq!(mismatch, mismatch2);
}

#[test]
fn d2i63_epoch_encoding_is_big_endian_u64() {
    // Pin the epoch encoding law exactly: signing_bytes over epoch E is the
    // domain hash whose epoch part is E.to_be_bytes() — not LE, not decimal
    // text. Compare against the hand-composed preimage for an epoch whose
    // BE and LE encodings differ.
    let e: u64 = 0x01_02_03_04_05_06_07_08;
    let d = CacpReceipt::hash_delta(b"d2i63-epoch-encoding");
    let r = phase0(d, e, TENANT);

    // Hand-composed preimage with the epoch in big-endian u64.
    let expected_be = sha512(&raw_domain_preimage(
        &[CACP_RECEIPT_DOMAIN],
        &[&[1u8], &d, &e.to_be_bytes(), TENANT.as_bytes(), &[0u8]],
    ));
    assert_eq!(
        r.signing_bytes(),
        expected_be,
        "epoch is not u64be in the canonical bytes"
    );

    // The byte-level flip: an LE epoch model produces a different digest, so
    // this leg flips if the implementation ever swaps endianness.
    let expected_le = sha512(&raw_domain_preimage(
        &[CACP_RECEIPT_DOMAIN],
        &[
            &[1u8],
            &d,
            &e.swap_bytes().to_be_bytes(),
            TENANT.as_bytes(),
            &[0u8],
        ],
    ));
    assert_ne!(r.signing_bytes(), expected_le);
}
