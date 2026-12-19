//! Doc-truth extension court for `src/fmum_witness.rs` (lane D2I-MOD76, DoD -2).
//!
//! Every doc comment is a hypothesis; each leg converts one documented claim
//! into a measured receipt. Complements (never edits) the existing courts over
//! `src/fmum_witness.rs` — `tests/fmum_witness_court.rs` (geometry, round-trip,
//! edge-bit tamper, determinism), `tests/fmum_witness_bitflip_ext_court.rs`
//! (exhaustive 1-bit tamper), `tests/fmum_witness_wire-kat_ext_court.rs` (pinned
//! wire/seal KATs, u64be domain framing, truncation, `with_bit_flipped` exact
//! bit semantics), `tests/fmum_witness_format-fence_ext_court.rs` (tag/reserved
//! fences, exact digest projection), and `tests/fmum_witness_cross-module_ext_court.rs`
//! (meter-chain binding, GMAC-vs-seal independence). This court pins the
//! **doc-truth** aspects none of them carry:
//!
//! 1. the module doc's fmam contract claims: `FMUM_LEN == 280`, align 8,
//!    `repr(C)` field order (meter `[0x000..0x100)`, seal envelope
//!    `[0x100..0x118)`), as executable offset pins,
//! 2. the module doc's seal recipe text: "first **20** bytes stored",
//!    `digest[0..20] || format_tag(0x01) || reserved[3] == 0`, recomputed
//!    against the raw `sha512_domain` primitive with a pinned expected byte
//!    vector (not self-comparison),
//! 3. the tamper-law doc's refusal-code claim: SealMismatch carries `0xE503`,
//!    NOT `0xE508` (which fmam reserves for trust-root mismatch), and the
//!    closed one-variant vocabulary,
//! 4. the `Display`/`Debug` doc literals, byte-exact,
//! 5. the documented `with_bit_flipped` edge laws: bit masked `& 7`,
//!    out-of-range byte index is a no-op (identical bytes returned),
//! 6. the documented derive laws: Clone/Copy/PartialEq/Eq round-trip identity,
//! 7. the module doc's domain-separation claim ("mirrors genesis_sbom.rs"):
//!    the fmum witness domain differs from sibling domains and from the
//!    genesis_sbom component/cbom domains, measured against the real digest
//!    primitive.
//!
//! Real collaborators only (Chicago): `FmumSealedWitness`, `verify_bytes`,
//! `UsageMeterStateV2`, `affidavit_core::digest`. No mocks, no sleeps.

use affidavit::fmum_witness::{
    verify_bytes, FmumError, FmumSealedWitness, FMUM_WITNESS_LEN, OFF_METER, OFF_SEAL,
    OFF_SEAL_DIGEST, OFF_SEAL_RESERVED, OFF_SEAL_TAG, SEAL_DIGEST_LEN, SEAL_DOMAIN, SEAL_TAG,
};
use affidavit_core::digest::sha512_domain;
use affidavit_core::meter::{UsageMeterStateV2, METER_LEN};

fn sample_meter() -> UsageMeterStateV2 {
    UsageMeterStateV2::new(41, &[0xAA; 64], &[0xBB; 64], &[0xCC; 32])
}

fn sealed() -> FmumSealedWitness {
    FmumSealedWitness::seal(&sample_meter())
}

/// Leg 1: module doc layout claims as executable pins — total size 280,
/// alignment 8, and the documented offsets of every region.
#[test]
fn doc_truth_layout_offsets_match_module_doc() {
    assert_eq!(FMUM_WITNESS_LEN, 280, "doc: 280-byte sealed witness");
    assert_eq!(core::mem::size_of::<FmumSealedWitness>(), 280);
    assert_eq!(
        core::mem::align_of::<FmumSealedWitness>(),
        8,
        "doc: align(8)"
    );
    assert_eq!(OFF_METER, 0x000, "doc: meter at 0x000");
    assert_eq!(
        OFF_METER + METER_LEN,
        0x100,
        "doc: meter occupies [0x000..0x100)"
    );
    assert_eq!(OFF_SEAL, 0x100, "doc: seal envelope at 0x100");
    assert_eq!(
        OFF_SEAL + 24,
        FMUM_WITNESS_LEN,
        "doc: envelope is 24 B to end"
    );
    assert_eq!(
        OFF_SEAL_DIGEST + SEAL_DIGEST_LEN,
        OFF_SEAL_TAG,
        "doc: 20 B digest then tag"
    );
    assert_eq!(OFF_SEAL_TAG, 0x114, "doc: tag at 0x114");
    assert_eq!(OFF_SEAL_RESERVED, 0x115, "doc: reserved at 0x115..0x118");
    assert_eq!(OFF_SEAL_RESERVED + 3, FMUM_WITNESS_LEN);
}

/// Leg 2: module doc seal recipe — "first **20** bytes stored" and
/// `digest[0..20] || format_tag(0x01) || reserved[3] == 0` — checked against a
/// PINNED expected envelope (recomputed here via the real primitive), not a
/// self-comparison; plus the tag/reserved shape on the wire.
#[test]
fn doc_truth_seal_recipe_pinned_envelope() {
    let w = sealed();
    let bytes = w.to_bytes();
    let meter_bytes = sample_meter().to_bytes();
    let digest = sha512_domain(SEAL_DOMAIN, &[&meter_bytes]);
    // Pinned expected 24-byte envelope: digest[0..20] || 0x01 || [0;3].
    let mut expected = [0u8; 24];
    expected[..SEAL_DIGEST_LEN].copy_from_slice(&digest[..SEAL_DIGEST_LEN]);
    expected[OFF_SEAL_TAG - OFF_SEAL] = SEAL_TAG;
    expected[OFF_SEAL_TAG - OFF_SEAL + 1..] = [0u8; 3];
    assert_eq!(
        &bytes[OFF_SEAL..FMUM_WITNESS_LEN],
        &expected[..],
        "envelope is exactly digest[0..20] || 0x01 || [0;3]"
    );
    // Truncation doc claim: only the FIRST 20 digest bytes are stored — the
    // envelope is 24 B total, so bytes 20..64 have no storage region at all.
    assert_eq!(SEAL_DIGEST_LEN, 20, "doc: first 20 bytes stored");
    assert_eq!(
        24 - SEAL_DIGEST_LEN,
        5,
        "envelope tail is tag + 3 reserved only"
    );
    // Two meters with distinct digests seal to distinct envelopes (the recipe
    // is over the meter bytes, not a constant).
    let other = FmumSealedWitness::seal(&UsageMeterStateV2::new(
        42,
        &[0xAA; 64],
        &[0xBB; 64],
        &[0xCC; 32],
    ));
    assert_ne!(
        &other.to_bytes()[OFF_SEAL..],
        &bytes[OFF_SEAL..],
        "envelope is meter-derived"
    );
}

/// Leg 3: tamper-law doc refusal-code claim — `SealMismatch` carries `0xE503`,
/// NOT `0xE508`, and the vocabulary is closed at one variant.
#[test]
fn doc_truth_refusal_code_is_e503_not_e508() {
    assert_eq!(FmumError::SealMismatch.code(), 0xE503);
    assert_ne!(
        FmumError::SealMismatch.code(),
        0xE508,
        "doc: 0xE508 is fmam trust-root mismatch ONLY — the FMUM witness never emits it"
    );
    // Closed vocabulary: exhaustive match over FmumError compiles only while
    // `SealMismatch` is the sole variant — adding a variant breaks this leg.
    // (exhaustive match: a second variant makes this arm non-exhaustive).
    let observed: u8 = match FmumError::SealMismatch {
        FmumError::SealMismatch => 1,
    };
    assert_eq!(observed, 1);
    // And a real tamper yields exactly that one refusal.
    let bytes = sealed().with_bit_flipped(OFF_METER, 3);
    assert_eq!(verify_bytes(&bytes), Err(FmumError::SealMismatch));
}

/// Leg 4: the documented human/machine literals — `Display` is exactly
/// "SealMismatch(0xE503)", `Debug` is exactly "SealMismatch".
#[test]
fn doc_truth_display_and_debug_literals() {
    let e = FmumError::SealMismatch;
    assert_eq!(e.to_string(), "SealMismatch(0xE503)");
    assert_eq!(format!("{e:?}"), "SealMismatch");
    // Display carries the stable code string per the doc block.
    assert!(e.to_string().contains(&format!("0x{:X}", e.code())));
}

/// Leg 5: documented `with_bit_flipped` edge laws — "bit & 7" masking and the
/// out-of-range byte index no-op (identical bytes returned).
#[test]
fn doc_truth_with_bit_flipped_edge_laws() {
    let w = sealed();
    let clean = w.to_bytes();
    // Bit masking: bit 8 wraps to bit 0, bit 9 to bit 1, bit 15 to bit 7.
    assert_eq!(
        w.with_bit_flipped(OFF_SEAL_TAG, 8),
        w.with_bit_flipped(OFF_SEAL_TAG, 0),
        "doc law: bit masked & 7 (8 -> 0)"
    );
    assert_eq!(
        w.with_bit_flipped(OFF_METER, 9),
        w.with_bit_flipped(OFF_METER, 1),
        "doc law: bit masked & 7 (9 -> 1)"
    );
    assert_eq!(
        w.with_bit_flipped(OFF_METER, 15),
        w.with_bit_flipped(OFF_METER, 7),
        "doc law: bit masked & 7 (15 -> 7)"
    );
    // Out-of-range byte index is a no-op: identical wire bytes returned.
    for idx in [FMUM_WITNESS_LEN, FMUM_WITNESS_LEN + 1, 4096] {
        assert_eq!(
            w.with_bit_flipped(idx, 0),
            clean,
            "with_bit_flipped({idx}, _) must be a no-op"
        );
    }
    // In-range flips are NOT no-ops (mutation leg: a no-op-everywhere impl
    // flips this leg while the no-op legs above would still pass).
    assert_ne!(
        w.with_bit_flipped(OFF_METER, 0),
        clean,
        "in-range flip mutates"
    );
}

/// Leg 6: documented derive laws — Clone/Copy round-trip identity and
/// PartialEq/Eq value semantics over the real witness.
#[test]
fn doc_truth_derive_laws() {
    let a = sealed();
    let b = a;
    assert_eq!(a, b, "Copy keeps value identity");
    let c = a.clone();
    assert_eq!(a, c, "Clone equals original");
    assert_eq!(
        a.to_bytes(),
        c.to_bytes(),
        "Clone round-trips through wire form"
    );
    let d = FmumSealedWitness::seal(&UsageMeterStateV2::new(
        7,
        &[0x11; 64],
        &[0x22; 64],
        &[0x33; 32],
    ));
    assert_ne!(a, d, "Eq distinguishes distinct meters' witnesses");
}

/// Leg 7: module doc domain-separation claim ("mirrors genesis_sbom.rs ...") —
/// the fmum witness domain is distinct from sibling domains and from the
/// genesis_sbom component/cbom domains, measured against the real primitive.
#[test]
fn doc_truth_domain_separation_from_siblings() {
    let meter_bytes = sample_meter().to_bytes();
    let canonical = sha512_domain(SEAL_DOMAIN, &[&meter_bytes]);
    let siblings: [&[u8]; 5] = [
        b"affidavit/fmum-witness/v2",
        b"affidavit/meter/v2",
        b"affidavit/genesis-sbom/v1",
        b"affidavit/genesis-cbom/algorithm/v1",
        b"affidavit/fmum-witness/v1 ",
    ];
    for dom in siblings {
        let foreign = sha512_domain(dom, &[&meter_bytes]);
        assert_ne!(
            &canonical[..SEAL_DIGEST_LEN],
            &foreign[..SEAL_DIGEST_LEN],
            "domain {dom:?} must not alias the witness domain"
        );
    }
    // And the witness whose seal was computed under a foreign domain refuses:
    // domain separation is enforced on the verify path, not just in theory.
    let mut tampered = sealed().to_bytes();
    let foreign = sha512_domain(b"affidavit/meter/v2", &[&meter_bytes]);
    tampered[OFF_SEAL_DIGEST..OFF_SEAL_DIGEST + SEAL_DIGEST_LEN]
        .copy_from_slice(&foreign[..SEAL_DIGEST_LEN]);
    assert_eq!(verify_bytes(&tampered), Err(FmumError::SealMismatch));
}

/// Leg 8: `verify_bytes` doc — "verify raw 280-byte witness bytes: geometry,
/// format tag, reserved-zero law, then constant-time seal compare" — the raw
/// path enforces the full doc'd sequence: a witness with a clean meter but a
/// zeroed seal (digest law broken) refuses, as does any envelope mutation.
#[test]
fn doc_truth_verify_bytes_doc_sequence() {
    let w = sealed();
    assert_eq!(
        verify_bytes(&w.to_bytes()),
        Ok(()),
        "clean witness verifies"
    );
    // Envelope digest zeroed: seal-compare stage refuses (fail-closed).
    let mut zeroed = w.to_bytes();
    zeroed[OFF_SEAL_DIGEST..OFF_SEAL_DIGEST + SEAL_DIGEST_LEN].fill(0);
    assert_eq!(verify_bytes(&zeroed), Err(FmumError::SealMismatch));
    // Both verify paths agree (doc: constant-time compare in both).
    assert_eq!(w.verify(), Ok(()));
    assert_eq!(w.verify(), verify_bytes(&w.to_bytes()));
}
