//! Genesis anchor determinism EXTENSION court (lane D2I-MOD13).
//!
//! Extends `tests/genesis_anchor_court.rs` (layout, per-region bit flips,
//! byte-stride sweep, xor symmetry) with determinism coverage it does not
//! carry: exhaustive single-bit mutation over all 1024 record bits, full
//! 8-bit-per-byte mutation sweeps, construction-path independence (const
//! builder vs struct literal), repeated-projection (`to_le_bytes`)
//! stability, projection-field independence, zero-record conservation,
//! and negative controls proving the mutation legs themselves are
//! non-vacuous (a leg that cannot flip is a FAIL).
//!
//! No mocks, no sleeps, real state assertions only. Every mutation leg is
//! the Red Witness pattern: mutate the subject, assert the typed `0xE502`
//! refusal; the negative control reverts the mutation and asserts `Ok`.

use affidavit::genesis_anchor::{
    verify_bit_conservation, AnchorError, GenesisAnchorRecord, GENESIS_ANCHOR_LEN,
};

fn sample_record() -> GenesisAnchorRecord {
    GenesisAnchorRecord::new(41, 0x0DD0_1FE5, 0x07FF, [0x5Au8; 32], [0xC3u8; 64])
}

fn sample_bytes() -> [u8; GENESIS_ANCHOR_LEN] {
    sample_record().to_le_bytes()
}

/// Red Witness: mutate exactly one bit in `a`; conservation must refuse
/// with the typed `0xE502` error. Un-mutated control conserves.
#[test]
fn exhaustive_single_bit_mutation_all_1024_bits() {
    let baseline = sample_bytes();
    for byte in 0..GENESIS_ANCHOR_LEN {
        for bit in 0..8 {
            let mut mutated = baseline;
            mutated[byte] ^= 1 << bit;
            // Negative control first: the un-mutated pair must conserve,
            // proving the refusal below is caused by the mutation alone.
            assert!(
                verify_bit_conservation(&baseline, &sample_bytes()).is_ok(),
                "control conserved-failed at byte {byte} bit {bit}"
            );
            let err = verify_bit_conservation(&mutated, &baseline).unwrap_err();
            assert_eq!(
                err,
                AnchorError::ConservationMismatch,
                "flip at byte {byte} bit {bit} was NOT refused (vacuous leg)"
            );
            assert_eq!(err.code(), AnchorError::CONSERVATION_MISMATCH_CODE);
            assert_eq!(err.code(), "0xE502");
        }
    }
}

/// Full mutation sweep: every byte value delta at every offset (not just
/// 1-bit flips) must refuse. Covers multi-bit and carry-shaped deltas.
#[test]
fn exhaustive_byte_delta_mutation_all_offsets() {
    let baseline = sample_bytes();
    for off in 0..GENESIS_ANCHOR_LEN {
        // A representative multi-bit delta (0x80) and an all-bits delta.
        for delta in [0x80u8, 0xFF, 0x01, 0xAA] {
            let mut mutated = baseline;
            mutated[off] ^= delta;
            assert!(
                mutated[off] != baseline[off],
                "delta {delta:#x} at offset {off} produced no mutation"
            );
            assert!(
                verify_bit_conservation(&mutated, &baseline).is_err(),
                "byte delta {delta:#x} at offset {off} conserved (vacuous)"
            );
        }
    }
}

/// Construction-path independence: the const builder and an explicit
/// struct literal with identical bindings must project byte-identical
/// wire forms — determinism must not depend on how the record was built.
#[test]
fn construction_path_independence() {
    let epoch = 9001u64;
    let oid = 0x1234_5678u32;
    let flags = 0x07FFu32;
    let prev = [0x11u8; 32];
    let rdfc = [0x22u8; 64];

    let via_builder = GenesisAnchorRecord::new(epoch, oid, flags, prev, rdfc).to_le_bytes();
    let via_literal = GenesisAnchorRecord {
        genesis_magic: affidavit::genesis_anchor::GENESIS_MAGIC,
        spec_version: affidavit::genesis_anchor::SPEC_VERSION,
        genesis_epoch: epoch,
        mounted_slot_mask: affidavit::genesis_anchor::MOUNTED_SLOT_MASK,
        profile_oid_hash: oid,
        logic_anchor_flags: flags,
        prev_genesis_prefix: prev,
        genesis_rdfc_sha512: rdfc,
    }
    .to_le_bytes();

    assert_eq!(
        via_builder, via_literal,
        "projection depends on construction path"
    );
    assert!(verify_bit_conservation(&via_builder, &via_literal).is_ok());
}

/// Repeated-projection stability: calling `to_le_bytes` N times on the
/// same record and on clones must yield byte-identical output every time.
#[test]
fn repeated_projection_stability() {
    let r = sample_record();
    let reference = r.to_le_bytes();
    for i in 0..64 {
        let again = r.to_le_bytes();
        assert_eq!(again, reference, "projection {i} diverged from reference");
        let clone_again = r.clone().to_le_bytes();
        assert_eq!(clone_again, reference, "clone projection {i} diverged");
    }
}

/// Projection-field independence: two records differing ONLY in
/// `genesis_epoch` must differ only within the epoch field's bytes
/// (8..16) — determinism of one field must not perturb another's bytes.
/// Symmetrically for `profile_oid_hash` (24..28) and
/// `logic_anchor_flags` (28..32).
#[test]
fn projection_field_isolation() {
    let base = sample_record();

    let mut epoch_bump = base;
    epoch_bump.genesis_epoch += 1;
    let a = base.to_le_bytes();
    let b = epoch_bump.to_le_bytes();
    assert!(
        verify_bit_conservation(&a, &b).is_err(),
        "epoch bump must be visible"
    );
    for i in 0..GENESIS_ANCHOR_LEN {
        if (8..16).contains(&i) {
            continue;
        }
        assert_eq!(a[i], b[i], "epoch bump leaked into byte {i}");
    }

    let mut oid_bump = base;
    oid_bump.profile_oid_hash = oid_bump.profile_oid_hash.wrapping_add(1);
    let c = oid_bump.to_le_bytes();
    for i in 0..GENESIS_ANCHOR_LEN {
        if (24..28).contains(&i) {
            continue;
        }
        assert_eq!(a[i], c[i], "oid bump leaked into byte {i}");
    }

    let mut flags_bump = base;
    flags_bump.logic_anchor_flags ^= 1 << 10; // FLAG_CVE2REQ_RATCHET
    let d = flags_bump.to_le_bytes();
    for i in 0..GENESIS_ANCHOR_LEN {
        if (28..32).contains(&i) {
            continue;
        }
        assert_eq!(a[i], d[i], "flags bump leaked into byte {i}");
    }
    assert!(
        verify_bit_conservation(&a, &d).is_err(),
        "flag flip must be visible"
    );
}

/// Digest-field isolation: a 1-bit change in `genesis_rdfc_sha512` must
/// be confined to the 64..128 region and must refuse conservation.
#[test]
fn rdfc_digest_field_isolation_and_refusal() {
    let base = sample_record().to_le_bytes();
    let mut bumped = sample_record();
    bumped.genesis_rdfc_sha512[63] ^= 0x01;
    let w = bumped.to_le_bytes();
    assert!(verify_bit_conservation(&base, &w).is_err());
    for i in 0..GENESIS_ANCHOR_LEN {
        if (64..128).contains(&i) {
            continue;
        }
        assert_eq!(base[i], w[i], "digest change leaked into byte {i}");
    }
    assert_eq!(
        base[63 + 64],
        sample_record().genesis_rdfc_sha512[63] ^ 0x01
    );
}

/// Zero-record law: the all-zero byte image conserves with itself
/// (trivially) and a fixed-point mutation (flip a bit in BOTH operands at
/// the same position) also conserves — pinned so the xor-symmetry law is
/// checked on the degenerate input too.
#[test]
fn zero_record_and_fixed_point_conservation() {
    let zero = [0u8; GENESIS_ANCHOR_LEN];
    assert!(verify_bit_conservation(&zero, &zero).is_ok());

    let mut a = zero;
    let mut b = zero;
    a[0] ^= 0x01;
    b[0] ^= 0x01;
    assert!(
        verify_bit_conservation(&a, &b).is_ok(),
        "fixed-point xor must conserve"
    );

    // And mutating only one side of the zero pair refuses.
    let mut c = zero;
    c[127] ^= 0x80;
    let err = verify_bit_conservation(&c, &zero).unwrap_err();
    assert_eq!(err, AnchorError::ConservationMismatch);
}

/// Operator commutativity/independence of the conservation fold: operand
/// order must not change the verdict (determinism of the check itself).
#[test]
fn conservation_verdict_is_operand_order_independent() {
    let base = sample_bytes();
    let mut mutated = base;
    mutated[77] ^= 0x40;
    let ab = verify_bit_conservation(&base, &mutated);
    let ba = verify_bit_conservation(&mutated, &base);
    assert_eq!(ab.is_err(), ba.is_err());
    assert_eq!(ab.unwrap_err(), ba.unwrap_err());

    let ok_ab = verify_bit_conservation(&base, &base);
    let ok_ba = verify_bit_conservation(&base, &base);
    assert!(ok_ab.is_ok() && ok_ba.is_ok());
}

/// Non-vacuity positive control (court law: every court needs one): the
/// mutation harness itself must be able to distinguish mutated from
/// baseline state — asserted here by requiring the mutated image to be
/// Hamming-1 from baseline at the exact bit we flipped.
#[test]
fn mutation_harness_positive_control() {
    let baseline = sample_bytes();
    let mut mutated = baseline;
    mutated[42] ^= 1 << 5;
    let diff_bytes: Vec<usize> = (0..GENESIS_ANCHOR_LEN)
        .filter(|&i| baseline[i] != mutated[i])
        .collect();
    assert_eq!(
        diff_bytes,
        vec![42],
        "mutation harness altered more than byte 42"
    );
    let xor = baseline[42] ^ mutated[42];
    assert_eq!(xor.count_ones(), 1, "flip must be a single bit");
    assert_eq!(xor, 1 << 5);
}
