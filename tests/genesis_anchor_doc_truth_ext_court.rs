//! Doc-truth extension court for `src/genesis_anchor.rs` (lane D2I-MOD16).
//!
//! Every doc comment is a hypothesis; each leg below converts one documented
//! claim into a measured receipt. Mutation legs flip if the documented
//! constant, offset, wire byte, format string, or builder invariant drifts
//! from the doc text. Complements (never edits) `tests/genesis_anchor_court.rs`.

use affidavit::genesis_anchor::{
    verify_bit_conservation, AnchorError, GenesisAnchorRecord, FLAG_CVE2REQ_RATCHET,
    FLAG_DCAT_FALSE, FLAG_H2_SEALED, FLAG_HARDEN_24X7, FLAG_MEMBRANE_WRITE_ONLY, FLAG_PURE_MEM_MU,
    FLAG_P_TIME_STRATIFIED, FLAG_RAM_PINNED_RO, FLAG_TBOX_PINNED, FLAG_ZERO_DISK_CONFIG,
    FLAG_ZERO_WAIT_HUMAN, GENESIS_ANCHOR_LEN, GENESIS_MAGIC, MOUNTED_SLOT_MASK, OFF_GENESIS_EPOCH,
    OFF_GENESIS_RDFC_SHA512, OFF_LOGIC_ANCHOR_FLAGS, OFF_MAGIC, OFF_MOUNTED_SLOT_MASK,
    OFF_PREV_GENESIS_PREFIX, OFF_PROFILE_OID_HASH, OFF_SPEC_VERSION, SPEC_VERSION,
};

fn sample_record() -> GenesisAnchorRecord {
    GenesisAnchorRecord::new(9, 0xDEAD_BEEF, 0x07FF, [0x11_u8; 32], [0x22_u8; 64])
}

/// Doc claim (`FLAG_*` block): "bit assignments (RFC §7.2, bit0..bit10)" —
/// each flag is exactly its documented power of two.
#[test]
fn doc_truth_flag_bit_assignments() {
    assert_eq!(FLAG_DCAT_FALSE, 1 << 0);
    assert_eq!(FLAG_TBOX_PINNED, 1 << 1);
    assert_eq!(FLAG_P_TIME_STRATIFIED, 1 << 2);
    assert_eq!(FLAG_H2_SEALED, 1 << 3);
    assert_eq!(FLAG_PURE_MEM_MU, 1 << 4);
    assert_eq!(FLAG_ZERO_DISK_CONFIG, 1 << 5);
    assert_eq!(FLAG_RAM_PINNED_RO, 1 << 6);
    assert_eq!(FLAG_ZERO_WAIT_HUMAN, 1 << 7);
    assert_eq!(FLAG_HARDEN_24X7, 1 << 8);
    assert_eq!(FLAG_MEMBRANE_WRITE_ONLY, 1 << 9);
    assert_eq!(FLAG_CVE2REQ_RATCHET, 1 << 10);
}

/// Doc claim: the flags are a partition of distinct bit positions — two
/// flags sharing a bit would silently alias an assurance claim.
#[test]
fn doc_truth_flags_mutually_distinct() {
    let all = [
        FLAG_DCAT_FALSE,
        FLAG_TBOX_PINNED,
        FLAG_P_TIME_STRATIFIED,
        FLAG_H2_SEALED,
        FLAG_PURE_MEM_MU,
        FLAG_ZERO_DISK_CONFIG,
        FLAG_RAM_PINNED_RO,
        FLAG_ZERO_WAIT_HUMAN,
        FLAG_HARDEN_24X7,
        FLAG_MEMBRANE_WRITE_ONLY,
        FLAG_CVE2REQ_RATCHET,
    ];
    for i in 0..all.len() {
        for j in (i + 1)..all.len() {
            assert_ne!(all[i] & all[j], 0, "flags {i} and {j} share a bit");
        }
    }
    // All 11 flags fit below bit 11 (doc: bit0..bit10).
    for f in all {
        assert!(f < (1 << 11), "flag {f:#x} outside documented bit range");
    }
}

/// Doc claim (`OFF_*` block): "Field offsets (octets) per RFC §7.2" — the
/// literal documented offsets, not merely internally-consistent ones.
#[test]
fn doc_truth_field_offsets_literal() {
    assert_eq!(OFF_MAGIC, 0);
    assert_eq!(OFF_SPEC_VERSION, 4);
    assert_eq!(OFF_GENESIS_EPOCH, 8);
    assert_eq!(OFF_MOUNTED_SLOT_MASK, 16);
    assert_eq!(OFF_PROFILE_OID_HASH, 24);
    assert_eq!(OFF_LOGIC_ANCHOR_FLAGS, 28);
    assert_eq!(OFF_PREV_GENESIS_PREFIX, 32);
    assert_eq!(OFF_GENESIS_RDFC_SHA512, 64);
    // The digest field reaches exactly the end of the 128-octet record.
    assert_eq!(OFF_GENESIS_RDFC_SHA512 + 64, GENESIS_ANCHOR_LEN);
}

/// Doc claim (struct doc): "128 octets = 2 × `L_c`" with `L_c = 64`.
#[test]
fn doc_truth_len_is_two_cache_lines() {
    assert_eq!(GENESIS_ANCHOR_LEN, 128);
    assert_eq!(GENESIS_ANCHOR_LEN, 2 * 64);
    assert_eq!(
        core::mem::size_of::<GenesisAnchorRecord>(),
        GENESIS_ANCHOR_LEN
    );
    assert_eq!(core::mem::align_of::<GenesisAnchorRecord>(), 64);
}

/// Doc claim (`to_le_bytes` doc): "its little-endian wire bytes at offset 0
/// are `33 4E 45 47`" — the literal ASCII-reversed spelling of `GEN3`.
#[test]
fn doc_truth_wire_magic_literal_bytes() {
    let b = sample_record().to_le_bytes();
    assert_eq!(&b[OFF_MAGIC..OFF_MAGIC + 4], &[0x33, 0x4E, 0x45, 0x47]);
    // And the spec-version wire bytes the doc pins at offset 4.
    assert_eq!(
        &b[OFF_SPEC_VERSION..OFF_SPEC_VERSION + 4],
        &[0x03, 0x00, 0x01, 0x00]
    );
}

/// Doc claim (struct doc): the record "binds the mounted 11-slot logical
/// root (`mounted_slot_mask` 0x7FF)" — `new` fixes the mask regardless of
/// the caller-supplied variable bindings.
#[test]
fn doc_truth_builder_pins_mask_and_fixed_fields() {
    for epoch in [1_u64, 2, 0xFFFF_FFFF_FFFF_FFFF] {
        let r = GenesisAnchorRecord::new(epoch, 0x0102_0304, 0, [0u8; 32], [0u8; 64]);
        assert_eq!(r.mounted_slot_mask, MOUNTED_SLOT_MASK);
        assert_eq!(r.mounted_slot_mask, 0x7FF);
        assert_eq!(r.genesis_magic, GENESIS_MAGIC);
        assert_eq!(r.spec_version, SPEC_VERSION);
        assert_eq!(r.genesis_epoch, epoch, "epoch round-trips through new");
    }
}

/// Doc claim (`genesis_epoch` field): "Strictly monotonic epoch `e >= 1`" —
/// the epoch survives the LE wire round-trip intact so ordering comparisons
/// between two projected instances are meaningful.
#[test]
fn doc_truth_epoch_wire_round_trip() {
    let a = GenesisAnchorRecord::new(41, 1, 0x07FF, [3u8; 32], [4u8; 64]);
    let mut b = GenesisAnchorRecord::new(0, 1, 0x07FF, [3u8; 32], [4u8; 64]);
    b.genesis_epoch = 41;
    assert_eq!(a.to_le_bytes(), b.to_le_bytes(), "epoch is the only delta");
    // Epoch bytes at the documented offset.
    assert_eq!(
        &a.to_le_bytes()[OFF_GENESIS_EPOCH..OFF_GENESIS_EPOCH + 8],
        &41_u64.to_le_bytes()
    );
}

/// Doc claim (`Display` impl): the human form is "0xE502 bit conservation
/// mismatch" — exactly the code string, a space, then the fixed phrase.
#[test]
fn doc_truth_display_string_literal() {
    let mut a = sample_record().to_le_bytes();
    a[0] ^= 0x01;
    let b = sample_record().to_le_bytes();
    let err = verify_bit_conservation(&a, &b).unwrap_err();
    assert_eq!(err, AnchorError::ConservationMismatch);
    assert_eq!(err.to_string(), "0xE502 bit conservation mismatch");
    assert_eq!(err.code(), AnchorError::CONSERVATION_MISMATCH_CODE);
    assert_eq!(AnchorError::CONSERVATION_MISMATCH_CODE, "0xE502");
}

/// Mutation leg for the fold law itself: flipping the LAST octet's top bit
/// (genesis_rdfc_sha512 byte 127) must still refuse — the accumulator folds
/// the whole record, not a prefix.
#[test]
fn doc_truth_conservation_folds_entire_record() {
    let clean = sample_record().to_le_bytes();
    for byte in [0usize, 31, 32, 63, 64, 100, 127] {
        let mut dirty = clean;
        dirty[byte] ^= 0x80; // top bit, distinct from the stride-3 court legs
        assert!(
            verify_bit_conservation(&dirty, &clean).is_err(),
            "flip in byte {byte} conserved"
        );
    }
    assert!(verify_bit_conservation(&clean, &clean).is_ok());
}
