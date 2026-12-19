//! Genesis anchor format-fence extension court (lane D2I-MOD14).
//!
//! Extends `tests/genesis_anchor_court.rs` with wire-format fence legs the
//! base court does not carry: exact little-endian byte-order pinning for
//! every field (including the ASCII `"GEN3"` comparison trap documented in
//! `src/genesis_anchor.rs`), a field-offset sweep fence that flips if any
//! `OFF_*` constant drifts from the serialized wire form, `FLAG_*` bit
//! disjointness, `AnchorError` code/Display string stability, a
//! bytes-to-record round trip reconstructing every field from the wire
//! form, and alignment/size law re-assertion as runtime legs.

use affidavit::genesis_anchor::{
    verify_bit_conservation, AnchorError, GenesisAnchorRecord, FLAG_CVE2REQ_RATCHET,
    FLAG_DCAT_FALSE, FLAG_H2_SEALED, FLAG_HARDEN_24X7, FLAG_MEMBRANE_WRITE_ONLY, FLAG_PURE_MEM_MU,
    FLAG_P_TIME_STRATIFIED, FLAG_RAM_PINNED_RO, FLAG_TBOX_PINNED, FLAG_ZERO_DISK_CONFIG,
    FLAG_ZERO_WAIT_HUMAN, GENESIS_ANCHOR_LEN, GENESIS_MAGIC, MOUNTED_SLOT_MASK, OFF_GENESIS_EPOCH,
    OFF_GENESIS_RDFC_SHA512, OFF_LOGIC_ANCHOR_FLAGS, OFF_MAGIC, OFF_MOUNTED_SLOT_MASK,
    OFF_PREV_GENESIS_PREFIX, OFF_PROFILE_OID_HASH, OFF_SPEC_VERSION, SPEC_VERSION,
};

fn sample_record() -> GenesisAnchorRecord {
    GenesisAnchorRecord::new(
        0x0102_0304_0506_0708,
        0xDEAD_BEEF,
        0x07FF,
        [0x11; 32],
        [0x22; 64],
    )
}

/// Fence: every multi-byte scalar field is little-endian on the wire, with
/// byte-exact values — a big-endian encoder, a byte-swapped magic, or a
/// shifted offset flips this leg.
#[test]
fn wire_form_is_little_endian_per_field() {
    let b = sample_record().to_le_bytes();
    // magic: LE wire bytes are 33 4E 45 47; the ASCII spelling "GEN3" is
    // 47 45 4E 33 and is the documented trap — assert the LE order exactly
    // and that it is NOT the ASCII order.
    assert_eq!(&b[OFF_MAGIC..OFF_MAGIC + 4], &[0x33, 0x4E, 0x45, 0x47]);
    assert_ne!(&b[OFF_MAGIC..OFF_MAGIC + 4], b"GEN3");
    assert_eq!(
        &b[OFF_SPEC_VERSION..OFF_SPEC_VERSION + 4],
        &[0x03, 0x00, 0x01, 0x00]
    );
    assert_eq!(
        &b[OFF_GENESIS_EPOCH..OFF_GENESIS_EPOCH + 8],
        &[0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01]
    );
    assert_eq!(
        &b[OFF_MOUNTED_SLOT_MASK..OFF_MOUNTED_SLOT_MASK + 8],
        &[0xFF, 0x07, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]
    );
    assert_eq!(
        &b[OFF_PROFILE_OID_HASH..OFF_PROFILE_OID_HASH + 4],
        &[0xEF, 0xBE, 0xAD, 0xDE]
    );
    assert_eq!(
        &b[OFF_LOGIC_ANCHOR_FLAGS..OFF_LOGIC_ANCHOR_FLAGS + 4],
        &[0xFF, 0x07, 0x00, 0x00]
    );
}

/// Fence: the `OFF_*` constants are the true serialized offsets — sweep the
/// wire form field-by-field at the constant offsets and require each field's
/// bytes to round-trip back to the in-memory value. Any drift in an `OFF_*`
/// const, the serializer, or the layout flips this leg.
#[test]
fn offset_consts_match_serialized_wire_form() {
    let r = sample_record();
    let b = r.to_le_bytes();
    let read_u32 = |off: usize| u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]]);
    let read_u64 = |off: usize| {
        u64::from_le_bytes([
            b[off],
            b[off + 1],
            b[off + 2],
            b[off + 3],
            b[off + 4],
            b[off + 5],
            b[off + 6],
            b[off + 7],
        ])
    };
    assert_eq!(read_u32(OFF_MAGIC), r.genesis_magic);
    assert_eq!(read_u32(OFF_SPEC_VERSION), r.spec_version);
    assert_eq!(read_u64(OFF_GENESIS_EPOCH), r.genesis_epoch);
    assert_eq!(read_u64(OFF_MOUNTED_SLOT_MASK), r.mounted_slot_mask);
    assert_eq!(read_u32(OFF_PROFILE_OID_HASH), r.profile_oid_hash);
    assert_eq!(read_u32(OFF_LOGIC_ANCHOR_FLAGS), r.logic_anchor_flags);
    assert_eq!(
        &b[OFF_PREV_GENESIS_PREFIX..OFF_PREV_GENESIS_PREFIX + 32],
        &r.prev_genesis_prefix
    );
    assert_eq!(
        &b[OFF_GENESIS_RDFC_SHA512..OFF_GENESIS_RDFC_SHA512 + 64],
        &r.genesis_rdfc_sha512
    );
}

/// Fence: fields tile the record with no gaps and no overlaps — the field
/// regions named by the `OFF_*` constants must partition
/// `[0, GENESIS_ANCHOR_LEN)` exactly once (0..64 scalars + 32 + 64 array
/// bytes). An added, removed, or resized field flips this leg.
#[test]
fn field_regions_tile_record_exactly_once() {
    let mut cover = [0u8; GENESIS_ANCHOR_LEN];
    let mut mark = |cover: &mut [u8], off: usize, len: usize| {
        for slot in &mut cover[off..off + len] {
            *slot += 1;
        }
    };
    mark(&mut cover, OFF_MAGIC, 4);
    mark(&mut cover, OFF_SPEC_VERSION, 4);
    mark(&mut cover, OFF_GENESIS_EPOCH, 8);
    mark(&mut cover, OFF_MOUNTED_SLOT_MASK, 8);
    mark(&mut cover, OFF_PROFILE_OID_HASH, 4);
    mark(&mut cover, OFF_LOGIC_ANCHOR_FLAGS, 4);
    mark(&mut cover, OFF_PREV_GENESIS_PREFIX, 32);
    mark(&mut cover, OFF_GENESIS_RDFC_SHA512, 64);
    assert!(
        cover.iter().all(|&c| c == 1),
        "field regions must tile the 128-octet record exactly once"
    );
}

/// Fence: every wire form reconstructs the identical record — property over
/// several distinct bindings, not just the sample. A serializer that drops,
/// reorders, or re-encodes any field flips this leg.
#[test]
fn wire_round_trip_reconstructs_every_field() {
    let cases = [
        (1_u64, 0_u32, 0_u32, [0u8; 32], [0u8; 64]),
        (u64::MAX, u32::MAX, 0x07FF, [0xFF; 32], [0xFF; 64]),
        (
            42,
            0x5A5A_5A5A,
            FLAG_DCAT_FALSE | FLAG_H2_SEALED,
            [0x00; 32],
            [0xAB; 64],
        ),
    ];
    for (epoch, oid, flags, prev, rdfc) in cases {
        let r = GenesisAnchorRecord::new(epoch, oid, flags, prev, rdfc);
        let b = r.to_le_bytes();
        assert_eq!(b.len(), GENESIS_ANCHOR_LEN);
        assert_eq!(
            u32::from_le_bytes(b[OFF_MAGIC..OFF_MAGIC + 4].try_into().unwrap()),
            GENESIS_MAGIC
        );
        assert_eq!(
            u32::from_le_bytes(
                b[OFF_SPEC_VERSION..OFF_SPEC_VERSION + 4]
                    .try_into()
                    .unwrap()
            ),
            SPEC_VERSION
        );
        assert_eq!(
            u64::from_le_bytes(
                b[OFF_GENESIS_EPOCH..OFF_GENESIS_EPOCH + 8]
                    .try_into()
                    .unwrap()
            ),
            epoch
        );
        assert_eq!(
            u64::from_le_bytes(
                b[OFF_MOUNTED_SLOT_MASK..OFF_MOUNTED_SLOT_MASK + 8]
                    .try_into()
                    .unwrap()
            ),
            MOUNTED_SLOT_MASK
        );
        assert_eq!(
            u32::from_le_bytes(
                b[OFF_PROFILE_OID_HASH..OFF_PROFILE_OID_HASH + 4]
                    .try_into()
                    .unwrap()
            ),
            oid
        );
        assert_eq!(
            u32::from_le_bytes(
                b[OFF_LOGIC_ANCHOR_FLAGS..OFF_LOGIC_ANCHOR_FLAGS + 4]
                    .try_into()
                    .unwrap()
            ),
            flags
        );
        assert_eq!(
            &b[OFF_PREV_GENESIS_PREFIX..OFF_PREV_GENESIS_PREFIX + 32],
            &prev
        );
        assert_eq!(
            &b[OFF_GENESIS_RDFC_SHA512..OFF_GENESIS_RDFC_SHA512 + 64],
            &rdfc
        );
    }
}

/// Fence: the 11 `FLAG_*` bits are distinct single bits within bits 0..=10
/// and disjoint from the canonical slot mask width. A duplicated, shifted,
/// or widened flag constant flips this leg.
#[test]
fn flag_bits_are_distinct_single_bits() {
    let flags = [
        FLAG_DCAT_FALSE,
        FLAG_TBOX_PINNED,
        FLAG_P_TIME_STRATIFIED,
        FLAG_H2_SEALED,
        FLAG_PURE_MEM_MU,
        FLAG_RAM_PINNED_RO,
        FLAG_HARDEN_24X7,
        FLAG_MEMBRANE_WRITE_ONLY,
        FLAG_CVE2REQ_RATCHET,
        FLAG_ZERO_DISK_CONFIG,
        FLAG_ZERO_WAIT_HUMAN,
    ];
    for (i, f) in flags.iter().enumerate() {
        assert_eq!(f.count_ones(), 1, "flag {i} must be a single bit");
        assert!(*f <= 1 << 10, "flag {i} must live in bits 0..=10");
    }
    // Disjointness: pairwise ORs never collapse.
    for i in 0..flags.len() {
        for j in (i + 1)..flags.len() {
            assert_ne!(flags[i], flags[j], "flags {i} and {j} collide");
            assert_eq!(flags[i] & flags[j], 0, "flags {i} and {j} overlap");
        }
    }
    // DCAT=false is bit 0 by law.
    assert_eq!(FLAG_DCAT_FALSE, 1);
    // All flags together still fit inside the 11-bit flag field (0x7FF).
    let all: u32 = flags.iter().fold(0, |acc, f| acc | f);
    assert_eq!(all, 0x07FF);
    assert!(all & !MOUNTED_SLOT_MASK == 0);
}

/// Fence: the error's wire code and Display string are stable — a changed
/// code string or a Display that stops carrying the code flips this leg.
#[test]
fn error_code_and_display_stable() {
    let err = AnchorError::ConservationMismatch;
    assert_eq!(err.code(), "0xE502");
    assert_eq!(AnchorError::CONSERVATION_MISMATCH_CODE, "0xE502");
    let rendered = format!("{err}");
    assert_eq!(rendered, "0xE502 bit conservation mismatch");
    assert!(rendered.contains("0xE502"));
    // The code is also carried through the conservation path itself.
    let mut a = sample_record().to_le_bytes();
    a[64] ^= 0x80;
    let b = sample_record().to_le_bytes();
    let e = verify_bit_conservation(&a, &b).unwrap_err();
    assert_eq!(e.code(), "0xE502");
    assert!(format!("{e}").contains("0xE502"));
}

/// Fence: conservation is width-faithful — a mutation in ANY of the 128
/// octets flips, and byte-identical projections conserve. This leg pins the
/// full width (the base court strides bit 3; this strides bits 0 and 7) so
/// a narrow `==` re-implementation of `verify_bit_conservation` over a
/// prefix flips here.
#[test]
fn conservation_covers_full_width_every_byte_two_bits() {
    for byte in 0..GENESIS_ANCHOR_LEN {
        for bit in [0u8, 7] {
            let mut a = sample_record().to_le_bytes();
            a[byte] ^= 1 << bit;
            let b = sample_record().to_le_bytes();
            assert_eq!(
                verify_bit_conservation(&a, &b).unwrap_err(),
                AnchorError::ConservationMismatch,
                "byte {byte} bit {bit} must refuse"
            );
            // The same flip applied to BOTH operands conserves (symmetry).
            let mut b2 = b;
            b2[byte] ^= 1 << bit;
            assert!(verify_bit_conservation(&a, &b2).is_ok());
        }
    }
}

/// Fence: fixed RFC-bound fields are pinned in memory and on the wire for
/// arbitrary caller bindings — a builder that leaks caller data into
/// magic/version/slot-mask (or omits them) flips this leg.
#[test]
fn rfc_fixed_fields_pinned_for_arbitrary_bindings() {
    for epoch in [0_u64, 1, 2, u64::MAX] {
        let r = GenesisAnchorRecord::new(epoch, 0x1234_5678, 0, [9; 32], [7; 64]);
        assert_eq!(r.genesis_magic, GENESIS_MAGIC);
        assert_eq!(r.spec_version, SPEC_VERSION);
        assert_eq!(r.mounted_slot_mask, MOUNTED_SLOT_MASK);
        let b = r.to_le_bytes();
        assert_eq!(&b[0..4], &GENESIS_MAGIC.to_le_bytes());
        assert_eq!(&b[4..8], &SPEC_VERSION.to_le_bytes());
        assert_eq!(&b[16..24], &MOUNTED_SLOT_MASK.to_le_bytes());
    }
}

/// Fence: `new` respects epoch monotonic inputs verbatim (no clamping to
/// `e >= 1` in the builder — the law is on the projection side); a builder
/// that silently rewrites caller-supplied bindings flips this leg.
#[test]
fn builder_preserves_caller_bindings_verbatim() {
    let prev = [0xA5_u8; 32];
    let rdfc = [0x5A_u8; 64];
    let r = GenesisAnchorRecord::new(9_876_543_210, 0x0F0F_0F0F, 0x0401, prev, rdfc);
    assert_eq!(r.genesis_epoch, 9_876_543_210);
    assert_eq!(r.profile_oid_hash, 0x0F0F_0F0F);
    assert_eq!(r.logic_anchor_flags, 0x0401);
    assert_eq!(r.prev_genesis_prefix, prev);
    assert_eq!(r.genesis_rdfc_sha512, rdfc);
}
