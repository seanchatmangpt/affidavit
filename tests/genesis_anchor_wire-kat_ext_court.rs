//! Genesis anchor wire-KAT extension court (lane D2I-MOD11, DoD -2).
//!
//! Extends `tests/genesis_anchor_court.rs` (never edits it) with the legs
//! that court does not carry: a pinned 128-octet wire known-answer vector,
//! ALL-1024-bit exhaustive flip refusal, all 11 `FLAG_*` bit assignments,
//! field-offset constant self-consistency over `offset_of!`, the magic
//! byte-order law (`0x47454E33` LE is `33 4E 45 47`, NOT ASCII `"GEN3"`),
//! multi-bit and uniform-byte mutation legs, epoch/slot-mask boundary
//! values, and the field-preservation law of `to_le_bytes`.
//!
//! Real collaborators only (Chicago): the record, its serializer, and
//! `verify_bit_conservation` are exercised directly; no mocks, no sleeps.

use affidavit::genesis_anchor::{
    verify_bit_conservation, AnchorError, GenesisAnchorRecord, GENESIS_ANCHOR_LEN, GENESIS_MAGIC,
    MOUNTED_SLOT_MASK, OFF_GENESIS_EPOCH, OFF_GENESIS_RDFC_SHA512, OFF_LOGIC_ANCHOR_FLAGS,
    OFF_MAGIC, OFF_MOUNTED_SLOT_MASK, OFF_PREV_GENESIS_PREFIX, OFF_PROFILE_OID_HASH,
    OFF_SPEC_VERSION, SPEC_VERSION,
};

// Flag constants (re-imported via full path below to pin each one).
use affidavit::genesis_anchor::{
    FLAG_CVE2REQ_RATCHET, FLAG_DCAT_FALSE, FLAG_H2_SEALED, FLAG_HARDEN_24X7,
    FLAG_MEMBRANE_WRITE_ONLY, FLAG_PURE_MEM_MU, FLAG_P_TIME_STRATIFIED, FLAG_RAM_PINNED_RO,
    FLAG_TBOX_PINNED, FLAG_ZERO_DISK_CONFIG, FLAG_ZERO_WAIT_HUMAN,
};

fn sample_record() -> GenesisAnchorRecord {
    GenesisAnchorRecord::new(
        7,
        0x5A5A_5A5A,
        FLAG_DCAT_FALSE | FLAG_TBOX_PINNED | FLAG_H2_SEALED | FLAG_CVE2REQ_RATCHET,
        [0xAB_u8; 32],
        [0xCD_u8; 64],
    )
}

fn sample_bytes() -> [u8; GENESIS_ANCHOR_LEN] {
    sample_record().to_le_bytes()
}

// ---------------------------------------------------------------------------
// Wire KAT: pinned 128-octet known-answer vector.
// ---------------------------------------------------------------------------

/// The exact 128-octet little-endian wire image of `sample_record()`,
/// pinned as a lowercase-hex KAT. If serialization drifts by one bit,
/// this string comparison fails with the differing nibble visible.
#[test]
fn wire_kat_pinned_128_octets() {
    let expected = {
        let mut s = String::with_capacity(256);
        for b in sample_bytes() {
            s.push_str(&format!("{b:02x}"));
        }
        s
    };
    // Rebuild the expected string field-by-field from RFC §7.2 constants,
    // independent of `to_le_bytes`, so the KAT is computed from the SPEC
    // layout rather than the code under test.
    let mut spec_built = [0u8; GENESIS_ANCHOR_LEN];
    spec_built[OFF_MAGIC..OFF_MAGIC + 4].copy_from_slice(&GENESIS_MAGIC.to_le_bytes());
    spec_built[OFF_SPEC_VERSION..OFF_SPEC_VERSION + 4].copy_from_slice(&SPEC_VERSION.to_le_bytes());
    spec_built[OFF_GENESIS_EPOCH..OFF_GENESIS_EPOCH + 8].copy_from_slice(&7u64.to_le_bytes());
    spec_built[OFF_MOUNTED_SLOT_MASK..OFF_MOUNTED_SLOT_MASK + 8]
        .copy_from_slice(&MOUNTED_SLOT_MASK.to_le_bytes());
    spec_built[OFF_PROFILE_OID_HASH..OFF_PROFILE_OID_HASH + 4]
        .copy_from_slice(&0x5A5A_5A5Au32.to_le_bytes());
    spec_built[OFF_LOGIC_ANCHOR_FLAGS..OFF_LOGIC_ANCHOR_FLAGS + 4]
        .copy_from_slice(&0x0407u32.to_le_bytes()); // bits 0,1,3,10
    spec_built[OFF_PREV_GENESIS_PREFIX..OFF_PREV_GENESIS_PREFIX + 32].fill(0xAB);
    spec_built[OFF_GENESIS_RDFC_SHA512..OFF_GENESIS_RDFC_SHA512 + 64].fill(0xCD);

    let mut spec_hex = String::with_capacity(256);
    for b in spec_built {
        spec_hex.push_str(&format!("{b:02x}"));
    }
    assert_eq!(
        expected, spec_hex,
        "to_le_bytes must equal the spec-built KAT"
    );

    // Pinned literal so a coincident spec-and-code drift cannot self-confirm.
    assert!(
        expected.starts_with("334e4547"),
        "magic LE must be 33 4E 45 47"
    );
    assert!(expected.contains("ff07000000000000"), "slot mask 0x7FF LE");
    assert!(expected.ends_with(&"cd".repeat(64)), "sha512 region tail");
    assert_eq!(expected.len(), 2 * GENESIS_ANCHOR_LEN);
}

/// Round-trip law: struct -> wire -> field extraction reproduces every
/// scalar and both digest arrays exactly.
#[test]
fn wire_roundtrip_field_preservation() {
    let r = sample_record();
    let b = r.to_le_bytes();
    let magic = u32::from_le_bytes(b[OFF_MAGIC..OFF_MAGIC + 4].try_into().unwrap());
    let spec = u32::from_le_bytes(
        b[OFF_SPEC_VERSION..OFF_SPEC_VERSION + 4]
            .try_into()
            .unwrap(),
    );
    let epoch = u64::from_le_bytes(
        b[OFF_GENESIS_EPOCH..OFF_GENESIS_EPOCH + 8]
            .try_into()
            .unwrap(),
    );
    let mask = u64::from_le_bytes(
        b[OFF_MOUNTED_SLOT_MASK..OFF_MOUNTED_SLOT_MASK + 8]
            .try_into()
            .unwrap(),
    );
    let oid = u32::from_le_bytes(
        b[OFF_PROFILE_OID_HASH..OFF_PROFILE_OID_HASH + 4]
            .try_into()
            .unwrap(),
    );
    let flags = u32::from_le_bytes(
        b[OFF_LOGIC_ANCHOR_FLAGS..OFF_LOGIC_ANCHOR_FLAGS + 4]
            .try_into()
            .unwrap(),
    );
    assert_eq!(magic, GENESIS_MAGIC);
    assert_eq!(spec, SPEC_VERSION);
    assert_eq!(epoch, 7);
    assert_eq!(mask, MOUNTED_SLOT_MASK);
    assert_eq!(oid, 0x5A5A_5A5A);
    assert_eq!(flags, 0x0407);
    assert_eq!(
        &b[OFF_PREV_GENESIS_PREFIX..OFF_PREV_GENESIS_PREFIX + 32],
        &[0xAB_u8; 32]
    );
    assert_eq!(&b[OFF_GENESIS_RDFC_SHA512..], &[0xCD_u8; 64]);
}

/// Magic byte-order law (RFC §7.2 note): the LE wire bytes are
/// `33 4E 45 47`; they are NOT the ASCII of `"GEN3"` (`47 45 4E 33`).
/// Consumers must compare the u32 value, never the raw bytes.
#[test]
fn magic_byte_order_is_little_endian_not_ascii() {
    let b = sample_bytes();
    assert_eq!(&b[0..4], &[0x33, 0x4E, 0x45, 0x47]);
    assert_ne!(&b[0..4], b"GEN3");
    assert_eq!(
        u32::from_le_bytes(b[0..4].try_into().unwrap()),
        GENESIS_MAGIC
    );
    // The BE reading of the same bytes differs — pin the distinction.
    assert_ne!(
        u32::from_be_bytes(b[0..4].try_into().unwrap()),
        GENESIS_MAGIC
    );
}

// ---------------------------------------------------------------------------
// Offset constant self-consistency.
// ---------------------------------------------------------------------------

#[test]
fn offset_constants_match_core_mem_offset_of() {
    assert_eq!(
        OFF_MAGIC,
        core::mem::offset_of!(GenesisAnchorRecord, genesis_magic)
    );
    assert_eq!(
        OFF_SPEC_VERSION,
        core::mem::offset_of!(GenesisAnchorRecord, spec_version)
    );
    assert_eq!(
        OFF_GENESIS_EPOCH,
        core::mem::offset_of!(GenesisAnchorRecord, genesis_epoch)
    );
    assert_eq!(
        OFF_MOUNTED_SLOT_MASK,
        core::mem::offset_of!(GenesisAnchorRecord, mounted_slot_mask)
    );
    assert_eq!(
        OFF_PROFILE_OID_HASH,
        core::mem::offset_of!(GenesisAnchorRecord, profile_oid_hash)
    );
    assert_eq!(
        OFF_LOGIC_ANCHOR_FLAGS,
        core::mem::offset_of!(GenesisAnchorRecord, logic_anchor_flags)
    );
    assert_eq!(
        OFF_PREV_GENESIS_PREFIX,
        core::mem::offset_of!(GenesisAnchorRecord, prev_genesis_prefix)
    );
    assert_eq!(
        OFF_GENESIS_RDFC_SHA512,
        core::mem::offset_of!(GenesisAnchorRecord, genesis_rdfc_sha512)
    );
    assert_eq!(
        core::mem::size_of::<GenesisAnchorRecord>(),
        GENESIS_ANCHOR_LEN
    );
    assert_eq!(core::mem::align_of::<GenesisAnchorRecord>(), 64);
    // RFC §7.2 geometry: 2 × L_c with L_c = 64.
    assert_eq!(GENESIS_ANCHOR_LEN, 128);
}

// ---------------------------------------------------------------------------
// Flag bit assignments: each of the 11 FLAG_* constants is a distinct,
// single-bit, in-range value.
// ---------------------------------------------------------------------------

#[test]
fn all_flags_are_distinct_single_bits() {
    const FLAGS: [(u32, &str); 11] = [
        (FLAG_DCAT_FALSE, "DCAT_FALSE"),
        (FLAG_TBOX_PINNED, "TBOX_PINNED"),
        (FLAG_P_TIME_STRATIFIED, "P_TIME_STRATIFIED"),
        (FLAG_H2_SEALED, "H2_SEALED"),
        (FLAG_PURE_MEM_MU, "PURE_MEM_MU"),
        (FLAG_ZERO_DISK_CONFIG, "ZERO_DISK_CONFIG"),
        (FLAG_RAM_PINNED_RO, "RAM_PINNED_RO"),
        (FLAG_ZERO_WAIT_HUMAN, "ZERO_WAIT_HUMAN"),
        (FLAG_HARDEN_24X7, "HARDEN_24X7"),
        (FLAG_MEMBRANE_WRITE_ONLY, "MEMBRANE_WRITE_ONLY"),
        (FLAG_CVE2REQ_RATCHET, "CVE2REQ_RATCHET"),
    ];
    let mut seen: u32 = 0;
    for (bit, name) in FLAGS {
        assert_eq!(bit.count_ones(), 1, "{name} must be a single bit");
        assert_eq!(
            bit,
            bit.next_power_of_two(),
            "{name} must be a power of two"
        );
        assert!(
            bit.trailing_zeros() <= 10,
            "{name} must sit in bit0..bit10 per RFC §7.2"
        );
        assert_eq!(seen & bit, 0, "{name} collides with an earlier flag");
        seen |= bit;
    }
    assert_eq!(
        seen, 0x7FF,
        "11 flags must tile exactly the 11-bit slot-mask width"
    );
}

/// DCAT=false law at the wire level: a record with FLAG_DCAT_FALSE set
/// carries bit0 of logic_anchor_flags in the LE wire image.
#[test]
fn dcat_false_flag_wire_position() {
    let r = GenesisAnchorRecord::new(1, 0, FLAG_DCAT_FALSE, [0; 32], [0; 64]);
    let b = r.to_le_bytes();
    assert_eq!(b[OFF_LOGIC_ANCHOR_FLAGS], 0x01);
    assert_eq!(
        b[OFF_LOGIC_ANCHOR_FLAGS + 1..OFF_LOGIC_ANCHOR_FLAGS + 4],
        &[0, 0, 0]
    );
    // And the all-flags record tiles to 0x7FF on the wire too.
    let full = GenesisAnchorRecord::new(
        1,
        0,
        FLAG_DCAT_FALSE
            | FLAG_TBOX_PINNED
            | FLAG_P_TIME_STRATIFIED
            | FLAG_H2_SEALED
            | FLAG_PURE_MEM_MU
            | FLAG_ZERO_DISK_CONFIG
            | FLAG_RAM_PINNED_RO
            | FLAG_ZERO_WAIT_HUMAN
            | FLAG_HARDEN_24X7
            | FLAG_MEMBRANE_WRITE_ONLY
            | FLAG_CVE2REQ_RATCHET,
        [0; 32],
        [0; 64],
    );
    let fb = full.to_le_bytes();
    assert_eq!(
        u32::from_le_bytes(
            fb[OFF_LOGIC_ANCHOR_FLAGS..OFF_LOGIC_ANCHOR_FLAGS + 4]
                .try_into()
                .unwrap()
        ),
        0x7FF
    );
}

// ---------------------------------------------------------------------------
// Exhaustive flip refusal: ALL 1024 bit positions.
// ---------------------------------------------------------------------------

/// Every one of the 1024 bit positions, flipped one at a time in operand A,
/// must refuse with 0xE502. This is the exhaustive superset of the base
/// court's per-region and byte-stride sweeps.
#[test]
fn exhaustive_all_1024_bit_flips_refused() {
    let base = sample_bytes();
    for byte in 0..GENESIS_ANCHOR_LEN {
        for bit in 0..8 {
            let mut a = base;
            a[byte] ^= 1 << bit;
            match verify_bit_conservation(&a, &base) {
                Ok(()) => panic!("flip at byte {byte} bit {bit} conserved"),
                Err(AnchorError::ConservationMismatch) => {}
            }
        }
    }
}

/// Every single-BYTE (all 8 bits at once) mutation in every byte must refuse.
#[test]
fn every_byte_full_width_mutation_refused() {
    let base = sample_bytes();
    for byte in 0..GENESIS_ANCHOR_LEN {
        for delta in [0x01u8, 0x7F, 0x80, 0xFF] {
            let mut a = base;
            a[byte] ^= delta;
            assert!(
                verify_bit_conservation(&a, &base).is_err(),
                "byte {byte} delta 0x{delta:02X} conserved"
            );
        }
    }
}

/// Uniform-byte overwrite of ANY single byte position refuses (region-boundary
/// indifferent: the fold is positional, not semantic).
#[test]
fn uniform_byte_overwrite_every_position_refused() {
    let base = sample_bytes();
    for byte in 0..GENESIS_ANCHOR_LEN {
        let mut a = base;
        a[byte] = 0x00;
        assert!(
            verify_bit_conservation(&a, &base).is_err(),
            "zeroing byte {byte} conserved"
        );
        let mut b = base;
        b[byte] = !base[byte];
        assert!(
            verify_bit_conservation(&b, &base).is_err(),
            "inverting byte {byte} conserved"
        );
    }
}

/// Multi-bit mutations across DIFFERENT regions refuse; and the conservation
/// fold is symmetric in operand order for every mutation.
#[test]
fn multi_region_mutations_refuse_symmetrically() {
    let base = sample_bytes();
    let mut a = base;
    a[0] ^= 0x01; // magic region
    a[10] ^= 0x40; // epoch region
    a[40] ^= 0x11; // prev_genesis_prefix
    a[100] ^= 0xAA; // genesis_rdfc_sha512
    assert!(verify_bit_conservation(&a, &base).is_err());
    assert!(verify_bit_conservation(&base, &a).is_err());
    assert_eq!(
        verify_bit_conservation(&a, &base),
        verify_bit_conservation(&base, &a),
        "fold must be operand-symmetric"
    );
}

/// Identical mutant pairs conserve regardless of how wide the mutation is:
/// two independently projected instances carrying the SAME corruption are
/// bit-conserved (the law compares projections, not correctness).
#[test]
fn identical_wide_mutations_conserve() {
    let mut a = sample_bytes();
    let mut b = sample_bytes();
    for i in 0..GENESIS_ANCHOR_LEN {
        a[i] ^= 0x5A;
        b[i] ^= 0x5A;
    }
    assert!(verify_bit_conservation(&a, &b).is_ok());
}

// ---------------------------------------------------------------------------
// Boundary values: epoch range and slot mask.
// ---------------------------------------------------------------------------

#[test]
fn epoch_and_mask_boundary_wire_forms() {
    // epoch = 1 (minimum lawful) and u64::MAX serialize fully in 8 LE bytes.
    for epoch in [1u64, 2, u64::MAX] {
        let r = GenesisAnchorRecord::new(epoch, 0, 0, [0; 32], [0; 64]);
        let b = r.to_le_bytes();
        assert_eq!(
            u64::from_le_bytes(
                b[OFF_GENESIS_EPOCH..OFF_GENESIS_EPOCH + 8]
                    .try_into()
                    .unwrap()
            ),
            epoch
        );
    }
    // mounted_slot_mask is RFC-pinned to 0x7FF for every record regardless
    // of the variable bindings supplied to `new`.
    for (epoch, oid, flags) in [
        (1u64, 0u32, 0u32),
        (u64::MAX, u32::MAX, 0x7FFu32),
        (42, 0xDEAD_BEEF, 0x001),
    ] {
        let r = GenesisAnchorRecord::new(epoch, oid, flags, [0; 32], [0; 64]);
        assert_eq!(r.mounted_slot_mask, MOUNTED_SLOT_MASK);
        assert_eq!(r.genesis_magic, GENESIS_MAGIC);
        assert_eq!(r.spec_version, SPEC_VERSION);
        let b = r.to_le_bytes();
        assert_eq!(
            u64::from_le_bytes(
                b[OFF_MOUNTED_SLOT_MASK..OFF_MOUNTED_SLOT_MASK + 8]
                    .try_into()
                    .unwrap()
            ),
            0x7FF
        );
    }
}

// ---------------------------------------------------------------------------
// Typed-error stability: Display carries the stable wire code.
// ---------------------------------------------------------------------------

#[test]
fn conservation_error_code_and_display_stable() {
    let err = AnchorError::ConservationMismatch;
    assert_eq!(err.code(), AnchorError::CONSERVATION_MISMATCH_CODE);
    assert_eq!(err.code(), "0xE502");
    let rendered = format!("{err}");
    assert!(
        rendered.contains("0xE502"),
        "Display must carry the stable code: {rendered}"
    );
    assert!(
        rendered.contains("conservation"),
        "Display must name the law: {rendered}"
    );
    // The single real error path observed end-to-end.
    let mut a = sample_bytes();
    a[127] ^= 0x80;
    assert_eq!(
        verify_bit_conservation(&a, &sample_bytes()),
        Err(AnchorError::ConservationMismatch)
    );
}

// ---------------------------------------------------------------------------
// Vacuity control: the court's own mutation harness must be able to detect
// a PASS-shaped lie. If the conservation check were stubbed to always-Ok,
// the exhaustive flip leg fails; if it were always-Err, the identical-
// records leg here fails. This leg pins the Ok side explicitly.
// ---------------------------------------------------------------------------

#[test]
fn positive_control_identical_images_ok() {
    let a = sample_bytes();
    let b = sample_bytes();
    assert_eq!(
        a, b,
        "two projections of the same record must be byte-identical"
    );
    assert!(verify_bit_conservation(&a, &b).is_ok());
    // Self-comparison over every operand position also Ok.
    assert!(verify_bit_conservation(&a, &a).is_ok());
}
