//! RFC-L1BB-0003 bitflip coverage extension for `src/genesis_l1bb3.rs`
//! (`0xE502` conservation check, fail-closed on every single-bit flip).
//!
//! Extends `tests/genesis_l1bb3_sbom_cbom_court.rs`, which exercises exactly one
//! flip leg (digest byte 0, bit 0). This court proves the mutation legs that
//! flip across the full observed-digest surface, the stored
//! `genesis_rdfc_sha512` field, the `magic` word, and the
//! `mounted_slot_mask` word — real collaborators, no mocks, no sleeps.

use affidavit::genesis_l1bb3::{
    GenesisAnchorRecord, GEN3_MAGIC, GENESIS_SPEC_V1_3, MOUNTED_SLOT_MASK_11,
};

/// Every single-bit flip anywhere in the 64-byte observed digest must fail
/// closed with the typed `0xE502` refusal (512 mutation legs, all flip).
#[test]
fn conservation_refuses_every_single_bit_flip_of_observed_digest() {
    let digest = [0xA5u8; 64];
    let anchor = GenesisAnchorRecord::new(7, digest);
    assert!(anchor.verify_conservation(&digest).is_ok());

    for byte in 0..64usize {
        for bit in 0..8u32 {
            let mut mutated = digest;
            mutated[byte] ^= 1 << bit;
            assert_eq!(
                anchor.verify_conservation(&mutated),
                Err("0xE502"),
                "unflipped mutation leg: byte {byte} bit {bit}"
            );
        }
    }
}

/// A flip in the *stored* `genesis_rdfc_sha512` field (record tampered, digest
/// clean) must also refuse — conservation compares stored vs observed, not
/// stored vs itself.
#[test]
fn conservation_refuses_flip_in_stored_genesis_rdfc_sha512() {
    let digest = [0x5Au8; 64];
    let mut anchor = GenesisAnchorRecord::new(1, digest);
    assert!(anchor.verify_conservation(&digest).is_ok());

    for byte in [0usize, 31, 63] {
        for bit in [0u32, 4, 7] {
            let mut tampered = anchor;
            tampered.genesis_rdfc_sha512[byte] ^= 1 << bit;
            assert_eq!(
                tampered.verify_conservation(&digest),
                Err("0xE502"),
                "stored-digest flip leg: byte {byte} bit {bit}"
            );
        }
    }
    anchor.genesis_rdfc_sha512[63] ^= 0x80;
    assert_eq!(anchor.verify_conservation(&digest), Err("0xE502"));
}

/// Flips in the `magic` word must refuse: any bit perturbation of `GEN3_MAGIC`
/// breaks the `magic != GEN3_MAGIC` guard.
#[test]
fn conservation_refuses_magic_bit_flips() {
    let digest = [0x11u8; 64];
    let mut anchor = GenesisAnchorRecord::new(3, digest);

    // Sanity: the pristine record still carries the lawful constants.
    assert_eq!(anchor.magic, GEN3_MAGIC);
    assert_eq!(anchor.spec_version, GENESIS_SPEC_V1_3);
    assert_eq!(anchor.mounted_slot_mask, MOUNTED_SLOT_MASK_11);

    for bit in 0..32u32 {
        let mut tampered = anchor;
        tampered.magic ^= 1 << bit;
        assert_eq!(
            tampered.verify_conservation(&digest),
            Err("0xE502"),
            "magic flip leg: bit {bit}"
        );
    }
}

/// Flips in the `mounted_slot_mask` word must refuse (11 mounted slots pinned
/// to `0x7FF`).
#[test]
fn conservation_refuses_mounted_slot_mask_bit_flips() {
    let digest = [0x77u8; 64];
    let mut anchor = GenesisAnchorRecord::new(9, digest);

    for bit in 0..32u32 {
        let mut tampered = anchor;
        tampered.mounted_slot_mask ^= 1 << bit;
        assert_eq!(
            tampered.verify_conservation(&digest),
            Err("0xE502"),
            "slot-mask flip leg: bit {bit}"
        );
    }
}

/// Non-tamper polarity: the lawful record verifies for arbitrary epochs and
/// digests (the check is equality-based, never a per-byte allowlist that a
/// mutation could satisfy). Deterministic across repeated calls.
#[test]
fn conservation_accepts_lawful_record_deterministically() {
    let mut digest = [0u8; 64];
    for (i, b) in digest.iter_mut().enumerate() {
        *b = (i as u8) ^ 0xC3;
    }
    let anchor = GenesisAnchorRecord::new(u32::MAX, digest);
    for _ in 0..8 {
        assert!(anchor.verify_conservation(&digest).is_ok());
    }
    // A distinct-but-valid digest still verifies (conservation is relational).
    let mut other = digest;
    other[0] ^= 0xFF;
    let anchor2 = GenesisAnchorRecord::new(0, other);
    assert!(anchor2.verify_conservation(&other).is_ok());
}
