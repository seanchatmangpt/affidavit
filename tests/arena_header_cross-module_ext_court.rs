//! Arena Control Header cross-module extension court (lane D2I-MOD25).
//!
//! Delta legs over [`tests/genesis_anchor_court.rs`], which already covers
//! geometry, per-field wire offsets, and untyped `verify_wire_conservation`
//! bit-flip Red Witness. This court covers the aspects that court does not:
//!
//! 1. the typed `HeaderConservation::verify_conservation` failure leg
//!    (returns `ArenaHeaderError` — not just the untyped fn),
//! 2. `ArenaHeaderError` Display/code formatting and `0xE502` parity with
//!    `genesis_anchor::AnchorError`,
//! 3. trait-vs-inherent serialization parity for both header types
//!    (`HeaderConservation::to_le_bytes` == inherent wire form),
//! 4. distinct-projection mutation through the trait path (real field
//!    mutations that flip the verdict, not byte-grid flips only),
//! 5. cross-module shared-trait dispatch (`&dyn`-free generic dispatch over
//!    both headers through one generic fn).

use affidavit::arena_header::{
    verify_wire_conservation, ArenaControlHeader, ArenaHeaderError, HeaderConservation,
    ARENA_HEADER_LEN, L1B3_MAGIC, OFF_ASSURANCE_FLAGS, OFF_DEQUE_CAPACITY_LOG2, OFF_GLOBAL_EPOCH,
    OFF_KEM_RATCHET_EPOCH, OFF_MAGIC, OFF_POLICY_TBOX_SHA512, OFF_PRIMARY_LANE_COUNT,
    OFF_RESERVED_ZERO, OFF_RING_CAPACITY_LOG2,
};
use affidavit::genesis_anchor::{
    verify_bit_conservation, AnchorError, GenesisAnchorRecord, GENESIS_ANCHOR_LEN, GENESIS_MAGIC,
};

fn arena_a() -> ArenaControlHeader {
    ArenaControlHeader::new(14, 12, 8, 2, 9, 4, 0x5A5A_5A5A, 0x07FF, [0xEF_u8; 64])
}

/// Same construction, different variable bindings: a REAL distinct
/// projection (not a byte-grid flip), exercising the mismatch path through
/// struct equality.
fn arena_b() -> ArenaControlHeader {
    ArenaControlHeader::new(15, 12, 8, 2, 9, 4, 0x5A5A_5A5A, 0x07FF, [0xEF_u8; 64])
}

fn anchor_a() -> GenesisAnchorRecord {
    GenesisAnchorRecord::new(7, 0x5A5A_5A5A, 0x07FF, [0xAB_u8; 32], [0xCD_u8; 64])
}

/// Same construction with a different prefix binding: real distinct
/// projection of the anchor header.
fn anchor_b() -> GenesisAnchorRecord {
    GenesisAnchorRecord::new(7, 0x5A5A_5A5A, 0x0700, [0xAB_u8; 32], [0xCD_u8; 64])
}

// ---------------------------------------------------------------------------
// 1. Typed trait-path conservation legs
// ---------------------------------------------------------------------------

#[test]
fn trait_path_identical_projections_conserve() {
    let ok = HeaderConservation::verify_conservation(&arena_a(), &arena_a());
    assert!(ok.is_ok(), "byte-identical arena projections must conserve");

    let ok = HeaderConservation::verify_conservation(&anchor_a(), &anchor_a());
    assert!(
        ok.is_ok(),
        "byte-identical anchor projections must conserve"
    );
}

/// The typed trait path must FAIL CLOSED on distinct projections with the
/// typed `ArenaHeaderError::ConservationMismatch` — this leg did not exist
/// for the trait method before this court (the sibling court only flipped
/// bytes through the untyped `verify_wire_conservation`).
#[test]
fn trait_path_distinct_projection_refused_typed() {
    let err = HeaderConservation::verify_conservation(&arena_a(), &arena_b()).unwrap_err();
    assert_eq!(err, ArenaHeaderError::ConservationMismatch);
    assert_eq!(err.code(), ArenaHeaderError::CONSERVATION_MISMATCH_CODE);
    assert_eq!(err.code(), "0xE502");

    // Anchor side: distinct anchor projections also refuse through the
    // shared trait (default body, both types).
    let err = HeaderConservation::verify_conservation(&anchor_a(), &anchor_b()).unwrap_err();
    assert_eq!(err, ArenaHeaderError::ConservationMismatch);
}

/// Mutation leg that flips: rerunning the same trait call on the identical
/// pair must still conserve — proves the refusal above came from the input
/// difference, not from a stateful or vacuously-failing check.
#[test]
fn trait_path_verdict_flips_with_input() {
    let a = arena_a();
    assert!(HeaderConservation::verify_conservation(&a, &arena_a()).is_ok());
    assert!(HeaderConservation::verify_conservation(&a, &arena_b()).is_err());
    // Re-check the positive leg after the negative leg: no state carryover.
    assert!(HeaderConservation::verify_conservation(&a, &arena_a()).is_ok());
}

// ---------------------------------------------------------------------------
// 2. Error type Display/code parity with the anchor error
// ---------------------------------------------------------------------------

#[test]
fn arena_error_display_and_code() {
    let err = ArenaHeaderError::ConservationMismatch;
    let rendered = err.to_string();
    assert_eq!(rendered, "0xE502 bit conservation mismatch");
    assert!(rendered.contains(ArenaHeaderError::CONSERVATION_MISMATCH_CODE));
    // std::error::Error via Display: usable as a boxed error.
    let boxed: Box<dyn std::error::Error> = Box::new(err);
    assert_eq!(boxed.to_string(), rendered);
}

#[test]
fn error_code_parity_across_modules() {
    assert_eq!(
        ArenaHeaderError::CONSERVATION_MISMATCH_CODE,
        AnchorError::CONSERVATION_MISMATCH_CODE,
    );
    assert_eq!(ArenaHeaderError::ConservationMismatch.code(), "0xE502");
    assert_eq!(
        AnchorError::ConservationMismatch.code(),
        ArenaHeaderError::ConservationMismatch.code(),
    );
}

// ---------------------------------------------------------------------------
// 3. Trait-vs-inherent serialization parity
// ---------------------------------------------------------------------------

#[test]
fn trait_to_le_bytes_matches_inherent_wire_form() {
    let h = arena_a();
    let via_trait = HeaderConservation::to_le_bytes(&h);
    let inherent = h.wire_bytes();
    assert_eq!(via_trait.as_ref(), inherent.as_slice());

    let r = anchor_a();
    let via_trait = <GenesisAnchorRecord as HeaderConservation>::to_le_bytes(&r);
    let inherent = GenesisAnchorRecord::to_le_bytes(&r);
    assert_eq!(via_trait.as_ref(), inherent.as_slice());
}

#[test]
fn wire_len_consts_agree_with_array_lens() {
    assert_eq!(
        <ArenaControlHeader as HeaderConservation>::WIRE_LEN,
        ARENA_HEADER_LEN
    );
    assert_eq!(
        <GenesisAnchorRecord as HeaderConservation>::WIRE_LEN,
        GENESIS_ANCHOR_LEN
    );
    assert_eq!(ARENA_HEADER_LEN, 128);
    assert_eq!(GENESIS_ANCHOR_LEN, 128);
}

// ---------------------------------------------------------------------------
// 4. Cross-module generic dispatch over the shared trait
// ---------------------------------------------------------------------------

/// One generic function, two header types: proves the shared trait is the
/// single conservation law for both canonical headers (no per-module
/// duplicated logic).
fn conserves<H: HeaderConservation>(a: &H, b: &H) -> bool {
    HeaderConservation::verify_conservation(a, b).is_ok()
}

#[test]
fn shared_trait_generic_dispatch_both_headers() {
    assert!(conserves(&arena_a(), &arena_a()));
    assert!(!conserves(&arena_a(), &arena_b()));
    assert!(conserves(&anchor_a(), &anchor_a()));
    assert!(!conserves(&anchor_a(), &anchor_b()));
}

// ---------------------------------------------------------------------------
// 5. Wire-image agreement between the two conservation functions
// ---------------------------------------------------------------------------

/// The untyped byte-grid fn and the typed trait must agree on every verdict:
/// the same real structural mutation must flip BOTH paths (mutation leg
/// that flips), and byte-level flips inside a variable field's region must
/// refuse on the untyped path exactly when the corresponding structural
/// mutation refuses on the typed path.
#[test]
fn untyped_and_typed_paths_agree_on_mutations() {
    // Variable scalar fields: (offset, mutated value) pairs. Each mutated
    // value MUST differ from the sample binding at that field.
    let fields: [(usize, u32); 5] = [
        (OFF_RING_CAPACITY_LOG2, 15),  // sample is 14
        (OFF_DEQUE_CAPACITY_LOG2, 13), // sample is 12
        (OFF_PRIMARY_LANE_COUNT, 9),   // sample is 8
        (OFF_GLOBAL_EPOCH, 10),        // sample is 9
        (OFF_KEM_RATCHET_EPOCH, 5),    // sample is 4
    ];
    for (off, mutated) in fields {
        // Typed path: rebuild with exactly one field changed.
        let mutated_struct = ArenaControlHeader::new(
            if off == OFF_RING_CAPACITY_LOG2 {
                mutated
            } else {
                14
            },
            if off == OFF_DEQUE_CAPACITY_LOG2 {
                mutated
            } else {
                12
            },
            if off == OFF_PRIMARY_LANE_COUNT {
                mutated
            } else {
                8
            },
            2,
            if off == OFF_GLOBAL_EPOCH { mutated } else { 9 },
            if off == OFF_KEM_RATCHET_EPOCH {
                mutated
            } else {
                4
            },
            0x5A5A_5A5A,
            0x07FF,
            [0xEF_u8; 64],
        );
        let typed = HeaderConservation::verify_conservation(&arena_a(), &mutated_struct).is_err();
        assert!(typed, "field at {off}: typed path must refuse the mutation");

        // Untyped path: flip one bit inside that field's 4-byte region of
        // the base image — must refuse too.
        let mut flipped = arena_a().wire_bytes();
        flipped[off] ^= 0x01;
        // Note: flipping byte `off`'s low bit may or may not equal the
        // structural mutation above; both must refuse regardless.
        assert!(
            verify_wire_conservation(&flipped, &arena_a().wire_bytes()).is_err(),
            "field at {off}: untyped path must refuse the bit flip"
        );
    }
}

/// Fixed values pinned: magic/spec and the zero reservations never drift.
#[test]
fn fixed_fields_never_drift() {
    let b = arena_a().wire_bytes();
    assert_eq!(
        &b[OFF_MAGIC..OFF_MAGIC + 4],
        L1B3_MAGIC.to_le_bytes().as_slice()
    );
    assert!(b[OFF_RESERVED_ZERO..OFF_RESERVED_ZERO + 16]
        .iter()
        .all(|&x| x == 0));
    assert!(
        b[60..64].iter().all(|&x| x == 0),
        "structural padding must stay zero"
    );
    let digest_range = &b[OFF_POLICY_TBOX_SHA512..OFF_POLICY_TBOX_SHA512 + 64];
    assert!(digest_range.iter().all(|&x| x == 0xEF));
    // assurance_flags round-trips through the wire image.
    let flags = u32::from_le_bytes(
        b[OFF_ASSURANCE_FLAGS..OFF_ASSURANCE_FLAGS + 4]
            .try_into()
            .unwrap(),
    );
    assert_eq!(flags, 0x07FF);
    // Genesis side fixed magic (cross-module pin).
    let anchor = anchor_a().to_le_bytes();
    assert_eq!(&anchor[0..4], GENESIS_MAGIC.to_le_bytes().as_slice());
    // Untyped conservation still refuses a fixed-field drift.
    let mut drifted = anchor_a().to_le_bytes();
    drifted[0] ^= 0x80;
    assert!(verify_bit_conservation(&drifted, &anchor_a().to_le_bytes()).is_err());
}
