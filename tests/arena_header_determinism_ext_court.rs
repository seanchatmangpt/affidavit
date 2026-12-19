//! Arena Control Header determinism extension court (lane D2I-MOD23).
//!
//! Delta over [`tests/genesis_anchor_court.rs`] (geometry, offsets, bit-flip
//! Red Witness) and [`tests/arena_header_cross-module_ext_court.rs`] (typed
//! conservation paths, error parity): neither pins the **determinism law**
//! of `src/arena_header.rs` — that serializing the same header twice yields
//! byte-identical wire images with zero environment sensitivity. This court
//! covers:
//!
//! 1. repeated-serialization byte identity (the determinism claim itself),
//! 2. const-builder determinism: fixed RFC fields are pinned regardless of
//!    where/when the builder runs (no wall-clock, no environment reads),
//! 3. zero-region invariants (`reserved_zero` 44..64 and structural padding
//!    60..64 are always zero in the wire image for ANY variable bindings),
//! 4. variable-field injectivity — each variable field changes the wire
//!    image alone (no field aliases another's bytes), so two headers built
//!    with one differing binding differ in exactly that field's bytes,
//! 5. serialize == compare equivalence law: `verify_conservation(a, b)`
//!    agrees with `wire_bytes(a) == wire_bytes(b)` for all pairs, plus a
//!    re-derive-after-refusal replay leg proving no state carryover.

use affidavit::arena_header::{
    verify_wire_conservation, ArenaControlHeader, HeaderConservation, CACHE_LINE_BYTES, L1B3_MAGIC,
    OFF_ASSURANCE_FLAGS, OFF_CACHE_LINE_BYTES, OFF_DEQUE_CAPACITY_LOG2, OFF_GLOBAL_EPOCH,
    OFF_HEAVY_LANE_COUNT, OFF_KEM_RATCHET_EPOCH, OFF_POLICY_TBOX_SHA512, OFF_PRIMARY_LANE_COUNT,
    OFF_PROFILE_OID_HASH, OFF_RESERVED_ZERO, OFF_RING_CAPACITY_LOG2, RESERVED_ZERO_LEN, SPEC_MAJOR,
};

fn arena_a() -> ArenaControlHeader {
    ArenaControlHeader::new(14, 12, 8, 2, 9, 4, 0x5A5A_5A5A, 0x07FF, [0xEF_u8; 64])
}

/// Same variable bindings except `ring_capacity_log2` (15 vs 14).
fn arena_b() -> ArenaControlHeader {
    ArenaControlHeader::new(15, 12, 8, 2, 9, 4, 0x5A5A_5A5A, 0x07FF, [0xEF_u8; 64])
}

// ---------------------------------------------------------------------------
// 1. Repeated-serialization byte identity (the determinism claim)
// ---------------------------------------------------------------------------

#[test]
fn repeated_serialization_is_byte_identical() {
    let h = arena_a();
    let first = h.wire_bytes();
    // Serialize many times through distinct paths: inherent method, the
    // shared HeaderConservation trait, and a Clone of the header.
    let clone = h;
    for i in 0..16_u32 {
        let again = if i % 2 == 0 {
            h.wire_bytes()
        } else {
            HeaderConservation::to_le_bytes(&clone)
        };
        assert_eq!(first, again, "serialization {i} diverged");
    }
}

/// Wire image depends ONLY on field values: two headers with equal fields
/// (built at different points in the test) serialize identically — no
/// ordering, address, or environment sensitivity.
#[test]
fn equal_fields_equal_wire_image_regardless_of_build_order() {
    let early = arena_a();
    let late = arena_a();
    assert_eq!(early, late);
    assert_eq!(early.wire_bytes(), late.wire_bytes());

    // Interleave a DIFFERENT header between the two identical builds; the
    // identical pair still matches (no hidden accumulation or state).
    let _noise = arena_b();
    let again_early = arena_a();
    assert_eq!(early.wire_bytes(), again_early.wire_bytes());
}

// ---------------------------------------------------------------------------
// 2. Const-builder determinism: RFC-fixed fields pinned for any bindings
// ---------------------------------------------------------------------------

#[test]
fn builder_pins_rfc_fixed_fields_for_every_binding() {
    // Two maximally-different variable bindings must both carry the same
    // fixed magic / spec_major / cache_line_bytes.
    let x = arena_a();
    let y = ArenaControlHeader::new(
        u32::MAX,
        0,
        0,
        u32::MAX,
        u32::MAX,
        0,
        0,
        u32::MAX,
        [0x00_u8; 64],
    );
    for (name, h) in [("a", &x), ("extreme", &y)] {
        assert_eq!(h.magic, L1B3_MAGIC, "{name} magic");
        assert_eq!(h.magic, 0x4C31_4233, "{name} magic ascii L1B3");
        assert_eq!(h.spec_major, SPEC_MAJOR, "{name} spec_major");
        assert_eq!(h.spec_major, 3, "{name} spec_major value");
        assert_eq!(h.cache_line_bytes, CACHE_LINE_BYTES, "{name} L_c");
        assert_eq!(h.cache_line_bytes, 64, "{name} L_c value");
        assert!(
            h.reserved_zero.iter().all(|&b| b == 0),
            "{name} reserved_zero must be zero from the const builder"
        );
    }
}

// ---------------------------------------------------------------------------
// 3. Zero-region invariants over arbitrary variable bindings
// ---------------------------------------------------------------------------

/// For every header the wire image must be zero at: reserved_zero
/// (44..64, 20 octets) and structural padding (60..64 — inside the
/// reserved region per the layout). Everything else is fully defined by
/// fields; no undefined bytes anywhere in the 128-octet image.
#[test]
fn zero_regions_are_zero_for_arbitrary_bindings() {
    let headers = [
        arena_a(),
        arena_b(),
        ArenaControlHeader::new(u32::MAX, 1, 3, 5, 7, 9, 11, 13, [0x42_u8; 64]),
        ArenaControlHeader::new(0, 0, 0, 0, 0, 0, 0, 0, [0xFF_u8; 64]),
    ];
    for (i, h) in headers.iter().enumerate() {
        let w = h.wire_bytes();
        assert!(
            w[OFF_RESERVED_ZERO..OFF_RESERVED_ZERO + RESERVED_ZERO_LEN]
                .iter()
                .all(|&b| b == 0),
            "header {i}: reserved_zero region 44..64 not zero"
        );
        // Structural padding 60..64 sits inside the reserved region.
        assert!(
            w[60..64].iter().all(|&b| b == 0),
            "header {i}: padding 60..64 not zero"
        );
        // The digest region must be FULLY and EXACTLY projected from the
        // struct field (no stale bytes, no partial write).
        assert_eq!(
            &w[OFF_POLICY_TBOX_SHA512..OFF_POLICY_TBOX_SHA512 + 64],
            &h.policy_tbox_sha512[..],
            "header {i}: digest region not exactly projected"
        );
    }
}

// ---------------------------------------------------------------------------
// 4. Variable-field injectivity: one differing binding, one differing region
// ---------------------------------------------------------------------------

/// Each variable field maps to its own exclusive wire region. Flipping
/// exactly one binding changes the wire image ONLY in that field's octets,
/// so independent rebuilds can never alias another field's bytes.
#[test]
fn single_field_difference_changes_only_that_field_region() {
    let base = arena_a();
    let variants: [(usize, usize, ArenaControlHeader); 9] = [
        (
            OFF_RING_CAPACITY_LOG2,
            OFF_RING_CAPACITY_LOG2 + 4,
            ArenaControlHeader::new(15, 12, 8, 2, 9, 4, 0x5A5A_5A5A, 0x07FF, [0xEF_u8; 64]),
        ),
        (
            OFF_DEQUE_CAPACITY_LOG2,
            OFF_DEQUE_CAPACITY_LOG2 + 4,
            ArenaControlHeader::new(14, 13, 8, 2, 9, 4, 0x5A5A_5A5A, 0x07FF, [0xEF_u8; 64]),
        ),
        (
            OFF_PRIMARY_LANE_COUNT,
            OFF_PRIMARY_LANE_COUNT + 4,
            ArenaControlHeader::new(14, 12, 9, 2, 9, 4, 0x5A5A_5A5A, 0x07FF, [0xEF_u8; 64]),
        ),
        (
            OFF_HEAVY_LANE_COUNT,
            OFF_HEAVY_LANE_COUNT + 4,
            ArenaControlHeader::new(14, 12, 8, 3, 9, 4, 0x5A5A_5A5A, 0x07FF, [0xEF_u8; 64]),
        ),
        (
            OFF_GLOBAL_EPOCH,
            OFF_GLOBAL_EPOCH + 4,
            ArenaControlHeader::new(14, 12, 8, 2, 10, 4, 0x5A5A_5A5A, 0x07FF, [0xEF_u8; 64]),
        ),
        (
            OFF_KEM_RATCHET_EPOCH,
            OFF_KEM_RATCHET_EPOCH + 4,
            ArenaControlHeader::new(14, 12, 8, 2, 9, 5, 0x5A5A_5A5A, 0x07FF, [0xEF_u8; 64]),
        ),
        (
            OFF_PROFILE_OID_HASH,
            OFF_PROFILE_OID_HASH + 4,
            ArenaControlHeader::new(14, 12, 8, 2, 9, 4, 0x5A5A_5A5B, 0x07FF, [0xEF_u8; 64]),
        ),
        (
            OFF_ASSURANCE_FLAGS,
            OFF_ASSURANCE_FLAGS + 4,
            ArenaControlHeader::new(14, 12, 8, 2, 9, 4, 0x5A5A_5A5A, 0x0800, [0xEF_u8; 64]),
        ),
        (
            OFF_POLICY_TBOX_SHA512,
            OFF_POLICY_TBOX_SHA512 + 64,
            ArenaControlHeader::new(14, 12, 8, 2, 9, 4, 0x5A5A_5A5A, 0x07FF, [0xEE_u8; 64]),
        ),
    ];
    let base_wire = base.wire_bytes();
    for (i, (start, end, variant)) in variants.iter().enumerate() {
        let vw = variant.wire_bytes();
        assert_ne!(base_wire, vw, "variant {i} identical to base");
        // Differs only inside [start, end).
        for (off, (a, b)) in base_wire.iter().zip(vw.iter()).enumerate() {
            let in_region = off >= *start && off < *end;
            assert_eq!(
                a != b,
                in_region,
                "variant {i}: unexpected difference at octet {off} (expected region {start}..{end})"
            );
        }
    }
}

// ---------------------------------------------------------------------------
// 5. serialize == compare equivalence law + replay after refusal
// ---------------------------------------------------------------------------

/// `verify_conservation(a, b)` must agree exactly with byte comparison of
/// the wire images, and the untyped `verify_wire_conservation` must agree
/// with the typed trait path. Serialization and comparison are one law.
#[test]
fn conservation_agrees_with_wire_byte_equality() {
    let headers = [arena_a(), arena_b()];
    for a in &headers {
        for b in &headers {
            let bytes_equal = a.wire_bytes() == b.wire_bytes();
            let typed = HeaderConservation::verify_conservation(a, b);
            let untyped = verify_wire_conservation(&a.wire_bytes(), &b.wire_bytes());
            assert_eq!(
                typed.is_ok(),
                bytes_equal,
                "typed conservation diverges from byte equality"
            );
            assert_eq!(
                untyped.is_ok(),
                bytes_equal,
                "untyped conservation diverges from byte equality"
            );
        }
    }
}

/// After a conservation refusal, re-deriving both images and re-checking
/// must reproduce the SAME refusal (and the positive pair still passes) —
/// replay determinism, no state carryover.
#[test]
fn refusal_replay_reproduces_verdict() {
    let a = arena_a();
    let b = arena_b();

    let first = HeaderConservation::verify_conservation(&a, &b);
    assert!(first.is_err());
    let first_bytes_a = a.wire_bytes();
    let first_bytes_b = b.wire_bytes();

    // Re-derive and re-check (the replay leg).
    let second = HeaderConservation::verify_conservation(&a, &b);
    assert_eq!(first.is_err(), second.is_err());

    // Byte-level replay is stable too.
    assert_eq!(first_bytes_a, a.wire_bytes());
    assert_eq!(first_bytes_b, b.wire_bytes());
    assert_ne!(first_bytes_a, first_bytes_b);

    // Positive control: the identical pair still conserves after the
    // refusal (a vacuity tripwire — proves the refusal is input-caused).
    assert!(HeaderConservation::verify_conservation(&a, &a).is_ok());
    assert_eq!(a.wire_bytes(), a.wire_bytes());
}
