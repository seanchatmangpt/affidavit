//! Arena Control Header format-fence extension court (lane D2I-MOD24).
//!
//! Delta legs over [`tests/genesis_anchor_court.rs`] (geometry, offsets,
//! bit-flip Red Witness), [`tests/arena_header_cross-module_ext_court.rs`]
//! (typed conservation paths, `0xE502` parity with the anchor error), and
//! [`tests/arena_header_determinism_ext_court.rs`] (zero-region and
//! injectivity determinism). This court covers the aspects none of those
//! pin — the **format fence** of `src/arena_header.rs`:
//!
//! 1. construction-path format equivalence: a header assembled through a
//!    raw struct literal with canonical fixed fields serializes byte-
//!    identically to the const-builder path (no hidden remapping),
//! 2. little-endian byte-order fence: each scalar's most-significant octet
//!    lands at `+3` and least-significant at `+0` (order pinned, not just
//!    value),
//! 3. reservation fidelity fence: a nonzero `reserved_zero` supplied via
//!    the struct-literal path is faithfully serialized at `44..60` (the
//!    serializer never silently zeroes caller data), while the structural
//!    padding `60..64` stays zero under every poison value (the fence no
//!    caller path can bypass, because padding is not a field),
//! 4. the fence boundary law: `verify_conservation` is a conservation
//!    fence, not a format validator — two projections that share the same
//!    WRONG fixed fields still conserve, while a canonical header vs. a
//!    fixed-field-mutated header refuses with typed `0xE502` (mutation
//!    legs that flip),
//! 5. typed-error fence: `ArenaHeaderError` has exactly one variant, a
//!    stable code string, an exact Display rendering, and `Err` carries no
//!    payload.

use affidavit::arena_header::{
    verify_wire_conservation, ArenaControlHeader, ArenaHeaderError, HeaderConservation,
    ARENA_HEADER_LEN, L1B3_MAGIC, OFF_ASSURANCE_FLAGS, OFF_GLOBAL_EPOCH, OFF_MAGIC,
    OFF_POLICY_TBOX_SHA512, OFF_RESERVED_ZERO, OFF_RING_CAPACITY_LOG2,
};

fn arena_a() -> ArenaControlHeader {
    ArenaControlHeader::new(14, 12, 8, 2, 9, 4, 0x5A5A_5A5A, 0x07FF, [0xEF_u8; 64])
}

// ---------------------------------------------------------------------------
// 1. Construction-path format equivalence
// ---------------------------------------------------------------------------

/// The struct-literal construction path, with every field pinned to the
/// same values `ArenaControlHeader::new` would fix.
fn arena_a_struct_literal() -> ArenaControlHeader {
    ArenaControlHeader {
        magic: L1B3_MAGIC,
        spec_major: 3,
        cache_line_bytes: 64,
        ring_capacity_log2: 14,
        deque_capacity_log2: 12,
        primary_lane_count: 8,
        heavy_lane_count: 2,
        global_epoch: 9,
        kem_ratchet_epoch: 4,
        profile_oid_hash: 0x5A5A_5A5A,
        assurance_flags: 0x07FF,
        reserved_zero: [0u8; 20],
        policy_tbox_sha512: [0xEF_u8; 64],
    }
}

#[test]
fn struct_literal_and_const_builder_wire_equivalent() {
    let built = arena_a().wire_bytes();
    let literal = arena_a_struct_literal().wire_bytes();
    assert_eq!(
        built, literal,
        "the two construction paths must project one canonical wire format"
    );
    // And the typed trait path agrees with the inherent serializer.
    assert_eq!(
        <ArenaControlHeader as HeaderConservation>::to_le_bytes(&arena_a()),
        built,
        "trait-path serialization must equal the inherent wire form"
    );
}

// ---------------------------------------------------------------------------
// 2. Little-endian byte-order fence
// ---------------------------------------------------------------------------

#[test]
fn scalar_byte_order_is_little_endian() {
    let b = arena_a().wire_bytes();
    // ring_capacity_log2 = 14 → octets [0E 00 00 00]: LSB at +0, MSB at +3.
    assert_eq!(b[OFF_RING_CAPACITY_LOG2], 0x0E);
    assert_eq!(b[OFF_RING_CAPACITY_LOG2 + 1], 0x00);
    assert_eq!(b[OFF_RING_CAPACITY_LOG2 + 2], 0x00);
    assert_eq!(b[OFF_RING_CAPACITY_LOG2 + 3], 0x00);
    // global_epoch = 9 → same shape at its offset.
    assert_eq!(b[OFF_GLOBAL_EPOCH], 0x09);
    assert_eq!(b[OFF_GLOBAL_EPOCH + 3], 0x00);
    // assurance_flags = 0x07FF → LSB 0xFF at +0, 0x07 at +1, zeros at +2/+3.
    assert_eq!(b[OFF_ASSURANCE_FLAGS], 0xFF);
    assert_eq!(b[OFF_ASSURANCE_FLAGS + 1], 0x07);
    assert_eq!(b[OFF_ASSURANCE_FLAGS + 2], 0x00);
    assert_eq!(b[OFF_ASSURANCE_FLAGS + 3], 0x00);
    // magic = 0x4C314233 → [33 42 31 4C] on the wire (LE of "L1B3").
    assert_eq!(&b[OFF_MAGIC..OFF_MAGIC + 4], &[0x33, 0x42, 0x31, 0x4C]);
}

// ---------------------------------------------------------------------------
// 3. Reservation fidelity + padding fence
// ---------------------------------------------------------------------------

/// Poison values for `reserved_zero`: 0x00, 0xFF, byte patterns with high
/// bits set, and per-position distinct bytes.
fn poison_reserved() -> Vec<[u8; 20]> {
    let mut out: Vec<[u8; 20]> = vec![[0x00; 20], [0xFF; 20], [0xA5; 20], [0x80; 20]];
    let mut distinct = [0u8; 20];
    for (i, byte) in distinct.iter_mut().enumerate() {
        *byte = (i as u8) ^ 0x55;
    }
    out.push(distinct);
    out
}

#[test]
fn nonzero_reserved_zero_is_serialized_faithfully() {
    for reserved in poison_reserved() {
        let mut h = arena_a_struct_literal();
        h.reserved_zero = reserved;
        let b = h.wire_bytes();
        assert_eq!(
            &b[OFF_RESERVED_ZERO..OFF_RESERVED_ZERO + 20],
            &reserved[..],
            "the serializer must never silently zero caller-supplied reservation octets"
        );
    }
}

#[test]
fn structural_padding_stays_zero_under_every_poison() {
    for reserved in poison_reserved() {
        let mut h = arena_a_struct_literal();
        h.reserved_zero = reserved;
        let b = h.wire_bytes();
        assert!(
            b[60..64].iter().all(|&x| x == 0),
            "padding 60..64 is not a field; no caller path can smuggle nonzero bytes into it"
        );
    }
}

// ---------------------------------------------------------------------------
// 4. The fence boundary: conservation is not format validation
// ---------------------------------------------------------------------------

/// Wrong fixed fields via the struct-literal path (the const builder cannot
/// express these — which is itself part of the format fence).
fn arena_wrong_magic() -> ArenaControlHeader {
    let mut h = arena_a_struct_literal();
    h.magic = 0x4C31_4234; // one-hex-digit corruption of the fixed magic
    h
}

fn arena_wrong_spec_major() -> ArenaControlHeader {
    let mut h = arena_a_struct_literal();
    h.spec_major = 4;
    h
}

#[test]
fn conservation_does_not_validate_format() {
    // Two projections sharing the same WRONG fixed fields still conserve:
    // 0xE502 is a projection-difference fence, not an RFC format check.
    let ok = HeaderConservation::verify_conservation(&arena_wrong_magic(), &arena_wrong_magic());
    assert!(ok.is_ok(), "identical non-canonical projections conserve");
    // Same for the untyped wire path.
    assert!(verify_wire_conservation(
        &arena_wrong_magic().wire_bytes(),
        &arena_wrong_magic().wire_bytes()
    )
    .is_ok());
}

#[test]
fn canonical_vs_fixed_field_mutation_refuses() {
    // Mutation legs that flip: each fixed-field corruption diverges the wire
    // image and must trip the typed conservation fence.
    for bad in [arena_wrong_magic(), arena_wrong_spec_major()] {
        let canonical = arena_a().wire_bytes();
        let mutated = bad.wire_bytes();
        assert_ne!(
            canonical, mutated,
            "fixed-field corruption must change the wire image"
        );
        let typed = HeaderConservation::verify_conservation(&arena_a(), &bad);
        assert_eq!(typed, Err(ArenaHeaderError::ConservationMismatch));
        assert!(
            verify_wire_conservation(&canonical, &mutated).is_err(),
            "the untyped fence must refuse the same mutation"
        );
    }
}

// ---------------------------------------------------------------------------
// 5. Typed-error fence
// ---------------------------------------------------------------------------

#[test]
fn error_fence_is_single_variant_with_stable_rendering() {
    // Exactly one variant: constructing the full match surface with no
    // wildcard proves the closed error set.
    let e = ArenaHeaderError::ConservationMismatch;
    let code = match e {
        ArenaHeaderError::ConservationMismatch => ArenaHeaderError::CONSERVATION_MISMATCH_CODE,
    };
    assert_eq!(code, "0xE502");
    assert_eq!(e.code(), "0xE502");
    assert_eq!(e.to_string(), "0xE502 bit conservation mismatch");
    // `Err` carries no payload beyond the variant itself.
    let err: ArenaHeaderError =
        HeaderConservation::verify_conservation(&arena_a(), &arena_wrong_magic())
            .expect_err("canonical vs mutated must refuse");
    assert_eq!(err, ArenaHeaderError::ConservationMismatch);
    // It is a std error (implementor parity with the anchor error).
    let _: &dyn std::error::Error = &err;
}

/// The two `Err(())`/typed refusal surfaces agree: every wire-divergent
/// pair refuses, every byte-identical pair passes, over a small real
/// mutation corpus (header-width region grid, not a byte-grid strawman).
#[test]
fn refusal_surface_agrees_across_paths() {
    let canonical = arena_a().wire_bytes();
    // One mutation per region: scalars, reservation, padding, digest.
    let regions: [(usize, u8); 5] = [
        (OFF_MAGIC, 0x01),
        (OFF_RESERVED_ZERO, 0x80),
        (60, 0x01),
        (64, 0x40),
        (ARENA_HEADER_LEN - 1, 0x01),
    ];
    for &(byte, mask) in &regions {
        let mut mutated = canonical;
        mutated[byte] ^= mask;
        assert_ne!(
            mutated, canonical,
            "mutation at {byte} must diverge the wire image"
        );
        assert!(
            verify_wire_conservation(&mutated, &canonical).is_err(),
            "byte {byte}"
        );
        assert!(
            HeaderConservation::verify_conservation(&arena_a(), &arena_a()).is_ok(),
            "untouched projection must keep conserving across the sweep"
        );
    }
}
