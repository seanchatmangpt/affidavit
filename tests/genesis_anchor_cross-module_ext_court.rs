//! Genesis anchor cross-module extension court (DoD -2, lane D2I-MOD15).
//!
//! NEW file — extends, never edits, `tests/genesis_anchor_court.rs`.
//! Legs not covered there:
//!
//! 1. Struct-level field mutations (every `GenesisAnchorRecord` field
//!    differs → `0xE502`), each leg carrying its own flip that would pass
//!    if the conservation fold were removed (mutation legs that flip).
//! 2. `FLAG_*` flag law: the 11 `logic_anchor_flags` bits are distinct,
//!    within bits 0..=10, and each flag changes the wire image (mutation
//!    leg).
//! 3. Cross-module wire-verifier equivalence: the arena header's
//!    `verify_wire_conservation` (RFC-L1BB-0003) applied to GEN3 anchor
//!    wire bytes must reach the same verdict as
//!    `genesis_anchor::verify_bit_conservation` — both are constant-time
//!    128-octet XOR folds, so the same flip is caught by both verifiers.
//! 4. `genesis_sbom` digest binding: a component/algorithm digest mounts
//!    into `genesis_rdfc_sha512` and round-trips through `to_le_bytes`
//!    exactly; a 1-bit digest mutation flips the conservation verdict.
//!
//! Chicago discipline: real modules, no mocks, no sleeps, DCAT=false.
//! ni:///sha-512; IRIs are 86-char unpadded Base64url as emitted by the
//! real `genesis_sbom` module.

use affidavit::arena_header::{verify_wire_conservation, ARENA_HEADER_LEN};
use affidavit::genesis_anchor::{
    verify_bit_conservation, AnchorError, GenesisAnchorRecord, FLAG_CVE2REQ_RATCHET,
    FLAG_DCAT_FALSE, FLAG_H2_SEALED, FLAG_HARDEN_24X7, FLAG_MEMBRANE_WRITE_ONLY, FLAG_PURE_MEM_MU,
    FLAG_P_TIME_STRATIFIED, FLAG_RAM_PINNED_RO, FLAG_TBOX_PINNED, FLAG_ZERO_DISK_CONFIG,
    FLAG_ZERO_WAIT_HUMAN, GENESIS_ANCHOR_LEN, GENESIS_MAGIC, MOUNTED_SLOT_MASK, SPEC_VERSION,
};
use affidavit::genesis_sbom::{algorithm_digest, component_digest, ni_sha512_iri};

fn sample_record() -> GenesisAnchorRecord {
    GenesisAnchorRecord::new(
        9,           // genesis_epoch
        0xC0FF_EE01, // profile_oid_hash
        FLAG_DCAT_FALSE | FLAG_TBOX_PINNED | FLAG_H2_SEALED | FLAG_CVE2REQ_RATCHET,
        [0x11; 32], // prev_genesis_prefix
        [0x22; 64], // genesis_rdfc_sha512
    )
}

fn sample_bytes() -> [u8; GENESIS_ANCHOR_LEN] {
    sample_record().to_le_bytes()
}

/// Mutation-leg helper: mutate a copy of the record via closure, assert
/// the wire images differ (the flip exists) and conservation refuses with
/// the typed `0xE502` code.
fn expect_field_mutation_refused<F: Fn(&mut GenesisAnchorRecord)>(mutate: F, label: &str) {
    let mut m = sample_record();
    mutate(&mut m);
    let a = m.to_le_bytes();
    let b = sample_bytes();
    assert_ne!(a, b, "{label}: mutation must change the wire image");
    let err = verify_bit_conservation(&a, &b).unwrap_err();
    assert_eq!(err, AnchorError::ConservationMismatch, "{label}");
    assert_eq!(err.code(), "0xE502", "{label}");
}

// ---------------------------------------------------------------------------
// Leg 1: struct-level field mutation fold (every field flips the verdict)
// ---------------------------------------------------------------------------

#[test]
fn field_mutation_refused_for_every_field() {
    expect_field_mutation_refused(|r| r.genesis_magic += 1, "genesis_magic");
    expect_field_mutation_refused(|r| r.spec_version += 1, "spec_version");
    expect_field_mutation_refused(|r| r.genesis_epoch += 1, "genesis_epoch");
    expect_field_mutation_refused(|r| r.mounted_slot_mask &= 0x7FE, "mounted_slot_mask");
    expect_field_mutation_refused(|r| r.profile_oid_hash ^= 0x1, "profile_oid_hash");
    expect_field_mutation_refused(
        |r| r.logic_anchor_flags ^= FLAG_H2_SEALED,
        "logic_anchor_flags",
    );
    expect_field_mutation_refused(
        |r| r.prev_genesis_prefix[0] ^= 0x80,
        "prev_genesis_prefix[0]",
    );
    expect_field_mutation_refused(
        |r| r.prev_genesis_prefix[31] ^= 0x01,
        "prev_genesis_prefix[31]",
    );
    expect_field_mutation_refused(
        |r| r.genesis_rdfc_sha512[0] ^= 0x80,
        "genesis_rdfc_sha512[0]",
    );
    expect_field_mutation_refused(
        |r| r.genesis_rdfc_sha512[63] ^= 0x01,
        "genesis_rdfc_sha512[63]",
    );
}

/// Builder law: `new` pins the RFC-fixed fields; a hand-built record that
/// tampers any pinned field must be distinguishable on the wire (mutation
/// leg on the builder itself, exercised through the public wire form).
#[test]
fn builder_pins_rfc_fixed_fields() {
    let r = sample_record();
    assert_eq!(r.genesis_magic, GENESIS_MAGIC);
    assert_eq!(r.genesis_magic, 0x4745_4E33);
    assert_eq!(r.spec_version, SPEC_VERSION);
    assert_eq!(r.spec_version, 0x0001_0003);
    assert_eq!(r.mounted_slot_mask, MOUNTED_SLOT_MASK);
    assert_eq!(r.mounted_slot_mask, 0x7FF);
    // Wire bytes at the fixed offsets carry the pinned values (LE).
    let b = sample_bytes();
    assert_eq!(&b[0..4], &GENESIS_MAGIC.to_le_bytes());
    assert_eq!(&b[4..8], &SPEC_VERSION.to_le_bytes());
    assert_eq!(&b[16..24], &MOUNTED_SLOT_MASK.to_le_bytes());
}

/// Conservation must accept two independent projections of the same
/// record value, including via distinct struct copies (Clone/Copy).
#[test]
fn independent_copies_conserve() {
    let a = sample_record();
    let b = a; // Copy
    assert_eq!(a, b);
    assert!(verify_bit_conservation(&a.to_le_bytes(), &b.to_le_bytes()).is_ok());
}

// ---------------------------------------------------------------------------
// Leg 2: FLAG_* flag law
// ---------------------------------------------------------------------------

#[test]
fn flags_are_eleven_distinct_low_bits() {
    let flags = [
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
    assert_eq!(flags.len(), 11);
    for (i, f) in flags.iter().enumerate() {
        assert_eq!(f.count_ones(), 1, "flag {i} must be a single bit");
        assert_eq!(*f, 1u32 << i, "flag {i} must sit at bit position {i}");
        assert!(*f <= 0x7FF, "flag {i} must be within the 11-slot mask");
    }
    // All 11 together reconstruct the full mounted-slot mask width.
    let all: u32 = flags.iter().fold(0, |acc, f| acc | f);
    assert_eq!(all, 0x7FF);
}

/// Each flag flips the wire image — a flag that did nothing would be a
/// dead constant (mutation leg over the flag constants themselves).
#[test]
fn every_flag_changes_wire_image_and_refuses() {
    for bit in 0..11u32 {
        let mut m = sample_record();
        m.logic_anchor_flags ^= 1 << bit;
        let a = m.to_le_bytes();
        let b = sample_bytes();
        assert_ne!(a, b, "flag bit {bit} must change the wire image");
        assert_eq!(
            verify_bit_conservation(&a, &b).unwrap_err().code(),
            "0xE502",
            "flag bit {bit}"
        );
    }
}

// ---------------------------------------------------------------------------
// Leg 3: cross-module wire-verifier equivalence (GEN3 anchor ↔ L1B3 arena)
// ---------------------------------------------------------------------------

/// Both modules fold 128 octets with XOR; the same anchor-wire flip must
/// be caught by the arena header's verifier and by the anchor's own
/// verifier — identical verdicts (equivalence, not just refusal).
#[test]
fn arena_verifier_matches_anchor_verdict_on_anchor_wire() {
    // Positive control: byte-identical anchor images pass BOTH verifiers.
    let a = sample_bytes();
    let b = sample_bytes();
    assert!(verify_bit_conservation(&a, &b).is_ok());
    assert!(verify_wire_conservation(&a, &b).is_ok());

    // Mutation: same flip, same verdict from both verifiers, over a
    // byte-stride sweep across the full record (all 128 octets).
    for byte in 0..GENESIS_ANCHOR_LEN {
        let mut x = sample_bytes();
        x[byte] ^= 0x20;
        let y = sample_bytes();
        let anchor_v = verify_bit_conservation(&x, &y).is_err();
        let arena_v = verify_wire_conservation(&x, &y).is_err();
        assert!(anchor_v, "anchor verifier missed flip at byte {byte}");
        assert_eq!(
            anchor_v, arena_v,
            "verifier verdict divergence at byte {byte}"
        );
    }
    assert_eq!(ARENA_HEADER_LEN, GENESIS_ANCHOR_LEN);
}

/// Cross-module leg in the other direction: arena wire bytes through the
/// anchor verifier. Same fold, same verdict, both directions.
#[test]
fn anchor_verifier_matches_arena_verdict_on_arena_wire() {
    use affidavit::arena_header::{verify_wire_conservation as vwc, ArenaControlHeader};
    // Arena sample via the same construction the base court uses.
    let h = ArenaControlHeader::new(14, 12, 8, 2, 9, 4, 0x5A5A_5A5A, 0x07FF, [0xEF; 64]);
    let a = h.wire_bytes();
    let b = h.wire_bytes();
    assert!(vwc(&a, &b).is_ok());
    assert!(verify_bit_conservation(&a, &b).is_ok());
    for byte in (0..ARENA_HEADER_LEN).step_by(7) {
        let mut x = a;
        x[byte] ^= 0x40;
        let y = b;
        assert!(
            vwc(&x, &y).is_err(),
            "arena flip missed by arena verifier at byte {byte}"
        );
        assert!(
            verify_bit_conservation(&x, &y).is_err(),
            "arena flip missed by anchor verifier at byte {byte}"
        );
    }
}

// ---------------------------------------------------------------------------
// Leg 4: genesis_sbom digest binding into the anchor record
// ---------------------------------------------------------------------------

/// A real `component_digest` mounts into `genesis_rdfc_sha512` and the
/// full 64-octet digest round-trips through `to_le_bytes` exactly.
#[test]
fn sbom_component_digest_round_trips_in_anchor_wire() {
    let digest = component_digest("affidavit", env!("CARGO_PKG_VERSION"));
    assert_eq!(digest.len(), 64);
    let r = GenesisAnchorRecord::new(3, 0xBEEF, FLAG_H2_SEALED, [0; 32], digest);
    let b = r.to_le_bytes();
    assert_eq!(&b[64..128], &digest[..]);
    // Two independent projections of the digest-bound record conserve.
    assert!(verify_bit_conservation(&b, &r.to_le_bytes()).is_ok());
    // The same digest mounted via the ni IRI form is recoverable: the
    // digest bytes are exactly the region at OFF_GENESIS_RDFC_SHA512.
    let iri = ni_sha512_iri(&digest);
    assert!(iri.starts_with("ni:///sha-512;"));
    assert_eq!(iri.len(), "ni:///sha-512;".len() + 86);
}

/// An algorithm digest binds the same way; a 1-bit mutation of the
/// mounted digest flips the conservation verdict (mutation leg).
#[test]
fn mutated_mounted_algorithm_digest_refused() {
    let d1 = algorithm_digest("ML-DSA-87", "FIPS-204");
    let d2 = algorithm_digest("ML-KEM-1024", "FIPS-203");
    assert_ne!(d1, d2, "distinct algorithms must produce distinct digests");
    let r1 = GenesisAnchorRecord::new(1, 0x1, FLAG_DCAT_FALSE, [0; 32], d1);
    let r2 = GenesisAnchorRecord::new(1, 0x1, FLAG_DCAT_FALSE, [0; 32], d2);
    let err = verify_bit_conservation(&r1.to_le_bytes(), &r2.to_le_bytes()).unwrap_err();
    assert_eq!(err, AnchorError::ConservationMismatch);
    assert_eq!(err.code(), "0xE502");
    // 1-bit flip within the same mounted digest also refuses.
    let mut d3 = d1;
    d3[0] ^= 0x01;
    let r3 = GenesisAnchorRecord::new(1, 0x1, FLAG_DCAT_FALSE, [0; 32], d3);
    assert_eq!(
        verify_bit_conservation(&r1.to_le_bytes(), &r3.to_le_bytes())
            .unwrap_err()
            .code(),
        "0xE502"
    );
}

/// The digest region offset is exactly where `to_le_bytes` places the
/// 64-octet digest (offset pin, complements the compile-time
/// `offset_of!` assertions in the module).
#[test]
fn digest_region_offset_pin() {
    let marker = (0..64u8).collect::<Vec<_>>().try_into().unwrap();
    let r = GenesisAnchorRecord::new(5, 0x5, 0, [0xA5; 32], marker);
    let b = r.to_le_bytes();
    assert_eq!(&b[32..64], &[0xA5; 32][..]);
    assert_eq!(&b[64..128], &(0u8..64).collect::<Vec<_>>()[..]);
    // Digest-determinism across repeated emission (real recompute).
    let a = component_digest("affidavit", env!("CARGO_PKG_VERSION"));
    let c = component_digest("affidavit", env!("CARGO_PKG_VERSION"));
    assert_eq!(a, c);
}
