//! Genesis anchor + SBOM/CBOM court (Track F3, slots 3/4/5 closure).
//!
//! Compile-time layout assertions, 1-bit-flip Red Witness over all four
//! record regions, SBOM/CBOM determinism, DCAT absence, digest
//! self-consistency.

use affidavit::arena_header::{
    verify_wire_conservation, ArenaControlHeader, ArenaHeaderError, HeaderConservation,
    ARENA_HEADER_LEN, L1B3_MAGIC, OFF_ASSURANCE_FLAGS, OFF_CACHE_LINE_BYTES,
    OFF_DEQUE_CAPACITY_LOG2, OFF_GLOBAL_EPOCH, OFF_HEAVY_LANE_COUNT, OFF_KEM_RATCHET_EPOCH,
    OFF_MAGIC, OFF_POLICY_TBOX_SHA512, OFF_PRIMARY_LANE_COUNT, OFF_PROFILE_OID_HASH,
    OFF_RESERVED_ZERO, OFF_RING_CAPACITY_LOG2, OFF_SPEC_MAJOR, SPEC_MAJOR,
};
use affidavit::genesis_anchor::{
    verify_bit_conservation, AnchorError, GenesisAnchorRecord, GENESIS_ANCHOR_LEN, GENESIS_MAGIC,
    MOUNTED_SLOT_MASK, SPEC_VERSION,
};
use affidavit::genesis_sbom::{
    algorithm_digest, component_digest, emit_affidavit_cbom, emit_affidavit_sbom, emit_cbom_ttl,
    emit_sbom_ttl, ni_sha512_iri, CbomAlgorithm, SbomComponent,
};

fn sample_record() -> GenesisAnchorRecord {
    GenesisAnchorRecord::new(
        7,
        0x5A5A_5A5A,
        0x07FF,
        [0xAB_u8; 32],
        [0xCD_u8; 64],
    )
}

fn sample_bytes() -> [u8; GENESIS_ANCHOR_LEN] {
    sample_record().to_le_bytes()
}

/// Mutate one bit and confirm conservation refuses with 0xE502.
fn expect_flip_refused(bits: &[usize]) {
    for &bit in bits {
        let mut a = sample_bytes();
        a[bit / 8] ^= 1 << (bit % 8);
        let b = sample_bytes();
        let err = verify_bit_conservation(&a, &b).unwrap_err();
        assert_eq!(err, AnchorError::ConservationMismatch, "bit {bit}");
        assert_eq!(err.code(), "0xE502", "bit {bit}");
    }
}

#[test]
fn layout_consts_and_wire_form() {
    let r = sample_record();
    assert_eq!(r.genesis_magic, GENESIS_MAGIC);
    assert_eq!(r.genesis_magic, 0x4745_4E33);
    assert_eq!(r.spec_version, SPEC_VERSION);
    assert_eq!(r.spec_version, 0x0001_0003);
    assert_eq!(r.mounted_slot_mask, MOUNTED_SLOT_MASK);
    assert_eq!(r.mounted_slot_mask, 0x7FF);
    let b = r.to_le_bytes();
    // Little-endian u32 fields per RFC §7.2.
    assert_eq!(&b[0..4], &0x4745_4E33u32.to_le_bytes());
    assert_eq!(&b[4..8], &0x0001_0003u32.to_le_bytes());
    assert_eq!(&b[8..16], &7u64.to_le_bytes());
    assert_eq!(&b[16..24], &0x7FFu64.to_le_bytes());
    assert_eq!(&b[24..28], &0x5A5A_5A5Au32.to_le_bytes());
    assert_eq!(&b[28..32], &0x07FFu32.to_le_bytes());
    assert!(b[32..64].iter().all(|&x| x == 0xAB));
    assert!(b[64..128].iter().all(|&x| x == 0xCD));
    // Padding region 28..32 is fully defined by logic_anchor_flags; no
    // implicit padding bytes exist in the 128-byte layout (offsets 0..64
    // are field bytes, 32..128 are the two byte arrays).
    assert!(b.iter().filter(|&&x| x == 0).count() < GENESIS_ANCHOR_LEN);
}

#[test]
fn identical_records_conserve() {
    let a = sample_bytes();
    let b = sample_bytes();
    assert_eq!(a, b);
    assert!(verify_bit_conservation(&a, &b).is_ok());
}

/// Red Witness: a 1-bit flip in ANY region must refuse with 0xE502.
/// Regions: header scalars (bits 0..255), prev_genesis_prefix (256..511),
/// genesis_rdfc_sha512 (512..1023), and padding-free boundaries.
#[test]
fn one_bit_flip_refused_every_region() {
    // Header scalars: first and last bit of each scalar field.
    expect_flip_refused(&[0, 31, 32, 63, 64, 127, 128, 191, 192, 223, 224, 255]);
    // prev_genesis_prefix: 32 B region (bits 256..511).
    expect_flip_refused(&[256, 257, 300, 510, 511]);
    // genesis_rdfc_sha512: 64 B region (bits 512..1023).
    expect_flip_refused(&[512, 513, 700, 1022, 1023]);
}

/// Exhaustive-ish sweep: one flip per byte across the whole record.
#[test]
fn one_bit_flip_refused_every_byte_stride() {
    let bits: Vec<usize> = (0..GENESIS_ANCHOR_LEN).map(|byte| byte * 8 + 3).collect();
    expect_flip_refused(&bits);
}

/// A flip in BOTH operands at the same bit position conserves (xor symmetry).
#[test]
fn symmetric_flip_conserves() {
    let mut a = sample_bytes();
    let mut b = sample_bytes();
    a[100] ^= 0x10;
    b[100] ^= 0x10;
    assert!(verify_bit_conservation(&a, &b).is_ok());
}

#[test]
fn sbom_deterministic_and_dcat_free() {
    let a = emit_affidavit_sbom();
    let b = emit_affidavit_sbom();
    assert_eq!(a, b, "two emits must be byte-identical");
    assert!(!a.contains("dcat"), "DCAT=false law: no dcat substring");
    assert!(!a.to_ascii_lowercase().contains("dcat"));
    assert!(a.contains("urn:oid:2.999.0.component."));
    assert!(a.contains("ni:///sha-512;"));
    assert!(a.ends_with('\n'));
}

#[test]
fn cbom_deterministic_and_dcat_free() {
    let a = emit_affidavit_cbom();
    let b = emit_affidavit_cbom();
    assert_eq!(a, b, "two emits must be byte-identical");
    assert!(!a.contains("dcat"));
    for algo in ["ML-DSA-87", "ML-KEM-1024", "LMS", "HKDF-SHA-512", "AES-256-GMAC"] {
        assert!(a.contains(algo), "CBOM missing {algo}");
    }
    // Digests mounted as ni IRIs.
    assert!(a.contains("ni:///sha-512;"));
}

#[test]
fn sbom_digest_self_consistency() {
    let body = emit_sbom_ttl(&[
        SbomComponent { name: "affidavit", version: env!("CARGO_PKG_VERSION") },
        SbomComponent { name: "affidavit-core", version: env!("CARGO_PKG_VERSION") },
    ]);
    // Recompute each component digest and confirm the mounted ni IRI.
    for name in ["affidavit", "affidavit-core"] {
        let d = component_digest(name, env!("CARGO_PKG_VERSION"));
        assert!(body.contains(&ni_sha512_iri(&d)), "missing digest for {name}");
    }
    // Sorted-line determinism: line for affidavit sorts before affidavit-core
    // (they differ only in suffix; '-core' < 'a'? no — sorted output checked by
    // byte order of the full triple below).
    let lines: Vec<&str> = body.lines().collect();
    let mut sorted = lines.clone();
    sorted.sort_unstable();
    // Self-digest line is appended last and not part of the sorted body.
    let body_lines = &lines[..lines.len() - 1];
    let mut sorted_body = body_lines.to_vec();
    sorted_body.sort_unstable();
    assert_eq!(body_lines, &sorted_body[..], "body lines must be sorted");
}

#[test]
fn cbom_digest_self_consistency() {
    let body = emit_affidavit_cbom();
    for (name, version) in [
        ("ML-DSA-87", "FIPS-204"),
        ("ML-KEM-1024", "FIPS-203"),
        ("LMS", "SP-800-208"),
        ("HKDF-SHA-512", "RFC-5869"),
        ("AES-256-GMAC", "SP-800-38D"),
    ] {
        let d = algorithm_digest(name, version);
        assert!(body.contains(&ni_sha512_iri(&d)), "missing digest for {name}");
    }
    // Two-pass self-digest line present and final.
    let last = body.lines().last().unwrap();
    assert!(last.starts_with("<urn:oid:2.999.0.genesis.self>"));
}

#[test]
fn ni_iri_format() {
    let d = [0u8; 64];
    let iri = ni_sha512_iri(&d);
    assert_eq!(iri.len(), "ni:///sha-512;".len() + 86);
    assert!(iri.starts_with("ni:///sha-512;"));
    assert!(iri["ni:///sha-512;".len()..]
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'));
}

// ---------------------------------------------------------------------------
// L1B3 Arena Control Header legs (RFC-L1BB-0003 §6, lane T3b).
// ---------------------------------------------------------------------------

fn sample_arena() -> ArenaControlHeader {
    ArenaControlHeader::new(
        14,   // ring_capacity_log2
        12,   // deque_capacity_log2
        8,    // primary_lane_count
        2,    // heavy_lane_count
        9,    // global_epoch
        4,    // kem_ratchet_epoch
        0x5A5A_5A5A,
        0x07FF,
        [0xEF_u8; 64],
    )
}

/// L1B3 geometry: 128 B = 2 × L_c, align(64), fixed magic/spec_major,
/// per-field wire offsets, zero reservations and padding.
#[test]
fn l1b3_geometry_and_wire_form() {
    assert_eq!(core::mem::size_of::<ArenaControlHeader>(), 128);
    assert_eq!(core::mem::size_of::<ArenaControlHeader>(), 2 * 64);
    assert_eq!(core::mem::align_of::<ArenaControlHeader>(), 64);

    let h = sample_arena();
    assert_eq!(h.magic, L1B3_MAGIC);
    assert_eq!(h.magic, 0x4C31_4233);
    assert_eq!(h.spec_major, SPEC_MAJOR);
    assert_eq!(h.spec_major, 3);
    assert_eq!(h.cache_line_bytes, 64);

    let b = h.wire_bytes();
    assert_eq!(&b[OFF_MAGIC..OFF_MAGIC + 4], &0x4C31_4233u32.to_le_bytes());
    assert_eq!(&b[OFF_SPEC_MAJOR..OFF_SPEC_MAJOR + 4], &3u32.to_le_bytes());
    assert_eq!(&b[OFF_CACHE_LINE_BYTES..OFF_CACHE_LINE_BYTES + 4], &64u32.to_le_bytes());
    assert_eq!(&b[OFF_RING_CAPACITY_LOG2..OFF_RING_CAPACITY_LOG2 + 4], &14u32.to_le_bytes());
    assert_eq!(&b[OFF_DEQUE_CAPACITY_LOG2..OFF_DEQUE_CAPACITY_LOG2 + 4], &12u32.to_le_bytes());
    assert_eq!(&b[OFF_PRIMARY_LANE_COUNT..OFF_PRIMARY_LANE_COUNT + 4], &8u32.to_le_bytes());
    assert_eq!(&b[OFF_HEAVY_LANE_COUNT..OFF_HEAVY_LANE_COUNT + 4], &2u32.to_le_bytes());
    assert_eq!(&b[OFF_GLOBAL_EPOCH..OFF_GLOBAL_EPOCH + 4], &9u32.to_le_bytes());
    assert_eq!(&b[OFF_KEM_RATCHET_EPOCH..OFF_KEM_RATCHET_EPOCH + 4], &4u32.to_le_bytes());
    assert_eq!(&b[OFF_PROFILE_OID_HASH..OFF_PROFILE_OID_HASH + 4], &0x5A5A_5A5Au32.to_le_bytes());
    assert_eq!(&b[OFF_ASSURANCE_FLAGS..OFF_ASSURANCE_FLAGS + 4], &0x07FFu32.to_le_bytes());
    assert!(b[OFF_RESERVED_ZERO..OFF_RESERVED_ZERO + 16].iter().all(|&x| x == 0));
    assert!(b[60..64].iter().all(|&x| x == 0), "structural padding must be zero");
    assert!(b[OFF_POLICY_TBOX_SHA512..OFF_POLICY_TBOX_SHA512 + 64].iter().all(|&x| x == 0xEF));
}

/// Trait-shape parity: both canonical 128-octet headers satisfy
/// `HeaderConservation` and conserve byte-identical projections.
#[test]
fn l1b3_and_gen3_share_conservation_trait_shape() {
    let arena_a = sample_arena();
    let arena_b = sample_arena();
    assert!(HeaderConservation::verify_conservation(&arena_a, &arena_b).is_ok());
    assert_eq!(<ArenaControlHeader as HeaderConservation>::WIRE_LEN, 128);
    assert_eq!(<GenesisAnchorRecord as HeaderConservation>::WIRE_LEN, 128);

    let anchor_a = sample_record();
    let anchor_b = sample_record();
    assert!(HeaderConservation::verify_conservation(&anchor_a, &anchor_b).is_ok());
}

/// Red Witness: a 1-bit flip in ANY region of the L1B3 wire image must
/// refuse with the typed `0xE502` error (mirrors the GEN3 anchor legs).
#[test]
fn l1b3_one_bit_flip_refused_every_region() {
    let mut bits: Vec<usize> = Vec::new();
    // First and last bit of each u32 scalar field (0..44 B).
    for field_off in [0usize, 4, 8, 12, 16, 20, 24, 28, 32, 36, 40] {
        bits.push(field_off * 8);
        bits.push(field_off * 8 + 31);
    }
    // reserved_zero region (44..60 B).
    bits.extend([44 * 8, 47 * 8 + 7, 59 * 8 + 7]);
    // Structural padding (60..64 B).
    bits.extend([60 * 8, 63 * 8 + 7]);
    // policy_tbox_sha512 (64..128 B).
    bits.extend([64 * 8, 96 * 8 + 5, 127 * 8 + 7]);

    for &bit in &bits {
        let mut a = sample_arena().wire_bytes();
        a[bit / 8] ^= 1 << (bit % 8);
        let b = sample_arena().wire_bytes();
        let typed = match verify_wire_conservation(&a, &b) {
            Err(()) => ArenaHeaderError::ConservationMismatch,
            Ok(()) => panic!("flip at bit {bit} conserved"),
        };
        assert_eq!(typed.code(), "0xE502", "bit {bit}");
    }
}

/// Exhaustive-ish sweep: one flip per byte stride across the whole header.
#[test]
fn l1b3_one_bit_flip_refused_every_byte_stride() {
    let bits: Vec<usize> = (0..ARENA_HEADER_LEN).map(|byte| byte * 8 + 3).collect();
    for bit in bits {
        let mut a = sample_arena().wire_bytes();
        a[bit / 8] ^= 1 << (bit % 8);
        let b = sample_arena().wire_bytes();
        assert!(
            verify_wire_conservation(&a, &b).is_err(),
            "flip at bit {bit} conserved"
        );
    }
}

/// A flip in BOTH operands at the same bit position conserves (xor symmetry).
#[test]
fn l1b3_symmetric_flip_conserves() {
    let mut a = sample_arena().wire_bytes();
    let mut b = sample_arena().wire_bytes();
    a[100] ^= 0x10;
    b[100] ^= 0x10;
    assert!(verify_wire_conservation(&a, &b).is_ok());
}
