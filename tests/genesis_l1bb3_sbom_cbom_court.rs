//! RFC-L1BB-0003 (`GEN3` 128B, `L1B3` 128B, `0xE502` 1-bit flip)
//! and RFC-L1BB-0004 (`DCAT = false` `SBOM.ttl`/`CBOM.ttl`, `0xE831`/`0xE832`).

use affidavit::genesis_l1bb3::{
    emit_cbom_ttl, emit_sbom_ttl, ArenaControlHeader, GenesisAnchorRecord, GEN3_MAGIC, L1B3_MAGIC,
};

#[test]
fn l1bb3_128b_gen3_and_l1b3_geometry_and_1bit_flip_0xe502() {
    assert_eq!(core::mem::size_of::<GenesisAnchorRecord>(), 128);
    assert_eq!(core::mem::align_of::<GenesisAnchorRecord>(), 64);
    assert_eq!(core::mem::size_of::<ArenaControlHeader>(), 128);
    assert_eq!(core::mem::align_of::<ArenaControlHeader>(), 64);

    let digest = [0x42u8; 64];
    let anchor = GenesisAnchorRecord::new(1, digest);
    assert_eq!(anchor.magic, GEN3_MAGIC);
    assert!(anchor.verify_conservation(&digest).is_ok());

    let mut mutated = digest;
    mutated[0] ^= 0x01; // 1-bit flip
    assert_eq!(anchor.verify_conservation(&mutated), Err("0xE502"));

    let arena = ArenaControlHeader::new(11, digest);
    assert_eq!(arena.magic, L1B3_MAGIC);
}

#[test]
fn l1bb4_sbom_cbom_ttl_dcat_false_and_refusals_0xe831_0xe832() {
    let sbom = emit_sbom_ttl(&["graphlaw", "affidavit"], &[("graphlaw", "affidavit")]).expect("sbom");
    assert!(!sbom.contains("dcat:"));
    assert!(sbom.contains("ni:///sha-512;"));

    assert_eq!(
        emit_sbom_ttl(&["a", "b"], &[("a", "b"), ("b", "a")]),
        Err("0xE831")
    );

    let cbom = emit_cbom_ttl(&["SHA-512", "ML-DSA-87", "ML-KEM-1024"]).expect("cbom");
    assert!(!cbom.contains("dcat:"));
    assert!(cbom.contains("ni:///sha-512;"));

    assert_eq!(emit_cbom_ttl(&["BLAKE3"]), Err("0xE832"));
    assert_eq!(emit_cbom_ttl(&["ML-DSA-65"]), Err("0xE832"));
}
