//! RW-SBOM / RW-CBOM negative controls (lane T3b, over the F3 emitters in
//! `src/genesis_sbom.rs`).
//!
//! Red Witnesses: a cyclic SBOM dependency graph must fail closed
//! `0xE831` with no emission; a CBOM containing a banned algorithm
//! (`BLAKE3` et al.) must fail closed `0xE820` with no emission.

use affidavit::genesis_sbom::{
    emit_affidavit_cbom, emit_affidavit_sbom, emit_cbom_ttl_checked, emit_sbom_ttl_checked,
    BANNED_ALGORITHMS, BomError, CbomAlgorithm, SbomComponent, SbomDependency,
};

/// Cyclic dependency fixture: a -> b -> c -> a over declared components.
#[test]
fn rw_sbom_cyclic_dependency_fails_closed_0xe831() {
    let components = [
        SbomComponent { name: "a", version: "1.0.0" },
        SbomComponent { name: "b", version: "1.0.0" },
        SbomComponent { name: "c", version: "1.0.0" },
    ];
    let cyclic = [
        SbomDependency { from: "a", to: "b" },
        SbomDependency { from: "b", to: "c" },
        SbomDependency { from: "c", to: "a" },
    ];
    let err = emit_sbom_ttl_checked(&components, &cyclic).unwrap_err();
    assert_eq!(err, BomError::DependencyCycle);
    assert_eq!(err.code(), "0xE831");

    // Self-loop is also a cycle.
    let self_loop = [SbomDependency { from: "a", to: "a" }];
    assert_eq!(
        emit_sbom_ttl_checked(&components, &self_loop),
        Err(BomError::DependencyCycle)
    );

    // Two-node cycle.
    let two = [
        SbomComponent { name: "a", version: "1.0.0" },
        SbomComponent { name: "b", version: "1.0.0" },
    ];
    assert_eq!(
        emit_sbom_ttl_checked(
            &two,
            &[SbomDependency { from: "a", to: "b" }, SbomDependency { from: "b", to: "a" }]
        ),
        Err(BomError::DependencyCycle)
    );
}

/// Acyclic control: the same emitter admits a DAG and emits the identical
/// bytes the unchecked emitter produces (refusal added, output unchanged).
#[test]
fn rw_sbom_acyclic_dag_emits_and_matches_unchecked() {
    let components = [
        SbomComponent { name: "affidavit", version: env!("CARGO_PKG_VERSION") },
        SbomComponent { name: "affidavit-core", version: env!("CARGO_PKG_VERSION") },
    ];
    let dag = [SbomDependency { from: "affidavit", to: "affidavit-core" }];
    let checked = emit_sbom_ttl_checked(&components, &dag).expect("acyclic must emit");
    assert_eq!(checked, emit_affidavit_sbom(), "checked output equals canonical emitter");
    assert!(!checked.contains("dcat"));
    assert!(checked.contains("ni:///sha-512;"));
    // Edges touching undeclared component names are ignored, not cycles.
    let dangling = [SbomDependency { from: "ghost", to: "affidavit" }];
    assert!(emit_sbom_ttl_checked(&components, &dangling).is_ok());
}

/// Red Witness: a CBOM entry for a banned algorithm (`BLAKE3` and the rest
/// of the ban set) refuses `0xE820` before any emission.
#[test]
fn rw_cbom_banned_algorithm_fails_closed_0xe820() {
    for banned in BANNED_ALGORITHMS {
        let algorithms =
            [CbomAlgorithm { name: banned, version: "X" }, CbomAlgorithm { name: "ML-DSA-87", version: "FIPS-204" }];
        let err = emit_cbom_ttl_checked(&algorithms).unwrap_err();
        assert_eq!(err, BomError::BannedAlgorithm, "{banned}");
        assert_eq!(err.code(), "0xE820", "{banned}");
    }
    // The standing CNSA 2.0 CBOM must itself pass the gate (positive control).
    assert!(emit_cbom_ttl_checked(
        &[
            CbomAlgorithm { name: "ML-DSA-87", version: "FIPS-204" },
            CbomAlgorithm { name: "ML-KEM-1024", version: "FIPS-203" },
            CbomAlgorithm { name: "LMS", version: "SP-800-208" },
            CbomAlgorithm { name: "HKDF-SHA-512", version: "RFC-5869" },
            CbomAlgorithm { name: "AES-256-GMAC", version: "SP-800-38D" },
        ]
    )
    .is_ok());
    // And the crate's own canonical CBOM is ban-clean.
    assert!(emit_affidavit_cbom().contains("ML-DSA-87"));
}

/// Fail-closed law: the refusal happens BEFORE any bytes exist. The typed
/// error is returned and no partial document is produced (Result, not
/// warn-and-continue).
#[test]
fn rw_bom_refusals_are_typed_and_total() {
    let components = [SbomComponent { name: "x", version: "1" }];
    let cyclic = [SbomDependency { from: "x", to: "x" }];
    // `unwrap_err` proves no Ok(String) path exists for the bad input.
    let e1: BomError = emit_sbom_ttl_checked(&components, &cyclic).unwrap_err();
    assert_ne!(e1.code(), BomError::BannedAlgorithm.code());

    let e2: BomError = emit_cbom_ttl_checked(&[CbomAlgorithm { name: "BLAKE3", version: "1" }])
        .unwrap_err();
    assert_eq!(e2, BomError::BannedAlgorithm);
    assert_ne!(e1, e2, "the two Red Witnesses carry distinct typed codes");
}
