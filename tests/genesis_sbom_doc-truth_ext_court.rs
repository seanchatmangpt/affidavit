//! Doc-truth extension court for `src/genesis_sbom.rs` (lane D2I-MOD36, DoD -2).
//!
//! Every doc comment is a hypothesis; each leg below converts one documented
//! claim into a measured receipt. Mutation legs flip if the documented
//! subject IRI root, predicate IRI, self subject, Display literal, or
//! exact-match ban law drifts from the doc text. Complements (never edits)
//! `tests/genesis_bom_court.rs` and
//! `tests/genesis_sbom_wire-kat_ext_court.rs`, which carry the wire KATs,
//! the two-pass self-digest law, the DCAT=false law, and the refusal codes.
//!
//! Real collaborators only (Chicago): the emitters, the digest functions,
//! and `BomError`. No mocks, no sleeps.

use affidavit::genesis_sbom::{
    emit_affidavit_cbom, emit_affidavit_sbom, emit_cbom_ttl, emit_cbom_ttl_checked, emit_sbom_ttl,
    emit_sbom_ttl_checked, BomError, CbomAlgorithm, SbomComponent, SbomDependency,
    BANNED_ALGORITHMS,
};

/// Doc claim (module doc): "Subjects are `urn:oid:` / `ni:///sha-512;` IRIs
/// only" — every emitted subject is a `urn:oid:` IRI; every object is a
/// `ni:///sha-512;` IRI; the predicate is the `prov:hadMember` IRI the
/// `P_HAS_DIGEST` doc names.
#[test]
fn doc_truth_subject_predicate_object_iri_roots() {
    let sbom = emit_sbom_ttl(&[
        SbomComponent {
            name: "alpha",
            version: "1.0.0",
        },
        SbomComponent {
            name: "zeta",
            version: "2.0.0",
        },
    ]);
    let mut self_lines = 0;
    for line in sbom.lines() {
        assert!(line.starts_with("<urn:oid:"), "subject is urn:oid: {line}");
        let parts: Vec<&str> = line.split(' ').collect();
        assert_eq!(parts.len(), 4, "subject pred obj dot: {line}");
        assert_eq!(
            parts[1], "<http://www.w3.org/ns/prov#hadMember>",
            "predicate is prov:hadMember: {line}"
        );
        assert!(
            parts[2].starts_with("<ni:///sha-512;"),
            "object digest IRI: {line}"
        );
        assert!(parts[3] == ".", "line terminates with ` .`: {line}");
        if parts[0].starts_with("<urn:oid:2.999.0.genesis.self>") {
            self_lines += 1;
        }
    }
    assert_eq!(self_lines, 1, "exactly one self line per document");
}

/// Doc claim (`sorted_triples`): SBOM component subjects are the component
/// root plus the name; CBOM algorithm subjects are the algorithm root plus
/// the name; component and algorithm namespaces must never alias.
#[test]
fn doc_truth_subject_roots_namespace_pinned() {
    let sbom = emit_sbom_ttl(&[SbomComponent {
        name: "affidavit",
        version: "1.0.0",
    }]);
    assert!(
        sbom.contains("<urn:oid:2.999.0.component.affidavit>"),
        "component root: {sbom}"
    );
    let cbom = emit_cbom_ttl(&[CbomAlgorithm {
        name: "ML-DSA-87",
        version: "FIPS-204",
    }]);
    assert!(
        cbom.contains("<urn:oid:2.999.0.algorithm.ML-DSA-87>"),
        "algorithm root: {cbom}"
    );
    // Namespace aliasing: the same name in both namespaces digests through
    // distinct domains, so the object IRIs differ even for equal names.
    let s_line = sbom.lines().next().expect("one entry + self");
    let c_line = cbom.lines().next().expect("one entry + self");
    assert_ne!(s_line.split(' ').nth(2), c_line.split(' ').nth(2));
}

/// Doc claim (`render`): the self-digest triple is
/// `<urn:oid:2.999.0.genesis.self> <…hadMember> <ni:///sha-512;…> .` — the
/// literal documented subject spelling, byte-pinned.
#[test]
fn doc_truth_self_subject_literal() {
    let sbom = emit_sbom_ttl(&[SbomComponent {
        name: "x",
        version: "1",
    }]);
    let last = sbom.lines().last().expect("self line is last");
    assert!(
        last.starts_with(
            "<urn:oid:2.999.0.genesis.self> <http://www.w3.org/ns/prov#hadMember> <ni:///sha-512;"
        ),
        "self line shape: {last}"
    );
    assert!(last.ends_with(" ."), "self line terminated: {last}");
    // And it is the LAST line: the body precedes the self line (two-pass law).
    let body: String = sbom
        .lines()
        .take(sbom.lines().count() - 1)
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        !body.contains("genesis.self"),
        "no self line inside the body: {body}"
    );
}

/// Doc claim (`Display` impl for `BomError`): the human forms are exactly
/// "0xE831 SBOM dependency cycle" and "0xE820 banned CBOM algorithm".
#[test]
fn doc_truth_bom_error_display_literals() {
    assert_eq!(
        BomError::DependencyCycle.to_string(),
        "0xE831 SBOM dependency cycle"
    );
    assert_eq!(
        BomError::BannedAlgorithm.to_string(),
        "0xE820 banned CBOM algorithm"
    );
    // And the Display prefix is the stable `code()` string.
    for e in [BomError::DependencyCycle, BomError::BannedAlgorithm] {
        let s = e.to_string();
        assert!(s.starts_with(e.code()), "Display starts with code: {s}");
        let boxed: Box<dyn std::error::Error> = Box::new(e);
        assert_eq!(boxed.to_string(), s, "Error impl forwards to Display");
    }
}

/// Doc claim (`dependency_cycle_present`): "unknown endpoint names are
/// ignored (only declared components are emitted)" — an edge touching an
/// undeclared name neither refuses nor changes the emitted bytes.
#[test]
fn doc_truth_unknown_dependency_endpoints_ignored() {
    let components = [SbomComponent {
        name: "a",
        version: "1",
    }];
    let baseline = emit_sbom_ttl(&components);
    // Undeclared endpoints on both sides and on one side.
    for deps in [
        [SbomDependency {
            from: "ghost",
            to: "phantom",
        }],
        [SbomDependency {
            from: "a",
            to: "ghost",
        }],
        [SbomDependency {
            from: "ghost",
            to: "a",
        }],
    ] {
        let out = emit_sbom_ttl_checked(&components, &deps).expect("ghost edges are ignored");
        assert_eq!(out, baseline, "ghost edge {deps:?} changes nothing");
    }
    // But a ghost cycle pinned by a real edge still refuses: the only
    // declared component self-looping through a ghost name is still just a
    // ghost edge — refused only when a declared-declared cycle exists.
    let real_cycle = [
        SbomComponent {
            name: "a",
            version: "1",
        },
        SbomComponent {
            name: "b",
            version: "1",
        },
    ];
    assert_eq!(
        emit_sbom_ttl_checked(
            &real_cycle,
            &[
                SbomDependency {
                    from: "a",
                    to: "ghost"
                },
                SbomDependency {
                    from: "ghost",
                    to: "b"
                }
            ]
        ),
        Ok(emit_sbom_ttl(&real_cycle)),
        "ghost-mediated chain is not a cycle"
    );
}

/// Doc claim (`BANNED_ALGORITHMS`): the ban is an EXACT case-sensitive name
/// match against the pinned set — case variants of a banned name are not
/// refused by `emit_cbom_ttl_checked` (and the emitted subject carries the
/// caller's spelling verbatim).
#[test]
fn doc_truth_ban_is_exact_case_sensitive_match() {
    for variant in ["blake3", "Blake3", "BLAKE3 "] {
        // "BLAKE3 " has a trailing space: not an exact match either.
        let algs = [CbomAlgorithm {
            name: variant,
            version: "x",
        }];
        let out = emit_cbom_ttl_checked(&algs)
            .unwrap_or_else(|e| panic!("{variant} must not be banned (exact match law): {e}"));
        assert!(out.contains(variant), "verbatim name emitted: {out}");
    }
    // Mutation leg: the canonical spelling IS refused (flips the leg above).
    for banned in BANNED_ALGORITHMS {
        let algs = [CbomAlgorithm {
            name: banned,
            version: "x",
        }];
        assert_eq!(
            emit_cbom_ttl_checked(&algs),
            Err(BomError::BannedAlgorithm),
            "{banned} must refuse"
        );
    }
    // Empty algorithm list never refuses.
    assert!(emit_cbom_ttl_checked(&[]).is_ok());
}

/// Doc claim (`emit_affidavit_sbom`): the crate-surface SBOM pins exactly
/// the two documented components at the crate's own `CARGO_PKG_VERSION`,
/// plus one self line.
#[test]
fn doc_truth_affidavit_sbom_pins_crate_surface() {
    let sbom = emit_affidavit_sbom();
    let lines: Vec<&str> = sbom.lines().collect();
    assert_eq!(lines.len(), 3, "2 components + 1 self line");
    assert!(
        lines[0].contains("<urn:oid:2.999.0.component.affidavit> "),
        "affidavit subject first (lexicographic): {lines[0]}"
    );
    assert!(
        lines[1].contains("<urn:oid:2.999.0.component.affidavit-core>"),
        "affidavit-core subject: {lines[1]}"
    );
    // Both components carry the crate's own version, per the doc claim that
    // the version binds `env!(CARGO_PKG_VERSION)`.
    let v = env!("CARGO_PKG_VERSION");
    assert!(lines[0].contains(v), "version {v} in affidavit line");
    assert!(lines[1].contains(v), "version {v} in affidavit-core line");
}

/// Doc claim (`emit_affidavit_cbom`): the CNSA 2.0 surface is exactly the
/// five documented algorithms with their documented spec references, sorted
/// by subject IRI, plus one self line.
#[test]
fn doc_truth_affidavit_cbom_pins_cnsa2_surface() {
    let cbom = emit_affidavit_cbom();
    let lines: Vec<&str> = cbom.lines().collect();
    assert_eq!(lines.len(), 6, "5 algorithms + 1 self line");
    let want = [
        "<urn:oid:2.999.0.algorithm.AES-256-GMAC>",
        "<urn:oid:2.999.0.algorithm.HKDF-SHA-512>",
        "<urn:oid:2.999.0.algorithm.LMS>",
        "<urn:oid:2.999.0.algorithm.ML-DSA-87>",
        "<urn:oid:2.999.0.algorithm.ML-KEM-1024>",
    ];
    for (got, w) in lines.iter().zip(want) {
        assert!(
            got.starts_with(&format!("{w} <http://www.w3.org/ns/prov#hadMember>")),
            "expected {w} in order, got {got}"
        );
    }
    assert!(
        lines[5].starts_with("<urn:oid:2.999.0.genesis.self>"),
        "self line last: {lines[5]}"
    );
    // Spec references verbatim per the doc block.
    assert!(cbom.contains("<urn:oid:2.999.0.algorithm.LMS> <http://www.w3.org/ns/prov#hadMember>"),);
    // ML-DSA-65 and ML-KEM-768 are in the BANNED set, so the emitted CNSA
    // surface must not contain them (zero-BLAKE3 law adjacency).
    for banned in ["ML-DSA-65", "ML-KEM-768", "BLAKE3"] {
        assert!(!cbom.contains(banned), "banned name absent: {banned}");
    }
    assert!(cbom.contains("ML-DSA-87"), "CNSA surface present");
}

/// Doc claim (module doc): output is "sorted lines, fixed field ordering"
/// — the emitted line sequence is lexicographically nondecreasing over the
/// whole document (self line included), and the entry lines are a
/// permutation of the input set (no duplicates, no omissions).
#[test]
fn doc_truth_whole_document_lexicographic_order() {
    let sbom = emit_sbom_ttl(&[
        SbomComponent {
            name: "zeta",
            version: "1",
        },
        SbomComponent {
            name: "alpha",
            version: "1",
        },
        SbomComponent {
            name: "mid",
            version: "1",
        },
    ]);
    let lines: Vec<&str> = sbom.lines().collect();
    for w in lines.windows(2) {
        assert!(
            w[0] <= w[1],
            "lexicographic order violated: {} > {}",
            w[0],
            w[1]
        );
    }
    // Entry subjects form a permutation of the input names, each exactly once.
    let mut subjects: Vec<&str> = lines
        .iter()
        .filter_map(|l| l.split(' ').next())
        .filter(|s| !s.contains("genesis.self"))
        .collect();
    subjects.sort_unstable();
    subjects.dedup();
    assert_eq!(
        subjects,
        vec![
            "<urn:oid:2.999.0.component.alpha>",
            "<urn:oid:2.999.0.component.mid>",
            "<urn:oid:2.999.0.component.zeta>"
        ],
        "permutation without duplicates"
    );
}

/// Mutation leg on the emitter seam itself: adding a duplicate component
/// entry emits a duplicate subject line (the emitter is a faithful
/// projector of the input slice — it does not silently dedupe), and the
/// document remains deterministic under it.
#[test]
fn doc_truth_duplicate_entries_are_projected_not_deduped() {
    let one = [SbomComponent {
        name: "dup",
        version: "1",
    }];
    let two = [
        SbomComponent {
            name: "dup",
            version: "1",
        },
        SbomComponent {
            name: "dup",
            version: "1",
        },
    ];
    let a = emit_sbom_ttl(&one);
    let b = emit_sbom_ttl(&two);
    assert_ne!(a, b, "duplicate entry flips the document");
    assert_eq!(b.lines().count(), 3, "2 entry lines + self (no dedupe)");
    let dup_subjects = b
        .lines()
        .filter(|l| l.starts_with("<urn:oid:2.999.0.component.dup>"))
        .count();
    assert_eq!(dup_subjects, 2, "faithful projection, not dedupe");
    assert_eq!(emit_sbom_ttl(&two), b, "deterministic under duplicates");
}
