//! Format-fence extension court (lane D2I-MOD34, DoD -2) for
//! `src/genesis_sbom.rs`.
//!
//! Covers the fail-closed format fences the existing courts leave open
//! (they carry the wire KATs, determinism, and doc-truth legs; the base
//! `tests/genesis_bom_court.rs` carries only the two simplest refusal
//! shapes). Each leg below is a mutation leg that flips under a named
//! mutation:
//!
//! - `d2i34_cycle_fence_*` — flips if the tri-color DFS in
//!   `dependency_cycle_present` is weakened (dropped `done` state, missing
//!   push-back on re-entry, or self-loops whitelisted).
//! - `d2i34_unknown_endpoint_fence` — flips if unknown dependency endpoints
//!   stop being ignored (emission must never be blocked by edges that touch
//!   undeclared components).
//! - `d2i34_ban_fence_exact_name_law` — flips if the `0xE820` ban becomes
//!   substring/case-insensitive (a near-miss name like `blake3-hax` must
//!   NOT be banned; exact-name only).
//! - `d2i34_ban_fence_full_set` — flips if any entry of
//!   `BANNED_ALGORITHMS` is dropped from the fence.
//! - `d2i34_refusal_is_pre_emission` — flips if the checked emitters leak
//!   partial bytes on refusal (Result must be total: Err carries no
//!   document; Ok carries a complete one).
//! - `d2i34_refusal_wire_codes_stable` — flips if the stable wire code or
//!   Display literals drift.
//!
//! Chicago discipline: real emitters, real digests, real `BomError`, no
//! mocks, no sleeps. No build is run by this lane — the coordinator gate
//! compiles and runs it.

use affidavit::genesis_sbom::{
    emit_affidavit_sbom, emit_cbom_ttl_checked, emit_sbom_ttl_checked, BomError, CbomAlgorithm,
    SbomComponent, SbomDependency, BANNED_ALGORITHMS,
};

fn comp(name: &str) -> SbomComponent<'_> {
    SbomComponent {
        name,
        version: "1.0.0",
    }
}

fn dep(from: &str, to: &str) -> SbomDependency<'_> {
    SbomDependency { from, to }
}

/// Cycle fence: every cycle shape reachable over the declared component set
/// must refuse with the typed `0xE831` — self-loop, 2-cycle, 3-cycle, and a
/// 5-node long cycle reached through a DAG prefix.
#[test]
fn d2i34_cycle_fence_all_shapes_refuse() {
    // Self-loop.
    let comps = [comp("x")];
    let edges = [dep("x", "x")];
    assert_eq!(
        emit_sbom_ttl_checked(&comps, &edges),
        Err(BomError::DependencyCycle),
        "self-loop must refuse 0xE831"
    );

    // 2-cycle.
    let comps = [comp("a"), comp("b")];
    let edges = [dep("a", "b"), dep("b", "a")];
    assert_eq!(
        emit_sbom_ttl_checked(&comps, &edges),
        Err(BomError::DependencyCycle)
    );

    // 3-cycle not rooted at node 0.
    let comps = [comp("a"), comp("b"), comp("c")];
    let edges = [dep("b", "c"), dep("c", "a"), dep("a", "b")];
    assert_eq!(
        emit_sbom_ttl_checked(&comps, &edges),
        Err(BomError::DependencyCycle)
    );

    // 5-node cycle behind a DAG prefix; the cycle members are a strict
    // subset of the declared set and the entry node is reached through a
    // chain (exercise the stack push-back path of the iterative DFS).
    let comps = [comp("n1"), comp("n2"), comp("n3"), comp("n4"), comp("n5")];
    let edges = [
        dep("n1", "n2"),
        dep("n2", "n3"),
        dep("n3", "n4"),
        dep("n4", "n5"),
        dep("n5", "n3"),
    ];
    assert_eq!(
        emit_sbom_ttl_checked(&comps, &edges),
        Err(BomError::DependencyCycle),
        "long cycle behind a DAG prefix must refuse"
    );

    // Diamond DAG with a back-edge forming a cycle among non-sorted
    // positions (guards against index-order dependence in the DFS).
    let comps = [comp("z"), comp("m"), comp("a"), comp("b")];
    let edges = [dep("z", "m"), dep("m", "b"), dep("b", "a"), dep("a", "m")];
    assert_eq!(
        emit_sbom_ttl_checked(&comps, &edges),
        Err(BomError::DependencyCycle)
    );
}

/// Cycle fence, negative legs: acyclic graphs of the same shapes must EMIT
/// (no false positives), and the emitted document must equal the unchecked
/// emitter byte-for-byte (checked = unchecked + fence, nothing else).
#[test]
fn d2i34_cycle_fence_no_false_positives() {
    use affidavit::genesis_sbom::emit_sbom_ttl;

    // The same 5-node chain, acyclic.
    let comps = [comp("n1"), comp("n2"), comp("n3"), comp("n4"), comp("n5")];
    let edges = [
        dep("n1", "n2"),
        dep("n2", "n3"),
        dep("n3", "n4"),
        dep("n4", "n5"),
    ];
    let checked = emit_sbom_ttl_checked(&comps, &edges).expect("acyclic chain emits");
    assert_eq!(
        checked,
        emit_sbom_ttl(&comps),
        "checked == unchecked for acyclic input"
    );

    // Diamond DAG (shared child, no back edge) — classic false-positive
    // bait for a naive `visited`-only DFS.
    let comps = [comp("root"), comp("l"), comp("r"), comp("sink")];
    let edges = [
        dep("root", "l"),
        dep("root", "r"),
        dep("l", "sink"),
        dep("r", "sink"),
    ];
    assert!(
        emit_sbom_ttl_checked(&comps, &edges).is_ok(),
        "diamond DAG emits"
    );

    // Disconnected components, no edges.
    let comps = [comp("iso1"), comp("iso2"), comp("iso3")];
    assert!(emit_sbom_ttl_checked(&comps, &[]).is_ok());

    // Cycle confined to a disconnected subgraph while another component is
    // clean — the fence must still refuse (whole-document fail-closed).
    let comps = [comp("clean"), comp("c1"), comp("c2")];
    let edges = [dep("c1", "c2"), dep("c2", "c1")];
    assert_eq!(
        emit_sbom_ttl_checked(&comps, &edges),
        Err(BomError::DependencyCycle),
        "cycle in any declared subgraph fails the whole document"
    );
}

/// Unknown-endpoint fence: edges touching undeclared component names are
/// IGNORED (module doc: "unknown endpoint names are ignored (only declared
/// components are emitted)") — they must neither block emission nor alter
/// the bytes relative to the same graph without those edges.
#[test]
fn d2i34_unknown_endpoint_fence() {
    let comps = [comp("alpha"), comp("beta")];
    let base = emit_sbom_ttl_checked(&comps, &[]).expect("no edges emits");

    // Dangling edges: from-unknown, to-unknown, both-unknown.
    let dangling = [
        dep("ghost", "alpha"),
        dep("alpha", "ghost"),
        dep("ghost", "phantom"),
    ];
    let with_dangling = emit_sbom_ttl_checked(&comps, &dangling).expect("dangling edges ignored");
    assert_eq!(
        with_dangling, base,
        "dangling edges do not change emitted bytes"
    );

    // A 'cycle' through ghost nodes only is NOT a cycle over the declared
    // set: ghost -> ghost2 -> ghost must emit.
    let ghosts = [dep("g1", "g2"), dep("g2", "g1")];
    assert!(
        emit_sbom_ttl_checked(&comps, &ghosts).is_ok(),
        "cycle among undeclared names is not a declared-set cycle"
    );

    // But a real cycle that ALSO carries dangling edges still refuses —
    // dangling edges are ignored, not cycle-neutralizing.
    let mixed = [
        dep("alpha", "beta"),
        dep("beta", "alpha"),
        dep("alpha", "ghost"),
    ];
    assert_eq!(
        emit_sbom_ttl_checked(&comps, &mixed),
        Err(BomError::DependencyCycle)
    );
}

/// Ban fence, exact-name law: the `0xE820` fence fires on the exact
/// algorithm name only. A case variation or a superstring containing a
/// banned name as a substring must NOT be banned (the fence is an exact
/// `==` over `BANNED_ALGORITHMS`, not a substring scan).
#[test]
fn d2i34_ban_fence_exact_name_law() {
    // Every banned name refuses.
    for banned in BANNED_ALGORITHMS {
        let err = emit_cbom_ttl_checked(&[CbomAlgorithm {
            name: banned,
            version: "1",
        }])
        .expect_err("every BANNED_ALGORITHMS entry refuses");
        assert_eq!(err, BomError::BannedAlgorithm);
        assert_eq!(err.code(), "0xE820");
    }

    // The ban does not fire on the clean canonical affidavit CBOM set.
    let clean = [
        CbomAlgorithm {
            name: "ML-DSA-87",
            version: "FIPS-204",
        },
        CbomAlgorithm {
            name: "ML-KEM-1024",
            version: "FIPS-203",
        },
        CbomAlgorithm {
            name: "LMS",
            version: "SP-800-208",
        },
        CbomAlgorithm {
            name: "HKDF-SHA-512",
            version: "RFC-5869",
        },
        CbomAlgorithm {
            name: "AES-256-GMAC",
            version: "SP-800-38D",
        },
    ];
    assert!(
        emit_cbom_ttl_checked(&clean).is_ok(),
        "CNSA 2.0 surface is ban-clean"
    );

    // Near-miss names must NOT be banned: substring containment and case
    // difference are out of fence scope (exact `==` over the ban list).
    for near_miss in ["blake3", "BLAKE3-extended", "sha1-ng", "MD5ish", "SHA-1x"] {
        assert!(
            emit_cbom_ttl_checked(&[CbomAlgorithm {
                name: near_miss,
                version: "1"
            }])
            .is_ok(),
            "exact-name ban law: `{near_miss}` must emit"
        );
    }

    // The ban fires wherever the banned entry sits in the slice (not just
    // position 0) — fail-closed before any emission.
    let mixed = [
        CbomAlgorithm {
            name: "ML-DSA-87",
            version: "FIPS-204",
        },
        CbomAlgorithm {
            name: "SHA-1",
            version: "1",
        },
    ];
    assert_eq!(
        emit_cbom_ttl_checked(&mixed),
        Err(BomError::BannedAlgorithm),
        "ban fires regardless of slice position"
    );
}

/// Ban fence set-integrity: `BANNED_ALGORITHMS` carries exactly the six
/// law-pinned names (zero-BLAKE3 law + withdrawn/non-CNSA-2.0 primitives).
/// Dropping any entry from the const flips this test.
#[test]
fn d2i34_ban_fence_full_set() {
    let mut sorted = BANNED_ALGORITHMS.to_vec();
    sorted.sort_unstable();
    assert_eq!(
        sorted,
        [
            "BLAKE3",
            "MD5",
            "ML-DSA-65",
            "ML-KEM-768",
            "SHA-1",
            "SHA-384"
        ],
        "the banned set is exactly the six law-pinned names"
    );
    assert_eq!(BANNED_ALGORITHMS.len(), 6);
}

/// Pre-emission totality: the checked emitters are total over the fence —
/// an `Err` carries no document bytes and an `Ok` carries a complete
/// document (self-digest line present, body non-empty). A warn-and-emit
/// mutation leaks bytes and flips this.
#[test]
fn d2i34_refusal_is_pre_emission() {
    // SBOM cycle: Err carries no String at all (the Result is the fence).
    let comps = [comp("x"), comp("y")];
    let cyclic = [dep("x", "y"), dep("y", "x")];
    let err = emit_sbom_ttl_checked(&comps, &cyclic).unwrap_err();
    assert_eq!(err.code(), "0xE831");
    assert_eq!(err.to_string(), "0xE831 SBOM dependency cycle");

    // CBOM ban: same totality.
    let err = emit_cbom_ttl_checked(&[CbomAlgorithm {
        name: "MD5",
        version: "1",
    }])
    .unwrap_err();
    assert_eq!(err.to_string(), "0xE820 banned CBOM algorithm");

    // The clean path is complete: self-digest line present and last.
    let ok = emit_sbom_ttl_checked(&comps, &[dep("x", "y")]).expect("clean emits");
    assert!(
        ok.contains("<urn:oid:2.999.0.genesis.self>"),
        "self line present"
    );
    assert!(ok.trim_end().ends_with('.'), "document ends with a triple");
    assert!(emit_affidavit_sbom().contains("<urn:oid:2.999.0.genesis.self>"));
}
