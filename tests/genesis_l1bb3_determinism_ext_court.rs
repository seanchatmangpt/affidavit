//! Genesis L1BB3 determinism extension court (lane D2I-MOD43, DoD -2).
//!
//! Extends `tests/genesis_l1bb3_wire-kat_ext_court.rs` and
//! `tests/genesis_l1bb3_bitflip_ext_court.rs` (never edits them) with the
//! determinism legs those courts leave open:
//!
//! - `d2i43_repeat_call_byte_identity_sbom` / `_cbom` — repeated invocation
//!   of the real emitters over larger realistic sets is byte-identical
//!   (flips if a wall-clock, counter, thread, or randomness term enters the
//!   emitters).
//! - `d2i43_concurrent_emission_determinism` — parallel emission from many
//!   threads over disjoint inputs produces byte-identical documents to the
//!   single-threaded run (flips if any shared mutable state or
//!   thread-identity term enters `render`).
//! - `d2i43_name_to_iri_injectivity` — distinct names map to distinct ni
//!   IRIs inside a single document (flips if the emitter ever collides the
//!   subject plane, e.g. truncating or aliasing the digest).
//! - `d2i43_record_copy_transit_determinism` — `Copy`/`Clone` transit of the
//!   128B records is bit-identical, and `verify_conservation` verdicts are
//!   stable under copy transit (flips if copy loses or perturbs bytes).
//! - `d2i43_dep_order_and_duplication_canonicalization` — permuted and
//!   duplicated dependency-edge lists yield byte-identical documents (flips
//!   if edge insertion order leaks into the document).
//! - `d2i43_header_purity_no_environment_terms` — the emitted documents
//!   contain no environment-dependent terms (no timestamps, no paths, no
//!   `dcterms:issued`/`dcat`, no absolute file paths), pinned by scanning
//!   the real output.
//!
//! Chicago discipline: real emitters, real digests, real threads, no mocks,
//! no sleeps, `DCAT = false`. No build is run by this lane — the
//! coordinator gate compiles and runs it.

use affidavit::genesis_l1bb3::{
    emit_cbom_ttl, emit_sbom_ttl, ArenaControlHeader, GenesisAnchorRecord,
};

const CNSA_ROSTER: [&str; 5] = ["SHA-512", "ML-DSA-87", "ML-KEM-1024", "AES-256-GMAC", "LMS"];

/// `d2i43`: SBOM rerun identity over a larger realistic package set — two
/// back-to-back invocations must be byte-identical, including the dep-edge
/// list.
#[test]
fn d2i43_repeat_call_byte_identity_sbom() {
    let packages = [
        "affidavit",
        "affidavit-core",
        "affidavit-wasm",
        "graphlaw",
        "fmam",
        "sjira",
        "tai",
        "ash_a2a",
        "ggen",
        "planlaw",
    ];
    let deps = [
        ("affidavit", "affidavit-core"),
        ("affidavit", "graphlaw"),
        ("affidavit-wasm", "affidavit-core"),
        ("sjira", "ggen"),
    ];
    let first = emit_sbom_ttl(&packages, &deps).expect("acyclic set");
    let second = emit_sbom_ttl(&packages, &deps).expect("acyclic set");
    assert_eq!(first, second, "SBOM rerun must be byte-identical");

    // Every package appears exactly once as a subject line.
    for p in packages {
        let hits = first.matches(&format!("dcterms:title \"{p}\"")).count();
        assert_eq!(hits, 1, "package {p:?} subject line count");
    }
    assert!(!first.to_lowercase().contains("dcat"), "DCAT=false");
}

/// `d2i43`: CBOM rerun identity over the CNSA 2.0 roster.
#[test]
fn d2i43_repeat_call_byte_identity_cbom() {
    let first = emit_cbom_ttl(&CNSA_ROSTER).expect("lawful roster");
    let second = emit_cbom_ttl(&CNSA_ROSTER).expect("lawful roster");
    assert_eq!(first, second, "CBOM rerun must be byte-identical");
    assert_eq!(
        first.lines().count(),
        CNSA_ROSTER.len(),
        "one line per algorithm"
    );
}

/// `d2i43`: concurrent emission determinism — the same inputs emitted from
/// 8 threads in parallel must produce documents byte-identical to the
/// single-threaded run. Flips if a thread-identity, ordering, or shared
/// mutable-state term enters the emitters.
#[test]
fn d2i43_concurrent_emission_determinism() {
    let packages = ["alpha", "beta", "gamma", "delta"];
    let deps = [("alpha", "beta"), ("beta", "gamma")];
    let baseline = emit_sbom_ttl(&packages, &deps).expect("baseline");

    let handles: Vec<_> = (0..8)
        .map(|_| {
            std::thread::spawn(|| {
                emit_sbom_ttl(
                    &["alpha", "beta", "gamma", "delta"],
                    &[("alpha", "beta"), ("beta", "gamma")],
                )
                .expect("thread emission")
            })
        })
        .collect();
    for h in handles {
        assert_eq!(
            h.join().expect("thread panics are court failures"),
            baseline
        );
    }

    let cbom_baseline = emit_cbom_ttl(&CNSA_ROSTER).expect("cbom baseline");
    let cbom_handles: Vec<_> = (0..8)
        .map(|_| {
            std::thread::spawn(|| {
                emit_cbom_ttl(&["SHA-512", "ML-DSA-87", "ML-KEM-1024", "AES-256-GMAC", "LMS"])
                    .expect("cbom thread")
            })
        })
        .collect();
    for h in cbom_handles {
        assert_eq!(
            h.join().expect("cbom thread panics are court failures"),
            cbom_baseline
        );
    }
}

/// `d2i43`: subject-plane injectivity — distinct package names must map to
/// distinct ni IRIs inside one document (the digest plane cannot collide or
/// alias), and IRIs for prefixes of a name must differ.
#[test]
fn d2i43_name_to_iri_injectivity() {
    let names = ["a", "ab", "ba", "abc", "aab", "zzzz", "zzzzz"];
    let doc = emit_sbom_ttl(&names, &[]).expect("acyclic");
    let iris: Vec<&str> = doc
        .lines()
        .filter_map(|l| l.rsplit(' ').find(|t| t.starts_with("ni:///")))
        .collect();
    assert_eq!(iris.len(), names.len(), "one IRI per distinct name");
    let uniq: std::collections::BTreeSet<&str> = iris.iter().copied().collect();
    assert_eq!(
        uniq.len(),
        iris.len(),
        "ni IRIs must be pairwise distinct: {iris:?}"
    );

    // Each IRI body is the 86-char unpadded base64url law.
    for iri in &iris {
        let body = iri.strip_prefix("ni:///sha-512;").expect("prefix law");
        assert_eq!(body.len(), 86, "86-char unpadded law: {iri}");
        assert!(!body.contains('='), "no padding law: {iri}");
    }
}

/// `d2i43`: copy-transit determinism — `Copy`/`Clone` of the 128B records is
/// bit-identical (full 128B plane compare via `be_bytes`-style reconstruction
/// through `PartialEq` plus a raw byte read), and conservation verdicts are
/// stable across copies.
#[test]
fn d2i43_record_copy_transit_determinism() {
    let digest = [0x5Au8; 64];
    let anchor = GenesisAnchorRecord::new(0x0102_0304, digest);
    let copy_a = anchor;
    let clone_a = anchor.clone();
    let arena = ArenaControlHeader::new(0x7FF, digest);
    let arena_copy = arena;
    let arena_clone = arena.clone();

    let raw = |r: &GenesisAnchorRecord| -> [u8; 128] {
        unsafe { core::ptr::read(r as *const _ as *const [u8; 128]) }
    };
    assert_eq!(raw(&anchor), raw(&copy_a), "GEN3 Copy is bit-identical");
    assert_eq!(raw(&anchor), raw(&clone_a), "GEN3 Clone is bit-identical");

    let raw_arena = |r: &ArenaControlHeader| -> [u8; 128] {
        unsafe { core::ptr::read(r as *const _ as *const [u8; 128]) }
    };
    assert_eq!(
        raw_arena(&arena),
        raw_arena(&arena_copy),
        "L1B3 Copy is bit-identical"
    );
    assert_eq!(
        raw_arena(&arena),
        raw_arena(&arena_clone),
        "L1B3 Clone is bit-identical"
    );

    // Conservation verdicts are stable across copy transit, and a mutated
    // copy does not contaminate the original.
    let observed = digest;
    let mut mutated = copy_a;
    mutated.genesis_rdfc_sha512[0] ^= 0x01;
    assert!(anchor.verify_conservation(&observed).is_ok());
    assert!(copy_a.verify_conservation(&observed).is_ok());
    assert!(clone_a.verify_conservation(&observed).is_ok());
    assert_eq!(mutated.verify_conservation(&observed), Err("0xE502"));
    assert!(
        anchor.verify_conservation(&observed).is_ok(),
        "original uncontaminated"
    );
}

/// `d2i43`: dependency-edge order and duplication canonicalization — the
/// emitted document is invariant under dep-list permutation and duplicate
/// edges (edge insertion order must not leak into the bytes).
#[test]
fn d2i43_dep_order_and_duplication_canonicalization() {
    let packages = ["r", "a", "b", "c"];
    let deps1 = [("r", "a"), ("r", "b"), ("a", "c")];
    let doc1 = emit_sbom_ttl(&packages, &deps1).expect("deps1");

    let deps2 = [("a", "c"), ("r", "b"), ("r", "a")];
    let doc2 = emit_sbom_ttl(&packages, &deps2).expect("deps2");
    assert_eq!(doc1, doc2, "dep-edge order must not leak into bytes");

    let deps3 = [("r", "a"), ("r", "a"), ("r", "b"), ("a", "c"), ("a", "c")];
    let doc3 = emit_sbom_ttl(&packages, &deps3).expect("deps3");
    assert_eq!(doc1, doc3, "duplicate dep edges must not leak into bytes");
}

/// `d2i43`: emitter purity — no environment-dependent terms in the emitted
/// documents: no timestamps/issued/modified predicates, no `dcat`, no
/// absolute paths, no hostname/user terms. The scan strips the ni-IRI
/// subject planes (their base64url bodies are digest-derived and may
/// incidentally contain any token) and checks the remaining prose lines.
/// Flips if a wall-clock or host term enters `render`.
#[test]
fn d2i43_header_purity_no_environment_terms() {
    let sbom = emit_sbom_ttl(&["purity-pkg", "dep"], &[("purity-pkg", "dep")]).expect("sbom");
    let cbom = emit_cbom_ttl(&CNSA_ROSTER).expect("cbom");
    for doc in [sbom, cbom] {
        // Strip ni IRI bodies; only non-digest document content is scanned.
        let prose: String = doc
            .lines()
            .map(|l| {
                let mut l = l.to_string();
                while let Some(i) = l.find("ni:///sha-512;") {
                    l.replace_range(i..i + 14 + 86, "NI");
                }
                l
            })
            .collect::<Vec<_>>()
            .join("\n");
        let lower = prose.to_lowercase();
        for banned in [
            "dcat", "issued", "modified", "created", "/users/", "tmp", "hostname",
        ] {
            assert!(
                !lower.contains(banned),
                "banned environment term {banned:?} in: {prose}"
            );
        }
        // No unexpanded format placeholder leakage.
        assert!(!doc.contains('{'), "no format placeholder leakage: {doc}");
    }
}
