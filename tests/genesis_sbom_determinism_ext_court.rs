//! Determinism extension court (lane D2I-MOD33) for `src/genesis_sbom.rs`.
//!
//! Covers the determinism law the existing courts leave open: the emitters
//! (`emit_sbom_ttl` / `emit_cbom_ttl` / `emit_affidavit_*`) must be
//! byte-deterministic under (a) repeated invocation, (b) input-order
//! permutation (canonical line sorting), (c) domain-separated digest
//! preimages (u64be length prefixes, component vs algorithm domains), and
//! (d) the `ni:///sha-512;` unpadded base64url encoding (`ni:///sha-512;` +
//! exactly 86 chars, no `=` padding, base64url alphabet only).
//!
//! Mutation legs (each test flips under a named mutation):
//! - `d2i33_permutation_invariance_*` — flips if `lines.sort_unstable()`
//!   is dropped from `sorted_triples`.
//! - `d2i33_repeat_call_byte_identity` — flips if a wall-clock, counter, or
//!   randomness term enters `render`.
//! - `d2i33_length_prefix_domain_separation` — flips if the u64be length
//!   prefixes are dropped from `sha512_domain_parts` (or the component and
//!   algorithm domains are unified).
//! - `d2i33_ni_iri_encoding_kat` — flips if the encoder gains `=` padding
//!   or the standard (non-URL) base64 alphabet.
//!
//! Chicago discipline: real emitters, real digests, no mocks, no sleeps.
//! DCAT=false is asserted structurally. No build is run by this lane — the
//! coordinator gate compiles and runs it.

use affidavit::genesis_sbom::{
    algorithm_digest, component_digest, emit_affidavit_cbom, emit_affidavit_sbom, emit_cbom_ttl,
    emit_sbom_ttl, emit_sbom_ttl_checked, ni_sha512_iri, CbomAlgorithm, SbomComponent,
    SbomDependency,
};

const SELF_SUBJECT: &str = "<urn:oid:2.999.0.genesis.self>";

/// Split a rendered BOM into (body-without-self-line, self-digest line).
fn split_self_line(doc: &str) -> (&str, &str) {
    let trimmed = doc.strip_suffix('\n').expect("document ends with newline");
    let (body, last) = trimmed
        .rsplit_once('\n')
        .expect("document carries at least the self-digest line");
    (body, last)
}

/// Extract the object IRI of the trailing self-digest triple.
fn self_line_digest_iri(doc: &str) -> &str {
    let (_body, last) = split_self_line(doc);
    assert!(
        last.starts_with(SELF_SUBJECT),
        "trailing line is the self triple: {last}"
    );
    let obj = last
        .rsplit(' ')
        .next()
        .expect("self line carries an object");
    obj.strip_suffix(" .").expect("triple ends with ` .`")
}

/// Recompute `sha512(body-minus-self-line)` and compare with the IRI in the
/// appended self-digest triple (two-pass recipe, RFC-L1BB-0004 §self), for
/// both the canonical SBOM and CBOM.
#[test]
fn d2i33_self_digest_two_pass_recipe_recomputes() {
    for doc in [emit_affidavit_sbom(), emit_affidavit_cbom()] {
        let (body, _last) = split_self_line(doc);
        let body_with_newlines = format!("{body}\n");
        let recomputed = affidavit_core::digest::sha512(body_with_newlines.as_bytes());
        assert_eq!(
            self_line_digest_iri(doc),
            ni_sha512_iri(&recomputed),
            "self-digest line must be sha512 of the body minus the self line"
        );
    }
}

/// Repeated invocation yields byte-identical documents (no wall-clock, no
/// randomness, no per-call counter anywhere in the emission path).
#[test]
fn d2i33_repeat_call_byte_identity() {
    for _ in 0..8 {
        assert_eq!(emit_affidavit_sbom(), emit_affidavit_sbom());
        assert_eq!(emit_affidavit_cbom(), emit_affidavit_cbom());
    }
    let components = [
        SbomComponent {
            name: "alpha",
            version: "1.2.3",
        },
        SbomComponent {
            name: "beta",
            version: "0.9.0",
        },
    ];
    let deps = [SbomDependency {
        from: "alpha",
        to: "beta",
    }];
    let first = emit_sbom_ttl_checked(&components, &deps).expect("acyclic emits");
    for _ in 0..8 {
        assert_eq!(emit_sbom_ttl_checked(&components, &deps), Ok(first.clone()));
    }
    let algs = [
        CbomAlgorithm {
            name: "ML-DSA-87",
            version: "FIPS-204",
        },
        CbomAlgorithm {
            name: "ML-KEM-1024",
            version: "FIPS-203",
        },
    ];
    let cbom_first = emit_cbom_ttl(&algs);
    for _ in 0..4 {
        assert_eq!(emit_cbom_ttl(&algs), cbom_first);
    }
}

/// Input-order permutation invariance: emitted bytes depend only on the SET
/// of entries, not the caller's slice order (canonical line sorting). Also
/// proves the canonical crate SBOM line order is the sorted order.
#[test]
fn d2i33_permutation_invariance_sbom_and_cbom() {
    let base = [
        SbomComponent {
            name: "affidavit",
            version: "26.12.8",
        },
        SbomComponent {
            name: "affidavit-core",
            version: "26.12.8",
        },
        SbomComponent {
            name: "zeta",
            version: "0.1.0",
        },
    ];
    let permuted = [
        SbomComponent {
            name: "zeta",
            version: "0.1.0",
        },
        SbomComponent {
            name: "affidavit-core",
            version: "26.12.8",
        },
        SbomComponent {
            name: "affidavit",
            version: "26.12.8",
        },
    ];
    assert_eq!(emit_sbom_ttl(&base), emit_sbom_ttl(&permuted));

    let alg_a = [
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
    ];
    let alg_b = [
        CbomAlgorithm {
            name: "LMS",
            version: "SP-800-208",
        },
        CbomAlgorithm {
            name: "ML-DSA-87",
            version: "FIPS-204",
        },
        CbomAlgorithm {
            name: "ML-KEM-1024",
            version: "FIPS-203",
        },
    ];
    assert_eq!(emit_cbom_ttl(&alg_a), emit_cbom_ttl(&alg_b));

    // The permutation result equals the same set sorted by rendered line —
    // the canonical affidavit SBOM must equal its own permutation too.
    let canonical = emit_affidavit_sbom();
    let components = [
        SbomComponent {
            name: "affidavit",
            version: env!("CARGO_PKG_VERSION"),
        },
        SbomComponent {
            name: "affidavit-core",
            version: env!("CARGO_PKG_VERSION"),
        },
    ];
    assert_eq!(canonical, emit_sbom_ttl(&components));
    let mut lines: Vec<&str> = canonical.lines().collect();
    let self_line = lines.pop().expect("self line is last");
    let mut sorted = lines.clone();
    sorted.sort_unstable();
    assert_eq!(
        lines, sorted,
        "canonical SBOM body lines are in sorted order"
    );

    // DCAT=false: no dcat: IRIs in any emission.
    assert!(!canonical.contains("dcat"));
    let cbom = emit_affidavit_cbom();
    assert!(!cbom.contains("dcat"));
}

/// Digest preimage law: the u64be length prefixes make (`name`, `version`)
/// splits injective — (`"ab"`, `"c"`) and (`"a"`, `"bc"`) must NOT collide,
/// and the component and algorithm domains must be separated.
#[test]
fn d2i33_length_prefix_domain_separation() {
    assert_ne!(
        component_digest("ab", "c"),
        component_digest("a", "bc"),
        "u64be length prefixes prevent concatenation-ambiguity collisions"
    );
    assert_ne!(algorithm_digest("ab", "c"), algorithm_digest("a", "bc"));
    // Domain separation between the SBOM and CBOM digest spaces.
    assert_ne!(
        component_digest("ML-DSA-87", "FIPS-204"),
        algorithm_digest("ML-DSA-87", "FIPS-204"),
        "component and algorithm digest domains differ"
    );
    // Empty fields are length-distinguishable too.
    assert_ne!(component_digest("", "x"), component_digest("x", ""));
    // Digests are stable across calls (determinism of the preimage recipe).
    assert_eq!(
        component_digest("affidavit", "26.12.8"),
        component_digest("affidavit", "26.12.8")
    );
    assert_eq!(
        algorithm_digest("LMS", "SP-800-208"),
        algorithm_digest("LMS", "SP-800-208")
    );
}

/// `ni:///sha-512;` encoding KAT: 86 unpadded base64url chars, no `=`, the
/// base64url alphabet only, and known-answer vectors for all-zero and
/// monotone digests.
#[test]
fn d2i33_ni_iri_encoding_kat() {
    // KAT 1: all-zero digest encodes to 86 'A' characters (21 full triplets
    // + 1 trailing byte, each zero sextet is 'A').
    let zeros = [0u8; 64];
    let iri = ni_sha512_iri(&zeros);
    assert!(iri.starts_with("ni:///sha-512;"));
    let payload = &iri["ni:///sha-512;".len()..];
    assert_eq!(
        payload.len(),
        86,
        "86-char unpadded base64url, got {payload:?}"
    );
    assert_eq!(payload, "A".repeat(86));

    // KAT 2: digest[0] = 0x80 -> first sextet is 0b10_0000 = 32 -> 'g'
    // (base64url table index 32 is 'g'), remaining zero sextets are 'A'.
    let mut first = [0u8; 64];
    first[0] = 0x80;
    let iri_first = ni_sha512_iri(&first);
    assert!(iri_first.starts_with("ni:///sha-512;gAAAA"));
    let payload_first = &iri_first["ni:///sha-512;".len()..];
    assert_eq!(payload_first.len(), 86);
    assert!(payload_first.starts_with('g'));

    // Structural law: no '=' padding anywhere, base64url alphabet only
    // (A-Z a-z 0-9 - _). A standard-alphabet or padded encoder flips this.
    let mut varied = [0u8; 64];
    for (i, b) in varied.iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(37).wrapping_add(11);
    }
    let payload = &ni_sha512_iri(&varied)["ni:///sha-512;".len()..];
    assert!(!payload.contains('='), "unpadded: no '=' in {payload}");
    assert!(
        payload
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'),
        "base64url alphabet only, got {payload}"
    );

    // Round-trip tie to the real digest path: the IRI in the canonical SBOM
    // self line is exactly ni_sha512_iri of a real sha512 output (covered by
    // the two-pass test) and the ni scheme prefix is stable.
    let d = component_digest("affidavit", "26.12.8");
    assert!(ni_sha512_iri(&d).starts_with("ni:///sha-512;"));
}
