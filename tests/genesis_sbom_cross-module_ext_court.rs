//! Genesis SBOM cross-module extension court (DoD -2, lane D2I-MOD35).
//!
//! NEW file — extends, never edits, the existing courts over
//! `src/genesis_sbom.rs` (`tests/genesis_bom_court.rs` refusal legs,
//! `tests/genesis_mount_court.rs` two-pass self-digest legs,
//! `tests/genesis_anchor_cross-module_ext_court.rs` digest-binding leg).
//! Legs NOT covered there:
//!
//! 1. `ni_sha512_iri` encoding law against offline KAT vectors: exact
//!    100-char IRI, `ni:///sha-512;` prefix, 86-char unpadded Base64url,
//!    Base64url alphabet only (no `+`, `/`, `=` padding characters), plus
//!    a byte-exact known-answer test and the all-`0xFF` boundary digest.
//! 2. Domain separation of the two digest families, cross-checked against
//!    the real `affidavit_core::digest::sha512` primitive by reconstructing
//!    the documented preimage (`u64be(len) || domain || u64be(len) || part
//!    ...`) independently in this court and asserting digest equality.
//! 3. Emission structural law over the real emitters: exact line ordering
//!    (sorted by serialized line), exact subject/predicate/object field
//!    shapes, byte-identical determinism regardless of input order, and
//!    DCAT=false over the whole document.
//! 4. Cross-module mount: a `component_digest` output mounts as
//!    `genesis_rdfc_sha512` into a real `GenesisAnchorRecord` and a 1-bit
//!    flip of the same digest is refused `0xE502` by the anchor's
//!    bit-conservation verifier (digest → anchor binding flips).
//! 5. `BomError` typed-refusal law: stable codes `0xE831`/`0xE820` are
//!    distinct, `Display` carries the code, and the checked emitters are
//!    exact identity over the unchecked emitters on clean inputs.
//! 6. Banned-set boundary law: every one of the six `BANNED_ALGORITHMS`
//!    entries refuses `0xE820`; near-miss names (`blake3`, `BLAKE3-x`,
//!    `SHA-256`) are admitted — each near-miss is a mutation leg that
//!    would pass a case-insensitive or prefix-matching gate.
//!
//! Chicago discipline: real modules, real digest primitive, no mocks, no
//! sleeps, DCAT=false, `ni:///sha-512;` 86-char unpadded Base64url.

use affidavit::genesis_anchor::{
    verify_bit_conservation, AnchorError, GenesisAnchorRecord, FLAG_DCAT_FALSE, FLAG_H2_SEALED,
    FLAG_TBOX_PINNED, GENESIS_ANCHOR_LEN,
};
use affidavit::genesis_sbom::{
    algorithm_digest, component_digest, emit_affidavit_cbom, emit_affidavit_sbom, emit_cbom_ttl,
    emit_sbom_ttl, emit_sbom_ttl_checked, ni_sha512_iri, BomError, CbomAlgorithm, SbomComponent,
    SbomDependency, BANNED_ALGORITHMS,
};
use affidavit_core::digest::sha512;

const IRI_PREFIX: &str = "ni:///sha-512;";

/// Leg 1a: KAT vectors computed offline (RFC 4648 §4 base64url, unpadded).
#[test]
fn ni_iri_kat_vectors_are_byte_exact() {
    // bytes 0x00..=0x3F
    let kat0 = ni_sha512_iri(&core::array::from_fn(|i| i as u8));
    assert_eq!(kat0, "ni:///sha-512;AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gISIjJCUmJygpKissLS4vMDEyMzQ1Njc4OTo7PD0-Pw");
    // all-0xFF boundary digest (exercises the 2-char final group: 0xFF<<16
    // -> table[63] twice: "____...___w").
    let kat_ff = ni_sha512_iri(&[0xFF; 64]);
    let all_underscore = &"_".repeat(85);
    assert_eq!(kat_ff, format!("{IRI_PREFIX}{all_underscore}w"));
    // SHA-512 of the KAT label, digest computed here by the real primitive
    // and encoded twice — determinism of the encoder itself.
    let d = sha512(b"affidavit-cross-module-kat");
    let enc_a = ni_sha512_iri(&d);
    let enc_b = ni_sha512_iri(&d);
    assert_eq!(enc_a, enc_b);
    assert_eq!(enc_a, "ni:///sha-512;vRWiiFF32dUf5FXvDgqUKidPFurGF7ajE8hSSgWY1oy061PZZCWyvQ_PA2L-qOT51kpEOho-me27P_jr0KqcEQ");
}

/// Leg 1b: shape law of every emitted IRI.
#[test]
fn ni_iri_shape_law() {
    let iri = ni_sha512_iri(&[0x5A; 64]);
    assert_eq!(iri.len(), IRI_PREFIX.len() + 86);
    assert!(iri.starts_with(IRI_PREFIX));
    let b64 = &iri[IRI_PREFIX.len()..];
    assert!(!b64.contains('+'), "no standard-base64 plus");
    assert!(!b64.contains('/'), "no standard-base64 slash");
    assert!(!b64.contains('='), "unpadded: no '=' padding");
    assert!(b64
        .bytes()
        .all(|c| { c.is_ascii_alphanumeric() || c == b'-' || c == b'_' }));
}

/// Leg 2: domain separation, cross-checked against the raw primitive by
/// reconstructing the documented preimage independently.
#[test]
fn digest_families_are_domain_separated_and_match_raw_primitive() {
    let names: [(&str, &str); 3] = [
        ("affidavit", "26.10.17"),
        ("affidavit-core", "26.10.17"),
        ("z", ""),
    ];
    for (name, version) in names {
        // component family
        let mut pre = Vec::new();
        pre.extend_from_slice(&28u64.to_be_bytes()); // len("affidavit/genesis-sbom/component/v1")
        pre.extend_from_slice(b"affidavit/genesis-sbom/component/v1");
        pre.extend_from_slice(&(name.len() as u64).to_be_bytes());
        pre.extend_from_slice(name.as_bytes());
        pre.extend_from_slice(&(version.len() as u64).to_be_bytes());
        pre.extend_from_slice(version.as_bytes());
        assert_eq!(
            component_digest(name, version),
            sha512(&pre),
            "component {name}"
        );

        // algorithm family, different domain string (same length prefixes
        // -> domain separation must come from the domain bytes alone)
        let mut pre_alg = Vec::new();
        pre_alg.extend_from_slice(&30u64.to_be_bytes());
        pre_alg.extend_from_slice(b"affidavit/genesis-cbom/algorithm/v1");
        pre_alg.extend_from_slice(&(name.len() as u64).to_be_bytes());
        pre_alg.extend_from_slice(name.as_bytes());
        pre_alg.extend_from_slice(&(version.len() as u64).to_be_bytes());
        pre_alg.extend_from_slice(version.as_bytes());
        assert_eq!(algorithm_digest(name, version), sha512(&pre_alg));
    }
    // cross-family separation: identical (name, version) must digest
    // differently across the two domains.
    assert_ne!(
        component_digest("ML-DSA-87", "FIPS-204"),
        algorithm_digest("ML-DSA-87", "FIPS-204")
    );
    // within-family sensitivity (mutation legs: any length-prefix or name
    // change must flip the digest)
    assert_ne!(component_digest("a", "1"), component_digest("ab", "1"));
    assert_ne!(component_digest("a", "1"), component_digest("a", "2"));
    assert_ne!(component_digest("a", "1"), algorithm_digest("a", "1"));
}

/// Leg 3: emission structural law — exact ordering, exact shapes,
/// determinism, DCAT=false.
#[test]
fn emission_structure_sorted_deterministic_dcat_false() {
    let comps = [
        SbomComponent {
            name: "zeta",
            version: "2",
        },
        SbomComponent {
            name: "alpha",
            version: "1",
        },
        SbomComponent {
            name: "mid",
            version: "3",
        },
    ];
    let sbom = emit_sbom_ttl(&comps);
    let sbom_reordered = emit_sbom_ttl(&comps.iter().rev().cloned().collect::<Vec<_>>());
    assert_eq!(
        sbom, sbom_reordered,
        "input order must not change output bytes"
    );

    let lines: Vec<&str> = sbom.lines().collect();
    // 3 component lines + 1 self line.
    assert_eq!(lines.len(), 4);
    let body = &lines[..3];
    let mut sorted = body.to_vec();
    sorted.sort_unstable();
    assert_eq!(
        body,
        sorted.as_slice(),
        "body lines must be canonically sorted"
    );

    let mut expected = Vec::new();
    for (name, version) in [("alpha", "1"), ("mid", "3"), ("zeta", "2")] {
        expected.push(format!(
            "<urn:oid:2.999.0.component.{name}> <http://www.w3.org/ns/prov#hadMember> {} .",
            ni_sha512_iri(&component_digest(name, version))
        ));
    }
    expected.sort_unstable();
    for (got, want) in body.iter().zip(expected.iter()) {
        assert_eq!(got, want, "exact line shape");
    }

    // self line mounts the two-pass digest of the body bytes.
    let mut body_bytes = String::new();
    for l in body {
        body_bytes.push_str(l);
        body_bytes.push('\n');
    }
    let want_self = format!(
        "<urn:oid:2.999.0.genesis.self> <http://www.w3.org/ns/prov#hadMember> {} .",
        ni_sha512_iri(&sha512(body_bytes.as_bytes()))
    );
    assert_eq!(lines[3], want_self);

    // CBOM mirrors the same law over the algorithm namespace.
    let cbom = emit_cbom_ttl(&[
        CbomAlgorithm {
            name: "ML-KEM-1024",
            version: "FIPS-203",
        },
        CbomAlgorithm {
            name: "ML-DSA-87",
            version: "FIPS-204",
        },
    ]);
    let clines: Vec<&str> = cbom.lines().collect();
    assert_eq!(clines.len(), 3);
    assert!(clines[0] < clines[1]);
    assert!(clines
        .iter()
        .all(|l| l.starts_with("<urn:oid:2.999.0.algorithm.")));
    assert!(!cbom.contains("dcat:"));
    assert!(!sbom.contains("dcat:"));
}

/// Leg 4: cross-module mount — a component digest mounts into a real
/// GEN3 anchor record; a 1-bit flip is refused `0xE502`.
#[test]
fn component_digest_mounts_into_genesis_anchor_conservation() {
    let d = component_digest("affidavit", "26.10.17");
    let rec = GenesisAnchorRecord::new(
        7,
        0xABCD_1234,
        FLAG_DCAT_FALSE | FLAG_H2_SEALED | FLAG_TBOX_PINNED,
        [0x33; 32],
        d,
    );
    let wire = rec.to_le_bytes();
    assert_eq!(wire.len(), GENESIS_ANCHOR_LEN);
    // self-conservation on the mounted digest
    assert!(verify_bit_conservation(&wire, &rec.to_le_bytes()).is_ok());

    let mut flipped = d;
    flipped[0] ^= 0x80; // single-bit flip in the mounted digest
    let rec2 = GenesisAnchorRecord::new(
        7,
        0xABCD_1234,
        FLAG_DCAT_FALSE | FLAG_H2_SEALED | FLAG_TBOX_PINNED,
        [0x33; 32],
        flipped,
    );
    let wire2 = rec2.to_le_bytes();
    assert_ne!(wire, wire2, "flip must change the wire image");
    let err = verify_bit_conservation(&wire, &wire2).unwrap_err();
    assert_eq!(err, AnchorError::ConservationMismatch);
    assert_eq!(err.code(), "0xE502");
}

/// Leg 5: typed refusal law of the checked emitters.
#[test]
fn bom_error_typed_refusal_law() {
    assert_ne!(
        BomError::DependencyCycle.code(),
        BomError::BannedAlgorithm.code()
    );
    assert_eq!(BomError::DependencyCycle.code(), "0xE831");
    assert_eq!(BomError::BannedAlgorithm.code(), "0xE820");
    assert!(BomError::DependencyCycle.to_string().contains("0xE831"));
    assert!(BomError::BannedAlgorithm.to_string().contains("0xE820"));

    // checked == unchecked identity on clean inputs (refusal is additive).
    let comps = [
        SbomComponent {
            name: "a",
            version: "1",
        },
        SbomComponent {
            name: "b",
            version: "2",
        },
    ];
    let deps = [SbomDependency { from: "a", to: "b" }];
    let checked = emit_sbom_ttl_checked(&comps, &deps).unwrap();
    assert_eq!(checked, emit_sbom_ttl(&comps));

    // cycle refusal with no emission possible (typed Err, not a string).
    let cyc = [SbomDependency { from: "b", to: "a" }];
    assert_eq!(
        emit_sbom_ttl_checked(&comps, &cyc).unwrap_err(),
        BomError::DependencyCycle
    );
}

/// Leg 6: banned-set boundary law over the real gate.
#[test]
fn banned_algorithm_gate_boundary_law() {
    // every ban-set entry refuses 0xE820 through the checked emitter
    for banned in BANNED_ALGORITHMS {
        let algos = [CbomAlgorithm {
            name: banned,
            version: "x",
        }];
        let err = affidavit::genesis_sbom::emit_cbom_ttl_checked(&algos).unwrap_err();
        assert_eq!(err, BomError::BannedAlgorithm, "{banned}");
        assert_eq!(err.code(), "0xE820", "{banned}");
    }
    // the ban set is exactly the six documented entries (mutation leg: a
    // gate that drops any entry lets this test catch it only via the
    // per-entry loop above; here we pin the set itself).
    assert_eq!(
        BANNED_ALGORITHMS,
        [
            "BLAKE3",
            "MD5",
            "SHA-1",
            "SHA-384",
            "ML-DSA-65",
            "ML-KEM-768"
        ]
    );
    // near-miss names are admitted (case and prefix sensitivity legs)
    for near in [
        "blake3",
        "BLAKE3-x",
        "sha-1",
        "SHA-256",
        "ML-DSA-87",
        "MD5 ",
    ] {
        let algos = [CbomAlgorithm {
            name: near,
            version: "x",
        }];
        assert!(
            affidavit::genesis_sbom::emit_cbom_ttl_checked(&algos).is_ok(),
            "near-miss `{near}` must be admitted by the exact-match gate"
        );
    }
    // standing crate CBOM passes its own gate (positive control).
    assert!(affidavit::genesis_sbom::emit_cbom_ttl_checked(&[
        CbomAlgorithm {
            name: "ML-DSA-87",
            version: "FIPS-204"
        },
        CbomAlgorithm {
            name: "ML-KEM-1024",
            version: "FIPS-203"
        },
        CbomAlgorithm {
            name: "LMS",
            version: "SP-800-208"
        },
    ])
    .is_ok());
    // the crate's canonical emitters are non-empty and DCAT=false.
    assert!(!emit_affidavit_sbom().is_empty());
    assert!(!emit_affidavit_cbom().is_empty());
    assert!(!emit_affidavit_sbom().contains("dcat:"));
    assert!(!emit_affidavit_cbom().contains("dcat:"));
}
