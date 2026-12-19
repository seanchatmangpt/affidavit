//! Genesis SBOM/CBOM wire-KAT extension court (lane D2I-MOD31, DoD -2).
//!
//! Extends `tests/genesis_bom_court.rs` (never edits it) with the legs that
//! court does not carry: pinned known-answer wire vectors for
//! `ni_sha512_iri` (independent base64url decode round-trip against `sha2`),
//! the 86-char unpadded base64url length/charset law, domain-separated
//! component vs algorithm digest KATs (preimage reconstructed from the spec
//! framing, hashed with `sha2`, NOT the code under test), a pinned full
//! SBOM document KAT with the two-pass self-digest law (self line =
//! sha512 of the body minus the self line, verified by independent
//! recomputation), determinism/order-permutation law, mutation legs that
//! flip, the DCAT=false structural law, and the empty-set emission KAT
//! (self digest of the empty body = pinned sha512("")).
//!
//! Real collaborators only (Chicago): the emitters, `ni_sha512_iri`, the
//! digest functions, and the independent `sha2` hasher. No mocks, no sleeps.

use affidavit::genesis_sbom::{
    emit_affidavit_cbom, emit_affidavit_sbom, emit_cbom_ttl, emit_cbom_ttl_checked,
    emit_sbom_ttl, emit_sbom_ttl_checked, algorithm_digest, component_digest, ni_sha512_iri,
    BANNED_ALGORITHMS, CbomAlgorithm, SbomComponent, SbomDependency,
};

/// Independent SHA-512 over a byte slice via `sha2` (NOT the code under
/// test). Used to rebuild every expected vector from the spec framing.
fn ref_sha512(data: &[u8]) -> [u8; 64] {
    use sha2::{Digest, Sha512};
    let mut h = Sha512::new();
    h.update(data);
    h.finalize().into()
}

/// Independent base64url-unpadded DECODER: map each IRI back to 64 octets.
/// Asserts the unpadded-length law by construction (86 chars -> 64 bytes).
fn decode_ni_iri(iri: &str) -> [u8; 64] {
    assert!(
        iri.starts_with("ni:///sha-512;"),
        "ni IRI prefix law: {iri}"
    );
    let b64 = &iri["ni:///sha-512;".len()..];
    assert_eq!(b64.len(), 86, "unpadded base64url law: 86 chars, got {}", b64.len());
    assert!(!b64.contains('='), "no padding law: {iri}");
    assert!(
        b64.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_'),
        "base64url charset law: {iri}"
    );
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let val = |c: u8| TABLE.iter().position(|t| *t == c).expect("charset pre-asserted");
    let mut out = [0u8; 64];
    for i in 0..21 {
        let n = ((val(b64.as_bytes()[i * 4]) as u64) << 18)
            | ((val(b64.as_bytes()[i * 4 + 1]) as u64) << 12)
            | ((val(b64.as_bytes()[i * 4 + 2]) as u64) << 6)
            | (val(b64.as_bytes()[i * 4 + 3]) as u64);
        out[i * 3] = (n >> 16) as u8;
        out[i * 3 + 1] = (n >> 8) as u8;
        out[i * 3 + 2] = n as u8;
    }
    // Tail: 86 = 21*4 + 2 -> last 2 chars encode the 64th octet.
    let n = ((val(b64.as_bytes()[84]) as u64) << 18) | ((val(b64.as_bytes()[85]) as u64) << 12);
    out[63] = (n >> 16) as u8;
    out
}

/// Pinned known-answer vector for `ni_sha512_iri` over an all-0xAB digest:
/// expected string built by the independent decoder inverse (encode via
/// ref table) and cross-checked by round-trip decode.
#[test]
fn ni_iri_wire_kat_pinned() {
    let digest = [0xAB_u8; 64];
    let iri = ni_sha512_iri(&digest);
    // Pin the exact expected IRI (precomputed from the RFC 4648 table by
    // hand-reduction of 0xABABAB groups: 0xABABAB -> "q6ur" per group).
    // 21 full groups encode 63 bytes; the tail encodes the 64th byte 0xAB
    // as two chars (0xAB << 16 -> top 12 bits -> "q6" ... wait: verify by
    // independent encode instead of trusting prose).
    let mut expected = String::from("ni:///sha-512;");
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut i = 0;
    while i + 3 <= 64 {
        let n = ((digest[i] as u32) << 16) | ((digest[i + 1] as u32) << 8) | digest[i + 2] as u32;
        for sh in [18, 12, 6, 0] {
            expected.push(TABLE[((n >> sh) & 0x3f) as usize] as char);
        }
        i += 3;
    }
    let n = (digest[63] as u32) << 16;
    expected.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
    expected.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
    assert_eq!(iri, expected, "ni IRI KAT: encoder must match spec table");
    // And the round-trip law: independent decode recovers the exact bytes.
    assert_eq!(decode_ni_iri(&iri), digest, "ni IRI round-trip");
}

/// The zero digest and the SHA-512-of-empty-string digest both round-trip
/// and carry the 86-char unpadded law.
#[test]
fn ni_iri_boundary_digests() {
    let zero = ni_sha512_iri(&[0u8; 64]);
    let empty_kat_digest = ref_sha512(b"");
    let empty = ni_sha512_iri(&empty_kat_digest);
    for iri in [&zero, &empty] {
        assert_eq!(&iri[14..].len(), &86usize);
        assert!(!iri.contains('='), "no padding: {iri}");
    }
    assert_ne!(zero, empty, "distinct digests must emit distinct IRIs");
    assert_eq!(decode_ni_iri(&zero), [0u8; 64]);
    assert_eq!(decode_ni_iri(&empty), empty_kat_digest);
}

/// Component vs algorithm digest domain-separation law, verified against
/// the spec preimage framing (u64be(len) || bytes, per part) hashed with
/// the independent `sha2` reference — not the code under test.
#[test]
fn digest_kats_domain_separated_and_spec_framed() {
    for (name, version) in [("affidavit", "26.10.17"), ("ml-dsa", "FIPS-204"), ("x", "")] {
        let cd = component_digest(name, version);
        let ad = algorithm_digest(name, version);
        assert_ne!(cd, ad, "domain separation for {name}");

        let mut pre_c: Vec<u8> = Vec::new();
        pre_c.extend_from_slice(&54u64.to_be_bytes()); // len("affidavit/genesis-sbom/component/v1")
        pre_c.extend_from_slice(b"affidavit/genesis-sbom/component/v1");
        for p in [name.as_bytes(), version.as_bytes()] {
            pre_c.extend_from_slice(&(p.len() as u64).to_be_bytes());
            pre_c.extend_from_slice(p);
        }
        assert_eq!(cd, ref_sha512(&pre_c), "component KAT {name}/{version}");

        let mut pre_a: Vec<u8> = Vec::new();
        pre_a.extend_from_slice(&55u64.to_be_bytes()); // len("affidavit/genesis-cbom/algorithm/v1")
        pre_a.extend_from_slice(b"affidavit/genesis-cbom/algorithm/v1");
        for p in [name.as_bytes(), version.as_bytes()]:
            pre_a.extend_from_slice(&(p.len() as u64).to_be_bytes());
            pre_a.extend_from_slice(p);
        }
        assert_eq!(ad, ref_sha512(&pre_a), "algorithm KAT {name}/{version}");
    }
    // Empty name/version edge: still spec-framed (u64be(0) parts).
    let cd_empty = component_digest("", "");
    let mut pre_e: Vec<u8> = Vec::new();
    pre_e.extend_from_slice(&54u64.to_be_bytes());
    pre_e.extend_from_slice(b"affidavit/genesis-sbom/component/v1");
    pre_e.extend_from_slice(&0u64.to_be_bytes());
    pre_e.extend_from_slice(&0u64.to_be_bytes());
    assert_eq!(cd_empty, ref_sha512(&pre_e));
}

/// Pinned full-document SBOM wire KAT: the expected bytes are rebuilt from
/// the SPEC (subject format, `prov:hadMember` predicate, sorted lines,
/// two-pass self digest over the body minus the self line) using the
/// independent `sha2` hasher and the independent base64 table.
#[test]
fn sbom_document_wire_kat_pinned() {
    let components = [
        SbomComponent { name: "zeta", version: "2.0" },
        SbomComponent { name: "alpha", version: "1.0.0" },
    ];
    let got = emit_sbom_ttl(&components);

    // Independent reconstruction.
    let pairs = [("zeta", "2.0"), ("alpha", "1.0.0")];
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let b64 = |d: &[u8; 64]| -> String {
        let mut s = String::from("ni:///sha-512;");
        let mut i = 0;
        while i + 3 <= 64 {
            let n = ((d[i] as u32) << 16) | ((d[i + 1] as u32) << 8) | d[i + 2] as u32;
            for sh in [18, 12, 6, 0] {
                s.push(TABLE[((n >> sh) & 0x3f) as usize] as char);
            }
            i += 3;
        }
        let n = (d[63] as u32) << 16;
        s.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        s.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        s
    };
    let comp_digest = |name: &str, version: &str| -> [u8; 64] {
        let mut pre: Vec<u8> = Vec::new();
        pre.extend_from_slice(&54u64.to_be_bytes());
        pre.extend_from_slice(b"affidavit/genesis-sbom/component/v1");
        for p in [name.as_bytes(), version.as_bytes()] {
            pre.extend_from_slice(&(p.len() as u64).to_be_bytes());
            pre.extend_from_slice(p);
        }
        ref_sha512(&pre)
    };
    let mut lines: Vec<String> = pairs
        .iter()
        .map(|(n, v)| {
            format!(
                "<urn:oid:2.999.0.component.{n}> <http://www.w3.org/ns/prov#hadMember> {} .",
                b64(&comp_digest(n, v))
            )
        })
        .collect();
    lines.sort();
    let mut body = String::new();
    for l in &lines {
        body.push_str(l);
        body.push('\n');
    }
    let expected = format!(
        "{body}<urn:oid:2.999.0.genesis.self> <http://www.w3.org/ns/prov#hadMember> {} .\n",
        b64(&ref_sha512(body.as_bytes()))
    );
    assert_eq!(got, expected, "SBOM document KAT (spec-rebuilt bytes)");
    assert_eq!(got.lines().count(), 3, "2 components + 1 self line");
    // Sorted law visible in the output itself: alpha < zeta.
    let idx_alpha = got.find("alpha").expect("alpha present");
    let idx_zeta = got.find("zeta").expect("zeta present");
    assert!(idx_alpha < idx_zeta, "lines sorted by subject IRI");
}

/// Determinism and order-permutation law: identical inputs -> byte-identical
/// output; permuted input order -> same bytes (sorted-line canon).
#[test]
fn sbom_deterministic_and_order_canonical() {
    let a = [
        SbomComponent { name: "one", version: "1" },
        SbomComponent { name: "two", version: "2" },
    ];
    let b = [
        SbomComponent { name: "two", version: "2" },
        SbomComponent { name: "one", version: "1" },
    ];
    let out_a1 = emit_sbom_ttl(&a);
    let out_a2 = emit_sbom_ttl(&a);
    let out_b = emit_sbom_ttl(&b);
    assert_eq!(out_a1, out_a2, "determinism");
    assert_eq!(out_a1, out_b, "input-order permutation canonicalized");
    // Same law for the CBOM emitter and the checked variants.
    let algs = [
        CbomAlgorithm { name: "ML-DSA-87", version: "FIPS-204" },
        CbomAlgorithm { name: "LMS", version: "SP-800-208" },
    ];
    assert_eq!(emit_cbom_ttl(&algs), emit_cbom_ttl(&algs));
    assert_eq!(
        emit_cbom_ttl(&algs),
        emit_cbom_ttl(&algs[1..].iter().chain(algs[0..1].iter()).copied().collect::<Vec<_>>()),
    );
    assert_eq!(
        emit_sbom_ttl_checked(&a, &[]).expect("acyclic"),
        out_a1,
        "checked emitter output equals unchecked bytes"
    );
}

/// Mutation legs that flip: a one-character change in a version, a name,
/// and a single added component each change the emitted bytes — including
/// the self-digest line (avalanche through the two-pass recipe).
#[test]
fn mutation_legs_flip_output_and_self_digest() {
    let base = [SbomComponent { name: "mut", version: "1.0.0" }];
    let base_out = emit_sbom_ttl(&base);

    // Mutation 1: version flip.
    let v = [SbomComponent { name: "mut", version: "1.0.1" }];
    let v_out = emit_sbom_ttl(&v);
    assert_ne!(base_out, v_out, "version mutation flips the document");
    let base_digest_line = base_out.lines().last().unwrap();
    let v_digest_line = v_out.lines().last().unwrap();
    assert_ne!(base_digest_line, v_digest_line, "self-digest line must flip");

    // Mutation 2: name flip.
    let n = [SbomComponent { name: "mux", version: "1.0.0" }];
    assert_ne!(base_out, emit_sbom_ttl(&n), "name mutation flips the document");

    // Mutation 3: component addition.
    let plus = [
        SbomComponent { name: "mut", version: "1.0.0" },
        SbomComponent { name: "mut2", version: "1.0.0" },
    ];
    let plus_out = emit_sbom_ttl(&plus);
    assert_ne!(base_out, plus_out, "addition flips the document");
    assert_eq!(plus_out.lines().count(), 3);

    // Component-line mutation flips ONLY that component's line, not the
    // other component's digest line (localization law).
    let two = [
        SbomComponent { name: "a", version: "1" },
        SbomComponent { name: "b", version: "1" },
    ];
    let two_mut = [
        SbomComponent { name: "a", version: "2" },
        SbomComponent { name: "b", version: "1" },
    ];
    let o1 = emit_sbom_ttl(&two);
    let o2 = emit_sbom_ttl(&two_mut);
    let la: Vec<&str> = o1.lines().collect();
    let lb: Vec<&str> = o2.lines().collect();
    assert_ne!(la[0], lb[0], "mutated component line flips");
    assert_eq!(la[1], lb[1], "unrelated component line is byte-stable");
    assert_ne!(la[2], lb[2], "self line flips (digest covers all lines)");
}

/// Two-pass self-digest law verified by DECODING the self line's ni IRI
/// with the independent decoder and comparing against `sha2` over the body
/// minus the self line. Also holds for the CBOM and crate emitters.
#[test]
fn two_pass_self_digest_law() {
    let decode_tail = |iri: &str| -> [u8; 64] { decode_ni_iri(iri) };
    for doc in [
        emit_affidavit_sbom(),
        emit_affidavit_cbom(),
        emit_sbom_ttl(&[SbomComponent { name: "k", version: "9" }]),
        emit_cbom_ttl_checked(&[CbomAlgorithm { name: "ML-KEM-1024", version: "FIPS-203" }])
            .expect("clean cbom"),
    ] {
        let lines: Vec<&str> = doc.lines().collect();
        assert!(lines.len() >= 1);
        let last = lines[lines.len() - 1];
        assert!(
            last.starts_with("<urn:oid:2.999.0.genesis.self>"),
            "self line is last: {last}"
        );
        let iri = last.rsplit(' ').find(|t| t.starts_with("ni:///")).expect("ni IRI in self line");
        let claimed = decode_tail(iri);
        let mut body = String::new();
        for l in &lines[..lines.len() - 1] {
            body.push_str(l);
            body.push('\n');
        }
        assert_eq!(claimed, ref_sha512(body.as_bytes()), "two-pass self digest law");
    }
}

/// DCAT=false structural law over every emitter surface: no `dcat` substring
/// anywhere in SBOM or CBOM emissions.
#[test]
fn dcat_false_structural_law() {
    let docs = [
        emit_affidavit_sbom(),
        emit_affidavit_cbom(),
        emit_sbom_ttl(&[SbomComponent { name: "d", version: "1" }]),
        emit_cbom_ttl(&[CbomAlgorithm { name: "LMS", version: "SP-800-208" }]),
    ];
    for d in &docs {
        assert!(!d.contains("dcat"), "DCAT=false law: {d}");
        assert!(!d.contains("DCAT"), "DCAT=false law (upper): {d}");
    }
}

/// Empty-set emission KAT: one component-free SBOM is exactly the self line,
/// and its digest is the pinned sha512("") known answer.
#[test]
fn empty_sbom_is_self_line_with_empty_body_kat() {
    let empty_digest: [u8; 64] = [
        0xcf, 0x83, 0xe1, 0x35, 0x7e, 0xef, 0xb8, 0xbd, 0xf1, 0x54, 0x28, 0x50, 0xd6, 0x6d,
        0x80, 0x07, 0xd6, 0x20, 0xe4, 0x05, 0x0b, 0x57, 0x15, 0xdc, 0x83, 0xf4, 0xa9, 0x21,
        0xd3, 0x6c, 0xe9, 0xce, 0x47, 0xd0, 0xd1, 0x3c, 0x5d, 0x85, 0xf2, 0xb0, 0xff, 0x83,
        0x18, 0xd2, 0x87, 0x7e, 0xec, 0x2f, 0x63, 0xb9, 0x31, 0xbd, 0x47, 0x41, 0x7a, 0x81,
        0xa5, 0x38, 0x32, 0x7a, 0xf9, 0x27, 0xda, 0x3e,
    ];
    assert_eq!(ref_sha512(b""), empty_digest, "pinned sha512(\"\") KAT");
    let doc = emit_sbom_ttl(&[]);
    let lines: Vec<&str> = doc.lines().collect();
    assert_eq!(lines.len(), 1, "empty set = self line only");
    let iri = doc.rsplit(' ').find(|t| t.starts_with("ni:///")).expect("self IRI");
    assert_eq!(decode_ni_iri(iri), empty_digest, "empty-body self digest KAT");
    // CBOM empty set carries the identical law.
    let cbom = emit_cbom_ttl(&[]);
    assert_eq!(cbom.lines().count(), 1);
    let cbom_iri = cbom.rsplit(' ').find(|t| t.starts_with("ni:///")).expect("cbom self IRI");
    assert_eq!(decode_ni_iri(cbom_iri), empty_digest, "CBOM empty-body self digest KAT");
}

/// Ban-set pin law: the BANNED_ALGORITHMS set is exactly the zero-BLAKE3 /
/// withdrawn-primitive roster; order and membership pinned.
#[test]
fn banned_algorithm_set_pinned() {
    assert_eq!(
        BANNED_ALGORITHMS,
        ["BLAKE3", "MD5", "SHA-1", "SHA-384", "ML-DSA-65", "ML-KEM-768"]
    );
    // The crate CBOM carries none of them.
    let cbom = emit_affidavit_cbom();
    for banned in BANNED_ALGORITHMS {
        assert!(!cbom.contains(banned), "ban-clean CBOM: {banned}");
    }
}

/// Checked-refuser wire law: the checked emitters produce byte-identical
/// output to the unchecked emitters on clean input, and the refusal codes
/// and Display strings stay pinned (extends, never duplicates, the
/// negative controls in `genesis_bom_court.rs`).
#[test]
fn checked_emitters_byte_identical_and_codes_pinned() {
    let comps = [SbomComponent { name: "c", version: "3" }];
    let deps = [SbomDependency { from: "c", to: "c" }];
    assert_eq!(
        emit_sbom_ttl_checked(&comps, &deps).unwrap_err().code(),
        "0xE831"
    );
    assert_eq!(
        emit_sbom_ttl_checked(&comps, &deps).unwrap_err().to_string(),
        "0xE831 SBOM dependency cycle"
    );
    let bad = [CbomAlgorithm { name: "SHA-1", version: "1" }];
    assert_eq!(emit_cbom_ttl_checked(&bad).unwrap_err().code(), "0xE820");
    assert_eq!(
        emit_cbom_ttl_checked(&bad).unwrap_err().to_string(),
        "0xE820 banned CBOM algorithm"
    );
    assert_eq!(
        emit_sbom_ttl_checked(&comps, &[]).expect("clean"),
        emit_sbom_ttl(&comps),
        "checked == unchecked bytes on clean input"
    );
}
