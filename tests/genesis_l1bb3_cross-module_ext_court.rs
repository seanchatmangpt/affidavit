//! Genesis L1BB3 cross-module extension court (DoD -2, lane D2I-MOD45).
//!
//! NEW file — extends, never edits, `tests/genesis_l1bb3_sbom_cbom_court.rs`
//! and `tests/genesis_l1bb3_bitflip_ext_court.rs`. Legs not covered there:
//!
//! 1. IRI parity with `genesis_sbom`: every `ni:///sha-512;` IRI emitted
//!    inside the `genesis_l1bb3` SBOM/CBOM Turtle equals
//!    `genesis_sbom::ni_sha512_iri(sha512(name))` — 100 chars total, 86
//!    unpadded Base64url suffix, and the same package name never yields two
//!    IRIs (determinism) while distinct names always do (mutation leg).
//! 2. Wire-verifier equivalence between the `genesis_l1bb3` 128B GEN3 anchor
//!    (its `0xE502` `verify_conservation`) and `arena_header`'s
//!    `verify_wire_conservation` over the same 128-octet `repr(C)` image —
//!    byte-stride sweep, identical verdicts in both directions.
//! 3. `genesis_sbom::component_digest` mounts into the
//!    `genesis_l1bb3` `genesis_rdfc_sha512` field and the digest-bound
//!    record's byte image conserves; a 1-bit digest mutation flips the
//!    verdict through `verify_conservation` (mutation leg that flips).
//! 4. Banned-algorithm set law: the `genesis_l1bb3` CBOM gate bans exactly
//!    the BLAKE3/ML-DSA-65/SHA-384 subset of the `genesis_sbom`
//!    `BANNED_ALGORITHMS` six — no extra bans, none missing, and every
//!    banned name refuses `0xE832` while every lawful CNSA 2.0 name emits.
//!
//! Chicago discipline: real modules, no mocks, no sleeps, DCAT=false.

use affidavit::arena_header::verify_wire_conservation;
use affidavit::genesis_l1bb3::{
    emit_cbom_ttl, emit_sbom_ttl, GenesisAnchorRecord, GEN3_MAGIC, GENESIS_SPEC_V1_3,
    MOUNTED_SLOT_MASK_11,
};
use affidavit::genesis_sbom::{component_digest, ni_sha512_iri, BANNED_ALGORITHMS};
use sha2::{Digest, Sha512};

// ---------------------------------------------------------------------------
// Leg 1: IRI parity with genesis_sbom
// ---------------------------------------------------------------------------

/// Extract the `ni:///sha-512;...` IRIs from an emitted TTL document.
fn iris_in(ttl: &str) -> Vec<String> {
    ttl.lines()
        .filter(|l| l.contains("ni:///sha-512;"))
        .filter_map(|l| {
            let start = l.find('<')?;
            let end = l.find('>')?;
            Some(l[start + 1..end].to_string())
        })
        .collect()
}

#[test]
fn l1bb3_sbom_iris_equal_genesis_sbom_ni_iris() {
    let packages = ["graphlaw", "affidavit", "ash_a2a"];
    let ttl = emit_sbom_ttl(&packages, &[("graphlaw", "affidavit")]).expect("sbom");

    let iris = iris_in(&ttl);
    assert_eq!(iris.len(), packages.len(), "one IRI per package");

    for (name, iri) in packages.iter().zip(&iris) {
        let digest = Sha512::digest(name.as_bytes());
        let expected = ni_sha512_iri(&digest.into());
        assert_eq!(iri, &expected, "IRI mismatch for package {name}");
        assert!(iri.starts_with("ni:///sha-512;"), "{iri}");
        assert_eq!(
            iri.len(),
            "ni:///sha-512;".len() + 86,
            "86-char unpadded Base64url suffix required: {iri}"
        );
        // Unpadded: no '=' anywhere in the IRI.
        assert!(!iri.contains('='), "padded Base64url is unlawful: {iri}");
    }
}

#[test]
fn l1bb3_cbom_iris_equal_genesis_sbom_ni_iris() {
    let algs = ["SHA-512", "ML-DSA-87", "ML-KEM-1024"];
    let ttl = emit_cbom_ttl(&algs).expect("cbom");
    let iris = iris_in(&ttl);
    assert_eq!(iris.len(), algs.len());

    for (name, iri) in algs.iter().zip(&iris) {
        let expected = ni_sha512_iri(&Sha512::digest(name.as_bytes()).into());
        assert_eq!(iri, &expected, "IRI mismatch for algorithm {name}");
        assert_eq!(iri.len(), 100, "{iri}");
    }
}

/// Determinism + anti-collision mutation legs: the same package list emits
/// byte-identical TTL twice; distinct names yield distinct IRIs.
#[test]
fn l1bb3_emitters_deterministic_and_distinct() {
    let packages = ["a", "bb", "ccc"];
    let t1 = emit_sbom_ttl(&packages, &[]).expect("sbom");
    let t2 = emit_sbom_ttl(&packages, &[]).expect("sbom");
    assert_eq!(t1, t2, "SBOM emission must be deterministic");

    let iris = iris_in(&t1);
    assert_eq!(iris.len(), 3);
    for i in 0..iris.len() {
        for j in (i + 1)..iris.len() {
            assert_ne!(iris[i], iris[j], "IRI collision between {i} and {j}");
        }
    }
    // Each IRI is sha512(name)-bound: the longer names have different digests.
    for (name, iri) in packages.iter().zip(&iris) {
        let expected = ni_sha512_iri(&Sha512::digest(name.as_bytes()).into());
        assert_eq!(iri, &expected);
    }
}

// ---------------------------------------------------------------------------
// Leg 2: wire-verifier equivalence (genesis_l1bb3 GEN3 ↔ arena_header)
// ---------------------------------------------------------------------------

/// Safe byte view of a `repr(C)` 128B record (no padding: 4×u32 + [u8;48]
/// + [u8;64] = 128).
fn wire_bytes(r: &GenesisAnchorRecord) -> &[u8; 128] {
    assert_eq!(core::mem::size_of_val(r), 128);
    unsafe { &*(core::ptr::from_ref::<GenesisAnchorRecord>(r).cast::<[u8; 128]>()) }
}

#[test]
fn l1bb3_anchor_wire_layout_pins() {
    let digest = [0x42u8; 64];
    let r = GenesisAnchorRecord::new(0x0102_0304, digest);
    let b = wire_bytes(&r);
    assert_eq!(&b[0..4], &GEN3_MAGIC.to_le_bytes(), "magic at offset 0");
    assert_eq!(
        &b[4..8],
        &GENESIS_SPEC_V1_3.to_le_bytes(),
        "spec_version at offset 4"
    );
    assert_eq!(
        &b[8..12],
        &MOUNTED_SLOT_MASK_11.to_le_bytes(),
        "mounted_slot_mask at offset 8"
    );
    assert_eq!(&b[12..16], &0x0102_0304u32.to_le_bytes(), "epoch at 12");
    assert!(b[16..64].iter().all(|&x| x == 0), "reserved zero at 16..64");
    assert_eq!(&b[64..128], &digest[..], "digest at 64..128");
}

/// Positive control + full-sweep mutation: the pristine GEN3 record
/// conserves under BOTH verifiers; a 1-bit flip anywhere in the 128-octet
/// image is caught by `verify_wire_conservation` with the identical verdict
/// the GEN3 `verify_conservation` would reach for digest-region flips.
#[test]
fn l1bb3_gen3_wire_verdicts_match_arena_verifier() {
    let digest = [0x5Au8; 64];
    let r = GenesisAnchorRecord::new(11, digest);
    let a = *wire_bytes(&r);

    // Positive control: identical images pass both verifiers.
    assert!(r.verify_conservation(&digest).is_ok());
    assert!(verify_wire_conservation(&a, &a).is_ok());

    // Mutation sweep: every byte of the 128-octet image flips a bit and is
    // refused by the arena verifier; digest-region flips are additionally
    // refused by the GEN3 conservation check (same 0xE502 class).
    for byte in 0..128usize {
        let mut x = a;
        x[byte] ^= 0x08;
        assert!(
            verify_wire_conservation(&x, &a).is_err(),
            "arena verifier missed flip at byte {byte}"
        );
        if byte >= 64 {
            let mut mutated_digest = digest;
            mutated_digest[byte - 64] ^= 0x08;
            assert_eq!(
                r.verify_conservation(&mutated_digest),
                Err("0xE502"),
                "GEN3 conservation missed flip at digest byte {}",
                byte - 64
            );
        }
    }
}

/// Reverse direction: a flip in the *stored* digest region of the wire
/// image is caught by both verifiers without touching the observed digest.
#[test]
fn l1bb3_stored_digest_wire_flip_refused_by_both() {
    let digest = [0x33u8; 64];
    let r = GenesisAnchorRecord::new(2, digest);
    let a = *wire_bytes(&r);
    let mut x = a;
    x[100] ^= 0x80;
    assert!(verify_wire_conservation(&x, &a).is_err());
    // GEN3-side: same mutation expressed through the record field.
    let mut tampered = r;
    tampered.genesis_rdfc_sha512[100 - 64] ^= 0x80;
    assert_eq!(tampered.verify_conservation(&digest), Err("0xE502"));
}

// ---------------------------------------------------------------------------
// Leg 3: genesis_sbom digest mounts into the genesis_l1bb3 anchor
// ---------------------------------------------------------------------------

#[test]
fn genesis_sbom_component_digest_mounts_and_conserves() {
    let d = component_digest("affidavit", env!("CARGO_PKG_VERSION"));
    let r = GenesisAnchorRecord::new(7, d);
    assert_eq!(r.genesis_rdfc_sha512, d);
    let b = wire_bytes(&r);
    assert_eq!(&b[64..128], &d[..], "mounted digest at bytes 64..128");
    assert!(r.verify_conservation(&d).is_ok());
    assert!(verify_wire_conservation(b, b).is_ok());

    // Mutation leg: 1-bit flip of the mounted digest flips both verdicts.
    let mut d2 = d;
    d2[0] ^= 0x01;
    let r2 = GenesisAnchorRecord::new(7, d2);
    assert!(r2.verify_conservation(&d2).is_ok());
    assert_eq!(r.verify_conservation(&d2), Err("0xE502"));
    assert!(verify_wire_conservation(wire_bytes(&r2), wire_bytes(&r)).is_err());
}

/// Two distinct real components produce distinct mounted anchors (real
/// digest distinctness, not a fixture allowlist).
#[test]
fn distinct_components_distinct_anchors() {
    let a = component_digest("affidavit", env!("CARGO_PKG_VERSION"));
    let b = component_digest("affidavit-core", env!("CARGO_PKG_VERSION"));
    let c = component_digest("affidavit", "26.10.16");
    assert_ne!(a, b);
    assert_ne!(a, c);
    let ra = GenesisAnchorRecord::new(1, a);
    let rb = GenesisAnchorRecord::new(1, b);
    assert_ne!(ra, rb);
    assert_ne!(wire_bytes(&ra), wire_bytes(&rb));
}

// ---------------------------------------------------------------------------
// Leg 4: banned-algorithm set law (genesis_l1bb3 ⊂ genesis_sbom)
// ---------------------------------------------------------------------------

/// The genesis_l1bb3 CBOM gate bans exactly {BLAKE3, ML-DSA-65, SHA-384},
/// a strict subset of the genesis_sbom six — each banned name present in
/// the superset, none of the superset's extra names banned here.
#[test]
fn l1bb3_banned_set_is_strict_subset_of_genesis_sbom() {
    let l1bb3_banned = ["BLAKE3", "ML-DSA-65", "SHA-384"];
    for alg in l1bb3_banned {
        assert!(
            BANNED_ALGORITHMS.contains(&alg),
            "{alg} banned in genesis_l1bb3 must also be banned in genesis_sbom"
        );
        assert_eq!(emit_cbom_ttl(&[alg]), Err("0xE832"), "{alg}");
    }
    // None of genesis_sbom's extra bans are enforced by genesis_l1bb3 —
    // the local gate is deliberately narrower (mutation leg on scope).
    for alg in BANNED_ALGORITHMS {
        if !l1bb3_banned.contains(&alg) {
            let result = emit_cbom_ttl(&[alg]);
            assert!(
                result.is_ok(),
                "{alg} must NOT be banned by the narrower genesis_l1bb3 gate"
            );
        }
    }
    // Lawful CNSA 2.0 algorithms emit with real IRIs.
    let ttl = emit_cbom_ttl(&["SHA-512", "ML-DSA-87", "ML-KEM-1024"]).expect("cbom");
    assert_eq!(iris_in(&ttl).len(), 3);
    assert!(!ttl.contains("dcat:"), "DCAT must be false");
}

/// Every banned name, when mixed into an otherwise lawful list, still
/// refuses fail-closed (the gate inspects the whole list, not the head).
#[test]
fn l1bb3_cbom_refusal_not_head_only() {
    assert_eq!(
        emit_cbom_ttl(&["SHA-512", "BLAKE3", "ML-DSA-87"]),
        Err("0xE832")
    );
    assert_eq!(
        emit_cbom_ttl(&["ML-KEM-1024", "SHA-512", "SHA-384"]),
        Err("0xE832")
    );
    // Empty list emits a lawful header-only document.
    let ttl = emit_cbom_ttl(&[]).expect("empty cbom");
    assert!(ttl.contains("@prefix prov:"));
    assert_eq!(iris_in(&ttl).len(), 0);
}
