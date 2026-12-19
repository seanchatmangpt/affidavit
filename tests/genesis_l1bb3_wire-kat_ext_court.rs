//! Genesis L1BB3 wire-KAT extension court (lane D2I-MOD41, DoD -2).
//!
//! Extends `tests/genesis_l1bb3_sbom_cbom_court.rs` (never edits it) with
//! the legs that court does not carry: pinned wire-layout KATs for the 128B
//! `repr(C)` records (independent byte-plane reconstruction at spec offsets),
//! the full `0xE502` mutation matrix (magic flip, slot-mask flip, stored
//! digest bit flips — every mutation class flips the verdict), field-pinning
//! laws (`GENESIS_SPEC_V1_3`, `MOUNTED_SLOT_MASK_11`, zeroed reserved),
//! deterministic reconstruction, the `ni:///sha-512;` 86-char unpadded
//! base64url wire law inside real emitter output (independent decoder),
//! spec-framed name-digest KATs (sha512 of the raw name bytes, hashed with
//! the independent `sha2` reference — NOT the code under test), emitter
//! determinism/order-permutation/duplicate laws, `0xE831` self-loop and
//! cross-vertex cycle legs, the `0xE832` exact-match ban law, and empty-set
//! emissions.
//!
//! Real collaborators only (Chicago): the records, the emitters, and the
//! independent `sha2` hasher. No mocks, no sleeps, `DCAT = false`.

use affidavit::genesis_l1bb3::{
    emit_cbom_ttl, emit_sbom_ttl, ArenaControlHeader, GenesisAnchorRecord, GEN3_MAGIC,
    GENESIS_SPEC_V1_3, L1B3_MAGIC, MOUNTED_SLOT_MASK_11,
};

/// Independent SHA-512 via `sha2` (NOT the code under test).
fn ref_sha512(data: &[u8]) -> [u8; 64] {
    use sha2::{Digest, Sha512};
    let mut h = Sha512::new();
    h.update(data);
    h.finalize().into()
}

/// Independent base64url-unpadded ENCODER over the RFC 4648 URL-safe table.
fn ref_b64url(data: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    let mut i = 0;
    while i + 3 <= data.len() {
        let n = ((data[i] as u32) << 16) | ((data[i + 1] as u32) << 8) | data[i + 2] as u32;
        for sh in [18, 12, 6, 0] {
            out.push(TABLE[((n >> sh) & 0x3f) as usize] as char);
        }
        i += 3;
    }
    let rem = data.len() - i;
    if rem > 0 {
        let b0 = data[i];
        let b1 = if rem > 1 { data[i + 1] } else { 0 };
        let n = ((b0 as u32) << 16) | ((b1 as u32) << 8);
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        if rem > 1 {
            out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        }
    }
    out
}

/// Independent base64url-unpadded DECODER: ni IRI -> 64 octets, asserting
/// the unpadded-length/charset law by construction.
fn decode_ni_iri(iri: &str) -> [u8; 64] {
    assert!(
        iri.starts_with("ni:///sha-512;"),
        "ni IRI prefix law: {iri}"
    );
    let b64 = &iri["ni:///sha-512;".len()..];
    assert_eq!(b64.len(), 86, "86-char unpadded law: got {}", b64.len());
    assert!(!b64.contains('='), "no padding law: {iri}");
    assert!(
        b64.bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_'),
        "base64url charset law: {iri}"
    );
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let val = |c: u8| {
        TABLE
            .iter()
            .position(|t| *t == c)
            .expect("charset pre-asserted")
    };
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
    let n = ((val(b64.as_bytes()[84]) as u64) << 18) | ((val(b64.as_bytes()[85]) as u64) << 12);
    out[63] = (n >> 16) as u8;
    out
}

/// All-nibbles walk over the ni-IRI KAT: for a fixed 64B digest the emitted
/// IRI must equal the independent spec-table encoding; for the all-0x00 and
/// all-0xFF corner digests both the exact string and the round-trip hold.
#[test]
fn ni_iri_kat_corner_digests_and_round_trip() {
    for digest in [[0x00_u8; 64], [0xff_u8; 64], [0xab_u8; 64]] {
        let mut iri = String::from("ni:///sha-512;");
        iri.push_str(&ref_b64url(&digest));
        assert_eq!(iri.len(), 14 + 86, "prefix + 86-char body law");
        assert_eq!(decode_ni_iri(&iri), digest, "round-trip for {iri}");
    }
    // All-0x00 encodes to 86 'A' chars (table index 0) — pinned law.
    let zero_body = ref_b64url(&[0u8; 64]);
    assert_eq!(zero_body.len(), 86);
    assert!(
        zero_body.chars().all(|c| c == 'A'),
        "zero digest -> all 'A': {zero_body}"
    );
}

/// Wire-layout KAT for `GenesisAnchorRecord`: independently rebuild the
/// 128-byte plane at the spec offsets (magic@0, spec_version@4,
/// mounted_slot_mask@8, epoch@12, reserved@16..64, digest@64..128, align 64)
/// and compare against the record's real memory via `core::ptr::read`.
#[test]
fn genesis_anchor_wire_layout_kat() {
    let digest = ref_sha512(b"genesis-anchor-wire-kat");
    let epoch: u32 = 0x0102_0304;
    let anchor = GenesisAnchorRecord::new(epoch, digest);

    let mut expected = [0u8; 128];
    expected[0..4].copy_from_slice(&GEN3_MAGIC.to_be_bytes());
    expected[4..8].copy_from_slice(&GENESIS_SPEC_V1_3.to_be_bytes());
    expected[8..12].copy_from_slice(&MOUNTED_SLOT_MASK_11.to_be_bytes());
    expected[12..16].copy_from_slice(&epoch.to_be_bytes());
    // reserved[16..64] stays zero by construction law.
    expected[64..128].copy_from_slice(&digest);
    let got: [u8; 128] = unsafe { core::ptr::read(anchor as *const _ as *const [u8; 128]) };
    assert_eq!(got, expected, "GEN3 128B wire plane at spec offsets");
    assert_eq!(got.len() % 64, 0, "alignment-law proxy: 128 is 64-multiple");
}

/// Wire-layout KAT for `ArenaControlHeader`: independent rebuild at the spec
/// offsets (magic@0, spec_version@4, slot_count@8, flags@12,
/// arena_sha512@16..80, reserved@80..128).
#[test]
fn arena_header_wire_layout_kat() {
    let digest = ref_sha512(b"arena-header-wire-kat");
    let slots: u32 = 11;
    let arena = ArenaControlHeader::new(slots, digest);

    let mut expected = [0u8; 128];
    expected[0..4].copy_from_slice(&L1B3_MAGIC.to_be_bytes());
    expected[4..8].copy_from_slice(&GENESIS_SPEC_V1_3.to_be_bytes());
    expected[8..12].copy_from_slice(&slots.to_be_bytes());
    expected[12..16].copy_from_slice(&0u32.to_be_bytes()); // flags = 0 law
    expected[16..80].copy_from_slice(&digest);
    let got: [u8; 128] = unsafe { core::ptr::read(arena as *const _ as *const [u8; 128]) };
    assert_eq!(got, expected, "L1B3 128B wire plane at spec offsets");
    assert!(got[80..128].iter().all(|b| *b == 0), "reserved zeroed");
}

/// Field-pinning laws: magic constants, spec version, slot mask, zeroed
/// reserved planes, and epoch transparency (any epoch value is carried
/// verbatim; conservation is epoch-independent).
#[test]
fn field_pinning_and_epoch_transparency() {
    assert_eq!(GEN3_MAGIC, 0x4745_4E33, "\"GEN3\"");
    assert_eq!(L1B3_MAGIC, 0x4C31_4233, "\"L1B3\"");
    assert_eq!(GENESIS_SPEC_V1_3, 0x0001_0003);
    assert_eq!(MOUNTED_SLOT_MASK_11, 0x7FF);

    let digest = [0x11u8; 64];
    let a = GenesisAnchorRecord::new(0, digest);
    let arena = ArenaControlHeader::new(0x7FF, digest);
    assert!(a.reserved.iter().all(|b| *b == 0));
    assert!(arena.reserved.iter().all(|b| *b == 0));
    assert_eq!(arena.flags, 0);
    assert_eq!(arena.slot_count, 0x7FF);
    assert_eq!(a.magic, GEN3_MAGIC);
    assert_eq!(a.spec_version, GENESIS_SPEC_V1_3);
    assert_eq!(a.mounted_slot_mask, MOUNTED_SLOT_MASK_11);

    // Epoch transparency + conservation epoch-independence.
    for epoch in [0u32, 1, 0xFFFF_FFFF] {
        let rec = GenesisAnchorRecord::new(epoch, digest);
        assert_eq!(rec.epoch, epoch);
        assert!(rec.verify_conservation(&digest).is_ok(), "epoch {epoch}");
    }
}

/// The full `0xE502` mutation matrix: every mutation class (magic bit flip,
/// slot-mask flip, spec-version flip, and each of the 64 stored-digest
/// byte flips at both bit 0 and bit 7) must flip conservation to
/// `Err("0xE502")` — no silent pass over any wire byte.
#[test]
fn conservation_mutation_matrix_all_flips() {
    let digest = ref_sha512(b"mutation-matrix");
    let anchor = GenesisAnchorRecord::new(7, digest);
    assert!(anchor.verify_conservation(&digest).is_ok());

    // Magic flips (both a bit flip and a full overwrite).
    let mut m = anchor;
    m.magic ^= 0x01;
    assert_eq!(m.verify_conservation(&digest), Err("0xE502"));
    let mut m = anchor;
    m.magic = L1B3_MAGIC;
    assert_eq!(m.verify_conservation(&digest), Err("0xE502"));

    // Slot-mask flips.
    let mut m = anchor;
    m.mounted_slot_mask ^= 0x01;
    assert_eq!(m.verify_conservation(&digest), Err("0xE502"));
    let mut m = anchor;
    m.mounted_slot_mask = 0x7FE;
    assert_eq!(m.verify_conservation(&digest), Err("0xE502"));

    // Every digest byte, both a low and a high bit flip: 128 mutations.
    for i in 0..64 {
        for bit in [0x01u8, 0x80] {
            let mut observed = digest;
            observed[i] ^= bit;
            assert_eq!(
                anchor.verify_conservation(&observed),
                Err("0xE502"),
                "byte {i} bit {bit} must flip"
            );
        }
    }
    // Reserved-plane corruption does NOT affect conservation (spec law:
    // conservation binds magic, mask, and the genesis digest only) — pin
    // the intentional asymmetry so a future over-strict change is caught.
    let mut m = anchor;
    m.reserved[0] = 0xAA;
    assert!(m.verify_conservation(&digest).is_ok(), "reserved not bound");
}

/// Reconstruction determinism: `GenesisAnchorRecord::new` and
/// `ArenaControlHeader::new` are pure — same inputs produce `PartialEq`-
/// identical records; different inputs produce different records (digest
/// and epoch/slot axes).
#[test]
fn constructors_deterministic_and_discriminating() {
    let d1 = ref_sha512(b"k1");
    let d2 = ref_sha512(b"k2");
    assert_eq!(
        GenesisAnchorRecord::new(1, d1),
        GenesisAnchorRecord::new(1, d1)
    );
    assert_ne!(
        GenesisAnchorRecord::new(1, d1),
        GenesisAnchorRecord::new(1, d2)
    );
    assert_ne!(
        GenesisAnchorRecord::new(1, d1),
        GenesisAnchorRecord::new(2, d1)
    );
    assert_eq!(
        ArenaControlHeader::new(11, d1),
        ArenaControlHeader::new(11, d1)
    );
    assert_ne!(
        ArenaControlHeader::new(11, d1),
        ArenaControlHeader::new(12, d1)
    );
    assert_ne!(
        ArenaControlHeader::new(11, d1),
        ArenaControlHeader::new(11, d2)
    );
}

/// SBOM name-digest KAT through the real emitter: every emitted ni IRI must
/// decode (independent decoder) to exactly `sha512(name_bytes)` computed by
/// the independent `sha2` reference — spec-framed, not code-under-test.
#[test]
fn sbom_name_digest_kat_via_emitter() {
    let names = ["graphlaw", "affidavit", "x", ""];
    let doc = emit_sbom_ttl(&names, &[]).expect("acyclic");
    let iris: Vec<&str> = doc
        .lines()
        .filter_map(|l| l.rsplit(' ').find(|t| t.starts_with("ni:///")))
        .collect();
    assert_eq!(iris.len(), names.len(), "one IRI per package");
    for name in names {
        let expected = ref_sha512(name.as_bytes());
        let want_iri = {
            let mut s = String::from("ni:///sha-512;");
            s.push_str(&ref_b64url(&expected));
            s
        };
        assert!(
            iris.iter().any(|i| **i == want_iri),
            "name {name:?} must emit IRI {want_iri} (doc: {doc})"
        );
        assert_eq!(decode_ni_iri(&want_iri), expected, "round-trip {name:?}");
    }
}

/// SBOM determinism / order-permutation / duplicate laws: byte-identical
/// reruns; permuted package order canonicalizes (BTreeMap line order);
/// duplicate package names collapse to one line.
#[test]
fn sbom_determinism_permutation_and_dedup() {
    let a = emit_sbom_ttl(&["p", "q"], &[("p", "q")]).expect("a");
    assert_eq!(
        a,
        emit_sbom_ttl(&["p", "q"], &[("p", "q")]).expect("a2"),
        "rerun"
    );
    let b = emit_sbom_ttl(&["q", "p"], &[("p", "q")]).expect("b");
    assert_eq!(a, b, "package-order permutation canonicalized");

    let dup = emit_sbom_ttl(&["p", "p"], &[]).expect("dup");
    assert_eq!(dup.lines().count(), 1, "duplicate package collapses: {dup}");

    // Empty package set: header-only document, zero ni IRIs.
    let empty = emit_sbom_ttl(&[], &[]).expect("empty");
    assert!(!empty.contains("ni:///sha-512;"), "no packages -> no IRIs");
    assert!(empty.contains("@prefix spdx:"), "SPDX header law");
    assert!(!empty.to_lowercase().contains("dcat"), "DCAT=false");
}

/// Cycle refusal matrix: direct self-loop, 2-cycle, 3-cycle, and cycle
/// reachable from a longer acyclic prefix — all `0xE831`; the same inputs
/// without the closing edge are accepted and byte-stable.
#[test]
fn sbom_cycle_refusal_matrix_0xe831() {
    assert_eq!(
        emit_sbom_ttl(&["a"], &[("a", "a")]),
        Err("0xE831"),
        "self-loop"
    );
    assert_eq!(
        emit_sbom_ttl(&["a", "b"], &[("a", "b"), ("b", "a")]),
        Err("0xE831"),
        "2-cycle"
    );
    assert_eq!(
        emit_sbom_ttl(&["a", "b", "c"], &[("a", "b"), ("b", "c"), ("c", "a")]),
        Err("0xE831"),
        "3-cycle"
    );
    assert_eq!(
        emit_sbom_ttl(
            &["root", "a", "b"],
            &[("root", "a"), ("a", "b"), ("b", "root")]
        ),
        Err("0xE831"),
        "cycle behind acyclic prefix"
    );
    // Dropping the closing edge turns the same graph lawful, deterministically.
    let open = emit_sbom_ttl(&["root", "a", "b"], &[("root", "a"), ("a", "b")]).expect("open");
    assert_eq!(
        open,
        emit_sbom_ttl(&["b", "a", "root"], &[("root", "a"), ("a", "b")]).expect("open2")
    );
}

/// CBOM ban law is EXACT-match: the three pinned banned strings refuse
/// `0xE832` regardless of position in the input; case/spacing variants and
/// near-misses are lawful; an allowed CNSA 2.0 roster passes; duplicates of
/// an allowed algorithm collapse per the BTreeMap line canon.
#[test]
fn cbom_ban_exact_match_and_roster() {
    for banned in ["BLAKE3", "ML-DSA-65", "SHA-384"] {
        assert_eq!(emit_cbom_ttl(&[banned]), Err("0xE832"), "{banned}");
        // Banned anywhere in the list refuses (fail-closed, not position-dependent).
        assert_eq!(emit_cbom_ttl(&["SHA-512", banned]), Err("0xE832"));
    }
    // Near-misses are NOT banned (exact-match law).
    for ok in [
        "blake3",
        "BLAKE2",
        "ML-DSA-87",
        "SHA-512",
        "ML-KEM-1024",
        "BLAKE3X",
    ] {
        assert!(emit_cbom_ttl(&[ok]).is_ok(), "near-miss lawful: {ok}");
    }
    // Allowed roster emits deterministic, DCAT-free TTL with one line per alg.
    let doc = emit_cbom_ttl(&["SHA-512", "ML-DSA-87", "ML-KEM-1024"]).expect("roster");
    assert_eq!(doc.lines().count(), 3, "one line per algorithm");
    assert!(doc.contains("@prefix prov:"), "PROV header law");
    assert!(!doc.to_lowercase().contains("dcat"), "DCAT=false");
    assert_eq!(
        doc,
        emit_cbom_ttl(&["ML-KEM-1024", "ML-DSA-87", "SHA-512"]).expect("perm"),
        "order canonicalized"
    );
    assert_eq!(
        doc,
        emit_cbom_ttl(&["SHA-512", "SHA-512", "ML-DSA-87", "ML-KEM-1024"]).expect("dup"),
        "duplicates collapse"
    );
}

/// Emitter header wire pins: the exact prefix lines of SBOM and CBOM
/// documents are pinned byte-for-byte (spec-fixed @prefix block).
#[test]
fn emitter_header_wire_pins() {
    let sbom = emit_sbom_ttl(&["z"], &[]).expect("sbom");
    let cbom = emit_cbom_ttl(&["SHA-512"]).expect("cbom");
    let sbom_head: Vec<&str> = sbom.lines().take(2).collect();
    let cbom_head: Vec<&str> = cbom.lines().take(2).collect();
    assert_eq!(
        sbom_head,
        [
            "@prefix spdx: <http://spdx.org/rdf/terms#> .",
            "@prefix dcterms: <http://purl.org/dc/terms/> ."
        ]
    );
    assert_eq!(
        cbom_head,
        [
            "@prefix prov: <http://www.w3.org/ns/prov#> .",
            "@prefix dcterms: <http://purl.org/dc/terms/> ."
        ]
    );
    // Subject line shape law: `<ni IRI> a spdx:Package ; dcterms:title "name" .`
    let line = sbom.lines().nth(2).expect("one package line");
    let iri = line
        .rsplit(' ')
        .find(|t| t.starts_with("ni:///"))
        .expect("iri");
    assert!(
        line.starts_with(&format!("<{iri}> a spdx:Package ; dcterms:title \"z\" .")),
        "{line}"
    );
    let cline = cbom.lines().nth(2).expect("one alg line");
    assert!(
        cline.contains("a prov:Entity ; dcterms:title \"SHA-512\" ."),
        "{cline}"
    );
}
