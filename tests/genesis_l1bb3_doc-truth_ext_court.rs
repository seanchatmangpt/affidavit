//! Doc-truth extension court for `src/genesis_l1bb3.rs` (lane D2I-MOD46).
//!
//! Every doc comment is a hypothesis; each leg below converts one documented
//! claim into a measured receipt. Mutation legs flip if the documented
//! constant, wire literal, ni-URI shape, TTL emission shape, or refusal code
//! drifts from the doc text. Complements (never edits)
//! `tests/genesis_l1bb3_sbom_cbom_court.rs` (geometry + one flip leg) and
//! `tests/genesis_l1bb3_bitflip_ext_court.rs` (exhaustive flip surface).
//! Real collaborators, no mocks, no sleeps.

use affidavit::genesis_l1bb3::{
    emit_cbom_ttl, emit_sbom_ttl, ArenaControlHeader, GenesisAnchorRecord, GEN3_MAGIC,
    GENESIS_SPEC_V1_3, L1B3_MAGIC, MOUNTED_SLOT_MASK_11,
};

/// Doc claim (`GEN3_MAGIC`/`L1B3_MAGIC` comments): the magics are the ASCII
/// spellings `GEN3` and `L1B3`, not arbitrary constants.
#[test]
fn doc_truth_magic_words_are_ascii_gen3_l1b3() {
    let b = GEN3_MAGIC.to_be_bytes();
    assert_eq!(&b, b"GEN3");
    let b = L1B3_MAGIC.to_be_bytes();
    assert_eq!(&b, b"L1B3");
    // And they are distinct (a shared magic would alias the two headers).
    assert_ne!(GEN3_MAGIC, L1B3_MAGIC);
}

/// Doc claim (`GENESIS_SPEC_V1_3` constant): spec version is v1.3, i.e.
/// major 1 in the high half, minor 3 in the low half.
#[test]
fn doc_truth_spec_version_encodes_v1_3() {
    assert_eq!(GENESIS_SPEC_V1_3, 0x0001_0003);
    assert_eq!(GENESIS_SPEC_V1_3 >> 16, 1);
    assert_eq!(GENESIS_SPEC_V1_3 & 0xFFFF, 3);
}

/// Doc claim (both `new` constructors): the fixed fields are pinned by the
/// constructor regardless of caller inputs — magic, spec version, mask for
/// the anchor, and flags=0 with zeroed reserved bytes for both records.
#[test]
fn doc_truth_constructors_pin_fixed_fields() {
    let anchor = GenesisAnchorRecord::new(0xE7C4_A5E5, [0x9Du8; 64]);
    assert_eq!(anchor.magic, GEN3_MAGIC);
    assert_eq!(anchor.spec_version, GENESIS_SPEC_V1_3);
    assert_eq!(anchor.mounted_slot_mask, MOUNTED_SLOT_MASK_11);
    assert_eq!(anchor.mounted_slot_mask, 0x7FF);
    assert_eq!(anchor.epoch, 0xE7C4_A5E5, "epoch round-trips through new");
    assert_eq!(anchor.genesis_rdfc_sha512, [0x9Du8; 64]);
    assert!(anchor.reserved.iter().all(|&b| b == 0));

    let arena = ArenaControlHeader::new(7, [0x31u8; 64]);
    assert_eq!(arena.magic, L1B3_MAGIC);
    assert_eq!(arena.spec_version, GENESIS_SPEC_V1_3);
    assert_eq!(arena.slot_count, 7, "slot_count round-trips through new");
    assert_eq!(arena.flags, 0);
    assert_eq!(arena.arena_sha512, [0x31u8; 64]);
    assert!(arena.reserved.iter().all(|&b| b == 0));
}

/// Doc claim (`sha512_ni` + task brief): content addresses are `ni:///sha-512;`
/// URIs whose suffix is exactly 86 chars of UNPADDED Base64url over the 64-byte
/// SHA-512 digest — 64 bytes round up to ceil(64*8/6) = 86 characters, no `=`.
#[test]
fn doc_truth_ni_uris_are_86_char_unpadded_base64url() {
    for subject in ["graphlaw", "affidavit", "SHA-512", "x"] {
        let sbom = emit_sbom_ttl(&[subject], &[]).expect("sbom emits for acyclic input");
        let line = sbom
            .lines()
            .find(|l| l.contains("spdx:Package"))
            .expect("one spdx:Package subject line");
        let iri = line
            .split('<')
            .nth(1)
            .and_then(|r| r.split('>'))
            .next()
            .expect("IRI delimited by angle brackets");
        let b64 = iri.strip_prefix("ni:///sha-512;").expect("ni scheme");
        assert_eq!(b64.len(), 86, "unpadded base64url length for {subject}");
        assert!(
            !b64.contains('='),
            "padded base64 leaked into ni URI for {subject}"
        );
        assert!(
            b64.bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_'),
            "non-Base64url character in ni URI for {subject}"
        );
    }
}

/// Doc claim (module doc + emitter doc): both emitters are `DCAT = false` —
/// the emitted Turtle carries no `dcat:` vocabulary, and is deterministic
/// (same inputs, byte-identical output, repeated calls).
#[test]
fn doc_truth_emitters_are_dcat_false_and_deterministic() {
    let pkgs = ["affidavit", "graphlaw", "sjira"];
    let deps = [("affidavit", "graphlaw"), ("sjira", "graphlaw")];
    let a = emit_sbom_ttl(&pkgs, &deps).expect("sbom");
    let b = emit_sbom_ttl(&pkgs, &deps).expect("sbom");
    assert_eq!(a, b, "SBOM.ttl not deterministic");
    assert!(!a.contains("dcat:"), "dcat vocabulary leaked into SBOM.ttl");

    let algs = ["SHA-512", "ML-DSA-87", "ML-KEM-1024"];
    let c = emit_cbom_ttl(&algs).expect("cbom");
    let d = emit_cbom_ttl(&algs).expect("cbom");
    assert_eq!(c, d, "CBOM.ttl not deterministic");
    assert!(!c.contains("dcat:"), "dcat vocabulary leaked into CBOM.ttl");
}

/// Doc claim (`emit_sbom_ttl` doc + emit loop): every package appears as one
/// `spdx:Package` subject whose `dcterms:title` echoes the input name
/// verbatim, one line per package, in input order.
#[test]
fn doc_truth_sbom_echoes_every_package_as_spdx_package_with_title() {
    let pkgs = ["alpha", "beta", "gamma"];
    let ttl = emit_sbom_ttl(&pkgs, &[]).expect("acyclic");
    let subject_lines: Vec<&str> = ttl
        .lines()
        .filter(|l| l.contains("a spdx:Package"))
        .collect();
    assert_eq!(
        subject_lines.len(),
        pkgs.len(),
        "one subject line per package"
    );
    for (line, name) in subject_lines.iter().zip(pkgs.iter()) {
        assert!(
            line.contains(&format!("dcterms:title \"{name}\"")),
            "title echo missing for {name} in line: {line}"
        );
    }
}

/// Doc claim (`emit_sbom_ttl` doc): the dependency cycle refusal is
/// `0xE831`, raised on any cycle in the dependency graph — including cycles
/// the packages reach transitively, not only direct self-loops.
#[test]
fn doc_truth_sbom_refuses_cycles_transitively_with_0xe831() {
    // Direct 2-cycle.
    assert_eq!(
        emit_sbom_ttl(&["a", "b"], &[("a", "b"), ("b", "a")]),
        Err("0xE831")
    );
    // Self-loop.
    assert_eq!(emit_sbom_ttl(&["solo"], &[("solo", "solo")]), Err("0xE831"));
    // Transitive 3-cycle a -> b -> c -> a.
    assert_eq!(
        emit_sbom_ttl(&["a", "b", "c"], &[("a", "b"), ("b", "c"), ("c", "a")]),
        Err("0xE831")
    );
    // Polarity: the same graph with the back edge removed emits cleanly.
    let ttl = emit_sbom_ttl(&["a", "b", "c"], &[("a", "b"), ("b", "c")]).expect("dag emits");
    assert_eq!(ttl.matches("a spdx:Package").count(), 3);
}

/// Doc claim (`emit_cbom_ttl` doc): the banned-algorithm set is exactly
/// `BLAKE3`, `ML-DSA-65`, `SHA-384` — each refuses `0xE832`; the CNSA 2.0
/// lawful set (SHA-512, ML-DSA-87, ML-KEM-1024, AES-256-GMAC, LMS) emits.
#[test]
fn doc_truth_cbom_banned_set_is_exactly_documented() {
    for banned in ["BLAKE3", "ML-DSA-65", "SHA-384"] {
        assert_eq!(
            emit_cbom_ttl(&[banned]),
            Err("0xE832"),
            "banned algorithm {banned} was not refused"
        );
    }
    // Not refused: substrings/suffixes that are not exact members.
    assert!(emit_cbom_ttl(&["BLAKE3-256"]).is_ok());
    assert!(emit_cbom_ttl(&["SHA-384X"]).is_ok());
    assert!(
        emit_cbom_ttl(&["ml-dsa-65"]).is_ok(),
        "matching is exact, not case-folded"
    );
    // Lawful CNSA 2.0 set emits with one prov:Entity per algorithm.
    let lawful = ["SHA-512", "ML-DSA-87", "ML-KEM-1024", "AES-256-GMAC", "LMS"];
    let ttl = emit_cbom_ttl(&lawful).expect("lawful set emits");
    assert_eq!(ttl.matches("a prov:Entity").count(), lawful.len());
}

/// Doc claim (`verify_conservation` doc): the refusal is the literal code
/// string `0xE502` — the error value IS that string, exactly, on every
/// refusal arm (magic, mask, digest equality).
#[test]
fn doc_truth_conservation_error_is_literal_0xe502_on_every_arm() {
    let digest = [0x5Eu8; 64];
    let anchor = GenesisAnchorRecord::new(2, digest);
    assert!(anchor.verify_conservation(&digest).is_ok());

    // Arm 1: stored digest mismatch.
    let mut bad_digest = digest;
    bad_digest[17] ^= 0x40;
    assert_eq!(anchor.verify_conservation(&bad_digest), Err("0xE502"));

    // Arm 2: magic drift.
    let mut bad_magic = anchor;
    bad_magic.magic = GEN3_MAGIC.wrapping_add(1);
    assert_eq!(bad_magic.verify_conservation(&digest), Err("0xE502"));

    // Arm 3: slot-mask drift.
    let mut bad_mask = anchor;
    bad_mask.mounted_slot_mask = 0x7FE;
    assert_eq!(bad_mask.verify_conservation(&digest), Err("0xE502"));

    // Equality is exact-string: no paraphrase, no prefix.
    let err: &'static str = anchor.verify_conservation(&bad_digest).unwrap_err();
    assert_eq!(err, "0xE502");
}

/// Doc claim (record semantics): records are value types — `Copy`/`Eq` — so
/// two constructions from identical inputs compare equal and project
/// identical field state; determinism of `new` is the doc's reproduction law.
#[test]
fn doc_truth_records_are_value_deterministic() {
    let a = GenesisAnchorRecord::new(11, [0x7Fu8; 64]);
    let b = GenesisAnchorRecord::new(11, [0x7Fu8; 64]);
    assert_eq!(a, b);
    let x = ArenaControlHeader::new(11, [0x7Fu8; 64]);
    let y = ArenaControlHeader::new(11, [0x7Fu8; 64]);
    assert_eq!(x, y);
    // Distinct epochs / slot counts are the only delta between records.
    let mut c = a;
    c.epoch += 1;
    assert_ne!(a, c);
    let mut z = x;
    z.slot_count += 1;
    assert_ne!(x, z);
}
