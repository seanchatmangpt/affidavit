//! Phase 4 Court: Pure-Rust Stratified Datalog (Strata 0–3) evaluator mirroring
//! `rules/affidavit_v26_12_18_ifr.dl`, red-witness flips for every rule, real
//! `affidavit-git` attestation over the live repository, and binary WASM section
//! audit (raw `0x00` byte count, NOT decoded `unreachable` opcode count) over
//! `affidavit_gatekeeper_verify_witness.wasm`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use affidavit_git::{attest_repo, hex128};
use std::collections::BTreeSet;
use std::path::Path;

#[derive(Default)]
struct DlFacts {
    deps: Vec<(&'static str, &'static str)>,
    retired: BTreeSet<&'static str>,
    active: BTreeSet<&'static str>,
    fenced_out: BTreeSet<&'static str>,
    in_ring0_or_prod_wasm: BTreeSet<&'static str>,
    revoked_keys: BTreeSet<&'static str>,
    sign_calls: Vec<(&'static str, &'static str)>,
    consumer_crypto_deps: Vec<(&'static str, &'static str)>,
}

fn eval_stratified_dl(f: &DlFacts) -> (bool, BTreeSet<(&'static str, &'static str)>) {
    // Stratum 1: least-fixed-point transitive reachability
    let mut reach: BTreeSet<(&'static str, &'static str)> = f.deps.iter().copied().collect();
    loop {
        let mut added = Vec::new();
        for &(a, b) in &reach {
            for &(x, y) in &reach {
                if b == x && !reach.contains(&(a, y)) {
                    added.push((a, y));
                }
            }
        }
        if added.is_empty() {
            break;
        }
        for edge in added {
            reach.insert(edge);
        }
    }

    // Stratum 2: refusal derivations
    let mut refusals: BTreeSet<(&'static str, &'static str)> = BTreeSet::new();
    // Ring 0 must NEVER depend on (reach) the external courts crate
    if reach.contains(&("affidavit-ring0", "affidavit-courts")) {
        refusals.insert(("0xEB0E", "ring0_courts_cycle"));
    }
    for &x in &f.retired {
        if f.active.contains(x) {
            refusals.insert(("0xEB0D", x));
        }
    }
    for &x in &f.fenced_out {
        if f.in_ring0_or_prod_wasm.contains(x) {
            refusals.insert(("0xEB0E", x));
        }
    }
    for &(key, req) in &f.sign_calls {
        if f.revoked_keys.contains(key) {
            refusals.insert(("0xEB04", req));
        }
    }
    for &(consumer, _dep) in &f.consumer_crypto_deps {
        refusals.insert(("0xEB09", consumer));
    }

    // Stratum 3: negation over Stratum 2
    let admitted = refusals.is_empty();
    (admitted, refusals)
}

fn baseline_phase0_facts() -> DlFacts {
    let mut f = DlFacts::default();
    f.deps.push(("affidavit-courts", "affidavit-ring0"));
    f.deps.push(("affidavit-wire", "affidavit-ring0"));
    f.deps.push(("affidavit-crypto-core", "affidavit-ring0"));
    f.retired.insert("ctdd_ledger");
    f.retired.insert("cq");
    f.retired.insert("approver_wire_reference.py");
    f.active.insert("affi");
    f.active.insert("affi-v26-12-18");
    f.fenced_out.insert("frozen-duckdb");
    f.fenced_out.insert("loupe-dom-sink");
    f.fenced_out.insert("fmam-n09");
    f.in_ring0_or_prod_wasm.insert("affidavit-ring0");
    f.in_ring0_or_prod_wasm.insert("affidavit-wire");
    f.revoked_keys.insert("key-revoked-01");
    f.sign_calls.push(("key-active-02", "req-100"));
    f
}

#[test]
fn stratified_dl_phase0_admitted_and_all_red_witnesses_flip() {
    let clean = baseline_phase0_facts();
    let (ok, refs) = eval_stratified_dl(&clean);
    assert!(ok, "baseline must be admitted: {refs:?}");

    // Cycle mutation -> 0xEB0E
    let mut cyc = baseline_phase0_facts();
    cyc.deps.push(("affidavit-ring0", "affidavit-courts"));
    let (ok, refs) = eval_stratified_dl(&cyc);
    assert!(!ok && refs.contains(&("0xEB0E", "ring0_courts_cycle")));

    // Retired legacy active -> 0xEB0D
    let mut leg = baseline_phase0_facts();
    leg.active.insert("ctdd_ledger");
    let (ok, refs) = eval_stratified_dl(&leg);
    assert!(!ok && refs.contains(&("0xEB0D", "ctdd_ledger")));

    // Fenced-out crate in Ring 0 -> 0xEB0E
    let mut fnc = baseline_phase0_facts();
    fnc.in_ring0_or_prod_wasm.insert("frozen-duckdb");
    let (ok, refs) = eval_stratified_dl(&fnc);
    assert!(!ok && refs.contains(&("0xEB0E", "frozen-duckdb")));

    // Revoked key signing -> 0xEB04
    let mut rev = baseline_phase0_facts();
    rev.sign_calls.push(("key-revoked-01", "req-bad"));
    let (ok, refs) = eval_stratified_dl(&rev);
    assert!(!ok && refs.contains(&("0xEB04", "req-bad")));

    // Consumer direct crypto dep -> 0xEB09
    let mut cdep = baseline_phase0_facts();
    cdep.consumer_crypto_deps.push(("planlaw", "fips204"));
    let (ok, refs) = eval_stratified_dl(&cdep);
    assert!(!ok && refs.contains(&("0xEB09", "planlaw")));
}

#[test]
fn affidavit_git_attests_live_repo_deterministically() {
    let root = Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."));
    let a1 = attest_repo(root).unwrap();
    let a2 = attest_repo(root).unwrap();
    assert_eq!(a1.merkle_root, a2.merkle_root);
    assert_eq!(a1.commit_oid.len(), 40);
    assert!(a1.file_count > 50);
    eprintln!(
        "LIVE_GIT_ATTEST: branch={} commit={} files={} merkle_sha512={}",
        a1.branch,
        &a1.commit_oid[..12],
        a1.file_count,
        &hex128(&a1.merkle_root)[..32]
    );
}

fn read_uleb128(data: &[u8], pos: &mut usize) -> usize {
    let mut result = 0usize;
    let mut shift = 0u32;
    loop {
        assert!(*pos < data.len(), "truncated ULEB128");
        assert!(shift < 64, "ULEB128 overflow");
        let byte = data[*pos];
        *pos += 1;
        result |= usize::from(byte & 0x7F) << shift;
        if (byte & 0x80) == 0 {
            break;
        }
        shift += 7;
    }
    result
}

#[test]
fn gatekeeper_wasm_binary_header_and_section_audit() {
    let root = Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."));
    let bytes = std::fs::read(
        root.join("affidavit-gatekeeper-wasm/dist/affidavit_gatekeeper_verify_witness.wasm"),
    )
    .unwrap();
    assert_eq!(&bytes[0..8], b"\0asm\x01\0\0\0", "valid WASM v1 header");
    let mut pos = 8usize;
    let mut code_section_bytes = 0usize;
    let mut section_count = 0usize;
    let mut zero_bytes_in_code = 0usize;
    while pos < bytes.len() {
        let id = bytes[pos];
        pos += 1;
        let size = read_uleb128(&bytes, &mut pos);
        let end = pos.checked_add(size).expect("section size overflow");
        assert!(end <= bytes.len(), "section truncated");
        if id == 10 {
            code_section_bytes = size;
            zero_bytes_in_code = bytes[pos..end].iter().filter(|&&b| b == 0x00).count();
        }
        section_count += 1;
        pos = end;
    }
    assert!(code_section_bytes > 0, "WASM must contain a code section");
    eprintln!(
        "GK_WASM_AUDIT: total_bytes={} sections={} code_bytes={} zero_bytes_in_code={}",
        bytes.len(),
        section_count,
        code_section_bytes,
        zero_bytes_in_code
    );
}
