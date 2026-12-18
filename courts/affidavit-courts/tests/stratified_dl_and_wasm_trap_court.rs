//! Phase 4 Court: Pure-Rust Stratified Datalog (Strata 0–3) evaluator mirroring
//! `rules/affidavit_v26_12_18_ifr.dl`, red-witness flips for every rule, real
//! `affidavit-git` attestation over the live repository, and binary WASM section
//! audit with **real decoded `unreachable` (opcode `0x00`) trap counting** via
//! `wasm-objdump -d` (fail-closed if missing; never raw `0x00` byte counts) over
//! `affidavit_gatekeeper_verify_witness.wasm`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use affidavit_ffi_wasm::{
    check_wasm_limits, LEGACY_GATEKEEPER_WASM_MAX_TRAPS, WASM_MAX_BYTES, WASM_MAX_TRAPS,
};
use affidavit_git::{attest_repo, hex128};
use affidavit_ring0::RefusalCode;
use std::collections::BTreeSet;
use std::path::Path;
use std::process::Command;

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

fn is_decoded_unreachable_line(line: &str) -> bool {
    let Some((lhs, rhs)) = line.split_once('|') else {
        return false;
    };
    let Some((_, bytes_col)) = lhs.split_once(':') else {
        return false;
    };
    bytes_col.trim() == "00" && rhs.trim() == "unreachable"
}

/// Decode `wasm_path` with `wasm-objdump -d` and return the exact count of decoded
/// `unreachable` (opcode `0x00`) instructions. Fails loud if `wasm-objdump` is missing
/// or exits non-zero — never falls back to raw `0x00` byte counting.
fn count_decoded_unreachable_ops(wasm_path: &Path) -> usize {
    let output = Command::new("wasm-objdump")
        .args(["-d"])
        .arg(wasm_path)
        .output()
        .unwrap_or_else(|e| {
            panic!(
                "REFUSED:WASM_OBJDUMP_MISSING (install wabt; decoded unreachable check required): {e}"
            )
        });
    assert!(
        output.status.success(),
        "REFUSED:WASM_OBJDUMP_FAILED status={} path={} stderr={}",
        output.status,
        wasm_path.display(),
        String::from_utf8_lossy(&output.stderr)
    );
    let disasm = std::str::from_utf8(&output.stdout).expect("wasm-objdump output must be UTF-8");
    disasm.lines().filter(|line| is_decoded_unreachable_line(line)).count()
}

#[test]
fn decoded_unreachable_matcher_rejects_raw_zero_operands() {
    assert!(is_decoded_unreachable_line(
        " 000be1: 00                         |             unreachable"
    ));
    assert!(is_decoded_unreachable_line(" 0097ff: 00                         | unreachable"));
    assert!(!is_decoded_unreachable_line(" 000100: 41 00                      | i32.const 0"));
    assert!(!is_decoded_unreachable_line(" 000102: 20 00                      | local.get 0"));
    assert!(!is_decoded_unreachable_line(" 000104: 0b                         | end"));
}

#[test]
fn gatekeeper_wasm_binary_header_section_and_decoded_trap_audit() {
    let root = Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."));
    let wasm_path =
        root.join("affidavit-gatekeeper-wasm/dist/affidavit_gatekeeper_verify_witness.wasm");
    let bytes = std::fs::read(&wasm_path).unwrap();
    assert_eq!(&bytes[0..8], b"\0asm\x01\0\0\0", "valid WASM v1 header");
    assert!(
        bytes.len() <= WASM_MAX_BYTES,
        "gatekeeper wasm {} > {WASM_MAX_BYTES}",
        bytes.len()
    );
    let mut pos = 8usize;
    let mut code_section_bytes = 0usize;
    let mut section_count = 0usize;
    while pos < bytes.len() {
        let id = bytes[pos];
        pos += 1;
        let size = read_uleb128(&bytes, &mut pos);
        let end = pos.checked_add(size).expect("section size overflow");
        assert!(end <= bytes.len(), "section truncated");
        if id == 10 {
            code_section_bytes = size;
        }
        section_count += 1;
        pos = end;
    }
    assert!(code_section_bytes > 0, "WASM must contain a code section");

    let decoded_traps = count_decoded_unreachable_ops(&wasm_path);
    assert!(decoded_traps > 0, "decoded unreachable count must be measured, not stubbed to 0");
    // Legacy gatekeeper binary is held against its grandfathered regression ceiling (107),
    // while honestly FAILING the strict Phase 0 policy ceiling (<= 64) for affidavit-ffi-wasm.
    assert!(
        decoded_traps <= LEGACY_GATEKEEPER_WASM_MAX_TRAPS,
        "REFUSED:GATEKEEPER_WASM_TRAP_REGRESSION decoded={decoded_traps} legacy_ceiling={LEGACY_GATEKEEPER_WASM_MAX_TRAPS}"
    );
    if decoded_traps > WASM_MAX_TRAPS {
        assert_eq!(
            check_wasm_limits(bytes.len(), decoded_traps),
            Err(RefusalCode::E507SizeOrTrapLimit),
            "strict <= {WASM_MAX_TRAPS} policy gate must honestly refuse {decoded_traps} decoded traps"
        );
    } else {
        assert!(check_wasm_limits(bytes.len(), decoded_traps).is_ok());
    }
    eprintln!(
        "GK_WASM_AUDIT: total_bytes={} sections={} code_bytes={} decoded_unreachable_traps={} policy_max_traps={} legacy_ceiling={} meets_policy_max_traps={}",
        bytes.len(),
        section_count,
        code_section_bytes,
        decoded_traps,
        WASM_MAX_TRAPS,
        LEGACY_GATEKEEPER_WASM_MAX_TRAPS,
        decoded_traps <= WASM_MAX_TRAPS
    );
}
