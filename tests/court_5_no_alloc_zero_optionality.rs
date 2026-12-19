//! Court 5: no-alloc paths + zero-optionality manifest law.
//!
//! (a) A counting `#[global_allocator]` (per-thread arming, so parallel tests do not interfere)
//! asserts zero heap allocations on the genuinely alloc-free paths: `CtrtV2::decode` (accept and
//! structural refusal), SHA-512 Merkle `verify_inclusion` (accept and refusal), and LMS verify
//! on malformed input. Every counted path is warmed once before counting so one-time lazy
//! initialisation is not billed. `CtrtV2::verify` runs AES-GCM and allocates inside the
//! dependency; that is MEASURED, asserted to be independent of whether the tag is good, and
//! reported, never claimed free. AoQ1 v4 `decode` allocates by design (it builds a `Vec`
//! payload and AAD); its count is asserted nonzero so the counter provably is not inert.
//!
//! (b) Static manifest and source law, scanned over the workspace root and its members only
//! (`vendor/`, `stubs/` and sibling repositories such as `../wasm4pm-contracts` are out of
//! scope). Criterion exception: `cc` is banned from the normal/build dependency closure but is
//! permitted when reachable only from `[dev-dependencies]` (a build-script C compiler that
//! never ships in a library or wasm artifact); every other banned package is banned from
//! `Cargo.lock` outright.

// A `#[global_allocator]` is an `unsafe impl`; this is the one test file that needs it. The
// workspace lint level for `unsafe_code` must be `deny` (not `forbid`) for this allow to apply.
#![allow(unsafe_code)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use affidavit_core::aoq1_v4::{self, Aoq1Header, LoupControl};
use affidavit_core::ctrt_v2::CtrtV2;
use affidavit_core::digest::{
    bind_leaf_count, merkle_leaf, merkle_node, merkle_root, verify_inclusion,
};
use affidavit_core::gmac::derive_epoch_key;
use affidavit_core::lms_sp800_208::lms_verify;

struct Counting;

thread_local! {
    static ARMED: Cell<bool> = const { Cell::new(false) };
    // Per-thread count: a process-global counter would pick up allocations of tests running in
    // parallel threads and make the measurements racy.
    static COUNT: Cell<usize> = const { Cell::new(0) };
}

fn bump() {
    // `try_with` never allocates for a const-initialised, drop-free Cell.
    if ARMED.try_with(|a| a.get()).unwrap_or(false) {
        let _ = COUNT.try_with(|c| c.set(c.get().wrapping_add(1)));
    }
}

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        bump();
        // SAFETY: forwards the caller's layout contract unchanged to the system allocator.
        unsafe { System.alloc(l) }
    }
    unsafe fn alloc_zeroed(&self, l: Layout) -> *mut u8 {
        bump();
        // SAFETY: forwards the caller's layout contract unchanged to the system allocator.
        unsafe { System.alloc_zeroed(l) }
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, n: usize) -> *mut u8 {
        bump();
        // SAFETY: `p`/`l` come from a prior allocation by this allocator (System).
        unsafe { System.realloc(p, l, n) }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        // SAFETY: `p`/`l` come from a prior allocation by this allocator (System).
        unsafe { System.dealloc(p, l) }
    }
}

#[global_allocator]
static GLOBAL: Counting = Counting;

/// Run `f` with this thread armed; return (result, allocations observed).
fn counted<T>(f: impl FnOnce() -> T) -> (T, usize) {
    let before = COUNT.with(|c| c.get());
    ARMED.with(|a| a.set(true));
    let out = f();
    ARMED.with(|a| a.set(false));
    (out, COUNT.with(|c| c.get()) - before)
}

#[test]
fn counter_is_not_inert() {
    let (v, n) = counted(|| std::hint::black_box(vec![1u8; 4096]));
    assert_eq!(std::hint::black_box(&v).len(), 4096);
    assert!(
        n >= 1,
        "counting allocator failed to observe a Vec allocation (saw {n})"
    );
}

fn ctrt_fixture() -> (CtrtV2, affidavit_core::gmac::Gmac256Key) {
    let key = derive_epoch_key(
        &[7u8; 32],
        None,
        &[9u8; 16],
        5,
        42,
        b"affidavit/ctrt-gmac/v2",
    );
    let mut c = CtrtV2::new();
    c.set_epoch_id(5);
    assert!(c.seal(&key, &[1u8; 12]).is_ok());
    (c, key)
}

#[test]
fn ctrt_v2_decode_allocates_nothing() {
    let (c, _key) = ctrt_fixture();
    let good = c.to_bytes();
    let mut bad_magic = good;
    bad_magic[0] ^= 1;
    // Warm-up (uncounted).
    let _ = CtrtV2::decode(&good);
    let _ = CtrtV2::decode(&bad_magic);

    let (res, n) = counted(|| CtrtV2::decode(&good));
    assert!(res.is_ok(), "sealed CtrtV2 must decode");
    assert_eq!(n, 0, "CtrtV2::decode allocated {n} times");
    let (res, n) = counted(|| CtrtV2::decode(&bad_magic));
    assert!(res.is_err(), "bad-magic CtrtV2 must be refused");
    assert_eq!(n, 0, "CtrtV2::decode (refusal) allocated {n} times");
}

#[test]
fn ctrt_v2_verify_allocation_is_measured_and_independent_of_tag_validity() {
    let (c, key) = ctrt_fixture();
    // Tampered statutory-anchor byte: structurally valid, GMAC must refuse.
    let mut bytes = c.to_bytes();
    bytes[0x100] ^= 1;
    let tampered = CtrtV2::decode(&bytes).expect("flip at 0x100 must stay structurally decodable");
    // Warm-up (uncounted).
    let _ = c.verify(&key);
    let _ = tampered.verify(&key);

    let (ok, n_ok) = counted(|| c.verify(&key));
    assert!(ok.is_ok(), "sealed CtrtV2 must verify");
    let (bad, n_bad) = counted(|| tampered.verify(&key));
    assert!(bad.is_err(), "tampered CtrtV2 must be refused");
    // Not claimed alloc-free (the AES-GCM dependency allocates); the count must not depend on
    // whether the token is good, so no data-dependent allocation path exists.
    assert_eq!(
        n_ok, n_bad,
        "verify allocation count differs between accept ({n_ok}) and refuse ({n_bad})"
    );
    eprintln!("COURT5: CtrtV2::verify allocates {n_ok} times per call (dependency-internal)");
}

#[test]
fn merkle_inclusion_verify_allocates_nothing() {
    let leaves: Vec<[u8; 64]> = (0u8..5).map(|i| merkle_leaf(&[i; 33])).collect();
    let root = merkle_root(&leaves);
    // Hand-built path for index 0 of 5 leaves: sibling l1, node(l2,l3), then l4.
    let n23 = merkle_node(&leaves[2], &leaves[3]);
    let n01 = merkle_node(&leaves[0], &leaves[1]);
    let n0123 = merkle_node(&n01, &n23);
    // The published root binds the leaf count over the raw tree root.
    let raw = merkle_node(&n0123, &leaves[4]);
    assert_eq!(bind_leaf_count(&raw, 5), root, "fixture matches contract");
    let path = [leaves[1], n23, leaves[4]];
    // Warm-up (uncounted).
    let _ = verify_inclusion(&root, &leaves[0], 0, 5, &path);
    let _ = verify_inclusion(&root, &leaves[1], 0, 5, &path);

    let (ok, n) = counted(|| verify_inclusion(&root, &leaves[0], 0, 5, &path));
    assert!(ok, "inclusion proof must verify");
    assert_eq!(n, 0, "verify_inclusion allocated {n} times");
    let (bad, n) = counted(|| verify_inclusion(&root, &leaves[1], 0, 5, &path));
    assert!(!bad);
    assert_eq!(n, 0, "verify_inclusion (refusal) allocated {n} times");
}

#[test]
fn lms_verify_allocates_nothing_on_refusal_path() {
    // No valid LMS vector is constructible without a signer; this pins the refusal path only
    // (malformed pk/sig). A positive-path alloc assertion is UNVERIFIED here.
    let pk = [0u8; 56];
    let sig = [0u8; 100];
    let _ = lms_verify(&pk, b"msg", &sig); // warm-up
    let (res, n) = counted(|| lms_verify(&pk, b"msg", &sig));
    assert!(res.is_err(), "garbage LMS input must be refused");
    assert_eq!(n, 0, "lms_verify (refusal) allocated {n} times");
}

#[test]
fn aoq1_v4_decode_allocation_is_measured_not_claimed_free() {
    let key = derive_epoch_key(&[3u8; 32], None, &[4u8; 16], 1, 2, b"affidavit/aoq1/v4");
    let h = Aoq1Header {
        mode: 1,
        epoch: 1,
        key_id: 2,
        frame_ordinal: 0,
        seq: 1,
        gmac_iv: [5u8; 12],
    };
    let ctl = LoupControl {
        opcode: 1,
        flags: 0,
        lease_id: 9,
        timestamp_ms: 10,
    };
    let frame = match aoq1_v4::encode(
        &h,
        &ctl,
        b"payload",
        &key,
        &affidavit_core::gmac::IvCounter::bound(7, 1, 2).expect("iv counter"),
    ) {
        Ok(f) => f,
        Err(e) => panic!("encode refused: {}", e.name()),
    };
    let (res, n) = counted(|| aoq1_v4::decode(&frame, 1, 2, &key).map(|f| f.payload.len()));
    assert_eq!(res.ok(), Some(7));
    assert!(
        n > 0,
        "decode builds Vec payload/AAD; counter must observe it (saw {n})"
    );
}

// ---------------------------------------------------------------- (b) static

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn read(p: &Path) -> String {
    match fs::read_to_string(p) {
        Ok(s) => s,
        Err(e) => panic!("cannot read {}: {e}", p.display()),
    }
}

/// Manifest text with the TOML comment removed.
fn strip_comment(line: &str) -> &str {
    line.split('#').next().unwrap_or("")
}

/// Workspace member directory names from the root `[workspace] members = [...]`.
fn workspace_member_dirs() -> Vec<String> {
    let text = read(&root().join("Cargo.toml"));
    let ws = text
        .find("[workspace]")
        .unwrap_or_else(|| panic!("root manifest has no [workspace]"));
    let after = text.get(ws..).unwrap_or("");
    let m = after
        .find("members")
        .unwrap_or_else(|| panic!("[workspace] has no members"));
    let after = after.get(m..).unwrap_or("");
    let end = after
        .find(']')
        .unwrap_or_else(|| panic!("members list is not closed"));
    let list = after.get(..end).unwrap_or("");
    let mut out = Vec::new();
    for (i, part) in list.split('"').enumerate() {
        if i % 2 == 1 && !part.is_empty() {
            out.push(part.to_string());
        }
    }
    assert!(!out.is_empty(), "workspace members list parsed empty");
    out
}

/// Root manifest plus every workspace member manifest.
fn workspace_manifests() -> Vec<PathBuf> {
    let r = root();
    let mut v = vec![r.join("Cargo.toml")];
    for m in workspace_member_dirs() {
        v.push(r.join(m).join("Cargo.toml"));
    }
    for p in &v {
        assert!(p.exists(), "expected workspace manifest {}", p.display());
    }
    v
}

#[test]
fn zero_features_tables_in_workspace_manifests() {
    for p in workspace_manifests() {
        for (i, line) in read(&p).lines().enumerate() {
            let h: String = strip_comment(line).split_whitespace().collect();
            assert!(
                h != "[features]" && !h.starts_with("[features.") && !h.contains(".features]"),
                "{}:{} declares a [features] table",
                p.display(),
                i + 1
            );
        }
    }
}

#[test]
fn zero_optional_true_in_workspace_manifests() {
    for p in workspace_manifests() {
        for (i, line) in read(&p).lines().enumerate() {
            let squashed: String = strip_comment(line).split_whitespace().collect();
            assert!(
                !squashed.contains("optional=true"),
                "{}:{} has optional = true",
                p.display(),
                i + 1
            );
        }
    }
}

#[test]
fn exactly_one_cargo_lock_at_the_workspace_root() {
    let r = root();
    assert!(
        r.join("Cargo.lock").is_file(),
        "workspace root Cargo.lock is missing"
    );
    assert!(
        read(&r.join("Cargo.toml")).contains("[workspace]"),
        "root is not a workspace"
    );
    for m in workspace_member_dirs() {
        let stray = r.join(&m).join("Cargo.lock");
        assert!(
            !stray.exists(),
            "member {m} carries its own {}",
            stray.display()
        );
    }
}

struct LockPkg {
    name: String,
    deps: Vec<String>,
}

fn parse_lock() -> Vec<LockPkg> {
    let text = read(&root().join("Cargo.lock"));
    let mut pkgs: Vec<LockPkg> = Vec::new();
    let mut in_deps = false;
    for line in text.lines() {
        let t = line.trim();
        if t == "[[package]]" {
            pkgs.push(LockPkg {
                name: String::new(),
                deps: Vec::new(),
            });
            in_deps = false;
        } else if let Some(rest) = t.strip_prefix("name = \"") {
            if let Some(p) = pkgs.last_mut() {
                p.name = rest.trim_end_matches('"').to_string();
            }
        } else if t.starts_with("dependencies = [") {
            in_deps = true;
        } else if in_deps && t == "]" {
            in_deps = false;
        } else if in_deps {
            let name = t
                .trim_matches(|c| c == '"' || c == ',')
                .split_whitespace()
                .next();
            if let (Some(n), Some(p)) = (name, pkgs.last_mut()) {
                p.deps.push(n.to_string());
            }
        }
    }
    assert!(!pkgs.is_empty(), "Cargo.lock parsed to zero packages");
    pkgs
}

#[test]
fn cargo_lock_has_no_banned_packages() {
    // `cc` is handled by `cc_reachable_only_from_dev_dependencies` (criterion exception).
    let banned = [
        "blake3",
        "ring",
        "aws-lc-sys",
        "aws-lc-rs",
        "openssl-sys",
        "x-wing",
        "slh-dsa",
        "ed25519-dalek",
        "k256",
        "curve25519-dalek-ng",
        "bulletproofs",
    ];
    let banned_prefix = ["frost-", "w3f-bls", "bls-", "bls12_381", "blst"];
    for pkg in parse_lock() {
        let name = pkg.name.as_str();
        assert!(
            !banned.contains(&name),
            "Cargo.lock contains banned package {name}"
        );
        assert!(
            !banned_prefix.iter().any(|p| name.starts_with(p)) && name != "frost" && name != "bls",
            "Cargo.lock contains banned package {name}"
        );
    }
}

/// Dependency names (lock package names) a manifest declares in `[dependencies]`,
/// `[build-dependencies]` and their `[target.*]` forms; `[dev-dependencies]` is excluded.
fn normal_dep_names(manifest: &str) -> Vec<String> {
    fn package_rename(val: &str) -> Option<String> {
        let after = val.split("package").nth(1)?;
        let q1 = after.find('"')?;
        let rest = after.get(q1 + 1..)?;
        let q2 = rest.find('"')?;
        Some(rest.get(..q2)?.to_string())
    }
    let mut out = Vec::new();
    let mut active = false;
    for line in manifest.lines() {
        let t = strip_comment(line).trim();
        if t.starts_with('[') {
            let h: String = t.split_whitespace().collect();
            if let Some(name) = h
                .strip_prefix("[dependencies.")
                .or_else(|| h.strip_prefix("[build-dependencies."))
            {
                out.push(name.trim_end_matches(']').trim_matches('"').to_string());
                active = false;
                continue;
            }
            active = h == "[dependencies]"
                || h == "[build-dependencies]"
                || (h.starts_with("[target.")
                    && (h.ends_with(".dependencies]") || h.ends_with(".build-dependencies]")));
            continue;
        }
        if !active || t.is_empty() {
            continue;
        }
        let Some((key, val)) = t.split_once('=') else {
            continue;
        };
        let key = key
            .trim()
            .split('.')
            .next()
            .unwrap_or("")
            .trim()
            .trim_matches('"');
        if key.is_empty() {
            continue;
        }
        out.push(package_rename(val).unwrap_or_else(|| key.to_string()));
    }
    out
}

/// Lock package names reachable from the workspace's normal and build dependencies.
fn normal_closure() -> BTreeSet<String> {
    let lock: BTreeMap<String, Vec<String>> = {
        let mut m: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for p in parse_lock() {
            m.entry(p.name).or_default().extend(p.deps);
        }
        m
    };
    let mut member_pkgs = BTreeSet::new();
    let mut queue: Vec<String> = Vec::new();
    for manifest in workspace_manifests() {
        let text = read(&manifest);
        for line in text.lines() {
            if let Some(rest) = line.trim().strip_prefix("name = \"") {
                member_pkgs.insert(rest.trim_end_matches('"').to_string());
                break;
            }
        }
        queue.extend(normal_dep_names(&text));
    }
    let mut seen: BTreeSet<String> = BTreeSet::new();
    while let Some(n) = queue.pop() {
        if !seen.insert(n.clone()) {
            continue;
        }
        // A workspace member's lock edges include its dev-dependencies; its manifest seeds
        // above already carry its normal/build edges, so do not expand it from the lock.
        if member_pkgs.contains(&n) {
            continue;
        }
        if let Some(deps) = lock.get(&n) {
            queue.extend(deps.iter().cloned());
        }
    }
    seen
}

#[test]
fn normal_closure_computation_is_not_vacuous() {
    let c = normal_closure();
    assert!(
        c.contains("sha2"),
        "closure must contain the normal dependency sha2"
    );
    assert!(
        c.contains("affidavit-core"),
        "closure must contain the workspace member affidavit-core"
    );
    assert!(
        !c.contains("criterion"),
        "criterion is dev-only and must not appear in the normal closure"
    );
}

/// Runs the real cargo binary (`$CARGO`, else `cargo`) at the workspace root; returns
/// (success, stdout, stderr).
fn cargo_tree(args: &[&str]) -> (bool, String, String) {
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let out = std::process::Command::new(cargo)
        .arg("tree")
        .args(args)
        .current_dir(root())
        .output()
        .unwrap_or_else(|e| panic!("failed to spawn cargo tree: {e}"));
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[test]
fn cc_reachable_only_from_dev_dependencies() {
    // Real resolver graph, all targets: a normal/build edge to `cc` prints a tree.
    let (ok, stdout, stderr) =
        cargo_tree(&["-i", "cc", "-e", "normal,build", "--workspace", "--offline"]);
    let combined = format!("{stdout}\n{stderr}");
    let nothing = combined.contains("nothing to print");
    let unmatched = stderr.contains("did not match any packages");
    assert!(
        ok || unmatched,
        "cargo tree failed unexpectedly:\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    let printed_tree = stdout.lines().any(|l| l.trim_start().starts_with("cc v"));
    assert!(
        !printed_tree && (nothing || unmatched || stdout.trim().is_empty()),
        "`cc` is reachable from a normal or build dependency (allowed only from dev-dependencies):\n{stdout}"
    );
}

/// Positive control: the same query over all edge kinds must print `cc` reached through the
/// dev-dependency path (criterion/alloca); otherwise the normal,build query above proves nothing.
#[test]
fn cc_dev_path_positive_control() {
    let (ok, stdout, stderr) = cargo_tree(&["-i", "cc", "-e", "all", "--workspace", "--offline"]);
    assert!(
        ok,
        "cargo tree -e all failed:\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert!(
        stdout.lines().any(|l| l.trim_start().starts_with("cc v")),
        "positive control: `cc` must appear with -e all:\n{stdout}\n{stderr}"
    );
    assert!(
        stdout.contains("criterion") || stdout.contains("alloca"),
        "positive control: `cc` dev path must pass through criterion/alloca:\n{stdout}"
    );
}

fn rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(rd) = fs::read_dir(dir) else { return };
    for e in rd.flatten() {
        let p = e.path();
        if p.is_dir() {
            rs_files(&p, out);
        } else if p.extension().is_some_and(|x| x == "rs") {
            out.push(p);
        }
    }
}

fn lib_sources() -> Vec<PathBuf> {
    let r = root();
    let mut v = Vec::new();
    rs_files(&r.join("src"), &mut v);
    for m in workspace_member_dirs() {
        rs_files(&r.join(m).join("src"), &mut v);
    }
    v
}

/// If `bytes` at `i` starts a Rust comment, string, raw string, or char literal,
/// return the index immediately after it (guaranteed `> i`).
fn skip_non_code_unit(bytes: &[u8], i: usize) -> Option<usize> {
    let b = *bytes.get(i)?;
    let next = bytes.get(i + 1).copied();

    // Line comment: // ... \n (stop before '\n' so callers preserve newlines).
    if b == b'/' && next == Some(b'/') {
        let mut j = i + 2;
        while let Some(&c) = bytes.get(j) {
            if c == b'\n' {
                return Some(j);
            }
            j += 1;
        }
        return Some(bytes.len());
    }

    // Nested block comment: /* ... */
    if b == b'/' && next == Some(b'*') {
        let mut j = i + 2;
        let mut depth = 1usize;
        while j < bytes.len() && depth > 0 {
            let c = bytes.get(j).copied();
            let c2 = bytes.get(j + 1).copied();
            if c == Some(b'/') && c2 == Some(b'*') {
                depth += 1;
                j += 2;
            } else if c == Some(b'*') && c2 == Some(b'/') {
                depth -= 1;
                j += 2;
            } else {
                j += 1;
            }
        }
        return Some(j);
    }

    // Normal string literal: "..." (also covers the quoted portion of b"..." / c"...").
    if b == b'"' {
        let mut j = i + 1;
        while let Some(&c) = bytes.get(j) {
            if c == b'\\' {
                j = (j + 2).min(bytes.len());
            } else if c == b'"' {
                return Some(j + 1);
            } else {
                j += 1;
            }
        }
        return Some(bytes.len());
    }

    // Raw string literal: r"...", r#"..."#, br#"..."#, cr#"..."#.
    if b == b'r' {
        let prev = i.checked_sub(1).and_then(|p| bytes.get(p)).copied();
        let prev_is_ident = prev.is_some_and(|c| c.is_ascii_alphanumeric() || c == b'_');
        let byte_or_c_prefix = matches!(prev, Some(b'b' | b'c'))
            && !i
                .checked_sub(2)
                .and_then(|p| bytes.get(p))
                .is_some_and(|&c| c.is_ascii_alphanumeric() || c == b'_');
        if !prev_is_ident || byte_or_c_prefix {
            let mut j = i + 1;
            let mut hashes = 0usize;
            while bytes.get(j) == Some(&b'#') {
                hashes += 1;
                j += 1;
            }
            if bytes.get(j) == Some(&b'"') {
                j += 1;
                while let Some(&c) = bytes.get(j) {
                    if c == b'"' {
                        let mut matched = 0usize;
                        while matched < hashes && bytes.get(j + 1 + matched) == Some(&b'#') {
                            matched += 1;
                        }
                        if matched == hashes {
                            return Some(j + 1 + hashes);
                        }
                    }
                    j += 1;
                }
                return Some(bytes.len());
            }
        }
    }

    // Char literal: 'x', '\n', '\'', '\u{...}', etc. (does not swallow lifetimes like `'a`).
    if b == b'\'' {
        if next == Some(b'\\') {
            let mut j = i + 2;
            let limit = (i + 16).min(bytes.len());
            if bytes.get(j) == Some(&b'\'') {
                j += 1;
                if bytes.get(j) == Some(&b'\'') {
                    return Some(j + 1);
                }
            }
            while j < limit {
                match bytes.get(j).copied() {
                    Some(b'\'') => return Some(j + 1),
                    Some(b'\n') | None => break,
                    Some(_) => j += 1,
                }
            }
        } else if let Some(&c1) = bytes.get(i + 1) {
            if c1 != b'\'' && c1 != b'\n' {
                let char_len = if c1 < 0x80 {
                    1
                } else if c1 & 0xE0 == 0xC0 {
                    2
                } else if c1 & 0xF0 == 0xE0 {
                    3
                } else if c1 & 0xF8 == 0xF0 {
                    4
                } else {
                    0
                };
                if char_len > 0 && bytes.get(i + 1 + char_len) == Some(&b'\'') {
                    return Some(i + 1 + char_len + 1);
                }
            }
        }
    }

    None
}

/// If `bytes` at `i` starts a `#[cfg(test)]` attribute (allowing inner whitespace),
/// return the index immediately after its closing `]`.
fn match_cfg_test_attr(bytes: &[u8], i: usize) -> Option<usize> {
    if bytes.get(i) != Some(&b'#') {
        return None;
    }
    let mut j = i + 1;
    let skip_ws = |idx: &mut usize| {
        while bytes.get(*idx).is_some_and(u8::is_ascii_whitespace) {
            *idx += 1;
        }
    };
    let expect_bytes = |idx: &mut usize, pat: &[u8]| -> bool {
        if bytes.get(*idx..).is_some_and(|s| s.starts_with(pat)) {
            *idx += pat.len();
            true
        } else {
            false
        }
    };
    skip_ws(&mut j);
    if !expect_bytes(&mut j, b"[") {
        return None;
    }
    skip_ws(&mut j);
    if !expect_bytes(&mut j, b"cfg") {
        return None;
    }
    skip_ws(&mut j);
    if !expect_bytes(&mut j, b"(") {
        return None;
    }
    skip_ws(&mut j);
    if !expect_bytes(&mut j, b"test") {
        return None;
    }
    skip_ws(&mut j);
    if !expect_bytes(&mut j, b")") {
        return None;
    }
    skip_ws(&mut j);
    if !expect_bytes(&mut j, b"]") {
        return None;
    }
    Some(j)
}

/// Advance past the item gated by `#[cfg(test)]`, handling brace-delimited items
/// (`mod { ... }`, `fn { ... }`, etc.), semicolon-terminated items (`use ...;`,
/// `extern crate ...;`, `mod foo;`, etc.), and intermediate attributes/comments.
fn skip_gated_item(bytes: &[u8], start: usize) -> usize {
    let mut pos = start;
    let mut brace_depth = 0usize;
    let mut paren_depth = 0usize;
    let mut bracket_depth = 0usize;
    let mut saw_brace = false;

    while let Some(&b) = bytes.get(pos) {
        if let Some(end) = skip_non_code_unit(bytes, pos) {
            pos = end;
            continue;
        }
        match b {
            b'(' => paren_depth += 1,
            b')' => paren_depth = paren_depth.saturating_sub(1),
            b'[' => bracket_depth += 1,
            b']' => bracket_depth = bracket_depth.saturating_sub(1),
            b'{' => {
                brace_depth += 1;
                saw_brace = true;
            }
            b'}' => {
                brace_depth = brace_depth.saturating_sub(1);
                if saw_brace && brace_depth == 0 && paren_depth == 0 && bracket_depth == 0 {
                    pos += 1;
                    // Consume trailing `;` for items such as `use foo::{a, b};` or `const X: T = T { .. };`.
                    let mut look = pos;
                    while bytes.get(look).is_some_and(u8::is_ascii_whitespace) {
                        look += 1;
                    }
                    if bytes.get(look) == Some(&b';') {
                        return look + 1;
                    }
                    return pos;
                }
            }
            b';' if brace_depth == 0 && paren_depth == 0 && bracket_depth == 0 => {
                return pos + 1;
            }
            _ => {}
        }
        pos += 1;
    }
    pos
}

/// Replace every `#[cfg(test)]`-gated item with spaces (preserving newlines) while
/// ignoring occurrences inside comments, strings, raw strings, and char literals.
fn strip_cfg_test_items(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if let Some(end) = skip_non_code_unit(bytes, i) {
            if let Some(chunk) = bytes.get(i..end) {
                out.extend_from_slice(chunk);
            }
            i = end;
            continue;
        }
        if let Some(after_attr) = match_cfg_test_attr(bytes, i) {
            let end = skip_gated_item(bytes, after_attr);
            if let Some(chunk) = bytes.get(i..end) {
                for &b in chunk {
                    out.push(if b == b'\n' { b'\n' } else { b' ' });
                }
            }
            i = end;
            continue;
        }
        if let Some(&b) = bytes.get(i) {
            out.push(b);
        }
        i += 1;
    }
    String::from_utf8(out).unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned())
}

/// Source text with every `#[cfg(test)]`-gated item stripped by brace depth (preserving
/// newlines), so non-test code after an inline test module stays visible to the scanner.
fn non_test_text(p: &Path) -> String {
    strip_cfg_test_items(&read(p))
}

/// True when `ident` occurs in `code` as a whole identifier (not inside a longer one such as
/// `LmsSha256M24`).
fn contains_ident(code: &str, ident: &str) -> bool {
    let is_id = |c: char| c.is_alphanumeric() || c == '_';
    let mut from = 0usize;
    while let Some(off) = code.get(from..).and_then(|t| t.find(ident)) {
        let at = from + off;
        let before_ok = code
            .get(..at)
            .and_then(|t| t.chars().next_back())
            .map_or(true, |c| !is_id(c));
        let after_ok = code
            .get(at + ident.len()..)
            .and_then(|t| t.chars().next())
            .map_or(true, |c| !is_id(c));
        if before_ok && after_ok {
            return true;
        }
        from = at + ident.len();
    }
    false
}

#[test]
fn source_scan_controls_are_not_vacuous() {
    assert!(contains_ident("use sha2::Sha256;", "Sha256"));
    assert!(contains_ident("let h = Sha256::new();", "Sha256"));
    assert!(!contains_ident("AlgId::LmsSha256M24,", "Sha256"));
    assert!(!contains_ident("fn my_Sha256()", "Sha256"));
    let srcs = lib_sources();
    let has = |name: &str| {
        srcs.iter()
            .any(|p| p.file_name().is_some_and(|n| n == name))
    };
    assert!(
        has("wire_formats.rs") && has("crypto_primitives.rs") && has("runtime.rs"),
        "scan misses core sources"
    );
    // Cut logic: a `#[cfg(test)]` on a `use` must not hide later code; on a `mod` it must.
    let dir = std::env::temp_dir().join(format!("court5-scan-{}", std::process::id()));
    fs::create_dir_all(&dir).expect("create scratch dir");
    let f = dir.join("probe.rs");
    fs::write(
        &f,
        "#[cfg(test)]\nuse x::y;\nfn live() { Sha256 }\n#[cfg(test)]\nmod t { Sha256 }\n",
    )
    .expect("write probe");
    let text = non_test_text(&f);
    assert!(
        contains_ident(&text, "Sha256"),
        "code after a cfg(test) use must stay visible"
    );
    assert!(!text.contains("mod t"), "cfg(test) mod must be cut");

    let f2 = dir.join("probe2.rs");
    fs::write(
        &f2,
        "#[cfg(test)]\nmod t { let s = \"}\"; Sha256 }\n// #[cfg(test)] mod fake {\nlet _ = \"#[cfg(test)] mod fake2 {\";\nfn after() { AfterMarker }\n",
    )
    .expect("write probe2");
    let text2 = non_test_text(&f2);
    let _ = fs::remove_dir_all(&dir);
    assert!(!text2.contains("mod t"), "cfg(test) mod must be cut");
    assert!(
        !contains_ident(&text2, "Sha256"),
        "Sha256 inside cfg(test) mod must be cut even after a brace in a string literal"
    );
    assert!(
        contains_ident(&text2, "AfterMarker"),
        "non-test code after a cfg(test) mod or comment/string mention must stay visible"
    );
}

#[test]
fn sha256_confined_to_three_files() {
    // Consolidated files: LMS (SP 800-208 SHA-256 parameter sets) in crypto_primitives.rs,
    // WebAuthn (rpIdHash/clientDataHash exemption) in wire_formats.rs, and SA2A trust.
    let allowed = [
        "crypto_primitives.rs",
        "wire_formats.rs",
        "crypto_trust_sa2a.rs",
    ];
    for p in lib_sources() {
        let name = p
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        if allowed.contains(&name.as_str()) {
            continue;
        }
        let text = non_test_text(&p);
        for (i, line) in text.lines().enumerate() {
            let code = line.split("//").next().unwrap_or("");
            assert!(
                !contains_ident(code, "Sha256"),
                "{}:{} uses Sha256 outside the allowed files",
                p.display(),
                i + 1
            );
        }
    }
}

#[test]
fn sign_internal_absent_outside_tests() {
    for p in lib_sources() {
        let text = non_test_text(&p);
        for (i, line) in text.lines().enumerate() {
            let code = line.split("//").next().unwrap_or("");
            assert!(
                !code.contains("sign_internal"),
                "{}:{} references sign_internal in non-test code",
                p.display(),
                i + 1
            );
        }
    }
}
