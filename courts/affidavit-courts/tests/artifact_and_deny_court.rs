//! Phase 1 real-artifact court: verifies `deny.toml` bans, zero `blake3` /
//! `ml-dsa-65` / `ed25519-dalek` in `Cargo.lock`, real on-disk WASM pins and
//! SHA-512 digests, and zero `unsafe` in all Ring 0 / unification crates.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use affidavit_ffi_wasm::WASM_MAX_BYTES;
use affidavit_git::hex128;
use affidavit_ring0::sha512_digest;
use std::path::Path;

fn repo_root() -> &'static Path {
    Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."))
}

#[test]
fn deny_toml_blocks_banned_crypto_crates() {
    let deny = std::fs::read_to_string(repo_root().join("deny.toml")).unwrap();
    for banned in [
        "crate = \"blake3\"",
        "crate = \"ring\"",
        "crate = \"aws-lc-sys\"",
        "crate = \"openssl-sys\"",
        "crate = \"md5\"",
        "crate = \"sha1\"",
    ] {
        assert!(deny.contains(banned), "missing deny.toml ban: {banned}");
    }
}

#[test]
fn cargo_lock_has_zero_banned_crypto_packages() {
    let lock = std::fs::read_to_string(repo_root().join("Cargo.lock")).unwrap();
    for banned in [
        "name = \"blake3\"",
        "name = \"ed25519-dalek\"",
        "name = \"ml-dsa-65\"",
        "name = \"bulletproofs\"",
        "name = \"frozen-duckdb\"",
        "name = \"duckdb\"",
        "name = \"parquet\"",
        "name = \"ring\"",
        "name = \"aws-lc-sys\"",
        "name = \"openssl-sys\"",
        "name = \"md5\"",
        "name = \"sha1\"",
    ] {
        assert!(!lock.contains(banned), "banned crate present in Cargo.lock: {banned}");
    }
}

#[test]
fn gatekeeper_wasm_on_disk_matches_pin_and_size_bound() {
    let wasm_path =
        repo_root().join("affidavit-gatekeeper-wasm/dist/affidavit_gatekeeper_verify_witness.wasm");
    let pin_path = repo_root().join("affidavit-gatekeeper-wasm/registry/ARTIFACTS.sha256");
    let bytes = std::fs::read(&wasm_path).unwrap();
    assert!(bytes.len() <= 256_000, "gatekeeper wasm {} > 256000", bytes.len());
    // Note: trap count (107 decoded `unreachable` ops > 64 target) is NOT claimed passing here;
    // tracked honestly in V26_12_21_CONSUMER_CUTOVER_MAP.md until gatekeeper rebuild is authorized.
    assert!(bytes.len() <= WASM_MAX_BYTES, "gatekeeper wasm {} > {WASM_MAX_BYTES}", bytes.len());

    let digest_hex = hex128(sha512_digest(&bytes).as_bytes());
    let pin_text = std::fs::read_to_string(&pin_path).unwrap();
    let pin_line = pin_text
        .lines()
        .find(|l| l.starts_with("wasm ") && l.contains("affidavit_gatekeeper_verify_witness.wasm"))
        .expect("gatekeeper wasm pin line");
    let parts: Vec<&str> = pin_line.split_whitespace().collect();
    assert_eq!(parts[1], digest_hex, "gatekeeper wasm digest mismatch vs ARTIFACTS.sha256");
    assert_eq!(
        parts[2].parse::<usize>().unwrap(),
        bytes.len(),
        "gatekeeper wasm byte size mismatch vs ARTIFACTS.sha256"
    );
}

#[test]
fn fat_wasm_pin_within_512kib_ceiling() {
    let pin_path = repo_root().join("affidavit-wasm/registry/ARTIFACTS.sha256");
    let pin_text = std::fs::read_to_string(&pin_path).unwrap();
    let line = pin_text
        .lines()
        .find(|l| l.starts_with("wasm ") && l.contains("affidavit_wasm.wasm"))
        .expect("affidavit_wasm.wasm pin line");
    let parts: Vec<&str> = line.split_whitespace().collect();
    let size: usize = parts[2].parse().unwrap();
    assert!(
        size <= WASM_MAX_BYTES,
        "affidavit_wasm.wasm size {size} exceeds {WASM_MAX_BYTES}"
    );
    assert_eq!(parts[1].len(), 128, "pin must be 128-hex SHA-512");
}

fn visit_rs_files(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let p = entry.unwrap().path();
        if p.is_dir() {
            visit_rs_files(&p, out);
        } else if p.extension().and_then(|e| e.to_str()) == Some("rs") {
            out.push(p);
        }
    }
}

fn strip_comments_and_strings(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(bytes.len());
    let mut i = 0usize;
    let mut block_depth = 0usize;
    let mut in_line_cmt = false;
    let mut in_dq = false;
    let mut raw_hashes: Option<usize> = None;

    while i < bytes.len() {
        let b = bytes[i];
        let next = bytes.get(i + 1).copied().unwrap_or(0);
        if in_line_cmt {
            if b == b'\n' {
                in_line_cmt = false;
                out.push('\n');
            }
            i += 1;
            continue;
        }
        if block_depth > 0 {
            if b == b'/' && next == b'*' {
                block_depth += 1;
                i += 2;
                continue;
            }
            if b == b'*' && next == b'/' {
                block_depth -= 1;
                i += 2;
                continue;
            }
            if b == b'\n' {
                out.push('\n');
            }
            i += 1;
            continue;
        }
        if let Some(h) = raw_hashes {
            if b == b'"' && bytes.get(i + 1..i + 1 + h).is_some_and(|s| s.iter().all(|&c| c == b'#')) {
                raw_hashes = None;
                i += 1 + h;
                continue;
            }
            if b == b'\n' {
                out.push('\n');
            }
            i += 1;
            continue;
        }
        if in_dq {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == b'"' {
                in_dq = false;
            }
            if b == b'\n' {
                out.push('\n');
            }
            i += 1;
            continue;
        }
        if b == b'/' && next == b'/' {
            in_line_cmt = true;
            i += 2;
            continue;
        }
        if b == b'/' && next == b'*' {
            block_depth = 1;
            i += 2;
            continue;
        }
        // Raw string literal: r"...", r#"..."#, br#"..."#
        if b == b'r' || (b == b'b' && next == b'r') {
            let start = if b == b'b' { i + 2 } else { i + 1 };
            let mut j = start;
            while bytes.get(j) == Some(&b'#') {
                j += 1;
            }
            if bytes.get(j) == Some(&b'"') {
                raw_hashes = Some(j - start);
                i = j + 1;
                continue;
            }
        }
        if b == b'"' {
            in_dq = true;
            i += 1;
            continue;
        }
        // Char literal ONLY (do NOT swallow Rust lifetimes like `'a` or `'static`!):
        // Matches `'x'` or `'\...'`.
        if b == b'\'' {
            if next == b'\\' {
                if let Some(end) = bytes.get(i + 2..i + 8).and_then(|s| s.iter().position(|&c| c == b'\'')) {
                    i += 2 + end + 1;
                    continue;
                }
            } else if bytes.get(i + 2) == Some(&b'\'') {
                i += 3;
                continue;
            }
        }
        out.push(char::from(b));
        i += 1;
    }
    out
}

#[test]
fn unified_crates_have_zero_unsafe_tokens() {
    // Regression proof: Rust lifetimes MUST NOT blind the unsafe scanner.
    let sample = "fn foo<'a>(x: &'a str) -> &'static str { unsafe { x } }";
    let stripped = strip_comments_and_strings(sample);
    assert!(stripped.contains("unsafe"), "lifetime swallowed unsafe token: {stripped}");

    let crates_dir = repo_root().join("crates");
    let mut rs_files = Vec::new();
    for entry in std::fs::read_dir(&crates_dir).unwrap() {
        let src = entry.unwrap().path().join("src");
        if src.is_dir() {
            visit_rs_files(&src, &mut rs_files);
        }
    }
    for p in &rs_files {
        let text = std::fs::read_to_string(p).unwrap();
        let stripped = strip_comments_and_strings(&text);
        for (lineno, line) in stripped.lines().enumerate() {
            let t = line.trim();
            if t == "#![forbid(unsafe_code)]" || t == "#![deny(unsafe_code)]" {
                continue;
            }
            let has_unsafe_kw = t
                .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                .any(|tok| tok == "unsafe");
            assert!(
                !has_unsafe_kw,
                "unsafe token at {}:{}: {t}",
                p.display(),
                lineno + 1
            );
        }
    }
    assert!(rs_files.len() >= 18, "expected >=18 crate source files scanned, got {}", rs_files.len());
}
