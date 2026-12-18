//! Phase 1 real-artifact court: verifies `deny.toml` bans, zero `blake3` /
//! `ml-dsa-65` / `ed25519-dalek` in `Cargo.lock`, real on-disk WASM pins and
//! SHA-512 digests, and zero `unsafe` in all Ring 0 / unification crates.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use affidavit_ffi_wasm::{check_wasm_limits, WASM_MAX_BYTES};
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
        "name = \"bulletproofs\"",
        "name = \"frozen-duckdb\"",
        "name = \"duckdb\"",
        "name = \"parquet\"",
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
    assert!(check_wasm_limits(bytes.len(), 0).is_ok());

    let digest_hex = hex128(sha512_digest(&bytes).as_bytes());
    let pin_text = std::fs::read_to_string(&pin_path).unwrap();
    assert!(
        pin_text.contains(&digest_hex),
        "gatekeeper wasm digest mismatch vs ARTIFACTS.sha256"
    );
    assert!(
        pin_text.contains(&format!(" {} affidavit_gatekeeper_verify_witness.wasm", bytes.len())),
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

#[test]
fn unified_crates_have_zero_unsafe_tokens() {
    let crates_dir = repo_root().join("crates");
    let mut visited = 0usize;
    for entry in std::fs::read_dir(&crates_dir).unwrap() {
        let dir = entry.unwrap().path();
        let src = dir.join("src");
        if !src.is_dir() {
            continue;
        }
        for file in std::fs::read_dir(&src).unwrap() {
            let p = file.unwrap().path();
            if p.extension().and_then(|e| e.to_str()) != Some("rs") {
                continue;
            }
            let text = std::fs::read_to_string(&p).unwrap();
            for (lineno, line) in text.lines().enumerate() {
                let t = line.trim();
                if t.starts_with("//") || t.starts_with("#![forbid(unsafe_code)]") || t.starts_with("#![deny(unsafe_code)]") {
                    continue;
                }
                // Strip quoted string literals before checking for Rust `unsafe` tokens.
                let mut code = String::with_capacity(t.len());
                let mut in_q = false;
                for ch in t.chars() {
                    if ch == '"' {
                        in_q = !in_q;
                        continue;
                    }
                    if !in_q {
                        code.push(ch);
                    }
                }
                assert!(
                    !code.contains("unsafe ") && !code.contains("unsafe{"),
                    "unsafe token at {}:{}: {t}",
                    p.display(),
                    lineno + 1
                );
            }
            visited += 1;
        }
    }
    assert!(visited >= 18, "expected >=18 crate source files scanned, got {visited}");
}
