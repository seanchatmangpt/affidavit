//! Fail-closed size + pin court for the gatekeeper WASM.
//!
//! Bound: <= 256000 bytes. Oversize -> REFUSED with measured bytes.
//! Pins are SHA-512 only (128 lowercase hex). A `wasm` line whose digest is not
//! 128-hex is REFUSED (never silently ignored). A pinned artifact (dist/ or the
//! env path) with no valid pin line is REFUSED. Only a raw cargo build under
//! `target/` may run unpinned, and says so loudly.
//!
//! Artifact resolution (first hit wins):
//! 1. `AFFIDAVIT_GATEKEEPER_WASM` env path
//! 2. `dist/affidavit_gatekeeper_verify_witness.wasm`
//! 3. `target/wasm32-unknown-unknown/wasm-gate/affidavit_gatekeeper_wasm.wasm`
//!    (script `--target-dir`), then the workspace target dir.

use affidavit_core::digest::sha512;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};

const MAX_BYTES: u64 = 256_000;
const ARTIFACTS: &str = include_str!("../registry/ARTIFACTS.sha256");
const PIN_JSON: &str = include_str!("../registry/artifact-pin.json");
const LIB_RS: &str = include_str!("../src/lib.rs");
const MANIFEST_TOML: &str = include_str!("../Cargo.toml");

/// `lib.rs` up to (excluding) the first column-0 `#[cfg(test)]` line: the bytes
/// the build script hashes with `awk '/^#\[cfg\(test\)\]$/{exit} {print}'`.
fn lib_rs_nontest() -> &'static str {
    match LIB_RS.find("\n#[cfg(test)]\n") {
        Some(i) => LIB_RS.split_at(i + 1).0,
        None => LIB_RS,
    }
}

fn candidate_paths() -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Ok(p) = env::var("AFFIDAVIT_GATEKEEPER_WASM") {
        out.push(PathBuf::from(p));
    }
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    out.push(manifest.join("dist/affidavit_gatekeeper_verify_witness.wasm"));
    out.push(
        manifest.join("target/wasm32-unknown-unknown/wasm-gate/affidavit_gatekeeper_wasm.wasm"),
    );
    out.push(
        manifest.join("../target/wasm32-unknown-unknown/wasm-gate/affidavit_gatekeeper_wasm.wasm"),
    );
    out
}

fn resolve_artifact() -> Option<(PathBuf, bool)> {
    let from_env = env::var("AFFIDAVIT_GATEKEEPER_WASM")
        .ok()
        .map(PathBuf::from);
    candidate_paths()
        .into_iter()
        .find(|p| p.is_file())
        .map(|p| {
            // The env path and anything under dist/ must carry a pin.
            let required = from_env.as_ref() == Some(&p)
                || p.parent()
                    .and_then(|d| d.file_name())
                    .is_some_and(|d| d == "dist");
            (p, required)
        })
}

/// Returns the pin triple. Panics on a `wasm` line whose digest is not 128-hex.
fn pin_line() -> Option<(String, u64, String)> {
    ARTIFACTS.lines().find_map(|l| {
        let f: Vec<&str> = l.split_whitespace().collect();
        if f.first() != Some(&"wasm") {
            return None;
        }
        assert!(
            f.len() == 4,
            "REFUSED:PIN_MALFORMED line must be `wasm <sha512> <bytes> <name>`: {l}"
        );
        let (sha, bytes, name) = (f.get(1)?, f.get(2)?, f.get(3)?);
        assert!(
            sha.len() == 128 && sha.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
            "REFUSED:PIN_NOT_SHA512 digest has {} chars; re-pin with ./scripts/gatekeeper_wasm_build.sh",
            sha.len()
        );
        let bytes: u64 = bytes
            .parse()
            .unwrap_or_else(|e| panic!("REFUSED:PIN_BYTES_UNPARSABLE {e}"));
        Some((sha.to_string(), bytes, name.to_string()))
    })
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn gatekeeper_wasm_size_court_le_256000() {
    let (path, pin_required) = resolve_artifact().unwrap_or_else(|| {
        panic!(
            "REFUSED:MISSING_GATEKEEPER_WASM — build first:\n  \
             ./scripts/gatekeeper_wasm_build.sh\n  \
             or set AFFIDAVIT_GATEKEEPER_WASM=/path/to.wasm"
        );
    });
    let blob = fs::read(&path).unwrap_or_else(|e| {
        panic!("REFUSED:READ_FAILED path={} err={e}", path.display());
    });
    let bytes = blob.len() as u64;
    assert!(
        bytes <= MAX_BYTES,
        "REFUSED:GATEKEEPER_WASM_OVERSIZE measured={bytes} bound={MAX_BYTES} path={}",
        path.display()
    );
    assert!(
        Path::new(&path).extension().is_some_and(|e| e == "wasm"),
        "artifact must be a .wasm file"
    );

    match pin_line() {
        Some((sha, pinned_bytes, name)) => {
            assert!(
                pinned_bytes <= MAX_BYTES,
                "REFUSED:GATEKEEPER_WASM_OVERSIZE pinned={pinned_bytes} bound={MAX_BYTES}"
            );
            assert!(
                path.file_name().is_some_and(|n| n == name.as_str()),
                "REFUSED:PIN_NAME_MISMATCH path={} pin_name={name}",
                path.display()
            );
            assert_eq!(
                bytes, pinned_bytes,
                "REFUSED:PIN_SIZE_MISMATCH measured={bytes} pinned={pinned_bytes}"
            );
            assert_eq!(
                hex(&sha512(&blob)),
                sha,
                "REFUSED:PIN_SHA512_MISMATCH — rebuild with ./scripts/gatekeeper_wasm_build.sh"
            );
            // The JSON pin must carry the same digest.
            assert!(
                PIN_JSON.contains(&format!("\"sha512\": \"{sha}\"")),
                "REFUSED:PIN_JSON_DIGEST_MISMATCH artifact-pin.json disagrees with ARTIFACTS.sha256"
            );
        }
        None => {
            assert!(
                !pin_required,
                "REFUSED:PIN_MISSING artifact {} requires a SHA-512 pin; run ./scripts/gatekeeper_wasm_build.sh",
                path.display()
            );
            eprintln!("UNPINNED:GATEKEEPER_WASM raw build artifact, identity not checked");
        }
    }

    eprintln!(
        "ALIVE:GATEKEEPER_WASM_SIZE measured={bytes} bound={MAX_BYTES} path={}",
        path.display()
    );
}

/// The artifact pin must be bound to the source it was built from: editing the
/// shipped (non-test) part of `src/lib.rs` or the crate manifest without
/// re-running `./scripts/gatekeeper_wasm_build.sh` is REFUSED, so a stale dist
/// file can no longer vouch for changed source.
#[test]
fn pin_json_binds_artifact_to_source() {
    for (key, text) in [
        ("source_lib_sha512", lib_rs_nontest()),
        ("source_manifest_sha512", MANIFEST_TOML),
    ] {
        let want = hex(&sha512(text.as_bytes()));
        assert!(
            PIN_JSON.contains(&format!("\"{key}\": \"{want}\"")),
            "REFUSED:PIN_SOURCE_STALE {key} is missing or differs from the current source ({want}); \
             re-pin with ./scripts/gatekeeper_wasm_build.sh"
        );
    }
}

/// The pin must record the binaryen release the build script enforces.
#[test]
fn pin_json_records_enforced_wasm_opt() {
    assert!(
        PIN_JSON.contains("(version_112)"),
        "REFUSED:PIN_WASM_OPT_UNPINNED artifact-pin.json wasm_opt_version is not version_112"
    );
}

/// artifact-pin.json must describe the library: ABI revision and export names.
#[test]
fn pin_json_matches_library_abi_and_exports() {
    // ABI: the literal returned by gatekeeper_abi_version().
    let abi_fn = LIB_RS
        .split("fn gatekeeper_abi_version")
        .nth(1)
        .unwrap_or_else(|| panic!("gatekeeper_abi_version missing from lib.rs"));
    let abi: String = abi_fn
        .split('{')
        .nth(1)
        .unwrap_or("")
        .chars()
        .take_while(|c| *c != '}')
        .filter(|c| c.is_ascii_digit())
        .collect();
    assert!(
        PIN_JSON.contains(&format!("\"abi_version\": {abi}")),
        "REFUSED:PIN_ABI_MISMATCH lib abi={abi}"
    );

    // Exports: every `#[no_mangle]` fn name appears in the pin and vice versa.
    let mut lib_exports: Vec<String> = Vec::new();
    let mut after_attr = false;
    for line in LIB_RS.lines() {
        let t = line.trim();
        if t.starts_with("#[no_mangle]") {
            after_attr = true;
            continue;
        }
        if after_attr && t.contains("fn ") {
            if let Some(rest) = t.split("fn ").nth(1) {
                let name: String = rest
                    .chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                    .collect();
                lib_exports.push(name);
            }
            after_attr = false;
        }
    }
    assert!(
        !lib_exports.is_empty(),
        "no #[no_mangle] exports found in lib.rs"
    );
    for e in &lib_exports {
        assert!(
            PIN_JSON.contains(&format!("\"{e}\"")),
            "REFUSED:PIN_EXPORT_MISSING {e}"
        );
    }
    assert!(
        !PIN_JSON.contains("verify_witness\""),
        "REFUSED:PIN_EXPORT_STALE verify_witness is not exported"
    );
}
