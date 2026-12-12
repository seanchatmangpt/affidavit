//! Registry and artifact court.
//!
//! 1. `registry/capability-registry.json` (rendered from the ontology) equals
//!    what the module itself reports through `capabilities` and `abi_meta`.
//! 2. The compiled module exports exactly the rendered symbol set and imports
//!    WASI only.
//! 3. The module under test (`AFFIDAVIT_WASM` or the harness build) always equals
//!    the `registry/ARTIFACTS.sha256` pin in size and digest. A missing or
//!    placeholder pin, or an unsupported digest length, panics; nothing skips.
//! 4. The registry pin equals the sha256 of `capability-registry.json`, and
//!    `artifact-pin.json` agrees with `ARTIFACTS.sha256`.
#![cfg(not(target_arch = "wasm32"))]

use affidavit_wasm::abi::call;
use affidavit_wasm::abi_meta::{
    ABI_VERSION, CRATE_NAME, ERROR_CODES, EXPORT_PREFIX, MAX_JSON_DEPTH, MAX_REQUEST_BYTES, OPS,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256, Sha512};

mod common;

const REGISTRY: &str = include_str!("../registry/capability-registry.json");
const ARTIFACTS: &str = include_str!("../registry/ARTIFACTS.sha256");
const ARTIFACT_PIN_JSON: &str = include_str!("../registry/artifact-pin.json");

fn registry() -> Value {
    serde_json::from_str(REGISTRY).expect("registry parses")
}

#[test]
fn registry_equals_the_modules_own_capabilities() {
    let reg = registry();
    let caps: Value = serde_json::from_slice(&call(br#"{"op":"capabilities"}"#)).unwrap();
    assert_eq!(reg["schema"], "wasi-json-abi.capability-registry/1");
    assert_eq!(reg["crate"], CRATE_NAME);
    assert_eq!(reg["abi_version"], ABI_VERSION);
    assert_eq!(reg["abi_version"], caps["abi_version"]);
    let reg_ops: Vec<&str> = reg["ops"]
        .as_array()
        .unwrap()
        .iter()
        .map(|o| o["name"].as_str().unwrap())
        .collect();
    assert_eq!(reg_ops, OPS);
    // The module advertises the served subset under `ops` and the typed-retired
    // remainder under `retired_ops`; together they are exactly the generated
    // op table (no dangling name, no unlisted op), each in table order.
    let names = |key: &str| -> Vec<String> {
        caps[key]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|o| o.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default()
    };
    let (live, retired) = (names("ops"), names("retired_ops"));
    let live_in_table_order: Vec<&str> = OPS
        .iter()
        .copied()
        .filter(|o| live.iter().any(|l| l == o))
        .collect();
    assert_eq!(
        live_in_table_order, live,
        "advertised ops are not a table-ordered subset"
    );
    for op in OPS {
        assert!(
            live.iter().chain(retired.iter()).any(|n| n == op),
            "table op `{op}` is neither served nor listed as retired"
        );
    }
    assert!(
        live.iter().all(|l| !retired.contains(l)),
        "an op is both live and retired"
    );
    assert_eq!(live.len() + retired.len(), OPS.len());
    assert_eq!(reg["error_codes"], json!(ERROR_CODES));
    assert_eq!(caps["error_codes"], json!(ERROR_CODES));
    assert_eq!(
        reg["limits"]["max_request_bytes"],
        caps["limits"]["max_request_bytes"]
    );
    assert_eq!(reg["limits"]["max_request_bytes"], MAX_REQUEST_BYTES);
    assert_eq!(
        reg["limits"]["max_json_depth"],
        caps["limits"]["max_json_depth"]
    );
    assert_eq!(reg["limits"]["max_json_depth"], MAX_JSON_DEPTH);
    assert_eq!(reg["imports_policy"], "wasi_snapshot_preview1");
}

#[test]
fn compiled_module_exports_the_registry_symbols_and_imports_wasi_only() {
    // Drives the real build (or AFFIDAVIT_WASM) so the rendered export set is
    // witnessed on the deployed subject, not on the source.
    let _host = common::Host::new();
    let bytes = std::fs::read(common::wasm_path()).unwrap();
    let engine = wasmi::Engine::default();
    let module = wasmi::Module::new(&engine, &bytes[..]).unwrap();
    let mut exports: Vec<String> = module
        .exports()
        .filter(|e| e.ty().func().is_some())
        .map(|e| e.name().to_string())
        .filter(|n| n.starts_with(EXPORT_PREFIX))
        .collect();
    exports.sort();
    let mut want: Vec<String> = registry()["exports"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect();
    want.sort();
    assert_eq!(exports, want);
    for i in module.imports() {
        assert_eq!(i.module(), "wasi_snapshot_preview1");
    }
}

/// One parsed `ARTIFACTS.sha256` line: `<kind> <digest> <bytes|-> <name>`.
struct PinLine {
    digest: String,
    size: String,
    name: String,
}

/// The line of `kind`. A missing or duplicated line is a panic: this court never skips.
fn pin_line(kind: &str) -> PinLine {
    let mut found: Vec<PinLine> = Vec::new();
    for l in ARTIFACTS.lines() {
        let t = l.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        let f: Vec<&str> = t.split_whitespace().collect();
        assert_eq!(f.len(), 4, "malformed ARTIFACTS.sha256 line: {t:?}");
        if f[0] == kind {
            found.push(PinLine {
                digest: f[1].to_string(),
                size: f[2].to_string(),
                name: f[3].to_string(),
            });
        }
    }
    assert_eq!(
        found.len(),
        1,
        "ARTIFACTS.sha256 must carry exactly one `{kind}` pin line; found {}",
        found.len()
    );
    found.remove(0)
}

fn hex_of(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Panics on a placeholder (non-hex, or all one digit such as an all-zero skeleton).
fn assert_real_hex_digest(label: &str, d: &str) {
    assert!(
        d.chars().all(|c| c.is_ascii_hexdigit()),
        "{label}: pin `{d}` is a placeholder (not hex)"
    );
    let first = d.chars().next();
    assert!(
        d.chars().any(|c| Some(c) != first),
        "{label}: pin `{d}` is a placeholder (single repeated digit)"
    );
}

/// Digest of `bytes` under the algorithm the pin's length names: 64 hex chars is SHA-256,
/// 128 is SHA-512. Any other length is a panic (never a silent `None`).
fn digest_by_pin_length(label: &str, pin: &str, bytes: &[u8]) -> String {
    match pin.len() {
        64 => hex_of(&Sha256::digest(bytes)),
        128 => hex_of(&Sha512::digest(bytes)),
        n => {
            panic!("{label}: pin has {n} hex chars; only SHA-256 (64) and SHA-512 (128) are lawful")
        }
    }
}

#[test]
fn pinned_artifact_matches_the_built_module() {
    // Never skips: the module is the AFFIDAVIT_WASM prebuilt one or the one the
    // harness builds; either way the pin is compared.
    let pin = pin_line("wasm");
    assert_real_hex_digest("wasm", &pin.digest);
    let size: usize = pin.size.parse().unwrap_or_else(|_| {
        panic!(
            "wasm pin size `{}` is a placeholder (not a byte count)",
            pin.size
        )
    });
    assert!(size > 0, "wasm pin size is zero: placeholder");
    let path = common::wasm_path();
    assert!(
        path.ends_with(&pin.name),
        "pin names {} but the module under test is {}",
        pin.name,
        path.display()
    );
    let bytes = std::fs::read(path).expect("read the wasm module under test");
    assert_eq!(
        bytes.len(),
        size,
        "pinned size differs: rebuild changed the module"
    );
    let got = digest_by_pin_length("wasm", &pin.digest, &bytes);
    assert_eq!(
        got, pin.digest,
        "module digest differs from registry/ARTIFACTS.sha256; if the change is \
         intended, rebuild with --locked and update the pin"
    );
}

#[test]
fn pin_parser_refuses_placeholders_and_foreign_digest_lengths() {
    // Positive controls for the court itself: the helpers must be able to fail.
    let zeros = std::panic::catch_unwind(|| assert_real_hex_digest("t", &"0".repeat(64)));
    assert!(zeros.is_err(), "an all-zero pin was accepted as real");
    let word = std::panic::catch_unwind(|| assert_real_hex_digest("t", "REPLACE_ME"));
    assert!(word.is_err(), "a non-hex pin was accepted as real");
    let short = std::panic::catch_unwind(|| digest_by_pin_length("t", &"ab".repeat(20), b"x"));
    assert!(short.is_err(), "a 40-char digest was accepted");
    // Both lawful lengths compute the standard digest of a known input.
    assert_eq!(
        digest_by_pin_length("t", &"ab".repeat(32), b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(
        digest_by_pin_length("t", &"ab".repeat(64), b"abc"),
        "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a\
         2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
    );
}

#[test]
fn registry_pin_matches_the_registry_file() {
    let pin = pin_line("registry");
    let hex = pin
        .digest
        .strip_prefix("sha512:")
        .unwrap_or_else(|| panic!("registry pin `{}` lacks the sha512: prefix", pin.digest));
    assert_real_hex_digest("registry", hex);
    assert_eq!(hex.len(), 128, "registry pin must be SHA-512");
    assert_eq!(pin.name, "capability-registry.json");
    assert_eq!(
        hex_of(&Sha512::digest(REGISTRY.as_bytes())),
        hex,
        "registry/capability-registry.json differs from its ARTIFACTS.sha256 pin"
    );
}

#[test]
fn artifact_pin_json_agrees_with_artifacts_sha256() {
    // Two pin documents must describe the same module and registry.
    let doc: Value = serde_json::from_str(ARTIFACT_PIN_JSON).expect("artifact-pin.json parses");
    let wasm = pin_line("wasm");
    let registry = pin_line("registry");
    assert_eq!(doc["schema"], "affidavit.wasm-pin/2");
    assert_eq!(doc["name"], wasm.name.as_str());
    assert_eq!(
        doc["sha512"],
        wasm.digest.as_str(),
        "artifact-pin.json sha512 conflicts"
    );
    assert_eq!(
        doc["bytes"].as_u64().map(|n| n.to_string()),
        Some(wasm.size.clone()),
        "artifact-pin.json bytes conflicts with ARTIFACTS.sha256"
    );
    assert_eq!(
        doc["registry_sha512"]
            .as_str()
            .map(|s| format!("sha512:{s}")),
        Some(registry.digest),
        "artifact-pin.json registry_sha512 conflicts with ARTIFACTS.sha256"
    );
    assert_eq!(doc["abi_version"], ABI_VERSION);
    assert_eq!(doc["crate"], CRATE_NAME);
}
