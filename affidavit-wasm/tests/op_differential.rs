//! Differential court: every `registry/op-examples.json` request (the ontology's
//! example per op) answers **byte-identically** natively (rlib) and inside the
//! compiled wasm module, and no example is vacuous (each op is exercised).
//! Real wasmi, no mocks. Also pins forward-compat and typed limit behaviour.
#![cfg(not(target_arch = "wasm32"))]

mod common;

use affidavit_wasm::abi::call;
use affidavit_wasm::abi_meta::{ERROR_CODES, MAX_JSON_DEPTH, MAX_REQUEST_BYTES, OPS};
use common::Host;
use serde_json::{json, Value};

const EXAMPLES: &str = include_str!("../registry/op-examples.json");

fn examples() -> Vec<(String, Value)> {
    let doc: Value = serde_json::from_str(EXAMPLES).expect("op-examples.json parses");
    doc["examples"]
        .as_array()
        .expect("examples array")
        .iter()
        .map(|e| (e["op"].as_str().unwrap().to_string(), e["request"].clone()))
        .collect()
}

#[test]
fn every_op_has_exactly_one_example_and_it_dispatches_that_op() {
    let ex = examples();
    let names: Vec<&str> = ex.iter().map(|(o, _)| o.as_str()).collect();
    assert_eq!(names, OPS, "examples must cover OPS, in order");
    for (op, req) in &ex {
        assert_eq!(req["op"], json!(op), "example for {op} requests another op");
    }
}

#[test]
fn native_and_wasm_are_byte_identical_over_every_example() {
    let mut h = Host::new();
    // Retired ops are named by the module itself (not pasted here): their
    // example answers a typed `malformed` refusal, every other example works.
    let caps = h.call(json!({"op": "capabilities"}));
    let retired: Vec<String> = caps["retired_ops"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|o| o.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    let mut served = 0usize;
    for (op, req) in examples() {
        let raw = serde_json::to_vec(&req).unwrap();
        let wasm = h.call_raw(&raw);
        assert_eq!(wasm, call(&raw), "native vs wasm diverged on op `{op}`");
        let v: Value = serde_json::from_slice(&wasm).unwrap();
        if retired.contains(&op) {
            assert_eq!(v["ok"], false, "retired op `{op}` must refuse: {v}");
            assert_eq!(v["error"]["code"], "malformed", "{v}");
            continue;
        }
        assert_eq!(
            v["ok"], true,
            "example for `{op}` must be a working request: {v}"
        );
        assert_eq!(v["op"], json!(op));
        served += 1;
    }
    assert!(
        served >= 1,
        "no served example was exercised: vacuous court"
    );
}

#[test]
fn assemble_then_verify_is_byte_identical_across_targets() {
    // A receipt the module itself sealed (no pasted digests) round-trips
    // through verify on both targets, and a one-field mutation is rejected
    // on both with the same bytes.
    let mut h = Host::new();
    let assemble = json!({"op": "assemble", "events": [
        {"event_type": "build", "payload": "compile", "objects": ["repo:git:main"]},
        {"event_type": "test", "payload": "unit"},
    ]});
    let raw = serde_json::to_vec(&assemble).unwrap();
    let wasm_sealed = h.call_raw(&raw);
    assert_eq!(wasm_sealed, call(&raw), "assemble diverged across targets");
    let sealed: Value = serde_json::from_slice(&wasm_sealed).unwrap();
    assert_eq!(sealed["ok"], true, "{sealed}");
    assert_eq!(sealed["chain_hash"].as_str().map(str::len), Some(128));

    let verify = json!({"op": "verify", "receipt": sealed["receipt"].clone()});
    let raw = serde_json::to_vec(&verify).unwrap();
    let wasm_v = h.call_raw(&raw);
    assert_eq!(wasm_v, call(&raw), "verify diverged across targets");
    let v: Value = serde_json::from_slice(&wasm_v).unwrap();
    assert_eq!(v["accepted"], true, "{v}");

    let mut mutated = sealed["receipt"].clone();
    mutated["events"][1]["event_type"] = json!("tampered");
    let raw = serde_json::to_vec(&json!({"op": "verify", "receipt": mutated})).unwrap();
    let wasm_bad = h.call_raw(&raw);
    assert_eq!(
        wasm_bad,
        call(&raw),
        "tampered verify diverged across targets"
    );
    let bad: Value = serde_json::from_slice(&wasm_bad).unwrap();
    assert_eq!(bad["accepted"], false, "{bad}");
    assert!(
        bad["reason"]
            .as_str()
            .unwrap()
            .starts_with("chain_integrity:"),
        "{bad}"
    );
}

#[test]
fn forward_compat_unknown_fields_tolerated_unknown_op_typed() {
    let mut h = Host::new();
    let base = json!({"op": "commit", "payload": "x"});
    let mut extended = base.clone();
    extended["from_the_future"] = json!({"nested": [1, 2, 3]});
    let (a, b) = (h.call(base), h.call(extended));
    assert_eq!(a, b, "an unknown extra request field changed the answer");

    let r = h.call(json!({"op": "op_from_the_future"}));
    assert_eq!(r["ok"], false);
    assert_eq!(r["error"]["code"], "unknown_op");
}

#[test]
fn limits_are_typed_in_wasm_and_never_trap() {
    let mut h = Host::new();

    // Depth: refused with a typed error, identical to native.
    let deep = format!(
        "{}{}",
        "[".repeat(MAX_JSON_DEPTH + 1),
        "]".repeat(MAX_JSON_DEPTH + 1)
    );
    let out = h.call_raw(deep.as_bytes());
    assert_eq!(out, call(deep.as_bytes()));
    let r: Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(r["error"]["code"], "too_deep");
    assert_eq!(r["error"]["limit"], "json_depth");
    assert_eq!(r["error"]["max"], MAX_JSON_DEPTH);

    // alloc over the request limit returns null (0), and calling on that null
    // buffer yields a typed response instead of a trap.
    let ptr = h
        .alloc
        .call(&mut h.store, (MAX_REQUEST_BYTES as u32) + 1)
        .unwrap();
    assert_eq!(ptr, 0, "alloc over the limit must return null");
    let packed = h.call.call(&mut h.store, (0, 0)).unwrap();
    let (out_ptr, out_len) = ((packed >> 32) as u32, (packed & 0xffff_ffff) as u32);
    let mut buf = vec![0u8; out_len as usize];
    h.memory.read(&h.store, out_ptr as usize, &mut buf).unwrap();
    h.free.call(&mut h.store, (out_ptr, out_len)).unwrap();
    let r: Value = serde_json::from_slice(&buf).unwrap();
    assert_eq!(r["error"]["code"], "missing_buffer");

    // An oversize length on any pointer is refused typed, buffer untouched.
    let packed = h
        .call
        .call(&mut h.store, (8, (MAX_REQUEST_BYTES as u32) + 1))
        .unwrap();
    let (out_ptr, out_len) = ((packed >> 32) as u32, (packed & 0xffff_ffff) as u32);
    let mut buf = vec![0u8; out_len as usize];
    h.memory.read(&h.store, out_ptr as usize, &mut buf).unwrap();
    h.free.call(&mut h.store, (out_ptr, out_len)).unwrap();
    let r: Value = serde_json::from_slice(&buf).unwrap();
    assert_eq!(r["error"]["code"], "too_large");
    assert_eq!(r["error"]["observed"], MAX_REQUEST_BYTES + 1);

    // Still healthy afterwards.
    assert_eq!(h.call(json!({"op": "capabilities"}))["ok"], true);
}

#[test]
fn every_error_code_the_module_emits_is_declared() {
    let mut h = Host::new();
    for raw in [
        &b"junk"[..],
        b"{}",
        br#"{"op":"nope"}"#,
        br#"{"op":"verify"}"#,
        br#"{"op":"assemble","events":[{"event_type":"x"}]}"#,
        br#"{"op":"pqc_assemble","events":[{"event_type":"x","payload":"p"}],"ml_dsa_sig_hex":"00","ml_dsa_pk_hex":"00"}"#,
        br#"{"op":"verify_signature_input"}"#,
    ] {
        let r: Value = serde_json::from_slice(&h.call_raw(raw)).unwrap();
        let code = r["error"]["code"].as_str().unwrap();
        assert!(ERROR_CODES.contains(&code), "undeclared code `{code}`");
    }
}
