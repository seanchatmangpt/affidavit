//! Runs the *compiled* WebAssembly module in a real wasm runtime (wasmi) and
//! drives it through the JSON ABI exactly as a host such as Wasmex would. Set
//! `AFFIDAVIT_WASM` to test a prebuilt module; otherwise the module is built
//! once into `target/wasm-abi`.
//!
//! Receipts are NOT read from pasted literals. The expected receipt is derived
//! here by an independent oracle (`affidavit_core::digest::sha512` over the
//! documented chain law: `h0 = sha512(seed)`, `hn = sha512(h(n-1).hex ||
//! canonical(event_n))`), so passing means the wasm module agrees with the
//! SHA-512 law, not merely with itself.
#![cfg(not(target_arch = "wasm32"))]

mod common;

use affidavit_core::digest::{sha512, sha512_domain};
use common::Host;
use serde_json::{json, Value};

/// Genesis seed of the SHA-512 generation (v26.12.8).
const GENESIS_SEED: &str = "affidavit-v26.12.8-genesis";
/// Domain tag of the `jcs_canonicalize` commitment.
const JCS_DOMAIN_TAG: &[u8] = b"affidavit.crypto-trust-plane.v2";

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn sha512_hex(bytes: &[u8]) -> String {
    hex(&sha512(bytes))
}

/// One oracle event in canonical (alphabetical-key) form.
fn oracle_event(i: u64, event_type: &str, object: Value, payload: &str) -> Value {
    json!({
        "event_type": event_type,
        "id": format!("evt-{i}"),
        "objects": [object],
        "payload_commitment": sha512_hex(payload.as_bytes()),
        "seq": i,
    })
}

/// The three events the `assemble` request below describes.
fn oracle_events() -> Vec<Value> {
    vec![
        oracle_event(
            0,
            "build",
            json!({"id": "repo", "obj_type": "git", "qualifier": "main"}),
            "compile step\n",
        ),
        oracle_event(
            1,
            "test",
            json!({"id": "suite", "obj_type": "test-suite", "qualifier": "unit"}),
            "unit tests\n",
        ),
        oracle_event(
            2,
            "deploy",
            json!({"id": "svc", "obj_type": "service", "qualifier": null}),
            "ship it\n",
        ),
    ]
}

/// Independent recomputation of the rolling SHA-512 chain.
fn oracle_chain(events: &[Value]) -> String {
    let mut acc = sha512_hex(GENESIS_SEED.as_bytes());
    for e in events {
        let mut buf = acc.clone().into_bytes();
        buf.extend(serde_json::to_vec(e).expect("event serializes"));
        acc = sha512_hex(&buf);
    }
    acc
}

fn receipt_of(events: Vec<Value>, chain_hash: &str) -> Value {
    json!({"chain_hash": chain_hash, "events": events, "format_version": "core/v1"})
}

/// The oracle receipt for the three-event request.
fn golden() -> Value {
    let events = oracle_events();
    let chain = oracle_chain(&events);
    receipt_of(events, &chain)
}

fn assemble_request() -> Value {
    json!({"op": "assemble", "events": [
        {"event_type": "build",  "objects": ["repo:git:main"],         "payload": "compile step\n"},
        {"event_type": "test",   "objects": ["suite:test-suite:unit"], "payload": "unit tests\n"},
        {"event_type": "deploy", "objects": ["svc:service"],           "payload": "ship it\n"},
    ]})
}

#[test]
fn exports_the_abi_and_reports_its_release_identity() {
    let mut h = Host::new();
    assert_eq!(h.abi_version.call(&mut h.store, ()).unwrap(), 1);
    let caps = h.call(json!({"op": "capabilities"}));
    assert_eq!(caps["ok"], true);
    assert_eq!(caps["version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(caps["genesis_seed"], GENESIS_SEED);
    assert_eq!(caps["hash"], "sha512");
}

#[test]
fn accepts_an_independently_derived_receipt() {
    let mut h = Host::new();
    let v = h.call(json!({"op": "verify", "receipt": golden()}));
    assert_eq!(v["ok"], true, "{v}");
    assert_eq!(v["accepted"], true, "{v}");
    assert_eq!(v["profile"], "CoreV1");
    assert_eq!(v["reason"], "all stages passed");
    let stages: Vec<&str> = v["outcomes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|o| o["stage"].as_str().unwrap())
        .collect();
    assert_eq!(
        stages,
        [
            "decode",
            "check_format",
            "chain_integrity",
            "continuity",
            "verify_commitments",
            "evaluate_profile"
        ]
    );
    // Digests are SHA-512: 128 lowercase hex chars.
    assert_eq!(golden()["chain_hash"].as_str().unwrap().len(), 128);
}

#[test]
fn rejects_a_tampered_receipt_with_the_exact_reason() {
    let mut h = Host::new();
    let stored = golden()["chain_hash"].as_str().unwrap().to_string();
    let mut events = oracle_events();
    events[1]["event_type"] = json!("tampered");
    let recomputed = oracle_chain(&events);
    assert_ne!(recomputed, stored, "the mutation must move the chain hash");
    let v = h.call(json!({"op": "verify", "receipt": receipt_of(events, &stored)}));
    assert_eq!(v["ok"], true, "{v}");
    assert_eq!(v["accepted"], false);
    assert_eq!(
        v["reason"],
        format!("chain_integrity: chain hash mismatch: stored {stored}, recomputed {recomputed}")
    );
}

#[test]
fn assemble_reproduces_the_independent_oracle_byte_for_byte() {
    let mut h = Host::new();
    let r = h.call(assemble_request());
    assert_eq!(r["ok"], true, "{r}");
    assert_eq!(
        r["receipt"],
        golden(),
        "wasm assemble diverged from the independent SHA-512 oracle"
    );
    assert_eq!(r["chain_hash"], golden()["chain_hash"]);
    // The native rlib answers the same bytes.
    let raw = serde_json::to_vec(&assemble_request()).unwrap();
    assert_eq!(h.call_raw(&raw), affidavit_wasm::abi::call(&raw));
}

#[test]
fn native_and_wasm_answer_byte_identically() {
    // Same request, two targets (native rlib vs compiled wasm32): responses must
    // be identical bytes. Catches float, hasher or ordering drift across targets.
    let mut h = Host::new();
    let requests = [
        json!({"op": "capabilities"}),
        json!({"op": "verify", "receipt": golden()}),
        assemble_request(),
        json!({"op": "commit", "payload": "héllo wörld ✓"}),
        json!({"op": "jcs_canonicalize", "json": "{\"b\":1,\"a\":2}"}),
        json!({"op": "derive_subject_digest", "domain_tag": "affidavit-paid-delivery/v1",
               "subject": "paid-delivery:evt-001"}),
        json!({"op": "verify_signature", "alg": "ES256", "public_key_hex": "00",
               "signature_hex": "00", "signing_input_hex": "72"}),
        json!({"op": "mine", "receipts": [golden()]}),
        json!({"op": "conform", "model": [golden()], "trace": golden()}),
        json!({"op": "verify_signature_input", "envelope_json": "{}",
               "expected_signing_input_hex": "00"}),
        json!({"op": "certify_authzen_evidence"}),
        json!({"op": "certify_spiffe_evidence"}),
        json!({"op": "nope"}),
    ];
    for req in requests {
        let raw = serde_json::to_vec(&req).unwrap();
        assert_eq!(
            h.call_raw(&raw),
            affidavit_wasm::abi::call(&raw),
            "target divergence on {req}"
        );
    }
}

#[test]
fn retired_and_removed_ops_are_typed_refusals_in_the_sandbox() {
    let mut h = Host::new();
    let caps = h.call(json!({"op": "capabilities"}));
    let advertised: Vec<&str> = caps["ops"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    for op in [
        "mine",
        "conform",
        "verify_signature_input",
        "certify_authzen_evidence",
        "certify_spiffe_evidence",
        "smt_absence_verify",
        "smt_inclusion_verify",
        "range_proof_verify",
    ] {
        assert!(!advertised.contains(&op), "`{op}` must not be advertised");
        let r = h.call(json!({"op": op}));
        assert_eq!(r["ok"], false, "{op}: {r}");
        let code = r["error"]["code"].as_str().unwrap();
        if op == "verify_signature_input" {
            // Retired: either dropped from dispatch (unknown_op) or answered
            // as a typed `unsupported` malformed refusal. Never a success.
            let msg = r["error"]["message"].as_str().unwrap_or("");
            assert!(
                code == "unknown_op" || (code == "malformed" && msg.starts_with("unsupported")),
                "{op}: {r}"
            );
        } else {
            assert_eq!(code, "unknown_op", "{op}: {r}");
        }
    }
}

#[test]
fn derives_the_sha512_subject_digest_inside_the_sandbox() {
    let mut h = Host::new();
    let (tag, subject) = ("affidavit-paid-delivery/v1", "paid-delivery:evt-001");
    let mut pre = Vec::new();
    pre.extend_from_slice(tag.as_bytes());
    pre.push(0);
    pre.extend_from_slice(tag.as_bytes());
    pre.push(0);
    pre.extend_from_slice(&(subject.len() as u64).to_be_bytes());
    pre.extend_from_slice(subject.as_bytes());
    let r = h.call(json!({"op": "derive_subject_digest", "domain_tag": tag, "subject": subject}));
    assert_eq!(r["ok"], true, "{r}");
    assert_eq!(r["pre_image_hex"], hex(&pre));
    assert_eq!(r["digest_hex"], sha512_hex(&pre));
    assert_eq!(r["digest_hex"].as_str().unwrap().len(), 128);
}

#[test]
fn canonicalizes_json_with_a_domain_separated_sha512_commitment() {
    let mut h = Host::new();
    let r = h.call(json!({"op": "jcs_canonicalize", "json": "{\"b\":1,\"a\":2}"}));
    assert_eq!(r["ok"], true, "{r}");
    let canon: &[u8] = br#"{"a":2,"b":1}"#;
    assert_eq!(r["canonical_json"], r#"{"a":2,"b":1}"#);
    assert_eq!(
        r["commitment"],
        hex(&sha512_domain(JCS_DOMAIN_TAG, &[canon]))
    );
    assert_ne!(r["commitment"], sha512_hex(canon));
}

#[test]
fn errors_cross_the_boundary_as_structured_json() {
    let mut h = Host::new();
    for (raw, code) in [
        (&b"garbage"[..], "bad_json"),
        (b"{}", "missing_field"),
        (br#"{"op":"nope"}"#, "unknown_op"),
        (b"", "bad_json"),
    ] {
        let r: Value = serde_json::from_slice(&h.call_raw(raw)).unwrap();
        assert_eq!(r["ok"], false);
        assert_eq!(r["error"]["code"], code);
    }
    // The module is still healthy after a run of failures.
    assert_eq!(h.call(json!({"op": "capabilities"}))["ok"], true);
}

#[test]
fn buffers_are_reclaimed_so_memory_does_not_grow_per_call() {
    let mut h = Host::new();
    let req = json!({"op": "verify", "receipt": golden()});
    for _ in 0..50 {
        h.call(req.clone()); // warm up allocator arenas
    }
    let warm = h.memory_pages();
    for _ in 0..2000 {
        assert_eq!(h.call(req.clone())["accepted"], true);
    }
    assert_eq!(
        h.memory_pages(),
        warm,
        "linear memory grew across 2000 identical calls: a buffer is leaking"
    );
}

#[test]
fn large_receipts_verify_inside_the_sandbox() {
    let mut h = Host::new();
    let events: Vec<Value> = (0..2000)
        .map(|i| {
            let ty = ["build", "test", "deploy"][i % 3];
            json!({"event_type": ty, "payload": format!("p{i}")})
        })
        .collect();
    let sealed = h.call(json!({"op": "assemble", "events": events}));
    assert_eq!(sealed["ok"], true);
    let v = h.call(json!({"op": "verify", "receipt": sealed["receipt"]}));
    assert_eq!(v["accepted"], true, "{}", v["reason"]);
}
