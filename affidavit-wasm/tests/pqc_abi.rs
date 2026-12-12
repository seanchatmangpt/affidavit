//! Host-side PQC ABI courts: real FIPS 204 (ML-DSA-87) keys generated in-test
//! through `affidavit_core::pqc`, exercised through the JSON ABI export path
//! (`abi::call`), plus the compiled wasm module through the real wasmi
//! runtime for the differential check. Real collaborators, no mocks: genuine
//! signatures are accepted; a single flipped bit is refused.
#![cfg(not(target_arch = "wasm32"))]

mod common;

use affidavit_core::pqc::{mldsa87_keygen, mldsa87_sign, MlDsa87Secret, SignMode};
use affidavit_wasm::abi::call;
use serde_json::{json, Value};

/// Deterministic 32-byte seed for the in-test key (FIPS 204 ML-DSA-87).
const SEED: [u8; 32] = [7u8; 32];

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Real ML-DSA-87 keypair from the external-crate-backed core seam.
fn keypair() -> (Vec<u8>, MlDsa87Secret) {
    let (sk, pk) = mldsa87_keygen(&SEED);
    (pk.to_vec(), sk)
}

/// Deterministic signature under an explicit context (empty for the ABI default).
fn sign(sk: &MlDsa87Secret, msg: &[u8], ctx: &[u8]) -> Vec<u8> {
    mldsa87_sign(sk, msg, ctx, SignMode::Deterministic).expect("ML-DSA-87 signs")
}

fn run(req: Value) -> (Value, Vec<u8>) {
    let raw = serde_json::to_vec(&req).expect("request serializes");
    let out = call(&raw);
    (serde_json::from_slice(&out).expect("response is JSON"), out)
}

/// The compact JSON bytes of the events array - exactly what `pqc_assemble`
/// binds the ML-DSA-87 verdict to.
fn bound_bytes(events: &Value) -> Vec<u8> {
    serde_json::to_vec(events).expect("events serialize")
}

#[test]
fn pqc_verify_accepts_a_genuine_signature_over_the_export_path() {
    let (pk, sk) = keypair();
    let sig = sign(&sk, b"envelope bytes", b"");
    let (r, _) = run(json!({
        "op": "pqc_verify",
        "msg": "envelope bytes",
        "sig_hex": hex_encode(&sig),
        "pk_hex": hex_encode(&pk),
        "profile": "pqc",
    }));
    assert_eq!(r["ok"], true, "{r}");
    assert_eq!(r["accepted"], true);
    assert_eq!(r["algorithm"], "ML-DSA-87");
    assert_eq!(r["profile"], "pqc");
    assert!(r.get("refusal").is_none());
}

#[test]
fn pqc_verify_refuses_a_single_flipped_bit() {
    let (pk, sk) = keypair();
    let mut sig = sign(&sk, b"envelope bytes", b"");
    sig[0] ^= 0x01;
    let (r, _) = run(json!({
        "op": "pqc_verify",
        "msg_hex": hex_encode(b"envelope bytes"),
        "sig_hex": hex_encode(&sig),
        "pk_hex": hex_encode(&pk),
    }));
    assert_eq!(r["ok"], true, "{r}");
    assert_eq!(r["accepted"], false);
    assert_eq!(r["refusal"], "BadSignature");
}

#[test]
fn pqc_verify_refuses_cross_key_and_malformed_inputs_without_panicking() {
    let (pk, sk) = keypair();
    let sig = sign(&sk, b"envelope bytes", b"");
    // Signature over a different message.
    let (r, _) = run(json!({
        "op": "pqc_verify",
        "msg": "another message",
        "sig_hex": hex_encode(&sig),
        "pk_hex": hex_encode(&pk),
    }));
    assert_eq!(r["accepted"], false);
    // Malformed signature length collapses to a refusal, never a trap.
    let (r, _) = run(json!({
        "op": "pqc_verify",
        "msg": "envelope bytes",
        "sig_hex": "00",
        "pk_hex": hex_encode(&pk),
    }));
    assert_eq!(r["ok"], true);
    assert_eq!(r["accepted"], false);
    // Malformed hex is a typed ABI error, not a panic.
    let (r, _) = run(json!({
        "op": "pqc_verify",
        "msg": "envelope bytes",
        "sig_hex": "zz",
        "pk_hex": hex_encode(&pk),
    }));
    assert_eq!(r["ok"], false);
    assert_eq!(r["error"]["code"], "bad_field");
    // Unknown profile value is typed.
    let (r, _) = run(json!({
        "op": "pqc_verify",
        "msg": "envelope bytes",
        "sig_hex": hex_encode(&sig),
        "pk_hex": hex_encode(&pk),
        "profile": "lattice-max",
    }));
    assert_eq!(r["error"]["code"], "bad_field");
    // Removed profiles (hybrid, dual) are refused as unknown values.
    for removed in ["hybrid", "pqc(dual)", "pqc(slh-dsa-sha2-128s)"] {
        let (r, _) = run(json!({
            "op": "pqc_verify",
            "msg": "envelope bytes",
            "sig_hex": hex_encode(&sig),
            "pk_hex": hex_encode(&pk),
            "profile": removed,
        }));
        assert_eq!(r["error"]["code"], "bad_field", "{removed}");
    }
}

#[test]
fn classical_profile_skips_the_pq_check() {
    let (r, _) = run(json!({
        "op": "pqc_verify",
        "msg": "envelope bytes",
        "sig_hex": "00",
        "pk_hex": "00",
        "profile": "classical",
    }));
    assert_eq!(r["ok"], true);
    assert_eq!(r["accepted"], true);
}

#[test]
fn pqc_assemble_seals_and_binds_the_mldsa87_verdict() {
    let (pk, sk) = keypair();
    let events = json!([{"event_type": "build", "payload": "pqc-sealed"}]);
    let sig = sign(&sk, &bound_bytes(&events), b"");
    let (r, _) = run(json!({
        "op": "pqc_assemble",
        "events": events,
        "ml_dsa_sig_hex": hex_encode(&sig),
        "ml_dsa_pk_hex": hex_encode(&pk),
    }));
    assert_eq!(r["ok"], true, "{r}");
    assert_eq!(r["pqc"]["accepted"], true);
    assert_eq!(r["pqc"]["algorithm"], "ML-DSA-87");
    assert_eq!(r["pqc"]["profile"], "pqc");
    // The seal itself went through the same path as `assemble`.
    let (v, _) = run(json!({"op": "verify", "receipt": r["receipt"].clone()}));
    assert_eq!(v["accepted"], true, "{v}");
}

#[test]
fn pqc_assemble_refuses_the_seal_when_a_bit_flips() {
    let (pk, sk) = keypair();
    let events = json!([{"event_type": "build", "payload": "pqc-sealed"}]);
    let mut sig = sign(&sk, &bound_bytes(&events), b"");
    sig[100] ^= 0x02;
    let (r, _) = run(json!({
        "op": "pqc_assemble",
        "events": events,
        "ml_dsa_sig_hex": hex_encode(&sig),
        "ml_dsa_pk_hex": hex_encode(&pk),
    }));
    assert_eq!(r["ok"], false, "{r}");
    assert_eq!(r["error"]["code"], "pqc_refused");
    assert_eq!(r["error"]["refusal"], "BadSignature");
    assert_eq!(r["error"]["profile"], "pqc");
}

#[test]
fn pqc_assemble_refuses_when_the_events_do_not_match_the_signature() {
    // Signature over one events array, request carries a different one.
    let (pk, sk) = keypair();
    let signed = json!([{"event_type": "build", "payload": "pqc-sealed"}]);
    let sig = sign(&sk, &bound_bytes(&signed), b"");
    let (r, _) = run(json!({
        "op": "pqc_assemble",
        "events": json!([{"event_type": "build", "payload": "tampered"}]),
        "ml_dsa_sig_hex": hex_encode(&sig),
        "ml_dsa_pk_hex": hex_encode(&pk),
    }));
    assert_eq!(r["ok"], false);
    assert_eq!(r["error"]["code"], "pqc_refused");
}

#[test]
fn pqc_assemble_classical_profile_seals_without_a_pq_check() {
    let (r, _) = run(json!({
        "op": "pqc_assemble",
        "events": [{"event_type": "build", "payload": "plain"}],
        "ml_dsa_sig_hex": "00",
        "ml_dsa_pk_hex": "00",
        "pqc_profile": "classical",
    }));
    assert_eq!(r["ok"], true, "{r}");
    assert_eq!(r["pqc"]["profile"], "classical");
    assert_eq!(r["pqc"]["accepted"], true);
}

#[test]
fn pqc_ops_are_advertised_and_differentially_identical_in_wasm() {
    // capabilities advertises the ops and error code.
    let (caps, _) = run(json!({"op": "capabilities"}));
    let ops = caps["ops"].as_array().expect("ops array");
    assert!(ops.contains(&json!("pqc_verify")));
    assert!(ops.contains(&json!("pqc_assemble")));
    assert!(caps["error_codes"]
        .as_array()
        .expect("error_codes array")
        .contains(&json!("pqc_refused")));

    // The exact registry example requests are byte-identical natively and in
    // the real compiled wasm module (wasmi).
    let doc: Value =
        serde_json::from_str(include_str!("../registry/op-examples.json")).expect("examples parse");
    let mut host = common::Host::new();
    let mut seen = 0usize;
    for ex in doc["examples"].as_array().expect("examples array") {
        let op = ex["op"].as_str().expect("example op");
        if !op.starts_with("pqc_") {
            continue;
        }
        let raw = serde_json::to_vec(&ex["request"]).expect("request serializes");
        let in_wasm = host.call_raw(&raw);
        assert_eq!(in_wasm, call(&raw), "native vs wasm diverged on `{op}`");
        let v: Value = serde_json::from_slice(&in_wasm).expect("response is JSON");
        assert!(v["ok"].is_boolean(), "typed envelope for `{op}`: {v}");
        seen += 1;
    }
    assert!(
        seen >= 1,
        "registry carries no pqc_ example to differential-test"
    );
}

/// The registry examples only carry `classical` PQC requests, which skip the PQ check by
/// design. This court sends REAL ML-DSA-87 requests (accept, flipped bit, wrong message,
/// wrong ctx, tampered assemble) through the compiled wasm module and demands byte-identical
/// answers to the native path, so a wasm32-only break in the verify path cannot hide.
#[test]
fn real_mldsa87_requests_are_byte_identical_in_wasm_and_native() {
    let (pk, sk) = keypair();
    let sig = sign(&sk, b"envelope bytes", b"");
    let ctx_sig = sign(&sk, b"envelope bytes", b"affidavit-core/seal/v2");
    let mut flipped = sig.clone();
    flipped[0] ^= 0x01;
    let events = json!([{"event_type": "build", "payload": "pqc-sealed"}]);
    let asm_sig = sign(&sk, &bound_bytes(&events), b"");
    let mut asm_flipped = asm_sig.clone();
    asm_flipped[100] ^= 0x02;

    let verify = |msg: &str, sig: &[u8], ctx: Option<&str>| {
        let mut v = json!({
            "op": "pqc_verify", "msg": msg,
            "sig_hex": hex_encode(sig), "pk_hex": hex_encode(&pk), "profile": "pqc",
        });
        if let Some(c) = ctx {
            v["ctx"] = json!(c);
        }
        v
    };
    let assemble = |sig: &[u8]| {
        json!({
            "op": "pqc_assemble", "events": events,
            "ml_dsa_sig_hex": hex_encode(sig), "ml_dsa_pk_hex": hex_encode(&pk),
        })
    };
    // (name, request, expected accepted-or-ok verdict)
    let cases: Vec<(&str, Value, bool)> = vec![
        ("genuine", verify("envelope bytes", &sig, None), true),
        (
            "flipped bit",
            verify("envelope bytes", &flipped, None),
            false,
        ),
        (
            "wrong message",
            verify("another message", &sig, None),
            false,
        ),
        (
            "ctx match",
            verify("envelope bytes", &ctx_sig, Some("affidavit-core/seal/v2")),
            true,
        ),
        (
            "ctx missing",
            verify("envelope bytes", &ctx_sig, None),
            false,
        ),
        (
            "ctx wrong",
            verify("envelope bytes", &ctx_sig, Some("affidavit-core/seal/v1")),
            false,
        ),
        ("assemble genuine", assemble(&asm_sig), true),
        ("assemble flipped", assemble(&asm_flipped), false),
    ];
    let mut host = common::Host::new();
    for (name, req, want) in cases {
        let raw = serde_json::to_vec(&req).expect("request serializes");
        let in_wasm = host.call_raw(&raw);
        assert_eq!(
            in_wasm,
            call(&raw),
            "native vs wasm diverged on real-key case `{name}`"
        );
        let v: Value = serde_json::from_slice(&in_wasm).expect("response is JSON");
        let got = if req["op"] == "pqc_assemble" {
            v["ok"] == true && v["pqc"]["accepted"] == true
        } else {
            v["ok"] == true && v["accepted"] == true
        };
        assert_eq!(got, want, "`{name}` verdict wrong inside wasm: {v}");
    }
}

/// The classical profile is an explicit, host-visible downgrade: it must never claim the
/// ML-DSA-87 algorithm it did not run, so a host keying on `algorithm` cannot be fooled.
#[test]
fn classical_profile_never_claims_the_pq_algorithm() {
    let (r, _) = run(json!({
        "op": "pqc_verify", "msg": "envelope bytes",
        "sig_hex": "00", "pk_hex": "00", "profile": "classical",
    }));
    assert_eq!(r["profile"], "classical", "{r}");
    assert_ne!(
        r["algorithm"], "ML-DSA-87",
        "classical skip claims the PQ algorithm: {r}"
    );
    let (g, _) = run(json!({
        "op": "pqc_verify", "msg": "envelope bytes",
        "sig_hex": "00", "pk_hex": "00", "profile": "pqc",
    }));
    assert_eq!(
        g["accepted"], false,
        "garbage must not pass the default profile: {g}"
    );
}

/// Context-string divergence: ctx-signed ML-DSA-87 fails empty-ctx verify and
/// succeeds under the matching `ctx` field.
#[test]
fn pqc_verify_context_string_divergence_court() {
    let (pk, sk) = keypair();
    let msg = &[0xABu8; 32];
    let sig = sign(&sk, msg, b"affidavit-core/seal/v2");

    // Matching ctx -> ACCEPT.
    let (ok, _) = run(json!({
        "op": "pqc_verify",
        "msg_hex": hex_encode(msg),
        "ctx": "affidavit-core/seal/v2",
        "sig_hex": hex_encode(&sig),
        "pk_hex": hex_encode(&pk),
        "profile": "pqc",
    }));
    assert_eq!(ok["ok"], true, "{ok}");
    assert_eq!(ok["accepted"], true, "{ok}");

    // Empty ctx (historical default) -> REFUSE.
    let (empty, _) = run(json!({
        "op": "pqc_verify",
        "msg_hex": hex_encode(msg),
        "sig_hex": hex_encode(&sig),
        "pk_hex": hex_encode(&pk),
        "profile": "pqc",
    }));
    assert_eq!(empty["ok"], true, "{empty}");
    assert_eq!(empty["accepted"], false, "{empty}");
    assert_eq!(empty["refusal"], "BadSignature");

    // Wrong ctx -> REFUSE.
    let (wrong, _) = run(json!({
        "op": "pqc_verify",
        "msg_hex": hex_encode(msg),
        "ctx": "affidavit-core/seal/v1",
        "sig_hex": hex_encode(&sig),
        "pk_hex": hex_encode(&pk),
        "profile": "pqc",
    }));
    assert_eq!(wrong["ok"], true, "{wrong}");
    assert_eq!(wrong["accepted"], false, "{wrong}");
    assert_eq!(wrong["refusal"], "BadSignature");
}
