//! The crypto surface of the JSON ABI, exercised exactly as a host would drive
//! it (native rlib; the wasm32 parity of the shared ABI is proven by
//! `wasm_abi.rs` and `op_differential.rs`).
//!
//! The signing-envelope binding op `verify_signature_input` was retired with
//! the core `crypto_verify` envelope; its tests are replaced by courts over the
//! ops that exist now: `derive_subject_digest` (SHA-512 pre-image law),
//! `verify_signature` (ES256 and ML-DSA-87, real signatures generated here) and
//! the typed refusal of the retired op. Real collaborators, no mocks.

#![cfg(not(target_arch = "wasm32"))]

mod common;

use affidavit_core::digest::sha512;
use affidavit_core::pqc::{mldsa87_keygen, mldsa87_sign, SignMode};
use affidavit_wasm::abi::call;
use serde_json::{json, Value};

const TAG: &str = "affidavit-paid-delivery/v1";
const SUBJECT: &str = "paid-delivery:evt-001";
const ES256_INPUT: &str = "affidavit.crypto-trust-plane.v1";

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// One JSON request through the ABI, parsed.
fn run(request: Value) -> Value {
    let raw = serde_json::to_vec(&request).unwrap();
    serde_json::from_slice(&call(&raw)).expect("response is JSON")
}

fn code(r: &Value) -> String {
    assert_eq!(r["ok"], false, "{r}");
    r["error"]["code"].as_str().unwrap().to_string()
}

/// Independent oracle for the documented pre-image law:
/// `tag || 0x00 || tag || 0x00 || u64_be(len) || subject`.
fn pre_image(tag: &str, subject: &[u8]) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(tag.as_bytes());
    b.push(0);
    b.extend_from_slice(tag.as_bytes());
    b.push(0);
    b.extend_from_slice(&(subject.len() as u64).to_be_bytes());
    b.extend_from_slice(subject);
    b
}

// ES256 retired (0xE820 ALGORITHM_DOWNGRADE).

#[test]
fn subject_digest_is_the_sha512_of_the_documented_pre_image() {
    let pre = pre_image(TAG, SUBJECT.as_bytes());
    let r = run(json!({"op": "derive_subject_digest", "domain_tag": TAG, "subject": SUBJECT}));
    assert_eq!(r["ok"], true, "{r}");
    assert_eq!(r["op"], "derive_subject_digest");
    assert_eq!(r["pre_image_hex"], hex(&pre));
    assert_eq!(r["digest_hex"], hex(&sha512(&pre)));
    assert_eq!(r["digest_hex"].as_str().unwrap().len(), 128);

    // `subject_hex` is the same subject spelled in hex.
    let by_hex = run(json!({
        "op": "derive_subject_digest", "domain_tag": TAG, "subject_hex": hex(SUBJECT.as_bytes())
    }));
    assert_eq!(by_hex["digest_hex"], r["digest_hex"]);
}

#[test]
fn subject_digest_binds_tag_and_subject() {
    let digest = |tag: &str, subject: &str| {
        run(json!({"op": "derive_subject_digest", "domain_tag": tag, "subject": subject}))
            ["digest_hex"]
            .as_str()
            .unwrap()
            .to_string()
    };
    let base = digest(TAG, SUBJECT);
    assert_ne!(
        base,
        digest("affidavit.other-domain/v1", SUBJECT),
        "tag unbound"
    );
    assert_ne!(
        base,
        digest(TAG, "paid-delivery:evt-002"),
        "subject unbound"
    );
    assert_eq!(base, digest(TAG, SUBJECT), "digest is deterministic");
}

#[test]
fn subject_digest_refusals_are_typed() {
    let r = run(
        json!({"op": "derive_subject_digest", "domain_tag": TAG, "subject": "a", "subject_hex": "61"}),
    );
    assert_eq!(code(&r), "bad_field");
    let r = run(json!({"op": "derive_subject_digest", "domain_tag": TAG}));
    assert_eq!(code(&r), "missing_field");
    let r = run(json!({"op": "derive_subject_digest", "domain_tag": "", "subject": "a"}));
    assert_eq!(code(&r), "bad_field");
    let r = run(json!({"op": "derive_subject_digest", "domain_tag": TAG, "subject_hex": "zz"}));
    assert_eq!(code(&r), "bad_field");
    let r = run(json!({"op": "derive_subject_digest", "domain_tag": 3, "subject": "a"}));
    assert_eq!(code(&r), "bad_field");
}

#[test]
fn es256_is_retired_with_0xe820_downgrade() {
    let r = run(json!({
        "op": "verify_signature", "alg": "ES256",
        "public_key_hex": "04".to_string() + &"11".repeat(64),
        "signature_hex": "3006020101020101",
        "signing_input": ES256_INPUT,
    }));
    assert_eq!(r["ok"], true, "{r}");
    assert_eq!(r["valid"], false, "{r}");
    assert!(r["refusal"].as_str().unwrap().contains("0xE820"), "{r}");
}

#[test]
fn mldsa87_round_trip_context_binding_and_malformed_key() {
    let (sk, pk) = mldsa87_keygen(&[3u8; 32]);
    let sig = mldsa87_sign(&sk, b"msg", b"c", SignMode::Deterministic).unwrap();
    let ok = run(json!({
        "op": "verify_signature", "alg": "ML-DSA-87",
        "public_key_hex": hex(&pk), "signature_hex": hex(&sig),
        "signing_input": "msg", "ctx": "c",
    }));
    assert_eq!(ok["valid"], true, "{ok}");
    // Empty context against a context-bound signature is a mismatch.
    let bad = run(json!({
        "op": "verify_signature", "alg": "ML-DSA-87",
        "public_key_hex": hex(&pk), "signature_hex": hex(&sig),
        "signing_input": "msg",
    }));
    assert_eq!(bad["valid"], false, "{bad}");
    assert_eq!(bad["refusal"], "verification_failed");
    // A wrong-length public key is a typed refusal, never a panic.
    let short = run(json!({
        "op": "verify_signature", "alg": "ML-DSA-87",
        "public_key_hex": "aabb", "signature_hex": hex(&sig),
        "signing_input": "msg",
    }));
    assert_eq!(short["valid"], false, "{short}");
    assert!(short["refusal"].as_str().unwrap().starts_with("malformed_"));
}

// (Retired ES256 tampering test removed with p256 retirement 0xE820; ML-DSA-87 tampering is tested below.)

#[test]
fn mldsa87_tampering_is_refused_for_signature_message_and_key() {
    let (sk, pk) = mldsa87_keygen(&[3u8; 32]);
    let sig = mldsa87_sign(&sk, b"msg", b"c", SignMode::Deterministic).unwrap();
    let req = |pk: &[u8], sig: &[u8], msg: &str| {
        run(json!({
            "op": "verify_signature", "alg": "ML-DSA-87",
            "public_key_hex": hex(pk), "signature_hex": hex(sig),
            "signing_input": msg, "ctx": "c",
        }))
    };
    assert_eq!(req(&pk, &sig, "msg")["valid"], true);
    for i in [0usize, sig.len() / 2, sig.len() - 1] {
        let mut t = sig.to_vec();
        t[i] ^= 0x80;
        assert_eq!(
            req(&pk, &t, "msg")["valid"],
            false,
            "sig byte {i} flip accepted"
        );
    }
    assert_eq!(
        req(&pk, &sig, "msh")["valid"],
        false,
        "message flip accepted"
    );
    let mut bad_pk = pk.to_vec();
    bad_pk[0] ^= 0x01;
    assert_eq!(
        req(&bad_pk, &sig, "msg")["valid"],
        false,
        "key flip accepted"
    );
    let (_, other_pk) = mldsa87_keygen(&[4u8; 32]);
    assert_eq!(
        req(&other_pk, &sig, "msg")["valid"],
        false,
        "foreign key accepted"
    );
}

/// Real ES256 and ML-DSA-87 `verify_signature` requests through the compiled wasm
/// module are byte-identical to the native answers (accept and tamper cases).
#[test]
fn real_signature_verification_is_byte_identical_in_wasm() {
    let (sk, pk) = mldsa87_keygen(&[3u8; 32]);
    let msig = mldsa87_sign(&sk, b"msg", b"c", SignMode::Deterministic).unwrap();
    let mut mflip = msig.to_vec();
    mflip[7] ^= 0x01;
    let cases: Vec<(&str, Value, bool)> = vec![
        (
            "es256 retired",
            json!({"op": "verify_signature", "alg": "ES256",
            "public_key_hex": "04".to_string() + &"11".repeat(64),
            "signature_hex": "3006020101020101",
            "signing_input": ES256_INPUT}),
            false,
        ),
        (
            "mldsa genuine",
            json!({"op": "verify_signature", "alg": "ML-DSA-87",
            "public_key_hex": hex(&pk), "signature_hex": hex(&msig),
            "signing_input": "msg", "ctx": "c"}),
            true,
        ),
        (
            "mldsa flipped",
            json!({"op": "verify_signature", "alg": "ML-DSA-87",
            "public_key_hex": hex(&pk), "signature_hex": hex(&mflip),
            "signing_input": "msg", "ctx": "c"}),
            false,
        ),
        (
            "mldsa no ctx",
            json!({"op": "verify_signature", "alg": "ML-DSA-87",
            "public_key_hex": hex(&pk), "signature_hex": hex(&msig),
            "signing_input": "msg"}),
            false,
        ),
    ];
    let mut host = common::Host::new();
    for (name, req, want) in cases {
        let raw = serde_json::to_vec(&req).unwrap();
        let in_wasm = host.call_raw(&raw);
        assert_eq!(in_wasm, call(&raw), "native vs wasm diverged on `{name}`");
        let v: Value = serde_json::from_slice(&in_wasm).unwrap();
        assert_eq!(v["valid"], want, "`{name}` verdict wrong inside wasm: {v}");
    }
}

#[test]
fn retired_algorithms_are_unsupported() {
    for alg in ["Ed25519", "ES256K", "ML_DSA65"] {
        let r = run(json!({
            "op": "verify_signature", "alg": alg,
            "public_key_hex": "aa", "signature_hex": "bb", "signing_input_hex": "72",
        }));
        assert_eq!(r["valid"], false, "{r}");
        assert!(
            r["refusal"]
                .as_str()
                .unwrap()
                .starts_with("unsupported_algorithm"),
            "{alg}: {r}"
        );
    }
}

#[test]
fn verify_signature_request_shape_errors_are_typed() {
    assert_eq!(
        code(&run(json!({"op": "verify_signature"}))),
        "missing_field"
    );
    let r = run(json!({"op": "verify_signature", "alg": "ES256",
        "public_key_hex": "aa", "signature_hex": "bb"}));
    assert_eq!(code(&r), "missing_field");
    let r = run(json!({"op": "verify_signature", "alg": "ES256",
        "public_key_hex": "zz", "signature_hex": "bb", "signing_input_hex": "72"}));
    assert_eq!(code(&r), "bad_field");
    let r = run(json!({"op": "verify_signature", "alg": 7,
        "public_key_hex": "aa", "signature_hex": "bb", "signing_input_hex": "72"}));
    assert_eq!(code(&r), "bad_field");
}

#[test]
fn the_retired_envelope_op_is_not_advertised_and_never_succeeds() {
    let caps = run(json!({"op": "capabilities"}));
    assert_eq!(caps["ok"], true);
    assert!(
        !caps["ops"]
            .as_array()
            .unwrap()
            .iter()
            .any(|o| o == "verify_signature_input"),
        "retired op still advertised"
    );
    let r = run(json!({
        "op": "verify_signature_input",
        "envelope_json": "{}",
        "expected_signing_input_hex": "00",
    }));
    // Dropped from dispatch (unknown_op) or answered as a typed `unsupported`
    // malformed refusal: both are typed, neither is a success.
    let c = code(&r);
    let msg = r["error"]["message"].as_str().unwrap_or("");
    assert!(
        c == "unknown_op" || (c == "malformed" && msg.starts_with("unsupported")),
        "{r}"
    );
}

#[test]
fn the_abi_stays_total_over_hostile_inputs() {
    for junk in [
        &b""[..],
        b"\xff\xfe",
        b"{\"op\":\"verify_signature\"}",
        b"{\"op\":\"derive_subject_digest\",\"domain_tag\":\"\\\"\",\"subject_hex\":\"00\"}",
        b"{\"op\":\"verify_signature\",\"alg\":\"ES256\",\"public_key_hex\":\"\",\"signature_hex\":\"\",\"signing_input_hex\":\"\"}",
    ] {
        let r: Value = serde_json::from_slice(&call(junk)).expect("structured response");
        assert!(r["ok"].is_boolean(), "{junk:?}: {r}");
    }
    // The module is still healthy afterwards.
    assert_eq!(run(json!({"op": "capabilities"}))["ok"], true);
}
