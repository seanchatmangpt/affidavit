//! The `verify_signature` op: stateless per-algorithm signature adjudication
//! over caller-supplied bytes.
//!
//! Boundary: no registry, revocation, replay state or policy - it answers ONE
//! question: does `signature` verify over `signing_input` under `public_key`
//! for `alg`? `valid: true` means exactly "the bytes verify under the key".
//!
//! Algorithms:
//! - `ES256`: P-256 ECDSA (SHA-256), DER signature, SEC1 **uncompressed**
//!   public key (`0x04 || X || Y`), high-s refused (canonical-form law).
//! - `ML-DSA-87`: FIPS 204 pure ML-DSA-87 via `affidavit_core::pqc`, optional
//!   `ctx`/`ctx_hex` context (empty default).
//!
//! Typed refusals surface as `{"ok":true,"valid":false,"refusal":"..."}`;
//! malformed *requests* (missing/non-string fields, bad hex) are ABI errors.

use affidavit_core::pqc::mldsa87_verify;
use affidavit_core::profile::ProfileRefusal;
use affidavit_core::refuse::Refusal;
use serde_json::{json, Map, Value};

use crate::abi::{err, field, obj, Res};

/// Hex decode (either case); `None` on odd length or a non-hex digit.
fn hex_decode(s: &str) -> Option<Vec<u8>> {
    fn nib(c: u8) -> Option<u8> {
        match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            b'A'..=b'F' => Some(c - b'A' + 10),
            _ => None,
        }
    }
    let b = s.as_bytes();
    if b.len() % 2 != 0 {
        return None;
    }
    b.chunks_exact(2)
        .map(|p| {
            let hi = nib(*p.first()?)?;
            let lo = nib(*p.get(1)?)?;
            Some((hi << 4) | lo)
        })
        .collect()
}

/// Adjudicate one signature through the ABI law.
pub(crate) fn op_verify_signature(req: &Value) -> Res<Map<String, Value>> {
    let alg = field(req, "alg")?
        .as_str()
        .ok_or_else(|| err("bad_field", "`alg` must be a string"))?;
    let key_hex = field(req, "public_key_hex")?
        .as_str()
        .ok_or_else(|| err("bad_field", "`public_key_hex` must be a string"))?;
    let sig_hex = field(req, "signature_hex")?
        .as_str()
        .ok_or_else(|| err("bad_field", "`signature_hex` must be a string"))?;
    let input = signing_input(req)?;

    let key =
        hex_decode(key_hex).ok_or_else(|| err("bad_field", "`public_key_hex` is not valid hex"))?;
    let sig =
        hex_decode(sig_hex).ok_or_else(|| err("bad_field", "`signature_hex` is not valid hex"))?;

    let outcome = match alg {
        "ES256" => Err(format!(
            "ALGORITHM_DOWNGRADE (0x{:04X}): ES256 is retired",
            ProfileRefusal::Downgrade.code()
        )),
        "ML-DSA-87" => {
            let ctx = ctx_bytes(req)?;
            mldsa87(&key, &input, &ctx, &sig)
        }
        other => Err(format!(
            "unsupported_algorithm: `{other}`; supported: ML-DSA-87"
        )),
    };
    Ok(match outcome {
        Ok(true) => obj(json!({"valid": true, "refusal": Value::Null})),
        Ok(false) => obj(json!({"valid": false, "refusal": "verification_failed"})),
        Err(refusal) => obj(json!({"valid": false, "refusal": refusal})),
    })
}

/// Signing-input bytes from `signing_input` (UTF-8 text) or `signing_input_hex`.
fn signing_input(req: &Value) -> Res<Vec<u8>> {
    if let Some(p) = req.get("signing_input") {
        let s = p
            .as_str()
            .ok_or_else(|| err("bad_field", "`signing_input` must be a string"))?;
        return Ok(s.as_bytes().to_vec());
    }
    if let Some(p) = req.get("signing_input_hex") {
        let s = p
            .as_str()
            .ok_or_else(|| err("bad_field", "`signing_input_hex` must be a string"))?;
        return hex_decode(s)
            .ok_or_else(|| err("bad_field", "`signing_input_hex` is not valid hex"));
    }
    Err(err(
        "missing_field",
        "verify_signature needs `signing_input` or `signing_input_hex`",
    ))
}

/// Optional FIPS 204 context from `ctx` (UTF-8) or `ctx_hex`; empty default.
fn ctx_bytes(req: &Value) -> Res<Vec<u8>> {
    if let Some(c) = req.get("ctx") {
        if c.is_null() {
            return Ok(Vec::new());
        }
        let s = c
            .as_str()
            .ok_or_else(|| err("bad_field", "`ctx` must be a string"))?;
        return Ok(s.as_bytes().to_vec());
    }
    match req.get("ctx_hex") {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(v) => {
            let s = v
                .as_str()
                .ok_or_else(|| err("bad_field", "`ctx_hex` must be a string"))?;
            hex_decode(s).ok_or_else(|| err("bad_field", "`ctx_hex` is not valid hex"))
        }
    }
}

/// A well-formed key/signature for `alg` but wrong bytes: `Ok(false)`.
/// A malformed encoding (wrong length, bad DER, bad point) is a typed refusal.
type Outcome = Result<bool, String>;

fn mldsa87(key: &[u8], input: &[u8], ctx: &[u8], sig: &[u8]) -> Outcome {
    match mldsa87_verify(key, input, ctx, sig) {
        Ok(()) => Ok(true),
        Err(Refusal::BadSignature) => Ok(false),
        Err(Refusal::BadKey) => Err("malformed_public_key: ML-DSA-87 needs 2592 bytes".to_string()),
        Err(Refusal::BadLength) => Err(
            "malformed_signature: ML-DSA-87 needs a 4627-byte signature and context <= 255 bytes"
                .to_string(),
        ),
        Err(other) => Err(format!("malformed_signature: {}", other.name())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::abi::call;
    use affidavit_core::pqc::{mldsa87_keygen, mldsa87_sign, SignMode};

    fn run(v: Value) -> Value {
        serde_json::from_slice(&call(&serde_json::to_vec(&v).unwrap())).unwrap()
    }

    /// Lowercase hex for building requests in tests.
    fn hex(bytes: &[u8]) -> String {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        bytes
            .iter()
            .flat_map(|b| {
                [
                    HEX[(b >> 4) as usize] as char,
                    HEX[(b & 0x0f) as usize] as char,
                ]
            })
            .collect()
    }

    #[test]
    fn es256_is_retired_0xe820() {
        let r = run(json!({
            "op": "verify_signature", "alg": "ES256",
            "public_key_hex": "04".to_string() + &"11".repeat(64),
            "signature_hex": "3006020101020101",
            "signing_input": "affidavit.crypto-trust-plane.v1",
        }));
        assert_eq!(r["valid"], false, "{r}");
        assert!(r["refusal"].as_str().unwrap().contains("0xE820"), "{r}");
    }

    #[test]
    fn mldsa87_round_trip_verifies_and_rejects_drift() {
        let (sk, pk) = mldsa87_keygen(&[3u8; 32]);
        let sig = mldsa87_sign(&sk, b"msg", b"c", SignMode::Deterministic).unwrap();
        let ok = run(json!({
            "op": "verify_signature", "alg": "ML-DSA-87",
            "public_key_hex": hex(&pk), "signature_hex": hex(&sig),
            "signing_input": "msg", "ctx": "c",
        }));
        assert_eq!(ok["valid"], true, "{ok}");
        let bad = run(json!({
            "op": "verify_signature", "alg": "ML-DSA-87",
            "public_key_hex": hex(&pk), "signature_hex": hex(&sig),
            "signing_input": "msg",
        }));
        assert_eq!(bad["valid"], false, "{bad}");
        assert_eq!(bad["refusal"], "verification_failed");
        let short = run(json!({
            "op": "verify_signature", "alg": "ML-DSA-87",
            "public_key_hex": "aabb", "signature_hex": hex(&sig),
            "signing_input": "msg",
        }));
        assert!(short["refusal"].as_str().unwrap().starts_with("malformed_"));
    }

    #[test]
    fn retired_algorithms_are_unsupported() {
        for alg in ["Ed25519", "ES256K", "ML_DSA65"] {
            let r = run(json!({
                "op": "verify_signature", "alg": alg,
                "public_key_hex": "aa", "signature_hex": "bb",
                "signing_input_hex": "72",
            }));
            assert_eq!(r["valid"], false, "{r}");
            assert!(r["refusal"]
                .as_str()
                .unwrap()
                .starts_with("unsupported_algorithm"));
        }
    }

    #[test]
    fn request_shape_errors_follow_the_abi_conventions() {
        let code = |req: Value| -> String {
            let r = run(req);
            assert_eq!(r["ok"], false, "{r}");
            r["error"]["code"].as_str().unwrap().to_string()
        };
        assert_eq!(code(json!({"op": "verify_signature"})), "missing_field");
        assert_eq!(
            code(json!({"op": "verify_signature", "alg": "ES256",
                "public_key_hex": "aa", "signature_hex": "bb"})),
            "missing_field"
        );
        assert_eq!(
            code(json!({"op": "verify_signature", "alg": "ES256",
                "public_key_hex": "zz", "signature_hex": "bb",
                "signing_input_hex": "72"})),
            "bad_field"
        );
        assert_eq!(
            code(json!({"op": "verify_signature", "alg": 7,
                "public_key_hex": "aa", "signature_hex": "bb",
                "signing_input_hex": "72"})),
            "bad_field"
        );
    }
}
