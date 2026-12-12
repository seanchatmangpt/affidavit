//! ML-DSA-87 (FIPS 204) verification ops over the `affidavit_core::pqc` seam.
//!
//! No lattice arithmetic happens here: bytes are routed to
//! `affidavit_core::pqc::mldsa87_verify` and its verdict is reported verbatim.
//!
//! Ops:
//!
//! * `pqc_verify` - verify an ML-DSA-87 signature over a message and report
//!   the verdict JSON. A failed verification is a verdict, not an ABI error.
//! * `pqc_assemble` - seals an event chain via the same deterministic path as
//!   `assemble`, then binds the ML-DSA-87 verdict into the result. The signed
//!   message is the compact JSON serialization of the request's `events`
//!   array. Profile `classical` needs no signature; `pqc` (default) refuses
//!   with a typed `pqc_refused` error when verification fails.
//!
//! Doctrine, preserved: *certify, don't decide.*

use affidavit_core::digest::sha512;
use affidavit_core::pqc::mldsa87_verify;
use affidavit_core::refuse::Refusal;
use serde_json::{json, Map, Value};

use crate::abi::{err, field, hex_decode, hex_encode, obj, AbiError, Res};

/// Algorithm name reported in responses.
const ALGORITHM: &str = "ML-DSA-87";

/// Declared verification profile.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Profile {
    /// No signature is demanded.
    Classical,
    /// ML-DSA-87 is demanded.
    Pqc,
}

impl Profile {
    fn name(self) -> &'static str {
        match self {
            Profile::Classical => "classical",
            Profile::Pqc => "pqc",
        }
    }

    fn algorithm(self) -> &'static str {
        match self {
            Profile::Classical => "none",
            Profile::Pqc => ALGORITHM,
        }
    }
}

/// Decode a hex field, typed error on malformed input.
fn hex_field(req: &Value, name: &str) -> Res<Vec<u8>> {
    let s = field(req, name)?
        .as_str()
        .ok_or_else(|| err("bad_field", format!("`{name}` must be a hex string")))?;
    hex_decode(s).ok_or_else(|| err("bad_field", format!("`{name}` is not valid hex")))
}

/// Message bytes from `msg` (UTF-8 text) or `msg_hex`.
fn msg_bytes(req: &Value) -> Res<Vec<u8>> {
    if let Some(m) = req.get("msg") {
        let s = m
            .as_str()
            .ok_or_else(|| err("bad_field", "`msg` must be a string"))?;
        return Ok(s.as_bytes().to_vec());
    }
    hex_field(req, "msg_hex")
}

/// Parse the declared profile: `classical` | `pqc`.
fn parse_profile(s: &str, key: &str) -> Res<Profile> {
    match s {
        "classical" => Ok(Profile::Classical),
        "pqc" => Ok(Profile::Pqc),
        other => Err(err(
            "bad_field",
            format!("`{key}` must be one of `classical`, `pqc`; got `{other}`"),
        )),
    }
}

/// Profile from the request's optional profile field (default `pqc`).
fn profile_field(req: &Value, key: &str) -> Res<Profile> {
    match req.get(key) {
        None | Some(Value::Null) => Ok(Profile::Pqc),
        Some(v) => {
            let s = v
                .as_str()
                .ok_or_else(|| err("bad_field", format!("`{key}` must be a string")))?;
            parse_profile(s, key)
        }
    }
}

/// Typed refusal code for the response `refusal` field.
fn refusal_code(r: Refusal) -> &'static str {
    r.name()
}

/// Optional FIPS 204 context bytes from `ctx` (UTF-8) or `ctx_hex`.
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
        Some(_) => hex_field(req, "ctx_hex"),
    }
}

/// Judge a profile: `Ok(())` accepted, `Err(refusal)` refused.
fn judge(profile: Profile, msg: &[u8], ctx: &[u8], sig: &[u8], pk: &[u8]) -> Result<(), Refusal> {
    match profile {
        Profile::Classical => Ok(()),
        Profile::Pqc => mldsa87_verify(pk, msg, ctx, sig),
    }
}

/// Render a verdict as response fields (verdict JSON, never an error).
fn verdict_fields(profile: Profile, verdict: Result<(), Refusal>) -> Map<String, Value> {
    let mut out = obj(json!({
        "profile": profile.name(),
        "algorithm": profile.algorithm(),
        "accepted": verdict.is_ok(),
        // `accepted` under `classical` checks nothing; a consumer must read this flag.
        "pq_checked": profile == Profile::Pqc,
    }));
    if let Err(r) = verdict {
        out.insert("refusal".into(), json!(refusal_code(r)));
    }
    out
}

/// `pqc_verify` op: `{"op":"pqc_verify","msg"|"msg_hex","sig_hex","pk_hex",
/// "profile"?,"ctx"|"ctx_hex"?}` -> verdict JSON.
pub fn op_pqc_verify(req: &Value) -> Res<Map<String, Value>> {
    let profile = profile_field(req, "profile")?;
    let msg = msg_bytes(req)?;
    let ctx = ctx_bytes(req)?;
    let sig = hex_field(req, "sig_hex")?;
    let pk = hex_field(req, "pk_hex")?;
    Ok(verdict_fields(
        profile,
        judge(profile, &msg, &ctx, &sig, &pk),
    ))
}

/// `pqc_assemble` op: seal `events` and bind the ML-DSA-87 verdict.
/// Request: `{"op":"pqc_assemble","events":[...],"ml_dsa_sig_hex",
/// "ml_dsa_pk_hex","pqc_profile"?}`. The signed message is the compact JSON
/// serialization of the `events` array (empty context).
pub fn op_pqc_assemble(req: &Value) -> Res<Map<String, Value>> {
    let profile = profile_field(req, "pqc_profile")?;
    let events = field(req, "events")?
        .as_array()
        .ok_or_else(|| err("bad_field", "`events` must be an array"))?;
    let sig = hex_field(req, "ml_dsa_sig_hex")?;
    let pk = hex_field(req, "ml_dsa_pk_hex")?;

    let bound = serde_json::to_vec(events).map_err(|e| err("internal", e.to_string()))?;
    let sealed = crate::abi::assemble(req)?;
    match judge(profile, &bound, &[], &sig, &pk) {
        Ok(()) => {
            let mut out = sealed;
            out.insert(
                "pqc".into(),
                json!({
                    "profile": profile.name(),
                    "algorithm": profile.algorithm(),
                    "accepted": true,
                    "pq_checked": profile == Profile::Pqc,
                    "msg_commitment": hex_encode(&sha512(&bound)),
                    "pk_commitment": hex_encode(&sha512(&pk)),
                }),
            );
            Ok(out)
        }
        Err(r) => Err(AbiError {
            code: "pqc_refused",
            message: format!("pqc_assemble refused: {}", refusal_code(r)),
            details: Some(json!({
                "profile": profile.name(),
                "algorithm": profile.algorithm(),
                "refusal": refusal_code(r),
            })),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use affidavit_core::pqc::{mldsa87_keygen, mldsa87_sign, SignMode};

    fn signed(msg: &[u8], ctx: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let (sk, pk) = mldsa87_keygen(&[5u8; 32]);
        let sig = mldsa87_sign(&sk, msg, ctx, SignMode::Deterministic).unwrap();
        (sig, pk.to_vec())
    }

    #[test]
    fn classical_profile_never_consults_the_verifier() {
        let r = op_pqc_verify(&json!({
            "msg": "m", "sig_hex": "00", "pk_hex": "00", "profile": "classical"
        }))
        .unwrap();
        assert_eq!(r.get("accepted"), Some(&json!(true)));
        assert_eq!(r.get("pq_checked"), Some(&json!(false)));
    }

    #[test]
    fn real_signature_verifies_and_drift_is_refused() {
        let (sig, pk) = signed(b"hello", b"ctx");
        let ok = op_pqc_verify(&json!({
            "msg": "hello", "ctx": "ctx",
            "sig_hex": hex_encode(&sig), "pk_hex": hex_encode(&pk),
        }))
        .unwrap();
        assert_eq!(ok.get("accepted"), Some(&json!(true)));
        assert_eq!(ok.get("algorithm"), Some(&json!("ML-DSA-87")));
        assert_eq!(ok.get("pq_checked"), Some(&json!(true)));
        let bad = op_pqc_verify(&json!({
            "msg": "hellp", "ctx": "ctx",
            "sig_hex": hex_encode(&sig), "pk_hex": hex_encode(&pk),
        }))
        .unwrap();
        assert_eq!(bad.get("accepted"), Some(&json!(false)));
        assert!(bad.get("refusal").is_some());
        let wrong_ctx = op_pqc_verify(&json!({
            "msg": "hello",
            "sig_hex": hex_encode(&sig), "pk_hex": hex_encode(&pk),
        }))
        .unwrap();
        assert_eq!(wrong_ctx.get("accepted"), Some(&json!(false)));
    }

    #[test]
    fn ctx_bytes_defaults_empty_and_accepts_utf8_or_hex() {
        assert_eq!(ctx_bytes(&json!({})).unwrap(), b"");
        assert_eq!(ctx_bytes(&json!({"ctx": null})).unwrap(), b"");
        assert_eq!(ctx_bytes(&json!({"ctx": "abc"})).unwrap(), b"abc");
        assert_eq!(ctx_bytes(&json!({"ctx_hex": "6162"})).unwrap(), b"ab");
    }

    #[test]
    fn profile_grammar_refuses_unknown_values() {
        assert_eq!(parse_profile("classical", "p").unwrap(), Profile::Classical);
        assert_eq!(parse_profile("pqc", "p").unwrap(), Profile::Pqc);
        assert!(parse_profile("pqc(dual)", "p").is_err());
        assert!(parse_profile("hybrid", "p").is_err());
    }
}
