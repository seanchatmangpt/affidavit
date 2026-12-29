//! Consolidated safe core ABI modules for `affidavit-wasm`.
//!
//! Absorbs `abi`, `advanced`, `crypto`, `pqc`, `receipt`, and `signature`
//! without changing module boundaries, visibility, or behavior.

/// The JSON ABI: one request in, one response out.
pub mod abi {
    // The JSON ABI: one request in, one response out. Pure, total, native-testable.
    //
    // Ops: `capabilities`, `commit`, `assemble`, `verify` plus the crypto, PQC and
    // evidence ops dispatched below (`mine`/`conform` were removed with the core
    // `mining` module).
    // Every failure is a structured `{"ok":false,"error":{"code","message"}}`;
    // [`call`] never panics on any input.

    use crate::abi_meta::{ERROR_CODES, MAX_JSON_DEPTH, OPS};
    use crate::advanced;
    use crate::crypto;
    use crate::pqc;
    use crate::receipt::{self, ObjectRef, OperationEvent, Receipt};
    use crate::signature;
    use affidavit_core::digest::sha512;
    use serde_json::{json, Map, Value};

    // ABI revision and request limit come from the generated `abi_meta` (rendered
    // from `ontology/affi-wasm.ttl`); they are re-exported here for callers.
    pub use crate::abi_meta::{ABI_VERSION, MAX_REQUEST_BYTES};

    /// Lowercase hex encoding of `bytes`.
    pub(crate) fn hex_encode(bytes: &[u8]) -> String {
        let mut s = String::with_capacity(bytes.len().saturating_mul(2));
        for &b in bytes {
            s.push(char::from_digit(u32::from(b >> 4), 16).unwrap_or('0'));
            s.push(char::from_digit(u32::from(b & 0x0f), 16).unwrap_or('0'));
        }
        s
    }

    /// SHA-512 of `bytes` as 128 lowercase hex chars (the payload commitment form).
    pub(crate) fn sha512_hex(bytes: &[u8]) -> String {
        hex_encode(&sha512(bytes))
    }

    /// Length of a payload commitment in hex chars (SHA-512).
    const COMMITMENT_HEX_LEN: usize = 128;

    /// A structured, host-readable failure.
    #[derive(Debug, PartialEq, Eq)]
    pub struct AbiError {
        /// Stable machine-readable code; always one of [`ERROR_CODES`].
        pub code: &'static str,
        /// Human-readable explanation.
        pub message: String,
        /// Extra typed fields merged into the `error` object (limit failures).
        pub details: Option<Value>,
    }

    pub(crate) fn err(code: &'static str, message: impl Into<String>) -> AbiError {
        AbiError {
            code,
            message: message.into(),
            details: None,
        }
    }

    /// A typed resource-limit failure: `too_large` (bytes) or `too_deep` (nesting).
    fn limit(name: &str, observed: usize, max: usize) -> AbiError {
        let code = if name == "json_depth" {
            "too_deep"
        } else {
            "too_large"
        };
        AbiError {
            code,
            message: format!("resource limit `{name}` exceeded: {observed} > {max}"),
            details: Some(json!({"limit": name, "observed": observed, "max": max})),
        }
    }

    fn error_body(e: AbiError) -> Value {
        let mut error = json!({"code": e.code, "message": e.message});
        if let (Some(Value::Object(extra)), Some(map)) = (e.details, error.as_object_mut()) {
            map.extend(extra);
        }
        json!({"ok": false, "error": error})
    }

    /// Maximum bracket nesting of a JSON text (string-aware, allocation-free).
    fn json_depth(b: &[u8]) -> usize {
        let (mut depth, mut max, mut in_str, mut esc) = (0usize, 0usize, false, false);
        for &c in b {
            if in_str {
                if esc {
                    esc = false;
                } else if c == b'\\' {
                    esc = true;
                } else if c == b'"' {
                    in_str = false;
                }
                continue;
            }
            match c {
                b'"' => in_str = true,
                b'[' | b'{' => {
                    depth += 1;
                    max = max.max(depth);
                }
                b']' | b'}' => depth = depth.saturating_sub(1),
                _ => {}
            }
        }
        max
    }

    /// Typed response for a request over a resource limit (used by the FFI shell).
    pub fn limit_response(name: &str, observed: usize, max: usize) -> Vec<u8> {
        encode(error_body(limit(name, observed, max)))
    }

    /// Typed response for a call whose request buffer does not exist (`af_alloc`
    /// refused it, or it was never allocated).
    pub fn missing_buffer_response() -> Vec<u8> {
        encode(error_body(err(
            "missing_buffer",
            "request buffer missing: af_alloc refused or was never called",
        )))
    }

    fn encode(v: Value) -> Vec<u8> {
        // Serializing a `Value` cannot fail; the fallback keeps the ABI total anyway.
        serde_json::to_vec(&v).unwrap_or_else(|_| {
            br#"{"ok":false,"error":{"code":"internal","message":"encode"}}"#.to_vec()
        })
    }

    pub(crate) type Res<T> = Result<T, AbiError>;

    /// Execute one UTF-8 JSON request and return the UTF-8 JSON response.
    pub fn call(request: &[u8]) -> Vec<u8> {
        let response = match dispatch(request) {
            Ok(mut body) => {
                body.insert("ok".into(), Value::Bool(true));
                Value::Object(body)
            }
            Err(e) => error_body(e),
        };
        encode(response)
    }

    fn dispatch(request: &[u8]) -> Res<Map<String, Value>> {
        if request.len() > MAX_REQUEST_BYTES {
            return Err(limit("request_bytes", request.len(), MAX_REQUEST_BYTES));
        }
        let depth = json_depth(request);
        if depth > MAX_JSON_DEPTH {
            return Err(limit("json_depth", depth, MAX_JSON_DEPTH));
        }
        let req: Value = serde_json::from_slice(request).map_err(|e| err("bad_json", e.to_string()))?;
        let op = req
            .get("op")
            .and_then(Value::as_str)
            .ok_or_else(|| err("missing_field", "request needs a string field `op`"))?;
        let mut out = match op {
            "capabilities" => capabilities(),
            "commit" => commit(&req)?,
            "assemble" => assemble(&req)?,
            "verify" => verify(&req)?,
            "verify_signature_input" => crypto::op_verify_signature_input(&req)?,
            "derive_subject_digest" => crypto::op_derive_subject_digest(&req)?,
            "verify_signature" => signature::op_verify_signature(&req)?,
            "pqc_verify" => pqc::op_pqc_verify(&req)?,
            "pqc_assemble" => pqc::op_pqc_assemble(&req)?,
            "jcs_canonicalize" => advanced::op_jcs_canonicalize(&req)?,
            other => {
                return Err(err(
                    "unknown_op",
                    format!("unknown op `{other}`; known ops: {}", OPS.join(", ")),
                ))
            }
        };
        out.insert("op".into(), Value::String(op.to_string()));
        Ok(out)
    }

    pub(crate) fn obj(v: Value) -> Map<String, Value> {
        match v {
            Value::Object(m) => m,
            _ => Map::new(),
        }
    }

    /// Ops [`dispatch`] answers with a real result.
    const LIVE_OPS: &[&str] = &[
        "capabilities",
        "commit",
        "assemble",
        "verify",
        "derive_subject_digest",
        "verify_signature",
        "pqc_verify",
        "pqc_assemble",
        "jcs_canonicalize",
    ];

    /// Ops that are named in the ABI table but answer a typed `malformed` (`unsupported: ...`).
    const RETIRED_OPS: &[&str] = &["verify_signature_input"];

    fn capabilities() -> Map<String, Value> {
        // The generated OPS table may name ops this build no longer serves; advertise only what
        // dispatch actually answers, and list the typed-retired ones separately.
        let ops: Vec<&str> = OPS
            .iter()
            .copied()
            .filter(|o| LIVE_OPS.contains(o))
            .collect();
        let retired: Vec<&str> = OPS
            .iter()
            .copied()
            .filter(|o| RETIRED_OPS.contains(o))
            .collect();
        obj(json!({
            "module": "affidavit-wasm",
            "version": env!("CARGO_PKG_VERSION"),
            "abi_version": ABI_VERSION,
            "format_version": receipt::FORMAT_VERSION,
            "genesis_seed": receipt::GENESIS_SEED,
            "hash": "sha512",
            "ops": ops,
            "retired_ops": retired,
            "limits": {"max_request_bytes": MAX_REQUEST_BYTES, "max_json_depth": MAX_JSON_DEPTH},
            "error_codes": ERROR_CODES,
        }))
    }

    // ---- field helpers ---------------------------------------------------------

    pub(crate) fn field<'a>(req: &'a Value, name: &str) -> Res<&'a Value> {
        req.get(name)
            .ok_or_else(|| err("missing_field", format!("missing field `{name}`")))
    }

    pub(crate) fn hex_decode(s: &str) -> Option<Vec<u8>> {
        if s.len() % 2 != 0 {
            return None;
        }
        let digit = |c: u8| match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            _ => None,
        };
        s.as_bytes()
            .chunks(2)
            .map(|p| match p {
                [hi, lo] => Some(digit(*hi)? << 4 | digit(*lo)?),
                _ => None,
            })
            .collect()
    }

    /// Payload bytes from `payload` (UTF-8 text) or `payload_hex`.
    fn payload_bytes(v: &Value, ctx: &str) -> Res<Option<Vec<u8>>> {
        if let Some(p) = v.get("payload") {
            let s = p
                .as_str()
                .ok_or_else(|| err("bad_field", format!("{ctx}: `payload` must be a string")))?;
            return Ok(Some(s.as_bytes().to_vec()));
        }
        if let Some(p) = v.get("payload_hex") {
            let s = p.as_str().ok_or_else(|| {
                err(
                    "bad_field",
                    format!("{ctx}: `payload_hex` must be a string"),
                )
            })?;
            return hex_decode(s).map(Some).ok_or_else(|| {
                err(
                    "bad_field",
                    format!("{ctx}: `payload_hex` is not valid hex"),
                )
            });
        }
        Ok(None)
    }

    // ---- ops -------------------------------------------------------------------

    fn commit(req: &Value) -> Res<Map<String, Value>> {
        let bytes = payload_bytes(req, "commit")?
            .ok_or_else(|| err("missing_field", "commit needs `payload` or `payload_hex`"))?;
        Ok(obj(
            json!({"commitment": sha512_hex(&bytes), "bytes": bytes.len()}),
        ))
    }

    /// `id:type[:qualifier]` (the `affi emit --object` form) or an object.
    fn parse_object(v: &Value, ctx: &str) -> Res<ObjectRef> {
        match v {
            Value::String(s) => {
                let mut parts = s.splitn(3, ':');
                let (id, ty) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""));
                if id.is_empty() || ty.is_empty() {
                    return Err(err(
                        "bad_field",
                        format!("{ctx}: object `{s}` must look like id:type[:qualifier]"),
                    ));
                }
                Ok(ObjectRef {
                    id: id.into(),
                    obj_type: ty.into(),
                    qualifier: parts.next().filter(|q| !q.is_empty()).map(str::to_string),
                })
            }
            Value::Object(_) => serde_json::from_value(v.clone())
                .map_err(|e| err("bad_field", format!("{ctx}: object: {e}"))),
            _ => Err(err(
                "bad_field",
                format!("{ctx}: object must be a string or an object"),
            )),
        }
    }

    pub(crate) fn assemble(req: &Value) -> Res<Map<String, Value>> {
        let events = field(req, "events")?
            .as_array()
            .ok_or_else(|| err("bad_field", "`events` must be an array"))?;
        let mut built = Vec::with_capacity(events.len());
        for (i, e) in events.iter().enumerate() {
            let ctx = format!("events[{i}]");
            let event_type = e
                .get("event_type")
                .and_then(Value::as_str)
                .filter(|t| !t.trim().is_empty())
                .ok_or_else(|| {
                    err(
                        "bad_field",
                        format!("{ctx}: needs a non-empty string `event_type`"),
                    )
                })?;
            let commitment = match (payload_bytes(e, &ctx)?, e.get("payload_commitment")) {
                (Some(bytes), None) => sha512_hex(&bytes),
                (None, Some(c)) => {
                    let c = c.as_str().ok_or_else(|| {
                        err(
                            "bad_field",
                            format!("{ctx}: `payload_commitment` must be a string"),
                        )
                    })?;
                    let ok = c.len() == COMMITMENT_HEX_LEN
                        && c.bytes()
                            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
                    if !ok {
                        return Err(err(
                            "bad_field",
                            format!(
                                "{ctx}: `payload_commitment` must be {COMMITMENT_HEX_LEN} lowercase hex chars"
                            ),
                        ));
                    }
                    c.to_string()
                }
                _ => {
                    return Err(err(
                        "bad_field",
                        format!(
                            "{ctx}: give exactly one of `payload`, `payload_hex`, `payload_commitment`"
                        ),
                    ))
                }
            };
            let objects = match e.get("objects") {
                None | Some(Value::Null) => Vec::new(),
                Some(Value::Array(a)) => a
                    .iter()
                    .map(|o| parse_object(o, &ctx))
                    .collect::<Res<Vec<_>>>()?,
                Some(_) => {
                    return Err(err(
                        "bad_field",
                        format!("{ctx}: `objects` must be an array"),
                    ))
                }
            };
            let id = match e.get("id") {
                None | Some(Value::Null) => format!("evt-{i}"),
                Some(v) => v
                    .as_str()
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        err(
                            "bad_field",
                            format!("{ctx}: `id` must be a non-empty string"),
                        )
                    })?
                    .to_string(),
            };
            built.push(OperationEvent {
                id,
                seq: i as u64,
                event_type: event_type.to_string(),
                objects,
                payload_commitment: commitment,
            });
        }
        let sealed = receipt::seal(built).map_err(|e| err("internal", e.to_string()))?;
        let address = receipt::content_address(&sealed).map_err(|e| err("internal", e.to_string()))?;
        Ok(obj(json!({
            "receipt": sealed,
            "content_address": address,
            "chain_hash": sealed.chain_hash,
        })))
    }

    fn verify(req: &Value) -> Res<Map<String, Value>> {
        let raw = field(req, "receipt")?;
        // A receipt that cannot even be decoded is a REJECT verdict at stage 1, not
        // an ABI error: a verifier answers "no" rather than throwing.
        let (verdict, address) = match serde_json::from_value::<Receipt>(raw.clone()) {
            Ok(r) => {
                let addr = receipt::content_address(&r).ok();
                (receipt::verify(&r), addr)
            }
            Err(e) => (
                receipt::finish(vec![receipt::CheckOutcome {
                    stage: "decode".into(),
                    passed: false,
                    detail: format!("receipt does not decode: {e}"),
                }]),
                None,
            ),
        };
        let mut out = obj(serde_json::to_value(&verdict).map_err(|e| err("internal", e.to_string()))?);
        out.insert("content_address".into(), json!(address));
        Ok(out)
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        fn run(v: Value) -> Value {
            serde_json::from_slice(&call(&serde_json::to_vec(&v).unwrap())).unwrap()
        }

        fn assembled(types: &[&str]) -> Value {
            let events: Vec<Value> = types
                .iter()
                .map(|t| json!({"event_type": t, "payload": format!("payload-{t}"), "objects": ["art1:artifact:input"]}))
                .collect();
            let r = run(json!({"op": "assemble", "events": events}));
            assert_eq!(r["ok"], true, "{r}");
            r["receipt"].clone()
        }

        #[test]
        fn capabilities_advertise_the_release_identity() {
            let r = run(json!({"op": "capabilities"}));
            assert_eq!(r["ok"], true);
            assert_eq!(r["version"], env!("CARGO_PKG_VERSION"));
            assert_eq!(r["abi_version"], ABI_VERSION);
            assert_eq!(r["format_version"], "core/v1");
            assert_eq!(r["genesis_seed"], receipt::GENESIS_SEED);
            assert_eq!(r["hash"], "sha512");
            let advertised: Vec<&str> = r["ops"]
                .as_array()
                .unwrap()
                .iter()
                .map(|o| o.as_str().unwrap())
                .collect();
            assert!(!advertised.is_empty());
            // Every advertised op is served; none is rejected as unknown.
            for op in &advertised {
                let resp = run(json!({"op": op}));
                assert_ne!(
                    resp["error"]["code"], "unknown_op",
                    "advertised but unknown: {op}"
                );
            }
            // Retired ops are listed apart and answer a typed unsupported error.
            for op in r["retired_ops"].as_array().unwrap() {
                let resp = run(json!({"op": op}));
                assert_eq!(resp["error"]["code"], "malformed", "{resp}");
                assert!(!advertised.contains(&op.as_str().unwrap()));
            }
            // Live and retired ops are all drawn from the generated table.
            for op in advertised {
                assert!(OPS.contains(&op), "{op} not in generated OPS");
            }
        }

        #[test]
        fn live_op_list_matches_dispatch() {
            for op in LIVE_OPS {
                let resp = run(json!({"op": op}));
                assert_ne!(resp["error"]["code"], "unknown_op", "{op}");
            }
            for op in RETIRED_OPS {
                assert_eq!(run(json!({"op": op}))["error"]["code"], "malformed");
            }
        }

        #[test]
        fn assemble_then_verify_round_trips_and_tamper_is_rejected() {
            let receipt = assembled(&["build", "test"]);
            let v = run(json!({"op": "verify", "receipt": receipt}));
            assert_eq!(v["accepted"], true, "{v}");
            assert_eq!(v["outcomes"].as_array().unwrap().len(), 6);

            let mut tampered = receipt.clone();
            tampered["events"][1]["payload_commitment"] = json!(sha512_hex(b"evil"));
            let v = run(json!({"op": "verify", "receipt": tampered}));
            assert_eq!(v["ok"], true);
            assert_eq!(v["accepted"], false);
            assert!(v["reason"]
                .as_str()
                .unwrap()
                .starts_with("chain_integrity:"));
        }

        #[test]
        fn assemble_is_deterministic_and_matches_commit() {
            let a = assembled(&["build"]);
            assert_eq!(a, assembled(&["build"]));
            let c = run(json!({"op": "commit", "payload": "payload-build"}));
            assert_eq!(a["events"][0]["payload_commitment"], c["commitment"]);
            let hex = run(json!({"op": "commit", "payload_hex": "7061796c6f61642d6275696c64"}));
            assert_eq!(hex["commitment"], c["commitment"]);
        }

        #[test]
        fn object_shorthand_matches_the_cli_form() {
            let r = assembled(&["seed"]);
            assert_eq!(
                r["events"][0]["objects"][0],
                json!({"id": "art1", "obj_type": "artifact", "qualifier": "input"})
            );
        }

        #[test]
        fn undecodable_receipt_is_a_reject_verdict_not_an_abi_error() {
            let v = run(json!({"op": "verify", "receipt": {"nonsense": true}}));
            assert_eq!(v["ok"], true);
            assert_eq!(v["accepted"], false);
            assert!(v["reason"].as_str().unwrap().starts_with("decode:"));
        }

        #[test]
        fn removed_surface_ops_are_unknown() {
            for op in [
                "mine",
                "conform",
                "smt_absence_verify",
                "smt_inclusion_verify",
                "range_proof_verify",
            ] {
                let r = run(json!({"op": op}));
                assert_eq!(r["ok"], false, "{r}");
                assert_eq!(r["error"]["code"], "unknown_op", "{op}");
            }
        }

        #[test]
        fn commit_is_sha512_hex() {
            let c = run(json!({"op": "commit", "payload": "x"}));
            assert_eq!(c["commitment"].as_str().map(str::len), Some(128));
        }

        #[test]
        fn limit_failures_are_typed_with_observed_and_max() {
            let r: Value = serde_json::from_slice(&limit_response("request_bytes", 9, 4)).unwrap();
            assert_eq!(r["error"]["code"], "too_large");
            assert_eq!(r["error"]["limit"], "request_bytes");
            assert_eq!(r["error"]["observed"], 9);
            assert_eq!(r["error"]["max"], 4);
            let d: Value = serde_json::from_slice(&limit_response("json_depth", 65, 64)).unwrap();
            assert_eq!(d["error"]["code"], "too_deep");
            let m: Value = serde_json::from_slice(&missing_buffer_response()).unwrap();
            assert_eq!(m["error"]["code"], "missing_buffer");
        }

        #[test]
        fn depth_counts_brackets_outside_strings_only() {
            assert_eq!(json_depth(br#"{"a":"[[[[","b":[1,{"c":2}]}"#), 3);
            assert_eq!(json_depth(br#""\"[[""#), 0);
            let at_limit = format!(
                "{}{}",
                "[".repeat(MAX_JSON_DEPTH),
                "]".repeat(MAX_JSON_DEPTH)
            );
            let r: Value = serde_json::from_slice(&call(at_limit.as_bytes())).unwrap();
            assert_eq!(r["error"]["code"], "missing_field"); // parsed, not limit-refused
        }

        #[test]
        fn every_emitted_error_code_is_declared() {
            for req in [
                &b"junk"[..],
                b"{}",
                br#"{"op":"nope"}"#,
                br#"{"op":"verify"}"#,
                br#"{"op":"assemble","events":[{"event_type":"x"}]}"#,
            ] {
                let r: Value = serde_json::from_slice(&call(req)).unwrap();
                let code = r["error"]["code"].as_str().unwrap();
                assert!(ERROR_CODES.contains(&code), "undeclared code {code}");
            }
            assert_eq!(
                run(json!({"op": "capabilities"}))["error_codes"],
                json!(ERROR_CODES)
            );
        }

        #[test]
        fn errors_are_structured_and_the_abi_is_total() {
            let code = |req: &[u8]| -> String {
                let r: Value = serde_json::from_slice(&call(req)).unwrap();
                assert_eq!(r["ok"], false, "{r}");
                r["error"]["code"].as_str().unwrap().to_string()
            };
            assert_eq!(code(b"not json"), "bad_json");
            assert_eq!(code(b"{}"), "missing_field");
            assert_eq!(code(br#"{"op":"nope"}"#), "unknown_op");
            assert_eq!(code(br#"{"op":"verify"}"#), "missing_field");
            assert_eq!(
                code(br#"{"op":"assemble","events":[{"event_type":"x"}]}"#),
                "bad_field"
            );
            assert_eq!(
                code(br#"{"op":"assemble","events":[{"event_type":"","payload":"p"}]}"#),
                "bad_field"
            );
            assert_eq!(
                code(br#"{"op":"assemble","events":[{"event_type":"x","payload_commitment":"ABC"}]}"#),
                "bad_field"
            );
            assert_eq!(code(&vec![b' '; MAX_REQUEST_BYTES + 1]), "too_large");
            let deep = format!(
                "{}{}",
                "[".repeat(MAX_JSON_DEPTH + 1),
                "]".repeat(MAX_JSON_DEPTH + 1)
            );
            assert_eq!(code(deep.as_bytes()), "too_deep");
            // Arbitrary bytes never panic.
            for junk in [
                &b""[..],
                b"\xff\xfe",
                b"[]",
                b"null",
                b"\"op\"",
                b"{\"op\":1}",
            ] {
                let _ = call(junk);
            }
        }

        #[test]
        fn hex_decode_rejects_uppercase_hex() {
            assert_eq!(hex_decode("aa"), Some(vec![0xaa]));
            assert_eq!(hex_decode("AA"), None);
            assert_eq!(hex_decode("Ab"), None);
            assert_eq!(
                run(json!({"op": "commit", "payload_hex": "AABB"}))["error"]["code"],
                "bad_field"
            );
        }
    }
}

/// Advanced ops: `jcs_canonicalize` only.
pub(crate) mod advanced {
    // Advanced ops: `jcs_canonicalize` only.
    //
    // The sparse-Merkle (`smt_*`) and range-proof ops were removed with their
    // backing crates (monotree, bulletproofs, merlin, curve25519-dalek-ng). RFC 8785
    // canonicalisation is delegated to `affidavit_core::jcs`, which refuses
    // duplicate keys (E524) and non-integer numbers (E525).

    use affidavit_core::digest::sha512_domain;
    use affidavit_core::jcs::canonicalize_bytes;
    use affidavit_core::refuse::Refusal;
    use serde_json::{json, Map, Value};

    use crate::abi::{err, field, hex_encode, obj, Res};

    /// Domain-separation tag for the commitment digest.
    const JCS_DOMAIN_TAG: &[u8] = b"affidavit.crypto-trust-plane.v2";

    /// `jcs_canonicalize`: RFC 8785 canonical bytes plus a domain-separated
    /// SHA-512 commitment (`sha512_domain(JCS_DOMAIN_TAG, [canonical])`, 128 hex
    /// chars). Duplicate object keys are refused with `bad_json` whose message
    /// begins `malformed:`; fractional or out-of-range numbers are refused likewise.
    pub fn op_jcs_canonicalize(req: &Value) -> Res<Map<String, Value>> {
        let raw = field(req, "json")?
            .as_str()
            .ok_or_else(|| err("bad_field", "`json` must be a string containing JSON"))?;
        let canonical = canonicalize_bytes(raw.as_bytes()).map_err(|r| match r {
            Refusal::DuplicateKey => err(
                "bad_json",
                "malformed: duplicate object key; RFC 8785/I-JSON require unique member names",
            ),
            other => err(
                "bad_json",
                format!("malformed: {} (E{:03X})", other.name(), other.code()),
            ),
        })?;
        let canonical_json = String::from_utf8(canonical)
            .map_err(|_| err("bad_json", "malformed: canonical form is not UTF-8"))?;
        let commitment = hex_encode(&sha512_domain(JCS_DOMAIN_TAG, &[canonical_json.as_bytes()]));
        Ok(obj(
            json!({"canonical_json": canonical_json, "commitment": commitment}),
        ))
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use serde_json::json;

        #[test]
        fn jcs_canonicalizes_and_commits() {
            let req = json!({"op":"jcs_canonicalize","json":"{ \"b\": 1, \"a\": 2 }"});
            let out = op_jcs_canonicalize(&req).expect("canonicalize");
            assert_eq!(out["canonical_json"], r#"{"a":2,"b":1}"#);
            let commitment = out["commitment"].as_str().expect("hex");
            assert_eq!(commitment.len(), 128, "SHA-512 hex digest");
        }

        #[test]
        fn jcs_orders_keys_by_utf16_code_units_not_scalar_value() {
            let input = "{\"\\ud83d\\ude00\":1,\"\\ue000\":2}";
            let req = json!({"op":"jcs_canonicalize","json": input});
            let out = op_jcs_canonicalize(&req).expect("canonicalize");
            let expected = "{\"".to_owned() + "\u{1F600}" + "\":1,\"\u{E000}\":2}";
            assert_eq!(out["canonical_json"], expected);
        }

        #[test]
        fn jcs_refuses_malformed_json() {
            let req = json!({"op":"jcs_canonicalize","json":"{not json"});
            assert!(op_jcs_canonicalize(&req).is_err());
        }

        #[test]
        fn jcs_refuses_duplicate_keys_at_any_depth() {
            let top = json!({"op":"jcs_canonicalize","json":r#"{"a":1,"b":2,"a":3}"#});
            let e = op_jcs_canonicalize(&top).expect_err("top-level duplicate refused");
            assert_eq!(e.code, "bad_json");
            assert!(e.message.starts_with("malformed:"));

            let nested =
                json!({"op":"jcs_canonicalize","json":r#"{"outer":{"x":1,"y":{"x":2,"x":3}}}"#});
            assert_eq!(
                op_jcs_canonicalize(&nested).expect_err("nested").code,
                "bad_json"
            );

            let siblings = json!({"op":"jcs_canonicalize","json":r#"{"p":{"k":1},"q":{"k":2}}"#});
            let out = op_jcs_canonicalize(&siblings).expect("sibling keys are lawful");
            assert_eq!(out["canonical_json"], r#"{"p":{"k":1},"q":{"k":2}}"#);
        }

        #[test]
        fn jcs_refuses_fractional_numbers() {
            let req = json!({"op":"jcs_canonicalize","json":"{\"a\":1.5}"});
            assert_eq!(
                op_jcs_canonicalize(&req).expect_err("fraction").code,
                "bad_json"
            );
        }

        #[test]
        fn jcs_commitment_is_domain_separated_not_plain_sha512() {
            let req = json!({"op":"jcs_canonicalize","json":r#"{"b":1,"a":2}"#});
            let out = op_jcs_canonicalize(&req).expect("canonicalize");
            let canonical = out["canonical_json"].as_str().expect("canonical");
            let plain = hex_encode(&affidavit_core::digest::sha512(canonical.as_bytes()));
            assert_ne!(out["commitment"].as_str().expect("hex"), plain);
        }
    }
}

/// Domain-separated subject digests for the JSON ABI.
pub mod crypto {
    // Domain-separated subject digests for the JSON ABI.
    //
    // `derive_subject_digest` is the SHA-512 (64-byte) subject digest law:
    // `sha512(tag || 0x00 || tag || 0x00 || u64_be(len) || subject)`. The
    // signing-envelope binding check (`verify_signature_input`) depended on the
    // retired core `crypto_verify` module and is removed; its ABI op now answers
    // a typed `malformed` error whose message starts with `unsupported`.

    use crate::abi::{err, field, hex_decode, hex_encode, AbiError};
    use affidavit_core::digest::sha512;
    use serde_json::{json, Map, Value};

    /// Domain-separated SHA-512 subject digest, with the domain tag as an INPUT.
    ///
    /// Pre-image: `tag || 0x00 || tag || 0x00 || u64_be(len) || subject`.
    pub fn derive_subject_digest(domain_tag: &str, subject: &[u8]) -> [u8; 64] {
        sha512(&pre_image(domain_tag, subject))
    }

    /// The ABI op behind `{"op":"derive_subject_digest"}`. Request:
    /// `{"domain_tag": "<string>", "subject": "<string>"}` or
    /// `{"domain_tag": ..., "subject_hex": "<hex bytes>"}` (exactly one of the
    /// two subject fields). Response adds `digest_hex` (128 lowercase hex chars)
    /// and `pre_image_hex` (the exact bytes hashed).
    pub(crate) fn op_derive_subject_digest(req: &Value) -> Result<Map<String, Value>, AbiError> {
        let domain_tag = field(req, "domain_tag")?
            .as_str()
            .ok_or_else(|| err("bad_field", "`domain_tag` must be a string"))?;
        let subject: Vec<u8> = match (
            req.get("subject").and_then(Value::as_str),
            req.get("subject_hex").and_then(Value::as_str),
        ) {
            (Some(_), Some(_)) => {
                return Err(err(
                    "bad_field",
                    "pass exactly one of `subject` or `subject_hex`, not both",
                ))
            }
            (Some(s), None) => s.as_bytes().to_vec(),
            (None, Some(h)) => hex_decode(h).ok_or_else(|| {
                err(
                    "bad_field",
                    "`subject_hex` must be valid lowercase hex",
                )
            })?,
            (None, None) => {
                return Err(err(
                    "missing_field",
                    "request needs one of `subject` or `subject_hex`",
                ))
            }
        };
        if domain_tag.is_empty() {
            return Err(err("bad_field", "`domain_tag` must not be empty"));
        }
        let digest = derive_subject_digest(domain_tag, &subject);
        let pre = pre_image(domain_tag, &subject);
        Ok(crate::abi::obj(json!({
            "digest_hex": hex_encode(&digest),
            "pre_image_hex": hex_encode(&pre),
        })))
    }

    /// The exact bytes hashed, exposed for audit.
    fn pre_image(domain_tag: &str, subject: &[u8]) -> Vec<u8> {
        let mut buf = Vec::with_capacity(
            2usize
                .saturating_mul(domain_tag.len())
                .saturating_add(10)
                .saturating_add(subject.len()),
        );
        buf.extend_from_slice(domain_tag.as_bytes());
        buf.push(0x00);
        buf.extend_from_slice(domain_tag.as_bytes());
        buf.push(0x00);
        buf.extend_from_slice(&(subject.len() as u64).to_be_bytes());
        buf.extend_from_slice(subject);
        buf
    }

    /// The ABI op behind `{"op":"verify_signature_input"}`: retired with the core
    /// `crypto_verify` envelope law; always a typed `malformed` error.
    pub(crate) fn op_verify_signature_input(_req: &Value) -> Result<Map<String, Value>, AbiError> {
        Err(err(
            "malformed",
            "unsupported: verify_signature_input is retired (core crypto_verify envelope removed)",
        ))
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        const KAT_TAG: &str = "affidavit-paid-delivery/v1";
        const KAT_SUBJECT: &str = "paid-delivery:evt-001";

        #[test]
        fn digest_is_sha512_of_the_pre_image() {
            let d = derive_subject_digest(KAT_TAG, KAT_SUBJECT.as_bytes());
            assert_eq!(d, sha512(&pre_image(KAT_TAG, KAT_SUBJECT.as_bytes())));
            assert_eq!(d.len(), 64);
        }

        #[test]
        fn domains_are_separated() {
            let a = derive_subject_digest("affidavit-paid-delivery/v1", b"x");
            let b = derive_subject_digest("affidavit.other-domain/v1", b"x");
            assert_ne!(a, b);
            let pre = pre_image("affidavit-paid-delivery/v1", b"x");
            let mut single = Vec::new();
            single.extend_from_slice(KAT_TAG.as_bytes());
            single.push(0x00);
            single.extend_from_slice(b"x");
            assert_ne!(pre, single);
        }

        #[test]
        fn deterministic_and_length_prefixed() {
            assert_eq!(
                derive_subject_digest(KAT_TAG, b"subject"),
                derive_subject_digest(KAT_TAG, b"subject")
            );
            assert_ne!(derive_subject_digest(KAT_TAG, b""), [0u8; 64]);
        }

        #[test]
        fn op_accepts_string_and_hex_subjects_and_refuses_bad_input() {
            use crate::abi::Res;
            let by_string = op_derive_subject_digest(&json!({
                "domain_tag": KAT_TAG,
                "subject": KAT_SUBJECT,
            }))
            .unwrap();
            let by_hex = op_derive_subject_digest(&json!({
                "domain_tag": KAT_TAG,
                "subject_hex": hex_encode(KAT_SUBJECT.as_bytes()),
            }))
            .unwrap();
            assert_eq!(by_string, by_hex);
            let want = hex_encode(&derive_subject_digest(KAT_TAG, KAT_SUBJECT.as_bytes()));
            assert_eq!(
                by_string.get("digest_hex").and_then(Value::as_str),
                Some(want.as_str())
            );
            let pre = hex_decode(
                by_string
                    .get("pre_image_hex")
                    .and_then(Value::as_str)
                    .unwrap(),
            )
            .unwrap();
            let tag = KAT_TAG.as_bytes();
            assert_eq!(&pre[..tag.len()], tag);
            assert_eq!(pre[tag.len()], 0x00);
            assert_eq!(
                &pre[2 * tag.len() + 2..2 * tag.len() + 10],
                &21u64.to_be_bytes()
            );
            assert_eq!(&pre[2 * tag.len() + 10..], KAT_SUBJECT.as_bytes());
            let r: Res<_> = op_derive_subject_digest(&json!({
                "domain_tag": KAT_TAG, "subject": "a", "subject_hex": "61"
            }));
            assert_eq!(r.unwrap_err().code, "bad_field");
            let r: Res<_> = op_derive_subject_digest(&json!({"domain_tag": KAT_TAG}));
            assert_eq!(r.unwrap_err().code, "missing_field");
            let r: Res<_> = op_derive_subject_digest(&json!({"domain_tag": "", "subject": "a"}));
            assert_eq!(r.unwrap_err().code, "bad_field");
            let r: Res<_> =
                op_derive_subject_digest(&json!({"domain_tag": KAT_TAG, "subject_hex": "zz"}));
            assert_eq!(r.unwrap_err().code, "bad_field");
        }

        #[test]
        fn signature_input_op_is_a_typed_unsupported_error() {
            let r = op_verify_signature_input(&json!({}));
            let e = r.unwrap_err();
            assert_eq!(e.code, "malformed");
            assert!(e.message.starts_with("unsupported"));
        }
    }
}

/// ML-DSA-87 (FIPS 204) verification ops over the `affidavit_core::pqc` seam.
pub mod pqc {
    // ML-DSA-87 (FIPS 204) verification ops over the `affidavit_core::pqc` seam.
    //
    // No lattice arithmetic happens here: bytes are routed to
    // `affidavit_core::pqc::mldsa87_verify` and its verdict is reported verbatim.
    //
    // Ops:
    //
    // * `pqc_verify` - verify an ML-DSA-87 signature over a message and report
    //   the verdict JSON. A failed verification is a verdict, not an ABI error.
    // * `pqc_assemble` - seals an event chain via the same deterministic path as
    //   `assemble`, then binds the ML-DSA-87 verdict into the result. The signed
    //   message is the compact JSON serialization of the request's `events`
    //   array. Profile `classical` needs no signature; `pqc` (default) refuses
    //   with a typed `pqc_refused` error when verification fails.
    //
    // Doctrine, preserved: *certify, don't decide.*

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
            // `Profile::Classical` never reports `accepted: true` without PQC verification.
            "accepted": profile == Profile::Pqc && verdict.is_ok(),
            "pq_checked": profile == Profile::Pqc,
            "classical_downgrade_refused": profile == Profile::Classical,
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
            assert_eq!(r.get("accepted"), Some(&json!(false)));
            assert_eq!(r.get("pq_checked"), Some(&json!(false)));
            assert_eq!(r.get("classical_downgrade_refused"), Some(&json!(true)));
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
            assert_eq!(ok.get("classical_downgrade_refused"), Some(&json!(false)));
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
}

/// The `core/v1` receipt: canonical bytes, rolling SHA-512 chain, and 7-stage certify pipeline.
pub mod receipt {
    // The `core/v1` receipt: canonical bytes, the rolling SHA-512 chain
    // (`affidavit_core::digest`), and the 7-stage certify pipeline.
    //
    // Doctrine, preserved: this module *certifies* a receipt against the format
    // standard. It never decides whether the recorded work was honest.

    use serde::{Deserialize, Serialize};

    /// Format version this verifier certifies (root `chain::FORMAT_VERSION`).
    pub const FORMAT_VERSION: &str = "core/v1";

    /// Genesis seed, frozen at the SHA-512 generation (v26.12.8); the prior
    /// generation's chains are not verifiable under this seed by design.
    pub const GENESIS_SEED: &str = "affidavit-v26.12.8-genesis";

    const HASH_HEX_LEN: usize = 128;

    /// A qualified object reference (root `types::ObjectRef`).
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct ObjectRef {
        /// Stable identifier of the referenced object.
        pub id: String,
        /// OCEL object type.
        pub obj_type: String,
        /// Optional role qualifier (serialized as `null` when absent).
        #[serde(default)]
        pub qualifier: Option<String>,
    }

    /// One append-only operation-event (root `types::OperationEvent`).
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct OperationEvent {
        /// Event identifier, unique within the receipt.
        pub id: String,
        /// Monotonic logical sequence number.
        pub seq: u64,
        /// Kind of operation recorded.
        pub event_type: String,
        /// Objects this event relates to.
        pub objects: Vec<ObjectRef>,
        /// SHA-512 commitment (lowercase hex, 128 chars) to the payload bytes.
        pub payload_commitment: String,
    }

    /// A receipt as it arrives from a host. Deliberately permissive: the verifier,
    /// not the parser, decides validity.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct Receipt {
        /// Format version string.
        pub format_version: String,
        /// Ordered events.
        pub events: Vec<OperationEvent>,
        /// Stored rolling chain hash (lowercase hex).
        pub chain_hash: String,
    }

    /// One stage's result (root `types::CheckOutcome`).
    #[derive(Debug, Clone, PartialEq, Eq, Serialize)]
    pub struct CheckOutcome {
        /// Stage name, e.g. `chain_integrity`.
        pub stage: String,
        /// Whether the stage passed.
        pub passed: bool,
        /// Human-readable detail (identical wording to `affi verify`).
        pub detail: String,
    }

    /// The verdict: accepted iff every stage passed (root `types::Verdict`).
    #[derive(Debug, Clone, PartialEq, Eq, Serialize)]
    pub struct Verdict {
        /// True iff all stages passed.
        pub accepted: bool,
        /// Profile evaluated, spelled as `affi verify --format json` spells it
        /// (the root `ProfileId` variant name, `CoreV1`).
        pub profile: &'static str,
        /// Per-stage outcomes in pipeline order.
        pub outcomes: Vec<CheckOutcome>,
        /// `all stages passed`, or `<stage>: <detail>` of the first failure.
        pub reason: String,
    }

    /// SHA-512 of `bytes` as lowercase hex (128 chars), via `affidavit_core::digest`.
    pub fn sha512_hex(bytes: &[u8]) -> String {
        const D: &[u8; 16] = b"0123456789abcdef";
        let digest = affidavit_core::digest::sha512(bytes);
        let mut s = String::with_capacity(HASH_HEX_LEN);
        for &x in &digest {
            s.push(char::from(
                D.get((x >> 4) as usize).copied().unwrap_or(b'0'),
            ));
            s.push(char::from(
                D.get((x & 15) as usize).copied().unwrap_or(b'0'),
            ));
        }
        s
    }

    /// Canonical bytes: compact JSON with every object's keys sorted (byte-wise).
    /// `serde_json::Map` is a `BTreeMap` (no `preserve_order`), so converting to a
    /// `Value` sorts keys at every depth — identical to the root `canonical_bytes`.
    pub fn canonical_bytes<T: Serialize>(value: &T) -> Result<Vec<u8>, serde_json::Error> {
        serde_json::to_vec(&serde_json::to_value(value)?)
    }

    fn fold_event(prev_hex: &str, event: &OperationEvent) -> Result<String, serde_json::Error> {
        let event_bytes = canonical_bytes(event)?;
        let mut buf = Vec::with_capacity(prev_hex.len() + event_bytes.len());
        buf.extend_from_slice(prev_hex.as_bytes());
        buf.extend_from_slice(&event_bytes);
        Ok(sha512_hex(&buf))
    }

    /// Recompute the rolling chain hash: `h0 = sha512(GENESIS_SEED)`,
    /// `hn = sha512(h(n-1).hex || canonical_bytes(event_n))`.
    pub fn recompute_chain(events: &[OperationEvent]) -> Result<String, serde_json::Error> {
        let mut acc = sha512_hex(GENESIS_SEED.as_bytes());
        for event in events {
            acc = fold_event(&acc, event)?;
        }
        Ok(acc)
    }

    /// Content address of a receipt: `sha512(canonical_bytes(receipt))`.
    pub fn content_address(receipt: &Receipt) -> Result<String, serde_json::Error> {
        Ok(sha512_hex(&canonical_bytes(receipt)?))
    }

    /// Seal `events` into a receipt, recomputing `seq` from position is the
    /// caller's job; this only folds the chain.
    pub fn seal(events: Vec<OperationEvent>) -> Result<Receipt, serde_json::Error> {
        let chain_hash = recompute_chain(&events)?;
        Ok(Receipt {
            format_version: FORMAT_VERSION.to_string(),
            events,
            chain_hash,
        })
    }

    fn is_well_formed_hash(hex: &str) -> bool {
        hex.len() == HASH_HEX_LEN
            && hex
                .chars()
                .all(|c| c.is_ascii_hexdigit() && !c.is_uppercase())
    }

    fn outcome(stage: &str, passed: bool, detail: String) -> CheckOutcome {
        CheckOutcome {
            stage: stage.to_string(),
            passed,
            detail,
        }
    }

    /// Stage 1–7 certify pipeline. Pure and deterministic over the receipt.
    pub fn verify(receipt: &Receipt) -> Verdict {
        let outcomes = vec![
            stage_decode(receipt),
            stage_check_format(receipt),
            stage_chain_integrity(receipt),
            stage_continuity(receipt),
            stage_verify_commitments(receipt),
            stage_evaluate_profile(receipt),
        ];
        finish(outcomes)
    }

    /// Stage 7 — `emit_verdict`: accepted iff every prior stage passed.
    pub fn finish(outcomes: Vec<CheckOutcome>) -> Verdict {
        let reason = match outcomes.iter().find(|o| !o.passed) {
            Some(o) => format!("{}: {}", o.stage, o.detail),
            None => "all stages passed".to_string(),
        };
        Verdict {
            accepted: outcomes.iter().all(|o| o.passed),
            profile: "CoreV1",
            outcomes,
            reason,
        }
    }

    fn stage_decode(r: &Receipt) -> CheckOutcome {
        let passed = !r.format_version.trim().is_empty() && !r.events.is_empty();
        let detail = if passed {
            format!("{} event(s), format_version present", r.events.len())
        } else if r.format_version.trim().is_empty() {
            "format_version is empty or unparseable".to_string()
        } else {
            "receipt has no events".to_string()
        };
        outcome("decode", passed, detail)
    }

    fn stage_check_format(r: &Receipt) -> CheckOutcome {
        let passed = r.format_version == FORMAT_VERSION;
        let detail = if passed {
            format!("format_version == {FORMAT_VERSION}")
        } else {
            format!(
                "expected format_version {FORMAT_VERSION}, found {}",
                r.format_version
            )
        };
        outcome("check_format", passed, detail)
    }

    fn stage_chain_integrity(r: &Receipt) -> CheckOutcome {
        match recompute_chain(&r.events) {
            Ok(computed) => {
                let passed = computed == r.chain_hash;
                let detail = if passed {
                    "recomputed chain hash matches stored chain_hash".to_string()
                } else {
                    format!(
                        "chain hash mismatch: stored {}, recomputed {}",
                        r.chain_hash, computed
                    )
                };
                outcome("chain_integrity", passed, detail)
            }
            Err(e) => outcome(
                "chain_integrity",
                false,
                format!("could not canonicalize an event: {e}"),
            ),
        }
    }

    fn stage_continuity(r: &Receipt) -> CheckOutcome {
        let mut seen = std::collections::BTreeSet::new();
        for (index, event) in r.events.iter().enumerate() {
            let expected = index as u64;
            if event.seq != expected {
                return outcome(
                    "continuity",
                    false,
                    format!(
                        "seq gap at position {index}: expected {expected}, found {}",
                        event.seq
                    ),
                );
            }
            if !seen.insert(event.id.as_str()) {
                return outcome(
                    "continuity",
                    false,
                    format!("duplicate event id: {}", event.id),
                );
            }
        }
        outcome(
            "continuity",
            true,
            format!(
                "{} event(s) with contiguous seq and unique ids",
                r.events.len()
            ),
        )
    }

    fn stage_verify_commitments(r: &Receipt) -> CheckOutcome {
        for event in &r.events {
            if !is_well_formed_hash(&event.payload_commitment) {
                return outcome(
                    "verify_commitments",
                    false,
                    format!(
                        "event {} has a malformed commitment (expected {HASH_HEX_LEN} lowercase hex chars)",
                        event.id
                    ),
                );
            }
        }
        outcome(
            "verify_commitments",
            true,
            "all commitments are well-formed SHA-512 digests".to_string(),
        )
    }

    fn stage_evaluate_profile(r: &Receipt) -> CheckOutcome {
        for event in &r.events {
            if event.event_type.trim().is_empty() {
                return outcome(
                    "evaluate_profile",
                    false,
                    format!("event {} has an empty event_type", event.id),
                );
            }
            if event.payload_commitment.is_empty() {
                return outcome(
                    "evaluate_profile",
                    false,
                    format!("event {} is missing a commitment", event.id),
                );
            }
        }
        outcome(
            "evaluate_profile",
            true,
            format!("profile {FORMAT_VERSION} satisfied"),
        )
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        pub(crate) fn event(id: &str, seq: u64, ty: &str, payload: &[u8]) -> OperationEvent {
            OperationEvent {
                id: id.into(),
                seq,
                event_type: ty.into(),
                objects: vec![ObjectRef {
                    id: format!("obj-{id}"),
                    obj_type: "artifact".into(),
                    qualifier: None,
                }],
                payload_commitment: sha512_hex(payload),
            }
        }

        fn two() -> Receipt {
            seal(vec![
                event("e0", 0, "emit", b"payload-zero"),
                event("e1", 1, "emit", b"payload-one"),
            ])
            .expect("seal")
        }

        #[test]
        fn canonical_json_sorts_keys_and_keeps_null_qualifier() {
            // Guards the no-`preserve_order` invariant AND the exact byte layout
            // the root crate hashes.
            let bytes = canonical_bytes(&event("a", 3, "t", b"x")).unwrap();
            let text = String::from_utf8(bytes).unwrap();
            assert_eq!(
                text,
                format!(
                    "{{\"event_type\":\"t\",\"id\":\"a\",\"objects\":[{{\"id\":\"obj-a\",\"obj_type\":\"artifact\",\"qualifier\":null}}],\"payload_commitment\":\"{}\",\"seq\":3}}",
                    sha512_hex(b"x")
                )
            );
        }

        #[test]
        fn valid_receipt_accepts() {
            let v = verify(&two());
            assert!(v.accepted, "{}", v.reason);
            assert_eq!(v.reason, "all stages passed");
            assert_eq!(v.outcomes.len(), 6);
        }

        #[test]
        fn genesis_seed_is_frozen_not_version_derived() {
            assert_eq!(
                GENESIS_SEED, "affidavit-v26.12.8-genesis",
                "seed is frozen to the SHA-512 generation, independent of CARGO_PKG_VERSION"
            );
        }

        #[test]
        fn tampered_commitment_breaks_chain_integrity_only() {
            let mut r = two();
            r.events[1].payload_commitment = sha512_hex(b"tampered");
            let v = verify(&r);
            assert!(!v.accepted);
            assert!(v.reason.starts_with("chain_integrity: chain hash mismatch"));
        }

        #[test]
        fn seq_gap_and_duplicate_id_fail_continuity() {
            let mut r = two();
            r.events[1].seq = 2;
            r.chain_hash = recompute_chain(&r.events).unwrap();
            assert!(verify(&r)
                .reason
                .starts_with("continuity: seq gap at position 1"));

            let mut r = two();
            r.events[1].id = "e0".into();
            r.chain_hash = recompute_chain(&r.events).unwrap();
            assert_eq!(verify(&r).reason, "continuity: duplicate event id: e0");
        }

        #[test]
        fn wrong_format_and_malformed_commitment_are_named() {
            let mut r = two();
            r.format_version = "1.0.0".into();
            assert!(verify(&r).reason.starts_with("check_format:"));

            let mut r = two();
            r.events[0].payload_commitment = "ABC".into();
            r.chain_hash = recompute_chain(&r.events).unwrap();
            assert!(verify(&r).reason.starts_with("verify_commitments:"));
        }

        #[test]
        fn empty_chain_is_the_genesis_hash() {
            let r = seal(vec![]).unwrap();
            assert_eq!(r.chain_hash, sha512_hex(GENESIS_SEED.as_bytes()));
            let v = verify(&r);
            assert!(!v.accepted);
            assert!(v.reason.starts_with("decode:"));
        }
    }
}

/// The `verify_signature` op: stateless per-algorithm signature adjudication.
pub mod signature {
    // The `verify_signature` op: stateless per-algorithm signature adjudication
    // over caller-supplied bytes.
    //
    // Boundary: no registry, revocation, replay state or policy - it answers ONE
    // question: does `signature` verify over `signing_input` under `public_key`
    // for `alg`? `valid: true` means exactly "the bytes verify under the key".
    //
    // Algorithms:
    // - `ES256`: P-256 ECDSA (SHA-256), DER signature, SEC1 **uncompressed**
    //   public key (`0x04 || X || Y`), high-s refused (canonical-form law).
    // - `ML-DSA-87`: FIPS 204 pure ML-DSA-87 via `affidavit_core::pqc`, optional
    //   `ctx`/`ctx_hex` context (empty default).
    //
    // Typed refusals surface as `{"ok":true,"valid":false,"refusal":"..."}`;
    // malformed *requests* (missing/non-string fields, bad hex) are ABI errors.

    use affidavit_core::pqc::mldsa87_verify;
    use affidavit_core::profile::ProfileRefusal;
    use affidavit_core::refuse::Refusal;
    use serde_json::{json, Map, Value};

    use crate::abi::{err, field, obj, Res};

    /// Strict lowercase hex decode; `None` on odd length or any non-`[0-9a-f]` byte.
    fn hex_decode(s: &str) -> Option<Vec<u8>> {
        fn nib(c: u8) -> Option<u8> {
            match c {
                b'0'..=b'9' => Some(c - b'0'),
                b'a'..=b'f' => Some(c - b'a' + 10),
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
            assert_eq!(
                code(json!({"op": "verify_signature", "alg": "ES256",
                    "public_key_hex": "AA", "signature_hex": "bb",
                    "signing_input_hex": "72"})),
                "bad_field"
            );
            assert_eq!(
                code(json!({"op": "verify_signature", "alg": "ES256",
                    "public_key_hex": "aa", "signature_hex": "BB",
                    "signing_input_hex": "72"})),
                "bad_field"
            );
        }
    }
}
