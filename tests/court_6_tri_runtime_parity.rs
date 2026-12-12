//! Court 6: native vs wasm32 (wasmi) byte-identical parity.
//!
//! Every deterministic request (successes and typed refusals) is executed through
//! `affidavit_wasm::abi::call` natively and through the real `af_alloc`/`af_call`/`af_free`
//! ABI of the compiled wasm32 artifact under wasmi. Response bytes must be identical, and every
//! response must satisfy the case's exact expectations (JSON-pointer equalities, including the
//! exact typed refusal codes).
//!
//! Golden: cases flagged `golden` must also equal `tests/golden/parity_v26_12_8.hex` (one
//! lowercase-hex line per golden case, in corpus order). The golden file is committed evidence:
//! a missing or empty golden is a hard failure. It is only (re)written when the operator sets
//! `AFFIDAVIT_BLESS_GOLDEN=1` for the native test (record it, review the diff, commit it). The BEAM
//! (wasmex) leg lives in the consumer repo and replays the same golden file.
//!
//! The corpus covers hashing, JCS, commit/assemble/verify (accept and tamper), ML-DSA-87
//! verify and pqc_assemble (valid, tampered signature, wrong context, bad key, bad hex) and
//! typed refusals. Not exercised here (no ABI op exists for them): ML-KEM, GMAC, LMS, CTRT,
//! phi-lease, meter.
//!
//! Expected values for derive_subject_digest, jcs_canonicalize and commit are recomputed in the
//! test from `affidavit_core::digest` (independent of the ABI op under test); signatures are built
//! with the library signer inside the test (deterministic ML-DSA-87), never pasted.
//!
//! Golden bless flow (operator-only, never automatic):
//!   1. Change the corpus or an op deliberately; the native golden test then fails with a diff hint.
//!   2. Run: `AFFIDAVIT_BLESS_GOLDEN=1 cargo test --test court_6_tri_runtime_parity
//!      native_responses_match_golden` (rewrites `tests/golden/parity_v26_12_8.hex` from the native leg).
//!   3. Review `git diff tests/golden/` line by line (one hex line per golden case, corpus order).
//!   4. Re-run the whole court without the env var: the wasmi leg must reproduce the same file.
//!   5. Commit the golden with the corpus change. Do not bless to silence an unexplained diff.
//!
//! Artifact freshness: the wasm artifact must be newer than every source that compiles into it
//! (`affidavit-wasm/src`, `affidavit-core/src`, member and root manifests, `Cargo.lock`). A stale
//! artifact fails loudly with the rebuild command. `AFFIDAVIT_REBUILD_WASM=1` rebuilds the default
//! release artifact in-test (real `cargo build`, no AFFIDAVIT_WASM override) before the check.
//!
//! Required dev-dependencies (owned by Cargo.toml lane): `wasmi` and `affidavit-wasm`.
//! Wasm artifact: `AFFIDAVIT_WASM=<path>` or the workspace release path
//! `target/wasm32-unknown-unknown/release/affidavit_wasm.wasm`. A missing artifact fails loudly.

use std::path::{Path, PathBuf};
use std::time::SystemTime;

use affidavit_core::digest::{sha512, sha512_domain};
use affidavit_core::pqc::{mldsa87_keygen, mldsa87_sign, SignMode};
use affidavit_core::refuse::Refusal;
use serde_json::{json, Value};
use wasmi::{Engine, Linker, Module, Store};

struct Case {
    name: &'static str,
    req: Vec<u8>,
    /// Compared against the committed golden file.
    golden: bool,
    /// JSON-pointer -> expected value, all must hold on the response.
    expect: Vec<(&'static str, Value)>,
}

fn hex(bytes: &[u8]) -> String {
    const D: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(char::from(D[usize::from(b >> 4)]));
        s.push(char::from(D[usize::from(b & 15)]));
    }
    s
}

fn native(req: &[u8]) -> Vec<u8> {
    affidavit_wasm::abi::call(req)
}

fn flip(b: &[u8], idx: usize) -> Vec<u8> {
    let mut c = b.to_vec();
    match c.get_mut(idx) {
        Some(x) => *x ^= 1,
        None => panic!("flip index {idx} out of range for {} bytes", b.len()),
    }
    c
}

/// Exact bytes hashed by derive_subject_digest: tag 00 tag 00 be64(len) subject.
fn subject_pre_image(tag: &str, subject: &[u8]) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(tag.as_bytes());
    b.push(0);
    b.extend_from_slice(tag.as_bytes());
    b.push(0);
    b.extend_from_slice(&(subject.len() as u64).to_be_bytes());
    b.extend_from_slice(subject);
    b
}

/// Success expectations for derive_subject_digest, recomputed from the core hash.
fn derive_expect(tag: &str, subject: &[u8]) -> Vec<(&'static str, Value)> {
    let pre = subject_pre_image(tag, subject);
    vec![
        ("/ok", json!(true)),
        ("/digest_hex", json!(hex(&sha512(&pre)))),
        ("/pre_image_hex", json!(hex(&pre))),
    ]
}

/// Success expectations for jcs_canonicalize given the RFC 8785 canonical text.
fn jcs_expect(canonical: &str) -> Vec<(&'static str, Value)> {
    vec![
        ("/ok", json!(true)),
        ("/canonical_json", json!(canonical)),
        (
            "/commitment",
            json!(hex(&sha512_domain(
                b"affidavit.crypto-trust-plane.v2",
                &[canonical.as_bytes()]
            ))),
        ),
    ]
}

fn fail_expect(code: &'static str) -> Vec<(&'static str, Value)> {
    vec![("/ok", json!(false)), ("/error/code", json!(code))]
}

/// Deterministic request corpus: ops that carry no wall-clock or randomness, plus mutations.
fn corpus() -> Vec<Case> {
    let r = |s: &str| s.as_bytes().to_vec();
    let j = |v: Value| -> Vec<u8> {
        match serde_json::to_vec(&v) {
            Ok(b) => b,
            Err(e) => panic!("corpus json: {e}"),
        }
    };
    let mut v = vec![
        Case {
            name: "derive_subject_digest/text",
            req: r(
                r#"{"op":"derive_subject_digest","domain_tag":"affidavit/parity/v26.12.8","subject":"parity-subject"}"#,
            ),
            golden: true,
            expect: derive_expect("affidavit/parity/v26.12.8", b"parity-subject"),
        },
        Case {
            name: "derive_subject_digest/hex",
            req: r(
                r#"{"op":"derive_subject_digest","domain_tag":"affidavit/parity/v26.12.8","subject_hex":"00ff10ab"}"#,
            ),
            golden: true,
            expect: derive_expect("affidavit/parity/v26.12.8", &[0x00, 0xff, 0x10, 0xab]),
        },
        Case {
            name: "jcs_canonicalize/ordered",
            req: r(
                r#"{"op":"jcs_canonicalize","json":"{\"b\":[3,2,1],\"a\":{\"z\":null,\"y\":true},\"\\u00e9\":\"x\"}"}"#,
            ),
            golden: true,
            expect: jcs_expect("{\"a\":{\"y\":true,\"z\":null},\"b\":[3,2,1],\"\u{e9}\":\"x\"}"),
        },
        Case {
            name: "mutation/duplicate_key",
            req: r(r#"{"op":"jcs_canonicalize","json":"{\"a\":1,\"a\":2}"}"#),
            golden: true,
            expect: vec![("/ok", json!(false)), ("/error/code", json!("bad_json"))],
        },
        Case {
            name: "mutation/missing_domain_tag",
            req: r(r#"{"op":"derive_subject_digest","subject":"x"}"#),
            golden: true,
            expect: vec![
                ("/ok", json!(false)),
                ("/error/code", json!("missing_field")),
            ],
        },
        Case {
            name: "mutation/unknown_op",
            req: r(r#"{"op":"no_such_op"}"#),
            golden: true,
            expect: vec![("/ok", json!(false)), ("/error/code", json!("unknown_op"))],
        },
        Case {
            name: "mutation/bad_json",
            req: r("{not json"),
            golden: true,
            expect: vec![("/ok", json!(false)), ("/error/code", json!("bad_json"))],
        },
        Case {
            name: "mutation/missing_op",
            req: r("{}"),
            golden: true,
            expect: vec![
                ("/ok", json!(false)),
                ("/error/code", json!("missing_field")),
            ],
        },
    ];

    // ---- widened corpus (parity + exact expectations; golden-promotable via AFFIDAVIT_BLESS_GOLDEN)
    v.push(Case {
        name: "capabilities",
        req: r(r#"{"op":"capabilities"}"#),
        golden: false,
        expect: vec![("/ok", json!(true)), ("/hash", json!("sha512"))],
    });
    v.push(Case {
        name: "commit/text",
        req: r(r#"{"op":"commit","payload":"parity"}"#),
        golden: false,
        expect: vec![
            ("/ok", json!(true)),
            ("/commitment", json!(hex(&sha512(b"parity")))),
            ("/bytes", json!(6)),
        ],
    });
    v.push(Case {
        name: "commit/hex",
        req: r(r#"{"op":"commit","payload_hex":"00ff10ab"}"#),
        golden: false,
        expect: vec![
            ("/ok", json!(true)),
            (
                "/commitment",
                json!(hex(&sha512(&[0x00, 0xff, 0x10, 0xab]))),
            ),
        ],
    });
    v.push(Case {
        name: "mutation/commit_bad_hex",
        req: r(r#"{"op":"commit","payload_hex":"zz"}"#),
        golden: false,
        expect: vec![("/ok", json!(false)), ("/error/code", json!("bad_field"))],
    });

    // derive_subject_digest variants: domain separation, text/hex equivalence, empty subject,
    // long subject, uppercase hex, and every typed refusal branch.
    let dt = "affidavit/parity/v26.12.8";
    v.push(Case {
        name: "derive_subject_digest/empty_subject",
        req: j(json!({"op": "derive_subject_digest", "domain_tag": dt, "subject": ""})),
        golden: true,
        expect: derive_expect(dt, b""),
    });
    v.push(Case {
        name: "derive_subject_digest/other_domain",
        req: j(json!({"op": "derive_subject_digest", "domain_tag": "affidavit/other", "subject": "parity-subject"})),
        golden: true,
        expect: derive_expect("affidavit/other", b"parity-subject"),
    });
    let long_subject: Vec<u8> = (0u32..1000).map(|i| (i % 251) as u8).collect();
    v.push(Case {
        name: "derive_subject_digest/long_hex",
        req: j(json!({"op": "derive_subject_digest", "domain_tag": dt, "subject_hex": hex(&long_subject)})),
        golden: true,
        expect: derive_expect(dt, &long_subject),
    });
    v.push(Case {
        name: "derive_subject_digest/uppercase_hex",
        req: j(json!({"op": "derive_subject_digest", "domain_tag": dt, "subject_hex": "00FF10AB"})),
        golden: true,
        expect: derive_expect(dt, &[0x00, 0xff, 0x10, 0xab]),
    });
    v.push(Case {
        name: "derive_subject_digest/utf8_text",
        req: j(json!({"op": "derive_subject_digest", "domain_tag": dt, "subject": "caf\u{e9} \u{1f512}"})),
        golden: true,
        expect: derive_expect(dt, "caf\u{e9} \u{1f512}".as_bytes()),
    });
    v.push(Case {
        name: "mutation/derive_both_subjects",
        req: j(json!({"op": "derive_subject_digest", "domain_tag": dt, "subject": "a", "subject_hex": "61"})),
        golden: true,
        expect: fail_expect("bad_field"),
    });
    v.push(Case {
        name: "mutation/derive_no_subject",
        req: j(json!({"op": "derive_subject_digest", "domain_tag": dt})),
        golden: true,
        expect: fail_expect("missing_field"),
    });
    v.push(Case {
        name: "mutation/derive_empty_domain",
        req: j(json!({"op": "derive_subject_digest", "domain_tag": "", "subject": "a"})),
        golden: true,
        expect: fail_expect("bad_field"),
    });
    v.push(Case {
        name: "mutation/derive_bad_subject_hex",
        req: j(json!({"op": "derive_subject_digest", "domain_tag": dt, "subject_hex": "0g"})),
        golden: true,
        expect: fail_expect("bad_field"),
    });
    v.push(Case {
        name: "mutation/derive_domain_not_string",
        req: j(json!({"op": "derive_subject_digest", "domain_tag": 7, "subject": "a"})),
        golden: true,
        expect: fail_expect("bad_field"),
    });
    v.push(Case {
        name: "retired/verify_signature_input",
        req: r(r#"{"op":"verify_signature_input"}"#),
        golden: true,
        expect: fail_expect("malformed"),
    });

    // jcs_canonicalize: whitespace/escape/ordering normalisation, nesting, refusals.
    v.push(Case {
        name: "jcs_canonicalize/whitespace_and_escapes",
        req: j(json!({
            "op": "jcs_canonicalize",
            "json": "{ \"t\" : [ ] , \"s\" : \"a\\u000ab\\\"\\\\\\/\" }"
        })),
        golden: true,
        expect: jcs_expect("{\"s\":\"a\\nb\\\"\\\\/\",\"t\":[]}"),
    });
    v.push(Case {
        name: "jcs_canonicalize/nested_integers",
        req: j(json!({"op": "jcs_canonicalize", "json": "{\"z\":{\"b\":[10,2,0],\"a\":-5},\"a\":false}"})),
        golden: true,
        expect: jcs_expect("{\"a\":false,\"z\":{\"a\":-5,\"b\":[10,2,0]}}"),
    });
    v.push(Case {
        name: "jcs_canonicalize/scalar_root",
        req: j(json!({"op": "jcs_canonicalize", "json": "  \"x\"  "})),
        golden: true,
        expect: jcs_expect("\"x\""),
    });
    v.push(Case {
        name: "mutation/jcs_fractional_number",
        req: j(json!({"op": "jcs_canonicalize", "json": "{\"a\":1.5}"})),
        golden: true,
        expect: fail_expect("bad_json"),
    });
    v.push(Case {
        name: "mutation/jcs_nested_duplicate_key",
        req: j(json!({"op": "jcs_canonicalize", "json": "{\"o\":{\"k\":1,\"k\":1}}"})),
        golden: true,
        expect: fail_expect("bad_json"),
    });
    v.push(Case {
        name: "mutation/jcs_truncated",
        req: j(json!({"op": "jcs_canonicalize", "json": "{\"a\":["})),
        golden: true,
        expect: fail_expect("bad_json"),
    });
    v.push(Case {
        name: "mutation/jcs_json_not_string",
        req: j(json!({"op": "jcs_canonicalize", "json": {"a": 1}})),
        golden: true,
        expect: fail_expect("bad_field"),
    });

    // assemble / verify: accept and tamper over a receipt produced by the native leg.
    let events = json!([
        {"event_type": "build", "objects": ["repo:main:git"], "payload": "a"},
        {"event_type": "test", "payload": "b"}
    ]);
    let assemble_req = j(json!({"op": "assemble", "events": events}));
    let assembled: Value = match serde_json::from_slice(&native(&assemble_req)) {
        Ok(x) => x,
        Err(e) => panic!("COURT6: native assemble response is not JSON: {e}"),
    };
    assert_eq!(
        assembled.pointer("/ok"),
        Some(&json!(true)),
        "assemble must succeed: {assembled}"
    );
    let receipt = match assembled.get("receipt") {
        Some(x) => x.clone(),
        None => panic!("COURT6: assemble response has no receipt: {assembled}"),
    };
    v.push(Case {
        name: "assemble/two_events",
        req: assemble_req,
        golden: false,
        expect: vec![("/ok", json!(true))],
    });
    v.push(Case {
        name: "verify/accepts_sealed_receipt",
        req: j(json!({"op": "verify", "receipt": receipt})),
        golden: false,
        expect: vec![("/ok", json!(true)), ("/accepted", json!(true))],
    });
    let mut tampered = receipt.clone();
    if let Some(m) = tampered.as_object_mut() {
        m.insert("chain_hash".into(), json!("0".repeat(128)));
    }
    v.push(Case {
        name: "verify/rejects_tampered_chain_hash",
        req: j(json!({"op": "verify", "receipt": tampered})),
        golden: false,
        expect: vec![("/ok", json!(true)), ("/accepted", json!(false))],
    });
    let mut reordered = receipt;
    if let Some(evs) = reordered.get_mut("events").and_then(Value::as_array_mut) {
        evs.reverse();
    }
    v.push(Case {
        name: "verify/rejects_reordered_events",
        req: j(json!({"op": "verify", "receipt": reordered})),
        golden: false,
        expect: vec![("/ok", json!(true)), ("/accepted", json!(false))],
    });

    // ML-DSA-87 (deterministic signing, so the corpus is reproducible).
    let (sk, pk) = mldsa87_keygen(&[0x61u8; 32]);
    let msg = "parity-msg";
    let ctx = "parity-ctx";
    let sig = match mldsa87_sign(&sk, msg.as_bytes(), ctx.as_bytes(), SignMode::Deterministic) {
        Ok(s) => s,
        Err(e) => panic!("COURT6: sign refused: {}", e.name()),
    };
    let pk_hex = hex(&pk);
    let pqc = |msg: &str, ctx: &str, sig: &[u8], pk_hex: &str| {
        j(
            json!({"op": "pqc_verify", "msg": msg, "ctx": ctx, "sig_hex": hex(sig), "pk_hex": pk_hex}),
        )
    };
    v.push(Case {
        name: "pqc_verify/valid",
        req: pqc(msg, ctx, &sig, &pk_hex),
        golden: false,
        expect: vec![
            ("/ok", json!(true)),
            ("/accepted", json!(true)),
            ("/algorithm", json!("ML-DSA-87")),
        ],
    });
    v.push(Case {
        name: "pqc_verify/tampered_signature",
        req: pqc(msg, ctx, &flip(&sig, 100), &pk_hex),
        golden: false,
        expect: vec![
            ("/ok", json!(true)),
            ("/accepted", json!(false)),
            ("/refusal", json!(Refusal::BadSignature.name())),
        ],
    });
    v.push(Case {
        name: "pqc_verify/wrong_context",
        req: pqc(msg, "other-ctx", &sig, &pk_hex),
        golden: false,
        expect: vec![
            ("/ok", json!(true)),
            ("/accepted", json!(false)),
            ("/refusal", json!(Refusal::BadSignature.name())),
        ],
    });
    v.push(Case {
        name: "pqc_verify/wrong_message",
        req: pqc("parity-msg!", ctx, &sig, &pk_hex),
        golden: false,
        expect: vec![
            ("/ok", json!(true)),
            ("/accepted", json!(false)),
            ("/refusal", json!(Refusal::BadSignature.name())),
        ],
    });
    v.push(Case {
        name: "pqc_verify/short_public_key",
        req: pqc(msg, ctx, &sig, &pk_hex[..pk_hex.len() - 2]),
        golden: false,
        expect: vec![
            ("/ok", json!(true)),
            ("/accepted", json!(false)),
            ("/refusal", json!(Refusal::BadKey.name())),
        ],
    });
    v.push(Case {
        name: "pqc_verify/truncated_signature",
        req: pqc(msg, ctx, &sig[..sig.len() - 1], &pk_hex),
        golden: false,
        expect: vec![
            ("/ok", json!(true)),
            ("/accepted", json!(false)),
            ("/refusal", json!(Refusal::BadLength.name())),
        ],
    });
    v.push(Case {
        name: "mutation/pqc_verify_bad_hex",
        req: j(json!({"op": "pqc_verify", "msg": "m", "sig_hex": "zz", "pk_hex": "00"})),
        golden: false,
        expect: vec![("/ok", json!(false)), ("/error/code", json!("bad_field"))],
    });

    // pqc_assemble binds the signature to the compact JSON of the events array (empty ctx).
    let pa_events = json!([{"event_type": "build", "payload": "a"}]);
    let bound = match serde_json::to_vec(&pa_events) {
        Ok(b) => b,
        Err(e) => panic!("corpus json: {e}"),
    };
    let pa_sig = match mldsa87_sign(&sk, &bound, b"", SignMode::Deterministic) {
        Ok(s) => s,
        Err(e) => panic!("COURT6: sign refused: {}", e.name()),
    };
    let pa = |sig: &[u8]| {
        j(json!({
            "op": "pqc_assemble",
            "events": pa_events,
            "ml_dsa_sig_hex": hex(sig),
            "ml_dsa_pk_hex": pk_hex
        }))
    };
    v.push(Case {
        name: "pqc_assemble/valid",
        req: pa(&pa_sig),
        golden: false,
        expect: vec![("/ok", json!(true)), ("/pqc/accepted", json!(true))],
    });
    v.push(Case {
        name: "pqc_assemble/tampered_signature",
        req: pa(&flip(&pa_sig, 100)),
        golden: false,
        expect: vec![
            ("/ok", json!(false)),
            ("/error/code", json!("pqc_refused")),
            ("/error/refusal", json!(Refusal::BadSignature.name())),
        ],
    });
    // Promote the deterministic crypto and commit cases into the committed golden (ML-DSA-87
    // signing is deterministic, keys come from a fixed seed; capabilities/assemble/verify stay
    // outside the golden because they carry version or receipt-shaped fields).
    for c in &mut v {
        if c.name.starts_with("pqc_")
            || c.name.starts_with("mutation/pqc_")
            || c.name.starts_with("commit/")
        {
            c.golden = true;
        }
    }
    v
}

/// Every expectation must hold on `resp`; returns a description of the first violation.
fn check_expect(case: &Case, resp: &[u8]) -> Result<(), String> {
    let v: Value = serde_json::from_slice(resp)
        .map_err(|e| format!("{}: response is not JSON: {e}", case.name))?;
    for (ptr, want) in &case.expect {
        let got = v.pointer(ptr);
        if got != Some(want) {
            return Err(format!(
                "{}: {ptr} expected {want}, got {got:?} in {v}",
                case.name
            ));
        }
    }
    Ok(())
}

struct WasmLeg {
    store: Store<()>,
    memory: wasmi::Memory,
    alloc: wasmi::TypedFunc<u32, u32>,
    free: wasmi::TypedFunc<(u32, u32), ()>,
    call: wasmi::TypedFunc<(u32, u32), u64>,
}

impl WasmLeg {
    fn load(path: &PathBuf) -> Result<WasmLeg, String> {
        let bytes = std::fs::read(path).map_err(|e| format!("read {}: {e}", path.display()))?;
        let engine = Engine::default();
        let module = Module::new(&engine, &bytes[..]).map_err(|e| format!("module: {e}"))?;
        let mut store = Store::new(&engine, ());
        let linker = Linker::<()>::new(&engine);
        let instance = linker
            .instantiate_and_start(&mut store, &module)
            .map_err(|e| format!("instantiate (unresolved import or trap): {e}"))?;
        let memory = instance
            .get_memory(&store, "memory")
            .ok_or("wasm exports no `memory`")?;
        let alloc = instance
            .get_typed_func::<u32, u32>(&store, "af_alloc")
            .map_err(|e| format!("af_alloc: {e}"))?;
        let free = instance
            .get_typed_func::<(u32, u32), ()>(&store, "af_free")
            .map_err(|e| format!("af_free: {e}"))?;
        let call = instance
            .get_typed_func::<(u32, u32), u64>(&store, "af_call")
            .map_err(|e| format!("af_call: {e}"))?;
        Ok(WasmLeg {
            store,
            memory,
            alloc,
            free,
            call,
        })
    }

    fn run(&mut self, req: &[u8]) -> Result<Vec<u8>, String> {
        let len = u32::try_from(req.len()).map_err(|e| e.to_string())?;
        let ptr = self
            .alloc
            .call(&mut self.store, len)
            .map_err(|e| e.to_string())?;
        if ptr == 0 {
            return Err("af_alloc returned null".into());
        }
        self.memory
            .write(&mut self.store, ptr as usize, req)
            .map_err(|e| e.to_string())?;
        let packed = self
            .call
            .call(&mut self.store, (ptr, len))
            .map_err(|e| e.to_string())?;
        let out_ptr = (packed >> 32) as u32;
        let out_len = (packed & 0xffff_ffff) as u32;
        let mut out = vec![0u8; out_len as usize];
        self.memory
            .read(&self.store, out_ptr as usize, &mut out)
            .map_err(|e| e.to_string())?;
        self.free
            .call(&mut self.store, (out_ptr, out_len))
            .map_err(|e| e.to_string())?;
        Ok(out)
    }
}

fn wasm_path() -> PathBuf {
    match std::env::var("AFFIDAVIT_WASM") {
        Ok(p) if !p.is_empty() => PathBuf::from(p),
        _ => PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("target/wasm32-unknown-unknown/release/affidavit_wasm.wasm"),
    }
}

fn mtime(p: &Path) -> Result<SystemTime, String> {
    std::fs::metadata(p)
        .and_then(|m| m.modified())
        .map_err(|e| format!("mtime {}: {e}", p.display()))
}

fn collect_files(dir: &Path, ext: &str, out: &mut Vec<PathBuf>) {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    for e in rd.flatten() {
        let p = e.path();
        if p.is_dir() {
            collect_files(&p, ext, out);
        } else if p.extension().is_some_and(|x| x == ext) {
            out.push(p);
        }
    }
}

/// Every file that compiles into the wasm artifact.
fn wasm_source_files() -> Vec<PathBuf> {
    let r = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let mut v = Vec::new();
    collect_files(&r.join("affidavit-wasm/src"), "rs", &mut v);
    collect_files(&r.join("affidavit-core/src"), "rs", &mut v);
    for m in [
        "Cargo.toml",
        "Cargo.lock",
        "affidavit-wasm/Cargo.toml",
        "affidavit-core/Cargo.toml",
    ] {
        v.push(r.join(m));
    }
    v
}

/// The newest-modified file among `files` (error if any is unreadable or the list is empty).
fn newest(files: &[PathBuf]) -> Result<(SystemTime, PathBuf), String> {
    let mut best: Option<(SystemTime, PathBuf)> = None;
    for f in files {
        let t = mtime(f)?;
        if best.as_ref().map_or(true, |(bt, _)| t > *bt) {
            best = Some((t, f.clone()));
        }
    }
    best.ok_or_else(|| "no source files to compare".to_string())
}

/// Err when any source is newer than the artifact.
fn check_fresh(wasm: &Path, sources: &[PathBuf]) -> Result<(), String> {
    let built = mtime(wasm)?;
    let (t, f) = newest(sources)?;
    if t > built {
        return Err(format!(
            "wasm artifact {} is older than source {}; rebuild: cargo build -p affidavit-wasm \
             --release --target wasm32-unknown-unknown (or AFFIDAVIT_REBUILD_WASM=1)",
            wasm.display(),
            f.display()
        ));
    }
    Ok(())
}

/// Opt-in real rebuild of the default release artifact.
fn rebuild_wasm_if_requested() {
    if std::env::var("AFFIDAVIT_REBUILD_WASM").as_deref() != Ok("1") {
        return;
    }
    assert!(
        std::env::var("AFFIDAVIT_WASM").map_or(true, |p| p.is_empty()),
        "AFFIDAVIT_REBUILD_WASM rebuilds only the default artifact; unset AFFIDAVIT_WASM"
    );
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let out = std::process::Command::new(cargo)
        .args([
            "build",
            "-p",
            "affidavit-wasm",
            "--release",
            "--target",
            "wasm32-unknown-unknown",
        ])
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()
        .unwrap_or_else(|e| panic!("COURT6: spawn cargo build: {e}"));
    assert!(
        out.status.success(),
        "COURT6: wasm rebuild failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

fn golden_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/golden/parity_v26_12_8.hex")
}

fn golden_text(lines: &[String]) -> String {
    let mut s = String::new();
    for l in lines {
        s.push_str(l);
        s.push('\n');
    }
    s
}

/// The only command that rewrites the golden file.
const BLESS_HINT: &str =
    "AFFIDAVIT_BLESS_GOLDEN=1 cargo test --test court_6_tri_runtime_parity native_responses_match_golden";

/// The committed golden. Missing or empty is a hard failure (no self-bootstrap).
fn read_golden() -> String {
    let path = golden_path();
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| {
        panic!(
            "COURT6 FAIL: committed golden missing at {} ({e}); record with: {BLESS_HINT} \
             then review and commit",
            path.display()
        )
    });
    assert!(
        !text.is_empty(),
        "COURT6 FAIL: golden {} is empty",
        path.display()
    );
    text
}

/// Hex lines of the golden-flagged cases, in corpus order, from the native leg.
fn native_golden_lines(cases: &[Case]) -> Vec<String> {
    cases
        .iter()
        .filter(|c| c.golden)
        .map(|c| hex(&native(&c.req)))
        .collect()
}

#[test]
fn corpus_is_wide_and_names_are_unique() {
    let cases = corpus();
    assert!(cases.len() >= 40, "corpus shrank to {} cases", cases.len());
    // Every real ABI op that has a deterministic request must be exercised, with at least one
    // success and one refusal/negative case for the crypto ops.
    let ops_of = |c: &Case| -> String {
        serde_json::from_slice::<Value>(&c.req)
            .ok()
            .and_then(|v| v.get("op").and_then(Value::as_str).map(str::to_string))
            .unwrap_or_default()
    };
    for op in [
        "commit",
        "assemble",
        "verify",
        "derive_subject_digest",
        "jcs_canonicalize",
        "pqc_verify",
        "pqc_assemble",
        "capabilities",
        "verify_signature_input",
    ] {
        assert!(
            cases.iter().any(|c| ops_of(c) == op),
            "corpus has no case for op {op}"
        );
    }
    for op in [
        "derive_subject_digest",
        "jcs_canonicalize",
        "pqc_verify",
        "pqc_assemble",
    ] {
        let neg = cases.iter().filter(|c| ops_of(c) == op).any(|c| {
            c.expect
                .iter()
                .any(|(p, w)| (*p == "/ok" || *p == "/accepted") && *w == json!(false))
        });
        assert!(neg, "corpus has no negative case for op {op}");
    }
    let mut names: Vec<&str> = cases.iter().map(|c| c.name).collect();
    names.sort_unstable();
    let before = names.len();
    names.dedup();
    assert_eq!(before, names.len(), "duplicate case names");
    assert!(cases.iter().any(|c| c.golden), "no golden-flagged case");
}

#[test]
fn native_responses_match_golden() {
    let cases = corpus();
    let lines = native_golden_lines(&cases);
    if std::env::var("AFFIDAVIT_BLESS_GOLDEN").as_deref() == Ok("1") {
        let path = golden_path();
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir).expect("create tests/golden");
        }
        std::fs::write(&path, golden_text(&lines)).expect("write golden");
        eprintln!(
            "COURT6: BLESSED golden at {} ({} lines)",
            path.display(),
            lines.len()
        );
    }
    let on_disk = read_golden();
    assert_eq!(
        on_disk.lines().count(),
        lines.len(),
        "golden line count differs from the golden-flagged corpus size; {BLESS_HINT}"
    );
    assert!(
        on_disk == golden_text(&lines),
        "native output diverged from {}; if the change is intended, review it and bless with: {BLESS_HINT}",
        golden_path().display()
    );
}

#[test]
fn native_responses_meet_exact_expectations() {
    // Vacuity guard: refusals are refused with the exact typed code; successes succeed with the
    // exact payload facts; a response that merely contains `"ok":false` is not enough.
    for case in corpus() {
        if let Err(e) = check_expect(&case, &native(&case.req)) {
            panic!("COURT6 FAIL (native): {e}");
        }
    }
}

#[test]
fn freshness_check_is_not_vacuous() {
    let dir = std::env::temp_dir().join(format!("court6-fresh-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("create scratch dir");
    let wasm = dir.join("a.wasm");
    let src = dir.join("s.rs");
    std::fs::write(&wasm, b"w").expect("write wasm stand-in");
    std::fs::write(&src, b"s").expect("write src stand-in");
    let base = SystemTime::now();
    let set = |p: &Path, t: SystemTime| {
        std::fs::File::options()
            .write(true)
            .open(p)
            .and_then(|f| f.set_modified(t))
            .expect("set mtime");
    };
    set(&wasm, base);
    set(&src, base - std::time::Duration::from_secs(60));
    let fresh = check_fresh(&wasm, &[src.clone()]);
    set(&src, base + std::time::Duration::from_secs(60));
    let stale = check_fresh(&wasm, &[src.clone()]);
    let _ = std::fs::remove_dir_all(&dir);
    assert!(fresh.is_ok(), "older source must read fresh: {fresh:?}");
    assert!(stale.is_err(), "newer source must read stale");
    assert!(
        check_fresh(&wasm, &[]).is_err(),
        "an empty source list must not read fresh"
    );
}

#[test]
fn wasm_source_set_is_nonempty() {
    let files = wasm_source_files();
    let rs = files
        .iter()
        .filter(|p| p.extension().is_some_and(|x| x == "rs"))
        .count();
    assert!(
        rs >= 10,
        "source scan found only {rs} .rs files; paths drifted"
    );
    assert!(
        files
            .iter()
            .any(|p| p.ends_with("affidavit-wasm/src/abi.rs")),
        "abi.rs missing from scan"
    );
}

#[test]
fn wasm32_wasmi_matches_native_and_golden() {
    rebuild_wasm_if_requested();
    let path = wasm_path();
    assert!(
        path.exists(),
        "COURT6 FAIL LOUD: wasm artifact missing at {} (build: cargo build -p affidavit-wasm \
         --release --target wasm32-unknown-unknown, or set AFFIDAVIT_WASM)",
        path.display()
    );
    if let Err(e) = check_fresh(&path, &wasm_source_files()) {
        panic!("COURT6 FAIL (stale artifact): {e}");
    }
    let mut leg = match WasmLeg::load(&path) {
        Ok(l) => l,
        Err(e) => panic!("COURT6 FAIL: wasm load: {e}"),
    };
    let cases = corpus();
    let mut golden_lines = Vec::new();
    for case in &cases {
        let w = leg
            .run(&case.req)
            .unwrap_or_else(|e| panic!("{}: wasm run: {e}", case.name));
        let n = native(&case.req);
        assert!(
            hex(&w) == hex(&n),
            "{}: wasm32 differs from native (a stale artifact is the usual cause: rebuild {} from the \
             current sources)\n wasm:   {}\n native: {}",
            case.name,
            path.display(),
            String::from_utf8_lossy(&w),
            String::from_utf8_lossy(&n)
        );
        if let Err(e) = check_expect(case, &w) {
            panic!("COURT6 FAIL (wasm32): {e}");
        }
        if case.golden {
            golden_lines.push(hex(&w));
        }
    }
    let on_disk = read_golden();
    assert_eq!(
        on_disk,
        golden_text(&golden_lines),
        "wasm32 output diverged from golden"
    );
}
