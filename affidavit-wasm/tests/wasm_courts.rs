// Consolidated wasm court integration tests.
//
// Absorbed from: crypto_abi.rs, ffi_safety.rs, jcs_parity.rs,
// linkme_premise_probe.rs, op_differential.rs, pqc_abi.rs,
// registry_artifacts.rs, wasm_abi.rs.

#![cfg(not(target_arch = "wasm32"))]
// Remaining `.unwrap()`/`.expect()` calls in this 2,295-line consolidated test
// file are kept under an explicit allow; `indexing_slicing` and
// `manual_is_multiple_of` remain denied and fixed in place.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

mod crypto_abi {
    // The crypto surface of the JSON ABI, exercised exactly as a host would drive
    // it (native rlib; the wasm32 parity of the shared ABI is proven by
    // `wasm_abi.rs` and `op_differential.rs`).
    //
    // The signing-envelope binding op `verify_signature_input` was retired with
    // the core `crypto_verify` envelope; its tests are replaced by courts over the
    // ops that exist now: `derive_subject_digest` (SHA-512 pre-image law),
    // `verify_signature` (ES256 and ML-DSA-87, real signatures generated here) and
    // the typed refusal of the retired op. Real collaborators, no mocks.

    use super::common;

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
            *t.get_mut(i)
                .unwrap_or_else(|| panic!("sig index {i} out of bounds")) ^= 0x80;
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
        *bad_pk.first_mut().unwrap_or_else(|| panic!("empty pk")) ^= 0x01;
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
        *mflip.get_mut(7).unwrap_or_else(|| panic!("sig len <= 7")) ^= 0x01;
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
            b"".as_slice(),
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
}

mod ffi_safety {
    // Adversarial FFI guards exercised through the real wasm module in wasmi.
    use super::common;
    use common::Host;
    use serde_json::Value;

    fn read(h: &mut Host, packed: u64) -> Value {
        let (p, l) = ((packed >> 32) as u32, (packed & 0xffff_ffff) as u32);
        let mut buf = vec![0u8; l as usize];
        h.memory.read(&h.store, p as usize, &mut buf).unwrap();
        h.free.call(&mut h.store, (p, l)).unwrap();
        serde_json::from_slice(&buf).expect("typed JSON response")
    }

    #[test]
    fn null_zero_len_and_extreme_lengths_never_trap() {
        let mut h = Host::new();
        // free(null, any) is a no-op.
        h.free.call(&mut h.store, (0, 0)).unwrap();
        h.free.call(&mut h.store, (0, u32::MAX)).unwrap();
        // null ptr with any length -> missing_buffer.
        for len in [0u32, 5, u32::MAX] {
            let p = h.call.call(&mut h.store, (0, len)).unwrap();
            assert_eq!(read(&mut h, p)["error"]["code"], "missing_buffer");
        }
        // alloc(0) is non-null; call(ptr,0) is a typed bad_json, buffer consumed.
        let ptr = h.alloc.call(&mut h.store, 0).unwrap();
        assert_ne!(ptr, 0);
        let p = h.call.call(&mut h.store, (ptr, 0)).unwrap();
        assert_eq!(read(&mut h, p)["error"]["code"], "bad_json");
        // u32::MAX alloc refused; u32::MAX len on non-null ptr is typed too_large.
        assert_eq!(h.alloc.call(&mut h.store, u32::MAX).unwrap(), 0);
        let p = h.call.call(&mut h.store, (8, u32::MAX)).unwrap();
        assert_eq!(read(&mut h, p)["error"]["code"], "too_large");
        // Alloc/free churn of an unused buffer (never called) reclaims cleanly.
        let ptr = h.alloc.call(&mut h.store, 1024).unwrap();
        h.free.call(&mut h.store, (ptr, 1024)).unwrap();
        assert_eq!(h.call(serde_json::json!({"op":"capabilities"}))["ok"], true);
    }
}

mod jcs_parity {
    // JCS parity court: drive the wasm ABI `jcs_canonicalize` op through
    // `affidavit_wasm::abi::call` with every case of the root crate's RFC 8785
    // corpus (`../fixtures/crypto_trust_jcs_corpus.json`, the same fixture the
    // root differential court `tests/crypto_trust_jcs_differential.rs` uses).
    //
    // Invariants under court:
    //   1. `commitment == sha512_domain(DOMAIN_TAG, [canonical bytes])` for every
    //      case — the commitment is domain-separated under
    //      "affidavit.crypto-trust-plane.v2" via
    //      `affidavit_core::digest::sha512_domain` (128 hex chars); the UNTAGGED
    //      `sha512(canonical)` digest must be refused acceptance (register
    //      row 80). Duplicate-key refusal (register row 60) is courted by
    //      `jcs_duplicate_key_corpus_refuses_typed` below.
    //   2. Canonical bytes are a fixed point: re-canonicalizing the output
    //      reproduces the output byte-exact.
    //   3. Agreement with the independent Python sidecar
    //      (`../fixtures/crypto_trust_jcs_expected.json`) under the same
    //      divergence taxonomy as the root differential court:
    //        - parse-precision (parsed double lacks the sidecar's IEEE-754
    //          bits) is a serde_json parser artifact, counted, non-fatal;
    //        - same-bits byte disagreement is a REAL divergence, fatal;
    //        - the 8 big-int refusal cases are refused by BOTH sides
    //          (NonCanonicalNumber); the wasm op refuses typed (E525, cap
    //          2^53-1) and the refusal is asserted, not skipped;
    //        - fractions/exponents/-0 are a registered divergence: the wasm op
    //          implements the integer-only profile and refuses them typed where
    //          the Python sidecar canonicalizes (counted as
    //          `integer_profile_refusal`; a row accepted/refused against the
    //          profile predicate `value_in_profile` is fatal);
    //        - Ordering divergences: NONE. The wasm `jcs_canonicalize` op now
    //          implements RFC 8785 §3.2.3 UTF-16 code-unit key ordering
    //          directly (src/advanced.rs `jcs_write`), so the three former
    //          ordering divergences (`obj_utf16_order_torture`,
    //          `obj_astral_vs_uffff`, `obj_ue000_vs_u10000`) agree with the
    //          Python oracle byte-exact. There is no registered ordering set: any
    //          ordering/escaping divergence panics on its own row.
    //        - The integer-profile refusal set is pinned EXACTLY against a
    //          sidecar-derived oracle (float rows by value tree and by sidecar
    //          canonical text), and `agree` carries a floor.
    //
    // Registered limitation (lane constraint: this court may not edit
    // Cargo.toml, so affidavit-wasm cannot dev-depend on the root crate):
    // byte comparison against the ROOT crate's rendered
    // `crypto_trust_canonical::jcs` is NOT asserted in this file. The
    // independent Python sidecar comparison IS, so the court is not
    // tautological: wasm canonical bytes are compared against a second
    // implementation written in another language over the same corpus.

    use std::collections::BTreeSet;
    use std::fs;
    use std::path::PathBuf;

    use affidavit_core::digest::{sha512, sha512_domain};
    use serde_json::{json, Value};

    const JCS_DOMAIN_TAG: &[u8] = b"affidavit.crypto-trust-plane.v2";

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// Domain-separated SHA-512 commitment over canonical bytes (128 hex chars).
    fn tagged(canonical: &str) -> String {
        hex(&sha512_domain(JCS_DOMAIN_TAG, &[canonical.as_bytes()]))
    }

    /// Untagged SHA-512 of the canonical bytes (must never be accepted).
    fn untagged(canonical: &str) -> String {
        hex(&sha512(canonical.as_bytes()))
    }

    const CORPUS_RELPATH: &str = "../fixtures/crypto_trust_jcs_corpus.json";
    const EXPECTED_RELPATH: &str = "../fixtures/crypto_trust_jcs_expected.json";

    /// Drive one input text through the real wasm ABI export path; returns the
    /// raw response envelope (ok/error) for refusal-court use.
    fn call_jcs_raw(input_text: &str) -> Value {
        let req = json!({"op": "jcs_canonicalize", "json": input_text});
        let out = affidavit_wasm::abi::call(&serde_json::to_vec(&req).unwrap());
        serde_json::from_slice(&out).unwrap()
    }

    /// Drive one input text through the real wasm ABI export path; returns
    /// (canonical_json, commitment_hex).
    fn call_jcs(input_text: &str) -> (String, String) {
        let r = call_jcs_raw(input_text);
        assert_eq!(
            r["ok"], true,
            "wasm ABI refused a case it must canonicalize: input={input_text} response={r}"
        );
        let canonical = r["canonical_json"]
            .as_str()
            .expect("response carries canonical_json str")
            .to_string();
        let commitment = r["commitment"]
            .as_str()
            .expect("response carries commitment str")
            .to_string();
        (canonical, commitment)
    }

    /// One corpus row: input value plus the Python sidecar's expectation.
    struct Row {
        id: String,
        value: Value,
        canonical: Option<String>,
        refusal: Option<String>,
        f64_bits: Option<String>,
    }

    /// Join the corpus values (by id) with the Python sidecar expectations.
    fn rows() -> Vec<Row> {
        let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let corpus: Value = serde_json::from_str(
            &fs::read_to_string(manifest.join(CORPUS_RELPATH))
                .unwrap_or_else(|e| panic!("corpus fixture unreadable: {e}")),
        )
        .expect("corpus fixture parses");
        let expected: Value = serde_json::from_str(
            &fs::read_to_string(manifest.join(EXPECTED_RELPATH))
                .unwrap_or_else(|e| panic!("expected sidecar unreadable: {e}")),
        )
        .expect("expected sidecar parses");

        let mut values: std::collections::BTreeMap<String, Value> =
            std::collections::BTreeMap::new();
        for case in corpus["cases"].as_array().expect("corpus cases array") {
            let id = case["id"].as_str().expect("corpus case id").to_string();
            values.insert(id, case["value"].clone());
        }

        let mut out = Vec::new();
        for case in expected["cases"].as_array().expect("sidecar cases array") {
            let id = case["id"].as_str().expect("sidecar case id").to_string();
            let value = values
                .remove(&id)
                .unwrap_or_else(|| panic!("sidecar id {id} missing from corpus"));
            out.push(Row {
                id,
                value,
                canonical: case["canonical"].as_str().map(str::to_string),
                refusal: case["refusal"].as_str().map(str::to_string),
                f64_bits: case["value_f64_bits"].as_str().map(str::to_string),
            });
        }
        assert!(
            values.is_empty(),
            "corpus ids absent from the sidecar: {values:?}"
        );
        out
    }

    #[test]
    fn jcs_corpus_parity_and_commitment_invariant() {
        let all = rows();
        assert!(
            all.len() >= 280,
            "corpus shrank below the documented ~280 cases: {}",
            all.len()
        );

        let mut agree = 0usize;
        let mut parse_precision = 0usize;
        let mut registered_bigint_refusal = 0usize;
        let mut integer_profile_refusal = 0usize;
        let mut integer_profile_refused_ids: BTreeSet<String> = BTreeSet::new();
        for row in &all {
            let input_text = serde_json::to_string(&row.value).unwrap();

            // The wasm op implements the integer-only JCS profile (|n| <= 2^53-1;
            // fractions, exponents and -0 are NonCanonicalNumber, E525). Accepted
            // is EXACTLY "every number in the value is an in-cap integer": rows
            // outside the profile must refuse typed, rows inside must canonicalize.
            let in_profile = value_in_profile(&row.value);
            if !in_profile {
                let r = call_jcs_raw(&input_text);
                assert_eq!(
                    r["ok"], false,
                    "case {}: out-of-profile number must REFUSE; got {r}",
                    row.id
                );
                assert_eq!(r["error"]["code"], "bad_json", "case {}: {r}", row.id);
                let msg = r["error"]["message"].as_str().unwrap_or("");
                assert!(
                    msg.starts_with("malformed: NonCanonicalNumber"),
                    "case {}: refusal must name NonCanonicalNumber; got {msg}",
                    row.id
                );
                if let Some(refusal) = row.refusal.as_deref() {
                    // The Python sidecar refuses these too (big integers).
                    assert_eq!(refusal, "NonCanonicalNumber", "case {}", row.id);
                    registered_bigint_refusal += 1;
                } else {
                    // Registered divergence: the sidecar canonicalizes
                    // fractions/exponents; this profile is integer-only.
                    integer_profile_refusal += 1;
                    integer_profile_refused_ids.insert(row.id.clone());
                }
                continue;
            }
            assert!(
                row.refusal.is_none(),
                "case {}: in-profile row refused by the sidecar: {:?}",
                row.id,
                row.refusal
            );

            let (canonical, commitment) = call_jcs(&input_text);

            // Invariant 1: commitment == domain-separated SHA-512 under the root
            // trust plane's DOMAIN_TAG over the canonical bytes, recomputed
            // host-side via `affidavit_core::digest::sha512_domain`. The untagged
            // digest must NOT be accepted — the domain separation is the point
            // (register row 80).
            assert_eq!(
                commitment,
                tagged(&canonical),
                "case {}: commitment is not the domain-separated SHA-512 of the canonical bytes",
                row.id
            );
            assert_ne!(
                commitment,
                untagged(&canonical),
                "case {}: commitment is the UNTAGGED sha512(canonical); domain separation regressed",
                row.id
            );

            // Invariant 2: fixed point.
            let (recanon, recommit) = call_jcs(&canonical);
            assert_eq!(recanon, canonical, "case {}: not a fixed point", row.id);
            assert_eq!(
                recommit, commitment,
                "case {}: commitment moved on re-canonicalization",
                row.id
            );

            // Invariant 3: cross-implementation agreement with the Python sidecar.
            let want = row.canonical.as_deref().expect("sidecar row shape");
            if canonical == want {
                agree += 1;
                continue;
            }
            if let (Some(tag), Value::Number(n)) = (row.f64_bits.as_deref(), &row.value) {
                let expected_bits =
                    u64::from_str_radix(tag.trim_start_matches("0x"), 16).expect("bits tag parses");
                if n.as_f64().map(|f| f.to_bits()) != Some(expected_bits) {
                    // Parse-precision artifact: the two sides hold adjacent
                    // doubles for the same literal. Non-fatal, counted.
                    parse_precision += 1;
                    continue;
                }
            }
            // Classification before verdict: a divergence whose two sides parse
            // to the SAME JSON value is an ORDERING/ESCAPING divergence. There is
            // NO registered ordering set: src/advanced.rs implements RFC 8785
            // §3.2.3 UTF-16 code-unit key ordering and all former divergences
            // agree with the Python oracle byte-exact. Any ordering/escaping
            // divergence panics here, per row.
            let parses_equal = (
                serde_json::from_str::<Value>(&canonical).ok(),
                serde_json::from_str::<Value>(want).ok(),
            );
            if parses_equal == (Some(row.value.clone()), Some(row.value.clone())) {
                panic!(
                    "UNREGISTERED ordering/escaping divergence on case {}:\n  wasm: {canonical}\n  python sidecar: {want}",
                    row.id
                );
            }
            panic!(
                "REAL JCS divergence on case {}:\n  wasm/serde_jcs: {canonical}\n  python sidecar: {want}",
                row.id
            );
        }

        eprintln!(
            "jcs_parity counts: total={} agree={agree} parse_precision={parse_precision} registered_bigint_refusal={registered_bigint_refusal} integer_profile_refusal={integer_profile_refusal}",
            all.len()
        );
        assert_eq!(
            agree + parse_precision + registered_bigint_refusal + integer_profile_refusal,
            all.len(),
            "every corpus row must land in exactly one class"
        );
        assert_eq!(
            registered_bigint_refusal, 8,
            "expected exactly 8 registered big-int refusal cases"
        );

        // The registered integer-profile divergence is an EXACT set derived from the
        // sidecar side (not from `value_in_profile`): the rows the Python sidecar
        // canonicalizes (no refusal) whose value tree carries a float number or whose
        // sidecar canonical text carries a fraction/exponent. Growth (refusing an
        // in-profile row) or shrinkage (a float row silently admitted) both fail.
        let oracle_ids: BTreeSet<String> = all
            .iter()
            .filter(|r| {
                r.refusal.is_none()
                    && (value_has_float(&r.value)
                        // The registered integer cap (|n| <= 2^53-1) refuses 2^53 itself, which
                        // the Python sidecar canonicalizes; pinned by the 2^53-neighbors test.
                        || !value_in_profile(&r.value)
                        || r.canonical.as_deref().is_some_and(text_has_non_integer_number))
            })
            .map(|r| r.id.clone())
            .collect();
        assert_eq!(
            integer_profile_refused_ids, oracle_ids,
            "integer-profile refusal set differs from the sidecar-derived float-row set"
        );
        assert!(
            !oracle_ids.is_empty(),
            "the corpus carries no float rows: the divergence register is vacuous"
        );

        // Parity floor: every sidecar-canonicalizable in-profile row must have been
        // compared byte-for-byte (agree) or be a counted parse-precision artifact, and
        // the artifacts are bounded by the rows that carry f64 bit tags at all.
        let in_profile_rows = all.len() - registered_bigint_refusal - integer_profile_refusal;
        assert_eq!(agree + parse_precision, in_profile_rows);
        let tagged_rows = all.iter().filter(|r| r.f64_bits.is_some()).count();
        assert!(
            parse_precision <= tagged_rows,
            "parse-precision exemptions ({parse_precision}) exceed f64-tagged rows ({tagged_rows})"
        );
        assert!(
            agree >= in_profile_rows / 2,
            "only {agree} of {in_profile_rows} in-profile rows agree byte-exact with the sidecar"
        );
        assert!(
            agree > 0,
            "no row agreed with the sidecar: the court is vacuous"
        );
    }

    /// True iff any number inside `v` is an f64 (fraction, exponent or -0).
    fn value_has_float(v: &Value) -> bool {
        match v {
            Value::Number(n) => n.is_f64(),
            Value::Array(a) => a.iter().any(value_has_float),
            Value::Object(o) => o.values().any(value_has_float),
            _ => false,
        }
    }

    /// Scans canonical JSON text (outside string literals) for a number token that
    /// carries `.`, `e` or `E`.
    fn text_has_non_integer_number(text: &str) -> bool {
        let (mut in_str, mut esc) = (false, false);
        let mut token = String::new();
        let flush = |token: &mut String| -> bool {
            // A number token starts with a digit or '-'; the `e` of `true`/`false` does not.
            let hit = token.starts_with(|c: char| c.is_ascii_digit() || c == '-')
                && token.contains(['.', 'e', 'E']);
            token.clear();
            hit
        };
        for c in text.chars() {
            if in_str {
                match (esc, c) {
                    (true, _) => esc = false,
                    (false, '\\') => esc = true,
                    (false, '"') => in_str = false,
                    _ => {}
                }
                continue;
            }
            if c == '"' {
                if flush(&mut token) {
                    return true;
                }
                in_str = true;
            } else if c.is_ascii_digit() || matches!(c, '-' | '+' | '.' | 'e' | 'E') {
                token.push(c);
            } else if flush(&mut token) {
                return true;
            }
        }
        flush(&mut token)
    }

    /// True iff every number in `v` is an integer with `|n| <= 2^53-1` and is not
    /// a float (`serde_json` renders floats with a fraction or exponent, which the
    /// integer-only profile refuses).
    fn value_in_profile(v: &Value) -> bool {
        const CAP: u64 = 9_007_199_254_740_991;
        match v {
            Value::Number(n) => match (n.as_i64(), n.as_u64()) {
                (Some(i), _) => i.unsigned_abs() <= CAP,
                (None, Some(u)) => u <= CAP,
                (None, None) => false,
            },
            Value::Array(a) => a.iter().all(value_in_profile),
            Value::Object(o) => o.values().all(value_in_profile),
            _ => true,
        }
    }

    #[test]
    fn reordered_key_envelope_canonicalizes_identically() {
        // Vacuity positive control: a deliberately reordered-key envelope must
        // canonicalize to the same bytes. The court can fail: the two inputs
        // really are different byte strings, and the canonical form really is a
        // recursive key sort (a no-op canonicalizer flips every assert here).
        let a = r#"{"zeta":1,"alpha":{"d":4,"b":2,"c":3},"mid":null}"#;
        let b = r#"{"mid":null,"alpha":{"c":3,"d":4,"b":2},"zeta":1}"#;
        assert_ne!(a, b, "fixture inputs must differ as raw bytes");
        let (ca, ka) = call_jcs(a);
        let (cb, kb) = call_jcs(b);
        assert_ne!(a, ca, "canonicalizer must not pass the envelope through");
        assert_eq!(
            ca, cb,
            "reordered-key envelopes must canonicalize identically"
        );
        assert_eq!(ka, kb, "commitments must agree across key reordering");
        assert_eq!(
            ca, r#"{"alpha":{"b":2,"c":3,"d":4},"mid":null,"zeta":1}"#,
            "canonical form must sort keys recursively"
        );
    }

    #[test]
    fn float_precision_2p53_neighbors_round_trip() {
        // The integer cap is 2^53-1: that value round-trips byte-exact and binds a
        // domain-separated commitment; 2^53 and 2^53+1 (not safely representable
        // as I-JSON numbers) are refused typed as NonCanonicalNumber, never coerced.
        let text = "9007199254740991"; // 2^53-1
        let (canonical, commitment) = call_jcs(text);
        assert_eq!(
            canonical, text,
            "exact integer digits must round-trip byte-exact"
        );
        let parsed: Value = serde_json::from_str(&canonical).unwrap();
        assert!(parsed.is_number(), "round-trip must stay a number");
        assert_eq!(
            commitment,
            tagged(&canonical),
            "commitment must bind the round-tripped canonical bytes (domain-separated)"
        );
        assert_ne!(
            commitment,
            untagged(&canonical),
            "untagged digest must not be accepted"
        );

        for text in [
            "9007199254740992", // 2^53
            "9007199254740993", // 2^53+1
        ] {
            let r = call_jcs_raw(text);
            assert_eq!(r["ok"], false, "{text} must REFUSE; got {r}");
            assert_eq!(r["error"]["code"], "bad_json", "{text}: {r}");
            let msg = r["error"]["message"].as_str().unwrap_or("");
            assert!(
                msg.starts_with("malformed: NonCanonicalNumber"),
                "{text}: refusal must name NonCanonicalNumber; got {msg}"
            );
        }
    }

    #[test]
    fn jcs_duplicate_key_corpus_refuses_typed() {
        // Register row 60: the parse layer used to last-wins on duplicate object
        // keys; the op must refuse them typed at ANY object depth, and the
        // de-duplicated twin of each row must canonicalize byte-exact.
        struct Case {
            name: &'static str,
            dup: &'static str,
            twin: &'static str,
        }
        let corpus = [
            Case {
                name: "top_level",
                dup: r#"{"a":1,"b":2,"a":3}"#,
                twin: r#"{"a":3,"b":2}"#,
            },
            Case {
                name: "nested_two_deep",
                dup: r#"{"outer":{"x":1,"x":2}}"#,
                twin: r#"{"outer":{"x":2}}"#,
            },
            Case {
                name: "deep_three_levels",
                dup: r#"{"o":{"m":{"inner":{"k":1,"k":2}}}}"#,
                twin: r#"{"o":{"m":{"inner":{"k":2}}}}"#,
            },
            Case {
                name: "escape_decoded_collision",
                dup: r#"{"a":1,"\u0061":2}"#,
                twin: r#"{"a":2}"#,
            },
            Case {
                name: "sibling_objects_same_name_lawful",
                dup: "", // not a duplicate row: positive control inside the corpus
                twin: r#"{"p":{"k":1},"q":{"k":2}}"#,
            },
        ];

        let mut refused = 0usize;
        for case in &corpus {
            if case.dup.is_empty() {
                continue; // positive control below
            }
            let r = call_jcs_raw(case.dup);
            assert_eq!(
                r["ok"], false,
                "case {}: duplicate-key row must REFUSE; got {r}",
                case.name
            );
            assert_eq!(
                r["error"]["code"], "bad_json",
                "case {}: refusal must be typed bad_json",
                case.name
            );
            let msg = r["error"]["message"].as_str().unwrap_or("");
            assert!(
                msg.starts_with("malformed: duplicate object key"),
                "case {}: refusal must be a malformed/duplicate-key message; got {msg}",
                case.name
            );
            refused += 1;

            // The de-duplicated twin canonicalizes byte-exact.
            let (canonical, commitment) = call_jcs(case.twin);
            assert_eq!(commitment, tagged(&canonical));
        }

        // The lawful sibling-name row canonicalizes untouched.
        let lawful = corpus
            .get(4)
            .unwrap_or_else(|| panic!("missing lawful control row"));
        let (canonical, _) = call_jcs(lawful.twin);
        assert_eq!(canonical, lawful.twin);

        // Vacuity sweep: this court can fail in both directions — stripping the
        // scan flips every refusal row, and a scan that refused a lawful row
        // (sibling names, or every row here whose twin must admit) flips the
        // positive controls. Assert the refused count so a silently-emptied
        // corpus cannot pass.
        assert_eq!(refused, 4, "duplicate-key refusal corpus shrank");
    }
}

mod linkme_premise_probe {
    // Register row 58 premise probe (delete-class): the doctor wasm32 fallback
    // (src/doctor_check.rs `#[cfg(target_arch = "wasm32")] DOCTOR_CHECKS`
    // empty-slice branch) claims "linkme `distributed_slice` needs linker
    // sections that wasm-ld does not provide". This court measures the premise
    // against linkme 0.3.36 on both wasm targets, with a flip leg that fires if
    // linkme ever gains wasm support.
    //
    // Measured 2026-10-17 (linkme 0.3.36, wasm32-wasip1 and wasm32-unknown-unknown):
    // the linkme probe does NOT compile — linkme's own proc-macro gates by
    // `target_os` (linkme-impl 0.3.36 declaration.rs allow-lists only
    // none/linux/macos/ios/tvos/android/fuchsia/illumos/freebsd/openbsd/psp plus
    // a windows/uefi branch) and emits "distributed_slice is not implemented for
    // this platform" as a compile_error!. wasm-ld never sees a linker section
    // from linkme. Separately, a hand-rolled `#[used] #[link_section]` probe with
    // boundary statics builds cleanly for wasm32 and the custom section survives
    // into the artifact — the raw mechanism IS available; the missing piece is
    // linkme's platform allow-list, not wasm-ld sections.
    //
    // Verdict grounding: row 47's UNSUPPORTED stands, but the fallback comment's
    // stated mechanism ("wasm-ld does not provide linker sections") is wrong.
    // The fallback (empty wasm32 slice) is still required today. Deletion becomes
    // lawful only if linkme gains wasm support (then the flip leg asserts
    // len()==1 under wasmi) or the registry is re-implemented on raw
    // #[link_section] + boundary symbols.

    use std::path::{Path, PathBuf};
    use std::process::Command;

    fn cargo() -> String {
        std::env::var("CARGO").unwrap_or_else(|_| "cargo".into())
    }

    /// Write a throwaway probe crate into a fresh temp dir; removed at test end.
    fn write_probe_crate(name: &str, lib_rs: &str, deps: &[(&str, &str)]) -> PathBuf {
        use std::fs;
        let dir = std::env::temp_dir().join(format!("{name}_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("src")).unwrap();
        let mut toml = format!(
            "[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[lib]\ncrate-type = [\"cdylib\"]\n\n[dependencies]\n"
        );
        for (n, v) in deps {
            toml.push_str(&format!("{n} = \"{v}\"\n"));
        }
        toml.push_str("\n[profile.release]\npanic = \"abort\"\nlto = true\n");
        fs::write(dir.join("Cargo.toml"), toml).unwrap();
        fs::write(dir.join("src/lib.rs"), lib_rs).unwrap();
        dir
    }

    /// Real cargo build for a wasm target; returns (success, combined output).
    fn cargo_build(dir: &PathBuf, target: &str) -> (bool, String) {
        let out = Command::new(cargo())
            .current_dir(dir)
            .args(["build", "--release", "--target", target, "--offline"])
            .output()
            .expect("cargo spawns");
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        (out.status.success(), text)
    }

    fn wasm_artifact(dir: &Path, target: &str, name: &str) -> PathBuf {
        dir.join("target")
            .join(target)
            .join("release")
            .join(format!("{name}.wasm"))
    }

    /// Positive control: wasm-ld accepts custom `#[used] #[link_section]` statics
    /// with boundary markers on both wasm planes, the section bytes survive into
    /// the artifact, and the module validates in the real wasmi runtime. This is
    /// the leg that grounds the corrected mechanism claim.
    #[test]
    fn wasm_ld_keeps_custom_link_sections_and_the_module_validates() {
        let lib = r#"
#[used]
#[link_section = ".linkme_Start"]
static START: [u8; 0] = [];

#[used]
#[link_section = ".linkme_Stop"]
static STOP: [u8; 0] = [];

#[used]
#[link_section = ".linkme_elems"]
static ELEM: u32 = 7;

#[no_mangle]
pub extern "C" fn probe_len() -> u32 {
    1
}
"#;
        for target in ["wasm32-wasip1", "wasm32-unknown-unknown"] {
            let dir = write_probe_crate("lsmeta_probe", lib, &[]);
            let (ok, out) = cargo_build(&dir, target);
            assert!(
                ok,
                "hand-rolled #[link_section] probe failed to build for {target}:\n{out}"
            );
            let bytes = std::fs::read(wasm_artifact(&dir, target, "lsmeta_probe")).unwrap();
            assert!(
                bytes.windows(13).any(|w| w == b".linkme_elems"),
                "custom section name missing from emitted wasm for {target} ({} bytes)",
                bytes.len()
            );
            let engine = wasmi::Engine::default();
            let module = wasmi::Module::new(&engine, bytes.as_slice())
                .unwrap_or_else(|e| panic!("wasmi rejects probe module for {target}: {e}"));
            let mut store = wasmi::Store::new(&engine, ());
            let instance = wasmi::Linker::<()>::new(&engine)
                .instantiate_and_start(&mut store, &module)
                .expect("probe module instantiates and starts");
            let f: wasmi::TypedFunc<(), u32> = instance
                .get_typed_func(&store, "probe_len")
                .expect("probe_len export present");
            let len = f.call(&mut store, ()).expect("probe_len runs");
            assert_eq!(len, 1, "positive control must return 1");
            std::fs::remove_dir_all(&dir).unwrap();
        }
    }

    /// The premise probe: one #[distributed_slice], one element. If it compiles
    /// for a wasm target, assert len()==1 at runtime through wasmi (this is the
    /// DELETE-RECOMMENDED flip leg). Today linkme 0.3.36 refuses at macro
    /// expansion with its platform-gate compile error, and this court asserts
    /// exactly that refusal — the receipt grounding row 47's UNSUPPORTED.
    #[test]
    fn linkme_distributed_slice_on_wasm32() {
        let lib = r#"
use linkme::distributed_slice;

#[distributed_slice]
pub static PROBE: [&'static str];

#[distributed_slice(PROBE)]
static ELEM: &str = "probe-elem";

#[no_mangle]
pub extern "C" fn probe_len() -> u32 {
    PROBE.len() as u32
}
"#;
        for target in ["wasm32-wasip1", "wasm32-unknown-unknown"] {
            let dir = write_probe_crate("linkme_probe", lib, &[("linkme", "=0.3.36")]);
            let (ok, out) = cargo_build(&dir, target);
            if ok {
                // Flip leg: linkme now supports wasm — demand runtime proof.
                let bytes = std::fs::read(wasm_artifact(&dir, target, "linkme_probe")).unwrap();
                let engine = wasmi::Engine::default();
                let module =
                    wasmi::Module::new(&engine, bytes.as_slice()).expect("module validates");
                let mut store = wasmi::Store::new(&engine, ());
                let instance = wasmi::Linker::<()>::new(&engine)
                    .instantiate_and_start(&mut store, &module)
                    .expect("instantiates and starts");
                let f: wasmi::TypedFunc<(), u32> = instance
                    .get_typed_func(&store, "probe_len")
                    .expect("probe_len export");
                let len = f.call(&mut store, ()).expect("probe_len runs");
                assert_eq!(len, 1, "distributed slice did not materialize on {target}");
            } else {
                assert!(
                    out.contains("not implemented for this platform"),
                    "linkme probe failed for {target} but NOT via the platform gate:\n{out}"
                );
            }
            std::fs::remove_dir_all(&dir).unwrap();
        }
    }
}

mod op_differential {
    // Differential court: every `registry/op-examples.json` request (the ontology's
    // example per op) answers **byte-identically** natively (rlib) and inside the
    // compiled wasm module, and no example is vacuous (each op is exercised).
    // Real wasmi, no mocks. Also pins forward-compat and typed limit behaviour.

    use super::common;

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
            b"junk".as_slice(),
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
}

mod pqc_abi {
    // Host-side PQC ABI courts: real FIPS 204 (ML-DSA-87) keys generated in-test
    // through `affidavit_core::pqc`, exercised through the JSON ABI export path
    // (`abi::call`), plus the compiled wasm module through the real wasmi
    // runtime for the differential check. Real collaborators, no mocks: genuine
    // signatures are accepted; a single flipped bit is refused.

    use super::common;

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
        *sig.first_mut().unwrap_or_else(|| panic!("empty sig")) ^= 0x01;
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
        *sig.get_mut(100).unwrap_or_else(|| panic!("sig len <= 100")) ^= 0x02;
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
        let doc: Value = serde_json::from_str(include_str!("../registry/op-examples.json"))
            .expect("examples parse");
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
        *flipped.first_mut().unwrap_or_else(|| panic!("empty sig")) ^= 0x01;
        let events = json!([{"event_type": "build", "payload": "pqc-sealed"}]);
        let asm_sig = sign(&sk, &bound_bytes(&events), b"");
        let mut asm_flipped = asm_sig.clone();
        *asm_flipped
            .get_mut(100)
            .unwrap_or_else(|| panic!("sig len <= 100")) ^= 0x02;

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
}

mod registry_artifacts {
    // Registry and artifact court.
    //
    // 1. `registry/capability-registry.json` (rendered from the ontology) equals
    //    what the module itself reports through `capabilities` and `abi_meta`.
    // 2. The compiled module exports exactly the rendered symbol set and imports
    //    WASI only.
    // 3. The module under test (`AFFIDAVIT_WASM` or the harness build) always equals
    //    the `registry/ARTIFACTS.sha256` pin in size and digest. A missing or
    //    placeholder pin, or an unsupported digest length, panics; nothing skips.
    // 4. The registry pin equals the sha256 of `capability-registry.json`, and
    //    `artifact-pin.json` agrees with `ARTIFACTS.sha256`.

    use affidavit_wasm::abi::call;
    use affidavit_wasm::abi_meta::{
        ABI_VERSION, CRATE_NAME, ERROR_CODES, EXPORT_PREFIX, MAX_JSON_DEPTH, MAX_REQUEST_BYTES, OPS,
    };
    use serde_json::{json, Value};
    use sha2::{Digest, Sha256, Sha512};

    use super::common;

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
        let module = wasmi::Module::new(&engine, bytes.as_slice()).unwrap();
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
            let &[line_kind, digest, size, name] = f.as_slice() else {
                panic!("malformed ARTIFACTS.sha256 line: {t:?}");
            };
            if line_kind == kind {
                found.push(PinLine {
                    digest: digest.to_string(),
                    size: size.to_string(),
                    name: name.to_string(),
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
}

mod wasm_abi {
    // Runs the *compiled* WebAssembly module in a real wasm runtime (wasmi) and
    // drives it through the JSON ABI exactly as a host such as Wasmex would. Set
    // `AFFIDAVIT_WASM` to test a prebuilt module; otherwise the module is built
    // once into `target/wasm-abi`.
    //
    // Receipts are NOT read from pasted literals. The expected receipt is derived
    // here by an independent oracle (`affidavit_core::digest::sha512` over the
    // documented chain law: `h0 = sha512(seed)`, `hn = sha512(h(n-1).hex ||
    // canonical(event_n))`), so passing means the wasm module agrees with the
    // SHA-512 law, not merely with itself.

    use super::common;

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
        events
            .get_mut(1)
            .unwrap_or_else(|| panic!("oracle_events has < 2 events"))["event_type"] =
            json!("tampered");
        let recomputed = oracle_chain(&events);
        assert_ne!(recomputed, stored, "the mutation must move the chain hash");
        let v = h.call(json!({"op": "verify", "receipt": receipt_of(events, &stored)}));
        assert_eq!(v["ok"], true, "{v}");
        assert_eq!(v["accepted"], false);
        assert_eq!(
            v["reason"],
            format!(
                "chain_integrity: chain hash mismatch: stored {stored}, recomputed {recomputed}"
            )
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
        let r =
            h.call(json!({"op": "derive_subject_digest", "domain_tag": tag, "subject": subject}));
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
            (b"garbage".as_slice(), "bad_json"),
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
                let ty = match i % 3 {
                    0 => "build",
                    1 => "test",
                    _ => "deploy",
                };
                json!({"event_type": ty, "payload": format!("p{i}")})
            })
            .collect();
        let sealed = h.call(json!({"op": "assemble", "events": events}));
        assert_eq!(sealed["ok"], true);
        let v = h.call(json!({"op": "verify", "receipt": sealed["receipt"]}));
        assert_eq!(v["accepted"], true, "{}", v["reason"]);
    }
}
