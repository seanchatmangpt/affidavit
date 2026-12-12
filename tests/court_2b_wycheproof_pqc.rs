//! Court 2b: C2SP/Wycheproof `testvectors_v1` for the CNSA 2.0 PQC primitives (ML-DSA-87 and
//! ML-KEM-1024), consumed through the real `affidavit_core` API.
//!
//! Files (all under `fixtures/wycheproof/`, never edited, never hand-pasted):
//! `mldsa_87_verify_test.json`, `mldsa_87_sign_seed_test.json`, `mlkem_1024_keygen_seed_test.json`,
//! `mlkem_1024_encaps_test.json`, `mlkem_1024_test.json`,
//! `mlkem_1024_semi_expanded_decaps_test.json`.
//!
//! Law enforced for every file:
//! * the file's SHA-512 must equal its pin in `fixtures/VECTOR_PINS.json` (missing pin or
//!   mismatch is a hard failure);
//! * the number of tests iterated must equal the file's own `numberOfTests`, and the number
//!   of vectors actually compared must reach a per-file minimum (an empty loop cannot pass);
//! * `valid` -> accept / byte-equal; `invalid` -> typed refusal; `acceptable` -> either outcome
//!   is lawful but a returned value must still equal the expected one (counted separately).
//!
//! Vectors this implementation's API cannot ingest are NOT silently skipped: each is recorded in
//! a visible list with the reason, printed, and the list's size is asserted.
//!  * ML-DSA hedged signing (`rnd != 0`): `SignMode::Hedged` is typed `Unsupported` (see
//!    `pqc.rs`); the court asserts that refusal and verifies the vector's signature instead.
//!  * Seeds / secret keys of the wrong length: the typed API takes `&[u8; N]`, so the vector is
//!    refused at the type level; the court asserts the vector is `invalid`.
//!  * ML-KEM semi-expanded decapsulation keys (`mlkem_1024_semi_expanded_decaps_test.json`): our
//!    secret is the 64-byte `(d, z)` seed form; a FIPS 203 expanded `dk` (3168 B) cannot be
//!    turned back into a seed, so decapsulation vectors in that file cannot be executed.

use affidavit_core::digest::sha512;
use affidavit_core::kem::{mlkem1024_decaps, mlkem1024_encaps, mlkem1024_keygen};
use affidavit_core::pqc::{
    mldsa87_keygen, mldsa87_sign, mldsa87_sign_external_mu, mldsa87_verify,
    mldsa87_verify_external_mu, SignMode,
};
use affidavit_core::refuse::Refusal;
use serde_json::Value;
use std::path::PathBuf;

// ------------------------------------------------------------------ helpers

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn to_hex(b: &[u8]) -> String {
    const D: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(b.len() * 2);
    for &x in b {
        s.push(char::from(D[usize::from(x >> 4)]));
        s.push(char::from(D[usize::from(x & 15)]));
    }
    s
}

fn nib(c: u8) -> u8 {
    match c {
        b'0'..=b'9' => c - b'0',
        b'a'..=b'f' => c - b'a' + 10,
        b'A'..=b'F' => c - b'A' + 10,
        _ => panic!("non-hex byte {c:#x} in vector file"),
    }
}

fn unhex(s: &str) -> Vec<u8> {
    let b = s.as_bytes();
    assert!(b.len() % 2 == 0, "odd-length hex string in vector file");
    b.chunks(2).map(|p| (nib(p[0]) << 4) | nib(p[1])).collect()
}

/// Load a Wycheproof file after enforcing its SHA-512 pin. Hard failure on any anomaly.
fn load(name: &str) -> Value {
    let path = root().join("fixtures").join("wycheproof").join(name);
    let bytes = std::fs::read(&path)
        .unwrap_or_else(|e| panic!("MISSING vector file {}: {e}", path.display()));
    let pins_path = root().join("fixtures").join("VECTOR_PINS.json");
    let pins_bytes = std::fs::read(&pins_path)
        .unwrap_or_else(|e| panic!("MISSING pin file {}: {e}", pins_path.display()));
    let pins: Value = serde_json::from_slice(&pins_bytes).expect("VECTOR_PINS.json parses");
    let key = format!("wycheproof/{name}");
    let want = pins
        .get(&key)
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("NO PIN for {key} in VECTOR_PINS.json"));
    let got = to_hex(&sha512(&bytes));
    assert_eq!(
        got,
        want.to_ascii_lowercase(),
        "SHA-512 pin mismatch for {key}"
    );
    serde_json::from_slice(&bytes).unwrap_or_else(|e| panic!("{key} is not valid JSON: {e}"))
}

fn bytes_of(t: &Value, k: &str) -> Option<Vec<u8>> {
    t.get(k).and_then(Value::as_str).map(unhex)
}

fn flags_of(t: &Value) -> Vec<String> {
    t.get("flags")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(|f| f.as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default()
}

fn verdict(t: &Value) -> &str {
    t.get("result")
        .and_then(Value::as_str)
        .expect("every vector has a result")
}

fn tc(t: &Value) -> u64 {
    t.get("tcId")
        .and_then(Value::as_u64)
        .expect("every vector has a tcId")
}

fn groups(doc: &Value) -> &Vec<Value> {
    doc.get("testGroups")
        .and_then(Value::as_array)
        .expect("testGroups array")
}

fn tests(g: &Value) -> &Vec<Value> {
    g.get("tests")
        .and_then(Value::as_array)
        .expect("tests array")
}

fn declared(doc: &Value) -> usize {
    usize::try_from(
        doc.get("numberOfTests")
            .and_then(Value::as_u64)
            .expect("numberOfTests"),
    )
    .expect("numberOfTests fits usize")
}

fn report(file: &str, unsupported: &[String]) {
    for u in unsupported {
        eprintln!("[UNSUPPORTED-BY-API] {file}: {u}");
    }
}

// ------------------------------------------------------------------ ML-DSA-87 verify

#[test]
fn wycheproof_mldsa87_verify() {
    let doc = load("mldsa_87_verify_test.json");
    let mut total = 0usize;
    let mut valid_ok = 0usize;
    let mut invalid_refused = 0usize;
    let mut acceptable = 0usize;
    for g in groups(&doc) {
        let pk = bytes_of(g, "publicKey").unwrap_or_default();
        for t in tests(g) {
            total += 1;
            let id = tc(t);
            let msg = bytes_of(t, "msg").unwrap_or_default();
            let ctx = bytes_of(t, "ctx").unwrap_or_default();
            let sig = bytes_of(t, "sig").unwrap_or_default();
            let r = mldsa87_verify(&pk, &msg, &ctx, &sig);
            match verdict(t) {
                "valid" => {
                    assert!(
                        r.is_ok(),
                        "tcId {id} valid vector refused: {r:?} flags {:?}",
                        flags_of(t)
                    );
                    valid_ok += 1;
                }
                "invalid" => {
                    assert!(
                        r.is_err(),
                        "tcId {id} invalid vector ACCEPTED, flags {:?}",
                        flags_of(t)
                    );
                    invalid_refused += 1;
                }
                "acceptable" => {
                    // Documented policy: either verdict is lawful; no state to compare.
                    acceptable += 1;
                }
                other => panic!("tcId {id}: unknown verdict {other}"),
            }
        }
    }
    eprintln!("mldsa87_verify: total={total} valid_ok={valid_ok} invalid_refused={invalid_refused} acceptable={acceptable}");
    assert_eq!(total, declared(&doc), "iterated tests != numberOfTests");
    assert!(
        valid_ok >= 40,
        "too few valid vectors exercised: {valid_ok}"
    );
    assert!(
        invalid_refused >= 60,
        "too few invalid vectors exercised: {invalid_refused}"
    );
    assert_eq!(valid_ok + invalid_refused + acceptable, total);
}

// ------------------------------------------------------------------ ML-DSA-87 sign (seed)

#[test]
fn wycheproof_mldsa87_sign_seed() {
    let doc = load("mldsa_87_sign_seed_test.json");
    let mut total = 0usize;
    let mut det_equal = 0usize;
    let mut mu_equal = 0usize;
    let mut hedged_refused = 0usize;
    let mut invalid_refused = 0usize;
    let mut pk_equal_groups = 0usize;
    let mut unsupported: Vec<String> = Vec::new();

    for g in groups(&doc) {
        let seed_bytes = bytes_of(g, "privateSeed").unwrap_or_default();
        let seed: Option<[u8; 32]> = seed_bytes.clone().try_into().ok();
        let keys = seed.as_ref().map(mldsa87_keygen);
        if let (Some((_, pk)), Some(want_pk)) = (keys.as_ref(), bytes_of(g, "publicKey")) {
            assert_eq!(
                pk.as_slice(),
                want_pk.as_slice(),
                "keygen public key mismatch for seed {}",
                to_hex(&seed_bytes)
            );
            pk_equal_groups += 1;
        }
        for t in tests(g) {
            total += 1;
            let id = tc(t);
            let flags = flags_of(t);
            let Some((sk, pk)) = keys.as_ref() else {
                // Wrong-length seed: refused at the type level; vector must say invalid.
                assert_eq!(
                    verdict(t),
                    "invalid",
                    "tcId {id}: wrong-length seed but verdict not invalid"
                );
                unsupported.push(format!(
                    "tcId {id}: seed length {} != 32 (typed API takes [u8;32]); vector is invalid",
                    seed_bytes.len()
                ));
                continue;
            };
            let msg = bytes_of(t, "msg");
            let ctx = bytes_of(t, "ctx").unwrap_or_default();
            let mu = bytes_of(t, "mu");
            let sig = bytes_of(t, "sig").unwrap_or_default();
            let internal = flags.iter().any(|f| f == "Internal");
            match verdict(t) {
                "invalid" => {
                    if flags.iter().any(|f| f == "IncorrectPrivateKeyLength") {
                        unsupported.push(format!("tcId {id}: IncorrectPrivateKeyLength (PKCS#8/expanded key form not ingestible; seed API only)"));
                        continue;
                    }
                    let m = msg.as_deref().unwrap_or_default();
                    assert!(ctx.len() > 255, "tcId {id}: invalid vector with ctx<=255 and flags {flags:?} not understood");
                    let r = mldsa87_sign(sk, m, &ctx, SignMode::Deterministic);
                    assert_eq!(
                        r.err(),
                        Some(Refusal::BadLength),
                        "tcId {id}: over-long ctx must be refused"
                    );
                    invalid_refused += 1;
                }
                "valid" | "acceptable" => {
                    let rnd = bytes_of(t, "rnd").unwrap_or_default();
                    let hedged = rnd.iter().any(|b| *b != 0);
                    if hedged {
                        let m = msg.as_deref().unwrap_or_default();
                        let r = mldsa87_sign(sk, m, &ctx, SignMode::Hedged([0x5a; 32]));
                        assert_eq!(
                            r.err(),
                            Some(Refusal::Unsupported),
                            "tcId {id}: hedged mode must be typed Unsupported"
                        );
                        unsupported.push(format!("tcId {id}: Randomized (rnd != 0): SignMode::Hedged is typed Unsupported; signature verified instead"));
                        hedged_refused += 1;
                        // The vendor signature must still verify under our verifier.
                        match (&msg, &mu) {
                            (Some(m), _) if !internal => {
                                assert!(
                                    mldsa87_verify(pk, m, &ctx, &sig).is_ok(),
                                    "tcId {id}: hedged vector signature rejected"
                                );
                            }
                            (_, Some(mu)) => {
                                let mu64: [u8; 64] = mu.clone().try_into().expect("mu is 64 bytes");
                                assert!(
                                    mldsa87_verify_external_mu(pk, &mu64, &sig).is_ok(),
                                    "tcId {id}: hedged external-mu signature rejected"
                                );
                            }
                            _ => panic!("tcId {id}: hedged vector with neither msg nor mu"),
                        }
                        continue;
                    }
                    if internal {
                        let mu64: [u8; 64] = mu
                            .expect("Internal vector carries mu")
                            .try_into()
                            .expect("mu is 64 bytes");
                        let got = mldsa87_sign_external_mu(sk, &mu64).expect("external-mu sign");
                        assert_eq!(
                            got, sig,
                            "tcId {id}: external-mu deterministic signature differs"
                        );
                        assert!(
                            mldsa87_verify_external_mu(pk, &mu64, &sig).is_ok(),
                            "tcId {id}: external-mu verify refused vendor signature"
                        );
                        mu_equal += 1;
                    } else {
                        let m = msg.expect("pure vector carries msg");
                        let got = mldsa87_sign(sk, &m, &ctx, SignMode::Deterministic)
                            .expect("deterministic sign");
                        assert_eq!(got, sig, "tcId {id}: deterministic signature differs");
                        assert!(
                            mldsa87_verify(pk, &m, &ctx, &sig).is_ok(),
                            "tcId {id}: verify refused vendor signature"
                        );
                        det_equal += 1;
                    }
                }
                other => panic!("tcId {id}: unknown verdict {other}"),
            }
        }
    }
    report("mldsa_87_sign_seed_test.json", &unsupported);
    eprintln!("mldsa87_sign_seed: total={total} det_equal={det_equal} mu_equal={mu_equal} hedged_refused={hedged_refused} invalid_refused={invalid_refused} pk_equal_groups={pk_equal_groups} unsupported_listed={}", unsupported.len());
    assert_eq!(total, declared(&doc), "iterated tests != numberOfTests");
    assert!(
        det_equal >= 30,
        "too few deterministic signatures compared: {det_equal}"
    );
    assert!(
        mu_equal >= 7,
        "too few external-mu signatures compared: {mu_equal}"
    );
    assert!(
        pk_equal_groups >= 20,
        "too few public-key equalities: {pk_equal_groups}"
    );
    assert!(
        hedged_refused >= 1,
        "no Randomized vector seen: hedged refusal untested"
    );
    assert!(invalid_refused >= 1, "no over-long-ctx vector refused");
    // `unsupported` already contains every hedged vector, so it is counted exactly once here.
    assert_eq!(
        det_equal + mu_equal + invalid_refused + unsupported.len(),
        total,
        "every vector must be either compared, refused, or listed as unsupported"
    );
}

// ------------------------------------------------------------------ ML-KEM-1024 keygen

#[test]
fn wycheproof_mlkem1024_keygen_seed() {
    let doc = load("mlkem_1024_keygen_seed_test.json");
    let mut total = 0usize;
    let mut equal = 0usize;
    for g in groups(&doc) {
        for t in tests(g) {
            total += 1;
            let id = tc(t);
            assert_eq!(
                verdict(t),
                "valid",
                "tcId {id}: keygen file is expected to be all-valid"
            );
            let seed: [u8; 64] = bytes_of(t, "seed")
                .expect("seed")
                .try_into()
                .expect("seed is 64 bytes");
            let ek = bytes_of(t, "ek").expect("ek");
            let (sk, pk) = mlkem1024_keygen(&seed);
            assert_eq!(
                pk.as_slice(),
                ek.as_slice(),
                "tcId {id}: encapsulation key differs"
            );
            // The expanded dk ends with z = seed[32..]; and embeds ek at [1536..3104].
            let dk = bytes_of(t, "dk").expect("dk");
            assert_eq!(dk.len(), 3168, "tcId {id}: dk length");
            assert_eq!(&dk[1536..3104], ek.as_slice(), "tcId {id}: dk embeds ek");
            assert_eq!(&dk[3136..], &seed[32..], "tcId {id}: dk tail is z");
            // Real state check: our secret round-trips against our own encapsulation.
            let (ct, ss_e) = mlkem1024_encaps(&pk, &[0x11; 32]).expect("encaps to own key");
            let ss_d = mlkem1024_decaps(&sk, &ct).expect("decaps");
            assert_eq!(
                &(*ss_e)[..],
                &(*ss_d)[..],
                "tcId {id}: encaps/decaps disagree"
            );
            equal += 1;
        }
    }
    eprintln!("mlkem1024_keygen_seed: total={total} equal={equal}");
    assert_eq!(total, declared(&doc), "iterated tests != numberOfTests");
    assert_eq!(equal, total);
    assert!(equal >= 100, "too few keygen vectors: {equal}");
}

// ------------------------------------------------------------------ ML-KEM-1024 encaps

#[test]
fn wycheproof_mlkem1024_encaps() {
    let doc = load("mlkem_1024_encaps_test.json");
    let mut total = 0usize;
    let mut valid_equal = 0usize;
    let mut invalid_refused = 0usize;
    let mut acceptable = 0usize;
    let mut unsupported: Vec<String> = Vec::new();
    for g in groups(&doc) {
        for t in tests(g) {
            total += 1;
            let id = tc(t);
            let ek = bytes_of(t, "ek").unwrap_or_default();
            let m_bytes = bytes_of(t, "m").unwrap_or_default();
            let Ok(m) = <[u8; 32]>::try_from(m_bytes.clone()) else {
                assert_eq!(
                    verdict(t),
                    "invalid",
                    "tcId {id}: wrong-length m but verdict not invalid"
                );
                unsupported.push(format!(
                    "tcId {id}: m length {} != 32 (typed API takes [u8;32]); vector is invalid",
                    m_bytes.len()
                ));
                continue;
            };
            let r = mlkem1024_encaps(&ek, &m);
            match verdict(t) {
                "valid" => {
                    let (ct, ss) =
                        r.unwrap_or_else(|e| panic!("tcId {id}: valid ek refused: {e:?}"));
                    assert_eq!(
                        ct.as_slice(),
                        bytes_of(t, "c").expect("c").as_slice(),
                        "tcId {id}: ciphertext differs"
                    );
                    assert_eq!(
                        &(*ss)[..],
                        bytes_of(t, "K").expect("K").as_slice(),
                        "tcId {id}: shared secret differs"
                    );
                    valid_equal += 1;
                }
                "invalid" => {
                    assert!(
                        r.is_err(),
                        "tcId {id}: invalid ek ACCEPTED, flags {:?}",
                        flags_of(t)
                    );
                    invalid_refused += 1;
                }
                "acceptable" => {
                    if let Ok((ct, ss)) = r {
                        assert_eq!(
                            ct.as_slice(),
                            bytes_of(t, "c").expect("c").as_slice(),
                            "tcId {id}"
                        );
                        assert_eq!(
                            &(*ss)[..],
                            bytes_of(t, "K").expect("K").as_slice(),
                            "tcId {id}"
                        );
                    }
                    acceptable += 1;
                }
                other => panic!("tcId {id}: unknown verdict {other}"),
            }
        }
    }
    report("mlkem_1024_encaps_test.json", &unsupported);
    eprintln!("mlkem1024_encaps: total={total} valid_equal={valid_equal} invalid_refused={invalid_refused} acceptable={acceptable} unsupported={}", unsupported.len());
    assert_eq!(total, declared(&doc), "iterated tests != numberOfTests");
    assert_eq!(
        valid_equal + invalid_refused + acceptable + unsupported.len(),
        total
    );
    assert!(
        valid_equal >= 100,
        "too few valid encaps vectors: {valid_equal}"
    );
    assert!(
        invalid_refused >= 100,
        "too few invalid encaps vectors: {invalid_refused}"
    );
}

// ------------------------------------------------------------------ ML-KEM-1024 decaps (seed form)

#[test]
fn wycheproof_mlkem1024_seed_decaps() {
    let doc = load("mlkem_1024_test.json");
    let mut total = 0usize;
    let mut valid_equal = 0usize;
    let mut invalid_refused = 0usize;
    let mut acceptable = 0usize;
    let mut unsupported: Vec<String> = Vec::new();
    for g in groups(&doc) {
        for t in tests(g) {
            total += 1;
            let id = tc(t);
            let seed_bytes = bytes_of(t, "seed").unwrap_or_default();
            let Ok(seed) = <[u8; 64]>::try_from(seed_bytes.clone()) else {
                assert_eq!(
                    verdict(t),
                    "invalid",
                    "tcId {id}: wrong-length seed but verdict not invalid"
                );
                unsupported.push(format!(
                    "tcId {id}: seed length {} != 64 (typed API takes [u8;64]); vector is invalid",
                    seed_bytes.len()
                ));
                continue;
            };
            let ct = bytes_of(t, "c").unwrap_or_default();
            let (sk, pk) = mlkem1024_keygen(&seed);
            let r = mlkem1024_decaps(&sk, &ct);
            match verdict(t) {
                "valid" => {
                    if let Some(ek) = bytes_of(t, "ek") {
                        assert_eq!(
                            pk.as_slice(),
                            ek.as_slice(),
                            "tcId {id}: ek differs from keygen"
                        );
                    }
                    let ss =
                        r.unwrap_or_else(|e| panic!("tcId {id}: valid ciphertext refused: {e:?}"));
                    assert_eq!(
                        &(*ss)[..],
                        bytes_of(t, "K").expect("K").as_slice(),
                        "tcId {id}: decaps (incl. implicit rejection) differs"
                    );
                    valid_equal += 1;
                }
                "invalid" => {
                    assert!(ct.len() != 1568, "tcId {id}: invalid vector with well-formed length not understood, flags {:?}", flags_of(t));
                    assert_eq!(
                        r.err(),
                        Some(Refusal::BadLength),
                        "tcId {id}: wrong-length ciphertext must be refused"
                    );
                    invalid_refused += 1;
                }
                "acceptable" => {
                    if let Ok(ss) = r {
                        assert_eq!(
                            &(*ss)[..],
                            bytes_of(t, "K").expect("K").as_slice(),
                            "tcId {id}"
                        );
                    }
                    acceptable += 1;
                }
                other => panic!("tcId {id}: unknown verdict {other}"),
            }
        }
    }
    report("mlkem_1024_test.json", &unsupported);
    eprintln!("mlkem1024_seed_decaps: total={total} valid_equal={valid_equal} invalid_refused={invalid_refused} acceptable={acceptable} unsupported={}", unsupported.len());
    assert_eq!(total, declared(&doc), "iterated tests != numberOfTests");
    assert_eq!(
        valid_equal + invalid_refused + acceptable + unsupported.len(),
        total
    );
    assert!(
        valid_equal >= 100,
        "too few valid decaps vectors: {valid_equal}"
    );
    assert!(
        invalid_refused >= 10,
        "too few invalid decaps vectors: {invalid_refused}"
    );
    assert!(
        !unsupported.is_empty(),
        "file is expected to contain wrong-length-seed vectors"
    );
}

// ------------------------------------------------------------------ ML-KEM-1024 semi-expanded dk

#[test]
fn wycheproof_mlkem1024_semi_expanded_decaps_documented_limit() {
    let doc = load("mlkem_1024_semi_expanded_decaps_test.json");
    // Fixed real secret used only to drive the ciphertext-length refusal path.
    let (sk, _pk) = mlkem1024_keygen(&[0x42; 64]);
    let mut total = 0usize;
    let mut ct_len_refused = 0usize;
    let mut structural_valid = 0usize;
    let mut skipped: Vec<String> = Vec::new();
    for g in groups(&doc) {
        for t in tests(g) {
            total += 1;
            let id = tc(t);
            let dk = bytes_of(t, "dk").unwrap_or_default();
            let ct = bytes_of(t, "c").unwrap_or_default();
            // Executable part 1: a wrong-length ciphertext is refused by the real decaps.
            if ct.len() != 1568 {
                assert_eq!(
                    verdict(t),
                    "invalid",
                    "tcId {id}: wrong-length ciphertext must be invalid"
                );
                assert_eq!(
                    mlkem1024_decaps(&sk, &ct).err(),
                    Some(Refusal::BadLength),
                    "tcId {id}"
                );
                ct_len_refused += 1;
            }
            // Executable part 2: valid semi-expanded keys have the FIPS 203 layout and an
            // encapsulation key our encaps accepts.
            if verdict(t) == "valid" {
                assert_eq!(dk.len(), 3168, "tcId {id}: valid dk length");
                let ek = bytes_of(t, "ek").expect("ek");
                assert_eq!(&dk[1536..3104], ek.as_slice(), "tcId {id}: dk embeds ek");
                assert!(
                    mlkem1024_encaps(&ek, &[0u8; 32]).is_ok(),
                    "tcId {id}: valid ek refused"
                );
                structural_valid += 1;
            }
            // Not executable: decapsulation with an expanded dk (seed-only secret type).
            skipped.push(format!(
                "tcId {id} ({}): decaps with semi-expanded dk ({} B) not ingestible; our MlKem1024Secret is the 64-byte (d,z) seed and dk -> seed is not invertible",
                verdict(t),
                dk.len()
            ));
        }
    }
    report("mlkem_1024_semi_expanded_decaps_test.json", &skipped);
    eprintln!("mlkem1024_semi_expanded: total={total} ct_len_refused={ct_len_refused} structural_valid={structural_valid} decaps_skipped_listed={}", skipped.len());
    assert_eq!(total, declared(&doc), "iterated tests != numberOfTests");
    assert_eq!(
        skipped.len(),
        total,
        "every vector in this file is listed as decaps-unsupported"
    );
    assert!(
        ct_len_refused >= 1,
        "no wrong-length ciphertext vector exercised"
    );
    assert!(
        structural_valid >= 2,
        "too few valid semi-expanded vectors checked: {structural_valid}"
    );
}
