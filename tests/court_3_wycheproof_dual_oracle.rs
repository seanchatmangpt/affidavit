//! Court 3: P-256 low-s strictness (Wycheproof + hand-built high-s mirror) and a differential
//! oracle of affidavit_core ML-DSA-87 / ML-KEM-1024 against libcrux.
//!
//! Root dev-dependency needed (owned by the Cargo.toml lane):
//! `p256 = { workspace = true }` (features ecdsa, arithmetic, from the workspace pin).
//! The Wycheproof fixture is read from
//! `fixtures/wycheproof/ecdsa_secp256r1_sha256_p1363_test.json`; absence fails loudly (the
//! Wycheproof file is not obtainable offline and is never fabricated).
//!
//! Oracle independence: affidavit-core's ML-DSA-87 / ML-KEM-1024 sit on the RustCrypto `ml-dsa`
//! and `ml-kem` crates (see `affidavit-core/src/pqc.rs`), while the oracle here is the separate
//! libcrux implementation, so agreement is a real cross-implementation check.

use affidavit_core::kem::{mlkem1024_decaps, mlkem1024_encaps, mlkem1024_keygen};
use affidavit_core::pqc::{mldsa87_keygen, mldsa87_sign, mldsa87_verify, SignMode};
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey, VerifyingKey};

/// Strict verifier: valid ECDSA AND canonical low-s.
fn strict_p256_verify(vk: &VerifyingKey, msg: &[u8], sig: &Signature) -> bool {
    let low_s = sig.normalize_s().is_none();
    let ok = {
        use p256::ecdsa::signature::Verifier;
        vk.verify(msg, sig).is_ok()
    };
    low_s & ok
}

fn unhex(s: &str) -> Vec<u8> {
    let b = s.as_bytes();
    assert!(b.len() % 2 == 0, "odd-length hex");
    let nib = |c: u8| -> u8 {
        match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'f' => c - b'a' + 10,
            b'A'..=b'F' => c - b'A' + 10,
            _ => panic!("bad hex digit"),
        }
    };
    b.chunks(2).map(|p| (nib(p[0]) << 4) | nib(p[1])).collect()
}

fn hex(b: &[u8]) -> String {
    const D: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(b.len() * 2);
    for &x in b {
        s.push(char::from(D[usize::from(x >> 4)]));
        s.push(char::from(D[usize::from(x & 15)]));
    }
    s
}

#[test]
fn p256_high_s_mirror_of_valid_signature_is_refused() {
    let sk = SigningKey::from_slice(&[0x11u8; 32]).expect("scalar in range");
    let vk = VerifyingKey::from(&sk);
    let msg = b"affidavit court 3 high-s mirror";
    let sig: Signature = sk.sign(msg);
    // RustCrypto signers emit low-s; normalize to be certain of the baseline.
    let low = sig.normalize_s().unwrap_or(sig);
    assert!(
        strict_p256_verify(&vk, msg, &low),
        "baseline low-s must be accepted"
    );

    // Hand-built mirror: s' = n - s.
    let (r, s) = low.split_scalars();
    let neg_s = -*s;
    let high = Signature::from_scalars(*r, neg_s).expect("nonzero scalars");
    assert!(high.normalize_s().is_some(), "mirror must be high-s");
    // The malleated signature is mathematically valid ...
    {
        use p256::ecdsa::signature::Verifier;
        assert!(
            vk.verify(msg, &high).is_ok(),
            "high-s mirror is raw-valid ECDSA"
        );
    }
    // ... and the strict policy must refuse it.
    assert!(
        !strict_p256_verify(&vk, msg, &high),
        "high-s mirror must be refused"
    );
}

#[test]
fn p256_wycheproof_vectors_strict_policy() {
    let rel = "wycheproof/ecdsa_secp256r1_sha256_p1363_test.json";
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures");
    let path = root.join(rel);
    let bytes = std::fs::read(&path).unwrap_or_else(|e| {
        panic!(
            "COURT-3 FAIL LOUD: Wycheproof fixture missing at {}: {e}",
            path.display()
        )
    });
    let pins_raw = std::fs::read(root.join("VECTOR_PINS.json"))
        .unwrap_or_else(|e| panic!("COURT-3 FAIL: cannot read VECTOR_PINS.json: {e}"));
    let pins: serde_json::Value = serde_json::from_slice(&pins_raw).expect("pins are JSON");
    let want = pins
        .get(rel)
        .and_then(|v| v.as_str())
        .unwrap_or_else(|| panic!("COURT-3 FAIL: no pin for {rel} in VECTOR_PINS.json"));
    assert_eq!(
        hex(&affidavit_core::digest::sha512(&bytes)),
        want.to_ascii_lowercase(),
        "COURT-3 FAIL: SHA-512 pin mismatch for {rel}"
    );
    let doc: serde_json::Value = serde_json::from_slice(&bytes).expect("fixture is JSON");
    let declared = doc["numberOfTests"].as_u64().expect("numberOfTests");
    let groups = doc["testGroups"].as_array().expect("testGroups array");
    let (mut valid_low, mut high_s_valid, mut invalid, mut acceptable) =
        (0usize, 0usize, 0usize, 0usize);
    for g in groups {
        let pk = unhex(
            g["publicKey"]["uncompressed"]
                .as_str()
                .expect("uncompressed key"),
        );
        let vk = match VerifyingKey::from_sec1_bytes(&pk) {
            Ok(v) => v,
            Err(e) => panic!("COURT-3 FAIL: unparsable public key in a Wycheproof group: {e}"),
        };
        for t in g["tests"].as_array().expect("tests array") {
            let msg = unhex(t["msg"].as_str().expect("msg"));
            let result = t["result"].as_str().expect("result");
            let tc = t["tcId"].as_u64().unwrap_or(0);
            let sig = match Signature::from_slice(&unhex(t["sig"].as_str().expect("sig"))) {
                Ok(s) => s,
                Err(_) => {
                    assert_ne!(result, "valid", "tc {tc}: valid vector unparsable");
                    invalid += 1;
                    continue;
                }
            };
            let accepted = strict_p256_verify(&vk, &msg, &sig);
            match result {
                "valid" => {
                    if sig.normalize_s().is_none() {
                        assert!(accepted, "tc {tc}: valid low-s vector refused");
                        valid_low += 1;
                    } else {
                        assert!(!accepted, "tc {tc}: valid high-s vector must be refused");
                        high_s_valid += 1;
                    }
                }
                "invalid" => {
                    assert!(!accepted, "tc {tc}: invalid vector accepted");
                    invalid += 1;
                }
                _ => {
                    // acceptable: strictness may only narrow acceptance; high-s must refuse.
                    if sig.normalize_s().is_some() {
                        assert!(!accepted, "tc {tc}: acceptable high-s accepted");
                    }
                    acceptable += 1;
                }
            }
        }
    }
    let total = valid_low + high_s_valid + invalid + acceptable;
    assert!(valid_low > 0, "no valid low-s vectors exercised");
    assert!(
        high_s_valid > 0,
        "no valid high-s vectors exercised: strict policy untested"
    );
    assert!(invalid > 0, "no invalid vectors exercised");
    assert_eq!(
        u64::try_from(total).ok(),
        Some(declared),
        "COURT-3 FAIL: exercised {total} vectors, fixture declares {declared}"
    );
    // Floor so a re-pinned but truncated fixture cannot pass.
    assert!(
        total >= MIN_WYCHEPROOF_VECTORS,
        "COURT-3 FAIL: only {total} vectors exercised, need >= {MIN_WYCHEPROOF_VECTORS}"
    );
    eprintln!(
        "COURT-3: valid_low={valid_low} valid_high_s={high_s_valid} invalid={invalid} acceptable={acceptable}"
    );
}

/// Minimum number of Wycheproof vectors the fixture must exercise.
const MIN_WYCHEPROOF_VECTORS: usize = 100;

fn seed32(tag: u8) -> [u8; 32] {
    let mut s = [0u8; 32];
    for (i, b) in s.iter_mut().enumerate() {
        *b = tag.wrapping_mul(31).wrapping_add(i as u8);
    }
    s
}

fn seed64(tag: u8) -> [u8; 64] {
    let mut s = [0u8; 64];
    for (i, b) in s.iter_mut().enumerate() {
        *b = tag.wrapping_mul(17).wrapping_add(i as u8).wrapping_add(3);
    }
    s
}

#[test]
fn mldsa87_differential_against_libcrux() {
    for tag in 1u8..=4 {
        let seed = seed32(tag);
        let (sk, pk) = mldsa87_keygen(&seed);
        let oracle = libcrux_ml_dsa::ml_dsa_87::generate_key_pair(seed);
        assert_eq!(
            &pk[..],
            oracle.verification_key.as_ref().as_slice(),
            "seed {tag}: public keys diverge"
        );

        let msg = [tag; 97];
        let ctx = b"court3";
        let sig = mldsa87_sign(&sk, &msg, ctx, SignMode::Deterministic).expect("sign");
        let oracle_sig = libcrux_ml_dsa::ml_dsa_87::sign(&oracle.signing_key, &msg, ctx, [0u8; 32])
            .expect("oracle sign");
        assert_eq!(
            sig.as_slice(),
            oracle_sig.as_ref().as_slice(),
            "seed {tag}: deterministic signatures diverge"
        );

        // Cross-verify both directions.
        assert!(mldsa87_verify(&pk, &msg, ctx, oracle_sig.as_ref()).is_ok());
        assert!(libcrux_ml_dsa::ml_dsa_87::verify(
            &oracle.verification_key,
            &msg,
            ctx,
            &oracle_sig
        )
        .is_ok());

        // Malformed: bit flips and truncation must be refused by both.
        for pos in [0usize, 31, 2000, sig.len() - 1] {
            let mut bad = sig.clone();
            bad[pos] ^= 0x01;
            let ours = mldsa87_verify(&pk, &msg, ctx, &bad).is_ok();
            let mut arr = [0u8; 4627];
            arr.copy_from_slice(&bad);
            let theirs = libcrux_ml_dsa::ml_dsa_87::verify(
                &oracle.verification_key,
                &msg,
                ctx,
                &libcrux_ml_dsa::MLDSASignature::<4627>::new(arr),
            )
            .is_ok();
            assert_eq!(ours, theirs, "seed {tag} pos {pos}: verdict divergence");
            assert!(!ours, "seed {tag} pos {pos}: tampered signature accepted");
        }
        assert!(mldsa87_verify(&pk, &msg, ctx, &sig[..sig.len() - 1]).is_err());
        assert!(mldsa87_verify(&pk, &msg, b"other", &sig).is_err());
        assert!(mldsa87_verify(&pk[..pk.len() - 1], &msg, ctx, &sig).is_err());
    }
}

#[test]
fn mlkem1024_differential_against_libcrux() {
    for tag in 1u8..=4 {
        let seed = seed64(tag);
        let (sk, pk) = mlkem1024_keygen(&seed);
        let oracle = libcrux_ml_kem::mlkem1024::generate_key_pair(seed);
        assert_eq!(
            &pk[..],
            oracle.public_key().as_slice(),
            "seed {tag}: pk diverge"
        );

        let m = seed32(tag.wrapping_add(100));
        let (ct, ss) = mlkem1024_encaps(&pk, &m).expect("encaps");
        let (oct, oss) = libcrux_ml_kem::mlkem1024::encapsulate(oracle.public_key(), m);
        assert_eq!(&ct[..], oct.as_slice(), "seed {tag}: ciphertext diverge");
        assert_eq!(*ss, oss, "seed {tag}: shared secret diverge");

        let dec = mlkem1024_decaps(&sk, &ct).expect("decaps");
        assert_eq!(
            *dec,
            libcrux_ml_kem::mlkem1024::decapsulate(oracle.private_key(), &oct)
        );
        assert_eq!(dec, ss);

        // Malformed ciphertext: FIPS 203 implicit rejection must agree with the oracle.
        let mut bad = ct;
        bad[5] ^= 0x80;
        let ours = mlkem1024_decaps(&sk, &bad).expect("implicit rejection yields a key");
        let bad_oct = libcrux_ml_kem::mlkem1024::MlKem1024Ciphertext::from(bad);
        let theirs = libcrux_ml_kem::mlkem1024::decapsulate(oracle.private_key(), &bad_oct);
        assert_eq!(*ours, theirs, "seed {tag}: implicit-rejection key diverge");
        assert_ne!(ours, ss, "seed {tag}: tampered ct produced the real key");

        // Wrong-length inputs refuse.
        assert!(mlkem1024_decaps(&sk, &ct[..ct.len() - 1]).is_err());
        assert!(mlkem1024_encaps(&pk[..pk.len() - 1], &m).is_err());
    }
}
