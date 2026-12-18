//! Court 3: Differential oracle of affidavit_core ML-DSA-87 / ML-KEM-1024 against libcrux.
//! (P-256 ECDSA retired under CNSA 2.0 / 0xE820 ALGORITHM_DOWNGRADE; `p256` removed from Cargo.toml.)
//!
//! Oracle independence: affidavit-core's ML-DSA-87 / ML-KEM-1024 sit on the RustCrypto `ml-dsa`
//! and `ml-kem` crates (see `affidavit-core/src/pqc.rs`), while the oracle here is the separate
//! libcrux implementation, so agreement is a real cross-implementation check.

use affidavit_core::kem::{mlkem1024_decaps, mlkem1024_encaps, mlkem1024_keygen};
use affidavit_core::pqc::{mldsa87_keygen, mldsa87_sign, mldsa87_verify, SignMode};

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
