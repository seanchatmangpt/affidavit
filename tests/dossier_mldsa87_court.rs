//! Dossier ML-DSA-87 court (B101): the dossier signer is ML-DSA-87 through
//! `affidavit_core::pqc`, not the retired ML-DSA-65 ledger signer.
//!
//! Chicago-style: real key custody on disk (tempdir), real ML-DSA-87 sign and
//! verify, assertions on the final verdict. Each negative check ships a Red
//! Witness: the identical document passes untouched, so the refusal is caused by
//! exactly the mutation the test names (a vacuous verifier would fail the
//! positive control or accept the mutant).
//!
//! Merkle roots are derived here from SHA-512 of fixed labels, never typed vectors.

use affidavit::handlers::{
    dossier_key_id_hex, dossier_load_or_create_key_at, dossier_sign_v2, dossier_verify_v2,
    DOSSIER_FORMAT_V1_LEGACY, DOSSIER_FORMAT_V2, DOSSIER_SIGNER_SUITE,
};
use serde_json::{json, Value};

fn root_of(label: &str) -> [u8; 32] {
    let d = affidavit_core::sha512(label.as_bytes());
    let mut r = [0u8; 32];
    r.copy_from_slice(&d[..32]);
    r
}

struct Court {
    _dir: tempfile::TempDir,
    key_path: std::path::PathBuf,
    pk: [u8; 2592],
    root: [u8; 32],
    doc: Value,
}

fn court() -> Court {
    let dir = tempfile::tempdir().expect("tempdir");
    let key_path = dir.path().join("keys").join("dossier-mldsa87.seed");
    let (sk, pk) = dossier_load_or_create_key_at(&key_path).expect("key custody");
    let root = root_of("dossier-court-root");
    let doc = dossier_sign_v2(vec![json!({"name": "N01"})], &root, &sk, &pk, 1)
        .expect("sign dossier");
    Court {
        _dir: dir,
        key_path,
        pk,
        root,
        doc,
    }
}

fn refusal_text(r: Result<(), impl std::fmt::Debug>) -> String {
    match r {
        Ok(()) => panic!("expected a refusal, got Ok"),
        Err(e) => format!("{e:?}"),
    }
}

#[test]
fn sign_verify_round_trip_is_ml_dsa_87_v2() {
    let c = court();
    assert_eq!(c.doc["format"], DOSSIER_FORMAT_V2);
    assert_eq!(c.doc["suite"], DOSSIER_SIGNER_SUITE);
    assert_eq!(DOSSIER_SIGNER_SUITE, "ML-DSA-87");
    // ML-DSA-87 signature is 4627 bytes (9254 hex chars), not the 3309-byte ML-DSA-65 size.
    assert_eq!(c.doc["signature"].as_str().expect("sig").len(), 4627 * 2);
    assert_eq!(c.doc["key_id"], dossier_key_id_hex(&c.pk));
    dossier_verify_v2(&c.doc, &c.root, &c.pk).expect("positive control verifies");
}

#[test]
fn flipped_signature_byte_fails_with_red_witness() {
    let c = court();
    // Red witness: untouched document verifies.
    dossier_verify_v2(&c.doc, &c.root, &c.pk).expect("control verifies");
    let sig = c.doc["signature"].as_str().expect("sig").to_string();
    let mut bytes = sig.into_bytes();
    // Flip one hex digit in the middle of the signature.
    let mid = bytes.len() / 2;
    bytes[mid] = if bytes[mid] == b'0' { b'1' } else { b'0' };
    let mut bad = c.doc.clone();
    bad["signature"] = Value::String(String::from_utf8(bytes).expect("ascii hex"));
    let text = refusal_text(dossier_verify_v2(&bad, &c.root, &c.pk));
    assert!(text.contains("verification failed"), "got: {text}");
}

#[test]
fn wrong_root_and_wrong_key_fail_with_red_witness() {
    let c = court();
    dossier_verify_v2(&c.doc, &c.root, &c.pk).expect("control verifies");
    let other_root = root_of("some-other-root");
    assert!(dossier_verify_v2(&c.doc, &other_root, &c.pk).is_err());

    let other_dir = tempfile::tempdir().expect("tempdir");
    let (_sk2, pk2) = dossier_load_or_create_key_at(&other_dir.path().join("seed")).expect("key2");
    assert_ne!(c.pk[..], pk2[..], "independent seeds must give independent keys");
    assert!(dossier_verify_v2(&c.doc, &c.root, &pk2).is_err());
}

#[test]
fn ml_dsa_65_suite_dossier_is_refused_with_migration_message() {
    let c = court();
    // Red witness: the genuine v2 document passes before any relabeling.
    dossier_verify_v2(&c.doc, &c.root, &c.pk).expect("control verifies");

    // (a) a v2 body relabeled to the legacy suite id.
    let mut relabeled = c.doc.clone();
    relabeled["suite"] = Value::String("ML-DSA-65".to_string());
    let text = refusal_text(dossier_verify_v2(&relabeled, &c.root, &c.pk));
    assert!(text.contains("REFUSED_UNSUPPORTED_SUITE"), "got: {text}");
    assert!(text.contains("ML-DSA-65") && text.contains("Migration"), "got: {text}");

    // (b) a legacy CTT-DOSSIER-v1 wire document (ML-DSA-65 signature length, no suite field).
    let legacy = json!({
        "format": DOSSIER_FORMAT_V1_LEGACY,
        "court_receipts": [],
        "merkle_root": c.doc["merkle_root"],
        "key_id": c.doc["key_id"],
        "signature": "00".repeat(3309),
        "sealed_at": 1,
    });
    let text = refusal_text(dossier_verify_v2(&legacy, &c.root, &c.pk));
    assert!(text.contains("REFUSED_UNSUPPORTED_SUITE"), "got: {text}");
    assert!(text.contains("ML-DSA-65") && text.contains("Migration"), "got: {text}");

    // (c) an unknown suite is refused too (not mis-verified).
    let mut unknown = c.doc.clone();
    unknown["suite"] = Value::String("ML-DSA-44".to_string());
    assert!(dossier_verify_v2(&unknown, &c.root, &c.pk).is_err());
}

#[test]
fn key_custody_is_stable_and_refuses_loose_permissions() {
    let c = court();
    // Reloading the same seed file yields the same public key.
    let (_sk, pk_again) = dossier_load_or_create_key_at(&c.key_path).expect("reload");
    assert_eq!(c.pk[..], pk_again[..]);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&c.key_path).expect("meta").permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "seed is created 0600");
        // Red witness: loosening the mode flips the loader from accept to refuse.
        std::fs::set_permissions(&c.key_path, std::fs::Permissions::from_mode(0o644))
            .expect("chmod");
        assert!(dossier_load_or_create_key_at(&c.key_path).is_err());
        std::fs::set_permissions(&c.key_path, std::fs::Permissions::from_mode(0o600))
            .expect("chmod back");
        assert!(dossier_load_or_create_key_at(&c.key_path).is_ok());
    }
}
