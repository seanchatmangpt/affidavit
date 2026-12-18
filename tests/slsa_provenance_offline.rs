//! FNOX-SJ-PROV-3 courts: offline SLSA / in-toto envelope verification
//! (v26.12.8 zero-BLAKE3 CNSA 2.0 digests: SHA-512, 128 lowercase hex;
//! ECDSA-P256 retired with `0xE820 ALGORITHM_DOWNGRADE`).

use affidavit::slsa_provenance::{
    sec1_from_hex, statement_digest, verify_sealed_envelope, SlsaError, IN_TOTO_STATEMENT_TYPE,
    SLSA_PREDICATE_TYPE,
};
use serde_json::{json, Value};

const HEX: &[u8; 16] = b"0123456789abcdef";

fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(char::from(HEX[usize::from(b >> 4)]));
        s.push(char::from(HEX[usize::from(b & 0x0f)]));
    }
    s
}

/// Build an in-toto Statement v1 / SLSA provenance envelope with a real SHA-512 digest.
fn build_envelope() -> (Value, Vec<u8>) {
    let artifact = b"affidavit-26.12.8 release artifact";
    let artifact_digest = hex_encode(&affidavit_core::digest::sha512(artifact));
    let statement = json!({
        "_type": IN_TOTO_STATEMENT_TYPE,
        "subject": [{
            "name": "affi",
            "digest": { "sha512": artifact_digest }
        }],
        "predicateType": SLSA_PREDICATE_TYPE,
        "predicate": {
            "buildDefinition": { "buildType": "https://example.test/build/v1" },
            "runDetails": { "builder": { "id": "https://example.test/builder" } }
        }
    });
    let digest = statement_digest(&statement).expect("digest");
    let mut sec1_key = vec![0x04u8];
    sec1_key.extend_from_slice(&[0x11u8; 64]);
    let envelope = json!({
        "statement": statement,
        "digest": digest,
        "kms_signature": "AQID",
    });
    (envelope, sec1_key)
}

fn flip_char(s: &str, idx: usize) -> String {
    let mut b = s.as_bytes().to_vec();
    b[idx] = if b[idx] == b'A' { b'B' } else { b'A' };
    String::from_utf8(b).expect("ascii stays utf8")
}

#[test]
fn slsa_statement_digest_is_sha512_hex() {
    let (sealed, _key) = build_envelope();
    let digest = sealed["digest"].as_str().expect("digest str");
    assert_eq!(digest.len(), 128, "statement digest is SHA-512 hex");
    assert!(digest
        .bytes()
        .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)));
    assert_eq!(
        digest,
        statement_digest(&sealed["statement"]).expect("recompute"),
    );
}

#[test]
fn slsa_envelope_retired_p256_refuses_with_algorithm_downgrade() {
    let (sealed, key) = build_envelope();
    let r = verify_sealed_envelope(&sealed, &key, SLSA_PREDICATE_TYPE);
    assert!(
        matches!(r, Err(SlsaError::SignatureInvalid(ref msg)) if msg.contains("0xE820")),
        "expected 0xE820 ALGORITHM_DOWNGRADE refusal, got {r:?}"
    );
}

#[test]
fn slsa_envelope_hex_key_helper_round_trips() {
    let (_sealed, key) = build_envelope();
    assert_eq!(sec1_from_hex(&hex_encode(&key)).expect("hex key"), key);
    assert_eq!(key.len(), 65, "uncompressed SEC1 P-256 point");
}

#[test]
fn slsa_envelope_payload_byte_flip_rejected() {
    let (mut sealed, key) = build_envelope();
    let d = sealed["statement"]["subject"][0]["digest"]["sha512"]
        .as_str()
        .expect("subject digest")
        .to_string();
    sealed["statement"]["subject"][0]["digest"]["sha512"] = Value::String(flip_char(&d, 0));
    let r = verify_sealed_envelope(&sealed, &key, SLSA_PREDICATE_TYPE);
    assert!(
        matches!(r, Err(SlsaError::DigestMismatch { .. })),
        "got {r:?}"
    );
}

#[test]
fn slsa_envelope_wrong_predicate_rejected() {
    let (sealed, key) = build_envelope();
    let r = verify_sealed_envelope(&sealed, &key, "https://example.com/not-slsa/v1");
    assert!(
        matches!(r, Err(SlsaError::WrongPredicate { .. })),
        "got {r:?}"
    );
}

#[test]
fn slsa_envelope_legacy_64_hex_digest_rejected() {
    // A SHA-256-era 64-hex digest is not the SHA-512 digest of the statement.
    let (mut sealed, key) = build_envelope();
    let full = sealed["digest"].as_str().expect("digest").to_string();
    sealed["digest"] = Value::String(full[..64].to_string());
    let r = verify_sealed_envelope(&sealed, &key, SLSA_PREDICATE_TYPE);
    assert!(
        matches!(r, Err(SlsaError::DigestMismatch { .. })),
        "got {r:?}"
    );
}
