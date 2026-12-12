//! FNOX-SJ-PROV-3 courts: offline SLSA / in-toto envelope verification
//! (v26.12.8 zero-BLAKE3 CNSA 2.0 digests: SHA-512, 128 lowercase hex).
//!
//! The previous committed fixture carried a 64-hex (SHA-256-era) statement
//! digest and a KMS signature over it; neither survives the SHA-512 digest
//! law, and the signing key was never in this repository. The envelope is now
//! sealed in-process with the module's own digest API and a fixed-seed P-256
//! key (RFC 6979 deterministic ECDSA, prehashed over SHA-512 of the digest
//! bytes — exactly the scheme `verify_sealed_envelope` documents). Nothing is
//! pasted: every digest and signature is recomputed on each run, and every
//! tamper is checked against that recomputation.

use affidavit::slsa_provenance::{
    sec1_from_hex, statement_digest, verify_sealed_envelope, SlsaError, IN_TOTO_STATEMENT_TYPE,
    SLSA_PREDICATE_TYPE,
};
use p256::ecdsa::signature::hazmat::PrehashSigner;
use p256::ecdsa::{Signature, SigningKey, VerifyingKey};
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

fn hex_decode(s: &str) -> Vec<u8> {
    s.as_bytes()
        .chunks_exact(2)
        .map(|p| u8::from_str_radix(std::str::from_utf8(p).expect("ascii"), 16).expect("hex"))
        .collect()
}

fn b64_encode(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = u32::from(chunk.get(1).copied().unwrap_or(0));
        let b2 = u32::from(chunk.get(2).copied().unwrap_or(0));
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(char::from(T[((n >> 18) & 63) as usize]));
        out.push(char::from(T[((n >> 12) & 63) as usize]));
        out.push(if chunk.len() > 1 {
            char::from(T[((n >> 6) & 63) as usize])
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            char::from(T[(n & 63) as usize])
        } else {
            '='
        });
    }
    out
}

/// DER INTEGER content for an unsigned big-endian scalar.
fn der_int(scalar: &[u8]) -> Vec<u8> {
    let first = scalar
        .iter()
        .position(|b| *b != 0)
        .unwrap_or(scalar.len() - 1);
    let trimmed = &scalar[first..];
    let mut v = Vec::new();
    if trimmed[0] & 0x80 != 0 {
        v.push(0);
    }
    v.extend_from_slice(trimmed);
    v
}

fn der_signature(sig: &Signature) -> Vec<u8> {
    let raw = sig.to_bytes();
    let r = der_int(&raw[..32]);
    let s = der_int(&raw[32..]);
    let mut body = vec![0x02, r.len() as u8];
    body.extend_from_slice(&r);
    body.push(0x02);
    body.push(s.len() as u8);
    body.extend_from_slice(&s);
    let mut der = vec![0x30, body.len() as u8];
    der.extend_from_slice(&body);
    der
}

fn signing_key(seed_byte: u8) -> SigningKey {
    SigningKey::from_slice(&[seed_byte; 32]).expect("fixed scalar is a valid P-256 key")
}

fn sec1_of(sk: &SigningKey) -> Vec<u8> {
    VerifyingKey::from(sk)
        .to_encoded_point(false)
        .as_bytes()
        .to_vec()
}

/// Seal a real in-toto Statement v1 / SLSA provenance statement.
fn seal(sk: &SigningKey) -> Value {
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
    let msg = affidavit_core::digest::sha512(&hex_decode(&digest));
    let sig: Signature = sk.sign_prehash(&msg).expect("sign");
    json!({
        "statement": statement,
        "digest": digest,
        "kms_signature": b64_encode(&der_signature(&sig)),
    })
}

fn load() -> (Value, Vec<u8>) {
    let sk = signing_key(0x11);
    (seal(&sk), sec1_of(&sk))
}

fn flip_char(s: &str, idx: usize) -> String {
    let mut b = s.as_bytes().to_vec();
    b[idx] = if b[idx] == b'A' { b'B' } else { b'A' };
    String::from_utf8(b).expect("ascii stays utf8")
}

#[test]
fn slsa_envelope_valid_accepted() {
    let (sealed, key) = load();
    let ok = verify_sealed_envelope(&sealed, &key, SLSA_PREDICATE_TYPE)
        .expect("valid envelope must verify offline");
    assert_eq!(ok.predicate_type, SLSA_PREDICATE_TYPE);
    assert_eq!(ok.digest, sealed["digest"].as_str().expect("digest str"));
    assert_eq!(ok.digest.len(), 128, "statement digest is SHA-512 hex");
    assert!(ok
        .digest
        .bytes()
        .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)));
    assert_eq!(
        ok.digest,
        statement_digest(&sealed["statement"]).expect("recompute"),
        "verifier digest must equal an independent recomputation"
    );
}

#[test]
fn slsa_envelope_hex_key_helper_round_trips() {
    let sk = signing_key(0x11);
    let key = sec1_of(&sk);
    assert_eq!(sec1_from_hex(&hex_encode(&key)).expect("hex key"), key);
    assert_eq!(key.len(), 65, "uncompressed SEC1 P-256 point");
}

#[test]
fn slsa_envelope_payload_byte_flip_rejected() {
    let (mut sealed, key) = load();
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
fn slsa_envelope_signature_byte_flip_rejected() {
    let (mut sealed, key) = load();
    let sig = sealed["kms_signature"].as_str().expect("sig").to_string();
    sealed["kms_signature"] = Value::String(flip_char(&sig, 10));
    let r = verify_sealed_envelope(&sealed, &key, SLSA_PREDICATE_TYPE);
    assert!(r.is_err(), "tampered signature accepted: {r:?}");
}

#[test]
fn slsa_envelope_wrong_predicate_rejected() {
    let (sealed, key) = load();
    let r = verify_sealed_envelope(&sealed, &key, "https://example.com/not-slsa/v1");
    assert!(
        matches!(r, Err(SlsaError::WrongPredicate { .. })),
        "got {r:?}"
    );
}

#[test]
fn slsa_envelope_signed_by_a_different_key_rejected() {
    let (sealed, _key) = load();
    let other = sec1_of(&signing_key(0x22));
    let r = verify_sealed_envelope(&sealed, &other, SLSA_PREDICATE_TYPE);
    assert!(
        matches!(r, Err(SlsaError::SignatureInvalid(_))),
        "a foreign key must not verify the seal: {r:?}"
    );
}

#[test]
fn slsa_envelope_legacy_64_hex_digest_rejected() {
    // A SHA-256-era 64-hex digest is not the SHA-512 digest of the statement.
    let (mut sealed, key) = load();
    let full = sealed["digest"].as_str().expect("digest").to_string();
    sealed["digest"] = Value::String(full[..64].to_string());
    let r = verify_sealed_envelope(&sealed, &key, SLSA_PREDICATE_TYPE);
    assert!(
        matches!(r, Err(SlsaError::DigestMismatch { .. })),
        "got {r:?}"
    );
}
