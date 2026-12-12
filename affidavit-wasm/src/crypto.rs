//! Domain-separated subject digests for the JSON ABI.
//!
//! `derive_subject_digest` is the SHA-512 (64-byte) subject digest law:
//! `sha512(tag || 0x00 || tag || 0x00 || u64_be(len) || subject)`. The
//! signing-envelope binding check (`verify_signature_input`) depended on the
//! retired core `crypto_verify` module and is removed; its ABI op now answers
//! a typed `malformed` error whose message starts with `unsupported`.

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
                "`subject_hex` must be valid lowercase or uppercase hex",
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
