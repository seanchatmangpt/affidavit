//! Advanced ops: `jcs_canonicalize` only.
//!
//! The sparse-Merkle (`smt_*`) and range-proof ops were removed with their
//! backing crates (monotree, bulletproofs, merlin, curve25519-dalek-ng). RFC 8785
//! canonicalisation is delegated to `affidavit_core::jcs`, which refuses
//! duplicate keys (E524) and non-integer numbers (E525).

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
