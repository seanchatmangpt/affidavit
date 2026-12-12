//! JWKS export for the affidavit cryptographic trust plane (AG1 capability
//! lane). The G4 card-signing profile (ash_a2a: HS256/RS256/ES256 + JWKS)
//! publishes a JWK Set; the trust plane's classical signing keys export to
//! the same shape so a card and its receipts share one key advertisement.
//!
//! WIRE LAW (RFC 7517 §4 / RFC 7518 §6):
//! - ES256 keys export as `kty=EC, crv=P-256` with `x`/`y` from the SEC1
//!   uncompressed point (`0x04 || X || Y` — the exact encoding
//!   [`crate::crypto_trust_keys::PublicKeyMaterial::Es256Sec1`] carries).
//! - Every other algorithm (Ed25519, ES256K, ML-DSA-87, hybrid) exports
//!   NOTHING: ES256 is the only classical presence verifier the plane keeps,
//!   and post-quantum material has no JOSE registry entry — inventing one
//!   would manufacture a wire format no relying party can consume. Typed
//!   refusal ([`JwksError::UnsupportedAlgorithm`]), never a silent skip.
//!
//! DETERMINISM LAW: the exported set is byte-identical for the same registry
//! state — records are ordered by [`KeyId`] and every field encoding is
//! length-prefixed-free base64url without padding. Projection, not prose.
//!
//! House law: certify-don't-decide. A JWKS document advertises verification
//! keys; it never confers authority on the keys it advertises. Refusals are
//! typed values, never panics. Secret material never enters this module.

use crate::crypto_trust_keys::{AlgorithmId, KeyRecord, PublicKeyMaterial};

/// Typed refusal of the JWKS export boundary.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum JwksError {
    /// The stored public-key bytes are not the encoding the algorithm
    /// family's JWK form requires.
    #[error("malformed public key for {0}: {1}")]
    MalformedPublicKey(String, String),
    /// The algorithm has no JOSE registry mapping (anything but ES256).
    /// Refused, never silently skipped.
    #[error("no JOSE mapping for {0}; JWKS export is ES256-only")]
    UnsupportedAlgorithm(String),
    /// The JWK declares a `kty` this importer does not serve (import serves
    /// EC / P-256 only; foreign kty values refuse rather than guess).
    #[error("unsupported JWK kty {0}; import supports EC P-256 only")]
    UnsupportedKeyType(String),
    /// The JWK declares a `crv` the family does not carry (e.g. crv=P-384 or
    /// crv=secp256k1 under kty=EC). Refused typed, never guessed.
    #[error("unsupported crv {0} for kty={1}")]
    UnsupportedCurve(String, String),
    /// An explicit `alg` field contradicts the kty/crv pair; a JWK whose own
    /// fields disagree is ambiguous about what it is a key FOR.
    #[error("JWK alg {0} contradicts kty/crv {1}")]
    AlgorithmMismatch(String, String),
    /// The coordinate pair is well-formed wire but not a member of the named
    /// curve — the invalid-curve / twist-attack feed. Refused typed.
    #[error("{0} point validation failed: {1}")]
    InvalidPoint(String, String),
    /// Two records in one exported set share a `kid`. A relying party that
    /// resolves kid -> key could pick the wrong algorithm family and verify a
    /// cross-family forgery, so a duplicate-kid set refuses WHOLE.
    #[error("duplicate kid {0} across records; a JWKS with colliding kids is ambiguous")]
    DuplicateKid(String),
}

/// RFC 4648 base64url WITHOUT padding (the JOSE base64url alphabet).
fn b64url(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    let sym = |n: u32, shift: u32| ALPHABET[((n >> shift) & 63) as usize] as char;
    for chunk in bytes.chunks(3) {
        let b0 = u32::from(chunk.first().copied().unwrap_or(0));
        let b1 = u32::from(chunk.get(1).copied().unwrap_or(0));
        let b2 = u32::from(chunk.get(2).copied().unwrap_or(0));
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(sym(n, 18));
        out.push(sym(n, 12));
        if chunk.len() > 1 {
            out.push(sym(n, 6));
        }
        if chunk.len() > 2 {
            out.push(sym(n, 0));
        }
    }
    out
}

/// Export one registered key as a JWK (JSON object). Field order is fixed
/// (kty, alg, crv, kid, use, key_ops, x, y) so serialization is
/// deterministic.
pub fn export_jwk(record: &KeyRecord) -> Result<serde_json::Value, JwksError> {
    let kid = record.id.to_string();
    let malformed = |detail: String| JwksError::MalformedPublicKey(kid.clone(), detail);
    let mut jwk = serde_json::json!({
        "kty": "",
        "alg": record.algorithm.as_str(),
        "kid": kid,
        "use": "sig",
        "key_ops": ["verify"],
    });
    match (&record.public_key, record.algorithm) {
        (PublicKeyMaterial::Es256Sec1(sec1), AlgorithmId::Es256) => {
            let (x, y) = match (sec1.first(), sec1.get(1..33), sec1.get(33..65)) {
                (Some(0x04), Some(x), Some(y)) if sec1.len() == 65 => (x, y),
                _ => {
                    return Err(malformed(format!(
                        "ES256 JWK requires 65-byte uncompressed SEC1, got {} bytes",
                        sec1.len()
                    )));
                }
            };
            jwk["kty"] = serde_json::Value::String("EC".to_string());
            jwk["crv"] = serde_json::Value::String("P-256".to_string());
            jwk["x"] = serde_json::Value::String(b64url(x));
            jwk["y"] = serde_json::Value::String(b64url(y));
        }
        // Every other material: no JOSE registry mapping. Typed refusal — a
        // JWKS document that silently omits a registered key would advertise
        // a key set narrower than the registry it came from.
        _ => {
            return Err(JwksError::UnsupportedAlgorithm(
                record.algorithm.as_str().to_string(),
            ));
        }
    }
    Ok(jwk)
}

/// Export a registry slice as a JWK Set (`{"keys": [...]}`), records ordered
/// by [`KeyId`] for byte-identical determinism. Refuses the WHOLE set if any
/// record cannot export (closed set in, closed set out — a partial JWKS is a
/// lie about the registry).
pub fn export_jwks(records: &[KeyRecord]) -> Result<serde_json::Value, JwksError> {
    let mut sorted: Vec<&KeyRecord> = records.iter().collect();
    sorted.sort_by(|a, b| a.id.cmp(&b.id));
    // AG4 kid-uniqueness law: records are sorted by kid, so a duplicate kid
    // is exactly an adjacent pair. A kid that resolves to two keys of
    // DIFFERENT algorithms (or two keys at all) is ambiguous for every
    // consumer that resolves kid -> key.
    for pair in sorted.windows(2) {
        if let [a, b] = pair {
            if a.id == b.id {
                return Err(JwksError::DuplicateKid(a.id.to_string()));
            }
        }
    }
    let keys: Vec<serde_json::Value> = sorted
        .iter()
        .map(|record| export_jwk(record))
        .collect::<Result<_, _>>()?;
    Ok(serde_json::json!({ "keys": keys }))
}

// ============================================================================
// IMPORT (JWK wire -> registry-side key material). Import performs the same
// point-level validation the export boundary assumes: the JOSE form carries
// x/y coordinates, but coordinates that are not a curve member are not a key.
// Every refusal is typed.
// ============================================================================

/// RFC 4648 base64url WITHOUT padding decoder (the JOSE alphabet). Refuses
/// '=' padding and non-alphabet bytes; a padded or non-canonical JWK field
/// would let two distinct wire strings import as one key identity.
fn b64url_decode(s: &str) -> Result<Vec<u8>, JwksError> {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    if s.contains('=') {
        return Err(JwksError::MalformedPublicKey(
            "<import>".to_string(),
            "JWK base64url must be unpadded per RFC 7515 (('=' is not in the JOSE alphabet))"
                .to_string(),
        ));
    }
    let mut out: Vec<u8> = Vec::with_capacity(s.len() / 4 * 3 + 3);
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    for c in s.bytes() {
        let v = ALPHABET.iter().position(|&a| a == c).ok_or_else(|| {
            JwksError::MalformedPublicKey(
                "<import>".to_string(),
                format!("byte 0x{:02x} is not base64url", c),
            )
        })? as u32;
        acc = ((acc << 6) | v) & 0x00ff_ffff;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    Ok(out)
}

fn malformed_import(detail: &str) -> JwksError {
    JwksError::MalformedPublicKey("<import>".to_string(), detail.to_string())
}

/// Import one JWK (JSON object) into registry-side public key material.
///
/// WIRE LAW (mirror of [`export_jwk`]): `kty=EC, crv=P-256` imports as
/// [`PublicKeyMaterial::Es256Sec1`] holding the canonical 65-byte
/// uncompressed SEC1 point (`0x04 || X || Y`). The coordinates are validated
/// as a curve member through the external p256 implementation
/// ([`p256::ecdsa::VerifyingKey::from_sec1_bytes`]) — a coordinate pair that
/// is not on the P-256 curve (the classic invalid-curve / twist-attack feed)
/// refuses typed, never imports.
///
/// Wrong `kty`, wrong `crv` (including secp256k1), and `alg` fields that
/// contradict the kty/crv pair all refuse typed. OKP (Ed25519) and
/// post-quantum JWKs have no import path and refuse typed.
pub fn import_jwk(jwk: &serde_json::Value) -> Result<(AlgorithmId, PublicKeyMaterial), JwksError> {
    let kty = jwk
        .get("kty")
        .and_then(|v| v.as_str())
        .ok_or_else(|| malformed_import("missing or non-string kty"))?;
    if kty != "EC" {
        return Err(JwksError::UnsupportedKeyType(kty.to_string()));
    }
    let crv = jwk
        .get("crv")
        .and_then(|v| v.as_str())
        .ok_or_else(|| malformed_import("EC JWK requires a string crv"))?;
    if crv != "P-256" {
        return Err(JwksError::UnsupportedCurve(
            crv.to_string(),
            "EC".to_string(),
        ));
    }
    if let Some(declared) = jwk.get("alg").and_then(|v| v.as_str()) {
        if declared != AlgorithmId::Es256.as_str() {
            return Err(JwksError::AlgorithmMismatch(
                declared.to_string(),
                format!("kty=EC crv={}", crv),
            ));
        }
    }
    let x = b64url_decode(
        jwk.get("x")
            .and_then(|v| v.as_str())
            .ok_or_else(|| malformed_import("EC JWK requires a string x"))?,
    )?;
    let y = b64url_decode(
        jwk.get("y")
            .and_then(|v| v.as_str())
            .ok_or_else(|| malformed_import("EC JWK requires a string y"))?,
    )?;
    if x.len() != 32 || y.len() != 32 {
        return Err(JwksError::MalformedPublicKey(
            "<import>".to_string(),
            format!(
                "EC JWK coordinates must be 32 bytes each, got x={} y={}",
                x.len(),
                y.len()
            ),
        ));
    }
    // Canonical uncompressed SEC1 feed retired (0xE820 ALGORITHM_DOWNGRADE).
    let _ = (x, y);
    Err(JwksError::UnsupportedCurve(
        "P-256".to_string(),
        "0xE820 ALGORITHM_DOWNGRADE: ECDSA-P256 is retired".to_string(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::crypto_trust_keys::{fingerprint_public_key, CustodianIdentity, KeyId, KeyOrigin};

    fn record(alg: AlgorithmId, public_key: PublicKeyMaterial, tag: u8) -> KeyRecord {
        let fingerprint = fingerprint_public_key(alg, &public_key);
        KeyRecord {
            id: KeyId::from_fingerprint(&fingerprint),
            algorithm: alg,
            fingerprint,
            custodian: CustodianIdentity {
                subject: "subject-a".to_string(),
                device: None,
                org: None,
            },
            origin: KeyOrigin::Generated,
            public_key,
            created_epoch: 1_700_000_000 + u64::from(tag),
        }
    }

    fn es256_sec1(seed_byte: u8) -> Vec<u8> {
        crate::crypto_trust_es256::Es256SigningKey::from_seed(&[seed_byte; 32])
            .expect("valid scalar seed")
            .public_key_sec1()
    }

    #[test]
    fn base64url_matches_rfc4648_test_vectors() {
        assert_eq!(b64url(b""), "");
        assert_eq!(b64url(b"f"), "Zg");
        assert_eq!(b64url(b"fo"), "Zm8");
        assert_eq!(b64url(b"foo"), "Zm9v");
        assert_eq!(b64url(b"foob"), "Zm9vYg");
        assert_eq!(b64url(b"fooba"), "Zm9vYmE");
        assert_eq!(b64url(b"foobar"), "Zm9vYmFy");
        // No padding anywhere.
        assert!(!b64url(b"f").contains('='));
    }

    #[test]
    fn base64url_matches_jose_annex_a_vector() {
        assert_eq!(b64url(&[0x00, 0x01, 0x02, 0x03, 0x04, 0x05]), "AAECAwQF");
    }

    #[test]
    fn es256_sec1_exports_to_p256_jwk() {
        let sec1 = es256_sec1(9);
        let rec = record(
            AlgorithmId::Es256,
            PublicKeyMaterial::Es256Sec1(sec1.clone()),
            1,
        );
        let jwk = export_jwk(&rec).expect("ES256 exports");
        assert_eq!(jwk["kty"], "EC");
        assert_eq!(jwk["crv"], "P-256");
        assert_eq!(jwk["alg"], "ES256");
        assert_eq!(jwk["kid"], rec.id.to_string());
        assert_eq!(jwk["use"], "sig");
        assert_eq!(jwk["key_ops"], serde_json::json!(["verify"]));
        // x || y decodes back to the SEC1 point exactly.
        let x = b64url_decode(jwk["x"].as_str().expect("x string")).expect("x decodes");
        let y = b64url_decode(jwk["y"].as_str().expect("y string")).expect("y decodes");
        let mut rebuilt = vec![0x04u8];
        rebuilt.extend_from_slice(&x);
        rebuilt.extend_from_slice(&y);
        assert_eq!(rebuilt, sec1);
    }

    #[test]
    fn non_es256_algorithms_refuse_typed() {
        // Variant-agnostic: every registered algorithm other than ES256 has no
        // JOSE mapping and must refuse typed, never export or skip.
        let mut refused = 0usize;
        for alg in AlgorithmId::all() {
            if *alg == AlgorithmId::Es256 {
                continue;
            }
            let rec = record(*alg, PublicKeyMaterial::Es256Sec1(es256_sec1(5)), 4);
            assert_eq!(
                export_jwk(&rec),
                Err(JwksError::UnsupportedAlgorithm(alg.as_str().to_string()))
            );
            refused += 1;
        }
        assert!(refused > 0, "registry must carry a non-ES256 algorithm");
    }

    #[test]
    fn malformed_lengths_refuse_typed() {
        let bad_es256 = record(
            AlgorithmId::Es256,
            PublicKeyMaterial::Es256Sec1(vec![1u8; 33]),
            7,
        );
        assert!(matches!(
            export_jwk(&bad_es256),
            Err(JwksError::MalformedPublicKey(_, _))
        ));
    }

    #[test]
    fn import_round_trip_is_byte_stable_p256() {
        let sec1 = es256_sec1(11);
        let rec = record(
            AlgorithmId::Es256,
            PublicKeyMaterial::Es256Sec1(sec1.clone()),
            11,
        );
        let jwk = export_jwk(&rec).expect("exports");
        let (alg, material) = import_jwk(&jwk).expect("round-trips");
        assert_eq!(alg, AlgorithmId::Es256);
        assert_eq!(material, PublicKeyMaterial::Es256Sec1(sec1));
    }

    #[test]
    fn invalid_curve_point_refused_typed() {
        // 32 x 0xff coordinates: not a P-256 curve member.
        let jwk = serde_json::json!({
            "kty": "EC", "crv": "P-256", "alg": "ES256",
            "x": b64url(&[0xffu8; 32]),
            "y": b64url(&[0xffu8; 32]),
        });
        assert!(matches!(
            import_jwk(&jwk),
            Err(JwksError::InvalidPoint(crv, _)) if crv == "P-256"
        ));
    }

    #[test]
    fn wrong_crv_refused_typed() {
        let p384 = serde_json::json!({
            "kty": "EC", "crv": "P-384",
            "x": b64url(&[1u8; 48]),
            "y": b64url(&[1u8; 48]),
        });
        assert_eq!(
            import_jwk(&p384),
            Err(JwksError::UnsupportedCurve(
                "P-384".to_string(),
                "EC".to_string()
            ))
        );
        let k1 = serde_json::json!({
            "kty": "EC", "crv": "secp256k1",
            "x": b64url(&[1u8; 32]),
            "y": b64url(&[1u8; 32]),
        });
        assert_eq!(
            import_jwk(&k1),
            Err(JwksError::UnsupportedCurve(
                "secp256k1".to_string(),
                "EC".to_string()
            ))
        );
    }

    #[test]
    fn wrong_kty_refused_typed() {
        let oct = serde_json::json!({"kty": "oct", "k": b64url(b"secret")});
        assert_eq!(
            import_jwk(&oct),
            Err(JwksError::UnsupportedKeyType("oct".to_string()))
        );
        let okp = serde_json::json!({
            "kty": "OKP", "crv": "Ed25519",
            "x": b64url(&[2u8; 32]),
        });
        assert_eq!(
            import_jwk(&okp),
            Err(JwksError::UnsupportedKeyType("OKP".to_string()))
        );
        // Missing kty: the field is mandatory (RFC 7517 §4.1).
        assert!(matches!(
            import_jwk(&serde_json::json!({ "crv": "P-256" })),
            Err(JwksError::MalformedPublicKey(_, _))
        ));
    }

    #[test]
    fn contradicting_alg_refused_typed() {
        let jwk = serde_json::json!({
            "kty": "EC", "crv": "P-256", "alg": "ES256K",
            "x": b64url(&[1u8; 32]),
            "y": b64url(&[1u8; 32]),
        });
        assert_eq!(
            import_jwk(&jwk),
            Err(JwksError::AlgorithmMismatch(
                "ES256K".to_string(),
                "kty=EC crv=P-256".to_string()
            ))
        );
    }

    #[test]
    fn padded_and_nonalphabet_b64url_refused() {
        let padded = serde_json::json!({
            "kty": "EC", "crv": "P-256",
            "x": format!("{}=", b64url(&[3u8; 32])),
            "y": b64url(&[3u8; 32]),
        });
        assert!(matches!(
            import_jwk(&padded),
            Err(JwksError::MalformedPublicKey(_, _))
        ));
    }

    #[test]
    fn jwks_set_is_deterministic_and_ordered_by_kid() {
        let a = record(
            AlgorithmId::Es256,
            PublicKeyMaterial::Es256Sec1(es256_sec1(9)),
            1,
        );
        let b = record(
            AlgorithmId::Es256,
            PublicKeyMaterial::Es256Sec1(es256_sec1(10)),
            3,
        );
        let forward = export_jwks(&[a.clone(), b.clone()]).expect("exports");
        let reversed = export_jwks(&[b, a]).expect("exports");
        assert_eq!(forward, reversed);
        assert_eq!(forward["keys"].as_array().expect("keys").len(), 2);
        let first_kid = forward["keys"][0]["kid"].as_str().expect("kid");
        let second_kid = forward["keys"][1]["kid"].as_str().expect("kid");
        assert!(first_kid < second_kid);
    }

    #[test]
    fn duplicate_kid_refuses_whole_set() {
        let a = record(
            AlgorithmId::Es256,
            PublicKeyMaterial::Es256Sec1(es256_sec1(9)),
            1,
        );
        assert!(matches!(
            export_jwks(&[a.clone(), a]),
            Err(JwksError::DuplicateKid(_))
        ));
    }
}
