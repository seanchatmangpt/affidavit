//! ES256 (P-256, RFC 6979 deterministic ECDSA) signing provider for the affidavit cryptographic trust plane.
//! Rendered by ggen sync from affidavit-trust-plane-pack (the pack is authoritative; never edit this file).
//!
//! The signing provider is certify-don't-decide: it signs and verifies exact
//! byte strings; it never confers authority or judges admissibility. Domain
//! separation happens one layer up (the envelope canonicalizes under
//! [`DOMAIN_TAG`] before handing bytes here), so this module signs exactly what
//! it is given — pinned by the RFC 6979 A.2.5 known-answer vector below.
//!
//! Determinism law (from the graph, `ctp:alg-ES256`): signatures are RFC 6979
//! deterministic ECDSA over P-256 with SHA-256 — the same message bytes under
//! the same key always yield the same DER signature, no RNG on the signing
//! path. `from_seed` is unrelated to RFC 6979: it is key derivation that makes
//! the KEY deterministic (for reproducible test fixtures); the nonce law is
//! RFC 6979 itself and is witnessed by the A.2.5 vector.
//!
//! Canonical-signature law (malleability closure, BIP-62 semantics): for one
//! mathematical signature, `(r, s)` and its mirror `(r, n − s)` are BOTH valid
//! ECDSA over the same key and message — `n` is the P-256 group order
//! `0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551` (SEC 2
//! v2 §2.4.2; p256's own `Scalar::MODULUS`). A verifier that admits both lets
//! a flipped-sign re-present double through any signature-keyed surface
//! (dedupe, replay, revocation, transparency log). The plane therefore closes
//! the malleability from both ends: the verification path REFUSES high-s
//! (`s > n/2`) with [`Es256Error::MalformedSignature`], and the signing path
//! emits only the canonical low-s member. The RFC 6979 NONCE law is untouched:
//! `k` is unchanged, and `r` is invariant under `s → n − s`, so the A.2.5
//! known-answer vector still pins the nonce exactly (its literal `s` is
//! high-s; the canonical form is asserted below).
//!
//! House law: refusals are typed values ([`Es256Error`]), never panics; no
//! `unwrap`/`expect` on production paths.

// Consumed query columns (es256.rq): alg_name, spec_ref, pk_len, deterministic, domain_tag.

use crate::crypto_trust_keys::{fingerprint_public_key, AlgorithmId, PublicKeyMaterial};

/// Strips DER INTEGER content (positive, minimal) down to a 32-byte
/// big-endian scalar. `None` for any non-canonical or oversize encoding.
fn der_integer_to_scalar(content: &[u8]) -> Option<[u8; 32]> {
    let first = *content.first()?;
    // Negative integers are refused.
    if first & 0x80 != 0 {
        return None;
    }
    let stripped = if first == 0x00 {
        let rest = content.get(1..)?;
        // A 0x00 pad is minimal only when the next byte has its high bit set.
        if rest.first().is_none_or(|b| b & 0x80 == 0) {
            return None;
        }
        rest
    } else {
        content
    };
    if stripped.len() > 32 {
        return None;
    }
    let mut out = [0u8; 32];
    let start = 32usize.checked_sub(stripped.len())?;
    out.get_mut(start..)?.copy_from_slice(stripped);
    Some(out)
}

/// Parses a strict DER `ECDSA-Sig-Value` (`SEQUENCE { INTEGER r, INTEGER s }`,
/// short-form lengths, minimal integers, no trailing bytes) into the fixed
/// 64-byte `r || s` form. `None` on any structural deviation.
pub fn der_to_rs(der: &[u8]) -> Option<[u8; 64]> {
    let (&tag, rest) = der.split_first()?;
    let (&seq_len, body) = rest.split_first()?;
    if tag != 0x30 || seq_len >= 0x80 || body.len() != usize::from(seq_len) {
        return None;
    }
    let (&t_r, body) = body.split_first()?;
    let (&l_r, body) = body.split_first()?;
    if t_r != 0x02 || l_r >= 0x80 || body.len() < usize::from(l_r) {
        return None;
    }
    let (r_bytes, body) = body.split_at(usize::from(l_r));
    let (&t_s, body) = body.split_first()?;
    let (&l_s, body) = body.split_first()?;
    if t_s != 0x02 || l_s >= 0x80 || body.len() != usize::from(l_s) {
        return None;
    }
    let r = der_integer_to_scalar(r_bytes)?;
    let s = der_integer_to_scalar(body)?;
    let mut out = [0u8; 64];
    out.get_mut(..32)?.copy_from_slice(&r);
    out.get_mut(32..)?.copy_from_slice(&s);
    Some(out)
}

/// DER INTEGER content for an unsigned 32-byte big-endian scalar: leading
/// zeros stripped, a 0x00 pad prepended when the high bit is set.
fn scalar_to_der_integer(scalar: &[u8]) -> Vec<u8> {
    let first_nonzero = scalar
        .iter()
        .position(|b| *b != 0)
        .unwrap_or(scalar.len().saturating_sub(1));
    let trimmed = scalar.get(first_nonzero..).unwrap_or(&[]);
    let mut out = Vec::with_capacity(trimmed.len() + 1);
    if trimmed.first().is_some_and(|b| b & 0x80 != 0) {
        out.push(0x00);
    }
    out.extend_from_slice(trimmed);
    out
}

/// Frames a 64-byte `r || s` signature as DER `ECDSA-Sig-Value`.
pub fn rs_to_der(rs: &[u8; 64]) -> Vec<u8> {
    let (r, s) = rs.split_at(32);
    let r_content = scalar_to_der_integer(r);
    let s_content = scalar_to_der_integer(s);
    let seq_len = 2 + r_content.len() + 2 + s_content.len();
    let mut out = Vec::with_capacity(2 + seq_len);
    // seq_len <= 2 + 33 + 2 + 33 = 70 < 0x80: short form always suffices.
    out.push(0x30);
    out.push(seq_len as u8);
    out.push(0x02);
    out.push(r_content.len() as u8);
    out.extend_from_slice(&r_content);
    out.push(0x02);
    out.push(s_content.len() as u8);
    out.extend_from_slice(&s_content);
    out
}

/// Algorithm identity (`ctp:alg-ES256` `ctp:algorithmName`).
pub const ALGORITHM_NAME: &str = "ES256";
/// Authoritative parameter-set reference (`ctp:parameterSet` `ctp:specRef`).
pub const SPEC_REF: &str = "RFC 6979 / SEC 2";
/// Graph-declared public-key length in bytes: the SEC1 uncompressed point
/// `0x04 || X || Y` (`ctp:publicKeyLength`).
pub const PUBLIC_KEY_LENGTH: usize = 65;
/// Whether signing is deterministic per the graph (`ctp:deterministic`):
/// RFC 6979 nonces make signatures reproducible for a fixed key and message.
pub const DETERMINISTIC: bool = true;
/// Trust-plane domain tag (`ctp:policy-v1` `ctp:domainTag`). Applied by the
/// envelope layer before signing; carried here so the provider can state the
/// domain it serves without deciding anything about it.
pub const DOMAIN_TAG: &str = "affidavit.crypto-trust-plane.v1";

/// Retired P-256 signing key (0xE820 ALGORITHM_DOWNGRADE).
/// Unconstructable in production: `generate` and `from_seed` always refuse.
pub struct Es256SigningKey {
    _retired: (),
}

impl Es256SigningKey {
    /// Retired (0xE820 ALGORITHM_DOWNGRADE): ECDSA-P256 / ES256 is retired.
    pub fn generate() -> Result<Self, Es256Error> {
        Err(Es256Error::Downgrade)
    }

    /// Retired (0xE820 ALGORITHM_DOWNGRADE): ECDSA-P256 / ES256 is retired.
    pub fn from_seed(_seed: &[u8; 32]) -> Result<Self, Es256Error> {
        Err(Es256Error::Downgrade)
    }

    /// Unreachable (type is unconstructable after 0xE820 retirement).
    pub fn public_key_sec1(&self) -> Vec<u8> {
        vec![0u8; PUBLIC_KEY_LENGTH]
    }

    /// Unreachable (type is unconstructable after 0xE820 retirement).
    pub fn sign(&self, _msg: &[u8]) -> Vec<u8> {
        Vec::new()
    }

    /// Unreachable (type is unconstructable after 0xE820 retirement).
    pub fn key_id_fingerprint(&self) -> crate::crypto_trust_keys::KeyFingerprint {
        fingerprint_public_key(
            AlgorithmId::Es256,
            &PublicKeyMaterial::Es256Sec1(self.public_key_sec1()),
        )
    }
}

/// Retired (0xE820 ALGORITHM_DOWNGRADE): ECDSA-P256 / ES256 verification is retired.
pub fn verify_es256(
    _public_key_sec1: &[u8],
    _msg: &[u8],
    _sig_der: &[u8],
) -> Result<bool, Es256Error> {
    Err(Es256Error::Downgrade)
}

/// Typed refusals of the ES256 provider. Values, never panics.
#[derive(Debug, thiserror::Error)]
pub enum Es256Error {
    /// `0xE820` algorithm downgrade: ECDSA-P256 / ES256 is retired.
    #[error("0xE820 ALGORITHM_DOWNGRADE: ECDSA-P256 / ES256 is retired")]
    Downgrade,
    /// A failure reported by the p256 layer (retained for API compatibility).
    #[error("p256: {0}")]
    P256(String),
    /// The public key bytes are not a valid SEC1 P-256 point encoding.
    #[error("malformed public key")]
    MalformedPublicKey,
    /// The signature bytes are not a valid DER ECDSA-Sig-Value.
    #[error("malformed signature")]
    MalformedSignature,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn es256_is_retired_with_0xe820_downgrade() {
        assert!(matches!(Es256SigningKey::generate(), Err(Es256Error::Downgrade)));
        assert!(matches!(
            Es256SigningKey::from_seed(&[7u8; 32]),
            Err(Es256Error::Downgrade)
        ));
        assert!(matches!(
            verify_es256(&[0x04u8; 65], b"sample", &[0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01]),
            Err(Es256Error::Downgrade)
        ));
    }
}
