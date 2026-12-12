//! AFFI-ERASE-v1: signed media-erase attestation record.
//!
//! Fixed-layout record (big-endian integers) followed by an ML-DSA-87 signature
//! (context `affidavit/erase/v1`) over the body bytes.
//!
//! Body layout (1248 bytes):
//!
//! | offset | len  | field                     |
//! |--------|------|---------------------------|
//! | 0x000  | 8    | magic `AFERASE1`          |
//! | 0x008  | 2    | version (= 1)             |
//! | 0x00A  | 1    | media class (1..=6)       |
//! | 0x00B  | 1    | method (0 clear, 1 purge) |
//! | 0x00C  | 1    | level (0 clear, 1 purge, 2 destroy) |
//! | 0x00D  | 1    | key_id count (0..=16)     |
//! | 0x00E  | 2    | reserved, zero            |
//! | 0x010  | 8    | observed_at (u64)         |
//! | 0x018  | 8    | reserved, zero            |
//! | 0x020  | 32   | device id hash            |
//! | 0x040  | 32   | vendor hash               |
//! | 0x060  | 1024 | 16 x 64 B key ids (unused slots zero) |
//! | 0x460  | 64   | pre-erase commitment      |
//! | 0x4A0  | 64   | post-erase witness        |
//! | 0x4E0  | 4627 | ML-DSA-87 signature       |
//!
//! # Attestation, not proof
//!
//! Software zeroization is attested, not proven: it cannot be shown against
//! compiler elision, swap, hibernation images or core dumps. The vendor attests
//! the media class; the signature only binds the signer to the stated claim.
//! HSM/TPM-backed erasure remains unsupported until a provider lands.

use alloc::vec::Vec;

use crate::alg::MLDSA87_SIG_LEN;
use crate::pqc::{mldsa87_sign, mldsa87_verify, MlDsa87Secret, SignMode};
use crate::refuse::{Refusal, Result};

/// ML-DSA-87 signing context for erase records.
pub const ERASE_CTX: &[u8] = b"affidavit/erase/v1";
/// Record magic.
pub const ERASE_MAGIC: [u8; 8] = *b"AFERASE1";
/// Record version.
pub const ERASE_VERSION: u16 = 1;
/// Maximum number of key ids.
pub const ERASE_MAX_KEYS: usize = 16;
/// Body length in bytes.
pub const ERASE_BODY_LEN: usize = 0x4E0;
/// Total signed record length in bytes.
pub const ERASE_RECORD_LEN: usize = ERASE_BODY_LEN + MLDSA87_SIG_LEN;

/// Erase method.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum EraseMethod {
    /// Logical clear.
    Clear = 0,
    /// Purge.
    Purge = 1,
}

/// Achieved sanitization level.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum EraseLevel {
    /// Clear.
    Clear = 0,
    /// Purge.
    Purge = 1,
    /// Physical destruction.
    Destroy = 2,
}

/// Decoded AFFI-ERASE-v1 record body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EraseRecord {
    /// Device identifier hash.
    pub device_id: [u8; 32],
    /// Vendor identifier hash.
    pub vendor: [u8; 32],
    /// Media class (1..=6).
    pub media_class: u8,
    /// Method used.
    pub method: EraseMethod,
    /// Level achieved.
    pub level: EraseLevel,
    /// Number of valid entries in `key_ids`.
    pub key_count: u8,
    /// Key ids (entries at or beyond `key_count` must be zero).
    pub key_ids: [[u8; 64]; ERASE_MAX_KEYS],
    /// Commitment to pre-erase state.
    pub pre_erase_commitment: [u8; 64],
    /// Post-erase witness.
    pub post_erase_witness: [u8; 64],
    /// Observation time (caller-supplied, opaque u64).
    pub observed_at: u64,
}

impl EraseRecord {
    /// Validate invariants shared by encode and decode.
    fn check(&self) -> Result<()> {
        if usize::from(self.key_count) > ERASE_MAX_KEYS {
            return Err(Refusal::BadLength);
        }
        if self.media_class == 0 || self.media_class > 6 {
            return Err(Refusal::Unsupported);
        }
        // Clear method achieves exactly Clear; Purge method achieves Purge, or
        // Destroy (destruction requires a purge-class method).
        let level_ok = matches!(
            (self.method, self.level),
            (EraseMethod::Clear, EraseLevel::Clear)
                | (EraseMethod::Purge, EraseLevel::Purge)
                | (EraseMethod::Purge, EraseLevel::Destroy)
        );
        if !level_ok {
            return Err(Refusal::Unsupported);
        }
        let used = usize::from(self.key_count);
        for (i, k) in self.key_ids.iter().enumerate() {
            if i >= used && k.iter().any(|b| *b != 0) {
                return Err(Refusal::NonzeroPadding);
            }
        }
        Ok(())
    }

    /// Encode the 1248-byte body.
    pub fn encode_body(&self) -> Result<Vec<u8>> {
        self.check()?;
        let mut out = Vec::with_capacity(ERASE_BODY_LEN);
        out.extend_from_slice(&ERASE_MAGIC);
        out.extend_from_slice(&ERASE_VERSION.to_be_bytes());
        out.push(self.media_class);
        out.push(self.method as u8);
        out.push(self.level as u8);
        out.push(self.key_count);
        out.extend_from_slice(&[0u8; 2]);
        out.extend_from_slice(&self.observed_at.to_be_bytes());
        out.extend_from_slice(&[0u8; 8]);
        out.extend_from_slice(&self.device_id);
        out.extend_from_slice(&self.vendor);
        for k in &self.key_ids {
            out.extend_from_slice(k);
        }
        out.extend_from_slice(&self.pre_erase_commitment);
        out.extend_from_slice(&self.post_erase_witness);
        if out.len() != ERASE_BODY_LEN {
            return Err(Refusal::BoundsOrSlack);
        }
        Ok(out)
    }

    /// Decode a body of exactly [`ERASE_BODY_LEN`] bytes.
    pub fn decode_body(b: &[u8]) -> Result<EraseRecord> {
        if b.len() < ERASE_BODY_LEN {
            return Err(Refusal::Truncated);
        }
        if b.len() > ERASE_BODY_LEN {
            return Err(Refusal::BadLength);
        }
        let mut r = Reader { b, pos: 0 };
        if r.take::<8>()? != ERASE_MAGIC {
            return Err(Refusal::BadSentinel);
        }
        if u16::from_be_bytes(r.take::<2>()?) != ERASE_VERSION {
            return Err(Refusal::Unsupported);
        }
        let media_class = r.take::<1>()?[0];
        let method = match r.take::<1>()?[0] {
            0 => EraseMethod::Clear,
            1 => EraseMethod::Purge,
            _ => return Err(Refusal::Unsupported),
        };
        let level = match r.take::<1>()?[0] {
            0 => EraseLevel::Clear,
            1 => EraseLevel::Purge,
            2 => EraseLevel::Destroy,
            _ => return Err(Refusal::Unsupported),
        };
        let key_count = r.take::<1>()?[0];
        if r.take::<2>()? != [0u8; 2] {
            return Err(Refusal::NonzeroReserved);
        }
        let observed_at = u64::from_be_bytes(r.take::<8>()?);
        if r.take::<8>()? != [0u8; 8] {
            return Err(Refusal::NonzeroReserved);
        }
        let device_id = r.take::<32>()?;
        let vendor = r.take::<32>()?;
        let mut key_ids = [[0u8; 64]; ERASE_MAX_KEYS];
        for slot in key_ids.iter_mut() {
            *slot = r.take::<64>()?;
        }
        let pre_erase_commitment = r.take::<64>()?;
        let post_erase_witness = r.take::<64>()?;
        let rec = EraseRecord {
            device_id,
            vendor,
            media_class,
            method,
            level,
            key_count,
            key_ids,
            pre_erase_commitment,
            post_erase_witness,
            observed_at,
        };
        rec.check()?;
        Ok(rec)
    }

    /// Encode and sign (deterministic ML-DSA-87); returns body || signature.
    pub fn sign(&self, sk: &MlDsa87Secret) -> Result<Vec<u8>> {
        let mut body = self.encode_body()?;
        let sig = mldsa87_sign(sk, &body, ERASE_CTX, SignMode::Deterministic)?;
        if sig.len() != MLDSA87_SIG_LEN {
            return Err(Refusal::BadLength);
        }
        body.extend_from_slice(&sig);
        Ok(body)
    }

    /// Verify a signed record against `pk` and return the decoded body.
    ///
    /// The signature is checked before the body is trusted; decode refusals
    /// are reported only for correctly signed bodies.
    pub fn verify(pk: &[u8], record: &[u8]) -> Result<EraseRecord> {
        if record.len() < ERASE_RECORD_LEN {
            return Err(Refusal::Truncated);
        }
        if record.len() > ERASE_RECORD_LEN {
            return Err(Refusal::BadLength);
        }
        let body = record.get(..ERASE_BODY_LEN).ok_or(Refusal::Truncated)?;
        let sig = record.get(ERASE_BODY_LEN..).ok_or(Refusal::Truncated)?;
        mldsa87_verify(pk, body, ERASE_CTX, sig)?;
        EraseRecord::decode_body(body)
    }
}

struct Reader<'a> {
    b: &'a [u8],
    pos: usize,
}

impl Reader<'_> {
    fn take<const N: usize>(&mut self) -> Result<[u8; N]> {
        let end = self.pos.checked_add(N).ok_or(Refusal::Truncated)?;
        let s = self.b.get(self.pos..end).ok_or(Refusal::Truncated)?;
        let a: [u8; N] = s.try_into().map_err(|_| Refusal::Truncated)?;
        self.pos = end;
        Ok(a)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> EraseRecord {
        let mut key_ids = [[0u8; 64]; ERASE_MAX_KEYS];
        key_ids[0] = [7u8; 64];
        EraseRecord {
            device_id: [1; 32],
            vendor: [2; 32],
            media_class: 2,
            method: EraseMethod::Purge,
            level: EraseLevel::Purge,
            key_count: 1,
            key_ids,
            pre_erase_commitment: [3; 64],
            post_erase_witness: [4; 64],
            observed_at: 1_700_000_000,
        }
    }

    #[test]
    fn roundtrip_body() {
        let r = sample();
        let b = r.encode_body().unwrap();
        assert_eq!(b.len(), ERASE_BODY_LEN);
        assert_eq!(EraseRecord::decode_body(&b).unwrap(), r);
    }

    #[test]
    fn refuses_bad_magic_and_padding() {
        let mut b = sample().encode_body().unwrap();
        b[0] = 0;
        assert_eq!(EraseRecord::decode_body(&b), Err(Refusal::BadSentinel));
        let mut b = sample().encode_body().unwrap();
        b[0x0E] = 1;
        assert_eq!(EraseRecord::decode_body(&b), Err(Refusal::NonzeroReserved));
        let mut b = sample().encode_body().unwrap();
        b[0x60 + 64] = 9;
        assert_eq!(EraseRecord::decode_body(&b), Err(Refusal::NonzeroPadding));
        assert_eq!(EraseRecord::decode_body(&b[..10]), Err(Refusal::Truncated));
    }

    #[test]
    fn refuses_level_below_method() {
        let mut r = sample();
        r.level = EraseLevel::Clear;
        assert_eq!(r.encode_body(), Err(Refusal::Unsupported));
    }

    #[test]
    fn refuses_method_level_mismatch_both_directions() {
        let mut r = sample();
        r.method = EraseMethod::Clear;
        r.level = EraseLevel::Purge;
        assert_eq!(r.encode_body(), Err(Refusal::Unsupported));
        r.level = EraseLevel::Destroy;
        assert_eq!(r.encode_body(), Err(Refusal::Unsupported));
        r.method = EraseMethod::Clear;
        r.level = EraseLevel::Clear;
        assert!(r.encode_body().is_ok());
        r.method = EraseMethod::Purge;
        r.level = EraseLevel::Destroy;
        assert!(r.encode_body().is_ok());
        // Decode path: method=Clear(0) with level=Purge(1) on the wire.
        let mut b = sample().encode_body().unwrap();
        b[0x0B] = 0;
        assert_eq!(EraseRecord::decode_body(&b), Err(Refusal::Unsupported));
    }

    #[test]
    fn sign_verify_roundtrip_and_tamper() {
        let (sk, pk) = crate::pqc::mldsa87_keygen(&[5u8; 32]);
        let r = sample();
        let mut rec = r.sign(&sk).unwrap();
        assert_eq!(rec.len(), ERASE_RECORD_LEN);
        assert_eq!(EraseRecord::verify(&pk, &rec).unwrap(), r);
        rec[0x10] ^= 1;
        assert!(EraseRecord::verify(&pk, &rec).is_err());
    }
}
