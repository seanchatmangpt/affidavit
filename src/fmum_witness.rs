//! 280-byte sealed FMUM witness (KD-05): `UsageMeterStateV2` record (256 B, `METER_LEN`)
//! + 24-byte seal envelope, `#[repr(C, align(8))]`.
//!
//! Seal recipe (domain-separated, mirrors `genesis_sbom.rs` `sha512_domain_parts` /
//! `affidavit_core::digest::sha512_domain`):
//! `sha512_domain("affidavit/fmum-witness/v1", [meter_bytes])`, first **20** bytes stored.
//! The seal envelope is `digest[0..20] || format_tag(0x01) || reserved[3] == 0`
//! (24 B total). The task's sketched 24 B digest + tag + reserved would total 284;
//! the truncation is adjusted to 20 B so the record totals exactly 280 with the
//! tag + reserved fields intact — this matches the fmam `0x0404` contract surface
//! (`FMUM_LEN == 280`, `FMUM_MAGIC` at `0x00`).
//!
//! Tamper law: any 1-bit difference between the stored seal and the recomputed
//! seal is [`FmumError::SealMismatch`] `0xE503` — the code the fmam source names
//! for FMUM witness validation failure (`RefusedWitnessInvalid`; fmam
//! `usage_meter.rs` returns `E503` on seal mismatch and on all structural
//! failures; `bank_04_process.rs` 924-927 maps witness validation failures to
//! `0xE503 RefusedWitnessInvalid`, NOT `0xE508`, which fmam reserves for
//! trust-root mismatch only).
//!
//! Layout idiom follows `genesis_anchor.rs` (compile-time size/offset static
//! assertions).

use affidavit_core::digest::{ct_eq64, sha512_domain};
use affidavit_core::meter::{METER_LEN, UsageMeterStateV2};
use core::fmt;

/// Total sealed witness size in bytes.
pub const FMUM_WITNESS_LEN: usize = 280;
/// Meter record occupies `[0x000..0x100)`.
pub const OFF_METER: usize = 0x000;
/// Seal envelope occupies `[0x100..0x118)`.
pub const OFF_SEAL: usize = 0x100;
/// Stored seal digest bytes: `[0x100..0x114)`.
pub const OFF_SEAL_DIGEST: usize = 0x100;
/// Truncated digest width stored in the envelope.
pub const SEAL_DIGEST_LEN: usize = 20;
/// Envelope format tag byte: `[0x114]`.
pub const OFF_SEAL_TAG: usize = 0x114;
/// Current envelope format tag.
pub const SEAL_TAG: u8 = 0x01;
/// Reserved-zero bytes: `[0x115..0x118)`.
pub const OFF_SEAL_RESERVED: usize = 0x115;
/// Seal domain separator.
pub const SEAL_DOMAIN: &[u8] = b"affidavit/fmum-witness/v1";

const _: () = assert!(core::mem::size_of::<FmumSealedWitness>() == FMUM_WITNESS_LEN);
const _: () = assert!(core::mem::align_of::<FmumSealedWitness>() == 8);
const _: () = assert!(OFF_METER + METER_LEN == OFF_SEAL);
const _: () = assert!(OFF_SEAL + 24 == FMUM_WITNESS_LEN);
const _: () = assert!(OFF_SEAL_DIGEST + SEAL_DIGEST_LEN == OFF_SEAL_TAG);
const _: () = assert!(OFF_SEAL_TAG + 1 == OFF_SEAL_RESERVED);
const _: () = assert!(OFF_SEAL_RESERVED + 3 == FMUM_WITNESS_LEN);

/// Typed refusal for the sealed FMUM witness.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FmumError {
    /// Seal mismatch: recomputed seal differs from the stored envelope (`0xE503`,
    /// fmam `RefusedWitnessInvalid` — the code fmam names for FMUM witness
    /// validation failure; `0xE508` is fmam trust-root mismatch only).
    SealMismatch = 0xE503,
}

impl FmumError {
    /// Numeric refusal code.
    #[must_use]
    pub const fn code(self) -> u32 {
        self as u32
    }
}

impl fmt::Display for FmumError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SealMismatch => write!(f, "SealMismatch(0xE503)"),
        }
    }
}

/// 280-byte sealed FMUM witness: meter `[0x000..0x100)` + seal `[0x100..0x118)`.
#[repr(C, align(8))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FmumSealedWitness {
    meter: [u8; METER_LEN],
    seal_digest: [u8; SEAL_DIGEST_LEN],
    seal_tag: u8,
    seal_reserved: [u8; 3],
}

impl FmumSealedWitness {
    /// Seal a meter record into a 280-byte witness.
    #[must_use]
    pub fn seal(meter: &UsageMeterStateV2) -> Self {
        let meter_bytes = meter.to_bytes();
        let digest = sha512_domain(SEAL_DOMAIN, &[&meter_bytes]);
        let mut seal_digest = [0u8; SEAL_DIGEST_LEN];
        let src = digest.get(..SEAL_DIGEST_LEN).unwrap_or(&digest);
        if let Some(dst) = seal_digest.get_mut(..SEAL_DIGEST_LEN) {
            dst.copy_from_slice(src);
        }
        Self {
            meter: meter_bytes,
            seal_digest,
            seal_tag: SEAL_TAG,
            seal_reserved: [0; 3],
        }
    }

    /// Raw wire bytes (280).
    #[must_use]
    pub fn to_bytes(&self) -> [u8; FMUM_WITNESS_LEN] {
        let mut out = [0u8; FMUM_WITNESS_LEN];
        if let Some(dst) = out.get_mut(..METER_LEN) {
            dst.copy_from_slice(&self.meter);
        }
        if let Some(dst) = out.get_mut(OFF_SEAL_DIGEST..OFF_SEAL_DIGEST + SEAL_DIGEST_LEN) {
            dst.copy_from_slice(&self.seal_digest);
        }
        if let Some(dst) = out.get_mut(OFF_SEAL_TAG..OFF_SEAL_TAG + 1) {
            if let Some(slot) = dst.first_mut() {
                *slot = self.seal_tag;
            }
        }
        if let Some(dst) = out.get_mut(OFF_SEAL_RESERVED..OFF_SEAL_RESERVED + 3) {
            dst.copy_from_slice(&self.seal_reserved);
        }
        out
    }

    /// Recompute the seal over the meter region and compare to the stored
    /// envelope, constant-time.
    ///
    /// # Errors
    /// [`FmumError::SealMismatch`] (`0xE503`) on any 1-bit difference.
    pub fn verify(&self) -> Result<(), FmumError> {
        if self.seal_tag != SEAL_TAG {
            return Err(FmumError::SealMismatch);
        }
        if self.seal_reserved != [0u8; 3] {
            return Err(FmumError::SealMismatch);
        }
        let digest = sha512_domain(SEAL_DOMAIN, &[&self.meter]);
        // Compare the recomputed truncated digest constant-time: widen both
        // sides to 64 bytes (stored || zeros) and use the core `ct_eq64`.
        let mut stored = [0u8; 64];
        let mut expected = [0u8; 64];
        if let Some(dst) = stored.get_mut(..SEAL_DIGEST_LEN) {
            dst.copy_from_slice(&self.seal_digest);
        }
        if let Some(dst) = expected.get_mut(..SEAL_DIGEST_LEN) {
            let src = digest.get(..SEAL_DIGEST_LEN).unwrap_or(&digest);
            dst.copy_from_slice(src);
        }
        if ct_eq64(&stored, &expected) {
            Ok(())
        } else {
            Err(FmumError::SealMismatch)
        }
    }

    /// Mutate one bit of a copy of this witness's wire form (courts use this to
    /// prove the seal fails closed on tamper).
    #[must_use]
    pub fn with_bit_flipped(&self, byte_index: usize, bit: u8) -> [u8; FMUM_WITNESS_LEN] {
        let mut bytes = self.to_bytes();
        if let Some(b) = bytes.get_mut(byte_index) {
            *b ^= 1u8 << (bit & 7);
        }
        bytes
    }
}

/// Verify raw 280-byte witness bytes: geometry, format tag, reserved-zero law,
/// then constant-time seal compare. Typed [`FmumError::SealMismatch`] refusal on
/// any failure.
///
/// # Errors
/// [`FmumError::SealMismatch`] (`0xE503`).
pub fn verify_bytes(bytes: &[u8; FMUM_WITNESS_LEN]) -> Result<(), FmumError> {
    let witness = FmumSealedWitness {
        meter: match bytes.get(..METER_LEN).and_then(|s| <[u8; METER_LEN]>::try_from(s).ok()) {
            Some(m) => m,
            None => return Err(FmumError::SealMismatch),
        },
        seal_digest: match bytes
            .get(OFF_SEAL_DIGEST..OFF_SEAL_TAG)
            .and_then(|s| <[u8; SEAL_DIGEST_LEN]>::try_from(s).ok())
        {
            Some(s) => s,
            None => return Err(FmumError::SealMismatch),
        },
        seal_tag: *bytes.get(OFF_SEAL_TAG).unwrap_or(&0),
        seal_reserved: match bytes
            .get(OFF_SEAL_RESERVED..FMUM_WITNESS_LEN)
            .and_then(|s| <[u8; 3]>::try_from(s).ok())
        {
            Some(r) => r,
            None => return Err(FmumError::SealMismatch),
        },
    };
    witness.verify()
}
