//! `affidavit-wire` — Canonical envelope framing, Arrow Blackboard alignment
//! gate, `IV_96` rekey discipline, dual-mode verifier tag, and `ni:///sha-512;`
//! URI validation.

#![no_std]
#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![allow(clippy::manual_is_multiple_of)] // MSRV 1.88 compatibility

use affidavit_ring0::{ct_gmac_slot_admissible, RefusalCode};

/// `AoQ1 v4` header length: `192 B` (`3 × 64 B`).
pub const AOQ1_V4_HEADER_BYTES: usize = 192;
/// `AoQ1 v4` maximum unpadded payload size (`64 KiB`).
pub const AOQ1_V4_MAX_PAYLOAD_BYTES: usize = 65_536;
/// `PccfV2` envelope length: `768 B` (`12 × 64 B`).
pub const PCCF_V2_BYTES: usize = 768;
/// `AOD2` archival footer length: `4,800 B` (`75 × 64 B`).
pub const AOD2_FOOTER_BYTES: usize = 4_800;
/// Required Apache Arrow Blackboard cache-line alignment in bytes.
pub const BLACKBOARD_ALIGNMENT_BYTES: usize = 64;
/// Required flag bit on Arrow Blackboard slabs.
pub const FLAG_ARROW_SLAB: u32 = 1 << 0;
/// Exact length of an unpadded Base64url `ni:///sha-512;<86 chars>` URI.
pub const NI_SHA512_URI_LEN: usize = 100;
/// Fixed prefix for `ni:///sha-512;` URIs.
pub const NI_SHA512_PREFIX: &str = "ni:///sha-512;";

/// Dual-mode verifier dispatch tag.
#[repr(u8)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum VerifierMode {
    /// Live operational verification (`0x01`): `ML-DSA-87` (+ `SLH-DSA-SHA2-256s` under `0.20.2`).
    LiveOperational = 0x01,
    /// Historical witness verification (`0x02`): permits stateless `LMS` verification of archived seals.
    HistoricalWitness = 0x02,
}

/// Legacy 352-byte `CTRT` migration mode (`0.20.6.17`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum LegacyCtrtMode {
    /// Read-only migration bridge until `strata`/`temprun` complete cutover.
    ReadOnlyLegacy,
    /// Completely removed.
    Removed,
}

/// 96-bit AES-256-GCM/GMAC IV decomposition (`32b` salt + `59b` seq + `5b` slot).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Iv96 {
    /// 32-bit epoch/mount salt.
    pub salt: u32,
    /// 59-bit strictly monotonic sequence number.
    pub seq: u64,
    /// 5-bit key-slot ordinal (`0..=31`).
    pub slot: u8,
}

impl Iv96 {
    /// Validate and construct an `IV_96`; refuses slot `>= 32` or seq overflow beyond 59 bits (`0xEB03`).
    pub fn new(salt: u32, seq: u64, slot: u8) -> Result<Self, RefusalCode> {
        if !ct_gmac_slot_admissible(u32::from(slot)).is_all() {
            return Err(RefusalCode::EB03RotationOrIvRekey);
        }
        if seq >= (1u64 << 59) {
            return Err(RefusalCode::EB03RotationOrIvRekey);
        }
        Ok(Self { salt, seq, slot })
    }

    /// Encode into big-endian 12-byte nonce (`[salt:32 | seq:59 | slot:5]`).
    #[must_use]
    pub fn to_bytes(self) -> [u8; 12] {
        let mut out = [0u8; 12];
        let s = self.salt.to_be_bytes();
        let low64 = (self.seq << 5) | u64::from(self.slot & 0x1F);
        let l = low64.to_be_bytes();
        if let Some(dst) = out.get_mut(..4) {
            dst.copy_from_slice(&s);
        }
        if let Some(dst) = out.get_mut(4..12) {
            dst.copy_from_slice(&l);
        }
        out
    }

    /// Refuse cold `.aod` mount reuse without a fresh epoch salt (`0xEB03`).
    pub fn check_cold_mount_rekey(previous_salt: u32, next_salt: u32) -> Result<(), RefusalCode> {
        if previous_salt == next_salt {
            Err(RefusalCode::EB03RotationOrIvRekey)
        } else {
            Ok(())
        }
    }
}

/// Arrow Blackboard slab metadata descriptor checked at the IPC wall (`0xEB10`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct BlackboardSlabDesc {
    /// Declared alignment in bytes (must equal `64`).
    pub alignment_bytes: usize,
    /// Observed base offset in bytes (must be a multiple of `64`).
    pub offset_bytes: usize,
    /// Frame flags (must include `FLAG_ARROW_SLAB`).
    pub flags: u32,
    /// Payload length in bytes.
    pub payload_len: usize,
}

/// Validate an Arrow Blackboard slab descriptor (`0xEB10`).
pub fn validate_blackboard_slab(desc: &BlackboardSlabDesc) -> Result<(), RefusalCode> {
    if desc.alignment_bytes != BLACKBOARD_ALIGNMENT_BYTES {
        return Err(RefusalCode::EB10BlackboardAlignment);
    }
    if desc.offset_bytes % BLACKBOARD_ALIGNMENT_BYTES != 0 {
        return Err(RefusalCode::EB10BlackboardAlignment);
    }
    if (desc.flags & FLAG_ARROW_SLAB) == 0 {
        return Err(RefusalCode::EB10BlackboardAlignment);
    }
    Ok(())
}

/// Validate canonical wire frame lengths (`0xE501`).
pub fn validate_wire_frame(
    header_len: usize,
    payload_len: usize,
    pccf_len: usize,
    footer_len: usize,
) -> Result<(), RefusalCode> {
    if header_len != AOQ1_V4_HEADER_BYTES
        || payload_len > AOQ1_V4_MAX_PAYLOAD_BYTES
        || pccf_len != PCCF_V2_BYTES
        || footer_len != AOD2_FOOTER_BYTES
    {
        return Err(RefusalCode::E501BadEnvelope);
    }
    Ok(())
}

/// Guard against legacy `ctrt` raw keystream XOR writes (`0xEB08`) and enforce `legacy_ctrt_352b_mode`.
pub fn check_legacy_ctrt_op(
    mode: LegacyCtrtMode,
    is_write: bool,
    uses_raw_keystream_xor: bool,
) -> Result<(), RefusalCode> {
    if uses_raw_keystream_xor {
        return Err(RefusalCode::EB08CtrtXorDefect);
    }
    match mode {
        LegacyCtrtMode::Removed => Err(RefusalCode::EB08CtrtXorDefect),
        LegacyCtrtMode::ReadOnlyLegacy if is_write => Err(RefusalCode::EB08CtrtXorDefect),
        LegacyCtrtMode::ReadOnlyLegacy => Ok(()),
    }
}

/// Verify dual-mode algorithm admission for `LiveOperational` vs `HistoricalWitness`.
pub fn admit_verifier_alg(mode: VerifierMode, alg: &str, eu_nato_profile: bool) -> Result<(), RefusalCode> {
    match mode {
        VerifierMode::LiveOperational => {
            if alg == "ML-DSA-87" || (eu_nato_profile && alg == "SLH-DSA-SHA2-256s") {
                Ok(())
            } else if alg == "LMS" || alg == "LMS-VERIFY" {
                Err(RefusalCode::E822NonHsmLmsSigning)
            } else {
                Err(RefusalCode::E820BannedCrypto)
            }
        }
        VerifierMode::HistoricalWitness => {
            if alg == "ML-DSA-87" || alg == "LMS" || alg == "LMS-VERIFY" || (eu_nato_profile && alg == "SLH-DSA-SHA2-256s") {
                Ok(())
            } else {
                Err(RefusalCode::E820BannedCrypto)
            }
        }
    }
}

/// Validate an exact 100-character unpadded Base64url `ni:///sha-512;<86 chars>` URI (`0xE882`).
pub fn validate_ni_sha512_uri(uri: &str) -> Result<(), RefusalCode> {
    if uri.len() != NI_SHA512_URI_LEN {
        return Err(RefusalCode::E882InvalidNiSha512);
    }
    let Some(rest) = uri.strip_prefix(NI_SHA512_PREFIX) else {
        return Err(RefusalCode::E882InvalidNiSha512);
    };
    if rest.len() != 86 {
        return Err(RefusalCode::E882InvalidNiSha512);
    }
    if !rest
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(RefusalCode::E882InvalidNiSha512);
    }
    Ok(())
}
