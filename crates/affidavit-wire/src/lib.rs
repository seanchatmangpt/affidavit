//! `affidavit-wire` — Hardened canonical envelope framing, Arrow Blackboard
//! alignment gate, `IV_96` rekey discipline, dual-mode verifier tag, and
//! canonical 100-char `ni:///sha-512;` URI validation.

#![no_std]
#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![allow(clippy::manual_is_multiple_of, clippy::indexing_slicing)] // MSRV 1.88 & fixed-array decoding

use affidavit_ring0::{ct_gmac_slot_admissible, ct_zero_pad_check, RefusalCode};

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
    /// Live operational verification (`0x01`).
    LiveOperational = 0x01,
    /// Historical witness verification (`0x02`): permits stateless `LMS-VERIFY`.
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

/// 96-bit AES-256-GCM/GMAC IV (`32b` salt + `59b` seq + `5b` slot).
///
/// Fields are private to prevent bypassing slot/seq bounds or creating nonce reuse.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Iv96 {
    salt: u32,
    seq: u64,
    slot: u8,
}

impl Iv96 {
    /// Validate and construct an `IV_96`; refuses `salt == 0`, slot `>= 32`, or seq `>= 2^59`.
    pub fn new(salt: u32, seq: u64, slot: u8) -> Result<Self, RefusalCode> {
        if salt == 0 {
            return Err(RefusalCode::EB03RotationOrIvRekey);
        }
        if !ct_gmac_slot_admissible(u32::from(slot)).is_all() {
            return Err(RefusalCode::EB03RotationOrIvRekey);
        }
        if seq >= (1u64 << 59) {
            return Err(RefusalCode::EB03RotationOrIvRekey);
        }
        Ok(Self { salt, seq, slot })
    }

    /// 32-bit epoch salt.
    #[must_use]
    pub const fn salt(&self) -> u32 {
        self.salt
    }
    /// 59-bit sequence number.
    #[must_use]
    pub const fn seq(&self) -> u64 {
        self.seq
    }
    /// 5-bit key-slot ordinal (`0..=31`).
    #[must_use]
    pub const fn slot(&self) -> u8 {
        self.slot
    }

    /// Encode into big-endian 12-byte nonce (`[salt:32 | seq:59 | slot:5]`).
    #[must_use]
    pub fn to_bytes(self) -> [u8; 12] {
        let mut out = [0u8; 12];
        let s = self.salt.to_be_bytes();
        let low64 = (self.seq << 5) | u64::from(self.slot);
        let l = low64.to_be_bytes();
        if let Some(dst) = out.get_mut(..4) {
            dst.copy_from_slice(&s);
        }
        if let Some(dst) = out.get_mut(4..12) {
            dst.copy_from_slice(&l);
        }
        out
    }

    /// Require strictly increasing nonzero epoch salt on cold `.aod` remount (`0xEB03`).
    pub fn check_cold_mount_rekey(previous_salt: u32, next_salt: u32) -> Result<(), RefusalCode> {
        if previous_salt == 0 || next_salt == 0 || next_salt <= previous_salt {
            Err(RefusalCode::EB03RotationOrIvRekey)
        } else {
            Ok(())
        }
    }

    /// Decode a big-endian 12-byte nonce back into `Iv96`, rejecting `salt == 0`.
    pub fn from_bytes(raw: &[u8; 12]) -> Result<Self, RefusalCode> {
        let salt = u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]);
        let low64 = u64::from_be_bytes([
            raw[4], raw[5], raw[6], raw[7], raw[8], raw[9], raw[10], raw[11],
        ]);
        let slot = (low64 & 0x1F) as u8;
        let seq = low64 >> 5;
        Self::new(salt, seq, slot)
    }
}

/// `PQC-CLM-RFC-0001` (Paper 1 `test_vectors.json` v3) 192-byte (`3 × 64 B`)
/// big-endian wire header (`mode`/`slot`/`flags`/`payload_len`/`epoch`/`chain_sha512`/`reserved[104]`).
///
/// NOT wire-compatible with `affidavit_core::aoq1_v4::Aoq1Header` (LE, `LOUP v2`)
/// or `affidavit_core::aoq1_v4_rfc::Aoq1V4Prefix` (BE, `AOQ1-V4-RFC-0001`).
#[repr(C, align(64))]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Aoq1Header192 {
    magic: [u8; 4],
    version: u16,
    mode: u8,
    slot: u8,
    flags: u32,
    payload_len: u32,
    epoch: u64,
    chain_sha512: [u8; 64],
    reserved: [u8; 104],
}

const _: () = assert!(core::mem::size_of::<Aoq1Header192>() == AOQ1_V4_HEADER_BYTES);
const _: () = assert!(core::mem::align_of::<Aoq1Header192>() == BLACKBOARD_ALIGNMENT_BYTES);

impl Aoq1Header192 {
    /// Construct a validated `AoQ1 v4` header (`0xE501` on framing/bound violation).
    pub fn new(
        mode: VerifierMode,
        slot: u8,
        flags: u32,
        payload_len: u32,
        epoch: u64,
        chain_sha512: [u8; 64],
    ) -> Result<Self, RefusalCode> {
        if payload_len == 0
            || (payload_len as usize) > AOQ1_V4_MAX_PAYLOAD_BYTES
            || epoch == 0
            || (flags & !FLAG_ARROW_SLAB) != 0
            || ct_zero_pad_check(&chain_sha512).is_all()
            || !ct_gmac_slot_admissible(u32::from(slot)).is_all()
        {
            return Err(RefusalCode::E501BadEnvelope);
        }
        Ok(Self {
            magic: *b"AOQ1",
            version: 0x0004,
            mode: mode as u8,
            slot,
            flags,
            payload_len,
            epoch,
            chain_sha512,
            reserved: [0u8; 104],
        })
    }

    /// Header mode byte (`0x01` live operational, `0x02` historical witness).
    #[must_use]
    pub const fn mode(&self) -> u8 {
        self.mode
    }
    /// Header slot identifier (`0..=31`).
    #[must_use]
    pub const fn slot(&self) -> u8 {
        self.slot
    }
    /// Header flags bitfield.
    #[must_use]
    pub const fn flags(&self) -> u32 {
        self.flags
    }
    /// Header payload length.
    #[must_use]
    pub const fn payload_len(&self) -> u32 {
        self.payload_len
    }
    /// Header epoch.
    #[must_use]
    pub const fn epoch(&self) -> u64 {
        self.epoch
    }
    /// Header `SHA-512` chain digest.
    #[must_use]
    pub const fn chain_sha512(&self) -> &[u8; 64] {
        &self.chain_sha512
    }

    /// Encode to canonical 192-byte big-endian wire format.
    #[must_use]
    pub fn encode(&self) -> [u8; AOQ1_V4_HEADER_BYTES] {
        let mut out = [0u8; AOQ1_V4_HEADER_BYTES];
        if let Some(d) = out.get_mut(0..4) {
            d.copy_from_slice(&self.magic);
        }
        if let Some(d) = out.get_mut(4..6) {
            d.copy_from_slice(&self.version.to_be_bytes());
        }
        if let Some(d) = out.get_mut(6) {
            *d = self.mode;
        }
        if let Some(d) = out.get_mut(7) {
            *d = self.slot;
        }
        if let Some(d) = out.get_mut(8..12) {
            d.copy_from_slice(&self.flags.to_be_bytes());
        }
        if let Some(d) = out.get_mut(12..16) {
            d.copy_from_slice(&self.payload_len.to_be_bytes());
        }
        if let Some(d) = out.get_mut(16..24) {
            d.copy_from_slice(&self.epoch.to_be_bytes());
        }
        if let Some(d) = out.get_mut(24..88) {
            d.copy_from_slice(&self.chain_sha512);
        }
        if let Some(d) = out.get_mut(88..192) {
            d.copy_from_slice(&self.reserved);
        }
        out
    }

    /// Decode and strictly validate framing, flags, slot, epoch, payload, chain digest, and CT zero slack.
    pub fn decode(raw: &[u8; AOQ1_V4_HEADER_BYTES]) -> Result<Self, RefusalCode> {
        let magic: [u8; 4] = raw
            .get(0..4)
            .and_then(|s| s.try_into().ok())
            .ok_or(RefusalCode::E501BadEnvelope)?;
        if &magic != b"AOQ1" {
            return Err(RefusalCode::E501BadEnvelope);
        }
        let ver_arr: [u8; 2] = raw
            .get(4..6)
            .and_then(|s| s.try_into().ok())
            .ok_or(RefusalCode::E501BadEnvelope)?;
        let version = u16::from_be_bytes(ver_arr);
        if version != 0x0004 {
            return Err(RefusalCode::E501BadEnvelope);
        }
        let mode = *raw.get(6).ok_or(RefusalCode::E501BadEnvelope)?;
        if mode != (VerifierMode::LiveOperational as u8)
            && mode != (VerifierMode::HistoricalWitness as u8)
        {
            return Err(RefusalCode::E501BadEnvelope);
        }
        let slot = *raw.get(7).ok_or(RefusalCode::E501BadEnvelope)?;
        if !ct_gmac_slot_admissible(u32::from(slot)).is_all() {
            return Err(RefusalCode::E501BadEnvelope);
        }
        let flags_arr: [u8; 4] = raw
            .get(8..12)
            .and_then(|s| s.try_into().ok())
            .ok_or(RefusalCode::E501BadEnvelope)?;
        let flags = u32::from_be_bytes(flags_arr);
        if (flags & !FLAG_ARROW_SLAB) != 0 {
            return Err(RefusalCode::E501BadEnvelope);
        }
        let len_arr: [u8; 4] = raw
            .get(12..16)
            .and_then(|s| s.try_into().ok())
            .ok_or(RefusalCode::E501BadEnvelope)?;
        let payload_len = u32::from_be_bytes(len_arr);
        if payload_len == 0 || (payload_len as usize) > AOQ1_V4_MAX_PAYLOAD_BYTES {
            return Err(RefusalCode::E501BadEnvelope);
        }
        let epoch_arr: [u8; 8] = raw
            .get(16..24)
            .and_then(|s| s.try_into().ok())
            .ok_or(RefusalCode::E501BadEnvelope)?;
        let epoch = u64::from_be_bytes(epoch_arr);
        if epoch == 0 {
            return Err(RefusalCode::E501BadEnvelope);
        }
        let chain_sha512: [u8; 64] = raw
            .get(24..88)
            .and_then(|s| s.try_into().ok())
            .ok_or(RefusalCode::E501BadEnvelope)?;
        if ct_zero_pad_check(&chain_sha512).is_all() {
            return Err(RefusalCode::E501BadEnvelope);
        }
        let reserved: [u8; 104] = raw
            .get(88..192)
            .and_then(|s| s.try_into().ok())
            .ok_or(RefusalCode::E501BadEnvelope)?;
        if !ct_zero_pad_check(&reserved).is_all() {
            return Err(RefusalCode::E501BadEnvelope);
        }
        Ok(Self {
            magic,
            version,
            mode,
            slot,
            flags,
            payload_len,
            epoch,
            chain_sha512,
            reserved,
        })
    }
}

/// Arrow Blackboard slab metadata descriptor checked at the IPC wall (`0xEB10`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct BlackboardSlabDesc {
    /// Declared alignment in bytes (must equal `64`).
    pub alignment_bytes: usize,
    /// Observed base offset in bytes (must be a multiple of `64`).
    pub offset_bytes: usize,
    /// Frame flags (must equal `FLAG_ARROW_SLAB`).
    pub flags: u32,
    /// Payload length in bytes (must be nonzero and non-overflowing with `offset_bytes`).
    pub payload_len: usize,
}

/// Validate an Arrow Blackboard slab descriptor (`0xEB10`).
pub fn validate_blackboard_slab(desc: &BlackboardSlabDesc) -> Result<(), RefusalCode> {
    if desc.alignment_bytes != BLACKBOARD_ALIGNMENT_BYTES
        || desc.offset_bytes % BLACKBOARD_ALIGNMENT_BYTES != 0
        || (desc.flags & FLAG_ARROW_SLAB) == 0
        || (desc.flags & !FLAG_ARROW_SLAB) != 0
        || desc.payload_len == 0
        || desc.offset_bytes.checked_add(desc.payload_len).is_none()
    {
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
        || payload_len == 0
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
///
/// Under `eu_nato_profile = true` (`0.20.2`), standalone lattice (`ML-DSA-87`) is refused
/// with `0xE823`; callers must present a composite hybrid (`ML-DSA-87+SLH-DSA-SHA2-256s`).
pub fn admit_verifier_alg(
    mode: VerifierMode,
    alg: &str,
    eu_nato_profile: bool,
) -> Result<(), RefusalCode> {
    match mode {
        VerifierMode::LiveOperational => {
            if !eu_nato_profile {
                match alg {
                    "ML-DSA-87" => Ok(()),
                    "LMS" | "LMS-VERIFY" => Err(RefusalCode::E822NonHsmLmsSigning),
                    _ => Err(RefusalCode::E820BannedCrypto),
                }
            } else {
                match alg {
                    "ML-DSA-87+SLH-DSA-SHA2-256s" => Ok(()),
                    "ML-DSA-87" => Err(RefusalCode::E823StandaloneLattice),
                    _ => Err(RefusalCode::E820BannedCrypto),
                }
            }
        }
        VerifierMode::HistoricalWitness => match alg {
            "ML-DSA-87" if !eu_nato_profile => Ok(()),
            "ML-DSA-87+SLH-DSA-SHA2-256s" if eu_nato_profile => Ok(()),
            "ML-DSA-87" if eu_nato_profile => Err(RefusalCode::E823StandaloneLattice),
            "LMS-VERIFY" => Ok(()),
            "LMS" => Err(RefusalCode::E822NonHsmLmsSigning),
            _ => Err(RefusalCode::E820BannedCrypto),
        },
    }
}

/// Validate a canonical 100-character unpadded Base64url `ni:///sha-512;<86 chars>` URI (`0xE882`).
///
/// Enforces zeroed 4 trailing padding bits on character 86 (`A`, `Q`, `g`, or `w`).
pub fn validate_ni_sha512_uri(uri: &str) -> Result<(), RefusalCode> {
    if uri.len() != NI_SHA512_URI_LEN {
        return Err(RefusalCode::E882InvalidNiSha512);
    }
    let Some(rest) = uri.strip_prefix(NI_SHA512_PREFIX) else {
        return Err(RefusalCode::E882InvalidNiSha512);
    };
    let bytes = rest.as_bytes();
    if bytes.len() != 86 {
        return Err(RefusalCode::E882InvalidNiSha512);
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || *b == b'-' || *b == b'_')
    {
        return Err(RefusalCode::E882InvalidNiSha512);
    }
    // 86 * 6 = 516 bits for a 512-bit digest -> low 4 bits of final char must be 0.
    let last = bytes.get(85).copied().ok_or(RefusalCode::E882InvalidNiSha512)?;
    if !matches!(last, b'A' | b'Q' | b'g' | b'w') {
        return Err(RefusalCode::E882InvalidNiSha512);
    }
    Ok(())
}
