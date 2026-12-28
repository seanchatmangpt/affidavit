//! `affidavit-wire` — Hardened canonical envelope framing, Arrow Blackboard
//! alignment gate, `IV_96` rekey discipline, dual-mode verifier tag, and
//! canonical 100-char `ni:///sha-512;` URI validation.

#![no_std]
#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![allow(clippy::manual_is_multiple_of, clippy::indexing_slicing)] // MSRV 1.88 & fixed-array decoding

use affidavit_ring0::{ct_gmac_slot_admissible, ct_zero_pad_check, RefusalCode};

pub use aoq_wire::{
    validate_header_ct, AoqPrefix, WireError, AOQ_AAD_LEN, AOQ_CALVER_BCD, AOQ_MAGIC,
    AOQ_MAX_PAYLOAD, AOQ_PREFIX_LEN, FLAG_KNOWN_MASK, PROFILE_CNSA2_NSS, PROFILE_EU_NATO_HYBRID,
};

/// `AoQ1 v4` header length: `192 B` (`3 × 64 B`).
pub const AOQ1_V4_HEADER_BYTES: usize = aoq_wire::AOQ_PREFIX_LEN;
const _: () = assert!(AOQ1_V4_HEADER_BYTES == aoq_wire::AOQ_PREFIX_LEN);
const _: () = assert!(AOQ1_V4_HEADER_BYTES % 64 == 0);
const _: () = assert!(aoq_wire::AOQ_PREFIX_LEN % 64 == 0);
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
/// Canonical 4-byte magic prefix for Arrow Blackboard slab headers (`b"AOSL"`).
pub const AOSL_MAGIC: [u8; 4] = *b"AOSL";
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

/// **Legacy / Deprecated:** `Aoq1Header192` is legacy/deprecated pending
/// consolidation via `affidavit_core::aoq1_v4_rfc::Aoq1V4Prefix` (intermediate BE)
/// onto canonical `aoq_wire::AoqPrefix` (`b"AOQ\0"` + `0x2612_2100`).
/// See `docs/HEADER192_CONSOLIDATION_PLAN.md`.
///
/// `PQC-CLM-RFC-0001` (Paper 1 `test_vectors.json` v3) 192-byte (`3 × 64 B`)
/// big-endian wire header (`mode`/`slot`/`flags`/`payload_len`/`epoch`/`chain_sha512`/`reserved[104]`).
///
/// NOT wire-compatible with `affidavit_core::aoq1_v4::Aoq1Header` (LE, `LOUP v2`)
/// or `affidavit_core::aoq1_v4_rfc::Aoq1V4Prefix` (BE, `AOQ1-V4-RFC-0001`).
#[deprecated(
    since = "26.12.21",
    note = "Legacy PQC-CLM-RFC-0001 (Paper 1 v3) 192 B BE header; consolidate via affidavit_core::aoq1_v4_rfc::Aoq1V4Prefix onto canonical aoq_wire::AoqPrefix (b\"AOQ\\0\" + 0x2612_2100). See docs/HEADER192_CONSOLIDATION_PLAN.md."
)]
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

#[allow(deprecated)]
const _: () = assert!(core::mem::size_of::<Aoq1Header192>() == AOQ1_V4_HEADER_BYTES);
#[allow(deprecated)]
const _: () = assert!(core::mem::align_of::<Aoq1Header192>() == BLACKBOARD_ALIGNMENT_BYTES);

#[allow(deprecated)]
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

/// 64-byte-aligned Arrow C Data Interface slab header for IPC/FFI/WASM callers.
#[repr(C, align(64))]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ArrowSlabHeader {
    /// Magic tag (`b"AOSL"`).
    pub magic: [u8; 4],
    /// Flags (must equal [`FLAG_ARROW_SLAB`]).
    pub flags: u32,
    /// Payload byte offset (must be a multiple of `64`).
    pub offset_bytes: u64,
    /// Payload length in bytes (must be nonzero and non-overflowing with `offset_bytes`).
    pub payload_len: u64,
    /// Alignment assertion (must equal `64`).
    pub alignment_bytes: u64,
    /// Reserved zero slack.
    pub reserved: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<ArrowSlabHeader>() == 64);
const _: () = assert!(core::mem::align_of::<ArrowSlabHeader>() == 64);

impl ArrowSlabHeader {
    /// Convert raw header fields into an unvalidated [`BlackboardSlabDesc`].
    fn raw_desc(&self) -> Result<BlackboardSlabDesc, RefusalCode> {
        Ok(BlackboardSlabDesc {
            alignment_bytes: usize::try_from(self.alignment_bytes)
                .map_err(|_| RefusalCode::EB10BlackboardAlignment)?,
            offset_bytes: usize::try_from(self.offset_bytes)
                .map_err(|_| RefusalCode::EB10BlackboardAlignment)?,
            flags: self.flags,
            payload_len: usize::try_from(self.payload_len)
                .map_err(|_| RefusalCode::EB10BlackboardAlignment)?,
        })
    }

    /// Validate header fields and project into a [`BlackboardSlabDesc`] (`0xEB10`).
    pub fn to_desc(&self) -> Result<BlackboardSlabDesc, RefusalCode> {
        self.validate()?;
        self.raw_desc()
    }

    /// Validate header alignment, magic, zero slack, flags, nonzero payload, and overflow (`0xEB10`).
    pub fn validate(&self) -> Result<(), RefusalCode> {
        if self.magic != AOSL_MAGIC || !ct_zero_pad_check(&self.reserved).is_all() {
            return Err(RefusalCode::EB10BlackboardAlignment);
        }
        if self.offset_bytes.checked_add(self.payload_len).is_none() {
            return Err(RefusalCode::EB10BlackboardAlignment);
        }
        let desc = self.raw_desc()?;
        validate_blackboard_slab(&desc)
    }

    /// Encode header into canonical little-endian 64-byte wire format.
    #[must_use]
    pub fn to_le_bytes(&self) -> [u8; 64] {
        let mut out = [0u8; 64];
        out[0..4].copy_from_slice(&self.magic);
        out[4..8].copy_from_slice(&self.flags.to_le_bytes());
        out[8..16].copy_from_slice(&self.offset_bytes.to_le_bytes());
        out[16..24].copy_from_slice(&self.payload_len.to_le_bytes());
        out[24..32].copy_from_slice(&self.alignment_bytes.to_le_bytes());
        out[32..64].copy_from_slice(&self.reserved);
        out
    }

    /// Decode and validate a 64-byte little-endian Arrow slab header (`0xEB10`).
    pub fn from_le_bytes(bytes: &[u8; 64]) -> Result<Self, RefusalCode> {
        let mut reserved = [0u8; 32];
        reserved.copy_from_slice(&bytes[32..64]);
        let hdr = Self {
            magic: [bytes[0], bytes[1], bytes[2], bytes[3]],
            flags: u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]),
            offset_bytes: u64::from_le_bytes([
                bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14],
                bytes[15],
            ]),
            payload_len: u64::from_le_bytes([
                bytes[16], bytes[17], bytes[18], bytes[19], bytes[20], bytes[21], bytes[22],
                bytes[23],
            ]),
            alignment_bytes: u64::from_le_bytes([
                bytes[24], bytes[25], bytes[26], bytes[27], bytes[28], bytes[29], bytes[30],
                bytes[31],
            ]),
            reserved,
        };
        hdr.validate()?;
        Ok(hdr)
    }

    /// Required alignment constant (`64`).
    #[must_use]
    pub const fn alignment() -> usize {
        BLACKBOARD_ALIGNMENT_BYTES
    }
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
/// Enforces zeroed 4 trailing padding bits on character 86 (`A`, `Q`, `g`, or `w`),
/// and rejects an all-zero 64-byte digest (all 86 Base64url characters equal to `b'A'`).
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
    if bytes.iter().all(|&b| b == b'A') {
        return Err(RefusalCode::E882InvalidNiSha512);
    }
    Ok(())
}

/// Closed 5-stage autonomic cybernetic loop stage (`1..=5`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum LoopStage {
    /// Stage 1: Sense (`OCEL2` observation ingestion).
    Sense = 1,
    /// Stage 2: Plan (`HTN-FOND`/`POWL2` synthesis).
    Plan = 2,
    /// Stage 3: Admit (`Kappa`/`Lease` admission gate).
    Admit = 3,
    /// Stage 4: Actuate (`A2A`/`MCP` boundary actuation).
    Actuate = 4,
    /// Stage 5: Receipt (feedback and provenance sealing).
    Receipt = 5,
}

/// Admission verdict (`1..=3`) evaluated at the `Admit -> Actuate` boundary.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum KappaVerdict {
    /// Admitted (`1`): authorizes `Admit (3) -> Actuate (4)`.
    Admit = 1,
    /// Refused (`2`): blocks `Admit (3) -> Actuate (4)` with `0xE812`.
    Refuse = 2,
    /// Partial (`3`): blocks `Admit (3) -> Actuate (4)` with `0xE812`.
    Partial = 3,
}

/// Validate a transition in the closed 5-stage autonomic cybernetic loop.
///
/// Enforces the fail-closed 6-step transition contract:
/// 1. `from_stage` and `to_stage` must be in `1..=5` (`0xE547`).
/// 2. `kappa` must be in `1..=3` (`0xE501`).
/// 3. `from_epoch` and `to_epoch` must be nonzero (`0xE546`).
/// 4. `Receipt (5) -> Sense (1)` requires `to_epoch == from_epoch + 1` with no `u64` overflow (`0xE546`).
/// 5. Forward step `to_stage == from_stage + 1` requires `to_epoch == from_epoch` (`0xE546`),
///    and `Admit (3) -> Actuate (4)` requires `kappa == 1` (`0xE812`).
/// 6. Any other stage pair is refused (`0xE547`).
pub fn validate_loop_transition(
    from_stage: u8,
    to_stage: u8,
    from_epoch: u64,
    to_epoch: u64,
    kappa: u8,
) -> Result<(), RefusalCode> {
    if !(1..=5).contains(&from_stage) || !(1..=5).contains(&to_stage) {
        return Err(RefusalCode::E547BrokenCausalLink);
    }
    if !(1..=3).contains(&kappa) {
        return Err(RefusalCode::E501BadEnvelope);
    }
    if from_epoch == 0 || to_epoch == 0 {
        return Err(RefusalCode::E546StaleOrDestroyedEpoch);
    }
    if from_stage == LoopStage::Receipt as u8 && to_stage == LoopStage::Sense as u8 {
        let Some(next_epoch) = from_epoch.checked_add(1) else {
            return Err(RefusalCode::E546StaleOrDestroyedEpoch);
        };
        if to_epoch != next_epoch {
            return Err(RefusalCode::E546StaleOrDestroyedEpoch);
        }
        return Ok(());
    }
    if from_stage.checked_add(1) == Some(to_stage) {
        if to_epoch != from_epoch {
            return Err(RefusalCode::E546StaleOrDestroyedEpoch);
        }
        if from_stage == LoopStage::Admit as u8
            && to_stage == LoopStage::Actuate as u8
            && kappa != KappaVerdict::Admit as u8
        {
            return Err(RefusalCode::E812IfrRefusal);
        }
        return Ok(());
    }
    Err(RefusalCode::E547BrokenCausalLink)
}

#[cfg(test)]
mod tests {
    use super::{
        validate_loop_transition, validate_ni_sha512_uri, ArrowSlabHeader, BlackboardSlabDesc,
        KappaVerdict, LoopStage, AOD2_FOOTER_BYTES, AOQ1_V4_HEADER_BYTES, AOSL_MAGIC,
        BLACKBOARD_ALIGNMENT_BYTES, FLAG_ARROW_SLAB, NI_SHA512_PREFIX, NI_SHA512_URI_LEN,
        PCCF_V2_BYTES,
    };
    use affidavit_ring0::RefusalCode;

    fn valid_header(offset_bytes: u64, payload_len: u64) -> ArrowSlabHeader {
        ArrowSlabHeader {
            magic: AOSL_MAGIC,
            flags: FLAG_ARROW_SLAB,
            offset_bytes,
            payload_len,
            alignment_bytes: BLACKBOARD_ALIGNMENT_BYTES as u64,
            reserved: [0u8; 32],
        }
    }

    fn assert_eb10(hdr: ArrowSlabHeader) {
        assert_eq!(hdr.validate(), Err(RefusalCode::EB10BlackboardAlignment));
        assert_eq!(hdr.to_desc(), Err(RefusalCode::EB10BlackboardAlignment));
        let raw = hdr.to_le_bytes();
        assert_eq!(
            ArrowSlabHeader::from_le_bytes(&raw),
            Err(RefusalCode::EB10BlackboardAlignment)
        );
    }

    #[test]
    fn aosl_layout_and_companion_constants_match_contract() {
        assert_eq!(AOSL_MAGIC, *b"AOSL");
        assert_eq!(core::mem::size_of::<ArrowSlabHeader>(), 64);
        assert_eq!(core::mem::align_of::<ArrowSlabHeader>(), 64);
        assert_eq!(ArrowSlabHeader::alignment(), 64);
        assert_eq!(AOQ1_V4_HEADER_BYTES, 192);
        assert_eq!(PCCF_V2_BYTES, 768);
        assert_eq!(AOD2_FOOTER_BYTES, 4_800);
        assert_eq!(RefusalCode::EB10BlackboardAlignment.code(), 0xEB10);
        assert_eq!(RefusalCode::EB10BlackboardAlignment.code(), 60176);
    }

    #[test]
    fn aosl_valid_min_and_4k_round_trip_match_vectors() {
        // Vector `valid_min`: offset=0, payload_len=1.
        let min_hdr = valid_header(0, 1);
        assert_eq!(min_hdr.validate(), Ok(()));
        assert_eq!(
            min_hdr.to_desc(),
            Ok(BlackboardSlabDesc {
                alignment_bytes: 64,
                offset_bytes: 0,
                flags: 1,
                payload_len: 1,
            })
        );
        let min_bytes = min_hdr.to_le_bytes();
        let mut expected_min = [0u8; 64];
        expected_min[0..4].copy_from_slice(b"AOSL");
        expected_min[4] = 0x01;
        expected_min[16] = 0x01;
        expected_min[24] = 0x40;
        assert_eq!(min_bytes, expected_min);
        assert_eq!(ArrowSlabHeader::from_le_bytes(&min_bytes), Ok(min_hdr));

        // Vector `valid_4k`: offset=192, payload_len=4096.
        let hdr_4k = valid_header(192, 4096);
        assert_eq!(hdr_4k.validate(), Ok(()));
        assert_eq!(
            hdr_4k.to_desc(),
            Ok(BlackboardSlabDesc {
                alignment_bytes: 64,
                offset_bytes: 192,
                flags: 1,
                payload_len: 4096,
            })
        );
        let bytes_4k = hdr_4k.to_le_bytes();
        let mut expected_4k = [0u8; 64];
        expected_4k[0..4].copy_from_slice(b"AOSL");
        expected_4k[4] = 0x01;
        expected_4k[8] = 0xc0;
        expected_4k[17] = 0x10;
        expected_4k[24] = 0x40;
        assert_eq!(bytes_4k, expected_4k);
        assert_eq!(ArrowSlabHeader::from_le_bytes(&bytes_4k), Ok(hdr_4k));
    }

    #[test]
    fn aosl_refuses_all_eb10_contract_violations() {
        // bad_magic
        let mut h = valid_header(192, 4096);
        h.magic = *b"XXXX";
        assert_eb10(h);

        // flags_zero
        let mut h = valid_header(192, 4096);
        h.flags = 0;
        assert_eb10(h);

        // flags_extra_bit
        let mut h = valid_header(192, 4096);
        h.flags = 3;
        assert_eb10(h);

        // flags missing bit 0 (bit 1 set only)
        let mut h = valid_header(192, 4096);
        h.flags = 2;
        assert_eb10(h);

        // unaligned_offset
        assert_eb10(valid_header(32, 4096));
        assert_eb10(valid_header(63, 4096));
        assert_eb10(valid_header(65, 4096));

        // bad_alignment
        for bad_align in [0u64, 32, 128] {
            let mut h = valid_header(192, 4096);
            h.alignment_bytes = bad_align;
            assert_eb10(h);
        }

        // zero_payload
        assert_eb10(valid_header(192, 0));

        // offset_len_overflow
        assert_eb10(valid_header(18_446_744_073_709_551_552, 64));

        // nonzero_reserved (start and end slack bytes)
        let mut h = valid_header(192, 4096);
        h.reserved[0] = 0x01;
        assert_eb10(h);

        let mut h = valid_header(192, 4096);
        h.reserved[31] = 0x01;
        assert_eb10(h);
    }

    #[test]
    fn aosl_skeptic_audit_overflow_and_32bit_usize_bounds() {
        // u64 overflow with nonzero aligned offset and max payload_len.
        assert_eb10(valid_header(64, u64::MAX));

        // High bits above 32 bits in alignment_bytes must never truncate to 64 on 32-bit usize.
        let mut h = valid_header(192, 4096);
        h.alignment_bytes = (1u64 << 32) | 64;
        assert_eb10(h);

        // 0xFFFF_FFC0 + 64 = 2^32: valid on 64-bit, must refuse on 32-bit usize targets.
        let boundary_hdr = valid_header(0xFFFF_FFC0, 64);
        #[cfg(target_pointer_width = "32")]
        assert_eb10(boundary_hdr);
        #[cfg(target_pointer_width = "64")]
        assert_eq!(boundary_hdr.validate(), Ok(()));

        // Offset exceeding 32-bit address space must refuse on 32-bit targets.
        let over_4g = valid_header(1u64 << 32, 64);
        #[cfg(target_pointer_width = "32")]
        assert_eb10(over_4g);
        #[cfg(target_pointer_width = "64")]
        assert_eq!(over_4g.validate(), Ok(()));
    }

    #[test]
    fn loop_stage_and_kappa_verdict_discriminants_match_contract() {
        assert_eq!(LoopStage::Sense as u8, 1);
        assert_eq!(LoopStage::Plan as u8, 2);
        assert_eq!(LoopStage::Admit as u8, 3);
        assert_eq!(LoopStage::Actuate as u8, 4);
        assert_eq!(LoopStage::Receipt as u8, 5);

        assert_eq!(KappaVerdict::Admit as u8, 1);
        assert_eq!(KappaVerdict::Refuse as u8, 2);
        assert_eq!(KappaVerdict::Partial as u8, 3);
    }

    #[test]
    fn loop_full_cycle_and_epoch_wrap_succeed() {
        let s1 = LoopStage::Sense as u8;
        let s2 = LoopStage::Plan as u8;
        let s3 = LoopStage::Admit as u8;
        let s4 = LoopStage::Actuate as u8;
        let s5 = LoopStage::Receipt as u8;
        let k_admit = KappaVerdict::Admit as u8;
        let k_refuse = KappaVerdict::Refuse as u8;
        let k_partial = KappaVerdict::Partial as u8;

        // Full 1 -> 2 -> 3 -> 4 -> 5 -> 1 cycle from epoch 1 to epoch 2.
        assert_eq!(validate_loop_transition(s1, s2, 1, 1, k_admit), Ok(()));
        assert_eq!(validate_loop_transition(s2, s3, 1, 1, k_admit), Ok(()));
        assert_eq!(validate_loop_transition(s3, s4, 1, 1, k_admit), Ok(()));
        assert_eq!(validate_loop_transition(s4, s5, 1, 1, k_admit), Ok(()));
        assert_eq!(validate_loop_transition(s5, s1, 1, 2, k_admit), Ok(()));

        // Second cycle at epoch 2 -> 3; non-Admit kappa is permitted outside 3 -> 4.
        assert_eq!(validate_loop_transition(s1, s2, 2, 2, k_refuse), Ok(()));
        assert_eq!(validate_loop_transition(s2, s3, 2, 2, k_partial), Ok(()));
        assert_eq!(validate_loop_transition(s3, s4, 2, 2, k_admit), Ok(()));
        assert_eq!(validate_loop_transition(s4, s5, 2, 2, k_partial), Ok(()));
        assert_eq!(validate_loop_transition(s5, s1, 2, 3, k_refuse), Ok(()));

        // Maximum non-overflowing epoch wrap (u64::MAX - 1 -> u64::MAX).
        assert_eq!(
            validate_loop_transition(s5, s1, u64::MAX - 1, u64::MAX, k_admit),
            Ok(())
        );
    }

    #[test]
    fn loop_refuses_epoch_violations_and_u64_max_wrap_e546() {
        assert_eq!(RefusalCode::E546StaleOrDestroyedEpoch.code(), 0xE546);

        // Zero epochs refused (even before broken-link step 6).
        assert_eq!(
            validate_loop_transition(1, 2, 0, 1, 1),
            Err(RefusalCode::E546StaleOrDestroyedEpoch)
        );
        assert_eq!(
            validate_loop_transition(1, 2, 1, 0, 1),
            Err(RefusalCode::E546StaleOrDestroyedEpoch)
        );
        assert_eq!(
            validate_loop_transition(1, 3, 0, 0, 1),
            Err(RefusalCode::E546StaleOrDestroyedEpoch)
        );

        // 5 -> 1 wrap must advance by exactly +1 without u64 overflow.
        assert_eq!(
            validate_loop_transition(5, 1, 7, 7, 1),
            Err(RefusalCode::E546StaleOrDestroyedEpoch)
        );
        assert_eq!(
            validate_loop_transition(5, 1, 7, 9, 1),
            Err(RefusalCode::E546StaleOrDestroyedEpoch)
        );
        assert_eq!(
            validate_loop_transition(5, 1, 7, 6, 1),
            Err(RefusalCode::E546StaleOrDestroyedEpoch)
        );
        assert_eq!(
            validate_loop_transition(5, 1, u64::MAX, u64::MAX, 1),
            Err(RefusalCode::E546StaleOrDestroyedEpoch)
        );
        assert_eq!(
            validate_loop_transition(5, 1, u64::MAX, 1, 1),
            Err(RefusalCode::E546StaleOrDestroyedEpoch)
        );

        // Within-epoch forward transitions must keep to_epoch == from_epoch (checked before 0xE812).
        assert_eq!(
            validate_loop_transition(1, 2, 5, 6, 1),
            Err(RefusalCode::E546StaleOrDestroyedEpoch)
        );
        assert_eq!(
            validate_loop_transition(3, 4, 5, 6, 2),
            Err(RefusalCode::E546StaleOrDestroyedEpoch)
        );
        assert_eq!(
            validate_loop_transition(4, 5, 5, 4, 1),
            Err(RefusalCode::E546StaleOrDestroyedEpoch)
        );
    }

    #[test]
    fn loop_refuses_broken_causal_links_e547() {
        assert_eq!(RefusalCode::E547BrokenCausalLink.code(), 0xE547);

        // Step 1: out-of-range stage numbers take precedence over bad kappa and zero epoch.
        assert_eq!(
            validate_loop_transition(0, 1, 0, 0, 99),
            Err(RefusalCode::E547BrokenCausalLink)
        );
        assert_eq!(
            validate_loop_transition(1, 0, 0, 0, 99),
            Err(RefusalCode::E547BrokenCausalLink)
        );
        assert_eq!(
            validate_loop_transition(6, 1, 1, 1, 1),
            Err(RefusalCode::E547BrokenCausalLink)
        );
        assert_eq!(
            validate_loop_transition(5, 6, 1, 1, 1),
            Err(RefusalCode::E547BrokenCausalLink)
        );
        assert_eq!(
            validate_loop_transition(u8::MAX, 2, 1, 1, 1),
            Err(RefusalCode::E547BrokenCausalLink)
        );

        // Step 6: self-loops, stage skips, and backward non-wrap jumps.
        for s in 1u8..=5 {
            assert_eq!(
                validate_loop_transition(s, s, 1, 1, 1),
                Err(RefusalCode::E547BrokenCausalLink)
            );
        }
        assert_eq!(
            validate_loop_transition(1, 3, 1, 1, 1),
            Err(RefusalCode::E547BrokenCausalLink)
        );
        assert_eq!(
            validate_loop_transition(1, 5, 1, 1, 1),
            Err(RefusalCode::E547BrokenCausalLink)
        );
        assert_eq!(
            validate_loop_transition(2, 4, 1, 1, 1),
            Err(RefusalCode::E547BrokenCausalLink)
        );
        assert_eq!(
            validate_loop_transition(3, 5, 1, 1, 1),
            Err(RefusalCode::E547BrokenCausalLink)
        );
        assert_eq!(
            validate_loop_transition(4, 2, 1, 1, 1),
            Err(RefusalCode::E547BrokenCausalLink)
        );
        assert_eq!(
            validate_loop_transition(5, 2, 1, 2, 1),
            Err(RefusalCode::E547BrokenCausalLink)
        );
    }

    #[test]
    fn loop_refuses_bad_kappa_e501() {
        assert_eq!(RefusalCode::E501BadEnvelope.code(), 0xE501);

        for bad_kappa in [0u8, 4, u8::MAX] {
            // Step 2 takes precedence over zero-epoch check (Step 3).
            assert_eq!(
                validate_loop_transition(1, 2, 0, 0, bad_kappa),
                Err(RefusalCode::E501BadEnvelope)
            );
            assert_eq!(
                validate_loop_transition(3, 4, 1, 1, bad_kappa),
                Err(RefusalCode::E501BadEnvelope)
            );
            assert_eq!(
                validate_loop_transition(5, 1, 1, 2, bad_kappa),
                Err(RefusalCode::E501BadEnvelope)
            );
        }
    }

    #[test]
    fn loop_refuses_admit_to_actuate_without_admit_verdict_e812() {
        assert_eq!(RefusalCode::E812IfrRefusal.code(), 0xE812);

        assert_eq!(
            validate_loop_transition(3, 4, 10, 10, KappaVerdict::Refuse as u8),
            Err(RefusalCode::E812IfrRefusal)
        );
        assert_eq!(
            validate_loop_transition(3, 4, 10, 10, KappaVerdict::Partial as u8),
            Err(RefusalCode::E812IfrRefusal)
        );
    }

    #[test]
    fn ni_sha512_uri_rejects_all_zero_digest_and_preserves_valid_uris() {
        let prefix = NI_SHA512_PREFIX.as_bytes();
        assert_eq!(prefix.len(), 14);
        assert_eq!(NI_SHA512_URI_LEN, 100);

        let mut buf = [b'A'; NI_SHA512_URI_LEN];
        buf[..prefix.len()].copy_from_slice(prefix);

        // All-zero 64-byte digest (86 'A's) must fail closed with 0xE882.
        let all_zero = core::str::from_utf8(&buf).unwrap();
        assert_eq!(
            validate_ni_sha512_uri(all_zero),
            Err(RefusalCode::E882InvalidNiSha512)
        );

        // Non-zero digest with valid trailing chars (A, Q, g, w) must succeed.
        buf[14] = b'B';
        for valid_last in [b'A', b'Q', b'g', b'w'] {
            buf[99] = valid_last;
            let valid_uri = core::str::from_utf8(&buf).unwrap();
            assert_eq!(validate_ni_sha512_uri(valid_uri), Ok(()));
        }

        // Only the final char being non-zero (valid 'Q') is non-zero and must succeed.
        buf[14] = b'A';
        buf[99] = b'Q';
        assert_eq!(
            validate_ni_sha512_uri(core::str::from_utf8(&buf).unwrap()),
            Ok(())
        );

        // Invalid trailing padding bits and non-base64url chars must fail with 0xE882.
        buf[14] = b'B';
        buf[99] = b'B';
        assert_eq!(
            validate_ni_sha512_uri(core::str::from_utf8(&buf).unwrap()),
            Err(RefusalCode::E882InvalidNiSha512)
        );
        buf[99] = b'A';
        buf[20] = b'+';
        assert_eq!(
            validate_ni_sha512_uri(core::str::from_utf8(&buf).unwrap()),
            Err(RefusalCode::E882InvalidNiSha512)
        );
        assert_eq!(
            validate_ni_sha512_uri("ni:///sha-512;short"),
            Err(RefusalCode::E882InvalidNiSha512)
        );
    }
}
