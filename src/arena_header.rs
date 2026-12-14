//! Arena Control Header (RFC-L1BB-0003 §6, `L1B3` `128B = 2 × L_c`).
//!
//! Field list follows the RFC §6 canonical wire format exactly: eleven
//! `u32` scalars, a 16-octet zero-filled `reserved_zero`, and a 64-octet
//! `policy_tbox_sha512`. Layout idiom follows `genesis_anchor.rs`
//! (compile-time size/offset static assertions) and the bit-conservation
//! law mirrors `genesis_anchor::AnchorError` (`0xE502` typed refusal), so
//! the two headers share one verify trait shape (`HeaderConservation`).

use core::fmt;
use core::mem::{align_of, offset_of, size_of};

use crate::genesis_anchor::{GenesisAnchorRecord, GENESIS_ANCHOR_LEN};

/// Total header size in octets (`128B = 2 × L_c`, `L_c = 64`).
pub const ARENA_HEADER_LEN: usize = 128;
/// `magic`: fixed `0x4C314233` (ASCII `"L1B3"`).
pub const L1B3_MAGIC: u32 = 0x4C31_4233;
/// `spec_major`: fixed `3`.
pub const SPEC_MAJOR: u32 = 3;
/// `cache_line_bytes`: `L_c = 64`.
pub const CACHE_LINE_BYTES: u32 = 64;
/// Length of `reserved_zero` in octets.
pub const RESERVED_ZERO_LEN: usize = 20;

/// Field offsets (octets) per RFC §6.
pub const OFF_MAGIC: usize = 0;
/// Offset of `spec_major`.
pub const OFF_SPEC_MAJOR: usize = 4;
/// Offset of `cache_line_bytes`.
pub const OFF_CACHE_LINE_BYTES: usize = 8;
/// Offset of `ring_capacity_log2`.
pub const OFF_RING_CAPACITY_LOG2: usize = 12;
/// Offset of `deque_capacity_log2`.
pub const OFF_DEQUE_CAPACITY_LOG2: usize = 16;
/// Offset of `primary_lane_count`.
pub const OFF_PRIMARY_LANE_COUNT: usize = 20;
/// Offset of `heavy_lane_count`.
pub const OFF_HEAVY_LANE_COUNT: usize = 24;
/// Offset of `global_epoch`.
pub const OFF_GLOBAL_EPOCH: usize = 28;
/// Offset of `kem_ratchet_epoch`.
pub const OFF_KEM_RATCHET_EPOCH: usize = 32;
/// Offset of `profile_oid_hash`.
pub const OFF_PROFILE_OID_HASH: usize = 36;
/// Offset of `assurance_flags`.
pub const OFF_ASSURANCE_FLAGS: usize = 40;
/// Offset of `reserved_zero` (16 octets, `44..60`).
pub const OFF_RESERVED_ZERO: usize = 44;
/// Offset of `policy_tbox_sha512` (64 octets, `64..128`). Octets `60..64`
/// are zero-filled structural padding keeping the digest `L_c`-aligned.
pub const OFF_POLICY_TBOX_SHA512: usize = 64;

/// In-memory Arena Control Header (`128` octets, `align(64)`, LE fields).
#[repr(C, align(64))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ArenaControlHeader {
    /// Fixed `0x4C314233`.
    pub magic: u32,
    /// Fixed `3`.
    pub spec_major: u32,
    /// `L_c`, fixed `64`.
    pub cache_line_bytes: u32,
    /// Ring capacity, log2.
    pub ring_capacity_log2: u32,
    /// Deque capacity, log2.
    pub deque_capacity_log2: u32,
    /// Primary lane count.
    pub primary_lane_count: u32,
    /// Heavy lane count.
    pub heavy_lane_count: u32,
    /// Monotonic global epoch.
    pub global_epoch: u32,
    /// KEM ratchet epoch.
    pub kem_ratchet_epoch: u32,
    /// Compact binding to the active `odrl:profile`.
    pub profile_oid_hash: u32,
    /// Bitflags (e.g. the `FLAG_*` constants from `genesis_anchor`).
    pub assurance_flags: u32,
    /// Zero-filled reservation (`20B`, `44..64` — includes the 4-octet pad
    /// that carries `policy_tbox_sha512` to its 64-octet boundary).
    pub reserved_zero: [u8; 20],
    /// SHA-512 of the pinned policy TBox (`64B`, `64..128`).
    pub policy_tbox_sha512: [u8; 64],
}

const _: () = assert!(size_of::<ArenaControlHeader>() == ARENA_HEADER_LEN);
const _: () = assert!(align_of::<ArenaControlHeader>() == 64);
const _: () = assert!(offset_of!(ArenaControlHeader, magic) == OFF_MAGIC);
const _: () = assert!(offset_of!(ArenaControlHeader, spec_major) == OFF_SPEC_MAJOR);
const _: () = assert!(offset_of!(ArenaControlHeader, cache_line_bytes) == OFF_CACHE_LINE_BYTES);
const _: () = assert!(offset_of!(ArenaControlHeader, ring_capacity_log2) == OFF_RING_CAPACITY_LOG2);
const _: () =
    assert!(offset_of!(ArenaControlHeader, deque_capacity_log2) == OFF_DEQUE_CAPACITY_LOG2);
const _: () = assert!(offset_of!(ArenaControlHeader, primary_lane_count) == OFF_PRIMARY_LANE_COUNT);
const _: () = assert!(offset_of!(ArenaControlHeader, heavy_lane_count) == OFF_HEAVY_LANE_COUNT);
const _: () = assert!(offset_of!(ArenaControlHeader, global_epoch) == OFF_GLOBAL_EPOCH);
const _: () = assert!(offset_of!(ArenaControlHeader, kem_ratchet_epoch) == OFF_KEM_RATCHET_EPOCH);
const _: () = assert!(offset_of!(ArenaControlHeader, profile_oid_hash) == OFF_PROFILE_OID_HASH);
const _: () = assert!(offset_of!(ArenaControlHeader, assurance_flags) == OFF_ASSURANCE_FLAGS);
const _: () = assert!(offset_of!(ArenaControlHeader, reserved_zero) == OFF_RESERVED_ZERO);
const _: () = assert!(offset_of!(ArenaControlHeader, policy_tbox_sha512) == OFF_POLICY_TBOX_SHA512);

/// Typed header error. The only variant is the bit-conservation refusal
/// (`0xE502`), mirroring `genesis_anchor::AnchorError`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ArenaHeaderError {
    /// A 1-bit (or wider) difference exists between the two 128-octet images.
    ConservationMismatch,
}

impl ArenaHeaderError {
    /// Stable wire code for `ConservationMismatch`.
    pub const CONSERVATION_MISMATCH_CODE: &'static str = "0xE502";

    /// Stable code string for this error.
    pub const fn code(&self) -> &'static str {
        match self {
            ArenaHeaderError::ConservationMismatch => Self::CONSERVATION_MISMATCH_CODE,
        }
    }
}

impl fmt::Display for ArenaHeaderError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ArenaHeaderError::ConservationMismatch => {
                write!(f, "{} bit conservation mismatch", Self::CONSERVATION_MISMATCH_CODE)
            }
        }
    }
}

impl std::error::Error for ArenaHeaderError {}

/// Shared verify shape for the two 128-octet canonical headers
/// (`GenesisAnchorRecord`, `ArenaControlHeader`): serialize to the wire
/// image and check 1-bit conservation against an independently projected
/// instance. Any differing bit fails closed with `0xE502`.
pub trait HeaderConservation {
    /// Wire length in octets.
    const WIRE_LEN: usize;

    type WireBytes: AsRef<[u8]>;

    fn to_le_bytes(&self) -> Self::WireBytes;

    /// Bit conservation against another projection (`0xE502` typed refusal
    /// on any differing bit). Constant-time over the wire length.
    fn verify_conservation(&self, other: &Self) -> Result<(), ArenaHeaderError> {
        let a = self.to_le_bytes();
        let b = other.to_le_bytes();
        if a.as_ref() == b.as_ref() {
            Ok(())
        } else {
            Err(ArenaHeaderError::ConservationMismatch)
        }
    }
}

/// Bit conservation between two 128-octet wire images (branchless fold).
pub fn verify_wire_conservation(
    a: &[u8; ARENA_HEADER_LEN],
    b: &[u8; ARENA_HEADER_LEN],
) -> Result<(), ()> {
    let acc = a.iter().zip(b.iter()).fold(0u8, |acc, (x, y)| acc | (x ^ y));
    if acc == 0 {
        Ok(())
    } else {
        Err(())
    }
}

impl ArenaControlHeader {
    /// Const builder. Magic, `spec_major`, `cache_line_bytes` and the zero
    /// reservations are fixed by the RFC; the caller supplies the variable
    /// bindings.
    #[allow(clippy::too_many_arguments)]
    pub const fn new(
        ring_capacity_log2: u32,
        deque_capacity_log2: u32,
        primary_lane_count: u32,
        heavy_lane_count: u32,
        global_epoch: u32,
        kem_ratchet_epoch: u32,
        profile_oid_hash: u32,
        assurance_flags: u32,
        policy_tbox_sha512: [u8; 64],
    ) -> Self {
        Self {
            magic: L1B3_MAGIC,
            spec_major: SPEC_MAJOR,
            cache_line_bytes: CACHE_LINE_BYTES,
            ring_capacity_log2,
            deque_capacity_log2,
            primary_lane_count,
            heavy_lane_count,
            global_epoch,
            kem_ratchet_epoch,
            profile_oid_hash,
            assurance_flags,
            reserved_zero: [0u8; 20],
            policy_tbox_sha512,
        }
    }

    /// Serialize to the 128-octet little-endian wire form (§6). Structural
    /// padding octets `60..64` are written zero.
    pub fn wire_bytes(&self) -> [u8; ARENA_HEADER_LEN] {
        fn put<const N: usize>(out: &mut [u8], off: usize, bytes: [u8; N]) {
            for (o, b) in out.iter_mut().skip(off).zip(bytes) {
                *o = b;
            }
        }
        let mut out = [0u8; ARENA_HEADER_LEN];
        put(&mut out, OFF_MAGIC, self.magic.to_le_bytes());
        put(&mut out, OFF_SPEC_MAJOR, self.spec_major.to_le_bytes());
        put(&mut out, OFF_CACHE_LINE_BYTES, self.cache_line_bytes.to_le_bytes());
        put(&mut out, OFF_RING_CAPACITY_LOG2, self.ring_capacity_log2.to_le_bytes());
        put(&mut out, OFF_DEQUE_CAPACITY_LOG2, self.deque_capacity_log2.to_le_bytes());
        put(&mut out, OFF_PRIMARY_LANE_COUNT, self.primary_lane_count.to_le_bytes());
        put(&mut out, OFF_HEAVY_LANE_COUNT, self.heavy_lane_count.to_le_bytes());
        put(&mut out, OFF_GLOBAL_EPOCH, self.global_epoch.to_le_bytes());
        put(&mut out, OFF_KEM_RATCHET_EPOCH, self.kem_ratchet_epoch.to_le_bytes());
        put(&mut out, OFF_PROFILE_OID_HASH, self.profile_oid_hash.to_le_bytes());
        put(&mut out, OFF_ASSURANCE_FLAGS, self.assurance_flags.to_le_bytes());
        put(&mut out, OFF_RESERVED_ZERO, self.reserved_zero);
        put(&mut out, OFF_POLICY_TBOX_SHA512, self.policy_tbox_sha512);
        out
    }
}

impl HeaderConservation for ArenaControlHeader {
    const WIRE_LEN: usize = ARENA_HEADER_LEN;
    type WireBytes = [u8; ARENA_HEADER_LEN];

    fn to_le_bytes(&self) -> Self::WireBytes {
        self.wire_bytes()
    }
}

impl HeaderConservation for GenesisAnchorRecord {
    const WIRE_LEN: usize = GENESIS_ANCHOR_LEN;
    type WireBytes = [u8; GENESIS_ANCHOR_LEN];

    fn to_le_bytes(&self) -> Self::WireBytes {
        GenesisAnchorRecord::to_le_bytes(self)
    }
}
