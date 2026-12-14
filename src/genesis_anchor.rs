//! Genesis Anchor Record (RFC-L1BB-0000 §7.2): 128 octets = 2 × `L_c`,
//! `#[repr(C, align(64))]`, little-endian multi-byte fields.
//!
//! The record binds the mounted 11-slot logical root (`mounted_slot_mask`
//! `0x7FF`) to the active profile and the `RDFC-1.0(GENESIS.ttl)` digest.
//! Bit conservation between two independently projected instances of the
//! record is a fail-closed equality law: any 1-bit difference is
//! [`AnchorError::ConservationMismatch`] (`0xE502`). Layout idiom follows
//! `pccf.rs` (compile-time size/offset static assertions, big-endian
//! neighbours notwithstanding — this record is little-endian per §7.2).

use core::fmt;
use core::mem::{align_of, offset_of, size_of};

/// Total record size in octets.
pub const GENESIS_ANCHOR_LEN: usize = 128;
/// `genesis_magic`: fixed `0x47454E33`.
pub const GENESIS_MAGIC: u32 = 0x4745_4E33;
/// `spec_version`: v1.3 encoded `0x00010003`.
pub const SPEC_VERSION: u32 = 0x0001_0003;
/// `mounted_slot_mask`: all 11 canonical slots.
pub const MOUNTED_SLOT_MASK: u64 = 0x0000_0000_0000_07FF;

// `logic_anchor_flags` bit assignments (RFC §7.2, bit0..bit10).
/// Flag: `DCAT_FALSE`.
pub const FLAG_DCAT_FALSE: u32 = 1 << 0;
/// Flag: `TBOX_PINNED`.
pub const FLAG_TBOX_PINNED: u32 = 1 << 1;
/// Flag: `P_TIME_STRATIFIED`.
pub const FLAG_P_TIME_STRATIFIED: u32 = 1 << 2;
/// Flag: `H2_SEALED`.
pub const FLAG_H2_SEALED: u32 = 1 << 3;
/// Flag: `PURE_MEM_MU`.
pub const FLAG_PURE_MEM_MU: u32 = 1 << 4;
/// Flag: `ZERO_DISK_CONFIG`.
pub const FLAG_ZERO_DISK_CONFIG: u32 = 1 << 5;
/// Flag: `RAM_PINNED_RO`.
pub const FLAG_RAM_PINNED_RO: u32 = 1 << 6;
/// Flag: `ZERO_WAIT_HUMAN`.
pub const FLAG_ZERO_WAIT_HUMAN: u32 = 1 << 7;
/// Flag: `HARDEN_24X7`.
pub const FLAG_HARDEN_24X7: u32 = 1 << 8;
/// Flag: `MEMBRANE_WRITE_ONLY`.
pub const FLAG_MEMBRANE_WRITE_ONLY: u32 = 1 << 9;
/// Flag: `CVE2REQ_RATCHET`.
pub const FLAG_CVE2REQ_RATCHET: u32 = 1 << 10;

/// Field offsets (octets) per RFC §7.2.
pub const OFF_MAGIC: usize = 0;
/// Offset of `spec_version`.
pub const OFF_SPEC_VERSION: usize = 4;
/// Offset of `genesis_epoch`.
pub const OFF_GENESIS_EPOCH: usize = 8;
/// Offset of `mounted_slot_mask`.
pub const OFF_MOUNTED_SLOT_MASK: usize = 16;
/// Offset of `profile_oid_hash`.
pub const OFF_PROFILE_OID_HASH: usize = 24;
/// Offset of `logic_anchor_flags`.
pub const OFF_LOGIC_ANCHOR_FLAGS: usize = 28;
/// Offset of `prev_genesis_prefix`.
pub const OFF_PREV_GENESIS_PREFIX: usize = 32;
/// Offset of `genesis_rdfc_sha512`.
pub const OFF_GENESIS_RDFC_SHA512: usize = 64;

/// In-memory Genesis Anchor Record (`128` octets, `align(64)`, LE fields).
#[repr(C, align(64))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GenesisAnchorRecord {
    /// Fixed `0x47454E33`.
    pub genesis_magic: u32,
    /// `0x00010003` (v1.3).
    pub spec_version: u32,
    /// Strictly monotonic epoch `e >= 1`.
    pub genesis_epoch: u64,
    /// Bitmask `0x7FF` over the 11 canonical slots.
    pub mounted_slot_mask: u64,
    /// Compact binding to the active `odrl:profile`.
    pub profile_oid_hash: u32,
    /// Bitflags (`FLAG_*` constants).
    pub logic_anchor_flags: u32,
    /// Leading 32 octets of the `prov:wasRevisionOf` SHA-512 digest.
    pub prev_genesis_prefix: [u8; 32],
    /// Full SHA-512 of `RDFC-1.0(GENESIS.ttl)`.
    pub genesis_rdfc_sha512: [u8; 64],
}

const _: () = assert!(size_of::<GenesisAnchorRecord>() == GENESIS_ANCHOR_LEN);
const _: () = assert!(align_of::<GenesisAnchorRecord>() == 64);
const _: () = assert!(offset_of!(GenesisAnchorRecord, genesis_magic) == OFF_MAGIC);
const _: () = assert!(offset_of!(GenesisAnchorRecord, spec_version) == OFF_SPEC_VERSION);
const _: () = assert!(offset_of!(GenesisAnchorRecord, genesis_epoch) == OFF_GENESIS_EPOCH);
const _: () = assert!(offset_of!(GenesisAnchorRecord, mounted_slot_mask) == OFF_MOUNTED_SLOT_MASK);
const _: () = assert!(offset_of!(GenesisAnchorRecord, profile_oid_hash) == OFF_PROFILE_OID_HASH);
const _: () = assert!(offset_of!(GenesisAnchorRecord, logic_anchor_flags) == OFF_LOGIC_ANCHOR_FLAGS);
const _: () = assert!(offset_of!(GenesisAnchorRecord, prev_genesis_prefix) == OFF_PREV_GENESIS_PREFIX);
const _: () = assert!(offset_of!(GenesisAnchorRecord, genesis_rdfc_sha512) == OFF_GENESIS_RDFC_SHA512);

/// Typed anchor error. The only variant is the bit-conservation refusal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AnchorError {
    /// A 1-bit (or wider) difference exists between the two 128-octet records.
    ConservationMismatch,
}

impl AnchorError {
    /// Stable wire code for [`AnchorError::ConservationMismatch`].
    pub const CONSERVATION_MISMATCH_CODE: &'static str = "0xE502";

    /// Stable code string for this error.
    pub const fn code(&self) -> &'static str {
        match self {
            AnchorError::ConservationMismatch => Self::CONSERVATION_MISMATCH_CODE,
        }
    }
}

impl fmt::Display for AnchorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AnchorError::ConservationMismatch => {
                write!(f, "{} bit conservation mismatch", Self::CONSERVATION_MISMATCH_CODE)
            }
        }
    }
}

impl std::error::Error for AnchorError {}

impl GenesisAnchorRecord {
    /// Const builder. Magic, spec version and slot mask are fixed by the RFC;
    /// the caller supplies the variable bindings.
    pub const fn new(
        genesis_epoch: u64,
        profile_oid_hash: u32,
        logic_anchor_flags: u32,
        prev_genesis_prefix: [u8; 32],
        genesis_rdfc_sha512: [u8; 64],
    ) -> Self {
        Self {
            genesis_magic: GENESIS_MAGIC,
            spec_version: SPEC_VERSION,
            genesis_epoch,
            mounted_slot_mask: MOUNTED_SLOT_MASK,
            profile_oid_hash,
            logic_anchor_flags,
            prev_genesis_prefix,
            genesis_rdfc_sha512,
        }
    }

    /// Serialize to the 128-octet little-endian wire form (§7.2).
    ///
    /// Note: the magic `u32` value is `0x47454E33`; its little-endian wire
    /// bytes at offset 0 are `33 4E 45 47`. The record header in §7.2 pins
    /// little-endian encoding for every multi-byte field; consumers comparing
    /// against ASCII `"GEN3"` must compare the `u32` value, not raw bytes.
    pub fn to_le_bytes(&self) -> [u8; GENESIS_ANCHOR_LEN] {
        fn put<const N: usize>(out: &mut [u8], off: usize, bytes: [u8; N]) {
            for (o, b) in out.iter_mut().skip(off).zip(bytes) {
                *o = b;
            }
        }
        let mut out = [0u8; GENESIS_ANCHOR_LEN];
        put(&mut out, OFF_MAGIC, self.genesis_magic.to_le_bytes());
        put(&mut out, OFF_SPEC_VERSION, self.spec_version.to_le_bytes());
        put(&mut out, OFF_GENESIS_EPOCH, self.genesis_epoch.to_le_bytes());
        put(&mut out, OFF_MOUNTED_SLOT_MASK, self.mounted_slot_mask.to_le_bytes());
        put(&mut out, OFF_PROFILE_OID_HASH, self.profile_oid_hash.to_le_bytes());
        put(&mut out, OFF_LOGIC_ANCHOR_FLAGS, self.logic_anchor_flags.to_le_bytes());
        put(&mut out, OFF_PREV_GENESIS_PREFIX, self.prev_genesis_prefix);
        put(&mut out, OFF_GENESIS_RDFC_SHA512, self.genesis_rdfc_sha512);
        out
    }
}

/// Bit conservation between two independently projected 128-octet instances.
///
/// Branchless fold: any differing bit anywhere in the record sets the
/// accumulator and yields [`AnchorError::ConservationMismatch`] (`0xE502`);
/// byte-identical projections return `Ok(())`. Runs in constant time over
/// the record length.
pub fn verify_bit_conservation(
    a: &[u8; GENESIS_ANCHOR_LEN],
    b: &[u8; GENESIS_ANCHOR_LEN],
) -> Result<(), AnchorError> {
    let acc = a.iter().zip(b.iter()).fold(0u8, |acc, (x, y)| acc | (x ^ y));
    if acc == 0 {
        Ok(())
    } else {
        Err(AnchorError::ConservationMismatch)
    }
}
