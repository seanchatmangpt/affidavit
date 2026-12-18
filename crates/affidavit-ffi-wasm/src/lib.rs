//! `affidavit-ffi-wasm` — C-ABI / `wasm32-wasip1` alignment-constant stub (`cdylib` + `rlib`).
//!
//! Honest scope: exports ABI version (`2`), Blackboard alignment (`64`), and a 4-integer
//! `validate_blackboard_slab` wrapper — NOT a linked crypto facade (does not depend on
//! `affidavit-core` or `affidavit-gatekeeper-wasm`). Also hosts `ArrowSlabHeader` and
//! static limit/marker helpers. `wasm-strip` / `wasm-opt -Oz` are density tools ONLY, never IP secrecy.

#![deny(unsafe_code)]
#![deny(missing_docs)]
#![allow(clippy::indexing_slicing)] // fixed 64-byte array encode/decode

use affidavit_ring0::RefusalCode;
use affidavit_wire::{validate_blackboard_slab, BlackboardSlabDesc, BLACKBOARD_ALIGNMENT_BYTES};

/// Maximum production WASM artifact size (`512 KiB`).
pub const WASM_MAX_BYTES: usize = 524_288;
/// Minimum valid WASM module header size (`\0asm\x01\0\0\0`).
pub const WASM_MIN_BYTES: usize = 8;
/// Strict Phase 0 policy ceiling for decoded WebAssembly `unreachable` (opcode `0x00`) trap
/// instructions (`<= 64`). Applies to the minimal `affidavit-ffi-wasm` facade and any new
/// production WASM artifact. Raw `0x00` byte counts are NEVER valid substitutes.
///
/// The pre-existing legacy `affidavit-gatekeeper-wasm` binary currently has `107` decoded
/// `unreachable` ops (exceeding this ceiling; tracked under [`LEGACY_GATEKEEPER_WASM_MAX_TRAPS`]).
pub const WASM_MAX_TRAPS: usize = 64;
/// Grandfathered regression ceiling for decoded `unreachable` (opcode `0x00`) trap instructions
/// in the pre-existing legacy `affidavit_gatekeeper_verify_witness.wasm` binary (`47,919` B).
///
/// Does NOT raise [`WASM_MAX_TRAPS`] (`64`) and does NOT apply to `affidavit-ffi-wasm`.
pub const LEGACY_GATEKEEPER_WASM_MAX_TRAPS: usize = 107;

/// C-ABI exported stub header version (`2`).
#[allow(unsafe_code)]
#[no_mangle]
pub extern "C" fn affidavit_ffi_abi_version() -> u32 {
    2
}

/// C-ABI exported Arrow Blackboard alignment constant (`64`).
#[allow(unsafe_code)]
#[no_mangle]
pub extern "C" fn affidavit_ffi_blackboard_align() -> u32 {
    BLACKBOARD_ALIGNMENT_BYTES as u32
}

/// C-ABI check validating `(alignment, offset, flags, payload_len)` (`0` = OK, else refusal code).
#[allow(unsafe_code)]
#[no_mangle]
pub extern "C" fn affidavit_ffi_check_blackboard(
    alignment_bytes: u32,
    offset_bytes: u32,
    flags: u32,
    payload_len: u32,
) -> u32 {
    let desc = BlackboardSlabDesc {
        alignment_bytes: alignment_bytes as usize,
        offset_bytes: offset_bytes as usize,
        flags,
        payload_len: payload_len as usize,
    };
    match validate_blackboard_slab(&desc) {
        Ok(()) => 0,
        Err(code) => code.code(),
    }
}

/// 64-byte-aligned Arrow C Data Interface slab header for FFI/WASM callers.
#[repr(C, align(64))]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ArrowSlabHeader {
    /// Magic tag (`b"AOSL"`).
    pub magic: [u8; 4],
    /// Flags (must equal `FLAG_ARROW_SLAB`).
    pub flags: u32,
    /// Payload byte offset (must be multiple of `64`).
    pub offset_bytes: u64,
    /// Payload length in bytes (must be nonzero and non-overflowing).
    pub payload_len: u64,
    /// Alignment assertion (must equal `64`).
    pub alignment_bytes: u64,
    /// Reserved zero slack.
    pub reserved: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<ArrowSlabHeader>() == 64);
const _: () = assert!(core::mem::align_of::<ArrowSlabHeader>() == 64);

impl ArrowSlabHeader {
    /// Validate header alignment, magic, zero slack, flags, nonzero payload, and overflow (`0xEB10`).
    pub fn validate(&self) -> Result<(), RefusalCode> {
        if &self.magic != b"AOSL" || self.reserved.iter().any(|&b| b != 0) {
            return Err(RefusalCode::EB10BlackboardAlignment);
        }
        if self.offset_bytes.checked_add(self.payload_len).is_none() {
            return Err(RefusalCode::EB10BlackboardAlignment);
        }
        let align = usize::try_from(self.alignment_bytes)
            .map_err(|_| RefusalCode::EB10BlackboardAlignment)?;
        let off = usize::try_from(self.offset_bytes)
            .map_err(|_| RefusalCode::EB10BlackboardAlignment)?;
        let len = usize::try_from(self.payload_len)
            .map_err(|_| RefusalCode::EB10BlackboardAlignment)?;
        validate_blackboard_slab(&BlackboardSlabDesc {
            alignment_bytes: align,
            offset_bytes: off,
            flags: self.flags,
            payload_len: len,
        })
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
    pub fn from_le_bytes(raw: &[u8; 64]) -> Result<Self, RefusalCode> {
        let hdr = Self {
            magic: [raw[0], raw[1], raw[2], raw[3]],
            flags: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            offset_bytes: u64::from_le_bytes([
                raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
            ]),
            payload_len: u64::from_le_bytes([
                raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
            ]),
            alignment_bytes: u64::from_le_bytes([
                raw[24], raw[25], raw[26], raw[27], raw[28], raw[29], raw[30], raw[31],
            ]),
            reserved: {
                let mut r = [0u8; 32];
                r.copy_from_slice(&raw[32..64]);
                r
            },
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

/// Validate WASM artifact byte size (`8..=524,288`) and decoded `unreachable` trap ceiling
/// (`<= 64`) (`0xE507`).
///
/// Callers MUST pass the **decoded** `unreachable` (opcode `0x00`) instruction count (e.g.,
/// from `wasm-objdump -d` or `wasm-tools print`), NEVER a raw `0x00` byte count.
/// The pre-existing legacy `affidavit-gatekeeper-wasm` binary (`107` decoded traps) honestly
/// fails this check with [`RefusalCode::E507SizeOrTrapLimit`].
pub fn check_wasm_limits(artifact_bytes: usize, decoded_trap_count: usize) -> Result<(), RefusalCode> {
    if !(WASM_MIN_BYTES..=WASM_MAX_BYTES).contains(&artifact_bytes)
        || decoded_trap_count > WASM_MAX_TRAPS
    {
        Err(RefusalCode::E507SizeOrTrapLimit)
    } else {
        Ok(())
    }
}

/// Scan a built WASM binary (even after `wasm-strip`) for embedded secret markers (`0xE549`).
///
/// Rejects empty marker lists or empty markers (`0xE501`) and matches case-insensitively.
pub fn refuse_secret_in_wasm(wasm_bytes: &[u8], secret_markers: &[&[u8]]) -> Result<(), RefusalCode> {
    if secret_markers.is_empty() || wasm_bytes.len() < WASM_MIN_BYTES {
        return Err(RefusalCode::E501BadEnvelope);
    }
    for marker in secret_markers {
        if marker.is_empty() {
            return Err(RefusalCode::E501BadEnvelope);
        }
        if wasm_bytes
            .windows(marker.len())
            .any(|w| w.eq_ignore_ascii_case(marker))
        {
            return Err(RefusalCode::E549SecretSpill);
        }
    }
    Ok(())
}
