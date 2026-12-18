//! `affidavit-ffi-wasm` — Single C-ABI / `wasm32-wasip1` facade.
//!
//! Defines the 64-byte cache-line-aligned Arrow Blackboard C-ABI header and
//! enforces WASM size (`<= 524,288 B`), trap ceiling (`<= 64`), and zero-secret
//! rules. `wasm-strip` / `wasm-opt -Oz` are density tools ONLY, never IP secrecy.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use affidavit_ring0::RefusalCode;
use affidavit_wire::{validate_blackboard_slab, BlackboardSlabDesc, BLACKBOARD_ALIGNMENT_BYTES};

/// Maximum production WASM artifact size (`512 KiB`).
pub const WASM_MAX_BYTES: usize = 524_288;
/// Maximum allowed WebAssembly trap instructions (`[TARGET]`).
pub const WASM_MAX_TRAPS: usize = 64;

/// 64-byte-aligned Arrow C Data Interface slab header for FFI/WASM callers.
#[repr(C, align(64))]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ArrowSlabHeader {
    /// Magic tag (`b"AOSL"`).
    pub magic: [u8; 4],
    /// Flags (must contain `FLAG_ARROW_SLAB`).
    pub flags: u32,
    /// Payload byte offset (must be multiple of `64`).
    pub offset_bytes: u64,
    /// Payload length in bytes.
    pub payload_len: u64,
    /// Alignment assertion (must equal `64`).
    pub alignment_bytes: u64,
    /// Reserved zero slack.
    pub reserved: [u8; 32],
}

impl ArrowSlabHeader {
    /// Validate header alignment, magic, zero slack, and `FLAG_ARROW_SLAB` (`0xEB10`).
    pub fn validate(&self) -> Result<(), RefusalCode> {
        if &self.magic != b"AOSL" || self.reserved.iter().any(|&b| b != 0) {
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

    /// Required alignment constant (`64`).
    #[must_use]
    pub const fn alignment() -> usize {
        BLACKBOARD_ALIGNMENT_BYTES
    }
}

/// Validate WASM artifact byte size and trap ceiling (`0xE507`).
pub fn check_wasm_limits(artifact_bytes: usize, trap_count: usize) -> Result<(), RefusalCode> {
    if artifact_bytes > WASM_MAX_BYTES || trap_count > WASM_MAX_TRAPS {
        Err(RefusalCode::E507SizeOrTrapLimit)
    } else {
        Ok(())
    }
}

/// Scan a built WASM binary (even after `wasm-strip`) for embedded secret markers (`0xE549`).
///
/// `wasm-strip` removes debug/name sections only; string literals in linear memory
/// survive and MUST trigger refusal.
pub fn refuse_secret_in_wasm(wasm_bytes: &[u8], secret_markers: &[&[u8]]) -> Result<(), RefusalCode> {
    for marker in secret_markers {
        if marker.is_empty() {
            continue;
        }
        if wasm_bytes.windows(marker.len()).any(|w| w == *marker) {
            return Err(RefusalCode::E549SecretSpill);
        }
    }
    Ok(())
}
