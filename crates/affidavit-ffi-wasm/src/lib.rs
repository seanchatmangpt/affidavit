//! `affidavit-ffi-wasm` — C-ABI / `wasm32-wasip1` alignment-constant stub (`cdylib` + `rlib`).
//!
//! Honest scope: exports ABI version (`2`), Blackboard alignment (`64`), and a 4-integer
//! `validate_blackboard_slab` wrapper — NOT a linked crypto facade (does not depend on
//! `affidavit-core` or `affidavit-gatekeeper-wasm`). Also re-exports `ArrowSlabHeader` and
//! `AOSL_MAGIC` from `affidavit-wire`, and hosts static limit/marker helpers. `wasm-strip` /
//! `wasm-opt -Oz` are density tools ONLY, never IP secrecy.

#![deny(unsafe_code)]
#![deny(missing_docs)]

use affidavit_ring0::RefusalCode;
use affidavit_wire::{
    validate_blackboard_slab, validate_loop_transition, BlackboardSlabDesc,
    BLACKBOARD_ALIGNMENT_BYTES,
};
pub use affidavit_wire::{ArrowSlabHeader, AOSL_MAGIC};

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
/// Honest marker indicating `affidavit-ffi-wasm` is not a linked cryptographic facade (`false`).
///
/// `LEGACY_GATEKEEPER_WASM_MAX_TRAPS (107) > WASM_MAX_TRAPS (64)` remains an open CTQ blocker
/// until an arena-backed `MlDsa87` rebuild lands.
pub const LINKED_CRYPTO_FACADE: bool = false;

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
///
/// Rejects `u32` addition overflow (`offset_bytes + payload_len > u32::MAX`) uniformly across
/// 32-bit (`wasm32-wasip1`) and 64-bit targets (`0xEB10`).
#[allow(unsafe_code)]
#[no_mangle]
pub extern "C" fn affidavit_ffi_check_blackboard(
    alignment_bytes: u32,
    offset_bytes: u32,
    flags: u32,
    payload_len: u32,
) -> u32 {
    if offset_bytes.checked_add(payload_len).is_none() {
        return RefusalCode::EB10BlackboardAlignment.code();
    }
    let (Ok(alignment_bytes), Ok(offset_bytes), Ok(payload_len)) = (
        usize::try_from(alignment_bytes),
        usize::try_from(offset_bytes),
        usize::try_from(payload_len),
    ) else {
        return RefusalCode::EB10BlackboardAlignment.code();
    };
    let desc = BlackboardSlabDesc {
        alignment_bytes,
        offset_bytes,
        flags,
        payload_len,
    };
    match validate_blackboard_slab(&desc) {
        Ok(()) => 0,
        Err(code) => code.code(),
    }
}

/// C-ABI check validating a 5-stage autonomic cybernetic loop transition (`0` = OK, else refusal code).
///
/// Delegates to [`affidavit_wire::validate_loop_transition`] for `(from_stage, to_stage, from_epoch, to_epoch, kappa)`.
#[allow(unsafe_code)]
#[no_mangle]
pub extern "C" fn affidavit_ffi_check_loop_step(
    from_stage: u8,
    to_stage: u8,
    from_epoch: u64,
    to_epoch: u64,
    kappa: u8,
) -> u32 {
    match validate_loop_transition(from_stage, to_stage, from_epoch, to_epoch, kappa) {
        Ok(()) => 0,
        Err(code) => code.code(),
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

#[cfg(test)]
mod tests {
    use super::{
        affidavit_ffi_abi_version, affidavit_ffi_blackboard_align, affidavit_ffi_check_blackboard,
        affidavit_ffi_check_loop_step,
    };
    use affidavit_ring0::RefusalCode;

    const FLAG_ARROW_SLAB: u32 = 1;

    #[test]
    fn abi_version_and_alignment_constants_match_contract() {
        assert_eq!(affidavit_ffi_abi_version(), 2);
        assert_eq!(affidavit_ffi_blackboard_align(), 64);
    }

    #[test]
    fn check_blackboard_accepts_valid_and_u32_max_boundary_slabs() {
        assert_eq!(affidavit_ffi_check_blackboard(64, 0, FLAG_ARROW_SLAB, 1), 0);
        assert_eq!(
            affidavit_ffi_check_blackboard(64, 192, FLAG_ARROW_SLAB, 4096),
            0
        );
        assert_eq!(
            affidavit_ffi_check_blackboard(64, 0, FLAG_ARROW_SLAB, u32::MAX),
            0
        );
        // 0xFFFF_FFC0 (u32::MAX - 63) is 64-byte aligned, and + 63 == u32::MAX.
        assert_eq!(
            affidavit_ffi_check_blackboard(64, u32::MAX - 63, FLAG_ARROW_SLAB, 63),
            0
        );
    }

    #[test]
    fn check_blackboard_refuses_u32_overflow_and_invalid_descriptors() {
        let eb10 = RefusalCode::EB10BlackboardAlignment.code();

        // Overflow across u32::MAX must fail-closed even on 64-bit hosts.
        assert_eq!(
            affidavit_ffi_check_blackboard(64, u32::MAX - 63, FLAG_ARROW_SLAB, 64),
            eb10
        );
        assert_eq!(
            affidavit_ffi_check_blackboard(64, 64, FLAG_ARROW_SLAB, u32::MAX),
            eb10
        );
        assert_eq!(
            affidavit_ffi_check_blackboard(64, u32::MAX, FLAG_ARROW_SLAB, 1),
            eb10
        );

        // Zero payload, unaligned offset, bad alignment, and invalid flags.
        assert_eq!(
            affidavit_ffi_check_blackboard(64, 0, FLAG_ARROW_SLAB, 0),
            eb10
        );
        assert_eq!(
            affidavit_ffi_check_blackboard(64, 63, FLAG_ARROW_SLAB, 64),
            eb10
        );
        assert_eq!(
            affidavit_ffi_check_blackboard(64, 65, FLAG_ARROW_SLAB, 64),
            eb10
        );
        assert_eq!(
            affidavit_ffi_check_blackboard(32, 0, FLAG_ARROW_SLAB, 64),
            eb10
        );
        assert_eq!(affidavit_ffi_check_blackboard(64, 0, 0, 64), eb10);
        assert_eq!(affidavit_ffi_check_blackboard(64, 0, 2, 64), eb10);
        assert_eq!(affidavit_ffi_check_blackboard(64, 0, 3, 64), eb10);
    }

    #[test]
    fn check_loop_step_accepts_closed_5_stage_cycle_and_epoch_rollover() {
        assert_eq!(affidavit_ffi_check_loop_step(1, 2, 1, 1, 1), 0);
        assert_eq!(affidavit_ffi_check_loop_step(2, 3, 1, 1, 1), 0);
        assert_eq!(affidavit_ffi_check_loop_step(3, 4, 1, 1, 1), 0);
        assert_eq!(affidavit_ffi_check_loop_step(4, 5, 1, 1, 1), 0);
        assert_eq!(affidavit_ffi_check_loop_step(5, 1, 1, 2, 1), 0);

        // Non-actuation transitions accept Refuse (2) and Partial (3) kappa verdicts.
        assert_eq!(affidavit_ffi_check_loop_step(1, 2, 1, 1, 2), 0);
        assert_eq!(affidavit_ffi_check_loop_step(1, 2, 1, 1, 3), 0);
        assert_eq!(affidavit_ffi_check_loop_step(5, 1, 1, 2, 2), 0);
        assert_eq!(affidavit_ffi_check_loop_step(5, 1, 1, 2, 3), 0);
        assert_eq!(
            affidavit_ffi_check_loop_step(5, 1, u64::MAX - 1, u64::MAX, 1),
            0
        );
    }

    #[test]
    fn check_loop_step_refuses_broken_causal_links_and_out_of_range_stages() {
        let e547 = RefusalCode::E547BrokenCausalLink.code();

        // Out-of-range stages (precedes kappa and epoch checks).
        assert_eq!(affidavit_ffi_check_loop_step(0, 1, 1, 1, 1), e547);
        assert_eq!(affidavit_ffi_check_loop_step(1, 0, 1, 1, 1), e547);
        assert_eq!(affidavit_ffi_check_loop_step(6, 1, 1, 1, 1), e547);
        assert_eq!(affidavit_ffi_check_loop_step(5, 6, 1, 1, 1), e547);
        assert_eq!(affidavit_ffi_check_loop_step(0, 2, 0, 0, 0), e547);

        // Self-loops, skipped stages, and non-wrap backwards jumps.
        assert_eq!(affidavit_ffi_check_loop_step(1, 1, 1, 1, 1), e547);
        assert_eq!(affidavit_ffi_check_loop_step(3, 3, 1, 1, 1), e547);
        assert_eq!(affidavit_ffi_check_loop_step(1, 3, 1, 1, 1), e547);
        assert_eq!(affidavit_ffi_check_loop_step(2, 4, 1, 1, 1), e547);
        assert_eq!(affidavit_ffi_check_loop_step(2, 1, 1, 1, 1), e547);
        assert_eq!(affidavit_ffi_check_loop_step(4, 3, 1, 1, 1), e547);
        assert_eq!(affidavit_ffi_check_loop_step(5, 4, 1, 1, 1), e547);
    }

    #[test]
    fn check_loop_step_refuses_bad_kappa_envelopes() {
        let e501 = RefusalCode::E501BadEnvelope.code();

        assert_eq!(affidavit_ffi_check_loop_step(1, 2, 1, 1, 0), e501);
        assert_eq!(affidavit_ffi_check_loop_step(1, 2, 1, 1, 4), e501);
        assert_eq!(affidavit_ffi_check_loop_step(3, 4, 1, 1, 0), e501);
        assert_eq!(affidavit_ffi_check_loop_step(3, 4, 0, 0, u8::MAX), e501);
    }

    #[test]
    fn check_loop_step_refuses_stale_zero_and_overflow_epochs() {
        let e546 = RefusalCode::E546StaleOrDestroyedEpoch.code();

        assert_eq!(affidavit_ffi_check_loop_step(1, 2, 0, 1, 1), e546);
        assert_eq!(affidavit_ffi_check_loop_step(1, 2, 1, 0, 1), e546);
        assert_eq!(affidavit_ffi_check_loop_step(1, 2, 1, 2, 1), e546);
        assert_eq!(affidavit_ffi_check_loop_step(1, 2, 2, 1, 1), e546);

        // 5 -> 1 requires exact +1 epoch increment without u64 overflow.
        assert_eq!(affidavit_ffi_check_loop_step(5, 1, 1, 1, 1), e546);
        assert_eq!(affidavit_ffi_check_loop_step(5, 1, 1, 3, 1), e546);
        assert_eq!(affidavit_ffi_check_loop_step(5, 1, 2, 1, 1), e546);
        assert_eq!(
            affidavit_ffi_check_loop_step(5, 1, u64::MAX, u64::MAX, 1),
            e546
        );
        assert_eq!(affidavit_ffi_check_loop_step(5, 1, u64::MAX, 0, 1), e546);
    }

    #[test]
    fn check_loop_step_refuses_non_admit_kappa_at_actuation_gate() {
        let e812 = RefusalCode::E812IfrRefusal.code();
        let e546 = RefusalCode::E546StaleOrDestroyedEpoch.code();

        assert_eq!(affidavit_ffi_check_loop_step(3, 4, 1, 1, 2), e812);
        assert_eq!(affidavit_ffi_check_loop_step(3, 4, 1, 1, 3), e812);
        // Epoch check precedes kappa == 1 actuation check.
        assert_eq!(affidavit_ffi_check_loop_step(3, 4, 1, 2, 2), e546);
    }
}
