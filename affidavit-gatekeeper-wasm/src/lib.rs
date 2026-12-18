//! Gatekeeper WASM (ABI 2): PQC^2 foundry verify (retired P-256 presence stub returns `-0xE820`).
//!
//! Surface: `verify_foundry_pqc2` (LMS SP 800-208 + ML-DSA-87 over one SHA-512
//! mu) and `verify_presence_es256` (retired; unconditionally refuses non-null calls
//! with `ALGORITHM_DOWNGRADE` `-0xE820`). All inputs arrive as pointer/length pairs;
//! the LMS path is stack-only. No signing, no JSON, no provenance assembly.
//!
//! Return codes: `0` success; negative values are `-(refusal code)` from
//! `affidavit_core::refuse::Refusal`, or the local `NULL_PTR` / presence codes.

// no_std only on the deployable wasm cdylib. Host rlib / unit tests keep std.
#![cfg_attr(all(target_arch = "wasm32", not(test)), no_std)]
// Raw-pointer FFI exports and the bump allocator are the only unsafe items; the
// workspace denies unsafe_code, so each of them carries an item-scoped
// `#[allow(unsafe_code)]` below. Any other unsafe code in this crate is refused.

use affidavit_core::lms_sp800_208::verify_foundry_pqc2 as core_verify_foundry_pqc2;
use affidavit_core::profile::ProfileRefusal;

#[cfg(all(target_arch = "wasm32", not(test), target_feature = "atomics"))]
compile_error!("affidavit-gatekeeper-wasm Bump allocator is single-threaded only; atomics target_feature is forbidden");

#[cfg(all(target_arch = "wasm32", not(test)))]
#[allow(unsafe_code)]
mod rt {
    //! Minimal single-threaded bump allocator (reclaims when `live` returns to 0).
    //! Fails closed (null -> abort) on exhaustion or overflow.
    use core::alloc::{GlobalAlloc, Layout};
    use core::cell::UnsafeCell;
    use core::sync::atomic::{AtomicUsize, Ordering};

    const ARENA: usize = 1 << 20;

    #[repr(align(16))]
    struct Arena(UnsafeCell<[u8; ARENA]>);
    // SAFETY: compile_error above rejects `target_feature = "atomics"`; single-threaded wasm32 only.
    unsafe impl Sync for Arena {}

    struct Bump {
        arena: Arena,
        off: AtomicUsize,
        live: AtomicUsize,
    }

    // SAFETY: allocations are carved from disjoint ranges of the static arena.
    unsafe impl GlobalAlloc for Bump {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            let size = layout.size();
            if size == 0 {
                return core::ptr::null_mut();
            }
            let align = layout.align().max(1);
            let cur = self.off.load(Ordering::Relaxed);
            let base = self.arena.0.get() as usize;
            let Some(arena_end) = base.checked_add(ARENA) else {
                return core::ptr::null_mut();
            };
            let Some(cur_addr) = base.checked_add(cur) else {
                return core::ptr::null_mut();
            };
            let Some(aligned) = cur_addr.checked_add(align - 1) else {
                return core::ptr::null_mut();
            };
            let start = aligned & !(align - 1);
            let Some(end) = start.checked_add(size) else {
                return core::ptr::null_mut();
            };
            if end > arena_end {
                return core::ptr::null_mut();
            }
            let Some(next_off) = end.checked_sub(base) else {
                return core::ptr::null_mut();
            };
            let live = self.live.load(Ordering::Relaxed);
            let Some(next_live) = live.checked_add(1) else {
                return core::ptr::null_mut();
            };
            self.off.store(next_off, Ordering::Relaxed);
            self.live.store(next_live, Ordering::Relaxed);
            start as *mut u8
        }
        unsafe fn dealloc(&self, _ptr: *mut u8, layout: Layout) {
            if layout.size() == 0 {
                return;
            }
            let live = self.live.load(Ordering::Relaxed);
            if live == 0 {
                return;
            }
            let next = live - 1;
            self.live.store(next, Ordering::Relaxed);
            if next == 0 {
                self.off.store(0, Ordering::Relaxed);
            }
        }
    }

    #[global_allocator]
    static ALLOC: Bump = Bump {
        arena: Arena(UnsafeCell::new([0; ARENA])),
        off: AtomicUsize::new(0),
        live: AtomicUsize::new(0),
    };

    #[panic_handler]
    fn panic(_info: &core::panic::PanicInfo<'_>) -> ! {
        // Fail closed: trap (the host call errors) instead of hanging forever.
        #[allow(unused_unsafe)]
        // SAFETY: `unreachable` only traps; it has no preconditions.
        unsafe {
            core::arch::wasm32::unreachable()
        }
    }
}

/// Verification succeeded.
pub const VERIFY_OK: i32 = 0;
/// Public key is not a valid SEC1 P-256 point.
pub const MALFORMED_PUBLIC_KEY: i32 = -1;
/// Signature is not a well-formed 64-byte r||s.
pub const MALFORMED_SIGNATURE: i32 = -2;
/// Signature does not verify.
pub const VERIFICATION_FAILED: i32 = -3;
/// Null pointer passed for a required buffer.
pub const NULL_PTR: i32 = -4;
/// Signature has high-s (malleable form) and is refused.
pub const HIGH_S_REFUSED: i32 = -5;

/// Algorithm downgrade refusal code (`-0xE820`): ECDSA-P256 / ES256 retired.
pub const ALGORITHM_DOWNGRADE: i32 = -(ProfileRefusal::Downgrade.code() as i32);

/// Strict P-256 ECDSA presence check retired (0xE820 ALGORITHM_DOWNGRADE).
pub fn verify_presence_strict(
    _sec1_public_key: &[u8],
    _prehash: &[u8; 32],
    _signature: &[u8; 64],
) -> Result<(), i32> {
    Err(ALGORITHM_DOWNGRADE)
}

/// Foundry PQC^2 verify over native slices; `Err` is `-(refusal code)`.
pub fn verify_foundry_slices(
    lms_pk: &[u8],
    mldsa_pk: &[u8],
    payload: &[u8],
    lms_sig: &[u8],
    mldsa_sig: &[u8],
) -> Result<(), i32> {
    core_verify_foundry_pqc2(lms_pk, mldsa_pk, payload, lms_sig, mldsa_sig)
        .map_err(|r| -i32::from(r.code()))
}

/// Build a slice from a pointer/length pair; null with len 0 is empty.
///
/// # Safety
/// `p` must be valid for `len` readable bytes when `len > 0`.
#[allow(unsafe_code)]
unsafe fn raw<'a>(p: *const u8, len: usize) -> Option<&'a [u8]> {
    if len == 0 {
        return Some(&[]);
    }
    if p.is_null() || len > isize::MAX as usize {
        return None;
    }
    Some(core::slice::from_raw_parts(p, len))
}

/// Export: PQC^2 foundry verify (LMS SP 800-208 + ML-DSA-87).
///
/// # Safety
/// Every pointer must be valid for its stated length (null allowed only
/// when the length is zero). Returns 0 or a negative code.
#[no_mangle]
#[allow(unsafe_code, clippy::too_many_arguments)]
pub unsafe extern "C" fn verify_foundry_pqc2(
    lms_pk: *const u8,
    lms_pk_len: usize,
    mldsa_pk: *const u8,
    mldsa_pk_len: usize,
    payload: *const u8,
    payload_len: usize,
    lms_sig: *const u8,
    lms_sig_len: usize,
    mldsa_sig: *const u8,
    mldsa_sig_len: usize,
) -> i32 {
    let (Some(a), Some(b), Some(c), Some(d), Some(e)) = (
        raw(lms_pk, lms_pk_len),
        raw(mldsa_pk, mldsa_pk_len),
        raw(payload, payload_len),
        raw(lms_sig, lms_sig_len),
        raw(mldsa_sig, mldsa_sig_len),
    ) else {
        return NULL_PTR;
    };
    match verify_foundry_slices(a, b, c, d, e) {
        Ok(()) => VERIFY_OK,
        Err(code) => code,
    }
}

/// Export: retired P-256 presence verify (always refuses with `0xE820` downgrade).
///
/// # Safety
/// Pointer arguments are never dereferenced. Non-null arguments return
/// `ALGORITHM_DOWNGRADE` (`-0xE820`); null `public_key`, `prehash`, `signature`,
/// or zero-length `public_key` returns `NULL_PTR`.
#[no_mangle]
#[allow(unsafe_code)]
pub unsafe extern "C" fn verify_presence_es256(
    public_key: *const u8,
    public_key_len: usize,
    prehash: *const u8,
    signature: *const u8,
) -> i32 {
    if public_key.is_null() || prehash.is_null() || signature.is_null() || public_key_len == 0 {
        return NULL_PTR;
    }
    ALGORITHM_DOWNGRADE
}

/// ABI revision for host capability negotiation.
#[no_mangle]
#[allow(unsafe_code)]
pub extern "C" fn gatekeeper_abi_version() -> u32 {
    2
}

#[cfg(test)]
#[allow(unsafe_code)]
mod tests {
    use super::*;

    #[test]
    fn presence_es256_is_retired_0xe820() {
        let pk = [0x04u8; 65];
        let h = [0x5Au8; 32];
        let sig = [0x11u8; 64];
        assert_eq!(verify_presence_strict(&pk, &h, &sig), Err(ALGORITHM_DOWNGRADE));
        unsafe {
            assert_eq!(
                verify_presence_es256(pk.as_ptr(), pk.len(), h.as_ptr(), sig.as_ptr()),
                ALGORITHM_DOWNGRADE
            );
        }
    }

    #[test]
    fn abi_version_is_two() {
        assert_eq!(gatekeeper_abi_version(), 2);
    }

    #[test]
    fn null_foundry_is_refused() {
        unsafe {
            let rc = verify_foundry_pqc2(
                core::ptr::null(),
                1,
                core::ptr::null(),
                0,
                core::ptr::null(),
                0,
                core::ptr::null(),
                0,
                core::ptr::null(),
                0,
            );
            assert_eq!(rc, NULL_PTR);
        }
    }

    #[test]
    fn empty_foundry_inputs_refuse_typed() {
        let rc = verify_foundry_slices(&[], &[], &[], &[], &[]);
        assert!(matches!(rc, Err(c) if c < 0));
    }

    #[test]
    fn garbage_presence_key_refused_as_downgrade() {
        assert_eq!(
            verify_presence_strict(&[0u8; 33], &[0u8; 32], &[1u8; 64]),
            Err(ALGORITHM_DOWNGRADE)
        );
    }

    #[test]
    fn presence_null_is_refused() {
        unsafe {
            assert_eq!(
                verify_presence_es256(
                    core::ptr::null(),
                    33,
                    [0u8; 32].as_ptr(),
                    [0u8; 64].as_ptr()
                ),
                NULL_PTR
            );
        }
    }
}
