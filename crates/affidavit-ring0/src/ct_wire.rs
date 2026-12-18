//! Constant-time wire operations (absorbed from `spar-primitives::ct_wire`).

use crate::mask::Mask64;
use core::hint::black_box;

/// Standard 4 KiB page size for `AOD2` slabs and page muxing.
pub const PAGE_BYTES: usize = 4096;

/// Length-safe constant-time byte slice equality.
///
/// The length difference is folded into the accumulator so unequal lengths
/// always yield [`Mask64::ZERO`]. Compare time depends on `max(a.len(), b.len())`.
#[must_use]
pub fn ct_eq_slice(a: &[u8], b: &[u8]) -> Mask64 {
    let n = a.len().max(b.len());
    let la = a.len() as u64;
    let lb = b.len() as u64;
    let acc = a
        .iter()
        .copied()
        .chain(core::iter::repeat(0u8))
        .zip(b.iter().copied().chain(core::iter::repeat(0u8)))
        .take(n)
        .fold(la ^ lb, |acc, (x, y)| acc | u64::from(x ^ y));
    Mask64::ct_eq(acc, 0)
}

/// Multiplexes all 4,096 bytes of two pages into `dst` under `mask` with no early exit.
pub fn ct_page_mux_4096(
    mask: Mask64,
    src_all: &[u8; PAGE_BYTES],
    src_zero: &[u8; PAGE_BYTES],
    dst: &mut [u8; PAGE_BYTES],
) {
    let m = (black_box(mask.bits()) & u64::from(u8::MAX)) as u8;
    for ((d, &s1), &s0) in dst.iter_mut().zip(src_all.iter()).zip(src_zero.iter()) {
        *d = black_box((s1 & m) | (s0 & !m));
    }
}

/// Overflow-safe check that `ptr + len <= arena_limit` in 32-bit WASM linear memory.
#[inline(always)]
#[must_use]
pub fn ct_wasm32_addr_gate(ptr: u32, len: u32, arena_limit: u32) -> Mask64 {
    let end = u64::from(ptr).wrapping_add(u64::from(len));
    let over = u64::from(arena_limit).wrapping_sub(end) >> 63;
    Mask64::ct_eq(over, 0)
}

/// Returns [`Mask64::ALL`] iff every byte in `pad` is `0x00`; visits every byte.
#[must_use]
pub fn ct_zero_pad_check(pad: &[u8]) -> Mask64 {
    let acc = pad.iter().fold(0u64, |acc, &x| acc | u64::from(x));
    Mask64::ct_eq(acc, 0)
}
