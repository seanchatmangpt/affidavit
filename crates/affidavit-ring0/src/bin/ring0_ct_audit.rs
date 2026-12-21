//! Linked non-inlined CT disassembly audit binary for `affidavit-ring0`.
//!
//! Built with `--features ct-audit` so every Ring 0 symbol (including the 17
//! previously inlined/generic items) is emitted as a standalone symbol in a
//! linked executable with zero heap allocations.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use affidavit_ring0::{
    ct_eq_slice, ct_gmac_slot_admissible, ct_gmac_slot_refusal, ct_page_mux_4096,
    ct_refusal_select, ct_wasm32_addr_gate, ct_zero_pad_check, ct_zeroize_bytes,
    ct_zeroize_page_4096, hmac_sha512, sha512_digest, BoundedLoop, ClView, Digest64, Mask32,
    Mask64, RefusalCode, PAGE_BYTES,
};
use core::hint::black_box;

fn main() {
    let mut page_a = [0xAAu8; PAGE_BYTES];
    let page_b = [0x55u8; PAGE_BYTES];
    let mut dst = [0u8; PAGE_BYTES];
    let buf_a = [1u8, 2, 3, 4, 5, 6, 7, 8];
    let buf_b = [1u8, 2, 3, 4, 5, 6, 7, 9];
    let mut wipe_buf = [0xFFu8; 32];

    let m64 = Mask64::canonicalize(black_box(1));
    let m_eq = Mask64::ct_eq(black_box(42), black_box(42));
    let m_lt = Mask64::ct_lt(black_box(3), black_box(7));
    let m_le = Mask64::ct_le(black_box(7), black_box(7));
    let _ = black_box(m64.select_u64(black_box(10), black_box(20)));
    let _ = black_box(m64.select_u32(black_box(10), black_box(20)));
    let _ = black_box(m64.select_u8(black_box(10), black_box(20)));

    let m32 = Mask32::canonicalize(black_box(1));
    let _ = black_box(m32.select_u32(black_box(1), black_box(2)));

    let _ = black_box(m_eq.and(m_lt).or(m_le));

    let _ = black_box(ct_eq_slice(black_box(&buf_a), black_box(&buf_b)));
    ct_page_mux_4096(black_box(m64), black_box(&page_a), black_box(&page_b), black_box(&mut dst));
    let _ = black_box(ct_zero_pad_check(black_box(&buf_a)));
    let _ = black_box(ct_wasm32_addr_gate(black_box(16), black_box(32), black_box(1024)));

    let _ = black_box(ct_refusal_select(
        black_box(m64),
        black_box(RefusalCode::Nominal.code()),
        black_box(RefusalCode::E820BannedCrypto.code()),
    ));
    let _ = black_box(ct_gmac_slot_admissible(black_box(3)));
    let _ = black_box(ct_gmac_slot_refusal(black_box(32)));

    let mut acc = 0usize;
    BoundedLoop::<4>::run(|i| {
        acc = black_box(acc.wrapping_add(i));
    });
    let _ = black_box(BoundedLoop::<4>::fold(0usize, |a, i| a.wrapping_add(i)));

    let view = ClView::<8>::from_bytes(black_box(buf_a));
    let _ = black_box(view.be_u32_at(black_box(0)));

    let _ = black_box(ct_zeroize_bytes(black_box(&mut wipe_buf)));
    let _ = black_box(ct_zeroize_page_4096(black_box(&mut page_a)));

    let d: Digest64 = sha512_digest(black_box(&buf_a));
    let h: Digest64 = hmac_sha512(black_box(&buf_a), black_box(&buf_b));
    drop(black_box(d));
    drop(black_box(h));
}
