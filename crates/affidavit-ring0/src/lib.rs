//! `affidavit-ring0` — Private Ring 0 constant-time substrate.
//!
//! Strict `#![no_std]`, `#![forbid(unsafe_code)]`, zero heap allocation,
//! zero floating-point arithmetic, zero SIMD intrinsics.
//!
//! Absorbs the safe constant-time mask, wire, cache-line view, bounded-loop,
//! refusal-selection, and zeroization contracts from `spar-primitives` and
//! `bcinr-logic::ct`. Compiler barriers use `core::hint::black_box` and wiping
//! uses `zeroize::Zeroize` so zero `unsafe` enters this crate.

#![no_std]
#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod bounded;
pub mod clview;
pub mod ct_wire;
pub mod hash;
pub mod mask;
pub mod refusal;
pub mod zeroize_ops;

pub use bounded::BoundedLoop;
pub use clview::{be_cl_view, le_cl_view, ClView};
pub use ct_wire::{
    ct_eq_slice, ct_page_mux_4096, ct_wasm32_addr_gate, ct_zero_pad_check, PAGE_BYTES,
};
pub use hash::{hmac_sha512, sha512_digest, Digest64};
pub use mask::{
    ct_and, ct_eq_u64, ct_is_zero_u64, ct_nonzero_mask64, ct_not, ct_or, ct_select_u64, Mask32,
    Mask64,
};
pub use refusal::{
    ct_gmac_slot_admissible, ct_gmac_slot_refusal, ct_refusal_select, RefusalCode,
    CT_REFUSAL_NONE, CT_REFUSAL_SLOT_ADMISSIBLE,
};
pub use zeroize_ops::{ct_zeroize_bytes, ct_zeroize_page_4096, ZeroizedWitness};
