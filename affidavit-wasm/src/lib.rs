//! # affidavit-wasm
//!
//! affidavit's provenance layer as a WebAssembly module. A host (Elixir/Wasmex,
//! Node, Python, a browser, an edge runtime) can verify and assemble
//! receipt chains without shelling out to `affi` — and gets **the same verdict
//! `affi verify` gives**, because the chain construction, canonical JSON and
//! seven-stage pipeline are a byte-for-byte port, held to real `affi` output by
//! a golden fixture (`tests/fixtures/`).
//!
//! All behaviour lives in the safe, natively testable [`abi`] module. The only
//! `unsafe` in this crate is the generated `ffi` module: the pointer handling needed to
//! exchange buffers with the host through linear memory. Its `af_*` exports are
//! `wasm32` only. [`abi_meta`] is rendered by `ggen sync` from
//! `ontology/affi-wasm.ttl`; never edit it by hand. Digests are SHA-512 (64 B).
//!
//! Protocol (integers are wasm `i32`/`i64`):
//! 1. `af_alloc(len) -> ptr` — host reserves `len` bytes and writes a UTF-8 JSON
//!    request there.
//! 2. `af_call(ptr, len) -> packed` — runs the request and consumes (frees) the
//!    request buffer. `packed = (out_ptr << 32) | out_len`.
//! 3. host reads `out_len` bytes at `out_ptr`, then `af_free(out_ptr, out_len)`.
//!
//! A request over the byte or JSON-depth limit gets a typed `too_large` / `too_deep`
//! error, never a trap. A response is always JSON: `{"ok":true,...}` or `{"ok":false,"error":{...}}`.
//! `af_abi_version() -> u32` reports the ABI revision (currently `1`).
//!
//! Doctrine, preserved: **certify, don't decide.** Nothing in this module
//! judges whether recorded work was honest.

#![deny(unsafe_code)]
#![warn(missing_docs)]
#![allow(
    deprecated,
    clippy::chunks_exact_to_as_chunks,
    clippy::manual_is_multiple_of
)] // newer std APIs exceed MSRV 1.88
#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::unwrap_in_result,
        clippy::panic
    )
)]

#[rustfmt::skip] // generated; byte-identical to the ggen render
pub mod abi_meta;
pub mod core_abi;
pub use core_abi::{abi, crypto, pqc, receipt, signature};
pub(crate) use core_abi::advanced;

// Hand-written FFI shell: 64-byte-aligned `af_alloc`, JSON `af_call`, numeric `affi_op`
// dispatcher (0x0500 JSON, 0x0503 ML-DSA-87 + LMS verify, 0x0505 `.aod` v2 SHA-512
// commitment seal: unkeyed, integrity only, not a signature) and the CTRT v2 token producer
// `affi_admit_and_seal` (a producer, not an admission court; the host supplies a nonzero GMAC
// `iv_base` per instance). Exports are wasm32-only; the `*_raw` / `*_core` helpers and their
// tests also build natively.
pub mod ffi;
