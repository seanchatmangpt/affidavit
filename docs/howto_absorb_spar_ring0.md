# How-To: Absorb `spar` Ring 0 and `bcinr` CT Masks

This guide records how the safe constant-time kernels from `~/spar` and `~/bcinr` were absorbed into `crates/affidavit-ring0/` and `crates/affidavit-fips-selftest/` under strict `#![no_std]` and `#![forbid(unsafe_code)]`.

## Absorbed Mapping

| Source | Target | Notes |
| --- | --- | --- |
| `~/spar/crates/spar-primitives/src/mask/` | `crates/affidavit-ring0/src/mask.rs` | `Mask64`, `Mask32`, `ct_eq`, `ct_lt`, `ct_le` using `core::hint::black_box` |
| `~/spar/crates/spar-primitives/src/ct_wire/` | `crates/affidavit-ring0/src/ct_wire.rs` | `ct_eq_slice`, `ct_page_mux_4096`, `ct_wasm32_addr_gate`, `ct_zero_pad_check` |
| `~/spar/crates/spar-primitives/src/refusal/` | `crates/affidavit-ring0/src/refusal.rs` | Closed `RefusalCode` (`0xE501`–`0xEB10`), `ct_refusal_select`, `ct_gmac_slot_admissible` |
| `~/bcinr/crates/bcinr-logic/src/ct/{mask64,bounded,clview,zeroize}.rs` | `crates/affidavit-ring0/src/{mask,bounded,clview,zeroize_ops}.rs` | Zero `unsafe_leaf` / raw `asm!`; `zeroize::Zeroize` replaces raw volatile pointer loops |
| `~/spar/crates/spar-profile/src/fips/{cast,pct,entropy}.rs` | `crates/affidavit-fips-selftest/src/lib.rs` | `IG 10.2.A` CAST, `IG 10.3.A` PCT, `SP 800-90B` RCT/APT |
| `~/spar/courts/` | `courts/affidavit-courts/` | External verification layer; never linked into production WASM |

## Verification

```sh
cargo test -p affidavit-ring0 -p affidavit-fips-selftest
```
