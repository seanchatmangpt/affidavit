# `affidavit-ring0` Constant-Time Disassembly Gate Pass (`5eb47e6`)

- **Repository / Commit:** `~/affidavit @ 5eb47e6`
- **Gate Script:** [`bin/check_ring0_ct_disasm.sh`](../bin/check_ring0_ct_disasm.sh)
- **Target Crate / Audit Binary:** [`crates/affidavit-ring0/Cargo.toml`](../crates/affidavit-ring0/Cargo.toml) (`affidavit-ring0`, `--features ct-audit --bin ring0_ct_audit`)
- **Result:** `PASS` (exit code `0`)
- **Red Witness:** `RW-09` **KILLED**
- **Standing:** `PARTIAL_ALIVE`, `ga_eligible=false`, `SHA-512-CHAIN-PHASE0`

---

## 1. Summary of Gate Run (`bin/check_ring0_ct_disasm.sh`)

`bin/check_ring0_ct_disasm.sh` builds a linked, unstripped, non-LTO release audit binary (`target/ct-audit/<TARGET>/release/ring0_ct_audit` with `CARGO_PROFILE_RELEASE_LTO=false`, `CARGO_PROFILE_RELEASE_STRIP=none`, `--features ct-audit`), disassembles it via `llvm-objdump -d --demangle`, and enforces source hygiene plus machine-code constant-time checks against [`crates/affidavit-ring0/src/lib.rs`](../crates/affidavit-ring0/src/lib.rs).

| Check / Metric | Observed Value | Gate Threshold / Meaning |
| --- | --- | --- |
| **Gate Exit Status** | **`0` (`PASS`)** | Zero `0xE605` / `0xEB0B` hard errors and zero `OPEN_FINDINGS` warnings |
| **Standalone `affidavit_ring0` Symbols** | **`24`** | Emitted in linked `ring0_ct_audit` artifact (`standalone_ring0_symbols=24`) |
| **Declared Inline / Generic Items Present** | **`17 / 17`** | All 17 `declared_inline_or_generic` items emitted as standalone symbols (resolves prior `.rlib` exit `4` `PARTIAL`) |
| **`ct_eq_slice`** | **`cond_br=2`, `simd=0`** | Within `max_loop_br=2` (empty-slice entry guard + counted loop back-edge); zero SIMD |
| **`ct_zero_pad_check`** | **`cond_br=2`, `simd=0`** | Within `max_loop_br=2` (empty-slice entry guard + counted loop back-edge); zero SIMD |
| **`ct_page_mux_4096`** | **`cond_br=1`, `simd=0`** | Within `max_loop_br=1`; zero SIMD |
| **`Digest64::drop` Zeroization** | **`zero_store_hits=64`** | Volatile zero stores survive optimization (`0xEB0B` satisfied) |
| **Red Witness `RW-09`** | **KILLED** | Gate fails closed on CT/disassembly violations and passes cleanly on `5eb47e6` |

---

## 2. Verified Symbol & Hygiene Scope

### 2.1 Crate Source Hygiene (`crates/affidavit-ring0/src/lib.rs`)

`bin/check_ring0_ct_disasm.sh` verifies that `crates/affidavit-ring0/src/lib.rs` preserves:
- `#![no_std]`
- `#![forbid(unsafe_code)]`
- Zero `unsafe` blocks/items, zero `core::arch` / `std::arch` SIMD intrinsic imports, and zero `f32` / `f64` floating-point types.

### 2.2 Audited Standalone `ct_wire` & Hash/Drop Symbols

- `affidavit_ring0::ct_wire::ct_page_mux_4096`: `cond_br=1`, `simd=0` (budget `max_loop_br=1`).
- `affidavit_ring0::ct_wire::ct_eq_slice`: `cond_br=2`, `simd=0` (budget `max_loop_br=2`).
- `affidavit_ring0::ct_wire::ct_zero_pad_check`: `cond_br=2`, `simd=0` (budget `max_loop_br=2`).
  - Under `--features ct-audit`, `Mask64::ct_eq` is `#[inline(never)]`, so `bl` calls from `ct_eq_slice` and `ct_zero_pad_check` strictly targeting `<affidavit_ring0::mask::Mask64>::ct_eq>` are whitelisted as audit calls; any other call, `div`, or `adrp`/`adr` causes a `0xE605` failure.
- `affidavit_ring0::hash::Digest64` `Drop`: `zero_store_hits=64` (volatile zero stores verified present in disassembly).

### 2.3 `17 / 17` Inline & Generic Symbols Present in `ring0_ct_audit`

Under [`crates/affidavit-ring0/src/bin/ring0_ct_audit.rs`](../crates/affidavit-ring0/src/bin/ring0_ct_audit.rs) with `--features ct-audit`, all `17` items tracked in `declared_inline_or_generic` are materialized and audited as standalone symbols (`unaudited_inline_or_generic_count=0`):

1. `affidavit_ring0::bounded::BoundedLoop`
2. `affidavit_ring0::clview::ClView`
3. `affidavit_ring0::ct_wire::ct_wasm32_addr_gate`
4. `affidavit_ring0::mask::Mask64::canonicalize`
5. `affidavit_ring0::mask::Mask64::ct_eq`
6. `affidavit_ring0::mask::Mask64::ct_lt`
7. `affidavit_ring0::mask::Mask64::ct_le`
8. `affidavit_ring0::mask::Mask64::select_u64`
9. `affidavit_ring0::mask::Mask64::select_u32`
10. `affidavit_ring0::mask::Mask64::select_u8`
11. `affidavit_ring0::mask::Mask32::canonicalize`
12. `affidavit_ring0::mask::Mask32::select_u32`
13. `affidavit_ring0::refusal::ct_refusal_select`
14. `affidavit_ring0::refusal::ct_gmac_slot_admissible`
15. `affidavit_ring0::refusal::ct_gmac_slot_refusal`
16. `affidavit_ring0::zeroize_ops::ct_zeroize_bytes`
17. `affidavit_ring0::zeroize_ops::ct_zeroize_page_4096`

---

## 3. Re-Verification Command

```bash
cd /Users/sac/affidavit
./bin/check_ring0_ct_disasm.sh
```

Expected terminal output ends with:

```text
PASS: all declared affidavit-ring0 symbols present and clean.
STANDING: PASS (PARTIAL_ALIVE, ga_eligible=false, SHA-512-CHAIN-PHASE0)
```
