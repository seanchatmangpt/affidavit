# Reference: Arrow Blackboard `AOSL` Header & `affidavit-ffi-wasm` ABI (`affidavit v26.12.18`)

**Standing:** `PARTIAL_ALIVE` (`ga_eligible = false`, `0.20.6.7`)  
**Operand:** `0.20.6.18` (`blackboard_alignment_bytes = 64`)  
**Authoritative Crates:** [`crates/affidavit-ffi-wasm/src/lib.rs`](../crates/affidavit-ffi-wasm/src/lib.rs), [`crates/affidavit-wire/src/lib.rs`](../crates/affidavit-wire/src/lib.rs), [`crates/affidavit-ring0/src/lib.rs`](../crates/affidavit-ring0/src/lib.rs)

---

## 1. Honest Scope & Standing Boundary

- **`affidavit-ffi-wasm` is an alignment and boundary-constant stub, NOT linked cryptography.** Its [`Cargo.toml`](../crates/affidavit-ffi-wasm/Cargo.toml) (`crate-type = ["cdylib", "rlib"]`) depends only on `affidavit-ring0` and `affidavit-wire`. It does **not** link `affidavit-core` or `affidavit-gatekeeper-wasm` and exposes zero signing, verification, KEM, or AEAD primitives.
- **Zero heap allocations, zero external runtime dependencies, zero `unsafe` in Rust** (`#![deny(unsafe_code)]`, with `#[allow(unsafe_code)]` strictly scoped to the three `#[no_mangle] pub extern "C"` symbol exports).
- **`wasm-strip` / `wasm-opt -Oz` are binary-density tools ONLY.** Stripping custom/debug sections reduces `.wasm` size; it never provides IP secrecy or hides embedded key/seed literals (`refuse_secret_in_wasm` scans post-strip `.wasm` bytes and refuses marker hits with `0xE549`).
- **Provisional refusal registry:** `0xEB10` (`60176`, `RefusalCode::EB10BlackboardAlignment`) is provisional (`0xEB01..=0xEB10`) pending `GENESIS.ttl` / `G_HEX` ratification. Every refusal preserves `lease_epoch + 0` (fail-closed, zero state advance).

---

## 2. Canonical 64-Byte `AOSL` Header Wire Layout (Little-Endian)

`ArrowSlabHeader` is `#[repr(C, align(64))]` with compile-time assertions `size_of::<ArrowSlabHeader>() == 64` and `align_of::<ArrowSlabHeader>() == 64`. All multi-byte integer fields on the wire are **little-endian**.

| Byte Range | Size (B) | Field | Wire Type | Normative Constraint | On Violation |
| --- | --- | --- | --- | --- | --- |
| `0..4` | `4` | `magic` | `[u8; 4]` | Must equal `b"AOSL"` (`[0x41, 0x4F, 0x53, 0x4C]`) | `0xEB10` |
| `4..8` | `4` | `flags` | `u32` LE | Must equal `1` (`FLAG_ARROW_SLAB = 1 << 0`; all other bits `0`) | `0xEB10` |
| `8..16` | `8` | `offset_bytes` | `u64` LE | Must satisfy `offset_bytes % 64 == 0` (and fit `usize` on host/target) | `0xEB10` |
| `16..24` | `8` | `payload_len` | `u64` LE | Must satisfy `payload_len > 0`; `offset_bytes.checked_add(payload_len)` must not overflow `u64` or `usize` | `0xEB10` |
| `24..32` | `8` | `alignment_bytes` | `u64` LE | Must equal `64` (`BLACKBOARD_ALIGNMENT_BYTES`) | `0xEB10` |
| `32..64` | `32` | `reserved` | `[u8; 32]` | Must be all `0x00` | `0xEB10` |

**Total size:** `64` bytes (`1 × 64 B` cache line).  
**Rust codecs:** `ArrowSlabHeader::to_le_bytes(&self) -> [u8; 64]`, `ArrowSlabHeader::from_le_bytes(raw: &[u8; 64]) -> Result<Self, RefusalCode>`, and `ArrowSlabHeader::validate(&self) -> Result<(), RefusalCode>`.

---

## 3. Companion Frame Sizes (64-Byte Cache-Line Multiples)

All canonical wire frames align to multiples of the `64 B` Arrow Blackboard cache line (`BLACKBOARD_ALIGNMENT_BYTES = 64`):

| Artifact / Frame | Exact Size (B) | `64 B` Lines | Wire Endianness | Constants & Notes |
| --- | --- | --- | --- | --- |
| `AOSL` slab header (`ArrowSlabHeader`) | `64` | `1` | Little-endian | Arrow C Data Interface slab header in `affidavit-ffi-wasm` |
| `AoQ1 v4` header / prefix | `192` | `3` | Big-endian (RFC / `affidavit-wire`) | `AOQ1_V4_HEADER_BYTES` / `AOQ1_V4_PREFIX_LEN`; max unpadded payload `65,536 B` (`AOQ1_V4_MAX_PAYLOAD_BYTES`). Note: `affidavit_wire::Aoq1Header192` (`PQC-CLM-RFC-0001` Paper 1 vectors) and `affidavit_core::aoq1_v4_rfc::Aoq1V4Prefix` (`AOQ1-V4-RFC-0001`) are both `192 B` BE but are distinct wire formats |
| `PccfV2` / `PccfV2Seam` | `768` | `12` | Big-endian | `PCCF_V2_BYTES` / `PCCF_V2_LEN` / `PCCF_V2_SEAM_LEN`; retired `736 B` drafts are explicitly refused |
| `AOD2` archival footer | `4,800` | `75` | Mixed (BE metadata + `ML-DSA-87` sig + GMAC tag) | `AOD2_FOOTER_BYTES` / `AOD2_FOOTER_LEN`; pairs with `4,096 B`-paged (`PAGE_BYTES`) `AOD2` slabs whose internal columnar offsets align to `64 B` |

Length mismatches on canonical wire frames (`header_len != 192`, `payload_len == 0 || payload_len > 65_536`, `pccf_len != 768`, `footer_len != 4_800`) refuse with `0xE501` (`RefusalCode::E501BadEnvelope`) in `affidavit_wire::validate_wire_frame`.

---

## 4. `0xEB10` (`60176`) Refusal Matrix

Any violation across `ArrowSlabHeader::validate`, `ArrowSlabHeader::from_le_bytes`, `validate_blackboard_slab`, or `affidavit_ffi_check_blackboard` fails closed with `RefusalCode::EB10BlackboardAlignment` (`0xEB10` / `60176`):

| Vector / Condition | Checked Field(s) | Failing Condition | Returned Code |
| --- | --- | --- | --- |
| Bad magic | `magic` (`[0..4]`) | `magic != *b"AOSL"` | `0xEB10` (`60176`) |
| Missing slab flag | `flags` (`[4..8]`) | `(flags & FLAG_ARROW_SLAB) == 0` (`flags == 0`) | `0xEB10` (`60176`) |
| Unknown flag bits | `flags` (`[4..8]`) | `(flags & !FLAG_ARROW_SLAB) != 0` (e.g., `0x81`, `2`) | `0xEB10` (`60176`) |
| Unaligned offset | `offset_bytes` (`[8..16]`) | `offset_bytes % 64 != 0` (note: `offset_bytes == 0` is congruent to `0 mod 64` and is accepted if all other fields pass) | `0xEB10` (`60176`) |
| Zero payload | `payload_len` (`[16..24]`) | `payload_len == 0` | `0xEB10` (`60176`) |
| Extent overflow | `offset_bytes`, `payload_len` | `offset_bytes.checked_add(payload_len).is_none()` in `u64` or `usize` | `0xEB10` (`60176`) |
| Target width overflow | `alignment_bytes`, `offset_bytes`, `payload_len` | `usize::try_from(...)` fails (e.g. `> u32::MAX` on `wasm32-wasip1`) | `0xEB10` (`60176`) |
| Wrong alignment | `alignment_bytes` (`[24..32]`) | `alignment_bytes != 64` (e.g. `0`, `32`, `128`) | `0xEB10` (`60176`) |
| Non-zero slack | `reserved` (`[32..64]`) | `reserved.iter().any(\|&b\| b != 0)` | `0xEB10` (`60176`) |

---

## 5. C-ABI & WASM Exports (`affidavit-ffi-wasm`)

Target triples: host C-ABI (`cdylib`) and `wasm32-wasip1`.

| Export Symbol | C Signature | Return Semantics | Notes |
| --- | --- | --- | --- |
| `affidavit_ffi_abi_version` | `uint32_t affidavit_ffi_abi_version(void)` | Always returns `2` | Stub ABI revision |
| `affidavit_ffi_blackboard_align` | `uint32_t affidavit_ffi_blackboard_align(void)` | Always returns `64` | Exposes `BLACKBOARD_ALIGNMENT_BYTES` |
| `affidavit_ffi_check_blackboard` | `uint32_t affidavit_ffi_check_blackboard(uint32_t alignment_bytes, uint32_t offset_bytes, uint32_t flags, uint32_t payload_len)` | Returns `0` (`Nominal`) if valid; else `0xEB10` (`60176`) | Wraps `validate_blackboard_slab(&BlackboardSlabDesc { ... })` using `u32` inputs widened to `usize` (`u32`-bounded) |

### Companion Rust Policy Helpers in `affidavit-ffi-wasm`

These Rust functions are exposed in the `rlib` crate (not exported as `extern "C"` symbols):

- `check_wasm_limits(artifact_bytes: usize, decoded_trap_count: usize) -> Result<(), RefusalCode>`: enforces `WASM_MIN_BYTES (8) <= artifact_bytes <= WASM_MAX_BYTES (524_288)` and `decoded_trap_count <= WASM_MAX_TRAPS (64)`, returning `0xE507` (`E507SizeOrTrapLimit`) on violation. Callers must pass the **decoded** WebAssembly `unreachable` (`0x00`) instruction count, never raw `0x00` byte counts. (The legacy `affidavit-gatekeeper-wasm` binary carries `107` decoded traps under `LEGACY_GATEKEEPER_WASM_MAX_TRAPS` and honestly fails this strict Phase 0 ceiling.)
- `refuse_secret_in_wasm(wasm_bytes: &[u8], secret_markers: &[&[u8]]) -> Result<(), RefusalCode>`: case-insensitive scan across `.wasm` bytes (including post-`wasm-strip` artifacts); returns `0xE501` if `secret_markers` is empty, any marker is empty, or `wasm_bytes.len() < 8`, and `0xE549` (`E549SecretSpill`) if any marker matches.
