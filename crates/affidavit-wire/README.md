# `affidavit-wire`

Canonical wire framing, Apache Arrow Blackboard slab alignment gate (`0xEB10`), `IV_96` rekey discipline (`0xEB03`), legacy `CTRT` guard (`0xEB08`), dual-mode verifier dispatch, 100-char `ni:///sha-512;` URI validation (`0xE882`), and the 5-stage autonomic cybernetic loop transition validator.

## Crate Guarantees

- **`#![no_std]`** — zero `std` dependency; usable in freestanding, embedded, and WASM environments.
- **`#![forbid(unsafe_code)]`** — no `unsafe` blocks anywhere in the crate.
- **`#![deny(missing_docs)]`** — every public item carries doc comments.

## Shared `192 B` Constant

`AOQ1_V4_HEADER_BYTES` is derived directly from the shared workspace dependency `aoq-wire` (`../../../smalt/crates/aoq-wire`):

```rust
pub const AOQ1_V4_HEADER_BYTES: usize = aoq_wire::AOQ_PREFIX_LEN; // 192 B (3 × 64 B)
```

Companion framing constants:

| Constant | Value | Notes |
| --- | --- | --- |
| `AOQ1_V4_HEADER_BYTES` | `192 B` (`aoq_wire::AOQ_PREFIX_LEN`) | `AoQ1 v4` header (`3 × 64 B`) |
| `AOQ1_V4_MAX_PAYLOAD_BYTES` | `65_536 B` | Maximum unpadded payload (`64 KiB`) |
| `PCCF_V2_BYTES` | `768 B` | `PccfV2` envelope (`12 × 64 B`) |
| `AOD2_FOOTER_BYTES` | `4_800 B` | `AOD2` archival footer (`75 × 64 B`) |
| `BLACKBOARD_ALIGNMENT_BYTES` | `64 B` | Required Arrow Blackboard cache-line alignment |
| `NI_SHA512_URI_LEN` | `100` | Unpadded Base64url `ni:///sha-512;<86 chars>` URI |

## 3-Struct Consolidation Roadmap

Three distinct `192 B` `AoQ1 v4` header structs currently coexist and are **not** wire-compatible with one another:

1. `affidavit_wire::Aoq1Header192` — Big-Endian, `PQC-CLM-RFC-0001` (Paper 1 `test_vectors.json` v3: `mode` / `slot` / `flags` / `payload_len` / `epoch` / `chain_sha512` / `reserved[104]`).
2. `affidavit_core::aoq1_v4::Aoq1Header` — Little-Endian, `LOUP v2`.
3. `affidavit_core::aoq1_v4_rfc::Aoq1V4Prefix` — Big-Endian, `AOQ1-V4-RFC-0001`.

### Planned Consolidation Steps

1. **Shared length anchor (done):** Bind `AOQ1_V4_HEADER_BYTES` to `aoq_wire::AOQ_PREFIX_LEN` (`192 B`) so all framing checks share one source of truth.
2. **Explicit codec boundaries:** Keep `Aoq1Header192`, `Aoq1Header`, and `Aoq1V4Prefix` clearly separated with no implicit `From` conversions until wire-level specs converge.
3. **Single canonical `192 B` representation:** Retire divergent layouts once Paper 1 vectors, `LOUP v2` callers, and `AOQ1-V4-RFC-0001` consumers migrate to a single Big-Endian prefix verified by shared Red Witnesses.

## Compatibility Note: Legacy `192 B` Headers vs. `aoq_wire::AoqPrefix`

Although all four prefixes occupy `192 B` (`3 × 64 B`), the three legacy structs are **not** wire-compatible with one another or with canonical `aoq_wire::AoqPrefix`:

| Struct | Spec / Role | Endianness | Magic & Discriminator | Integrity / Auth |
| --- | --- | --- | --- | --- |
| `aoq_wire::AoqPrefix` (**canonical**) | `AoQ v26.12.21` (`smalt/crates/aoq-wire`) | Big-Endian | `b"AOQ\0"` + `calver = 0x2612_2100` (BCD `26.12.21.00`) | `16 B` AES-256-GMAC `prefix_tag` (`176 B` AAD) + `slab_sha512`; zero `fnv1a32` |
| `affidavit_wire::Aoq1Header192` (legacy) | `PQC-CLM-RFC-0001` (Paper 1 v3 vectors) | Big-Endian | `b"AOQ1"` + `version = 0x0004` | `chain_sha512` (`mode`/`slot`/`flags`/`payload_len`/`epoch`/`reserved[104]`) |
| `affidavit_core::aoq1_v4_rfc::Aoq1V4Prefix` (legacy) | `AOQ1-V4-RFC-0001` | Big-Endian | `b"AOQ1"` + `version = 0x0004` | `prefix_tag` + `slab_sha512` + `lease_nonce` + `label_binding` |
| `affidavit_core::aoq1_v4::Aoq1Header` (legacy) | `v26.12.8` `AoQ1 v4` + `LOUP v2` | Little-Endian | `0x414F_5131` (LE `31 51 4F 41`) + `version = 4` | Non-cryptographic `fnv1a32` wire checksum + `64 B` `LOUP v2` control + `64 B` `SHA-512` |

Do not reinterpret raw `192 B` slices across these types or add implicit `From` conversions; new cross-repo wire boundaries must use `aoq_wire::AoqPrefix` (`b"AOQ\0"` + `0x2612_2100`).

See [HEADER192_CONSOLIDATION_PLAN.md](../../docs/HEADER192_CONSOLIDATION_PLAN.md) for the full legacy header consolidation plan.
