# 192-Byte Wire Header Consolidation Plan (`aoq_wire::AoqPrefix`)

> **Standing:** `PARTIAL_ALIVE`, `ga_eligible = false`, `crypto_mode = "SHA-512-CHAIN-PHASE0"`.  
> **Scope:** Consolidate the three divergent `192 B` (`3 × 64 B`) header structs in `affidavit` onto canonical `aoq_wire::AoqPrefix` (`smalt/crates/aoq-wire/src/lib.rs`, `b"AOQ\0"` + `calver = 0x2612_2100` BE).

---

## 1. Current State — Four Incompatible `192 B` Layouts

All four structs share the length anchor `aoq_wire::AOQ_PREFIX_LEN == 192` (`3 × 64 B` cache lines), but they are **not** wire-compatible. No implicit `From` conversions or raw slice reinterpretation may exist between them.

| Struct & Source Path | Spec / Role | Endianness | Magic & Discriminator | Integrity / Auth |
| --- | --- | --- | --- | --- |
| **`aoq_wire::AoqPrefix`** (**canonical**)<br>`smalt/crates/aoq-wire/src/lib.rs` | `AoQ v26.12.21` | Big-Endian | `b"AOQ\0"` (`0x00..0x04`) + `calver = 0x2612_2100` (`0x04..0x08`) | `16 B` AES-256-GMAC `prefix_tag` (`176 B` AAD) + `64 B` `slab_sha512`; zero `fnv1a32` |
| **`affidavit_wire::Aoq1Header192`** (legacy)<br>`crates/affidavit-wire/src/lib.rs:138` | `PQC-CLM-RFC-0001` (Paper 1 `test_vectors.json` v3) | Big-Endian | `b"AOQ1"` (`0x00..0x04`) + `version = 0x0004` (`0x04..0x06`) | `chain_sha512` (`64 B`), `reserved[104]`; **no** `prefix_tag`, `aead_iv`, `gleif_elf`, `lease_nonce`, or `label_binding` |
| **`affidavit_core::aoq1_v4_rfc::Aoq1V4Prefix`** (legacy)<br>`affidavit-core/src/aoq1_v4_rfc.rs:465` | `AOQ1-V4-RFC-0001` | Big-Endian | `b"AOQ1"` (`0x00..0x04`) + `version = 0x0004` (`0x04..0x06`) | `prefix_tag` (`16 B`, `0..48 \|\| 64..192`) + `slab_sha512` (`64 B`) + `lease_nonce` (`32 B`) + `label_binding` (`32 B`) |
| **`affidavit_core::aoq1_v4::Aoq1Header`** (legacy)<br>`affidavit-core/src/wire_formats.rs:609` | `v26.12.8` `AoQ1 v4` + `LOUP v2` | Little-Endian | `0x414F_5131` (LE `31 51 4F 41`) + `version = 4` | `64 B` header + `64 B` `LoupControl` + `64 B` `SHA-512` digest; non-cryptographic `fnv1a32` checksum |

---

## 2. Canonical Target Layout (`aoq_wire::AoqPrefix`, `192 B` BE)

| Offset | Field | Type | Constraints |
| --- | --- | --- | --- |
| `0x00..0x04` | `magic` | `[u8; 4]` | Must equal `b"AOQ\0"` |
| `0x04..0x08` | `calver` | `u32` BE | Must equal `0x2612_2100` (BCD `26.12.21.00`) |
| `0x08..0x10` | `lease_epoch` | `u64` BE | Monotonic lease epoch |
| `0x10..0x18` | `frame_seq` | `u64` BE | Monotonic per-direction frame sequence |
| `0x18..0x1A` | `profile_id` | `u16` BE | `0x0014` (`cnsa2-nss`) or `0x0015` (`eu-nato-hybrid`) |
| `0x1A..0x1C` | `flags` | `u16` BE | Known mask `0x000F` |
| `0x1C..0x20` | `payload_len` | `u32` BE | `0..=65_536` |
| `0x20..0x24` | `gleif_elf` | `[u8; 4]` | ISO 20275 `[A-Z0-9]{4}` |
| `0x24..0x30` | `aead_iv` | `[u8; 12]` | 96-bit AES-256-GCM/GMAC IV |
| `0x30..0x40` | `prefix_tag` | `[u8; 16]` | AES-256-GMAC tag over `176 B` AAD |
| `0x40..0x80` | `slab_sha512` | `[u8; 64]` | FIPS 180-4 SHA-512 |
| `0x80..0xA0` | `lease_nonce` | `[u8; 32]` | Single-use nonce bound to `lease_epoch` |
| `0xA0..0xC0` | `label_binding` | `[u8; 32]` | Commitment to NATO `ADatP-4774` label & `GENESIS` pin |

---

## 3. Exact Field Mapping onto `aoq_wire::AoqPrefix`

### A. `affidavit_core::aoq1_v4_rfc::Aoq1V4Prefix` → `aoq_wire::AoqPrefix` (near-isomorphic)

| `Aoq1V4Prefix` Field | `AoqPrefix` Target | Conversion / Gap |
| --- | --- | --- |
| `magic` (`b"AOQ1"`), `version` (`0x0004`) | `magic` (`b"AOQ\0"`), `calver` (`0x2612_2100`) | **Wire break:** replace discriminator; re-authenticate `prefix_tag` |
| `lease_epoch: u64` | `lease_epoch: u64` (`0x08..0x10`) | Direct (offset moves) |
| `frame_seq: u64` | `frame_seq: u64` (`0x10..0x18`) | Direct (offset moves) |
| `profile_id: u16` | `profile_id: u16` (`0x18..0x1A`) | Direct (`0x0014` / `0x0015`) |
| `flags: u32` (`FLAG_KNOWN_MASK = 0x0F`) | `flags: u16` (`0x1A..0x1C`) | Narrow `u32 → u16`; fail closed if `flags & !0x000F != 0` |
| `payload_len: u32` | `payload_len: u32` (`0x1C..0x20`) | Direct (`0..=65_536`) |
| `gleif_elf: [u8; 4]` | `gleif_elf: [u8; 4]` (`0x20..0x24`) | Direct (`[A-Z0-9]{4}`) |
| `aead_iv: [u8; 12]` | `aead_iv: [u8; 12]` (`0x24..0x30`) | Direct |
| `prefix_tag: [u8; 16]` | `prefix_tag: [u8; 16]` (`0x30..0x40`) | **Recompute** over canonical `176 B` AAD (`0x00..0x30 \|\| 0x40..0xC0`) |
| `slab_sha512: [u8; 64]` | `slab_sha512: [u8; 64]` (`0x40..0x80`) | Direct |
| `lease_nonce: [u8; 32]` | `lease_nonce: [u8; 32]` (`0x80..0xA0`) | Direct |
| `label_binding: [u8; 32]` | `label_binding: [u8; 32]` (`0xA0..0xC0`) | Direct |

### B. `affidavit_wire::Aoq1Header192` → `aoq_wire::AoqPrefix` (lossy without caller context)

| `Aoq1Header192` Field | `AoqPrefix` Target | Conversion / Missing Data |
| --- | --- | --- |
| `magic` (`b"AOQ1"`), `version` (`0x0004`) | `magic` (`b"AOQ\0"`), `calver` (`0x2612_2100`) | Wire break |
| `mode: u8` (`0x01`/`0x02`), `slot: u8` (`0..=31`) | *(no direct field)* | **Gap:** `mode` lives outside `AoqPrefix` (verifier dispatch); `slot` encodes into low 5 bits of `Iv96` (`aead_iv`) |
| `flags: u32` (`FLAG_ARROW_SLAB = 1 << 0`) | `flags: u16` | Narrow `u32 → u16`; fail closed if `flags & !0x000F != 0` |
| `payload_len: u32` (`1..=65_536`) | `payload_len: u32` | Direct (note: `AoqPrefix` allows `0..=65_536`; keep `payload_len == 0` guard if required by framing) |
| `epoch: u64` | `lease_epoch: u64` | Direct |
| `chain_sha512: [u8; 64]` | `slab_sha512: [u8; 64]` | Semantic check required: confirm chain digest vs. payload `slab_sha512` before binding |
| `reserved: [u8; 104]` | `frame_seq`, `profile_id`, `gleif_elf`, `aead_iv`, `prefix_tag`, `lease_nonce`, `label_binding` | **Missing:** must be supplied by authenticated envelope construction; never zero-fill `prefix_tag` or `gleif_elf` |

### C. `affidavit_core::aoq1_v4::Aoq1Header` + `LoupControl` → `aoq_wire::AoqPrefix` (legacy retirement)

| `Aoq1Header` / `LoupControl` Field | `AoqPrefix` Target | Conversion / Missing Data |
| --- | --- | --- |
| `header.mode: u16` | *(no direct field)* | Verifier dispatch / `profile_id` context (explicit mapping required) |
| `header.epoch: u32` | `lease_epoch: u64` | Zero-extend `u32 → u64` |
| `header.key_id: u64` | *(no direct field)* | Key-schedule lookup for GMAC/AEAD keys |
| `header.frame_ordinal: u32`, `header.seq: u64` | `frame_seq: u64` | **Collapse decision:** reconcile `frame_ordinal` vs `seq` without truncation |
| `header.gmac_iv: [u8; 12]` | `aead_iv: [u8; 12]` | Direct |
| `control.flags: u32` | `flags: u16` | Narrow `u32 → u16`; fail closed if unknown bits set |
| `control.opcode`, `lease_id`, `timestamp_ms` | *(no direct field)* | Move into payload/control frame; not part of `AoqPrefix` |
| `fnv1a32` checksum | **Removed** | Replace with AES-256-GMAC `prefix_tag` (`0x30..0x40`) |
| `SHA-512` digest (`0x80..0xC0`) | `slab_sha512: [u8; 64]` (`0x40..0x80`) | Direct (offset moves) |
| *(absent)* | `profile_id`, `gleif_elf`, `lease_nonce`, `label_binding`, `prefix_tag` | **Missing:** cannot synthesize deterministically from LE wire bytes |

---

## 4. Phased Migration Steps

1. **Shared length anchor (done):** `AOQ1_V4_HEADER_BYTES` and `AOQ1_V4_PREFIX_LEN` both bind to `aoq_wire::AOQ_PREFIX_LEN` (`192 B`).
2. **Isolate legacy codecs (current):** Keep `Aoq1Header192`, `Aoq1V4Prefix`, and `Aoq1Header` explicitly deprecated with zero implicit `From` impls and zero raw slice casts.
3. **Migrate `aoq1_v4_rfc` first:** Lowest risk — fields are near-isomorphic to `aoq_wire::AoqPrefix`; update field order, narrow `flags: u32 → u16`, switch magic/calver to `b"AOQ\0"` + `0x2612_2100`, recompute `prefix_tag` over `176 B` AAD, and pair with Red Witnesses rejecting `b"AOQ1"`, `0x0004`, unknown flag bits, and truncated/bad-ELF inputs.
4. **Update Paper 1 vectors (`Aoq1Header192`):** Only after vector suite v4 is co-versioned with `aoq_wire::AoqPrefix`, migrate callers to pass explicit `profile_id`, `gleif_elf`, `frame_seq`, `Iv96`, `lease_nonce`, and `label_binding` and retire `Aoq1Header192`.
5. **Retire `aoq1_v4` (`LOUP v2` LE / `fnv1a32`):** Move `opcode`/`lease_id`/`timestamp_ms` out of the prefix into the framed payload, remove `fnv1a32` wire checksum from the canonical path, and gate deletion behind `0xE864` Chesterton's Fence once all `LOUP v2` callers cut over.

---

## 5. Required Verification Gates (`build_ceiling = 1`)

- **`cargo +nightly`:** Verify nightly-gated builds and `llvm-tools` disassembly generation (required where `bin/check_ring0_ct_disasm.sh` locates `llvm-objdump` under the nightly sysroot).
- **`DISASM_RC=0`:** Constant-time disassembly gate (`bin/check_ring0_ct_disasm.sh` / `bin/check_shamir_ct_disasm.sh`) must exit **`0` (`PASS`)** on the native non-LTO release artifact — no fake `PASS`, and exit codes `1` (`FAIL`), `2` (`ERROR`), `3` (`NOT_BUILT`), or `4` (`PARTIAL`) block landing.
- **Red Witnesses (hermetic `env -i`):** Every migrated decoder must have paired negative tests exiting non-zero on `b"AOQ1"` magic, `calver != 0x2612_2100`, invalid `profile_id` (not `0x0014`/`0x0015`), unknown `flags`, non-`[A-Z0-9]{4}` `gleif_elf`, and `payload_len > 65_536`.
- **Single-builder discipline:** Run all `cargo`, `anti-cheat scan`, and disassembly checks foregrounded one at a time under `build_ceiling = 1`.

---

## Tick-3 Verified Audit Findings

- `crates/affidavit-wire/` has `11` tests (`0` reference `Aoq1Header192`).
- Sole live Rust consumer of `Aoq1Header192`: `courts/affidavit-courts/tests/lifecycle_and_parity_courts.rs` (`build_archive`/`verify_frame` + 3 test functions).
- `aoq1_v4_rfc.rs` lives at repo root `affidavit-core/src/aoq1_v4_rfc.rs` (2,049 lines, `3` tests, `AOQ1_V4_PREFIX_LEN = aoq_wire::AOQ_PREFIX_LEN`).
