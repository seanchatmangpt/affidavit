# Arrow Blackboard (`AOSL`) Fleet Integration Matrix

**Standing Ceiling:** `PARTIAL_ALIVE` · `ga_eligible = false` · `release_face_mode = PAPER_FIRST_PRIVATE_IMPL` · `foss_steward_exemption_claimed = false`  
**Canonical Header:** `64 B` little-endian `AOSL` (`align = 64`, zero heap allocations, zero external dependencies)  
**Refusal Code:** `0xEB10` (`60176`, provisional pending `GENESIS.ttl` / `G_HEX` ratification)  
**Density & Secrecy Boundary:** `wasm-strip` is a binary density tool ONLY (never secrecy). `AOSL` framing enforces deterministic `64 B` cache-line alignment and checked bounds, not wire confidentiality.

> **Build-Graph Wiring Notice:** Standalone adapters in this wave (`adapters/arrow_blackboard.{rs,py,ts}` and standalone Elixir modules `lib/*/arrow_blackboard.ex`) await Cargo / Mix / TypeScript build-graph wiring, caller integration, and cross-repo CI execution in follow-on repo-scoped PRs. No `Cargo.toml`, `Cargo.lock`, `mix.exs`, `mix.lock`, `package.json`, or `ggen.toml` manifests were modified.

---

## 1. Canonical `AOSL` Header & Companion Frame Contract (`affidavit`)

All fleet adapters implement the same `64`-byte little-endian `AOSL` wire layout and fail closed with `0xEB10` (`60176`) on any violation:

| Byte Range | Size | Field | Wire Type | Normative Constraint | Violation |
| --- | --- | --- | --- | --- | --- |
| `0..4` | `4 B` | `magic` | `[u8; 4]` | Must equal `b"AOSL"` (`[0x41, 0x4F, 0x53, 0x4C]`) | `0xEB10` |
| `4..8` | `4 B` | `flags` | `u32` LE | Must equal `1` (`FLAG_ARROW_SLAB = 1 << 0`) | `0xEB10` |
| `8..16` | `8 B` | `offset_bytes` | `u64` LE | Must be a multiple of `64` | `0xEB10` |
| `16..24` | `8 B` | `payload_len` | `u64` LE | Must be `> 0`; `offset_bytes + payload_len` must not overflow `u64` | `0xEB10` |
| `24..32` | `8 B` | `alignment_bytes` | `u64` LE | Must equal `64` | `0xEB10` |
| `32..64` | `32 B` | `reserved` | `[u8; 32]` | Must be all `0x00` | `0xEB10` |

Companion frame sizes (all exact multiples of `64 B`):

- `AoQ1 v4` header: `192 B` (`3 x 64`)
- `PccfV2` envelope: `768 B` (`12 x 64`)
- `AOD2` footer: `4,800 B` (`75 x 64`)

Authoritative `affidavit` specification and test surfaces:

- [`docs/reference_arrow_blackboard_abi.md`](../reference_arrow_blackboard_abi.md) — ABI and wire layout reference (`PARTIAL_ALIVE`, `ga_eligible = false`)
- [`crates/affidavit-ffi-wasm/include/affidavit_blackboard.h`](../../crates/affidavit-ffi-wasm/include/affidavit_blackboard.h) — C-ABI header (`affidavit_aosl_header_t`, `AFFIDAVIT_ERR_BLACKBOARD_ALIGN = 0xEB10u`)
- [`schemas/arrow_blackboard_slab.schema.json`](../../schemas/arrow_blackboard_slab.schema.json) — Draft-2020-12 JSON Schema
- [`fixtures/arrow_blackboard_vectors.json`](../../fixtures/arrow_blackboard_vectors.json) — Canonical positive (`valid_min`, `valid_4k`) and `0xEB10` negative vectors
- [`courts/affidavit-courts/tests/arrow_blackboard_abi_court.rs`](../../courts/affidavit-courts/tests/arrow_blackboard_abi_court.rs) — Rust ABI and layout court

---

## 2. Wired Fleet Integration Matrix (10 Repositories)

Every wired repository below has a standalone adapter file on disk targeting the `AOSL` `64 B` contract. Fence classifications follow [`docs/PHASE0_RECONCILIATION_V26_12_18.md`](../PHASE0_RECONCILIATION_V26_12_18.md) and [`docs/V26_12_21_CONSUMER_CUTOVER_MAP.md`](../V26_12_21_CONSUMER_CUTOVER_MAP.md).

| # | Repository | Exact Adapter Path (Repo-Relative) | Language | Fence Classification | Companion Surfaces & Boundary Notes | Build-Graph Wiring Status |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | `planlaw` | `adapters/arrow_blackboard.rs` | Rust (`#![no_std]`, `#![forbid(unsafe_code)]`) | `Consumer` | `AOSL` `64 B` header codec/gate (`0xEB10`); thin consumer tracked for `v26.12.21` cutover off `sha512_32` / `CTRT0001` | Standalone file; awaits Cargo workspace/crate wiring PR |
| 2 | `stardf` | `adapters/arrow_blackboard.rs` | Rust (`#![no_std]`, `#![forbid(unsafe_code)]`) | `Consumer` | `AOSL` `64 B` codec + `Quad64` (`64 B`) RDF-quad slab helper (`0xEB10`); keeps `frozen-duckdb` fenced outside Ring 0 | Standalone file; awaits Cargo workspace/crate wiring PR |
| 3 | `cgap` | `adapters/arrow_blackboard.py` | Python 3 (stdlib `struct`) | `Fenced` | `FencedDuckDbBlackboardAdapter`; fences `duckdb` / `frozen-duckdb` outside `affidavit` Ring 0 (`0xEB0E` / `60174`) + `AOSL` (`0xEB10`) | Standalone Python module; awaits Python package/test runner wiring PR |
| 4 | `ash_pplan` | `lib/ash_pplan/arrow_blackboard.ex` | Elixir | `Consumer` | `AshPPlan.ArrowBlackboard` (`{:error, 0xEB10}`), paired with `test/ash_pplan/arrow_blackboard_test.exs`; zero external deps | Standalone Elixir module; awaits Mix/caller wiring and `CTRT0001` cutover PR |
| 5 | `ash_a2a` | `lib/ash_a2a/arrow_blackboard.ex` | Elixir | `Consumer` | `AshA2A.ArrowBlackboard` (`{:error, 0xEB10}`), paired with `test/ash_a2a/arrow_blackboard_test.exs`; A2A/MCP payload slab framer | Standalone Elixir module; awaits Mix/caller wiring PR |
| 6 | `smalt` | `lib/smalt/arrow_blackboard.ex` | Elixir | `Consumer` | `Smalt.ArrowBlackboard` (`{:error, 0xEB10}`), paired with `test/smalt/arrow_blackboard_test.exs` and `docs/ARROW_BLACKBOARD.md`; `0.20.3` outer-TLS-termination -> internal slab boundary | Standalone Elixir module; awaits Mix/caller wiring PR |
| 7 | `loupe` | `adapters/arrow_blackboard.ts` | TypeScript | `Fenced` | Zero-DOM (`DIV-LOUPE-04` Trusted Types / DOM fence outside Ring 0) `AOSL` codec (`0xEB10`); Node 22 / worker compatible | Standalone TS module; awaits TS/package build-graph wiring PR |
| 8 | `fmam` | `adapters/arrow_blackboard.rs` | Rust (`#![no_std]`, `#![forbid(unsafe_code)]`) | `Fenced` | `N09` fence strictly outside `affidavit` Ring 0 and production WASM (`0xEB0E`) + `AOSL` (`0xEB10`); companion `docs/ARROW_BLACKBOARD.md` | Standalone file; awaits Cargo workspace/crate wiring PR |
| 9 | `ggen` | `adapters/arrow_blackboard.rs` | Rust (`#![no_std]`, `#![forbid(unsafe_code)]`) | `Consumer` | `ggen` projection wall: `[projection_seal]` digest gate (`0xE811`) -> `AOSL` slab framing (`0xEB10`) | Standalone file; awaits Cargo workspace/crate wiring PR |
| 10 | `strata` | `adapters/arrow_blackboard.rs` | Rust (`#![no_std]`, `#![forbid(unsafe_code)]`) | `Migration` | Read-only legacy `352 B CTRT` v1 migration bridge (`0xE50E` on invalid/retired v1 write/sign paths) -> `192 B AoQ1 v4` + `64 B AOSL` (`0xEB10`) | Standalone file; awaits Cargo workspace/crate wiring PR |

---

## 3. `MISSING` Repositories (Not Present on Local Disk)

| Repository | Status | Recorded Location / Disposition |
| --- | --- | --- |
| `avec-git` | `MISSING` | Absent from local sibling workspace; no adapter emitted and excluded from wired counts |
| `temprun` | `MISSING` (standalone) | Absent as a top-level sibling repository; [`docs/V26_12_21_CONSUMER_CUTOVER_MAP.md`](../V26_12_21_CONSUMER_CUTOVER_MAP.md) notes `temprun/` resides inside `strata` (`temprun/` subtree) |

---

## 4. Standing & Promotion Gate

- **Current standing:** `PARTIAL_ALIVE`, `ga_eligible = false`.
- **Promotion prerequisites:** Cargo/Mix/TypeScript build-graph integration in each repo via follow-on repo-scoped PRs, execution of each repo's native test courts against `fixtures/arrow_blackboard_vectors.json`, and ratification of `0xEB10` / `0xEB0E` in `GENESIS.ttl` / `G_HEX` are required before changing standing.
