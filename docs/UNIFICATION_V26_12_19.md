# Affidavit Unified Single-Source-of-Truth Architecture (`v26.12.19`)

**Standing:** `PARTIAL_ALIVE`  
**GA Eligibility:** `ga_eligible = false`  
**Release Face:** `PAPER_FIRST_PRIVATE_IMPL` (`foss_steward_exemption_claimed = false`; see [`LICENSE-COMMERCIAL-DRAFT.md`](../LICENSE-COMMERCIAL-DRAFT.md))  
**Workspace Version Pin (`Cargo.toml`):** `26.12.8` (`v26.12.19` unification layer layered atop the `26.12.8` Cargo workspace)  
**Canonical Fixture Vector Source:** [`fixtures/arrow_blackboard_vectors.json`](../fixtures/arrow_blackboard_vectors.json)  
**Honesty & Density Boundary:** Zero hype claims. `wasm-strip` / `wasm-opt -Oz` are binary-density tools only and never provide secrecy. Refusal codes `0xEB01`–`0xEB10` are provisional pending `GENESIS.ttl` / `G_HEX` ratification.

---

## 1. Purpose & Unification Topology

This document maps the `v26.12.19` single-source-of-truth unification across Affidavit's `64 B` `AOSL` Arrow Blackboard wire framing, policy-gate crates, operator CLI, outreach pipeline, and the 10 sibling repository adapters. Rather than duplicating struct layouts or validation logic across downstream crates and sibling repositories, all layers converge on one normative `64 B` little-endian `AOSL` header contract (`0xEB10` / `60176` on any violation) and one shared vector suite (`fixtures/arrow_blackboard_vectors.json`).

```mermaid
flowchart TD
    V["fixtures/arrow_blackboard_vectors.json<br/>Canonical positive + 0xEB10 negative vectors"] --> W["affidavit-wire::ArrowSlabHeader<br/>crates/affidavit-wire/src/lib.rs<br/>64 B AOSL SSoT + 192/768/4800 B constants"]
    W --> F["affidavit-ffi-wasm<br/>crates/affidavit-ffi-wasm/src/lib.rs<br/>Re-export ArrowSlabHeader + C-ABI / WASM stub"]
    W --> C["affidavit-core geometry bridge<br/>affidavit-core/src/wire_formats.rs<br/>192 B AoQ1 v4 · 768 B PccfV2 · 4800 B AOD2"]
    W --> T["affidavit-transport-gate<br/>crates/affidavit-transport-gate/src/lib.rs<br/>Outer TLS 0xEB0A -> Internal AOSL slab 0xEB10"]
    W --> B["affidavit-cbom<br/>crates/affidavit-cbom/src/lib.rs<br/>CycloneDX 1.7/1.6 posture & dependency summary"]
    F --> CLI["affidavit-cli<br/>crates/affidavit-cli/src/{lib.rs,main.rs}<br/>blackboard-check · scan-crypto · outreach-check"]
    T --> CLI
    B --> CLI
    C --> CLI
    CLI --> OUT["outreach pipeline<br/>crates/affidavit-cli/src/outreach/{mod,signal,router,gate,render}.rs<br/>docs/outreach/ (ga_eligible = false, human review required)"]
    V --> SIB["10 Sibling Adapters (Rust / Python / Elixir / TS)<br/>planlaw · stardf · cgap · ash_pplan · ash_a2a · smalt · loupe · fmam · ggen · strata<br/>(avec-git & standalone temprun MISSING)"]
```

---

## 2. Canonical `64 B` `AOSL` Contract & Companion Frames

All Rust, C-ABI, WASM, Python, Elixir, and TypeScript surfaces enforce identical byte-level invariants (struct pack format `<4sIQQQ32s`, little-endian):

| Byte Range | Size (B) | Field | Wire Type | Normative Invariant | On Violation |
| --- | --- | --- | --- | --- | --- |
| `0..4` | `4` | `magic` | `[u8; 4]` | Must equal `b"AOSL"` (`[0x41, 0x4F, 0x53, 0x4C]`) | `0xEB10` (`60176`) |
| `4..8` | `4` | `flags` | `u32` LE | Must equal `1` (`FLAG_ARROW_SLAB = 1 << 0`; all other bits `0`) | `0xEB10` (`60176`) |
| `8..16` | `8` | `offset_bytes` | `u64` LE | Must satisfy `offset_bytes % 64 == 0` | `0xEB10` (`60176`) |
| `16..24` | `8` | `payload_len` | `u64` LE | Must satisfy `payload_len > 0`; `offset_bytes + payload_len` must not overflow `u64` (or `usize` on host/target) | `0xEB10` (`60176`) |
| `24..32` | `8` | `alignment_bytes` | `u64` LE | Must equal `64` (`BLACKBOARD_ALIGNMENT_BYTES`) | `0xEB10` (`60176`) |
| `32..64` | `32` | `reserved` | `[u8; 32]` | Must be all `0x00` (`[0; 32]`) | `0xEB10` (`60176`) |

Companion canonical frame sizes (all exact multiples of the `64 B` Arrow Blackboard cache line):

| Frame / Artifact | Exact Size (B) | `64 B` Lines | Wire Role |
| --- | --- | --- | --- |
| `AOSL` slab header (`ArrowSlabHeader`) | `64` | `1` | Little-endian Arrow C Data Interface / IPC slab header |
| `AoQ1 v4` header / prefix | `192` | `3` | Authenticated framing prefix (`AOQ1_V4_HEADER_BYTES`, max `65,536 B` unpadded payload) |
| `PccfV2` / `PccfV2Seam` | `768` | `12` | Proof-carrying attestation slot (`PCCF_V2_BYTES`; retired `736 B` drafts refused) |
| `AOD2` archival footer | `4,800` | `75` | Archival footer (`AOD2_FOOTER_BYTES`), paired with `4,096 B`-paged `AOD2` slabs |

---

## 2A. Closed 5-Stage Autonomic Cybernetic Loop (`1 -> 2 -> 3 -> 4 -> 5 -> 1`)

The `v26.12.19` unification layer binds the Arrow Blackboard wire boundary to a closed, fail-closed 5-stage autonomic cybernetic loop implemented in [`crates/affidavit-wire/src/lib.rs`](../crates/affidavit-wire/src/lib.rs) (`LoopStage`, `KappaVerdict`, `validate_loop_transition`) and guarded at the Stage 4 actuation edge in [`crates/affidavit-transport-gate/src/lib.rs`](../crates/affidavit-transport-gate/src/lib.rs) (`verify_actuate_stage_allowed`). **All transition and actuation checks reuse existing `RefusalCode` variants only** (`0xE501`, `0xE546`, `0xE547`, `0xE812`, `0xEB0A`, `0xEB10`).

### Stages (`LoopStage`, `u8`) & Admission Verdict (`KappaVerdict`, `u8`)

| Stage (`u8`) | Variant | Role | Boundary Notes |
| --- | --- | --- | --- |
| `1` | `LoopStage::Sense` | `Sense(OCEL2)` | Observation ingestion; begins a new cycle only when `Receipt (5) -> Sense (1)` advances `epoch` by `+1` |
| `2` | `LoopStage::Plan` | `Plan(HTN-FOND/POWL2)` | Plan synthesis within the same nonzero epoch (`1 -> 2`) |
| `3` | `LoopStage::Admit` | `Admit(Kappa/Lease)` | Admission / lease evaluation within the same nonzero epoch (`2 -> 3`) |
| `4` | `LoopStage::Actuate` | `Actuate(A2A/MCP)` | Boundary actuation (`3 -> 4`); requires `KappaVerdict::Admit` (`1`), terminated outer `0.20.3` TLS (`0xEB0A`), and valid `64 B` `AOSL` slab (`0xEB10`) |
| `5` | `LoopStage::Receipt` | `Receipt(Feedback)` | Feedback and provenance sealing within the same nonzero epoch (`4 -> 5`) before closing back to `1` (`5 -> 1`, `to_epoch == from_epoch + 1`) |

`KappaVerdict` (`u8`): `Admit = 1`, `Refuse = 2`, `Partial = 3`. Any other `u8` value is malformed envelope data (`0xE501`).

### Exact Fail-Closed Transition Law (`validate_loop_transition`)

`validate_loop_transition(from_stage: u8, to_stage: u8, from_epoch: u64, to_epoch: u64, kappa: u8) -> Result<(), RefusalCode>` evaluates six rules in strict precedence order:

1. **Stage range check:** If `from_stage` is not in `1..=5` or `to_stage` is not in `1..=5` -> `Err(0xE547 / RefusalCode::E547BrokenCausalLink)`.
2. **Kappa verdict domain check:** If `kappa` is not in `1..=3` -> `Err(0xE501 / RefusalCode::E501BadEnvelope)`.
3. **Nonzero epoch check:** If `from_epoch == 0` or `to_epoch == 0` -> `Err(0xE546 / RefusalCode::E546StaleOrDestroyedEpoch)`.
4. **Cycle wrap (`Receipt (5) -> Sense (1)`):** Requires `to_epoch == from_epoch + 1` with checked `u64` arithmetic (no overflow at `u64::MAX`), else `Err(0xE546 / RefusalCode::E546StaleOrDestroyedEpoch)`.
5. **Sequential forward step (`to_stage == from_stage + 1`):**
   - Requires `to_epoch == from_epoch`, else `Err(0xE546 / RefusalCode::E546StaleOrDestroyedEpoch)`.
   - If `from_stage == 3` (`Admit`) and `to_stage == 4` (`Actuate`), requires `kappa == 1` (`KappaVerdict::Admit`), else `Err(0xE812 / RefusalCode::E812IfrRefusal)` (`Refuse = 2` and `Partial = 3` both fail closed).
6. **Any other stage pair** (self-loops, backward jumps, or stage skips such as `1 -> 3`) -> `Err(0xE547 / RefusalCode::E547BrokenCausalLink)`.

### Stage 4 Actuation Boundary Guard (`verify_actuate_stage_allowed`)

At the Stage 4 (`Actuate(A2A/MCP)`) boundary, `verify_actuate_stage_allowed(is_outer_tls_terminated, kappa, aosl_header)` enforces fail-closed precedence before actuation:

1. `!is_outer_tls_terminated` -> `0xEB0A` (`RefusalCode::EB0AEdgeTransportViolation`)
2. `kappa == 0 || kappa > 3` -> `0xE501` (`RefusalCode::E501BadEnvelope`)
3. `kappa != 1` (`Refuse = 2` or `Partial = 3`) -> `0xE812` (`RefusalCode::E812IfrRefusal`)
4. Malformed or unaligned `64 B` `AOSL` header -> `0xEB10` (`RefusalCode::EB10BlackboardAlignment`)

> **Honest Scope (`PARTIAL_ALIVE`, `ga_eligible = false`):** `validate_loop_transition` and `verify_actuate_stage_allowed` are pure, deterministic `#![no_std]` / policy transition and framing guards verified in Rust unit/court tests. Live end-to-end `OCEL2` -> `HTN-FOND`/`POWL2` -> `A2A`/`MCP` runtime orchestration across sibling repositories (`ash_pplan`, `ash_a2a`, `planlaw`) is not claimed as GA-complete (`ga_eligible = false`, `PAPER_FIRST_PRIVATE_IMPL`, `foss_steward_exemption_claimed = false`).

---

## 3. Single-Source-of-Truth Layer Stack

### 3.1 `affidavit-wire::ArrowSlabHeader` (Authoritative Definition)
- **Path:** [`crates/affidavit-wire/src/lib.rs`](../crates/affidavit-wire/src/lib.rs) (`#![no_std]`, `#![forbid(unsafe_code)]`, `#![deny(missing_docs)]`)
- **Role:** Sole canonical Rust definition of `ArrowSlabHeader` (`#[repr(C, align(64))]`, compile-time size/alignment assertions `64 == 64`), `BlackboardSlabDesc`, `validate_blackboard_slab`, `BLACKBOARD_ALIGNMENT_BYTES = 64`, `FLAG_ARROW_SLAB = 1 << 0`, companion frame constants (`192`, `768`, `4,800`), and the closed 5-stage cybernetic loop contract (`LoopStage`, `KappaVerdict`, `validate_loop_transition`).
- **Behavior:** Provides `to_le_bytes`, `from_le_bytes`, and `validate` (failing closed with `RefusalCode::EB10BlackboardAlignment` / `0xEB10`), plus `validate_loop_transition` (failing closed with `0xE501` / `0xE546` / `0xE547` / `0xE812`).

### 3.2 `affidavit-ffi-wasm` Re-export (C-ABI / `wasm32-wasip1` Stub)
- **Paths:** [`crates/affidavit-ffi-wasm/src/lib.rs`](../crates/affidavit-ffi-wasm/src/lib.rs), [`crates/affidavit-ffi-wasm/include/affidavit_blackboard.h`](../crates/affidavit-ffi-wasm/include/affidavit_blackboard.h)
- **Role:** Re-exports `ArrowSlabHeader` from `affidavit-wire` instead of maintaining a duplicate struct copy, keeping `affidavit-wire` as the single source of truth.
- **Boundary & Exports:** Exports three `#[no_mangle] pub extern "C"` symbols (`affidavit_ffi_abi_version() -> 2`, `affidavit_ffi_blackboard_align() -> 64`, `affidavit_ffi_check_blackboard(alignment_bytes, offset_bytes, flags, payload_len) -> 0 | 0xEB10`), plus Rust-side `check_wasm_limits` (`0xE507`) and `refuse_secret_in_wasm` (`0xE549`).
- **Honest Scope:** `affidavit-ffi-wasm` is an alignment-constant and bounds-check stub only (`cdylib` + `rlib`); it does not link `affidavit-core` or `affidavit-gatekeeper-wasm` and exposes zero cryptographic primitives. Legacy `affidavit-gatekeeper-wasm/dist/affidavit_gatekeeper_verify_witness.wasm` (`47,919 B`) still carries `107` decoded `unreachable` ops (> `64` Phase 0 ceiling).

### 3.3 `affidavit-core` Geometry Bridge
- **Paths:** [`affidavit-core/src/lib.rs`](../affidavit-core/src/lib.rs), [`affidavit-core/src/wire_formats.rs`](../affidavit-core/src/wire_formats.rs), [`affidavit-core/src/aoq1_v4_rfc.rs`](../affidavit-core/src/aoq1_v4_rfc.rs) (`#![no_std]`, `#![forbid(unsafe_code)]`, `#![deny(missing_docs)]`)
- **Role:** Bridges the `64 B` Arrow Blackboard slab alignment contract into `affidavit-core`'s fixed wire geometry (`Aoq1ArrowSlabDescriptor` at `192 B` = `3 × 64 B` `align(64)`, `4,096 B`-paged `AOD2` slabs whose internal columnar offsets align to `64 B`, `768 B` `PccfV2Seam`, and `4,800 B` `AOD2` archival footers).
- **Honest Scope:** `affidavit-core` retains its distinct internal `AoQ1` codecs (`aoq1_v4.rs` vs. `aoq1_v4_rfc.rs` vs. `affidavit-wire::Aoq1Header192`); unifying those three `192 B` `AoQ1 v4` payload codecs remains tracked for follow-on cutover (`docs/V26_12_21_CONSUMER_CUTOVER_MAP.md`).

### 3.4 `affidavit-transport-gate` (`0xEB0A -> 0xEB10`)
- **Path:** [`crates/affidavit-transport-gate/src/lib.rs`](../crates/affidavit-transport-gate/src/lib.rs) (`#![forbid(unsafe_code)]`, `#![deny(missing_docs)]`)
- **Role:** Models the two-stage admission transition from outer civilian edge TLS into internal Arrow Blackboard IPC:
  1. **Outer edge admission (`0xEB0A`):** Enforces `0.20.3` edge TLS rules — `OpenSSL >= 3.5.6` / `4.0.x` / `4.1.x` (rejecting `3.6.x`, `< 3.5.6`, `LibreSSL`, pre-releases, and CLI/library mismatches), post-`2027-03-15` rejection of `ECDSA P-256` CA roots (`CA-P256-DISTRUST`), outer TLS termination, and a positive internal cipher allowlist (`AES-256-GCM` or `AES-256-GMAC`).
  2. **Edge-to-internal IPC handoff (`0xEB10`):** Bridges verified outer transport admission into internal `AOSL` `64 B` slab validation (`ArrowSlabHeader` / `validate_blackboard_slab`), refusing unaligned or malformed internal IPC slabs with `0xEB10`.
  3. **Stage 4 Actuation Guard (`verify_actuate_stage_allowed`):** Enforces `0xEB0A` (outer TLS termination) -> `0xE501` (`kappa` in `1..=3`) -> `0xE812` (`kappa == 1`) -> `0xEB10` (`64 B` `AOSL` header) before Stage 4 (`Actuate(A2A/MCP)`).
- **Honest Scope:** Declarative policy predicates only; performs no live TLS 1.3 or X.509 network I/O.

### 3.5 `affidavit-cbom` Summary
- **Path:** [`crates/affidavit-cbom/src/lib.rs`](../crates/affidavit-cbom/src/lib.rs) (`#![forbid(unsafe_code)]`, `#![deny(missing_docs)]`)
- **Role:** Generates deterministic, secret-free `CycloneDX 1.7` / `1.6` CBOM JSON records (`export_cbom_v2`) summarizing every workspace crate's `Cargo.toml` SHA-512 hash, `affidavit:crypto-posture` (`crypto`, `policy-only (no crypto)`, `test-only`), `affidavit:profile-oid`, approved `ALGORITHM_CATALOG` entries (NIST/IANA OIDs and PQC levels), and `dependencies[]` edges across the unified crate graph (`affidavit-wire` -> `affidavit-ffi-wasm`, `affidavit-transport-gate`, `affidavit-cbom`, `affidavit-cli`).

### 3.6 `affidavit-cli` (`blackboard-check`, `scan-crypto`, `outreach-check`)
- **Paths:** [`crates/affidavit-cli/src/lib.rs`](../crates/affidavit-cli/src/lib.rs), [`crates/affidavit-cli/src/main.rs`](../crates/affidavit-cli/src/main.rs) (`#![forbid(unsafe_code)]`, `#![deny(missing_docs)]`)
- **Unified Operator Subcommands:**
  - `blackboard-check`: Parses and validates a `64 B` `AOSL` slab header (e.g., 128-char hex header input) against `ArrowSlabHeader`, failing closed with `0xEB10` (`60176`) on any contract violation.
  - `scan-crypto`: Audits workspace/consumer manifests and sources against `BANNED_CONSUMER_CRYPTO_DEPS` (`0xEB09`) and `FENCED_OUT_CRATES` (`0xEB0E`), verifying zero direct consumer crypto drift.
  - `outreach-check`: Runs fail-closed hygiene, redaction, and standing checks (`0xE549` secret/path spill, `0xEB0F` redaction/FOSS-steward/restricted marker gate, `0xE605` hype/GA-claim gate, `0xE882` `ni:///sha-512;` digest validation) across outreach artifacts.
- **Companion Subcommands:** `ni-sha512`, `verify-manifest`, `paper-check`, `attest-git`, `selftest`, `cbom`, and retired-binary refusals `ledger-compat` / `cq-compat` (`0xEB0D`).

### 3.7 `outreach` Pipeline
- **Paths:** [`crates/affidavit-cli/src/outreach/mod.rs`](../crates/affidavit-cli/src/outreach/mod.rs), [`signal.rs`](../crates/affidavit-cli/src/outreach/signal.rs), [`router.rs`](../crates/affidavit-cli/src/outreach/router.rs), [`gate.rs`](../crates/affidavit-cli/src/outreach/gate.rs), [`render.rs`](../crates/affidavit-cli/src/outreach/render.rs), plus pack artifacts in [`docs/outreach/`](outreach/README.md) and [`schemas/outreach_signal_pack.schema.json`](../schemas/outreach_signal_pack.schema.json).
- **Pipeline Flow (`compile_outreach_pack`):**
  1. **Signal (`signal.rs`):** Constructs `EnforcementSignal` records pinned to `RELEASE_POSTURE = "PAPER_FIRST_PRIVATE_IMPL"`, `DEFAULT_GA_ELIGIBLE = false`, `FOSS_STEWARD_EXEMPTION_CLAIMED = false`, and `StandingCeiling::Phase0PartialAlive` (`PARTIAL_ALIVE`).
  2. **Gate (`gate.rs`):** Enforces `validate_signal` and `validate_outreach_text` (`0xE501` blank/zero refusal, `0xE882` invalid `ni:///sha-512;`, `0xE549` secrets/workstation paths, `0xEB0F` fenced crypto snippets / restricted markers / FOSS-steward claims, `0xE605` hype or `ga_eligible = true`).
  3. **Route (`router.rs`):** Maps refusal codes to 6 personas and regulatory horizons (`0xEB0A` -> `EdgeTlsSre` / `2027-03-15` `CA P-256 Distrust`; `0xEB10` -> `SbirEvaluator` / `2035-12-31` `Archival & Assurance`; `0xEB09` / `0xEB0D` / `0xEB0E` -> `EnterpriseAppSec` / `2027-12-11` `EU CRA / CBOM`).
  4. **Render (`render.rs`):** Emits deterministic, SHA-512-sealed `OutreachAsset` bundles with `ga_eligible = false` and `human_review_required = true` (`0xEB0F` if omitted). Automated checks certify conformance only; human review via [`docs/outreach/paper_first_outreach_redaction_gate.md`](outreach/paper_first_outreach_redaction_gate.md) is mandatory before any external send.

---

## 4. Sibling Fleet Adapters (10 Wired) & `MISSING` Repositories

All 10 wired sibling adapters share [`fixtures/arrow_blackboard_vectors.json`](../fixtures/arrow_blackboard_vectors.json) as their common test oracle and fail closed with `0xEB10` (`60176`). Detailed per-repo integration notes live in [`docs/outreach/arrow_blackboard_fleet_map.md`](outreach/arrow_blackboard_fleet_map.md).

| # | Sibling Repo | Adapter Path (Repo-Relative) | Language / Posture | Fence Class | Wiring Status |
| --- | --- | --- | --- | --- | --- |
| 1 | `planlaw` | `adapters/arrow_blackboard.rs` | Rust (`#![no_std]`, `#![forbid(unsafe_code)]`) | `Consumer` | Standalone adapter; awaits Cargo wiring PR |
| 2 | `stardf` | `adapters/arrow_blackboard.rs` | Rust (`#![no_std]`, `#![forbid(unsafe_code)]`) | `Consumer` | Standalone adapter (`AOSL` + `Quad64`); awaits Cargo wiring PR |
| 3 | `cgap` | `adapters/arrow_blackboard.py` | Python 3 (stdlib `struct`) | `Fenced` | Standalone adapter (`FencedDuckDbBlackboardAdapter`, `0xEB0E` + `0xEB10`); awaits package wiring PR |
| 4 | `ash_pplan` | `lib/ash_pplan/arrow_blackboard.ex` | Elixir (`AshPPlan.ArrowBlackboard`) | `Consumer` | Standalone module + ExUnit test; awaits Mix wiring PR |
| 5 | `ash_a2a` | `lib/ash_a2a/arrow_blackboard.ex` | Elixir (`AshA2A.ArrowBlackboard`) | `Consumer` | Standalone module + ExUnit test; awaits Mix wiring PR |
| 6 | `smalt` | `lib/smalt/arrow_blackboard.ex` | Elixir (`Smalt.ArrowBlackboard`) | `Consumer` | Standalone module + ExUnit test; awaits Mix wiring PR |
| 7 | `loupe` | `adapters/arrow_blackboard.ts` | TypeScript (`DIV-LOUPE-04` zero-DOM fence) | `Fenced` | Standalone TS module; awaits TS/package wiring PR |
| 8 | `fmam` | `adapters/arrow_blackboard.rs` | Rust (`#![no_std]`, `#![forbid(unsafe_code)]`) | `Fenced` | Standalone adapter (`N09` fence `0xEB0E` + `0xEB10`); awaits Cargo wiring PR |
| 9 | `ggen` | `adapters/arrow_blackboard.rs` | Rust (`#![no_std]`, `#![forbid(unsafe_code)]`) | `Consumer` | Standalone adapter (`[projection_seal]` `0xE811` -> `0xEB10`); awaits Cargo wiring PR |
| 10 | `strata` | `adapters/arrow_blackboard.rs` | Rust (`#![no_std]`, `#![forbid(unsafe_code)]`) | `Migration` | Standalone read-only `352 B CTRT` -> `192 B AoQ1 v4` + `64 B AOSL` bridge; awaits Cargo wiring PR |

### Explicitly Missing Sibling Repositories

| Repository | Status | Disposition |
| --- | --- | --- |
| `avec-git` | **`MISSING`** | Not present on local disk; no adapter emitted and excluded from the 10 wired adapters |
| `temprun` | **`MISSING` (standalone)** | Not present as a top-level sibling repository on local disk; `temprun/` exists only as a subtree inside `~/strata/temprun/` (tracked in [`docs/V26_12_21_CONSUMER_CUTOVER_MAP.md`](V26_12_21_CONSUMER_CUTOVER_MAP.md)) |

---

## 5. Verification Courts & Unified Gate Topology

The orchestrator verifies the unified stack via [`bin/verify_unified_v26_12_19.sh`](../bin/verify_unified_v26_12_19.sh) (7 fail-closed steps):

1. **Outreach pack self-test and live scan:** `python3 scripts/verify_outreach_pack.py --self-test` and `python3 scripts/verify_outreach_pack.py`
2. **Arrow Blackboard fleet & vector verification:** `python3 scripts/verify_arrow_blackboard_fleet.py --self-test` and fleet/adapter check against [`fixtures/arrow_blackboard_vectors.json`](../fixtures/arrow_blackboard_vectors.json)
3. **Elixir vector parity:** `elixir scripts/verify_elixir_blackboard_vectors.exs`
4. **Workspace Clippy (`-D warnings`):** `cargo clippy -p affidavit-wire -p affidavit-ffi-wasm -p affidavit-transport-gate -p affidavit-cbom -p affidavit-cli --locked -- -D warnings`
5. **Workspace Crate Tests:** `cargo test` across `affidavit-wire`, `affidavit-ffi-wasm`, `affidavit-transport-gate`, `affidavit-cbom`, and `affidavit-cli` (`--locked`)
6. **Adversarial & ABI Courts:** `cargo test -p affidavit-courts --locked` over `arrow_blackboard_abi_court`, `outreach_red_witness_court`, and `unified_blackboard_outreach_court`
7. **CLI Smoke Check:** `cargo run --quiet -p affidavit-cli --locked -- blackboard-check <valid_min_hex>`

Schema validation authority: [`schemas/arrow_blackboard_slab.schema.json`](../schemas/arrow_blackboard_slab.schema.json) (Draft-2020-12).

---

## 6. Standing, Honest Limits & Promotion Prerequisites

- **Current Standing:** `PARTIAL_ALIVE` (`ga_eligible = false`, `release_face_mode = PAPER_FIRST_PRIVATE_IMPL`, `foss_steward_exemption_claimed = false`).
- **Known Local Limits:**
  - `graphlaw` CLI remains `MISSING_LOCAL` (`GAP-APPL-12`); cross-engine Datalog parity is unverified.
  - `avec-git` and standalone `temprun` are `MISSING` on local disk.
  - The 10 sibling adapters are standalone modules awaiting repo-scoped build-graph wiring (`Cargo.toml`, `mix.exs`, `package.json`) and native CI execution.
  - `affidavit-ffi-wasm` is an alignment stub (no linked crypto); `affidavit-transport-gate` is a declarative policy predicate (no TLS/X.509 I/O); legacy `affidavit_gatekeeper_verify_witness.wasm` has `107` decoded `unreachable` ops (> `64` target); `affidavit-core` still carries three distinct `192 B` `AoQ1 v4` internal/wire representations pending `v26.12.21` consolidation.
  - `MIT OR Apache-2.0` (4 foundation crates) vs. `LicenseRef-ChatmanGPT-Commercial` (`13` private `publish = false` workspace crates under [`LICENSE-COMMERCIAL-DRAFT.md`](../LICENSE-COMMERCIAL-DRAFT.md) and [`deny.toml`](../deny.toml)) requires legal counsel sign-off prior to GA (`ga_eligible = false`, `PAPER_FIRST_PRIVATE_IMPL`, `foss_steward_exemption_claimed = false`).
- **GA Promotion Gates:** Full sibling build-graph integration and native court execution, ratification of provisional `0xEB01`–`0xEB10` codes in `GENESIS.ttl` / `G_HEX`, external CMVP/EUCC lab validation, `0.20.3` edge TLS deployment (`OpenSSL >= 3.5.6`), and `Paper 1` counsel redaction sign-off are all required before lifting `ga_eligible = false`.
