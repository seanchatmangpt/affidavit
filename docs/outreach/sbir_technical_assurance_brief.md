# SBIR Technical Assurance Brief — `affidavit v26.12.18`

**Document Role:** Evaluator-Grade SBIR Technical Volume Assurance Brief  
**Standing:** `PARTIAL_ALIVE` (`ga_eligible = false`)  
**Release Track:** `PAPER_FIRST_PRIVATE_IMPL` (`foss_steward_exemption_claimed = false`)  
**Source Code Disclosure:** Private implementation source; public specifications, test vectors, benchmark protocols, and blank-node-free Turtle schemas (`papers/pqc-clm-rfc-0001/`)  

---

## 1. Executive Technical Summary

`affidavit` is a post-quantum provenance and certification kernel built around a single operational boundary: **certify, do not decide**. Rather than embedding policy selection, heuristic planning, or ambient host actuation inside the trust core, the architecture compiles declarative domain ontologies and graph-law invariants into deterministic verification artifacts:

$$R \vdash A = \mu(O^*)$$

where $O^*$ is the deductive closure of a domain ontology, $\mu$ is an invariant-preserving projection (`ggen` SPARQL projection plus three-key manifest sealing) into bounded executable/wire artifacts $A$, and $R = \mathrm{receipt}(A)$ is a fail-closed cryptographic witness emitted only when structural, semantic, and cryptographic admission checks pass. Any malformed input, unaligned buffer, retired duplicate, disallowed dependency edge, or failed self-test halts prior to sealing with a deterministic typed refusal code (`0xE501`–`0xEB10`).

This brief translates each layer of the implemented stack into **verifiable engineering claims** backed by workspace manifests, Rust crate boundaries, and sealed benchmark measurements, followed by an explicit **Non-Claims & Honest Limits** section separating verified behavior from unmeasured `[TARGET]` objectives and pending certifications.

---

## 2. Stack-to-Assurance Translation Matrix

| Architectural Layer | Repository Surface | Verifiable Engineering Claim | Current Verification Boundary |
| --- | --- | --- | --- |
| `#![no_std]` Rust Ring 0 | `crates/affidavit-ring0`, `affidavit-core`, `crates/affidavit-crypto-core` | `#![no_std]`, `#![forbid(unsafe_code)]`, zero heap allocation, zero floating-point, zero SIMD intrinsics in Ring 0; fixed-bound loops (`BoundedLoop<N>`), constant-time masks/equality, `core::hint::black_box` barriers, `zeroize` on drop. | Enforced by Rust compiler attributes and workspace lints (`unsafe_code = "deny"`, `unwrap_used = "deny"`, `expect_used = "deny"`, `indexing_slicing = "deny"`). |
| 64 B Arrow Columnar Framing | `crates/affidavit-wire`, `affidavit-core/src/aoq1_v4_rfc.rs` | Cache-line-aligned fixed binary framing (`64 B` `BLACKBOARD_ALIGNMENT_BYTES`, `FLAG_ARROW_SLAB`, `192 B` `AoQ1 v4`, `768 B` `PccfV2`, `4,800 B` `AOD2`) with checked `Iv96` salt/slot/sequence constructors (`0xEB03`, `0xEB10`). | Checked in `affidavit-wire` and `courts/affidavit-courts`; deterministic IPC framing only (not wire-level secrecy or zero-deserialization). |
| RDFC-1.0 / N3 / Stratified Datalog | `ontology/`, `rules/`, `courts/affidavit-courts` | Canonical N-Quads hashed with untruncated `64 B` `SHA-512` (`100`-char `ni:///sha-512;` URIs); blank-node-free Turtle ontologies, N3, SQL-RDF, and pure-Rust Strata 0–3 Datalog (`affidavit_v26_12_18_ifr.dl`). | Stratified Datalog red-witness flips exercised in `courts/affidavit-courts`; external `graphlaw` CLI is `MISSING_LOCAL` (`GAP-APPL-12`), so cross-engine IFR parity is `UNVERIFIED`. |
| `ML-DSA-87` / `ML-KEM-1024` PQC | `affidavit-core`, `crates/affidavit-fips-selftest`, `crates/affidavit-cbom` | Category-5 primitives via external audited crates (`ml-dsa`, `ml-kem`, `aes-gcm`, `hkdf`, `sha2`); differential checks vs. `libcrux-ml-dsa` / `libcrux-ml-kem`; `SS_approved \|\| SS_aux` combiner ordering (`0xEB02`); CycloneDX `1.7`/`1.6` CBOM emission. | `affidavit-fips-selftest` runs 6 power-up CAST checks (`SHA-512`, `HMAC-SHA-512`, `HKDF-SHA-512`), PCTs, and `SP 800-90B` `RCT`/`APT` (`0xEB07`); AEAD/ML-KEM/ML-DSA CASTs, Layer B KEM/SLH-DSA, and CMVP/EUCC labs are not run/issued. |
| BEAM/OTP & WASM Sandbox | `affidavit-wasm`, `affidavit-gatekeeper-wasm`, `crates/affidavit-ffi-wasm` | Fault isolation mounts `wasm32-wasip1` modules (`wasi_snapshot_preview1` imports only) inside BEAM/OTP actors (`wasmex`) rather than native dirty NIFs, confining crashes and linear memory to the guest sandbox. | `affidavit-ffi-wasm` is a minimal alignment-constant stub (`ABI v2`, `64 B`); legacy `affidavit_gatekeeper_verify_witness.wasm` (`47,919 B`) has `107` decoded `unreachable` ops (exceeding `64` `[TARGET]`, unsealed). |
| `R ⊢ A = μ(O*)` & Red Witnesses | `ontology/affidavit_v26_12_18.ttl`, `courts/affidavit-courts/tests/red_witness_40.rs` | Three-key manifest seal (`source_graph_sha512`, `graphlaw_rules_sha512`, `manifest_body_sha512`) and 40 negative-test Red Witness vectors (`RW-AFF-01..24`, `RW-UNI-01..10`, `RW-PUB-01..06`) enforcing fail-closed refusals. | Executed on local Phase 0 trunk commits; `ga_eligible = false` until external counsel, hardware/cold-cache benchmarks, and open gaps close. |

---

## 3. Verifiable Engineering Claims by Subsystem

### 3.1 `#![no_std]` Rust Ring 0 Constant-Time Substrate
- **Memory & Type Safety Floor:** `crates/affidavit-ring0` and `affidavit-core` compile with `#![no_std]` and `#![forbid(unsafe_code)]`. Workspace lints deny `unsafe_code`, `clippy::unwrap_used`, `clippy::expect_used`, and `clippy::indexing_slicing` across library crates (with audited local allowances only at fixed-array or C-ABI boundaries such as `affidavit-wasm` and `crates/affidavit-ffi-wasm`).
- **Bounded Execution & Secret Hygiene:** `affidavit-ring0` replaces secret-dependent branches and variable-length loops with `BoundedLoop<N>`, fixed `64 B`-aligned `ClView<N>` views, constant-time slice comparison/selection masks, `core::hint::black_box` compiler barriers, and `zeroize` wiping. In `crates/affidavit-lifecycle/src/shamir_escrow.rs`, `GF(2^8)` Shamir secret-sharing omits `Clone`/`Copy`, redacts shares in `Debug` (`0xE549`), and zeroizes buffers on `Drop` (`0xEB0B`).
- **Supply-Chain Hygiene:** `deny.toml` and `rules/affidavit_v26_12_18_ifr.dl` enforce zero `blake3`, `ring`, `aws-lc-sys`, `aws-lc-rs`, or `openssl-sys` dependencies, zero hand-rolled cryptographic primitives in Ring 0, and `consumer_direct_crypto_deps_allowed = 0` (`0xEB09`).

### 3.2 BEAM/OTP Actor Isolation & WebAssembly Sandboxing
- **Crash-Domain Isolation:** Rather than loading C or Rust dirty NIFs directly into the Erlang/BEAM scheduler address space, BEAM/OTP consumers (such as the `smalt` `wasmex` integration documented in `docs/tutorials/02_wasm_beam_mounting.md`) invoke WebAssembly modules confined to linear memory and strictly `wasi_snapshot_preview1` imports. A guest trap or invalid input returns a bounded error/refusal code without crashing the BEAM VM or corrupting sibling actor state.
- **Artifact Bounds & Current Delta:** Workspace policy sets `wasm_max_bytes = 524288` (`512 KiB` `[TARGET]`) and `wasm_max_traps = 64` decoded `unreachable` (`0x00`) instructions `[TARGET]`. On disk, `affidavit-wasm` pins at `329,857 B` (`<= 524,288 B`), and `affidavit_gatekeeper_verify_witness.wasm` measures `47,919 B` across `10` WASM sections (`42,931` code bytes), but contains `107` decoded `unreachable` ops—exceeding the `<= 64` `[TARGET]` ceiling and tracked explicitly under `LEGACY_GATEKEEPER_WASM_MAX_TRAPS`. Full `native == wasm32 == BEAM` parity across every operation remains incomplete in Phase 0.

### 3.3 64-Byte Apache Arrow Columnar Framing
- **Canonical Wire Geometry:** `crates/affidavit-wire` fixes cache-line-aligned envelopes at multiples of `64 B` (`BLACKBOARD_ALIGNMENT_BYTES = 64`): `AoQ1 v4` header (`192 B` = `3 × 64 B`, max `65,536 B` unpadded payload), `PccfV2` Not-To-Exceed/ladder envelope (`768 B` = `12 × 64 B`), and `AOD2` archival footer (`4,800 B` = `75 × 64 B`).
- **Fail-Closed Admission Gates:** `validate_blackboard_slab` requires `alignment_bytes == 64`, `offset_bytes % 64 == 0`, nonzero non-overflowing `payload_len`, and `FLAG_ARROW_SLAB` (`0xEB10` on failure). `Iv96::new` encapsulates the `96`-bit AES-256-GCM/GMAC nonce (`32 b` salt + `59 b` sequence + `5 b` slot) behind private fields, refusing `salt == 0`, `slot >= 32`, or `seq >= 2^59` (`0xEB03`).

### 3.4 W3C RDFC-1.0, N3, and Stratified Datalog Policy Closure
- **Canonical Graph Identity:** Provenance receipts bind ontology and state hashes over W3C RDFC-1.0 canonical N-Quads using untruncated `64 B` `SHA-512` digests formatted as exact `100`-character unpadded Base64url `ni:///sha-512;` URIs (`0xE882` on malformed URI). `affidavit-core` refuses non-OK `rdfc_status`, zero digests, or zero `rdfc_call_count` (`RDFC_CALL_LIMIT`).
- **Decidable Rule Stratification:** Structural and policy invariants are expressed across blank-node-free Turtle (`ontology/affidavit_v26_12_18.ttl`, rejecting `0xE880` blank nodes and `0xE881` private IRIs), Notation3 (`rules/affidavit_v26_12_18_ifr.n3`), SQL-RDF (`rules/affidavit_v26_12_18_ifr.sql`), and stratified Datalog (`rules/affidavit_v26_12_18_ifr.dl`). `courts/affidavit-courts` implements a pure-Rust Strata 0–3 Datalog fixed-point evaluator verifying that cyclic dependencies, retired legacy duplicates (`0xEB0D`), fenced-out modules (`0xEB0E`), revoked keys (`0xEB04`), and direct consumer crypto links (`0xEB09`) flip to deterministic refusals.

### 3.5 Post-Quantum Cryptography (`ML-DSA-87` / `ML-KEM-1024`) & Dual-Mode Replay
- **Category-5 Primitive Suite:** Core signing and key establishment rely on NIST FIPS 204 `ML-DSA-87` and FIPS 203 `ML-KEM-1024` paired with `SHA-512` (FIPS 180-4), `HKDF-SHA-512`, and `AES-256-GCM/GMAC`, cross-checked in dev/test courts against independent `libcrux-ml-dsa` and `libcrux-ml-kem` oracles.
- **Combiner & Dual-Mode Contracts:** Hybrid key-encapsulation extraction enforces `SS_approved || SS_aux` ordering (`0xEB02` on reversal or empty input). Verification separates Live Operational Mode (`0x01`) from Historical Witness Mode (`0x02`, stateless verification of archived records without enabling new software stateful signing).
- **Self-Test & CBOM Inventory:** `crates/affidavit-fips-selftest` executes `6` power-up CAST checks (`SHA-512` single/multi-block, `HMAC-SHA-512` RFC 4231 Case 1 & Case 6, `HKDF-SHA-512` Extract+Expand and Wycheproof `tcId: 71`), pair-wise consistency tests (`IG 10.3.A`), and `SP 800-90B` §4.4 `RCT` + `APT` entropy health checks (`0xEB07`). `crates/affidavit-cbom` emits CycloneDX `1.7`/`1.6` CBOM artifacts with `SHA-512` component hashes and verified `dependencies[]` edges.

### 3.6 Formal Calculus (`R ⊢ A = μ(O*)`) & 40 Red Witness Courts
- **Provenance Separation:** Ontology generation (`CONSTRUCT`) projects the 18 Phase 0 operands (`0.20.6.1..18`) via `ggen` SPARQL queries and binds them under a three-part seal (`source_graph_sha512`, `graphlaw_rules_sha512`, `manifest_body_sha512`). Runtime verification (`receipt(A)`) certifies conformance to those sealed hashes without granting ambient planning or actuation authority.
- **Adversarial Court Discipline:** `courts/affidavit-courts/tests/red_witness_40.rs` encodes 40 negative witnesses (`RW-AFF-01..24`, `RW-UNI-01..10`, `RW-PUB-01..06`) covering crypto-profile violations, wire bitflips, zeroization failures, Git Merkle tampering, dual-mode verification, Arrow alignment, secret-leak scanning (`0xE549`), and unsealed `[TARGET]` gating (`0xE605`).

---

## 4. Measured Benchmarks vs. Provisional `[TARGET]` Envelope

All quantitative figures reported as measured below come exclusively from `papers/pqc-clm-rfc-0001/benchmark_protocol.md`. Unmeasured bounds are explicitly tagged `[TARGET]` and remain unverified (`0xE605`).

### 4.1 Measured Local Reference Replay (Standalone Header Chain)

- **Hardware / OS:** Idle Apple M3 Max (`Darwin 27.2.0 arm64`, `16` cores, `cntfrq_el0 = 1000000000 Hz`, OS-managed unlocked frequency), air-gapped / zero network.
- **Build & Digest:** `rustc 1.99.0-nightly (3d6c19bb9 2026-08-11)`, `release (lto=true, codegen-units=1, panic=abort, strip=true)`; untruncated binary `SHA-512`: `0e5a16636a5544ad30302254603737e9ccee7cc1abef1d18919c68b9770c26074c5a54e06c22ce9341261f88f5ad2764791f4d76dcc7f09371c018ac694bba73`.
- **Methodology & Explicit Scope:** `warmup = 32` frames discarded; buffered tempfile read after `sync_all` (no `F_NOCACHE`/`O_DIRECT`; peak stack depth unmeasured). Measures standalone `ML-DSA-87` + `AES-256-GMAC` + `SHA-512` chain + `192 B` `AoQ1` header (`4,847 B`/record, `0 B` payload). Excludes `768 B` `PccfV2`, `4,800 B` `AOD2` footer/slab, `SignedErl`, key rotation, and `SLH-DSA-SHA2-256s`.

| Run Case | Archive Size | `io_write_us` | `io_read_us` | `verify_loop_us` | `total_wall_us` | `frame_min_ns` | `frame_mean_ns` | `frame_p50_ns` | `frame_p95_ns` | `frame_p99_ns` | `frame_p999_ns` | `frame_max_ns` | `loop_allocs` / `deallocs` | `rss_after_case_kib` |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `N = 365` daily frames | `1,769,155 B` | `15441` | `301` | `89741` | `90043` | `243875` | `245839` | `245583` | `248975` | `254027` | `261302` | `262333` | `0` / `0` (`io_allocs = 1`, `1769155 B`) | `7040` (`+3,376 KiB` vs. `3664` baseline) |
| `N = 1,000` frames | `4,847,000 B` | `7092` | `620` | `247347` | `247968` | `243708` | `247315` | `245875` | `256041` | `266426` | `319298` | `367708` | `0` / `0` (`io_allocs = 1`, `4847000 B`) | `16592` (`+9,552 KiB` vs. `7040`) |

RSS jumps (`+3,376 KiB` and `+9,552 KiB`) match test-harness archive and I/O buffers retained by the system allocator outside the zero-allocation verification loop.

### 4.2 Provisional `[TARGET]` Bounds (Not Yet Sealed)

| Metric | Objective | Current Status (Unsealed / Not Verified) |
| --- | --- | --- |
| Portable WASM artifact size | `<= 512 KiB` `[TARGET]` | `affidavit-wasm` pin is `329,857 B`; `affidavit_gatekeeper_verify_witness.wasm` is `47,919 B` (not yet unified across all ops). |
| Portable WASM trap ceiling | `<= 64` traps `[TARGET]` | Legacy `affidavit_gatekeeper_verify_witness.wasm` has `107` decoded `unreachable` ops (`> 64`); not yet reduced. |
| Hot-path dynamic allocations | `0.000 allocs/op` `[TARGET]` | Standalone header loop recorded `loop_allocs = 0` (`io_allocs = 1` outside loop); full `PccfV2`/`AOD2` paths remain unmeasured. |
| Offline annual chain replay | `<= 5.0 s` `[TARGET]` | `N = 365` warm-cache standalone headers took `90,043 us`; `100,000` frames at `247,315 ns/frame` mean single-threaded extrapolate to `~24.7 s`, exceeding `5.0 s` `[TARGET]` without multi-core/batch scaling. |

---

## 5. Non-Claims & Honest Limits

Evaluator-grade assurance requires explicitly retracting or rejecting common overstatements. None of the following claims is made for `affidavit v26.12.18`:

1. **General HTN-FOND Planning Is NOT Constant-Time and NOT Real-Time `EXPTIME` Solving:** Constant-time execution guarantees (`BoundedLoop<N>`, branchless masks, `subtle` comparisons) apply strictly to bounded Ring 0 byte/mask/GF(2^8) primitives (`affidavit-ring0`, `shamir_escrow`). General hierarchical task planning (HTN-FOND), transitive Datalog closure over arbitrary graphs, and `ML-DSA-87` signing rejection sampling are input- or workload-dependent and do not run in constant time or solve `EXPTIME`-hard planning problems in real time.
2. **`wasm-strip` Is for Binary Density, NOT Secrecy:** Stripping debug/name sections with `wasm-strip` or `wasm-opt -Oz` reduces artifact size and startup latency only. String literals, constants, and control-flow structure remain recoverable from WebAssembly modules and linear memory. Secrecy relies on forbidding embedded secrets inside WASM artifacts (`0xE549`, `RW-PUB-06`), not obfuscation.
3. **Cache Alignment Is NOT Zero Forensics and NOT Zero Deserialization:** Aligning `ClView`, `AoQ1`, `PccfV2`, `AOD2`, and Arrow Blackboard slabs to `64 B` cache lines enforces deterministic bounds checking (`0xEB10`) and reduces heap churn, not covert stealth. Wire headers and IPC slabs still have parseable formats on the wire and in memory. `Zeroize` + `core::hint::black_box` wipe Rust-owned buffers on drop, but L1/L2 CPU caches, OS page caches, speculative microarchitectural state, and allocator buffers outside the hot loop do not leave zero forensic trace.
4. **Breaches Are NOT Impossible; Penetration Testing Is NOT Obsolete:** `affidavit` shrinks the trusted computing base and enforces fail-closed typed refusals, but cannot neutralize host OS/kernel compromise, stolen signing hardware, physical fault injection, or integration bugs in host applications. Unlocked CPU frequency scaling, `FEAT_DIT` hardware behavior, and non-Ring-0 code paths still require independent penetration testing and side-channel qualification.
5. **No CMVP (FIPS 140-3) or EUCC / Common Criteria Certificate Has Been Issued Yet:** Passing internal unit tests, Wycheproof vectors, `libcrux` differential checks, and `affidavit-fips-selftest` (`6` power-up CAST checks plus `RCT`/`APT`) is engineering evidence—not accredited cryptographic module validation. Additionally, AEAD, `ML-KEM`, and `ML-DSA` power-up CASTs are not yet implemented in `affidavit-fips-selftest`, and Layer B algorithms (`FrodoKEM-1344`, `HQC-256`, `Classic McEliece`, `SLH-DSA-SHA2-256s`) remain unimplemented in Phase 0.
6. **Release, Standing, and Benchmark Limits:**
   - `ga_eligible = false`, `release_face_mode = "PAPER_FIRST_PRIVATE_IMPL"`, `foss_steward_exemption_claimed = false`; overall standing is `PARTIAL_ALIVE`.
   - Earlier retracted header-only L1 microbenchmarks (which excluded `ML-DSA-87`, `AES-256-GMAC`, and file I/O) are excluded and must not be cited. Only the standalone header-chain numbers in `papers/pqc-clm-rfc-0001/benchmark_protocol.md` are recorded as local runs; cold-cache (`F_NOCACHE`/`O_DIRECT`), full `PccfV2`/`AOD2`/`SLH-DSA` verification, peak stack depth (including `ML-DSA-87` signing/verification stack ceilings tracked for `v26.12.21`), and external laboratory timings remain unmeasured `[TARGET]`s.
   - Open workspace gaps tracked for Phase 1 / `v26.12.21`: external `graphlaw` CLI is `MISSING_LOCAL` (`GAP-APPL-12`), `affidavit_gatekeeper_verify_witness.wasm` sits at `107` decoded `unreachable` ops (`> 64`), and repository-wide dual-licensing metadata (permissive foundation crates vs. `LicenseRef-ChatmanGPT-Commercial` private crates) remains under legal reconciliation.
