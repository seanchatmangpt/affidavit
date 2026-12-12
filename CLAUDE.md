# affidavit — Provenance Layer Documentation

**Version:** 26.10.17  
**Project:** Receipt Assembly & Certification  
**Language:** Rust (2021 edition)  
**License:** MIT OR Apache-2.0

---

## Overview

`affidavit` implements the **Provenance Layer**: an append-only, content-addressed chain of operation-events that certify what a process did. The `affi` CLI lets you:

1. **Emit** operation-events (record what happened)
2. **Assemble** into immutable receipts (finalize the chain)
3. **Verify** receipts against a formal standard (certify without deciding)

The project's doctrine: **certify, don't decide.** The verifier checks a receipt against a format standard and never decides whether work is honest.

---

## ⚠️ Operational ground truth for coding agents (read first)

The root build situation changed — earlier docs that say "the root crate cannot compile" are now **stale**:

- The root `affidavit` crate **builds and tests**. The real published `wasm4pm-compat 26.8.7` is the admitted structural dependency; `wasm4pm` and `clnrm-core` remain fenced by local stubs via `[patch.crates-io]` in `Cargo.toml` (`stubs/`). `cargo build --all-targets` and `cargo test --all-targets` pass (counts are receipt-only — the `just validate` ladder is the gate, see CHANGELOG 26.10.16 receipts); `cargo fmt --all -- --check` passes. Run the whole validation ladder with `just validate`.
- `cargo clippy --all-targets -- -D warnings` passes too: `src/lib.rs` denies `clippy::print_stdout`, and library output routes through `src/output.rs` (via the crate-internal `outln!` / `out!` macros) instead of raw `println!`. Use `outln!` (or an `Out`) for new library output; the `clippy` CI job now blocks. Don't delete `stubs/` or the `[patch]` block to "fix" deps.
- Buildable, tested subprojects also live elsewhere: **`affidavit-core/`** (zero-dep `no_std` verifier + process mining — `cargo test` green), **`web/`** (Next.js — `npx tsc --noEmit`), **`tools/confevo/`** (Python — `python3 -m unittest`).
- **`affidavit-wasm/`** (v26.10.17) — the verifier as a WASI module with a JSON ABI, byte-compatible with `affi` (`cd affidavit-wasm && cargo test`; guide: [`docs/WASM.md`](docs/WASM.md), invariants: `affidavit-wasm/AGENTS.md`).
- Full operational map, per-area validate commands, and conventions: **[`AGENTS.md`](AGENTS.md)** (and **[`affidavit-core/AGENTS.md`](affidavit-core/AGENTS.md)** for that crate's strict invariants).

Everything below describes the *intended* `affidavit` design — treat it as the spec, not the current build state.

---

## Architecture

### High-Level Structure

```
affidavit/
├── src/
│   ├── bin/affi.rs           # CLI entrypoint
│   ├── bin/affi-shell.rs     # Interactive REPL (feature: shell)
│   ├── lib.rs                # Public API
│   ├── cli.rs                # Clap configuration (noun-verb pattern)
│   ├── chain.rs              # Receipt construction & sealing
│   ├── verifier.rs           # 7-stage certify pipeline
│   ├── types.rs              # Domain types (Event, Receipt, Verdict)
│   ├── admission.rs          # Validation gates
│   ├── registry.rs           # Compile-time verb registry (101 verbs, 11 groups)
│   ├── diag.rs               # Stable exit codes & structured diagnostics
│   ├── output.rs             # Unified Out handle (human/JSON/YAML)
│   ├── discovery.rs          # Type discovery & schema registry
│   ├── ocel.rs               # Object-Centric Event Logs integration
│   ├── handlers.rs           # Event dispatch & routing
│   ├── federation.rs         # Federation courts: the CLI seam over the evidence kernel
│   ├── standing.rs           # Ecosystem standing v2 certifier
│   ├── ecosystem.rs          # Cross-repo evidence federation certifier
│   ├── errc.rs               # Formal ERRC v1 transformation certifier
│   ├── errc_claim_assurance.rs # One-witness-per-claim assurance ledger
│   ├── lsp/                  # Language server integration
│   ├── tracing.rs            # Observable spans & telemetry
│   ├── quality.rs            # Western Electric SPC monitoring
│   ├── sbom.rs               # SBOM generation & parsing
│   ├── sbom_compliance.rs    # NTIA compliance checking
│   ├── sbom_vulnerability.rs # Vulnerability aggregation & risk
│   ├── verbs/                # 106 command implementations
│   │   ├── emit.rs           # emit — record an event
│   │   ├── assemble.rs       # assemble — finalize receipt
│   │   ├── verify.rs         # verify — certify pipeline
│   │   ├── show.rs           # show — human-readable dump
│   │   ├── inspect.rs        # inspect — detailed analysis
│   │   ├── diagnose.rs       # diagnose — troubleshoot failures
│   │   ├── doctor.rs         # doctor — env & receipt-store health check
│   │   ├── stats.rs          # stats — chain metrics
│   │   ├── graph.rs          # graph — DAG visualization
│   │   ├── replay.rs         # replay — re-execute chain
│   │   ├── model.rs          # model — type schema extraction
│   │   ├── conformance.rs    # conformance — profile checking
│   │   └── [95 more verbs across 11 groups]
│   └── [quality, sbom, 1000x, and other modules]
├── docs/
│   ├── INDEX.md              # Documentation index (this session's primary nav)
│   ├── innovation/           # 5 DX/QoL design proposals (v26.6.19 fan-out)
│   ├── roadmap/              # 10-workstream 2030 program plan
│   └── integrations/         # LSP, WASM4PM, CLNRM integration guides
├── examples/
│   ├── golden_run.sh         # Full lifecycle (emit → assemble → verify)
│   └── [other runnable examples]
├── tests/
│   └── [integration tests]
├── benches/
│   └── [Criterion benchmarks]
├── rust-boilerplate/         # Cross-repo Rust scaffolding template
├── SECURITY.md               # Security policy & disclosure
├── deny.toml                 # Supply-chain advisory checks
├── typos.toml                # Automated typo detection
├── Cargo.toml
├── README.md
└── CLAUDE.md [this file]
```

### Dependency Ecosystem

**Local dependencies** (monorepo):
- `clap-noun-verb` — CLI argument parsing (noun/verb pattern)
- `clnrm-core` — Canonicalization & normalization primitives
- `wasm4pm` — Package manager & module system
- `lsp-max` — Language server extensions

**External crates**:
- `sha2` — SHA-512 content addressing & chain hashing (no BLAKE3, v26.12.8)
- `ml-dsa` — FIPS 204 ML-DSA-87 signatures (RustCrypto). Operator law: no
  crypto algorithm is implemented in this project; every algorithm is an
  external dependency. The v26.12.8 surface in `affidavit-core` and the WASM
  artifact is CNSA 2.0 PQC^2 (ML-DSA-87, ML-KEM-1024, SHA-512, AES-256-GMAC,
  LMS verify per SP 800-208), ships unconditionally — no PQC feature
  flag — and includes the WASM artifact. Zero hand-implemented cryptography;
  KAT validation runs through the external implementation. See the
  Zero-BLAKE3 PQC^2 law section below.
- `serde` / `serde_json` — Serialization
- `anyhow` / `thiserror` — Error handling
- `linkme` — Plugin discovery
- `opentelemetry` — Observability (via feature gate)

---

## Key Concepts

### 1. The Receipt Chain

A receipt is a **SHA-512 chain of operation-events** (v26.12.8; digests shown below are illustrative and shorter than the real 64 B values):

```json
{
  "format_version": "core/v1",
  "events": [
    {
      "seq": 0,
      "event_id": "evt-0",
      "event_type": "build",
      "objects": [{"id": "repo:main", "type": "git"}],
      "commitment": "6ef47c82..."
    },
    {
      "seq": 1,
      "event_id": "evt-1",
      "event_type": "test",
      "objects": [{"id": "suite:unit", "type": "test-suite"}],
      "commitment": "a2d95f11..."
    }
  ],
  "chain_hash": "203d3bbf...",
  "profile": "core/v1"
}
```

Each event's content-address (`sha512(payload)`) is stored as `commitment`. The rolling chain hash folds each event's bytes into the next, so **any edit propagates through all later links**.

### 2. Sealing & Immutability

Receipts are **sealed** — their `_seal` field is private and only constructible via the canonical `ChainAssembler::finalize` method. This makes struct-literal construction impossible at compile time (Rust: `E0451`).

```rust
// This fails at compile-time:
let receipt = Receipt { _seal: (), ... };  // ERROR: private field

// This works (only canonical path):
let receipt = assembler.finalize()?;       // ✓
```

### 3. The Verifier: 7-Stage Pipeline

The verifier maps 1:1 to a C4 Level-3 component view:

| # | Stage | Component | Check |
|---|-------|-----------|-------|
| 1 | `decode` | decode | Receipt is present & version field parses |
| 2 | `check_format` | check_format | `format_version == "core/v1"` |
| 3 | `chain_integrity` | check_chain_integrity | Recompute rolling SHA-512; must match stored `chain_hash` |
| 4 | `continuity` | resolve_continuity | `seq` contiguous from 0; event IDs unique |
| 5 | `verify_commitments` | verify_commitments | Each commitment is a well-formed SHA-512 digest |
| 6 | `evaluate_profile` | evaluate_profile | Profile `core/v1`: each event has `event_type` & commitment |
| 7 | `emit_verdict` | emit Verdict | ACCEPT iff all stages pass; else REJECT with first failure reason |

**Exit codes:**
- `0` → ACCEPT
- `2` → REJECT

### 4. Determinism Guarantees

- **No wall-clock:** Events ordered by monotonic `seq`, not timestamps
- **Canonical JSON:** Events serialized with deterministic field ordering
- **Same inputs → same receipt:** Receipt hash is reproducible

---

## CLI Surface

The CLI exposes **101 canonical verbs** across 11 groups, defined in `src/registry.rs`. Run `affi --help` for the full list or use `affi guide search <keyword>` for fuzzy lookup.

**Verb groups:** Core · Diagnostics · Analysis · Ingestion · Compliance · Attestation · SBOM · Insights · Engineering · Tooling · Federation

### Core Commands (Noun-Verb Pattern)

Affidavit v26.10.17 provides a comprehensive CLI organized into 10 primary verb families:

**Core Provenance (11 verbs):**
`emit`, `assemble`, `verify`, `show`, `inspect`, `diagnose`, `stats`, `graph`, `replay`, `model`, `conformance`

**Emit Variants (8 verbs):**
`emit-batch`, `emit-from-cicd`, `emit-from-cloud`, `emit-from-github`, `emit-from-gitlab`, `emit-from-monitoring`, `emit-from-sbom`, `emit-from-security`

**Assemble Variants (2 verbs):**
`assemble-and-notarize`, `assemble-with-signature`

**Verify Variants (3 verbs):**
`verify-compliance`, `verify-family`, `verify-sla`

**SBOM & Supply Chain (5 verbs):**
`sbom-scan`, `sbom-attest`, `sbom-blast-radius`, `sbom-compliance`, `sbom-ntia`

**Quality & Monitoring (6 verbs):**
`monitor`, `portfolio-health`, `trend-analysis`, `variance`, `anomaly-detect`, `predict`

**Audit & Compliance (10 verbs):**
`audit`, `attest`, `notarize`, `sign`, `gdpr-proof`, `hipaa`, `pci-dss`, `soc2-audit`, `license-compliance`, `policy-enforce`

**Analysis & Troubleshooting (14 verbs):**
`causality-chain`, `dependency-matrix`, `security-debt`, `tech-debt`, `root-cause`, `explain-incident`, `find-blast-radius`, `bus-factor`, `orphaned-code`, `coverage-analysis`, `dora-metrics`, `team-velocity`, `find-slow-test`, `regression-analysis`

**Evidence Federation (8 verbs, new in v26.9.6):**
`standing certify`, `standing verify`, `ecosystem certify`, `ecosystem verify`, `errc certify`, `errc verify`, `errc assure`, `errc verify-assurance`

These are the operator surface over the federation kernel (`src/standing.rs`,
`src/ecosystem.rs`, `src/errc.rs`, `src/errc_claim_assurance.rs`) via the
adapter in `src/federation.rs`. See `docs/FEDERATION.md`.

**Developer Tools (11 verbs):**
`doctor`, `diff`, `visualize`, `catalog`, `search`, `query`, `timeline`, `profile`, `receipt-throughput`, `install-git-hook`, `test`

See `src/verbs/` for implementation details or run `affi --help` for full usage.

```bash
affi doctor [OPTIONS]
  [--receipts <path>]
  [--format {json,human}]
```
Run environment and receipt-store health checks. Reports installation status, feature availability, and chain integrity across the store. Exit codes use the stable catalog in `src/diag.rs`.

---

## Development Workflow

### Build & Test

```bash
# Build debug binary
cargo build
cargo run --bin affi -- emit --help

# Run all tests (counts are receipt-only; the gate is `just validate`)
cargo test

# Run with output
cargo test -- --nocapture

# Run specific test
cargo test verify_chain_integrity

# Benches (requires nightly or --release)
cargo bench --bench receipt_operations
```

### Run the Golden Example

```bash
# Full lifecycle: emit → assemble → verify (honest) → verify (tampered)
bash examples/golden_run.sh
```

Output shows:
- Event emission and sequencing
- Receipt assembly with content address
- 7-stage verify pipeline on clean receipt (ACCEPT)
- Tampered receipt detection (REJECT with reason)

### Key Test Patterns

**Unit tests** (`src/lib.rs`):
- Chain construction & sealing
- SHA-512 commitment verification
- Event admission gates

**Dispatch tests** (`src/handlers.rs`):
- Event routing & handler dispatch
- Type discovery & schema resolution

**E2E tests** (`tests/`):
- Full CLI pipeline
- Receipt round-trip (emit → assemble → verify)
- Tampering detection

**UI tests** (`src/cli.rs`):
- CLI argument parsing
- Error messages & output formatting

---

## Integration Points

### OCEL (Object-Centric Event Logs)

`src/ocel.rs` provides integration with OCEL standards:

```rust
use affidavit::ocel::{OcelEvent, OcelAdapter};

// Convert affidavit event to OCEL
let ocel_event = OcelAdapter::from_receipt_event(&event)?;
```

See `examples/ocel_events.rs`.

### LSP (Language Server)

`src/lsp/mod.rs` exposes receipt verification as LSP diagnostics:

- Hover over a receipt path → shows receipt summary
- Diagnostics → shows verification failures per-line
- Code actions → suggests fixes

Integrates via `lsp-max`.

### Observable Spans (Telemetry)

With the `otel` feature:

```bash
cargo build --features otel
cargo run --bin affi -- verify receipt.json
  # Emits OpenTelemetry spans to local Jaeger
```

See `examples/observable_spans.rs` for span structure.

### Type Discovery & Plugins

Via `linkme`, custom event handlers and type schemas can be discovered:

```rust
#[linkme::distributed_slice(CUSTOM_HANDLERS)]
pub static MY_HANDLER: EventHandler = EventHandler::new("my-type", handle_my_event);
```

---

## Code Conventions

### File Layout

- **Private modules** (`src/discovery.rs`): internal machinery
- **Public API** (`src/lib.rs`): re-exports & documentation
- **Verbs** (`src/verbs/*.rs`): one command per file
- **Examples** (`examples/*.rs`): runnable demonstrations
- **Tests** inline (unit) or in `tests/` (integration)

### Naming

- **Event types:** lowercase + dash (`build`, `test`, `audit-log`)
- **Object IDs:** `id:type[:qualifier]` format (`repo:main`, `suite:unit:fast`)
- **Commitment digests:** lowercase hex, no prefix
- **Receipt files:** SHA-512 hash of canonical bytes OR named `.json`

### Error Handling

- **Admission gates** (`src/admission.rs`): reject invalid events early
- **Verifier stages** (`src/verifier.rs`): fail fast, report first failure
- **CLI** (`src/cli.rs`): map internal errors to user-friendly messages

### No Unwrap Policy

All fallible operations use `Result<T, E>` with proper error propagation. Tests may use `.unwrap()` for brevity.

---

## Common Tasks

### Add a New Verb (Command)

`ontology/affi-cli.ttl` is the authoritative input (AGENTS.md §5); everything
else is a projection of it. `ggen` cannot run in every environment, so the
parity tests in `src/registry.rs` are what keep the projection honest — they
fail if you skip step 1 or step 4.

1. Declare the verb (and its arguments, and its noun if new) in
   `ontology/affi-cli.ttl`
2. Create `src/verbs/myverb.rs` with a thin `#[verb("my-verb", "mynoun")]`
   wrapper delegating to `crate::handlers::my_verb`
3. Add the `pub mod` line to `src/verbs/mod.rs` and the handler to
   `src/handlers.rs`
4. Add a `VerbEntry` to `REGISTRY` in `src/registry.rs`, add the new file to
   `VERB_SOURCES` (must stay exhaustive over `src/verbs/mod.rs`), and bump the
   pinned counts (`registry_entry_count_matches_constant`, the pinned
   `verb_count()` in `tests/docs_verb_parity.rs`)
5. Update all five completion files `completions/affi.{bash,zsh,fish,ps1,nu}`
   including each `Registry verbs: N` header (`tests/completions_drift.rs`)
6. Render `docs/reference/verbs/<verb>.md` with
   `python3 scripts/render_verb_docs.py` (`tests/docs_verb_parity.rs`)
7. Add a test that fails if the wiring is removed
8. Gates: `tests/completions_drift.rs`, `tests/docs_verb_parity.rs`,
   `tests/release_identity.rs`, then `just validate`
9. (Optional) Add an example in `examples/`

### Zero-BLAKE3 strict CNSA 2.0 PQC^2 law (v26.12.8)

- Root package stays `affidavit` (bin `affi`); root `Cargo.toml` is the
  `[workspace]` root with members `affidavit-core`, `affidavit-wasm`,
  `affidavit-gatekeeper-wasm`. Dependencies pin in `[workspace.dependencies]`
  (default-features off); nested `Cargo.lock` files are retired.
- No BLAKE3 in any crate. Digests are SHA-512, untruncated (64 B), via
  `digest::sha512` / `sha512_domain` (preimage = u64be(len(domain)) || domain
  || each part as u64be(len) || part). Merkle: leaf `sha512(0x00||d)`, node
  `sha512(0x01||l||r)`.
- SHA-256 only in `lms_sp800_208.rs`, `hc2_webauthn.rs`, `crypto_trust_sa2a.rs`.
- Removed surface: FROST, BLS aggregate, ZK range, X-Wing, SLH-DSA (reserved
  id only), ed25519, k256, bulletproofs. Do not reintroduce.
- `affidavit-core` (`no_std` + `alloc`, zero `[features]`, zero optional deps):
  `refuse` (closed `Refusal` E501..E529), `alg` (AlgId, key_id), `digest`,
  `gmac` (AES-256 GMAC, HKDF-SHA-512 epoch keys, `IvCounter`), `pqc`
  (ML-DSA-87: hedged/deterministic/external-mu), `kem` (ML-KEM-1024 with
  caller-supplied entropy), `lms_sp800_208` (LMS verify, `verify_foundry_pqc2`
  dual LMS + ML-DSA-87), `ctrt_v2` (384 B), `phi_lease` (192 B lease, lock-free
  `LeaseTable`, `ReplayWindow`), `meter` (256 B `FMUM`), `pccf` (768 B
  `PCCF0002`), `aoq1_v4` (192 B prefix), `hc2_webauthn` (AFFI-HC2 v1), `jcs`
  (duplicate keys refused, E524), `erase` (AFFI-ERASE-v1). Layouts: see
  `docs/PRD_ARD_AFFIDAVIT_V26_12_8.md`.
- Code rules: no unwrap/expect/indexing in non-test code; secrets are
  `ZeroizeOnDrop` with no `Clone`/`Copy`/`Debug`; compares via `subtle`; no
  hand-rolled crypto; public items documented.

### Extend the Verifier

1. Add a new stage struct in `src/verifier.rs`
2. Implement the `VerificationStage` trait
3. Insert into the pipeline (order matters!)
4. Update the stage table in README & this file
5. Add a unit test

### Add a Custom Event Handler

1. Create `src/handlers/myhandler.rs`
2. Implement the handler function signature
3. Register via `#[linkme::distributed_slice]` or manual registry
4. Add tests

### Integrate with New Ecosystem

1. Add dependency to `Cargo.toml`
2. Create integration module (`src/myecosystem.rs`)
3. Re-export from `src/lib.rs`
4. Add example in `examples/`
5. Document in this file (Integration Points section)

---

## Documentation Ecosystem

- **README.md** — Quick start, doctrine, CLI surface, worked example
- **CLAUDE.md** — Full project guide (this file)
- **Cargo.toml** — Package metadata, dependencies, features
- **src/lib.rs** — Public API docs & module overview
- **examples/** — Runnable demonstrations of key workflows
- **CHANGELOG.md** — Version history & breaking changes
- **LSP_MAX_INTEGRATION_*.md** — Language server integration details
- **CLNRM_INTEGRATION_*.md** — Canonicalization integration
- **WASM4PM_*.md** — Package manager integration

---

## Testing Strategy

### Test Organization

```
Unit tests (19)
├── src/chain.rs (5) — sealing, rolling hash
├── src/admission.rs (4) — gate validation
├── src/types.rs (3) — type parsing
├── src/discovery.rs (3) — schema resolution
└── src/verifier.rs (4) — stage correctness

Dispatch tests (6)
└── src/handlers.rs — handler routing

E2E tests (4)
└── tests/ — full CLI pipeline

UI tests (1)
└── src/cli.rs — argument parsing & help text
```

### Running Tests

```bash
# All tests
cargo test

# Specific test
cargo test test_chain_integrity

# With logging
RUST_LOG=debug cargo test -- --nocapture

# Single-threaded (for determinism checks)
cargo test -- --test-threads=1

# Benches
cargo bench
```

### Determinism Testing

For receipt determinism guarantees, use `--test-threads=1`:

```bash
cargo test receipt_determinism -- --test-threads=1
```

---

## Performance Characteristics

### Benchmarked Operations (see `benches/receipt_operations.rs`)

- **Emit event:** ~100µs (JSON parse + admission + sealing)
- **Assemble 100 events:** ~50ms (rolling SHA-512 computation)
- **Verify 100-event receipt:** ~75ms (full 7-stage pipeline)
- **Memory (100 events):** ~500KB (typical)

### Optimization Strategies

- **Lazy chain hashing:** Recompute only on verify, not on emit
- **Streaming JSON:** For large receipts, stream decode via `serde_json::StreamDeserializer`
- **Parallel verification:** Stages 3–6 could run in parallel (stage 7 is terminal)

---

## Troubleshooting

### Receipt Fails at `chain_integrity` Stage

**Symptom:** `chain hash mismatch`

**Cause:** Receipt was tampered with (event field modified).

**Debug:**
```bash
affi inspect receipt.json --stage chain_integrity
affi diagnose receipt.json --suggest-fixes
```

### Event Rejected at Admission Gate

**Symptom:** `emit` returns "event rejected"

**Cause:** Event violates a validation rule (e.g., object ID malformed, commitment invalid).

**Fix:**
```bash
affi diagnose receipt.json --verbose
# Check object IDs are "id:type[:qualifier]"
# Check commitments are valid SHA-512 digests (hex, 128 chars)
```

### Receipt Doesn't Verify in LSP Hover

**Symptom:** Hover on receipt path shows "failed to verify"

**Debug:**
```bash
affi verify receipt.json --format json
# Use JSON output for machine parsing; check first failure stage
```

---

## Roadmap & Future Work

- **Parallel verification:** Stages 3–6 as concurrent tasks
- **Streaming receipts:** Support event appends without re-finalization
- **Multi-profile validation:** Support multiple `core/vX` standards
- **Distributed chain:** Merkle-proof verification across shards
- **Web dashboard:** Visual receipt exploration

---

## License

MIT OR Apache-2.0

---

## References

- [FIPS 180-4 SHA-512](https://csrc.nist.gov/pubs/fips/180-4/upd1/final) — Content addressing
- [Serde](https://serde.rs/) — Serialization framework
- [OpenTelemetry](https://opentelemetry.io/) — Observability standards
- [OCEL](https://www.ocel-standard.org/) — Object-Centric Event Logs
- [C4 Model](https://c4model.com/) — Architecture diagramming

---

**Last Updated:** 2026-10-16  
**Maintained by:** Sean Chatman (xpointsh@gmail.com)

## Annealing Doctrine (repo clauses)

Global law: [[entropic-annealing-doctrine]]. Repo-specific clauses:

- **Affi is the sovereign CLI** — the CTRT wire codec, ML-DSA-87 signing,
  dossier emit/inspect, and all court-receipt verbs live here; CTT stays
  lib-only. No clap/bin surface returns to chicago-tdd-tools.
- **Every court needs a vacuity sweep** — no receipt without a positive
  control that must fire.
- **Skeptic/audit lanes do not grade their own builders** — verification
  receipts come from lanes that did not write the code under test.

## Agents

Never dispatch the built-in generic agents (`general-purpose`, `claude`,
`Explore`). Only use agents defined in `.claude/agents/`:
`court-runner`, `kd-registrar`, `wasm-abi-guard`, `release-receipt`,
`doc-surveyor` (read-only surveys). Subagent prompts always carry the
absolute repo path (`/Users/sac/affidavit`).

**Lane law**: one canonical checkout, no worktrees; lanes own disjoint
files; agents never run git state transitions — the coordinator owns
commits/tags; no `git stash` in a shared checkout.

**Receipt discipline**: a receipt embeds real command output (command,
exit, counts). A receipt with no output is SUSPECT; a claim with no
receipt is not a receipt. Standing vocabulary:
`UNKNOWN | PARTIAL_ALIVE | ALIVE | BLOCKED | BUILD_BROKEN | UNSUPPORTED`
plus typed `REFUSED_*` (AGENTS.md is the authoritative pointer; read it
before any consequential transition).

**Two-target-dir reproducibility invariant** (docs/WASM.md): the wasm
artifact is admitted only after two independent `--target-dir` builds of
the same locked inputs are byte-identical (`cmp`), then the digest is
pinned in `affidavit-wasm/registry/ARTIFACTS.sha256` and enforced by
`AFFIDAVIT_WASM=... cargo test --test registry_artifacts`. Pin drift is
`REFUSED_PIN_DRIFT` — a typed stop triggering the refresh procedure, never
a silent overwrite. Generated wasm surfaces (ffi.rs, abi_meta.rs, registry
JSONs) are ggen projections of `ontology/affi-wasm.ttl` — never hand-edit.
