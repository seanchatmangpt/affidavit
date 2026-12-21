# affidavit

`affidavit` is a deterministic cryptographic provenance engine. It assembles, seals, and
certifies append-only, content-addressed SHA-512 chains (64-byte digests, 128 lowercase hex characters) of
operation-events, called receipts,
so a verifier can check a witness against a format standard rather than judge intent
(`Cargo.toml` `[package] description`; `AGENTS.md` "Mission"). The crate version at HEAD is
26.10.17 (`Cargo.toml` `[package] version`), dual-licensed MIT OR Apache-2.0
(`LICENSE-MIT`, `LICENSE-APACHE`).

## Doctrine: certify, don't decide

The operating contract states the doctrine in one line: "Certify, don't decide" (`AGENTS.md`).
A verifier does not look for intent; it checks a receipt against a formal standard and returns
an atomic `ACCEPT` or `REJECT`. The long-form explanation is `docs/explanation/CERTIFY_DONT_DECIDE.md`.
The lifecycle and pipeline walkthrough is `docs/architecture.md`; both are indexed from `docs/README.md`.

## The 7-stage certify pipeline

`src/verifier.rs` runs seven stages in order and emits the verdict only after every prior stage passes:

1. `decode`: the receipt is structurally present and its version parses.
2. `check_format`: the format version equals the standard this verifier knows.
3. `chain_integrity`: the recomputed rolling chain hash equals the stored chain hash.
4. `continuity`: sequence numbers strictly increase from 0 with no gaps and unique ids.
5. `verify_commitments`: every event carries a well-formed commitment.
6. `evaluate_profile`: the CoreV1 profile checks event type and commitment presence.
7. `emit_verdict`: `ACCEPT` iff all prior stages passed.

Typed rejections in the same file include `EVIDENTIARY_CHAIN_GAP_DETECTED (FRCP-37E)` and
`UNLAWFUL_RECORD_EXPUNCTION (ABA-3.4A)`. The legacy 352-byte CTRT v1 wire format is retired in
`v26.12.8`; `src/wire_ctrt.rs` only rejects retired v1 headers (`LegacyV1Retired` / `E50E`) and
delegates live tokens to `affidavit_core::ctrt_v2` (384 B).

## CLI surface

The `affi` binary (`src/bin/affi.rs`) is a noun-verb CLI. At HEAD the registry holds 113 canonical verbs
across 14 nouns and 11 groups; the previous README's figures of 100 and 107 are stale. Evidence:

- `tests/docs_verb_parity.rs` (`docs_verb_parity_registry_is_100_verbs`) pins `verb_count() == 113`
  (107 pre-v26.12.8 plus the aod verbs and six PQC^2 verbs). The test name still says 100; the pin is 113.
- `ontology/affi-cli.ttl` is the authoritative input; its verb-individual count is re-derived by the parity
  tests, not asserted by this README.
- `VerbGroup` in `src/registry.rs` has 11 variants.

Shell completions for bash, zsh, fish, PowerShell, and Nushell live in `completions/` and are held to
the registry by `tests/completions_drift.rs`. The core loop as driven by `examples/golden_run.sh`:

```bash
affi receipt emit --type seed --object art1:artifact:input --payload payload_a.txt
affi receipt assemble --out receipt.json
affi receipt verify receipt.json        # exit 0 = ACCEPT, 2 = REJECT
```

Statutory nouns include `legal-hold`, `restitution`, and `certificate`; the `aod` noun
(`seal`, `verify`, `witness`, `rotate`, `fold`) arrived with the Zero-String Sealed AOD work
(`src/registry.rs`; commits 55cf4a3 and 5c11dd8). Federation nouns `standing`, `ecosystem`, and
`errc` are documented in `docs/FEDERATION.md`.

## Crates

The root `Cargo.toml` declares no `[workspace]`; each sub-crate is its own standalone workspace
(`affidavit-wasm/README.md` "Standalone crate (own `[workspace]`)").

| Crate | Role | Evidence |
| --- | --- | --- |
| `affidavit` (root) | `affi` CLI and receipt library; default features `core`, `slsa-offline` | `Cargo.toml` `[features]` |
| `affidavit-core` | `#![no_std]`, `#![forbid(unsafe_code)]` reference verifier; implements no crypto of its own | `affidavit-core/README.md`, `affidavit-core/Cargo.toml` |
| `affidavit-wasm` | WASI module exposing the verifier over a JSON ABI; pinned at 721883 bytes | `affidavit-wasm/registry/ARTIFACTS.sha256` |
| `affidavit-gatekeeper-wasm` | Ed25519 `verify_witness`-only cdylib for the air-gapped gatekeeper; 28673 bytes | `affidavit-gatekeeper-wasm/registry/ARTIFACTS.sha256` |
| `affidavit-transparency` | RFC 9162 Merkle transparency log and RFC 8785 JCS framing, without the PQC dependency closure | `affidavit-transparency/Cargo.toml` |

The previous README pinned `affidavit-wasm` at 718,736 bytes. The pin at HEAD is 721883 bytes,
sha256 `d7ef2615...b8798` (`affidavit-wasm/registry/ARTIFACTS.sha256`); the `assert_pin`
harness described in that file's header panics on any size or digest mismatch.

Post-quantum primitives (ML-DSA-87, ML-KEM-1024, SLH-DSA via the `ml-dsa`, `slh-dsa`, `ml-kem`
crates; LMS per SP 800-208, verified against RFC 8554 vectors) are unconditional dependencies of `affidavit-core` and `affidavit-wasm`
(`affidavit-core/Cargo.toml`, `affidavit-wasm/Cargo.toml`). In the root crate they sit behind the
`crypto-trust` feature (`Cargo.toml` `[features] crypto-trust`;
`#[cfg(feature = "crypto-trust")]` in `src/lib.rs`). The design note is `docs/CRYPTO_TRUST_PLANE.md`.

ML-DSA-87 signing in `affidavit-core/src/pqc.rs` is deterministic with external-mu; `SignMode::Hedged`
returns a typed `Unsupported` refusal (the pinned `ml-dsa 0.1.2` has no caller-randomizer API), so no
signer in this tree is hedged. The v26.12.8 receipt seal is made with an ephemeral ML-DSA-87 key: it
attests integrity of the receipt file, not signer identity.

## Building

The toolchain is pinned to `nightly-2026-08-12` (`rust-toolchain.toml`). The root crate's
`wasm4pm-compat` dependency is a path dependency on the sibling checkout `../wasm4pm-contracts`
(`Cargo.toml` `[dependencies] wasm4pm-compat`), so a lone checkout without that sibling cannot
resolve. `CONTRIBUTING.md` ("Honest build note") records that the root crate's compile, test, and
lint steps fail in that situation, while the rustfmt check and the `web/` app are the runnable
checks; `scripts/bootstrap.sh` is the documented entry point for a sibling-gated setup. The root
`justfile` header states that the root crate compiles and tests with `clnrm-core` fenced by
`stubs/` through `[patch.crates-io]`. This sweep did not invoke any toolchain, so no compile or
test outcome is asserted here; see `CONTRIBUTING.md` "Building" and `justfile` for the commands.

The full verification ladder is the `validate` recipe in the root `justfile`. It chains
`errc-court`, `fmt-check`, `build`, `test`, `doctest`, `clippy`, `completions`, `core-validate`,
`golden`, `wasm-build`, and `wasm-test`. CI runs per-crate workflows for the root, `affidavit-core`,
`affidavit-wasm`, and `affidavit-gatekeeper-wasm` under `.github/workflows/`.

## Documentation map

- `docs/README.md`: hub for architecture, glossary, tutorials, how-to guides, and reference pages.
- `docs/reference/VERB_REGISTRY.md`: per-verb reference. Its "100 Verbs" title lags the 113-verb registry.
- `docs/WASM.md`: host integration for the WASI module. Its 718736 B figure lags the 721883 B pin.
- `docs/reference/CAPABILITY_REGISTER.md` and `docs/reference/CLI_VACUITY_AUDIT_26_10_17.md`: backlog.
- `HANDWRITTEN.md`: the ledger admitting hand-written code outside the generator path.
- `REPRESENTATION_MAP.md`: the rule that the `web/` Next.js app renders only tool-captured data.
- `SECURITY.md`, `CONTRIBUTING.md`, `AGENTS.md`, `CLAUDE.md`: policy and agent operating contract.
- `js/npm/`: the `@seanchatmangpt/affidavit` npm package (`js/npm/README.md`).
- `thesis/`, `praxis/`, `tools/`, `benches/`: long-form writing, the house-style kit,
  `confevo` feature-flag optimizer (`tools/confevo/README.md`), and criterion benches.

## Repository status

active. HEAD is 59265667921cfe4de6525099aa7756a434f6d372 (`git rev-parse HEAD`), last commit
2026-12-06 (`git log -1 --format=%cI`), two days before this sweep on 2026-12-08;
`git log --since='30 days ago' --oneline | wc -l` -> 24. The tree tracks 1300 files
(`git ls-tree -r --name-only HEAD | wc -l`). `README.md` was last changed 2026-11-09
(`git log -1 --format=%cI -- README.md`). The owner is first-party
(`Cargo.toml` `repository = "https://github.com/seanchatmangpt/affidavit"`).

`STATUS.md` (dated 2026-11-09) records the full ladder as UNVERIFIED, the BLS rogue-key claim as
BLOCKED (capability register row 82), and Secure Enclave live KATs as PARTIAL_ALIVE. `ROADMAP.md`
carries the same open items; `CHANGELOG.md` is the release history, latest section 26.10.17.

### v26.12.8 (Zero-BLAKE3 strict CNSA 2.0 PQC^2) measured status, 2026-12-08

Working tree on top of HEAD e3f742d (uncommitted; the receipt is not bound to a clean SHA):
`cargo test --workspace` -> 1850 passed, 0 failed, 8 ignored; DoD gates 18 of 20 pass (gates 17 and 18
fail). Courts include real Wycheproof and RFC vectors. Not done: sibling-repo work (`ash_a2a`, `loupe`,
BEAM leg of court 6, Affidavit-backed `:strict` broker); `PQC^2` CNSA mapping, 902(13)/(14) bundle and
SBOM regeneration are not gated. The receipt is `receipts/affidavit_v26.12.8_dod_receipt.json`,
sealed by an ephemeral key; it carries no gate exit code or log hash, and its replay log lived in
`/tmp`. Overall standing of the release: PARTIAL.

## v26.12.19 Unification & Verification

- **Standing & Release Face:** `PARTIAL_ALIVE`, `ga_eligible = false`, `PAPER_FIRST_PRIVATE_IMPL`,
  `foss_steward_exemption_claimed = false` ([docs/UNIFICATION_V26_12_19.md](docs/UNIFICATION_V26_12_19.md)).
- **Single-Source-of-Truth Topology:** Unifies the canonical `64 B` little-endian `AOSL` Arrow
  Blackboard header (`affidavit-wire::ArrowSlabHeader`, failing closed with `0xEB10` / `60176`,
  with `192 B` `AoQ1 v4`, `768 B` `PccfV2`, and `4,800 B` `AOD2` companion frames) across
  `affidavit-ffi-wasm`, `affidavit-core`, `affidavit-transport-gate`, `affidavit-cbom`,
  `affidavit-cli`, the `outreach` pipeline, and `10` wired sibling adapters (`avec-git` and
  standalone `temprun` remain `MISSING`). See
  [docs/UNIFICATION_V26_12_19.md](docs/UNIFICATION_V26_12_19.md).
- **ABI Reference & Tutorial:**
  - [docs/reference_v26_12_19_abi.md](docs/reference_v26_12_19_abi.md) — `v26.12.19` ABI reference
  - [docs/tutorial_unified_v26_12_19.md](docs/tutorial_unified_v26_12_19.md) — `v26.12.19` unified tutorial
  - [docs/outreach/README.md](docs/outreach/README.md) — pre-send outreach signal pack index
    (human review required; automated checks certify conformance only)
- **Verification & Sealing Entry Points:**
  - `just unify-gate` (`justfile` -> `bin/verify_unified_v26_12_19.sh`): runs the 7-step fail-closed
    gate across outreach pack hygiene, Arrow Blackboard fleet and Elixir parity vectors, workspace
    `cargo clippy` / `cargo test`, `affidavit-courts`, and `affidavit-cli blackboard-check`.
  - [bin/seal_v26_12_19.sh](bin/seal_v26_12_19.sh) — `v26.12.19` release sealing script.

## License

Dual-licensed under MIT or Apache-2.0 (`LICENSE-MIT`, `LICENSE-APACHE`; `Cargo.toml` `license`).
