# justfile — convenient task runner for the affidavit repo.
#
# Run `just` (or `just --list`) to see available recipes.
#
# The root crate builds and tests. The real published wasm4pm-compat v26.8.7 is
# the admitted structural dependency; `wasm4pm` and `clnrm-core` remain fenced by
# local stubs via `[patch.crates-io]` (see `stubs/`). Do not delete the stubs or
# the patch block to "fix" dependencies — a stub is a named capability boundary.
#
# `validate` runs the AGENTS.md §6 verification ladder in cheapest-first order.

# Default: list all available recipes.
default:
    @just --list

# --- the verification ladder (AGENTS.md §6) ---------------------------------

# Run the full ladder, cheapest high-information court first. This is the gate.
validate: errc-court chicago-purity fmt-check build test doctest clippy completions core-validate golden wasm-build wasm-test gatekeeper-wasm-test deny
    @echo "validate: every court passed"

# Supply-chain policy (deny.toml): advisories, licenses, bans (zero-BLAKE3), sources.
deny:
    cargo deny check

# Exact-head ERRC fast court unit tests (cheapest court, no Rust build; requires Python >= 3.11 for tomllib).
errc-court:
    @py=""; \
    for cand in python3 /opt/homebrew/bin/python3 /usr/local/bin/python3; do \
        if command -v "$cand" >/dev/null 2>&1 && "$cand" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)' 2>/dev/null; then \
            py="$cand"; break; \
        fi; \
    done; \
    if [ -z "$py" ]; then \
        echo "errc-court: Python >= 3.11 required (for stdlib tomllib)" >&2; exit 1; \
    fi; \
    "$py" -m unittest discover -s scripts/tests -p 'test_ci_errc.py'

# Stage 3 CHICAGO-RATCHET: test-purity verifier (no Rust build).
chicago-purity:
    python3 scripts/verify_chicago_test_purity.py --self-test
    python3 scripts/verify_chicago_test_purity.py --json \
        --scope courts/affidavit-courts/tests \
        --scope tests/chicago_courts.rs

# Check Rust formatting without modifying files.
fmt-check:
    cargo fmt --all -- --check

# Format all Rust code in place.
fmt:
    cargo fmt --all

# Build every target of every workspace member (root, core, wasm, gatekeeper-wasm).
build:
    cargo build --workspace --all-targets

# Run the test suite across every target of every workspace member.
test:
    cargo test --workspace --all-targets

# Run documentation tests.
doctest:
    cargo test --workspace --doc

# Lint with warnings denied. This is a blocking CI gate.
clippy:
    cargo clippy --workspace --all-targets -- -D warnings

# --- end-to-end smoke -------------------------------------------------------

# Receipt lifecycle smoke test: emit -> assemble -> verify (honest and tampered).
golden:
    bash examples/golden_run.sh

# Re-mint the affidavit-wasm golden/tampered fixtures for the current version
# (docs/WASM.md "Regenerate the fixture on every version bump"). Refuses with
# REFUSED_VERSION_MISMATCH when CHANGELOG.md lacks a `## [<version>]` section.
golden-mint:
    python3 scripts/golden_receipt.py mint

# Verification-only genesis-drift court: fails when the web lane's hand-typed
# genesis seed literals (web/lib/verify-client.ts, web/app/visualizer/model.ts)
# do not match the current version's `affidavit-v<version>-genesis`. Never
# edits web/.
check-genesis:
    python3 scripts/golden_receipt.py check-genesis

# Consolidated CLI E2E court: AOD, lifecycle, leases, standing, ecosystem, and ERRC through `affi`.
federation:
    cargo test --test chicago_courts -- chicago_cli_e2e_court

# --- web (self-contained Next.js app, Node 22) -----------------------------

# Start the Next.js dev server.
web-dev:
    cd web && npm run dev

# Clean install + production build of the web app.
web-build:
    cd web && npm ci && npm run build

# Type-check the web app (no ESLint config in this repo; tsc is the gate).
web-check:
    cd web && npx tsc --noEmit

# --- sibling evidence lanes -------------------------------------------------

# The no_std, SHA-512-only core verifier crate (workspace member; the crate has no
# cargo features, so there is a single plane).
core-test:
    cd affidavit-core && cargo test

# Full core-crate gate: tests, no-default build, lint, fmt, doc build.
core-validate: core-test core-no-default core-clippy core-fmt-check core-doc

# Prove the verifier builds with default features off (no-allocator verify path).
# affidavit-core/src/profile.rs requires exactly one profile feature (neither trips 0xE824).
core-no-default:
    cd affidavit-core && cargo build --no-default-features --features profile-cnsa2-nss

# Lint the core crate on its own, with and without default features.
core-clippy:
    cd affidavit-core && cargo clippy --all-targets -- -D warnings
    cd affidavit-core && cargo clippy --no-default-features --features profile-cnsa2-nss -- -D warnings

# Formatting for the core crate on its own.
core-fmt-check:
    cd affidavit-core && cargo fmt --all -- --check

# Core doc build must be warning-free.
core-doc:
    cd affidavit-core && RUSTDOCFLAGS="-D warnings" cargo doc --no-deps

# The stdlib-only Python genetic Cargo-feature optimizer.
confevo-test:
    cd tools/confevo && python3 -m unittest

# Build the WebAssembly module (wasm32-wasip1) -> affidavit-wasm/target/.../affidavit_wasm.wasm
wasm-build:
    cd affidavit-wasm && cargo build --lib --target wasm32-wasip1 --profile wasm

# Native unit tests + the compiled module driven in a real wasm runtime.
wasm-test:
    cd affidavit-wasm && cargo test

# Slim gatekeeper WASM, ABI 2 (does NOT touch the affidavit-wasm fat pin).
# Crate: affidavit-gatekeeper-wasm. Emits dist + SHA-512 ARTIFACTS pin; size court <= 256000.
# Requires the pinned binaryen release (version_112); other wasm-opt builds are refused.
gatekeeper-wasm-build:
    ./scripts/gatekeeper_wasm_build.sh

# Fail-closed <=256000 court against the gatekeeper artifact (or AFFIDAVIT_GATEKEEPER_WASM),
# including the artifact-to-source binding recorded in artifact-pin.json.
gatekeeper-wasm-size-court:
    cd affidavit-gatekeeper-wasm && cargo test --locked --test size_court -- --nocapture

# Native unit tests, positive-control foundry/presence vectors, then the size court.
gatekeeper-wasm-test:
    cd affidavit-gatekeeper-wasm && cargo test --locked --lib --test foundry_positive
    just gatekeeper-wasm-size-court

# --- shell completions --------------------------------------------------------

# Regenerate completions/affi.{bash,zsh,fish} from src/registry.rs.
# Deterministic: same registry -> byte-identical files.
# `tests/witness_and_receipt_courts.rs` (`mod completions_drift`) fails when a
# verb is added without running this.
completions:
    python3 scripts/generate_completions.py

# --- mutation court (crypto trust surface) -----------------------------------

# Targeted cargo-mutants regression court over the crypto-critical files.
# Crypto is unconditional by law and external: ML-DSA-87 / ML-KEM-1024 via the
# `ml-dsa` / `ml-kem` crates (affidavit-core/src/crypto_primitives.rs: `pqc`, `kem`),
# SHA-512 digests via `sha2` (`digest`), AES-256-GCM GMAC via `aes-gcm` (`gmac`),
# LMS SP 800-208 verify (`lms_sp800_208`), and wire/signature verification
# (affidavit-core/src/wire_formats.rs). No BLAKE3, no feature flags, no hand-rolled
# primitives. The mutation baseline in mutations/BASELINE.json predates this surface:
# re-measure before quoting any count.
mutate-crypto:
    cd affidavit-core && cargo mutants \
        --file src/crypto_primitives.rs \
        --file src/wire_formats.rs \
        --timeout 300 \
        -j 4

# --- unified blackboard & outreach gates ------------------------------------

# Canonical 64-byte AOSL Arrow Blackboard fleet verification (self-test + adapters).
blackboard-fleet:
    python3 scripts/verify_arrow_blackboard_fleet.py --self-test
    python3 scripts/verify_arrow_blackboard_fleet.py --run-adapters

# Outreach signal pack verification (anti-vacuity self-test + live scan).
outreach-verify:
    python3 scripts/verify_outreach_pack.py --self-test
    python3 scripts/verify_outreach_pack.py

# Unified verification gate (v26.12.19).
unify-gate:
    bash bin/verify_unified_v26_12_19.sh
