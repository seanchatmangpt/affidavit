#!/usr/bin/env bash
# Unified v26.12.19 gate runner for Affidavit (AOSL 64B Arrow Blackboard, Outreach Pack, Autonomic Loop).
# Standing: PARTIAL_ALIVE | ga_eligible: false | PAPER_FIRST_PRIVATE_IMPL | foss_steward_exemption_claimed: false
#
# Runs all 8 deterministic verification gates in order and fails closed on any error.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

VALID_MIN_HEX="414f534c010000000000000000000000010000000000000040000000000000000000000000000000000000000000000000000000000000000000000000000000"

for tool in python3 cargo; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    echo "FAIL: required tool missing from PATH: $tool" >&2
    exit 2
  fi
done

for req in \
  "fixtures/arrow_blackboard_vectors.json" \
  "fixtures/autonomic_loop_vectors.json" \
  "scripts/verify_outreach_pack.py" \
  "scripts/verify_arrow_blackboard_fleet.py" \
  "scripts/verify_autonomic_loop_ecosystem.py" \
  "scripts/verify_elixir_blackboard_vectors.exs"; do
  if [ ! -f "$req" ]; then
    echo "FAIL: required file missing: $req" >&2
    exit 2
  fi
done

TOTAL_STEPS=8
step() {
  echo ""
  echo "=== [$1/${TOTAL_STEPS}] $2 ==="
}

IS_GH_CI=false
if [ "${GITHUB_ACTIONS:-}" = "true" ] || [ "${CI:-}" = "true" ]; then
  IS_GH_CI=true
fi

step 1 "Outreach pack self-test and live scan"
python3 scripts/verify_outreach_pack.py --self-test
python3 scripts/verify_outreach_pack.py

step 2 "Arrow blackboard fleet self-test and live/adapter verification"
python3 scripts/verify_arrow_blackboard_fleet.py --self-test
if [ "$IS_GH_CI" = true ]; then
  echo "INFO: CI runner detected; skipping sibling-repo --run-adapters for verify_arrow_blackboard_fleet.py"
elif python3 scripts/verify_arrow_blackboard_fleet.py --help 2>&1 | grep -q -- "--run-adapters"; then
  python3 scripts/verify_arrow_blackboard_fleet.py --run-adapters
else
  python3 scripts/verify_arrow_blackboard_fleet.py
fi

step 3 "Autonomic cybernetic loop ecosystem verification"
python3 scripts/verify_autonomic_loop_ecosystem.py --self-test
if [ "$IS_GH_CI" = true ]; then
  echo "INFO: GH CI runner detected; running verify_autonomic_loop_ecosystem.py --self-test only"
else
  python3 scripts/verify_autonomic_loop_ecosystem.py --run-adapters
fi

step 4 "Elixir blackboard vector verification"
ELIXIR_BIN=""
if command -v elixir >/dev/null 2>&1; then
  ELIXIR_BIN="$(command -v elixir)"
elif [ -x "/opt/homebrew/opt/elixir/bin/elixir" ]; then
  ELIXIR_BIN="/opt/homebrew/opt/elixir/bin/elixir"
else
  echo "FAIL: elixir absent from PATH and /opt/homebrew/opt/elixir/bin/elixir; cannot run Elixir vector verification" >&2
  exit 1
fi

"$ELIXIR_BIN" scripts/verify_elixir_blackboard_vectors.exs
if [ -f "scripts/verify_elixir_autonomic_loop_vectors.exs" ]; then
  "$ELIXIR_BIN" scripts/verify_elixir_autonomic_loop_vectors.exs
fi

step 5 "Cargo clippy (-D warnings)"
cargo clippy \
  -p affidavit-wire \
  -p affidavit-ffi-wasm \
  -p affidavit-transport-gate \
  -p affidavit-cbom \
  -p affidavit-cli \
  --locked -- -D warnings

step 6 "Cargo test workspace crates"
cargo test \
  -p affidavit-ring0 \
  -p affidavit-crypto-core \
  -p affidavit-crypto-agility \
  -p affidavit-wire \
  -p affidavit-git \
  -p affidavit-lifecycle \
  -p affidavit-cbom \
  -p affidavit-fips-selftest \
  -p affidavit-hsm-pkcs11 \
  -p affidavit-transport-gate \
  -p affidavit-ffi-wasm \
  -p affidavit-cli \
  --locked

step 7 "Cargo test all affidavit-courts suites"
cargo test \
  -p affidavit-courts \
  --locked

step 8 "CLI smoke checks (blackboard-check + affi-v26-12-18 loop-check 1 2 1 1 1)"
cargo run --quiet -p affidavit-cli --bin affi-v26-12-18 --locked -- blackboard-check "$VALID_MIN_HEX"
cargo run --quiet -p affidavit-cli --bin affi-v26-12-18 --locked -- loop-check 1 2 1 1 1

echo ""
echo "PASS: all ${TOTAL_STEPS} unified v26.12.19 gates succeeded (standing=PARTIAL_ALIVE, ga_eligible=false)"
