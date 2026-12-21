#!/usr/bin/env bash
# Unified v26.12.19 seal orchestration script for Affidavit.
# Standing: PARTIAL_ALIVE | ga_eligible: false
# Release Face: PAPER_FIRST_PRIVATE_IMPL | foss_steward_exemption_claimed: false
# Push Gate: SAC_MANUAL_PUSH_ACK=1 (fail-closed; never runs git add/commit/push)
set -euo pipefail

if [ "$#" -gt 0 ]; then
  case "$1" in
    -h|--help)
      echo "Usage: bash bin/seal_v26_12_19.sh"
      echo "Runs v26.12.19 unified gates, rules self-test/scan, receipt generation, seal verification, and stops at SAC_MANUAL_PUSH_ACK=1."
      exit 0
      ;;
    *)
      echo "REFUSED_0xE540: unexpected argument: $1" >&2
      exit 2
      ;;
  esac
fi

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

for tool in bash python3 git; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    echo "REFUSED_0xE812: required tool missing from PATH: $tool" >&2
    exit 2
  fi
done

for req in \
  "bin/verify_unified_v26_12_19.sh" \
  "fixtures/autonomic_loop_vectors.json" \
  "scripts/verify_autonomic_loop_ecosystem.py" \
  "scripts/verify_v26_12_19_rules.py" \
  "scripts/gen_v26_12_19_receipts.py" \
  "scripts/verify_v26_12_19_seal.py"; do
  if [ ! -f "$req" ]; then
    echo "REFUSED_0xE812: required script missing: $req" >&2
    exit 2
  fi
done

step() {
  echo ""
  echo "=== [$1/5] $2 ==="
}

step 1 "Unified v26.12.19 verification gates (outreach, blackboard, autonomic loop, courts, CLI smoke)"
bash bin/verify_unified_v26_12_19.sh

step 2 "v26.12.19 rules self-test and live scan"
python3 scripts/verify_v26_12_19_rules.py --self-test
python3 scripts/verify_v26_12_19_rules.py

step 3 "Generate v26.12.19 seal receipts"
python3 scripts/gen_v26_12_19_receipts.py

step 4 "v26.12.19 seal self-test and live verification"
python3 scripts/verify_v26_12_19_seal.py --self-test
python3 scripts/verify_v26_12_19_seal.py

step 5 "Honest v26.12.19 seal summary (manual push gate)"
HEAD_SHA="$(git rev-parse HEAD 2>/dev/null || echo "UNKNOWN")"
BRANCH_NAME="$(git rev-parse --abbrev-ref HEAD 2>/dev/null || echo "UNKNOWN")"
SEALED_AT_UTC="$(date -u +"%Y-%m-%dT%H:%M:%SZ")"

RECEIPT_FILES=()
shopt -s nullglob
for f in receipts/*v26_12_19* receipts/*v26.12.19* config/*v26_12_19* config/*v26.12.19*; do
  if [ -f "$f" ]; then
    RECEIPT_FILES+=("$f")
  fi
done
shopt -u nullglob

echo "------------------------------------------------------------------------"
echo "Affidavit v26.12.19 Seal Orchestration Summary"
echo "  sealed_at_utc                  : ${SEALED_AT_UTC}"
echo "  branch                         : ${BRANCH_NAME}"
echo "  head_commit                    : ${HEAD_SHA}"
echo "  standing                       : PARTIAL_ALIVE"
echo "  ga_eligible                    : false"
echo "  release_face_mode              : PAPER_FIRST_PRIVATE_IMPL"
echo "  foss_steward_exemption_claimed : false"
echo "  steps_completed                : 1 (verify_unified_v26_12_19.sh: outreach, blackboard, verify_autonomic_loop_ecosystem.py, autonomic_loop_v26_12_19_court & loop-check), 2 (verify_v26_12_19_rules.py --self-test & live), 3 (gen_v26_12_19_receipts.py), 4 (verify_v26_12_19_seal.py --self-test & live)"
if [ "${#RECEIPT_FILES[@]}" -gt 0 ]; then
  echo "  v26_12_19_artifacts_on_disk    : ${RECEIPT_FILES[*]}"
else
  echo "  v26_12_19_artifacts_on_disk    : (none matched receipts/*v26_12_19* or config/*v26_12_19*)"
fi
echo "  git_push_executed              : false"
echo "  push_gate                      : SAC_MANUAL_PUSH_ACK=1 (0xE541)"
echo "------------------------------------------------------------------------"
echo "STOPPED AT SAC_MANUAL_PUSH_ACK=1: local verification and seal receipts succeeded."
echo "No git add, git commit, or git push was performed. Operator acknowledgement (SAC_MANUAL_PUSH_ACK=1) is required before any push."
