#!/usr/bin/env bash
set -euo pipefail

# Hardened hermetic disassembly CT gate for gf_mul, gf_inv, lagrange_interpolate_core,
# and all 3 Drop zeroize paths (Deep Skeptic 2 fixes: JSON artifact lookup, drop_glue
# matching, x86_64 AT&T syntax, AArch64 3-operand stp).

TARGET="${1:-$(rustc -vV | awk '/^host:/ {print $2}')}"
BIN_PATH="${2:-}"

if command -v llvm-objdump >/dev/null 2>&1; then
  OBJDUMP="llvm-objdump"
elif command -v xcrun >/dev/null 2>&1 && xcrun -f llvm-objdump >/dev/null 2>&1; then
  OBJDUMP="$(xcrun -f llvm-objdump)"
else
  SYSROOT="$(rustc --print sysroot)"
  OBJDUMP="$(find "$SYSROOT" -type f -name llvm-objdump 2>/dev/null | head -n 1 || true)"
fi

if [[ -z "${OBJDUMP:-}" ]]; then
  echo "ERROR: llvm-objdump not found. Install rustup component llvm-tools." >&2
  exit 1
fi

JSON_OUT=""
DISASM_TMP=""
cleanup_disasm() {
  rm -f "${JSON_OUT:-}" "${DISASM_TMP:-}"
}
trap cleanup_disasm EXIT

if [[ -z "$BIN_PATH" ]]; then
  echo "Building affidavit-courts release audit binary for $TARGET (symbols kept)..."
  JSON_OUT="$(mktemp)"
  env -i PATH="$PATH" HOME=/tmp LC_ALL=C \
    CARGO_HOME="${CARGO_HOME:-$HOME/.cargo}" \
    RUSTUP_HOME="${RUSTUP_HOME:-$HOME/.rustup}" \
    CARGO_PROFILE_RELEASE_STRIP=none \
    cargo test --release --locked --target "$TARGET" \
      -p affidavit-courts --test shamir_courts --no-run --message-format=json > "$JSON_OUT"
  BIN_PATH="$(python3 - "$JSON_OUT" <<'PY'
import json, sys
exe = None
for line in open(sys.argv[1]):
    line = line.strip()
    if not line:
        continue
    obj = json.loads(line)
    if obj.get("reason") == "compiler-artifact" and obj.get("target", {}).get("name") == "shamir_courts" and obj.get("executable"):
        exe = obj["executable"]
print(exe or "")
PY
)"
fi

if [[ -z "$BIN_PATH" || ! -f "$BIN_PATH" ]]; then
  echo "ERROR: release binary missing at '$BIN_PATH'" >&2
  exit 1
fi

DISASM_TMP="$(mktemp)"

"$OBJDUMP" -d --demangle "$BIN_PATH" > "$DISASM_TMP"

python3 - "$TARGET" "$DISASM_TMP" <<'PY'
import re
import sys

target, disasm_path = sys.argv[1], sys.argv[2]
text = open(disasm_path, "r", encoding="utf-8", errors="replace").read()

sym_re = re.compile(r'^[0-9a-fA-F]+\s+<(.+)>:\s*$')
sections = {}
cur = None
for line in text.splitlines():
    m = sym_re.match(line)
    if m:
        cur = m.group(1)
        sections.setdefault(cur, [])
    elif cur is not None and line.strip():
        sections[cur].append(line)

def find_symbols(substr):
    return [(name, lines) for name, lines in sections.items() if substr in name]

if "aarch64" in target:
    RE_COND_BR = re.compile(
        r'\b(b(?:c)?\.(?:eq|ne|cs|hs|cc|lo|mi|pl|vs|vc|hi|ls|ge|lt|gt|le)|cbz|cbnz|tbz|tbnz|br|blr|braa|blraa|brab|blrab)\b', re.I
    )
    RE_CALL = re.compile(r'\b(bl|b)\s+', re.I)
    RE_DIV = re.compile(r'\b(udiv|sdiv)\b', re.I)
    RE_TABLE = re.compile(
        r'\b(adrp|adr|tbl|tbx|ld[1-4])\b|\bldr(?:b|h|sb|sh|sw)?\s+[^,\n]+,\s*\[[^\]]*,\s*[wx]\d+|\bldr(?:b|h|sb|sh|sw)?\s+[^,\n]+,\s*0x[0-9a-f]+|\bldur(?:b|h|sb|sh|sw)?\b',
        re.I,
    )
    RE_SPILL = re.compile(
        r'\bstr(?:b|h)?\s+[^,\n]+,\s*\[sp\b|\bstp\s+[^,\n]+,\s*[^,\n]+,\s*\[sp\b|\bstur(?:b|h)?\s+[^,\n]+,\s*\[x29\b|\bst1\b.*\[sp\b',
        re.I,
    )
    RE_ZERO = re.compile(
        r'\b(str(?:b|h)?\s+(?:wzr|xzr)|stp\s+(?:wzr|xzr),\s*(?:wzr|xzr)|stz(?:g|2g|gm)?\b|bl\s+.*(?:zeroize_bytes|memset|bzero))',
        re.I,
    )
elif "x86_64" in target:
    RE_COND_BR = re.compile(
        r'\b(j(?:e|ne|z|nz|a|ae|b|be|g|ge|l|le|c|nc|o|no|p|np|s|ns|na|nae|nb|nbe|ng|nge|nl|nle|pe|po|ecxz|rcxz|cxz)|loop(?:e|ne)?|jmpq?\s+\*|callq?\s+\*)\b',
        re.I,
    )
    RE_CALL = re.compile(r'\b(?:callq?|jmpq?)\s+', re.I)
    RE_DIV = re.compile(r'\b(div|idiv)[bwlq]?\b', re.I)
    RE_TABLE = re.compile(r'\([^)]*%rip\)|\b(?:pshufb|vpermb|vpgather\w*|xlatb?)\b|mov(?:[sz][bw]l?|[bwlq])?\s+.*\([^,)]+,', re.I)
    RE_SPILL = re.compile(r'\b(?:pushq?|v?mov(?:[bwlq]|ap[sd]|up[sd]|dq[au])?)\s+[^,\n]+,\s*(?:-?0x[0-9a-f]+)?\(%rsp\)', re.I)
    RE_ZERO = re.compile(r'\b(mov[bwlq]?\s+\$0x0,\s*[^\n]*\(|rep\s+stos|(?:callq?|jmpq?)\s+.*(?:zeroize_bytes|memset|bzero))', re.I)
else:
    print(f"ERROR: unsupported native target {target}. Use wasm-objdump for wasm32.", file=sys.stderr)
    sys.exit(2)

errors = []

def require_found(label, substr):
    matches = find_symbols(substr)
    if not matches:
        errors.append(f"0xE605 MISSING_SYMBOL: {label} ({substr}) not found in release binary")
    return matches

for label, substr in [("gf_mul", "shamir_escrow::gf_mul"), ("gf_inv", "shamir_escrow::gf_inv")]:
    for name, lines in require_found(label, substr):
        print(f"INFO: {label} [{name}] instructions={len(lines)}")
        for ln in lines:
            if RE_COND_BR.search(ln):
                errors.append(f"0xE605 BRANCH_IN_{label.upper()} [{name}]: {ln.strip()}")
            if RE_DIV.search(ln):
                errors.append(f"0xE605 DIV_IN_{label.upper()} [{name}]: {ln.strip()}")
            if RE_TABLE.search(ln):
                errors.append(f"0xE605 TABLE_LOAD_IN_{label.upper()} [{name}]: {ln.strip()}")
            if label == "gf_mul" and RE_CALL.search(ln):
                errors.append(f"0xE605 CALL_IN_GF_MUL [{name}]: {ln.strip()}")
            if label == "gf_inv" and RE_CALL.search(ln) and "gf_mul" not in ln:
                errors.append(f"0xE605 UNEXPECTED_CALL_IN_GF_INV [{name}]: {ln.strip()}")
            if label == "gf_mul" and RE_SPILL.search(ln):
                errors.append(f"0xEB0B STACK_SPILL_IN_GF_MUL [{name}]: {ln.strip()}")
            elif label == "gf_inv" and RE_SPILL.search(ln):
                # Allow standard AArch64 callee-saved prologue saves (x19..x30); fail on any other spill!
                if not re.search(r'\bstp\s+x(?:19|2[0-9]|30),\s*x(?:19|2[0-9]|30),\s*\[sp\b', ln, re.I):
                    errors.append(f"0xEB0B STACK_SPILL_IN_GF_INV [{name}]: {ln.strip()}")

for name, lines in require_found("lagrange_interpolate_core", "shamir_escrow::lagrange_interpolate_core"):
    cond_lines = []
    tbl_lines = []
    for ln in lines:
        if RE_DIV.search(ln):
            errors.append(f"0xE605 DIV_IN_LAGRANGE [{name}]: {ln.strip()}")
        if RE_TABLE.search(ln):
            tbl_lines.append(ln.strip())
        if RE_COND_BR.search(ln):
            cond_lines.append(ln.strip())
    print(f"INFO: lagrange_interpolate_core [{name}] instructions={len(lines)} cond_br={len(cond_lines)} indexed_or_adrp={len(tbl_lines)}")
    if len(cond_lines) > 7:
        errors.append(f"0xE605 UNEXPECTED_BRANCHES_IN_LAGRANGE [{name}]: count={len(cond_lines)} > 7")
    for t in tbl_lines:
        if "adrp" in t.lower() or "adr " in t.lower():
            errors.append(f"0xE605 ADRP_IN_LAGRANGE [{name}]: {t}")
        else:
            print(f"  NOTE_IDX_LOAD: {t}")

# Verify Drop zeroize survival strictly (qualified to shamir_escrow::; missing symbol FAILS CLOSED!)
# drop_glue shims may delegate via call/branch to <T as core::ops::drop::Drop>::drop, which is
# itself strictly required to retain volatile zero stores.
for ty in ["ShamirShare", "RecoveredDek", "CoeffGuard"]:
    matches = [
        (name, lines)
        for name, lines in sections.items()
        if f"shamir_escrow::{ty}" in name
        and (
            "core::ops::drop::Drop>::drop" in name
            or "core::ptr::drop_glue" in name
        )
    ]
    if not matches:
        errors.append(f"0xEB0B MISSING_DROP_SYMBOL: shamir_escrow::{ty} Drop not found in audited binary")
        continue
    drop_target = f"shamir_escrow::{ty} as core::ops::drop::Drop>::drop"
    has_drop_impl = any(drop_target in name for name, _ in matches)
    for name, lines in matches:
        zero_hits = [ln for ln in lines if RE_ZERO.search(ln)]
        is_drop_glue = (
            "core::ptr::drop_glue" in name
            and "core::ops::drop::Drop>::drop" not in name
        )
        if is_drop_glue:
            drop_delegate_hits = [
                ln for ln in lines if RE_CALL.search(ln) and drop_target in ln
            ]
            print(
                f"INFO: DROP_ZEROIZE [{name}] zero_store_hits={len(zero_hits)} "
                f"drop_delegate_hits={len(drop_delegate_hits)}"
            )
            if not zero_hits and not (drop_delegate_hits and has_drop_impl):
                errors.append(
                    f"0xEB0B ELIDED_ZEROIZE [{name}]: zero volatile zero stores and no verified delegation to <{ty} as core::ops::drop::Drop>::drop found"
                )
        else:
            print(f"INFO: DROP_ZEROIZE [{name}] zero_store_hits={len(zero_hits)}")
            if not zero_hits:
                errors.append(f"0xEB0B ELIDED_ZEROIZE [{name}]: zero volatile zero stores found")

if errors:
    print("\nFAIL: Shamir CT disassembly gate refused build:")
    for e in errors:
        print(f"  - {e}")
    sys.exit(1)

print("\nPASS: Zero tables/branches/div in gf_mul & gf_inv, zero adrp panic edges in lagrange_interpolate_core, and Drop zeroize stores retained.")
PY
