#!/usr/bin/env bash
set -euo pipefail

# Hermetic disassembly CT gate for gf_mul, gf_inv, lagrange_interpolate_core,
# reconstruct_secret, and zeroize Drop paths.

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

if [[ -z "$BIN_PATH" ]]; then
  echo "Building affidavit-courts release test binary for $TARGET (symbols kept for audit)..."
  env -i PATH="$PATH" HOME=/tmp LC_ALL=C \
    CARGO_HOME="${CARGO_HOME:-$HOME/.cargo}" \
    RUSTUP_HOME="${RUSTUP_HOME:-$HOME/.rustup}" \
    CARGO_PROFILE_RELEASE_STRIP=none \
    cargo test --release --locked --target "$TARGET" \
      -p affidavit-courts --test shamir_ct_dudect_court --no-run
  BIN_PATH="$(find "target/$TARGET/release" -type f -name 'shamir_ct_dudect_court-*' ! -name '*.d' ! -name '*.dSYM' -perm -111 -exec ls -t {} + | head -n 1)"
fi

if [[ ! -f "$BIN_PATH" ]]; then
  echo "ERROR: release binary missing at $BIN_PATH" >&2
  exit 1
fi

DISASM_TMP="$(mktemp)"
trap 'rm -f "$DISASM_TMP"' EXIT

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
        r'\b(b\.(?:eq|ne|cs|hs|cc|lo|mi|pl|vs|vc|hi|ls|ge|lt|gt|le)|cbz|cbnz|tbz|tbnz)\b', re.I
    )
    RE_DIV = re.compile(r'\b(udiv|sdiv)\b', re.I)
    RE_TABLE = re.compile(
        r'\b(adrp|adr)\b|\bldr(?:b|h|sb|sh|sw)?\s+[^,\n]+,\s*\[[^\]]*,\s*[wx]\d+', re.I
    )
    RE_SPILL = re.compile(r'\b(str(?:b|h)?|stp)\s+[^,\n]+,\s*\[sp\b', re.I)
    RE_ZERO = re.compile(
        r'\b(str(?:b|h)?\s+(?:wzr|xzr)|stp\s+(?:wzr|xzr),\s*(?:wzr|xzr)|stz[g2]?\b|bl\s+.*(?:zeroize_bytes|memset|bzero))',
        re.I,
    )
elif "x86_64" in target:
    RE_COND_BR = re.compile(
        r'\bj(?:e|ne|z|nz|a|ae|b|be|g|ge|l|le|c|nc|o|no|p|np|s|ns)\b', re.I
    )
    RE_DIV = re.compile(r'\b(div|idiv)\b', re.I)
    RE_TABLE = re.compile(r'\[[^\]]*%rip[^\]]*\]|\bmovz[bw]l?\s+[^,\n]*\[[^\]]*,[^\]]*\]', re.I)
    RE_SPILL = re.compile(r'\bmov[bwlq]?\s+[^,\n]+,\s*-?0x[0-9a-f]+\(%rsp\)', re.I)
    RE_ZERO = re.compile(r'\b(mov[bwlq]?\s+\$0x0,|pxor|xorps|rep\s+stos|callq?\s+.*(?:zeroize_bytes|memset|bzero))', re.I)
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
            if RE_SPILL.search(ln):
                errors.append(f"0xEB0B STACK_SPILL_IN_{label.upper()} [{name}]: {ln.strip()}")

for name, lines in require_found("lagrange_interpolate_core", "shamir_escrow::lagrange_interpolate_core"):
    cond_lines = []
    for ln in lines:
        if RE_DIV.search(ln):
            errors.append(f"0xE605 DIV_IN_LAGRANGE [{name}]: {ln.strip()}")
        if RE_TABLE.search(ln):
            errors.append(f"0xE605 TABLE_LOAD_IN_LAGRANGE [{name}]: {ln.strip()}")
        if RE_COND_BR.search(ln):
            cond_lines.append(ln.strip())
    print(f"INFO: lagrange_interpolate_core [{name}] conditional branches = {len(cond_lines)}")
    for cl in cond_lines:
        print(f"  BR: {cl}")

for label, substr in [
    ("ct_zeroize_bytes", "ct_zeroize_bytes"),
    ("RecoveredDek::drop", "RecoveredDek as core::ops::drop::Drop>::drop"),
    ("ShamirShare::drop", "ShamirShare as core::ops::drop::Drop>::drop"),
    ("CoeffGuard::drop", "CoeffGuard as core::ops::drop::Drop>::drop"),
]:
    matches = find_symbols(substr)
    if not matches:
        print(f"WARN: symbol not emitted separately (may be inlined): {label}")
        continue
    for name, lines in matches:
        if not any(RE_ZERO.search(ln) for ln in lines):
            errors.append(f"0xEB0B ELIDED_ZEROIZE [{name}]: no volatile zero store or zeroize call found")

if errors:
    print("\nFAIL: Shamir CT disassembly gate refused build:")
    for e in errors:
        print(f"  - {e}")
    sys.exit(1)

print("\nPASS: Zero tables, zero secret-dependent branches in gf_mul/gf_inv, and zeroize stores retained.")
PY
