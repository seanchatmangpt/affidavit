#!/usr/bin/env bash
set -euo pipefail

# Honest disassembly CT gate for affidavit-ring0 (crates/affidavit-ring0/src/lib.rs).
# Modeled on bin/check_shamir_ct_disasm.sh.
#
# Standing: PARTIAL_ALIVE, ga_eligible=false, SHA-512-CHAIN-PHASE0.
# Exit codes (zero fake PASS):
#   0  PASS       — all required + inline-declared symbols verified clean with zero findings
#   1  FAIL       — hard CT violation (div/adrp/elided zeroize/missing required symbol/source hygiene)
#   2  ERROR      — missing llvm-objdump, missing source file, or unsupported target arch
#   3  NOT_BUILT  — no compiled affidavit-ring0 release artifact found (read-only; no auto-rebuild)
#   4  PARTIAL    — compiled artifact audited without hard failure, but inlined/generic symbols
#                   are absent from the artifact and/or compiler caveats (branches/SIMD/unrelocated
#                   .rlib calls) remain open

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
SRC_PATH="$REPO_ROOT/crates/affidavit-ring0/src/lib.rs"

TARGET="${1:-$(rustc -vV | awk '/^host:/ {print $2}')}"
ARTIFACT_PATH="${2:-}"

if [[ ! -f "$SRC_PATH" ]]; then
  echo "ERROR: source file missing at '$SRC_PATH'" >&2
  exit 2
fi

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
  exit 2
fi

# Locate prebuilt release artifact read-only (never auto-build or fake PASS).
if [[ -z "$ARTIFACT_PATH" ]]; then
  ARTIFACT_PATH="$(
    find "$REPO_ROOT/target/$TARGET/release" \
      \( -path "*/build/affidavit-ring0/*/out/libaffidavit_ring0-*.rlib" \
         -o -path "*/deps/libaffidavit_ring0-*.rlib" \) \
      -type f 2>/dev/null | sort | tail -n 1 || true
  )"
fi

if [[ -z "$ARTIFACT_PATH" || ! -f "$ARTIFACT_PATH" ]]; then
  echo "NOT_BUILT: no compiled affidavit-ring0 release artifact found for target '$TARGET'"
  echo "  checked: $REPO_ROOT/target/$TARGET/release/{build/affidavit-ring0/*/out,deps}/libaffidavit_ring0-*.rlib"
  echo "  source:  $SRC_PATH (source-only audit cannot prove compiled CT properties)"
  echo "  hint:    build with 'cargo build --release --locked --target $TARGET -p affidavit-ring0' or pass artifact path as arg 2"
  echo "STANDING: NOT_BUILT (PARTIAL_ALIVE, ga_eligible=false, SHA-512-CHAIN-PHASE0)"
  exit 3
fi

DISASM_TMP=""
RELOC_TMP=""
cleanup_disasm() {
  rm -f "${DISASM_TMP:-}" "${RELOC_TMP:-}"
}
trap cleanup_disasm EXIT

DISASM_TMP="$(mktemp)"
RELOC_TMP="$(mktemp)"

"$OBJDUMP" -d --demangle "$ARTIFACT_PATH" > "$DISASM_TMP"
"$OBJDUMP" -r --demangle "$ARTIFACT_PATH" > "$RELOC_TMP" 2>/dev/null || true

IS_RLIB=0
if [[ "$ARTIFACT_PATH" == *.rlib ]]; then
  IS_RLIB=1
fi

python3 - "$TARGET" "$SRC_PATH" "$ARTIFACT_PATH" "$IS_RLIB" "$DISASM_TMP" "$RELOC_TMP" <<'PY'
import re
import sys

target, src_path, artifact_path, is_rlib_str, disasm_path, reloc_path = sys.argv[1:7]
is_rlib = is_rlib_str == "1"

print(f"INFO: target={target}")
print(f"INFO: source={src_path}")
print(f"INFO: artifact={artifact_path} (rlib={is_rlib})")

# --- 1. Source hygiene checks (strip // comments, verify crate attributes & bans) ---
src_text = open(src_path, "r", encoding="utf-8", errors="replace").read()
code_lines = []
for lineno, raw in enumerate(src_text.splitlines(), 1):
    # Strip line comments naively (sufficient for Rust attribute/import scan).
    stripped = re.sub(r'//.*$', '', raw).strip()
    if stripped:
        code_lines.append((lineno, stripped))

errors = []
warnings = []

code_joined = "\n".join(line for _, line in code_lines)
for req_attr in ("#![no_std]", "#![forbid(unsafe_code)]"):
    if req_attr not in code_joined:
        errors.append(f"0xE605 MISSING_CRATE_ATTR: {req_attr} not found in {src_path}")

for lineno, line in code_lines:
    if re.search(r'\bunsafe\s*(?:\{|fn\b|impl\b|trait\b|extern\b)', line):
        errors.append(f"0xE605 UNSAFE_CODE_IN_RING0: {src_path}:{lineno}: {line}")
    if re.search(r'\b(?:core|std)::arch\b', line):
        errors.append(f"0xE605 SIMD_INTRINSIC_IMPORT: {src_path}:{lineno}: {line}")
    if re.search(r'\b(?:f32|f64)\b', line):
        errors.append(f"0xE605 FLOAT_TYPE_IN_RING0: {src_path}:{lineno}: {line}")

# --- 2. Disassembly parsing ---
text = open(disasm_path, "r", encoding="utf-8", errors="replace").read()
reloc_text = open(reloc_path, "r", encoding="utf-8", errors="replace").read()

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
        r'\b(b(?:c)?\.(?:eq|ne|cs|hs|cc|lo|mi|pl|vs|vc|hi|ls|ge|lt|gt|le)|cbz|cbnz|tbz|tbnz|br|blr|braa|blraa|brab|blrab)\b',
        re.I,
    )
    RE_CALL = re.compile(r'\b(bl|b)\s+', re.I)
    RE_DIV = re.compile(r'\b(udiv|sdiv)\b', re.I)
    RE_TABLE = re.compile(
        r'\b(adrp|adr|tbl|tbx|ld[1-4])\b|\bldr(?:b|h|sb|sh|sw)?\s+[^,\n]+,\s*\[[^\]]*,\s*[wx]\d+|\bldr(?:b|h|sb|sh|sw)?\s+[^,\n]+,\s*0x[0-9a-f]+|\bldur(?:b|h|sb|sh|sw)?\b',
        re.I,
    )
    RE_SIMD = re.compile(
        r'\b(movi|orr\.\d+[bhsd]|and\.\d+[bhsd]|eor\.\d+[bhsd]|cmeq\.\d+[bhsd]|umaxv|uaddlv|addv|ld1|st1|tbl|tbx)\b|\bv[0-9]+\.\d+[bhsd]',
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
    RE_TABLE = re.compile(
        r'\([^)]*%rip\)|\b(?:pshufb|vpermb|vpgather\w*|xlatb?)\b|mov(?:[sz][bw]l?|[bwlq])?\s+.*\([^,)]+,',
        re.I,
    )
    RE_SIMD = re.compile(r'\b(v?p(?:and|or|xor|cmpeq|add|sub|movdqu|movdqa)\w*|%xmm\d+|%ymm\d+|%zmm\d+)\b', re.I)
    RE_SPILL = re.compile(
        r'\b(?:pushq?|v?mov(?:[bwlq]|ap[sd]|up[sd]|dq[au])?)\s+[^,\n]+,\s*(?:-?0x[0-9a-f]+)?\(%rsp\)',
        re.I,
    )
    RE_ZERO = re.compile(
        r'\b(mov[bwlq]?\s+\$0x0,\s*[^\n]*\(|rep\s+stos|(?:callq?|jmpq?)\s+.*(?:zeroize_bytes|memset|bzero))',
        re.I,
    )
else:
    print(f"ERROR: unsupported native target {target}. Use wasm-objdump for wasm32.", file=sys.stderr)
    sys.exit(2)

ring0_syms = sorted(name for name in sections if "affidavit_ring0" in name)
print(f"INFO: standalone_ring0_symbols={len(ring0_syms)}")
for name in ring0_syms:
    print(f"  SYM: {name} (instructions={len(sections[name])})")

if is_rlib and reloc_text:
    warnings.append("UNRELOCATED_RLIB: branch/call relocations in .rlib are unresolved until linked into a binary")

def require_found(label, substr):
    matches = find_symbols(substr)
    if not matches:
        errors.append(f"0xE605 MISSING_SYMBOL: {label} ({substr}) not found in audited artifact")
    return matches

# --- 3. Audit standalone ct_wire symbols ---
for label, substr, max_loop_br in [
    ("ct_page_mux_4096", "affidavit_ring0::ct_wire::ct_page_mux_4096", 1),
    ("ct_eq_slice", "affidavit_ring0::ct_wire::ct_eq_slice", 0),
    ("ct_zero_pad_check", "affidavit_ring0::ct_wire::ct_zero_pad_check", 0),
]:
    for name, lines in require_found(label, substr):
        cond_lines = [ln.strip() for ln in lines if RE_COND_BR.search(ln)]
        div_lines = [ln.strip() for ln in lines if RE_DIV.search(ln)]
        adrp_lines = [
            ln.strip() for ln in lines
            if RE_TABLE.search(ln) and re.search(r'\b(adrp|adr)\b|\(%rip\)', ln, re.I)
        ]
        simd_lines = [ln.strip() for ln in lines if RE_SIMD.search(ln)]
        spill_lines = [ln.strip() for ln in lines if RE_SPILL.search(ln)]
        call_lines = [ln.strip() for ln in lines if re.search(r'\b(?:bl|callq?)\s+', ln, re.I)]
        print(
            f"INFO: {label} [{name}] instructions={len(lines)} "
            f"cond_br={len(cond_lines)} div={len(div_lines)} adrp={len(adrp_lines)} "
            f"simd={len(simd_lines)} spill={len(spill_lines)} call={len(call_lines)}"
        )
        for ln in div_lines:
            errors.append(f"0xE605 DIV_IN_{label.upper()} [{name}]: {ln}")
        for ln in adrp_lines:
            errors.append(f"0xE605 ADRP_IN_{label.upper()} [{name}]: {ln}")
        if call_lines:
            errors.append(f"0xE605 CALL_IN_{label.upper()} [{name}]: count={len(call_lines)}")
        if len(cond_lines) > max_loop_br:
            warnings.append(
                f"0xE605 BRANCH_IN_{label.upper()} [{name}]: count={len(cond_lines)} > {max_loop_br} "
                f"(first: {cond_lines[0]})"
            )
        if simd_lines:
            warnings.append(
                f"AUTO_VECTORIZED_SIMD_IN_{label.upper()} [{name}]: hits={len(simd_lines)} "
                f"(first: {simd_lines[0]})"
            )

# --- 4. Audit hash wrappers & Digest64 Drop zeroize survival ---
for label, substr, require_zero_stores in [
    ("sha512_digest", "affidavit_ring0::hash::sha512_digest", False),
    ("hmac_sha512", "affidavit_ring0::hash::hmac_sha512", True),
]:
    for name, lines in require_found(label, substr):
        div_lines = [ln.strip() for ln in lines if RE_DIV.search(ln)]
        zero_hits = [ln.strip() for ln in lines if RE_ZERO.search(ln)]
        cond_lines = [ln.strip() for ln in lines if RE_COND_BR.search(ln)]
        simd_lines = [ln.strip() for ln in lines if RE_SIMD.search(ln)]
        print(
            f"INFO: {label} [{name}] instructions={len(lines)} "
            f"cond_br={len(cond_lines)} div={len(div_lines)} simd={len(simd_lines)} "
            f"zero_store_hits={len(zero_hits)}"
        )
        for ln in div_lines:
            errors.append(f"0xE605 DIV_IN_{label.upper()} [{name}]: {ln}")
        if require_zero_stores and not zero_hits:
            errors.append(f"0xEB0B ELIDED_ZEROIZE [{name}]: zero volatile zero stores found in hmac_sha512")

drop_matches = [
    (name, lines)
    for name, lines in sections.items()
    if "affidavit_ring0::hash::Digest64" in name
    and ("core::ops::drop::Drop>::drop" in name or "core::ptr::drop_glue" in name)
]
if not drop_matches:
    errors.append("0xEB0B MISSING_DROP_SYMBOL: affidavit_ring0::hash::Digest64 Drop not found in audited artifact")
else:
    drop_target = "affidavit_ring0::hash::Digest64 as core::ops::drop::Drop>::drop"
    has_drop_impl = any(drop_target in name for name, _ in drop_matches)
    for name, lines in drop_matches:
        zero_hits = [ln for ln in lines if RE_ZERO.search(ln)]
        is_drop_glue = (
            "core::ptr::drop_glue" in name and "core::ops::drop::Drop>::drop" not in name
        )
        if is_drop_glue:
            drop_delegate_hits = [ln for ln in lines if RE_CALL.search(ln) and drop_target in ln]
            print(
                f"INFO: DROP_ZEROIZE [{name}] zero_store_hits={len(zero_hits)} "
                f"drop_delegate_hits={len(drop_delegate_hits)}"
            )
            if not zero_hits and not (drop_delegate_hits and has_drop_impl):
                errors.append(
                    f"0xEB0B ELIDED_ZEROIZE [{name}]: zero volatile zero stores and no verified delegation to Digest64::drop"
                )
        else:
            print(f"INFO: DROP_ZEROIZE [{name}] zero_store_hits={len(zero_hits)}")
            if not zero_hits:
                errors.append(f"0xEB0B ELIDED_ZEROIZE [{name}]: zero volatile zero stores found")

# --- 5. Honestly track #[inline]/#[inline(always)]/generic items absent from .rlib ---
declared_inline_or_generic = [
    "affidavit_ring0::bounded::BoundedLoop",
    "affidavit_ring0::clview::ClView",
    "affidavit_ring0::ct_wire::ct_wasm32_addr_gate",
    "affidavit_ring0::mask::Mask64::canonicalize",
    "affidavit_ring0::mask::Mask64::ct_eq",
    "affidavit_ring0::mask::Mask64::ct_lt",
    "affidavit_ring0::mask::Mask64::ct_le",
    "affidavit_ring0::mask::Mask64::select_u64",
    "affidavit_ring0::mask::Mask64::select_u32",
    "affidavit_ring0::mask::Mask64::select_u8",
    "affidavit_ring0::mask::Mask32::canonicalize",
    "affidavit_ring0::mask::Mask32::select_u32",
    "affidavit_ring0::refusal::ct_refusal_select",
    "affidavit_ring0::refusal::ct_gmac_slot_admissible",
    "affidavit_ring0::refusal::ct_gmac_slot_refusal",
    "affidavit_ring0::zeroize_ops::ct_zeroize_bytes",
    "affidavit_ring0::zeroize_ops::ct_zeroize_page_4096",
]
unaudited_inline = []
for sym in declared_inline_or_generic:
    if find_symbols(sym):
        print(f"INFO: INLINE_ITEM_PRESENT: {sym}")
    else:
        unaudited_inline.append(sym)

if unaudited_inline:
    print(f"INFO: unaudited_inline_or_generic_count={len(unaudited_inline)}")
    for sym in unaudited_inline:
        print(f"  UNAUDITED_INLINED_OR_GENERIC: {sym}")
    warnings.append(
        f"INLINED_OR_GENERIC_ABSENT: {len(unaudited_inline)} declared items absent as standalone symbols "
        f"(audit requires a linked non-inlined harness binary)"
    )

if errors:
    print("\nFAIL: affidavit-ring0 CT disassembly gate refused artifact:")
    for e in errors:
        print(f"  - {e}")
    if warnings:
        print("OPEN_FINDINGS:")
        for w in warnings:
            print(f"  - {w}")
    print("STANDING: FAIL (PARTIAL_ALIVE, ga_eligible=false, SHA-512-CHAIN-PHASE0)")
    sys.exit(1)

if warnings:
    print("\nPARTIAL: zero hard failures (div/adrp/elided-zeroize/source-hygiene), but open findings remain:")
    for w in warnings:
        print(f"  - {w}")
    print("STANDING: PARTIAL (PARTIAL_ALIVE, ga_eligible=false, SHA-512-CHAIN-PHASE0)")
    sys.exit(4)

print("\nPASS: all declared affidavit-ring0 symbols present and clean.")
print("STANDING: PASS (PARTIAL_ALIVE, ga_eligible=false, SHA-512-CHAIN-PHASE0)")
PY
