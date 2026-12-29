#!/usr/bin/env bash
set -euo pipefail

# Honest disassembly CT gate for affidavit-ring0 (crates/affidavit-ring0/src/lib.rs).
# Modeled on bin/check_shamir_ct_disasm.sh.
#
# Standing: PARTIAL_ALIVE, ga_eligible=false, SHA-512-CHAIN-PHASE0.
# Exit codes (zero fake PASS):
#   0  PASS       — all required + inline-declared symbols verified clean with zero findings
#   1  FAIL       — hard CT violation (div/adrp/call/elided zeroize/missing required symbol/source hygiene)
#   2  ERROR      — missing llvm-objdump, missing source file, build failure, or unsupported target arch
#   3  NOT_BUILT  — no native compiled affidavit-ring0 release artifact available (with --no-build /
#                   RING0_CT_NO_BUILD=1, missing explicit arg 2, or LTO-bitcode-only .rlib)
#   4  PARTIAL    — compiled native artifact audited without hard failure, but inlined/generic symbols
#                   are absent from the artifact and/or compiler caveats (branches/SIMD/unrelocated
#                   .rlib calls) remain open

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$REPO_ROOT"

SRC_PATH="$REPO_ROOT/crates/affidavit-ring0/src/lib.rs"

NO_BUILD="${RING0_CT_NO_BUILD:-0}"
if [[ "${1:-}" == "--no-build" ]]; then
  NO_BUILD=1
  shift
fi

TARGET="${1:-$(rustc -vV | awk '/^host:/ {print $2}')}"
ARTIFACT_PATH="${2:-}"

if [[ ! -f "$SRC_PATH" ]]; then
  echo "ERROR: source file missing at '$SRC_PATH'" >&2
  exit 2
fi

SYSROOT="$(rustc --print sysroot)"
RUSTUP_OBJDUMP="${LLVM_OBJDUMP:-}"
if [[ -z "${RUSTUP_OBJDUMP:-}" ]]; then
  RUSTUP_OBJDUMP="$(find "$SYSROOT" -type f -name llvm-objdump 2>/dev/null | head -n 1 || true)"
fi
if [[ -z "${RUSTUP_OBJDUMP:-}" && -d "${HOME:-}/.rustup/toolchains/nightly-aarch64-apple-darwin/lib/rustlib" ]]; then
  RUSTUP_OBJDUMP="$(find "${HOME:-}/.rustup/toolchains/nightly-aarch64-apple-darwin/lib/rustlib" -type f -name llvm-objdump 2>/dev/null | head -n 1 || true)"
fi
if [[ -n "${RUSTUP_OBJDUMP:-}" ]]; then
  OBJDUMP="$RUSTUP_OBJDUMP"
elif command -v llvm-objdump >/dev/null 2>&1; then
  OBJDUMP="llvm-objdump"
elif command -v xcrun >/dev/null 2>&1 && xcrun -f llvm-objdump >/dev/null 2>&1; then
  OBJDUMP="$(xcrun -f llvm-objdump)"
else
  OBJDUMP=""
fi

if [[ -z "${OBJDUMP:-}" ]]; then
  echo "ERROR: llvm-objdump not found. Install rustup component llvm-tools." >&2
  exit 2
fi

# Workspace [profile.release] enables lto=true and strip=true, which causes
# `cargo build --release -p affidavit-ring0` to emit LLVM bitcode (.rcgu.o) inside
# the .rlib rather than native machine code. Detect bitcode-only .rlib archives.
is_bitcode_only_rlib() {
  local cand="$1"
  [[ "$cand" == *.rlib ]] || return 1
  python3 - "$cand" <<'PY'
import subprocess, sys
path = sys.argv[1]
try:
    members = subprocess.check_output(["ar", "t", path], text=True, stderr=subprocess.DEVNULL).splitlines()
except Exception:
    sys.exit(1)
rcgus = [m for m in members if m.endswith(".rcgu.o")]
if not rcgus:
    sys.exit(1)
for m in rcgus:
    hdr = subprocess.check_output(["ar", "p", path, m], stderr=subprocess.DEVNULL)[:4]
    if hdr not in (b"\xde\xc0\x17\x0b", b"BC\xc0\xde"):
        sys.exit(1)
sys.exit(0)
PY
}

find_native_rlib() {
  local dir cand
  for dir in \
    "$REPO_ROOT/target/ct-audit/$TARGET/release" \
    "$REPO_ROOT/target/$TARGET/release" \
    "$REPO_ROOT/target/release"; do
    [[ -d "$dir" ]] || continue
    while IFS= read -r cand; do
      [[ -f "$cand" ]] || continue
      if ! is_bitcode_only_rlib "$cand"; then
        echo "$cand"
        return 0
      fi
    done < <(
      find "$dir" -maxdepth 5 \
        \( -path "$dir/libaffidavit_ring0.rlib" \
           -o -path "*/build/affidavit-ring0/*/out/libaffidavit_ring0-*.rlib" \
           -o -path "*/deps/libaffidavit_ring0-*.rlib" \) \
        -type f 2>/dev/null | sort -r
    )
  done
  return 1
}

if [[ -n "$ARTIFACT_PATH" ]]; then
  if [[ ! -f "$ARTIFACT_PATH" ]]; then
    echo "NOT_BUILT: explicit artifact missing at '$ARTIFACT_PATH'"
    echo "STANDING: NOT_BUILT (PARTIAL_ALIVE, ga_eligible=false, SHA-512-CHAIN-PHASE0)"
    exit 3
  fi
  if is_bitcode_only_rlib "$ARTIFACT_PATH"; then
    echo "NOT_BUILT: '$ARTIFACT_PATH' contains LLVM bitcode only (workspace [profile.release] lto=true)"
    echo "  hint: build an auditable native artifact with:"
    echo "        CARGO_TARGET_DIR=\"$REPO_ROOT/target/ct-audit\" CARGO_PROFILE_RELEASE_LTO=false CARGO_PROFILE_RELEASE_STRIP=none cargo build --release --locked --target $TARGET -p affidavit-ring0"
    echo "STANDING: NOT_BUILT (PARTIAL_ALIVE, ga_eligible=false, SHA-512-CHAIN-PHASE0)"
    exit 3
  fi
elif [[ "$NO_BUILD" == "1" ]]; then
  ARTIFACT_PATH="$(find_native_rlib || true)"
  if [[ -z "$ARTIFACT_PATH" || ! -f "$ARTIFACT_PATH" ]]; then
    echo "NOT_BUILT: no native non-LTO affidavit-ring0 release artifact found for target '$TARGET' (--no-build)"
    echo "  checked: $REPO_ROOT/target/{ct-audit/$TARGET/release,$TARGET/release,release}/{libaffidavit_ring0.rlib,build/affidavit-ring0/*/out,deps}"
    echo "  note:    workspace [profile.release] has lto=true, so standard release .rlib files hold LLVM bitcode only"
    echo "  hint:    run without --no-build or build with CARGO_PROFILE_RELEASE_LTO=false CARGO_PROFILE_RELEASE_STRIP=none"
    echo "STANDING: NOT_BUILT (PARTIAL_ALIVE, ga_eligible=false, SHA-512-CHAIN-PHASE0)"
    exit 3
  fi
else
  # Build an unstripped, non-LTO linked release audit binary in a dedicated target dir so
  # workspace LTO release artifacts remain untouched and all 17 previously inlined/generic
  # symbols are emitted as standalone non-inlined symbols for disassembly.
  echo "Building affidavit-ring0 linked non-inlined audit binary for $TARGET (lto=false, strip=none, features=ct-audit)..."
  if ! CARGO_TARGET_DIR="$REPO_ROOT/target/ct-audit" \
       CARGO_PROFILE_RELEASE_LTO=false \
       CARGO_PROFILE_RELEASE_STRIP=none \
       cargo build --release --locked --target "$TARGET" -p affidavit-ring0 --features ct-audit --bin ring0_ct_audit; then
    echo "ERROR: cargo build failed for affidavit-ring0 ring0_ct_audit ($TARGET)" >&2
    exit 2
  fi
  ARTIFACT_PATH="$REPO_ROOT/target/ct-audit/$TARGET/release/ring0_ct_audit"
  if [[ ! -f "$ARTIFACT_PATH" ]]; then
    echo "NOT_BUILT: built audit binary missing at '$ARTIFACT_PATH'"
    echo "STANDING: NOT_BUILT (PARTIAL_ALIVE, ga_eligible=false, SHA-512-CHAIN-PHASE0)"
    exit 3
  fi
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

REQUIRE_ALL_INLINE=0
if [[ "$NO_BUILD" == "0" && "$IS_RLIB" == "0" && "$ARTIFACT_PATH" == "$REPO_ROOT/target/ct-audit/$TARGET/release/ring0_ct_audit" ]]; then
  REQUIRE_ALL_INLINE=1
fi

python3 - "$TARGET" "$SRC_PATH" "$ARTIFACT_PATH" "$IS_RLIB" "$REQUIRE_ALL_INLINE" "$DISASM_TMP" "$RELOC_TMP" <<'PY'
import re
import sys

target, src_path, artifact_path, is_rlib_str, require_all_inline_str, disasm_path, reloc_path = sys.argv[1:8]
is_rlib = is_rlib_str == "1"
require_all_inline = require_all_inline_str == "1"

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
    norm_sub = substr.replace("<", "").replace(">", "")
    return [(name, lines) for name, lines in sections.items() if norm_sub in name.replace("<", "").replace(">", "")]

if "aarch64" in target:
    RE_ASM_COMMENT = re.compile(r'(?://|;).*$')
    RE_COND_BR = re.compile(
        r'\b(b(?:c)?\.(?:eq|ne|cs|hs|cc|lo|mi|pl|vs|vc|hi|ls|ge|lt|gt|le)|cbz|cbnz|tbz|tbnz|br|blr|braa|blraa|brab|blrab)\b',
        re.I,
    )
    RE_CALL = re.compile(r'\b(bl|b)\s+', re.I)
    RE_DIV = re.compile(r'\b(udiv|sdiv)\b', re.I)
    RE_TABLE = re.compile(
        r'\b(adrp|adr|tbl|tbx|ld[1-4]|pshufb|vpgather\w*)\b|\bldr(?:b|h|sb|sh|sw)?\s+[^,\n]+,\s*\[[^\]]*,\s*[wx]\d+|\bldr(?:b|h|sb|sh|sw)?\s+[^,\n]+,\s*0x[0-9a-f]+|\bldur(?:b|h|sb|sh|sw)?\b',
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
    RE_ZERO_STORE = re.compile(
        r'\b(str(?:b|h)?\s+(?:wzr|xzr)|stp\s+(?:wzr|xzr),\s*(?:wzr|xzr)|stz(?:g|2g|gm)?\b)',
        re.I,
    )
    RE_ZERO = re.compile(
        r'\b(str(?:b|h)?\s+(?:wzr|xzr)|stp\s+(?:wzr|xzr),\s*(?:wzr|xzr)|stz(?:g|2g|gm)?\b|bl\s+.*(?:zeroize_bytes|memset|bzero))',
        re.I,
    )
elif "x86_64" in target:
    RE_ASM_COMMENT = re.compile(r'(?://|;|#).*$')
    RE_COND_BR = re.compile(
        r'\b(j(?:e|ne|z|nz|a|ae|b|be|g|ge|l|le|c|nc|o|no|p|np|s|ns|na|nae|nb|nbe|ng|nge|nl|nle|pe|po|ecxz|rcxz|cxz)|loop(?:e|ne)?|jmpq?\s+\*|callq?\s+\*)\b',
        re.I,
    )
    RE_CALL = re.compile(r'\b(?:callq?|jmpq?)\s+', re.I)
    RE_DIV = re.compile(r'\b(div|idiv)[bwlq]?\b', re.I)
    RE_TABLE = re.compile(
        r'\([^)]*%rip\)|\b(?:tbl|tbx|pshufb|vpermb|vpgather\w*|xlatb?)\b|mov(?:[sz][bw]l?|[bwlq])?\s+.*\([^,)]+,',
        re.I,
    )
    RE_SIMD = re.compile(r'\b(v?p(?:and|or|xor|cmpeq|add|sub|movdqu|movdqa)\w*|%xmm\d+|%ymm\d+|%zmm\d+)\b', re.I)
    RE_SPILL = re.compile(
        r'\b(?:pushq?|v?mov(?:[bwlq]|ap[sd]|up[sd]|dq[au])?)\s+[^,\n]+,\s*(?:-?0x[0-9a-f]+)?\(%rsp\)',
        re.I,
    )
    RE_ZERO_STORE = re.compile(
        r'\b(mov[bwlq]?\s+\$0x0,\s*[^\n]*\(|rep\s+stos)',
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

# --- 3. Audit standalone ct_wire symbols & shared CT/zeroize audit helpers ---
# Note: under `feature = "ct-audit"`, Mask64::ct_eq is marked #[inline(never)] so it can be
# audited as a standalone symbol. ct_eq_slice and ct_zero_pad_check therefore emit `bl` calls
# strictly to `<affidavit_ring0::mask::Mask64>::ct_eq`. Any other call remains a hard 0xE605 error.
# Variable-length slice loops emit 2 control-flow branches on AArch64 LLVM codegen:
# `cbz` (empty-slice entry guard on length register) + `b.ne` (counted loop back-edge).

def strip_asm_comment(line):
    return RE_ASM_COMMENT.sub('', line)

def norm_sym(s):
    return s.replace("<", "").replace(">", "")

def get_call_or_ext_tail_target(line, cur_name):
    code = strip_asm_comment(line)
    if re.search(r'\b(?:bl|callq?)\s+', code, re.I):
        m = re.search(r'\b(?:bl|callq?)\s+(?:(?:0x)?[0-9a-f]+\s+)?<(.+)>\s*$', code, re.I)
        return True, (m.group(1).strip() if m else None)
    m = re.search(r'\b(?:b|jmpq?)\s+(?:(?:0x)?[0-9a-f]+\s+)?<(.+)>\s*$', code, re.I)
    if m:
        sym = m.group(1).strip()
        if sym != cur_name and not sym.startswith(cur_name + "+") and not sym.startswith("."):
            return True, sym
    return False, None

def is_allowed_callee(target_sym, allowed_specs):
    if not target_sym or not allowed_specs:
        return False
    norm_target = norm_sym(target_sym)
    for spec in allowed_specs:
        if isinstance(spec, re.Pattern):
            if spec.search(norm_target):
                return True
        else:
            norm_a = norm_sym(spec)
            if (
                norm_target == norm_a
                or norm_target.startswith(norm_a + "::")
                or norm_target.startswith(norm_a + "+")
            ):
                return True
    return False

RE_ZEROIZE_CALLEE = re.compile(
    r'(?:^|as )zeroize::Zeroize::zeroize(?:$|::|\+)|^zeroize::volatile_set|zeroize_bytes'
)

def has_verified_zeroize(name, lines, depth=0, visited=None):
    if visited is None:
        visited = set()
    if name in visited or depth > 4:
        return 0, 0, False
    visited.add(name)
    direct_hits = [ln.strip() for ln in lines if RE_ZERO_STORE.search(strip_asm_comment(ln))]
    if direct_hits:
        return len(direct_hits), 0, True
    delegated_hits = 0
    for ln in lines:
        is_call, target_sym = get_call_or_ext_tail_target(ln, name)
        if not is_call or not target_sym:
            continue
        if not RE_ZEROIZE_CALLEE.search(norm_sym(target_sym)):
            continue
        base_target = re.sub(r'\+0x[0-9a-f]+$', '', target_sym)
        callees = [(cname, clines) for cname, clines in sections.items() if cname == base_target]
        if not callees:
            callees = find_symbols(base_target)
        for cname, clines in callees:
            if any(RE_DIV.search(strip_asm_comment(cln)) for cln in clines):
                continue
            sub_direct, sub_del, ok = has_verified_zeroize(cname, clines, depth + 1, visited)
            if ok:
                delegated_hits += sub_direct + sub_del
    return 0, delegated_hits, delegated_hits > 0

def audit_ct_symbol(
    label,
    name,
    lines,
    max_loop_br=0,
    allow_adrp=False,
    require_zero_stores=False,
    allowed_callees=None,
    strict_branchless=False,
):
    allowed_callees = allowed_callees or []
    tag = re.sub(r'[^A-Z0-9]+', '_', label.upper()).strip('_')
    cond_lines = [ln.strip() for ln in lines if RE_COND_BR.search(strip_asm_comment(ln))]
    div_lines = [ln.strip() for ln in lines if RE_DIV.search(strip_asm_comment(ln))]
    adrp_lines = [
        ln.strip() for ln in lines
        if RE_TABLE.search(strip_asm_comment(ln))
        and re.search(r'\b(adrp|adr|tbl|tbx|pshufb|vpgather\w*)\b|\(%rip\)', strip_asm_comment(ln), re.I)
    ]
    simd_lines = [ln.strip() for ln in lines if RE_SIMD.search(strip_asm_comment(ln))]
    spill_lines = [ln.strip() for ln in lines if RE_SPILL.search(strip_asm_comment(ln))]

    call_lines = []
    allowed_audit_calls = []
    for ln in lines:
        is_call, target_sym = get_call_or_ext_tail_target(ln, name)
        if not is_call:
            continue
        if is_allowed_callee(target_sym, allowed_callees):
            allowed_audit_calls.append(ln.strip())
        else:
            call_lines.append(ln.strip())

    zero_msg = ""
    if require_zero_stores:
        direct_zero, del_zero, zero_ok = has_verified_zeroize(name, lines)
        zero_msg = f" zero_store_hits={direct_zero} zero_delegate_hits={del_zero}"
        if not zero_ok:
            errors.append(
                f"0xEB0B ELIDED_ZEROIZE [{name}]: zero volatile zero stores and no verified zeroize delegation found"
            )

    print(
        f"INFO: {label} [{name}] instructions={len(lines)} "
        f"cond_br={len(cond_lines)} div={len(div_lines)} adrp={len(adrp_lines)} "
        f"simd={len(simd_lines)} spill={len(spill_lines)} call={len(call_lines)} "
        f"allowed_audit_call={len(allowed_audit_calls)}{zero_msg}"
    )
    for ln in div_lines:
        errors.append(f"0xE605 DIV_IN_{tag} [{name}]: {ln}")
    if not allow_adrp:
        for ln in adrp_lines:
            errors.append(f"0xE605 ADRP_IN_{tag} [{name}]: {ln}")
    if call_lines:
        errors.append(f"0xE605 CALL_IN_{tag} [{name}]: count={len(call_lines)} (first: {call_lines[0]})")
    if len(cond_lines) > max_loop_br:
        msg = (
            f"0xE605 BRANCH_IN_{tag} [{name}]: count={len(cond_lines)} > {max_loop_br} "
            f"(first: {cond_lines[0]})"
        )
        if strict_branchless:
            errors.append(msg)
        else:
            warnings.append(msg)
    if simd_lines:
        warnings.append(
            f"AUTO_VECTORIZED_SIMD_IN_{tag} [{name}]: hits={len(simd_lines)} "
            f"(first: {simd_lines[0]})"
        )

for label, substr, max_loop_br, allowed_callees in [
    ("ct_page_mux_4096", "affidavit_ring0::ct_wire::ct_page_mux_4096", 1, []),
    ("ct_eq_slice", "affidavit_ring0::ct_wire::ct_eq_slice", 2, ["affidavit_ring0::mask::Mask64::ct_eq"]),
    ("ct_zero_pad_check", "affidavit_ring0::ct_wire::ct_zero_pad_check", 2, ["affidavit_ring0::mask::Mask64::ct_eq"]),
]:
    for name, lines in require_found(label, substr):
        audit_ct_symbol(
            label,
            name,
            lines,
            max_loop_br=max_loop_br,
            allow_adrp=False,
            require_zero_stores=False,
            allowed_callees=allowed_callees,
            strict_branchless=False,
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
            _, _, zero_ok = has_verified_zeroize(name, lines)
            if not zero_ok:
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

# --- 5. Audit all declared #[inline]/#[inline(always)]/generic Ring-0 items ---
# Every present item is disassembled and audited (including ct_zeroize_bytes); any absent
# item emits explicit UNVERIFIED and fails closed (exit 1 when ct-audit binary is required,
# or exit 4 PARTIAL on .rlib / --no-build).
RE_PANIC_CALLEE = re.compile(r'^core::panicking::panic(?:_|::|$|\+)')
RE_CLOSURE_CALLEE = re.compile(r'core::ops::function::Fn(?:Mut|Once).*::call_(?:mut|once)|::\{\{closure\}\}')

declared_inline_or_generic_specs = [
    ("BoundedLoop", "affidavit_ring0::bounded::BoundedLoop", 1, False, False, [RE_CLOSURE_CALLEE], False),
    ("ClView", "affidavit_ring0::clview::ClView", 3, False, False, [], False),
    ("ct_wasm32_addr_gate", "affidavit_ring0::ct_wire::ct_wasm32_addr_gate", 0, False, False, ["affidavit_ring0::mask::Mask64::ct_eq"], True),
    ("Mask64::canonicalize", "affidavit_ring0::mask::Mask64::canonicalize", 0, False, False, [], True),
    ("Mask64::ct_eq", "affidavit_ring0::mask::Mask64::ct_eq", 0, False, False, ["affidavit_ring0::mask::Mask64::canonicalize"], True),
    ("Mask64::ct_lt", "affidavit_ring0::mask::Mask64::ct_lt", 0, False, False, [], True),
    ("Mask64::ct_le", "affidavit_ring0::mask::Mask64::ct_le", 0, False, False, ["affidavit_ring0::mask::Mask64::ct_lt"], True),
    ("Mask64::select_u64", "affidavit_ring0::mask::Mask64::select_u64", 0, False, False, [], True),
    ("Mask64::select_u32", "affidavit_ring0::mask::Mask64::select_u32", 0, False, False, [], True),
    ("Mask64::select_u8", "affidavit_ring0::mask::Mask64::select_u8", 0, False, False, [], True),
    ("Mask32::canonicalize", "affidavit_ring0::mask::Mask32::canonicalize", 0, False, False, [], True),
    ("Mask32::select_u32", "affidavit_ring0::mask::Mask32::select_u32", 0, False, False, [], True),
    ("ct_refusal_select", "affidavit_ring0::refusal::ct_refusal_select", 0, False, False, ["affidavit_ring0::mask::Mask64::select_u32"], True),
    ("ct_gmac_slot_admissible", "affidavit_ring0::refusal::ct_gmac_slot_admissible", 0, False, False, ["affidavit_ring0::mask::Mask64::ct_le"], True),
    ("ct_gmac_slot_refusal", "affidavit_ring0::refusal::ct_gmac_slot_refusal", 0, False, False, ["affidavit_ring0::refusal::ct_gmac_slot_admissible", "affidavit_ring0::refusal::ct_refusal_select"], True),
    ("ct_zeroize_bytes", "affidavit_ring0::zeroize_ops::ct_zeroize_bytes", 3, True, True, [RE_ZEROIZE_CALLEE, RE_PANIC_CALLEE], False),
    ("ct_zeroize_page_4096", "affidavit_ring0::zeroize_ops::ct_zeroize_page_4096", 1, False, True, [RE_ZEROIZE_CALLEE], False),
]

unaudited_inline = []
for label, substr, max_loop_br, allow_adrp, require_zero_stores, allowed_callees, strict_branchless in declared_inline_or_generic_specs:
    matches = find_symbols(substr)
    if matches:
        print(f"INFO: INLINE_ITEM_PRESENT: {substr} (matches={len(matches)})")
        if label in ("BoundedLoop", "ClView"):
            print(
                f"INFO: GENERIC_MONOMORPHIZATION_SCOPE: {substr} instantiated specializations audited: "
                + ", ".join(name for name, _ in matches)
            )
        for name, lines in matches:
            audit_ct_symbol(
                label,
                name,
                lines,
                max_loop_br=max_loop_br,
                allow_adrp=allow_adrp,
                require_zero_stores=require_zero_stores,
                allowed_callees=allowed_callees,
                strict_branchless=strict_branchless,
            )
    else:
        unaudited_inline.append(substr)
        print(f"UNVERIFIED: {substr} (absent as standalone symbol in audited artifact)")
        if require_all_inline:
            errors.append(
                f"0xE605 UNVERIFIED_INLINE_SYMBOL: {substr} absent from linked ct-audit binary"
            )

for opt_label, opt_substr, opt_max_br, opt_callees in [
    ("Digest64::ct_eq", "affidavit_ring0::hash::Digest64::ct_eq", 0, ["affidavit_ring0::ct_wire::ct_eq_slice"]),
]:
    opt_matches = find_symbols(opt_substr)
    if opt_matches:
        for name, lines in opt_matches:
            audit_ct_symbol(
                opt_label,
                name,
                lines,
                max_loop_br=opt_max_br,
                allow_adrp=False,
                require_zero_stores=False,
                allowed_callees=opt_callees,
                strict_branchless=False,
            )

if unaudited_inline:
    print(f"INFO: unaudited_inline_or_generic_count={len(unaudited_inline)}")
    for sym in unaudited_inline:
        print(f"  UNAUDITED_INLINED_OR_GENERIC: {sym}")
    warnings.append(
        f"UNVERIFIED_INLINED_OR_GENERIC: {len(unaudited_inline)} declared items absent as standalone symbols "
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
