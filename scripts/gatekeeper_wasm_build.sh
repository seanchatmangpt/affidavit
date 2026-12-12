#!/usr/bin/env bash
# Build the slim gatekeeper WASM (ABI 2) and write measured SHA-512 receipts.
# Does NOT rebuild, re-pin, or slim the fat affidavit-wasm provenance module.
# Fail-closed: wasm-opt and shasum are required; two independent --target-dir
# builds must be byte-identical (cmp) before anything is pinned.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
CRATE="$ROOT/affidavit-gatekeeper-wasm"
PROFILE="wasm-gate"
TARGET_A="$CRATE/target"
TARGET_B="$CRATE/target-repro-b"
REL="wasm32-unknown-unknown/$PROFILE/affidavit_gatekeeper_wasm.wasm"
BUILT_A="$TARGET_A/$REL"
BUILT_B="$TARGET_B/$REL"
DIST_DIR="$CRATE/dist"
NAME="affidavit_gatekeeper_verify_witness.wasm"
DIST="$DIST_DIR/$NAME"
DIST_B="$TARGET_B/opt-b.wasm"
REG="$CRATE/registry/ARTIFACTS.sha256"
PIN="$CRATE/registry/artifact-pin.json"
BOUND=256000
WASM_OPT_FLAGS="-Oz --enable-bulk-memory"

command -v wasm-opt >/dev/null 2>&1 || {
  echo "REFUSED:WASM_OPT_MISSING (install binaryen; pin would not be reproducible)" >&2
  exit 2
}
command -v shasum >/dev/null 2>&1 || { echo "REFUSED:SHASUM_MISSING" >&2; exit 2; }
WASM_OPT_VERSION="$(wasm-opt --version | head -n1)"
# The pin is reproducible only for one binaryen release: another wasm-opt emits
# different bytes for the same input. Keep in step with BINARYEN_TAG in
# .github/workflows/affidavit-gatekeeper-wasm.yml.
EXPECT_WASM_OPT_TAG="version_112"
if [[ "$WASM_OPT_VERSION" != *"(${EXPECT_WASM_OPT_TAG})"* ]]; then
  echo "REFUSED:WASM_OPT_VERSION have='${WASM_OPT_VERSION}' want tag ${EXPECT_WASM_OPT_TAG}" >&2
  exit 2
fi
TOOLCHAIN="$(rustc --version)"

# Source binding recorded in the pin (tests/size_court.rs recomputes both):
# lib.rs up to (excluding) the first column-0 `#[cfg(test)]` line, and the crate
# manifest. Editing either without re-pinning turns the size court red.
SRC_LIB_SHA512="$(awk '/^#\[cfg\(test\)\]$/{exit} {print}' "$CRATE/src/lib.rs" | shasum -a 512 | awk '{print $1}')"
SRC_MANIFEST_SHA512="$(shasum -a 512 "$CRATE/Cargo.toml" | awk '{print $1}')"
if [[ "${#SRC_LIB_SHA512}" -ne 128 || "${#SRC_MANIFEST_SHA512}" -ne 128 ]]; then
  echo "REFUSED:SOURCE_SHA512_LENGTH" >&2
  exit 1
fi

cd "$CRATE"
rustup target add wasm32-unknown-unknown >/dev/null

# Two independent target dirs, same locked inputs.
cargo build --locked --lib --target wasm32-unknown-unknown --profile "$PROFILE" --target-dir "$TARGET_A"
cargo build --locked --lib --target wasm32-unknown-unknown --profile "$PROFILE" --target-dir "$TARGET_B"

mkdir -p "$DIST_DIR" "$CRATE/registry"

# wasm-opt failure is fatal (no raw-artifact fallback).
wasm-opt $WASM_OPT_FLAGS -o "$DIST" "$BUILT_A"
wasm-opt $WASM_OPT_FLAGS -o "$DIST_B" "$BUILT_B"
if ! cmp -s "$DIST" "$DIST_B"; then
  echo "REFUSED:GATEKEEPER_WASM_NONREPRODUCIBLE (two --target-dir builds differ)" >&2
  exit 1
fi
rm -rf "$TARGET_B"

BYTES=$(wc -c < "$DIST" | tr -d ' ')
SHA512=$(shasum -a 512 "$DIST" | awk '{print $1}')
if [[ "${#SHA512}" -ne 128 ]]; then
  echo "REFUSED:SHA512_LENGTH digest=${#SHA512} chars" >&2
  exit 1
fi

# Exports are derived from the lib.rs #[no_mangle] symbols, then each name is
# confirmed present in the built binary (export names are plain wasm strings).
ABI=$(awk '/fn gatekeeper_abi_version/{f=1} f&&/^[[:space:]]*[0-9]+[[:space:]]*$/{gsub(/[[:space:]]/,""); print; exit}' "$CRATE/src/lib.rs")
if [[ -z "$ABI" ]]; then
  echo "REFUSED:ABI_VERSION_UNREADABLE" >&2
  exit 1
fi
EXPORTS=$(awk '/#\[no_mangle\]/{n=1; next} n&&/fn [a-z_0-9]+/{match($0,/fn [a-z_0-9]+/); print substr($0,RSTART+3,RLENGTH-3); n=0}' "$CRATE/src/lib.rs" | sort)
if [[ -z "$EXPORTS" ]]; then
  echo "REFUSED:NO_EXPORTS_FOUND" >&2
  exit 1
fi
EXPORTS_JSON=""
for e in $EXPORTS; do
  if ! grep -aq "$e" "$DIST"; then
    echo "REFUSED:EXPORT_NOT_IN_BINARY $e" >&2
    exit 1
  fi
  EXPORTS_JSON+="${EXPORTS_JSON:+,}"$'\n'"    \"$e\""
done

# Imports: measured when wasm-objdump is available, else recorded unverified.
IMPORTS_VERIFIED=false
IMPORTS_JSON=""
if command -v wasm-objdump >/dev/null 2>&1; then
  IMPORTS_VERIFIED=true
  while IFS= read -r imp; do
    [[ -n "$imp" ]] && IMPORTS_JSON+="${IMPORTS_JSON:+,}"$'\n'"    \"$imp\""
  done < <(wasm-objdump -j Import -x "$DIST" 2>/dev/null | awk -F'<- ' '/<-/{print $2}')
fi

{
  echo "# affidavit-gatekeeper-wasm size/sha512 receipt — measured, never invented"
  echo "# bound_bytes ${BOUND}"
  echo "# Fail-closed: tests/size_court.rs refuses measured > ${BOUND} and any non-128-hex pin."
  echo "wasm ${SHA512} ${BYTES} ${NAME}"
} > "$REG"

cat > "$PIN" <<EOF
{
  "abi_version": ${ABI},
  "bound_bytes": ${BOUND},
  "build": {
    "locked": true,
    "profile": "${PROFILE}",
    "reproduced_two_target_dirs": true,
    "target": "wasm32-unknown-unknown",
    "toolchain": "${TOOLCHAIN}",
    "wasm_opt": "${WASM_OPT_FLAGS}",
    "wasm_opt_version": "${WASM_OPT_VERSION}"
  },
  "bytes": ${BYTES},
  "crate": "affidavit-gatekeeper-wasm",
  "exports": [${EXPORTS_JSON}
  ],
  "imports": [${IMPORTS_JSON}],
  "imports_verified": ${IMPORTS_VERIFIED},
  "name": "${NAME}",
  "notes": "Pinned by scripts/gatekeeper_wasm_build.sh after size court. Digest is SHA-512 (128 hex). Built from the crate directory so affidavit-gatekeeper-wasm/.cargo/config.toml rustflags apply.",
  "schema": "affidavit.gatekeeper-wasm-pin/2",
  "sha512": "${SHA512}",
  "source_lib_sha512": "${SRC_LIB_SHA512}",
  "source_manifest_sha512": "${SRC_MANIFEST_SHA512}"
}
EOF

echo "built=${BUILT_A}"
echo "dist=${DIST}"
echo "bytes=${BYTES}"
echo "sha512=${SHA512}"
echo "bound=${BOUND}"

if [[ "$BYTES" -gt "$BOUND" ]]; then
  echo "REFUSED:GATEKEEPER_WASM_OVERSIZE measured=${BYTES} bound=${BOUND}" >&2
  exit 1
fi

echo "ALIVE:GATEKEEPER_WASM_SIZE measured=${BYTES} bound=${BOUND}"
