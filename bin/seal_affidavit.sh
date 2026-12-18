#!/usr/bin/env bash
set -euo pipefail

# Hardened atomic Phase 0 seal script for affidavit v26.12.18.
# Fixes from Skeptic 10:
# - True timezone `%z` + epoch comparison (`date +%s`) for blackout fence (0xE550)
# - Both temp files cleaned in trap
# - Courts run BEFORE atomic manifest/receipt install (`mv` + `chmod 0444`)
# - Real parsed EARL pass/fail/ignored count (never hardcoded 40)
# - Live HEAD Merkle digest recorded via `affi-v26-12-18 attest-git`
# - Post-render check guarantees zero leftover `{{ ... }}` tokens

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$REPO_ROOT"

OPENSSL_BIN="/opt/homebrew/opt/openssl@3.5/bin/openssl"
if [ ! -x "$OPENSSL_BIN" ]; then
  echo "REFUSED_0xEB0A: required Homebrew OpenSSL >= 3.5.6 missing" >&2
  exit 1
fi
# Save caller paths BEFORE isolating HOME for subprocesses
CALLER_CARGO_HOME="${CARGO_HOME:-$HOME/.cargo}"
CALLER_RUSTUP_HOME="${RUSTUP_HOME:-$HOME/.rustup}"
GGEN_BIN="$HOME/.local/bin/ggen"
EYE_BIN="$HOME/.local/bin/eye"
RAPPER_BIN="/opt/homebrew/bin/rapper"

MANIFEST="$REPO_ROOT/config/affidavit_v26_12_18_manifest.toml"
RECEIPT="$REPO_ROOT/receipts/affidavit_v26_12_18_phase0_seal.toml"
LOCKDIR="$REPO_ROOT/.seal_affidavit.lock"

if ! mkdir "$LOCKDIR" 2>/dev/null; then
  echo "REFUSED_0xE551: another seal_affidavit.sh holds $LOCKDIR" >&2
  exit 1
fi
printf '%s\n' "$$" > "$LOCKDIR/pid"

ISO_HOME=""
GGEN_STAGE=""
NT_TMP=""
SCHEMA_NT_TMP=""
MANIFEST_TMP=""
RECEIPT_TMP=""
MANIFEST_BAK=""
RECEIPT_BAK=""
COURT_LOG=""
MANIFEST_INSTALLED=0
RECEIPT_INSTALLED=0
COMMITTED=0

fsync_path() {
  python3 - "$1" <<'PY'
import os, sys
fd = os.open(sys.argv[1], os.O_RDONLY)
try:
    os.fsync(fd)
finally:
    os.close(fd)
PY
}

cleanup() {
  rc=$?
  if [ "$COMMITTED" -ne 1 ]; then
    if [ "$RECEIPT_INSTALLED" -eq 1 ]; then
      if [ -n "${RECEIPT_BAK:-}" ] && [ -e "$RECEIPT_BAK" ]; then
        mv -f "$RECEIPT_BAK" "$RECEIPT" || true
      else
        rm -f "$RECEIPT" || true
      fi
      fsync_path "$(dirname "$RECEIPT")" || true
    fi
    if [ "$MANIFEST_INSTALLED" -eq 1 ]; then
      if [ -n "${MANIFEST_BAK:-}" ] && [ -e "$MANIFEST_BAK" ]; then
        mv -f "$MANIFEST_BAK" "$MANIFEST" || true
      else
        rm -f "$MANIFEST" || true
      fi
      fsync_path "$(dirname "$MANIFEST")" || true
    fi
  fi
  rm -f "${NT_TMP:-}" "${SCHEMA_NT_TMP:-}" "${MANIFEST_TMP:-}" "${RECEIPT_TMP:-}" \
        "${MANIFEST_BAK:-}" "${RECEIPT_BAK:-}" "${COURT_LOG:-}"
  rm -rf "${GGEN_STAGE:-}" "${ISO_HOME:-}" "$LOCKDIR"
  exit "$rc"
}
trap cleanup EXIT INT TERM

ISO_HOME="$(mktemp -d)"
GGEN_STAGE="$(mktemp -d)"
NT_TMP="$(mktemp)"
SCHEMA_NT_TMP="$(mktemp)"
MANIFEST_TMP="$(mktemp "$REPO_ROOT/config/.manifest.XXXXXX")"
RECEIPT_TMP="$(mktemp "$REPO_ROOT/receipts/.receipt.XXXXXX")"
COURT_LOG="$(mktemp)"

# 1. Blackout fence check (0xE550) via epoch seconds
NOW_ISO="$(TZ=America/Los_Angeles date '+%Y-%m-%dT%H:%M:%S%z' | sed 's/\([+-][0-9][0-9]\)\([0-9][0-9]\)$/\1:\2/')"
NOW_EPOCH="$(date '+%s')"
BLACKOUT_PST="2026-12-19T00:00:00-08:00"
BLACKOUT_EPOCH="$(python3 -c 'import datetime; print(int(datetime.datetime.fromisoformat("2026-12-19T00:00:00-08:00").timestamp()))')"
if [ "$NOW_EPOCH" -ge "$BLACKOUT_EPOCH" ]; then
  echo "REFUSED_0xE550: mutation blackout active ($NOW_ISO >= $BLACKOUT_PST)" >&2
  exit 1
fi
echo "[1/7] Blackout fence OK: $NOW_ISO < $BLACKOUT_PST"

# 2. Verify ggen 26.11.5 pin
GGEN_VER="$("$GGEN_BIN" --version)"
if [[ "$GGEN_VER" != *"26.11.5"* ]]; then
  echo "REFUSED_0xE812: expected ggen 26.11.5, got $GGEN_VER" >&2
  exit 1
fi
echo "[2/7] ggen pin OK: $GGEN_VER"

# 3. RDF parse + zero blank nodes (0xE880) via rapper
TTL="ontology/affidavit_v26_12_18.ttl"
SCHEMA_TTL="papers/pqc-clm-rfc-0001/public_schema.ttl"
"$RAPPER_BIN" -i turtle -o ntriples "$TTL" > "$NT_TMP"
BN_COUNT="$(grep -c '^_:' "$NT_TMP" || true)"
BN_OBJ_COUNT="$(grep -c ' _:' "$NT_TMP" || true)"
if [ "$BN_COUNT" != "0" ] || [ "$BN_OBJ_COUNT" != "0" ]; then
  echo "REFUSED_0xE880: blank nodes detected in $TTL ($BN_COUNT / $BN_OBJ_COUNT)" >&2
  exit 1
fi
"$RAPPER_BIN" -i turtle -o ntriples "$SCHEMA_TTL" > "$SCHEMA_NT_TMP"
S_BN="$(grep -c '^_:' "$SCHEMA_NT_TMP" || true)"
S_BNO="$(grep -c ' _:' "$SCHEMA_NT_TMP" || true)"
if [ "$S_BN" != "0" ] || [ "$S_BNO" != "0" ]; then
  echo "REFUSED_0xE880: blank nodes detected in $SCHEMA_TTL" >&2
  exit 1
fi
echo "[3/7] rapper parse & zero blank nodes OK"

# 4. EYE v11.23.1 N3 IFR check
EYE_OUT="$("$EYE_BIN" --quiet --nope "$TTL" rules/affidavit_v26_12_18_ifr.n3 --pass-only-new 2>&1)"
if echo "$EYE_OUT" | grep -q 'REFUSED_'; then
  echo "REFUSED_0xE812: N3 IFR emitted refusal:" >&2
  echo "$EYE_OUT" >&2
  exit 1
fi
echo "$EYE_OUT" | grep -q 'IFR_N3_PHASE0_ADMITTED_NON_GA' || {
  echo "REFUSED_0xE812: N3 IFR did not derive positive Phase 0 verdict" >&2
  exit 1
}
echo "[4/7] EYE N3 IFR OK: IFR_N3_PHASE0_ADMITTED_NON_GA"

# 5. SQL-RDF IFR check via sqlite3 over rapper N-Triples
SQL_VIOLATIONS="$(python3 - "$NT_TMP" <<'PY'
import re, sqlite3, sys

nt_path = sys.argv[1]
con = sqlite3.connect(":memory:")
with open("rules/affidavit_v26_12_18_ifr.sql") as f:
    sql_script = f.read()

con.execute("CREATE TABLE rdf_quads(s TEXT NOT NULL, p TEXT NOT NULL, o TEXT NOT NULL, g TEXT NOT NULL)")
pat = re.compile(r'^<([^>]+)>\s+<([^>]+)>\s+(?:<([^>]+)>|"((?:[^"\\]|\\.)*)"(?:\^\^<[^>]+>|@[a-zA-Z-]+)?)\s*\.\s*$')
with open(nt_path) as f:
    for line in f:
        line = line.strip()
        if not line:
            continue
        m = pat.match(line)
        if not m:
            raise SystemExit(f"unparsed NT line: {line}")
        s, p, o_uri, o_lit = m.groups()
        o = o_uri if o_uri is not None else o_lit
        con.execute("INSERT INTO rdf_quads VALUES (?,?,?,?)", (s, p, o, "urn:uuid:0193c8a0-af18-7000-8000-000000000001"))

con.executescript(sql_script)
count = con.execute("SELECT COUNT(*) FROM ifr_violations").fetchone()[0]
if count != 0:
    rows = con.execute("SELECT * FROM ifr_violations").fetchall()
    print(f"VIOLATIONS: {rows}", file=sys.stderr)
    sys.exit(1)
print(count)
PY
)"
if [ "$SQL_VIOLATIONS" != "0" ]; then
  echo "REFUSED_0xE812: SQL-RDF IFR violations=$SQL_VIOLATIONS" >&2
  exit 1
fi
echo "[5/7] sqlite3 SQL-RDF IFR OK: 0 violations"

# 6. Compute canonical 100-char ni:///sha-512; seal and run full courts BEFORE installing manifest
B64URL="$("$OPENSSL_BIN" dgst -sha512 -binary "$TTL" | base64 | tr -d '\n=' | tr '+/' '-_')"
if ! [[ "$B64URL" =~ ^[A-Za-z0-9_-]{85}[AQgw]$ ]]; then
  echo "REFUSED_0xE882: non-canonical base64url digest" >&2
  exit 1
fi
NI_URI="ni:///sha-512;${B64URL}"

env -i \
  HOME="$ISO_HOME" \
  LC_ALL=C \
  PATH="$CALLER_CARGO_HOME/bin:/opt/homebrew/bin:/usr/bin:/bin" \
  CARGO_HOME="$CALLER_CARGO_HOME" \
  RUSTUP_HOME="$CALLER_RUSTUP_HOME" \
  cargo test --manifest-path "$REPO_ROOT/Cargo.toml" -p affidavit-courts --locked | tee "$COURT_LOG"

EARL_PASSED="$(python3 - "$COURT_LOG" <<'PY'
import re, sys
txt = open(sys.argv[1]).read()
matches = re.findall(r'^test result: ok\.\s+(\d+)\s+passed;\s+(\d+)\s+failed;\s+(\d+)\s+ignored;', txt, re.M)
if not matches:
    raise SystemExit("no test result lines parsed")
p = sum(int(m[0]) for m in matches)
f = sum(int(m[1]) for m in matches)
i = sum(int(m[2]) for m in matches)
if p == 0 or f != 0:
    raise SystemExit(f"invalid court result p={p} f={f}")
print(f"{p} {f} {i}")
PY
)"
read -r PASSED_N FAILED_N IGNORED_N <<< "$EARL_PASSED"
echo "[6/7] affidavit-courts OK: passed=$PASSED_N failed=$FAILED_N ignored=$IGNORED_N"

# 7. Render manifest via REAL `ggen 26.11.5 sync run --skip-ea-admission` in isolated staging dir,
# verify with `ggen check seal`, and atomically swap manifest + receipt with fsync + rollback.
mkdir -p "$GGEN_STAGE/ontology" "$GGEN_STAGE/templates" "$GGEN_STAGE/queries" "$GGEN_STAGE/config"
cp "$TTL" "$GGEN_STAGE/ontology/affidavit_v26_12_18.ttl"
cp "$REPO_ROOT/templates/affidavit_v26_12_18_manifest.toml.tera" "$GGEN_STAGE/templates/"

cat > "$GGEN_STAGE/queries/manifest.rq" <<RQ
PREFIX dcterms: <http://purl.org/dc/terms/>
SELECT ?source_graph_sha512 ?earl_passed ?earl_failed ?earl_untested WHERE {
  <urn:uuid:0193c8a0-af18-7000-8000-000000000001> dcterms:identifier ?id .
  BIND("${NI_URI}" AS ?source_graph_sha512)
  BIND(${PASSED_N} AS ?earl_passed)
  BIND(${FAILED_N} AS ?earl_failed)
  BIND(${IGNORED_N} AS ?earl_untested)
}
ORDER BY ?source_graph_sha512
RQ

cat > "$GGEN_STAGE/ggen.toml" <<'TOML'
[project]
name = "affidavit-phase0-seal"
version = "26.12.18"

[ontology]
source = "ontology/affidavit_v26_12_18.ttl"

[generation]
output_dir = "."

[[generation.rules]]
name = "phase0-manifest"
query = { file = "queries/manifest.rq" }
template = { file = "templates/affidavit_v26_12_18_manifest.toml.tera" }
output_file = "config/affidavit_v26_12_18_manifest.toml"
mode = "Overwrite"
TOML

(cd "$GGEN_STAGE" && env -i HOME="$ISO_HOME" LC_ALL=C PATH="/usr/bin:/bin" \
  "$GGEN_BIN" sync run --skip-ea-admission --format quiet)

if grep -qE '\{\{|\}\}' "$GGEN_STAGE/config/affidavit_v26_12_18_manifest.toml"; then
  echo "REFUSED_0xE811: unreplaced Tera token in ggen-rendered manifest" >&2
  exit 1
fi
cp "$GGEN_STAGE/config/affidavit_v26_12_18_manifest.toml" "$MANIFEST_TMP"
chmod 0444 "$MANIFEST_TMP"
fsync_path "$MANIFEST_TMP"

(cd "$REPO_ROOT" && env -i HOME="$ISO_HOME" LC_ALL=C PATH="/usr/bin:/bin" \
  "$GGEN_BIN" check seal --manifest "$MANIFEST_TMP" >/dev/null)

ATTEST_LINE="$(env -i HOME="$ISO_HOME" LC_ALL=C \
  PATH="$CALLER_CARGO_HOME/bin:/opt/homebrew/bin:/usr/bin:/bin" \
  CARGO_HOME="$CALLER_CARGO_HOME" RUSTUP_HOME="$CALLER_RUSTUP_HOME" \
  cargo run --quiet --manifest-path "$REPO_ROOT/Cargo.toml" --locked \
    -p affidavit-cli --bin affi-v26-12-18 -- attest-git "$REPO_ROOT")"
HEAD_SHA="$(echo "$ATTEST_LINE" | sed -n 's/.*commit=\([0-9a-f]*\).*/\1/p')"
MERKLE_HEX="$(echo "$ATTEST_LINE" | sed -n 's/.*merkle_sha512=\([0-9a-f]*\).*/\1/p')"
if ! [[ "$HEAD_SHA" =~ ^[0-9a-f]{40}$ ]] || ! [[ "$MERKLE_HEX" =~ ^[0-9a-f]{128}$ ]]; then
  echo "REFUSED_0xE547: invalid attest-git output: $ATTEST_LINE" >&2
  exit 1
fi
cat > "$RECEIPT_TMP" <<EOF
# Phase 0 Unification Seal Receipt — affidavit v26.12.18
[seal]
version = "26.12.18"
phase = "PHASE0_UNIFICATION_SEAL"
sealed_at_pst = "${NOW_ISO}"
blackout_fence_pst = "${BLACKOUT_PST}"
base_head = "${HEAD_SHA}"
head_merkle_sha512 = "${MERKLE_HEX}"
release_face_mode = "PAPER_FIRST_PRIVATE_IMPL"
foss_steward_exemption_claimed = false
source_graph_sha512 = "${NI_URI}"
manifest_path = "config/affidavit_v26_12_18_manifest.toml"
manifest_mode = "0444"
receipt_mode = "0444"
manifest_renderer = "ggen 26.11.5 sync run --skip-ea-admission"
ggen_version = "${GGEN_VER}"
ggen_check_seal = "OK"
openssl_version = "$("$OPENSSL_BIN" version)"
eye_rule_verdict = "IFR_N3_PHASE0_ADMITTED_NON_GA"
sql_rdf_violations = 0
graphlaw_cli = "MISSING_LOCAL"
cross_engine_ifr_parity = "PARTIAL_LOCAL_EYE_SQL_NO_DL_ENGINE"
ga_eligible = false
standing = "PARTIAL_ALIVE"
push_gate = "SAC_MANUAL_PUSH_ACK=1"
earl_passed = ${PASSED_N}
earl_failed = ${FAILED_N}
earl_untested = ${IGNORED_N}
EOF
chmod 0444 "$RECEIPT_TMP"
fsync_path "$RECEIPT_TMP"

if [ -e "$MANIFEST" ]; then
  MANIFEST_BAK="$(mktemp "$REPO_ROOT/config/.manifest.bak.XXXXXX")"
  cp -p "$MANIFEST" "$MANIFEST_BAK"
  fsync_path "$MANIFEST_BAK"
fi
if [ -e "$RECEIPT" ]; then
  RECEIPT_BAK="$(mktemp "$REPO_ROOT/receipts/.receipt.bak.XXXXXX")"
  cp -p "$RECEIPT" "$RECEIPT_BAK"
  fsync_path "$RECEIPT_BAK"
fi

mv -f "$MANIFEST_TMP" "$MANIFEST"
MANIFEST_INSTALLED=1
fsync_path "$REPO_ROOT/config"

mv -f "$RECEIPT_TMP" "$RECEIPT"
RECEIPT_INSTALLED=1
fsync_path "$REPO_ROOT/receipts"

COMMITTED=1
echo "[7/7] Atomic seal complete via ggen 26.11.5 + ggen check seal: manifest 0444 + receipt 0444 (merkle=${MERKLE_HEX:0:16}...)"
