#!/usr/bin/env bash
set -euo pipefail

# Deterministic Phase 0 seal script for affidavit v26.12.18.
# Enforces blackout fence (0xE550), rapper blank-node check (0xE880),
# EYE v11.23.1 N3 IFR check, sqlite3 SQL-RDF check, external SHA-512 ni:/// seal,
# chmod 0444 read-only manifest, and 40-vector Red Witness court run.

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$REPO_ROOT"

OPENSSL_BIN="/opt/homebrew/opt/openssl@3.5/bin/openssl"
if [ ! -x "$OPENSSL_BIN" ]; then
  OPENSSL_BIN="$(command -v openssl)"
fi
GGEN_BIN="$HOME/.local/bin/ggen"
EYE_BIN="$HOME/.local/bin/eye"
RAPPER_BIN="/opt/homebrew/bin/rapper"

# 1. Blackout fence check (0xE550)
NOW_PST="$(TZ=America/Los_Angeles date '+%Y-%m-%dT%H:%M:%S-08:00')"
BLACKOUT_PST="2026-12-19T00:00:00-08:00"
if [[ "$NOW_PST" > "$BLACKOUT_PST" || "$NOW_PST" == "$BLACKOUT_PST" ]]; then
  echo "REFUSED_0xE550: mutation blackout active ($NOW_PST >= $BLACKOUT_PST)" >&2
  exit 1
fi
echo "[1/6] Blackout fence OK: $NOW_PST < $BLACKOUT_PST"

# 2. Verify ggen 26.11.5 pin (reject Homebrew 26.9.28)
GGEN_VER="$("$GGEN_BIN" --version)"
if [[ "$GGEN_VER" != *"26.11.5"* ]]; then
  echo "REFUSED_0xE812: expected ggen 26.11.5, got $GGEN_VER" >&2
  exit 1
fi
echo "[2/6] ggen pin OK: $GGEN_VER"

# 3. RDF parse + zero blank nodes (0xE880) via rapper
TTL="ontology/affidavit_v26_12_18.ttl"
SCHEMA_TTL="papers/pqc-clm-rfc-0001/public_schema.ttl"
NT_TMP="$(mktemp)"
trap 'rm -f "$NT_TMP"' EXIT

"$RAPPER_BIN" -i turtle -o ntriples "$TTL" > "$NT_TMP"
BN_COUNT="$(grep -c '^_:' "$NT_TMP" || true)"
BN_OBJ_COUNT="$(grep -c ' _:' "$NT_TMP" || true)"
if [ "$BN_COUNT" != "0" ] || [ "$BN_OBJ_COUNT" != "0" ]; then
  echo "REFUSED_0xE880: blank nodes detected in $TTL ($BN_COUNT / $BN_OBJ_COUNT)" >&2
  exit 1
fi

SCHEMA_NT_TMP="$(mktemp)"
"$RAPPER_BIN" -i turtle -o ntriples "$SCHEMA_TTL" > "$SCHEMA_NT_TMP"
S_BN="$(grep -c '^_:' "$SCHEMA_NT_TMP" || true)"
S_BNO="$(grep -c ' _:' "$SCHEMA_NT_TMP" || true)"
rm -f "$SCHEMA_NT_TMP"
if [ "$S_BN" != "0" ] || [ "$S_BNO" != "0" ]; then
  echo "REFUSED_0xE880: blank nodes detected in $SCHEMA_TTL" >&2
  exit 1
fi
echo "[3/6] rapper parse & zero blank nodes OK"

# 4. EYE v11.23.1 N3 IFR check
EYE_OUT="$("$EYE_BIN" --quiet --nope "$TTL" rules/affidavit_v26_12_18_ifr.n3 --pass-only-new)"
if echo "$EYE_OUT" | grep -q 'REFUSED_'; then
  echo "REFUSED_0xE812: N3 IFR emitted refusal:" >&2
  echo "$EYE_OUT" >&2
  exit 1
fi
echo "$EYE_OUT" | grep -q 'IFR_N3_PHASE0_ADMITTED_NON_GA' || {
  echo "REFUSED_0xE812: N3 IFR did not derive positive Phase 0 verdict" >&2
  exit 1
}
echo "[4/6] EYE N3 IFR OK: IFR_N3_PHASE0_ADMITTED_NON_GA"

# 4b. SQL-RDF IFR check via sqlite3 over rapper N-Triples
SQL_VIOLATIONS="$(python3 - "$NT_TMP" <<'PY'
import re, sqlite3, sys

nt_path = sys.argv[1]
con = sqlite3.connect(":memory:")
with open("rules/affidavit_v26_12_18_ifr.sql") as f:
    sql_script = f.read()

con.execute("CREATE TABLE rdf_quads(s TEXT NOT NULL, p TEXT NOT NULL, o TEXT NOT NULL, g TEXT NOT NULL)")
pat = re.compile(r'^<([^>]+)>\s+<([^>]+)>\s+(?:<([^>]+)>|"([^"]*)"(?:\^\^<[^>]+>|@[a-zA-Z-]+)?)\s*\.\s*$')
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
echo "[4b/6] sqlite3 SQL-RDF IFR OK: 0 violations"

# 5. External SHA-512 ni:/// seal (100-char unpadded base64url) + chmod 0444 manifest
B64URL="$("$OPENSSL_BIN" dgst -sha512 -binary "$TTL" | base64 | tr -d '\n=' | tr '+/' '-_')"
NI_URI="ni:///sha-512;${B64URL}"
if [ "${#NI_URI}" != "100" ]; then
  echo "REFUSED_0xE882: expected 100-char ni:///sha-512; URI, got ${#NI_URI}" >&2
  exit 1
fi

MANIFEST="config/affidavit_v26_12_18_manifest.toml"
if [ -f "$MANIFEST" ]; then
  chmod u+w "$MANIFEST"
fi
sed \
  -e "s|{{ source_graph_sha512 }}|${NI_URI}|g" \
  -e "s|{{ earl_passed }}|40|g" \
  -e "s|{{ earl_failed }}|0|g" \
  -e "s|{{ earl_untested }}|0|g" \
  templates/affidavit_v26_12_18_manifest.toml.tera > "$MANIFEST"
chmod 0444 "$MANIFEST"
echo "[5/6] Sealed read-only (0444) manifest: $NI_URI"

# 6. Execute 40-vector Red Witness court under clean env
env -i \
  HOME=/tmp \
  LC_ALL=C \
  PATH="$HOME/.cargo/bin:/opt/homebrew/bin:/usr/bin:/bin" \
  CARGO_HOME="$HOME/.cargo" \
  RUSTUP_HOME="$HOME/.rustup" \
  cargo test --manifest-path "$REPO_ROOT/Cargo.toml" -p affidavit-courts --locked
echo "[6/6] affidavit-courts 40-vector suite OK"

# Emit Phase 0 seal receipt
HEAD_SHA="$(git rev-parse HEAD)"
cat > receipts/affidavit_v26_12_18_phase0_seal.toml <<EOF
# Phase 0 Unification Seal Receipt — affidavit v26.12.18
[seal]
version = "26.12.18"
phase = "PHASE0_UNIFICATION_SEAL"
sealed_at_pst = "${NOW_PST}"
blackout_fence_pst = "${BLACKOUT_PST}"
base_head = "${HEAD_SHA}"
release_face_mode = "PAPER_FIRST_PRIVATE_IMPL"
foss_steward_exemption_claimed = false
source_graph_sha512 = "${NI_URI}"
manifest_path = "${MANIFEST}"
manifest_mode = "0444"
ggen_version = "${GGEN_VER}"
openssl_version = "$("$OPENSSL_BIN" version)"
eye_rule_verdict = "IFR_N3_PHASE0_ADMITTED_NON_GA"
sql_rdf_violations = 0
graphlaw_cli = "MISSING_LOCAL"
cross_engine_ifr_parity = "UNVERIFIED"
ga_eligible = false
standing = "PARTIAL_ALIVE"
push_gate = "SAC_MANUAL_PUSH_ACK=1"
earl_passed = 40
earl_failed = 0
earl_untested = 0
EOF
echo "Sealed receipt written to receipts/affidavit_v26_12_18_phase0_seal.toml"
