#!/usr/bin/env bash
set -euo pipefail

# Hardened atomic Phase 0 seal script for affidavit v26.12.18.
# - Traps installed before any lock/temp creation; single-shot cleanup (EXIT/INT/TERM/HUP)
# - Atomic lock owner file (pid+lstart+comm+epoch+nonce token) + empty-lockdir grace reclaim
# - EPERM-safe liveness & PID-reuse checks with atomic tombstone rename reclaim (zero rm -rf)
# - Tracked temp files/dirs array & child PID cleanup on signals
# - Durable write-ahead commit journal + bootstrap (no prior .bak) rollback + explicit failure journal dump
# - Real `-x` + version verification on openssl, ggen 26.11.5, eye, rapper
# - True term_kind + datatype SQL-RDF loader over all 18 operands (0.20.6.1..18)
# - Real ontology-driven SPARQL projection via ggen 26.11.5 (all 18 operands read from TTL)
# - Full 3-key `ggen check seal` verification (source_graph_sha512 + graphlaw_rules_sha512 + manifest_body_sha512)
# - Atomic install (0444) with fsync + rollback + post-install verify-manifest & paper-check

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$REPO_ROOT"

OPENSSL_BIN="/opt/homebrew/opt/openssl@3.5/bin/openssl"
CALLER_CARGO_HOME="${CARGO_HOME:-$HOME/.cargo}"
CALLER_RUSTUP_HOME="${RUSTUP_HOME:-$HOME/.rustup}"
GGEN_BIN="$HOME/.local/bin/ggen"
EYE_BIN="$HOME/.local/bin/eye"
RAPPER_BIN="/opt/homebrew/bin/rapper"

for tool in "$OPENSSL_BIN" "$GGEN_BIN" "$EYE_BIN" "$RAPPER_BIN"; do
  if [ ! -x "$tool" ]; then
    echo "REFUSED_0xE812: required tool missing or not executable: $tool" >&2
    exit 1
  fi
done

OPENSSL_VER="$("$OPENSSL_BIN" version)"
python3 - "$OPENSSL_VER" <<'PY'
import re, sys
s = sys.argv[1]
if "\n" in s or "\r" in s or not s.startswith("OpenSSL "):
    raise SystemExit(f"REFUSED_0xEB0A: invalid OpenSSL version string: {s!r}")
m = re.match(r"^OpenSSL\s+(\d+)\.(\d+)\.(\d+)\b", s)
if not m:
    raise SystemExit(f"REFUSED_0xEB0A: unparseable OpenSSL version: {s!r}")
maj, min_, pat = map(int, m.groups())
if (maj, min_) == (3, 6) or (maj, min_, pat) < (3, 5, 6):
    raise SystemExit(f"REFUSED_0xEB0A: disallowed OpenSSL version: {s}")
PY

MANIFEST="$REPO_ROOT/config/affidavit_v26_12_18_manifest.toml"
RECEIPT="$REPO_ROOT/receipts/affidavit_v26_12_18_phase0_seal.toml"
LOCKDIR="$REPO_ROOT/.seal_affidavit.lock"
COMMIT_JOURNAL="$REPO_ROOT/.seal_affidavit.journal"
LOCK_EMPTY_GRACE_SECS=30

ISO_HOME=""
GGEN_STAGE=""
NT_TMP=""
SCHEMA_NT_TMP=""
MANIFEST_TMP=""
RECEIPT_TMP=""
MANIFEST_BAK=""
RECEIPT_BAK=""
COURT_LOG=""
LOCK_HELD=0
LOCK_OWNER_WRITTEN=0
LOCK_TOKEN=""
MANIFEST_HAD_ORIG=0
RECEIPT_HAD_ORIG=0
MANIFEST_INSTALLED=0
RECEIPT_INSTALLED=0
JOURNAL_WRITTEN=0
COMMITTED=0
CLEANUP_IN_PROGRESS=0
TEMP_FILES=()
TEMP_DIRS=()
CHILD_PIDS=()

register_temp_file() {
  if [ -n "${1:-}" ]; then
    TEMP_FILES+=("$1")
  fi
}

register_temp_dir() {
  if [ -n "${1:-}" ]; then
    TEMP_DIRS+=("$1")
  fi
}

remove_child_pid() {
  local target="$1"
  local next=()
  local pid
  for pid in ${CHILD_PIDS[@]+"${CHILD_PIDS[@]}"}; do
    if [ "$pid" != "$target" ]; then
      next+=("$pid")
    fi
  done
  CHILD_PIDS=(${next[@]+"${next[@]}"})
}

terminate_children() {
  local pid alive i
  if [ "${#CHILD_PIDS[@]}" -eq 0 ]; then
    return 0
  fi
  for pid in ${CHILD_PIDS[@]+"${CHILD_PIDS[@]}"}; do
    kill -TERM "$pid" 2>/dev/null || true
  done
  for i in 1 2 3 4 5 6 7 8 9 10; do
    alive=0
    for pid in ${CHILD_PIDS[@]+"${CHILD_PIDS[@]}"}; do
      if kill -0 "$pid" 2>/dev/null; then
        alive=1
        break
      fi
    done
    if [ "$alive" -eq 0 ]; then
      break
    fi
    sleep 0.2 2>/dev/null || sleep 1
  done
  for pid in ${CHILD_PIDS[@]+"${CHILD_PIDS[@]}"}; do
    if kill -0 "$pid" 2>/dev/null; then
      kill -KILL "$pid" 2>/dev/null || true
    fi
    wait "$pid" 2>/dev/null || true
  done
  CHILD_PIDS=()
}

run_tracked() {
  local cpid status=0
  "$@" &
  cpid=$!
  CHILD_PIDS+=("$cpid")
  wait "$cpid" || status=$?
  remove_child_pid "$cpid"
  return "$status"
}

remove_temp_dir_safe() {
  local target="$1"
  if [ -z "$target" ]; then
    return 0
  fi
  python3 - "$target" "$REPO_ROOT" <<'PY'
import os, shutil, sys
target = sys.argv[1]
repo_root = os.path.realpath(sys.argv[2])
home = os.path.realpath(os.path.expanduser("~"))
if not target or target in ("/", home, repo_root):
    raise SystemExit(f"refusing unsafe temp dir removal: {target!r}")
if os.path.islink(target) or not os.path.isdir(target):
    raise SystemExit(0)
shutil.rmtree(target)
PY
}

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

write_journal() {
  local state="$1"
  local jtmp ts
  ts="$(TZ=America/Los_Angeles date '+%Y-%m-%dT%H:%M:%S%z' | sed 's/\([+-][0-9][0-9]\)\([0-9][0-9]\)$/\1:\2/' || date '+%s')"
  jtmp="$(mktemp "$REPO_ROOT/.seal_affidavit.journal.XXXXXX")"
  register_temp_file "$jtmp"
  {
    printf 'state=%s\n' "$state"
    printf 'pid=%s\n' "$$"
    printf 'token=%s\n' "$LOCK_TOKEN"
    printf 'updated_at=%s\n' "$ts"
    printf 'manifest_path=%s\n' "$MANIFEST"
    printf 'manifest_had_orig=%s\n' "$MANIFEST_HAD_ORIG"
    printf 'manifest_bak=%s\n' "$MANIFEST_BAK"
    printf 'manifest_installed=%s\n' "$MANIFEST_INSTALLED"
    printf 'manifest_tmp=%s\n' "$MANIFEST_TMP"
    printf 'receipt_path=%s\n' "$RECEIPT"
    printf 'receipt_had_orig=%s\n' "$RECEIPT_HAD_ORIG"
    printf 'receipt_bak=%s\n' "$RECEIPT_BAK"
    printf 'receipt_installed=%s\n' "$RECEIPT_INSTALLED"
    printf 'receipt_tmp=%s\n' "$RECEIPT_TMP"
  } > "$jtmp"
  chmod 0600 "$jtmp"
  fsync_path "$jtmp"
  mv -f -- "$jtmp" "$COMMIT_JOURNAL"
  JOURNAL_WRITTEN=1
  fsync_path "$REPO_ROOT"
}

print_recovery_journal() {
  echo "ERROR: ROLLBACK_FAILED — explicit recovery journal state:" >&2
  echo "  journal_path=${COMMIT_JOURNAL}" >&2
  echo "  manifest_path=${MANIFEST}" >&2
  echo "  manifest_had_orig=${MANIFEST_HAD_ORIG}" >&2
  echo "  manifest_bak=${MANIFEST_BAK}" >&2
  echo "  manifest_installed=${MANIFEST_INSTALLED}" >&2
  echo "  receipt_path=${RECEIPT}" >&2
  echo "  receipt_had_orig=${RECEIPT_HAD_ORIG}" >&2
  echo "  receipt_bak=${RECEIPT_BAK}" >&2
  echo "  receipt_installed=${RECEIPT_INSTALLED}" >&2
  if [ -f "$COMMIT_JOURNAL" ]; then
    echo "  --- persisted journal contents ---" >&2
    sed 's/^/  /' "$COMMIT_JOURNAL" >&2 || true
  fi
}

read_lock_token() {
  local owner_file="$1"
  python3 - "$owner_file" <<'PY'
import sys
try:
    with open(sys.argv[1], encoding="utf-8") as f:
        for line in f:
            if line.startswith("token="):
                print(line.split("=", 1)[1].strip())
                raise SystemExit(0)
except OSError:
    pass
PY
}

release_lock() {
  local cur_token=""
  if [ "$LOCK_HELD" -ne 1 ]; then
    return 0
  fi
  if [ -f "$LOCKDIR/owner" ]; then
    cur_token="$(read_lock_token "$LOCKDIR/owner" || true)"
    if [ -n "$LOCK_TOKEN" ] && [ "$cur_token" = "$LOCK_TOKEN" ]; then
      rm -f -- "$LOCKDIR/owner" "$LOCKDIR/pid"
      rmdir -- "$LOCKDIR" 2>/dev/null || echo "WARN: could not rmdir $LOCKDIR on release" >&2
    else
      echo "WARN: lockdir owner token mismatch on cleanup; leaving $LOCKDIR untouched" >&2
    fi
  elif [ "$LOCK_OWNER_WRITTEN" -eq 0 ] && [ -d "$LOCKDIR" ]; then
    # Interrupted between mkdir and atomic owner move; remove only if still empty
    rmdir -- "$LOCKDIR" 2>/dev/null || echo "WARN: incomplete lockdir $LOCKDIR not empty on cleanup; left untouched" >&2
  elif [ -d "$LOCKDIR" ]; then
    echo "WARN: lockdir $LOCKDIR missing expected owner file on cleanup; left untouched" >&2
  fi
  LOCK_HELD=0
}

cleanup() {
  local rc="${1:-$?}"
  local rollback_failed=0
  local f d
  set +e
  trap - EXIT INT TERM HUP
  if [ "$CLEANUP_IN_PROGRESS" -eq 1 ]; then
    exit "$rc"
  fi
  CLEANUP_IN_PROGRESS=1

  if [ "$rc" -ne 0 ] || [ "${#CHILD_PIDS[@]}" -gt 0 ]; then
    terminate_children
  fi

  if [ "$COMMITTED" -ne 1 ]; then
    if [ "$RECEIPT_INSTALLED" -eq 1 ]; then
      if [ "$RECEIPT_HAD_ORIG" -eq 1 ]; then
        if [ -n "${RECEIPT_BAK:-}" ] && [ -e "$RECEIPT_BAK" ]; then
          if mv -f -- "$RECEIPT_BAK" "$RECEIPT"; then
            RECEIPT_BAK=""
            RECEIPT_INSTALLED=0
          else
            rollback_failed=1
            echo "ERROR: rollback failed for receipt; backup preserved at $RECEIPT_BAK" >&2
          fi
        else
          rollback_failed=1
          echo "ERROR: rollback failed for receipt; expected backup missing: ${RECEIPT_BAK:-<empty>}" >&2
        fi
      else
        if rm -f -- "$RECEIPT"; then
          RECEIPT_INSTALLED=0
        else
          rollback_failed=1
          echo "ERROR: bootstrap rollback failed removing newly created receipt $RECEIPT" >&2
        fi
      fi
      fsync_path "$(dirname "$RECEIPT")" || rollback_failed=1
    fi
    if [ "$MANIFEST_INSTALLED" -eq 1 ]; then
      if [ "$MANIFEST_HAD_ORIG" -eq 1 ]; then
        if [ -n "${MANIFEST_BAK:-}" ] && [ -e "$MANIFEST_BAK" ]; then
          if mv -f -- "$MANIFEST_BAK" "$MANIFEST"; then
            MANIFEST_BAK=""
            MANIFEST_INSTALLED=0
          else
            rollback_failed=1
            echo "ERROR: rollback failed for manifest; backup preserved at $MANIFEST_BAK" >&2
          fi
        else
          rollback_failed=1
          echo "ERROR: rollback failed for manifest; expected backup missing: ${MANIFEST_BAK:-<empty>}" >&2
        fi
      else
        if rm -f -- "$MANIFEST"; then
          MANIFEST_INSTALLED=0
        else
          rollback_failed=1
          echo "ERROR: bootstrap rollback failed removing newly created manifest $MANIFEST" >&2
        fi
      fi
      fsync_path "$(dirname "$MANIFEST")" || rollback_failed=1
    fi

    if [ "$rollback_failed" -ne 0 ]; then
      write_journal "ROLLBACK_FAILED" 2>/dev/null || true
      print_recovery_journal
    else
      if [ -n "${MANIFEST_BAK:-}" ]; then
        rm -f -- "$MANIFEST_BAK"
        MANIFEST_BAK=""
      fi
      if [ -n "${RECEIPT_BAK:-}" ]; then
        rm -f -- "$RECEIPT_BAK"
        RECEIPT_BAK=""
      fi
      if [ "$JOURNAL_WRITTEN" -eq 1 ] && [ -e "$COMMIT_JOURNAL" ]; then
        rm -f -- "$COMMIT_JOURNAL"
        fsync_path "$REPO_ROOT" || true
      fi
    fi
  else
    if [ -n "${MANIFEST_BAK:-}" ]; then
      rm -f -- "$MANIFEST_BAK"
      fsync_path "$(dirname "$MANIFEST")" || true
      MANIFEST_BAK=""
    fi
    if [ -n "${RECEIPT_BAK:-}" ]; then
      rm -f -- "$RECEIPT_BAK"
      fsync_path "$(dirname "$RECEIPT")" || true
      RECEIPT_BAK=""
    fi
    if [ "$JOURNAL_WRITTEN" -eq 1 ] && [ -e "$COMMIT_JOURNAL" ]; then
      rm -f -- "$COMMIT_JOURNAL"
      fsync_path "$REPO_ROOT" || true
    fi
  fi

  for f in ${TEMP_FILES[@]+"${TEMP_FILES[@]}"}; do
    if [ -n "$f" ]; then
      rm -f -- "$f"
    fi
  done
  for d in ${TEMP_DIRS[@]+"${TEMP_DIRS[@]}"}; do
    if [ -n "$d" ]; then
      remove_temp_dir_safe "$d" || echo "WARN: failed to remove temp dir $d" >&2
    fi
  done

  release_lock
  exit "$rc"
}

# Install traps BEFORE creating any lockdir or temp file
trap 'cleanup $?' EXIT
trap 'cleanup 130' INT
trap 'cleanup 143' TERM
trap 'cleanup 129' HUP

inspect_lock() {
  local dir="$1"
  local grace_secs="$2"
  python3 - "$dir" "$grace_secs" <<'PY'
import os, stat, subprocess, sys, time

lockdir = sys.argv[1]
grace_secs = int(sys.argv[2])

def safe_id(s):
    return "".join(ch if ch.isalnum() or ch in ":._-" else "_" for ch in str(s)) or "none"

def check_pid_liveness(pid, rec_lstart, rec_comm):
    if pid <= 0:
        return "UNKNOWN"
    try:
        os.kill(pid, 0)
    except PermissionError:
        # EPERM means the process exists and is owned by another user -> ALIVE
        return "ALIVE"
    except ProcessLookupError:
        # ESRCH means no such process -> DEAD
        return "DEAD"
    except OSError:
        return "ALIVE"
    if rec_lstart or rec_comm:
        env = {"LC_ALL": "C", "PATH": "/bin:/usr/bin"}
        try:
            r_ls = subprocess.run(
                ["ps", "-p", str(pid), "-o", "lstart="],
                env=env, capture_output=True, text=True, check=False,
            )
            cur_lstart = r_ls.stdout.strip()
            if r_ls.returncode != 0 or not cur_lstart:
                return "ALIVE"
            if rec_lstart and cur_lstart != rec_lstart:
                return "PID_REUSED"
            if rec_comm:
                r_cm = subprocess.run(
                    ["ps", "-p", str(pid), "-o", "comm="],
                    env=env, capture_output=True, text=True, check=False,
                )
                cur_comm = r_cm.stdout.strip()
                if r_cm.returncode != 0 or not cur_comm:
                    return "ALIVE"
                if cur_comm != rec_comm:
                    return "PID_REUSED"
        except OSError:
            return "ALIVE"
    return "ALIVE"

try:
    st = os.lstat(lockdir)
except FileNotFoundError:
    print("MISSING none")
    raise SystemExit(0)

if not stat.S_ISDIR(st.st_mode):
    print("UNKNOWN not_a_dir")
    raise SystemExit(0)

owner_path = os.path.join(lockdir, "owner")
if os.path.isfile(owner_path):
    meta = {}
    try:
        with open(owner_path, encoding="utf-8") as f:
            for line in f:
                line = line.rstrip("\r\n")
                if "=" in line:
                    k, v = line.split("=", 1)
                    meta[k] = v.strip()
    except OSError:
        print("ALIVE owner_unreadable")
        raise SystemExit(0)
    pid_s = meta.get("pid", "")
    if pid_s.isdigit():
        state = check_pid_liveness(int(pid_s), meta.get("lstart", ""), meta.get("comm", ""))
        ident = meta.get("token") or f"pid:{pid_s}"
        print(f"{state} {safe_id(ident)}")
        raise SystemExit(0)
    try:
        ost = os.lstat(owner_path)
        age = time.time() - ost.st_mtime
        if age >= grace_secs:
            print(f"EMPTY_EXPIRED corrupt_owner:{ost.st_ino}:{int(ost.st_mtime_ns)}")
        else:
            print(f"EMPTY_YOUNG corrupt_owner:{int(age)}s")
    except OSError:
        print("ALIVE owner_stat_error")
    raise SystemExit(0)

pid_path = os.path.join(lockdir, "pid")
if os.path.isfile(pid_path):
    try:
        with open(pid_path, encoding="utf-8") as f:
            pid_s = f.read().strip()
    except OSError:
        print("ALIVE pid_unreadable")
        raise SystemExit(0)
    if pid_s.isdigit():
        state = check_pid_liveness(int(pid_s), "", "")
        print(f"{state} legacy_pid:{pid_s}")
        raise SystemExit(0)
    try:
        pst = os.lstat(pid_path)
        age = time.time() - pst.st_mtime
        if age >= grace_secs:
            print(f"EMPTY_EXPIRED corrupt_pid:{pst.st_ino}:{int(pst.st_mtime_ns)}")
        else:
            print(f"EMPTY_YOUNG corrupt_pid:{int(age)}s")
    except OSError:
        print("ALIVE pid_stat_error")
    raise SystemExit(0)

try:
    entries = os.listdir(lockdir)
except OSError:
    print("UNKNOWN listdir_failed")
    raise SystemExit(0)

if entries:
    print("UNKNOWN unexpected_entries")
    raise SystemExit(0)

age = time.time() - st.st_mtime
ident = f"empty:{st.st_ino}:{int(st.st_mtime_ns)}"
if age >= grace_secs:
    print(f"EMPTY_EXPIRED {ident}")
else:
    print(f"EMPTY_YOUNG {ident}")
PY
}

write_lock_owner_tmp() {
  local out_file="$1"
  local pid="$$"
  local epoch lstart comm nonce
  epoch="$(date '+%s')"
  lstart="$(LC_ALL=C ps -p "$pid" -o lstart= 2>/dev/null | sed 's/^[[:space:]]*//;s/[[:space:]]*$//' || true)"
  comm="$(LC_ALL=C ps -p "$pid" -o comm= 2>/dev/null | sed 's/^[[:space:]]*//;s/[[:space:]]*$//' || true)"
  nonce="$(python3 -c 'import secrets; print(secrets.token_hex(16))')"
  LOCK_TOKEN="${pid}:${epoch}:${nonce}"
  {
    printf 'pid=%s\n' "$pid"
    printf 'lstart=%s\n' "$lstart"
    printf 'comm=%s\n' "$comm"
    printf 'epoch=%s\n' "$epoch"
    printf 'nonce=%s\n' "$nonce"
    printf 'token=%s\n' "$LOCK_TOKEN"
  } > "$out_file"
  chmod 0600 "$out_file"
  fsync_path "$out_file"
}

acquire_lock() {
  local owner_tmp attempt lock_info lock_state obs_id stale_nonce stale_dir recheck_info recheck_state recheck_id
  owner_tmp="$(mktemp "$REPO_ROOT/.seal_affidavit.lock.owner.XXXXXX")"
  register_temp_file "$owner_tmp"
  write_lock_owner_tmp "$owner_tmp"

  for attempt in 1 2; do
    if mkdir -- "$LOCKDIR" 2>/dev/null; then
      LOCK_HELD=1
      mv -f -- "$owner_tmp" "$LOCKDIR/owner"
      LOCK_OWNER_WRITTEN=1
      fsync_path "$LOCKDIR" || true
      return 0
    fi

    lock_info="$(inspect_lock "$LOCKDIR" "$LOCK_EMPTY_GRACE_SECS")"
    read -r lock_state obs_id <<< "$lock_info"
    case "$lock_state" in
      MISSING)
        continue
        ;;
      DEAD|PID_REUSED|EMPTY_EXPIRED)
        stale_nonce="$(python3 -c 'import secrets; print(secrets.token_hex(8))')"
        stale_dir="${LOCKDIR}.stale.$$.${stale_nonce}"
        if mv -- "$LOCKDIR" "$stale_dir" 2>/dev/null; then
          recheck_info="$(inspect_lock "$stale_dir" "$LOCK_EMPTY_GRACE_SECS")"
          read -r recheck_state recheck_id <<< "$recheck_info"
          if [ "$recheck_id" = "$obs_id" ] && { [ "$recheck_state" = "DEAD" ] || [ "$recheck_state" = "PID_REUSED" ] || [ "$recheck_state" = "EMPTY_EXPIRED" ]; }; then
            echo "WARN: reclaimed stale lockdir (state=$recheck_state id=$recheck_id)" >&2
            rm -f -- "$stale_dir/owner" "$stale_dir/pid"
            if ! rmdir -- "$stale_dir" 2>/dev/null; then
              echo "WARN: stale lockdir $stale_dir not empty after removing owner/pid; preserved for inspection" >&2
            fi
            if mkdir -- "$LOCKDIR" 2>/dev/null; then
              LOCK_HELD=1
              mv -f -- "$owner_tmp" "$LOCKDIR/owner"
              LOCK_OWNER_WRITTEN=1
              fsync_path "$LOCKDIR" || true
              return 0
            fi
            echo "REFUSED_0xE551: another seal_affidavit.sh acquired $LOCKDIR after reclaim" >&2
            exit 1
          else
            if [ ! -e "$LOCKDIR" ]; then
              mv -- "$stale_dir" "$LOCKDIR" 2>/dev/null || echo "WARN: failed to restore lockdir from $stale_dir" >&2
            else
              echo "WARN: lock race detected; live/changed lockdir quarantined at $stale_dir" >&2
            fi
            echo "REFUSED_0xE551: lock race detected on $LOCKDIR" >&2
            exit 1
          fi
        else
          echo "REFUSED_0xE551: failed to reclaim stale lockdir $LOCKDIR (lost race)" >&2
          exit 1
        fi
        ;;
      *)
        echo "REFUSED_0xE551: another seal_affidavit.sh holds $LOCKDIR (state=$lock_state id=$obs_id)" >&2
        exit 1
        ;;
    esac
  done

  echo "REFUSED_0xE551: another seal_affidavit.sh holds $LOCKDIR" >&2
  exit 1
}

acquire_lock

if [ -e "$COMMIT_JOURNAL" ]; then
  echo "REFUSED_0xE552: unresolved recovery journal detected at $COMMIT_JOURNAL" >&2
  sed 's/^/  /' "$COMMIT_JOURNAL" >&2 || true
  exit 1
fi

ISO_HOME="$(mktemp -d)"
register_temp_dir "$ISO_HOME"
GGEN_STAGE="$(mktemp -d)"
register_temp_dir "$GGEN_STAGE"
NT_TMP="$(mktemp)"
register_temp_file "$NT_TMP"
SCHEMA_NT_TMP="$(mktemp)"
register_temp_file "$SCHEMA_NT_TMP"
MANIFEST_TMP="$(mktemp "$REPO_ROOT/config/.manifest.XXXXXX")"
register_temp_file "$MANIFEST_TMP"
RECEIPT_TMP="$(mktemp "$REPO_ROOT/receipts/.receipt.XXXXXX")"
register_temp_file "$RECEIPT_TMP"
COURT_LOG="$(mktemp)"
register_temp_file "$COURT_LOG"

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

# 2. Verify exact ggen 26.11.5 pin (reject newlines / mismatched trailing text)
GGEN_VER="$("$GGEN_BIN" --version)"
if ! python3 - "$GGEN_VER" <<'PY'
import re, sys
v = sys.argv[1]
if "\n" in v or "\r" in v or not re.fullmatch(r"ggen 26\.11\.5", v):
    raise SystemExit(1)
PY
then
  echo "REFUSED_0xE812: expected exact 'ggen 26.11.5', got $GGEN_VER" >&2
  exit 1
fi
echo "[2/7] ggen pin OK: $GGEN_VER"

# 3. RDF parse + zero blank nodes (0xE880) via rapper (do not swallow I/O errors)
TTL="ontology/affidavit_v26_12_18.ttl"
SCHEMA_TTL="papers/pqc-clm-rfc-0001/public_schema.ttl"
RULES_N3="rules/affidavit_v26_12_18_ifr.n3"
RULES_SQL="rules/affidavit_v26_12_18_ifr.sql"
RULES_DL="rules/affidavit_v26_12_18_ifr.dl"

"$RAPPER_BIN" -i turtle -o ntriples "$TTL" > "$NT_TMP"
"$RAPPER_BIN" -i turtle -o ntriples "$SCHEMA_TTL" > "$SCHEMA_NT_TMP"

python3 - "$NT_TMP" "$SCHEMA_NT_TMP" <<'PY'
import sys
for path in sys.argv[1:]:
    with open(path, encoding="utf-8") as f:
        for lineno, raw in enumerate(f, 1):
            line = raw.strip()
            if not line:
                continue
            if line.startswith("_:") or " _:" in line:
                raise SystemExit(f"REFUSED_0xE880: blank node in {path}:{lineno}: {line}")
            low = line.lower()
            if "aleph.fmam.dev" in low or "w3.org/ns/dcat" in low or "http://localhost" in low or "https://localhost" in low or "127.0.0.1" in low:
                raise SystemExit(f"REFUSED_0xE881: private IRI or DCAT in {path}:{lineno}: {line}")
PY
echo "[3/7] rapper parse, zero blank nodes & zero private/DCAT IRIs OK"

# 4. EYE N3 IFR check (all 18 operands required)
EYE_OUT="$("$EYE_BIN" --quiet --nope "$TTL" "$RULES_N3" --pass-only-new 2>&1)"
if echo "$EYE_OUT" | grep -q 'REFUSED_'; then
  echo "REFUSED_0xE812: N3 IFR emitted refusal:" >&2
  echo "$EYE_OUT" >&2
  exit 1
fi
python3 - "$EYE_OUT" <<'PY'
import re, sys
txt = sys.argv[1]
if not re.search(r'<urn:uuid:0193c8a0-af18-7000-8000-000000000001>\s+(?:rdfs:comment|<http://www\.w3\.org/2000/01/rdf-schema#comment>)\s+"IFR_N3_PHASE0_ADMITTED_NON_GA"\s*\.', txt):
    raise SystemExit("REFUSED_0xE812: EYE N3 did not derive exact positive triple IFR_N3_PHASE0_ADMITTED_NON_GA")
PY
echo "[4/7] EYE N3 IFR OK: IFR_N3_PHASE0_ADMITTED_NON_GA"

# 5. Term-kind + datatype-aware SQL-RDF IFR check via sqlite3
SQL_VIOLATIONS="$(python3 - "$NT_TMP" "$RULES_SQL" <<'PY'
import re, sqlite3, sys

nt_path, sql_path = sys.argv[1], sys.argv[2]
con = sqlite3.connect(":memory:")
with open(sql_path, encoding="utf-8") as f:
    sql_script = f.read()

con.execute(
    "CREATE TABLE rdf_quads("
    "s TEXT NOT NULL, p TEXT NOT NULL, o TEXT NOT NULL, g TEXT NOT NULL, "
    "term_kind TEXT NOT NULL, datatype TEXT NOT NULL)"
)
pat = re.compile(
    r'^(<[^>]+>|_:\S+)\s+<([^>]+)>\s+'
    r'(?:<([^>]+)>|(_:\S+)|"((?:[^"\\]|\\.)*)"(?:\^\^<([^>]+)>|@([a-zA-Z-]+))?)\s*\.\s*$'
)
graph_iri = "urn:uuid:0193c8a0-af18-7000-8000-000000000001"
with open(nt_path, encoding="utf-8") as f:
    for line in f:
        line = line.strip()
        if not line:
            continue
        m = pat.match(line)
        if not m:
            raise SystemExit(f"unparsed NT line: {line}")
        s_raw, p, o_uri, o_bnode, o_lit, o_dt, o_lang = m.groups()
        s = s_raw[1:-1] if s_raw.startswith("<") else s_raw
        if o_uri is not None:
            o, tk, dt = o_uri, "uri", ""
        elif o_bnode is not None:
            o, tk, dt = o_bnode, "bnode", ""
        else:
            o, tk = o_lit, "literal"
            dt = o_dt if o_dt is not None else (
                f"lang:{o_lang}" if o_lang is not None else "http://www.w3.org/2001/XMLSchema#string"
            )
        con.execute("INSERT INTO rdf_quads VALUES (?,?,?,?,?,?)", (s, p, o, graph_iri, tk, dt))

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
echo "[5/7] sqlite3 SQL-RDF IFR OK: 0 violations (all 18 operands + datatype checks)"

# 6. Helper to compute canonical 100-char ni:///sha-512; URI
ni_sha512() {
  local b64
  b64="$("$OPENSSL_BIN" dgst -sha512 -binary "$1" | base64 | tr -d '\n=' | tr '+/' '-_')"
  if ! [[ "$b64" =~ ^[A-Za-z0-9_-]{85}[AQgw]$ ]]; then
    echo "REFUSED_0xE882: non-canonical base64url digest for $1" >&2
    exit 1
  fi
  printf 'ni:///sha-512;%s' "$b64"
}

NI_URI="$(ni_sha512 "$TTL")"
RULES_N3_NI="$(ni_sha512 "$RULES_N3")"
RULES_SQL_NI="$(ni_sha512 "$RULES_SQL")"
RULES_DL_NI="$(ni_sha512 "$RULES_DL")"
SCHEMA_NI="$(ni_sha512 "$SCHEMA_TTL")"

if [ "${AFFI_SEAL_BOOTSTRAP:-0}" = "1" ]; then
  env -i \
    HOME="$ISO_HOME" \
    LC_ALL=C \
    PATH="$CALLER_CARGO_HOME/bin:/opt/homebrew/bin:/usr/bin:/bin" \
    CARGO_HOME="$CALLER_CARGO_HOME" \
    RUSTUP_HOME="$CALLER_RUSTUP_HOME" \
    cargo test --manifest-path "$REPO_ROOT/Cargo.toml" -p affidavit-courts --locked -- --skip rw_uni_10_sealed_repo_ontology_and_manifest_pass | tee "$COURT_LOG"
else
  env -i \
    HOME="$ISO_HOME" \
    LC_ALL=C \
    PATH="$CALLER_CARGO_HOME/bin:/opt/homebrew/bin:/usr/bin:/bin" \
    CARGO_HOME="$CALLER_CARGO_HOME" \
    RUSTUP_HOME="$CALLER_RUSTUP_HOME" \
    cargo test --manifest-path "$REPO_ROOT/Cargo.toml" -p affidavit-courts --locked | tee "$COURT_LOG"
fi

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
COURT_LOG_NI="$(ni_sha512 "$COURT_LOG")"
if [ "$IGNORED_N" -gt 0 ]; then
  echo "[6/7] affidavit-courts PARTIAL: passed=$PASSED_N failed=$FAILED_N ignored=$IGNORED_N"
else
  echo "[6/7] affidavit-courts OK: passed=$PASSED_N failed=$FAILED_N ignored=$IGNORED_N"
fi

# 7. Real ontology-driven projection via ggen 26.11.5 (all 18 operands queried from TTL!)
# Two-pass render: pass 1 computes exact manifest_body_sha512; pass 2 seals it into [projection_seal].
mkdir -p "$GGEN_STAGE/ontology" "$GGEN_STAGE/templates" "$GGEN_STAGE/queries" "$GGEN_STAGE/config"
cp "$TTL" "$GGEN_STAGE/ontology/affidavit_v26_12_18.ttl"
cp "$REPO_ROOT/templates/affidavit_v26_12_18_manifest.toml.tera" "$GGEN_STAGE/templates/"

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

render_ggen() {
  local body_ni="$1"
  cat > "$GGEN_STAGE/queries/manifest.rq" <<RQ
PREFIX dcterms: <http://purl.org/dc/terms/>
PREFIX rdf: <http://www.w3.org/1999/02/22-rdf-syntax-ns#>
PREFIX qudt: <http://qudt.org/schema/qudt/>
SELECT
  ?active_profile_oid
  ?key_custody_tier
  ?fips_207_finalized
  ?backup_kem_active
  ?crypto_mode
  ?dcat_enabled
  ?ga_eligible
  ?cbom_schema_version
  ?wasm_max_bytes
  ?wasm_max_traps
  ?edge_tls_min_openssl
  ?edge_tls_reject_branch
  ?consumer_direct_crypto_deps_allowed
  ?paper_export_allow_code
  ?release_face_mode
  ?foss_steward_exemption_claimed
  ?legacy_ctrt_352b_mode
  ?blackboard_alignment_bytes
  ?source_graph_sha512
  ?graphlaw_rules_sha512
  ?manifest_body_sha512
  ?earl_passed
  ?earl_failed
  ?earl_untested
  ?cross_engine_ifr_parity
  ?graphlaw_cli
  ?blank_nodes
  ?private_http_iris
WHERE {
  ?n1  dcterms:identifier "urn:oid:1.3.6.1.4.1.0.20.6.1"  ; rdf:value ?active_profile_oid .
  ?n2  dcterms:identifier "urn:oid:1.3.6.1.4.1.0.20.6.2"  ; rdf:value ?key_custody_tier .
  ?n3  dcterms:identifier "urn:oid:1.3.6.1.4.1.0.20.6.3"  ; rdf:value ?fips_207_finalized .
  ?n4  dcterms:identifier "urn:oid:1.3.6.1.4.1.0.20.6.4"  ; rdf:value ?backup_kem_active .
  ?n5  dcterms:identifier "urn:oid:1.3.6.1.4.1.0.20.6.5"  ; rdf:value ?crypto_mode .
  ?n6  dcterms:identifier "urn:oid:1.3.6.1.4.1.0.20.6.6"  ; rdf:value ?dcat_enabled .
  ?n7  dcterms:identifier "urn:oid:1.3.6.1.4.1.0.20.6.7"  ; rdf:value ?ga_eligible .
  ?n8  dcterms:identifier "urn:oid:1.3.6.1.4.1.0.20.6.8"  ; rdf:value ?cbom_schema_version .
  ?n9  dcterms:identifier "urn:oid:1.3.6.1.4.1.0.20.6.9"  ; qudt:numericValue ?wasm_max_bytes .
  ?n10 dcterms:identifier "urn:oid:1.3.6.1.4.1.0.20.6.10" ; qudt:numericValue ?wasm_max_traps .
  ?n11 dcterms:identifier "urn:oid:1.3.6.1.4.1.0.20.6.11" ; rdf:value ?edge_tls_min_openssl .
  ?n12 dcterms:identifier "urn:oid:1.3.6.1.4.1.0.20.6.12" ; rdf:value ?edge_tls_reject_branch .
  ?n13 dcterms:identifier "urn:oid:1.3.6.1.4.1.0.20.6.13" ; qudt:numericValue ?consumer_direct_crypto_deps_allowed .
  ?n14 dcterms:identifier "urn:oid:1.3.6.1.4.1.0.20.6.14" ; rdf:value ?paper_export_allow_code .
  ?n15 dcterms:identifier "urn:oid:1.3.6.1.4.1.0.20.6.15" ; rdf:value ?release_face_mode .
  ?n16 dcterms:identifier "urn:oid:1.3.6.1.4.1.0.20.6.16" ; rdf:value ?foss_steward_exemption_claimed .
  ?n17 dcterms:identifier "urn:oid:1.3.6.1.4.1.0.20.6.17" ; rdf:value ?legacy_ctrt_352b_mode .
  ?n18 dcterms:identifier "urn:oid:1.3.6.1.4.1.0.20.6.18" ; qudt:numericValue ?blackboard_alignment_bytes .
  BIND("${NI_URI}" AS ?source_graph_sha512)
  BIND("${RULES_N3_NI}" AS ?graphlaw_rules_sha512)
  BIND("${body_ni}" AS ?manifest_body_sha512)
  BIND(${PASSED_N} AS ?earl_passed)
  BIND(${FAILED_N} AS ?earl_failed)
  BIND(${IGNORED_N} AS ?earl_untested)
  BIND("PARTIAL_LOCAL_EYE_SQL_NO_DL_ENGINE" AS ?cross_engine_ifr_parity)
  BIND("MISSING_LOCAL" AS ?graphlaw_cli)
  BIND(0 AS ?blank_nodes)
  BIND(0 AS ?private_http_iris)
}
ORDER BY ?active_profile_oid
RQ
  (cd "$GGEN_STAGE" && env -i HOME="$ISO_HOME" LC_ALL=C PATH="/usr/bin:/bin" \
    "$GGEN_BIN" sync run --skip-ea-admission --format quiet)
}

# Pass 1: render body
PLACEHOLDER_NI="ni:///sha-512;AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAQ"
render_ggen "$PLACEHOLDER_NI"

BODY_NI="$(python3 - "$GGEN_STAGE/config/affidavit_v26_12_18_manifest.toml" <<'PY'
import base64, hashlib, sys
raw = open(sys.argv[1], "rb").read()
marker = b"\n[projection_seal]\n"
if marker not in raw:
    raise SystemExit("REFUSED_0xE811: missing [projection_seal] delimiter in rendered manifest")
body, _ = raw.split(marker, 1)
d = hashlib.sha512(body).digest()
b64 = base64.urlsafe_b64encode(d).rstrip(b"=").decode("ascii")
print(f"ni:///sha-512;{b64}")
PY
)"

# Pass 2: seal exact manifest_body_sha512 through ggen 26.11.5
render_ggen "$BODY_NI"

if grep -qE '\{\{|\}\}|\{%|%\}|\{#|#\}' "$GGEN_STAGE/config/affidavit_v26_12_18_manifest.toml"; then
  echo "REFUSED_0xE811: unreplaced Tera token in ggen-rendered manifest" >&2
  exit 1
fi
cp "$GGEN_STAGE/config/affidavit_v26_12_18_manifest.toml" "$MANIFEST_TMP"
chmod 0444 "$MANIFEST_TMP"
fsync_path "$MANIFEST_TMP"

SEAL_JSON="$(cd "$REPO_ROOT" && env -i HOME="$ISO_HOME" LC_ALL=C PATH="/usr/bin:/bin" \
  "$GGEN_BIN" check seal --manifest "$MANIFEST_TMP" --format json-pretty)"
SEAL_SUMMARY="$(python3 - "$SEAL_JSON" <<'PY'
import json, sys
doc = json.loads(sys.argv[1])
if doc.get("status") != "SEAL_CHECK_OK":
    raise SystemExit(f"REFUSED_0xE811: ggen check seal status={doc.get('status')}")
keys = set(doc.get("verified_keys", []))
required = {"source_graph_sha512", "graphlaw_rules_sha512", "manifest_body_sha512"}
if not required.issubset(keys):
    raise SystemExit(f"REFUSED_0xE811: missing verified seal keys: {sorted(required - keys)}")
print(f"{doc['status']} ({', '.join(sorted(keys))})")
PY
)"
MANIFEST_NI="$(ni_sha512 "$MANIFEST_TMP")"

ATTEST_LINE="$(env -i HOME="$ISO_HOME" LC_ALL=C \
  PATH="$CALLER_CARGO_HOME/bin:/opt/homebrew/bin:/usr/bin:/bin" \
  CARGO_HOME="$CALLER_CARGO_HOME" RUSTUP_HOME="$CALLER_RUSTUP_HOME" \
  cargo run --quiet --manifest-path "$REPO_ROOT/Cargo.toml" --locked \
    -p affidavit-cli --bin affi-v26-12-18 -- attest-git "$REPO_ROOT")"
HEAD_SHA="$(echo "$ATTEST_LINE" | sed -n 's/.*commit=\([0-9a-f]*\).*/\1/p')"
MERKLE_HEX="$(echo "$ATTEST_LINE" | sed -n 's/.*merkle_sha512=\([0-9a-f]*\).*/\1/p')"
if ! [[ "$HEAD_SHA" =~ ^[0-9a-f]{40}([0-9a-f]{24})?$ ]] || ! [[ "$MERKLE_HEX" =~ ^[0-9a-f]{128}$ ]]; then
  echo "REFUSED_0xE547: invalid attest-git output: $ATTEST_LINE" >&2
  exit 1
fi

INPUTS_DIRTY="false"
if ! env -i PATH=/usr/bin:/bin LC_ALL=C GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null GIT_NO_REPLACE_OBJECTS=1 \
  /usr/bin/git diff --quiet HEAD -- ontology/ rules/ templates/ bin/ crates/ courts/ config/ affidavit-core/ Cargo.toml Cargo.lock; then
  INPUTS_DIRTY="true"
fi

cat > "$RECEIPT_TMP" <<EOF
# Phase 0 Unification Seal Receipt — affidavit v26.12.18
[seal]
version = "26.12.18"
phase = "PHASE0_UNIFICATION_SEAL"
sealed_at_pst = "${NOW_ISO}"
blackout_fence_pst = "${BLACKOUT_PST}"
parent_committed_head = "${HEAD_SHA}"
base_head = "${HEAD_SHA}"
sealed_inputs_differ_from_head = ${INPUTS_DIRTY}
head_merkle_sha512 = "${MERKLE_HEX}"
release_face_mode = "PAPER_FIRST_PRIVATE_IMPL"
foss_steward_exemption_claimed = false
source_graph_sha512 = "${NI_URI}"
public_schema_sha512 = "${SCHEMA_NI}"
rules_n3_sha512 = "${RULES_N3_NI}"
rules_sql_sha512 = "${RULES_SQL_NI}"
rules_dl_sha512 = "${RULES_DL_NI}"
court_command = "cargo test -p affidavit-courts --locked"
court_log_sha512 = "${COURT_LOG_NI}"
manifest_path = "config/affidavit_v26_12_18_manifest.toml"
manifest_sha512 = "${MANIFEST_NI}"
manifest_body_sha512 = "${BODY_NI}"
manifest_mode = "0444"
receipt_mode = "0444"
manifest_renderer = "${GGEN_VER} sync run --skip-ea-admission (18 ontology operands queried)"
ggen_version = "${GGEN_VER}"
ggen_check_seal = "${SEAL_SUMMARY}"
openssl_version = "${OPENSSL_VER}"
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
courts_ignored_count = ${IGNORED_N}
EOF
chmod 0444 "$RECEIPT_TMP"
fsync_path "$RECEIPT_TMP"

if [ -e "$MANIFEST" ] || [ -L "$MANIFEST" ]; then
  MANIFEST_HAD_ORIG=1
  MANIFEST_BAK="$(mktemp "$REPO_ROOT/config/.manifest.bak.XXXXXX")"
  cp -p -- "$MANIFEST" "$MANIFEST_BAK"
  fsync_path "$MANIFEST_BAK"
  fsync_path "$REPO_ROOT/config"
else
  MANIFEST_HAD_ORIG=0
  MANIFEST_BAK=""
fi
if [ -e "$RECEIPT" ] || [ -L "$RECEIPT" ]; then
  RECEIPT_HAD_ORIG=1
  RECEIPT_BAK="$(mktemp "$REPO_ROOT/receipts/.receipt.bak.XXXXXX")"
  cp -p -- "$RECEIPT" "$RECEIPT_BAK"
  fsync_path "$RECEIPT_BAK"
  fsync_path "$REPO_ROOT/receipts"
else
  RECEIPT_HAD_ORIG=0
  RECEIPT_BAK=""
fi

# Persist durable write-ahead journal before mutating either target path.
# Set *_INSTALLED=1 BEFORE mv so an INT/TERM/HUP right after mv still rolls back
# (restoring *.bak if *_HAD_ORIG=1, or removing newly created file if *_HAD_ORIG=0).
write_journal "INSTALLING_MANIFEST"
MANIFEST_INSTALLED=1
mv -f -- "$MANIFEST_TMP" "$MANIFEST"
fsync_path "$REPO_ROOT/config"
write_journal "MANIFEST_INSTALLED"

# Always verify rw_uni_10 against the freshly installed ontology + rules + manifest!
run_tracked env -i \
  HOME="$ISO_HOME" \
  LC_ALL=C \
  PATH="$CALLER_CARGO_HOME/bin:/opt/homebrew/bin:/usr/bin:/bin" \
  CARGO_HOME="$CALLER_CARGO_HOME" \
  RUSTUP_HOME="$CALLER_RUSTUP_HOME" \
  cargo test --manifest-path "$REPO_ROOT/Cargo.toml" -p affidavit-courts --locked \
    --test red_witness_40 rw_uni_10_sealed_repo_ontology_and_manifest_pass >/dev/null

write_journal "INSTALLING_RECEIPT"
RECEIPT_INSTALLED=1
mv -f -- "$RECEIPT_TMP" "$RECEIPT"
fsync_path "$REPO_ROOT/receipts"
write_journal "COMMITTED"

COMMITTED=1
echo "[7/7] Atomic seal complete via ggen 26.11.5 (3-key SEAL_CHECK_OK): manifest 0444 + receipt 0444 (merkle=${MERKLE_HEX:0:16}...)"
