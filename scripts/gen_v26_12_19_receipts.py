#!/usr/bin/env python3
"""Zero-dependency receipt generator for Affidavit v26.12.19.

Computes real, unpadded 100-character Base64url `ni:///sha-512;` digests for the
canonical v26.12.19 artifacts, scans the 10 sibling repositories on local disk
(adapter existence, git HEAD SHA, and `git status -s` dirty count), and emits:

  - receipts/consumer_blackboard_census_v26_12_19.json
  - receipts/affidavit_v26_12_19_seal.toml (chmod 0444 after writing)

Honest posture constants:
  - standing = "PARTIAL_ALIVE"
  - ga_eligible = false
  - release_face_mode = "PAPER_FIRST_PRIVATE_IMPL"
  - foss_steward_exemption_claimed = false

Supports `--check` (exits non-zero if any required canonical input is missing)
and `--self-test` (runs isolated tests inside a temporary directory).
"""

from __future__ import annotations

import argparse
import base64
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
from typing import Any, Dict, List, Optional, Sequence, Tuple

SCHEMA_CENSUS = "affidavit.v26_12_19.consumer-blackboard-census/1"
SCHEMA_SEAL = "affidavit.v26_12_19.seal/1"
VERSION = "26.12.19"
PHASE = "UNIFIED_V26_12_19_SEAL"

STANDING = "PARTIAL_ALIVE"
GA_ELIGIBLE = False
RELEASE_FACE_MODE = "PAPER_FIRST_PRIVATE_IMPL"
FOSS_STEWARD_EXEMPTION_CLAIMED = False
BLACKBOARD_ALIGNMENT_BYTES = 64
BLACKBOARD_REFUSAL_CODE = "0xEB10"

NI_PREFIX = "ni:///sha-512;"
NI_DIGEST_B64_LEN = 86
NI_TOTAL_LEN = len(NI_PREFIX) + NI_DIGEST_B64_LEN  # 100

SEAL_FILE_MODE = 0o444
WRITABLE_FILE_MODE = 0o644
CHUNK_SIZE = 65536

CANONICAL_SEAL_FILES: Tuple[str, ...] = (
    "ontology/outreach_signals_v26_12_19.ttl",
    "rules/affidavit_v26_12_19_ifr.n3",
    "rules/affidavit_v26_12_19_ifr.dl",
    "rules/affidavit_v26_12_19_ifr.sql",
    "fixtures/arrow_blackboard_vectors.json",
    "fixtures/autonomic_loop_vectors.json",
    "schemas/arrow_blackboard_slab.schema.json",
    "schemas/outreach_signal_pack.schema.json",
    "papers/pqc-clm-rfc-0001/outreach_test_vectors.json",
    "docs/UNIFICATION_V26_12_19.md",
    "bin/verify_unified_v26_12_19.sh",
)

DEFAULT_CENSUS_REL = Path("receipts/consumer_blackboard_census_v26_12_19.json")
DEFAULT_SEAL_REL = Path("receipts/affidavit_v26_12_19_seal.toml")


@dataclass(frozen=True)
class SiblingSpec:
    """Expected adapter and posture metadata for a sibling repository."""

    name: str
    adapter_path: str
    language: str
    fence_class: str


SIBLING_SPECS: Tuple[SiblingSpec, ...] = (
    SiblingSpec("planlaw", "crates/planlaw-arrow/src/aosl.rs", "rust", "Consumer"),
    SiblingSpec("stardf", "adapters/arrow_blackboard.rs", "rust", "Consumer"),
    SiblingSpec("cgap", "adapters/arrow_blackboard.py", "python", "Fenced"),
    SiblingSpec("ash_pplan", "lib/ash_pplan/arrow_blackboard.ex", "elixir", "Consumer"),
    SiblingSpec("ash_a2a", "lib/ash_a2a/arrow_blackboard.ex", "elixir", "Consumer"),
    SiblingSpec("smalt", "lib/smalt/arrow_blackboard.ex", "elixir", "Consumer"),
    SiblingSpec("loupe", "adapters/arrow_blackboard.ts", "typescript", "Fenced"),
    SiblingSpec("fmam", "adapters/arrow_blackboard.rs", "rust", "Fenced"),
    SiblingSpec("ggen", "adapters/arrow_blackboard.rs", "rust", "Consumer"),
    SiblingSpec("strata", "adapters/arrow_blackboard.rs", "rust", "Migration"),
)


@dataclass(frozen=True)
class GitState:
    """Observed git repository state."""

    is_git_repo: bool
    git_head: Optional[str]
    git_branch: Optional[str]
    dirty_count: int
    dirty: bool
    error: Optional[str] = None


def compute_ni_sha512_bytes(data: bytes) -> str:
    """Return a 100-char unpadded Base64url `ni:///sha-512;` URI for raw bytes."""
    digest = hashlib.sha512(data).digest()
    encoded = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
    uri = f"{NI_PREFIX}{encoded}"
    if len(uri) != NI_TOTAL_LEN or "=" in uri:
        raise RuntimeError(
            f"invariant failure: expected {NI_TOTAL_LEN}-char unpadded ni URI, got len={len(uri)}"
        )
    return uri


def compute_ni_sha512_file(path: Path) -> Tuple[str, int]:
    """Stream a file to compute its `(ni_sha512_uri, byte_size)`."""
    hasher = hashlib.sha512()
    byte_count = 0
    with path.open("rb") as handle:
        while True:
            chunk = handle.read(CHUNK_SIZE)
            if not chunk:
                break
            hasher.update(chunk)
            byte_count += len(chunk)
    encoded = base64.urlsafe_b64encode(hasher.digest()).rstrip(b"=").decode("ascii")
    uri = f"{NI_PREFIX}{encoded}"
    if len(uri) != NI_TOTAL_LEN or "=" in uri:
        raise RuntimeError(
            f"invariant failure: expected {NI_TOTAL_LEN}-char unpadded ni URI, got len={len(uri)}"
        )
    return uri, byte_count


def validate_required_inputs(
    repo_root: Path, required_files: Sequence[str] = CANONICAL_SEAL_FILES
) -> Tuple[List[str], List[str]]:
    """Return `(present, missing)` lists of required relative file paths."""
    present: List[str] = []
    missing: List[str] = []
    for rel_path in required_files:
        candidate = repo_root / rel_path
        if candidate.is_file():
            present.append(rel_path)
        else:
            missing.append(rel_path)
    return present, missing


def _run_git(repo_dir: Path, args: Sequence[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", "-C", str(repo_dir), *args],
        capture_output=True,
        text=True,
        check=False,
        timeout=15,
    )


def inspect_git_repo(repo_dir: Path) -> GitState:
    """Inspect git HEAD, branch, and `status -s` dirty count for `repo_dir`."""
    if not repo_dir.is_dir():
        return GitState(
            is_git_repo=False,
            git_head=None,
            git_branch=None,
            dirty_count=0,
            dirty=False,
            error="directory_missing",
        )

    probe = _run_git(repo_dir, ["rev-parse", "--is-inside-work-tree"])
    if probe.returncode != 0 or probe.stdout.strip().lower() != "true":
        err = probe.stderr.strip() or "not_a_git_work_tree"
        return GitState(
            is_git_repo=False,
            git_head=None,
            git_branch=None,
            dirty_count=0,
            dirty=False,
            error=err,
        )

    head_res = _run_git(repo_dir, ["rev-parse", "HEAD"])
    branch_res = _run_git(repo_dir, ["rev-parse", "--abbrev-ref", "HEAD"])
    status_res = _run_git(repo_dir, ["status", "-s"])

    git_head = head_res.stdout.strip() if head_res.returncode == 0 else None
    git_branch = branch_res.stdout.strip() if branch_res.returncode == 0 else None
    errors: List[str] = []
    if head_res.returncode != 0:
        errors.append(head_res.stderr.strip() or "rev_parse_head_failed")
    if status_res.returncode != 0:
        errors.append(status_res.stderr.strip() or "git_status_failed")
        dirty_lines: List[str] = []
    else:
        # Preserve leading status column spaces by splitting before per-line check.
        dirty_lines = [line for line in status_res.stdout.splitlines() if line.strip()]

    dirty_count = len(dirty_lines)
    return GitState(
        is_git_repo=True,
        git_head=git_head,
        git_branch=git_branch,
        dirty_count=dirty_count,
        dirty=dirty_count > 0,
        error="; ".join(errors) if errors else None,
    )


def scan_sibling_repo(siblings_root: Path, spec: SiblingSpec) -> Dict[str, Any]:
    """Scan one sibling repository for presence, adapter existence, HEAD, and dirty count."""
    repo_dir = siblings_root / spec.name
    if not repo_dir.is_dir():
        return {
            "status": "MISSING",
            "repo_dir_exists": False,
            "is_git_repo": False,
            "git_head": None,
            "git_branch": None,
            "dirty_count": 0,
            "dirty": False,
            "language": spec.language,
            "fence_class": spec.fence_class,
            "expected_adapter_path": spec.adapter_path,
            "adapter_exists": False,
            "adapter_bytes": None,
            "adapter_sha512": None,
        }

    git_state = inspect_git_repo(repo_dir)
    adapter_file = repo_dir / spec.adapter_path
    adapter_exists = adapter_file.is_file()
    adapter_sha512: Optional[str] = None
    adapter_bytes: Optional[int] = None
    if adapter_exists:
        adapter_sha512, adapter_bytes = compute_ni_sha512_file(adapter_file)

    entry: Dict[str, Any] = {
        "status": "PRESENT",
        "repo_dir_exists": True,
        "is_git_repo": git_state.is_git_repo,
        "git_head": git_state.git_head,
        "git_branch": git_state.git_branch,
        "dirty_count": git_state.dirty_count,
        "dirty": git_state.dirty,
        "language": spec.language,
        "fence_class": spec.fence_class,
        "expected_adapter_path": spec.adapter_path,
        "adapter_exists": adapter_exists,
        "adapter_bytes": adapter_bytes,
        "adapter_sha512": adapter_sha512,
    }
    if git_state.error:
        entry["git_error"] = git_state.error
    return entry


def scan_all_siblings(
    siblings_root: Path, specs: Sequence[SiblingSpec] = SIBLING_SPECS
) -> Dict[str, Dict[str, Any]]:
    """Scan all configured sibling repositories in canonical order."""
    return {spec.name: scan_sibling_repo(siblings_root, spec) for spec in specs}


def _utc_and_pst_timestamps() -> Tuple[str, str]:
    now_utc = datetime.now(timezone.utc).replace(microsecond=0)
    pst_tz = timezone(timedelta(hours=-8))
    now_pst = now_utc.astimezone(pst_tz)
    return now_utc.strftime("%Y-%m-%dT%H:%M:%SZ"), now_pst.isoformat()


def build_census_payload(
    repo_root: Path,
    siblings_root: Path,
    affidavit_git: GitState,
    sealed_at_utc: str,
) -> Dict[str, Any]:
    """Construct the JSON census payload for `consumer_blackboard_census_v26_12_19.json`."""
    repos = scan_all_siblings(siblings_root)
    present_count = sum(1 for item in repos.values() if item["repo_dir_exists"])
    missing_count = len(repos) - present_count
    adapter_present_count = sum(1 for item in repos.values() if item["adapter_exists"])
    adapter_missing_count = len(repos) - adapter_present_count
    dirty_repos_count = sum(1 for item in repos.values() if item["dirty"])
    total_dirty_entries = sum(int(item["dirty_count"]) for item in repos.values())

    return {
        "schema": SCHEMA_CENSUS,
        "version": VERSION,
        "generated_at_utc": sealed_at_utc,
        "standing": STANDING,
        "ga_eligible": GA_ELIGIBLE,
        "release_face_mode": RELEASE_FACE_MODE,
        "foss_steward_exemption_claimed": FOSS_STEWARD_EXEMPTION_CLAIMED,
        "blackboard_alignment_bytes": BLACKBOARD_ALIGNMENT_BYTES,
        "refusal_code": BLACKBOARD_REFUSAL_CODE,
        "affidavit_repo": {
            "git_head": affidavit_git.git_head,
            "git_branch": affidavit_git.git_branch,
            "dirty_count": affidavit_git.dirty_count,
            "dirty": affidavit_git.dirty,
        },
        "summary": {
            "repos_expected": len(repos),
            "repos_present": present_count,
            "repos_missing": missing_count,
            "adapters_present": adapter_present_count,
            "adapters_missing": adapter_missing_count,
            "dirty_repos": dirty_repos_count,
            "total_dirty_entries": total_dirty_entries,
        },
        "repos": repos,
    }


def _toml_str(value: str) -> str:
    return json.dumps(value, ensure_ascii=True)


def _toml_bool(value: bool) -> str:
    return "true" if value else "false"


def render_seal_toml(
    *,
    sealed_at_utc: str,
    sealed_at_pst: str,
    affidavit_git: GitState,
    file_seals: Dict[str, str],
    file_bytes: Dict[str, int],
    census_rel_path: str,
    census_sha512: str,
    census_summary: Dict[str, int],
) -> str:
    """Render deterministic TOML for `receipts/affidavit_v26_12_19_seal.toml`."""
    lines: List[str] = [
        f"# Unified Seal Receipt -- affidavit v{VERSION}",
        f"# Standing: {STANDING} | ga_eligible = false | {RELEASE_FACE_MODE}",
        "",
        "[seal]",
        f"schema = {_toml_str(SCHEMA_SEAL)}",
        f"version = {_toml_str(VERSION)}",
        f"phase = {_toml_str(PHASE)}",
        f"sealed_at_utc = {_toml_str(sealed_at_utc)}",
        f"sealed_at_pst = {_toml_str(sealed_at_pst)}",
        f"git_head = {_toml_str(affidavit_git.git_head or 'UNKNOWN')}",
        f"git_branch = {_toml_str(affidavit_git.git_branch or 'UNKNOWN')}",
        f"git_dirty_count = {affidavit_git.dirty_count}",
        f"git_dirty = {_toml_bool(affidavit_git.dirty)}",
        f"standing = {_toml_str(STANDING)}",
        f"ga_eligible = {_toml_bool(GA_ELIGIBLE)}",
        f"release_face_mode = {_toml_str(RELEASE_FACE_MODE)}",
        f"foss_steward_exemption_claimed = {_toml_bool(FOSS_STEWARD_EXEMPTION_CLAIMED)}",
        f"blackboard_alignment_bytes = {BLACKBOARD_ALIGNMENT_BYTES}",
        f"blackboard_refusal_code = {_toml_str(BLACKBOARD_REFUSAL_CODE)}",
        f"receipt_mode = {_toml_str('0444')}",
        f"census_receipt_path = {_toml_str(census_rel_path)}",
        f"census_receipt_sha512 = {_toml_str(census_sha512)}",
        "",
        "[file_seals]",
    ]
    for rel_path, ni_uri in file_seals.items():
        lines.append(f"{_toml_str(rel_path)} = {_toml_str(ni_uri)}")

    lines.extend(["", "[file_bytes]"])
    for rel_path, size in file_bytes.items():
        lines.append(f"{_toml_str(rel_path)} = {size}")

    lines.extend(
        [
            "",
            "[sibling_census]",
            f"repos_expected = {census_summary['repos_expected']}",
            f"repos_present = {census_summary['repos_present']}",
            f"repos_missing = {census_summary['repos_missing']}",
            f"adapters_present = {census_summary['adapters_present']}",
            f"adapters_missing = {census_summary['adapters_missing']}",
            f"dirty_repos = {census_summary['dirty_repos']}",
            f"total_dirty_entries = {census_summary['total_dirty_entries']}",
            "",
        ]
    )
    return "\n".join(lines)


def write_atomic_text(target: Path, content: str, final_mode: int) -> None:
    """Atomically write UTF-8 text to `target` via tempfile + chmod + os.replace."""
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp_path: Optional[Path] = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            newline="\n",
            dir=str(target.parent),
            prefix=f".{target.name}.tmp.",
            delete=False,
        ) as handle:
            tmp_path = Path(handle.name)
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp_path, final_mode)
        os.replace(tmp_path, target)
        tmp_path = None
    finally:
        if tmp_path is not None:
            try:
                tmp_path.unlink()
            except FileNotFoundError:
                pass


def _rel_display(path: Path, repo_root: Path) -> str:
    try:
        return path.resolve().relative_to(repo_root.resolve()).as_posix()
    except ValueError:
        return path.name


def run_check(repo_root: Path) -> int:
    """Verify all required canonical input files exist; return 0 iff all exist."""
    present, missing = validate_required_inputs(repo_root)
    payload = {
        "mode": "check",
        "standing": STANDING,
        "ga_eligible": GA_ELIGIBLE,
        "required_count": len(CANONICAL_SEAL_FILES),
        "present_count": len(present),
        "missing_count": len(missing),
        "missing_files": missing,
    }
    if missing:
        print(
            f"REFUSED_MISSING_INPUT: {len(missing)} required file(s) missing: {', '.join(missing)}",
            file=sys.stderr,
        )
        print(json.dumps(payload, indent=2))
        return 2
    print(json.dumps(payload, indent=2))
    return 0


def run_generate(
    *,
    repo_root: Path,
    siblings_root: Path,
    census_out: Path,
    seal_out: Path,
) -> int:
    """Compute real v26.12.19 receipts and write census JSON + 0444 seal TOML."""
    _, missing = validate_required_inputs(repo_root)
    if missing:
        print(
            f"REFUSED_MISSING_INPUT: {len(missing)} required file(s) missing: {', '.join(missing)}",
            file=sys.stderr,
        )
        return 2

    sealed_at_utc, sealed_at_pst = _utc_and_pst_timestamps()
    affidavit_git = inspect_git_repo(repo_root)

    file_seals: Dict[str, str] = {}
    file_bytes: Dict[str, int] = {}
    for rel_path in CANONICAL_SEAL_FILES:
        ni_uri, byte_len = compute_ni_sha512_file(repo_root / rel_path)
        file_seals[rel_path] = ni_uri
        file_bytes[rel_path] = byte_len

    census_payload = build_census_payload(
        repo_root=repo_root,
        siblings_root=siblings_root,
        affidavit_git=affidavit_git,
        sealed_at_utc=sealed_at_utc,
    )
    census_json = json.dumps(census_payload, indent=2) + "\n"
    write_atomic_text(census_out, census_json, WRITABLE_FILE_MODE)

    census_sha512, census_bytes = compute_ni_sha512_file(census_out)
    census_rel = _rel_display(census_out, repo_root)
    try:
        census_out.resolve().relative_to(repo_root.resolve())
        census_inside_repo = True
    except ValueError:
        census_inside_repo = False
    if census_inside_repo and census_rel not in file_seals:
        file_seals[census_rel] = census_sha512
        file_bytes[census_rel] = census_bytes

    seal_toml = render_seal_toml(
        sealed_at_utc=sealed_at_utc,
        sealed_at_pst=sealed_at_pst,
        affidavit_git=affidavit_git,
        file_seals=file_seals,
        file_bytes=file_bytes,
        census_rel_path=census_rel,
        census_sha512=census_sha512,
        census_summary=census_payload["summary"],
    )
    write_atomic_text(seal_out, seal_toml, SEAL_FILE_MODE)

    seal_mode = stat.S_IMODE(seal_out.stat().st_mode)
    if seal_mode != SEAL_FILE_MODE:
        print(
            f"REFUSED_SEAL_MODE: expected 0444 on seal receipt, got {oct(seal_mode)}",
            file=sys.stderr,
        )
        return 3

    summary = {
        "status": "OK",
        "version": VERSION,
        "standing": STANDING,
        "ga_eligible": GA_ELIGIBLE,
        "release_face_mode": RELEASE_FACE_MODE,
        "foss_steward_exemption_claimed": FOSS_STEWARD_EXEMPTION_CLAIMED,
        "git_head": affidavit_git.git_head,
        "files_sealed": len(file_seals),
        "census_receipt": census_rel,
        "census_bytes": census_bytes,
        "census_sha512": census_sha512,
        "seal_receipt": _rel_display(seal_out, repo_root),
        "seal_mode": "0444",
        "sibling_summary": census_payload["summary"],
    }
    print(json.dumps(summary, indent=2))
    return 0


def _git_init_and_commit(repo_dir: Path, message: str = "init") -> str:
    subprocess.run(["git", "init", "-q", str(repo_dir)], check=True)
    subprocess.run(
        ["git", "-C", str(repo_dir), "config", "user.email", "test@example.invalid"],
        check=True,
    )
    subprocess.run(
        ["git", "-C", str(repo_dir), "config", "user.name", "Test"],
        check=True,
    )
    subprocess.run(["git", "-C", str(repo_dir), "add", "."], check=True)
    subprocess.run(["git", "-C", str(repo_dir), "commit", "-q", "-m", message], check=True)
    return subprocess.check_output(
        ["git", "-C", str(repo_dir), "rev-parse", "HEAD"], text=True
    ).strip()


def run_self_test() -> int:
    """Run deterministic self-tests inside a temporary directory."""
    # 1. KAT for 100-char ni:///sha-512; encoding (RFC 6920 + unpadded Base64url).
    # SHA-512(b"abc") verified independently.
    abc_ni = compute_ni_sha512_bytes(b"abc")
    expected_abc = (
        "ni:///sha-512;"
        "3a81oZNherrMQXNJriBBMRLm-k6JqX6iCp7u5ktV05ohkpkqJ0_BqDa6PCOj_uu9RU1EI2Q86A4qmslPpUyknw"
    )
    assert abc_ni == expected_abc, f"KAT mismatch: {abc_ni} != {expected_abc}"
    assert len(abc_ni) == 100

    with tempfile.TemporaryDirectory(prefix="affidavit_v26_12_19_selftest_") as tmp:
        tmp_path = Path(tmp)
        repo_root = tmp_path / "affidavit"
        repo_root.mkdir(parents=True)

        # 2. --check fails when required inputs are missing.
        assert run_check(repo_root) != 0, "--check must fail when inputs are missing"

        # 3. Populate all canonical required input files and commit git repo.
        for idx, rel in enumerate(CANONICAL_SEAL_FILES):
            target = repo_root / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(f"fixture-{idx}:{rel}\n", encoding="utf-8")
        head_sha = _git_init_and_commit(repo_root)

        assert run_check(repo_root) == 0, "--check must pass when all inputs exist"

        # 4. Populate two sibling repos (one clean with adapter, one dirty without adapter).
        planlaw_dir = tmp_path / "planlaw"
        (planlaw_dir / "crates" / "planlaw-arrow" / "src").mkdir(parents=True)
        (planlaw_dir / "crates/planlaw-arrow/src/aosl.rs").write_text("// ok\n", encoding="utf-8")
        planlaw_head = _git_init_and_commit(planlaw_dir)

        cgap_dir = tmp_path / "cgap"
        cgap_dir.mkdir(parents=True)
        (cgap_dir / "README.md").write_text("cgap\n", encoding="utf-8")
        cgap_head = _git_init_and_commit(cgap_dir)
        (cgap_dir / "untracked.txt").write_text("dirty\n", encoding="utf-8")

        census_out = repo_root / DEFAULT_CENSUS_REL
        seal_out = repo_root / DEFAULT_SEAL_REL

        rc1 = run_generate(
            repo_root=repo_root,
            siblings_root=tmp_path,
            census_out=census_out,
            seal_out=seal_out,
        )
        assert rc1 == 0
        assert stat.S_IMODE(seal_out.stat().st_mode) == SEAL_FILE_MODE

        census_data = json.loads(census_out.read_text(encoding="utf-8"))
        assert census_data["ga_eligible"] is False
        assert census_data["standing"] == "PARTIAL_ALIVE"
        assert census_data["release_face_mode"] == "PAPER_FIRST_PRIVATE_IMPL"
        assert census_data["foss_steward_exemption_claimed"] is False
        assert census_data["affidavit_repo"]["git_head"] == head_sha
        assert census_data["repos"]["planlaw"]["git_head"] == planlaw_head
        assert census_data["repos"]["planlaw"]["adapter_exists"] is True
        assert census_data["repos"]["planlaw"]["dirty_count"] == 0
        assert census_data["repos"]["cgap"]["git_head"] == cgap_head
        assert census_data["repos"]["cgap"]["adapter_exists"] is False
        assert census_data["repos"]["cgap"]["dirty_count"] == 1
        assert census_data["repos"]["stardf"]["status"] == "MISSING"

        seal_text = seal_out.read_text(encoding="utf-8")
        assert f'git_head = "{head_sha}"' in seal_text
        assert 'standing = "PARTIAL_ALIVE"' in seal_text
        assert "ga_eligible = false" in seal_text
        assert 'release_face_mode = "PAPER_FIRST_PRIVATE_IMPL"' in seal_text
        assert "foss_steward_exemption_claimed = false" in seal_text
        for rel in (*CANONICAL_SEAL_FILES, DEFAULT_CENSUS_REL.as_posix()):
            expected_uri, _ = compute_ni_sha512_file(repo_root / rel)
            assert f'"{rel}" = "{expected_uri}"' in seal_text
        assert "fixtures/autonomic_loop_vectors.json" in seal_text
        assert "receipts/consumer_blackboard_census_v26_12_19.json" in seal_text
        assert not any(
            p.name.startswith(".") and ".tmp." in p.name
            for p in (repo_root / "receipts").iterdir()
        ), "temporary atomic-write files leaked"

        # 5. Overwrite existing 0444 seal file cleanly (chmod 0644 -> write -> chmod 0444).
        rc2 = run_generate(
            repo_root=repo_root,
            siblings_root=tmp_path,
            census_out=census_out,
            seal_out=seal_out,
        )
        assert rc2 == 0
        assert stat.S_IMODE(seal_out.stat().st_mode) == SEAL_FILE_MODE

    print("PASS: gen_v26_12_19_receipts.py self-test succeeded (standing=PARTIAL_ALIVE, ga_eligible=false)")
    return 0


def parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    default_root = Path(__file__).resolve().parent.parent
    parser = argparse.ArgumentParser(
        description="Compute real v26.12.19 ni:///sha-512; seals and sibling blackboard census."
    )
    parser.add_argument(
        "--root",
        type=Path,
        default=default_root,
        help="Affidavit repository root (default: parent of scripts/).",
    )
    parser.add_argument(
        "--siblings-root",
        type=Path,
        default=None,
        help="Parent directory holding sibling repositories (default: <root>/..).",
    )
    parser.add_argument(
        "--census-out",
        type=Path,
        default=None,
        help="Output path for census JSON (default: <root>/receipts/consumer_blackboard_census_v26_12_19.json).",
    )
    parser.add_argument(
        "--seal-out",
        type=Path,
        default=None,
        help="Output path for seal TOML (default: <root>/receipts/affidavit_v26_12_19_seal.toml).",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="Check that all required canonical inputs exist; exit non-zero if any are missing.",
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="Run isolated self-tests inside a temporary directory and exit.",
    )
    return parser.parse_args(argv)


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = parse_args(argv)
    if args.self_test:
        return run_self_test()

    repo_root = args.root.resolve()
    if args.check:
        return run_check(repo_root)

    siblings_root = (
        args.siblings_root.resolve() if args.siblings_root is not None else repo_root.parent
    )
    census_out = (
        args.census_out.resolve()
        if args.census_out is not None
        else repo_root / DEFAULT_CENSUS_REL
    )
    seal_out = (
        args.seal_out.resolve()
        if args.seal_out is not None
        else repo_root / DEFAULT_SEAL_REL
    )
    return run_generate(
        repo_root=repo_root,
        siblings_root=siblings_root,
        census_out=census_out,
        seal_out=seal_out,
    )


if __name__ == "__main__":
    raise SystemExit(main())
