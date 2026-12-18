#!/usr/bin/env python3
"""Stage 3 CHICAGO-RATCHET static test purity gate.

Scans Rust test files (`tests/**/*.rs`, `courts/**/tests/*.rs`) and Go test
files (`*_test.go`) for Non-Chicago direct-execution violations:
  - NC-01: direct mock/stub or verification/auth bypass indicators
  - NC-03: London-school doubles (`mockall`, `#[automock]`, `Mock*::new`,
           `sinon`, `unittest.mock`, `gomock`, `testify/mock`)
  - NC-06: vacuous assertions (`assert!(true)`, `assert_eq!(true, true)`),
           unjustified `#[ignore]`, and empty `fn test_*() {}` /
           `func Test*(t *testing.T) {}`

Stdlib Python 3 only. Target runtime < 1.0 s.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import tempfile
import time
from pathlib import Path
from typing import Dict, List, Pattern, Sequence, Tuple

SCHEMA_VERSION = "chicago-test-purity-ratchet/v1"
REPO_ROOT = Path(__file__).resolve().parents[1]
SKIP_DIRS = {".git", "target", "node_modules", "__pycache__"}

BENCHMARK_IGNORE_RE = re.compile(
    r"(--release|\brelease\b|\bbenchmark\b|\bbench\b|\bidle host\b)",
    re.IGNORECASE,
)
IGNORE_REASON_COMMENT_RE = re.compile(r"//\s*ignore-reason:\s*\S+", re.IGNORECASE)
RUST_IGNORE_ATTR_RE = re.compile(
    r'#\[\s*ignore(?:\s*=\s*"((?:[^"\\]|\\.)*)")?\s*\]'
)

LINE_RULES: Sequence[Tuple[str, str, Pattern[str]]] = (
    (
        "NC-01",
        "bypass_auth_or_verify_disabled",
        re.compile(
            r"\b(?:bypass_auth|skip_verify|verify_disabled|disable_signature_verify)\s*[:=]\s*true\b"
        ),
    ),
    (
        "NC-01",
        "authorize_false_bypass",
        re.compile(r"\bauthorize\?:\s*false\b"),
    ),
    (
        "NC-01",
        "unsafe_mock_fn",
        re.compile(r"\bunsafe\s+fn\s+mock_[A-Za-z0-9_]*\b"),
    ),
    ("NC-03", "mockall", re.compile(r"\bmockall\b")),
    (
        "NC-03",
        "automock_attr",
        re.compile(r"#\[\s*(?:[A-Za-z0-9_:]+\s*::\s*)?automock\b"),
    ),
    ("NC-03", "mock_type_new", re.compile(r"\bMock[A-Za-z0-9_]*::new\b")),
    ("NC-03", "sinon", re.compile(r"\bsinon\b")),
    ("NC-03", "unittest_mock", re.compile(r"\bunittest\.mock\b")),
    ("NC-03", "gomock", re.compile(r"\bgomock\b")),
    ("NC-03", "testify_mock", re.compile(r"testify/mock")),
    ("NC-06", "assert_true", re.compile(r"\bassert!\s*\(\s*true\s*\)")),
    (
        "NC-06",
        "assert_eq_true_true",
        re.compile(r"\bassert_eq!\s*\(\s*true\s*,\s*true\s*\)"),
    ),
    (
        "NC-06",
        "assert_eq_false_false",
        re.compile(r"\bassert_eq!\s*\(\s*false\s*,\s*false\s*\)"),
    ),
)

EMPTY_RUST_TEST_RE = re.compile(
    r"\bfn\s+test_[A-Za-z0-9_]*\s*\([^)]*\)\s*(?:->\s*[^{]+)?\{\s*\}"
)
EMPTY_GO_TEST_RE = re.compile(
    r"\bfunc\s+Test[A-Za-z0-9_]*\s*\(\s*[A-Za-z0-9_]+\s*\*testing\.T\s*\)\s*\{\s*\}"
)


IMPORT_PATH_RULE_CODES = frozenset({"gomock", "testify_mock"})
GO_IMPORT_BLOCK_START_RE = re.compile(r"^\s*import\s*\(")
GO_IMPORT_STMT_RE = re.compile(r"^\s*import\b")


def _blank_preserving_newlines(chunk: str) -> str:
    return "".join("\n" if ch == "\n" else " " for ch in chunk)


def strip_comments_and_strings_preserve_lines(
    text: str, is_go: bool = False
) -> Tuple[str, str]:
    """Return (no_comments, no_comments_or_strings), both line-aligned with text."""
    no_comments: List[str] = []
    no_strings: List[str] = []
    n = len(text)
    i = 0
    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""

        # Line comment
        if ch == "/" and nxt == "/":
            start = i
            while i < n and text[i] != "\n":
                i += 1
            blank = " " * (i - start)
            no_comments.append(blank)
            no_strings.append(blank)
            continue

        # Block comment
        if ch == "/" and nxt == "*":
            start = i
            i += 2
            while i < n:
                if text[i] == "*" and i + 1 < n and text[i + 1] == "/":
                    i += 2
                    break
                i += 1
            blank = _blank_preserving_newlines(text[start:i])
            no_comments.append(blank)
            no_strings.append(blank)
            continue

        # Go raw backtick string
        if is_go and ch == "`":
            start = i
            i += 1
            while i < n:
                if text[i] == "`":
                    i += 1
                    break
                i += 1
            chunk = text[start:i]
            no_comments.append(chunk)
            no_strings.append(_blank_preserving_newlines(chunk))
            continue

        # Rust raw string literal r"..." or r#"..."#
        prev = text[i - 1] if i > 0 else ""
        if (
            not is_go
            and ch == "r"
            and (nxt == '"' or nxt == "#")
            and (not prev or not (prev.isalnum() or prev == "_") or prev == "b")
        ):
            j = i + 1
            hashes = 0
            while j < n and text[j] == "#":
                hashes += 1
                j += 1
            if j < n and text[j] == '"':
                start = i
                i = j + 1
                end_delim = '"' + ("#" * hashes)
                end_idx = text.find(end_delim, i)
                if end_idx == -1:
                    chunk = text[start:]
                    no_comments.append(chunk)
                    no_strings.append(_blank_preserving_newlines(chunk))
                    break
                i = end_idx + len(end_delim)
                chunk = text[start:i]
                no_comments.append(chunk)
                no_strings.append(_blank_preserving_newlines(chunk))
                continue

        # Double-quoted string literal
        if ch == '"':
            start = i
            i += 1
            while i < n:
                c = text[i]
                i += 1
                if c == "\\" and i < n:
                    i += 1
                elif c == '"':
                    break
            chunk = text[start:i]
            no_comments.append(chunk)
            no_strings.append(_blank_preserving_newlines(chunk))
            continue

        # Simple char literal (avoid confusing Rust lifetimes like 'a)
        if ch == "'" and i + 2 < n:
            if text[i + 1] == "\\" and i + 3 < n and text[i + 3] == "'":
                chunk = text[i : i + 4]
                no_comments.append(chunk)
                no_strings.append(_blank_preserving_newlines(chunk))
                i += 4
                continue
            if text[i + 1] != "\\" and text[i + 2] == "'":
                chunk = text[i : i + 3]
                no_comments.append(chunk)
                no_strings.append(_blank_preserving_newlines(chunk))
                i += 3
                continue

        no_comments.append(ch)
        no_strings.append(ch)
        i += 1

    return "".join(no_comments), "".join(no_strings)


def strip_comments_preserve_lines(text: str, is_go: bool = False) -> str:
    """Replace // and /* */ comments with spaces while keeping newlines and strings."""
    no_comments, _ = strip_comments_and_strings_preserve_lines(text, is_go=is_go)
    return no_comments


def go_import_line_indices(code_lines: Sequence[str]) -> set[int]:
    """Return 0-based line indices belonging to real Go import statements/blocks."""
    indices: set[int] = set()
    in_block = False
    for idx, line in enumerate(code_lines):
        if in_block:
            indices.add(idx)
            if ")" in line:
                in_block = False
        elif GO_IMPORT_BLOCK_START_RE.match(line):
            indices.add(idx)
            if ")" not in line:
                in_block = True
        elif GO_IMPORT_STMT_RE.match(line):
            indices.add(idx)
    return indices


def has_preceding_ignore_reason(raw_lines: Sequence[str], line_idx: int) -> bool:
    """Return True if line_idx or an immediately preceding comment/attr line has // ignore-reason:."""
    if IGNORE_REASON_COMMENT_RE.search(raw_lines[line_idx]):
        return True
    j = line_idx - 1
    while j >= 0:
        stripped = raw_lines[j].strip()
        if not stripped:
            break
        if IGNORE_REASON_COMMENT_RE.search(stripped):
            return True
        if stripped.startswith("//") or stripped.startswith("#["):
            j -= 1
            continue
        break
    return False


def display_path(path: Path, base: Path) -> str:
    try:
        return str(path.resolve().relative_to(base.resolve()))
    except ValueError:
        return str(path)


def scan_file(path: Path, base: Path) -> Tuple[List[Dict[str, object]], List[Dict[str, object]]]:
    is_go = path.name.endswith("_test.go")
    raw_text = path.read_text(encoding="utf-8", errors="replace")
    no_comments_text, code_text = strip_comments_and_strings_preserve_lines(
        raw_text, is_go=is_go
    )
    raw_lines = raw_text.splitlines()
    no_comments_lines = no_comments_text.splitlines()
    code_lines = code_text.splitlines()
    import_lines = go_import_line_indices(code_lines) if is_go else set()
    rel = display_path(path, base)

    violations: List[Dict[str, object]] = []
    exempted_ignores: List[Dict[str, object]] = []

    for idx, code_line in enumerate(code_lines):
        lineno = idx + 1
        no_comment_line = (
            no_comments_lines[idx] if idx < len(no_comments_lines) else code_line
        )
        raw_excerpt = raw_lines[idx].strip() if idx < len(raw_lines) else code_line.strip()

        for rule, code, pattern in LINE_RULES:
            target = (
                no_comment_line
                if is_go and idx in import_lines and code in IMPORT_PATH_RULE_CODES
                else code_line
            )
            if pattern.search(target):
                violations.append(
                    {
                        "rule": rule,
                        "code": code,
                        "file": rel,
                        "line": lineno,
                        "excerpt": raw_excerpt,
                    }
                )

        if not is_go:
            for match in RUST_IGNORE_ATTR_RE.finditer(no_comment_line):
                # Skip #[ignore] occurring inside a string literal fixture.
                if match.start() >= len(code_line) or code_line[match.start()] != "#":
                    continue
                reason = match.group(1)
                if has_preceding_ignore_reason(raw_lines, idx):
                    exempted_ignores.append(
                        {
                            "file": rel,
                            "line": lineno,
                            "kind": "ignore-reason-comment",
                            "excerpt": raw_excerpt,
                        }
                    )
                elif reason is not None and BENCHMARK_IGNORE_RE.search(reason):
                    exempted_ignores.append(
                        {
                            "file": rel,
                            "line": lineno,
                            "kind": "release-benchmark-attr",
                            "excerpt": raw_excerpt,
                        }
                    )
                else:
                    violations.append(
                        {
                            "rule": "NC-06",
                            "code": "ignore_without_benchmark_reason",
                            "file": rel,
                            "line": lineno,
                            "excerpt": raw_excerpt,
                        }
                    )

    empty_re = EMPTY_GO_TEST_RE if is_go else EMPTY_RUST_TEST_RE
    empty_code = "empty_go_test_fn" if is_go else "empty_rust_test_fn"
    for match in empty_re.finditer(code_text):
        lineno = code_text.count("\n", 0, match.start()) + 1
        raw_excerpt = raw_lines[lineno - 1].strip() if lineno - 1 < len(raw_lines) else ""
        violations.append(
            {
                "rule": "NC-06",
                "code": empty_code,
                "file": rel,
                "line": lineno,
                "excerpt": raw_excerpt,
            }
        )

    return violations, exempted_ignores


def collect_files(repo_root: Path, scopes: Sequence[str]) -> Tuple[List[Path], List[str]]:
    found: set[Path] = set()
    used_scopes: List[str] = []

    if scopes:
        for raw_scope in scopes:
            scope_path = Path(raw_scope)
            if not scope_path.is_absolute():
                scope_path = repo_root / scope_path
            if not scope_path.exists():
                raise FileNotFoundError(f"Scope path does not exist: {raw_scope}")
            used_scopes.append(display_path(scope_path, repo_root))
            if scope_path.is_file():
                if scope_path.suffix == ".rs" or scope_path.name.endswith("_test.go"):
                    found.add(scope_path.resolve())
                continue
            for dirpath, dirnames, filenames in os.walk(scope_path):
                dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
                for name in sorted(filenames):
                    if name.endswith(".rs") or name.endswith("_test.go"):
                        found.add((Path(dirpath) / name).resolve())
    else:
        used_scopes = ["tests/**/*.rs", "courts/**/tests/*.rs", "**/*_test.go"]
        tests_dir = repo_root / "tests"
        if tests_dir.is_dir():
            for dirpath, dirnames, filenames in os.walk(tests_dir):
                dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
                for name in sorted(filenames):
                    if name.endswith(".rs"):
                        found.add((Path(dirpath) / name).resolve())
        courts_dir = repo_root / "courts"
        if courts_dir.is_dir():
            for p in courts_dir.glob("**/tests/*.rs"):
                if not any(part in SKIP_DIRS for part in p.parts):
                    found.add(p.resolve())
        for dirpath, dirnames, filenames in os.walk(repo_root):
            dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
            for name in sorted(filenames):
                if name.endswith("_test.go"):
                    found.add((Path(dirpath) / name).resolve())

    return sorted(found), used_scopes


def run_scan(repo_root: Path, scopes: Sequence[str]) -> Dict[str, object]:
    t0 = time.perf_counter()
    files, used_scopes = collect_files(repo_root, scopes)
    all_violations: List[Dict[str, object]] = []
    all_exempted: List[Dict[str, object]] = []
    pure_count = 0

    for path in files:
        v, e = scan_file(path, repo_root)
        all_violations.extend(v)
        all_exempted.extend(e)
        if not v:
            pure_count += 1

    counts_by_rule: Dict[str, int] = {"NC-01": 0, "NC-03": 0, "NC-06": 0}
    for v in all_violations:
        rule = str(v["rule"])
        counts_by_rule[rule] = counts_by_rule.get(rule, 0) + 1

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    return {
        "schema": SCHEMA_VERSION,
        "standing": "PASS" if not all_violations else "FAIL",
        "scopes": used_scopes,
        "files_scanned": len(files),
        "chicago_pure": pure_count,
        "violations_total": len(all_violations),
        "counts_by_rule": counts_by_rule,
        "exempted_ignores": all_exempted,
        "violations": all_violations,
        "elapsed_ms": elapsed_ms,
    }


def run_self_test() -> Dict[str, object]:
    """Verify positive clean fixtures pass and every mutant flips red."""
    t0 = time.perf_counter()
    checks: List[Dict[str, object]] = []

    clean_fixtures = {
        "clean_chicago.rs": """\
//! Mentions mockall and #[ignore] only inside comments.
// No sinon, gomock, or assert!(true) here.

#[test]
fn verifies_positive_and_negative_mutant() {
    let ok = 1 + 1;
    let fixture = "assert!(true);";
    let ignore_fixture = "#[ignore]\\nfn skipped() {}";
    let mock_fixture = "use mockall::automock;";
    let raw_fixture = r#"#[automock] let _m = MockClient::new();"#;
    assert!(fixture.contains("assert"));
    assert!(ignore_fixture.contains("ignore"));
    assert!(mock_fixture.contains("mockall"));
    assert!(raw_fixture.contains("automock"));
    assert_eq!(ok, 2);
}

#[test]
#[ignore = "release benchmark; run with --release --locked -- --ignored"]
fn perf_bench_release() {
    assert_eq!(2 * 3, 6);
}

#[test]
// ignore-reason: requires dedicated release benchmark hardware
#[ignore]
fn perf_bench_comment_reason() {
    assert_eq!(4, 4);
}
""",
        "clean_chicago_test.go": """\
package sample_test

import "testing"

func TestRealBehavior(t *testing.T) {
    // testify/mock is forbidden; this comment must not trigger.
    const fixture = `use mockall::automock;
#[automock]
import (
    "github.com/stretchr/testify/mock"
    "github.com/golang/mock/gomock"
)
from unittest.mock import Mock`
    _ = fixture
    got := 2 + 2
    if got != 4 {
        t.Fatalf("got %d", got)
    }
}
""",
    }

    mutant_cases: Sequence[Tuple[str, str, str, str]] = (
        ("nc01_bypass_auth", "mutant.rs", "NC-01", "fn t() { let bypass_auth = true; }\n"),
        ("nc01_skip_verify", "mutant.rs", "NC-01", "fn t() { let cfg = S { skip_verify: true }; }\n"),
        ("nc01_authorize_false", "mutant.rs", "NC-01", "fn t() { run(authorize?: false); }\n"),
        ("nc03_mockall", "mutant.rs", "NC-03", "use mockall::predicate::*;\n"),
        ("nc03_automock", "mutant.rs", "NC-03", "#[automock]\ntrait Foo {}\n"),
        ("nc03_mock_new", "mutant.rs", "NC-03", "fn t() { let _m = MockClient::new(); }\n"),
        ("nc03_sinon", "mutant.rs", "NC-03", "fn t() { sinon.stub(); }\n"),
        ("nc03_unittest_mock", "mutant.rs", "NC-03", "fn t() { unittest.mock.patch(); }\n"),
        ("nc03_gomock", "mutant_test.go", "NC-03", 'package x\nimport "go.uber.org/mock/gomock"\n'),
        (
            "nc03_gomock_grouped_import",
            "mutant_test.go",
            "NC-03",
            'package x\nimport (\n\t"testing"\n\t"github.com/golang/mock/gomock"\n)\n',
        ),
        (
            "nc03_testify_mock",
            "mutant_test.go",
            "NC-03",
            'package x\nimport "github.com/stretchr/testify/mock"\n',
        ),
        (
            "nc03_testify_mock_grouped_import",
            "mutant_test.go",
            "NC-03",
            'package x\nimport (\n\t"testing"\n\tmock "github.com/stretchr/testify/mock"\n)\n',
        ),
        ("nc06_assert_true", "mutant.rs", "NC-06", "#[test]\nfn a() { assert!(true); }\n"),
        (
            "nc06_assert_eq_true",
            "mutant.rs",
            "NC-06",
            "#[test]\nfn a() { assert_eq!(true, true); }\n",
        ),
        (
            "nc06_bare_ignore",
            "mutant.rs",
            "NC-06",
            "#[test]\n#[ignore]\nfn skipped() { assert_eq!(1, 1); }\n",
        ),
        (
            "nc06_non_bench_ignore",
            "mutant.rs",
            "NC-06",
            '#[test]\n#[ignore = "todo flaky"]\nfn skipped() { assert_eq!(1, 1); }\n',
        ),
        (
            "nc06_empty_rust_test",
            "mutant.rs",
            "NC-06",
            "#[test]\nfn test_empty() {\n}\n",
        ),
        (
            "nc06_empty_go_test",
            "mutant_test.go",
            "NC-06",
            "package x\nimport \"testing\"\nfunc TestEmpty(t *testing.T) {}\n",
        ),
    )

    with tempfile.TemporaryDirectory(prefix="chicago_purity_selftest_") as tmp:
        tmp_path = Path(tmp)
        clean_dir = tmp_path / "clean"
        clean_dir.mkdir()
        for name, content in clean_fixtures.items():
            (clean_dir / name).write_text(content, encoding="utf-8")

        clean_result = run_scan(clean_dir, [str(clean_dir)])
        clean_ok = (
            clean_result["files_scanned"] == 2
            and clean_result["violations_total"] == 0
            and len(clean_result["exempted_ignores"]) == 2
        )
        checks.append(
            {
                "case": "clean_positive_fixtures",
                "expected": "PASS (0 violations, 2 exempted ignores)",
                "passed": clean_ok,
                "violations_total": clean_result["violations_total"],
                "exempted_ignores": len(clean_result["exempted_ignores"]),
            }
        )

        for case_name, filename, expected_rule, content in mutant_cases:
            case_dir = tmp_path / case_name
            case_dir.mkdir()
            (case_dir / filename).write_text(content, encoding="utf-8")
            res = run_scan(case_dir, [str(case_dir)])
            rules_hit = sorted({str(v["rule"]) for v in res["violations"]})
            passed = expected_rule in rules_hit and res["standing"] == "FAIL"
            checks.append(
                {
                    "case": case_name,
                    "expected": f"FAIL ({expected_rule})",
                    "passed": passed,
                    "rules_hit": rules_hit,
                }
            )

    all_passed = all(bool(c["passed"]) for c in checks)
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    return {
        "schema": SCHEMA_VERSION,
        "mode": "self-test",
        "standing": "PASS" if all_passed else "FAIL",
        "cases_total": len(checks),
        "cases_passed": sum(1 for c in checks if c["passed"]),
        "cases_failed": sum(1 for c in checks if not c["passed"]),
        "checks": checks,
        "elapsed_ms": elapsed_ms,
    }


def print_human_scan(report: Dict[str, object]) -> None:
    print(
        f"chicago-test-purity: {report['standing']} "
        f"(files={report['files_scanned']}, pure={report['chicago_pure']}, "
        f"violations={report['violations_total']}, "
        f"exempted_ignores={len(report['exempted_ignores'])}, "
        f"elapsed_ms={report['elapsed_ms']})"
    )
    print(f"counts_by_rule: {report['counts_by_rule']}")
    for v in report["violations"]:
        print(f"  {v['rule']} [{v['code']}] {v['file']}:{v['line']}  {v['excerpt']}")


def print_human_selftest(report: Dict[str, object]) -> None:
    print(
        f"chicago-test-purity --self-test: {report['standing']} "
        f"({report['cases_passed']}/{report['cases_total']} passed, "
        f"elapsed_ms={report['elapsed_ms']})"
    )
    for c in report["checks"]:
        mark = "OK" if c["passed"] else "FAIL"
        print(f"  [{mark}] {c['case']} -> expected {c['expected']}")


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Stage 3 CHICAGO-RATCHET static test purity gate."
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="Run built-in positive/negative mutant self-test using temporary fixtures.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit machine-readable JSON output.",
    )
    parser.add_argument(
        "--scope",
        action="append",
        default=[],
        help="Directory or file to scan (repeatable). Defaults to repo test roots.",
    )
    args = parser.parse_args(argv)

    if args.self_test:
        report = run_self_test()
        if args.json:
            print(json.dumps(report, indent=2))
        else:
            print_human_selftest(report)
        return 0 if report["standing"] == "PASS" else 1

    try:
        report = run_scan(REPO_ROOT, args.scope)
    except FileNotFoundError as exc:
        err = {"schema": SCHEMA_VERSION, "standing": "FAIL", "error": str(exc)}
        if args.json:
            print(json.dumps(err, indent=2))
        else:
            print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print_human_scan(report)
    return 0 if report["standing"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
