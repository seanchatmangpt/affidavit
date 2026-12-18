#!/usr/bin/env python3
"""Stage 3 CHICAGO-RATCHET static test purity gate.

Scans Rust test files (`tests/**/*.rs`, `courts/**/tests/**/*.rs`) and Go test
files (`*_test.go`) for Non-Chicago direct-execution violations:
  - NC-01: direct mock/stub or verification/auth bypass indicators
  - NC-03: London-school doubles (`mockall`, `#[automock]`, `Mock*::new`,
           `mockito`, `wiremock`, `mock_io`, `sinon`, `unittest.mock`,
           `gomock`, `testify/mock`)
  - NC-06: vacuous assertions (`assert!(true)`, `assert!(1 == 1)`,
           `assert!(!false)`, `assert_eq!(true, true)`,
           `assert_eq!(false, false)`, `assert_eq!(1, 1)`,
           `assert_ne!(true, false)`), unjustified `#[ignore]` /
           `#[cfg_attr(..., ignore)]`, Go `t.Skip`/`t.Skipf`/`t.SkipNow`,
           and empty `fn test_*() {}` / `func Test*(t *testing.T) {}`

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
NEGATED_BENCHMARK_IGNORE_RE = re.compile(
    r"\b(?:not|non|never|no|without|isn't|aren't)\b"
    r"[\s-]*(?:(?:a|an|the|for|in|on)[\s-]+)?"
    r"(?:--release\b|release\b|benchmark\b|bench\b|idle\s+host\b)",
    re.IGNORECASE,
)
IGNORE_REASON_COMMENT_RE = re.compile(r"//\s*ignore-reason:\s*(.+)$", re.IGNORECASE)
RUST_IGNORE_CODE_RE = re.compile(r"^#\[\s*ignore(?:\s*=\s*)?\s*\]$", re.DOTALL)
RUST_CFG_ATTR_CODE_RE = re.compile(r"^#\[\s*cfg_attr\s*\((.*)\)\s*\]$", re.DOTALL)
RUST_NESTED_CFG_ATTR_CODE_RE = re.compile(r"^\s*cfg_attr\s*\((.*)\)\s*$", re.DOTALL)
RUST_IGNORE_ITEM_CODE_RE = re.compile(r"^\s*ignore(?:\s*=\s*)?\s*$", re.DOTALL)
RUST_IGNORE_REASON_RE = re.compile(
    r'=\s*(?:"((?:[^"\\]|\\.)*)"|r(#*)"(.*?)"\2)',
    re.DOTALL,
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
        re.compile(r"\bunsafe\s+(?:extern\s+)?fn\s+mock_[A-Za-z0-9_]*\b"),
    ),
    ("NC-03", "mockall", re.compile(r"\bmockall\b")),
    (
        "NC-03",
        "automock_attr",
        re.compile(r"#\[\s*(?:[A-Za-z0-9_:]+\s*::\s*)?automock\b"),
    ),
    ("NC-03", "mock_type_new", re.compile(r"\bMock[A-Za-z0-9_]*::new\b")),
    ("NC-03", "mockito", re.compile(r"\bmockito\b")),
    ("NC-03", "wiremock", re.compile(r"\bwiremock\b")),
    ("NC-03", "mock_io", re.compile(r"\bmock_io\b")),
    ("NC-03", "sinon", re.compile(r"\bsinon\b")),
    ("NC-03", "unittest_mock", re.compile(r"\bunittest\.mock\b")),
    ("NC-03", "gomock", re.compile(r"\bgomock\b")),
    ("NC-03", "testify_mock", re.compile(r"testify/mock")),
    ("NC-06", "assert_true", re.compile(r"\bassert!\s*\(\s*true\s*\)")),
    ("NC-06", "assert_1_eq_1", re.compile(r"\bassert!\s*\(\s*1\s*==\s*1\s*\)")),
    ("NC-06", "assert_not_false", re.compile(r"\bassert!\s*\(\s*!\s*false\s*\)")),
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
    ("NC-06", "assert_eq_1_1", re.compile(r"\bassert_eq!\s*\(\s*1\s*,\s*1\s*\)")),
    (
        "NC-06",
        "assert_ne_true_false",
        re.compile(r"\bassert_ne!\s*\(\s*true\s*,\s*false\s*\)"),
    ),
    ("NC-06", "go_t_skip", re.compile(r"\bt\.Skip(?:f|Now)?\s*\(")),
)

EMPTY_RUST_TEST_RE = re.compile(
    r"\bfn\s+test_[A-Za-z0-9_]*\s*\([^)]*\)\s*(?:->\s*[^{]+)?\{\s*\}"
)
EMPTY_GO_TEST_RE = re.compile(
    r"\bfunc\s+Test[A-Za-z0-9_]*\s*\(\s*[A-Za-z0-9_]+\s*\*testing\.T\s*\)\s*\{\s*\}"
)


IMPORT_PATH_RULE_CODES = frozenset({"gomock", "testify_mock"})
GO_ONLY_RULE_CODES = frozenset({"go_t_skip"})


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

        # Block comment (nested in Rust, non-nested in Go)
        if ch == "/" and nxt == "*":
            start = i
            i += 2
            depth = 1
            while i < n and depth > 0:
                if not is_go and text[i] == "/" and i + 1 < n and text[i + 1] == "*":
                    depth += 1
                    i += 2
                elif text[i] == "*" and i + 1 < n and text[i + 1] == "/":
                    depth -= 1
                    i += 2
                else:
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

        # Rust raw string literal r"...", br"...", cr"..." (and # variants)
        prev = text[i - 1] if i > 0 else ""
        prev2 = text[i - 2] if i > 1 else ""
        prev_is_ident = bool(prev) and (prev.isalnum() or prev == "_")
        prev2_is_ident = bool(prev2) and (prev2.isalnum() or prev2 == "_")
        valid_raw_prefix = (not prev_is_ident) or (
            prev in ("b", "c") and not prev2_is_ident
        )
        if (
            not is_go
            and ch == "r"
            and (nxt == '"' or nxt == "#")
            and valid_raw_prefix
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


def go_import_spec_spans(no_comments: str) -> List[Tuple[int, int]]:
    """Return (start, end) spans of string literals inside real Go import declarations."""
    spans: List[Tuple[int, int]] = []
    n = len(no_comments)
    i = 0
    at_stmt_start = True

    def _skip_string(pos: int) -> int:
        quote = no_comments[pos]
        pos += 1
        if quote == "`":
            while pos < n and no_comments[pos] != "`":
                pos += 1
            return pos + 1 if pos < n else n
        while pos < n:
            c = no_comments[pos]
            pos += 1
            if c == "\\" and pos < n:
                pos += 1
            elif c == quote:
                break
        return pos

    def _consume_import_spec(pos: int) -> int:
        while pos < n and no_comments[pos] in " \t":
            pos += 1
        if pos >= n:
            return pos
        if no_comments[pos] in ('"', "`"):
            end = _skip_string(pos)
            spans.append((pos, end))
            return end
        if no_comments[pos] == ".":
            pos += 1
        elif no_comments[pos].isalpha() or no_comments[pos] == "_":
            while pos < n and (no_comments[pos].isalnum() or no_comments[pos] == "_"):
                pos += 1
        else:
            return pos
        while pos < n and no_comments[pos] in " \t":
            pos += 1
        if pos < n and no_comments[pos] in ('"', "`"):
            end = _skip_string(pos)
            spans.append((pos, end))
            return end
        return pos

    while i < n:
        ch = no_comments[i]
        if ch in ('"', "`"):
            i = _skip_string(i)
            at_stmt_start = False
            continue
        if ch == "'":
            i += 1
            while i < n:
                c = no_comments[i]
                i += 1
                if c == "\\" and i < n:
                    i += 1
                elif c == "'":
                    break
            at_stmt_start = False
            continue
        if ch in ("\n", ";"):
            at_stmt_start = True
            i += 1
            continue
        if ch in (" ", "\t", "\x0b", "\x0c"):
            i += 1
            continue
        if at_stmt_start and no_comments.startswith("import", i):
            prev_ok = i == 0 or not (
                no_comments[i - 1].isalnum() or no_comments[i - 1] == "_"
            )
            after = i + 6
            next_ok = after >= n or not (
                no_comments[after].isalnum() or no_comments[after] == "_"
            )
            if prev_ok and next_ok:
                j = after
                while j < n and no_comments[j] in " \t\n\x0b\x0c":
                    j += 1
                if j < n and no_comments[j] == "(":
                    j += 1
                    while j < n and no_comments[j] != ")":
                        c = no_comments[j]
                        if c in " \t\n;\x0b\x0c":
                            j += 1
                            continue
                        j_next = _consume_import_spec(j)
                        j = j + 1 if j_next == j else j_next
                    if j < n and no_comments[j] == ")":
                        j += 1
                    i = j
                    at_stmt_start = False
                    continue
                i = _consume_import_spec(j)
                at_stmt_start = False
                continue
        at_stmt_start = False
        i += 1

    return spans


def restore_go_import_strings(no_comments: str, code_text: str) -> str:
    """Return code_text with real Go import-spec string literals restored from no_comments."""
    spans = go_import_spec_spans(no_comments)
    if not spans:
        return code_text
    buf = list(code_text)
    for start, end in spans:
        buf[start:end] = no_comments[start:end]
    return "".join(buf)


def _split_top_level_comma_spans(text: str) -> List[Tuple[int, int]]:
    spans: List[Tuple[int, int]] = []
    depth = 0
    start = 0
    for idx, ch in enumerate(text):
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            if depth > 0:
                depth -= 1
        elif ch == "," and depth == 0:
            spans.append((start, idx))
            start = idx + 1
    spans.append((start, len(text)))
    return spans


def _extract_ignore_reason(raw_item: str) -> str | None:
    match = RUST_IGNORE_REASON_RE.search(raw_item)
    if not match:
        return None
    return match.group(1) if match.group(1) is not None else match.group(3)


def _extract_cfg_attr_ignores(
    code_inner: str, raw_inner: str, results: List[Tuple[int, str | None]], base_offset: int
) -> None:
    arg_spans = _split_top_level_comma_spans(code_inner)
    for s, e in arg_spans[1:]:
        arg_code = code_inner[s:e]
        arg_raw = raw_inner[s:e]
        if RUST_IGNORE_ITEM_CODE_RE.match(arg_code):
            results.append((base_offset + s, _extract_ignore_reason(arg_raw)))
            continue
        nested = RUST_NESTED_CFG_ATTR_CODE_RE.match(arg_code)
        if nested:
            ns, ne = nested.span(1)
            _extract_cfg_attr_ignores(
                arg_code[ns:ne], arg_raw[ns:ne], results, base_offset + s + ns
            )


def iter_rust_ignore_attrs(
    no_comments_text: str, code_text: str
) -> List[Tuple[int, str | None]]:
    """Return (char_offset, reason_or_none) for real #[ignore] and #[cfg_attr(..., ignore)]."""
    results: List[Tuple[int, str | None]] = []
    n = len(code_text)
    pos = 0
    while pos < n:
        start = code_text.find("#[", pos)
        if start == -1:
            break
        j = start + 2
        depth = 1
        while j < n and depth > 0:
            ch = code_text[j]
            if ch == "[":
                depth += 1
            elif ch == "]":
                depth -= 1
            j += 1
        if depth != 0:
            break
        attr_code = code_text[start:j]
        attr_raw = no_comments_text[start:j]
        if RUST_IGNORE_CODE_RE.match(attr_code):
            results.append((start, _extract_ignore_reason(attr_raw)))
        else:
            cfg_match = RUST_CFG_ATTR_CODE_RE.match(attr_code)
            if cfg_match:
                cs, ce = cfg_match.span(1)
                _extract_cfg_attr_ignores(
                    attr_code[cs:ce], attr_raw[cs:ce], results, start + cs
                )
        pos = j
    return results


def is_benchmark_ignore_reason(reason: str) -> bool:
    if NEGATED_BENCHMARK_IGNORE_RE.search(reason):
        return False
    return bool(BENCHMARK_IGNORE_RE.search(reason))


def _has_meaningful_ignore_reason(line: str) -> bool:
    match = IGNORE_REASON_COMMENT_RE.search(line)
    if not match:
        return False
    reason = match.group(1).strip()
    if len(reason) < 12:
        return False
    words = [w for w in re.split(r"\s+", reason) if any(ch.isalnum() for ch in w)]
    return len(words) >= 3


def has_preceding_ignore_reason(raw_lines: Sequence[str], line_idx: int) -> bool:
    """Return True if line_idx or an immediately preceding comment/attr line has a valid // ignore-reason:."""
    if _has_meaningful_ignore_reason(raw_lines[line_idx]):
        return True
    j = line_idx - 1
    while j >= 0:
        stripped = raw_lines[j].strip()
        if not stripped:
            break
        if _has_meaningful_ignore_reason(stripped):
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
    raw_text = (
        path.read_text(encoding="utf-8", errors="replace")
        .replace("\r\n", "\n")
        .replace("\r", "\n")
    )
    no_comments_text, code_text = strip_comments_and_strings_preserve_lines(
        raw_text, is_go=is_go
    )
    code_with_imports_text = (
        restore_go_import_strings(no_comments_text, code_text) if is_go else code_text
    )
    raw_lines = raw_text.split("\n")
    code_lines = code_text.split("\n")
    code_with_imports_lines = code_with_imports_text.split("\n")
    rel = display_path(path, base)

    violations: List[Dict[str, object]] = []
    exempted_ignores: List[Dict[str, object]] = []

    for idx, code_line in enumerate(code_lines):
        lineno = idx + 1
        code_with_imports_line = code_with_imports_lines[idx]
        raw_excerpt = raw_lines[idx].strip()

        for rule, code, pattern in LINE_RULES:
            if code in GO_ONLY_RULE_CODES and not is_go:
                continue
            target = (
                code_with_imports_line
                if is_go and code in IMPORT_PATH_RULE_CODES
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
        for offset, reason in iter_rust_ignore_attrs(no_comments_text, code_text):
            idx = code_text.count("\n", 0, offset)
            lineno = idx + 1
            raw_excerpt = raw_lines[idx].strip() if idx < len(raw_lines) else ""
            if has_preceding_ignore_reason(raw_lines, idx):
                exempted_ignores.append(
                    {
                        "file": rel,
                        "line": lineno,
                        "kind": "ignore-reason-comment",
                        "excerpt": raw_excerpt,
                    }
                )
            elif reason is not None and is_benchmark_ignore_reason(reason):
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
        used_scopes = ["tests/**/*.rs", "courts/**/tests/**/*.rs", "**/*_test.go"]
        tests_dir = repo_root / "tests"
        if tests_dir.is_dir():
            for dirpath, dirnames, filenames in os.walk(tests_dir):
                dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
                for name in sorted(filenames):
                    if name.endswith(".rs"):
                        found.add((Path(dirpath) / name).resolve())
        courts_dir = repo_root / "courts"
        if courts_dir.is_dir():
            for p in courts_dir.glob("**/tests/**/*.rs"):
                if p.is_file() and not any(part in SKIP_DIRS for part in p.parts):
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
    let raw_c_fixture = cr#"#[cfg_attr(debug_assertions, ignore)] assert!(true);"#;
    let extern_fixture = "unsafe extern \"C\" fn mock_x() {}";
    let u2028_fixture = "a\u2028b\x0c\x0b";
    assert!(fixture.contains("assert"));
    assert!(ignore_fixture.contains("ignore"));
    assert!(mock_fixture.contains("mockall"));
    assert!(raw_fixture.contains("automock"));
    assert!(raw_c_fixture.contains("ignore"));
    assert!(extern_fixture.contains("mock_x"));
    assert!(u2028_fixture.contains("a"));
    assert_eq!(ok, 2);
}

#[test]
#[cfg_attr(debug_assertions, doc = "x, ignore")]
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
package sample_test; import "testing"; var fix = "github.com/stretchr/testify/mock"

func TestRealBehavior(t *testing.T) {
    // testify/mock is forbidden; this comment must not trigger.
    // package x; import "go.uber.org/mock/gomock"
    const fixture = `use mockall::automock;
#[automock]
import (
    "github.com/stretchr/testify/mock"
    "github.com/golang/mock/gomock"
)
t.Skip("not real")
from unittest.mock import Mock`
    _ = fixture
    _ = fix
    got := 2 + 2
    if got != 4 {
        t.Fatalf("got %d", got)
    }
}
""",
    }

    mutant_cases: Sequence[Tuple[str, str, str, str, str | None]] = (
        ("nc01_bypass_auth", "mutant.rs", "NC-01", "bypass_auth_or_verify_disabled", "fn t() { let bypass_auth = true; }\n"),
        ("nc01_skip_verify", "mutant.rs", "NC-01", "bypass_auth_or_verify_disabled", "fn t() { let cfg = S { skip_verify: true }; }\n"),
        ("nc01_authorize_false", "mutant.rs", "NC-01", "authorize_false_bypass", "fn t() { run(authorize?: false); }\n"),
        ("nc01_unsafe_extern_c_mock_fn", "mutant.rs", "NC-01", "unsafe_mock_fn", 'unsafe extern "C" fn mock_x() {}\n'),
        ("nc03_mockall", "mutant.rs", "NC-03", "mockall", "use mockall::predicate::*;\n"),
        ("nc03_automock", "mutant.rs", "NC-03", "automock_attr", "#[automock]\ntrait Foo {}\n"),
        ("nc03_mock_new", "mutant.rs", "NC-03", "mock_type_new", "fn t() { let _m = MockClient::new(); }\n"),
        ("nc03_mockito", "mutant.rs", "NC-03", "mockito", "use mockito::Server;\n"),
        ("nc03_wiremock", "mutant.rs", "NC-03", "wiremock", "use wiremock::MockServer;\n"),
        ("nc03_mock_io", "mutant.rs", "NC-03", "mock_io", "fn t() { let _ = mock_io(); }\n"),
        ("nc03_sinon", "mutant.rs", "NC-03", "sinon", "fn t() { sinon.stub(); }\n"),
        ("nc03_unittest_mock", "mutant.rs", "NC-03", "unittest_mock", "fn t() { unittest.mock.patch(); }\n"),
        ("nc03_gomock", "mutant_test.go", "NC-03", "gomock", 'package x\nimport "go.uber.org/mock/gomock"\n'),
        (
            "nc03_gomock_same_line_semicolon",
            "mutant_test.go",
            "NC-03",
            "gomock",
            'package x; import "go.uber.org/mock/gomock"\n',
        ),
        (
            "nc03_gomock_grouped_import",
            "mutant_test.go",
            "NC-03",
            "gomock",
            'package x\nimport (\n\t"testing"\n\t"github.com/golang/mock/gomock"\n)\n',
        ),
        (
            "nc03_testify_mock",
            "mutant_test.go",
            "NC-03",
            "testify_mock",
            'package x\nimport "github.com/stretchr/testify/mock"\n',
        ),
        (
            "nc03_testify_mock_grouped_import",
            "mutant_test.go",
            "NC-03",
            "testify_mock",
            'package x\nimport (\n\t"testing"\n\tmock "github.com/stretchr/testify/mock"\n)\n',
        ),
        (
            "nc03_go_import_newline_paren",
            "mutant_test.go",
            "NC-03",
            "testify_mock",
            'package x\nimport\n(\n\t"github.com/stretchr/testify/mock"\n)\n',
        ),
        ("nc06_assert_true", "mutant.rs", "NC-06", "assert_true", "#[test]\nfn a() { assert!(true); }\n"),
        ("nc06_assert_1_eq_1", "mutant.rs", "NC-06", "assert_1_eq_1", "#[test]\nfn a() { assert!(1 == 1); }\n"),
        ("nc06_assert_not_false", "mutant.rs", "NC-06", "assert_not_false", "#[test]\nfn a() { assert!(!false); }\n"),
        (
            "nc06_assert_eq_true",
            "mutant.rs",
            "NC-06",
            "assert_eq_true_true",
            "#[test]\nfn a() { assert_eq!(true, true); }\n",
        ),
        ("nc06_assert_eq_1_1", "mutant.rs", "NC-06", "assert_eq_1_1", "#[test]\nfn a() { assert_eq!(1, 1); }\n"),
        (
            "nc06_assert_ne_true_false",
            "mutant.rs",
            "NC-06",
            "assert_ne_true_false",
            "#[test]\nfn a() { assert_ne!(true, false); }\n",
        ),
        (
            "nc06_nested_block_comment_bypass",
            "mutant.rs",
            "NC-06",
            "assert_true",
            '/* /* */ " */\n#[test]\nfn a() { assert!(true); }\n',
        ),
        (
            "nc06_raw_cstring_backslash_bypass",
            "mutant.rs",
            "NC-06",
            "assert_true",
            '#[test]\nfn a() { let _ = cr"\\"; assert!(true); }\n',
        ),
        (
            "nc06_go_t_skip",
            "mutant_test.go",
            "NC-06",
            "go_t_skip",
            'package x\nimport "testing"\nfunc TestS(t *testing.T) { t.Skip("skipping") }\n',
        ),
        (
            "nc06_go_t_skipf",
            "mutant_test.go",
            "NC-06",
            "go_t_skip",
            'package x\nimport "testing"\nfunc TestS(t *testing.T) { t.Skipf("skip %d", 1) }\n',
        ),
        (
            "nc06_go_t_skipnow",
            "mutant_test.go",
            "NC-06",
            "go_t_skip",
            'package x\nimport "testing"\nfunc TestS(t *testing.T) { t.SkipNow() }\n',
        ),
        (
            "nc06_bare_ignore",
            "mutant.rs",
            "NC-06",
            "ignore_without_benchmark_reason",
            "#[test]\n#[ignore]\nfn skipped() { assert_eq!(2 + 2, 4); }\n",
        ),
        (
            "nc06_non_bench_ignore",
            "mutant.rs",
            "NC-06",
            "ignore_without_benchmark_reason",
            '#[test]\n#[ignore = "todo flaky"]\nfn skipped() { assert_eq!(2 + 2, 4); }\n',
        ),
        (
            "nc06_cfg_attr_ignore",
            "mutant.rs",
            "NC-06",
            "ignore_without_benchmark_reason",
            "#[cfg_attr(debug_assertions, ignore)]\n#[test]\nfn skipped() { assert_eq!(2 + 2, 4); }\n",
        ),
        (
            "nc06_raw_str_ignore",
            "mutant.rs",
            "NC-06",
            "ignore_without_benchmark_reason",
            '#[test]\n#[ignore = r#"todo flaky"#]\nfn skipped() { assert_eq!(2 + 2, 4); }\n',
        ),
        (
            "nc06_multiline_ignore",
            "mutant.rs",
            "NC-06",
            "ignore_without_benchmark_reason",
            "#[test]\n#[\n  ignore\n]\nfn skipped() { assert_eq!(2 + 2, 4); }\n",
        ),
        (
            "nc06_negated_not_a_benchmark",
            "mutant.rs",
            "NC-06",
            "ignore_without_benchmark_reason",
            '#[test]\n#[ignore = "not a benchmark"]\nfn skipped() { assert_eq!(2 + 2, 4); }\n',
        ),
        (
            "nc06_negated_non_benchmark",
            "mutant.rs",
            "NC-06",
            "ignore_without_benchmark_reason",
            '#[test]\n#[ignore = "non-benchmark slow test"]\nfn skipped() { assert_eq!(2 + 2, 4); }\n',
        ),
        (
            "nc06_negated_not_release",
            "mutant.rs",
            "NC-06",
            "ignore_without_benchmark_reason",
            '#[test]\n#[ignore = "not release ready"]\nfn skipped() { assert_eq!(2 + 2, 4); }\n',
        ),
        (
            "nc06_short_ignore_reason",
            "mutant.rs",
            "NC-06",
            "ignore_without_benchmark_reason",
            "#[test]\n// ignore-reason: x\n#[ignore]\nfn skipped() { assert_eq!(2 + 2, 4); }\n",
        ),
        (
            "nc06_empty_rust_test",
            "mutant.rs",
            "NC-06",
            "empty_rust_test_fn",
            "#[test]\nfn test_empty() {\n}\n",
        ),
        (
            "nc06_empty_go_test",
            "mutant_test.go",
            "NC-06",
            "empty_go_test_fn",
            'package x\nimport "testing"\nfunc TestEmpty(t *testing.T) {}\n',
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

        for case_name, filename, expected_rule, expected_code, content in mutant_cases:
            case_dir = tmp_path / case_name
            case_dir.mkdir()
            (case_dir / filename).write_text(content, encoding="utf-8")
            res = run_scan(case_dir, [str(case_dir)])
            rules_hit = sorted({str(v["rule"]) for v in res["violations"]})
            codes_hit = sorted({str(v["code"]) for v in res["violations"]})
            passed = (
                res["standing"] == "FAIL"
                and expected_rule in rules_hit
                and (expected_code is None or expected_code in codes_hit)
            )
            checks.append(
                {
                    "case": case_name,
                    "expected": f"FAIL ({expected_rule}:{expected_code})",
                    "passed": passed,
                    "rules_hit": rules_hit,
                    "codes_hit": codes_hit,
                }
            )

        # Verify U+2028 / \x0c / \x0b / bare \r do not desync line numbers.
        desync_dir = tmp_path / "desync_u2028"
        desync_dir.mkdir()
        (desync_dir / "mutant.rs").write_bytes(
            (
                "fn t() {\r\n"
                '    let s = "a\u2028b\x0c\x0b";\r'
                "    assert!(true);\n"
                "}\n"
            ).encode("utf-8")
        )
        desync_res = run_scan(desync_dir, [str(desync_dir)])
        desync_ok = (
            desync_res["standing"] == "FAIL"
            and len(desync_res["violations"]) == 1
            and desync_res["violations"][0]["line"] == 3
            and desync_res["violations"][0]["excerpt"] == "assert!(true);"
        )
        checks.append(
            {
                "case": "line_alignment_u2028_ff_vt_cr",
                "expected": "FAIL (line=3, excerpt=assert!(true);)",
                "passed": desync_ok,
                "violations": desync_res["violations"],
            }
        )

        # Verify default scope recursively scans courts/**/tests/**/*.rs.
        nested_root = tmp_path / "nested_repo"
        nested_file = nested_root / "courts" / "sample" / "tests" / "sub" / "nested_mutant.rs"
        nested_file.parent.mkdir(parents=True)
        nested_file.write_text("#[test]\nfn a() { assert!(true); }\n", encoding="utf-8")
        nested_res = run_scan(nested_root, [])
        nested_ok = (
            nested_res["standing"] == "FAIL"
            and nested_res["files_scanned"] == 1
            and nested_res["violations_total"] == 1
        )
        checks.append(
            {
                "case": "recursive_courts_tests_glob",
                "expected": "FAIL (files_scanned=1, violations_total=1)",
                "passed": nested_ok,
                "files_scanned": nested_res["files_scanned"],
                "violations_total": nested_res["violations_total"],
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
