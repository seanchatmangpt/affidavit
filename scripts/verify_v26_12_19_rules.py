#!/usr/bin/env python3
"""Zero-dependency verifier for Affidavit v26.12.19 IFR rules and SQLite checks.

Standing: PARTIAL_ALIVE | ga_eligible = false | PAPER_FIRST_PRIVATE_IMPL
foss_steward_exemption_claimed = false

Checks:
  1. Required rule files exist and are non-empty:
       - rules/affidavit_v26_12_19_ifr.n3
       - rules/affidavit_v26_12_19_ifr.dl
       - rules/affidavit_v26_12_19_ifr.sql
  2. Zero blank nodes (_: or [] outside quoted strings, comments, and <IRIs>),
     zero DCAT = true / DCAT namespace prefixes or IRIs, and zero private
     HTTP/HTTPS IRIs in rules/*.n3 and ontology/outreach_signals_v26_12_19.ttl.
  3. Executes rules/affidavit_v26_12_19_ifr.sql inside Python stdlib
     sqlite3.connect(':memory:') and asserts zero violation rows / exit 0.
  4. --self-test runs adversarial mutations (blank-node, DCAT=true, private IRI,
     missing/empty rule file, and failing-SQL mutations) and asserts every
     mutation trips a non-zero exit code.
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import re
import socket
import sqlite3
import sys
import tempfile
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple
from urllib.parse import unquote, urlparse

SCHEMA_VERSION = "affidavit.verify-v26-12-19-rules/1"

REQUIRED_RULE_FILES: Tuple[str, ...] = (
    "rules/affidavit_v26_12_19_ifr.n3",
    "rules/affidavit_v26_12_19_ifr.dl",
    "rules/affidavit_v26_12_19_ifr.sql",
)
PRIMARY_SQL_REL = "rules/affidavit_v26_12_19_ifr.sql"
OUTREACH_ONTOLOGY_REL = "ontology/outreach_signals_v26_12_19.ttl"

ZERO_WIDTH_TRANS = str.maketrans(
    "",
    "",
    "\u200b\u200c\u200d\u200e\u200f\ufeff\u2060",
)

PRIVATE_IRI_DOMAINS: Tuple[str, ...] = (
    "aleph.fmam.dev",
    "localhost",
    "127.0.0.1",
    "0.0.0.0",
    "::1",
)
PRIVATE_IRI_SUFFIXES: Tuple[str, ...] = (
    ".local",
    ".internal",
    ".corp",
    ".lan",
    ".home",
    ".private",
    ".intranet",
    ".arpa",
    ".localhost",
)

DCAT_IRI_RE = re.compile(r"w3\.org/ns/dcat", re.IGNORECASE)
DCAT_PREFIX_RE = re.compile(r"^\s*(?:@prefix|prefix)\s+dcat\s*:", re.IGNORECASE)
DCAT_TRUE_TEXT_RE = re.compile(
    r"""["']?(?:dcat|dcat_enabled)["']?\s*(?:=|:)\s*["']?true["']?\b""",
    re.IGNORECASE,
)
NEGATION_RE = re.compile(
    r"\b(?:zero|no|not|never|must\s+not|do\s+not|forbid(?:s|den)?|reject(?:s|ed)?|disallow(?:s|ed)?)\b",
    re.IGNORECASE,
)
BLANK_NODE_ID_RE = re.compile(r"(?:^|[\s(,;{\]>]|=>)_:")
UCHAR_RE = re.compile(r"\\u([0-9a-fA-F]{4})|\\U([0-9a-fA-F]{8})")
HTTP_URL_IN_STR_RE = re.compile(r"https?://[^\s\"'<>\\]+", re.IGNORECASE)


@dataclass(frozen=True)
class Violation:
    code: str
    rule: str
    file: str
    line: int
    detail: str
    excerpt: str


def _clean_text(text: str) -> str:
    return text.translate(ZERO_WIDTH_TRANS).replace("\r\n", "\n").replace("\r", "\n")


def _excerpt(text: str, limit: int = 120) -> str:
    s = " ".join(text.strip().split())
    return s if len(s) <= limit else s[: limit - 3] + "..."


def _unescape_rdf_ucodes(val: str) -> str:
    """Decode Turtle/N3 \\uXXXX and \\UXXXXXXXX escapes in IRIs or literals."""
    def _repl(match: re.Match[str]) -> str:
        hex_part = match.group(1) or match.group(2)
        codepoint = int(hex_part, 16)
        if 0 <= codepoint <= 0x10FFFF and not (0xD800 <= codepoint <= 0xDFFF):
            return chr(codepoint)
        return match.group(0)

    return UCHAR_RE.sub(_repl, val)


def _is_valid_uchar_at(text: str, pos: int) -> int:
    """Return length (6 or 10) if `text[pos:]` starts with a valid \\uXXXX or \\UXXXXXXXX escape, else 0."""
    n = len(text)
    if pos + 6 <= n and text[pos : pos + 2] == "\\u":
        hex_part = text[pos + 2 : pos + 6]
        if all(c in "0123456789abcdefABCDEF" for c in hex_part):
            return 6
    if pos + 10 <= n and text[pos : pos + 2] == "\\U":
        hex_part = text[pos + 2 : pos + 10]
        if all(c in "0123456789abcdefABCDEF" for c in hex_part):
            return 10
    return 0


def _tokenize_rdf_full(
    text: str,
) -> Tuple[
    List[Tuple[int, str]],
    List[Tuple[int, str]],
    List[Tuple[int, str]],
    List[Tuple[int, str]],
]:
    """Scan Turtle/N3 into (outside_lines, iris, comments, strings) respecting strings/IRIs/comments."""
    n = len(text)
    i = 0
    lineno = 1
    iris: List[Tuple[int, str]] = []
    comments: List[Tuple[int, str]] = []
    strings: List[Tuple[int, str]] = []
    outside_chars: List[str] = []

    while i < n:
        ch = text[i]
        if ch == "\n":
            outside_chars.append("\n")
            lineno += 1
            i += 1
            continue

        if ch == "#":
            start_line = lineno
            j = text.find("\n", i)
            if j == -1:
                j = n
            comments.append((start_line, text[i + 1 : j]))
            i = j
            continue

        if text[i : i + 3] in ('"""', "'''"):
            start_line = lineno
            quote3 = text[i : i + 3]
            i += 3
            lit_start = i
            while i < n:
                if text[i] == "\\" and i + 1 < n:
                    if text[i + 1] == "\n":
                        lineno += 1
                        outside_chars.append("\n")
                    i += 2
                    continue
                if text[i : i + 3] == quote3:
                    strings.append((start_line, text[lit_start:i]))
                    i += 3
                    break
                if text[i] == "\n":
                    lineno += 1
                    outside_chars.append("\n")
                i += 1
            outside_chars.append(" __STR__ ")
            continue

        if ch in ('"', "'"):
            start_line = lineno
            quote = ch
            i += 1
            lit_start = i
            while i < n:
                c2 = text[i]
                if c2 == "\n":
                    # Single-line string cannot span an unescaped newline.
                    break
                if c2 == "\\" and i + 1 < n:
                    if text[i + 1] == "\n":
                        # Do not swallow newline after trailing backslash; leave newline for outer loop.
                        i += 1
                        break
                    i += 2
                    continue
                if c2 == quote:
                    strings.append((start_line, text[lit_start:i]))
                    i += 1
                    break
                i += 1
            outside_chars.append(" __STR__ ")
            continue

        if ch == "<":
            if text[i : i + 2] == "<=":
                outside_chars.append("<=")
                i += 2
                continue
            start_line = lineno
            j = i + 1
            while j < n and text[j] not in (">", "<", "\n", " ", "\t", "{", "}", '"'):
                if text[j] == "\\":
                    uchar_len = _is_valid_uchar_at(text, j)
                    if uchar_len:
                        j += uchar_len
                        continue
                    # Arbitrary backslash escapes (e.g. \>) are illegal inside Turtle/N3 <IRI>.
                    break
                j += 1
            if j < n and text[j] == ">":
                iri_val = text[i + 1 : j]
                iris.append((start_line, iri_val))
                outside_chars.append(" __IRI__ ")
                i = j + 1
                continue

        outside_chars.append(ch)
        i += 1

    outside_lines = [
        (idx, ln) for idx, ln in enumerate("".join(outside_chars).split("\n"), 1)
    ]
    return outside_lines, iris, comments, strings


def _tokenize_rdf(
    text: str,
) -> Tuple[List[Tuple[int, str]], List[Tuple[int, str]], List[Tuple[int, str]]]:
    """Scan Turtle/N3 into (outside_lines, iris, comments) respecting strings/IRIs/comments."""
    outside_lines, iris, comments, _ = _tokenize_rdf_full(text)
    return outside_lines, iris, comments


def _split_rdf_statements(cleaned: str) -> List[str]:
    """Split Turtle/N3 into dot-terminated statements outside quotes, IRIs, and comments."""
    stmts: List[str] = []
    buf: List[str] = []
    in_q: Optional[str] = None
    in_iri = False
    esc = False
    i = 0
    n = len(cleaned)
    while i < n:
        ch = cleaned[i]
        if esc:
            buf.append(ch)
            esc = False
            i += 1
            continue
        if in_q is not None:
            buf.append(ch)
            if ch == "\\":
                esc = True
            elif ch == in_q:
                in_q = None
            i += 1
            continue
        if in_iri:
            buf.append(ch)
            if ch == ">":
                in_iri = False
            i += 1
            continue
        if ch == "#":
            nl = cleaned.find("\n", i)
            i = n if nl == -1 else nl
            continue
        if ch in ('"', "'"):
            in_q = ch
            buf.append(ch)
            i += 1
            continue
        if ch == "<" and cleaned[i : i + 2] != "<=":
            in_iri = True
            buf.append(ch)
            i += 1
            continue
        if ch == ".":
            stmts.append("".join(buf))
            buf = []
            i += 1
            continue
        buf.append(ch)
        i += 1
    if buf:
        stmts.append("".join(buf))
    return stmts


def _is_nonpublic_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_reserved
        or ip.is_unspecified
        or ip.is_multicast
    ):
        return True
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return _is_nonpublic_ip(ip.ipv4_mapped)
    return False


def _is_private_http_iri(iri: str) -> bool:
    decoded = _unescape_rdf_ucodes(iri).strip()
    low = decoded.lower()
    if not (low.startswith("http://") or low.startswith("https://")):
        return False
    for dom in PRIVATE_IRI_DOMAINS:
        if dom in low:
            return True
    parsed = urlparse(low)
    raw_host = unquote((parsed.hostname or "").strip().lower()).strip("[]")
    host = raw_host.rstrip(".")
    if not host:
        return True
    if any(host == dom for dom in PRIVATE_IRI_DOMAINS):
        return True
    if any(host == s.lstrip(".") or host.endswith(s) for s in PRIVATE_IRI_SUFFIXES):
        return True
    if (
        host.startswith("private.")
        or host.startswith("internal.")
        or ".private." in host
        or ".internal." in host
    ):
        return True
    try:
        ip = ipaddress.ip_address(host)
        return _is_nonpublic_ip(ip)
    except ValueError:
        pass
    try:
        packed = socket.inet_aton(host)
        return _is_nonpublic_ip(ipaddress.IPv4Address(packed))
    except OSError:
        if "." not in host:
            return True
    return False


def _check_rdf_hygiene(rel_path: str, text: str, is_turtle: bool) -> List[Violation]:
    violations: List[Violation] = []
    cleaned = _clean_text(text)
    outside_lines, iris, comments, strings = _tokenize_rdf_full(cleaned)

    # 0xE880: Zero blank nodes (_: or []) outside quoted strings, comments, and <IRIs>
    for lineno, out_ln in outside_lines:
        stripped = out_ln.strip()
        if not stripped:
            continue
        if BLANK_NODE_ID_RE.search(out_ln) or "[" in stripped or "]" in stripped:
            violations.append(
                Violation(
                    code="0xE880",
                    rule="RDF_BLANK_NODE_FORBIDDEN",
                    file=rel_path,
                    line=lineno,
                    detail="Blank node (_: or []) forbidden outside quoted strings/comments",
                    excerpt=_excerpt(stripped),
                )
            )
        if DCAT_PREFIX_RE.match(stripped):
            violations.append(
                Violation(
                    code="0xE881",
                    rule="RDF_DCAT_PREFIX_FORBIDDEN",
                    file=rel_path,
                    line=lineno,
                    detail="DCAT @prefix forbidden",
                    excerpt=_excerpt(stripped),
                )
            )

    # 0xE881: DCAT namespace IRI or private HTTP/HTTPS IRI in <IRI> tokens
    for lineno, iri in iris:
        decoded_iri = _unescape_rdf_ucodes(iri)
        if DCAT_IRI_RE.search(decoded_iri):
            violations.append(
                Violation(
                    code="0xE881",
                    rule="RDF_DCAT_IRI_FORBIDDEN",
                    file=rel_path,
                    line=lineno,
                    detail=f"DCAT namespace IRI '<{iri}>' forbidden",
                    excerpt=f"<{iri}>",
                )
            )
        elif _is_private_http_iri(decoded_iri):
            violations.append(
                Violation(
                    code="0xE881",
                    rule="RDF_PRIVATE_HTTP_IRI",
                    file=rel_path,
                    line=lineno,
                    detail=f"Private HTTP/HTTPS IRI '<{iri}>' forbidden",
                    excerpt=f"<{iri}>",
                )
            )

    # 0xE881: Private HTTP/HTTPS IRI or DCAT IRI embedded inside string literals (e.g. xsd:anyURI)
    for lineno, str_val in strings:
        decoded_str = _unescape_rdf_ucodes(str_val)
        for match in HTTP_URL_IN_STR_RE.finditer(decoded_str):
            url = match.group(0)
            if DCAT_IRI_RE.search(url):
                violations.append(
                    Violation(
                        code="0xE881",
                        rule="RDF_DCAT_IRI_FORBIDDEN",
                        file=rel_path,
                        line=lineno,
                        detail=f"DCAT namespace IRI '{url}' forbidden in literal",
                        excerpt=_excerpt(url),
                    )
                )
            elif _is_private_http_iri(url):
                violations.append(
                    Violation(
                        code="0xE881",
                        rule="RDF_PRIVATE_HTTP_IRI",
                        file=rel_path,
                        line=lineno,
                        detail=f"Private HTTP/HTTPS IRI '{url}' forbidden in literal",
                        excerpt=_excerpt(url),
                    )
                )

    # 0xE881: DCAT = true outside negated prose
    for lineno, ln in enumerate(cleaned.split("\n"), 1):
        code_part, _, comment_part = ln.partition("#")
        if DCAT_TRUE_TEXT_RE.search(code_part):
            violations.append(
                Violation(
                    code="0xE881",
                    rule="RDF_DCAT_ENABLED_TRUE",
                    file=rel_path,
                    line=lineno,
                    detail="DCAT = true forbidden",
                    excerpt=_excerpt(ln),
                )
            )
        elif comment_part and DCAT_TRUE_TEXT_RE.search(comment_part):
            if not NEGATION_RE.search(comment_part):
                violations.append(
                    Violation(
                        code="0xE881",
                        rule="RDF_DCAT_ENABLED_TRUE",
                        file=rel_path,
                        line=lineno,
                        detail="DCAT = true forbidden",
                        excerpt=_excerpt(ln),
                    )
                )

    if is_turtle:
        for stmt in _split_rdf_statements(cleaned):
            low_stmt = stmt.lower()
            has_true_bool = bool(
                re.search(r'"true"\s*\^\^\s*xsd:boolean|\brdf:value\s+true\b', low_stmt)
            )
            if has_true_bool and (
                "dcat_enabled" in low_stmt or re.search(r'"dcat"', low_stmt)
            ):
                violations.append(
                    Violation(
                        code="0xE881",
                        rule="TTL_DCAT_ENABLED_TRUE",
                        file=rel_path,
                        line=1,
                        detail="Turtle dcat_enabled must remain false^^xsd:boolean",
                        excerpt=_excerpt(stmt),
                    )
                )

    return violations


def _strip_sql_comments(sql_stmt: str) -> str:
    """Remove -- and /* */ comments while preserving string/identifier literals."""
    out: List[str] = []
    i = 0
    n = len(sql_stmt)
    while i < n:
        ch = sql_stmt[i]
        if ch in ("'", '"', "`"):
            quote = ch
            out.append(ch)
            i += 1
            while i < n:
                out.append(sql_stmt[i])
                if sql_stmt[i] == quote:
                    if i + 1 < n and sql_stmt[i + 1] == quote:
                        out.append(sql_stmt[i + 1])
                        i += 2
                        continue
                    i += 1
                    break
                i += 1
            continue
        if ch == "[":
            out.append(ch)
            i += 1
            while i < n:
                out.append(sql_stmt[i])
                if sql_stmt[i] == "]":
                    i += 1
                    break
                i += 1
            continue
        if ch == "-" and i + 1 < n and sql_stmt[i + 1] == "-":
            nl = sql_stmt.find("\n", i)
            i = n if nl == -1 else nl
            continue
        if ch == "/" and i + 1 < n and sql_stmt[i + 1] == "*":
            end = sql_stmt.find("*/", i + 2)
            i = n if end == -1 else end + 2
            out.append(" ")
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _split_sql_statements(sql_text: str) -> List[str]:
    """Split SQLite script into top-level statements, keeping trigger BEGIN..END blocks intact."""
    stmts: List[str] = []
    buf: List[str] = []
    i = 0
    n = len(sql_text)
    in_trigger_hdr = False
    trigger_end_depth = 0

    while i < n:
        ch = sql_text[i]
        if ch in ("'", '"', "`"):
            quote = ch
            buf.append(ch)
            i += 1
            while i < n:
                buf.append(sql_text[i])
                if sql_text[i] == quote:
                    if i + 1 < n and sql_text[i + 1] == quote:
                        buf.append(sql_text[i + 1])
                        i += 2
                        continue
                    i += 1
                    break
                i += 1
            continue
        if ch == "[":
            buf.append(ch)
            i += 1
            while i < n:
                buf.append(sql_text[i])
                if sql_text[i] == "]":
                    i += 1
                    break
                i += 1
            continue
        if ch == "-" and i + 1 < n and sql_text[i + 1] == "-":
            nl = sql_text.find("\n", i)
            if nl == -1:
                buf.append(sql_text[i:])
                i = n
            else:
                buf.append(sql_text[i : nl + 1])
                i = nl + 1
            continue
        if ch == "/" and i + 1 < n and sql_text[i + 1] == "*":
            end = sql_text.find("*/", i + 2)
            if end == -1:
                buf.append(sql_text[i:])
                i = n
            else:
                buf.append(sql_text[i : end + 2])
                i = end + 2
            continue

        if ch.isalpha() or ch == "_":
            j = i + 1
            while j < n and (sql_text[j].isalnum() or sql_text[j] == "_"):
                j += 1
            word = sql_text[i:j]
            up = word.upper()
            if not in_trigger_hdr and trigger_end_depth == 0:
                cur_clean = _strip_sql_comments("".join(buf) + word).strip()
                if re.match(
                    r"^CREATE\s+(?:TEMP\s+|TEMPORARY\s+)?TRIGGER\b",
                    cur_clean,
                    re.IGNORECASE,
                ):
                    in_trigger_hdr = True
            elif in_trigger_hdr and up == "BEGIN":
                in_trigger_hdr = False
                trigger_end_depth = 1
            elif trigger_end_depth > 0:
                if up == "CASE":
                    trigger_end_depth += 1
                elif up == "END":
                    trigger_end_depth -= 1
            buf.append(word)
            i = j
            continue

        if ch == ";" and trigger_end_depth == 0:
            buf.append(ch)
            stmt = "".join(buf)
            if _strip_sql_comments(stmt).strip():
                stmts.append(stmt)
            buf = []
            in_trigger_hdr = False
            i += 1
            continue

        buf.append(ch)
        i += 1

    tail = "".join(buf)
    if _strip_sql_comments(tail).strip():
        stmts.append(tail)
    return stmts


def _is_count_only_result(
    stmt_clean: str, cols: Sequence[str], rows: Sequence[Tuple[object, ...]]
) -> bool:
    if len(rows) != 1 or len(cols) != 1:
        return False
    val = rows[0][0]
    if not isinstance(val, int) or isinstance(val, bool):
        return False
    col_low = cols[0].lower()
    if "count" in col_low:
        return True
    return bool(re.match(r"^SELECT\s+COUNT\s*\(", stmt_clean, re.IGNORECASE))


def _summary_violation_count(
    cols: Sequence[str], rows: Sequence[Tuple[object, ...]]
) -> Optional[int]:
    """Return integer violation_count if a single-row summary query reports a violation_count column."""
    if len(rows) != 1:
        return None
    for idx, col in enumerate(cols):
        if col.lower() in ("violation_count", "violations_count", "violation_rows"):
            val = rows[0][idx]
            if isinstance(val, int) and not isinstance(val, bool):
                return val
    return None


def _verify_sqlite_rules(rel_path: str, sql_text: str) -> Tuple[List[Violation], Dict[str, object]]:
    """Execute SQL rules inside sqlite3.connect(':memory:') and assert zero violation rows."""
    violations: List[Violation] = []
    stmts = _split_sql_statements(sql_text)
    if not stmts:
        violations.append(
            Violation(
                code="0xE812",
                rule="SQL_EMPTY_SCRIPT",
                file=rel_path,
                line=1,
                detail="SQL rule script contains no executable statements",
                excerpt=rel_path,
            )
        )
        return violations, {"statements_count": 0, "violation_relations": []}

    con = sqlite3.connect(":memory:")
    try:
        try:
            con.executescript(sql_text)
        except sqlite3.Error as exc:
            violations.append(
                Violation(
                    code="0xE812",
                    rule="SQL_EXECUTION_ERROR",
                    file=rel_path,
                    line=1,
                    detail=f"SQLite execution failed: {exc}",
                    excerpt=_excerpt(str(exc)),
                )
            )
            return violations, {"statements_count": len(stmts), "violation_relations": []}

        # Inspect all tables/views whose name includes 'violation' across main and temp schemas
        violation_relations: List[str] = []
        for master in ("sqlite_temp_master", "sqlite_master"):
            rows = con.execute(
                f"SELECT name FROM {master} WHERE type IN ('table', 'view') "
                "AND LOWER(name) LIKE '%violation%' ORDER BY name"
            ).fetchall()
            for (name,) in rows:
                if name not in violation_relations:
                    violation_relations.append(name)

        for rel_name in violation_relations:
            quoted = '"' + rel_name.replace('"', '""') + '"'
            cur = con.execute(f"SELECT * FROM {quoted}")
            cols = [d[0] for d in (cur.description or [])]
            rel_rows = cur.fetchall()
            if _is_count_only_result(f"SELECT * FROM {quoted}", cols, rel_rows):
                cnt = int(rel_rows[0][0])
                if cnt != 0:
                    violations.append(
                        Violation(
                            code="0xE812",
                            rule="SQL_VIOLATION_COUNT_NONZERO",
                            file=rel_path,
                            line=1,
                            detail=f"Relation '{rel_name}' reported non-zero violation count={cnt}",
                            excerpt=f"{rel_name}: {cnt}",
                        )
                    )
            elif rel_rows:
                for row in rel_rows:
                    violations.append(
                        Violation(
                            code="0xE812",
                            rule="SQL_VIOLATION_ROW",
                            file=rel_path,
                            line=1,
                            detail=f"Violation row in '{rel_name}': {row}",
                            excerpt=_excerpt(str(row)),
                        )
                    )

        # Also evaluate trailing SELECT / read-only CTE statements
        trailing_selects: List[Tuple[str, str]] = []
        for stmt in reversed(stmts):
            clean = _strip_sql_comments(stmt).strip()
            up = clean.upper()
            is_read_select = up.startswith("SELECT") or (
                up.startswith("WITH")
                and not re.search(r"\b(?:INSERT|UPDATE|DELETE|REPLACE)\b", up)
            )
            if is_read_select:
                trailing_selects.append((stmt, clean))
            else:
                break
        trailing_selects.reverse()

        for stmt, clean in trailing_selects:
            try:
                cur = con.execute(stmt.rstrip().rstrip(";"))
                cols = [d[0] for d in (cur.description or [])]
                sel_rows = cur.fetchall()
            except sqlite3.Error as exc:
                violations.append(
                    Violation(
                        code="0xE812",
                        rule="SQL_SELECT_ERROR",
                        file=rel_path,
                        line=1,
                        detail=f"SQLite trailing SELECT failed: {exc}",
                        excerpt=_excerpt(clean),
                    )
                )
                continue

            summary_cnt = _summary_violation_count(cols, sel_rows)
            if summary_cnt is not None:
                if summary_cnt != 0:
                    violations.append(
                        Violation(
                            code="0xE812",
                            rule="SQL_SELECT_COUNT_NONZERO",
                            file=rel_path,
                            line=1,
                            detail=f"Trailing SQL summary reported non-zero violation_count={summary_cnt}",
                            excerpt=_excerpt(str(sel_rows[0])),
                        )
                    )
            elif _is_count_only_result(clean, cols, sel_rows):
                cnt = int(sel_rows[0][0])
                if cnt != 0:
                    violations.append(
                        Violation(
                            code="0xE812",
                            rule="SQL_SELECT_COUNT_NONZERO",
                            file=rel_path,
                            line=1,
                            detail=f"Trailing SQL SELECT reported non-zero count={cnt}",
                            excerpt=_excerpt(clean),
                        )
                    )
            elif sel_rows:
                for row in sel_rows:
                    violations.append(
                        Violation(
                            code="0xE812",
                            rule="SQL_SELECT_VIOLATION_ROW",
                            file=rel_path,
                            line=1,
                            detail=f"Trailing SQL SELECT returned violation row: {row}",
                            excerpt=_excerpt(str(row)),
                        )
                    )

        if not violation_relations and not trailing_selects:
            violations.append(
                Violation(
                    code="0xE812",
                    rule="SQL_NO_VIOLATION_CHECK_SURFACE",
                    file=rel_path,
                    line=1,
                    detail="SQL rule script produced no *violation* table/view and no trailing SELECT check",
                    excerpt=rel_path,
                )
            )

        return violations, {
            "statements_count": len(stmts),
            "violation_relations": violation_relations,
            "trailing_selects_count": len(trailing_selects),
        }
    finally:
        con.close()


def verify_rules(root: Path) -> Dict[str, object]:
    t0 = time.perf_counter()
    violations: List[Violation] = []
    files_checked: List[str] = []

    # 1. Required v26.12.19 rule files must exist and be non-empty
    for rel_path in REQUIRED_RULE_FILES:
        path = root / rel_path
        if not path.is_file():
            violations.append(
                Violation(
                    code="0xE812",
                    rule="REQUIRED_RULE_MISSING",
                    file=rel_path,
                    line=0,
                    detail=f"Required rule file missing: {rel_path}",
                    excerpt=rel_path,
                )
            )
            continue
        text = path.read_text(encoding="utf-8")
        if path.stat().st_size == 0 or not text.strip():
            violations.append(
                Violation(
                    code="0xE812",
                    rule="REQUIRED_RULE_EMPTY",
                    file=rel_path,
                    line=0,
                    detail=f"Required rule file is empty: {rel_path}",
                    excerpt=rel_path,
                )
            )

    # 2. Scan rules/*.n3 and ontology/outreach_signals_v26_12_19.ttl
    rules_dir = root / "rules"
    n3_files = sorted(rules_dir.glob("*.n3")) if rules_dir.is_dir() else []
    if not n3_files:
        violations.append(
            Violation(
                code="0xE812",
                rule="NO_N3_RULE_FILES",
                file="rules/*.n3",
                line=0,
                detail="No .n3 files found under rules/",
                excerpt="rules/*.n3",
            )
        )
    for n3_path in n3_files:
        rel = n3_path.relative_to(root).as_posix()
        files_checked.append(rel)
        text = n3_path.read_text(encoding="utf-8")
        if not text.strip():
            violations.append(
                Violation(
                    code="0xE812",
                    rule="EMPTY_N3_FILE",
                    file=rel,
                    line=0,
                    detail=f"N3 rule file is empty: {rel}",
                    excerpt=rel,
                )
            )
        else:
            violations.extend(_check_rdf_hygiene(rel, text, is_turtle=False))

    ttl_path = root / OUTREACH_ONTOLOGY_REL
    if not ttl_path.is_file():
        violations.append(
            Violation(
                code="0xE812",
                rule="ONTOLOGY_MISSING",
                file=OUTREACH_ONTOLOGY_REL,
                line=0,
                detail=f"Required ontology missing: {OUTREACH_ONTOLOGY_REL}",
                excerpt=OUTREACH_ONTOLOGY_REL,
            )
        )
    else:
        files_checked.append(OUTREACH_ONTOLOGY_REL)
        ttl_text = ttl_path.read_text(encoding="utf-8")
        if not ttl_text.strip():
            violations.append(
                Violation(
                    code="0xE812",
                    rule="ONTOLOGY_EMPTY",
                    file=OUTREACH_ONTOLOGY_REL,
                    line=0,
                    detail=f"Ontology file is empty: {OUTREACH_ONTOLOGY_REL}",
                    excerpt=OUTREACH_ONTOLOGY_REL,
                )
            )
        else:
            violations.extend(_check_rdf_hygiene(OUTREACH_ONTOLOGY_REL, ttl_text, is_turtle=True))

    # 3. Record .dl presence check
    dl_path = root / "rules/affidavit_v26_12_19_ifr.dl"
    if dl_path.is_file():
        files_checked.append("rules/affidavit_v26_12_19_ifr.dl")

    # 4. Execute rules/affidavit_v26_12_19_ifr.sql inside sqlite3.connect(':memory:')
    sql_meta: Dict[str, object] = {"statements_count": 0, "violation_relations": []}
    sql_path = root / PRIMARY_SQL_REL
    if sql_path.is_file():
        files_checked.append(PRIMARY_SQL_REL)
        sql_text = sql_path.read_text(encoding="utf-8")
        if sql_text.strip():
            sql_violations, sql_meta = _verify_sqlite_rules(PRIMARY_SQL_REL, sql_text)
            violations.extend(sql_violations)

    counts_by_code: Dict[str, int] = {}
    for v in violations:
        counts_by_code[v.code] = counts_by_code.get(v.code, 0) + 1

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    return {
        "schema": SCHEMA_VERSION,
        "mode": "verify",
        "standing": "PASS" if not violations else "FAIL",
        "repo_standing": "PARTIAL_ALIVE",
        "ga_eligible": False,
        "release_face_mode": "PAPER_FIRST_PRIVATE_IMPL",
        "foss_steward_exemption_claimed": False,
        "files_checked": sorted(set(files_checked)),
        "files_count": len(set(files_checked)),
        "sqlite": sql_meta,
        "violations_total": len(violations),
        "counts_by_code": dict(sorted(counts_by_code.items())),
        "violations": [asdict(v) for v in violations],
        "elapsed_ms": elapsed_ms,
    }


def _write_clean_fixture(root: Path) -> None:
    (root / "rules").mkdir(parents=True, exist_ok=True)
    (root / "ontology").mkdir(parents=True, exist_ok=True)

    clean_n3 = (
        "@prefix rdf: <http://www.w3.org/1999/02/22-rdf-syntax-ns#> .\n"
        "@prefix xsd: <http://www.w3.org/2001/XMLSchema#> .\n"
        "@prefix dcterms: <http://purl.org/dc/terms/> .\n"
        "@prefix earl: <http://www.w3.org/ns/earl#> .\n"
        "@prefix log: <http://www.w3.org/2000/10/swap/log#> .\n\n"
        "# Literal _:b0 and [ignored] inside comments or quoted strings must NOT trip 0xE880.\n"
        "# Zero DCAT = true allowed; ga_eligible = false.\n"
        "{\n"
        '  ?g dcterms:identifier "urn:oid:1.3.6.1.4.1.0.20.6.7" ;\n'
        '     dcterms:description "Strings like _:b0 and [TARGET] are allowed here." ;\n'
        "     rdf:value ?gv .\n"
        '  ?gv log:notEqualTo "false"^^xsd:boolean .\n'
        "} => {\n"
        '  <urn:uuid:019b3949-c768-7000-8000-000000000001> earl:outcome "REFUSED_0xE548_GA_ELIGIBLE" .\n'
        "} .\n"
    )
    (root / "rules" / "affidavit_v26_12_19_ifr.n3").write_text(clean_n3, encoding="utf-8")

    clean_dl = (
        "% Stratified Datalog IFR rules fixture (ga_eligible = false)\n"
        "admitted_phase0 :- fact(ga_eligible, false), not refusal(_Code, _Subject).\n"
    )
    (root / "rules" / "affidavit_v26_12_19_ifr.dl").write_text(clean_dl, encoding="utf-8")

    clean_sql = (
        "-- Clean v26.12.19 SQLite IFR fixture\n"
        "CREATE TABLE rdf_quads (s TEXT NOT NULL, p TEXT NOT NULL, o TEXT NOT NULL);\n"
        "INSERT INTO rdf_quads VALUES ('urn:uuid:019b3949-c768-7000-8000-000000000201', 'ga_eligible', 'false');\n"
        "CREATE TEMP TABLE ifr_violations (code TEXT NOT NULL, check_name TEXT NOT NULL, observed TEXT NOT NULL);\n"
        "INSERT INTO ifr_violations(code, check_name, observed)\n"
        "SELECT '0xE548', 'ga_eligible', o FROM rdf_quads WHERE p = 'ga_eligible' AND o != 'false';\n"
        "SELECT COUNT(*) AS violation_count FROM ifr_violations;\n"
    )
    (root / PRIMARY_SQL_REL).write_text(clean_sql, encoding="utf-8")

    clean_ttl = (
        "@prefix rdf: <http://www.w3.org/1999/02/22-rdf-syntax-ns#> .\n"
        "@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .\n"
        "@prefix xsd: <http://www.w3.org/2001/XMLSchema#> .\n"
        "@prefix dcterms: <http://purl.org/dc/terms/> .\n"
        "@prefix odrl: <http://www.w3.org/ns/odrl/2/> .\n\n"
        "# Comment with _:b0 and [TARGET] must not trip 0xE880.\n"
        "<urn:uuid:019b3949-c768-7000-8000-000000000201>\n"
        "    a odrl:Constraint ;\n"
        '    rdfs:label "ga_eligible" ;\n'
        '    dcterms:description "Quoted _:b0 and [TARGET] allowed; ga_eligible = false." ;\n'
        '    rdf:value "false"^^xsd:boolean .\n'
    )
    (root / OUTREACH_ONTOLOGY_REL).write_text(clean_ttl, encoding="utf-8")


def run_self_test() -> Dict[str, object]:
    """Run positive baseline + adversarial mutation suite proving non-zero trip on failures."""
    t0 = time.perf_counter()
    checks: List[Dict[str, object]] = []

    with tempfile.TemporaryDirectory(prefix="v26_12_19_rules_selftest_") as tmp:
        tmp_path = Path(tmp)

        # 1. Clean baseline must return exit code 0 and 0 violations
        clean_root = tmp_path / "clean"
        _write_clean_fixture(clean_root)
        clean_res = verify_rules(clean_root)
        clean_rc = 0 if clean_res["standing"] == "PASS" else 2
        checks.append(
            {
                "case": "clean_baseline",
                "expected_exit": "0",
                "actual_exit": clean_rc,
                "passed": clean_rc == 0 and clean_res["violations_total"] == 0,
                "codes_hit": [],
            }
        )

        # 2. Adversarial file-content mutations (each must trip non-zero exit code)
        mutations: List[Tuple[str, str, str, str]] = [
            (
                "bnode_prefix_in_n3",
                "rules/affidavit_v26_12_19_ifr.n3",
                "0xE880",
                '@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .\n_:b0 rdfs:label "bad" .\n',
            ),
            (
                "bnode_brackets_in_n3",
                "rules/affidavit_v26_12_19_ifr.n3",
                "0xE880",
                '@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .\n<urn:uuid:019b3949-c768-7000-8000-000000000001> rdfs:seeAlso [ rdfs:label "bad" ] .\n',
            ),
            (
                "bnode_prefix_in_ttl",
                OUTREACH_ONTOLOGY_REL,
                "0xE880",
                '@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .\n_:bnode1 rdfs:label "bad" .\n',
            ),
            (
                "bnode_brackets_in_ttl",
                OUTREACH_ONTOLOGY_REL,
                "0xE880",
                '@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .\n<urn:uuid:019b3949-c768-7000-8000-000000000201> rdfs:seeAlso [ rdfs:label "bad" ] .\n',
            ),
            (
                "bnode_typed_bracket_in_n3",
                "rules/affidavit_v26_12_19_ifr.n3",
                "0xE880",
                '@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .\n<urn:uuid:019b3949-c768-7000-8000-000000000001> rdfs:seeAlso [ a rdfs:Resource ; rdfs:label "bad" ] .\n',
            ),
            (
                "bnode_typed_bracket_in_ttl",
                OUTREACH_ONTOLOGY_REL,
                "0xE880",
                '@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .\n[ a <http://www.w3.org/2000/01/rdf-schema#Resource> ] rdfs:label "bad" .\n',
            ),
            (
                "bnode_after_escaped_eol_in_ttl",
                OUTREACH_ONTOLOGY_REL,
                "0xE880",
                '@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .\n"unclosed\\\n[ a rdfs:Resource ] rdfs:label "bad" .\n',
            ),
            (
                "bnode_after_iri_backslash_in_n3",
                "rules/affidavit_v26_12_19_ifr.n3",
                "0xE880",
                '<urn:x\\>[ a <urn:Bad> ] .\n',
            ),
            (
                "dcat_true_in_n3",
                "rules/affidavit_v26_12_19_ifr.n3",
                "0xE881",
                '@prefix dcat: <http://www.w3.org/ns/dcat#> .\n# DCAT = true\n',
            ),
            (
                "dcat_true_in_ttl",
                OUTREACH_ONTOLOGY_REL,
                "0xE881",
                '@prefix rdf: <http://www.w3.org/1999/02/22-rdf-syntax-ns#> .\n'
                '@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .\n'
                '@prefix xsd: <http://www.w3.org/2001/XMLSchema#> .\n'
                '<urn:uuid:019b3949-c768-7000-8000-000000000204> rdfs:label "dcat_enabled" ; rdf:value "true"^^xsd:boolean .\n',
            ),
            (
                "private_http_iri_in_n3",
                "rules/affidavit_v26_12_19_ifr.n3",
                "0xE881",
                '@prefix priv: <https://aleph.fmam.dev/ns/> .\n<http://localhost:8080/rule> <http://www.w3.org/2000/01/rdf-schema#label> "x" .\n',
            ),
            (
                "private_http_iri_in_ttl",
                OUTREACH_ONTOLOGY_REL,
                "0xE881",
                '<http://127.0.0.1:9000/node> <http://www.w3.org/2000/01/rdf-schema#label> "x" .\n',
            ),
            (
                "localhost_root_iri_in_n3",
                "rules/affidavit_v26_12_19_ifr.n3",
                "0xE881",
                '<http://localhost/> <http://www.w3.org/2000/01/rdf-schema#label> "x" .\n',
            ),
            (
                "localhost_root_iri_in_ttl",
                OUTREACH_ONTOLOGY_REL,
                "0xE881",
                '<http://localhost/> <http://www.w3.org/2000/01/rdf-schema#label> "x" .\n',
            ),
            (
                "localhost_unicode_escape_iri_in_ttl",
                OUTREACH_ONTOLOGY_REL,
                "0xE881",
                '<http://\\u006cocalhost/> <http://www.w3.org/2000/01/rdf-schema#label> "x" .\n',
            ),
            (
                "localhost_anyuri_literal_in_ttl",
                OUTREACH_ONTOLOGY_REL,
                "0xE881",
                '<urn:uuid:019b3949-c768-7000-8000-000000000205> <http://www.w3.org/2000/01/rdf-schema#seeAlso> "http://localhost/"^^<http://www.w3.org/2001/XMLSchema#anyURI> .\n',
            ),
            (
                "shorthand_loopback_iri_in_ttl",
                OUTREACH_ONTOLOGY_REL,
                "0xE881",
                '<http://127.1/> <http://www.w3.org/2000/01/rdf-schema#label> "x" .\n',
            ),
            (
                "empty_dl_file",
                "rules/affidavit_v26_12_19_ifr.dl",
                "0xE812",
                "   \n",
            ),
            (
                "failing_sql_violation_row",
                PRIMARY_SQL_REL,
                "0xE812",
                "CREATE TEMP TABLE ifr_violations (code TEXT, check_name TEXT, observed TEXT);\n"
                "INSERT INTO ifr_violations VALUES ('0xE880', 'blank_node', '_:b0');\n"
                "SELECT COUNT(*) AS violation_count FROM ifr_violations;\n",
            ),
            (
                "failing_sql_select_nonzero",
                PRIMARY_SQL_REL,
                "0xE812",
                "CREATE TABLE checks (code TEXT, ok INT);\n"
                "INSERT INTO checks VALUES ('0xE881', 0);\n"
                "SELECT code FROM checks WHERE ok = 0;\n",
            ),
            (
                "failing_sql_summary_nonzero",
                PRIMARY_SQL_REL,
                "0xE812",
                "SELECT 1 AS violation_count, 64 AS blackboard_alignment_bytes;\n",
            ),
            (
                "failing_sql_syntax_error",
                PRIMARY_SQL_REL,
                "0xE812",
                "CREATE TABLE broken (id INT); SELECT * FROM nonexistent_table;\n",
            ),
            (
                "failing_sql_no_check_surface",
                PRIMARY_SQL_REL,
                "0xE812",
                "CREATE TABLE dummy (x INT); INSERT INTO dummy VALUES (1);\n",
            ),
        ]

        for case_name, rel_target, expected_code, content in mutations:
            case_root = tmp_path / case_name
            _write_clean_fixture(case_root)
            (case_root / rel_target).write_text(content, encoding="utf-8")
            res = verify_rules(case_root)
            rc = 0 if res["standing"] == "PASS" else 2
            codes_hit = sorted({str(v["code"]) for v in res["violations"]})
            checks.append(
                {
                    "case": case_name,
                    "expected_exit": "!=0",
                    "actual_exit": rc,
                    "passed": rc != 0 and expected_code in codes_hit,
                    "codes_hit": codes_hit,
                }
            )

        # 3. Missing required file mutation must trip non-zero
        missing_root = tmp_path / "missing_dl"
        _write_clean_fixture(missing_root)
        (missing_root / "rules" / "affidavit_v26_12_19_ifr.dl").unlink()
        missing_res = verify_rules(missing_root)
        missing_rc = 0 if missing_res["standing"] == "PASS" else 2
        missing_codes = sorted({str(v["code"]) for v in missing_res["violations"]})
        checks.append(
            {
                "case": "missing_required_dl_file",
                "expected_exit": "!=0",
                "actual_exit": missing_rc,
                "passed": missing_rc != 0 and "0xE812" in missing_codes,
                "codes_hit": missing_codes,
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


def _print_human_verify(report: Dict[str, object]) -> None:
    sqlite_info = report.get("sqlite", {})
    print(
        f"verify-v26-12-19-rules: {report['standing']} "
        f"(files={report['files_count']}, violations={report['violations_total']}, "
        f"sqlite_stmts={sqlite_info.get('statements_count', 0)}, "
        f"elapsed_ms={report['elapsed_ms']})"
    )
    for v in report["violations"]:
        print(
            f"  [{v['code']}] {v['rule']} {v['file']}:{v['line']} - {v['detail']} | {v['excerpt']}"
        )


def _print_human_selftest(report: Dict[str, object]) -> None:
    print(
        f"verify-v26-12-19-rules --self-test: {report['standing']} "
        f"({report['cases_passed']}/{report['cases_total']} passed, "
        f"elapsed_ms={report['elapsed_ms']})"
    )
    for c in report["checks"]:
        mark = "OK" if c["passed"] else "FAIL"
        print(
            f"  [{mark}] {c['case']} (exit={c['actual_exit']}, expected={c['expected_exit']}, codes={c['codes_hit']})"
        )


def main(argv: Optional[Sequence[str]] = None) -> int:
    default_root = Path(__file__).resolve().parent.parent
    ap = argparse.ArgumentParser(
        description="Verify Affidavit v26.12.19 IFR rules (.n3, .dl, .sql), RDF hygiene, and SQLite zero-violation execution."
    )
    ap.add_argument(
        "--root",
        type=Path,
        default=default_root,
        help="Repository root containing rules/ and ontology/",
    )
    ap.add_argument(
        "--json",
        action="store_true",
        help="Emit machine-readable JSON report",
    )
    ap.add_argument(
        "--self-test",
        action="store_true",
        help="Run blank-node, DCAT/private-IRI, and failing-SQL mutation self-tests",
    )
    args = ap.parse_args(argv)

    if args.self_test:
        report = run_self_test()
        if args.json:
            print(json.dumps(report, indent=2))
        else:
            _print_human_selftest(report)
        return 0 if report["standing"] == "PASS" else 2

    report = verify_rules(args.root.resolve())
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        _print_human_verify(report)
    return 0 if report["standing"] == "PASS" else 2


if __name__ == "__main__":
    raise SystemExit(main())
