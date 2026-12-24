#!/usr/bin/env python3
"""Zero-dependency Python 3.9+ verifier for receipts/affidavit_v26_12_19_seal.toml.

Enforces:
  1. Strict key=value + [section] TOML parsing without tomllib (0xE811 on syntax,
     duplicate section, duplicate key, or unsupported construct errors).
  2. Standing & release-face invariants:
       - ga_eligible = false
       - standing = "PARTIAL_ALIVE"
       - foss_steward_exemption_claimed = false
       - release_face_mode = "PAPER_FIRST_PRIVATE_IMPL" (when declared)
  3. Canonical 100-character unpadded Base64url ni:///sha-512;<86 chars> validation
     and full-byte SHA-512 recomputation for every listed file, failing closed
     with 0xE811 on any byte drift, malformed digest URI, path escape, or
     missing file.
"""

from __future__ import annotations

import argparse
import base64
import errno
import hashlib
import json
import os
import re
import stat
import sys
import tempfile
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

SCHEMA_VERSION = "affidavit.verify-v26-12-19-seal/1"
DEFAULT_SEAL_REL = "receipts/affidavit_v26_12_19_seal.toml"

NI_SHA512_PREFIX = "ni:///sha-512;"
NI_SHA512_LEN = 100
NI_SHA512_PAYLOAD_LEN = 86
NI_SHA512_LAST_CHARS = frozenset({"A", "Q", "g", "w"})
B64URL_RE = re.compile(r"^[A-Za-z0-9_-]{86}$")

BARE_KEY_RE = re.compile(r"^[A-Za-z0-9_-]+$")
INT_RE = re.compile(
    r"^[+-]?(?:0x[0-9a-fA-F](?:_?[0-9a-fA-F])*|0o[0-7](?:_?[0-7])*|0b[01](?:_?[01])*|0|[1-9](?:_?[0-9])*)$"
)
FLOAT_RE = re.compile(
    r"^[+-]?(?:0|[1-9](?:_?[0-9])*)(?:\.[0-9](?:_?[0-9])*)?(?:[eE][+-]?[0-9](?:_?[0-9])*)?$"
)
HEX128_RE = re.compile(r"^[0-9a-fA-F]{128}$")

FILE_MAP_SECTIONS = frozenset(
    {
        "files",
        "file_digests",
        "sealed_files",
        "file_seals",
        "digests",
        "artifacts",
        "inputs",
        "attestations",
    }
)
FILE_MAP_META_KEYS = frozenset(
    {
        "count",
        "file_count",
        "total",
        "total_files",
        "digest_algorithm",
        "uri_prefix",
        "uri_length",
    }
)
PATH_FIELD_NAMES = ("path", "file", "relpath", "target")
DIGEST_FIELD_NAMES = ("sha512", "ni_sha512", "digest", "digest_ni", "sha512_ni")

REFUSAL_MANIFEST_DRIFT = "0xE811"
REFUSAL_BAD_NI_URI = "0xE882"
REFUSAL_PAPER_RELEASE = "0xEB0F"
REFUSAL_CUSTODY_GA = "0xE548"


class TomlParseError(ValueError):
    """Raised when TOML input violates the strict key=value + [section] grammar."""


@dataclass(frozen=True)
class SealViolation:
    """Typed fail-closed refusal entry."""

    code: str
    rule: str
    section: str
    key: str
    detail: str


@dataclass(frozen=True)
class VerifiedFileResult:
    """Per-file verification status."""

    path: str
    expected_ni: str
    actual_ni: Optional[str]
    size_bytes: Optional[int]
    status: str


def compute_ni_sha512(data: bytes) -> str:
    """Compute canonical 100-char unpadded Base64url ni:///sha-512;<86 chars> URI."""
    digest = hashlib.sha512(data).digest()
    encoded = base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")
    return f"{NI_SHA512_PREFIX}{encoded}"


def validate_ni_sha512_uri(uri: str) -> Optional[str]:
    """Return None if valid 100-char ni:///sha-512; URI, else a failure reason."""
    if not isinstance(uri, str):
        return f"expected string ni:///sha-512; URI, got {type(uri).__name__}"
    if len(uri) != NI_SHA512_LEN:
        return (
            f"invalid ni:///sha-512; length {len(uri)} != {NI_SHA512_LEN}: {uri!r}"
        )
    if not uri.startswith(NI_SHA512_PREFIX):
        return f"invalid ni:///sha-512; prefix: {uri!r}"
    payload = uri[len(NI_SHA512_PREFIX) :]
    if len(payload) != NI_SHA512_PAYLOAD_LEN or not B64URL_RE.fullmatch(payload):
        return f"invalid unpadded Base64url payload in {uri!r}"
    # 86 * 6 = 516 bits for a 512-bit digest -> low 4 bits of final char must be 0.
    if payload[-1] not in NI_SHA512_LAST_CHARS:
        return f"non-canonical trailing padding bits in {uri!r}"
    return None


def _strip_toml_comment(line: str, lineno: int) -> str:
    """Strip an unquoted # comment while enforcing single-line string closure."""
    in_dq = False
    in_sq = False
    esc = False
    for idx, ch in enumerate(line):
        if esc:
            esc = False
            continue
        if in_dq and ch == "\\":
            esc = True
            continue
        if ch == '"' and not in_sq:
            in_dq = not in_dq
        elif ch == "'" and not in_dq:
            in_sq = not in_sq
        elif ch == "#" and not in_dq and not in_sq:
            return line[:idx]
    if esc or in_dq or in_sq:
        raise TomlParseError(f"line {lineno}: unclosed string literal")
    return line


def _parse_basic_string(src: str, pos: int, lineno: int) -> Tuple[str, int]:
    """Parse a TOML basic string starting at opening double quote."""
    if pos >= len(src) or src[pos] != '"':
        raise TomlParseError(f"line {lineno}: expected '\"'")
    pos += 1
    out: List[str] = []
    escapes = {
        '"': '"',
        "\\": "\\",
        "b": "\b",
        "f": "\f",
        "n": "\n",
        "r": "\r",
        "t": "\t",
    }
    while pos < len(src):
        ch = src[pos]
        if ch == '"':
            return "".join(out), pos + 1
        if ord(ch) < 0x20 and ch != "\t":
            raise TomlParseError(f"line {lineno}: control character in basic string")
        if ch == "\\":
            pos += 1
            if pos >= len(src):
                raise TomlParseError(f"line {lineno}: dangling escape in string")
            esc = src[pos]
            if esc in escapes:
                out.append(escapes[esc])
                pos += 1
            elif esc == "u":
                hex_part = src[pos + 1 : pos + 5]
                if len(hex_part) != 4 or not all(
                    c in "0123456789abcdefABCDEF" for c in hex_part
                ):
                    raise TomlParseError(f"line {lineno}: invalid \\uXXXX escape")
                out.append(chr(int(hex_part, 16)))
                pos += 5
            elif esc == "U":
                hex_part = src[pos + 1 : pos + 9]
                if len(hex_part) != 8 or not all(
                    c in "0123456789abcdefABCDEF" for c in hex_part
                ):
                    raise TomlParseError(f"line {lineno}: invalid \\UXXXXXXXX escape")
                out.append(chr(int(hex_part, 16)))
                pos += 9
            else:
                raise TomlParseError(f"line {lineno}: unsupported escape \\{esc}")
        else:
            out.append(ch)
            pos += 1
    raise TomlParseError(f"line {lineno}: unterminated basic string")


def _parse_literal_string(src: str, pos: int, lineno: int) -> Tuple[str, int]:
    """Parse a TOML literal string starting at opening single quote."""
    if pos >= len(src) or src[pos] != "'":
        raise TomlParseError(f"line {lineno}: expected \"'\"")
    pos += 1
    end = src.find("'", pos)
    if end == -1:
        raise TomlParseError(f"line {lineno}: unterminated literal string")
    raw = src[pos:end]
    for ch in raw:
        if ord(ch) < 0x20 and ch != "\t":
            raise TomlParseError(f"line {lineno}: control character in literal string")
    return raw, end + 1


def _parse_key_segment(src: str, pos: int, lineno: int) -> Tuple[str, int]:
    """Parse one TOML key segment (quoted or bare)."""
    while pos < len(src) and src[pos] in " \t":
        pos += 1
    if pos >= len(src):
        raise TomlParseError(f"line {lineno}: empty key segment")
    if src[pos] == '"':
        return _parse_basic_string(src, pos, lineno)
    if src[pos] == "'":
        return _parse_literal_string(src, pos, lineno)
    start = pos
    while pos < len(src) and (src[pos].isalnum() or src[pos] in "_-"):
        pos += 1
    seg = src[start:pos]
    if not seg or not BARE_KEY_RE.fullmatch(seg):
        raise TomlParseError(f"line {lineno}: invalid bare key")
    return seg, pos


def _parse_section_header_segments(line: str, lineno: int) -> List[str]:
    """Parse [section] or [section.sub] header into canonical segment list."""
    if line.startswith("[[") or not line.endswith("]"):
        raise TomlParseError(f"line {lineno}: invalid section header {line!r}")
    inner = line[1:-1].strip()
    if not inner:
        raise TomlParseError(f"line {lineno}: empty section header")
    segments: List[str] = []
    pos = 0
    while True:
        seg, pos = _parse_key_segment(inner, pos, lineno)
        segments.append(seg)
        while pos < len(inner) and inner[pos] in " \t":
            pos += 1
        if pos == len(inner):
            break
        if inner[pos] != ".":
            raise TomlParseError(
                f"line {lineno}: unexpected character in section header {line!r}"
            )
        pos += 1
    return segments


def _parse_section_header(line: str, lineno: int) -> str:
    """Parse [section] or [section.sub] header into canonical key string."""
    return ".".join(_parse_section_header_segments(line, lineno))


def _split_top_level_eq(line: str, lineno: int) -> Tuple[str, str]:
    """Split a key = value line at the first unquoted '='."""
    in_dq = False
    in_sq = False
    esc = False
    for idx, ch in enumerate(line):
        if esc:
            esc = False
            continue
        if in_dq and ch == "\\":
            esc = True
            continue
        if ch == '"' and not in_sq:
            in_dq = not in_dq
        elif ch == "'" and not in_dq:
            in_sq = not in_sq
        elif ch == "=" and not in_dq and not in_sq:
            return line[:idx], line[idx + 1 :]
    raise TomlParseError(f"line {lineno}: missing '=' in key-value assignment")


def _parse_lhs_key_segments(lhs: str, lineno: int) -> List[str]:
    """Parse a bare, quoted, or dotted LHS key into segment list."""
    src = lhs.strip()
    if not src:
        raise TomlParseError(f"line {lineno}: empty key")
    if (src.startswith('"') and src.endswith('"')) or (
        src.startswith("'") and src.endswith("'")
    ):
        seg, pos = _parse_key_segment(src, 0, lineno)
        if pos == len(src):
            return [seg]
    segments: List[str] = []
    pos = 0
    while True:
        seg, pos = _parse_key_segment(src, pos, lineno)
        segments.append(seg)
        while pos < len(src) and src[pos] in " \t":
            pos += 1
        if pos == len(src):
            break
        if src[pos] != ".":
            raise TomlParseError(f"line {lineno}: invalid key {src!r}")
        pos += 1
    return segments


def _parse_lhs_key(lhs: str, lineno: int) -> str:
    """Parse a bare, quoted, or dotted LHS key."""
    return ".".join(_parse_lhs_key_segments(lhs, lineno))


def _parse_value_at(src: str, pos: int, lineno: int) -> Tuple[Any, int]:
    """Parse a TOML scalar or array value starting at pos."""
    while pos < len(src) and src[pos] in " \t\r\n":
        pos += 1
    if pos >= len(src):
        raise TomlParseError(f"line {lineno}: missing value")
    if src.startswith('"""', pos) or src.startswith("'''", pos):
        raise TomlParseError(f"line {lineno}: multiline strings are not permitted")
    ch = src[pos]
    if ch == '"':
        return _parse_basic_string(src, pos, lineno)
    if ch == "'":
        return _parse_literal_string(src, pos, lineno)
    if ch == "[":
        return _parse_array(src, pos, lineno)
    if ch == "{":
        raise TomlParseError(f"line {lineno}: inline tables are not permitted")

    end = pos
    while end < len(src) and src[end] not in ",] \t\r\n":
        end += 1
    token = src[pos:end]
    if token == "true":
        return True, end
    if token == "false":
        return False, end
    if INT_RE.fullmatch(token):
        clean = token.replace("_", "")
        if clean.startswith(("0x", "+0x", "-0x")):
            return int(clean, 16), end
        if clean.startswith(("0o", "+0o", "-0o")):
            return int(clean, 8), end
        if clean.startswith(("0b", "+0b", "-0b")):
            return int(clean, 2), end
        return int(clean, 10), end
    if FLOAT_RE.fullmatch(token) and ("." in token or "e" in token or "E" in token):
        return float(token.replace("_", "")), end
    raise TomlParseError(f"line {lineno}: invalid TOML value {token!r}")


def _parse_array(src: str, pos: int, lineno: int) -> Tuple[List[Any], int]:
    """Parse a TOML array [...] starting at pos."""
    if pos >= len(src) or src[pos] != "[":
        raise TomlParseError(f"line {lineno}: expected '['")
    pos += 1
    items: List[Any] = []
    while True:
        while pos < len(src) and src[pos] in " \t\r\n":
            pos += 1
        if pos >= len(src):
            raise TomlParseError(f"line {lineno}: unterminated array")
        if src[pos] == "]":
            return items, pos + 1
        val, pos = _parse_value_at(src, pos, lineno)
        items.append(val)
        while pos < len(src) and src[pos] in " \t\r\n":
            pos += 1
        if pos >= len(src):
            raise TomlParseError(f"line {lineno}: unterminated array")
        if src[pos] == ",":
            pos += 1
            continue
        if src[pos] == "]":
            return items, pos + 1
        raise TomlParseError(f"line {lineno}: expected ',' or ']' in array")


def _bracket_balance(text: str) -> int:
    """Count unquoted square-bracket nesting delta for multiline arrays."""
    in_dq = False
    in_sq = False
    esc = False
    depth = 0
    for ch in text:
        if esc:
            esc = False
            continue
        if in_dq and ch == "\\":
            esc = True
            continue
        if ch == '"' and not in_sq:
            in_dq = not in_dq
        elif ch == "'" and not in_dq:
            in_sq = not in_sq
        elif not in_dq and not in_sq:
            if ch == "[":
                depth += 1
            elif ch == "]":
                depth -= 1
    return depth


def parse_toml_strict(text: str) -> Dict[str, Dict[str, Any]]:
    """Parse strict key=value + [section] TOML without tomllib (Python 3.9+)."""
    if "\x00" in text:
        raise TomlParseError("NUL byte in TOML input")
    sections: Dict[str, Dict[str, Any]] = {"": {}}
    seen_sections: Set[str] = set()
    seen_section_tuples: Set[Tuple[str, ...]] = set()
    seen_section_lower: Set[Tuple[str, ...]] = set()
    implicit_tables: Set[Tuple[str, ...]] = set()
    leaf_keys: Set[Tuple[str, ...]] = set()
    current_section = ""
    current_segs: Tuple[str, ...] = ()

    lines = text.splitlines()
    idx = 0
    while idx < len(lines):
        lineno = idx + 1
        stripped = _strip_toml_comment(lines[idx], lineno).strip()
        idx += 1
        if not stripped:
            continue
        if stripped.startswith("["):
            sec_segs = tuple(_parse_section_header_segments(stripped, lineno))
            sec_name = ".".join(sec_segs)
            sec_lower = tuple(seg.lower() for seg in sec_segs)
            if (
                sec_name in seen_sections
                or sec_segs in seen_section_tuples
                or sec_lower in seen_section_lower
            ):
                raise TomlParseError(
                    f"line {lineno}: duplicate section [{sec_name}]"
                )
            if sec_segs in implicit_tables:
                raise TomlParseError(
                    f"line {lineno}: duplicate section [{sec_name}] (redefines dotted-key table)"
                )
            if sec_segs in leaf_keys:
                raise TomlParseError(
                    f"line {lineno}: section [{sec_name}] collides with existing key"
                )
            seen_sections.add(sec_name)
            seen_section_tuples.add(sec_segs)
            seen_section_lower.add(sec_lower)
            sections.setdefault(sec_name, {})
            current_section = sec_name
            current_segs = sec_segs
            continue

        lhs, rhs = _split_top_level_eq(stripped, lineno)
        key_segs = tuple(_parse_lhs_key_segments(lhs, lineno))
        key = ".".join(key_segs)
        for prefix_len in range(1, len(key_segs)):
            prefix = current_segs + key_segs[:prefix_len]
            if prefix in seen_section_tuples or prefix in leaf_keys:
                raise TomlParseError(
                    f"line {lineno}: dotted key {key!r} collides with existing section or key"
                )
            implicit_tables.add(prefix)
        leaf = current_segs + key_segs
        if (
            leaf in seen_section_tuples
            or leaf in implicit_tables
            or leaf in leaf_keys
            or key in sections[current_section]
        ):
            raise TomlParseError(
                f"line {lineno}: duplicate key {key!r} in section [{current_section}]"
            )
        leaf_keys.add(leaf)

        rhs_buf = rhs.strip()
        if not rhs_buf:
            raise TomlParseError(f"line {lineno}: empty value for key {key!r}")

        if rhs_buf.startswith("["):
            balance = _bracket_balance(rhs_buf)
            while balance > 0:
                if idx >= len(lines):
                    raise TomlParseError(
                        f"line {lineno}: unterminated array for key {key!r}"
                    )
                next_line = _strip_toml_comment(lines[idx], idx + 1).strip()
                idx += 1
                if next_line:
                    rhs_buf = f"{rhs_buf} {next_line}"
                    balance = _bracket_balance(rhs_buf)
            if balance < 0:
                raise TomlParseError(
                    f"line {lineno}: unbalanced ']' in array for key {key!r}"
                )

        val, end_pos = _parse_value_at(rhs_buf, 0, lineno)
        if rhs_buf[end_pos:].strip():
            raise TomlParseError(
                f"line {lineno}: trailing tokens after value for key {key!r}"
            )
        sections[current_section][key] = val

    return sections


def _collect_key_occurrences(
    parsed: Dict[str, Dict[str, Any]], target_key: str
) -> List[Tuple[str, Any]]:
    """Find every (section, value) pair matching target_key across all sections."""
    hits: List[Tuple[str, Any]] = []
    for sec_name, kv in parsed.items():
        if target_key in kv:
            hits.append((sec_name, kv[target_key]))
    return hits


def _is_file_map_section(section_name: str) -> bool:
    """Return True if section_name is a direct file->digest mapping section."""
    if not section_name:
        return False
    low = section_name.lower()
    if low in FILE_MAP_SECTIONS:
        return True
    parts = low.split(".")
    return len(parts) == 2 and parts[1] in FILE_MAP_SECTIONS


def _extract_file_entries(
    parsed: Dict[str, Dict[str, Any]],
) -> Tuple[List[Tuple[str, str, str, Any]], List[SealViolation]]:
    """Extract (section, key, relpath, expected_uri) entries and count checks."""
    entries: List[Tuple[str, str, str, Any]] = []
    violations: List[SealViolation] = []
    seen_targets: Set[Tuple[str, str]] = set()

    for sec_name, kv in parsed.items():
        if _is_file_map_section(sec_name):
            sec_count = 0
            declared_count: Optional[int] = None
            declared_count_key = ""
            for key, val in kv.items():
                if key in FILE_MAP_META_KEYS:
                    if key in ("count", "file_count", "total", "total_files"):
                        if isinstance(val, int) and not isinstance(val, bool):
                            declared_count = val
                            declared_count_key = key
                        else:
                            violations.append(
                                SealViolation(
                                    code=REFUSAL_MANIFEST_DRIFT,
                                    rule="invalid_file_count_type",
                                    section=sec_name,
                                    key=key,
                                    detail=f"{key} must be an integer, got {val!r}",
                                )
                            )
                    continue
                sec_count += 1
                if (sec_name, key) not in seen_targets:
                    entries.append((sec_name, key, key, val))
                    seen_targets.add((sec_name, key))

            if declared_count is not None and declared_count != sec_count:
                violations.append(
                    SealViolation(
                        code=REFUSAL_MANIFEST_DRIFT,
                        rule="file_count_mismatch",
                        section=sec_name,
                        key=declared_count_key,
                        detail=(
                            f"declared {declared_count_key}={declared_count} "
                            f"!= actual entries={sec_count}"
                        ),
                    )
                )
            continue

        # Support [files.<name>] / [artifacts.<name>] with path + sha512 fields.
        path_key = next((k for k in PATH_FIELD_NAMES if k in kv), None)
        digest_key = next((k for k in DIGEST_FIELD_NAMES if k in kv), None)
        if path_key is not None and digest_key is not None:
            relpath = kv[path_key]
            expected_uri = kv[digest_key]
            if not isinstance(relpath, str) or not relpath:
                violations.append(
                    SealViolation(
                        code=REFUSAL_MANIFEST_DRIFT,
                        rule="invalid_file_path",
                        section=sec_name,
                        key=path_key,
                        detail=f"{path_key} must be a non-empty string, got {relpath!r}",
                    )
                )
            else:
                entries.append((sec_name, digest_key, relpath, expected_uri))
            continue

        # Support paired <prefix>_path / <prefix>_file + <prefix>_sha512 / <prefix>_ni_sha512.
        for key, val in kv.items():
            prefix: Optional[str] = None
            if key.endswith("_path"):
                prefix = key[: -len("_path")]
            elif key.endswith("_file"):
                prefix = key[: -len("_file")]
            if not prefix:
                continue
            for suffix in ("_sha512", "_ni_sha512", "_digest", "_digest_ni"):
                d_key = f"{prefix}{suffix}"
                if d_key in kv:
                    if not isinstance(val, str) or not val:
                        violations.append(
                            SealViolation(
                                code=REFUSAL_MANIFEST_DRIFT,
                                rule="invalid_file_path",
                                section=sec_name,
                                key=key,
                                detail=f"{key} must be a non-empty string, got {val!r}",
                            )
                        )
                    else:
                        entries.append((sec_name, d_key, val, kv[d_key]))
                    break

    return entries, violations


def _check_no_symlink_components(
    base_resolved: Path, parts: Sequence[str]
) -> Optional[str]:
    """Ensure no component along `parts` beneath `base_resolved` is a symlink."""
    cur = base_resolved
    for part in parts:
        cur = cur / part
        if cur.is_symlink():
            return f"symlink component {part!r} disallowed in sealed path"
    return None


def _read_regular_file_nofollow(path: Path) -> bytes:
    """Read a regular file without following a final symlink."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(path), flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError(errno.EINVAL, f"not a regular file: {path}")
        with os.fdopen(fd, "rb", closefd=True) as handle:
            fd = -1
            return handle.read()
    finally:
        if fd >= 0:
            os.close(fd)


def _resolve_safe_path(root: Path, relpath: str) -> Tuple[Optional[Path], Optional[str]]:
    """Resolve relpath strictly within root without symlink or traversal escapes."""
    if not isinstance(relpath, str) or not relpath or "\x00" in relpath:
        return None, f"invalid empty or NUL file path: {relpath!r}"
    if relpath.startswith("/") or "\\" in relpath or Path(relpath).is_absolute():
        return None, f"absolute or backslash path disallowed in seal: {relpath!r}"
    raw_parts = relpath.split("/")
    if any(part in ("", ".", "..") for part in raw_parts):
        return None, f"unsafe path segment disallowed in seal: {relpath!r}"
    root_resolved = root.resolve()
    sym_err = _check_no_symlink_components(root_resolved, raw_parts)
    if sym_err is not None:
        return None, f"{sym_err}: {relpath!r}"
    candidate_lex = root_resolved.joinpath(*raw_parts)
    candidate = candidate_lex.resolve()
    try:
        common = os.path.commonpath([str(root_resolved), str(candidate)])
    except ValueError:
        return None, f"path escapes repository root: {relpath!r}"
    if common != str(root_resolved) or candidate == root_resolved:
        return None, f"path escapes repository root: {relpath!r}"
    if candidate_lex.exists():
        st = candidate_lex.lstat()
        if stat.S_ISLNK(st.st_mode):
            return None, f"symlink disallowed in sealed path: {relpath!r}"
        if not stat.S_ISREG(st.st_mode):
            return None, f"sealed path is not a regular file: {relpath!r}"
    return candidate, None


def verify_seal(root: Path, seal_path: Path) -> Dict[str, Any]:
    """Verify receipts/affidavit_v26_12_19_seal.toml fail-closed."""
    t0 = time.perf_counter()
    violations: List[SealViolation] = []
    file_results: List[VerifiedFileResult] = []

    root_resolved = root.resolve()

    if seal_path.is_symlink():
        violations.append(
            SealViolation(
                code=REFUSAL_MANIFEST_DRIFT,
                rule="symlink_seal_file",
                section="",
                key="",
                detail=f"symlink disallowed for seal file: {seal_path}",
            )
        )
        return _build_report(
            seal_path=seal_path,
            parsed=None,
            violations=violations,
            file_results=file_results,
            t0=t0,
        )

    rel_seal_parts: Optional[Tuple[str, ...]] = None
    for base in (root, root_resolved):
        try:
            rel_seal_parts = seal_path.relative_to(base).parts
            break
        except ValueError:
            continue
    if rel_seal_parts is not None:
        sym_err = _check_no_symlink_components(root_resolved, rel_seal_parts)
        if sym_err is not None:
            violations.append(
                SealViolation(
                    code=REFUSAL_MANIFEST_DRIFT,
                    rule="symlink_seal_file",
                    section="",
                    key="",
                    detail=f"{sym_err}: {seal_path}",
                )
            )
            return _build_report(
                seal_path=seal_path,
                parsed=None,
                violations=violations,
                file_results=file_results,
                t0=t0,
            )

    seal_resolved = seal_path.resolve()
    if rel_seal_parts is not None:
        try:
            common = os.path.commonpath([str(root_resolved), str(seal_resolved)])
        except ValueError:
            common = ""
        if common != str(root_resolved) or seal_resolved == root_resolved:
            violations.append(
                SealViolation(
                    code=REFUSAL_MANIFEST_DRIFT,
                    rule="unsafe_seal_path",
                    section="",
                    key="",
                    detail=f"seal file escapes repository root: {seal_path}",
                )
            )
            return _build_report(
                seal_path=seal_path,
                parsed=None,
                violations=violations,
                file_results=file_results,
                t0=t0,
            )

    if not seal_resolved.is_file():
        violations.append(
            SealViolation(
                code=REFUSAL_MANIFEST_DRIFT,
                rule="missing_seal_file",
                section="",
                key="",
                detail=f"seal file missing: {seal_path}",
            )
        )
        return _build_report(
            seal_path=seal_path,
            parsed=None,
            violations=violations,
            file_results=file_results,
            t0=t0,
        )

    try:
        raw_bytes = _read_regular_file_nofollow(seal_resolved)
        raw_text = raw_bytes.decode("utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        violations.append(
            SealViolation(
                code=REFUSAL_MANIFEST_DRIFT,
                rule="unreadable_seal_file",
                section="",
                key="",
                detail=f"failed to read UTF-8 seal file: {exc}",
            )
        )
        return _build_report(
            seal_path=seal_path,
            parsed=None,
            violations=violations,
            file_results=file_results,
            t0=t0,
        )

    try:
        parsed = parse_toml_strict(raw_text)
    except TomlParseError as exc:
        violations.append(
            SealViolation(
                code=REFUSAL_MANIFEST_DRIFT,
                rule="toml_parse_error",
                section="",
                key="",
                detail=str(exc),
            )
        )
        return _build_report(
            seal_path=seal_path,
            parsed=None,
            violations=violations,
            file_results=file_results,
            t0=t0,
        )

    # 1. Policy & standing invariants.
    ga_hits = _collect_key_occurrences(parsed, "ga_eligible")
    if not ga_hits:
        violations.append(
            SealViolation(
                code=REFUSAL_MANIFEST_DRIFT,
                rule="missing_ga_eligible",
                section="",
                key="ga_eligible",
                detail="ga_eligible = false is required in seal",
            )
        )
    else:
        for sec, val in ga_hits:
            if val is not False:
                violations.append(
                    SealViolation(
                        code=REFUSAL_CUSTODY_GA,
                        rule="ga_eligible_must_be_false",
                        section=sec,
                        key="ga_eligible",
                        detail=f"0xEB0F / 0xE548: ga_eligible must be false, got {val!r}",
                    )
                )

    standing_hits = _collect_key_occurrences(parsed, "standing")
    if not standing_hits:
        violations.append(
            SealViolation(
                code=REFUSAL_MANIFEST_DRIFT,
                rule="missing_standing",
                section="",
                key="standing",
                detail='standing = "PARTIAL_ALIVE" is required in seal',
            )
        )
    else:
        for sec, val in standing_hits:
            if not isinstance(val, str) or val != "PARTIAL_ALIVE":
                violations.append(
                    SealViolation(
                        code=REFUSAL_PAPER_RELEASE,
                        rule="standing_must_be_partial_alive",
                        section=sec,
                        key="standing",
                        detail=f"standing must be 'PARTIAL_ALIVE', got {val!r}",
                    )
                )

    foss_hits = _collect_key_occurrences(parsed, "foss_steward_exemption_claimed")
    if not foss_hits:
        violations.append(
            SealViolation(
                code=REFUSAL_MANIFEST_DRIFT,
                rule="missing_foss_steward_exemption_claimed",
                section="",
                key="foss_steward_exemption_claimed",
                detail="foss_steward_exemption_claimed = false is required in seal",
            )
        )
    else:
        for sec, val in foss_hits:
            if val is not False:
                violations.append(
                    SealViolation(
                        code=REFUSAL_PAPER_RELEASE,
                        rule="foss_steward_exemption_must_be_false",
                        section=sec,
                        key="foss_steward_exemption_claimed",
                        detail=f"foss_steward_exemption_claimed must be false, got {val!r}",
                    )
                )

    for sec, val in _collect_key_occurrences(parsed, "release_face_mode"):
        if not isinstance(val, str) or val != "PAPER_FIRST_PRIVATE_IMPL":
            violations.append(
                SealViolation(
                    code=REFUSAL_PAPER_RELEASE,
                    rule="release_face_mode_mismatch",
                    section=sec,
                    key="release_face_mode",
                    detail=(
                        "release_face_mode must be 'PAPER_FIRST_PRIVATE_IMPL', "
                        f"got {val!r}"
                    ),
                )
            )

    # 2. Validate every ni:///sha-512; or *_sha512 field anywhere in the TOML.
    for sec_name, kv in parsed.items():
        for key, val in kv.items():
            if not isinstance(val, str):
                continue
            looks_like_ni = (
                val.startswith("ni:")
                or key.endswith("_ni")
                or key.endswith("_ni_sha512")
            )
            is_sha512_key = key.endswith("_sha512")
            if is_sha512_key and key == "head_merkle_sha512" and HEX128_RE.fullmatch(val):
                continue
            if looks_like_ni or is_sha512_key:
                err = validate_ni_sha512_uri(val)
                if err is not None:
                    violations.append(
                        SealViolation(
                            code=REFUSAL_MANIFEST_DRIFT,
                            rule="invalid_ni_sha512_uri",
                            section=sec_name,
                            key=key,
                            detail=f"{REFUSAL_BAD_NI_URI}: {err}",
                        )
                    )

    # 3. If [projection_seal] + manifest_body_sha512 is present, verify body digest.
    if (
        "projection_seal" in parsed
        and "manifest_body_sha512" in parsed["projection_seal"]
    ):
        body_ni = parsed["projection_seal"]["manifest_body_sha512"]
        split_marker = "\n[projection_seal]\n"
        if split_marker not in raw_text:
            violations.append(
                SealViolation(
                    code=REFUSAL_MANIFEST_DRIFT,
                    rule="projection_seal_body_drift",
                    section="projection_seal",
                    key="manifest_body_sha512",
                    detail="missing '\\n[projection_seal]\\n' boundary",
                )
            )
        elif isinstance(body_ni, str) and validate_ni_sha512_uri(body_ni) is None:
            body_part = raw_text.split(split_marker, 1)[0]
            actual_body_ni = compute_ni_sha512(body_part.encode("utf-8"))
            if actual_body_ni != body_ni:
                violations.append(
                    SealViolation(
                        code=REFUSAL_MANIFEST_DRIFT,
                        rule="projection_seal_body_drift",
                        section="projection_seal",
                        key="manifest_body_sha512",
                        detail=(
                            f"manifest_body_sha512 mismatch: "
                            f"expected {body_ni}, got {actual_body_ni}"
                        ),
                    )
                )

    # 4. Extract and recompute SHA-512 ni:///sha-512; digest for every listed file.
    file_entries, extract_violations = _extract_file_entries(parsed)
    violations.extend(extract_violations)

    if not file_entries:
        violations.append(
            SealViolation(
                code=REFUSAL_MANIFEST_DRIFT,
                rule="no_sealed_files_listed",
                section="",
                key="",
                detail="seal must list at least one file with a 100-char ni:///sha-512; digest",
            )
        )

    for sec_name, key_name, relpath, expected_uri in file_entries:
        uri_err = (
            validate_ni_sha512_uri(expected_uri)
            if isinstance(expected_uri, str)
            else f"expected string ni:///sha-512; URI, got {type(expected_uri).__name__}"
        )
        if uri_err is not None:
            violations.append(
                SealViolation(
                    code=REFUSAL_MANIFEST_DRIFT,
                    rule="invalid_file_ni_sha512_uri",
                    section=sec_name,
                    key=key_name,
                    detail=f"{REFUSAL_BAD_NI_URI} on {relpath!r}: {uri_err}",
                )
            )
            file_results.append(
                VerifiedFileResult(
                    path=relpath,
                    expected_ni=str(expected_uri),
                    actual_ni=None,
                    size_bytes=None,
                    status="INVALID_URI",
                )
            )
            continue

        resolved_target, path_err = _resolve_safe_path(root_resolved, relpath)
        if path_err is not None or resolved_target is None:
            violations.append(
                SealViolation(
                    code=REFUSAL_MANIFEST_DRIFT,
                    rule="unsafe_file_path",
                    section=sec_name,
                    key=key_name,
                    detail=path_err or f"invalid path {relpath!r}",
                )
            )
            file_results.append(
                VerifiedFileResult(
                    path=relpath,
                    expected_ni=expected_uri,
                    actual_ni=None,
                    size_bytes=None,
                    status="UNSAFE_PATH",
                )
            )
            continue

        if not resolved_target.is_file():
            violations.append(
                SealViolation(
                    code=REFUSAL_MANIFEST_DRIFT,
                    rule="missing_sealed_file",
                    section=sec_name,
                    key=key_name,
                    detail=f"sealed file missing on disk: {relpath}",
                )
            )
            file_results.append(
                VerifiedFileResult(
                    path=relpath,
                    expected_ni=expected_uri,
                    actual_ni=None,
                    size_bytes=None,
                    status="MISSING",
                )
            )
            continue

        try:
            data = _read_regular_file_nofollow(resolved_target)
        except OSError as exc:
            violations.append(
                SealViolation(
                    code=REFUSAL_MANIFEST_DRIFT,
                    rule="unsafe_file_path",
                    section=sec_name,
                    key=key_name,
                    detail=f"failed to read regular file without symlink follow ({relpath}): {exc}",
                )
            )
            file_results.append(
                VerifiedFileResult(
                    path=relpath,
                    expected_ni=expected_uri,
                    actual_ni=None,
                    size_bytes=None,
                    status="UNSAFE_PATH",
                )
            )
            continue

        actual_uri = compute_ni_sha512(data)
        if actual_uri != expected_uri:
            violations.append(
                SealViolation(
                    code=REFUSAL_MANIFEST_DRIFT,
                    rule="file_digest_drift",
                    section=sec_name,
                    key=key_name,
                    detail=(
                        f"byte drift in {relpath}: "
                        f"expected {expected_uri}, got {actual_uri}"
                    ),
                )
            )
            file_results.append(
                VerifiedFileResult(
                    path=relpath,
                    expected_ni=expected_uri,
                    actual_ni=actual_uri,
                    size_bytes=len(data),
                    status="DRIFT",
                )
            )
            continue

        file_results.append(
            VerifiedFileResult(
                path=relpath,
                expected_ni=expected_uri,
                actual_ni=actual_uri,
                size_bytes=len(data),
                status="OK",
            )
        )

    if "file_bytes" in parsed:
        actual_sizes = {
            fr.path: fr.size_bytes
            for fr in file_results
            if fr.status == "OK" and fr.size_bytes is not None
        }
        for relpath, expected_bytes in parsed["file_bytes"].items():
            if not isinstance(expected_bytes, int) or isinstance(expected_bytes, bool):
                violations.append(
                    SealViolation(
                        code=REFUSAL_MANIFEST_DRIFT,
                        rule="invalid_file_bytes_type",
                        section="file_bytes",
                        key=relpath,
                        detail=f"file_bytes[{relpath!r}] must be an integer, got {expected_bytes!r}",
                    )
                )
                continue
            if relpath in actual_sizes and actual_sizes[relpath] != expected_bytes:
                violations.append(
                    SealViolation(
                        code=REFUSAL_MANIFEST_DRIFT,
                        rule="file_bytes_drift",
                        section="file_bytes",
                        key=relpath,
                        detail=(
                            f"byte length drift in {relpath}: "
                            f"expected {expected_bytes}, got {actual_sizes[relpath]}"
                        ),
                    )
                )

    return _build_report(
        seal_path=seal_path,
        parsed=parsed,
        violations=violations,
        file_results=file_results,
        t0=t0,
    )


def _build_report(
    seal_path: Path,
    parsed: Optional[Dict[str, Dict[str, Any]]],
    violations: List[SealViolation],
    file_results: List[VerifiedFileResult],
    t0: float,
) -> Dict[str, Any]:
    counts: Dict[str, int] = {}
    for v in violations:
        counts[v.code] = counts.get(v.code, 0) + 1

    ga_vals = [v for _, v in _collect_key_occurrences(parsed, "ga_eligible")] if parsed else []
    standing_vals = [v for _, v in _collect_key_occurrences(parsed, "standing")] if parsed else []
    foss_vals = (
        [v for _, v in _collect_key_occurrences(parsed, "foss_steward_exemption_claimed")]
        if parsed
        else []
    )

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    return {
        "schema": SCHEMA_VERSION,
        "mode": "verify",
        "seal_path": str(seal_path),
        "standing": "PASS" if not violations else "FAIL",
        "seal_standing": standing_vals[0] if len(standing_vals) == 1 else None,
        "ga_eligible": ga_vals[0] if len(ga_vals) == 1 else None,
        "foss_steward_exemption_claimed": foss_vals[0] if len(foss_vals) == 1 else None,
        "files_checked": len(file_results),
        "files_ok": sum(1 for f in file_results if f.status == "OK"),
        "violations_total": len(violations),
        "counts_by_code": counts,
        "violations": [asdict(v) for v in violations],
        "files": [asdict(f) for f in file_results],
        "elapsed_ms": elapsed_ms,
    }


def _write_clean_fixture(root: Path) -> Tuple[Path, Dict[str, str]]:
    """Create a deterministic, clean seal fixture tree inside a temp directory."""
    (root / "docs").mkdir(parents=True, exist_ok=True)
    (root / "crates" / "affidavit-wire" / "src").mkdir(parents=True, exist_ok=True)
    (root / "receipts").mkdir(parents=True, exist_ok=True)

    f1 = root / "docs" / "UNIFICATION_V26_12_19.md"
    f2 = root / "crates" / "affidavit-wire" / "src" / "lib.rs"
    f1.write_bytes(b"# Affidavit v26.12.19\nstanding = PARTIAL_ALIVE\n")
    f2.write_bytes(b"pub const BLACKBOARD_ALIGNMENT_BYTES: usize = 64;\n")

    digests = {
        "docs/UNIFICATION_V26_12_19.md": compute_ni_sha512(f1.read_bytes()),
        "crates/affidavit-wire/src/lib.rs": compute_ni_sha512(f2.read_bytes()),
    }

    seal_path = root / DEFAULT_SEAL_REL
    seal_text = (
        "# Synthetic v26.12.19 seal fixture for self-test\n"
        "[seal]\n"
        'version = "26.12.19"\n'
        'standing = "PARTIAL_ALIVE"\n'
        "ga_eligible = false\n"
        'release_face_mode = "PAPER_FIRST_PRIVATE_IMPL"\n'
        "foss_steward_exemption_claimed = false\n"
        "\n"
        "[files]\n"
        f'"docs/UNIFICATION_V26_12_19.md" = "{digests["docs/UNIFICATION_V26_12_19.md"]}"\n'
        f'"crates/affidavit-wire/src/lib.rs" = "{digests["crates/affidavit-wire/src/lib.rs"]}"\n'
    )
    seal_path.write_text(seal_text, encoding="utf-8")
    return seal_path, digests


def run_self_test() -> Dict[str, Any]:
    """Run adversarial anti-vacuity self-tests proving mutations fail closed."""
    t0 = time.perf_counter()
    checks: List[Dict[str, Any]] = []

    with tempfile.TemporaryDirectory(prefix="affidavit_v26_12_19_seal_") as tmp:
        tmp_path = Path(tmp)

        # 1. Clean baseline must pass.
        clean_root = tmp_path / "clean"
        clean_seal, digests = _write_clean_fixture(clean_root)
        clean_res = verify_seal(clean_root, clean_seal)
        checks.append(
            {
                "case": "clean_seal_passes",
                "expected": "PASS",
                "passed": clean_res["standing"] == "PASS"
                and clean_res["files_ok"] == 2
                and clean_res["violations_total"] == 0,
                "codes_hit": sorted(clean_res["counts_by_code"].keys()),
            }
        )

        # 2. Byte drift in sealed file on disk must fail closed with 0xE811.
        drift_root = tmp_path / "file_byte_drift"
        drift_seal, _ = _write_clean_fixture(drift_root)
        target = drift_root / "docs" / "UNIFICATION_V26_12_19.md"
        target.write_bytes(target.read_bytes() + b" ")
        drift_res = verify_seal(drift_root, drift_seal)
        drift_codes = sorted(drift_res["counts_by_code"].keys())
        checks.append(
            {
                "case": "file_byte_drift_fails_closed",
                "expected": "FAIL (0xE811)",
                "passed": drift_res["standing"] == "FAIL"
                and REFUSAL_MANIFEST_DRIFT in drift_codes,
                "codes_hit": drift_codes,
            }
        )

        # 3. Digest character mutation (still valid 100-char URI) must fail closed with 0xE811.
        dig_root = tmp_path / "digest_drift"
        dig_seal, dig_map = _write_clean_fixture(dig_root)
        orig_ni = dig_map["docs/UNIFICATION_V26_12_19.md"]
        flipped_ch = "B" if orig_ni[20] != "B" else "C"
        mutated_ni = orig_ni[:20] + flipped_ch + orig_ni[21:]
        dig_seal.write_text(
            dig_seal.read_text(encoding="utf-8").replace(orig_ni, mutated_ni),
            encoding="utf-8",
        )
        dig_res = verify_seal(dig_root, dig_seal)
        dig_codes = sorted(dig_res["counts_by_code"].keys())
        checks.append(
            {
                "case": "digest_drift_mutation_fails_closed",
                "expected": "FAIL (0xE811)",
                "passed": dig_res["standing"] == "FAIL"
                and REFUSAL_MANIFEST_DRIFT in dig_codes,
                "codes_hit": dig_codes,
            }
        )

        # 4. Missing listed file must fail closed with 0xE811.
        missing_file_root = tmp_path / "missing_file"
        missing_file_seal, _ = _write_clean_fixture(missing_file_root)
        (missing_file_root / "crates" / "affidavit-wire" / "src" / "lib.rs").unlink()
        mf_res = verify_seal(missing_file_root, missing_file_seal)
        mf_codes = sorted(mf_res["counts_by_code"].keys())
        checks.append(
            {
                "case": "missing_listed_file_fails_closed",
                "expected": "FAIL (0xE811)",
                "passed": mf_res["standing"] == "FAIL"
                and REFUSAL_MANIFEST_DRIFT in mf_codes,
                "codes_hit": mf_codes,
            }
        )

        # 5. Missing seal file itself must fail closed with 0xE811.
        no_seal_root = tmp_path / "missing_seal"
        no_seal_path, _ = _write_clean_fixture(no_seal_root)
        no_seal_path.unlink()
        ns_res = verify_seal(no_seal_root, no_seal_path)
        ns_codes = sorted(ns_res["counts_by_code"].keys())
        checks.append(
            {
                "case": "missing_seal_file_fails_closed",
                "expected": "FAIL (0xE811)",
                "passed": ns_res["standing"] == "FAIL"
                and REFUSAL_MANIFEST_DRIFT in ns_codes,
                "codes_hit": ns_codes,
            }
        )

        # 6. ga_eligible = true mutation must fail closed.
        ga_root = tmp_path / "ga_true"
        ga_seal, _ = _write_clean_fixture(ga_root)
        ga_seal.write_text(
            ga_seal.read_text(encoding="utf-8").replace(
                "ga_eligible = false", "ga_eligible = true"
            ),
            encoding="utf-8",
        )
        ga_res = verify_seal(ga_root, ga_seal)
        ga_codes = sorted(ga_res["counts_by_code"].keys())
        checks.append(
            {
                "case": "ga_eligible_true_mutation_fails_closed",
                "expected": "FAIL (0xE548)",
                "passed": ga_res["standing"] == "FAIL"
                and REFUSAL_CUSTODY_GA in ga_codes,
                "codes_hit": ga_codes,
            }
        )

        # 7. standing = "ALIVE" mutation must fail closed.
        st_root = tmp_path / "standing_alive"
        st_seal, _ = _write_clean_fixture(st_root)
        st_seal.write_text(
            st_seal.read_text(encoding="utf-8").replace(
                'standing = "PARTIAL_ALIVE"', 'standing = "ALIVE"'
            ),
            encoding="utf-8",
        )
        st_res = verify_seal(st_root, st_seal)
        st_codes = sorted(st_res["counts_by_code"].keys())
        checks.append(
            {
                "case": "standing_alive_mutation_fails_closed",
                "expected": "FAIL (0xEB0F)",
                "passed": st_res["standing"] == "FAIL"
                and REFUSAL_PAPER_RELEASE in st_codes,
                "codes_hit": st_codes,
            }
        )

        # 8. foss_steward_exemption_claimed = true mutation must fail closed.
        foss_root = tmp_path / "foss_true"
        foss_seal, _ = _write_clean_fixture(foss_root)
        foss_seal.write_text(
            foss_seal.read_text(encoding="utf-8").replace(
                "foss_steward_exemption_claimed = false",
                "foss_steward_exemption_claimed = true",
            ),
            encoding="utf-8",
        )
        foss_res = verify_seal(foss_root, foss_seal)
        foss_codes = sorted(foss_res["counts_by_code"].keys())
        checks.append(
            {
                "case": "foss_steward_true_mutation_fails_closed",
                "expected": "FAIL (0xEB0F)",
                "passed": foss_res["standing"] == "FAIL"
                and REFUSAL_PAPER_RELEASE in foss_codes,
                "codes_hit": foss_codes,
            }
        )

        # 9. Bad ni:///sha-512; mutations (short, padded, wrong prefix, bad tail bits).
        bad_ni_variants = [
            ("bad_ni_short_fails_closed", "ni:///sha-512;short"),
            (
                "bad_ni_padded_fails_closed",
                digests["docs/UNIFICATION_V26_12_19.md"][:-1] + "=",
            ),
            (
                "bad_ni_wrong_alg_fails_closed",
                digests["docs/UNIFICATION_V26_12_19.md"].replace("sha-512", "sha-256"),
            ),
            (
                "bad_ni_trailing_bits_fails_closed",
                digests["docs/UNIFICATION_V26_12_19.md"][:-1] + "B",
            ),
        ]
        for case_name, bad_uri in bad_ni_variants:
            bad_root = tmp_path / case_name
            bad_seal, bad_map = _write_clean_fixture(bad_root)
            bad_seal.write_text(
                bad_seal.read_text(encoding="utf-8").replace(
                    bad_map["docs/UNIFICATION_V26_12_19.md"], bad_uri
                ),
                encoding="utf-8",
            )
            bad_res = verify_seal(bad_root, bad_seal)
            bad_codes = sorted(bad_res["counts_by_code"].keys())
            checks.append(
                {
                    "case": case_name,
                    "expected": "FAIL (0xE811)",
                    "passed": bad_res["standing"] == "FAIL"
                    and REFUSAL_MANIFEST_DRIFT in bad_codes,
                    "codes_hit": bad_codes,
                }
            )

        # 10. Malformed TOML (duplicate key) must fail closed with 0xE811.
        dup_root = tmp_path / "dup_toml"
        dup_seal, _ = _write_clean_fixture(dup_root)
        dup_seal.write_text(
            dup_seal.read_text(encoding="utf-8") + "ga_eligible = false\n",
            encoding="utf-8",
        )
        dup_res = verify_seal(dup_root, dup_seal)
        dup_codes = sorted(dup_res["counts_by_code"].keys())
        checks.append(
            {
                "case": "duplicate_toml_key_fails_closed",
                "expected": "FAIL (0xE811)",
                "passed": dup_res["standing"] == "FAIL"
                and REFUSAL_MANIFEST_DRIFT in dup_codes,
                "codes_hit": dup_codes,
            }
        )

        # 11. Path traversal in [files] must fail closed with 0xE811.
        esc_root = tmp_path / "path_escape"
        esc_seal, esc_map = _write_clean_fixture(esc_root)
        esc_seal.write_text(
            esc_seal.read_text(encoding="utf-8").replace(
                '"docs/UNIFICATION_V26_12_19.md"',
                '"../outside.txt"',
            ),
            encoding="utf-8",
        )
        esc_res = verify_seal(esc_root, esc_seal)
        esc_codes = sorted(esc_res["counts_by_code"].keys())
        checks.append(
            {
                "case": "path_traversal_fails_closed",
                "expected": "FAIL (0xE811)",
                "passed": esc_res["standing"] == "FAIL"
                and REFUSAL_MANIFEST_DRIFT in esc_codes,
                "codes_hit": esc_codes,
            }
        )

        # 12. Duplicate TOML section header must fail closed with 0xE811.
        dup_sec_root = tmp_path / "dup_section"
        dup_sec_seal, _ = _write_clean_fixture(dup_sec_root)
        dup_sec_seal.write_text(
            dup_sec_seal.read_text(encoding="utf-8") + '\n[seal]\nextra = "x"\n',
            encoding="utf-8",
        )
        dup_sec_res = verify_seal(dup_sec_root, dup_sec_seal)
        dup_sec_codes = sorted(dup_sec_res["counts_by_code"].keys())
        checks.append(
            {
                "case": "duplicate_toml_section_fails_closed",
                "expected": "FAIL (0xE811)",
                "passed": dup_sec_res["standing"] == "FAIL"
                and REFUSAL_MANIFEST_DRIFT in dup_sec_codes,
                "codes_hit": dup_sec_codes,
            }
        )

        # 13. Case-colliding TOML section header ([SEAL] after [seal]) must fail closed with 0xE811.
        case_sec_root = tmp_path / "case_section"
        case_sec_seal, _ = _write_clean_fixture(case_sec_root)
        case_sec_seal.write_text(
            case_sec_seal.read_text(encoding="utf-8") + '\n[SEAL]\nextra = "x"\n',
            encoding="utf-8",
        )
        case_sec_res = verify_seal(case_sec_root, case_sec_seal)
        case_sec_codes = sorted(case_sec_res["counts_by_code"].keys())
        checks.append(
            {
                "case": "case_colliding_toml_section_fails_closed",
                "expected": "FAIL (0xE811)",
                "passed": case_sec_res["standing"] == "FAIL"
                and REFUSAL_MANIFEST_DRIFT in case_sec_codes,
                "codes_hit": case_sec_codes,
            }
        )

        # 14. Dotted-key implicit table colliding with [section] must fail closed with 0xE811.
        dot_sec_root = tmp_path / "dotted_section_collision"
        dot_sec_seal, _ = _write_clean_fixture(dot_sec_root)
        dot_sec_seal.write_text(
            "seal.extra = 1\n" + dot_sec_seal.read_text(encoding="utf-8"),
            encoding="utf-8",
        )
        dot_sec_res = verify_seal(dot_sec_root, dot_sec_seal)
        dot_sec_codes = sorted(dot_sec_res["counts_by_code"].keys())
        checks.append(
            {
                "case": "dotted_key_section_collision_fails_closed",
                "expected": "FAIL (0xE811)",
                "passed": dot_sec_res["standing"] == "FAIL"
                and REFUSAL_MANIFEST_DRIFT in dot_sec_codes,
                "codes_hit": dot_sec_codes,
            }
        )

        # 15. [file_seals] byte drift must fail closed with 0xE811 (non-vacuity for gen_v26_12_19_receipts).
        fs_root = tmp_path / "file_seals_drift"
        fs_seal, _ = _write_clean_fixture(fs_root)
        fs_seal.write_text(
            fs_seal.read_text(encoding="utf-8").replace("[files]", "[file_seals]"),
            encoding="utf-8",
        )
        (fs_root / "docs" / "UNIFICATION_V26_12_19.md").write_bytes(b"tampered\n")
        fs_res = verify_seal(fs_root, fs_seal)
        fs_codes = sorted(fs_res["counts_by_code"].keys())
        checks.append(
            {
                "case": "file_seals_section_drift_fails_closed",
                "expected": "FAIL (0xE811)",
                "passed": fs_res["standing"] == "FAIL"
                and REFUSAL_MANIFEST_DRIFT in fs_codes,
                "codes_hit": fs_codes,
            }
        )

        # 16. Symlink file escape (target outside root) must fail closed with 0xE811.
        outside_file = tmp_path / "outside_secret.txt"
        outside_file.write_bytes(b"secret\n")
        outside_ni = compute_ni_sha512(outside_file.read_bytes())
        sym_esc_root = tmp_path / "symlink_file_escape"
        sym_esc_seal, _ = _write_clean_fixture(sym_esc_root)
        sym_target = sym_esc_root / "docs" / "UNIFICATION_V26_12_19.md"
        sym_target.unlink()
        sym_target.symlink_to(outside_file)
        sym_esc_seal.write_text(
            sym_esc_seal.read_text(encoding="utf-8").replace(
                digests["docs/UNIFICATION_V26_12_19.md"], outside_ni
            ),
            encoding="utf-8",
        )
        sym_esc_res = verify_seal(sym_esc_root, sym_esc_seal)
        sym_esc_codes = sorted(sym_esc_res["counts_by_code"].keys())
        checks.append(
            {
                "case": "symlink_file_escape_fails_closed",
                "expected": "FAIL (0xE811)",
                "passed": sym_esc_res["standing"] == "FAIL"
                and REFUSAL_MANIFEST_DRIFT in sym_esc_codes,
                "codes_hit": sym_esc_codes,
            }
        )

        # 17. In-tree symlink alias must fail closed with 0xE811.
        sym_in_root = tmp_path / "symlink_in_tree"
        sym_in_seal, _ = _write_clean_fixture(sym_in_root)
        sym_alias = sym_in_root / "docs" / "UNIFICATION_V26_12_19.md"
        sym_alias.unlink()
        sym_alias.symlink_to(sym_in_root / "crates" / "affidavit-wire" / "src" / "lib.rs")
        sym_in_seal.write_text(
            sym_in_seal.read_text(encoding="utf-8").replace(
                digests["docs/UNIFICATION_V26_12_19.md"],
                digests["crates/affidavit-wire/src/lib.rs"],
            ),
            encoding="utf-8",
        )
        sym_in_res = verify_seal(sym_in_root, sym_in_seal)
        sym_in_codes = sorted(sym_in_res["counts_by_code"].keys())
        checks.append(
            {
                "case": "symlink_in_tree_fails_closed",
                "expected": "FAIL (0xE811)",
                "passed": sym_in_res["standing"] == "FAIL"
                and REFUSAL_MANIFEST_DRIFT in sym_in_codes,
                "codes_hit": sym_in_codes,
            }
        )

        # 18. Symlink directory escape must fail closed with 0xE811.
        outside_dir = tmp_path / "outside_dir"
        outside_dir.mkdir()
        (outside_dir / "UNIFICATION_V26_12_19.md").write_bytes(b"escaped\n")
        outside_dir_ni = compute_ni_sha512(b"escaped\n")
        sym_dir_root = tmp_path / "symlink_dir_escape"
        sym_dir_seal, _ = _write_clean_fixture(sym_dir_root)
        for child in (sym_dir_root / "docs").iterdir():
            child.unlink()
        (sym_dir_root / "docs").rmdir()
        (sym_dir_root / "docs").symlink_to(outside_dir)
        sym_dir_seal.write_text(
            sym_dir_seal.read_text(encoding="utf-8").replace(
                digests["docs/UNIFICATION_V26_12_19.md"], outside_dir_ni
            ),
            encoding="utf-8",
        )
        sym_dir_res = verify_seal(sym_dir_root, sym_dir_seal)
        sym_dir_codes = sorted(sym_dir_res["counts_by_code"].keys())
        checks.append(
            {
                "case": "symlink_dir_escape_fails_closed",
                "expected": "FAIL (0xE811)",
                "passed": sym_dir_res["standing"] == "FAIL"
                and REFUSAL_MANIFEST_DRIFT in sym_dir_codes,
                "codes_hit": sym_dir_codes,
            }
        )

        # 19. Symlink seal file itself must fail closed with 0xE811.
        sym_seal_root = tmp_path / "symlink_seal_file"
        sym_seal_path, _ = _write_clean_fixture(sym_seal_root)
        forged_seal = tmp_path / "forged_seal.toml"
        forged_seal.write_text(sym_seal_path.read_text(encoding="utf-8"), encoding="utf-8")
        sym_seal_path.unlink()
        sym_seal_path.symlink_to(forged_seal)
        sym_seal_res = verify_seal(sym_seal_root, sym_seal_path)
        sym_seal_codes = sorted(sym_seal_res["counts_by_code"].keys())
        checks.append(
            {
                "case": "symlink_seal_file_fails_closed",
                "expected": "FAIL (0xE811)",
                "passed": sym_seal_res["standing"] == "FAIL"
                and REFUSAL_MANIFEST_DRIFT in sym_seal_codes,
                "codes_hit": sym_seal_codes,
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


def _print_human_verify(report: Dict[str, Any]) -> None:
    print(
        f"verify-v26-12-19-seal: {report['standing']} "
        f"(files={report['files_ok']}/{report['files_checked']}, "
        f"violations={report['violations_total']}, "
        f"counts={report['counts_by_code']}, elapsed_ms={report['elapsed_ms']})"
    )
    for v in report["violations"]:
        loc = f"[{v['section']}].{v['key']}" if v["section"] else v["key"] or "<seal>"
        print(f"  [{v['code']}] {v['rule']} {loc} - {v['detail']}")


def _print_human_selftest(report: Dict[str, Any]) -> None:
    print(
        f"verify-v26-12-19-seal --self-test: {report['standing']} "
        f"({report['cases_passed']}/{report['cases_total']} passed, "
        f"elapsed_ms={report['elapsed_ms']})"
    )
    for c in report["checks"]:
        mark = "OK" if c["passed"] else "FAIL"
        print(
            f"  [{mark}] {c['case']} -> expected {c['expected']} "
            f"(codes={c['codes_hit']})"
        )


def main(argv: Optional[Sequence[str]] = None) -> int:
    default_root = Path(__file__).resolve().parent.parent
    ap = argparse.ArgumentParser(
        description=(
            "Verify receipts/affidavit_v26_12_19_seal.toml without tomllib: "
            "standing/GA invariants + 100-char ni:///sha-512; digest checks (0xE811)."
        )
    )
    ap.add_argument(
        "--root",
        type=Path,
        default=default_root,
        help="Repository root directory",
    )
    ap.add_argument(
        "--seal",
        type=Path,
        default=None,
        help=f"Path to seal TOML (default: <root>/{DEFAULT_SEAL_REL})",
    )
    ap.add_argument(
        "--json",
        action="store_true",
        help="Emit machine-readable JSON report",
    )
    ap.add_argument(
        "--self-test",
        action="store_true",
        help="Run adversarial fail-closed self-test suite",
    )
    args = ap.parse_args(argv)

    if args.self_test:
        report = run_self_test()
        if args.json:
            print(json.dumps(report, indent=2))
        else:
            _print_human_selftest(report)
        return 0 if report["standing"] == "PASS" else 2

    root = args.root.resolve()
    seal_path = args.seal if args.seal is not None else root / DEFAULT_SEAL_REL
    report = verify_seal(root, seal_path)
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        _print_human_verify(report)
    return 0 if report["standing"] == "PASS" else 2


if __name__ == "__main__":
    raise SystemExit(main())
