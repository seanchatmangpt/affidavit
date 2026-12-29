#!/usr/bin/env python3
"""Zero-dependency fleet validator for the canonical 64-byte Arrow Blackboard header (`AOSL`).

Wire specification (`AOSL`, exact 64 bytes, 64-byte alignment, little-endian):
  - Bytes [0..4]:   magic = b"AOSL" ([0x41, 0x4F, 0x53, 0x4C])
  - Bytes [4..8]:   flags: u32 LE (MUST equal 1, FLAG_ARROW_SLAB = 1 << 0)
  - Bytes [8..16]:  offset_bytes: u64 LE (MUST be a multiple of 64)
  - Bytes [16..24]: payload_len: u64 LE (MUST be > 0, offset_bytes + payload_len <= u64::MAX)
  - Bytes [24..32]: alignment_bytes: u64 LE (MUST equal 64)
  - Bytes [32..64]: reserved: [u8; 32] (MUST be all 0x00)

Refusal code on ANY violation: 0xEB10 (60176).
Companion frame sizes (all exact multiples of 64 B):
  - AoQ1 v4 header: 192 B (3 x 64)
  - PccfV2:         768 B (12 x 64)
  - AOD2 footer:   4800 B (75 x 64)

Note: `wasm-strip` is for binary density ONLY (never secrecy).
Standing: `PARTIAL_ALIVE`, `ga_eligible = False`.
"""

from __future__ import annotations

import argparse
import dataclasses
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

SCHEMA_VERSION = "affidavit.verify-arrow-blackboard-fleet/1"
EXPECTED_VECTORS_SCHEMA = "affidavit.arrow_blackboard.aosl.v1"

# Canonical 64-byte AOSL header constants
AOSL_FORMAT = "<4sIQQQ32s"
AOSL_STRUCT = struct.Struct(AOSL_FORMAT)
AOSL_HEADER_BYTES = 64
AOSL_MAGIC = b"AOSL"
FLAG_ARROW_SLAB = 1 << 0  # 1
AOSL_ALIGNMENT_BYTES = 64
AOSL_RESERVED_LEN = 32
AOSL_RESERVED_ZERO = b"\x00" * AOSL_RESERVED_LEN

U32_MAX = (1 << 32) - 1
U64_MAX = (1 << 64) - 1

REFUSAL_CODE_INT = 0xEB10  # 60176
REFUSAL_CODE_HEX = "0xEB10"

# Companion cache-line-aligned frame sizes
AOQ1_V4_HEADER_BYTES = 192  # 3 x 64
PCCF_V2_BYTES = 768  # 12 x 64
AOD2_FOOTER_BYTES = 4800  # 75 x 64

GA_ELIGIBLE = False
HONEST_STANDING = "PARTIAL_ALIVE"
WASM_STRIP_ROLE = "density_only"

if AOSL_STRUCT.size != AOSL_HEADER_BYTES:  # pragma: no cover
    raise RuntimeError(f"AOSL struct size must be 64, got {AOSL_STRUCT.size}")

REQUIRED_FLEET_PROJECTS: Tuple[str, ...] = (
    "planlaw",
    "stardf",
    "cgap",
    "ash_pplan",
    "ash_a2a",
    "smalt",
    "loupe",
    "fmam",
    "ggen",
    "strata",
)

RUST_ADAPTER_PROJECTS: Tuple[str, ...] = ("planlaw", "stardf", "fmam", "ggen", "strata")
PYTHON_ADAPTER_PROJECTS: Tuple[str, ...] = ("cgap",)
TS_ADAPTER_PROJECTS: Tuple[str, ...] = ("loupe",)
ELIXIR_VECTORS_SCRIPT_RELPATH = Path("scripts") / "verify_elixir_blackboard_vectors.exs"

# Canonical adapter candidate paths per project (checked in order before fallback scan).
ADAPTER_CANDIDATE_PATHS: Mapping[str, Tuple[str, ...]] = {
    "planlaw": (
        "crates/planlaw-arrow/src/aosl.rs",
        "crates/planlaw-arrow/src/blackboard.rs",
        "crates/planlaw-arrow/src/l1bb.rs",
    ),
    "stardf": (
        "adapters/arrow_blackboard.rs",
        "crates/arrow/src/blackboard.rs",
        "crates/arrow/src/aosl.rs",
    ),
    "cgap": (
        "adapters/arrow_blackboard.py",
        "crates/cgap-arrow/src/blackboard.rs",
    ),
    "ash_pplan": (
        "lib/ash_pplan/arrow_blackboard.ex",
        "adapters/arrow_blackboard.ex",
    ),
    "ash_a2a": (
        "lib/ash_a2a/arrow_blackboard.ex",
        "adapters/arrow_blackboard.ex",
    ),
    "smalt": (
        "lib/smalt/arrow_blackboard.ex",
        "adapters/arrow_blackboard.ex",
    ),
    "loupe": (
        "adapters/arrow_blackboard.ts",
        "apps/loupe/adapters/arrow_blackboard.ts",
    ),
    "fmam": (
        "adapters/arrow_blackboard.rs",
        "crates/fmam-core/src/arrow_blackboard.rs",
        "crates/fmam-crucible/src/arrow_blackboard.rs",
    ),
    "ggen": (
        "adapters/arrow_blackboard.rs",
        "templates/arrow_blackboard.rs",
        "crates/ggen-abb-sbb/src/arrow_blackboard.rs",
    ),
    "strata": (
        "adapters/arrow_blackboard.rs",
        "strata_protocol/src/arrow_blackboard.rs",
    ),
}

_SKIP_DIR_NAMES = frozenset(
    {
        ".git",
        "target",
        "_build",
        "deps",
        "node_modules",
        "vendor",
        "tmp",
        ".cache",
        "__pycache__",
        "dist",
    }
)

_NEGATION_RE = re.compile(
    r"(?:\bnever\b|\bnot\b|\bdo\s+not\b|\bmust\s+not\b|\brejected\b|\bprohibited\b|\brefuse[ds]?\b|\bforbid(?:den|s)?\b|\bno\b)",
    re.IGNORECASE,
)

# Constructed dynamically to avoid embedding un-negated hype strings in source.
_BANNED_HYPE_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    (
        "banned_breach_claim",
        re.compile(r"\b" + "breach" + r"[- ]+" + "impossible" + r"\b", re.IGNORECASE),
    ),
    (
        "banned_forensic_claim",
        re.compile(r"\b" + "zero" + r"[- ]+" + "forensics" + r"\b", re.IGNORECASE),
    ),
    (
        "banned_wasm_strip_secrecy_claim",
        re.compile(
            r"\b" + "wasm-strip" + r"\s+" + "hides" + r"\s+" + "secrets" + r"\b",
            re.IGNORECASE,
        ),
    ),
    (
        "banned_latency_claim",
        re.compile(r"\b" + "333" + r"\s+" + r"ns/op\b", re.IGNORECASE),
    ),
    (
        "banned_exptime_claim",
        re.compile(r"\b" + "real-time" + r"\s+" + "EXPTIME" + r"\b", re.IGNORECASE),
    ),
)


class AoslValidationError(ValueError):
    """Fail-closed 0xEB10 refusal for any AOSL header invariant violation."""

    def __init__(self, reason: str, detail: str = "") -> None:
        self.code: int = REFUSAL_CODE_INT
        self.code_hex: str = REFUSAL_CODE_HEX
        self.reason: str = reason
        self.detail: str = detail
        msg = f"{self.code_hex} ({self.code}) [{reason}]"
        if detail:
            msg = f"{msg}: {detail}"
        super().__init__(msg)


@dataclasses.dataclass(frozen=True)
class AoslHeader:
    """Decoded canonical 64-byte Arrow Blackboard (`AOSL`) header."""

    magic: bytes
    flags: int
    offset_bytes: int
    payload_len: int
    alignment_bytes: int
    reserved: bytes


def _is_exact_int(value: Any) -> bool:
    """Return True iff value is an exact integer (rejecting Python bool)."""
    return isinstance(value, int) and not isinstance(value, bool)


def _coerce_bytes(value: Any, field_name: str) -> bytes:
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value)
    raise AoslValidationError(
        "invalid_bytes_type",
        f"{field_name} must be bytes-like, got {type(value).__name__}",
    )


def validate_aosl_fields(
    magic: Any,
    flags: Any,
    offset_bytes: Any,
    payload_len: Any,
    alignment_bytes: Any,
    reserved: Any,
) -> None:
    """Validate all canonical 64-byte AOSL invariants; raise AoslValidationError (0xEB10) on any violation."""
    magic_bytes = _coerce_bytes(magic, "magic")
    if len(magic_bytes) != 4 or magic_bytes != AOSL_MAGIC:
        raise AoslValidationError(
            "bad_magic",
            f"expected {AOSL_MAGIC!r}, got {magic_bytes!r}",
        )

    if not _is_exact_int(flags) or flags < 0 or flags > U32_MAX:
        raise AoslValidationError(
            "invalid_flags_range",
            f"flags must be u32 int, got {flags!r}",
        )
    if flags != FLAG_ARROW_SLAB:
        raise AoslValidationError(
            "bad_flags",
            f"flags must equal {FLAG_ARROW_SLAB} (FLAG_ARROW_SLAB), got {flags}",
        )

    if not _is_exact_int(offset_bytes) or offset_bytes < 0 or offset_bytes > U64_MAX:
        raise AoslValidationError(
            "invalid_offset_range",
            f"offset_bytes must be u64 int, got {offset_bytes!r}",
        )
    if (offset_bytes % AOSL_ALIGNMENT_BYTES) != 0:
        raise AoslValidationError(
            "unaligned_offset",
            f"offset_bytes ({offset_bytes}) is not a multiple of {AOSL_ALIGNMENT_BYTES}",
        )

    if not _is_exact_int(payload_len) or payload_len < 0 or payload_len > U64_MAX:
        raise AoslValidationError(
            "invalid_payload_len_range",
            f"payload_len must be u64 int, got {payload_len!r}",
        )
    if payload_len == 0:
        raise AoslValidationError("zero_payload", "payload_len must be > 0")

    if offset_bytes + payload_len > U64_MAX:
        raise AoslValidationError(
            "offset_len_overflow",
            f"offset_bytes ({offset_bytes}) + payload_len ({payload_len}) exceeds u64::MAX ({U64_MAX})",
        )

    if not _is_exact_int(alignment_bytes) or alignment_bytes < 0 or alignment_bytes > U64_MAX:
        raise AoslValidationError(
            "invalid_alignment_range",
            f"alignment_bytes must be u64 int, got {alignment_bytes!r}",
        )
    if alignment_bytes != AOSL_ALIGNMENT_BYTES:
        raise AoslValidationError(
            "bad_alignment",
            f"alignment_bytes must equal {AOSL_ALIGNMENT_BYTES}, got {alignment_bytes}",
        )

    reserved_bytes = _coerce_bytes(reserved, "reserved")
    if len(reserved_bytes) != AOSL_RESERVED_LEN:
        raise AoslValidationError(
            "bad_reserved_length",
            f"reserved must be {AOSL_RESERVED_LEN} bytes, got {len(reserved_bytes)}",
        )
    if reserved_bytes != AOSL_RESERVED_ZERO:
        raise AoslValidationError(
            "nonzero_reserved",
            f"reserved[32..64] must be all 0x00, got {reserved_bytes.hex()}",
        )


def validate_aosl_header(header: AoslHeader) -> None:
    """Validate an AoslHeader instance; raise AoslValidationError (0xEB10) on any violation."""
    validate_aosl_fields(
        magic=header.magic,
        flags=header.flags,
        offset_bytes=header.offset_bytes,
        payload_len=header.payload_len,
        alignment_bytes=header.alignment_bytes,
        reserved=header.reserved,
    )


def encode_aosl_header(
    offset_bytes: int,
    payload_len: int,
    *,
    flags: int = FLAG_ARROW_SLAB,
    alignment_bytes: int = AOSL_ALIGNMENT_BYTES,
    magic: bytes = AOSL_MAGIC,
    reserved: bytes = AOSL_RESERVED_ZERO,
    validate: bool = True,
) -> bytes:
    """Encode a 64-byte little-endian AOSL header via struct.pack('<4sIQQQ32s', ...)."""
    if validate:
        validate_aosl_fields(
            magic=magic,
            flags=flags,
            offset_bytes=offset_bytes,
            payload_len=payload_len,
            alignment_bytes=alignment_bytes,
            reserved=reserved,
        )
    else:
        magic = _coerce_bytes(magic, "magic")
        reserved = _coerce_bytes(reserved, "reserved")
        if (
            len(magic) != 4
            or len(reserved) != AOSL_RESERVED_LEN
            or not _is_exact_int(flags)
            or not _is_exact_int(offset_bytes)
            or not _is_exact_int(payload_len)
            or not _is_exact_int(alignment_bytes)
            or flags < 0
            or flags > U32_MAX
            or offset_bytes < 0
            or offset_bytes > U64_MAX
            or payload_len < 0
            or payload_len > U64_MAX
            or alignment_bytes < 0
            or alignment_bytes > U64_MAX
        ):
            raise AoslValidationError(
                "pack_bounds_error",
                "raw fields cannot fit <4sIQQQ32s struct layout",
            )

    raw = struct.pack(
        "<4sIQQQ32s",
        magic,
        flags,
        offset_bytes,
        payload_len,
        alignment_bytes,
        reserved,
    )
    if len(raw) != AOSL_HEADER_BYTES:  # pragma: no cover
        raise AoslValidationError("bad_header_length", f"expected 64 bytes, got {len(raw)}")
    return raw


def decode_aosl_header(raw: bytes, *, validate: bool = True) -> AoslHeader:
    """Decode and validate a 64-byte little-endian AOSL header via struct.unpack('<4sIQQQ32s', ...)."""
    buf = _coerce_bytes(raw, "raw")
    if len(buf) != AOSL_HEADER_BYTES:
        raise AoslValidationError(
            "bad_header_length",
            f"expected exactly {AOSL_HEADER_BYTES} bytes, got {len(buf)}",
        )

    magic, flags, offset_bytes, payload_len, alignment_bytes, reserved = struct.unpack(
        "<4sIQQQ32s",
        buf,
    )
    header = AoslHeader(
        magic=magic,
        flags=flags,
        offset_bytes=offset_bytes,
        payload_len=payload_len,
        alignment_bytes=alignment_bytes,
        reserved=reserved,
    )
    if validate:
        validate_aosl_header(header)
    return header


def validate_aosl_bytes(raw: bytes) -> AoslHeader:
    """Validate raw 64-byte AOSL wire header and return decoded AoslHeader or raise 0xEB10."""
    return decode_aosl_header(raw, validate=True)


def _find_hype_violations(text: str) -> List[str]:
    """Detect un-negated banned hype phrases in text."""
    hits: List[str] = []
    for line in text.splitlines():
        for label, pattern in _BANNED_HYPE_PATTERNS:
            if pattern.search(line) and not _NEGATION_RE.search(line):
                hits.append(label)
    return sorted(set(hits))


def _parse_magic_field(val: Any) -> bytes:
    if isinstance(val, str):
        return val.encode("ascii")
    if isinstance(val, list) and all(_is_exact_int(x) and 0 <= x <= 255 for x in val):
        return bytes(val)
    raise AoslValidationError("invalid_vector_magic", f"unsupported magic field: {val!r}")


def _parse_reserved_field(vec: Mapping[str, Any]) -> bytes:
    if "reserved_hex" in vec:
        return bytes.fromhex(str(vec["reserved_hex"]))
    if "reserved_bytes" in vec:
        rb = vec["reserved_bytes"]
        if isinstance(rb, list) and all(_is_exact_int(x) and 0 <= x <= 255 for x in rb):
            return bytes(rb)
    if "reserved" in vec:
        r = vec["reserved"]
        if isinstance(r, str):
            return bytes.fromhex(r)
        if isinstance(r, list) and all(_is_exact_int(x) and 0 <= x <= 255 for x in r):
            return bytes(r)
    raise AoslValidationError("missing_reserved_field", "vector missing reserved_hex/reserved")


def _parse_raw_header_bytes(vec: Mapping[str, Any]) -> bytes:
    for key in ("header_hex", "bytes_hex", "raw_hex", "hex"):
        if key in vec:
            raw_hex = str(vec[key]).strip()
            if raw_hex.startswith("0x") or raw_hex.startswith("0X"):
                raw_hex = raw_hex[2:]
            return bytes.fromhex(raw_hex)
    for key in ("header_bytes", "bytes"):
        if key in vec and isinstance(vec[key], list):
            arr = vec[key]
            if all(_is_exact_int(x) and 0 <= x <= 255 for x in arr):
                return bytes(arr)
    raise ValueError("vector missing header_hex/header_bytes")


def _normalize_expected(vec: Mapping[str, Any]) -> str:
    exp = vec.get("expected", vec.get("expected_decision"))
    if isinstance(exp, str):
        norm = exp.strip().upper()
        if norm in ("OK", "ADMIT", "PASS", "VALID"):
            return "OK"
        if norm in ("0XEB10", "60176", "REFUSE", "FAIL", "REJECT"):
            if norm == "REFUSE":
                rc = vec.get("expected_refusal", vec.get("refusal_code", "0xEB10"))
                if str(rc).strip().upper() not in ("0XEB10", "60176"):
                    raise ValueError(f"unexpected refusal code {rc!r}")
            return "0xEB10"
    if _is_exact_int(exp) and exp == REFUSAL_CODE_INT:
        return "0xEB10"
    raise ValueError(f"unsupported expected value in vector: {exp!r}")


def verify_vectors_file(vectors_path: Path) -> Dict[str, Any]:
    """Validate arrow_blackboard_vectors.json metadata, positive vectors, and 0xEB10 negative vectors."""
    t0 = time.perf_counter()
    errors: List[str] = []
    vector_results: List[Dict[str, Any]] = []

    if not vectors_path.is_file():
        return {
            "status": "FAIL",
            "path": str(vectors_path),
            "error": f"missing vectors fixture: {vectors_path}",
            "vectors_total": 0,
            "positive_count": 0,
            "negative_count": 0,
            "passed_count": 0,
            "failed_count": 0,
            "checks": [],
            "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        }

    try:
        raw_text = vectors_path.read_text(encoding="utf-8")
        doc = json.loads(raw_text)
    except Exception as exc:
        return {
            "status": "FAIL",
            "path": str(vectors_path),
            "error": f"failed to parse vectors JSON: {exc}",
            "vectors_total": 0,
            "positive_count": 0,
            "negative_count": 0,
            "passed_count": 0,
            "failed_count": 0,
            "checks": [],
            "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        }

    if not isinstance(doc, dict):
        errors.append("root JSON value must be an object")
        doc = {}

    # Check top-level normative metadata
    if doc.get("schema") != EXPECTED_VECTORS_SCHEMA:
        errors.append(
            f"schema mismatch: expected {EXPECTED_VECTORS_SCHEMA!r}, got {doc.get('schema')!r}"
        )
    if doc.get("standing") != HONEST_STANDING:
        errors.append(
            f"standing mismatch: expected {HONEST_STANDING!r}, got {doc.get('standing')!r}"
        )
    if doc.get("ga_eligible") is not False:
        errors.append(f"ga_eligible must be false, got {doc.get('ga_eligible')!r}")
    if not _is_exact_int(doc.get("header_bytes")) or doc.get("header_bytes") != AOSL_HEADER_BYTES:
        errors.append(f"header_bytes must be 64, got {doc.get('header_bytes')!r}")
    if not _is_exact_int(doc.get("alignment_bytes")) or doc.get("alignment_bytes") != AOSL_ALIGNMENT_BYTES:
        errors.append(f"alignment_bytes must be 64, got {doc.get('alignment_bytes')!r}")
    if doc.get("magic_ascii") != "AOSL":
        errors.append(f"magic_ascii must be 'AOSL', got {doc.get('magic_ascii')!r}")
    if not _is_exact_int(doc.get("flag_arrow_slab")) or doc.get("flag_arrow_slab") != FLAG_ARROW_SLAB:
        errors.append(f"flag_arrow_slab must be 1, got {doc.get('flag_arrow_slab')!r}")
    if (
        not _is_exact_int(doc.get("refusal_code_u16"))
        or doc.get("refusal_code") != REFUSAL_CODE_HEX
        or doc.get("refusal_code_u16") != REFUSAL_CODE_INT
    ):
        errors.append(
            f"refusal_code/u16 mismatch: got {doc.get('refusal_code')!r}/{doc.get('refusal_code_u16')!r}"
        )
    if doc.get("struct_pack_format") != AOSL_FORMAT:
        errors.append(
            f"struct_pack_format must be {AOSL_FORMAT!r}, got {doc.get('struct_pack_format')!r}"
        )

    comp = doc.get("companion_frame_sizes")
    if not isinstance(comp, dict):
        errors.append("companion_frame_sizes object is required")
    else:
        if not _is_exact_int(comp.get("aoq1_v4_header")) or comp.get("aoq1_v4_header") != AOQ1_V4_HEADER_BYTES:
            errors.append(
                f"companion aoq1_v4_header must be {AOQ1_V4_HEADER_BYTES}, got {comp.get('aoq1_v4_header')!r}"
            )
        if not _is_exact_int(comp.get("pccf_v2")) or comp.get("pccf_v2") != PCCF_V2_BYTES:
            errors.append(
                f"companion pccf_v2 must be {PCCF_V2_BYTES}, got {comp.get('pccf_v2')!r}"
            )
        if not _is_exact_int(comp.get("aod2_footer")) or comp.get("aod2_footer") != AOD2_FOOTER_BYTES:
            errors.append(
                f"companion aod2_footer must be {AOD2_FOOTER_BYTES}, got {comp.get('aod2_footer')!r}"
            )

    hype_hits = _find_hype_violations(raw_text)
    if hype_hits:
        errors.append(f"hype violations in vectors fixture: {', '.join(hype_hits)}")

    vectors_list: List[Mapping[str, Any]] = []
    if isinstance(doc.get("vectors"), list):
        vectors_list.extend(doc["vectors"])
    else:
        if isinstance(doc.get("positive_vectors"), list):
            for v in doc["positive_vectors"]:
                vv = dict(v) if isinstance(v, dict) else {}
                vv.setdefault("expected", "OK")
                vectors_list.append(vv)
        if isinstance(doc.get("negative_vectors"), list):
            for v in doc["negative_vectors"]:
                vv = dict(v) if isinstance(v, dict) else {}
                vv.setdefault("expected", "0xEB10")
                vectors_list.append(vv)

    if not vectors_list:
        errors.append("vectors array is missing or empty")

    pos_count = 0
    neg_count = 0
    seen_ids: set[str] = set()

    for idx, vec in enumerate(vectors_list):
        if not isinstance(vec, dict):
            errors.append(f"vector[{idx}] must be an object")
            vector_results.append({"id": f"idx-{idx}", "passed": False, "detail": "not an object"})
            continue

        vid = str(vec.get("id", vec.get("vector_id", f"idx-{idx}")))
        if vid in seen_ids:
            errors.append(f"duplicate vector id: {vid}")
        seen_ids.add(vid)

        try:
            expected = _normalize_expected(vec)
            raw_bytes = _parse_raw_header_bytes(vec)
        except Exception as exc:
            msg = f"vector {vid}: malformed expected/bytes: {exc}"
            errors.append(msg)
            vector_results.append({"id": vid, "passed": False, "detail": msg})
            continue

        # Verify exact byte match against struct.pack('<4sIQQQ32s', ...) when 64B fields are supplied
        has_structured_fields = all(
            k in vec for k in ("magic", "flags", "offset_bytes", "payload_len", "alignment_bytes")
        )
        if has_structured_fields and len(raw_bytes) == AOSL_HEADER_BYTES:
            try:
                magic_b = _parse_magic_field(vec["magic"])
                flags_i = vec["flags"]
                offset_i = vec["offset_bytes"]
                payload_i = vec["payload_len"]
                align_i = vec["alignment_bytes"]
                reserved_b = _parse_reserved_field(vec)
                packed_raw = encode_aosl_header(
                    offset_bytes=offset_i,
                    payload_len=payload_i,
                    flags=flags_i,
                    alignment_bytes=align_i,
                    magic=magic_b,
                    reserved=reserved_b,
                    validate=False,
                )
            except Exception as exc:
                msg = f"vector {vid}: failed to pack structured fields: {exc}"
                errors.append(msg)
                vector_results.append({"id": vid, "expected": expected, "passed": False, "detail": msg})
                continue

            if packed_raw != raw_bytes:
                msg = (
                    f"vector {vid}: exact byte mismatch between packed fields and header_hex "
                    f"(packed={packed_raw.hex()} != hex={raw_bytes.hex()})"
                )
                errors.append(msg)
                vector_results.append({"id": vid, "expected": expected, "passed": False, "detail": msg})
                continue

        if expected == "OK":
            pos_count += 1
            try:
                decoded = decode_aosl_header(raw_bytes, validate=True)
                if has_structured_fields:
                    if (
                        not _is_exact_int(vec["flags"])
                        or not _is_exact_int(vec["offset_bytes"])
                        or not _is_exact_int(vec["payload_len"])
                        or not _is_exact_int(vec["alignment_bytes"])
                        or decoded.magic != _parse_magic_field(vec["magic"])
                        or decoded.flags != vec["flags"]
                        or decoded.offset_bytes != vec["offset_bytes"]
                        or decoded.payload_len != vec["payload_len"]
                        or decoded.alignment_bytes != vec["alignment_bytes"]
                        or decoded.reserved != _parse_reserved_field(vec)
                    ):
                        raise AoslValidationError("decoded_field_mismatch", "decoded fields differ from fixture")
                reencoded = encode_aosl_header(
                    offset_bytes=decoded.offset_bytes,
                    payload_len=decoded.payload_len,
                    flags=decoded.flags,
                    alignment_bytes=decoded.alignment_bytes,
                    magic=decoded.magic,
                    reserved=decoded.reserved,
                    validate=True,
                )
                if reencoded != raw_bytes:
                    raise AoslValidationError("reencode_mismatch", "re-encoded bytes differ from fixture")
                vector_results.append(
                    {
                        "id": vid,
                        "expected": "OK",
                        "passed": True,
                        "bytes_len": len(raw_bytes),
                    }
                )
            except Exception as exc:
                msg = f"vector {vid}: positive vector failed validation: {exc}"
                errors.append(msg)
                vector_results.append({"id": vid, "expected": "OK", "passed": False, "detail": msg})
        else:
            neg_count += 1
            decode_refused = False
            decode_reason = ""
            try:
                decode_aosl_header(raw_bytes, validate=True)
            except AoslValidationError as exc:
                if exc.code == REFUSAL_CODE_INT:
                    decode_refused = True
                    decode_reason = exc.reason

            encode_refused = True
            if has_structured_fields:
                encode_refused = False
                try:
                    encode_aosl_header(
                        offset_bytes=vec["offset_bytes"],
                        payload_len=vec["payload_len"],
                        flags=vec["flags"],
                        alignment_bytes=vec["alignment_bytes"],
                        magic=_parse_magic_field(vec["magic"]),
                        reserved=_parse_reserved_field(vec),
                        validate=True,
                    )
                except AoslValidationError as exc:
                    if exc.code == REFUSAL_CODE_INT:
                        encode_refused = True

            if decode_refused and encode_refused:
                vector_results.append(
                    {
                        "id": vid,
                        "expected": "0xEB10",
                        "passed": True,
                        "reason": decode_reason,
                        "bytes_len": len(raw_bytes),
                    }
                )
            else:
                msg = (
                    f"vector {vid}: negative vector did not reject with 0xEB10 "
                    f"(decode_refused={decode_refused}, encode_refused={encode_refused})"
                )
                errors.append(msg)
                vector_results.append(
                    {"id": vid, "expected": "0xEB10", "passed": False, "detail": msg}
                )

    if pos_count == 0:
        errors.append("fixture must contain at least one positive vector")
    if neg_count == 0:
        errors.append("fixture must contain at least one 0xEB10 negative vector")

    passed_count = sum(1 for r in vector_results if r.get("passed"))
    failed_count = sum(1 for r in vector_results if not r.get("passed"))
    status = "PASS" if (not errors and failed_count == 0) else "FAIL"
    return {
        "status": status,
        "path": str(vectors_path),
        "vectors_total": len(vector_results),
        "positive_count": pos_count,
        "negative_count": neg_count,
        "passed_count": passed_count,
        "failed_count": failed_count,
        "errors": errors,
        "checks": vector_results,
        "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
    }


def _adapter_markers_ok(content: str) -> Tuple[bool, List[str]]:
    """Verify structural markers for an Arrow Blackboard AOSL cross-project adapter."""
    missing: List[str] = []
    if "AOSL" not in content:
        missing.append("AOSL")
    if not re.search(r"(?:0xeb10|16#eb10|\b60176\b)", content, re.IGNORECASE):
        missing.append("0xEB10/60176")
    if not re.search(r"\b64\b", content):
        missing.append("64")
    if "offset_bytes" not in content:
        missing.append("offset_bytes")
    if "payload_len" not in content:
        missing.append("payload_len")
    if "alignment_bytes" not in content:
        missing.append("alignment_bytes")
    hype_hits = _find_hype_violations(content)
    if hype_hits:
        missing.extend([f"hype:{h}" for h in hype_hits])
    return (len(missing) == 0, missing)


def _iter_fallback_adapter_files(repo_root: Path) -> Iterable[Path]:
    """Bounded traversal for *blackboard* or *aosl* source files when canonical paths are absent."""
    allowed_exts = {".rs", ".py", ".ex", ".exs", ".ts", ".js", ".c", ".h"}
    for root, dirs, files in os.walk(repo_root):
        dirs[:] = sorted(d for d in dirs if d not in _SKIP_DIR_NAMES and not d.startswith("_build"))
        rel_depth = len(Path(root).relative_to(repo_root).parts)
        if rel_depth > 4:
            dirs[:] = []
            continue
        for fname in sorted(files):
            lower = fname.lower()
            if ("blackboard" in lower or "aosl" in lower) and Path(fname).suffix.lower() in allowed_exts:
                yield Path(root) / fname


def check_single_project_adapter(fleet_root: Path, project: str) -> Dict[str, Any]:
    """Check structural presence and AOSL/0xEB10 invariants of a project's adapter."""
    repo_root = fleet_root / project
    if not repo_root.is_dir():
        return {
            "project": project,
            "status": "MISSING_REPO",
            "passed": False,
            "repo_root": str(repo_root),
            "adapter_relpath": None,
            "missing_markers": ["repo_directory"],
        }

    candidates: List[Path] = []
    for rel in ADAPTER_CANDIDATE_PATHS.get(project, ()):
        p = repo_root / rel
        if p.is_file():
            candidates.append(p)

    # Append fallback matches not already in candidate list
    seen = {p.resolve() for p in candidates}
    for p in _iter_fallback_adapter_files(repo_root):
        rp = p.resolve()
        if rp not in seen:
            seen.add(rp)
            candidates.append(p)

    best_partial: Optional[Tuple[Path, List[str]]] = None
    for cand in candidates:
        try:
            text = cand.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if not text.strip():
            continue
        ok, missing = _adapter_markers_ok(text)
        rel_path = str(cand.relative_to(repo_root))
        if ok:
            return {
                "project": project,
                "status": "PRESENT",
                "passed": True,
                "repo_root": str(repo_root),
                "adapter_relpath": rel_path,
                "bytes": cand.stat().st_size,
                "missing_markers": [],
            }
        if best_partial is None or len(missing) < len(best_partial[1]):
            best_partial = (cand, missing)

    if best_partial is not None:
        cand, missing = best_partial
        return {
            "project": project,
            "status": "INVALID_ADAPTER",
            "passed": False,
            "repo_root": str(repo_root),
            "adapter_relpath": str(cand.relative_to(repo_root)),
            "missing_markers": missing,
        }

    return {
        "project": project,
        "status": "MISSING_ADAPTER",
        "passed": False,
        "repo_root": str(repo_root),
        "adapter_relpath": None,
        "missing_markers": ["adapter_file"],
    }


def check_fleet_adapters(
    fleet_root: Path,
    projects: Sequence[str] = REQUIRED_FLEET_PROJECTS,
) -> Dict[str, Any]:
    """Check structural presence of all 10 required cross-project adapters."""
    t0 = time.perf_counter()
    results = [check_single_project_adapter(fleet_root, p) for p in projects]
    present_count = sum(1 for r in results if r["passed"])
    missing_projects = [r["project"] for r in results if not r["passed"]]
    status = "PASS" if present_count == len(projects) else "FAIL"
    return {
        "status": status,
        "fleet_root": str(fleet_root),
        "required_count": len(projects),
        "present_count": present_count,
        "missing_count": len(missing_projects),
        "missing_projects": missing_projects,
        "adapters": results,
        "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
    }


_PYTHON_VECTOR_HARNESS = r"""
import importlib.util
import json
import sys
from pathlib import Path

adapter_path = Path(sys.argv[1])
vectors_path = Path(sys.argv[2])

spec = importlib.util.spec_from_file_location("aosl_py_adapter", adapter_path)
if spec is None or spec.loader is None:
    raise SystemExit("failed to load Python adapter module spec")
mod = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = mod
spec.loader.exec_module(mod)

decode_fn = getattr(mod, "decode_aosl_header", None)
err_cls = getattr(mod, "BlackboardError", None)
if decode_fn is None or err_cls is None:
    print(json.dumps({"vectors_checked": 0, "mode": "self-test-only"}))
    raise SystemExit(0)

doc = json.loads(vectors_path.read_text(encoding="utf-8"))
vectors = list(doc.get("vectors") or [])
if not vectors:
    raise SystemExit("vectors array is empty")

checked = 0
for vec in vectors:
    vid = vec.get("id", f"idx-{checked}")
    raw = bytes.fromhex(vec["header_hex"])
    expected = str(vec.get("expected", "")).strip().upper()
    if expected in ("OK", "ADMIT", "PASS", "VALID"):
        hdr = decode_fn(raw)
        if (
            any(
                isinstance(val, bool)
                for val in (hdr.flags, hdr.offset_bytes, hdr.payload_len, hdr.alignment_bytes)
            )
            or hdr.magic != b"AOSL"
            or hdr.flags != 1
            or hdr.offset_bytes != vec["offset_bytes"]
            or hdr.payload_len != vec["payload_len"]
            or hdr.alignment_bytes != 64
        ):
            raise SystemExit(f"vector {vid}: decoded fields mismatch")
    else:
        try:
            decode_fn(raw)
        except err_cls as exc:
            if getattr(exc, "code", None) != 0xEB10:
                raise SystemExit(f"vector {vid}: expected 0xEB10, got {getattr(exc, 'code', None)!r}")
        else:
            raise SystemExit(f"vector {vid}: expected 0xEB10 refusal, got OK")
    checked += 1

print(json.dumps({"vectors_checked": checked, "mode": "module+vectors"}))
"""

_NODE_TS_HARNESS = r"""
import fs from "node:fs";
import { pathToFileURL } from "node:url";

const adapterPath = process.argv[1];
const vectorsPath = process.argv[2];

const mod = await import(pathToFileURL(adapterPath).href);
let selfTestSummary = null;
let didWork = false;

if (typeof mod.runArrowBlackboardSelfTest === "function") {
  const report = mod.runArrowBlackboardSelfTest();
  if (
    !report ||
    report.failed !== 0 ||
    typeof report.passed !== "number" ||
    report.passed <= 0 ||
    report.gaEligible !== false ||
    report.standing !== "PARTIAL_ALIVE"
  ) {
    throw new Error(`loupe self-test failed or violated standing: ${JSON.stringify(report)}`);
  }
  selfTestSummary = { passed: report.passed, failed: report.failed };
  didWork = true;
}

let vectorsChecked = 0;
if (
  vectorsPath &&
  fs.existsSync(vectorsPath) &&
  typeof mod.decodeAoslHeader === "function" &&
  typeof mod.BlackboardAlignmentError === "function"
) {
  const doc = JSON.parse(fs.readFileSync(vectorsPath, "utf8"));
  const vectors = Array.isArray(doc.vectors) ? doc.vectors : [];
  if (vectors.length === 0) {
    throw new Error("vectors array is empty");
  }
  for (const vec of vectors) {
    const raw = Uint8Array.from(Buffer.from(vec.header_hex, "hex"));
    const exp = String(vec.expected ?? "").trim().toUpperCase();
    if (exp === "OK" || exp === "ADMIT" || exp === "PASS" || exp === "VALID") {
      const hdr = mod.decodeAoslHeader(raw);
      if (
        hdr.flags !== 1 ||
        hdr.offsetBytes !== BigInt(vec.offset_bytes) ||
        hdr.payloadLen !== BigInt(vec.payload_len) ||
        hdr.alignmentBytes !== 64n
      ) {
        throw new Error(`vector ${vec.id}: decoded fields mismatch`);
      }
    } else {
      let caught = null;
      try {
        mod.decodeAoslHeader(raw);
      } catch (err) {
        caught = err;
      }
      if (!(caught instanceof mod.BlackboardAlignmentError) || caught.code !== 0xeb10) {
        throw new Error(`vector ${vec.id}: expected 0xEB10 refusal, got ${String(caught)}`);
      }
    }
    vectorsChecked += 1;
  }
  didWork = true;
}

if (!didWork) {
  throw new Error("TS adapter exports neither runArrowBlackboardSelfTest nor decodeAoslHeader");
}

console.log(JSON.stringify({ self_test: selfTestSummary, vectors_checked: vectorsChecked }));
"""


def _truncate_output(text: str, limit: int = 1200) -> str:
    cleaned = text.strip()
    if len(cleaned) <= limit:
        return cleaned
    return cleaned[:limit] + "...[truncated]"


def _run_subprocess(
    cmd: Sequence[str],
    *,
    cwd: Optional[Path] = None,
    timeout_s: float = 60.0,
) -> Tuple[Optional[int], str, str, Optional[str]]:
    """Execute a subprocess with bounded timeout and captured UTF-8 output."""
    try:
        proc = subprocess.run(
            list(cmd),
            cwd=str(cwd) if cwd is not None else None,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_s,
            check=False,
        )
        return proc.returncode, proc.stdout, proc.stderr, None
    except subprocess.TimeoutExpired as exc:
        return (
            None,
            str(exc.stdout or ""),
            str(exc.stderr or ""),
            f"timeout after {timeout_s}s",
        )
    except OSError as exc:
        return None, "", "", str(exc)


def _resolve_tool(
    tool_name: str,
    tool_overrides: Optional[Mapping[str, Optional[str]]] = None,
) -> Optional[str]:
    if tool_overrides is not None and tool_name in tool_overrides:
        return tool_overrides[tool_name]
    return shutil.which(tool_name)


_CRATE_IMPORT_RE = re.compile(r"\b(?:crate|super)::")


def _extract_cargo_package_name(cargo_toml: Path) -> Optional[str]:
    """Extract `[package] name = "..."` from a Cargo.toml without external TOML deps."""
    try:
        text = cargo_toml.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    in_package = False
    for raw_line in text.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        if line.startswith("[") and line.endswith("]"):
            in_package = line[1:-1].strip() == "package"
            continue
        if in_package:
            m = re.match(r'^name\s*=\s*"([^"]+)"\s*$', line)
            if m:
                return m.group(1)
    return None


def _find_cargo_crate_for_adapter(
    adapter_path: Path,
    repo_root: Optional[Path] = None,
) -> Optional[Tuple[Path, str]]:
    """Locate `(manifest_path, package_name)` when `adapter_path` lives inside a Cargo crate."""
    cur = adapter_path.resolve().parent
    limit = repo_root.resolve() if repo_root is not None else None
    for _ in range(5):
        candidate = cur / "Cargo.toml"
        if candidate.is_file():
            pkg_name = _extract_cargo_package_name(candidate)
            if pkg_name:
                if limit is not None and (limit / "Cargo.toml").is_file():
                    return (limit / "Cargo.toml", pkg_name)
                return (candidate, pkg_name)
        if limit is not None and cur == limit:
            break
        if cur.parent == cur:
            break
        cur = cur.parent
    return None


def _run_rust_adapter_test(
    project: str,
    adapter_path: Path,
    rustc_bin: Optional[str],
    *,
    cargo_bin: Optional[str] = None,
    repo_root: Optional[Path] = None,
) -> Dict[str, Any]:
    """Run Cargo crate tests for crate modules or standalone `rustc --edition 2021 --test`."""
    t0 = time.perf_counter()
    try:
        adapter_text = adapter_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        adapter_text = ""

    code_no_comments = "\n".join(
        ln for ln in adapter_text.splitlines() if not ln.lstrip().startswith("//")
    )
    uses_crate_imports = (
        "adapters" not in adapter_path.parts
        and bool(_CRATE_IMPORT_RE.search(code_no_comments))
    )
    crate_info = _find_cargo_crate_for_adapter(adapter_path, repo_root=repo_root)
    is_crate_module = uses_crate_imports or (
        crate_info is not None and "src" in adapter_path.parts and "adapters" not in adapter_path.parts
    )

    if is_crate_module:
        if crate_info is None:
            return {
                "project": project,
                "kind": "rust",
                "tool": "cargo",
                "adapter_path": str(adapter_path),
                "status": "SKIPPED_CRATE_IMPORTS",
                "executed": False,
                "passed": None,
                "detail": "Rust crate module uses crate/super imports without Cargo.toml; verified structurally",
                "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
            }
        manifest_path, pkg_name = crate_info
        if cargo_bin is None:
            return {
                "project": project,
                "kind": "rust",
                "tool": "cargo",
                "adapter_path": str(adapter_path),
                "status": "SKIPPED_MISSING_TOOL",
                "executed": False,
                "passed": None,
                "detail": "cargo not found in PATH",
                "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
            }
        cargo_cmd = [
            cargo_bin,
            "test",
            "-p",
            pkg_name,
            "--manifest-path",
            str(manifest_path),
            "--lib",
            "--",
            "--quiet",
        ]
        rc, stdout, stderr, err = _run_subprocess(cargo_cmd, timeout_s=120.0)
        if err is not None or rc != 0:
            return {
                "project": project,
                "kind": "rust",
                "tool": "cargo",
                "adapter_path": str(adapter_path),
                "command": " ".join(cargo_cmd),
                "exit_code": rc,
                "status": "FAIL",
                "executed": True,
                "passed": False,
                "detail": err or _truncate_output(stderr or stdout or "cargo test failed"),
                "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
            }
        return {
            "project": project,
            "kind": "rust",
            "tool": "cargo",
            "adapter_path": str(adapter_path),
            "command": " ".join(cargo_cmd),
            "exit_code": 0,
            "status": "PASS",
            "executed": True,
            "passed": True,
            "summary": _truncate_output(stdout, limit=200) or "ok",
            "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        }

    if rustc_bin is None:
        return {
            "project": project,
            "kind": "rust",
            "tool": "rustc",
            "adapter_path": str(adapter_path),
            "status": "SKIPPED_MISSING_TOOL",
            "executed": False,
            "passed": None,
            "detail": "rustc not found in PATH",
            "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        }

    tmp_dir = tempfile.mkdtemp(prefix=f"aosl_rust_{project}_")
    try:
        out_bin = Path(tmp_dir) / f"{project}_aosl_test"
        compile_cmd = [
            rustc_bin,
            "--edition",
            "2021",
            "--test",
            str(adapter_path),
            "-o",
            str(out_bin),
        ]
        rc, stdout, stderr, err = _run_subprocess(compile_cmd, timeout_s=60.0)
        if err is not None or rc != 0:
            return {
                "project": project,
                "kind": "rust",
                "tool": "rustc",
                "adapter_path": str(adapter_path),
                "command": " ".join(compile_cmd),
                "exit_code": rc,
                "status": "FAIL",
                "executed": True,
                "passed": False,
                "detail": err or _truncate_output(stderr or stdout or "rustc compile failed"),
                "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
            }

        run_rc, run_out, run_err, run_exc = _run_subprocess([str(out_bin)], timeout_s=30.0)
        summary_line = ""
        for line in run_out.splitlines():
            if "test result:" in line:
                summary_line = line.strip()
        if run_exc is not None or run_rc != 0:
            return {
                "project": project,
                "kind": "rust",
                "tool": "rustc",
                "adapter_path": str(adapter_path),
                "command": f"{rustc_bin} --edition 2021 --test {adapter_path}",
                "exit_code": run_rc,
                "status": "FAIL",
                "executed": True,
                "passed": False,
                "detail": run_exc or _truncate_output(run_err or run_out or "rust test binary failed"),
                "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
            }

        return {
            "project": project,
            "kind": "rust",
            "tool": "rustc",
            "adapter_path": str(adapter_path),
            "command": f"{rustc_bin} --edition 2021 --test {adapter_path}",
            "exit_code": 0,
            "status": "PASS",
            "executed": True,
            "passed": True,
            "summary": summary_line or "ok",
            "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        }
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


def _run_python_adapter_test(
    project: str,
    adapter_path: Path,
    vectors_path: Path,
    python_bin: Optional[str],
) -> Dict[str, Any]:
    """Execute Python adapter self-test and cross-check vectors fixture when exported."""
    t0 = time.perf_counter()
    if python_bin is None:
        return {
            "project": project,
            "kind": "python",
            "tool": "python3",
            "adapter_path": str(adapter_path),
            "status": "SKIPPED_MISSING_TOOL",
            "executed": False,
            "passed": None,
            "detail": "python3 not found in PATH",
            "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        }

    cmd = [python_bin, str(adapter_path)]
    rc, stdout, stderr, err = _run_subprocess(cmd, timeout_s=30.0)
    if err is not None or rc != 0:
        return {
            "project": project,
            "kind": "python",
            "tool": "python3",
            "adapter_path": str(adapter_path),
            "command": " ".join(cmd),
            "exit_code": rc,
            "status": "FAIL",
            "executed": True,
            "passed": False,
            "detail": err or _truncate_output(stderr or stdout or "python adapter failed"),
            "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        }

    summary = _truncate_output(stdout, limit=200) or "ok"
    if vectors_path.is_file():
        v_cmd = [python_bin, "-c", _PYTHON_VECTOR_HARNESS, str(adapter_path), str(vectors_path)]
        v_rc, v_out, v_err, v_exc = _run_subprocess(v_cmd, timeout_s=30.0)
        if v_exc is not None or v_rc != 0:
            return {
                "project": project,
                "kind": "python",
                "tool": "python3",
                "adapter_path": str(adapter_path),
                "command": " ".join(cmd),
                "exit_code": v_rc,
                "status": "FAIL",
                "executed": True,
                "passed": False,
                "detail": v_exc or _truncate_output(v_err or v_out or "python vector harness failed"),
                "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
            }
        if v_out.strip():
            summary = f"{summary}; {v_out.strip()}"

    return {
        "project": project,
        "kind": "python",
        "tool": "python3",
        "adapter_path": str(adapter_path),
        "command": " ".join(cmd),
        "exit_code": 0,
        "status": "PASS",
        "executed": True,
        "passed": True,
        "summary": summary,
        "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
    }


def _run_ts_adapter_test(
    project: str,
    adapter_path: Path,
    vectors_path: Path,
    node_bin: Optional[str],
) -> Dict[str, Any]:
    """Execute TypeScript adapter via `node --experimental-strip-types`."""
    t0 = time.perf_counter()
    if node_bin is None:
        return {
            "project": project,
            "kind": "typescript",
            "tool": "node",
            "adapter_path": str(adapter_path),
            "status": "SKIPPED_MISSING_TOOL",
            "executed": False,
            "passed": None,
            "detail": "node not found in PATH",
            "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        }

    probe_rc, _, probe_err, probe_exc = _run_subprocess(
        [node_bin, "--experimental-strip-types", "-e", "process.exit(0)"],
        timeout_s=15.0,
    )
    if probe_exc is not None:
        return {
            "project": project,
            "kind": "typescript",
            "tool": "node",
            "adapter_path": str(adapter_path),
            "status": "SKIPPED_MISSING_TOOL",
            "executed": False,
            "passed": None,
            "detail": probe_exc,
            "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        }
    if probe_rc != 0 and any(
        tok in probe_err.lower() for tok in ("bad option", "unknown option", "unrecognized")
    ):
        return {
            "project": project,
            "kind": "typescript",
            "tool": "node",
            "adapter_path": str(adapter_path),
            "status": "SKIPPED_UNSUPPORTED_TOOL",
            "executed": False,
            "passed": None,
            "detail": _truncate_output(probe_err or "node lacks --experimental-strip-types"),
            "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        }

    vec_arg = str(vectors_path) if vectors_path.is_file() else ""
    cmd = [
        node_bin,
        "--experimental-strip-types",
        "--input-type=module",
        "-e",
        _NODE_TS_HARNESS,
        str(adapter_path),
        vec_arg,
    ]
    rc, stdout, stderr, err = _run_subprocess(cmd, timeout_s=30.0)
    if err is not None or rc != 0:
        return {
            "project": project,
            "kind": "typescript",
            "tool": "node",
            "adapter_path": str(adapter_path),
            "command": f"{node_bin} --experimental-strip-types {adapter_path}",
            "exit_code": rc,
            "status": "FAIL",
            "executed": True,
            "passed": False,
            "detail": err or _truncate_output(stderr or stdout or "node TS adapter failed"),
            "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        }

    return {
        "project": project,
        "kind": "typescript",
        "tool": "node",
        "adapter_path": str(adapter_path),
        "command": f"{node_bin} --experimental-strip-types {adapter_path}",
        "exit_code": 0,
        "status": "PASS",
        "executed": True,
        "passed": True,
        "summary": _truncate_output(stdout, limit=200) or "ok",
        "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
    }


def _run_elixir_vectors_script(
    repo_root: Path,
    elixir_script: Path,
    elixir_bin: Optional[str],
) -> Dict[str, Any]:
    """Execute `elixir scripts/verify_elixir_blackboard_vectors.exs` if present."""
    t0 = time.perf_counter()
    if not elixir_script.is_file():
        return {
            "project": "elixir_vectors",
            "kind": "elixir",
            "tool": "elixir",
            "adapter_path": str(elixir_script),
            "status": "SKIPPED_MISSING_SCRIPT",
            "executed": False,
            "passed": None,
            "detail": f"{ELIXIR_VECTORS_SCRIPT_RELPATH} not present",
            "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        }
    if elixir_bin is None:
        return {
            "project": "elixir_vectors",
            "kind": "elixir",
            "tool": "elixir",
            "adapter_path": str(elixir_script),
            "status": "SKIPPED_MISSING_TOOL",
            "executed": False,
            "passed": None,
            "detail": "elixir not found in PATH",
            "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        }

    cmd = [elixir_bin, str(elixir_script)]
    rc, stdout, stderr, err = _run_subprocess(cmd, cwd=repo_root, timeout_s=60.0)
    if err is not None or rc != 0:
        return {
            "project": "elixir_vectors",
            "kind": "elixir",
            "tool": "elixir",
            "adapter_path": str(elixir_script),
            "command": " ".join(cmd),
            "exit_code": rc,
            "status": "FAIL",
            "executed": True,
            "passed": False,
            "detail": err or _truncate_output(stderr or stdout or "elixir vector check failed"),
            "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        }

    return {
        "project": "elixir_vectors",
        "kind": "elixir",
        "tool": "elixir",
        "adapter_path": str(elixir_script),
        "command": " ".join(cmd),
        "exit_code": 0,
        "status": "PASS",
        "executed": True,
        "passed": True,
        "summary": _truncate_output(stdout, limit=200) or "ok",
        "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
    }


def run_adapter_executions(
    repo_root: Path,
    fleet_root: Path,
    vectors_path: Path,
    adapter_report: Mapping[str, Any],
    *,
    tool_overrides: Optional[Mapping[str, Optional[str]]] = None,
) -> Dict[str, Any]:
    """Run real cross-language adapter checks when runtime tools exist."""
    t0 = time.perf_counter()
    adapter_by_project: Dict[str, Mapping[str, Any]] = {
        str(entry["project"]): entry for entry in adapter_report.get("adapters", [])
    }

    rustc_bin = _resolve_tool("rustc", tool_overrides)
    cargo_bin = _resolve_tool("cargo", tool_overrides)
    python_bin = _resolve_tool("python3", tool_overrides)
    node_bin = _resolve_tool("node", tool_overrides)
    elixir_bin = _resolve_tool("elixir", tool_overrides)

    results: List[Dict[str, Any]] = []

    def _adapter_file_for(project: str, kind: str, tool: str) -> Optional[Path]:
        entry = adapter_by_project.get(project)
        rel = entry.get("adapter_relpath") if entry else None
        if not entry or not entry.get("passed") or not rel:
            results.append(
                {
                    "project": project,
                    "kind": kind,
                    "tool": tool,
                    "adapter_path": str(fleet_root / project / rel) if rel else None,
                    "status": "SKIPPED_INVALID_ADAPTER",
                    "executed": False,
                    "passed": None,
                    "detail": f"structural check status={entry.get('status') if entry else 'UNKNOWN'}",
                    "elapsed_ms": 0.0,
                }
            )
            return None
        return Path(entry["repo_root"]) / str(rel)

    for project in RUST_ADAPTER_PROJECTS:
        adapter_path = _adapter_file_for(project, "rust", "rustc")
        if adapter_path is not None:
            results.append(
                _run_rust_adapter_test(
                    project,
                    adapter_path,
                    rustc_bin,
                    cargo_bin=cargo_bin,
                    repo_root=fleet_root / project,
                )
            )

    for project in PYTHON_ADAPTER_PROJECTS:
        adapter_path = _adapter_file_for(project, "python", "python3")
        if adapter_path is not None:
            results.append(_run_python_adapter_test(project, adapter_path, vectors_path, python_bin))

    for project in TS_ADAPTER_PROJECTS:
        adapter_path = _adapter_file_for(project, "typescript", "node")
        if adapter_path is not None:
            results.append(_run_ts_adapter_test(project, adapter_path, vectors_path, node_bin))

    elixir_script = repo_root / ELIXIR_VECTORS_SCRIPT_RELPATH
    results.append(_run_elixir_vectors_script(repo_root, elixir_script, elixir_bin))

    executed_count = sum(1 for r in results if r.get("executed"))
    passed_count = sum(1 for r in results if r.get("status") == "PASS")
    failed_count = sum(1 for r in results if r.get("status") == "FAIL")
    skipped_count = sum(1 for r in results if str(r.get("status", "")).startswith("SKIPPED_"))

    if failed_count > 0:
        exec_status = "FAIL"
    elif executed_count == 0:
        exec_status = "SKIPPED_NO_ADAPTERS_EXECUTED"
    elif passed_count > 0:
        exec_status = "PASS"
    else:
        exec_status = "FAIL"

    return {
        "status": exec_status,
        "tools": {
            "rustc": rustc_bin,
            "cargo": cargo_bin,
            "python3": python_bin,
            "node": node_bin,
            "elixir": elixir_bin,
        },
        "checks_total": len(results),
        "executed_count": executed_count,
        "passed_count": passed_count,
        "failed_count": failed_count,
        "skipped_count": skipped_count,
        "results": results,
        "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
    }


def run_fleet_verification(
    repo_root: Path,
    fleet_root: Path,
    vectors_path: Path,
    *,
    vectors_only: bool = False,
    run_adapters: bool = False,
) -> Dict[str, Any]:
    """Run full fleet validation: vectors fixture + 10 cross-project adapters (+ optional runtime execution)."""
    t0 = time.perf_counter()
    vec_report = verify_vectors_file(vectors_path)
    adapter_exec_report: Optional[Dict[str, Any]] = None
    if vectors_only:
        adapter_report: Optional[Dict[str, Any]] = None
        all_ok = vec_report["status"] == "PASS"
    else:
        adapter_report = check_fleet_adapters(fleet_root)
        all_ok = vec_report["status"] == "PASS" and adapter_report["status"] == "PASS"
        if run_adapters:
            adapter_exec_report = run_adapter_executions(
                repo_root=repo_root,
                fleet_root=fleet_root,
                vectors_path=vectors_path,
                adapter_report=adapter_report,
            )
            all_ok = all_ok and adapter_exec_report["status"] == "PASS"

    mode = "vectors-only" if vectors_only else ("fleet-run-adapters" if run_adapters else "fleet")
    report: Dict[str, Any] = {
        "schema": SCHEMA_VERSION,
        "mode": mode,
        "status": "PASS" if all_ok else "FAIL",
        "standing": HONEST_STANDING if all_ok else "BLOCKED",
        "ga_eligible": GA_ELIGIBLE,
        "wasm_strip_role": WASM_STRIP_ROLE,
        "refusal_code": REFUSAL_CODE_HEX,
        "refusal_code_u16": REFUSAL_CODE_INT,
        "header_bytes": AOSL_HEADER_BYTES,
        "companion_frame_sizes": {
            "aoq1_v4_header": AOQ1_V4_HEADER_BYTES,
            "pccf_v2": PCCF_V2_BYTES,
            "aod2_footer": AOD2_FOOTER_BYTES,
        },
        "repo_root": str(repo_root),
        "vectors": vec_report,
        "adapters": adapter_report,
        "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
    }
    if run_adapters:
        report["adapter_executions"] = adapter_exec_report
    return report


def _expect_eb10(case_name: str, fn: Any) -> Dict[str, Any]:
    """Execute callable expecting AoslValidationError with code == 0xEB10."""
    try:
        res = fn()
    except AoslValidationError as exc:
        passed = exc.code == REFUSAL_CODE_INT
        return {
            "case": case_name,
            "expected": "0xEB10",
            "passed": passed,
            "reason": exc.reason,
            "detail": str(exc),
        }
    except Exception as exc:  # pragma: no cover - wrong exception class must fail test
        return {
            "case": case_name,
            "expected": "0xEB10",
            "passed": False,
            "reason": f"wrong_exception:{type(exc).__name__}",
            "detail": str(exc),
        }
    return {
        "case": case_name,
        "expected": "0xEB10",
        "passed": False,
        "reason": "unexpected_admit",
        "detail": f"admitted unexpectedly: {res!r}",
    }


def _raw_with(
    *,
    magic: bytes = AOSL_MAGIC,
    flags: int = FLAG_ARROW_SLAB,
    offset_bytes: int = 192,
    payload_len: int = 4096,
    alignment_bytes: int = AOSL_ALIGNMENT_BYTES,
    reserved: bytes = AOSL_RESERVED_ZERO,
) -> bytes:
    return struct.pack(
        "<4sIQQQ32s",
        magic,
        flags,
        offset_bytes,
        payload_len,
        alignment_bytes,
        reserved,
    )


def run_self_test() -> Dict[str, Any]:
    """Adversarial self-test suite verifying positive roundtrips and every 0xEB10 mutation."""
    t0 = time.perf_counter()
    checks: List[Dict[str, Any]] = []

    # 1. Companion frame size invariants (exact 64B multiples)
    companion_ok = (
        AOSL_STRUCT.size == 64
        and AOQ1_V4_HEADER_BYTES == 192
        and AOQ1_V4_HEADER_BYTES == 3 * 64
        and PCCF_V2_BYTES == 768
        and PCCF_V2_BYTES == 12 * 64
        and AOD2_FOOTER_BYTES == 4800
        and AOD2_FOOTER_BYTES == 75 * 64
        and GA_ELIGIBLE is False
        and HONEST_STANDING == "PARTIAL_ALIVE"
    )
    checks.append(
        {
            "case": "companion_frame_sizes_and_standing",
            "expected": "OK",
            "passed": companion_ok,
        }
    )

    # 2. Positive roundtrip boundary tests
    positive_cases: Tuple[Tuple[str, int, int], ...] = (
        ("pos_zero_offset_min_len", 0, 1),
        ("pos_aoq1_offset_4k_len", 192, 4096),
        ("pos_pccf_offset_aod2_len", 768, 4800),
        ("pos_max_aligned_offset_max_nonoverflow_len", U64_MAX - 63, 63),
        ("pos_offset_64_max_nonoverflow_len", 64, U64_MAX - 64),
        ("pos_offset_0_max_u64_len", 0, U64_MAX),
    )
    for name, off, plen in positive_cases:
        try:
            encoded = encode_aosl_header(off, plen)
            decoded = decode_aosl_header(encoded)
            ok = (
                len(encoded) == 64
                and decoded.magic == b"AOSL"
                and decoded.flags == 1
                and decoded.offset_bytes == off
                and decoded.payload_len == plen
                and decoded.alignment_bytes == 64
                and decoded.reserved == AOSL_RESERVED_ZERO
            )
            checks.append({"case": name, "expected": "OK", "passed": ok})
        except Exception as exc:
            checks.append({"case": name, "expected": "OK", "passed": False, "detail": str(exc)})

    # 3. Exhaustive 0xEB10 wire mutations (decode + validate)
    wire_mutations: List[Tuple[str, bytes]] = [
        ("bad_magic_xxxx", _raw_with(magic=b"XXXX")),
        ("bad_magic_lowercase", _raw_with(magic=b"aosl")),
        ("bad_magic_partial_null", _raw_with(magic=b"AOS\x00")),
        ("bad_magic_all_zeros", _raw_with(magic=b"\x00\x00\x00\x00")),
        ("flags_zero", _raw_with(flags=0)),
        ("flags_bit1_only", _raw_with(flags=2)),
        ("flags_extra_bit_3", _raw_with(flags=3)),
        ("flags_high_bit_with_slab", _raw_with(flags=0x80000001)),
        ("flags_all_ones", _raw_with(flags=U32_MAX)),
        ("offset_unaligned_1", _raw_with(offset_bytes=1)),
        ("offset_unaligned_32", _raw_with(offset_bytes=32)),
        ("offset_unaligned_63", _raw_with(offset_bytes=63)),
        ("offset_unaligned_65", _raw_with(offset_bytes=65)),
        ("payload_len_zero", _raw_with(payload_len=0)),
        ("offset_len_overflow_by_1", _raw_with(offset_bytes=U64_MAX - 63, payload_len=64)),
        ("offset_len_overflow_max_u64", _raw_with(offset_bytes=U64_MAX - 63, payload_len=U64_MAX)),
        ("offset_len_overflow_half_u64", _raw_with(offset_bytes=1 << 63, payload_len=1 << 63)),
        ("alignment_zero", _raw_with(alignment_bytes=0)),
        ("alignment_32", _raw_with(alignment_bytes=32)),
        ("alignment_63", _raw_with(alignment_bytes=63)),
        ("alignment_128", _raw_with(alignment_bytes=128)),
        ("alignment_u64_max", _raw_with(alignment_bytes=U64_MAX)),
        ("reserved_all_ff", _raw_with(reserved=b"\xff" * 32)),
        ("len_empty_0", b""),
        ("len_short_63", _raw_with()[:63]),
        ("len_long_65", _raw_with() + b"\x00"),
        ("len_double_128", _raw_with() + _raw_with()),
    ]
    # Exhaustive byte-by-byte mutation across all 32 reserved tail bytes [32..64)
    for r_idx in range(AOSL_RESERVED_LEN):
        res_buf = bytearray(AOSL_RESERVED_ZERO)
        res_buf[r_idx] = 0x01
        wire_mutations.append((f"reserved_byte_{32 + r_idx}_nonzero", _raw_with(reserved=bytes(res_buf))))

    for case_name, raw_mut in wire_mutations:
        checks.append(_expect_eb10(f"decode_{case_name}", lambda b=raw_mut: decode_aosl_header(b)))

    # 4. Encode-time validation & type/range 0xEB10 mutations
    encode_mutations: List[Tuple[str, Any]] = [
        ("encode_bad_magic", lambda: encode_aosl_header(64, 64, magic=b"NOPE")),
        ("encode_flags_zero", lambda: encode_aosl_header(64, 64, flags=0)),
        ("encode_flags_extra", lambda: encode_aosl_header(64, 64, flags=3)),
        ("encode_flags_bool", lambda: encode_aosl_header(64, 64, flags=True)),  # type: ignore[arg-type]
        ("encode_offset_unaligned", lambda: encode_aosl_header(32, 64)),
        ("encode_offset_negative", lambda: encode_aosl_header(-64, 64)),
        ("encode_offset_overflow_u64", lambda: encode_aosl_header(U64_MAX + 1, 64)),
        ("encode_payload_zero", lambda: encode_aosl_header(64, 0)),
        ("encode_payload_negative", lambda: encode_aosl_header(64, -1)),
        ("encode_offset_plus_len_overflow", lambda: encode_aosl_header(U64_MAX - 63, 64)),
        ("encode_bad_alignment", lambda: encode_aosl_header(64, 64, alignment_bytes=32)),
        ("encode_reserved_short", lambda: encode_aosl_header(64, 64, reserved=b"\x00" * 31)),
        ("encode_reserved_nonzero", lambda: encode_aosl_header(64, 64, reserved=b"\x00" * 31 + b"\x01")),
    ]
    for case_name, fn in encode_mutations:
        checks.append(_expect_eb10(case_name, fn))

    # 5. Anti-vacuity checks for vector fixture & adapter structural verifiers
    tmp = tempfile.mkdtemp(prefix="aosl_fleet_selftest_")
    try:
        tmp_path = Path(tmp)

        # Synthetic valid fixture passes
        valid_hex = encode_aosl_header(192, 4096).hex()
        bad_magic_hex = _raw_with(magic=b"XXXX").hex()
        clean_fixture = {
            "schema": EXPECTED_VECTORS_SCHEMA,
            "standing": HONEST_STANDING,
            "ga_eligible": False,
            "header_bytes": 64,
            "alignment_bytes": 64,
            "magic_ascii": "AOSL",
            "flag_arrow_slab": 1,
            "refusal_code": "0xEB10",
            "refusal_code_u16": 60176,
            "struct_pack_format": AOSL_FORMAT,
            "companion_frame_sizes": {
                "aoq1_v4_header": 192,
                "pccf_v2": 768,
                "aod2_footer": 4800,
            },
            "note": "wasm-strip is density only (never secrecy).",
            "vectors": [
                {
                    "id": "pos_1",
                    "expected": "OK",
                    "magic": "AOSL",
                    "flags": 1,
                    "offset_bytes": 192,
                    "payload_len": 4096,
                    "alignment_bytes": 64,
                    "reserved_hex": "00" * 32,
                    "header_hex": valid_hex,
                },
                {
                    "id": "neg_1",
                    "expected": "0xEB10",
                    "magic": "XXXX",
                    "flags": 1,
                    "offset_bytes": 192,
                    "payload_len": 4096,
                    "alignment_bytes": 64,
                    "reserved_hex": "00" * 32,
                    "header_hex": bad_magic_hex,
                },
            ],
        }
        good_vec_path = tmp_path / "good_vectors.json"
        good_vec_path.write_text(json.dumps(clean_fixture), encoding="utf-8")
        good_vec_res = verify_vectors_file(good_vec_path)
        checks.append(
            {
                "case": "antivacuity_synthetic_vectors_pass",
                "expected": "PASS",
                "passed": good_vec_res["status"] == "PASS",
            }
        )

        # Tampered hex byte must fail
        tampered = json.loads(json.dumps(clean_fixture))
        tampered["vectors"][0]["header_hex"] = "00" + valid_hex[2:]
        tampered_path = tmp_path / "tampered_vectors.json"
        tampered_path.write_text(json.dumps(tampered), encoding="utf-8")
        tampered_res = verify_vectors_file(tampered_path)
        checks.append(
            {
                "case": "antivacuity_tampered_vector_hex_fails",
                "expected": "FAIL",
                "passed": tampered_res["status"] == "FAIL",
            }
        )

        # ga_eligible = true must fail
        ga_true = json.loads(json.dumps(clean_fixture))
        ga_true["ga_eligible"] = True
        ga_true_path = tmp_path / "ga_true_vectors.json"
        ga_true_path.write_text(json.dumps(ga_true), encoding="utf-8")
        ga_true_res = verify_vectors_file(ga_true_path)
        checks.append(
            {
                "case": "antivacuity_ga_eligible_true_fails",
                "expected": "FAIL",
                "passed": ga_true_res["status"] == "FAIL",
            }
        )

        # bool-is-int guard: flag_arrow_slab = true must fail (Python True == 1)
        bool_flag = json.loads(json.dumps(clean_fixture))
        bool_flag["flag_arrow_slab"] = True
        bool_flag_path = tmp_path / "bool_flag_vectors.json"
        bool_flag_path.write_text(json.dumps(bool_flag), encoding="utf-8")
        bool_flag_res = verify_vectors_file(bool_flag_path)
        checks.append(
            {
                "case": "antivacuity_bool_flag_arrow_slab_fails",
                "expected": "FAIL",
                "passed": bool_flag_res["status"] == "FAIL",
            }
        )

        # bool-is-int guard in vector field: flags = true must fail
        bool_vec_flag = json.loads(json.dumps(clean_fixture))
        bool_vec_flag["vectors"][0]["flags"] = True
        bool_vec_flag_path = tmp_path / "bool_vec_flag_vectors.json"
        bool_vec_flag_path.write_text(json.dumps(bool_vec_flag), encoding="utf-8")
        bool_vec_flag_res = verify_vectors_file(bool_vec_flag_path)
        checks.append(
            {
                "case": "antivacuity_bool_vector_flags_fails",
                "expected": "FAIL",
                "passed": bool_vec_flag_res["status"] == "FAIL",
            }
        )

        # Adapter structural checker anti-vacuity
        fake_fleet = tmp_path / "fleet"
        (fake_fleet / "planlaw" / "crates" / "planlaw-arrow" / "src").mkdir(parents=True)
        (fake_fleet / "planlaw" / "crates" / "planlaw-arrow" / "src" / "aosl.rs").write_text(
            "use crate::CacheLine;\n// AOSL 64 0xEB10 offset_bytes payload_len alignment_bytes\n",
            encoding="utf-8",
        )
        ok_planlaw = check_single_project_adapter(fake_fleet, "planlaw")
        crate_skip_res = _run_rust_adapter_test(
            "planlaw",
            fake_fleet / "planlaw" / "crates" / "planlaw-arrow" / "src" / "aosl.rs",
            rustc_bin=None,
            cargo_bin=None,
            repo_root=fake_fleet / "planlaw",
        )
        checks.append(
            {
                "case": "antivacuity_planlaw_aosl_crate_path_and_skip_bare_rustc",
                "expected": "PASS",
                "passed": (
                    ok_planlaw["passed"] is True
                    and ok_planlaw["adapter_relpath"] == "crates/planlaw-arrow/src/aosl.rs"
                    and crate_skip_res["status"] == "SKIPPED_CRATE_IMPORTS"
                ),
            }
        )

        (fake_fleet / "cgap" / "adapters").mkdir(parents=True)
        (fake_fleet / "cgap" / "adapters" / "arrow_blackboard.py").write_text(
            "AOSL 64 0xEB10 offset_bytes payload_len alignment_bytes\n",
            encoding="utf-8",
        )
        ok_adapter = check_single_project_adapter(fake_fleet, "cgap")
        checks.append(
            {
                "case": "antivacuity_valid_adapter_passes",
                "expected": "PASS",
                "passed": ok_adapter["passed"] is True,
            }
        )

        (fake_fleet / "stardf" / "adapters").mkdir(parents=True)
        (fake_fleet / "stardf" / "adapters" / "arrow_blackboard.rs").write_text(
            "// missing refusal code and fields\npub const MAGIC: &[u8; 4] = b\"AOSL\";\n",
            encoding="utf-8",
        )
        bad_adapter = check_single_project_adapter(fake_fleet, "stardf")
        checks.append(
            {
                "case": "antivacuity_incomplete_adapter_fails",
                "expected": "FAIL",
                "passed": bad_adapter["passed"] is False and bad_adapter["status"] == "INVALID_ADAPTER",
            }
        )

        missing_adapter = check_single_project_adapter(fake_fleet, "strata")
        checks.append(
            {
                "case": "antivacuity_missing_adapter_fails",
                "expected": "FAIL",
                "passed": missing_adapter["passed"] is False and missing_adapter["status"] == "MISSING_REPO",
            }
        )

        # --run-adapters anti-vacuity checks (missing tools, passing python, failing python)
        (fake_fleet / "cgap" / "adapters" / "arrow_blackboard.py").write_text(
            '"""AOSL 64 0xEB10 offset_bytes payload_len alignment_bytes"""\nprint("ok")\n',
            encoding="utf-8",
        )
        synth_repo = tmp_path / "affidavit_synth"
        synth_repo.mkdir(parents=True)
        synth_report = check_fleet_adapters(fake_fleet, projects=("cgap", "stardf", "strata"))

        missing_tools_exec = run_adapter_executions(
            repo_root=synth_repo,
            fleet_root=fake_fleet,
            vectors_path=good_vec_path,
            adapter_report=synth_report,
            tool_overrides={"rustc": None, "cargo": None, "python3": None, "node": None, "elixir": None},
        )
        checks.append(
            {
                "case": "antivacuity_run_adapters_missing_tools_skip_honestly",
                "expected": "SKIPPED_NO_ADAPTERS_EXECUTED",
                "passed": (
                    missing_tools_exec["status"] == "SKIPPED_NO_ADAPTERS_EXECUTED"
                    and missing_tools_exec["executed_count"] == 0
                    and missing_tools_exec["skipped_count"] == missing_tools_exec["checks_total"]
                ),
            }
        )

        py_pass_exec = run_adapter_executions(
            repo_root=synth_repo,
            fleet_root=fake_fleet,
            vectors_path=good_vec_path,
            adapter_report=synth_report,
            tool_overrides={"rustc": None, "cargo": None, "python3": sys.executable, "node": None, "elixir": None},
        )
        cgap_pass_row = next((r for r in py_pass_exec["results"] if r["project"] == "cgap"), {})
        checks.append(
            {
                "case": "antivacuity_run_adapters_python_pass",
                "expected": "PASS",
                "passed": (
                    py_pass_exec["status"] == "PASS"
                    and py_pass_exec["executed_count"] == 1
                    and cgap_pass_row.get("status") == "PASS"
                ),
            }
        )

        # Mutate synthetic cgap adapter to exit non-zero -> must fail
        (fake_fleet / "cgap" / "adapters" / "arrow_blackboard.py").write_text(
            "# AOSL 64 0xEB10 offset_bytes payload_len alignment_bytes\nraise SystemExit(1)\n",
            encoding="utf-8",
        )
        py_fail_exec = run_adapter_executions(
            repo_root=synth_repo,
            fleet_root=fake_fleet,
            vectors_path=good_vec_path,
            adapter_report=synth_report,
            tool_overrides={"rustc": None, "cargo": None, "python3": sys.executable, "node": None, "elixir": None},
        )
        cgap_fail_row = next((r for r in py_fail_exec["results"] if r["project"] == "cgap"), {})
        checks.append(
            {
                "case": "antivacuity_run_adapters_python_nonzero_fails",
                "expected": "FAIL",
                "passed": (
                    py_fail_exec["status"] == "FAIL"
                    and py_fail_exec["failed_count"] == 1
                    and cgap_fail_row.get("status") == "FAIL"
                ),
            }
        )
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    all_passed = all(bool(c.get("passed")) for c in checks)
    return {
        "schema": SCHEMA_VERSION,
        "mode": "self-test",
        "status": "PASS" if all_passed else "FAIL",
        "standing": HONEST_STANDING if all_passed else "BLOCKED",
        "ga_eligible": GA_ELIGIBLE,
        "cases_total": len(checks),
        "cases_passed": sum(1 for c in checks if c.get("passed")),
        "cases_failed": sum(1 for c in checks if not c.get("passed")),
        "checks": checks,
        "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
    }


def _print_human_selftest(report: Mapping[str, Any]) -> None:
    print(
        f"verify_arrow_blackboard_fleet --self-test: {report['status']} "
        f"({report['cases_passed']}/{report['cases_total']} passed, "
        f"standing={report['standing']}, ga_eligible={report['ga_eligible']}, "
        f"elapsed_ms={report['elapsed_ms']})"
    )
    for c in report["checks"]:
        if not c["passed"]:
            print(f"  [FAIL] {c['case']} -> expected {c['expected']}: {c.get('detail', '')}")


def _print_human_fleet(report: Mapping[str, Any]) -> None:
    vec = report["vectors"]
    adp = report["adapters"]
    print(
        f"verify_arrow_blackboard_fleet: {report['status']} "
        f"(standing={report['standing']}, ga_eligible={report['ga_eligible']}, "
        f"vectors={vec['passed_count']}/{vec['vectors_total']} "
        f"[pos={vec['positive_count']}, neg={vec['negative_count']}], "
        f"elapsed_ms={report['elapsed_ms']})"
    )
    for err in vec.get("errors", []):
        print(f"  [VECTOR FAIL] {err}")
    if adp is not None:
        print(
            f"  adapters: {adp['present_count']}/{adp['required_count']} present "
            f"(fleet_root={adp['fleet_root']})"
        )
        for item in adp["adapters"]:
            mark = "OK" if item["passed"] else "FAIL"
            path_disp = item["adapter_relpath"] or "-"
            extra = "" if item["passed"] else f" missing={item['missing_markers']}"
            print(f"    [{mark}] {item['project']:10s} {item['status']:16s} {path_disp}{extra}")
    exec_rep = report.get("adapter_executions")
    if exec_rep is not None:
        print(
            f"  adapter_executions: {exec_rep['status']} "
            f"(passed={exec_rep['passed_count']}, failed={exec_rep['failed_count']}, "
            f"skipped={exec_rep['skipped_count']}, total={exec_rep['checks_total']}, "
            f"elapsed_ms={exec_rep['elapsed_ms']})"
        )
        for item in exec_rep["results"]:
            st = item["status"]
            mark = "OK" if st == "PASS" else ("SKIP" if st.startswith("SKIPPED_") else "FAIL")
            info = (item.get("summary") or item.get("detail") or "").splitlines()[0] if (item.get("summary") or item.get("detail")) else ""
            print(
                f"    [{mark:4s}] {item['project']:14s} {item['tool']:8s} {st:24s} {info}"
            )


def main(argv: Optional[Sequence[str]] = None) -> int:
    default_repo_root = Path(__file__).resolve().parent.parent
    default_fleet_root = default_repo_root.parent
    default_vectors = default_repo_root / "fixtures" / "arrow_blackboard_vectors.json"

    ap = argparse.ArgumentParser(
        description=(
            "Validate canonical 64-byte AOSL Arrow Blackboard headers, "
            "fixtures/arrow_blackboard_vectors.json, and cross-project fleet adapters."
        )
    )
    ap.add_argument(
        "--root",
        type=Path,
        default=default_repo_root,
        help="Affidavit repository root (default: parent of scripts/)",
    )
    ap.add_argument(
        "--fleet-root",
        type=Path,
        default=default_fleet_root,
        help="Parent directory containing sibling project repositories",
    )
    ap.add_argument(
        "--vectors",
        type=Path,
        default=None,
        help="Path to arrow_blackboard_vectors.json (default: <root>/fixtures/arrow_blackboard_vectors.json)",
    )
    ap.add_argument(
        "--vectors-only",
        action="store_true",
        help="Validate vectors fixture without requiring all 10 sibling adapters",
    )
    ap.add_argument(
        "--run-adapters",
        action="store_true",
        help=(
            "Execute real cross-language adapter checks when tools exist "
            "(rustc --test, python3, node --experimental-strip-types, elixir)"
        ),
    )
    ap.add_argument(
        "--self-test",
        action="store_true",
        help="Run self-test verifying every 0xEB10 mutation rejects",
    )
    ap.add_argument(
        "--json",
        action="store_true",
        help="Emit machine-readable JSON report",
    )
    args = ap.parse_args(argv)

    if args.self_test:
        report = run_self_test()
        if args.json:
            print(json.dumps(report, indent=2))
        else:
            _print_human_selftest(report)
        return 0 if report["status"] == "PASS" else 2

    if args.vectors_only and args.run_adapters:
        ap.error("--run-adapters cannot be combined with --vectors-only")

    repo_root = args.root.resolve()
    fleet_root = args.fleet_root.resolve()
    vectors_path = (
        args.vectors.resolve()
        if args.vectors is not None
        else (repo_root / "fixtures" / "arrow_blackboard_vectors.json")
    )
    if args.vectors is None and repo_root == default_repo_root:
        vectors_path = default_vectors

    report = run_fleet_verification(
        repo_root=repo_root,
        fleet_root=fleet_root,
        vectors_path=vectors_path,
        vectors_only=args.vectors_only,
        run_adapters=args.run_adapters,
    )
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        _print_human_fleet(report)
    return 0 if report["status"] == "PASS" else 2


if __name__ == "__main__":
    raise SystemExit(main())
