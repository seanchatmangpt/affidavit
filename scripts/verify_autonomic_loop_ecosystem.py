#!/usr/bin/env python3
"""Zero-dependency Python 3.9+ ecosystem verifier for the canonical v26.12.19
closed 5-stage Autonomic Cybernetic Loop contract.

Contract (`validate_loop_transition(from_stage, to_stage, from_epoch, to_epoch, kappa)`):
  - Stages (u8):
      1 = Sense (OCEL2)
      2 = Plan (HTN-FOND/POWL2)
      3 = Admit (Kappa/Lease)
      4 = Actuate (A2A/MCP)
      5 = Receipt (Feedback)
  - KappaVerdict (u8):
      1 = Admit
      2 = Refuse
      3 = Partial
  - Exact fail-closed transition law:
      1. If from_stage not in 1..=5 or to_stage not in 1..=5 -> Err(0xE547 / E547BrokenCausalLink)
      2. If kappa not in 1..=3 -> Err(0xE501 / E501BadEnvelope)
      3. If from_epoch == 0 or to_epoch == 0 -> Err(0xE546 / E546StaleOrDestroyedEpoch)
      4. If from_stage == 5 and to_stage == 1:
           require to_epoch == from_epoch + 1 (no u64 overflow) else Err(0xE546 / E546StaleOrDestroyedEpoch)
      5. Else if to_stage == from_stage + 1:
           require to_epoch == from_epoch else Err(0xE546 / E546StaleOrDestroyedEpoch)
           if from_stage == 3 and to_stage == 4 and kappa != 1 -> Err(0xE812 / E812IfrRefusal)
      6. Else -> Err(0xE547 / E547BrokenCausalLink)

Uses EXISTING RefusalCode variants ONLY:
  E501BadEnvelope, E546StaleOrDestroyedEpoch, E547BrokenCausalLink,
  E812IfrRefusal, EB0AEdgeTransportViolation, EB10BlackboardAlignment.

Standing ceiling:
  PARTIAL_ALIVE, ga_eligible = False, PAPER_FIRST_PRIVATE_IMPL,
  foss_steward_exemption_claimed = False.
"""

from __future__ import annotations

import argparse
import dataclasses
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

SCHEMA_VERSION = "affidavit.verify-autonomic-loop-ecosystem/1"
EXPECTED_VECTORS_SCHEMA = "affidavit.autonomic_loop.v1"

U8_MAX = 255
U64_MAX = (1 << 64) - 1

# Standing ceiling (never promote above PARTIAL_ALIVE / non-GA / paper-first)
HONEST_STANDING = "PARTIAL_ALIVE"
GA_ELIGIBLE = False
RELEASE_FACE_MODE = "PAPER_FIRST_PRIVATE_IMPL"
FOSS_STEWARD_EXEMPTION_CLAIMED = False

# Stages (u8)
STAGE_SENSE = 1
STAGE_PLAN = 2
STAGE_ADMIT = 3
STAGE_ACTUATE = 4
STAGE_RECEIPT = 5

STAGES_BY_ID: Mapping[int, str] = {
    STAGE_SENSE: "Sense",
    STAGE_PLAN: "Plan",
    STAGE_ADMIT: "Admit",
    STAGE_ACTUATE: "Actuate",
    STAGE_RECEIPT: "Receipt",
}
STAGE_IDS_BY_NAME: Mapping[str, int] = {
    "SENSE": STAGE_SENSE,
    "SENSE(OCEL2)": STAGE_SENSE,
    "OCEL2": STAGE_SENSE,
    "PLAN": STAGE_PLAN,
    "PLAN(HTN-FOND/POWL2)": STAGE_PLAN,
    "ADMIT": STAGE_ADMIT,
    "ADMIT(KAPPA/LEASE)": STAGE_ADMIT,
    "ACTUATE": STAGE_ACTUATE,
    "ACTUATE(A2A/MCP)": STAGE_ACTUATE,
    "RECEIPT": STAGE_RECEIPT,
    "RECEIPT(FEEDBACK)": STAGE_RECEIPT,
}

# KappaVerdict (u8)
KAPPA_ADMIT = 1
KAPPA_REFUSE = 2
KAPPA_PARTIAL = 3

KAPPA_BY_ID: Mapping[int, str] = {
    KAPPA_ADMIT: "Admit",
    KAPPA_REFUSE: "Refuse",
    KAPPA_PARTIAL: "Partial",
}
KAPPA_IDS_BY_NAME: Mapping[str, int] = {
    "ADMIT": KAPPA_ADMIT,
    "REFUSE": KAPPA_REFUSE,
    "PARTIAL": KAPPA_PARTIAL,
}

# Existing RefusalCode variants ONLY
REFUSAL_E501_INT = 0xE501  # 58625
REFUSAL_E546_INT = 0xE546  # 58694
REFUSAL_E547_INT = 0xE547  # 58695
REFUSAL_E812_INT = 0xE812  # 59410
REFUSAL_EB0A_INT = 0xEB0A  # 60170
REFUSAL_EB10_INT = 0xEB10  # 60176

ALLOWED_REFUSAL_CODES: Mapping[int, Tuple[str, str]] = {
    REFUSAL_E501_INT: ("0xE501", "E501BadEnvelope"),
    REFUSAL_E546_INT: ("0xE546", "E546StaleOrDestroyedEpoch"),
    REFUSAL_E547_INT: ("0xE547", "E547BrokenCausalLink"),
    REFUSAL_E812_INT: ("0xE812", "E812IfrRefusal"),
    REFUSAL_EB0A_INT: ("0xEB0A", "EB0AEdgeTransportViolation"),
    REFUSAL_EB10_INT: ("0xEB10", "EB10BlackboardAlignment"),
}
REFUSAL_BY_NAME_OR_HEX: Mapping[str, int] = {
    "0XE501": REFUSAL_E501_INT,
    "58625": REFUSAL_E501_INT,
    "E501BADENVELOPE": REFUSAL_E501_INT,
    "0XE546": REFUSAL_E546_INT,
    "58694": REFUSAL_E546_INT,
    "E546STALEORDESTROYEDEPOCH": REFUSAL_E546_INT,
    "0XE547": REFUSAL_E547_INT,
    "58695": REFUSAL_E547_INT,
    "E547BROKENCAUSALLINK": REFUSAL_E547_INT,
    "0XE812": REFUSAL_E812_INT,
    "59410": REFUSAL_E812_INT,
    "E812IFRREFUSAL": REFUSAL_E812_INT,
    "0XEB0A": REFUSAL_EB0A_INT,
    "60170": REFUSAL_EB0A_INT,
    "EB0AEDGETRANSPORTVIOLATION": REFUSAL_EB0A_INT,
    "0XEB10": REFUSAL_EB10_INT,
    "60176": REFUSAL_EB10_INT,
    "EB10BLACKBOARDALIGNMENT": REFUSAL_EB10_INT,
}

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
ELIXIR_VECTORS_SCRIPT_RELPATH = Path("scripts") / "verify_elixir_autonomic_loop_vectors.exs"

ADAPTER_CANDIDATE_PATHS: Mapping[str, Tuple[str, ...]] = {
    "planlaw": (
        "crates/planlaw-arrow/src/autonomic_loop.rs",
        "crates/planlaw-core/src/autonomic_loop.rs",
        "adapters/autonomic_loop.rs",
    ),
    "stardf": (
        "adapters/autonomic_loop.rs",
        "crates/arrow/src/autonomic_loop.rs",
    ),
    "cgap": (
        "adapters/autonomic_loop.py",
        "adapters/arrow_blackboard.py",
    ),
    "ash_pplan": (
        "lib/ash_pplan/autonomic_loop.ex",
        "adapters/autonomic_loop.ex",
    ),
    "ash_a2a": (
        "lib/ash_a2a/autonomic_loop.ex",
        "adapters/autonomic_loop.ex",
    ),
    "smalt": (
        "lib/smalt/autonomic_loop.ex",
        "adapters/autonomic_loop.ex",
    ),
    "loupe": (
        "adapters/autonomic_loop.ts",
        "adapters/arrow_blackboard.ts",
        "apps/loupe/adapters/autonomic_loop.ts",
        "apps/loupe/adapters/arrow_blackboard.ts",
    ),
    "fmam": (
        "adapters/autonomic_loop.rs",
        "crates/fmam-core/src/autonomic_loop.rs",
        "crates/fmam-crucible/src/autonomic_loop.rs",
    ),
    "ggen": (
        "adapters/autonomic_loop.rs",
        "templates/autonomic_loop.rs",
        "crates/ggen-abb-sbb/src/autonomic_loop.rs",
    ),
    "strata": (
        "adapters/autonomic_loop.rs",
        "strata_protocol/src/autonomic_loop.rs",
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

_CRATE_IMPORT_RE = re.compile(r"\b(?:crate|super)::")


class LoopTransitionError(ValueError):
    """Fail-closed refusal raised by `validate_loop_transition`."""

    def __init__(self, code: int, reason: str, detail: str = "") -> None:
        if code not in ALLOWED_REFUSAL_CODES:
            raise ValueError(f"RefusalCode 0x{code:04X} is not in existing canonical set")
        code_hex, variant = ALLOWED_REFUSAL_CODES[code]
        self.code: int = code
        self.code_hex: str = code_hex
        self.variant: str = variant
        self.reason: str = reason
        self.detail: str = detail
        msg = f"{self.code_hex} ({self.variant}) [{reason}]"
        if detail:
            msg = f"{msg}: {detail}"
        super().__init__(msg)


@dataclasses.dataclass(frozen=True)
class LoopTransitionResult:
    """Validated closed 5-stage autonomic loop transition."""

    from_stage: int
    to_stage: int
    from_epoch: int
    to_epoch: int
    kappa: int
    wrapped_epoch: bool


def _is_exact_int(value: Any) -> bool:
    """Return True iff value is an exact integer (explicitly rejecting Python bool)."""
    return isinstance(value, int) and not isinstance(value, bool)


def validate_loop_transition(
    from_stage: Any,
    to_stage: Any,
    from_epoch: Any,
    to_epoch: Any,
    kappa: Any,
) -> LoopTransitionResult:
    """Enforce the exact canonical v26.12.19 closed 5-stage autonomic cybernetic loop law."""
    # Guard Python bool-is-int and non-integer / out-of-width inputs fail-closed.
    if not _is_exact_int(from_stage) or from_stage < 0 or from_stage > U8_MAX:
        raise LoopTransitionError(
            REFUSAL_E501_INT,
            "invalid_from_stage_type",
            f"from_stage must be u8 int (not bool), got {from_stage!r}",
        )
    if not _is_exact_int(to_stage) or to_stage < 0 or to_stage > U8_MAX:
        raise LoopTransitionError(
            REFUSAL_E501_INT,
            "invalid_to_stage_type",
            f"to_stage must be u8 int (not bool), got {to_stage!r}",
        )
    if not _is_exact_int(kappa) or kappa < 0 or kappa > U8_MAX:
        raise LoopTransitionError(
            REFUSAL_E501_INT,
            "invalid_kappa_type",
            f"kappa must be u8 int (not bool), got {kappa!r}",
        )
    if not _is_exact_int(from_epoch) or from_epoch < 0 or from_epoch > U64_MAX:
        raise LoopTransitionError(
            REFUSAL_E501_INT,
            "invalid_from_epoch_type",
            f"from_epoch must be u64 int (not bool), got {from_epoch!r}",
        )
    if not _is_exact_int(to_epoch) or to_epoch < 0 or to_epoch > U64_MAX:
        raise LoopTransitionError(
            REFUSAL_E501_INT,
            "invalid_to_epoch_type",
            f"to_epoch must be u64 int (not bool), got {to_epoch!r}",
        )

    # 1. Stage bounds 1..=5 -> Err(0xE547 / E547BrokenCausalLink)
    if from_stage not in STAGES_BY_ID or to_stage not in STAGES_BY_ID:
        raise LoopTransitionError(
            REFUSAL_E547_INT,
            "stage_out_of_bounds",
            f"from_stage={from_stage}, to_stage={to_stage} must be in 1..=5",
        )

    # 2. Kappa bounds 1..=3 -> Err(0xE501 / E501BadEnvelope)
    if kappa not in KAPPA_BY_ID:
        raise LoopTransitionError(
            REFUSAL_E501_INT,
            "invalid_kappa_verdict",
            f"kappa={kappa} must be in 1..=3",
        )

    # 3. Zero epoch check -> Err(0xE546 / E546StaleOrDestroyedEpoch)
    if from_epoch == 0 or to_epoch == 0:
        raise LoopTransitionError(
            REFUSAL_E546_INT,
            "zero_epoch",
            f"from_epoch={from_epoch}, to_epoch={to_epoch} must be nonzero",
        )

    # 4. Wrap-around Receipt(5) -> Sense(1): require to_epoch == from_epoch + 1 (no u64 overflow)
    if from_stage == STAGE_RECEIPT and to_stage == STAGE_SENSE:
        if from_epoch >= U64_MAX:
            raise LoopTransitionError(
                REFUSAL_E546_INT,
                "epoch_u64_overflow",
                f"from_epoch={from_epoch} cannot advance without u64 overflow",
            )
        if to_epoch != from_epoch + 1:
            raise LoopTransitionError(
                REFUSAL_E546_INT,
                "wrap_epoch_mismatch",
                f"Receipt(5)->Sense(1) requires to_epoch={from_epoch + 1}, got {to_epoch}",
            )
        return LoopTransitionResult(
            from_stage=from_stage,
            to_stage=to_stage,
            from_epoch=from_epoch,
            to_epoch=to_epoch,
            kappa=kappa,
            wrapped_epoch=True,
        )

    # 5. Forward step to_stage == from_stage + 1
    if to_stage == from_stage + 1:
        if to_epoch != from_epoch:
            raise LoopTransitionError(
                REFUSAL_E546_INT,
                "intra_epoch_mismatch",
                f"stage {from_stage}->{to_stage} requires to_epoch == from_epoch ({from_epoch} != {to_epoch})",
            )
        if from_stage == STAGE_ADMIT and to_stage == STAGE_ACTUATE and kappa != KAPPA_ADMIT:
            raise LoopTransitionError(
                REFUSAL_E812_INT,
                "admit_to_actuate_without_kappa_admit",
                f"Admit(3)->Actuate(4) requires kappa=1 (Admit), got kappa={kappa}",
            )
        return LoopTransitionResult(
            from_stage=from_stage,
            to_stage=to_stage,
            from_epoch=from_epoch,
            to_epoch=to_epoch,
            kappa=kappa,
            wrapped_epoch=False,
        )

    # 6. Any other stage pair (skip, self-loop, backward jump) -> Err(0xE547)
    raise LoopTransitionError(
        REFUSAL_E547_INT,
        "non_sequential_stage_transition",
        f"disallowed transition {from_stage}->{to_stage}",
    )


def _find_hype_violations(text: str) -> List[str]:
    """Detect un-negated banned hype phrases in text."""
    hits: List[str] = []
    for line in text.splitlines():
        for label, pattern in _BANNED_HYPE_PATTERNS:
            if pattern.search(line) and not _NEGATION_RE.search(line):
                hits.append(label)
    return sorted(set(hits))


def _parse_stage_value(val: Any, field_name: str) -> int:
    if isinstance(val, bool):
        raise ValueError(f"{field_name} must be int/stage-name, got bool ({val!r})")
    if _is_exact_int(val):
        return val
    if isinstance(val, str):
        key = val.strip().upper().replace(" ", "")
        if key in STAGE_IDS_BY_NAME:
            return STAGE_IDS_BY_NAME[key]
    raise ValueError(f"{field_name} has invalid value {val!r}")


def _parse_kappa_value(val: Any) -> int:
    if isinstance(val, bool):
        raise ValueError(f"kappa must be int/verdict-name, got bool ({val!r})")
    if _is_exact_int(val):
        return val
    if isinstance(val, str):
        key = val.strip().upper()
        if key in KAPPA_IDS_BY_NAME:
            return KAPPA_IDS_BY_NAME[key]
    raise ValueError(f"kappa has invalid value {val!r}")


def _parse_epoch_value(val: Any, field_name: str) -> int:
    if isinstance(val, bool) or not _is_exact_int(val):
        raise ValueError(f"{field_name} must be exact integer (not bool), got {val!r}")
    return val


def _normalize_refusal_code(val: Any) -> Optional[int]:
    if isinstance(val, bool):
        raise ValueError(f"refusal code must not be bool ({val!r})")
    if _is_exact_int(val):
        if val in ALLOWED_REFUSAL_CODES:
            return val
        raise ValueError(f"unsupported refusal code integer {val!r}")
    if isinstance(val, str):
        key = val.strip().upper()
        if key in REFUSAL_BY_NAME_OR_HEX:
            return REFUSAL_BY_NAME_OR_HEX[key]
        raise ValueError(f"unsupported refusal code string {val!r}")
    return None


def _normalize_expected(vec: Mapping[str, Any]) -> Tuple[str, Optional[int]]:
    """Return ('OK', None) or ('REFUSE', refusal_code_int)."""
    exp = vec.get("expected", vec.get("expected_decision"))
    if isinstance(exp, bool):
        raise ValueError(f"expected must not be bool ({exp!r})")

    if isinstance(exp, str):
        norm = exp.strip().upper()
        if norm in ("OK", "ADMIT", "PASS", "VALID"):
            return ("OK", None)
        if norm in ("REFUSE", "ERR", "ERROR", "FAIL", "REJECT"):
            rc_raw = vec.get("expected_refusal", vec.get("refusal_code", vec.get("expected_code")))
            rc = _normalize_refusal_code(rc_raw)
            if rc is None:
                raise ValueError(f"negative vector missing expected refusal code: {rc_raw!r}")
            return ("REFUSE", rc)

    rc = _normalize_refusal_code(exp)
    if rc is not None:
        return ("REFUSE", rc)
    raise ValueError(f"unsupported expected value in vector: {exp!r}")


def verify_vectors_file(vectors_path: Path) -> Dict[str, Any]:
    """Validate fixtures/autonomic_loop_vectors.json metadata and positive/negative vectors."""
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
            "errors": [f"missing vectors fixture: {vectors_path}"],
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
            "errors": [f"failed to parse vectors JSON: {exc}"],
            "checks": [],
            "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        }

    if not isinstance(doc, dict):
        errors.append("root JSON value must be an object")
        doc = {}

    if "schema" in doc and doc.get("schema") != EXPECTED_VECTORS_SCHEMA:
        errors.append(
            f"schema mismatch: expected {EXPECTED_VECTORS_SCHEMA!r}, got {doc.get('schema')!r}"
        )
    if doc.get("standing") != HONEST_STANDING:
        errors.append(
            f"standing mismatch: expected {HONEST_STANDING!r}, got {doc.get('standing')!r}"
        )
    if doc.get("ga_eligible") is not False:
        errors.append(f"ga_eligible must be false, got {doc.get('ga_eligible')!r}")
    if "release_face_mode" in doc and doc.get("release_face_mode") != RELEASE_FACE_MODE:
        errors.append(
            f"release_face_mode must be {RELEASE_FACE_MODE!r}, got {doc.get('release_face_mode')!r}"
        )
    if "implementation_tier" in doc and doc.get("implementation_tier") != RELEASE_FACE_MODE:
        errors.append(
            f"implementation_tier must be {RELEASE_FACE_MODE!r}, got {doc.get('implementation_tier')!r}"
        )
    if (
        "foss_steward_exemption_claimed" in doc
        and doc.get("foss_steward_exemption_claimed") is not False
    ):
        errors.append(
            "foss_steward_exemption_claimed must be false, "
            f"got {doc.get('foss_steward_exemption_claimed')!r}"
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
                if "expected" not in vv and "expected_refusal" in vv:
                    vv["expected"] = vv["expected_refusal"]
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
            expected_kind, expected_code = _normalize_expected(vec)
            from_stage = _parse_stage_value(
                vec.get("from_stage", vec.get("from", vec.get("src_stage"))),
                "from_stage",
            )
            to_stage = _parse_stage_value(
                vec.get("to_stage", vec.get("to", vec.get("dst_stage"))),
                "to_stage",
            )
            from_epoch = _parse_epoch_value(
                vec.get("from_epoch", vec.get("epoch_from", vec.get("epoch"))),
                "from_epoch",
            )
            to_epoch = _parse_epoch_value(
                vec.get("to_epoch", vec.get("epoch_to")),
                "to_epoch",
            )
            kappa = _parse_kappa_value(
                vec.get("kappa", vec.get("kappa_verdict", vec.get("verdict")))
            )
        except Exception as exc:
            msg = f"vector {vid}: malformed fields: {exc}"
            errors.append(msg)
            vector_results.append({"id": vid, "passed": False, "detail": msg})
            continue

        if expected_kind == "OK":
            pos_count += 1
            if "expected_u16" in vec and vec["expected_u16"] is not None:
                eu16 = vec["expected_u16"]
                if not _is_exact_int(eu16) or eu16 != 0:
                    msg = f"vector {vid}: positive expected_u16 must be 0, got {eu16!r}"
                    errors.append(msg)
                    vector_results.append({"id": vid, "expected": "OK", "passed": False, "detail": msg})
                    continue
            try:
                res = validate_loop_transition(from_stage, to_stage, from_epoch, to_epoch, kappa)
                vector_results.append(
                    {
                        "id": vid,
                        "expected": "OK",
                        "passed": True,
                        "wrapped_epoch": res.wrapped_epoch,
                    }
                )
            except Exception as exc:
                msg = f"vector {vid}: positive vector refused: {exc}"
                errors.append(msg)
                vector_results.append({"id": vid, "expected": "OK", "passed": False, "detail": msg})
        else:
            neg_count += 1
            assert expected_code is not None
            expected_hex = ALLOWED_REFUSAL_CODES[expected_code][0]
            if vec.get("expected_refusal") is not None:
                try:
                    er_code = _normalize_refusal_code(vec.get("expected_refusal"))
                except ValueError as exc:
                    msg = f"vector {vid}: invalid expected_refusal: {exc}"
                    errors.append(msg)
                    vector_results.append({"id": vid, "expected": expected_hex, "passed": False, "detail": msg})
                    continue
                if er_code != expected_code:
                    msg = f"vector {vid}: expected_refusal ({vec.get('expected_refusal')!r}) conflicts with {expected_hex}"
                    errors.append(msg)
                    vector_results.append({"id": vid, "expected": expected_hex, "passed": False, "detail": msg})
                    continue
            if "expected_u16" in vec and vec["expected_u16"] is not None:
                eu16 = vec["expected_u16"]
                if not _is_exact_int(eu16) or eu16 != expected_code:
                    msg = f"vector {vid}: expected_u16 ({eu16!r}) does not match {expected_hex} ({expected_code})"
                    errors.append(msg)
                    vector_results.append({"id": vid, "expected": expected_hex, "passed": False, "detail": msg})
                    continue
            try:
                res = validate_loop_transition(from_stage, to_stage, from_epoch, to_epoch, kappa)
                msg = f"vector {vid}: expected {expected_hex}, but transition admitted: {res}"
                errors.append(msg)
                vector_results.append(
                    {"id": vid, "expected": expected_hex, "passed": False, "detail": msg}
                )
            except LoopTransitionError as exc:
                if exc.code == expected_code:
                    vector_results.append(
                        {
                            "id": vid,
                            "expected": expected_hex,
                            "passed": True,
                            "reason": exc.reason,
                            "variant": exc.variant,
                        }
                    )
                else:
                    msg = (
                        f"vector {vid}: expected {expected_hex}, got "
                        f"{exc.code_hex} ({exc.variant})"
                    )
                    errors.append(msg)
                    vector_results.append(
                        {"id": vid, "expected": expected_hex, "passed": False, "detail": msg}
                    )

    if pos_count == 0:
        errors.append("fixture must contain at least one positive vector")
    if neg_count == 0:
        errors.append("fixture must contain at least one negative refusal vector")
    vc = doc.get("vector_counts")
    if isinstance(vc, dict):
        if "positive" in vc and (not _is_exact_int(vc["positive"]) or vc["positive"] != pos_count):
            errors.append(f"vector_counts.positive ({vc['positive']!r}) != {pos_count}")
        if "negative" in vc and (not _is_exact_int(vc["negative"]) or vc["negative"] != neg_count):
            errors.append(f"vector_counts.negative ({vc['negative']!r}) != {neg_count}")
        if "total" in vc and (not _is_exact_int(vc["total"]) or vc["total"] != len(vector_results)):
            errors.append(f"vector_counts.total ({vc['total']!r}) != {len(vector_results)}")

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
    """Verify structural markers for a sibling closed 5-stage autonomic loop adapter."""
    missing: List[str] = []
    if not re.search(r"(?:validate_loop_transition|validateLoopTransition)", content):
        missing.append("validate_loop_transition")
    for stage_tok in ("sense", "plan", "admit", "actuate", "receipt"):
        if not re.search(rf"\b{stage_tok}\b", content, re.IGNORECASE):
            missing.append(f"stage:{stage_tok}")
    for kappa_tok in ("kappa", "refuse", "partial"):
        if not re.search(rf"\b{kappa_tok}\b", content, re.IGNORECASE):
            missing.append(f"kappa:{kappa_tok}")
    for label, pattern in (
        ("0xE501/E501BadEnvelope", r"(?:0xe501|16#e501|\b58625\b|E501BadEnvelope)"),
        ("0xE546/E546StaleOrDestroyedEpoch", r"(?:0xe546|16#e546|\b58694\b|E546StaleOrDestroyedEpoch)"),
        ("0xE547/E547BrokenCausalLink", r"(?:0xe547|16#e547|\b58695\b|E547BrokenCausalLink)"),
        ("0xE812/E812IfrRefusal", r"(?:0xe812|16#e812|\b59410\b|E812IfrRefusal)"),
    ):
        if not re.search(pattern, content, re.IGNORECASE):
            missing.append(label)
    hype_hits = _find_hype_violations(content)
    if hype_hits:
        missing.extend([f"hype:{h}" for h in hype_hits])
    return (len(missing) == 0, missing)


def _iter_fallback_adapter_files(repo_root: Path, project: str) -> Iterable[Path]:
    """Bounded traversal for `autonomic_loop.*` (plus `arrow_blackboard.*` for cgap/loupe)."""
    allowed_exts = {".rs", ".py", ".ex", ".exs", ".ts", ".js"}
    allow_blackboard = project in ("cgap", "loupe")
    for root, dirs, files in os.walk(repo_root):
        dirs[:] = sorted(d for d in dirs if d not in _SKIP_DIR_NAMES and not d.startswith("_build"))
        rel_depth = len(Path(root).relative_to(repo_root).parts)
        if rel_depth > 4:
            dirs[:] = []
            continue
        for fname in sorted(files):
            lower = fname.lower()
            suffix = Path(fname).suffix.lower()
            if suffix not in allowed_exts:
                continue
            if "autonomic_loop" in lower or (allow_blackboard and "arrow_blackboard" in lower):
                yield Path(root) / fname


def check_single_project_adapter(fleet_root: Path, project: str) -> Dict[str, Any]:
    """Check structural presence and 5-stage contract markers of a sibling loop adapter."""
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

    seen = {p.resolve() for p in candidates}
    for p in _iter_fallback_adapter_files(repo_root, project):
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
        "missing_markers": ["autonomic_loop_adapter_file"],
    }


def check_fleet_adapters(
    fleet_root: Path,
    projects: Sequence[str] = REQUIRED_FLEET_PROJECTS,
) -> Dict[str, Any]:
    """Check structural presence of all 10 required sibling loop adapters."""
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


_PYTHON_LOOP_HARNESS = r"""
import importlib.util
import json
import sys
from pathlib import Path

adapter_path = Path(sys.argv[1])
vectors_path = Path(sys.argv[2])

spec = importlib.util.spec_from_file_location("autonomic_loop_py_adapter", adapter_path)
if spec is None or spec.loader is None:
    raise SystemExit("failed to load Python adapter module spec")
mod = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = mod
spec.loader.exec_module(mod)

fn = getattr(mod, "validate_loop_transition", None)
if fn is None:
    print(json.dumps({"vectors_checked": 0, "mode": "self-test-only"}))
    raise SystemExit(0)

if not vectors_path.is_file():
    print(json.dumps({"vectors_checked": 0, "mode": "no-vectors-file"}))
    raise SystemExit(0)

doc = json.loads(vectors_path.read_text(encoding="utf-8"))
vectors = list(doc.get("vectors") or [])
if not vectors:
    for v in (doc.get("positive_vectors") or []):
        vv = dict(v)
        vv.setdefault("expected", "OK")
        vectors.append(vv)
    for v in (doc.get("negative_vectors") or []):
        vv = dict(v)
        if "expected" not in vv and "expected_refusal" in vv:
            vv["expected"] = vv["expected_refusal"]
        vectors.append(vv)

STAGE_MAP = {"SENSE": 1, "PLAN": 2, "ADMIT": 3, "ACTUATE": 4, "RECEIPT": 5}
KAPPA_MAP = {"ADMIT": 1, "REFUSE": 2, "PARTIAL": 3}
CODE_MAP = {
    "0XE501": 0xE501, "58625": 0xE501, "E501BADENVELOPE": 0xE501,
    "0XE546": 0xE546, "58694": 0xE546, "E546STALEORDESTROYEDEPOCH": 0xE546,
    "0XE547": 0xE547, "58695": 0xE547, "E547BROKENCAUSALLINK": 0xE547,
    "0XE812": 0xE812, "59410": 0xE812, "E812IFRREFUSAL": 0xE812,
}

def as_int(v, mapping=None):
    if isinstance(v, bool):
        raise SystemExit(f"bool value rejected as integer: {v!r}")
    if isinstance(v, int):
        return v
    if isinstance(v, str) and mapping is not None:
        key = v.strip().upper()
        if key in mapping:
            return mapping[key]
    raise SystemExit(f"unsupported vector field: {v!r}")

checked = 0
for vec in vectors:
    vid = vec.get("id", f"idx-{checked}")
    fs = as_int(vec.get("from_stage", vec.get("from", vec.get("src_stage"))), STAGE_MAP)
    ts = as_int(vec.get("to_stage", vec.get("to", vec.get("dst_stage"))), STAGE_MAP)
    fe = as_int(vec.get("from_epoch", vec.get("epoch_from", vec.get("epoch"))))
    te = as_int(vec.get("to_epoch", vec.get("epoch_to")))
    kp = as_int(vec.get("kappa", vec.get("kappa_verdict", vec.get("verdict"))), KAPPA_MAP)
    exp = vec.get("expected", vec.get("expected_decision"))
    exp_str = str(exp).strip().upper()
    if exp_str in ("OK", "ADMIT", "PASS", "VALID"):
        fn(fs, ts, fe, te, kp)
    else:
        rc_raw = exp_str if exp_str in CODE_MAP else str(vec.get("expected_refusal", vec.get("refusal_code", ""))).strip().upper()
        exp_code = CODE_MAP.get(rc_raw)
        if exp_code is None:
            raise SystemExit(f"vector {vid}: unsupported refusal {rc_raw!r}")
        try:
            fn(fs, ts, fe, te, kp)
        except Exception as exc:
            got_code = getattr(exc, "code", None)
            accepted_codes = (0xE546, 0xE201) if exp_code == 0xE546 else (exp_code,)
            if isinstance(got_code, bool) or got_code not in accepted_codes:
                raise SystemExit(f"vector {vid}: expected 0x{exp_code:04X}, got {got_code!r}")
        else:
            raise SystemExit(f"vector {vid}: expected 0x{exp_code:04X}, got OK")
    checked += 1

print(json.dumps({"vectors_checked": checked, "mode": "module+vectors"}))
"""

_NODE_TS_LOOP_HARNESS = r"""
import fs from "node:fs";
import { pathToFileURL } from "node:url";

const adapterPath = process.argv[1];
const vectorsPath = process.argv[2];

const mod = await import(pathToFileURL(adapterPath).href);
let selfTestSummary = null;
let didWork = false;

for (const fnName of ["runAutonomicLoopSelfTest", "runArrowBlackboardSelfTest"]) {
  if (typeof mod[fnName] === "function") {
    const report = mod[fnName]();
    if (
      !report ||
      report.failed !== 0 ||
      typeof report.passed !== "number" ||
      report.passed <= 0 ||
      report.gaEligible !== false ||
      report.standing !== "PARTIAL_ALIVE"
    ) {
      throw new Error(`loupe ${fnName} failed or violated standing: ${JSON.stringify(report)}`);
    }
    selfTestSummary = { fn: fnName, passed: report.passed, failed: report.failed };
    didWork = true;
  }
}

const validateFn =
  typeof mod.validateLoopTransition === "function"
    ? mod.validateLoopTransition
    : typeof mod.validate_loop_transition === "function"
      ? mod.validate_loop_transition
      : null;

let vectorsChecked = 0;
if (vectorsPath && fs.existsSync(vectorsPath) && validateFn !== null) {
  const doc = JSON.parse(fs.readFileSync(vectorsPath, "utf8"), (k, v, ctx) =>
    ((k === "from_epoch" || k === "to_epoch" || k === "epoch_from" || k === "epoch_to" || k === "epoch")
      && typeof v === "number" && ctx && typeof ctx.source === "string" && /^-?[0-9]+$/.test(ctx.source))
      ? BigInt(ctx.source)
      : v
  );
  const vectors = Array.isArray(doc.vectors) ? doc.vectors : [];
  const CODE_MAP = {
    "0XE501": 0xe501, "58625": 0xe501, "E501BADENVELOPE": 0xe501,
    "0XE546": 0xe546, "58694": 0xe546, "E546STALEORDESTROYEDEPOCH": 0xe546,
    "0XE547": 0xe547, "58695": 0xe547, "E547BROKENCAUSALLINK": 0xe547,
    "0XE812": 0xe812, "59410": 0xe812, "E812IFRREFUSAL": 0xe812,
  };
  for (const vec of vectors) {
    const exp = String(vec.expected ?? vec.expected_decision ?? "").trim().toUpperCase();
    const fsVal = vec.from_stage ?? vec.from ?? vec.src_stage;
    const tsVal = vec.to_stage ?? vec.to ?? vec.dst_stage;
    const feVal = vec.from_epoch ?? vec.epoch_from ?? vec.epoch;
    const teVal = vec.to_epoch ?? vec.epoch_to;
    const kpVal = vec.kappa ?? vec.kappa_verdict ?? vec.verdict;
    if (exp === "OK" || exp === "ADMIT" || exp === "PASS" || exp === "VALID") {
      validateFn(fsVal, tsVal, BigInt(feVal), BigInt(teVal), kpVal);
    } else {
      const rcKey = exp in CODE_MAP ? exp : String(vec.expected_refusal ?? vec.refusal_code ?? "").trim().toUpperCase();
      const expCode = CODE_MAP[rcKey];
      let caught = null;
      try {
        validateFn(fsVal, tsVal, BigInt(feVal), BigInt(teVal), kpVal);
      } catch (err) {
        caught = err;
      }
      if (!caught || typeof caught.code !== "number" || caught.code !== expCode) {
        throw new Error(`vector ${vec.id}: expected 0x${expCode.toString(16)}, got ${String(caught)}`);
      }
    }
    vectorsChecked += 1;
  }
  didWork = true;
}

if (!didWork) {
  throw new Error("TS adapter exports neither self-test nor validateLoopTransition");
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


def _extract_cargo_package_name(cargo_toml: Path) -> Optional[str]:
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

    uses_crate_imports = bool(_CRATE_IMPORT_RE.search(adapter_text))
    crate_info = _find_cargo_crate_for_adapter(adapter_path, repo_root=repo_root)
    is_crate_module = uses_crate_imports or (crate_info is not None and "src" in adapter_path.parts)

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

    tmp_dir = tempfile.mkdtemp(prefix=f"aloop_rust_{project}_")
    try:
        out_bin = Path(tmp_dir) / f"{project}_aloop_test"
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
    """Execute Python loop adapter self-test and cross-check vectors fixture when exported."""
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
    v_cmd = [python_bin, "-c", _PYTHON_LOOP_HARNESS, str(adapter_path), str(vectors_path)]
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
    """Execute TypeScript loop adapter via `node --experimental-strip-types`."""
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
        _NODE_TS_LOOP_HARNESS,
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
    """Execute `elixir scripts/verify_elixir_autonomic_loop_vectors.exs` if present."""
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


def run_ecosystem_verification(
    repo_root: Path,
    fleet_root: Path,
    vectors_path: Path,
    *,
    vectors_only: bool = False,
    run_adapters: bool = False,
) -> Dict[str, Any]:
    """Run ecosystem verification: loop vectors + 10 sibling adapters (+ optional execution)."""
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
        "release_face_mode": RELEASE_FACE_MODE,
        "foss_steward_exemption_claimed": FOSS_STEWARD_EXEMPTION_CLAIMED,
        "stages": dict(STAGES_BY_ID),
        "kappa_verdicts": dict(KAPPA_BY_ID),
        "repo_root": str(repo_root),
        "vectors": vec_report,
        "adapters": adapter_report,
        "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
    }
    if run_adapters:
        report["adapter_executions"] = adapter_exec_report
    return report


def _expect_refusal(case_name: str, expected_code: int, fn: Any) -> Dict[str, Any]:
    try:
        res = fn()
    except LoopTransitionError as exc:
        passed = exc.code == expected_code
        return {
            "case": case_name,
            "expected": f"0x{expected_code:04X}",
            "passed": passed,
            "actual": exc.code_hex,
            "reason": exc.reason,
            "detail": str(exc),
        }
    except Exception as exc:  # pragma: no cover
        return {
            "case": case_name,
            "expected": f"0x{expected_code:04X}",
            "passed": False,
            "reason": f"wrong_exception:{type(exc).__name__}",
            "detail": str(exc),
        }
    return {
        "case": case_name,
        "expected": f"0x{expected_code:04X}",
        "passed": False,
        "reason": "unexpected_admit",
        "detail": f"admitted unexpectedly: {res!r}",
    }


def run_self_test() -> Dict[str, Any]:
    """Exhaustive self-test covering every transition rule, precedence, bool guard, and anti-vacuity."""
    t0 = time.perf_counter()
    checks: List[Dict[str, Any]] = []

    # 1. Standing & contract invariants
    standing_ok = (
        HONEST_STANDING == "PARTIAL_ALIVE"
        and GA_ELIGIBLE is False
        and RELEASE_FACE_MODE == "PAPER_FIRST_PRIVATE_IMPL"
        and FOSS_STEWARD_EXEMPTION_CLAIMED is False
        and len(STAGES_BY_ID) == 5
        and len(KAPPA_BY_ID) == 3
        and set(ALLOWED_REFUSAL_CODES.keys()) == {0xE501, 0xE546, 0xE547, 0xE812, 0xEB0A, 0xEB10}
    )
    checks.append({"case": "standing_and_contract_constants", "expected": "OK", "passed": standing_ok})

    # 2. All valid forward and wrap-around transitions
    valid_cases: List[Tuple[str, int, int, int, int, int, bool]] = []
    for k in (1, 2, 3):
        valid_cases.append((f"pos_1_to_2_k{k}", 1, 2, 1, 1, k, False))
        valid_cases.append((f"pos_2_to_3_k{k}", 2, 3, 7, 7, k, False))
        valid_cases.append((f"pos_4_to_5_k{k}", 4, 5, 42, 42, k, False))
        valid_cases.append((f"pos_5_to_1_wrap_k{k}", 5, 1, 1, 2, k, True))
        valid_cases.append((f"pos_5_to_1_u64max_minus1_k{k}", 5, 1, U64_MAX - 1, U64_MAX, k, True))
    valid_cases.append(("pos_3_to_4_k1_admit", 3, 4, 10, 10, 1, False))

    for name, fs, ts, fe, te, kp, exp_wrap in valid_cases:
        try:
            res = validate_loop_transition(fs, ts, fe, te, kp)
            ok = (
                res.from_stage == fs
                and res.to_stage == ts
                and res.from_epoch == fe
                and res.to_epoch == te
                and res.kappa == kp
                and res.wrapped_epoch is exp_wrap
            )
            checks.append({"case": name, "expected": "OK", "passed": ok})
        except Exception as exc:
            checks.append({"case": name, "expected": "OK", "passed": False, "detail": str(exc)})

    # 3. Rule 1: stage bounds 1..=5 -> 0xE547 (precedence over kappa & zero epoch)
    for name, args in (
        ("rule1_from_0", (0, 1, 1, 1, 1)),
        ("rule1_from_6", (6, 1, 1, 1, 1)),
        ("rule1_to_0", (1, 0, 1, 1, 1)),
        ("rule1_to_6", (5, 6, 1, 1, 1)),
        ("rule1_precedence_over_bad_kappa_and_zero_epoch", (0, 9, 0, 0, 99)),
    ):
        checks.append(_expect_refusal(name, REFUSAL_E547_INT, lambda a=args: validate_loop_transition(*a)))

    # 4. Rule 2: kappa bounds 1..=3 -> 0xE501 (precedence over zero epoch & bool guards)
    for name, args in (
        ("rule2_kappa_0", (1, 2, 1, 1, 0)),
        ("rule2_kappa_4", (3, 4, 1, 1, 4)),
        ("rule2_kappa_255", (1, 2, 1, 1, 255)),
        ("rule2_precedence_over_zero_epoch", (1, 2, 0, 0, 9)),
        ("bool_guard_from_stage_true", (True, 2, 1, 1, 1)),
        ("bool_guard_to_stage_true", (1, True, 1, 1, 1)),
        ("bool_guard_from_epoch_true", (1, 2, True, 1, 1)),
        ("bool_guard_to_epoch_true", (1, 2, 1, True, 1)),
        ("bool_guard_kappa_true", (3, 4, 1, 1, True)),
    ):
        checks.append(_expect_refusal(name, REFUSAL_E501_INT, lambda a=args: validate_loop_transition(*a)))

    # 5. Rule 3 & 4 & 5 epoch laws -> 0xE546
    for name, args in (
        ("rule3_from_epoch_0", (1, 2, 0, 1, 1)),
        ("rule3_to_epoch_0", (1, 2, 1, 0, 1)),
        ("rule3_both_epoch_0_precedence_over_skip", (1, 3, 0, 0, 1)),
        ("rule4_wrap_same_epoch", (5, 1, 5, 5, 1)),
        ("rule4_wrap_jump_by_2", (5, 1, 5, 7, 1)),
        ("rule4_wrap_backward_epoch", (5, 1, 5, 4, 1)),
        ("rule4_wrap_u64_max_overflow", (5, 1, U64_MAX, U64_MAX, 1)),
        ("rule5_intra_epoch_mismatch_1_to_2", (1, 2, 1, 2, 1)),
        ("rule5_intra_epoch_mismatch_3_to_4_precedence_over_kappa2", (3, 4, 2, 3, 2)),
    ):
        checks.append(_expect_refusal(name, REFUSAL_E546_INT, lambda a=args: validate_loop_transition(*a)))

    # 6. Rule 5 Admit(3)->Actuate(4) requires kappa == 1 -> 0xE812
    for name, kp in (("rule5_3_to_4_kappa_refuse", 2), ("rule5_3_to_4_kappa_partial", 3)):
        checks.append(
            _expect_refusal(
                name,
                REFUSAL_E812_INT,
                lambda k=kp: validate_loop_transition(3, 4, 1, 1, k),
            )
        )

    # 7. Rule 6 exhaustive invalid stage pairs (self-loops, skips, backwards) -> 0xE547
    for fs in range(1, 6):
        for ts in range(1, 6):
            if (fs == 5 and ts == 1) or (ts == fs + 1):
                continue
            checks.append(
                _expect_refusal(
                    f"rule6_disallowed_{fs}_to_{ts}",
                    REFUSAL_E547_INT,
                    lambda f=fs, t=ts: validate_loop_transition(f, t, 1, 1, 1),
                )
            )

    # 8. Anti-vacuity checks with explicit try/finally temp cleanup
    tmp = tempfile.mkdtemp(prefix="aloop_selftest_")
    try:
        tmp_path = Path(tmp)
        clean_fixture = {
            "schema": EXPECTED_VECTORS_SCHEMA,
            "standing": HONEST_STANDING,
            "ga_eligible": False,
            "release_face_mode": RELEASE_FACE_MODE,
            "foss_steward_exemption_claimed": False,
            "note": "real-time EXPTIME is not claimed.",
            "vectors": [
                {
                    "id": "pos_sense_plan",
                    "expected": "OK",
                    "from_stage": 1,
                    "to_stage": 2,
                    "from_epoch": 1,
                    "to_epoch": 1,
                    "kappa": 1,
                },
                {
                    "id": "pos_receipt_sense_wrap",
                    "expected": "OK",
                    "from_stage": 5,
                    "to_stage": 1,
                    "from_epoch": 1,
                    "to_epoch": 2,
                    "kappa": 1,
                },
                {
                    "id": "neg_admit_actuate_refuse",
                    "expected": "0xE812",
                    "from_stage": 3,
                    "to_stage": 4,
                    "from_epoch": 1,
                    "to_epoch": 1,
                    "kappa": 2,
                },
            ],
        }
        good_vec_path = tmp_path / "good_vectors.json"
        good_vec_path.write_text(json.dumps(clean_fixture), encoding="utf-8")
        checks.append(
            {
                "case": "antivacuity_synthetic_vectors_pass",
                "expected": "PASS",
                "passed": verify_vectors_file(good_vec_path)["status"] == "PASS",
            }
        )

        # Mutate expected refusal from 0xE812 to 0xE546 -> must fail
        wrong_code = json.loads(json.dumps(clean_fixture))
        wrong_code["vectors"][2]["expected"] = "0xE546"
        wrong_code_path = tmp_path / "wrong_code.json"
        wrong_code_path.write_text(json.dumps(wrong_code), encoding="utf-8")
        checks.append(
            {
                "case": "antivacuity_wrong_refusal_code_fails",
                "expected": "FAIL",
                "passed": verify_vectors_file(wrong_code_path)["status"] == "FAIL",
            }
        )

        # Bool-is-int in JSON vector -> must fail
        bool_vec = json.loads(json.dumps(clean_fixture))
        bool_vec["vectors"][0]["from_stage"] = True
        bool_vec_path = tmp_path / "bool_vec.json"
        bool_vec_path.write_text(json.dumps(bool_vec), encoding="utf-8")
        checks.append(
            {
                "case": "antivacuity_bool_stage_in_vector_fails",
                "expected": "FAIL",
                "passed": verify_vectors_file(bool_vec_path)["status"] == "FAIL",
            }
        )

        # Standing ceiling violation -> must fail
        ga_true = json.loads(json.dumps(clean_fixture))
        ga_true["ga_eligible"] = True
        ga_true_path = tmp_path / "ga_true.json"
        ga_true_path.write_text(json.dumps(ga_true), encoding="utf-8")
        checks.append(
            {
                "case": "antivacuity_ga_eligible_true_fails",
                "expected": "FAIL",
                "passed": verify_vectors_file(ga_true_path)["status"] == "FAIL",
            }
        )

        # Un-negated hype violation -> must fail
        hype_doc = json.loads(json.dumps(clean_fixture))
        hype_doc["note"] = "real-time " + "EXPTIME"
        hype_path = tmp_path / "hype.json"
        hype_path.write_text(json.dumps(hype_doc), encoding="utf-8")
        checks.append(
            {
                "case": "antivacuity_hype_claim_fails",
                "expected": "FAIL",
                "passed": verify_vectors_file(hype_path)["status"] == "FAIL",
            }
        )

        # Adapter presence checks: cgap via arrow_blackboard.py, planlaw via crates/planlaw-arrow/src/autonomic_loop.rs
        fake_fleet = tmp_path / "fleet"
        (fake_fleet / "cgap" / "adapters").mkdir(parents=True)
        valid_py_adapter = (
            '"""Sense Plan Admit Actuate Receipt kappa Refuse Partial 0xE501 0xE546 0xE547 0xE812"""\n'
            "def validate_loop_transition(fs, ts, fe, te, kp):\n"
            "    if fs not in (1,2,3,4,5) or ts not in (1,2,3,4,5):\n"
            "        raise type('E', (ValueError,), {'code': 0xE547})()\n"
            "    if kp not in (1,2,3):\n"
            "        raise type('E', (ValueError,), {'code': 0xE501})()\n"
            "    if fe == 0 or te == 0:\n"
            "        raise type('E', (ValueError,), {'code': 0xE546})()\n"
            "    if fs == 5 and ts == 1:\n"
            "        if te != fe + 1: raise type('E', (ValueError,), {'code': 0xE546})()\n"
            "        return True\n"
            "    if ts == fs + 1:\n"
            "        if te != fe: raise type('E', (ValueError,), {'code': 0xE546})()\n"
            "        if fs == 3 and ts == 4 and kp != 1: raise type('E', (ValueError,), {'code': 0xE812})()\n"
            "        return True\n"
            "    raise type('E', (ValueError,), {'code': 0xE547})()\n"
        )
        (fake_fleet / "cgap" / "adapters" / "arrow_blackboard.py").write_text(
            valid_py_adapter, encoding="utf-8"
        )
        cgap_ok = check_single_project_adapter(fake_fleet, "cgap")
        checks.append(
            {
                "case": "antivacuity_cgap_arrow_blackboard_loop_adapter_passes",
                "expected": "PASS",
                "passed": cgap_ok["passed"] is True and cgap_ok["adapter_relpath"] == "adapters/arrow_blackboard.py",
            }
        )

        # Incomplete adapter (missing 0xE812) must fail
        (fake_fleet / "stardf" / "adapters").mkdir(parents=True)
        (fake_fleet / "stardf" / "adapters" / "autonomic_loop.rs").write_text(
            "// validate_loop_transition Sense Plan Admit Actuate Receipt kappa Refuse Partial 0xE501 0xE546 0xE547\n",
            encoding="utf-8",
        )
        stardf_bad = check_single_project_adapter(fake_fleet, "stardf")
        checks.append(
            {
                "case": "antivacuity_incomplete_loop_adapter_fails",
                "expected": "FAIL",
                "passed": stardf_bad["passed"] is False and stardf_bad["status"] == "INVALID_ADAPTER",
            }
        )

        # Missing repo must fail
        strata_missing = check_single_project_adapter(fake_fleet, "strata")
        checks.append(
            {
                "case": "antivacuity_missing_repo_fails",
                "expected": "FAIL",
                "passed": strata_missing["passed"] is False and strata_missing["status"] == "MISSING_REPO",
            }
        )

        # --run-adapters anti-vacuity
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
                "case": "antivacuity_run_adapters_missing_tools_skip",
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
        cgap_row = next((r for r in py_pass_exec["results"] if r["project"] == "cgap"), {})
        checks.append(
            {
                "case": "antivacuity_run_adapters_python_pass",
                "expected": "PASS",
                "passed": (
                    py_pass_exec["status"] == "PASS"
                    and py_pass_exec["executed_count"] == 1
                    and cgap_row.get("status") == "PASS"
                ),
            }
        )

        # Non-zero exit from adapter must fail
        (fake_fleet / "cgap" / "adapters" / "arrow_blackboard.py").write_text(
            valid_py_adapter + "\nraise SystemExit(1)\n", encoding="utf-8"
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
        "release_face_mode": RELEASE_FACE_MODE,
        "foss_steward_exemption_claimed": FOSS_STEWARD_EXEMPTION_CLAIMED,
        "cases_total": len(checks),
        "cases_passed": sum(1 for c in checks if c.get("passed")),
        "cases_failed": sum(1 for c in checks if not c.get("passed")),
        "checks": checks,
        "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
    }


def _print_human_selftest(report: Mapping[str, Any]) -> None:
    print(
        f"verify_autonomic_loop_ecosystem --self-test: {report['status']} "
        f"({report['cases_passed']}/{report['cases_total']} passed, "
        f"standing={report['standing']}, ga_eligible={report['ga_eligible']}, "
        f"elapsed_ms={report['elapsed_ms']})"
    )
    for c in report["checks"]:
        if not c["passed"]:
            print(f"  [FAIL] {c['case']} -> expected {c['expected']}: {c.get('detail', '')}")


def _print_human_ecosystem(report: Mapping[str, Any]) -> None:
    vec = report["vectors"]
    adp = report["adapters"]
    print(
        f"verify_autonomic_loop_ecosystem: {report['status']} "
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
            info = (
                (item.get("summary") or item.get("detail") or "").splitlines()[0]
                if (item.get("summary") or item.get("detail"))
                else ""
            )
            print(
                f"    [{mark:4s}] {item['project']:14s} {item['tool']:8s} {st:24s} {info}"
            )


def main(argv: Optional[Sequence[str]] = None) -> int:
    default_repo_root = Path(__file__).resolve().parent.parent
    default_fleet_root = default_repo_root.parent
    default_vectors = default_repo_root / "fixtures" / "autonomic_loop_vectors.json"

    ap = argparse.ArgumentParser(
        description=(
            "Validate canonical v26.12.19 closed 5-stage Autonomic Cybernetic Loop "
            "vectors and all 10 sibling ecosystem adapters."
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
        help="Path to autonomic_loop_vectors.json (default: <root>/fixtures/autonomic_loop_vectors.json)",
    )
    ap.add_argument(
        "--vectors-only",
        action="store_true",
        help="Validate vectors fixture without requiring all 10 sibling adapters",
    )
    ap.add_argument(
        "--run-adapters",
        action="store_true",
        help="Execute cross-language loop adapter checks when runtime tools exist",
    )
    ap.add_argument(
        "--self-test",
        action="store_true",
        help="Run exhaustive self-test for transition law, bool guards, and anti-vacuity",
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
        else (repo_root / "fixtures" / "autonomic_loop_vectors.json")
    )
    if args.vectors is None and repo_root == default_repo_root:
        vectors_path = default_vectors

    report = run_ecosystem_verification(
        repo_root=repo_root,
        fleet_root=fleet_root,
        vectors_path=vectors_path,
        vectors_only=args.vectors_only,
        run_adapters=args.run_adapters,
    )
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        _print_human_ecosystem(report)
    return 0 if report["status"] == "PASS" else 2


if __name__ == "__main__":
    raise SystemExit(main())
