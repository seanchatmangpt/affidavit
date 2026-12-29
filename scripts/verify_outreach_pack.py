#!/usr/bin/env python3
"""Zero-dependency validator for the Affidavit outreach signal pack.

Scans:
  - docs/outreach/*.md
  - papers/pqc-clm-rfc-0001/outreach_test_vectors.json
  - ontology/outreach_signals_v26_12_19.ttl
  - schemas/outreach_signal_pack.schema.json

Enforces:
  1. 0xE605: Banned hype phrases (allowing explicit same-sentence
             negation/retraction) and unsealed [TARGET] verified claims.
  2. 0xEB0F: Encryption code snippets, restricted identifiers (osiris,
             stanag, ts/sci, ITAR/defense), and unapproved FOSS-steward
             exemption claims (foss_steward_exemption_claimed = true).
  3. 0xE549: Secret/token patterns and local /Users/sac/ paths.
  4. 0xE880 / 0xE881: Blank nodes (_:, []) outside quoted strings/comments,
             and DCAT = true / private HTTP IRIs in outreach_signals_v26_12_19.ttl.
  5. Required ga_eligible = false (or ga_eligible: false / "const": false)
     notice in every scanned artifact.
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import re
import sys
import tempfile
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple
from urllib.parse import urlparse

SCHEMA_VERSION = "affidavit.verify-outreach-pack/1"

OUTREACH_MD_GLOB = "docs/outreach/*.md"
TEST_VECTORS_REL = "papers/pqc-clm-rfc-0001/outreach_test_vectors.json"
ONTOLOGY_REL = "ontology/outreach_signals_v26_12_19.ttl"
SCHEMA_REL = "schemas/outreach_signal_pack.schema.json"

ZERO_WIDTH_TRANS = str.maketrans(
    "",
    "",
    "\u200b\u200c\u200d\u200e\u200f\ufeff\u2060",
)

# Sentence-level explicit negation / retraction markers (0xE605 exemption).
NEGATION_RE = re.compile(
    r"(?:"
    r"\bretracted\b"
    r"|\bdo\s+not\s+claim\b"
    r"|\bmust\s+not\b"
    r"|\bnever\s+claim\b"
    r"|\bnever\s+(?:cite|state|assert|use|say)\b"
    r"|\bnot(?:\s+|:)"
    r")",
    re.IGNORECASE,
)

TARGET_PROHIBITION_RE = re.compile(
    r"(?:"
    r"\bcannot\s+be\s+treated\s+as\s+verified\b"
    r"|\bremain[s]?\s+provisional\b"
    r"|\bstay[s]?\s+provisional\b"
    r"|\bunverified\b"
    r"|\bunmeasured\b"
    r")",
    re.IGNORECASE,
)

BANNED_HYPE_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    (
        "breach impossible",
        re.compile(
            r"\b(?:breach[- ]impossible|breaches\s+(?:are|is)\s+impossible|impossible\s+to\s+breach)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "invulnerable to pen testers",
        re.compile(
            r"\b(?:invulnerable\s+to\s+pen(?:etration)?[- ]?testers?|invulnerable\s+to\s+pentest(?:ers|ing)?|invulnerable)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "pen-testers are obsolete",
        re.compile(
            r"\b(?:pen(?:etration)?[- ]?testers?\s+are\s+obsolete|pentest(?:ers|ing)?\s+(?:are|is)\s+obsolete|pen[- ]?testing\s+is\s+obsolete)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "L1/L2 cache leaves zero forensic trace",
        re.compile(
            r"\b(?:l1\s*/\s*l2\s+cache\s+leaves\s+zero\s+forensic\s+trace|leaves\s+zero\s+forensic\s+trace|zero\s+forensic\s+trace)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "wasm-strip hides secrets",
        re.compile(r"\bwasm[- ]?strip\s+hides\s+secrets\b", re.IGNORECASE),
    ),
    (
        "no strings makes reverse engineering impossible",
        re.compile(
            r"\b(?:no\s+strings\s+makes\s+reverse\s+engineering\s+impossible|reverse\s+engineering\s+impossible|impossible\s+to\s+reverse\s+engineer)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "zero deserialization / no wire format to sniff",
        re.compile(
            r"(?:\bzero\s+deserialization\s*/\s*no\s+wire\s+format\s+to\s+sniff\b|\bno\s+wire\s+format\s+to\s+sniff\b|\bzero\s+deserialization\b)",
            re.IGNORECASE,
        ),
    ),
    (
        "333 ns/op",
        re.compile(r"\b333\s*ns(?:/op|/frame)?\b", re.IGNORECASE),
    ),
    (
        "real-time EXPTIME solving",
        re.compile(
            r"\b(?:real[- ]?time\s+exptime\s+solving|realtime\s+exptime\s+solving|exptime\s+solving)\b",
            re.IGNORECASE,
        ),
    ),
)

TARGET_VERIFY_CLAIM_RE = re.compile(
    r"\b(?:verified|measured|proven|certified|confirmed|benchmarked)\b",
    re.IGNORECASE,
)

# Direct negation immediately preceding a [TARGET] claim verb (not sentence-wide).
TARGET_CLAIM_NEGATION_PREFIX_RE = re.compile(
    r"(?:"
    r"(?:\b(?:not|never|neither|nor|cannot|can't|isn't|aren't|wasn't|weren't|hasn't|haven't|mustn't|shouldn't)"
    r"(?:(?:\s+|-)(?:yet|been|be|currently|publicly|independently|externally|formally|empirically))?)"
    r"|\bno\s+longer"
    r")(?:\s+|:\s*|-)$",
    re.IGNORECASE,
)

# 0xEB0F: FOSS steward exemption & copyleft claims
FOSS_TRUE_RE = re.compile(
    r"""["']?foss_steward_exemption_claimed["']?\s*(?:=|:)\s*["']?true["']?\b""",
    re.IGNORECASE,
)
FOSS_PROSE_EXEMPTION_RE = re.compile(
    r"\b(?:open[- ]source\s+steward\s+exemption\s+claimed|cra\s+art(?:icle)?\.?\s*24\s+exemption)\b",
    re.IGNORECASE,
)
PAPER_ALLOW_CODE_TRUE_RE = re.compile(
    r"""["']?paper_export_allow_code["']?\s*(?:=|:)\s*["']?true["']?\b""",
    re.IGNORECASE,
)
COPYLEFT_OR_SPDX_HEADER_RE = re.compile(
    r"(?:\bgpl-3\.0\b|\bgpl-2\.0\b|\bagpl\b|spdx-license-identifier:)",
    re.IGNORECASE,
)

# 0xEB0F: Encryption implementation source code markers
CODE_SNIPPET_MARKERS: Tuple[str, ...] = (
    "pub fn ",
    "pub(crate) fn ",
    "fn encrypt",
    "fn decrypt",
    "fn sign(",
    "fn sign (",
    "fn encaps",
    "fn decaps",
    "impl aead",
    "unsafe{",
    "unsafe {",
    "aes256gcm",
    "aes_gcm",
    "aes::",
    "chacha20",
    "sha2::",
    "fips204",
    "mldsa87_",
    "mlkem1024_",
    "def encrypt",
    "def decrypt",
    "cipher.encrypt",
    "cipher.decrypt",
    "aead.seal",
    "aead.open",
    "subtle::constanttimeeq",
    "zeroize::zeroize",
)

CODE_FENCE_LANG_RE = re.compile(
    r"^\s*(?:```|~~~)\s*(rust|rs|c|cpp|c\+\+|python|py|go|js|ts|typescript|javascript)\b",
    re.IGNORECASE,
)
CODE_FENCE_CRYPTO_BODY_RE = re.compile(
    r"\b(?:encrypt|decrypt|cipher|aead|mldsa|mlkem|aes|chacha|seal|open|fn\s+\w+|impl\s+\w+|unsafe)\b",
    re.IGNORECASE,
)

# 0xEB0F: Restricted defense / ITAR / classification identifiers
RESTRICTED_WORDS_RE = re.compile(
    r"\b(?:osiris|stanag|stanag4774|adatp-4774|itar|itarv2|noforn|usml|fouo|5d002|5e002|5a002)\b",
    re.IGNORECASE,
)
RESTRICTED_PHRASES_RE = re.compile(
    r"(?:ts/sci|secret//noforn|\b22\s+cfr\s+12[01]\b|\b15\s+cfr\s+(?:734|740|742|774)\b)",
    re.IGNORECASE,
)

# 0xE549: Local paths and secret/token patterns
LOCAL_PATH_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("local /Users/sac/ path", re.compile(r"/users/sac(?:/|\b)", re.IGNORECASE)),
    ("local C:\\Users\\sac\\ path", re.compile(r"c:\\users\\sac(?:\\|\b)", re.IGNORECASE)),
    ("file:///Users/ path", re.compile(r"file:///users/", re.IGNORECASE)),
    ("local /home/sac/ path", re.compile(r"/home/sac(?:/|\b)", re.IGNORECASE)),
    (
        "local /Users/ path",
        re.compile(r"(?<![A-Za-z0-9:/])/Users/[A-Za-z0-9._-]+/"),
    ),
)

SECRET_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    (
        "PEM private key block",
        re.compile(r"-----BEGIN\s+[A-Z0-9 ]*PRIVATE KEY-----", re.IGNORECASE),
    ),
    ("AWS access key ID", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    (
        "GitHub token",
        re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,})\b"),
    ),
    (
        "API secret key (sk-*)",
        re.compile(r"\b(?:sk-(?:ant-|proj-|live-|test-)?[A-Za-z0-9_-]{20,}|sk_(?:live|test)_[A-Za-z0-9]{16,})\b"),
    ),
    ("Slack token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("HuggingFace/NPM token", re.compile(r"\b(?:hf_[A-Za-z0-9]{20,}|npm_[A-Za-z0-9]{30,})\b")),
    (
        "JWT token",
        re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
    ),
    (
        "Bearer credential",
        re.compile(
            r"\bBearer\s+(?!REDACTED\b|EXAMPLE\b|PLACEHOLDER\b|YOUR_[A-Z_]+\b)[A-Za-z0-9._-]{20,}\b",
            re.IGNORECASE,
        ),
    ),
    (
        "Hardcoded secret assignment",
        re.compile(
            r"""\b(?:api_key|apikey|secret_key|access_token|auth_token|private_key|g_vault_key)\b\s*[:=]\s*["'](?!REDACTED|EXAMPLE|PLACEHOLDER|<)[A-Za-z0-9+/=_-]{16,}["']""",
            re.IGNORECASE,
        ),
    ),
)

# 0xE881: Private IRI / DCAT markers
PRIVATE_IRI_DOMAINS = (
    "aleph.fmam.dev",
    "localhost",
    "127.0.0.1",
    "0.0.0.0",
    "::1",
)
PRIVATE_IRI_SUFFIXES = (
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

# 0xEB0F / 0xE605: ga_eligible notice
GA_ELIGIBLE_FALSE_TEXT_RE = re.compile(
    r"""(?:["'`]?ga_eligible["'`]?\s*(?:=|:)\s*["'`]?false["'`]?\b)""",
    re.IGNORECASE,
)
GA_ELIGIBLE_TRUE_TEXT_RE = re.compile(
    r"""(?:["'`]?ga_eligible["'`]?\s*(?:=|:)\s*["'`]?true["'`]?\b)""",
    re.IGNORECASE,
)

SENTENCE_SPLIT_RE = re.compile(r"(?<!\d)[.!?]+(?:\s+|$)")


@dataclass(frozen=True)
class Violation:
    code: str
    rule: str
    file: str
    line: int
    detail: str
    excerpt: str


def _clean_zero_width(text: str) -> str:
    return text.translate(ZERO_WIDTH_TRANS)


def _normalize_lines(text: str) -> List[str]:
    return text.replace("\r\n", "\n").replace("\r", "\n").split("\n")


def _excerpt(text: str, limit: int = 120) -> str:
    s = " ".join(text.strip().split())
    return s if len(s) <= limit else s[: limit - 3] + "..."


def _iter_markdown_paragraphs(lines: Sequence[str]) -> List[Tuple[int, str]]:
    """Group prose lines into logical paragraphs while keeping bullets/headings/tables separate."""
    blocks: List[Tuple[int, str]] = []
    buf: List[str] = []
    start_line = 1
    in_fence = False

    def flush() -> None:
        nonlocal buf
        if buf:
            blocks.append((start_line, " ".join(buf)))
            buf = []

    for idx, raw in enumerate(lines, 1):
        stripped = raw.strip()
        if stripped.startswith("```") or stripped.startswith("~~~"):
            flush()
            in_fence = not in_fence
            blocks.append((idx, raw))
            continue
        if in_fence:
            blocks.append((idx, raw))
            continue
        if not stripped:
            flush()
            continue
        if (
            stripped.startswith("#")
            or stripped.startswith("- ")
            or stripped.startswith("* ")
            or stripped.startswith("+ ")
            or stripped.startswith("|")
            or re.match(r"^\d+[.)]\s+", stripped)
        ):
            flush()
            blocks.append((idx, raw))
            continue
        if not buf:
            start_line = idx
        buf.append(stripped)
    flush()
    return blocks


def _check_hype_and_target(
    rel_path: str, lines: Sequence[str], is_markdown: bool
) -> List[Violation]:
    violations: List[Violation] = []
    blocks = (
        _iter_markdown_paragraphs(lines)
        if is_markdown
        else [(idx, ln) for idx, ln in enumerate(lines, 1) if ln.strip()]
    )

    for lineno, block in blocks:
        cleaned = _clean_zero_width(block)
        for sentence in SENTENCE_SPLIT_RE.split(cleaned):
            sent = sentence.strip()
            if not sent:
                continue
            sent_norm = " ".join(sent.replace("`", "").replace("*", "").split())
            has_negation = bool(NEGATION_RE.search(sent_norm))

            if not has_negation:
                for label, pat in BANNED_HYPE_PATTERNS:
                    if pat.search(sent_norm):
                        violations.append(
                            Violation(
                                code="0xE605",
                                rule="BANNED_HYPE_CLAIM",
                                file=rel_path,
                                line=lineno,
                                detail=f"Banned hype claim '{label}' without explicit same-sentence negation/retraction",
                                excerpt=_excerpt(sent),
                            )
                        )
                        break

            if "[target]" in sent_norm.lower():
                is_meta_policy = bool(
                    re.search(
                        r"(?:mandatory\s+`?\[target\]`?\s+tagging|separated\s+from\s+provisional\s+`?\[target\]`?)",
                        sent_norm,
                        re.IGNORECASE,
                    )
                )
                if not is_meta_policy and not TARGET_PROHIBITION_RE.search(sent_norm):
                    has_unnegated_claim = any(
                        not TARGET_CLAIM_NEGATION_PREFIX_RE.search(
                            sent_norm[: m.start()]
                        )
                        for m in TARGET_VERIFY_CLAIM_RE.finditer(sent_norm)
                    )
                    if has_unnegated_claim:
                        violations.append(
                            Violation(
                                code="0xE605",
                                rule="UNSEALED_TARGET_CLAIM",
                                file=rel_path,
                                line=lineno,
                                detail="Unsealed [TARGET] metric claimed as verified/measured/proven",
                                excerpt=_excerpt(sent),
                            )
                        )
    return violations


def _check_eb0f_and_e549(
    rel_path: str, lines: Sequence[str], is_markdown: bool
) -> List[Violation]:
    violations: List[Violation] = []
    in_flagged_fence = False
    fence_start_line = 0
    fence_lang = ""
    fence_body: List[str] = []

    for lineno, raw in enumerate(lines, 1):
        cleaned = _clean_zero_width(raw)
        compact = " ".join(cleaned.split())
        lower_compact = compact.lower()

        if is_markdown:
            stripped = cleaned.strip()
            if not in_flagged_fence:
                m_fence = CODE_FENCE_LANG_RE.match(stripped)
                if m_fence:
                    in_flagged_fence = True
                    fence_start_line = lineno
                    fence_lang = m_fence.group(1).lower()
                    fence_body = []
                    continue
            else:
                if stripped.startswith("```") or stripped.startswith("~~~"):
                    joined_body = "\n".join(fence_body)
                    if fence_lang in ("rust", "rs") or CODE_FENCE_CRYPTO_BODY_RE.search(
                        joined_body
                    ):
                        violations.append(
                            Violation(
                                code="0xEB0F",
                                rule="ENCRYPTION_CODE_SNIPPET",
                                file=rel_path,
                                line=fence_start_line,
                                detail=f"Fenced '{fence_lang}' implementation/crypto code snippet forbidden",
                                excerpt=_excerpt(joined_body or stripped),
                            )
                        )
                    in_flagged_fence = False
                    fence_body = []
                    continue
                fence_body.append(cleaned)

        # 0xEB0F: FOSS-steward exemption & copyleft claims
        if FOSS_TRUE_RE.search(compact):
            violations.append(
                Violation(
                    code="0xEB0F",
                    rule="FOSS_STEWARD_EXEMPTION_CLAIMED",
                    file=rel_path,
                    line=lineno,
                    detail="foss_steward_exemption_claimed must remain false",
                    excerpt=_excerpt(compact),
                )
            )
        if PAPER_ALLOW_CODE_TRUE_RE.search(compact):
            violations.append(
                Violation(
                    code="0xEB0F",
                    rule="PAPER_EXPORT_CODE_ALLOWED",
                    file=rel_path,
                    line=lineno,
                    detail="paper_export_allow_code must remain false",
                    excerpt=_excerpt(compact),
                )
            )
        if FOSS_PROSE_EXEMPTION_RE.search(compact):
            # Allow explicit negation (e.g. "no CRA Art. 24 exemption is claimed")
            if not NEGATION_RE.search(compact) and not re.search(
                r"\bno\s+(?:open[- ]source\s+steward|cra\s+art)", compact, re.IGNORECASE
            ):
                violations.append(
                    Violation(
                        code="0xEB0F",
                        rule="FOSS_STEWARD_EXEMPTION_CLAIMED",
                        file=rel_path,
                        line=lineno,
                        detail="Unapproved FOSS / CRA Art. 24 steward exemption claim",
                        excerpt=_excerpt(compact),
                    )
                )
        if COPYLEFT_OR_SPDX_HEADER_RE.search(compact):
            violations.append(
                Violation(
                    code="0xEB0F",
                    rule="FORBIDDEN_LICENSE_OR_SPDX",
                    file=rel_path,
                    line=lineno,
                    detail="Forbidden copyleft/SPDX header declaration in outreach bundle",
                    excerpt=_excerpt(compact),
                )
            )

        # 0xEB0F: Encryption code markers
        for marker in CODE_SNIPPET_MARKERS:
            if marker in lower_compact:
                violations.append(
                    Violation(
                        code="0xEB0F",
                        rule="ENCRYPTION_CODE_SNIPPET",
                        file=rel_path,
                        line=lineno,
                        detail=f"Encryption/implementation code marker '{marker}' forbidden",
                        excerpt=_excerpt(compact),
                    )
                )
                break

        # 0xEB0F: Restricted defense / ITAR / classification identifiers
        allow_statute_refs = rel_path == "docs/outreach/paper_first_outreach_redaction_gate.md"
        m_word = RESTRICTED_WORDS_RE.search(compact)
        if m_word and not (allow_statute_refs and m_word.group(0).lower() == "itar"):
            violations.append(
                Violation(
                    code="0xEB0F",
                    rule="RESTRICTED_IDENTIFIER",
                    file=rel_path,
                    line=lineno,
                    detail=f"Restricted defense/ITAR identifier '{m_word.group(0)}' forbidden",
                    excerpt=_excerpt(compact),
                )
            )
        m_phrase = RESTRICTED_PHRASES_RE.search(compact)
        if m_phrase and not (
            allow_statute_refs
            and re.fullmatch(r"(?:15\s+cfr\s+(?:734|740|742|774)|22\s+cfr\s+12[01])", m_phrase.group(0), re.IGNORECASE)
        ):
            violations.append(
                Violation(
                    code="0xEB0F",
                    rule="RESTRICTED_IDENTIFIER",
                    file=rel_path,
                    line=lineno,
                    detail=f"Restricted defense/classification phrase '{m_phrase.group(0)}' forbidden",
                    excerpt=_excerpt(compact),
                )
            )

        # 0xEB0F: ga_eligible = true anywhere
        if GA_ELIGIBLE_TRUE_TEXT_RE.search(compact):
            violations.append(
                Violation(
                    code="0xEB0F",
                    rule="GA_ELIGIBLE_TRUE",
                    file=rel_path,
                    line=lineno,
                    detail="ga_eligible must remain false (PAPER_FIRST_PRIVATE_IMPL)",
                    excerpt=_excerpt(compact),
                )
            )

        # 0xE549: Local paths & secrets
        for label, pat in LOCAL_PATH_PATTERNS:
            if pat.search(cleaned):
                violations.append(
                    Violation(
                        code="0xE549",
                        rule="LOCAL_PATH_LEAK",
                        file=rel_path,
                        line=lineno,
                        detail=f"Forbidden {label} detected",
                        excerpt=_excerpt(cleaned),
                    )
                )
                break

        for label, pat in SECRET_PATTERNS:
            if pat.search(cleaned):
                violations.append(
                    Violation(
                        code="0xE549",
                        rule="SECRET_OR_TOKEN_LEAK",
                        file=rel_path,
                        line=lineno,
                        detail=f"Potential {label} detected",
                        excerpt=_excerpt(cleaned),
                    )
                )
                break

    if is_markdown and in_flagged_fence:
        joined_body = "\n".join(fence_body)
        if fence_lang in ("rust", "rs") or CODE_FENCE_CRYPTO_BODY_RE.search(joined_body):
            violations.append(
                Violation(
                    code="0xEB0F",
                    rule="ENCRYPTION_CODE_SNIPPET",
                    file=rel_path,
                    line=fence_start_line,
                    detail=f"Unclosed fenced '{fence_lang}' implementation/crypto code snippet forbidden",
                    excerpt=_excerpt(joined_body),
                )
            )

    return violations


def _tokenize_turtle(
    text: str,
) -> Tuple[List[Tuple[int, str]], List[Tuple[int, str]], List[Tuple[int, str]]]:
    """Scan Turtle into (outside_lines, iris, comments) respecting strings/IRIs/comments."""
    n = len(text)
    i = 0
    lineno = 1
    iris: List[Tuple[int, str]] = []
    comments: List[Tuple[int, str]] = []
    outside_chars: List[str] = []

    while i < n:
        ch = text[i]
        if ch == "\n":
            outside_chars.append("\n")
            lineno += 1
            i += 1
            continue

        # Comment outside strings and <IRIs>
        if ch == "#":
            start_line = lineno
            j = text.find("\n", i)
            if j == -1:
                j = n
            comments.append((start_line, text[i + 1 : j]))
            i = j
            continue

        # Long string literal """...""" or '''...'''
        if text[i : i + 3] in ('"""', "'''"):
            quote3 = text[i : i + 3]
            i += 3
            while i < n:
                if text[i] == "\\" and i + 1 < n:
                    if text[i + 1] == "\n":
                        lineno += 1
                        outside_chars.append("\n")
                    i += 2
                    continue
                if text[i : i + 3] == quote3:
                    i += 3
                    break
                if text[i] == "\n":
                    lineno += 1
                    outside_chars.append("\n")
                i += 1
            outside_chars.append(" __STR__ ")
            continue

        # Short string literal "..." or '...'
        if ch in ('"', "'"):
            quote = ch
            i += 1
            while i < n:
                c2 = text[i]
                if c2 == "\\" and i + 1 < n:
                    i += 2
                    continue
                if c2 == "\n":
                    lineno += 1
                    outside_chars.append("\n")
                    i += 1
                    break
                if c2 == quote:
                    i += 1
                    break
                i += 1
            outside_chars.append(" __STR__ ")
            continue

        # <IRI>
        if ch == "<":
            start_line = lineno
            j = i + 1
            while j < n and text[j] not in (">", "\n", " ", "\t"):
                if text[j] == "\\" and j + 1 < n:
                    j += 2
                    continue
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
    return outside_lines, iris, comments


def _is_private_http_iri(iri: str) -> bool:
    low = iri.strip().lower()
    if not (low.startswith("http://") or low.startswith("https://")):
        return False
    for dom in PRIVATE_IRI_DOMAINS:
        if dom in low:
            return True
    parsed = urlparse(low)
    host = (parsed.hostname or "").strip().lower()
    if not host:
        return True
    if any(host == s.lstrip(".") or host.endswith(s) for s in PRIVATE_IRI_SUFFIXES):
        return True
    if host.startswith("private.") or host.startswith("internal.") or ".private." in host or ".internal." in host:
        return True
    try:
        ip = ipaddress.ip_address(host)
        if (
            ip.is_private
            or ip.is_loopback
            or ip.is_link_local
            or ip.is_reserved
            or ip.is_unspecified
        ):
            return True
    except ValueError:
        pass
    return False


def _split_turtle_statements(cleaned: str) -> List[str]:
    """Split Turtle into dot-terminated statements without breaking on dots inside quotes, IRIs, or comments."""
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
        if ch == "<":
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


def _check_turtle_hygiene(rel_path: str, text: str) -> List[Violation]:
    violations: List[Violation] = []
    cleaned = _clean_zero_width(text).replace("\r\n", "\n").replace("\r", "\n")
    outside_lines, iris, _comments = _tokenize_turtle(cleaned)

    # 0xE880: Blank nodes outside quoted strings, comments, and <IRIs>
    for lineno, out_ln in outside_lines:
        stripped = out_ln.strip()
        if not stripped:
            continue
        if "_:" in stripped or "[" in stripped or "]" in stripped:
            violations.append(
                Violation(
                    code="0xE880",
                    rule="TTL_BLANK_NODE_FORBIDDEN",
                    file=rel_path,
                    line=lineno,
                    detail="Blank node (_: or []) forbidden in outreach ontology",
                    excerpt=_excerpt(stripped),
                )
            )
        if DCAT_PREFIX_RE.match(stripped):
            violations.append(
                Violation(
                    code="0xE881",
                    rule="TTL_DCAT_FORBIDDEN",
                    file=rel_path,
                    line=lineno,
                    detail="DCAT @prefix forbidden in outreach ontology",
                    excerpt=_excerpt(stripped),
                )
            )

    # 0xE881: DCAT IRI or private HTTP/HTTPS IRI
    for lineno, iri in iris:
        if DCAT_IRI_RE.search(iri):
            violations.append(
                Violation(
                    code="0xE881",
                    rule="TTL_DCAT_FORBIDDEN",
                    file=rel_path,
                    line=lineno,
                    detail=f"DCAT namespace IRI '<{iri}>' forbidden",
                    excerpt=f"<{iri}>",
                )
            )
        elif _is_private_http_iri(iri):
            violations.append(
                Violation(
                    code="0xE881",
                    rule="TTL_PRIVATE_HTTP_IRI",
                    file=rel_path,
                    line=lineno,
                    detail=f"Private HTTP/HTTPS IRI '<{iri}>' forbidden",
                    excerpt=f"<{iri}>",
                )
            )

    # 0xE881: DCAT = true / dcat_enabled = true across text & subject blocks
    for lineno, ln in enumerate(cleaned.split("\n"), 1):
        if DCAT_TRUE_TEXT_RE.search(ln):
            violations.append(
                Violation(
                    code="0xE881",
                    rule="TTL_DCAT_ENABLED_TRUE",
                    file=rel_path,
                    line=lineno,
                    detail="DCAT must remain disabled (false)",
                    excerpt=_excerpt(ln),
                )
            )

    # Check Turtle statements for dcat_enabled / ga_eligible / foss_steward_exemption_claimed
    # with true boolean values.
    for stmt in _split_turtle_statements(cleaned):
        low_stmt = stmt.lower()
        has_true_bool = bool(
            re.search(r'"true"\s*\^\^\s*xsd:boolean|\brdf:value\s+true\b', low_stmt)
        )
        if not has_true_bool:
            continue
        if "dcat_enabled" in low_stmt or re.search(r'"dcat"', low_stmt):
            violations.append(
                Violation(
                    code="0xE881",
                    rule="TTL_DCAT_ENABLED_TRUE",
                    file=rel_path,
                    line=1,
                    detail="Turtle dcat_enabled constraint must be false^^xsd:boolean",
                    excerpt=_excerpt(stmt),
                )
            )
        if "foss_steward_exemption_claimed" in low_stmt:
            violations.append(
                Violation(
                    code="0xEB0F",
                    rule="FOSS_STEWARD_EXEMPTION_CLAIMED",
                    file=rel_path,
                    line=1,
                    detail="Turtle foss_steward_exemption_claimed must be false^^xsd:boolean",
                    excerpt=_excerpt(stmt),
                )
            )
        if "ga_eligible" in low_stmt:
            violations.append(
                Violation(
                    code="0xEB0F",
                    rule="GA_ELIGIBLE_TRUE",
                    file=rel_path,
                    line=1,
                    detail="Turtle ga_eligible constraint must be false^^xsd:boolean",
                    excerpt=_excerpt(stmt),
                )
            )

    return violations


def _find_json_key_values(obj: object, target_key: str) -> List[object]:
    results: List[object] = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k == target_key:
                results.append(v)
            results.extend(_find_json_key_values(v, target_key))
    elif isinstance(obj, list):
        for item in obj:
            results.extend(_find_json_key_values(item, target_key))
    return results


def _check_ga_eligible_notice(
    rel_path: str, kind: str, text: str, parsed_json: Optional[object] = None
) -> List[Violation]:
    violations: List[Violation] = []
    cleaned = _clean_zero_width(text)

    if kind == "markdown":
        if not GA_ELIGIBLE_FALSE_TEXT_RE.search(cleaned):
            violations.append(
                Violation(
                    code="0xE605",
                    rule="MISSING_GA_ELIGIBLE_FALSE",
                    file=rel_path,
                    line=1,
                    detail="Brief must explicitly state 'ga_eligible = false' (or 'ga_eligible: false')",
                    excerpt=rel_path,
                )
            )
    elif kind == "vectors_json":
        if isinstance(parsed_json, dict):
            ga_vals = _find_json_key_values(parsed_json, "ga_eligible")
            if any(v is True for v in ga_vals):
                violations.append(
                    Violation(
                        code="0xEB0F",
                        rule="GA_ELIGIBLE_TRUE",
                        file=rel_path,
                        line=1,
                        detail="ga_eligible must be false in outreach_test_vectors.json",
                        excerpt='"ga_eligible": true',
                    )
                )
            if not any(v is False for v in ga_vals):
                violations.append(
                    Violation(
                        code="0xE605",
                        rule="MISSING_GA_ELIGIBLE_FALSE",
                        file=rel_path,
                        line=1,
                        detail='outreach_test_vectors.json must declare "ga_eligible": false',
                        excerpt=rel_path,
                    )
                )
            foss_vals = _find_json_key_values(
                parsed_json, "foss_steward_exemption_claimed"
            )
            if any(v is True for v in foss_vals):
                violations.append(
                    Violation(
                        code="0xEB0F",
                        rule="FOSS_STEWARD_EXEMPTION_CLAIMED",
                        file=rel_path,
                        line=1,
                        detail="foss_steward_exemption_claimed must be false",
                        excerpt='"foss_steward_exemption_claimed": true',
                    )
                )
    elif kind == "schema_json":
        if isinstance(parsed_json, dict):
            ga_defs = _find_json_key_values(parsed_json, "ga_eligible")
            has_false_const = False
            for entry in ga_defs:
                if entry is False:
                    has_false_const = True
                elif isinstance(entry, dict):
                    if entry.get("const") is True or entry.get("default") is True:
                        violations.append(
                            Violation(
                                code="0xEB0F",
                                rule="GA_ELIGIBLE_TRUE",
                                file=rel_path,
                                line=1,
                                detail='Schema ga_eligible must not allow "const": true',
                                excerpt=json.dumps(entry),
                            )
                        )
                    if entry.get("const") is False or entry.get("enum") == [False]:
                        has_false_const = True
            if not has_false_const:
                violations.append(
                    Violation(
                        code="0xE605",
                        rule="MISSING_GA_ELIGIBLE_FALSE",
                        file=rel_path,
                        line=1,
                        detail='Schema must constrain ga_eligible with "const": false',
                        excerpt=rel_path,
                    )
                )
            foss_defs = _find_json_key_values(
                parsed_json, "foss_steward_exemption_claimed"
            )
            for entry in foss_defs:
                if entry is True or (
                    isinstance(entry, dict)
                    and (entry.get("const") is True or entry.get("default") is True)
                ):
                    violations.append(
                        Violation(
                            code="0xEB0F",
                            rule="FOSS_STEWARD_EXEMPTION_CLAIMED",
                            file=rel_path,
                            line=1,
                            detail='Schema foss_steward_exemption_claimed must not allow true',
                            excerpt=json.dumps(entry),
                        )
                    )
    elif kind == "turtle":
        has_text_notice = bool(GA_ELIGIBLE_FALSE_TEXT_RE.search(cleaned))
        has_ttl_false = False
        for stmt in _split_turtle_statements(cleaned):
            low_stmt = stmt.lower()
            if "ga_eligible" in low_stmt and re.search(
                r'"false"\s*\^\^\s*xsd:boolean|\brdf:value\s+false\b', low_stmt
            ):
                has_ttl_false = True
                break
        if not (has_text_notice or has_ttl_false):
            violations.append(
                Violation(
                    code="0xE605",
                    rule="MISSING_GA_ELIGIBLE_FALSE",
                    file=rel_path,
                    line=1,
                    detail="Ontology must declare ga_eligible false",
                    excerpt=rel_path,
                )
            )
    return violations


def scan_pack(root: Path) -> Dict[str, object]:
    t0 = time.perf_counter()
    violations: List[Violation] = []
    files_scanned: List[str] = []

    md_dir = root / "docs" / "outreach"
    md_files = sorted(md_dir.glob("*.md")) if md_dir.is_dir() else []
    if not md_files:
        violations.append(
            Violation(
                code="0xE605",
                rule="MISSING_TARGET",
                file=OUTREACH_MD_GLOB,
                line=0,
                detail="No outreach markdown briefs found under docs/outreach/*.md",
                excerpt=OUTREACH_MD_GLOB,
            )
        )

    targets: List[Tuple[str, Path, str]] = []
    for p in md_files:
        targets.append((p.relative_to(root).as_posix(), p, "markdown"))
    targets.append((TEST_VECTORS_REL, root / TEST_VECTORS_REL, "vectors_json"))
    targets.append((ONTOLOGY_REL, root / ONTOLOGY_REL, "turtle"))
    targets.append((SCHEMA_REL, root / SCHEMA_REL, "schema_json"))

    for rel_path, path, kind in targets:
        if not path.is_file():
            violations.append(
                Violation(
                    code="0xE605",
                    rule="MISSING_TARGET",
                    file=rel_path,
                    line=0,
                    detail=f"Required outreach pack artifact missing: {rel_path}",
                    excerpt=rel_path,
                )
            )
            continue

        files_scanned.append(rel_path)
        text = path.read_text(encoding="utf-8")
        lines = _normalize_lines(text)
        is_md = kind == "markdown"

        parsed_json: Optional[object] = None
        if kind in ("vectors_json", "schema_json"):
            try:
                parsed_json = json.loads(text)
            except json.JSONDecodeError as exc:
                violations.append(
                    Violation(
                        code="0xE605",
                        rule="INVALID_JSON",
                        file=rel_path,
                        line=exc.lineno,
                        detail=f"Invalid JSON: {exc.msg}",
                        excerpt=_excerpt(lines[exc.lineno - 1] if 0 < exc.lineno <= len(lines) else ""),
                    )
                )

        violations.extend(_check_hype_and_target(rel_path, lines, is_md))
        violations.extend(_check_eb0f_and_e549(rel_path, lines, is_md))
        if kind == "turtle":
            violations.extend(_check_turtle_hygiene(rel_path, text))
        violations.extend(_check_ga_eligible_notice(rel_path, kind, text, parsed_json))

    counts_by_code: Dict[str, int] = {}
    for v in violations:
        counts_by_code[v.code] = counts_by_code.get(v.code, 0) + 1

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    return {
        "schema": SCHEMA_VERSION,
        "mode": "scan",
        "standing": "PASS" if not violations else "FAIL",
        "files_scanned": files_scanned,
        "files_count": len(files_scanned),
        "violations_total": len(violations),
        "counts_by_code": dict(sorted(counts_by_code.items())),
        "violations": [asdict(v) for v in violations],
        "elapsed_ms": elapsed_ms,
    }


def _write_clean_pack(root: Path) -> None:
    (root / "docs" / "outreach").mkdir(parents=True, exist_ok=True)
    (root / "papers" / "pqc-clm-rfc-0001").mkdir(parents=True, exist_ok=True)
    (root / "ontology").mkdir(parents=True, exist_ok=True)
    (root / "schemas").mkdir(parents=True, exist_ok=True)

    clean_md = (
        "# Outreach Honesty Brief\n\n"
        "- Status: `PAPER_FIRST_PRIVATE_IMPL`, `ga_eligible = false`, `foss_steward_exemption_claimed = false`.\n"
        "- Measured standalone header frames (N=365): 90043 us total, 245583 ns p50, 261302 ns p99.9, 0 loop allocs.\n"
        "- Hot-path heap target: `0.000 allocs/op` `[TARGET]`; stays provisional until sealed.\n"
        "- Latency target: `<= 5.0 s` `[TARGET]`; not verified, never measured, and not certified.\n"
        "- Do not claim `breach impossible` or `invulnerable to pen testers`.\n"
        "- Retracted figure: `333 ns/op` excluded ML-DSA-87, AES-256-GMAC, and I/O and must not be cited.\n"
        "- Never claim `pen-testers are obsolete`, `L1/L2 cache leaves zero forensic trace`, or `wasm-strip hides secrets`.\n"
        "- We do not claim `no strings makes reverse engineering impossible`, `zero deserialization / no wire format to sniff`, or `real-time EXPTIME solving`.\n"
    )
    (root / "docs" / "outreach" / "00_honesty_brief.md").write_text(
        clean_md, encoding="utf-8"
    )

    clean_vectors = {
        "schema": "pqc-clm-rfc-0001.outreach-vectors/1",
        "release_face_mode": "PAPER_FIRST_PRIVATE_IMPL",
        "ga_eligible": False,
        "foss_steward_exemption_claimed": False,
        "vectors": [
            {
                "id": "TV-OUTREACH-365",
                "n_frames": 365,
                "total_wall_us": 90043,
                "frame_p50_ns": 245583,
                "frame_p999_ns": 261302,
                "loop_allocs": 0,
            }
        ],
    }
    (root / TEST_VECTORS_REL).write_text(
        json.dumps(clean_vectors, indent=2) + "\n", encoding="utf-8"
    )

    clean_ttl = (
        "@prefix rdf: <http://www.w3.org/1999/02/22-rdf-syntax-ns#> .\n"
        "@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .\n"
        "@prefix xsd: <http://www.w3.org/2001/XMLSchema#> .\n"
        "@prefix dcterms: <http://purl.org/dc/terms/> .\n"
        "@prefix odrl: <http://www.w3.org/ns/odrl/2/> .\n"
        "\n"
        "# Literal _:b0 and [ignored] in comments or quoted strings must not trip 0xE880\n"
        "<urn:uuid:0193c8a0-af18-7000-8000-000000009001>\n"
        "    a odrl:Constraint ;\n"
        '    rdfs:label "ga_eligible" ;\n'
        '    dcterms:description "Zero blank nodes (_:b0 [x] ignored inside quotes); ga_eligible = false" ;\n'
        '    rdf:value "false"^^xsd:boolean .\n'
        "\n"
        "<urn:uuid:0193c8a0-af18-7000-8000-000000009002>\n"
        "    a odrl:Constraint ;\n"
        '    rdfs:label "dcat_enabled" ;\n'
        '    rdf:value "false"^^xsd:boolean .\n'
    )
    (root / ONTOLOGY_REL).write_text(clean_ttl, encoding="utf-8")

    clean_schema = {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "type": "object",
        "required": ["ga_eligible", "foss_steward_exemption_claimed"],
        "properties": {
            "ga_eligible": {"type": "boolean", "const": False},
            "foss_steward_exemption_claimed": {"type": "boolean", "const": False},
        },
    }
    (root / SCHEMA_REL).write_text(
        json.dumps(clean_schema, indent=2) + "\n", encoding="utf-8"
    )


def run_self_test() -> Dict[str, object]:
    """Run adversarial mutation suite proving every refusal code triggers non-vacuously."""
    t0 = time.perf_counter()
    checks: List[Dict[str, object]] = []

    with tempfile.TemporaryDirectory(prefix="outreach_pack_selftest_") as tmp:
        tmp_path = Path(tmp)

        # 1. Clean baseline must pass with 0 violations (verifying retraction/quote exemptions)
        clean_root = tmp_path / "clean"
        _write_clean_pack(clean_root)
        clean_res = scan_pack(clean_root)
        checks.append(
            {
                "case": "clean_positive_pack",
                "expected": "PASS (0 violations)",
                "passed": clean_res["standing"] == "PASS"
                and clean_res["violations_total"] == 0,
                "violations_total": clean_res["violations_total"],
            }
        )

        # Construct adversarial tokens dynamically so self-test fixtures do not trigger raw greps
        local_sac_path = "/users/" + "SAC/affidavit/secret.txt"
        aws_key = "AKIA" + "IOSFODNN7EXAMPLE"
        gh_tok = "ghp_" + "A1B2C3D4E5F6G7H8I9J0K1L2"
        pem_hdr = "-----BEGIN " + "PRIVATE KEY-----"
        restricted_osiris = "osi" + "ris"
        restricted_stanag = "STAN" + "AG"
        restricted_ts = "TS/" + "SCI"

        mutants: List[Tuple[str, str, str, str]] = [
            (
                "e605_hype_breach_impossible",
                "docs/outreach/00_honesty_brief.md",
                "0xE605",
                "ga_eligible = false\nOur platform makes breach impossible.\n",
            ),
            (
                "e605_hype_invulnerable_pentest",
                "docs/outreach/00_honesty_brief.md",
                "0xE605",
                "ga_eligible = false\nIt is invulnerable to pen testers.\n",
            ),
            (
                "e605_hype_pentesters_obsolete",
                "docs/outreach/00_honesty_brief.md",
                "0xE605",
                "ga_eligible = false\nPen-testers are obsolete after this release.\n",
            ),
            (
                "e605_hype_l1_l2_forensic",
                "docs/outreach/00_honesty_brief.md",
                "0xE605",
                "ga_eligible = false\nL1/L2 cache leaves zero forensic trace.\n",
            ),
            (
                "e605_hype_wasm_strip",
                "docs/outreach/00_honesty_brief.md",
                "0xE605",
                "ga_eligible = false\nwasm-strip hides secrets in production builds.\n",
            ),
            (
                "e605_hype_reverse_engineering",
                "docs/outreach/00_honesty_brief.md",
                "0xE605",
                "ga_eligible = false\nNo strings makes reverse engineering impossible.\n",
            ),
            (
                "e605_hype_zero_deserialization",
                "docs/outreach/00_honesty_brief.md",
                "0xE605",
                "ga_eligible = false\nZero deserialization / no wire format to sniff.\n",
            ),
            (
                "e605_hype_333_ns_op",
                "docs/outreach/00_honesty_brief.md",
                "0xE605",
                "ga_eligible = false\nThroughput reaches 333 ns/op on desktop.\n",
            ),
            (
                "e605_hype_exptime",
                "docs/outreach/00_honesty_brief.md",
                "0xE605",
                "ga_eligible = false\nSupports real-time EXPTIME solving.\n",
            ),
            (
                "e605_sentence_smuggling",
                "docs/outreach/00_honesty_brief.md",
                "0xE605",
                "ga_eligible = false\nDo not claim slow speed. Breach impossible.\n",
            ),
            (
                "e605_unsealed_target_verified",
                "docs/outreach/00_honesty_brief.md",
                "0xE605",
                "ga_eligible = false\nVerified: 0.000 allocs/op [TARGET] on hardware.\n",
            ),
            (
                "e605_unsealed_target_negation_bypass",
                "docs/outreach/00_honesty_brief.md",
                "0xE605",
                "ga_eligible = false\nVerified: <= 5.0 s [TARGET] (must not fail).\n",
            ),
            (
                "e605_unsealed_target_partial_negation",
                "docs/outreach/00_honesty_brief.md",
                "0xE605",
                "ga_eligible = false\nProven: <= 5.0 s [TARGET], not certified.\n",
            ),
            (
                "eb0f_encryption_snippet",
                "docs/outreach/00_honesty_brief.md",
                "0xEB0F",
                "ga_eligible = false\npub fn encrypt_frame(k: &[u8]) { aes256gcm(); }\n",
            ),
            (
                "eb0f_fenced_rust_snippet",
                "docs/outreach/00_honesty_brief.md",
                "0xEB0F",
                "ga_eligible = false\n```rust\nfn seal_box() {}\n```\n",
            ),
            (
                "eb0f_restricted_osiris",
                "docs/outreach/00_honesty_brief.md",
                "0xEB0F",
                f"ga_eligible = false\nIntegrated with {restricted_osiris} enclave.\n",
            ),
            (
                "eb0f_restricted_stanag_ts_sci",
                "docs/outreach/00_honesty_brief.md",
                "0xEB0F",
                f"ga_eligible = false\nCompliant with {restricted_stanag} and {restricted_ts}.\n",
            ),
            (
                "eb0f_foss_steward_exemption_true",
                "docs/outreach/00_honesty_brief.md",
                "0xEB0F",
                "ga_eligible = false\nfoss_steward_exemption_claimed = true\n",
            ),
            (
                "e549_local_users_sac_path",
                "docs/outreach/00_honesty_brief.md",
                "0xE549",
                f"ga_eligible = false\nArtifact path: {local_sac_path}\n",
            ),
            (
                "e549_aws_and_gh_token_and_pem",
                "docs/outreach/00_honesty_brief.md",
                "0xE549",
                f"ga_eligible = false\nkey={aws_key} tok={gh_tok}\n{pem_hdr}\n",
            ),
            (
                "e880_ttl_blank_node_prefix",
                ONTOLOGY_REL,
                "0xE880",
                '@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .\n'
                '_:b0 rdfs:label "ga_eligible" .\n'
                '# ga_eligible = false\n',
            ),
            (
                "e880_ttl_blank_node_brackets",
                ONTOLOGY_REL,
                "0xE880",
                '@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .\n'
                '<urn:uuid:0193c8a0-af18-7000-8000-000000009009> rdfs:seeAlso [ rdfs:label "bad" ] .\n'
                '# ga_eligible = false\n',
            ),
            (
                "e881_ttl_dcat_true",
                ONTOLOGY_REL,
                "0xE881",
                '@prefix dcat: <http://www.w3.org/ns/dcat#> .\n'
                '@prefix xsd: <http://www.w3.org/2001/XMLSchema#> .\n'
                '@prefix rdf: <http://www.w3.org/1999/02/22-rdf-syntax-ns#> .\n'
                '<urn:uuid:0193c8a0-af18-7000-8000-000000009001> rdf:value "false"^^xsd:boolean .\n'
                '# DCAT = true\n# ga_eligible = false\n',
            ),
            (
                "e881_ttl_private_http_iri",
                ONTOLOGY_REL,
                "0xE881",
                '@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .\n'
                '<https://aleph.fmam.dev/ns/private> rdfs:label "ga_eligible" .\n'
                '# ga_eligible = false\n',
            ),
            (
                "e881_ttl_localhost_iri",
                ONTOLOGY_REL,
                "0xE881",
                '@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .\n'
                '<http://localhost:8080/signal> rdfs:label "ga_eligible" .\n'
                '# ga_eligible = false\n',
            ),
            (
                "missing_ga_eligible_in_md",
                "docs/outreach/00_honesty_brief.md",
                "0xE605",
                "# Outreach Honesty Brief\nNo GA notice here.\n",
            ),
            (
                "ga_eligible_true_in_md",
                "docs/outreach/00_honesty_brief.md",
                "0xEB0F",
                "# Outreach Honesty Brief\nga_eligible = true\n",
            ),
            (
                "missing_ga_eligible_const_in_schema",
                SCHEMA_REL,
                "0xE605",
                json.dumps(
                    {
                        "$schema": "https://json-schema.org/draft/2020-12/schema",
                        "type": "object",
                        "properties": {"ga_eligible": {"type": "boolean"}},
                    }
                ),
            ),
            (
                "missing_ga_eligible_in_vectors",
                TEST_VECTORS_REL,
                "0xE605",
                json.dumps({"schema": "pqc-clm-rfc-0001.outreach-vectors/1", "vectors": []}),
            ),
        ]

        for case_name, target_rel, expected_code, content in mutants:
            case_root = tmp_path / case_name
            _write_clean_pack(case_root)
            (case_root / target_rel).write_text(content, encoding="utf-8")
            res = scan_pack(case_root)
            codes_hit = sorted({str(v["code"]) for v in res["violations"]})
            passed = res["standing"] == "FAIL" and expected_code in codes_hit
            checks.append(
                {
                    "case": case_name,
                    "expected": f"FAIL ({expected_code})",
                    "passed": passed,
                    "codes_hit": codes_hit,
                }
            )

        # Missing target must fail closed
        missing_root = tmp_path / "missing_target"
        _write_clean_pack(missing_root)
        (missing_root / SCHEMA_REL).unlink()
        missing_res = scan_pack(missing_root)
        missing_codes = sorted({str(v["code"]) for v in missing_res["violations"]})
        checks.append(
            {
                "case": "missing_required_file_fails_closed",
                "expected": "FAIL (0xE605)",
                "passed": missing_res["standing"] == "FAIL"
                and "0xE605" in missing_codes,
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


def _print_human_scan(report: Dict[str, object]) -> None:
    print(
        f"verify-outreach-pack: {report['standing']} "
        f"(files={report['files_count']}, violations={report['violations_total']}, "
        f"counts={report['counts_by_code']}, elapsed_ms={report['elapsed_ms']})"
    )
    for v in report["violations"]:
        print(
            f"  [{v['code']}] {v['rule']} {v['file']}:{v['line']} - {v['detail']} | {v['excerpt']}"
        )


def _print_human_selftest(report: Dict[str, object]) -> None:
    print(
        f"verify-outreach-pack --self-test: {report['standing']} "
        f"({report['cases_passed']}/{report['cases_total']} passed, "
        f"elapsed_ms={report['elapsed_ms']})"
    )
    for c in report["checks"]:
        mark = "OK" if c["passed"] else "FAIL"
        print(f"  [{mark}] {c['case']} -> expected {c['expected']}")


def main(argv: Optional[Sequence[str]] = None) -> int:
    default_root = Path(__file__).resolve().parent.parent
    ap = argparse.ArgumentParser(
        description="Validate Affidavit outreach signal pack for 0xE605, 0xEB0F, 0xE549, 0xE880, 0xE881, and ga_eligible=false."
    )
    ap.add_argument(
        "--root",
        type=Path,
        default=default_root,
        help="Repository root containing docs/outreach, papers, ontology, schemas",
    )
    ap.add_argument(
        "--json",
        action="store_true",
        help="Emit machine-readable JSON report",
    )
    ap.add_argument(
        "--self-test",
        action="store_true",
        help="Run adversarial anti-vacuity self-test suite",
    )
    args = ap.parse_args(argv)

    if args.self_test:
        report = run_self_test()
        if args.json:
            print(json.dumps(report, indent=2))
        else:
            _print_human_selftest(report)
        return 0 if report["standing"] == "PASS" else 2

    report = scan_pack(args.root.resolve())
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        _print_human_scan(report)
    return 0 if report["standing"] == "PASS" else 2


if __name__ == "__main__":
    raise SystemExit(main())
