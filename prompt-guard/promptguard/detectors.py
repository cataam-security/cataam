"""Detection engine for Prompt Guard.

Supports regex, entropy, checksums and common secret obfuscation.
Pure standard library — no third-party dependencies.
"""

from __future__ import annotations

import base64
import binascii
import json
import math
import re
from dataclasses import dataclass
from pathlib import Path
from typing import List, Optional
from urllib.parse import unquote

_RULES_PATH = Path(__file__).with_name("rules.json")

SEVERITY_ORDER = {
    "CRITICAL": 4,
    "HIGH": 3,
    "MEDIUM": 2,
    "LOW": 1,
    "INFO": 0,
}

ZERO_WIDTH = {"\u200b", "\u200c", "\u200d", "\ufeff", "\u2060"}

HOMOGLYPHS = str.maketrans(
    {
        "а": "a",
        "е": "e",
        "о": "o",
        "р": "p",
        "с": "c",
        "х": "x",
        "А": "A",
        "Е": "E",
        "К": "K",
        "М": "M",
        "О": "O",
        "Р": "P",
        "Ѕ": "S",
        "Т": "T",
    }
)


def max_severity(findings) -> str:
    if not findings:
        return "NONE"
    return max(findings, key=lambda f: SEVERITY_ORDER.get(f.severity, 0)).severity


@dataclass
class Finding:
    rule_id: str
    label: str
    category: str
    severity: str
    start: int
    end: int
    match: str
    detail: str = ""

    def redacted_preview(self) -> str:
        m = self.match
        if not m:
            return "***"
        if len(m) <= 8:
            return m[0] + "***"
        return f"{m[:3]}…{m[-2:]} ({len(m)} chars)"

    def to_dict(self) -> dict:
        return {
            "rule_id": self.rule_id,
            "label": self.label,
            "category": self.category,
            "severity": self.severity,
            "start": self.start,
            "end": self.end,
            "preview": self.redacted_preview(),
            "detail": self.detail,
        }


def _shannon_entropy(s: str) -> float:
    if not s:
        return 0.0

    counts = {c: s.count(c) for c in set(s)}
    n = len(s)

    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def _luhn_ok(digits: str) -> bool:
    d = [int(c) for c in digits if c.isdigit()]

    if not 13 <= len(d) <= 19:
        return False

    total = 0

    for i, n in enumerate(reversed(d)):
        if i % 2:
            n *= 2
            if n > 9:
                n -= 9
        total += n

    return total % 10 == 0


_GSTIN_CHARS = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"
_GSTIN_STATE_CODES = {f"{n:02d}" for n in range(1, 39)} | {"97", "99"}


def _gstin_ok(s: str) -> bool:
    if not re.fullmatch(
        r"[0-9]{2}[A-Z]{5}[0-9]{4}[A-Z][1-9A-Z]Z[0-9A-Z]",
        s,
    ):
        return False
    if s[:2] not in _GSTIN_STATE_CODES:
        return False
    factor = 1
    total = 0

    for ch in s[:14]:
        value = _GSTIN_CHARS.index(ch) * factor
        total += value // 36 + value % 36
        factor = 2 if factor == 1 else 1

    expected = _GSTIN_CHARS[(36 - total % 36) % 36]
    return expected == s[14]


# Verhoeff checksum tables
_D = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
    [1, 2, 3, 4, 0, 6, 7, 8, 9, 5],
    [2, 3, 4, 0, 1, 7, 8, 9, 5, 6],
    [3, 4, 0, 1, 2, 8, 9, 5, 6, 7],
    [4, 0, 1, 2, 3, 9, 5, 6, 7, 8],
    [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
    [6, 5, 9, 8, 7, 1, 0, 4, 3, 2],
    [7, 6, 5, 9, 8, 2, 1, 0, 4, 3],
    [8, 7, 6, 5, 9, 3, 2, 1, 0, 4],
    [9, 8, 7, 6, 5, 4, 3, 2, 1, 0],
]

_P = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
    [1, 5, 7, 6, 2, 8, 3, 0, 9, 4],
    [5, 8, 0, 3, 7, 9, 6, 1, 4, 2],
    [8, 9, 1, 6, 0, 4, 3, 5, 2, 7],
    [9, 4, 5, 3, 1, 2, 6, 8, 7, 0],
    [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
    [2, 7, 9, 3, 8, 0, 6, 4, 1, 5],
    [7, 0, 4, 6, 9, 1, 3, 2, 5, 8],
]


def _verhoeff_ok(number: str) -> bool:
    if not number.isdigit() or len(number) != 12:
        return False

    c = 0

    for i, ch in enumerate(reversed(number)):
        c = _D[c][_P[i % 8][int(ch)]]

    return c == 0


def _iban_ok(value: str) -> bool:
    s = re.sub(r"\s+", "", value).upper()

    if not re.fullmatch(r"[A-Z]{2}\d{2}[A-Z0-9]{11,30}", s):
        return False

    rearranged = s[4:] + s[:4]
    expanded = "".join(str(int(ch, 36)) for ch in rearranged)

    return int(expanded) % 97 == 1


_ENTROPY_TOKEN_RE = re.compile(r"[A-Za-z0-9+/=_-]{16,}")


def _is_base64_data_url_payload(text: str, start: int) -> bool:
    prefix = text[max(0, start - 256) : start]
    return bool(re.search(r"(?i)data:[^,\s]*;base64,\s*$", prefix))


def _looks_like_camel_case_identifier(token: str) -> bool:
    if not token.isidentifier():
        return False

    words = re.findall(
        r"[A-Z]?[a-z]+|[A-Z]+(?=[A-Z]|$)",
        token,
    )

    return len(words) >= 3 and sum(len(word) >= 3 for word in words) >= 3


_EXTRA_RULES = [
    {
        "id": "iban",
        "label": "IBAN",
        "category": "pii",
        "severity": "HIGH",
        "pattern": r"\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b",
        "validator": "iban",
    },
    {
        "id": "aadhaar",
        "label": "Aadhaar Number",
        "category": "pii",
        "severity": "HIGH",
        "pattern": r"\b\d{12}\b",
        "validator": "aadhaar",
    },
]


def _mapped_view(text: str, mode: str):
    """Return transformed text and per-character original offsets."""

    chars = []
    mapping = []

    i = 0

    while i < len(text):
        ch = text[i]

        # Remove zero-width characters.
        if ch in ZERO_WIDTH:
            i += 1
            continue

        # Remove backslash-newline continuations before compacting.
        if (
            mode in {"compact", "url_compact"}
            and ch == "\\"
            and i + 1 < len(text)
            and text[i + 1] in {"\n", "\r"}
        ):
            i += 2
            if i < len(text) and text[i - 1] == "\r" and text[i] == "\n":
                i += 1
            continue

        if mode in {"compact", "url_compact"}:
            if ch.isspace():
                i += 1
                continue

            chars.append(ch.translate(HOMOGLYPHS))
            mapping.append((i, i + 1))

        elif mode == "normal":
            chars.append(ch.translate(HOMOGLYPHS))
            mapping.append((i, i + 1))

        elif mode in {"url", "url_compact"}:
            if ch == "%" and i + 2 < len(text):
                code = text[i + 1 : i + 3]

                if re.fullmatch(r"[0-9A-Fa-f]{2}", code):
                    chars.append(chr(int(code, 16)))
                    mapping.append((i, i + 3))
                    i += 3
                    continue

            chars.append(ch)
            mapping.append((i, i + 1))

        else:
            chars.append(ch)
            mapping.append((i, i + 1))

        i += 1

    return "".join(chars), mapping


def _decoded_candidates(text: str):
    """Yield decoded text with offsets pointing to encoded source."""

    # Base64 candidates.
    for m in re.finditer(
        r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{8,}={0,2}(?![A-Za-z0-9+/=])",
        text,
    ):
        token = m.group(0)

        try:
            padded = token + "=" * (-len(token) % 4)
            raw = base64.b64decode(padded, validate=True)
            decoded = raw.decode("ascii")
        except (ValueError, UnicodeDecodeError, binascii.Error):
            continue

        if decoded:
            mapping = [(m.start(), m.end())] * len(decoded)
            yield decoded, mapping, "base64"

    # Hex candidates.
    for m in re.finditer(
        r"(?<![0-9A-Fa-f])[0-9A-Fa-f]{16,}(?![0-9A-Fa-f])",
        text,
    ):
        token = m.group(0)

        if len(token) % 2:
            continue

        try:
            decoded = bytes.fromhex(token).decode("ascii")
        except (ValueError, UnicodeDecodeError):
            continue

        if decoded:
            mapping = [(m.start(), m.end())] * len(decoded)
            yield decoded, mapping, "hex"


class Detector:
    """Compiled rule set. Construct once, reuse across scans."""

    def __init__(self, rules: Optional[List[dict]] = None):

        if rules is None:
            data = json.loads(_RULES_PATH.read_text(encoding="utf-8"))
            rules = data["rules"]

        self.regex_rules = []
        self.entropy_rules = []

        rules = list(rules) + _EXTRA_RULES

        for rule in rules:
            if rule.get("id") == "openai-api-key":
                rule = dict(rule)
                rule["pattern"] = r"\bsk-(?!ant-)(?:proj-)?[A-Za-z0-9_-]{20,}\b"
            if rule.get("entropy"):
                self.entropy_rules.append(rule)

            elif rule.get("pattern"):
                self.regex_rules.append((rule, re.compile(rule["pattern"])))

    def scan(self, text: str) -> List[Finding]:

        findings: List[Finding] = []
        spans = []

        def claim(start, end):
            if start >= end:
                return False

            for old_start, old_end in spans:
                if start < old_end and end > old_start:
                    return False

            spans.append((start, end))
            return True

        def scan_view(view, mapping, detail=""):

            for rule, rx in self.regex_rules:

                active_rx = rx
                if detail in {"compact", "url-compact"}:
                    compact_rules = {
                        "aws-access-key-id",
                        "anthropic-api-key",
                        "openai-api-key",
                        "stripe-secret-key",
                        "twilio-api-key-sid",
                        "sendgrid-api-key",
                        "aadhaar",
                        "iban",
                    }
                    if rule["id"] in compact_rules:
                        active_rx = re.compile(rx.pattern.replace(r"\b", ""), rx.flags)

                for match in active_rx.finditer(view):

                    if rx.groups:
                        value = match.group(1)
                        start_view = match.start(1)
                        end_view = match.end(1)
                    else:
                        value = match.group(0)
                        start_view = match.start(0)
                        end_view = match.end(0)

                    if not value or not mapping:
                        continue

                    if start_view >= len(mapping) or end_view - 1 >= len(mapping):
                        continue

                    original_start = mapping[start_view][0]
                    original_end = mapping[end_view - 1][1]

                    # Validate checksum-based rules.
                    if rule.get("luhn") and not _luhn_ok(value):
                        continue

                    if rule.get("gstin") and not _gstin_ok(value):
                        continue

                    if rule.get("validator") == "aadhaar" and not _verhoeff_ok(value):
                        continue

                    if rule.get("validator") == "iban" and not _iban_ok(value):
                        continue

                    overlapping = [
                        f
                        for f in findings
                        if original_start < f.end and original_end > f.start
                    ]
                    # Prefer full decoded Aadhaar over shorter raw partial match.
                    if detail in {"hex", "base64"} and rule["id"] == "aadhaar":
                        aadhaar_overlaps = [
                            f for f in overlapping if f.rule_id == "aadhaar"
                        ]

                        if aadhaar_overlaps and all(
                            (f.end - f.start) < (original_end - original_start)
                            for f in aadhaar_overlaps
                        ):
                            for old_finding in aadhaar_overlaps:
                                spans.remove((old_finding.start, old_finding.end))
                                findings.remove(old_finding)

                            overlapping = [
                                f for f in overlapping if f.rule_id != "aadhaar"
                            ]
                    replaceable_specific = {
                        "aws-access-key-id",
                        "anthropic-api-key",
                        "openai-api-key",
                        "stripe-secret-key",
                        "twilio-api-key-sid",
                        "sendgrid-api-key",
                        "iban",
                    }

                    if overlapping:
                        if not (
                            rule["id"] in replaceable_specific
                            and all(
                                f.rule_id == "generic-assigned-secret"
                                for f in overlapping
                            )
                        ):
                            continue
                        for old_finding in overlapping:
                            spans.remove((old_finding.start, old_finding.end))
                            findings.remove(old_finding)

                    overlapping = [
                        f
                        for f in findings
                        if original_start < f.end and original_end > f.start
                    ]

                    if overlapping or not claim(original_start, original_end):
                        continue

                    findings.append(
                        Finding(
                            rule["id"],
                            rule["label"],
                            rule["category"],
                            rule["severity"],
                            original_start,
                            original_end,
                            text[original_start:original_end],
                            detail=detail,
                        )
                    )

        # 1. Original text.
        identity = [(i, i + 1) for i in range(len(text))]
        scan_view(text, identity)

        # 2. Unicode homoglyph and zero-width normalization.
        normal, normal_map = _mapped_view(text, "normal")
        scan_view(normal, normal_map, "normalized")

        # 3. Space and line-break obfuscation.
        compact, compact_map = _mapped_view(text, "compact")
        scan_view(compact, compact_map, "compact")

        # 4. Percent-encoded secrets.
        url_view, url_map = _mapped_view(text, "url")
        scan_view(url_view, url_map, "url-decoded")

        url_compact_chars = []
        url_compact_map = []
        for ch, mapped_span in zip(url_view, url_map):
            if ch.isspace():
                continue
            url_compact_chars.append(ch.translate(HOMOGLYPHS))
            url_compact_map.append(mapped_span)
        scan_view("".join(url_compact_chars), url_compact_map, "url-compact")

        # 5. Base64 and hexadecimal encoded secrets.
        for decoded, mapping, encoding in _decoded_candidates(text):
            scan_view(decoded, mapping, encoding)

        # 6. Entropy detection on original text only.
        for rule in self.entropy_rules:

            cfg = rule["entropy"]

            for match in _ENTROPY_TOKEN_RE.finditer(text):

                token = match.group(0)
                if _is_base64_data_url_payload(text, match.start()):
                    continue
                if _looks_like_camel_case_identifier(token):
                    continue

                if len(token) < cfg.get("min_len", 24):
                    continue

                entropy = _shannon_entropy(token)

                if entropy < cfg.get("threshold", 4.0):
                    continue

                if not claim(match.start(), match.end()):
                    continue

                findings.append(
                    Finding(
                        rule["id"],
                        rule["label"],
                        rule["category"],
                        rule["severity"],
                        match.start(),
                        match.end(),
                        token,
                        detail=f"entropy={entropy:.2f}",
                    )
                )

        findings.sort(key=lambda f: f.start)

        return findings

    @staticmethod
    def max_severity(findings: List[Finding]) -> str:
        return max_severity(findings)
