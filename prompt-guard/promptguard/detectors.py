"""Detection engine for Prompt Guard.

Loads detection rules from rules.json (regex / entropy / Luhn) and scans text for
secrets, PII and other sensitive tokens. Pure standard library — no third-party deps —
so it runs anywhere a laptop has Python 3.8+.
"""
from __future__ import annotations

import json
import math
import re
from bisect import bisect_right
from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Optional

_RULES_PATH = Path(__file__).with_name("rules.json")

SEVERITY_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}


def max_severity(findings) -> str:
    if not findings:
        return "NONE"
    return max(findings, key=lambda f: SEVERITY_ORDER.get(f.severity, 0)).severity


@dataclass
class Finding:
    """One detected sensitive span."""
    rule_id: str
    label: str
    category: str          # secret | pii | code
    severity: str
    start: int
    end: int
    match: str
    detail: str = ""

    def redacted_preview(self) -> str:
        """A non-sensitive preview for logs/evidence — never the raw secret."""
        m = self.match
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
    checksum, parity = 0, len(d) % 2
    for i, n in enumerate(d):
        if i % 2 == parity:
            n *= 2
            if n > 9:
                n -= 9
        checksum += n
    return checksum % 10 == 0


_GSTIN_ALPHABET = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"
_GSTIN_STATE_CODES = {f"{n:02d}" for n in range(1, 39)} | {"97", "99"}
_GSTIN_RE = re.compile(r"\d{2}[A-Z]{5}\d{4}[A-Z][1-9A-Z]Z[0-9A-Z]")


def _gstin_ok(value: str) -> bool:
    if not _GSTIN_RE.fullmatch(value) or value[:2] not in _GSTIN_STATE_CODES:
        return False
    factor, total = 1, 0
    for ch in value[:14]:
        product = _GSTIN_ALPHABET.index(ch) * factor
        total += product // 36 + product % 36
        factor = 2 if factor == 1 else 1
    expected = _GSTIN_ALPHABET[(36 - total % 36) % 36]
    return expected == value[14]


# Verhoeff check digit tables: _VERHOEFF_D is multiplication in the dihedral group D5, and row i of
# _VERHOEFF_P is the digit permutation applied at position i, counted from the right.
_VERHOEFF_D = ("0123456789", "1234067895", "2340178956", "3401289567", "4012395678",
               "5987604321", "6598710432", "7659821043", "8765932104", "9876543210")
_VERHOEFF_P = ("0123456789", "1576283094", "5803796142", "8916043527",
               "9453126870", "4286573901", "2793806415", "7046913258")
# An unspaced 12-digit number introduced as one of these is not an Aadhaar number
_OTHER_ID_RE = re.compile(
    r"(?i)(?:\b(?:(?:order|invoice|tracking|shipment)(?:\s+(?:id|no|number))?|account\s+(?:id|number))"
    r"[\s:#=.]*(?:is\s+)?|\barn:aws:[\w:-]*)$")


def _verhoeff_ok(number: str) -> bool:
    check = 0
    for i, ch in enumerate(reversed(number)):
        check = int(_VERHOEFF_D[check][int(_VERHOEFF_P[i % 8][int(ch)])])
    return check == 0


def _aadhaar_ok(value: str, before: str) -> bool:
    digits = re.sub(r"\D", "", value)
    if not _verhoeff_ok(digits) or re.fullmatch(r"(?:(?:19|20)\d\d[ -]?){3}", value):   # three years
        return False
    return digits != value or not _OTHER_ID_RE.search(before)


# Total IBAN length per country, from the SWIFT registry
_IBAN_LENGTHS = {
    "AD": 24, "AE": 23, "AL": 28, "AT": 20, "AZ": 28, "BA": 20, "BE": 16, "BG": 22, "BH": 22, "BI": 27,
    "BR": 29, "BY": 28, "CH": 21, "CR": 22, "CY": 28, "CZ": 24, "DE": 22, "DJ": 27, "DK": 18, "DO": 28,
    "EE": 20, "EG": 29, "ES": 24, "FI": 18, "FK": 18, "FO": 18, "FR": 27, "GB": 22, "GE": 22, "GI": 23,
    "GL": 18, "GR": 27, "GT": 28, "HN": 28, "HR": 21, "HU": 28, "IE": 22, "IL": 23, "IQ": 23, "IS": 26, "IT": 27,
    "JO": 30, "KW": 30, "KZ": 20, "LB": 28, "LC": 32, "LI": 21, "LT": 20, "LU": 20, "LV": 21, "LY": 25,
    "MC": 27, "MD": 24, "ME": 22, "MK": 19, "MN": 20, "MR": 27, "MT": 31, "MU": 30, "NI": 28, "NL": 18,
    "NO": 15, "OM": 23, "PK": 24, "PL": 28, "PS": 29, "PT": 25, "QA": 29, "RO": 24, "RS": 22, "RU": 33,
    "SA": 24, "SC": 31, "SD": 18, "SE": 24, "SI": 19, "SK": 24, "SM": 27, "SO": 23, "ST": 25, "SV": 28,
    "TL": 23, "TN": 24, "TR": 26, "UA": 29, "VA": 22, "VG": 24, "XK": 20, "YE": 30,
}


def _iban_prefix(value: str) -> str:
    """The valid IBAN at the start of value, or "". A spaced match can run on into the next word."""
    end, seen = 0, 0
    wanted = _IBAN_LENGTHS.get(value[:2], 0)
    while end < len(value) and seen < wanted:
        seen += value[end] != " "
        end += 1
    iban = value[:end].replace(" ", "")
    if not wanted or len(iban) != wanted or value[end:end + 1].isalnum():
        return ""
    number = "".join(str(int(c, 36)) for c in iban[4:] + iban[:4])
    return value[:end] if int(number) % 97 == 1 else ""


_FOUR_DIGITS_RE = re.compile(r"\d{4}")
_ENTROPY_TOKEN_RE = re.compile(r"[A-Za-z0-9+/=_-]{16,}")

# Words inside a token: "getUserToken_v2" -> get, User, Token, v, 2
_DIGIT_RE = re.compile(r"\d")
_SYMBOL_RE = re.compile(r"[+/=_-]")
_WORD_RE = re.compile(r"[A-Z]?[a-z]+|[A-Z]+")
_VOWEL_RE = re.compile(r"[aeiouyAEIOUY]")
_CONSONANTS_RE = re.compile(r"(?i)[b-df-hj-np-tv-xz]{5}")
# Paths and names with version numbers: "x86_64-linux-gnu", "load_pem_x509_certificate"
_PART = r"(?:[A-Z]?[a-z]+\d*|[A-Z]+\d*|\d{1,8}[a-z]?|[a-z]\d+[a-z]{0,3}|[0-9a-f]{40})"
_PARTS_RE = re.compile(rf"[/_-]*{_PART}(?:[/_-]+{_PART}){{2,}}[/_-]*")
_HEX_RE = re.compile(r"(?:\w+=)?[0-9a-fA-F-]+")         # also trace_id=4bf92f35...
_POD_RE = re.compile(r"[a-z][a-z0-9-]*-[b-df-hj-np-tv-z2456789]{8,10}-[b-df-hj-np-tv-z2456789]{5}")   # Kubernetes
_DIGEST_RE = re.compile(r"(?i)(?:sha(?:1|224|256|384|512)|md5)[-:=]")
# What comes just before a token that is public data rather than a credential
_PUBLIC_DATA_RE = re.compile(
    r"(?i)(?:;base64,|\b(?:etag|digest|checksum|fingerprint|integrity|sha\d{1,3}|md5)\b"
    r"[\"']?\s*(?:is|of|[:=-])?\s*(?:W/)?[\"']?|\b(?:ssh-(?:rsa|ed25519)|ecdsa-sha2-\w+)\s+)$")
_PUBLIC_PEM_RE = re.compile(
    r"-----BEGIN (?:(?:TRUSTED |NEW )?CERTIFICATE(?: REQUEST)?|(?:RSA |PGP )?PUBLIC KEY(?: BLOCK)?|X509 CRL)-----"
    r"[A-Za-z0-9+/=\s\\]*")


def _is_harmless_token(text: str, start: int, token: str) -> bool:
    """True for long tokens that look random but are identifiers, hashes or embedded data."""
    if _HEX_RE.fullmatch(token) or _DIGEST_RE.match(token):
        return True
    if _PUBLIC_DATA_RE.search(text[max(0, start - 32):start]):
        return True
    if _PARTS_RE.fullmatch(token) or _POD_RE.fullmatch(token):
        return True
    # Names are mostly pronounceable words and hold few digits; random keys are neither
    size = len(token) - len(_SYMBOL_RE.findall(token))
    if len(_DIGIT_RE.findall(token)) > 0.1 * size:
        return False
    in_words = sum(len(w) for w in _WORD_RE.findall(token)
                   if len(w) >= 3 and _VOWEL_RE.search(w) and not _CONSONANTS_RE.search(w))
    return in_words >= 0.7 * size


class Detector:
    """Compiled rule set. Construct once, reuse across scans."""

    def __init__(self, rules: Optional[List[dict]] = None):
        if rules is None:
            data = json.loads(_RULES_PATH.read_text())
            rules = data["rules"]
        self.regex_rules = []
        self.entropy_rules = []
        for r in rules:
            if r.get("entropy"):
                self.entropy_rules.append(r)
            elif r.get("pattern"):
                self.regex_rules.append((r, re.compile(r["pattern"])))

    def scan(self, text: str) -> List[Finding]:
        findings: List[Finding] = []
        starts: List[int] = []   # claimed spans, sorted; they never overlap, so ends are sorted too
        ends: List[int] = []

        def is_free(s, e):
            i = bisect_right(starts, s)
            return not (i and ends[i - 1] > s) and not (i < len(starts) and starts[i] < e)

        def claim(s, e):
            if not is_free(s, e):
                return False
            i = bisect_right(starts, s)
            starts.insert(i, s)
            ends.insert(i, e)
            return True

        lowered = text.lower()
        has_number = _FOUR_DIGITS_RE.search(text) is not None
        for rule, rx in self.regex_rules:
            if not has_number and "four_digits" in rule:
                continue
            if "requires" in rule:
                for word in rule["requires"]:
                    if word in lowered:
                        break
                else:
                    continue
            for m in rx.finditer(text):
                # if the rule has a capture group, the secret is the group; else the whole match
                grp = m.group(1) if rx.groups else m.group(0)
                gs = m.start(1) if rx.groups else m.start(0)
                ge = m.end(1) if rx.groups else m.end(0)
                if rule.get("luhn") and not _luhn_ok(grp):
                    continue
                if rule.get("gstin_checksum") and not _gstin_ok(grp):
                    continue
                if rule.get("aadhaar_checksum") and not _aadhaar_ok(grp, text[max(0, gs - 32):gs]):
                    continue
                if rule.get("iban_checksum"):
                    grp = _iban_prefix(grp)
                    if not grp:
                        continue
                    ge = gs + len(grp)
                if not claim(gs, ge):
                    continue
                findings.append(Finding(rule["id"], rule["label"], rule["category"],
                                        rule["severity"], gs, ge, grp))

        for rule in self.entropy_rules:
            cfg = rule["entropy"]
            public = [m.span() for m in _PUBLIC_PEM_RE.finditer(text)] if "-----BEGIN " in text else []
            for m in _ENTROPY_TOKEN_RE.finditer(text):
                tok = m.group(0)
                while public and public[0][1] <= m.start():
                    del public[0]
                if public and public[0][0] <= m.start():
                    continue
                if len(tok) < cfg.get("min_len", 24) or not is_free(m.start(), m.end()):
                    continue
                if _shannon_entropy(tok) < cfg.get("threshold", 4.0):
                    continue
                if _is_harmless_token(text, m.start(), tok):
                    continue
                claim(m.start(), m.end())
                findings.append(Finding(rule["id"], rule["label"], rule["category"],
                                        rule["severity"], m.start(), m.end(), tok,
                                        detail=f"entropy={_shannon_entropy(tok):.2f}"))

        findings.sort(key=lambda f: f.start)
        return findings

    @staticmethod
    def max_severity(findings: List[Finding]) -> str:
        return max_severity(findings)
