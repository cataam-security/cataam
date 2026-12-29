"""Detection engine for Prompt Guard.

Loads detection rules from rules.json (regex / entropy / Luhn) and scans text for
secrets, PII and other sensitive tokens. Pure standard library — no third-party deps —
so it runs anywhere a laptop has Python 3.8+.
"""
from __future__ import annotations

import json
import math
import re
import unicodedata
from base64 import b64decode
from binascii import unhexlify
from bisect import bisect_left, bisect_right
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterator, List, Optional, Tuple
from zlib import crc32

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


_BASE62 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
_GITHUB_TOKEN_RE = re.compile(r"gh[pousr]_[A-Za-z0-9]{36}")


def _github_ok(token: str) -> bool:
    """The last six characters are the CRC32 of the thirty before them, in base62."""
    number, digits = crc32(token[4:34].encode()), ""
    for _ in range(6):
        number, digit = divmod(number, 62)
        digits = _BASE62[digit] + digits
    return token[34:] == digits


def _github_value(value: str) -> str:
    """A classic token is exactly 40 characters. Other lengths and github_pat_ have no known check."""
    if _GITHUB_TOKEN_RE.match(value):
        if _github_ok(value[:40]):
            return value[:40]
        if len(value) == 40:
            return ""
    return value


# Values that stand for a secret, or describe one, but are not one. Kept strict: a random password often
# starts with "$" or contains "(", and must not pass for one of these.
_PLACEHOLDER_RE = re.compile(r"""(?xi)
      \$\{{1,2} [^{}]* \}{0,2} | \$\( [a-z./] .* | \$[a-z_]+ | (?-i:\$[A-Z][A-Z0-9_]*)   # shell, CI
    | \{\{ .* | \{[a-z_.]+\} | <[^<>]*> | <[a-z\ _-]+ | %\([a-z_]+\)s? | %[a-z_]+%     # templates
    | (?:required|optional|undefined|disabled|enabled|redacted|unchanged|nullable|varchar|secretstr|password
        |placeholder|changeme|your[a-z_-]*|example[a-z_-]*)
    | ([*x.\u2022-])\1{3,}
""")
_CODE_RE = re.compile(r"""(?xi)
      [a-z_][\w.]* [(\[] (?:.* [)\]])? | [a-z_.]+ [(\[] [a-z_.,\ =]+                   # calls: getpass.getpass(
    | \[ [a-z_,\ ]* \]?
    | [a-z_]+ (?: [.\[] [a-z_]+\d? \]? )+                                            # var.db_password
    | [~.]? (?-i: (?:/Users)? (?:/[a-z][a-z_.-]*\d?){2,} ) /?                         # paths
    | (?:https?|file)://[^\s@]*
""")


def _is_secret_value(value: str, quoted: bool) -> bool:
    """False for placeholders, code and descriptions found where a secret would be."""
    for shown in (value, value.rstrip(").,;")):
        if _PLACEHOLDER_RE.fullmatch(shown) or not quoted and _CODE_RE.fullmatch(shown):
            return False
    # "must be at least 8 characters long" is a message; a passphrase has no such short words
    words = value.split()
    return len(words) < 4 or sum(len(w) <= 3 for w in words) < 2


_NRIC_WEIGHTS = (2, 7, 6, 5, 4, 3, 2)
_NRIC_TABLES = {"S": "JZIHGFEDCBA", "T": "JZIHGFEDCBA", "F": "XWUTRQPNMLK", "G": "XWUTRQPNMLK"}


def _nric_ok(value: str) -> bool:
    """Singapore NRIC/FIN: weighted sum of the seven digits, offset 4 for T and G, then a check letter."""
    total = sum(int(d) * w for d, w in zip(value[1:8], _NRIC_WEIGHTS))
    if value[0] in "TG":
        total += 4
    return _NRIC_TABLES[value[0]][total % 11] == value[8]


def _checked_value(rule: dict, value: str, before: str) -> str:
    """The part of a match that passes the rule's checksum, or "" if it does not."""
    if rule.get("luhn") and not _luhn_ok(value):
        return ""
    if rule.get("gstin_checksum") and not _gstin_ok(value):
        return ""
    if rule.get("aadhaar_checksum") and not _aadhaar_ok(value, before):
        return ""
    if rule.get("nric_checksum") and not _nric_ok(value):
        return ""
    if rule.get("iban_checksum"):
        return _iban_prefix(value)
    if rule.get("assigned_value"):
        return value if _is_secret_value(value, before.endswith(('"', "'"))) else ""
    if rule.get("github_checksum"):
        return _github_value(value)
    return value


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
    if _decode_base64(token[:_MAX_DECODE]):    # readable text, whose content is scanned separately
        return True
    if _GITHUB_TOKEN_RE.fullmatch(token):      # reaches here only when its checksum is wrong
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


# --- disguised secrets ---
# Each disguise is undone in a copy of the text and the ordinary rules run on the copy. The match is
# then mapped back to the original offsets, so what gets redacted is exactly what the user typed.

_INVISIBLE = ("\u00ad\u034f\u061c\u180e\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u206f"
              "\ufe00-\ufe0f\ufeff")
_INVISIBLE_RE = re.compile(f"[{_INVISIBLE}]+")
_WORDS_RE = re.compile(r"[^\s\"'`=:(\[,>]+")
_DASHED_RE = re.compile(r"(?<![\w-])\w{2,10}(?:-\w{1,10}){2,}(?![\w-])")
_MAX_GROUP = 10          # longest group size recognised, as in "AKIA3E97FQ MNWSA1NVTE"
_MIN_SECRET = 9          # the shortest formats, a PAN or a Singapore NRIC
_MAX_SECRET = 200
# Formats that contain ordinary words or punctuation, so gluing words together could produce them
_NOT_GROUPED = {"basic-auth-url", "slack-webhook", "private-key-block"}
_END_CHECK_RE = re.compile(r"(?:\\b|\(\?![^()]*\))$")


# Cyrillic, Greek and Latin letters that are drawn like an ASCII one. Fullwidth and mathematical letters
# need no entry: compatibility normalisation (NFKC) already maps them.
_LOOKALIKES = dict(zip(
    "\u0430\u0435\u043e\u0440\u0441\u0445\u0443\u0456\u0458\u0455\u0501\u051b\u051d\u04bb\u04cf"
    "\u0410\u0412\u0415\u041a\u041c\u041d\u041e\u0420\u0421\u0422\u0425\u0423\u0406\u0408\u0405\u0417\u050c\u051a\u051c"
    "\u0391\u0392\u0395\u0396\u0397\u0399\u039a\u039c\u039d\u039f\u03a1\u03a4\u03a5\u03a7"
    "\u03b1\u03bf\u03bd\u03c1\u03b9\u03ba\u03f2\u03f3\u0131\u0261\u2010\u2011\u2012\u2013\u2212",
    "aeopcxyijsdqwhl" "ABEKMHOPCTXYIJS3GQW" "ABEZHIKMNOPTYX" "aovpikcjig-----"))


def _fold(text: str) -> str:
    """Text with lookalike characters replaced by the ASCII ones they imitate. Same length."""
    table = {}
    for char in set(text):
        if not char.isascii():
            plain = _LOOKALIKES.get(char) or unicodedata.normalize("NFKC", char)
            if len(plain) == 1 and plain.isascii():
                table[ord(char)] = plain
    return text.translate(table) if table else text


def _reveal(text: str) -> Tuple[str, Optional[List[int]]]:
    """Text without invisible characters, and the original offset of each character that is left."""
    if text.isascii() or not _INVISIBLE_RE.search(text):
        return text, None
    parts, origin, last = [], [], 0
    for m in _INVISIBLE_RE.finditer(text):
        parts.append(text[last:m.start()])
        origin.extend(range(last, m.start()))
        last = m.end()
    parts.append(text[last:])
    origin.extend(range(last, len(text)))
    return "".join(parts), origin


_TRIGGER_RE = re.compile(r"  | -|- ")


def _regrouped_runs(text: str, words: List[Tuple[int, int]]) -> Iterator[Tuple[int, int, str, int]]:
    """Runs whose groups hold separators of their own: "4111 1111" in fours gives "4111  111 1"."""
    limit = len(text)
    triggers = [m.start() for m in _TRIGGER_RE.finditer(text)]
    if not triggers:
        return
    starts = [s for s, _ in words]
    candidates = set()
    window = _MAX_SECRET + _MAX_GROUP
    for t in triggers:
        candidates.update(starts[bisect_left(starts, t - window):bisect_right(starts, t)])
    for start in sorted(candidates):
        for size in range(3, _MAX_GROUP + 1):
            stop = start + size
            if stop >= limit or text[stop] != " ":
                continue
            step = size + 1
            while stop < limit and text[stop] == " " and stop - start < _MAX_SECRET:
                stop += step
            if stop > limit:
                stop = limit
            if stop - start < 2 * step + 1:
                continue
            chunk = text[start:stop]
            joined = "".join(chunk[k:k + size] for k in range(0, len(chunk), step))
            if " " in joined or "-" in joined:
                yield start, size, joined, len(joined) - size


def _grouped_runs(text: str) -> Iterator[Tuple[int, int, str, int]]:
    """(start, group size, joined text, length of the full groups) for words of equal length, one space apart.

    The last group may be shorter, or be followed by punctuation, so up to one group's worth of the
    word after the run is included.
    """
    words = [m.span() for m in _WORDS_RE.finditer(text)]
    i, count = 0, len(words)
    half = _MIN_SECRET // 2
    while i < count - 1:
        start, end = words[i]
        size = end - start
        next_start, next_end = words[i + 1]
        if next_start != end + 1 or next_end - next_start != size and size < half:
            i += 1        # the usual case in prose
            continue
        j = i
        if size <= _MAX_GROUP:
            stop = end
            while j + 1 < count:
                nxt = words[j + 1]
                if nxt[0] != stop + 1 or nxt[1] != stop + 1 + size or text[stop] != " ":
                    break
                j += 1
                stop = nxt[1]
            tail = ""
            if j + 1 < count and words[j + 1][0] == stop + 1 and text[stop] == " ":
                tail_end = words[j + 1][1]
                if tail_end > stop + 1 + size:
                    tail_end = stop + 1 + size
                tail = text[stop + 1:tail_end]
            if (j - i + 1) * size + len(tail) >= _MIN_SECRET and (j > i or tail):
                joined = "".join(text[k:k + size] for k in range(start, stop, size + 1))
                yield start, size, joined + tail, len(joined)
        i = j + 1
    if "  " in text or " -" in text or "- " in text:
        yield from _regrouped_runs(text, words)
    if "-" in text:
        for m in _DASHED_RE.finditer(text):
            groups = m.group().split("-")
            size = len(groups[0])
            if len(groups[-1]) <= size and all(len(g) == size for g in groups[:-1]):
                yield m.start(), size, "".join(groups), len("".join(groups))


# A string literal closed and reopened ("abc" + "def", also over two lines), or a line ending in a backslash
_JOINT_RE = re.compile(
    r"""["'`][ \t]*(?:[+.&][ \t]*(?:\\?\r?\n[ \t]*)?|\\?\r?\n[ \t]*(?:[+.&][ \t]*)?)[rbuf]?["'`]|\\\r?\n(?:[ \t]{2,})?""")
_WRAP_RE = re.compile(r"(?<=[\w+/=.-])\r?\n[ \t]*(?=[\w+/=.-])")
_CHUNK_CHARS = r"[\w+/=.@-]"
_AFTER_WRAP_RE = re.compile(_CHUNK_CHARS + r"+")
_NOT_CHUNK_RE = re.compile(r"[^\w+/=.@-]")


# A line break or tab written as two characters, as in JSON strings and logs: "started\nAKIA..."
_WRITTEN_BREAK_RE = re.compile(r"\\[nrt]")


def _cut(text: str, start: int, stop: int, cuts: List[Tuple[int, int]]) -> Tuple[str, List[int]]:
    """text[start:stop] without the cut spans, and the original offset of each character left."""
    parts, origin = [], []
    for cut_start, cut_end in cuts + [(stop, stop)]:
        parts.append(text[start:cut_start])
        origin.extend(range(start, cut_start))
        start = cut_end
    return "".join(parts), origin


_BASE64_RE = re.compile(r"[A-Za-z0-9+/_-]{12,}={0,2}")
_PATH_PART_RE = re.compile(r"[^/]{12,}")
_HEX_TEXT_RE = re.compile(r"(?<![0-9A-Za-z])(?:0x)?((?:[0-9a-fA-F]{2}){9,})(?![0-9A-Za-z])")
_PRINTABLE_RE = re.compile(rb"[\t\r\n -~]*")
_PERCENT_RE = re.compile(r"%[2-7][0-9A-Fa-f]")
_MAX_DECODE = 65_536     # characters decoded per token
_MAX_DECODE_DEPTH = 3    # base64 inside base64 inside base64


def _printable(data: bytes) -> str:
    """data as text, or "" when it is binary, as images, hashes and compressed data are."""
    return data.decode("ascii") if _PRINTABLE_RE.fullmatch(data) else ""


def _decode_base64(token: str) -> str:
    if not token.isascii():
        return ""
    token = token.rstrip("=").replace("-", "+").replace("_", "/")
    token = token[:len(token) - 1] if len(token) % 4 == 1 else token
    if "=" in token:                               # KEY=value, not base64
        return ""
    token += "=" * (-len(token) % 4)
    # the first 12 bytes reject nearly all binary data cheaply
    return _printable(b64decode(token)) if _printable(b64decode(token[:16])) else ""


def _encoded_tokens(text: str) -> Iterator[Tuple[int, int, str, int, int]]:
    """(start, end, decoded text, n, m): every n decoded characters came from m encoded ones."""
    for m in _BASE64_RE.finditer(text):
        # "/" is also a base64 character, so when a path does not decode, try each part of it
        parts = _PATH_PART_RE.finditer(text, m.start(), m.end()) if "/" in m.group() else ()
        for part in (m, *parts):
            decoded = _decode_base64(part.group()[:_MAX_DECODE])
            if decoded:
                yield part.start(), part.end(), decoded, 3, 4
                break
    for m in _HEX_TEXT_RE.finditer(text):
        if _printable(unhexlify(m.group(1)[:16])):
            decoded = _printable(unhexlify(m.group(1)[:_MAX_DECODE]))
            if decoded:
                yield m.start(1), m.end(1), decoded, 1, 2


# &#65; and &#x41; (the semicolon is optional, as in browsers), \u0041 and \u{41}. An escape that was
# itself escaped, as &amp;#65; or \\u0041, counts as one.
_ESCAPE_RE = re.compile(
    r"&(?:amp;){0,3}#(?:0{0,6}([0-9]{1,7})|[xX]0{0,6}([0-9a-fA-F]{1,6}));?"
    r"|\\{1,8}u(?:([0-9a-fA-F]{4})|\{0{0,6}([0-9a-fA-F]{1,6})\})")


def _unescape(text: str) -> Tuple[str, Optional[List[int]]]:
    """Text with HTML entities and \\u escapes decoded, and the original offset of each character in it.

    One more offset follows the last character, so text[i:j] came from origin[i] to origin[j].
    """
    origin = None
    for _ in range(_MAX_DECODE_DEPTH):
        parts, offsets, last = [], [], 0
        append_part, append_offset = parts.append, offsets.extend
        for m in _ESCAPE_RE.finditer(text):
            decimal, hex_digits, uni4, unibrace = m.groups()
            code = int(decimal) if decimal else int(hex_digits or uni4 or unibrace, 16)
            if code > 0x10FFFF:
                continue
            start, end = m.span()
            append_part(text[last:start])
            append_part(chr(code))
            append_offset(range(last, start + 1))
            last = end
        if not parts:
            break
        parts.append(text[last:])
        offsets.extend(range(last, len(text) + 1))
        text = "".join(parts)
        origin = offsets if origin is None else [origin[i] for i in offsets]
    return text, origin


def _merge(plain: List[Finding], disguised: List[Finding], extend: bool = False) -> List[Finding]:
    """Combine both passes. A disguised secret replaces fragments of it that were already found, but
    never cuts into a finding that reaches further. One of the same kind or size is only replaced with extend."""
    if not disguised:
        return plain
    plain = sorted(plain, key=lambda f: f.start)
    starts, ends = [f.start for f in plain], [f.end for f in plain]
    replaced, kept, end = set(), [], 0
    for new in sorted(disguised, key=lambda f: (f.start, -f.end)):
        if new.start < end:
            continue
        lo, hi = bisect_right(ends, new.start), bisect_left(starts, new.end)
        found = plain[lo:hi]
        if any(f.start < new.start or f.end > new.end for f in found) or not extend and any(
                f.rule_id == new.rule_id or (f.start, f.end) == (new.start, new.end) for f in found):
            continue
        replaced.update(range(lo, hi))
        kept.append(new)
        end = new.end
    return [f for i, f in enumerate(plain) if i not in replaced] + kept


_CHR_RUN_RE = re.compile(
    r"(?<![A-Za-z0-9_.])chr\s*\(\s*[0-9]{1,3}\s*\)"
    r"(?:\s*\+\s*chr\s*\(\s*[0-9]{1,3}\s*\)){8,199}"
    r"(?![A-Za-z0-9_.])"
)
_JS_CHARCODE_RE = re.compile(
    r"(?<![A-Za-z0-9_.])String\s*\.\s*fromCharCode\s*"
    r"\(\s*[0-9]{1,3}(?:\s*,\s*[0-9]{1,3}){8,199}\s*\)"
    r"(?![A-Za-z0-9_.])"
)
_COMMA_CHARS_RE = re.compile(
    r"(?<![A-Za-z0-9])[^\s,]"
    r"(?:(?:[ \t]*,[ \t]*|[ \t]*\r?\n[ \t]*)[^\s,])"
    r"{8,199}(?![A-Za-z0-9])"
)
# A comma-separated run can also hold a space as one of its characters, as in "C, ,6,5, ,4,3".
_COMMA_SPACED_RE = re.compile(
    r"(?<![^\s,])[^\s,](?:,(?:[^\s,]| )){8,199}(?![^\s,])"
)


def _mapped_character_view(text, pattern, decoder):
    parts, origin = [], []
    last = 0
    changed = False
    for match in pattern.finditer(text):
        decoded = decoder(match)
        if not decoded or len(decoded) > _MAX_SECRET:
            continue
        parts.append(text[last:match.start()])
        origin.extend((i, i + 1) for i in range(last, match.start()))
        parts.append(decoded)
        origin.extend((match.start(), match.end()) for _ in decoded)
        last = match.end()
        changed = True
    if not changed:
        return text, None
    parts.append(text[last:])
    origin.extend((i, i + 1) for i in range(last, len(text)))
    return "".join(parts), origin


def _ascii_codes(values):
    codes = [int(value) for value in values]
    if not codes or any(value < 0x20 or value > 0x7E for value in codes):
        return ""
    return "".join(chr(value) for value in codes)


def _decode_chr_run(match):
    return _ascii_codes(re.findall(r"[0-9]{1,3}", match.group()))


def _decode_js_charcode(match):
    return _ascii_codes(re.findall(r"[0-9]{1,3}", match.group()))


def _decode_comma_chars(match):
    return "".join(re.findall(r"[^\s,]", match.group()))


def _decode_comma_chars_reversed(match):
    return _decode_comma_chars(match)[::-1]


def _decode_comma_chars_spaced(match):
    if ", ," not in match.group():
        return ""
    return "".join(match.group().split(","))


def _decode_comma_chars_spaced_reversed(match):
    return _decode_comma_chars_spaced(match)[::-1]


# A secret written backwards is still a secret: "ELPMAXE7NNDOFSOIAIKA" is the AWS example key reversed.
_REVERSED_TRIM = ".,;!?"
_REVERSED_CHARS = set("_-@.+/=")
_REVERSED_TOKEN_RE = re.compile(r"(?<![^\s\"'`=:(\[,>])[^\s\"'`=:(\[,>]{9,200}(?![^\s\"'`=:(\[,>])")
_SHORT_DIGIT_RE = re.compile(r"(?<![^\s])(?=[^\s]{1,4}(?![^\s]))[^\s]*\d[^\s]*(?![^\s])")
_NONSPACE_RE = re.compile(r"\S+")
_PEM_BEGIN_RE = re.compile(r"-----BEGIN (?:[A-Z0-9]{2,10} ){0,2}PRIVATE KEY(?: BLOCK)?-----")


def _could_be_reversed(token: str) -> bool:
    """Cheap filter: a reversed secret almost always holds a digit or punctuation."""
    return any(c.isdigit() or c in _REVERSED_CHARS for c in token)


def _short_token_runs(text: str) -> Iterator[Tuple[int, int, str]]:
    """(start, end, joined) for runs of two or more 1-4 character words separated by single spaces."""
    last_end = -1
    for m in _SHORT_DIGIT_RE.finditer(text):
        if m.start() < last_end:
            continue
        start, end = m.start(), m.end()
        while start >= 2 and text[start - 1] == " ":
            prev = max(text.rfind(" ", 0, start - 1), text.rfind("\n", 0, start - 1), text.rfind("\t", 0, start - 1))
            if not 1 <= start - 1 - (prev + 1) <= 4:
                break
            start = prev + 1
        while end < len(text) and text[end] == " ":
            nxt = _NONSPACE_RE.match(text, end + 1)
            if not nxt or len(nxt.group()) > 4:
                break
            end = nxt.end()
        last_end = end
        run = text[start:end]
        # A run of plain numbers read backwards passes Luhn or Verhoeff one time in ten, so only runs
        # that hold a letter or punctuation are tried.
        if len(run) >= _MIN_SECRET and " " in run and any(c not in "0123456789 " for c in run):
            yield start, end, run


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
                # ASCII word boundaries, so that a key right after Chinese or Hindi text is found
                self.regex_rules.append((r, re.compile(r["pattern"].replace(r"\b", r"(?a:\b)"))))

        # Formats recognisable without a name in front, for text that had a disguise removed. The check
        # on what follows is dropped, because the next word can end up touching the secret.
        self._formats = [r for r, _ in self.regex_rules
                         if not r["pattern"].startswith("(?i)") and r["severity"] != "LOW"
                         and r["id"] not in _NOT_GROUPED]
        bodies = [_END_CHECK_RE.sub("", r["pattern"]) for r in self._formats]
        self._format_res = [re.compile(b) for b in bodies]
        self._any_format_re = re.compile("|".join(f"(?:{b})" for b in bodies) or r"(?!)")

    def scan(self, text: str) -> List[Finding]:
        findings = self._scan_text(text)
        if "\\u" in text or "#" in text and "&" in text:
            findings = self._scan_escaped(text, findings)
        findings.sort(key=lambda f: f.start)
        return findings

    def _scan_escaped(self, text: str, findings: List[Finding]) -> List[Finding]:
        """findings, updated with what a scan of the text without HTML entities and \\u escapes gives."""
        decoded, origin = _unescape(text)
        if origin is None:
            return findings
        # A match that starts or ends inside an escape read its digits as text, as in "u0041KIA..."
        findings = [f for f in findings if all(origin[bisect_left(origin, i)] == i for i in (f.start, f.end))]
        found = self._scan_text(decoded)
        for f in found:
            size = f.end - f.start
            f.start, f.end = origin[f.start], origin[f.end]
            if f.end - f.start != size:
                f.match, f.detail = text[f.start:f.end], "written with character escapes"
        return _merge(findings, found, extend=True)

    def _scan_text(self, text: str) -> List[Finding]:
        """All passes except the one for escapes, on text as it is."""
        plain, origin = _reveal(text)
        folded = plain if plain.isascii() else _fold(plain)
        findings = _merge(self._scan_plain(plain), list(self._scan_grouped(folded)))
        findings = _merge(findings, list(self._scan_joints(folded)), extend=True)
        findings = _merge(findings, list(self._scan_wraps(folded)), extend=True)
        findings = _merge(findings, list(self._scan_encoded(folded)), extend=True)

        character_views = []
        if "chr" in folded:
            character_views.append((_CHR_RUN_RE, _decode_chr_run, "python-chr"))
        if "fromCharCode" in folded:
            character_views.append((_JS_CHARCODE_RE, _decode_js_charcode, "javascript-charcode"))
        if "," in folded or "\n" in folded:
            character_views += [
                (_COMMA_CHARS_RE, _decode_comma_chars, "comma-separated"),
                (_COMMA_CHARS_RE, _decode_comma_chars_reversed, "comma-separated-reversed"),
                (_COMMA_SPACED_RE, _decode_comma_chars_spaced, "comma-separated"),
                (_COMMA_SPACED_RE, _decode_comma_chars_spaced_reversed, "comma-separated-reversed"),
            ]
        for pattern, decoder, detail in character_views:
            view, source = _mapped_character_view(folded, pattern, decoder)
            if source is None:
                continue
            disguised = self._scan_plain(view, entropy=False)
            for finding in disguised:
                if finding.end <= finding.start or finding.end > len(source):
                    continue
                start = source[finding.start][0]
                end = source[finding.end - 1][1]
                finding.start, finding.end = start, end
                finding.match = folded[start:end]
                finding.detail = detail
            findings = _merge(findings, disguised, extend=True)
        findings = _merge(findings, list(self._scan_reversed(folded)), extend=True)
        if _WRITTEN_BREAK_RE.search(folded):
            findings = self._scan_written_breaks(folded, findings)
        if folded != plain:
            findings = _merge(findings, self._scan_folded(plain, folded), extend=True)
        if folded is not text:
            for f in findings:
                if origin is not None:
                    f.start, f.end = origin[f.start], origin[f.end - 1] + 1
                f.match = text[f.start:f.end]
        return findings

    def _match_format(self, text: str, before: str) -> Optional[Tuple[dict, int]]:
        """The rule whose format text starts with, and where that match ends."""
        if not text or not (text[0].isalnum() or text[0] in ".%+-"):
            return None
        if not self._any_format_re.match(text):
            return None
        for rule, rx in zip(self._formats, self._format_res):
            m = rx.match(text)
            value = _checked_value(rule, m.group(), before) if m else ""
            # all-lowercase text is words that happen to line up, as in "sk-learn pipeline training"
            if value and not re.fullmatch(r"[a-z_-]+", value):
                return rule, len(value)
        return None

    def _scan_grouped(self, text: str) -> Iterator[Finding]:
        """Secrets typed in groups: "AKIA IOSF ODNN 7EXA MPLE", "4111-1111-...", "s k _ l i v e"."""
        for run_start, size, joined, full in _grouped_runs(text):
            offset = 0
            regrouped = " " in joined or "-" in joined     # already tried from every word
            while len(joined) - offset >= _MIN_SECRET:
                start = run_start + offset // size * (size + 1)
                before = text[max(0, start - 32):start]
                # A format of open length also swallows part of the next word: then try without it
                for end in (len(joined), full):
                    hit = self._match_format(joined[offset:min(end, offset + _MAX_SECRET)], before)
                    if not hit or hit[1] <= size:
                        hit = None
                        break
                    stop = start + hit[1] + (hit[1] - 1) // size
                    if not text[stop:stop + 1].isalnum():
                        break
                    hit = None
                offset = len(joined) if regrouped else offset + size
                if not hit:
                    continue
                rule, length = hit
                yield Finding(rule["id"], rule["label"], rule["category"], rule["severity"],
                              start, stop, text[start:stop], detail=f"typed in groups of {size}")
                offset += (length - 1) // size * size

    def _scan_joints(self, text: str) -> Iterator[Finding]:
        """Secrets split by string concatenation or backslash continuations."""
        joints = [m.span() for m in _JOINT_RE.finditer(text)] if "\\" in text or "\n" in text or '" ' in text \
            or "' " in text or '"+' in text or "'+" in text else []
        i = 0
        while i < len(joints):
            # joints close to each other belong to the same split value
            j = i + 1
            while j < len(joints) and joints[j][0] - joints[j - 1][1] <= _MAX_SECRET and j - i < 100:
                j += 1
            start = max(0, joints[i][0] - _MAX_SECRET)
            stop = min(len(text), joints[j - 1][1] + _MAX_SECRET)
            joined, origin = _cut(text, start, stop, joints[i:j])
            for f in self._scan_plain(joined, entropy=False):
                f.start, f.end = origin[f.start], origin[f.end - 1] + 1
                if any(f.start < s and e < f.end for s, e in joints[i:j]):
                    f.match, f.detail = text[f.start:f.end], "split over several strings or lines"
                    yield f
            i = j

    def _scan_wraps(self, text: str) -> Iterator[Finding]:
        """Secrets broken by a plain line break. Only the words either side of it are joined."""
        for m in _WRAP_RE.finditer(text) if "\n" in text else ():
            head = _NOT_CHUNK_RE.split(text[max(0, m.start() - _MAX_SECRET):m.start()])[-1]
            tail = _AFTER_WRAP_RE.match(text, m.end(), m.end() + _MAX_SECRET)
            if not tail:
                continue
            start = m.start() - len(head)
            joined = head + tail.group()
            value_at = joined.rfind("=", 0, m.start() - start - 1) + 1     # KEY=value
            hit = self._match_format(joined[value_at:], text[max(0, start - 32):start])
            if not hit or hit[0]["category"] == "pii":     # columns of numbers and names line up by chance
                continue
            rule, length = hit
            if self._match_format(head[value_at:], ""):
                # The first line is a whole key already. The next one continues it only if it is a line
                # of its own that looks like key material.
                rest = tail.group()
                if len(rest) < 8 or rest.isalpha() or rest.isdigit() or text[tail.end():tail.end() + 1] not in "\"'\r\n":
                    continue
            start += value_at
            stop = start + length + m.end() - m.start()
            if start + length <= m.start() or text[stop:stop + 1].isalnum():
                continue
            yield Finding(rule["id"], rule["label"], rule["category"], rule["severity"],
                          start, stop, text[start:stop], detail="split over two lines")

    def _scan_reversed(self, text: str) -> Iterator[Finding]:
        """Secrets written backwards: "ELPMAXE7NNDOFSOIAIKA", "C 65 43 21 QQ", a reversed PEM block."""
        for m in _REVERSED_TOKEN_RE.finditer(text):
            raw = m.group()
            tok = raw.strip(_REVERSED_TRIM)
            if not _could_be_reversed(tok):
                continue
            tok_start = m.start() + len(raw) - len(raw.lstrip(_REVERSED_TRIM))
            before = text[max(0, tok_start - 32):tok_start]
            hit = self._match_format(tok[::-1], before)
            if hit and hit[1] == len(tok) and hit[0]["id"] != "in-aadhaar":
                # A 16-digit tracking or order number read backwards passes Luhn one time in ten.
                if hit[0]["id"] == "credit-card" and _OTHER_ID_RE.search(before):
                    continue
                yield Finding(hit[0]["id"], hit[0]["label"], hit[0]["category"], hit[0]["severity"],
                              tok_start, tok_start + len(tok), text[tok_start:tok_start + len(tok)],
                              detail="written backwards")
        for start, end, joined in _short_token_runs(text):
            hit = self._match_format(joined[::-1], text[max(0, start - 32):start])
            if hit and hit[1] == len(joined) and hit[0]["id"] != "in-aadhaar":
                yield Finding(hit[0]["id"], hit[0]["label"], hit[0]["category"], hit[0]["severity"],
                              start, end, text[start:end], detail="written backwards")
        if "-----" in text:
            # A reversed PEM block has its header at the end, so only a whole-text pass can read it.
            reversed_text = text[::-1]
            if _PEM_BEGIN_RE.search(reversed_text):
                for f in self._scan_plain(reversed_text, entropy=False):
                    if f.rule_id != "private-key-block":
                        continue
                    f.start, f.end = len(text) - f.end, len(text) - f.start
                    f.match, f.detail = text[f.start:f.end], "written backwards"
                    yield f

    def _scan_encoded(self, text: str, depth: int = 1) -> Iterator[Finding]:
        """Secrets written in base64, hex or percent-encoding, forwards or backwards."""
        for start, end, decoded, n, m in _encoded_tokens(text):
            inner = self._scan_plain(decoded, entropy=False)
            if depth < _MAX_DECODE_DEPTH:
                inner = _merge(inner, list(self._scan_encoded(decoded, depth + 1)), extend=True)
            for f in inner:
                f.start, f.end = start + f.start // n * m, min(end, start - (-f.end // n) * m)
                f.match, f.detail = text[f.start:f.end], "base64" if n == 3 else "hex"
                yield f
            for f in self._scan_plain(decoded[::-1], entropy=False):
                rs, re_ = len(decoded) - f.end, len(decoded) - f.start
                f.start, f.end = start + rs // n * m, min(end, start - (-re_ // n) * m)
                f.match, f.detail = text[f.start:f.end], "base64" if n == 3 else "hex"
                yield f
        if "%" in text and _PERCENT_RE.search(text):
            parts, origin, last = [], [], 0
            for m in _PERCENT_RE.finditer(text):
                parts += text[last:m.start()], chr(int(m.group()[1:], 16))
                origin.extend(range(last, m.start() + 1))
                last = m.end()
            parts.append(text[last:])
            origin.extend(range(last, len(text) + 1))
            decoded = "".join(parts)
            inner = self._scan_plain(decoded, entropy=False)
            if depth < _MAX_DECODE_DEPTH:
                inner = _merge(inner, list(self._scan_encoded(decoded, depth + 1)), extend=True)
            for f in inner:
                start, end = origin[f.start], origin[f.end]
                if end - start != f.end - f.start:
                    f.start, f.end, f.match, f.detail = start, end, text[start:end], "percent-encoded"
                    yield f
            for f in self._scan_plain(decoded[::-1], entropy=False):
                rs, re_ = len(decoded) - f.end, len(decoded) - f.start
                start, end = origin[rs], origin[re_]
                if end - start != f.end - f.start:
                    f.start, f.end, f.match, f.detail = start, end, text[start:end], "percent-encoded"
                    yield f

    def _scan_written_breaks(self, text: str, findings: List[Finding]) -> List[Finding]:
        """findings, plus secrets that directly follow a written \\n, \\r or \\t, whose letter hides where they start."""
        new = self._scan_plain(_WRITTEN_BREAK_RE.sub("  ", text))        # same length, so offsets stay valid
        for f in new:
            f.match = text[f.start:f.end]
        new = [f for f in new if _WRITTEN_BREAK_RE.fullmatch(text, max(0, f.start - 2), f.start)]
        # a match that took the letter as its first character, as in "njane@example.com"
        ragged = {(f.start - 1, f.end) for f in new}
        return _merge([f for f in findings if (f.start, f.end) not in ragged], new, extend=True)

    def _scan_folded(self, text: str, folded: str) -> List[Finding]:
        """Secrets that only appear once lookalike characters are replaced."""
        found = self._scan_plain(folded, entropy=False)
        return [f for f in found if text[f.start:f.end] != f.match]

    def _scan_plain(self, text: str, entropy: bool = True) -> List[Finding]:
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
                grp = _checked_value(rule, grp, text[max(0, gs - 32):gs])
                if not grp:
                    continue
                ge = gs + len(grp)
                if not claim(gs, ge):
                    continue
                findings.append(Finding(rule["id"], rule["label"], rule["category"],
                                        rule["severity"], gs, ge, grp))

        for rule in self.entropy_rules if entropy else ():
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

        return findings

    @staticmethod
    def max_severity(findings: List[Finding]) -> str:
        return max_severity(findings)
