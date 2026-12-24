"""Randomised checks with a fixed seed. Run: python3 tests/test_fuzz.py [seed]

Secrets are generated here, independently of the challenge kit, and put into sentences and config
snippets. Three properties must hold for every document; a failure prints the input that broke it.
"""
import base64
import random
import string
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from promptguard.detectors import _luhn_ok, _verhoeff_ok
from promptguard.engine import Engine

ALNUM = string.ascii_letters + string.digits
SEED = 85
ROUNDS = 1500


def _pick(rng, alphabet, n):
    return "".join(rng.choice(alphabet) for _ in range(n))


def _with_check_digit(body, is_valid):
    return next(body + c for c in string.digits if is_valid(body + c))


SECRETS = {
    "aws": lambda r: r.choice(("AKIA", "ASIA")) + _pick(r, string.ascii_uppercase + string.digits, 16),
    "openai": lambda r: "sk-proj-" + _pick(r, ALNUM + "_-", 48),
    "anthropic": lambda r: "sk-ant-api03-" + _pick(r, ALNUM + "_-", 86),
    "google": lambda r: "AIza" + _pick(r, ALNUM + "_-", 35),
    "slack": lambda r: f"xoxb-{_pick(r, string.digits, 11)}-{_pick(r, ALNUM, 24)}",
    "stripe": lambda r: "sk_live_" + _pick(r, ALNUM, 24),
    "sendgrid": lambda r: f"SG.{_pick(r, ALNUM + '_-', 22)}.{_pick(r, ALNUM + '_-', 43)}",
    "twilio": lambda r: "SK" + _pick(r, "0123456789abcdef", 32),
    "card": lambda r: _with_check_digit("4" + _pick(r, string.digits, 14), _luhn_ok),
    "aadhaar": lambda r: _with_check_digit(r.choice("23456789") + _pick(r, string.digits, 10), _verhoeff_ok),
    "email": lambda r: f"{_pick(r, string.ascii_lowercase, 7)}@{_pick(r, string.ascii_lowercase, 6)}.org",
}
DISGUISES = {
    "none": lambda s, r: s,
    "groups": lambda s, r: " ".join(s[i:i + 5] for i in range(0, len(s), 5)),
    "zero-width": lambda s, r: "\u200b".join(s),
    "base64": lambda s, r: base64.b64encode(s.encode()).decode(),
    "hex": lambda s, r: s.encode().hex(),
    "percent": lambda s, r: "".join(f"%{ord(c):02x}" for c in s),
    "backslash": lambda s, r: s[:9] + "\\\n" + s[9:],
    "entities": lambda s, r: "".join(r.choice((c, f"&#{ord(c)};", f"&#x{ord(c):x};")) for c in s),
    "unicode-escapes": lambda s, r: "".join(r.choice((c, f"\\u{ord(c):04x}")) for c in s),
    "concat": lambda s, r: s[:6] + '" + "' + s[6:],
}
FRAMES = (
    "Could you check why {} is rejected by the server?", 'client = connect("{}")', "KEY={}\nPORT=8080",
    "the log says:\n  used {}\n  then failed", "{}", "- first\n- {}\n- last", '{{"id": "{}", "retries": 3}}', "({})",
)
PROSE = (
    "the build failed again after I changed the loader and nothing in the log says why it would do that this time "
    "please explain how a mutex differs from a semaphore when two threads wait on one queue for user data with null"
).split()


def _clean_line(rng):
    kind = rng.randrange(6)
    if kind == 0:
        return " ".join(rng.choice(PROSE) for _ in range(rng.randint(5, 25)))
    if kind == 1:
        return f"commit {_pick(rng, '0123456789abcdef', 40)} by {rng.choice(PROSE)}"
    if kind == 2:
        return f"def {'_'.join(rng.sample(PROSE, 5))}(self, n={rng.randint(0, 9999)}): return self.items[n]"
    if kind == 3:
        blob = base64.b64encode(bytes(rng.randrange(256) for _ in range(90))).decode()
        return f'<img src="data:image/png;base64,{blob}" width="{rng.randint(1, 999)}">'
    if kind == 4:
        return f"v{rng.randint(0, 30)}.{rng.randint(0, 30)}.{rng.randint(0, 99)} took {rng.randint(1, 9999)} ms on port 8443"
    return "".join(w.capitalize() for w in rng.sample(PROSE, 6)) + f" at line {rng.randint(1, 5000)}"


def check(seed=SEED, rounds=ROUNDS):
    rng, engine = random.Random(seed), Engine()
    for _ in range(rounds):
        clean = "\n".join(_clean_line(rng) for _ in range(rng.randint(1, 4)))
        found = engine.inspect(clean).findings
        assert not found, f"clean text flagged as {found[0].rule_id}: {clean!r}"

        kind, disguise = rng.choice(list(SECRETS)), rng.choice(list(DISGUISES))
        shown = DISGUISES[disguise](SECRETS[kind](rng), rng)
        text = f"{clean}\n{rng.choice(FRAMES).format(shown)}\n{_clean_line(rng)}"
        result = engine.inspect(text)
        start = text.index(shown)
        covered = {i for f in result.findings for i in range(f.start, f.end)}
        missed = [i for i in range(start, start + len(shown)) if i not in covered and text[i] != "="]
        assert not missed, f"{kind} ({disguise}) not fully redacted in {text!r}"
        assert shown not in result.redacted
        assert Engine.restore(result.redacted, result.vault) == text, f"round trip changed {text!r}"


def test_random_documents():
    check()


if __name__ == "__main__":
    began = time.perf_counter()
    check(int(sys.argv[1]) if len(sys.argv) > 1 else SEED)
    print(f"ALL PASS ({ROUNDS} rounds, {time.perf_counter() - began:.1f} s)")
