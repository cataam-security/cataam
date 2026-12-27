"""Every rule must scan 100 KB of hostile input quickly. Run: python3 tests/test_timing.py

Backtracking blows up on long runs that keep almost matching, so each rule is run on repeated
fragments of the formats it looks for, ending in a character that breaks the match.
"""
import json
import re
import sys
import time
from pathlib import Path

RULES = Path(__file__).resolve().parents[1] / "promptguard" / "rules.json"
SIZE = 100_000
LIMIT = 0.05
FRAGMENTS = (
    "a", "A", "1", "/", " ", "a.", "a-", "A-", "1-", "1 ", "a:", "a@", "a@a.", "a://", "http://a:", "http://a:b",
    "sk-", "xoxb-", "ghp_", "SG.", "AIza", "AKIA", "eyJ", "eyJaaaaaaaa.", "-----BEGIN ", "+1 ", "(415) ",
    "password", "password=", "password ", "twilio_", "cf_", "cloudflare_api_", "AccountKey=", "&sig=", "GB12 ABCD ",
    "1234 5678 ", "10.0.", "MIIEpAIBAAKCAQEA", "MIIEpAIBAAKCAQEA" * 4 + "\n",
    "curl -u a ", "machine a login b ", "<password>",
)


def _seconds(rx, text):
    """Best of three, so that a busy machine does not fail the test."""
    best = float("inf")
    for _ in range(3):
        start = time.perf_counter()
        for _ in rx.finditer(text):
            pass
        best = min(best, time.perf_counter() - start)
        if best < LIMIT or best > 20 * LIMIT:
            break
    return best


def test_rule_ids_are_unique():
    ids = [rule["id"] for rule in json.loads(RULES.read_text())["rules"]]
    assert len(ids) == len(set(ids))


def test_every_rule_is_fast_on_hostile_input():
    slow = []
    for rule in json.loads(RULES.read_text())["rules"]:
        if not rule.get("pattern"):
            continue
        rx = re.compile(rule["pattern"])
        for fragment in FRAGMENTS:
            text = (fragment * (SIZE // len(fragment) + 1))[:SIZE] + "!"
            took = _seconds(rx, text)
            if took >= LIMIT:
                slow.append(f"{rule['id']} on {fragment[:20]!r}: {took * 1000:.0f} ms")
                break
    assert not slow, "; ".join(slow)


if __name__ == "__main__":
    test_rule_ids_are_unique()
    test_every_rule_is_fast_on_hostile_input()
    print("ALL PASS")
