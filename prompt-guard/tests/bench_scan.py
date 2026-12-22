"""Time one scan of 1 MB of mixed text. Run: python3 tests/bench_scan.py"""
import random
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from promptguard.detectors import Detector


def mixed_text(size=1_000_000, seed=82):
    """Log lines, code and prose, with an address or key on every third line."""
    rng = random.Random(seed)
    lines, total = [], 0
    while total < size:
        n = rng.randrange(10**6)
        line = rng.choice((
            f"2026-01-02T10:00:00Z INFO user{n}@example.com signed in, request {rng.getrandbits(64):016x}",
            f"def handler_{n}(event): return event['items'][{n % 9}]  # retry up to {n % 7} times",
            "the build failed because the config file was not where the loader expected it",
        ))
        lines.append(line)
        total += len(line) + 1
    return "\n".join(lines)[:size]


def main():
    text, detector = mixed_text(), Detector()
    start = time.perf_counter()
    findings = detector.scan(text)
    print(f"{len(text)} characters, {len(findings)} findings, {time.perf_counter() - start:.2f} s")


if __name__ == "__main__":
    main()
