"""Scan local text files and summarize reviewed false alarms by rule.

Run from prompt-guard:
    python -B tests/bench_false_alarms.py ../README.md
    python -B tests/bench_false_alarms.py ../knowledge --export review.csv
    python -B tests/bench_false_alarms.py ../knowledge --reviews review.csv

Review CSV columns are id,label. Labels are tp, fp or pending. IDs change
when the file contents or relative path change. Exports never contain matches.
"""
import argparse
from bisect import bisect_left
import csv
import hashlib
import os
from collections import Counter
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from promptguard import Detector

TEXT_SUFFIXES = {".py", ".md", ".json", ".txt", ".yaml", ".yml", ".toml",
                 ".ini", ".cfg", ".sh", ".js", ".ts", ".tsx", ".html", ".css"}
SKIP_DIRS = {".git", ".venv", "venv", "__pycache__", "node_modules", ".pytest_cache"}


def text_files(root):
    """Yield regular text candidates without following directory symlinks."""
    if root.is_symlink():
        return
    if root.is_file():
        yield root
        return
    for parent, dirs, names in os.walk(root, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS
                         and not (Path(parent) / d).is_symlink())
        for name in sorted(names):
            file = Path(parent) / name
            if file.suffix.lower() in TEXT_SUFFIXES and not file.is_symlink() and file.is_file():
                yield file


def finding_id(path, digest, finding):
    key = f"{path}\n{digest}\n{finding.rule_id}\n{finding.start}\n{finding.end}"
    return hashlib.sha256(key.encode("utf-8")).hexdigest()[:24]


def scan(root, detector, reviews=None, max_bytes=1_000_000):
    """Return scanned byte count, per-rule counts, review rows and skip count."""
    reviews = reviews or {}
    counts = Counter()
    rows = []
    byte_count = skipped = 0
    for file in text_files(root):
        try:
            if file.stat().st_size > max_bytes:
                skipped += 1
                continue
            raw = file.read_bytes()
            if len(raw) > max_bytes or b"\0" in raw:
                skipped += 1
                continue
            content = raw.decode("utf-8")
        except (OSError, UnicodeError):
            skipped += 1
            continue
        path = file.name if root.is_file() else file.relative_to(root).as_posix()
        byte_count += len(raw)
        findings = detector.scan(content)
        if not findings:
            continue
        digest = hashlib.sha256(raw).hexdigest()
        newline_offsets = [i for i, char in enumerate(content) if char == "\n"]
        for finding in findings:
            key = finding_id(path, digest, finding)
            label = reviews.get(key, "pending")
            counts[finding.rule_id, label] += 1
            rows.append({"id": key, "path": path,
                         "line": bisect_left(newline_offsets, finding.start) + 1,
                         "start": finding.start, "end": finding.end,
                         "rule": finding.rule_id, "label": label})
    return byte_count, counts, rows, skipped


def read_reviews(path):
    with path.open(encoding="utf-8", newline="") as handle:
        reader = csv.DictReader(handle)
        if not {"id", "label"}.issubset(reader.fieldnames or []):
            raise ValueError("Review CSV must have id and label columns.")
        result = {}
        for row in reader:
            key = (row.get("id") or "").strip()
            label = (row.get("label") or "").strip().lower()
            if not key or label not in {"tp", "fp", "pending"} or key in result:
                raise ValueError("Invalid or duplicate review ID or label.")
            result[key] = label
        return result


def write_reviews(path, rows):
    fields = ["id", "path", "line", "start", "end", "rule", "label"]
    with path.open("x", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields)
        writer.writeheader()
        for row in rows:
            # A filename can look like a spreadsheet formula. IDs use the original path.
            if row["path"].lstrip().startswith(("=", "+", "-", "@")):
                row = dict(row, path="'" + row["path"])
            writer.writerow(row)


def report(byte_count, counts):
    rules = sorted({rule for rule, label in counts},
                   key=lambda rule: (-counts[rule, "fp"], rule))
    lines = ["Rule | Total | TP | FP | Pending | Findings/100 KB | FP/100 KB"]
    for rule in rules:
        tp, fp, pending = (counts[rule, label] for label in ("tp", "fp", "pending"))
        total = tp + fp + pending
        rate = total * 100_000 / byte_count if byte_count else 0
        fp_rate = f"{fp * 100_000 / byte_count:.2f}" if byte_count and not pending else "pending"
        lines.append(f"{rule} | {total} | {tp} | {fp} | {pending} | {rate:.2f} | {fp_rate}")
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    parser.add_argument("--reviews", type=Path, help="CSV with id,label decisions")
    parser.add_argument("--export", type=Path, help="Create a new CSV for local review")
    args = parser.parse_args()
    root = args.folder
    if root.is_symlink() or not (root.is_file() or root.is_dir()):
        parser.error("Choose an existing local file or directory, not a symlink.")
    try:
        reviews = read_reviews(args.reviews) if args.reviews else {}
        size, counts, rows, skipped = scan(root, Detector(), reviews)
        if args.export:
            write_reviews(args.export, rows)
    except (OSError, ValueError) as error:
        parser.error(str(error))
    print(f"Scanned {size} bytes; skipped {skipped} unreadable, binary or oversized files.")
    unmatched = len(reviews.keys() - {row["id"] for row in rows})
    if unmatched:
        print(f"{unmatched} previous review IDs no longer match this scan.")
    print(report(size, counts))
    if args.export:
        print(f"Review {len(rows)} rows in {args.export}. Inspect local file locations before labeling.")


if __name__ == "__main__":
    main()
