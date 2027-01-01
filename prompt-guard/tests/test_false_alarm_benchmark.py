"""Regression tests for the local false-alarm benchmark."""
from collections import Counter
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from bench_false_alarms import read_reviews, report, scan, write_reviews
from promptguard import Detector


def test_benchmark_tracks_reviewed_and_pending_without_raw_values():
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        (root / "sample.md").write_bytes(b"Contact sample@example.com\n")
        detector = Detector()
        size, counts, rows, skipped = scan(root, detector)
        assert size == len(b"Contact sample@example.com\n")
        assert skipped == 0
        assert counts["email", "pending"] == 1
        assert rows[0]["line"] == 1
        export = root / "review.csv"
        write_reviews(export, rows)
        assert "sample@example.com" not in export.read_text(encoding="utf-8")
        reviews = read_reviews(export)
        reviews[rows[0]["id"]] = "fp"
        _, counts, _, _ = scan(root, detector, reviews)
        assert counts["email", "fp"] == 1
        assert "email | 1 | 0 | 1 | 0" in report(size, counts)
        (root / "sample.md").write_text("Changed sample@example.com", encoding="utf-8")
        _, counts, _, _ = scan(root, detector, reviews)
        assert counts["email", "pending"] == 1


def test_benchmark_skips_binary_and_large_files():
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        (root / "empty.txt").write_bytes(b"")
        (root / "binary.txt").write_bytes(b"abc\0def")
        (root / "large.txt").write_bytes(b"a" * 101)
        size, counts, rows, skipped = scan(root, Detector(), max_bytes=100)
        assert (size, len(counts), len(rows), skipped) == (0, 0, 0, 2)
        assert "Rule | Total" in report(size, counts)


def test_review_csv_rejects_invalid_labels():
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "review.csv"
        path.write_text("id,label\nabc,unknown\n", encoding="utf-8")
        try:
            read_reviews(path)
        except ValueError:
            pass
        else:
            raise AssertionError("Invalid label was accepted")


def test_public_license_badge_does_not_hide_other_secrets():
    detector = Detector()
    badge = "https://img.shields.io/badge/License-MIT-22c55e?style=flat-square"
    assert detector.scan(badge) == []
    key = "AKIA" + "1234567890ABCDEF"  # synthetic
    findings = detector.scan(badge + "&token=" + key)
    assert any(f.rule_id == "aws-access-key-id" and f.match == key for f in findings)
    other = "io/badge/License-MIT-22c55e"
    assert any(f.rule_id == "high-entropy-token" for f in detector.scan(other))
    variant = "https://img.shields.io/badge/License-ISC-123abc"
    assert detector.scan(variant) == []
    assert any(f.rule_id == "high-entropy-token" for f in detector.scan(variant + "XYZ"))


def test_advisory_links_are_public_but_query_values_still_scan():
    det = Detector()
    code = "GHSA-pfvm-w89x-94jw"
    url = "https://github.com/advisories/" + code
    for prefix in ("https://github.com/", "https://api.github.com/",
                   "https://github.com/example/demo/security/", "url,github.com/"):
        assert det.scan(prefix + "advisories/" + code) == []
    for other in (url.replace("github.com", "notgithub.com"),
                  url.replace("github.com", "other.github.com"), url + "9"):
        assert any(f.rule_id == "high-entropy-token" for f in det.scan(other))
    for value in ("AKIA" + "1234567890ABCDEF", "abX1cDr2F9vZ7" + "hK3sG4qYpmn5j"):
        query = "?note=" + value
        expected = [(f.rule_id, f.match) for f in det.scan(query)]
        assert len(expected) == 1 and value in expected[0][1]
        assert [(f.rule_id, f.match) for f in det.scan(url + query)] == expected


def test_rates_use_total_bytes_and_incomplete_reviews_stay_pending():
    counts = Counter({("a", "fp"): 1, ("b", "tp"): 2, ("b", "pending"): 1})
    result = report(50_000, counts)
    assert "a | 1 | 0 | 1 | 0 | 2.00 | 2.00" in result
    assert "b | 3 | 2 | 0 | 1 | 6.00 | pending" in result


def test_nested_input_and_review_round_trip():
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        (root / "src").mkdir()
        (root / ".git").mkdir()
        (root / ".git" / "hidden.md").write_bytes(b"skip@example.org")
        (root / "src" / "demo.py").write_bytes("π\r\nx@example.org".encode())
        (root / "=demo.md").write_bytes(b"y@example.org")
        (root / "bad.txt").write_bytes(b"\xff")
        detector = Detector()
        size, counts, rows, skipped = scan(root, detector)
        assert skipped == 1 and counts["email", "pending"] == 2
        assert size == len("π\r\nx@example.orgy@example.org".encode())
        assert rows[1]["line"] == 2 and rows[1]["path"] == "src/demo.py"
        rows[0]["label"], rows[1]["label"] = "tp", "fp"
        path = root / "check.csv"
        write_reviews(path, rows)
        assert "'=demo.md" in path.read_text(encoding="utf-8")
        _, counts, _, _ = scan(root, detector, read_reviews(path))
        assert counts == Counter({("email", "fp"): 1, ("email", "tp"): 1})
