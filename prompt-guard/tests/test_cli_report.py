
"""Tests for Prompt Guard CLI JSON reports."""

import json
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FAKE_KEY = "AKIAIOSFODNN7EXAMPLE"


def run_scan(message, *args):
    return subprocess.run(
        [sys.executable, "-m", "promptguard.cli",
         "scan", *args],
        input=message,
        capture_output=True,
        text=True,
        encoding="utf-8",
        cwd=ROOT,
    )


def test_json_report_structure():
    result = run_scan("My AWS key is " + FAKE_KEY, "--report", "json")
    report = json.loads(result.stdout)

    assert result.returncode == 1
    assert report["clean"] is False
    assert report["max_severity"] == "CRITICAL"
    assert len(report["findings"]) == 1

    finding = report["findings"][0]

    assert set(finding) == {
        "rule_id", "label", "severity",
        "category", "span", "preview"
    }

    assert finding["rule_id"] == "aws-access-key-id"
    assert finding["category"] == "secret"
    assert finding["severity"] == "CRITICAL"
    assert finding["span"] == {"start": 14, "end": 34}


def test_json_report_no_raw_secret():
    result = run_scan("My AWS key is " + FAKE_KEY, "--report", "json")

    assert FAKE_KEY not in result.stdout
    assert FAKE_KEY not in result.stderr


def test_json_report_clean_prompt():
    result = run_scan("Hello, good morning", "--report", "json")
    report = json.loads(result.stdout)

    assert result.returncode == 0
    assert report == {
        "clean": True,
        "max_severity": "NONE",
        "findings": []
    }


def test_scan_appends_one_event_per_input_in_both_formats():
    with tempfile.TemporaryDirectory() as tmp:
        log = Path(tmp) / "evidence.jsonl"
        for options in ([], ["--report", "json"]):
            for message, expected in (("Good morning", 0), (FAKE_KEY, 1)):
                result = run_scan(message, *options, "--output", str(log))
                assert result.returncode == expected, result.stderr
                if options:
                    assert json.loads(result.stdout)["clean"] == (expected == 0)
                else:
                    assert result.stdout == ""

        evidence = log.read_text(encoding="utf-8")
        events = [json.loads(line) for line in evidence.splitlines()]
        assert [event["finding_count"] for event in events] == [0, 1, 0, 1]
        assert FAKE_KEY not in evidence
        assert "Good morning" not in evidence


if __name__ == "__main__":
    for name, fn in list(globals().items()):
        if name.startswith("test_"):
            fn()
            print(f"ok  {name}")

    print("ALL PASS")
