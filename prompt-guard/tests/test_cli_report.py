
"""Tests for Prompt Guard CLI JSON reports."""

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FAKE_KEY = "AKIAIOSFODNN7EXAMPLE"


def run_scan(message):
    return subprocess.run(
        [sys.executable, "-m", "promptguard.cli",
         "scan", "--report", "json"],
        input=message,
        capture_output=True,
        text=True,
        encoding="utf-8",
        cwd=ROOT,
    )


def test_json_report_structure():
    result = run_scan("My AWS key is " + FAKE_KEY)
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
    result = run_scan("My AWS key is " + FAKE_KEY)

    assert FAKE_KEY not in result.stdout
    assert FAKE_KEY not in result.stderr


def test_json_report_clean_prompt():
    result = run_scan("Hello, good morning")
    report = json.loads(result.stdout)

    assert result.returncode == 0
    assert report == {
        "clean": True,
        "max_severity": "NONE",
        "findings": []
    }


if __name__ == "__main__":
    for name, fn in list(globals().items()):
        if name.startswith("test_"):
            fn()
            print(f"ok  {name}")

    print("ALL PASS")
