"""Tests for `promptguard wrap` and its vault file. Run: python3 tests/test_wrap.py"""
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from promptguard.cli import _SHELL_SNIPPET
from promptguard.vault import Vault

OLD, NEW = "AKIAIOSFODNN7EXAMPLE", "AKIA1234567890ABCDEF"      # synthetic
# prints the prompt it received with the placeholders made unrecognisable, then the prompt itself
MODEL = [sys.executable, "-c", "import sys; p = sys.argv[1]; print(p.replace('PG:', 'pg-')); print(p)"]


def _run(home, *args, stdin=""):
    env = {**os.environ, "PROMPTGUARD_HOME": str(home), "PYTHONPATH": str(ROOT), "PYTHONIOENCODING": "utf-8"}
    return subprocess.run([sys.executable, "-m", "promptguard.cli", *args], input=stdin, env=env, cwd=ROOT,
                          capture_output=True, text=True, encoding="utf-8")


def test_a_later_run_does_not_reuse_a_placeholder():
    with tempfile.TemporaryDirectory() as home:
        _run(home, "wrap", "--", *MODEL, f"old {OLD}")
        for _ in range(2):
            sent, answer = _run(home, "wrap", "--", *MODEL, f"new={NEW} old={OLD}").stdout.splitlines()
            assert OLD not in sent and NEW not in sent
            assert answer == f"new={NEW} old={OLD}"
        saved = json.loads((Path(home) / "vault.json").read_text(encoding="utf-8"))
        assert sorted(saved.values()) == sorted([OLD, NEW])


def test_numbering_continues_after_the_highest_saved_placeholder():
    with tempfile.TemporaryDirectory() as home:
        path = os.path.join(home, "v.json")
        with open(path, "w", encoding="utf-8") as fh:
            json.dump({"\u00abPG:EMAIL:7\u00bb": "a@example.com", "\u00abPG:IBAN:2\u00bb": "x"}, fh)
        vault = Vault.load(path)
        assert vault.placeholder_for("email", "a@example.com") == "\u00abPG:EMAIL:7\u00bb"
        assert vault.placeholder_for("email", "b@example.com") == "\u00abPG:EMAIL:8\u00bb"
        assert vault.placeholder_for("iban", "y") == "\u00abPG:IBAN:3\u00bb"


def test_a_saved_vault_can_be_restored():
    with tempfile.TemporaryDirectory() as home:
        path = str(Path(home) / "v.json")
        _run(home, "redact", "--vault", path, stdin=f"key {OLD}")
        assert _run(home, "restore", "--vault", path, stdin="\u00abPG:AWS_ACCESS_KEY_ID:1\u00bb").stdout == OLD


def _mode(path):
    return path.stat().st_mode & 0o777


def test_vault_files_are_private():
    if os.name != "posix":
        return
    with tempfile.TemporaryDirectory() as home:
        new, existing = Path(home) / "new.json", Path(home) / "existing.json"
        existing.write_text("x" * 500)
        existing.chmod(0o644)
        for path in (new, existing):
            _run(home, "redact", "--vault", str(path), stdin=f"key {OLD}")
            assert _mode(path) == 0o600, path
            assert list(json.loads(path.read_text(encoding="utf-8")).values()) == [OLD]


def test_the_home_folder_is_created_private():
    if os.name != "posix":
        return
    with tempfile.TemporaryDirectory() as parent:
        by_wrap, by_hook = Path(parent) / "wrap", Path(parent) / "hook"
        _run(by_wrap, "wrap", "--", *MODEL, f"key {OLD}")
        assert _run(by_hook, "hook", stdin=json.dumps({"prompt": f"key {OLD}"})).returncode == 2
        assert _mode(by_wrap) == _mode(by_hook) == 0o700
        vault = by_wrap / "vault.json"
        assert _mode(vault) == 0o600
        vault.chmod(0o644)
        _run(by_wrap, "wrap", "--", *MODEL, f"key {NEW}")
        assert _mode(vault) == 0o600


def test_shell_snippet_starts_programs_that_exist():
    """`command` is a shell builtin. Most Linux systems have no program of that name for `wrap` to start."""
    assert "-- command" not in _SHELL_SNIPPET


def test_unknown_program_gives_a_clear_error():
    with tempfile.TemporaryDirectory() as home:
        res = _run(home, "wrap", "--", "no-such-llm-cli", "hi")
        assert res.returncode == 127 and "command not found: no-such-llm-cli" in res.stderr
        assert "Traceback" not in res.stderr


if __name__ == "__main__":
    for name, fn in list(globals().items()):
        if name.startswith("test_"):
            fn(); print(f"ok  {name}")
    print("ALL PASS")
