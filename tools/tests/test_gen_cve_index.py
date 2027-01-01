"""Run from the repository root with python3 -m unittest tools.tests.test_gen_cve_index."""
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from tools.gen_cve_index import _meta


class IndexScoreTest(unittest.TestCase):
    def check_score(self, line, expected):
        with TemporaryDirectory() as folder:
            entry = Path(folder)
            (entry / "README.md").write_text(line + "\n", encoding="utf-8")
            self.assertEqual(_meta(entry)[2], expected)

    def test_vector_before_reported_score(self):
        self.check_score(
            "| CVSS | {'vector_string': 'CVSS:3.1/AV:N', 'score': 7.5} (HIGH) |",
            "7.5 HIGH",
        )

    def test_vector_without_score(self):
        self.check_score("| CVSS | CVSS:4.0/AV:N |", "—")
        self.check_score("| CVSS | CVSS:3.1/AV:N (MEDIUM) |", "MEDIUM")

    def test_score_on_later_line(self):
        self.check_score("CVSS:3.1/AV:N\n| CVSS | 6.5 (MEDIUM) |", "6.5 MEDIUM")

    def test_plain_scores_and_severity_only(self):
        self.check_score("| CVSS | 3.1 (LOW) |", "3.1 LOW")
        self.check_score("CVSS 10.0 CRITICAL", "10.0 CRITICAL")
        self.check_score("| CVSS | see advisory (HIGH) |", "HIGH")
