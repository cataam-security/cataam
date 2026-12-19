"""The Gauntlet dev kit runs and reports sane numbers on a small draw. Run: python3 tests/test_dev_score.py"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "challenge"))
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from dev_score import run


def test_dev_score_runs_and_is_bounded():
    r = run(seed=3, pos=40, clean=15)
    assert 0.0 <= r["recall"] <= 1.0
    assert 0.0 <= r["flagged_clean_rate"] <= 1.0
    assert set(r["per_level"]) <= {1, 2, 3, 4, 5}
    assert 0 <= r["recall_points"] <= 600 and 0 <= r["precision_points"] <= 250


if __name__ == "__main__":
    test_dev_score_runs_and_is_bounded()
    print("ok  test_dev_score_runs_and_is_bounded")
