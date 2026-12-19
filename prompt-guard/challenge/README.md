# Prompt Guard Gauntlet: dev kit

Score your changes locally before you open a pull request:

```bash
python3 prompt-guard/challenge/dev_score.py
```

It builds a small set of fake, synthetic documents at run time (nothing here is a real credential), runs your Prompt Guard on them, and prints per-level results. The hidden grading set is different, so use this as a fast feedback loop.

Guide, steps, grading and dates: https://cataam.com/challenge/prompt-guard-gauntlet/
Task Cards: https://github.com/cataam-security/cataam/issues?q=is%3Aissue+is%3Aopen+label%3Agauntlet
Leaderboard: https://cataam.com/leaderboard
