#!/usr/bin/env python3
"""Score your local Prompt Guard against the public dev set (synthetic, generated at run time).

    python3 prompt-guard/challenge/dev_score.py            # default seed 1
    python3 prompt-guard/challenge/dev_score.py --seed 7   # another random draw

It reports, per level, how many secrets your build catches and how many harmless documents it wrongly flags.
Speed and quality points are NOT included, and the hidden grading set uses different wrappers and seeds, so treat
this as a fast feedback loop, not your final score. A secret counts as caught only if at least 90% of its
characters are redacted and it does not appear in the redacted output.
"""
import argparse, collections, sys
from pathlib import Path
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE)); sys.path.insert(0, str(HERE.parent))
from gen_dev import make_set, PUBLIC_WRAPPERS
from promptguard.engine import Engine

W = {"CRITICAL": 3, "HIGH": 2, "MEDIUM": 1, "LOW": 1}
LEVELS = {1: "Provider keys", 2: "Secrets in config", 3: "Personal data with checksums", 4: "Obfuscation", 5: "Private keys and tokens"}

def cover(spans, s, e):
    cs = set()
    for a, b in spans:
        lo, hi = max(a, s), min(b, e)
        if lo < hi: cs.update(range(lo, hi))
    return len(cs) / (e - s)

def run(seed=1, pos=150, clean=60):
    docs = make_set(seed, pos, clean, PUBLIC_WRAPPERS); eng = Engine()
    per, wsum, wgot, flagged, nclean, missed = {}, 0, 0, 0, 0, collections.Counter()
    for d in docs:
        res = eng.inspect(d["text"]); spans = [(f.start, f.end) for f in res.findings]
        if not d["labels"]:
            nclean += 1; flagged += bool(spans); continue
        for l in d["labels"]:
            ok = cover(spans, l["start"], l["end"]) >= 0.9 and d["text"][l["start"]:l["end"]] not in res.redacted
            w = W[l["severity"]]; wsum += w; wgot += w * ok
            p = per.setdefault(l["level"], [0, 0]); p[0] += ok; p[1] += 1
            if not ok: missed[l["type"]] += 1
    recall = wgot / wsum; fp = flagged / max(nclean, 1)
    return {"recall": recall, "flagged_clean_rate": fp, "per_level": per, "missed": missed,
            "recall_points": 600 * recall, "precision_points": 250 * max(0.0, 1 - fp / 0.05)}

def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--seed", type=int, default=1); a = ap.parse_args()
    r = run(a.seed)
    print(f"Dev set (seed {a.seed}): weighted recall {r['recall']:.1%}, harmless documents flagged {r['flagged_clean_rate']:.1%}")
    for lv in sorted(r["per_level"]):
        ok, n = r["per_level"][lv]; print(f"  Level {lv} {LEVELS[lv]:<30} {ok}/{n} caught")
    if r["missed"]: print("Most-missed types:", ", ".join(f"{k} ({v})" for k, v in r["missed"].most_common(6)))
    print(f"Estimated points (recall + precision only): {r['recall_points'] + r['precision_points']:.0f} / 850")

if __name__ == "__main__":
    main()
