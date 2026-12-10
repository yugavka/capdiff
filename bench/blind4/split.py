#!/usr/bin/env python3
"""Split blind batch 3 at random, stratified by group, into dev (tuned on) and held-out (run once).

Seed 20261212 was fixed before capdiff was run on the batch.
"""
import json
import random
from collections import defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
cases = json.loads((HERE / "all.json").read_text())["cases"]
by = defaultdict(list)
for c in cases:
    by[c["group"]].append(c)
rnd = random.Random(20261212)
dev, held = [], []
for g in sorted(by):
    xs = by[g][:]
    rnd.shuffle(xs)
    k = len(xs) // 2
    dev += xs[:k]
    held += xs[k:]
note = "Blind batch 4 (2026-12-10), {} half of a seeded split (bench/blind4/split.py)."
(HERE.parent / "cases" / "blind4_dev.json").write_text(json.dumps({"description": note.format("dev"), "cases": dev}, indent=1, ensure_ascii=False) + "\n")
(HERE.parent / "heldout" / "blind4.json").write_text(json.dumps({"description": note.format("held-out"), "cases": held}, indent=1, ensure_ascii=False) + "\n")
print(len(dev), len(held))
