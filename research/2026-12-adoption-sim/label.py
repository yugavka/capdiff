"""Pick 100 replayed commits for hand labels, before any capdiff output is looked at.

    label.py show   > /tmp/adoption-sim/to-label.txt   # config diffs only, no findings
    (write /tmp/adoption-sim/labels.csv: repo,commit,capability_change[yes|no|unsure],note;
     the committed labels.csv keeps only the pick order, label and note)

The commits are enumerated from git history the same way sim.replay does (every commit
after the first that touches a config, at most 40 per repository), independently of the
sim's records, so the labeler never sees what capdiff reported.
"""

from __future__ import annotations

import json
import random
import subprocess
import sys
from pathlib import Path

WORK = Path("/tmp/adoption-sim")
SEED = 20261210
MAX_DIFF_LINES = 30


def _git(clone: str, *args: str) -> str:
    return subprocess.run(["git", "-C", clone, *args], capture_output=True, text=True, timeout=300).stdout


def pr_commits(item: dict, max_prs: int = 40) -> list[tuple[str, str]]:
    log = _git(item["clone"], "log", "--format=%H %P", "--reverse", "--topo-order", "--", *item["paths"])
    commits = [line.split() for line in log.splitlines() if line.strip()]
    return [(c[0], c[1]) for c in commits[1:max_prs + 1] if len(c) > 1]


def pick(sample: list[dict], n: int = 100) -> list[tuple[dict, str, str]]:
    pool = [(item, sha, parent) for item in sample for sha, parent in pr_commits(item)]
    random.Random(SEED).shuffle(pool)
    return pool[:n]


if __name__ == "__main__" and sys.argv[1:] == ["show"]:
    sample = json.loads((WORK / "sample.json").read_text())
    for i, (item, sha, parent) in enumerate(pick(sample)):
        diff = _git(item["clone"], "diff", "--no-color", "-U1", parent, sha, "--", *item["paths"])
        lines = [ln for ln in diff.splitlines() if not ln.startswith(("diff --git", "index ", "--- ", "+++ "))]
        more = f"\n  ... {len(lines) - MAX_DIFF_LINES} more lines" if len(lines) > MAX_DIFF_LINES else ""
        print(f"### {i} {item['id']} {sha[:12]} ({item['client']})")
        print("\n".join(ln[:160] for ln in lines[:MAX_DIFF_LINES]) + more + "\n")
