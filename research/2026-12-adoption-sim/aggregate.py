"""Aggregate simulated-adoption records into the numbers in RESULTS.md.

    aggregate.py records.jsonl labels.csv > summary.json
"""

from __future__ import annotations

import csv
import json
import statistics
import sys
from collections import defaultdict
from pathlib import Path


def _pct(values, q):
    if not values:
        return 0.0
    values = sorted(values)
    k = max(0, min(len(values) - 1, round(q * (len(values) - 1))))
    return values[k]


def summarize(records: list[dict], labels: dict[tuple[str, str], str]) -> dict:
    runs = [r for r in records if r.get("kind") in ("init", "pr")]
    inits = [r for r in runs if r["kind"] == "init"]
    prs = [r for r in runs if r["kind"] == "pr"]
    no_change = [r for r in prs if labels.get((r["repo"], r["commit"])) == "no"]
    by_client = defaultdict(lambda: {"repos": 0, "init_ok": 0, "prs": 0, "crashes": 0, "errors": 0,
                                     "gate_failures": 0})
    for r in inits:
        c = by_client[r["client"]]
        c["repos"] += 1
        c["init_ok"] += bool(r.get("init_ok"))
    for r in runs:
        c = by_client[r["client"]]
        c["crashes"] += bool(r["traceback"])
        if r["kind"] == "pr":
            c["prs"] += 1
            c["errors"] += r["exit"] == 2
            c["gate_failures"] += r["exit"] == 1
    secs = [r["seconds"] for r in prs]
    return {
        "repos": len(inits),
        "prs": len(prs),
        "crashes": sum(bool(r["traceback"]) for r in runs),
        "timeouts": sum(r["exit"] == -1 for r in runs),
        "input_errors": sum(r["exit"] == 2 and not r["traceback"] for r in prs),
        "init_success_rate_supported": round(
            sum(bool(r.get("init_ok")) for r in inits if r.get("supported"))
            / max(1, sum(bool(r.get("supported")) for r in inits)), 3),
        "init_success_rate": round(sum(bool(r.get("init_ok")) for r in inits) / len(inits), 3) if inits else 0.0,
        "gate_failure_rate": round(sum(r["exit"] == 1 for r in prs) / len(prs), 3) if prs else 0.0,
        "cosmetic_prs": sum(bool(r.get("cosmetic")) for r in prs),
        "id_churn": sum(bool(r.get("cosmetic")) and bool(r["ids"]) for r in prs),
        "labeled": sum((r["repo"], r["commit"]) in labels for r in prs),
        "labeled_no_change": len(no_change),
        "median_high_on_no_capability_change": statistics.median(
            [r["counts"]["high"] + r["counts"]["critical"] for r in no_change]) if no_change else 0,
        "no_change_with_high": sum(r["counts"]["high"] + r["counts"]["critical"] > 0 for r in no_change),
        "runtime_p50": _pct(secs, 0.5),
        "runtime_p95": _pct(secs, 0.95),
        "by_client": dict(by_client),
    }


def load_labels(path: Path) -> dict[tuple[str, str], str]:
    if not path.is_file():
        return {}
    with path.open() as fh:
        return {(row["repo"], row["commit"]): row["capability_change"] for row in csv.DictReader(fh)}


if __name__ == "__main__":
    recs = [json.loads(line) for line in Path(sys.argv[1]).read_text().splitlines() if line.strip()]
    print(json.dumps(summarize(recs, load_labels(Path(sys.argv[2]))), indent=2))
