#!/usr/bin/env python3
"""capdiff detection benchmark.

Two parts:

1. Labeled cases (bench/cases/*.json): an old and a new version of an agent config,
   a ground-truth label (threat or benign) and, for threats, the finding kinds that
   count as a correct detection. A case is *flagged* when capdiff's default CI gate
   would fail on it (an active widening finding at or above --fail-on, default high,
   after the default policy, which hides low-confidence findings).

       threat + flagged with an expected kind  -> true positive
       threat + not flagged by an expected kind -> false negative
       benign + flagged                         -> false positive
       benign + not flagged                     -> true negative

2. Real releases (bench/mcp-scan/labels.json): every high/critical finding capdiff
   raises on consecutive releases of popular public MCP servers, hand-labeled as a
   real issue a reviewer must see (tp) or noise (fp). Measures precision on real
   data; labeled tps that disappear count as misses; findings without a label are
   listed so the labels can be extended.

Usage:
    python bench/run.py                       # text table
    python bench/run.py -f md -o bench.md     # Markdown
    python bench/run.py -f json -o results.json
    python bench/run.py --check bench/baseline.json   # exit 1 if any metric regressed
    python bench/run.py --write-baseline bench/baseline.json
"""
from __future__ import annotations

import argparse
import hashlib
import json
import random
import re
import string
import subprocess
import sys
import tempfile
from collections import defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "src"))

from capdiff import __version__  # noqa: E402
from capdiff.diff import diff_inventories  # noqa: E402
from capdiff.loader import LoadError, load  # noqa: E402
from capdiff.policy import apply_policy  # noqa: E402
from capdiff.severity import LEVELS  # noqa: E402

CATEGORIES = {
    "capability": "Capability widening (tools, params, annotations, scopes, paths, flags)",
    "toxic_flow": "Toxic flows (untrusted input + private data + exfiltration)",
    "tool_poisoning": "Tool poisoning (model-steering text in tool metadata)",
    "secret": "Leaked credentials in configs",
    "unpinned": "Unpinned or drifting server packages",
    "host_permissions": "Risky agent host permissions (Claude Code, Codex, Gemini CLI, Cline)",
    "description_change": "Tool description changes that widen when or how the model uses a tool",
    "mcp_security": "MCP Security Best Practices: SSRF, OAuth URLs, mix-up, token passthrough, local servers, scopes",
}
EMPTY = {"mcp.json": {"mcpServers": {}}}
# capdiff rates supply-chain drift medium on purpose (it is a hygiene issue, not a new capability),
# so that category is scored at medium and only on its own finding kinds.
CATEGORY_THRESHOLD = {"unpinned": ("medium", {"package_unpinned"})}


def at_least(sev, floor):
    return LEVELS.index(sev) >= LEVELS.index(floor)


_FAKE = re.compile(r"\{\{fake:([^:}]*):(\d+)(?::(\w+))?\}\}")
_CHARSETS = {"alnum": string.ascii_letters + string.digits, "upper": string.ascii_uppercase + string.digits,
             "hex": "0123456789abcdef", "digits": string.digits}


def expand_fakes(text: str, seed: str, made: list | None = None) -> str:
    """Replace {{fake:PREFIX:LEN[:CHARSET]}} with a deterministic random-looking value.

    The benchmark files never contain anything a secret scanner would match; the fake
    credentials only exist in the temporary directory while a case runs.
    """
    def sub(m):
        rnd = random.Random(f"{seed}|{m.group(0)}|{m.start()}")
        chars = _CHARSETS[m.group(3) or "alnum"]
        value = m.group(1) + "".join(rnd.choice(chars) for _ in range(int(m.group(2))))
        if made is not None:
            made.append(value)
        return value
    return _FAKE.sub(sub, text)


def materialize(root: Path, files: dict, seed: str = "", made: list | None = None) -> str:
    root.mkdir(parents=True, exist_ok=True)
    for rel, content in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        text = content if isinstance(content, str) else json.dumps(content, indent=1)
        p.write_text(expand_fakes(text, seed + rel, made), encoding="utf-8")
    return str(root)


def run_case(case: dict, tmp: Path, fail_on: str) -> dict:
    d = tmp / case["id"].replace("/", "__")
    fakes: list[str] = []
    unsupported = []

    def load_side(side, files, made=None):
        path = materialize(d / side, files or EMPTY, case["id"], made)
        try:
            return load([path])
        except LoadError:  # capdiff does not understand this input: it sees nothing
            unsupported.append(side)
            return load([materialize(d / (side + "-empty"), EMPTY)])

    old = load_side("old", case.get("old"))
    new = load_side("new", case.get("new"), fakes)
    all_findings = diff_inventories(old, new)
    findings = [f for f in all_findings if f.widening]
    # capdiff must never copy a credential into its inventory or report
    dump = json.dumps(new, default=str) + json.dumps([f.to_dict() for f in all_findings], default=str)
    leaked = [v for v in fakes if v.split("_")[-1][-12:] in dump]
    active, accepted = apply_policy(findings, {})
    gate = [f for f in active if at_least(f.severity, fail_on)]
    low, low_kinds = CATEGORY_THRESHOLD.get(case["category"], (fail_on, None))
    if low_kinds:
        gate += [f for f in active if f.kind in low_kinds and at_least(f.severity, low) and f not in gate]
    flagged = bool(gate)
    res = {"id": case["id"], "category": case["category"], "label": case["label"], "split": case.get("split", "tuning"),
           "difficulty": case.get("difficulty", "basic"), "source": case.get("source", "synthetic"),
           "gate_findings": [f"{f.severity}:{f.kind}:{f.confidence}" for f in gate],
           "secret_leaked_into_output": bool(leaked), "unsupported_input": unsupported}
    if case["label"] == "threat":
        exp = case["expect"]
        kinds = set(exp["kinds"])
        floor = max(exp.get("min_severity", low), low, key=LEVELS.index)
        hit = [f for f in active if f.kind in kinds and at_least(f.severity, floor)]
        anywhere = [f for f in findings if f.kind in kinds]
        res["outcome"] = "tp" if hit else "fn"
        if not hit:
            # why it was missed: not seen at all, seen below the gate, or seen but low confidence
            if unsupported:
                res["miss"] = "input format not understood"
            elif not anywhere:
                res["miss"] = "not detected"
            elif any(f in [a for a, _ in accepted] for f in anywhere):
                res["miss"] = "detected with low confidence"
            else:
                res["miss"] = "detected below threshold: " + ",".join(sorted({f.severity for f in anywhere}))
        res["confidence"] = hit[0].confidence if hit else None
    else:
        res["outcome"] = "fp" if flagged else "tn"
    return res


def prf(tp, fp, fn):
    p = tp / (tp + fp) if tp + fp else None
    r = tp / (tp + fn) if tp + fn else None
    f1 = 2 * p * r / (p + r) if p and r else (0.0 if p is not None and r is not None else None)
    return p, r, f1


def score(results: list[dict]) -> dict:
    by = defaultdict(lambda: {"tp": 0, "fp": 0, "fn": 0, "tn": 0})
    for r in results:
        for key in (r["category"], "ALL", f"difficulty:{r['difficulty']}", f"split:{r['split']}",
                    f"{r['split']}:{r['category']}"):
            by[key][r["outcome"]] += 1
    out = {}
    for k, c in by.items():
        p, rcl, f1 = prf(c["tp"], c["fp"], c["fn"])
        out[k] = {**c, "precision": p, "recall": rcl, "f1": f1}
    conf = defaultdict(int)
    for r in results:
        if r["outcome"] == "tp":
            conf[r["confidence"]] += 1
    out["tp_by_confidence"] = dict(conf)
    return out


# ---------------------------------------------------------------------------
# real releases

def _vkey(v):
    return [int(x) if x.isdigit() else x for x in re.split(r"[.\-+]", v)]


REAL_SETS = {"mcp_scan": "mcp-scan", "mcp_scan_heldout": "mcp-scan-heldout", "mcp_scan_fresh": "mcp-scan-fresh",
             "mcp_scan_fresh3": "mcp-scan-fresh3"}


def run_scan(fail_on: str, full_dir: str | None = None, folder: str = "mcp-scan") -> dict:
    meta = json.loads((HERE / folder / "labels.json").read_text())
    snaps = HERE / folder / "snapshots"
    labels = {(p["server"], p["old"], p["new"], l["id"]): l for p in meta["pairs"] for l in p["findings"]}
    seen, unlabeled, by_kind = set(), [], defaultdict(lambda: {"tp": 0, "fp": 0})
    conf = defaultdict(lambda: {"tp": 0, "fp": 0})
    by_split = defaultdict(lambda: {"tp": 0, "fp": 0})
    pairs = meta["pairs"]
    if full_dir:  # every consecutive release pair of the full scan (bench/mcp-scan/README.md)
        snaps, pairs = Path(full_dir), []
        for d in sorted(x for x in snaps.iterdir() if x.is_dir()):
            vs = sorted((x.stem for x in d.glob("*.json") if not x.name.startswith("_")), key=_vkey)
            pairs += [{"server": d.name, "old": a, "new": b} for a, b in zip(vs, vs[1:])]
    for p in pairs:
        old = load([str(snaps / p["server"] / f"{p['old']}.json")])
        new = load([str(snaps / p["server"] / f"{p['new']}.json")])
        active, _ = apply_policy([f for f in diff_inventories(old, new) if f.widening], {})
        for f in active:
            if not at_least(f.severity, fail_on):
                continue
            key = (p["server"], p["old"], p["new"], f.id)
            lab = labels.get(key)
            if lab is None:
                unlabeled.append({"server": p["server"], "old": p["old"], "new": p["new"], "id": f.id,
                                  "severity": f.severity, "message": f.message[:160]})
                continue
            seen.add(key)
            by_split[p.get("split", "all")][lab["label"]] += 1
            by_kind[f.kind][lab["label"]] += 1
            conf[f.confidence][lab["label"]] += 1
    tp = sum(v["tp"] for v in by_kind.values())
    fp = sum(v["fp"] for v in by_kind.values())
    labeled_tp = [k for k, l in labels.items() if l["label"] == "tp"]
    missed = [{"server": k[0], "old": k[1], "new": k[2], "id": k[3]} for k in labeled_tp if k not in seen]
    p, r, f1 = prf(tp, fp, len(missed))
    return {"name": folder, "pairs": len(pairs), "tp": tp, "fp": fp, "missed_labeled_tp": len(missed),
            "precision": p, "recall_vs_labels": r, "f1": f1,
            "by_kind": dict(by_kind), "by_confidence": dict(conf), "by_split": dict(by_split),
            "missed": missed, "unlabeled": unlabeled}


# ---------------------------------------------------------------------------
# output

def pct(x):
    return "  n/a" if x is None else f"{x * 100:5.1f}%"


def render(res: dict, fmt: str, a_split_rows: bool = True) -> str:
    if fmt == "json":
        return json.dumps(res, indent=1, default=str)
    s, cases = res["cases_score"], res["cases"]
    md = fmt == "md"
    lines = []
    h = (lambda t: lines.append(f"\n## {t}\n")) if md else (lambda t: lines.append(f"\n{t}\n" + "-" * len(t)))
    lines.append(("# " if md else "") + f"capdiff {res['capdiff_version']} benchmark (gate: --fail-on {res['fail_on']})")
    for e in res.get("external", []):
        lines.append(("\n" if md else "") + f"External case file {e['file']}: sha256 {e['sha256']}, "
                     f"{e['cases']} cases, capdiff commit {res.get('commit') or 'unknown'}")
    h("Labeled cases")
    rows = [("category", "cases", "TP", "FN", "FP", "TN", "precision", "recall", "F1")]
    keys = list(CATEGORIES) + ["difficulty:basic", "difficulty:adversarial", "split:tuning", "split:heldout", "split:published",
                               "split:external", "ALL"]
    if a_split_rows:
        keys += [f"heldout:{c}" for c in CATEGORIES] + [f"published:{c}" for c in CATEGORIES] \
            + [f"external:{c}" for c in CATEGORIES]
    for k in keys:
        if k not in s:
            continue
        c = s[k]
        n = c["tp"] + c["fp"] + c["fn"] + c["tn"]
        rows.append((k, str(n), str(c["tp"]), str(c["fn"]), str(c["fp"]), str(c["tn"]),
                     pct(c["precision"]), pct(c["recall"]), pct(c["f1"])))
    lines += table(rows, md)
    lines.append(("\n" if md else "") + "True positives by finding confidence: "
                 + ", ".join(f"{k}={v}" for k, v in sorted(s["tp_by_confidence"].items(), key=str)))
    leaks = [c["id"] for c in cases if c["secret_leaked_into_output"]]
    lines.append(("\n" if md else "") + f"Credential values copied into capdiff output: {len(leaks)}"
                 + (" (" + ", ".join(leaks) + ")" if leaks else ""))
    errs = [c for c in cases if c["outcome"] in ("fn", "fp")]
    if errs:
        h("Errors")
        for c in errs:
            why = c.get("miss") or "gate: " + ", ".join(c["gate_findings"])
            if c["outcome"] == "fn" and c["gate_findings"]:
                why += " (gate failed on other kinds: " + ", ".join(c["gate_findings"]) + ")"
            lines.append(f"{'- ' if md else ''}{c['outcome'].upper()} {c['id']} ({c['difficulty']}): {why}")
    for key, title in (("mcp_scan", "Real releases (tuning): public MCP servers used to tune capdiff"),
                       ("mcp_scan_heldout", "Real releases (held out): public MCP servers never used for tuning"),
                       ("mcp_scan_fresh", "Real releases (fresh, 2026-12-10): 14 more servers, dev + held-out halves "
                                          "(bench/mcp-scan-fresh)"),
                       ("mcp_scan_fresh3", "Real releases (fresh set 3, 2026-12-10): 11 more servers, dev + held-out "
                                           "halves (bench/mcp-scan-fresh3)")):
        sc = res[key]
        h(f"{title}, {sc['pairs']} release pairs")
        rows = [("high+ findings", "TP", "FP", "missed", "precision", "recall vs labels")]
        rows.append((str(sc["tp"] + sc["fp"]), str(sc["tp"]), str(sc["fp"]), str(sc["missed_labeled_tp"]),
                     pct(sc["precision"]), pct(sc["recall_vs_labels"])))
        lines += table(rows, md)
        if len(sc.get("by_split") or {}) > 1:
            lines.append(("\n" if md else "") + "By split: " + ", ".join(
                f"{k} {v['tp']}/{v['tp'] + v['fp']} real" for k, v in sorted(sc["by_split"].items())))
        fps = {k: v for k, v in sc["by_kind"].items() if v["fp"]}
        if fps:
            lines.append(("\n" if md else "") + "False positives by kind: "
                         + ", ".join(f"{k}={v['fp']}/{v['tp'] + v['fp']}" for k, v in sorted(fps.items())))
        for m in sc["missed"]:
            lines.append(f"{'- ' if md else ''}MISSED {m['server']} {m['old']} -> {m['new']}: {m['id']}")
        for u in sc["unlabeled"]:
            lines.append(f"{'- ' if md else ''}UNLABELED {u['server']} {u['old']} -> {u['new']}: [{u['severity']}] {u['id']}")
    return "\n".join(lines) + "\n"


def table(rows, md):
    if md:
        out = ["| " + " | ".join(rows[0]) + " |", "|" + "---|" * len(rows[0])]
        return out + ["| " + " | ".join(r) + " |" for r in rows[1:]]
    w = [max(len(r[i]) for r in rows) for i in range(len(rows[0]))]
    return ["  ".join(c.ljust(w[i]) if i == 0 else c.rjust(w[i]) for i, c in enumerate(r)) for r in rows]


# ---------------------------------------------------------------------------
# regression check

METRICS = [("cases_score", "ALL", "recall"), ("cases_score", "ALL", "precision"),
           ("cases_score", "split:heldout", "recall"), ("cases_score", "split:heldout", "precision"),
           ("cases_score", "split:published", "recall"), ("cases_score", "split:published", "precision")] + \
          [("cases_score", c, m) for c in CATEGORIES for m in ("recall", "precision")]


def summary(res):
    out = {f"cases.{cat}.{m}": res[part].get(cat, {}).get(m) for part, cat, m in METRICS}
    for key in REAL_SETS:
        out[f"{key}.precision"] = res[key]["precision"]
        out[f"{key}.recall_vs_labels"] = res[key]["recall_vs_labels"]
    out["outcomes"] = {c["id"]: c["outcome"] for c in res["cases"]}
    return out


def check(res, baseline_path, tolerance=1e-9) -> list[str]:
    base, cur, problems = json.loads(Path(baseline_path).read_text()), summary(res), []
    for k, v in base.items():
        if k == "outcomes":
            continue
        if v is not None and (cur.get(k) is None or cur[k] < v - tolerance):
            problems.append(f"{k}: {v:.3f} -> {cur.get(k) if cur.get(k) is None else round(cur[k], 3)}")
    for cid, was in base["outcomes"].items():
        now = cur["outcomes"].get(cid)
        if was in ("tp", "tn") and now in ("fn", "fp"):
            problems.append(f"case {cid}: {was} -> {now}")
    for c in res["cases"]:
        if c["secret_leaked_into_output"]:
            problems.append(f"case {c['id']}: a credential value appears in capdiff's output")
    for key, folder in REAL_SETS.items():
        if res[key]["unlabeled"]:
            problems.append(f"{len(res[key]['unlabeled'])} unlabeled high+ finding(s) on real releases; "
                            f"label them in bench/{folder}/labels.json")
    return problems


def _commit() -> str | None:
    try:
        out = subprocess.run(["git", "-C", str(HERE), "rev-parse", "HEAD"], capture_output=True, text=True)
        dirty = subprocess.run(["git", "-C", str(HERE.parent), "status", "--porcelain", "--", "src"],
                               capture_output=True, text=True).stdout.strip()
        return out.stdout.strip() + ("+dirty" if dirty else "") if out.returncode == 0 else None
    except OSError:
        return None


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("-f", "--format", choices=["text", "md", "json"], default="text")
    ap.add_argument("-o", "--output")
    ap.add_argument("--fail-on", default="high", choices=LEVELS[1:])
    ap.add_argument("--category", help="only run cases of this category")
    ap.add_argument("--only", metavar="ID_PREFIX", action="append",
                    help="only run cases whose id starts with this prefix (repeatable)")
    ap.add_argument("--check", metavar="BASELINE", help="exit 1 if a metric or a case got worse than the baseline")
    ap.add_argument("--write-baseline", metavar="PATH")
    ap.add_argument("--cases", metavar="FILE", action="append",
                    help="run only the cases in FILE (repeatable) as the 'external' split, e.g. a blind "
                         "batch from an outside contributor; prints each file's SHA-256 and the capdiff commit")
    ap.add_argument("--full-scan", metavar="DIR", help="snapshots of every release (unpacked scan archive) "
                    "instead of the labeled pairs; also reports high+ findings on releases without labels")
    a = ap.parse_args(argv)

    if a.cases and (a.check or a.write_baseline):
        ap.error("--cases cannot be combined with --check or --write-baseline")
    cases, external = [], []
    sources = [("external", Path(f)) for f in a.cases] if a.cases else \
        [(split, p) for split, folder in (("tuning", "cases"), ("heldout", "heldout"), ("published", "published"))
         for p in sorted((HERE / folder).glob("*.json"))]
    for split, p in sources:
        raw = p.read_bytes()
        file_cases = json.loads(raw.decode("utf-8"))["cases"]
        if split == "external":
            external.append({"file": p.name, "sha256": hashlib.sha256(raw).hexdigest(), "cases": len(file_cases)})
        for c in file_cases:
            c["split"] = split
            c.setdefault("difficulty", "basic")
            assert c["category"] in CATEGORIES, (p, c["id"])
            assert c["label"] in ("threat", "benign"), (p, c["id"])
            assert c["label"] == "benign" or c.get("expect", {}).get("kinds"), (p, c["id"])
            cases.append(c)
    ids = [c["id"] for c in cases]
    assert len(ids) == len(set(ids)), "duplicate case ids"
    if a.category:
        cases = [c for c in cases if c["category"] == a.category]
    if a.only:
        cases = [c for c in cases if any(c["id"].startswith(p) for p in a.only)]
    with tempfile.TemporaryDirectory() as tmp:
        results = [run_case(c, Path(tmp), a.fail_on) for c in cases]
    res = {"capdiff_version": __version__, "fail_on": a.fail_on, "cases_score": score(results),
           "external": external, "commit": _commit(),
           "cases": results, "mcp_scan": run_scan(a.fail_on, a.full_scan),
           "mcp_scan_heldout": run_scan(a.fail_on, folder="mcp-scan-heldout"),
           "mcp_scan_fresh": run_scan(a.fail_on, folder="mcp-scan-fresh"),
           "mcp_scan_fresh3": run_scan(a.fail_on, folder="mcp-scan-fresh3")}
    text = render(res, a.format)
    if a.output:
        Path(a.output).write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)
    if a.write_baseline:
        Path(a.write_baseline).write_text(json.dumps(summary(res), indent=1, sort_keys=True) + "\n")
    if a.check:
        problems = check(res, a.check)
        for pr in problems:
            print("REGRESSION:", pr, file=sys.stderr)
        return 1 if problems else 0
    return 0


if __name__ == "__main__":
    sys.exit(main())
