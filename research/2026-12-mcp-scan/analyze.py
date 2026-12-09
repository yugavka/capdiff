import json, sys
from collections import Counter, defaultdict
from pathlib import Path
from packaging.version import Version
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1] / "src"))
from capdiff.loader import load
from capdiff.diff import diff_inventories
from capdiff.severity import rank

SNAP = HERE / "snapshots"

def snaps(server_dir):
    vs = sorted((p.stem for p in server_dir.glob("*.json") if not p.name.startswith("_")), key=Version)
    return vs

def run():
    rows, pairs = [], []
    for d in sorted(p for p in SNAP.iterdir() if p.is_dir()):
        vs = snaps(d)
        if not vs:
            continue
        invs = {v: load([str(d / f"{v}.json")]) for v in vs}
        latest = invs[vs[-1]]["servers"][d.name]["tools"]
        rows.append((d.name, vs, latest))
        for a, b in zip(vs, vs[1:]):
            f = diff_inventories(invs[a], invs[b])
            pairs.append((d.name, a, b, f))
    return rows, pairs

if __name__ == "__main__":
    rows, pairs = run()
    mode = sys.argv[1] if len(sys.argv) > 1 else "summary"
    if mode == "findings":
        for s, a, b, f in pairs:
            if f:
                print(f"== {s} {a} -> {b}")
                for x in f:
                    print(f"  [{x.severity}] {x.message}"[:220])
    elif mode == "inventory":
        for s, vs, tools in rows:
            print(f"== {s} ({vs[-1]}, {len(tools)} tools)")
            for t, d in tools.items():
                r = d["risk"]
                print(f"  {r['level']:8} {t:40} {','.join(r['categories'])}  {'; '.join(r['warnings'])[:100]}")
