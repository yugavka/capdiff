import json, sys
from collections import Counter
from packaging.version import Version
import analyze
from capdiff.severity import rank

rows, pairs = analyze.run()
servers = [r for r in rows if len(r[1]) >= 2]
consec = []
for s, a, b, f in pairs:
    sampled = json.load(open(analyze.SNAP / s / "_versions.json"))
    last = sampled[-7:]
    consec.append(a in last and b in last and sampled.index(b) - sampled.index(a) == 1)

def widen(f, lvl="medium"):
    return [x for x in f if x.widening and rank(x.severity) >= rank(lvl)]

def major(a, b):
    va, vb = Version(a), Version(b)
    return va.major < 1000 and vb.major != va.major

res = {"servers_with_history": len(servers), "snapshots": sum(len(r[1]) for r in rows),
       "tools_latest": sum(len(r[2]) for r in servers)}
cp = [(p, c) for p, c in zip(pairs, consec) if c]
res["consecutive_pairs"] = len(cp)
res["consecutive_changed"] = sum(1 for (p, _) in cp if p[3])
res["consecutive_widening_medium"] = sum(1 for (p, _) in cp if widen(p[3]))
res["consecutive_widening_high"] = sum(1 for (p, _) in cp if widen(p[3], "high"))
res["consecutive_widening_nonmajor"] = sum(1 for (p, _) in cp if widen(p[3]) and not major(p[1], p[2]))
res["consecutive_widening_high_nonmajor"] = sum(1 for (p, _) in cp if widen(p[3], "high") and not major(p[1], p[2]))
res["servers_any_widening_in_recent"] = len({p[0] for (p, _) in cp if widen(p[3])})
res["servers_high_widening_in_recent"] = len({p[0] for (p, _) in cp if widen(p[3], "high")})
res["description_changes_recent"] = sum(1 for (p, _) in cp for x in p[3] if x.kind == "description_changed")
kinds = Counter(x.kind for (p, _) in cp for x in widen(p[3]))
res["top_kinds_recent"] = kinds.most_common(12)
# latest inventory risk
lv = Counter(t["risk"]["level"] for r in servers for t in r[2].values())
res["latest_tool_levels"] = dict(lv)
cats = Counter(c for r in servers for t in r[2].values() for c in t["risk"]["categories"])
res["latest_categories"] = cats.most_common()
res["servers_with_exec_tool"] = sorted({r[0] for r in servers for t in r[2].values() if "exec" in t["risk"]["categories"]})
res["unannotated_tools"] = sum(1 for r in servers for t in r[2].values() if not t.get("annotations"))
res["first_to_latest_widening_high"] = sorted({p[0] for (p, c) in zip(pairs, consec) if not c and widen(p[3], "high")})
from capdiff import flows
from capdiff.loader import load
res["servers_with_toxic_flow_alone"] = sorted(
    r[0] for r in servers
    if flows.analyze(load([str(analyze.SNAP / r[0] / f"{r[1][-1]}.json")]))["toxic_flow"])
print(json.dumps(res, indent=1))
if "-v" in sys.argv:
    for (s, a, b, f), c in zip(pairs, consec):
        w = widen(f)
        if c and w:
            print(f"== {s} {a} -> {b} {'MAJOR' if major(a,b) else ''}")
            for x in w:
                print(f"   [{x.severity}] {x.kind}: {x.message[:150]}")
