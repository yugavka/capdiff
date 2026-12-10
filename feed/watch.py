"""Release feed: watch public MCP servers and record releases that widen what an agent can do.

    python feed/watch.py seed     # one-off: start from research/2026-12-mcp-scan
    python feed/watch.py scan     # check registries, harvest new versions, diff, record
    python feed/watch.py build    # render _site/index.html, feed.xml, releases.json

`scan` installs and starts third-party packages. Run it in a throwaway machine
(a CI runner or container), never on a workstation with real credentials.
"""
from __future__ import annotations

import argparse
import datetime as dt
import html
import json
import os
import re
import shutil
import subprocess
import sys
import tomllib
import urllib.request
from email.utils import format_datetime
from pathlib import Path
from xml.sax.saxutils import escape as xml_escape

from packaging.version import InvalidVersion, Version

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(HERE))

from capdiff import __version__ as CAPDIFF_VERSION  # noqa: E402
from capdiff.diff import diff_inventories  # noqa: E402
from capdiff.live import list_tools_stdio  # noqa: E402
from capdiff.loader import load  # noqa: E402
from capdiff.severity import rank  # noqa: E402
from servers import SERVERS  # noqa: E402

SNAP = HERE / "snapshots"
DATA = HERE / "data" / "releases.json"
STATE = HERE / "data" / "state.json"
REVIEWS = HERE / "reviews.toml"
RESEARCH = ROOT / "research" / "2026-12-mcp-scan" / "snapshots"
SITE = ROOT / "_site"
REPO_URL = "https://github.com/yugavka/capdiff"
PAGE_URL = "https://yugavka.github.io/capdiff/"
MIN_LEVEL = "medium"
HOLD_LEVELS = ("high", "critical")
HELD = ROOT / "_held.json"  # not published
MAX_NEW_PER_SERVER = int(os.environ.get("FEED_MAX_NEW", "3"))


# ---------------------------------------------------------------- registries

def package_of(name: str) -> tuple[str, str, str]:
    runner, pkg, _args, _env = SERVERS[name]
    pkg, _, entry = pkg.partition(":")
    return runner, pkg, entry or pkg


def _stable(v: str) -> bool:
    try:
        pv = Version(v)
    except InvalidVersion:
        return False
    return not (pv.is_prerelease or pv.is_devrelease)


def registry_versions(name: str) -> dict[str, str]:
    """Stable versions -> publish time (ISO 8601, UTC)."""
    runner, pkg, _ = package_of(name)
    if runner == "npx":
        out = subprocess.run(["npm", "view", pkg, "time", "--json"], capture_output=True,
                             text=True, timeout=90).stdout
        times = json.loads(out) if out.strip() else {}
        times = {v: t for v, t in times.items()
                 if v not in ("created", "modified") and re.fullmatch(r"\d+(\.\d+)*", v)}
    else:
        with urllib.request.urlopen(f"https://pypi.org/pypi/{pkg}/json", timeout=90) as r:
            data = json.load(r)
        times = {v: files[0]["upload_time_iso_8601"] for v, files in data["releases"].items() if files}
    return {v: t for v, t in times.items() if _stable(v)}


# ---------------------------------------------------------------- harvesting

def child_env(extra: dict) -> dict:
    env = {k: v for k, v in os.environ.items()
           if not re.search(r"TOKEN|SECRET|KEY|PASSWORD|AWS_|CLOUDSDK|GH_|GITHUB|ACTIONS_", k)}
    env["HOME"] = os.environ.get("SCAN_HOME", "/tmp/scanhome")
    env["npm_config_ignore_scripts"] = "true"
    env["npm_config_update_notifier"] = "false"
    env.update(extra)
    return env


def harvest(name: str, ver: str) -> Path | None:
    runner, pkg, args, env = SERVERS[name]
    pkg, _, entry = pkg.partition(":")
    entry = entry or pkg
    dest = SNAP / name / f"{ver}.json"
    if dest.exists():
        return dest
    dest.parent.mkdir(parents=True, exist_ok=True)
    Path(child_env({})["HOME"]).mkdir(parents=True, exist_ok=True)
    Path("/tmp/scan-fs").mkdir(parents=True, exist_ok=True)
    if runner == "npx":
        cmd, argv = "npx", ["-y", f"{pkg}@{ver}", *args]
    else:
        cmd, argv = "uvx", ["--from", f"{pkg}=={ver}", entry, *args]
    try:
        tools = list_tools_stdio(cmd, argv, {}, timeout=180, base_env=child_env(env))
    except Exception as e:  # noqa: BLE001 - any failure means "could not start"
        print(f"  {name}@{ver}: failed to start: {str(e)[:200]}")
        return None
    dest.write_text(json.dumps({"server": name, "package": f"{pkg}@{ver}", "tools": tools}, indent=1))
    print(f"  {name}@{ver}: {len(tools)} tools")
    return dest


# ---------------------------------------------------------------- diffing

def bump(a: str, b: str) -> str:
    va, vb = Version(a), Version(b)
    if vb.major >= 1000:  # date-based versions (2025.4.7)
        return "date" if va.major >= 1000 else "major"  # 0.6.2 -> 2025.1.17 = scheme change
    if vb.major != va.major:
        return "major"
    if vb.minor != va.minor:
        return "minor"
    return "patch"


def make_entry(name: str, old: str, new: str, published: str | None, source: str) -> dict:
    old_p, new_p = SNAP_OR_RESEARCH(name, old), SNAP_OR_RESEARCH(name, new)
    findings = diff_inventories(load([str(old_p)]), load([str(new_p)]))
    wide = [f for f in findings if f.widening and rank(f.severity) >= rank(MIN_LEVEL)]
    wide.sort(key=lambda f: -rank(f.severity))
    _, pkg, _ = package_of(name)
    return {
        "id": f"{name}@{new}",
        "server": name,
        "package": pkg,
        "from": old,
        "to": new,
        "bump": bump(old, new),
        "published": published,
        "detected": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "source": source,
        "capdiff": CAPDIFF_VERSION,
        "widening": bool(wide),
        "max_severity": wide[0].severity if wide else None,
        "findings": [{"severity": f.severity, "kind": f.kind, "tool": f.tool,
                      "message": f.message, "id": f.id} for f in wide],
        "changes": len(findings),
    }


def SNAP_OR_RESEARCH(name: str, ver: str) -> Path:  # noqa: N802
    p = SNAP / name / f"{ver}.json"
    return p if p.exists() else RESEARCH / name / f"{ver}.json"


# ---------------------------------------------------------------- state

def read_json(p: Path, default):
    return json.loads(p.read_text()) if p.exists() else default


def write_json(p: Path, data) -> None:
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(data, indent=1, ensure_ascii=False) + "\n")


def save_entries(entries: list[dict]) -> None:
    entries.sort(key=lambda e: (e.get("published") or e["detected"]), reverse=True)
    write_json(DATA, entries)


# ---------------------------------------------------------------- commands

def cmd_seed(args) -> None:
    """Baseline = latest research snapshot per server; history = widening research pairs."""
    state, entries = {}, []
    for d in sorted(p for p in RESEARCH.iterdir() if p.is_dir()):
        if d.name not in SERVERS:
            continue
        sampled = read_json(d / "_versions.json", [])
        ok = sorted((p.stem for p in d.glob("*.json") if not p.name.startswith("_")), key=Version)
        if not ok:
            continue
        latest = ok[-1]
        (SNAP / d.name).mkdir(parents=True, exist_ok=True)
        shutil.copy(d / f"{latest}.json", SNAP / d.name / f"{latest}.json")
        state[d.name] = {"latest": latest}
        times = {}
        if not args.no_dates:
            try:
                times = registry_versions(d.name)
            except Exception as e:  # noqa: BLE001
                print(f"  {d.name}: no publish dates ({e})")
        recent = [v for v in sampled[-7:] if v in ok]
        for a, b in zip(recent, recent[1:]):
            if sampled.index(b) - sampled.index(a) != 1:
                continue
            e = make_entry(d.name, a, b, times.get(b), "research/2026-12-mcp-scan")
            if e["widening"]:
                entries.append(e)
    write_json(STATE, state)
    save_entries(entries)
    print(f"seeded {len(state)} servers, {len(entries)} widening releases")


def cmd_scan(args) -> None:
    state = read_json(STATE, {})
    entries = read_json(DATA, [])
    known = {e["id"] for e in entries}
    unknown = [n for n in args.servers if n not in SERVERS]
    if unknown:
        sys.exit(f"unknown servers: {' '.join(unknown)} (see feed/servers.py)")
    names = args.servers or list(SERVERS)
    new_total = 0
    for name in names:
        try:
            times = registry_versions(name)
        except Exception as e:  # noqa: BLE001
            print(f"{name}: registry error: {e}")
            continue
        if not times:
            continue
        ordered = sorted(times, key=Version)
        st = state.get(name)
        if not st:  # new server: record a baseline, report nothing
            if harvest(name, ordered[-1]):
                state[name] = {"latest": ordered[-1]}
                print(f"{name}: baseline {ordered[-1]}")
            continue
        prev = st["latest"]
        newer = [v for v in ordered if Version(v) > Version(prev)][-MAX_NEW_PER_SERVER:]
        for v in newer:
            if not harvest(name, v):
                st.setdefault("failed", []).append(v)
                continue
            e = make_entry(name, prev, v, times.get(v), "scan")
            print(f"{name}: {prev} -> {v}: {e['max_severity'] or 'no widening'}")
            if e["widening"] and e["id"] not in known:
                entries.append(e)
                new_total += 1
            st["latest"] = prev = v
        st["checked"] = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    write_json(STATE, state)
    save_entries(entries)
    print(f"{new_total} new widening releases")
    out = os.environ.get("GITHUB_OUTPUT")
    if out:
        with open(out, "a") as f:
            f.write(f"new_widening={new_total}\n")


# ---------------------------------------------------------------- site

def load_reviews() -> dict[str, dict]:
    if not REVIEWS.exists():
        return {}
    data = tomllib.loads(REVIEWS.read_text())
    return {r["id"]: r for r in data.get("review", [])}


SEV_ORDER = {"critical": 0, "high": 1, "medium": 2}


def _date(e: dict) -> str:
    return (e.get("published") or e["detected"])[:10]


def _summary(e: dict, n: int = 4) -> list[str]:
    seen, out = set(), []
    for f in e["findings"]:
        key = (f["kind"], f["tool"])
        if key in seen:
            continue
        seen.add(key)
        msg = f["message"] if len(f["message"]) <= 180 else f["message"][:177] + "..."
        out.append(f"[{f['severity']}] {msg}")
    more = len(e["findings"]) - n
    return out[:n] + ([f"... and {more} more findings"] if more > 0 and len(out) > n else [])


def cmd_build(args) -> None:
    entries = read_json(DATA, [])
    reviews = load_reviews()
    state = read_json(STATE, {})
    base = args.base_url.rstrip("/") + "/"
    for e in entries:
        r = reviews.get(e["id"], {})
        e["review"] = {"verdict": r.get("verdict", "unreviewed"), "note": r.get("note", "")}
    # High and critical entries stay off the public page until a person reviews them.
    held = [e for e in entries
            if e["review"]["verdict"] == "unreviewed" and e["max_severity"] in HOLD_LEVELS]
    public = [e for e in entries if e not in held]
    shown = [e for e in public if e["review"]["verdict"] != "cleared"]
    cleared = [e for e in public if e["review"]["verdict"] == "cleared"]
    SITE.mkdir(parents=True, exist_ok=True)
    write_json(SITE / "releases.json", {
        "generated": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "servers_watched": len(state), "min_severity": MIN_LEVEL, "releases": public})
    (SITE / "feed.xml").write_text(render_rss(shown, base))
    (SITE / "index.html").write_text(render_html(shown, cleared, len(state), base, len(held)))
    write_json(HELD, [{k: e[k] for k in ("id", "package", "from", "to", "bump", "published",
                                         "max_severity", "findings")} for e in held])
    print(f"built {SITE}: {len(shown)} releases in feed, {len(cleared)} cleared on review, "
          f"{len(held)} held for review")
    out = os.environ.get("GITHUB_OUTPUT")
    if out:
        with open(out, "a") as f:
            f.write(f"held={len(held)}\n")


def render_rss(entries: list[dict], base: str) -> str:
    items = []
    for e in entries[:100]:
        pub = dt.datetime.fromisoformat((e.get("published") or e["detected"]).replace("Z", "+00:00"))
        title = f"{e['package']} {e['to']}: {e['max_severity']} capability widening ({e['bump']} release)"
        body = "\n".join(_summary(e, 8))
        if e["review"]["note"]:
            body += f"\nReview: {e['review']['note']}"
        items.append(f"""  <item>
   <title>{xml_escape(title)}</title>
   <link>{xml_escape(base)}#{xml_escape(e['id'])}</link>
   <guid isPermaLink="false">capdiff-feed:{xml_escape(e['id'])}</guid>
   <pubDate>{format_datetime(pub)}</pubDate>
   <category>{e['max_severity']}</category>
   <description>{xml_escape(body)}</description>
  </item>""")
    now = format_datetime(dt.datetime.now(dt.timezone.utc))
    return f"""<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0" xmlns:atom="http://www.w3.org/2005/Atom">
 <channel>
  <title>MCP server releases that widen agent capabilities</title>
  <link>{xml_escape(base)}</link>
  <atom:link href="{xml_escape(base)}feed.xml" rel="self" type="application/rss+xml"/>
  <description>Releases of popular public MCP servers where capdiff found new or wider capabilities (medium severity or higher). Automated; see the page for caveats.</description>
  <language>en</language>
  <lastBuildDate>{now}</lastBuildDate>
{chr(10).join(items)}
 </channel>
</rss>
"""


def render_html(entries: list[dict], cleared: list[dict], watched: int, base: str,
                held: int = 0) -> str:
    esc = html.escape

    def row(e: dict, muted: bool = False) -> str:
        lis = "".join(f"<li>{esc(s)}</li>" for s in _summary(e))
        verdict = e["review"]["verdict"]
        note = f'<p class="note"><b>{esc(verdict.capitalize())}.</b> {esc(e["review"]["note"])}</p>' \
            if e["review"]["note"] else ""
        sev = e["max_severity"]
        return f"""<article id="{esc(e['id'])}" class="rel{' muted' if muted else ''}" data-sev="{sev}">
<div class="meta"><time>{_date(e)}</time><span class="sev {sev}">{sev}</span><span class="bump">{esc(e['bump'])}</span>{'' if verdict == 'unreviewed' else f'<span class="rv">{esc(verdict)}</span>'}</div>
<h3><code>{esc(e['package'])}</code> {esc(e['from'])} &rarr; <b>{esc(e['to'])}</b></h3>
<ul>{lis}</ul>{note}
</article>"""

    counts = {s: sum(1 for e in entries if e["max_severity"] == s) for s in SEV_ORDER}
    nonmajor = sum(1 for e in entries if e["bump"] != "major")
    gen = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    body = "\n".join(row(e) for e in entries)
    cl = "\n".join(row(e, True) for e in cleared)
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>MCP release feed: capability-widening releases</title>
<link rel="alternate" type="application/rss+xml" title="MCP release feed" href="feed.xml">
<style>
:root{{color-scheme:light dark;--bg:light-dark(#fff,#0d1110);--ink:light-dark(#111,#e9efec);--mut:light-dark(#5a625e,#9fb0a8);--rule:light-dark(#dfe3e1,#25302c);--cr:#b4232c;--hi:#d9661f;--me:#1f8a5b}}
body{{margin:0;background:var(--bg);color:var(--ink);font:16px/1.5 system-ui,-apple-system,Segoe UI,sans-serif}}
.wrap{{max-width:860px;margin:0 auto;padding:32px 20px 64px}}
h1{{font-size:1.9rem;line-height:1.2;margin:0 0 8px}} h2{{margin-top:40px;font-size:1.2rem}}
.lede{{color:var(--mut);margin:0 0 20px}}
.stats{{display:flex;gap:24px;flex-wrap:wrap;margin:16px 0 8px}} .stats b{{display:block;font-size:1.6rem}}
.stats span{{color:var(--mut);font-size:.85rem}}
.filters button{{font:inherit;border:1px solid var(--rule);background:none;color:inherit;padding:4px 12px;border-radius:999px;cursor:pointer}}
.filters button[aria-pressed=true]{{background:var(--ink);color:var(--bg)}}
.rel{{border-top:1px solid var(--rule);padding:16px 0}} .rel.muted{{opacity:.65}}
.rel h3{{margin:4px 0;font-size:1.05rem;font-weight:500}} .rel ul{{margin:6px 0 0;padding-left:20px;color:var(--mut);font-size:.92rem}}
.meta{{display:flex;gap:8px;align-items:center;font-size:.85rem;color:var(--mut)}}
.sev{{color:#fff;border-radius:4px;padding:0 6px;font-weight:600}} .sev.critical{{background:var(--cr)}} .sev.high{{background:var(--hi)}} .sev.medium{{background:var(--me)}}
.bump,.rv{{border:1px solid var(--rule);border-radius:4px;padding:0 6px}}
.note{{font-size:.9rem;margin:6px 0 0}} a{{color:inherit}}
details{{margin-top:12px}} summary{{cursor:pointer}}
</style></head>
<body><div class="wrap">
<h1>MCP server releases that widen what agents can do</h1>
<p class="lede">An automated feed. We watch {watched} popular public MCP servers on npm and PyPI. When a new version is published we start it with placeholder credentials, record its <code>tools/list</code>, and diff it against the previous version with <a href="{REPO_URL}">capdiff</a>. Releases with a widening change rated medium or higher are listed here, newest first. <a href="feed.xml">RSS</a> · <a href="releases.json">JSON</a></p>
<div class="stats"><div><b>{len(entries)}</b><span>widening releases listed</span></div><div><b>{nonmajor}</b><span>shipped without a major bump</span></div><div><b>{counts['critical'] + counts['high']}</b><span>high or critical</span></div></div>
<div class="filters" role="group" aria-label="Filter by severity"><button data-f="all" aria-pressed="true">All</button> <button data-f="critical" aria-pressed="false">Critical</button> <button data-f="high" aria-pressed="false">High</button> <button data-f="medium" aria-pressed="false">Medium</button></div>
<section id="list">
{body}
</section>
<details><summary>Flagged by capdiff, cleared on review ({len(cleared)})</summary>
{cl or '<p>None.</p>'}
</details>
<h2>How to read this</h2>
<ul>
<li>Widening means the agent gains ability: a new tool that writes, deletes, reaches the network or runs code; a new capability or parameter; a dropped schema constraint or read-only hint; tool text that starts steering the model. Removals are not listed.</li>
<li>Classification is heuristic and automated, from names, schemas, annotations and descriptions, not source code. Medium entries appear as soon as they are found and are marked <i>unreviewed</i> until a person checks them. High and critical entries appear only after a person has reviewed them{f" ({held} waiting now)" if held else ""}.</li>
<li>Nothing here is a vulnerability report. Most entries are ordinary features. The point is that an agent's permissions change when a dependency updates.</li>
<li>Servers that load their tools from a cloud backend, need real credentials to start, or are remote-only are not covered. Default flags only.</li>
<li>Corrections from maintainers are welcome: <a href="{REPO_URL}/issues">open an issue</a>.</li>
</ul>
<p class="lede">Generated {gen} with capdiff {CAPDIFF_VERSION}.</p>
</div>
<script>
document.querySelectorAll('.filters button').forEach(b=>b.addEventListener('click',()=>{{
 document.querySelectorAll('.filters button').forEach(x=>x.setAttribute('aria-pressed',x===b));
 const f=b.dataset.f;document.querySelectorAll('#list .rel').forEach(r=>r.hidden=f!=='all'&&r.dataset.sev!==f);
}}));
</script>
</body></html>
"""


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("seed")
    s.add_argument("--no-dates", action="store_true", help="skip registry lookups for publish dates")
    s = sub.add_parser("scan")
    s.add_argument("servers", nargs="*", help="only these servers (names from feed/servers.py)")
    s = sub.add_parser("build")
    s.add_argument("--base-url", default=os.environ.get("FEED_BASE_URL") or PAGE_URL,
                   help="public URL of the page, used for RSS links")
    a = ap.parse_args()
    {"seed": cmd_seed, "scan": cmd_scan, "build": cmd_build}[a.cmd](a)


if __name__ == "__main__":
    main()
