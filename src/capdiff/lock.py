"""Lockfile for an agent's tools: pin what each tool says and accepts, alarm when it changes.

A tool definition is what the model reads: its description, title, input and output
schema and annotations. A server can change them between two runs without a new
package version (a "rug pull": the tool you reviewed is not the tool the agent now
calls). ``capdiff lock`` records a SHA-256 of every part of every tool, plus a hash of
how each server is launched; ``capdiff lock --verify`` compares the current
definitions (from files, or fetched with ``--live``) with the lockfile.

The lockfile holds hashes only, no descriptions or credentials, and no timestamp, so
it is stable in git: it changes only when a definition changes. Commit it next to the
agent config and re-run ``capdiff lock`` after reviewing a change.

Severity of a mismatch:

* description or title changed, launch config unchanged and pinned: **critical**
  (the server changed what it tells the model without a new version)
* schema / annotations changed the same way: **high**
* any definition change on an unpinned package (``@latest``): **high**
* definition changed together with a new package version or URL: **high** for
  descriptions, **medium** otherwise (an update: review with ``capdiff diff``, re-lock)
* tool or server added: the tool's own risk level, at least **medium**
* launch config changed: **medium**; tool or server removed: **info**
"""

from __future__ import annotations

import hashlib
import json

from . import __version__
from .diff import Finding
from .severity import rank

LOCK_VERSION = 1
# fields of a normalized server that are derived from tools or fetched at runtime
_NOT_CONFIG = {"tools", "filtered_tools", "tools_known", "oauth_metadata"}


class LockError(Exception):
    pass


def _h(obj) -> str:
    canon = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)
    return hashlib.sha256(canon.encode("utf-8")).hexdigest()


def tool_hashes(name: str, tool: dict) -> dict:
    parts = {
        "description": _h({"description": tool.get("description") or "", "title": tool.get("title")}),
        "input_schema": _h(tool.get("input_schema") or {}),
        "output_schema": _h(tool.get("output_schema")),
        "annotations": _h(tool.get("annotations") or {}),
    }
    parts["sha256"] = _h({"name": name, **parts})
    return parts


def _source(srv: dict) -> str:
    if srv.get("package"):
        return srv["package"]
    if srv.get("url"):
        return srv["url"]
    return " ".join([srv.get("command") or ""] + [str(a) for a in srv.get("args") or []]).strip()


def build_lock(inv: dict) -> dict:
    servers = {}
    for name, srv in sorted((inv.get("servers") or {}).items()):
        entry = {
            "source": _source(srv),
            "pinned": bool(srv.get("package_pinned", True)),
            "config_sha256": _h({k: v for k, v in srv.items() if k not in _NOT_CONFIG}),
            "tools_known": bool(srv.get("tools_known")),
            "tools": {t: tool_hashes(t, tool) for t, tool in sorted((srv.get("tools") or {}).items())},
        }
        if srv.get("disabled"):
            entry["disabled"] = True
        servers[name] = entry
    lock = {"schema": "capdiff/lock@1", "lockfile_version": LOCK_VERSION, "generator": f"capdiff {__version__}", "servers": servers}
    lock["lock_sha256"] = _h(servers)
    return lock


def dump(lock: dict) -> str:
    return json.dumps(lock, indent=2, ensure_ascii=False, sort_keys=False) + "\n"


def load_lock(path: str) -> dict:
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError) as exc:
        raise LockError(f"{path}: {exc}") from exc
    if not isinstance(data, dict) or not isinstance(data.get("servers"), dict):
        raise LockError(f"{path}: not a capdiff lockfile")
    if data.get("lockfile_version") != LOCK_VERSION:
        raise LockError(f"{path}: unsupported lockfile_version {data.get('lockfile_version')!r}")
    if data.get("lock_sha256") and data["lock_sha256"] != _h(data["servers"]):
        raise LockError(f"{path}: lock_sha256 does not match its contents (edited by hand or corrupted)")
    return data


def _max(*levels: str) -> str:
    return max(levels, key=rank)


def verify(lock: dict, inv: dict) -> list[Finding]:
    """Findings for every difference between the lockfile and the current inventory."""
    out: list[Finding] = []
    cur = inv.get("servers") or {}
    old = lock["servers"]
    for name in sorted(set(old) - set(cur)):
        out.append(Finding("info", "lock_server_removed", name,
                           f"server '{name}' is in the lockfile but no longer configured", widening=False))
    for name in sorted(cur):
        srv, now = cur[name], build_lock({"servers": {name: cur[name]}})["servers"][name]
        tools = srv.get("tools") or {}
        if name not in old:
            levels = [(t.get("risk") or {}).get("level") or "low" for t in tools.values()]
            sev = _max("medium", *levels)
            out.append(Finding(sev, "lock_server_added", name,
                               f"server '{name}' ({now['source']}) is not in the lockfile "
                               f"({len(tools)} tool(s)); review it and re-run capdiff lock"))
            continue
        was = old[name]
        updated = was.get("source") != now["source"]
        config_changed = was.get("config_sha256") != now["config_sha256"]
        if updated:
            out.append(Finding("medium", "lock_source_changed", name,
                               f"launch source changed: {was.get('source')} -> {now['source']}",
                               old=was.get("source"), new=now["source"]))
        elif config_changed:
            out.append(Finding("medium", "lock_config_changed", name,
                               "launch config changed since the lockfile (args, env, headers, scopes or "
                               "host settings); compare with capdiff diff"))
        if not now["tools_known"]:
            if was.get("tools"):
                out.append(Finding("medium", "lock_tools_unverified", name,
                                   f"{len(was['tools'])} locked tool(s) could not be checked: the tool list "
                                   "is not available (fetch it with --live or a tools/list file)",
                                   widening=False))
            continue
        pinned = now["pinned"] and was.get("pinned", True)
        for t in sorted(set(was.get("tools") or {}) - set(now["tools"])):
            out.append(Finding("info", "lock_tool_removed", name, f"tool '{t}' was removed",
                               tool=t, widening=False))
        for t in sorted(now["tools"]):
            h = now["tools"][t]
            level = ((tools[t].get("risk") or {}).get("level")) or "low"
            if t not in (was.get("tools") or {}):
                out.append(Finding(_max("medium", level), "lock_tool_added", name,
                                   f"new tool '{t}' (risk {level}) is not in the lockfile", tool=t))
                continue
            w = was["tools"][t]
            if w.get("sha256") == h["sha256"]:
                continue
            parts = [p for p in ("description", "input_schema", "output_schema", "annotations")
                     if w.get(p) != h[p]]
            desc = "description" in parts
            if updated:
                sev, why = ("high" if desc else "medium"), \
                    f"with the update to {now['source']}: review with capdiff diff, then re-lock"
            elif not pinned:
                sev, why = "high", f"package is not pinned ({now['source']}): any run may fetch new code"
            elif desc:
                sev, why = "critical", "without a version change: possible rug pull"
            else:
                sev, why = "high", "without a version change"
            out.append(Finding(sev, "lock_tool_changed", name,
                               f"tool '{t}' changed ({', '.join(p.replace('_', ' ') for p in parts)}) {why}",
                               tool=t, path="#" + "+".join(parts)))
    return out
