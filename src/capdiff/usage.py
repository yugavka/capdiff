"""Compare what an agent was granted with what it actually used (OpenTelemetry traces).

Reads tool-call spans exported as OTLP JSON (a collector ``file`` exporter writes one
``{"resourceSpans": ...}`` object per line) or a plain list of spans with flat attributes.
A span is a tool call when it follows the OpenTelemetry GenAI / MCP conventions:

* ``mcp.method.name == "tools/call"`` or ``gen_ai.operation.name == "execute_tool"``
* the tool is in ``gen_ai.tool.name`` (else parsed from a ``tools/call <tool>`` span name)

Widely used instrumentations that predate those conventions are read too: OpenLLMetry
(``traceloop.span.kind = tool``, ``traceloop.entity.name``; this is what the PyPI package
``opentelemetry-instrumentation-mcp`` emits) and OpenInference (``openinference.span.kind = TOOL``,
``tool.name``).

Claude Code telemetry is read too: ``claude_code.tool`` spans and ``claude_code.tool_result``
log events (OTLP ``resourceLogs``), with ``tool_name`` and, when ``OTEL_LOG_TOOL_DETAILS=1``,
``tool_parameters.mcp_server_name`` / ``mcp_tool_name``. Built-in host tools (Bash, Read, ...)
are listed separately.

The MCP conventions do not name the server, so a call is matched to a server by, in order:
a ``mcp__<server>__<tool>`` tool name (Claude Code), a non-standard ``mcp.server.name``
attribute, ``server.address`` against server URLs, or the only server exposing that tool.

Unused tools are least-privilege candidates: the report suggests Codex ``enabled_tools``
and Claude Code ``permissions.deny`` entries that remove them.
"""

from __future__ import annotations

import json
from pathlib import Path
from urllib.parse import urlparse

from .severity import LEVELS, rank


class UsageError(Exception):
    pass


# ---------------------------------------------------------------------------
# reading spans


def _anyvalue(v):
    if not isinstance(v, dict):
        return v
    for key in ("stringValue", "intValue", "doubleValue", "boolValue"):
        if key in v:
            return v[key]
    if "arrayValue" in v:
        return [_anyvalue(x) for x in (v["arrayValue"].get("values") or [])]
    if "kvlistValue" in v:
        return {kv.get("key"): _anyvalue(kv.get("value")) for kv in (v["kvlistValue"].get("values") or [])}
    return None


def _attrs(raw) -> dict:
    if isinstance(raw, dict):
        return raw
    return {a.get("key"): _anyvalue(a.get("value")) for a in raw or [] if isinstance(a, dict)}


def _spans_from(obj, out: list):
    if isinstance(obj, list):
        for x in obj:
            _spans_from(x, out)
        return
    if not isinstance(obj, dict):
        return
    if "resourceSpans" in obj:
        for rs in obj["resourceSpans"] or []:
            res = _attrs((rs.get("resource") or {}).get("attributes"))
            for ss in rs.get("scopeSpans") or rs.get("instrumentationLibrarySpans") or []:
                for sp in ss.get("spans") or []:
                    out.append({"name": sp.get("name", ""), "attributes": _attrs(sp.get("attributes")),
                                "resource": res, "error": (sp.get("status") or {}).get("code") in (2, "STATUS_CODE_ERROR"),
                                "start": sp.get("startTimeUnixNano")})
        return
    if "resourceLogs" in obj:
        for rl in obj["resourceLogs"] or []:
            res = _attrs((rl.get("resource") or {}).get("attributes"))
            for sl in rl.get("scopeLogs") or []:
                for rec in sl.get("logRecords") or []:
                    attrs = _attrs(rec.get("attributes"))
                    name = rec.get("eventName") or attrs.get("event.name") or ""
                    if name in ("tool_result", "claude_code.tool_result"):
                        out.append({"name": "claude_code.tool_result", "attributes": attrs, "resource": res,
                                    "error": str(attrs.get("success", "true")).lower() == "false",
                                    "start": rec.get("timeUnixNano")})
        return
    if "spans" in obj and isinstance(obj["spans"], list):
        _spans_from(obj["spans"], out)
        return
    if "name" in obj and ("attributes" in obj or "attribs" in obj):
        attrs = _attrs(obj.get("attributes") or obj.get("attribs"))
        out.append({"name": obj.get("name", ""), "attributes": attrs, "resource": _attrs(obj.get("resource")),
                    "error": bool(attrs.get("error.type")) or (obj.get("status") or {}).get("code") in (2, "ERROR"),
                    "start": obj.get("startTimeUnixNano") or obj.get("start_time")})


def read_spans(paths: list[str]) -> list[dict]:
    spans: list[dict] = []
    for spec in paths:
        p = Path(spec)
        files = sorted(f for f in p.rglob("*") if f.is_file() and f.suffix in (".json", ".jsonl", ".ndjson")) \
            if p.is_dir() else [p]
        for f in files:
            try:
                text = f.read_text(encoding="utf-8")
            except OSError as exc:
                raise UsageError(f"{f}: {exc}") from exc
            try:
                _spans_from(json.loads(text), spans)
            except ValueError:
                for n, line in enumerate(text.splitlines(), 1):
                    if line.strip():
                        try:
                            _spans_from(json.loads(line), spans)
                        except ValueError as exc:
                            raise UsageError(f"{f}:{n}: not JSON ({exc})") from exc
    return spans


def tool_calls(spans: list[dict]) -> list[dict]:
    calls = []
    for sp in spans:
        a = sp["attributes"]
        method, op = a.get("mcp.method.name"), a.get("gen_ai.operation.name")
        name = str(sp.get("name") or "")
        host = name in ("claude_code.tool", "claude_code.tool_result")
        traceloop = a.get("traceloop.span.kind") == "tool"          # OpenLLMetry (opentelemetry-instrumentation-mcp)
        openinf = str(a.get("openinference.span.kind", "")).upper() == "TOOL"  # OpenInference / Arize Phoenix
        if not (method == "tools/call" or op == "execute_tool" or name.startswith("tools/call ") or host
                or traceloop or openinf):
            continue
        tool = (a.get("gen_ai.tool.name") or (a.get("tool_name") if host else None)
                or (a.get("traceloop.entity.name") if traceloop else None)
                or (a.get("tool.name") if openinf else None))
        if not tool and traceloop and name.endswith(".tool"):
            tool = name[:-5]
        hint = a.get("mcp.server.name")
        params = a.get("tool_parameters")
        if isinstance(params, str):
            try:
                params = json.loads(params)
            except ValueError:
                params = None
        if isinstance(params, dict) and params.get("mcp_server_name") and params.get("mcp_tool_name"):
            tool, hint = f"mcp__{params['mcp_server_name']}__{params['mcp_tool_name']}", None
        if not tool and name.startswith("tools/call "):
            tool = name.split(" ", 1)[1].strip()
        if not tool:
            continue
        if host and not str(tool).startswith("mcp__") and tool != "mcp_other":
            calls.append({"tool": str(tool), "host_tool": True, "error": sp["error"]})
            continue
        if tool == "mcp_other":
            continue
        calls.append({"tool": str(tool), "server_hint": hint,
                      "address": a.get("server.address"), "error": sp["error"],
                      "service": (sp.get("resource") or {}).get("service.name")})
    return calls


# ---------------------------------------------------------------------------
# matching and analysis


def _resolve(call, servers: dict) -> tuple[str | None, str]:
    tool = call["tool"]
    if tool.startswith("mcp__") and tool.count("__") >= 2:
        _, srv, rest = tool.split("__", 2)
        return srv, rest
    if call["server_hint"] in servers:
        return call["server_hint"], tool
    if call["address"]:
        hits = [n for n, s in servers.items() if s.get("url") and urlparse(s["url"]).hostname == call["address"]]
        if len(hits) == 1:
            return hits[0], tool
    owners = [n for n, s in servers.items() if tool in (s.get("tools") or {})]
    if len(owners) == 1:
        return owners[0], tool
    return None, tool


def analyze(inv: dict, calls: list[dict]) -> dict:
    servers = {n: s for n, s in (inv.get("servers") or {}).items() if not s.get("disabled")}
    used: dict[tuple, dict] = {}
    unknown: dict[str, dict] = {}
    ambiguous: dict[str, int] = {}
    host_tools: dict[str, int] = {}
    for call in calls:
        if call.get("host_tool"):
            host_tools[call["tool"]] = host_tools.get(call["tool"], 0) + 1
            continue
        srv, tool = _resolve(call, servers)
        if srv is None:
            owners = [n for n, s in servers.items() if tool in (s.get("tools") or {})]
            if owners:
                ambiguous[tool] = ambiguous.get(tool, 0) + 1
            else:
                u = unknown.setdefault(tool, {"calls": 0, "server": None})
                u["calls"] += 1
            continue
        if srv not in servers or (servers[srv].get("tools_known") and tool not in (servers[srv].get("tools") or {})):
            u = unknown.setdefault(f"{srv}/{tool}", {"calls": 0, "server": srv})
            u["calls"] += 1
            continue
        rec = used.setdefault((srv, tool), {"calls": 0, "errors": 0})
        rec["calls"] += 1
        rec["errors"] += int(bool(call["error"]))

    ambiguous_tools = set(ambiguous)
    rows, unused_by_server = [], {}
    for sname, srv in sorted(servers.items()):
        for tname, t in sorted((srv.get("tools") or {}).items()):
            level = ((t.get("risk") or {}).get("level")) or "low"
            cats = sorted((t.get("risk") or {}).get("categories") or {})
            rec = used.get((sname, tname))
            status = "used" if rec else ("unknown" if tname in ambiguous_tools else "unused")
            rows.append({"server": sname, "tool": tname, "level": level, "categories": cats,
                         "status": status, "calls": rec["calls"] if rec else 0,
                         "errors": rec["errors"] if rec else 0})
            if status == "unused":
                unused_by_server.setdefault(sname, []).append(tname)

    granted = len(rows)
    n_used = sum(r["status"] == "used" for r in rows)
    recs = {}
    for sname, unused in unused_by_server.items():
        keep = sorted(t for t in (servers[sname].get("tools") or {}) if t not in unused)
        recs[sname] = {"enabled_tools": keep, "disabled_tools": sorted(unused),
                       "claude_deny": [f"mcp__{sname}__{t}" for t in sorted(unused)]
                       if keep else [f"mcp__{sname}"],
                       "remove_server": not keep}
    return {
        "calls": len(calls), "granted": granted, "used": n_used,
        "unused": sum(r["status"] == "unused" for r in rows),
        "unused_high_risk": sum(r["status"] == "unused" and rank(r["level"]) >= rank("high") for r in rows),
        "tools": rows,
        "not_in_inventory": [{"tool": k, **v} for k, v in sorted(unknown.items())],
        "ambiguous": [{"tool": k, "calls": v} for k, v in sorted(ambiguous.items())],
        "host_tools": [{"tool": k, "calls": v} for k, v in sorted(host_tools.items(), key=lambda kv: -kv[1])],
        "recommendations": recs,
    }


# ---------------------------------------------------------------------------
# rendering


def _risky_unused(res, min_level="low"):
    rows = [r for r in res["tools"] if r["status"] == "unused" and rank(r["level"]) >= rank(min_level)]
    return sorted(rows, key=lambda r: (-rank(r["level"]), r["server"], r["tool"]))


def _toml_list(items):
    return "[" + ", ".join(json.dumps(i) for i in items) + "]"


def render_text(res: dict, trace_src: list[str]) -> str:
    out = [f"capdiff usage: {res['calls']} tool call(s) from {', '.join(trace_src)}", ""]
    out.append(f"Granted {res['granted']} tool(s); used {res['used']}; never called {res['unused']} "
               f"({res['unused_high_risk']} of them high/critical risk).")
    unused = _risky_unused(res)
    if unused:
        out += ["", "Granted but never used (least-privilege candidates):"]
        for r in unused:
            cats = f" ({', '.join(r['categories'])})" if r["categories"] else ""
            out.append(f"  [{r['level'].upper():8}] {r['server']}/{r['tool']}{cats}")
    used = [r for r in res["tools"] if r["status"] == "used"]
    if used:
        out += ["", "Used:"]
        for r in sorted(used, key=lambda r: -r["calls"]):
            err = f", {r['errors']} failed" if r["errors"] else ""
            out.append(f"  {r['calls']:>6} call(s){err}  {r['server']}/{r['tool']}  [{r['level']}]")
    if res["not_in_inventory"]:
        out += ["", "Called but not in the inventory (shadow or renamed tools, review these):"]
        for u in res["not_in_inventory"]:
            out.append(f"  {u['calls']:>6} call(s)  {u['tool']}")
    if res["ambiguous"]:
        out += ["", "Could not tell which server handled these (same tool name on several servers):"]
        for u in res["ambiguous"]:
            out.append(f"  {u['calls']:>6} call(s)  {u['tool']}")
    if res["host_tools"]:
        out += ["", "Built-in host tools called (compare with permissions.allow):"]
        for u in res["host_tools"]:
            out.append(f"  {u['calls']:>6} call(s)  {u['tool']}")
    if res["recommendations"]:
        out += ["", "Suggested config (Codex config.toml):"]
        for sname, r in sorted(res["recommendations"].items()):
            if r["remove_server"]:
                out.append(f"  # '{sname}' was never used: remove it, or")
                out.append(f"  [mcp_servers.{sname}]\n  enabled = false")
            else:
                out.append(f"  [mcp_servers.{sname}]\n  enabled_tools = {_toml_list(r['enabled_tools'])}")
        deny = [d for r in res["recommendations"].values() for d in r["claude_deny"]]
        out += ["", "Suggested Claude Code .claude/settings.json:",
                "  " + json.dumps({"permissions": {"deny": sorted(deny)}})]
    out += ["", "Note: unused in this trace window does not prove a tool is never needed; "
                "review before removing."]
    return "\n".join(out) + "\n"


def render_markdown(res: dict, trace_src: list[str]) -> str:
    out = ["## Agent tool usage vs. granted capabilities", ""]
    out.append(f"{res['calls']} tool call(s) in `{', '.join(trace_src)}`. Granted **{res['granted']}** tool(s), "
               f"used **{res['used']}**, never called **{res['unused']}** "
               f"(**{res['unused_high_risk']}** high/critical).")
    out.append("")
    unused = _risky_unused(res)
    if unused:
        out += ["### Granted but never used", "", "| Risk | Server | Tool | Capabilities |", "|---|---|---|---|"]
        for r in unused:
            out.append(f"| {r['level']} | `{r['server']}` | `{r['tool']}` | {', '.join(r['categories'])} |")
        out.append("")
    if res["not_in_inventory"]:
        out += ["### Called but not in the inventory", ""]
        out += [f"- `{u['tool']}`: {u['calls']} call(s)" for u in res["not_in_inventory"]]
        out.append("")
    if res["recommendations"]:
        deny = sorted(d for r in res["recommendations"].values() for d in r["claude_deny"])
        out += ["### Suggested least-privilege config", "", "Codex `config.toml`:", "", "```toml"]
        for sname, r in sorted(res["recommendations"].items()):
            out.append(f"[mcp_servers.{sname}]")
            out.append("enabled = false" if r["remove_server"]
                       else f"enabled_tools = {_toml_list(r['enabled_tools'])}")
        out += ["```", "", "Claude Code `.claude/settings.json`:", "", "```json",
                json.dumps({"permissions": {"deny": deny}}, indent=2), "```", ""]
    return "\n".join(out) + "\n"


def gate(res: dict, level: str | None) -> bool:
    """True when an unused tool at or above LEVEL exists (CI failure)."""
    if not level or level == "none":
        return False
    if level not in LEVELS:
        raise UsageError(f"unknown level {level!r}")
    return bool(_risky_unused(res, level))
