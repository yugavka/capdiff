"""Argument-level policy for tool calls seen in traces (``[[call_rule]]`` in a policy file).

Static rules (``[[rule]]``) say which tools an agent may have. Call rules say what it may
do with them, checked against the arguments recorded on tool-call spans
(``gen_ai.tool.call.arguments`` in the OpenTelemetry GenAI conventions, opt-in because
arguments can hold sensitive data; OpenInference ``tool.parameters`` and OpenLLMetry
``traceloop.entity.input`` are read too)::

    [[call_rule]]
    name = "Support DB is read-only"
    tool = "support-db/execute_sql"      # glob on "server/tool" or the tool name
    severity = "high"                     # default "high"
    [call_rule.args.sql]                  # dotted names reach nested arguments: "options.mode"
    deny = "(?i)\\b(drop|delete|update|insert|alter|truncate|grant)\\b"

    [[call_rule]]
    name = "Files only under the docs folder"
    tool = "filesystem/*"
    [call_rule.args.path]
    allow = "^/srv/app/docs/"             # the value must match (re.search) ...
    deny = "\\.\\./"                        # ... and must not match
    required = true                       # a call without the argument is a violation

    [[call_rule]]
    name = "Never delete repositories"
    tool = "github/delete_repository"
    deny_call = true                      # any call is a violation

Violations are findings of kind ``call_violation`` grouped per rule, tool and argument,
with ids like ``call_violation:support-db/execute_sql.sql#rule:Support DB is read-only``,
so an ``[[accept]]`` entry can record a reviewed exception. Values are shown cut to 80
characters; calls whose span did not record arguments are counted as unchecked.
"""

from __future__ import annotations

import fnmatch
import json
import re

from .diff import Finding
from .severity import LEVELS

KNOWN = {"name", "tool", "severity", "description", "args", "deny_call"}
ARG_KEYS = {"allow", "deny", "required"}


class CallRuleError(Exception):
    pass


def validate(rules, where: str = "policy") -> list[dict]:
    out = []
    for i, r in enumerate(rules or []):
        label = f"{where}: [[call_rule]] #{i + 1}"
        if not isinstance(r, dict):
            raise CallRuleError(f"{label} is not a table")
        unknown = set(r) - KNOWN
        if unknown:
            raise CallRuleError(f"{label}: unknown key(s) {sorted(unknown)}")
        if not r.get("tool"):
            raise CallRuleError(f"{label}: 'tool' is required (glob on server/tool)")
        if r.get("severity", "high") not in LEVELS:
            raise CallRuleError(f"{label}: severity must be one of {LEVELS}")
        if not r.get("args") and not r.get("deny_call"):
            raise CallRuleError(f"{label}: needs [call_rule.args.<name>] or deny_call = true")
        args = {}
        for name, spec in (r.get("args") or {}).items():
            if not isinstance(spec, dict) or not spec or set(spec) - ARG_KEYS:
                raise CallRuleError(f"{label}: args.{name} takes allow / deny / required")
            compiled = dict(spec)
            for k in ("allow", "deny"):
                if k in spec:
                    try:
                        compiled[k] = re.compile(spec[k])
                    except (re.error, TypeError) as exc:
                        raise CallRuleError(f"{label}: args.{name}.{k}: {exc}") from exc
            args[name] = compiled
        out.append(dict(r, name=r.get("name") or f"call rule {i + 1}", args=args))
    return out


def _get(args: dict, dotted: str):
    cur = args
    for part in dotted.split("."):
        if not isinstance(cur, dict) or part not in cur:
            return None, False
        cur = cur[part]
    return cur, True


def _text(v) -> str:
    return v if isinstance(v, str) else json.dumps(v, ensure_ascii=False, sort_keys=True)


def _short(s: str) -> str:
    s = s.replace("\n", " ")
    return s if len(s) <= 80 else s[:77] + "..."


def _matches(rule, server, tool) -> bool:
    pat = rule["tool"]
    return fnmatch.fnmatchcase(f"{server}/{tool}", pat) or ("/" not in pat and fnmatch.fnmatchcase(tool, pat))


def check(calls: list[dict], rules: list[dict]) -> tuple[list[Finding], dict]:
    """Return (findings, stats). CALLS must have been resolved by usage.analyze."""
    groups: dict[tuple, dict] = {}
    stats = {"checked": 0, "unchecked": 0}
    for call in calls:
        if call.get("host_tool") or not call.get("server"):
            continue
        srv, tool = call["server"], call["resolved_tool"]
        hit = [r for r in rules if _matches(r, srv, tool)]
        if not hit:
            continue
        args = call.get("arguments")
        for r in hit:
            problems = []
            if r.get("deny_call"):
                problems.append(("", "called"))
            elif args is None:
                stats["unchecked"] += 1
                continue
            for name, spec in r["args"].items():
                val, present = _get(args, name)
                if not present:
                    if spec.get("required"):
                        problems.append((name, "missing"))
                    continue
                s = _text(val)
                if "deny" in spec and spec["deny"].search(s):
                    problems.append((name, f"matches deny /{spec['deny'].pattern}/: {_short(s)}"))
                elif "allow" in spec and not spec["allow"].search(s):
                    problems.append((name, f"outside allow /{spec['allow'].pattern}/: {_short(s)}"))
            stats["checked"] += 1
            for name, why in problems:
                g = groups.setdefault((r["name"], srv, tool, name),
                                      {"rule": r, "count": 0, "example": why})
                g["count"] += 1
    findings = []
    for (rname, srv, tool, arg), g in sorted(groups.items()):
        n = g["count"]
        what = f"argument '{arg}' {g['example']}" if arg else "tool was called"
        findings.append(Finding(
            g["rule"].get("severity", "high"), "call_violation", srv,
            f"{rname}: {n} call(s) to {tool} broke the rule ({what})",
            tool=tool, path=(arg if arg else "") + f"#rule:{rname}"))
    findings.sort(key=lambda f: (-LEVELS.index(f.severity), f.server, f.tool))
    return findings, stats
