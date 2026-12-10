"""Render inventories and diffs as text, Markdown or JSON."""

from __future__ import annotations

import json

from . import __version__
from .classify import CATEGORIES
from . import flows
from .diff import summarize
from .severity import LEVELS, at_least, rank

ICON = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "🔵", "info": "⚪"}


def _why(entry) -> str:
    """One-line approval note from a policy [[accept]] entry."""
    if not isinstance(entry, dict):
        return str(entry or "")
    bits = [str(entry.get("reason") or "")]
    who = ", ".join(str(entry[k]) for k in ("approved_by", "date", "ticket") if entry.get(k))
    if who:
        bits.append(f"[{who}]")
    return " ".join(b for b in bits if b)


def _verdict(active, fail_on):
    if fail_on == "none":
        return "PASS", "gate disabled"
    blocking = [f for f in active if at_least(f.severity, fail_on)]
    if blocking:
        return "FAIL", f"{len(blocking)} change(s) at or above '{fail_on}' need review"
    return "PASS", f"no unaccepted changes at or above '{fail_on}'"


# ---------------------------------------------------------------------------
# diff reports


DIFF_SCHEMA = "capdiff/diff@1"  # diff, check and lock --verify JSON (docs/STABILITY.md)


def diff_json(active, accepted, fail_on, old_src, new_src) -> str:
    status, reason = _verdict(active, fail_on)
    widening = [f for f in active if f.widening]
    return json.dumps({
        "schema": DIFF_SCHEMA, "tool": "capdiff", "version": __version__,
        "old": old_src, "new": new_src,
        "result": status, "reason": reason, "fail_on": fail_on,
        "summary": summarize(active),
        "widening_changes": len(widening),
        "findings": [f.to_dict() for f in active],
        "accepted": [dict(f.to_dict(), accept_reason=_why(e),
                          approval={k: str(v) for k, v in e.items() if k != "id"} if isinstance(e, dict) else {})
                     for f, e in accepted],
    }, indent=2, ensure_ascii=False, default=str)


def diff_text(active, accepted, fail_on, old_src, new_src, color=False, header=None,
              empty="No capability changes.", policy_path: str | None = None) -> str:
    def c(code, s):
        return f"\033[{code}m{s}\033[0m" if color else s
    colors = {"critical": "1;31", "high": "31", "medium": "33", "low": "36", "info": "2"}
    lines = [header or f"capdiff: {', '.join(old_src)}  ->  {', '.join(new_src)}", ""]
    if not active and not accepted:
        lines.append(empty)
    for f in active:
        tag = c(colors[f.severity], f"[{f.severity.upper():8}]")
        lines.append(f"{tag} {f.server}: {f.message}")
        lines.append(c("2", f"           id: {f.id}"))
    if accepted:
        lines += ["", f"Accepted by policy ({len(accepted)}):"]
        for f, entry in accepted:
            reason = _why(entry)
            lines.append(f"  [{f.severity}] {f.server}: {f.message}" + (f"  ({reason})" if reason else ""))
    counts = summarize(active)
    lines += ["", "Summary: " + ", ".join(f"{n} {lvl}" for lvl, n in counts.items() if n) if active
              else "Summary: nothing to review"]
    status, reason = _verdict(active, fail_on)
    lines.append(c("1;31" if status == "FAIL" else "1;32", f"Result: {status}") + f" ({reason})")
    if status == "FAIL" and policy_path:
        first = next(f for f in active if at_least(f.severity, fail_on))
        lines += ["", f"To accept a reviewed change, add to {policy_path} (one entry per id):",
                  "", "[[accept]]", f'id = "{first.id}"', 'reason = "why this change is fine"']
    return "\n".join(lines) + "\n"


def _sentences(text: str) -> list[str]:
    import re
    parts = re.split(r"(?<=[.!?])\s+|\n+", text.strip())
    return [p.strip() for p in parts if p.strip()]


def text_diff(old: str, new: str) -> str:
    """Sentence-level diff of two descriptions, only changed sentences."""
    import difflib
    lines = []
    for line in difflib.ndiff(_sentences(old), _sentences(new)):
        if line.startswith(("- ", "+ ")):
            lines.append(line[0] + " " + line[2:].replace("`" * 3, "` ` `"))
    return "\n".join(lines) or "  (whitespace only)"


def diff_markdown(active, accepted, fail_on, old_src, new_src, title="Agent capability change report",
                  scope=None) -> str:
    status, reason = _verdict(active, fail_on)
    counts = summarize(active)
    out = [f"## {title}", ""]
    out.append(f"**Result: {'❌ ' if status == 'FAIL' else '✅ '}{status}** ({reason})")
    out.append("")
    out.append(scope or f"Compared `{', '.join(old_src)}` → `{', '.join(new_src)}`.")
    out.append("")
    out.append("| Severity | Changes |")
    out.append("|---|---|")
    for lvl in reversed(LEVELS):
        out.append(f"| {ICON[lvl]} {lvl} | {counts[lvl]} |")
    out.append("")
    if active:
        out.append("### Changes")
        out.append("")
        out.append("| | Server | Tool | Change |")
        out.append("|---|---|---|---|")
        for f in active:
            msg = f.message.replace("|", "\\|")
            out.append(f"| {ICON[f.severity]} {f.severity} | `{f.server}` | "
                       f"{'`' + f.tool + '`' if f.tool else ''} | {msg} |")
        out.append("")
    else:
        out.append("No unaccepted capability changes.")
        out.append("")
    text_changes = [f for f in active if f.kind in ("description_changed", "description_widened", "suspicious_description")
                    and f.severity != "info"]
    if text_changes:
        out.append("### What the model is told")
        out.append("")
        out.append("Tool descriptions are instructions to the model; these changed:")
        out.append("")
        for f in text_changes:
            out.append(f"<details><summary>{ICON[f.severity]} <code>{f.server}/{f.tool}</code></summary>")
            out.append("")
            out.append("```diff")
            out.append(text_diff(str(f.old or ""), str(f.new or "")))
            out.append("```")
            out.append("")
            out.append("</details>")
            out.append("")
    if accepted:
        out.append(f"<details><summary>Accepted by policy ({len(accepted)})</summary>")
        out.append("")
        for f, e in accepted:
            r = _why(e)
            out.append(f"- {ICON[f.severity]} `{f.id}`: {f.message}" + (f" ({r})" if r else ""))
        out.append("")
        out.append("</details>")
        out.append("")
    if active:
        out.append("To accept a reviewed change, add its id to the policy file:")
        out.append("")
        out.append("```toml\n[[accept]]\nid = \"" + active[0].id + "\"\nreason = \"...\"\n```")
        out.append("")
    out.append(f"<sub>Generated by capdiff {__version__}</sub>")
    return "\n".join(out) + "\n"


# ---------------------------------------------------------------------------
# inventory reports


def _tool_rows(inv):
    for sname, srv in inv["servers"].items():
        for tname, tool in (srv.get("tools") or {}).items():
            yield sname, tname, tool


def _agent_lines(agent) -> list[str]:
    if not agent or not agent.get("host"):
        return []
    out = []
    for key, label in (("sandbox_mode", "sandbox"), ("approval_policy", "approvals"),
                       ("permission_mode", "permission mode")):
        if agent.get(key):
            out.append(f"{label}: {agent[key]}")
    if agent.get("network_access") is not None:
        out.append(f"sandbox network: {'on' if agent['network_access'] else 'off'}")
    for key, label in (("allow", "allowed without asking"), ("ask", "asks first"), ("deny", "denied"),
                       ("writable_roots", "extra writable roots"),
                       ("additional_directories", "extra directories")):
        if agent.get(key):
            out.append(f"{label}: " + ", ".join(agent[key]))
    if agent.get("enable_all_project_mcp_servers"):
        out.append("all project MCP servers enabled automatically")
    return out


def inventory_text(inv) -> str:
    lines = []
    agent_lines = _agent_lines(inv.get("agent"))
    if agent_lines:
        lines.append(f"agent host: {inv['agent']['host']}")
        lines += [f"  {line}" for line in agent_lines]
        lines.append("")
    for sname, srv in inv["servers"].items():
        what = srv.get("package") or srv.get("url") or " ".join([srv.get("command", "")] + srv.get("args", []))
        lines.append(f"{sname}  [{srv.get('transport')}]  {what}".rstrip())
        notes = []
        if not srv.get("package_pinned", True):
            notes.append("package not pinned")
        secrets = (srv.get("secret_env_keys") or []) + (srv.get("secret_header_keys") or [])
        if secrets:
            notes.append("secrets: " + ", ".join(secrets))
        if srv.get("hardcoded_secrets"):
            notes.append("LITERAL CREDENTIAL in config: " + ", ".join(srv["hardcoded_secrets"])
                         + " (move it to an environment variable and rotate it)")
        if srv.get("auto_approve"):
            notes.append("runs without confirmation: " + ("all tools" if srv["auto_approve"] is True
                                                          else ", ".join(srv["auto_approve"])))
        if srv.get("fs_paths"):
            notes.append("paths: " + ", ".join(srv["fs_paths"]))
        if srv.get("scopes"):
            notes.append("scopes: " + ", ".join(srv["scopes"]))
        for n in notes:
            lines.append(f"  ! {n}")
        if not srv.get("tools_known"):
            lines.append("  (tools unknown: add a tools/list snapshot or use --live)")
        if srv.get("filtered_tools"):
            lines.append("  hidden by host config: " + ", ".join(srv["filtered_tools"]))
        for tname, tool in (srv.get("tools") or {}).items():
            risk = tool["risk"]
            cats = ", ".join(c for c in risk["categories"]) or "-"
            lines.append(f"  {risk['level']:8} {tname}  ({cats})")
            for w in risk.get("warnings") or []:
                lines.append(f"           ! {w}")
        lines.append("")
    totals = {lvl: 0 for lvl in reversed(LEVELS)}
    for _, _, tool in _tool_rows(inv):
        totals[tool["risk"]["level"]] += 1
    n_tools = sum(totals.values())
    by_level = ", ".join(f"{n} {lvl}" for lvl, n in totals.items() if n)
    lines.append(f"{len(inv['servers'])} server(s), {n_tools} tool(s)" + (f": {by_level}" if by_level else ""))
    fa = flows.analyze(inv)
    lines.append("")
    if fa["toxic_flow"]:
        lines.append("TOXIC FLOW: untrusted input + private data + a way out are all available, "
                     f"e.g. {flows.example_path(fa)}")
    else:
        missing = [flows.ROLE_LABELS[r] for r in flows.ROLES if not fa["roles"][r]]
        lines.append("No toxic flow (nothing that " + " / ".join(missing) + ")")
    for role in flows.ROLES:
        items = fa["roles"][role]
        if items:
            lines.append(f"  {flows.ROLE_LABELS[role]}: "
                         + ", ".join(f"{i['server']}/{i['tool']}" for i in items[:8])
                         + (f" (+{len(items) - 8})" if len(items) > 8 else ""))
    return "\n".join(lines) + "\n"


def inventory_markdown(inv) -> str:
    out = ["## Agent capability inventory", ""]
    cat_tools: dict[str, list[str]] = {}
    for sname, tname, tool in _tool_rows(inv):
        for cat in tool["risk"]["categories"]:
            cat_tools.setdefault(cat, []).append(f"{sname}/{tname}")
    out.append(f"{len(inv['servers'])} MCP server(s), "
               f"{sum(1 for _ in _tool_rows(inv))} tool(s).")
    out.append("")
    agent_lines = _agent_lines(inv.get("agent"))
    if agent_lines:
        out.append(f"### Agent host settings ({inv['agent']['host']})")
        out.append("")
        out += [f"- {line}" for line in agent_lines]
        out.append("")
    out.append("### What this agent can do")
    out.append("")
    out.append("| Capability | Risk | Tools |")
    out.append("|---|---|---|")
    for cat in sorted(cat_tools, key=lambda c: -rank(CATEGORIES[c]["severity"])):
        sev = CATEGORIES[cat]["severity"]
        tools = ", ".join(f"`{t}`" for t in sorted(cat_tools[cat]))
        out.append(f"| {CATEGORIES[cat]['label']} | {ICON[sev]} {sev} | {tools} |")
    out.append("")
    out.append("### Servers")
    out.append("")
    out.append("| Server | Transport | Source | Pinned | Secrets passed | Filesystem paths | Tools |")
    out.append("|---|---|---|---|---|---|---|")
    for sname, srv in inv["servers"].items():
        what = srv.get("package") or srv.get("url") or srv.get("command") or ""
        out.append(f"| `{sname}` | {srv.get('transport')} | `{what}` | "
                   f"{'yes' if srv.get('package_pinned', True) else '**no**'} | "
                   f"{', '.join((srv.get('secret_env_keys') or []) + (srv.get('secret_header_keys') or [])) or '-'} | "
                   f"{', '.join(srv.get('fs_paths') or []) or '-'} | "
                   f"{len(srv.get('tools') or {}) if srv.get('tools_known') else 'unknown'} |")
    warn = [(n, s) for n, s in inv["servers"].items() if s.get("hardcoded_secrets") or s.get("auto_approve")]
    if warn:
        out += ["", "**Config hygiene:**", ""]
        for n, srv in warn:
            if srv.get("hardcoded_secrets"):
                out.append(f"- 🔴 `{n}`: literal credential committed in "
                           f"{', '.join(srv['hardcoded_secrets'])} (value redacted). Move it to an "
                           "environment variable and rotate it.")
            if srv.get("auto_approve"):
                what = "all tools" if srv["auto_approve"] is True else ", ".join(srv["auto_approve"])
                out.append(f"- 🟠 `{n}`: runs {what} without user confirmation.")
    fa = flows.analyze(inv)
    out += ["", "### Data exfiltration paths (prompt injection)", ""]
    if fa["toxic_flow"]:
        out.append("**Toxic flow present.** Text from an untrusted source can instruct the agent to "
                   "read private data and send it out, e.g. `" + flows.example_path(fa) + "`.")
    else:
        out.append("No complete toxic flow: the agent has no tool that "
                   + " / ".join(flows.ROLE_LABELS[r] for r in flows.ROLES if not fa["roles"][r]) + ".")
    out += ["", "| Role | Tools |", "|---|---|"]
    for role in flows.ROLES:
        items = fa["roles"][role]
        cell = ", ".join(f"`{i['server']}/{i['tool']}`" for i in items[:10])
        cell += f" (+{len(items) - 10})" if len(items) > 10 else ""
        out.append(f"| {flows.ROLE_LABELS[role].capitalize()} | {cell or '-'} |")
    warnings = [(s, t, w) for s, t, tool in _tool_rows(inv) for w in tool["risk"].get("warnings") or []]
    if warnings:
        out += ["", "### Warnings", ""]
        for s, t, w in warnings:
            out.append(f"- `{s}/{t}`: {w}")
    out += ["", f"<sub>Generated by capdiff {__version__}</sub>"]
    return "\n".join(out) + "\n"


# ---------------------------------------------------------------------------
# pull request comment

PR_COMMENT_MARKER = "<!-- capdiff:pr-comment -->"
PR_COMMENT_CLEAN = "<!-- capdiff:clean -->"   # nothing to review: update an old comment, never start one


def _cell(text: str, limit: int = 160) -> str:
    text = " ".join(str(text).split()).replace("|", "\\|")
    return text if len(text) <= limit else text[: limit - 1] + "…"


def pr_comment_markdown(active, accepted, fail_on, report_url: str = "", commit: str = "",
                        max_rows: int = 8) -> str:
    """Short, sticky pull request comment: verdict, counts, top findings, how to accept.

    The full report (description diffs, every finding) lives in the job summary that
    ``report_url`` points to. The first line is a hidden marker so the comment can be
    found and updated in place on the next push.
    """
    status, reason = _verdict(active, fail_on)
    counts = summarize(active)
    widening = [f for f in active if f.widening]
    out = [PR_COMMENT_MARKER + ("\n" + PR_COMMENT_CLEAN if not active else "")]
    if not active:
        head = "✅ **capdiff: no unaccepted agent capability changes**"
    elif status == "FAIL":
        head = f"❌ **capdiff: this pull request widens what the agent can do** ({reason})"
    else:
        head = f"⚠️ **capdiff: {len(active)} capability change(s) below the `{fail_on}` gate**"
    out += [head, ""]
    if active:
        out.append(" · ".join(f"{ICON[lvl]} {counts[lvl]} {lvl}" for lvl in reversed(LEVELS) if counts[lvl])
                   + (f" · {len(widening)} widening" if widening else ""))
        out.append("")
        ranked = sorted(active, key=lambda f: (-rank(f.severity), not f.widening))
        out.append("| | Where | Change |")
        out.append("|---|---|---|")
        for f in ranked[:max_rows]:
            where = f"`{f.server}" + (f"/{f.tool}" if f.tool else "") + "`"
            out.append(f"| {ICON[f.severity]} {f.severity} | {_cell(where, 80)} | {_cell(f.message)} |")
        if len(ranked) > max_rows:
            out.append("")
            out.append(f"…and {len(ranked) - max_rows} more"
                       + (f" in the [full report]({report_url})." if report_url else "."))
        out.append("")
    if accepted:
        out.append(f"{len(accepted)} change(s) already accepted by policy.")
        out.append("")
    if report_url:
        out.append(f"📄 [Full report]({report_url}) (description diffs, every finding, accepted changes)")
        out.append("")
    if active:
        ids = sorted(active, key=lambda f: -rank(f.severity))
        snippet = "\n\n".join(f'[[accept]]\nid = "{f.id}"\nreason = "..."' for f in ids[:20])
        out.append("<details><summary>✔️ Reviewed and intended? Accept it in the policy file</summary>")
        out.append("")
        out.append("Add these entries to your capdiff policy (for example `capdiff.toml`) in this pull "
                   "request; optional `approved_by`, `date` and `ticket` go into the audit report.")
        out.append("")
        out.append("```toml")
        out.append(snippet)
        if len(ids) > 20:
            out.append(f"# ...{len(ids) - 20} more ids in the full report")
        out.append("```")
        out.append("")
        out.append("</details>")
        out.append("")
    footer = f"<sub>capdiff {__version__}"
    if commit:
        footer += f" · commit {commit[:7]}"
    out.append(footer + " · this comment is updated on every push</sub>")
    return "\n".join(out) + "\n"
