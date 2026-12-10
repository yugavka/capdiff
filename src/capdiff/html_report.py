"""Self-contained HTML release report for a customer's security reviewer.

It answers the questions an enterprise security questionnaire asks about an
AI agent: what can it do, what changed in this release, who approved the
risky changes, and can the evidence be verified later (snapshot hashes).
Everything that came from a server (names, descriptions) is HTML-escaped.
"""

from __future__ import annotations

import datetime as _dt
import hashlib
import json
from html import escape

from . import __version__, flows
from .classify import CATEGORIES
from .diff import summarize
from .report import _agent_lines, _verdict, _why
from .severity import LEVELS, rank

COLORS = {"critical": "#b42318", "high": "#c4320a", "medium": "#a15c07", "low": "#175cd3",
          "info": "#475467"}


def inventory_hash(inv: dict) -> str:
    canon = json.dumps({"servers": inv.get("servers"), "agent": inv.get("agent")},
                       sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)
    return hashlib.sha256(canon.encode("utf-8")).hexdigest()


def _e(x) -> str:
    return escape(str(x if x is not None else ""), quote=True)


def _badge(level: str) -> str:
    return f'<span class="b" style="background:{COLORS[level]}">{_e(level)}</span>'


def _tools(inv):
    for s, srv in (inv.get("servers") or {}).items():
        for t, tool in (srv.get("tools") or {}).items():
            yield s, t, tool


CSS = """
*{box-sizing:border-box}body{font:14px/1.5 -apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;
color:#101828;max-width:1080px;margin:32px auto;padding:0 24px}
h1{font-size:24px;margin:0 0 4px}h2{font-size:18px;margin:32px 0 8px;padding-top:8px;
border-top:1px solid #eaecf0}h3{font-size:15px;margin:20px 0 6px}
.muted{color:#667085}.lead{font-size:16px;margin:12px 0}
table{border-collapse:collapse;width:100%;margin:8px 0 4px;font-size:13px}
th,td{text-align:left;padding:6px 8px;border-bottom:1px solid #eaecf0;vertical-align:top}td:nth-child(2){min-width:140px}
th{background:#f9fafb;font-weight:600}code{font:12px ui-monospace,SFMono-Regular,Menlo,monospace;
background:#f2f4f7;padding:1px 4px;border-radius:4px;overflow-wrap:anywhere}
.b{color:#fff;border-radius:10px;padding:1px 8px;font-size:12px;font-weight:600;white-space:nowrap}
.verdict{border-radius:8px;padding:12px 16px;margin:16px 0;font-size:15px}
.pass{background:#ecfdf3;border:1px solid #abefc6}.fail{background:#fef3f2;border:1px solid #fecdca}
.warn{background:#fffaeb;border:1px solid #fedf89}
.grid{display:grid;grid-template-columns:repeat(5,1fr);gap:8px;margin:12px 0}
.tile{border:1px solid #eaecf0;border-radius:8px;padding:8px 12px}.tile b{font-size:20px;display:block}
.ok{color:#067647;font-weight:600}.todo{color:#b42318;font-weight:600}
details{margin:4px 0}summary{cursor:pointer}
@media print{body{margin:0;max-width:none}h2{break-after:avoid}tr{break-inside:avoid}details{display:block}}
"""


def _usage_section(w, u: dict):
    w("<h2>Runtime usage</h2>")
    w(f"<p>{u['calls']} tool call(s) in the supplied OpenTelemetry traces. Granted <b>{u['granted']}</b> "
      f"tool(s), used <b>{u['used']}</b>, never called <b>{u['unused']}</b> "
      f"(<b>{u['unused_high_risk']}</b> of them high or critical risk).</p>")
    unused = sorted((r for r in u["tools"] if r["status"] == "unused"),
                    key=lambda r: (-rank(r["level"]), r["server"], r["tool"]))
    used = sorted((r for r in u["tools"] if r["status"] == "used"), key=lambda r: -r["calls"])
    if used:
        w("<h3>Used</h3><table><tr><th>Risk</th><th>Tool</th><th>Calls</th><th>Failed</th></tr>")
        for r in used:
            w(f"<tr><td>{_badge(r['level'])}</td><td><code>{_e(r['server'])}/{_e(r['tool'])}</code></td>"
              f"<td>{r['calls']}</td><td>{r['errors'] or ''}</td></tr>")
        w("</table>")
    if unused:
        w("<h3>Granted but never called</h3><p class='muted'>Least-privilege candidates. Not being called in "
          "this trace window does not prove a tool is never needed.</p><table><tr><th>Risk</th><th>Tool</th>"
          "<th>Capabilities</th></tr>")
        for r in unused:
            w(f"<tr><td>{_badge(r['level'])}</td><td><code>{_e(r['server'])}/{_e(r['tool'])}</code></td>"
              f"<td>{_e(', '.join(r['categories']))}</td></tr>")
        w("</table>")
    if u.get("not_in_inventory"):
        w("<h3>Called but not in the inventory</h3><ul>")
        w("".join(f"<li><code>{_e(x['tool'])}</code>: {x['calls']} call(s)</li>" for x in u["not_in_inventory"]))
        w("</ul>")
    if u.get("call_violations") is not None:
        st = u.get("call_stats") or {}
        w(f"<h3>Argument rules</h3><p>{st.get('checked', 0)} call(s) checked against <code>[[call_rule]]</code> "
          f"entries, {st.get('unchecked', 0)} without recorded arguments. "
          + (f"<b>{len(u['call_violations'])}</b> violation group(s); they are listed with the changes above."
             if u["call_violations"] else "No call broke a rule.") + "</p>")


def render(current: dict, *, baseline: dict | None = None, active=None, accepted=None,
           fail_on: str = "high", product: str = "", release: str = "",
           current_src=(), baseline_src=(), now: _dt.datetime | None = None,
           usage: dict | None = None, attestation: dict | None = None) -> str:
    now = now or _dt.datetime.now(_dt.timezone.utc)
    active, accepted = active or [], accepted or []
    title = f"{product or 'AI agent'} {release}".strip()
    h: list[str] = []
    w = h.append
    w("<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'>")
    w("<meta name='viewport' content='width=device-width,initial-scale=1'>")
    w(f"<title>{_e(title)}: agent capability report</title><style>{CSS}</style></head><body>")
    w(f"<h1>{_e(title)}: agent capability report</h1>")
    w(f"<div class='muted'>Generated {_e(now.strftime('%Y-%m-%d %H:%M UTC'))} by capdiff {_e(__version__)}"
      + (" · compared with baseline" if baseline is not None else "") + "</div>")

    tools = list(_tools(current))
    servers = current.get("servers") or {}
    fa = flows.analyze(current)

    gated = baseline is not None or bool(active or accepted)
    # ---- verdict
    if gated:
        status, reason = _verdict(active, fail_on)
        widening = [f for f in active if f.widening and rank(f.severity) >= rank("medium")]
        cls = "fail" if status == "FAIL" else ("warn" if widening else "pass")
        w(f"<div class='verdict {cls}'><b>{'Needs review' if status == 'FAIL' else 'Release gate passed'}.</b> "
          f"{_e(reason)}. {len(widening)} unaccepted change(s) widen what the agent can do; "
          f"{len(accepted)} reviewed change(s) were accepted with a recorded reason.</div>")
    w(f"<p class='lead'>The agent uses <b>{len(servers)}</b> MCP server(s) exposing <b>{len(tools)}</b> "
      f"tool(s). " + ("<b>A prompt-injection data-leak path exists</b> (see below)." if fa["toxic_flow"]
                       else "No complete prompt-injection data-leak path was found.") + "</p>")

    # ---- evidence
    w("<h2>Evidence</h2><p class='muted'>SHA-256 of the normalized capability snapshot. Re-run "
      "<code>capdiff snapshot</code> on the same inputs to verify.</p><table><tr><th>Snapshot</th>"
      "<th>SHA-256</th><th>Sources</th></tr>")
    w(f"<tr><td>This release</td><td><code>{inventory_hash(current)}</code></td>"
      f"<td>{'<br>'.join(_e(s) for s in current_src)}</td></tr>")
    if baseline is not None:
        w(f"<tr><td>Baseline</td><td><code>{inventory_hash(baseline)}</code></td>"
          f"<td>{'<br>'.join(_e(s) for s in baseline_src)}</td></tr>")
    w("</table>")
    if attestation:
        signed = ("signed with an SSH key (DSSE envelope)" if attestation.get("signed")
                  else "unsigned in-toto statement")
        w(f"<p>An attestation of this snapshot and of this report file is in <code>{_e(attestation['file'])}</code> "
          f"({signed}). Verify it with <code>capdiff verify-attestation {_e(attestation['file'])} "
          "&lt;agent configs&gt; --file &lt;this report&gt; --allowed-signers &lt;file&gt; --identity &lt;signer&gt;</code>.</p>")

    # ---- changes (and policy rule violations)
    if gated:
        counts = summarize(active)
        w("<h2>Changes in this release</h2><div class='grid'>" if baseline is not None
          else "<h2>Policy check</h2><div class='grid'>")
        for lvl in reversed(LEVELS):
            w(f"<div class='tile'><b style='color:{COLORS[lvl]}'>{counts[lvl]}</b>{_e(lvl)}</div>")
        w("</div>")
        rows = [(f, None) for f in active] + list(accepted)
        rows.sort(key=lambda r: (-rank(r[0].severity), r[0].server, r[0].tool))
        if rows:
            w("<table><tr><th>Severity</th><th>Where</th><th>Change</th><th>Review</th></tr>")
            for f, entry in rows:
                where = _e(f.server) + (f"<br><code>{_e(f.tool)}</code>" if f.tool else "")
                if entry is not None:
                    review = f"<span class='ok'>Accepted</span><br>{_e(_why(entry))}"
                elif rank(f.severity) >= rank(fail_on) and fail_on != "none":
                    review = "<span class='todo'>Needs review</span>"
                else:
                    review = "<span class='muted'>Informational</span>"
                w(f"<tr><td>{_badge(f.severity)}</td><td>{where}</td><td>{_e(f.message)}"
                  f"<br><code class='muted'>{_e(f.id)}</code></td><td>{review}</td></tr>")
            w("</table>")
        else:
            w("<p>No capability changes since the baseline.</p>" if baseline is not None
              else "<p>No policy violations.</p>")

    # ---- what it can do
    w("<h2>What the agent can do</h2><table><tr><th>Capability</th><th>Risk</th><th>Tools</th></tr>")
    by_cat: dict[str, list[str]] = {}
    for s, t, tool in tools:
        for c in tool["risk"]["categories"]:
            by_cat.setdefault(c, []).append(f"{s}/{t}")
    for c in sorted(by_cat, key=lambda c: (-rank(CATEGORIES[c]["severity"]), c)):
        items = sorted(by_cat[c])
        shown = ", ".join(f"<code>{_e(i)}</code>" for i in items[:12])
        more = f" <span class='muted'>+{len(items) - 12} more</span>" if len(items) > 12 else ""
        w(f"<tr><td>{_e(CATEGORIES[c]['label'])}</td><td>{_badge(CATEGORIES[c]['severity'])}</td>"
          f"<td>{shown}{more}</td></tr>")
    w("</table>")

    agent_lines = _agent_lines(current.get("agent"))
    if agent_lines:
        w(f"<h3>Agent host settings ({_e(current['agent']['host'])})</h3><ul>")
        w("".join(f"<li>{_e(line)}</li>" for line in agent_lines) + "</ul>")

    # ---- data leak paths
    w("<h2>Prompt-injection data-leak paths</h2>")
    if fa["toxic_flow"]:
        w("<p>Text from an untrusted source can instruct the agent to read private data and send it "
          f"out. Example path: <code>{_e(flows.example_path(fa))}</code>. Mitigate by removing one "
          "of the three roles, or by requiring human approval for the tools that send data out.</p>")
    else:
        missing = [flows.ROLE_LABELS[r] for r in flows.ROLES if not fa["roles"][r]]
        w(f"<p>No complete path: no tool that {_e(' / '.join(missing))}.</p>")
    w("<table><tr><th>Role</th><th>Tools</th></tr>")
    for role in flows.ROLES:
        items = fa["roles"][role]
        cell = ", ".join(f"<code>{_e(i['server'])}/{_e(i['tool'])}</code>" for i in items[:15])
        cell += f" <span class='muted'>+{len(items) - 15} more</span>" if len(items) > 15 else ""
        w(f"<tr><td>{_e(flows.ROLE_LABELS[role].capitalize())}</td><td>{cell or '-'}</td></tr>")
    w("</table>")

    # ---- runtime usage
    if usage is not None:
        _usage_section(w, usage)

    # ---- servers
    w("<h2>Connected servers</h2><table><tr><th>Server</th><th>Source</th><th>Version pinned</th>"
      "<th>Credentials passed</th><th>Filesystem / scopes</th><th>Tools</th></tr>")
    for name, srv in servers.items():
        src = srv.get("package") or srv.get("url") or srv.get("command") or ""
        creds = (srv.get("secret_env_keys") or []) + (srv.get("secret_header_keys") or [])
        scope = (srv.get("fs_paths") or []) + (srv.get("scopes") or [])
        n = len(srv.get("tools") or {}) if srv.get("tools_known") else "unknown"
        if srv.get("disabled"):
            n = "disabled"
        pinned = "yes" if srv.get("package_pinned", True) else "<span class='todo'>no</span>"
        cred_cell = _e(', '.join(creds)) or '-'
        if srv.get("hardcoded_secrets"):
            cred_cell += ("<br><span class='todo'>literal credential in config: "
                          + _e(', '.join(srv['hardcoded_secrets'])) + "</span>")
        if srv.get("auto_approve"):
            cred_cell += ("<br><span class='todo'>no confirmation: "
                          + _e("all tools" if srv['auto_approve'] is True else ', '.join(srv['auto_approve']))
                          + "</span>")
        w(f"<tr><td><b>{_e(name)}</b></td><td><code>{_e(src)}</code></td><td>{pinned}</td>"
          f"<td>{cred_cell}</td><td>{_e(', '.join(scope)) or '-'}</td><td>{_e(n)}</td></tr>")
    w("</table><p class='muted'>Credential values are never stored or shown, only variable and header names; literal values found in config are redacted.</p>")

    # ---- approval log
    if accepted:
        w("<h2>Approval log</h2><table><tr><th>Change</th><th>Reason</th><th>Approved by</th>"
          "<th>Date</th><th>Ticket</th></tr>")
        for f, entry in accepted:
            e = entry if isinstance(entry, dict) else {"reason": entry}
            w(f"<tr><td>{_e(f.message)}</td><td>{_e(e.get('reason'))}</td><td>{_e(e.get('approved_by'))}</td>"
              f"<td>{_e(e.get('date'))}</td><td>{_e(e.get('ticket'))}</td></tr>")
        w("</table>")

    # ---- appendix
    w(f"<h2>Appendix: all tools ({len(tools)})</h2><details><summary>Show the full tool list</summary>"
      "<table><tr><th>Risk</th><th>Tool</th><th>Capabilities</th><th>Description</th></tr>")
    for s, t, tool in sorted(tools, key=lambda x: (-rank(x[2]["risk"]["level"]), x[0], x[1])):
        desc = tool.get("description") or ""
        desc = desc[:300] + ("…" if len(desc) > 300 else "")
        warn = "".join(f"<br><span class='todo'>⚠ {_e(x)}</span>" for x in tool["risk"].get("warnings") or [])
        w(f"<tr><td>{_badge(tool['risk']['level'])}</td><td><code>{_e(s)}/{_e(t)}</code></td>"
          f"<td>{_e(', '.join(tool['risk']['categories']))}</td><td>{_e(desc)}{warn}</td></tr>")
    w("</table></details>")
    w("<h2>Method</h2><p class='muted'>capdiff reads the agent's MCP configuration, host settings and "
      "tool definitions (or fetches them live with <code>tools/list</code>), classifies each tool by "
      "name, parameters, MCP annotations and description, and compares releases. Classification is "
      "heuristic and errs toward over-reporting; it describes what the agent is configured to be able "
      "to do, not what it did at runtime.</p></body></html>")
    return "".join(h)
