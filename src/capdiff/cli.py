"""capdiff command line."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from . import __version__
from .diff import diff_inventories
from .loader import LoadError, _iter_files, _read_structured, is_hidden, load, normalize_tool
from .policy import PolicyError, apply_policy, load_policy
from .report import (diff_json, diff_markdown, diff_text, inventory_markdown, inventory_text)
from .severity import LEVELS
from .usage import UsageError

EXIT_OK, EXIT_GATE, EXIT_ERROR = 0, 1, 2


def _write(text: str, output: str | None):
    if output:
        Path(output).write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)


def _raw_configs(paths):
    servers = {}
    for spec in paths:
        if spec.startswith("git:"):
            continue
        for f in _iter_files(Path(spec)):
            data = _read_structured(f)
            if isinstance(data, dict):
                for key in ("mcpServers", "servers"):
                    if isinstance(data.get(key), dict) and data.get("schema") is None:
                        servers.update(data[key])
                if isinstance(data.get("mcp_servers"), dict):
                    from .hosts import codex_server_to_mcp
                    servers.update({n: codex_server_to_mcp(c) for n, c in data["mcp_servers"].items()})
    return servers


def _add_live(inv, paths, timeout, err):
    from .live import LiveError, list_tools_http, list_tools_stdio
    for name, cfg in _raw_configs(paths).items():
        if cfg.get("disabled"):
            continue
        url = cfg.get("url") or cfg.get("serverUrl")
        try:
            if cfg.get("command"):
                tools = list_tools_stdio(cfg["command"], cfg.get("args") or [], cfg.get("env"), timeout)
            elif url:
                tools = list_tools_http(url, cfg.get("headers"),
                                        str(cfg.get("type") or cfg.get("transport") or ""), timeout)
            else:
                continue
        except LiveError as exc:
            err.write(f"capdiff: '{name}': {exc}\n")
            continue
        srv = inv["servers"][name]
        all_tools = dict(sorted(normalize_tool(t) for t in tools))
        hidden = sorted(t for t in all_tools if is_hidden(name, srv, t, inv.get("agent")))
        srv["tools"] = {t: v for t, v in all_tools.items() if t not in hidden}
        if hidden:
            srv["filtered_tools"] = hidden
        srv["tools_known"] = True
        if url and not cfg.get("command"):
            from .live import fetch_oauth_metadata
            meta = fetch_oauth_metadata(url, min(timeout, 10.0))
            if meta:
                srv["oauth_metadata"] = meta


def cmd_snapshot(args) -> int:
    inv = load(args.paths)
    if args.live:
        _add_live(inv, args.paths, args.timeout, sys.stderr)
    _write(json.dumps(inv, indent=2, ensure_ascii=False) + "\n", args.output)
    return EXIT_OK


def cmd_inventory(args) -> int:
    inv = load(args.paths)
    if args.live:
        _add_live(inv, args.paths, args.timeout, sys.stderr)
    if args.format == "json":
        from .flows import analyze
        text = json.dumps(dict(inv, flows=analyze(inv)), indent=2, ensure_ascii=False) + "\n"
    elif args.format == "md":
        text = inventory_markdown(inv)
    else:
        text = inventory_text(inv)
    _write(text, args.output)
    return EXIT_OK


def cmd_diff(args) -> int:
    policy = load_policy(args.policy)
    if args.min_confidence:
        policy["min_confidence"] = args.min_confidence
    fail_on = args.fail_on or policy.get("fail_on") or "high"
    old_paths = [p.strip() for p in args.old.split(",")]
    new_paths = [p.strip() for p in args.new.split(",")]
    old, new = load(old_paths), load(new_paths)
    findings = diff_inventories(old, new, policy.get("rule"))
    if getattr(args, "llm_review", False):
        from .diff import Finding
        from .llm_review import LLMReviewError, review
        try:
            findings += review(old, new, Finding, model=args.llm_model)
        except LLMReviewError as e:
            print(f"capdiff: {e}", file=sys.stderr)
            return EXIT_ERROR
    if args.min_severity:
        findings = [f for f in findings if LEVELS.index(f.severity) >= LEVELS.index(args.min_severity)]
    active, accepted = apply_policy(findings, policy)
    if args.format == "json":
        text = diff_json(active, accepted, fail_on, old_paths, new_paths)
    elif args.format == "md":
        text = diff_markdown(active, accepted, fail_on, old_paths, new_paths)
    else:
        color = args.output is None and sys.stdout.isatty() and "NO_COLOR" not in os.environ
        text = diff_text(active, accepted, fail_on, old_paths, new_paths, color=color)
    _write(text, args.output)
    if args.markdown_summary:
        Path(args.markdown_summary).open("a", encoding="utf-8").write(
            diff_markdown(active, accepted, fail_on, old_paths, new_paths))
    if fail_on != "none" and any(LEVELS.index(f.severity) >= LEVELS.index(fail_on) for f in active):
        return EXIT_GATE
    return EXIT_OK


def cmd_report(args) -> int:
    from .html_report import inventory_hash, render
    policy = load_policy(args.policy)
    fail_on = args.fail_on or policy.get("fail_on") or "high"
    cur_paths = [p.strip() for p in args.current.split(",")]
    current = load(cur_paths)
    if args.live:
        _add_live(current, cur_paths, args.timeout, sys.stderr)
    baseline, base_paths, active, accepted = None, [], [], []
    if args.baseline:
        base_paths = [p.strip() for p in args.baseline.split(",")]
        baseline = load(base_paths)
        active, accepted = apply_policy(diff_inventories(baseline, current, policy.get("rule")), policy)
    else:
        from .diff import Finding
        from .rules import check
        active, accepted = apply_policy(check(current, policy.get("rule") or [], Finding), policy)
    if args.format == "json":
        from .flows import analyze
        from .report import _verdict, _why
        status, reason = _verdict(active, fail_on) if (baseline is not None or policy.get("rule")) \
            else ("n/a", "no baseline")
        text = json.dumps({
            "tool": "capdiff", "version": __version__, "product": args.product, "release": args.release,
            "snapshot_sha256": inventory_hash(current),
            "baseline_sha256": inventory_hash(baseline) if baseline is not None else None,
            "result": status, "reason": reason, "fail_on": fail_on,
            "toxic_flow": analyze(current)["toxic_flow"],
            "findings": [f.to_dict() for f in active],
            "accepted": [dict(f.to_dict(), approval={k: str(v) for k, v in e.items()},
                              accept_reason=_why(e)) for f, e in accepted],
        }, indent=2, ensure_ascii=False, default=str) + "\n"
    else:
        text = render(current, baseline=baseline, active=active, accepted=accepted, fail_on=fail_on,
                      product=args.product, release=args.release,
                      current_src=cur_paths, baseline_src=base_paths)
    _write(text, args.output)
    return EXIT_OK


def cmd_check(args) -> int:
    from .diff import Finding
    from .rules import check
    policy = load_policy(args.policy)
    rules = policy.get("rule") or []
    if not rules:
        raise PolicyError(f"{args.policy}: no [[rule]] entries to check")
    fail_on = args.fail_on or policy.get("fail_on") or "high"
    inv = load(args.paths)
    if args.live:
        _add_live(inv, args.paths, args.timeout, sys.stderr)
    active, accepted = apply_policy(check(inv, rules, Finding), policy)
    src = list(args.paths)
    scope = f"Checked `{', '.join(src)}` against {len(rules)} rule(s) in `{args.policy}`."
    if args.format == "json":
        text = diff_json(active, accepted, fail_on, [args.policy], src)
    elif args.format == "md":
        text = diff_markdown(active, accepted, fail_on, [args.policy], src,
                             title="Agent policy check", scope=scope)
    else:
        color = args.output is None and sys.stdout.isatty() and "NO_COLOR" not in os.environ
        text = diff_text(active, accepted, fail_on, [args.policy], src, color=color,
                         header=f"capdiff check: {', '.join(src)}  ({len(rules)} rule(s) from {args.policy})",
                         empty="No policy violations.")
    _write(text, args.output)
    if args.markdown_summary:
        with Path(args.markdown_summary).open("a", encoding="utf-8") as fh:
            fh.write(diff_markdown(active, accepted, fail_on, [args.policy], src,
                                   title="Agent policy check", scope=scope))
    if fail_on != "none" and any(LEVELS.index(f.severity) >= LEVELS.index(fail_on) for f in active):
        return EXIT_GATE
    return EXIT_OK


def cmd_usage(args) -> int:
    from .usage import analyze, gate, read_spans, render_markdown, render_text, tool_calls
    inv = load(args.paths)
    if args.live:
        _add_live(inv, args.paths, args.timeout, sys.stderr)
    res = analyze(inv, tool_calls(read_spans(args.traces)))
    if args.format == "json":
        text = json.dumps(dict(res, tool="capdiff", version=__version__, traces=args.traces),
                          indent=2, ensure_ascii=False) + "\n"
    elif args.format == "md":
        text = render_markdown(res, args.traces)
    else:
        text = render_text(res, args.traces)
    _write(text, args.output)
    if args.markdown_summary:
        with Path(args.markdown_summary).open("a", encoding="utf-8") as fh:
            fh.write(render_markdown(res, args.traces))
    return EXIT_GATE if gate(res, args.fail_on_unused) else EXIT_OK


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="capdiff",
        description="Inventory what an AI agent can do (MCP servers, tools, scopes) and flag "
                    "permission widening between versions.")
    p.add_argument("--version", action="version", version=f"capdiff {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    def live_opts(sp):
        sp.add_argument("--live", action="store_true",
                        help="start configured stdio MCP servers and fetch their tools/list "
                             "(runs the configured commands!)")
        sp.add_argument("--timeout", type=float, default=30.0, help="per-server timeout, seconds")

    s = sub.add_parser("snapshot", help="write a normalized inventory JSON (commit it to git)")
    s.add_argument("paths", nargs="+", help="MCP configs, tool lists or directories")
    s.add_argument("-o", "--output", help="output file (default: stdout)")
    live_opts(s)
    s.set_defaults(func=cmd_snapshot)

    i = sub.add_parser("inventory", help="show what the agent can do, with risk levels")
    i.add_argument("paths", nargs="+")
    i.add_argument("-f", "--format", choices=["text", "md", "json"], default="text")
    i.add_argument("-o", "--output")
    live_opts(i)
    i.set_defaults(func=cmd_inventory)

    d = sub.add_parser("diff", help="compare two versions and flag capability widening",
                       description="OLD and NEW are a file, a directory, a capdiff snapshot or "
                                   "git:REF:PATH; join several with commas.")
    d.add_argument("old")
    d.add_argument("new")
    d.add_argument("-f", "--format", choices=["text", "md", "json"], default="text")
    d.add_argument("-o", "--output")
    d.add_argument("--fail-on", choices=LEVELS + ["none"],
                   help="exit 1 if any unaccepted change is at or above this level (default: high)")
    d.add_argument("--min-severity", choices=LEVELS, help="hide findings below this level")
    d.add_argument("--min-confidence", choices=["low", "medium", "high"],
                   help="findings below this confidence are shown as accepted and never fail the gate "
                        "(default: medium)")
    d.add_argument("--policy", help="policy file (TOML/JSON) with fail_on, accept, ignore_kinds")
    d.add_argument("--llm-review", action="store_true",
                   help="also ask a Claude model whether new or changed tool text steers the agent "
                        "(opt-in; needs capdiff[llm] and Anthropic credentials; sends tool metadata only)")
    d.add_argument("--llm-model", default="claude-opus-5-5", help="model for --llm-review")
    d.add_argument("--markdown-summary", metavar="FILE",
                   help="also append a Markdown report to FILE (e.g. $GITHUB_STEP_SUMMARY)")
    d.set_defaults(func=cmd_diff)

    c = sub.add_parser("check", help="check one version against [[rule]] entries in a policy file "
                                     "(e.g. no exec tools in production)")
    c.add_argument("paths", nargs="+", help="MCP configs, tool lists, snapshots or directories")
    c.add_argument("--policy", required=True, help="policy file with [[rule]] (and optional [[accept]])")
    c.add_argument("-f", "--format", choices=["text", "md", "json"], default="text")
    c.add_argument("-o", "--output")
    c.add_argument("--fail-on", choices=LEVELS + ["none"])
    c.add_argument("--markdown-summary", metavar="FILE")
    live_opts(c)
    c.set_defaults(func=cmd_check)

    u = sub.add_parser("usage", help="compare granted tools with tool calls in OpenTelemetry traces "
                                     "and suggest least-privilege config")
    u.add_argument("paths", nargs="+", help="MCP configs, tool lists, snapshots or directories")
    u.add_argument("--traces", action="append", required=True, metavar="FILE",
                   help="OTLP JSON / JSON Lines trace export (file or directory); repeatable")
    u.add_argument("-f", "--format", choices=["text", "md", "json"], default="text")
    u.add_argument("-o", "--output")
    u.add_argument("--fail-on-unused", choices=LEVELS + ["none"],
                   help="exit 1 if a granted tool at or above this level was never called")
    u.add_argument("--markdown-summary", metavar="FILE")
    live_opts(u)
    u.set_defaults(func=cmd_usage)

    r = sub.add_parser("report", help="HTML report for a security reviewer (capabilities, changes, "
                                      "approvals, snapshot hashes)")
    r.add_argument("current", help="this release: file, directory, snapshot or git:REF:PATH")
    r.add_argument("--baseline", help="previous release to compare with")
    r.add_argument("--policy", help="policy file whose [[accept]] entries form the approval log")
    r.add_argument("--fail-on", choices=LEVELS + ["none"])
    r.add_argument("--product", default="", help="product name shown in the title")
    r.add_argument("--release", default="", help="release/version label shown in the title")
    r.add_argument("-f", "--format", choices=["html", "json"], default="html")
    r.add_argument("-o", "--output")
    live_opts(r)
    r.set_defaults(func=cmd_report)

    sh = sub.add_parser("shell", help="interactive shell with guided prompts, Tab completion and "
                                      "history (also: capdiff with no arguments in a terminal)")
    sh.set_defaults(func=cmd_shell)
    return p


def cmd_shell(args) -> int:
    from .shell import run_shell
    return run_shell()


def main(argv=None) -> int:
    if argv is None and len(sys.argv) == 1 and sys.stdin.isatty() and sys.stdout.isatty():
        return cmd_shell(None)  # bare `capdiff` in a terminal opens the shell
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except (LoadError, PolicyError, UsageError) as exc:
        sys.stderr.write(f"capdiff: error: {exc}\n")
        return EXIT_ERROR


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
