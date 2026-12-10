"""capdiff command line."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from . import __version__
from .diff import diff_inventories
from .init import InitError, cmd_init
from .loader import LoadError, _iter_files, _read_structured, is_hidden, load, normalize_tool
from .policy import PolicyError, apply_policy, load_policy
from .report import (diff_json, diff_markdown, diff_text, inventory_markdown, inventory_text)
from .severity import LEVELS
from .usage import UsageError
from .attest import AttestError
from .lock import LockError

EXIT_OK, EXIT_GATE, EXIT_ERROR = 0, 1, 2


_experimental_noted: set[str] = set()


def experimental(name: str) -> None:
    """One stderr line for a feature outside the 1.x stability promise (docs/STABILITY.md)."""
    if name in _experimental_noted:
        return
    _experimental_noted.add(name)
    sys.stderr.write(f"capdiff: {name} is experimental and may change in any release (docs/STABILITY.md)\n")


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
            from .loader import live_client_servers
            servers.update(live_client_servers(data, f))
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
    notes: list[str] = []
    old, new = load(old_paths, missing_ok=True, notes=notes), load(new_paths)
    for note in notes:
        print(f"capdiff: note: {note}", file=sys.stderr)
    findings = diff_inventories(old, new, policy.get("rule"))
    if getattr(args, "llm_review", False):
        experimental("--llm-review")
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
        text = diff_text(active, accepted, fail_on, old_paths, new_paths, color=color,
                         policy_path=args.policy or "capdiff.toml")
    _write(text, args.output)
    if args.json_report:
        Path(args.json_report).write_text(diff_json(active, accepted, fail_on, old_paths, new_paths) + "\n",
                                          encoding="utf-8")
    if args.markdown_summary:
        Path(args.markdown_summary).open("a", encoding="utf-8").write(
            diff_markdown(active, accepted, fail_on, old_paths, new_paths))
    if getattr(args, "pr_comment", None):
        from .report import pr_comment_markdown
        Path(args.pr_comment).write_text(
            pr_comment_markdown(active, accepted, fail_on, report_url=args.report_url or "",
                                commit=args.commit or ""), encoding="utf-8")
    if fail_on != "none" and any(LEVELS.index(f.severity) >= LEVELS.index(fail_on) for f in active):
        return EXIT_GATE
    return EXIT_OK


def _release(args):
    """Load and evaluate a release the way report / attest do."""
    from .diff import Finding
    from .report import _verdict
    from .rules import check
    policy = load_policy(args.policy)
    fail_on = args.fail_on or policy.get("fail_on") or "high"
    cur_paths = [p.strip() for p in args.current.split(",")]
    current = load(cur_paths)
    if args.live:
        _add_live(current, cur_paths, args.timeout, sys.stderr)
    baseline, base_paths = None, []
    if args.baseline:
        base_paths = [p.strip() for p in args.baseline.split(",")]
        notes: list[str] = []
        baseline = load(base_paths, missing_ok=True, notes=notes)
        for note in notes:
            print(f"capdiff: note: {note}", file=sys.stderr)
        active, accepted = apply_policy(diff_inventories(baseline, current, policy.get("rule")), policy)
    else:
        active, accepted = apply_policy(check(current, policy.get("rule") or [], Finding), policy)
    usage = None
    if getattr(args, "traces", None):
        usage = _usage(current, args.traces, policy)
        cv, cv_acc = apply_policy(usage["call_findings"], policy)
        active, accepted = active + cv, accepted + cv_acc
    gated = baseline is not None or bool(policy.get("rule")) or bool(policy.get("call_rule") and usage)
    status, reason = _verdict(active, fail_on) if gated else ("n/a", "no baseline")
    return dict(policy=policy, fail_on=fail_on, current=current, cur_paths=cur_paths, baseline=baseline,
                base_paths=base_paths, active=active, accepted=accepted, usage=usage,
                status=status, reason=reason)


def _usage(inv, traces, policy):
    from .callrules import check as check_calls
    from .usage import analyze, read_spans, tool_calls
    calls = tool_calls(read_spans(traces))
    res = analyze(inv, calls)
    res["call_findings"], res["call_stats"] = check_calls(calls, policy.get("call_rule") or [])
    res["call_violations"] = [f.to_dict() for f in res["call_findings"]] if policy.get("call_rule") else None
    return res


def _statement(args, r, files=()):
    from .attest import build_statement
    return build_statement(r["current"], baseline=r["baseline"], active=r["active"], accepted=r["accepted"],
                           status=r["status"], reason=r["reason"], fail_on=r["fail_on"],
                           product=args.product, release=args.release, sources=r["cur_paths"],
                           files=files, usage=r["usage"])


def _write_attestation(args, r, files, out):
    from .attest import dump, envelope
    st = _statement(args, r, files)
    if getattr(args, "predicate_only", False):
        _write(dump(st["predicate"]), out)
        return
    _write(dump(envelope(st, args.sign_key) if args.sign_key else st), out)


def cmd_report(args) -> int:
    from .html_report import inventory_hash, render
    r = _release(args)
    if args.format == "json":
        from .flows import analyze
        from .report import _why
        usage = r["usage"]
        text = json.dumps({
            "schema": "capdiff/report@1",
            "tool": "capdiff", "version": __version__, "product": args.product, "release": args.release,
            "snapshot_sha256": inventory_hash(r["current"]),
            "baseline_sha256": inventory_hash(r["baseline"]) if r["baseline"] is not None else None,
            "result": r["status"], "reason": r["reason"], "fail_on": r["fail_on"],
            "toxic_flow": analyze(r["current"])["toxic_flow"],
            "findings": [f.to_dict() for f in r["active"]],
            "accepted": [dict(f.to_dict(), approval={k: str(v) for k, v in e.items()},
                              accept_reason=_why(e)) for f, e in r["accepted"]],
            **({"usage": {k: v for k, v in usage.items() if k != "call_findings"}} if usage else {}),
        }, indent=2, ensure_ascii=False, default=str) + "\n"
    else:
        attest_note = None
        if args.attest:
            attest_note = {"file": Path(args.attest).name, "signed": bool(args.sign_key)}
        text = render(r["current"], baseline=r["baseline"], active=r["active"], accepted=r["accepted"],
                      fail_on=r["fail_on"], product=args.product, release=args.release,
                      current_src=r["cur_paths"], baseline_src=r["base_paths"], usage=r["usage"],
                      attestation=attest_note)
    _write(text, args.output)
    if args.attest:
        _write_attestation(args, r, [args.output] if args.output else [], args.attest)
    return EXIT_OK


def cmd_attest(args) -> int:
    if args.predicate_only:
        experimental("attest --predicate-only (cosign / actions/attest)")
    r = _release(args)
    _write_attestation(args, r, args.subject or [], args.output)
    if args.output and not args.predicate_only:
        from .html_report import inventory_hash
        sys.stderr.write(f"capdiff: wrote {'signed' if args.sign_key else 'unsigned'} attestation {args.output} "
                         f"(snapshot {inventory_hash(r['current'])[:16]}..., gate {r['status']})\n")
    return EXIT_OK


def cmd_verify_attestation(args) -> int:
    from .attest import check_subjects, read, ssh_verify
    statement, env = read(args.attestation)
    pred = statement["predicate"]
    lines = [f"capdiff verify-attestation: {args.attestation}", ""]
    ok = True
    if env is not None and env.get("signatures"):
        if args.allowed_signers and args.identity:
            try:
                keys = ssh_verify(env, args.allowed_signers, args.identity)
                lines.append(f"Signature: OK, signed by '{args.identity}' "
                             f"({', '.join(k for k in keys if k) or 'key'})")
            except AttestError as exc:
                if "not found" in str(exc):
                    raise
                lines.append(f"Signature: INVALID ({exc})")
                ok = False
        elif args.skip_signature:
            lines.append("Signature: NOT CHECKED (--skip-signature)")
        else:
            raise AttestError("the attestation is signed: pass --allowed-signers FILE --identity NAME "
                              "(or --skip-signature to check contents only)")
    elif args.allowed_signers:
        lines.append("Signature: MISSING (the attestation is not signed)")
        ok = False
    else:
        lines.append("Signature: none (unsigned statement)")
    current = None
    if args.paths:
        current = load(args.paths)
        if args.live:
            _add_live(current, args.paths, args.timeout, sys.stderr)
    problems = check_subjects(statement, current, args.file or [])
    if current is None and not args.file:
        lines.append("Contents: not compared (pass the agent configs, and --file for attested files)")
    elif problems:
        ok = False
        lines += ["Contents: MISMATCH"] + [f"  - {p}" for p in problems]
    else:
        what = (["capability snapshot"] if current is not None else []) + [Path(f).name for f in args.file or []]
        lines.append(f"Contents: OK ({', '.join(what)} match)")
    g = pred.get("gate") or {}
    title = " ".join(x for x in (pred.get("product"), pred.get("release")) if x) or "(no product name)"
    lines += ["", f"Release:   {title}, attested {pred.get('created')} by capdiff "
                  f"{(pred.get('generator') or {}).get('version')}",
              f"Gate:      {g.get('result')} ({g.get('reason')})",
              f"Agent:     {pred['summary']['servers']} server(s), {pred['summary']['tools']} tool(s), "
              f"toxic flow: {'yes' if pred['summary'].get('toxic_flow') else 'no'}",
              f"Findings:  {len(pred.get('findings') or [])} open, {len(pred.get('approvals') or [])} approved"]
    lines += ["", f"Result: {'PASS' if ok else 'FAIL'}"]
    _write("\n".join(lines) + "\n", None)
    return EXIT_OK if ok else EXIT_GATE


def cmd_lock(args) -> int:
    from .lock import build_lock, dump, load_lock, verify
    inv = load(args.paths)
    if args.live:
        _add_live(inv, args.paths, args.timeout, sys.stderr)
    if not args.verify:
        lock = build_lock(inv)
        unknown = [n for n, s in lock["servers"].items() if not s["tools_known"] and not s.get("disabled")]
        _write(dump(lock), args.output)
        n = sum(len(s["tools"]) for s in lock["servers"].values())
        sys.stderr.write(f"capdiff: locked {n} tool(s) on {len(lock['servers'])} server(s)"
                         + (f" -> {args.output}" if args.output else "") + "\n")
        if unknown:
            sys.stderr.write(f"capdiff: warning: no tool list for {', '.join(unknown)}: only the launch "
                             "config is locked (use --live or add tools/list files)\n")
        return EXIT_OK
    policy = load_policy(args.policy)
    fail_on = args.fail_on or "high"
    active, accepted = apply_policy(verify(load_lock(args.verify), inv), policy)
    src = list(args.paths)
    if args.format == "json":
        text = diff_json(active, accepted, fail_on, [args.verify], src)
    elif args.format == "md":
        text = diff_markdown(active, accepted, fail_on, [args.verify], src, title="Agent lockfile check",
                             scope=f"Tool definitions of `{', '.join(src)}` against `{args.verify}`.")
    else:
        color = args.output is None and sys.stdout.isatty() and "NO_COLOR" not in os.environ
        text = diff_text(active, accepted, fail_on, [args.verify], src, color=color,
                         header=f"capdiff lock --verify {args.verify}: {', '.join(src)}",
                         empty="All tool definitions match the lockfile.")
    _write(text, args.output)
    if fail_on != "none" and any(LEVELS.index(f.severity) >= LEVELS.index(fail_on) for f in active):
        return EXIT_GATE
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
    from .usage import gate, render_markdown, render_text
    inv = load(args.paths)
    if args.live:
        _add_live(inv, args.paths, args.timeout, sys.stderr)
    policy = load_policy(args.policy)
    res = _usage(inv, args.traces, policy)
    cv_active, cv_accepted = apply_policy(res.pop("call_findings"), policy)
    res["call_violations"] = [f.to_dict() for f in cv_active] if policy.get("call_rule") else None
    res["call_accepted"] = [f.to_dict() for f, _ in cv_accepted]
    if args.format == "json":
        text = json.dumps(dict(res, schema="capdiff/usage@1", tool="capdiff", version=__version__,
                               traces=args.traces),
                          indent=2, ensure_ascii=False) + "\n"
    elif args.format == "md":
        text = render_markdown(res, args.traces)
    else:
        text = render_text(res, args.traces)
    _write(text, args.output)
    if args.markdown_summary:
        with Path(args.markdown_summary).open("a", encoding="utf-8") as fh:
            fh.write(render_markdown(res, args.traces))
    call_fail = args.fail_on or policy.get("fail_on") or "high"
    bad_calls = call_fail != "none" and any(
        LEVELS.index(v["severity"]) >= LEVELS.index(call_fail) for v in res["call_violations"] or [])
    return EXIT_GATE if gate(res, args.fail_on_unused) or bad_calls else EXIT_OK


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
                   help="[experimental] also ask a Claude model whether new or changed tool text steers the agent "
                        "(opt-in; needs capdiff[llm] and Anthropic credentials; sends tool metadata only)")
    d.add_argument("--llm-model", default="claude-opus-5-5", help="[experimental] model for --llm-review")
    d.add_argument("--json-report", metavar="FILE",
                   help="also write the JSON report (capdiff/diff@1) to FILE, whatever -f is")
    d.add_argument("--markdown-summary", metavar="FILE",
                   help="also append a Markdown report to FILE (e.g. $GITHUB_STEP_SUMMARY)")
    d.add_argument("--pr-comment", metavar="FILE",
                   help="also write a short pull request comment (verdict, top findings, accept snippet) "
                        "to FILE; post it with `python -m capdiff.ghcomment FILE`")
    d.add_argument("--report-url", metavar="URL", help="link to the full report, used in --pr-comment")
    d.add_argument("--commit", metavar="SHA", help="commit the comment refers to, used in --pr-comment")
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
    u.add_argument("--policy", help="policy file with [[call_rule]] entries: argument rules for tool calls")
    u.add_argument("--fail-on", choices=LEVELS + ["none"],
                   help="exit 1 if a call broke a [[call_rule]] at or above this level (default: high)")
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
    r.add_argument("--traces", action="append", metavar="FILE",
                   help="add runtime usage from OpenTelemetry traces (and check [[call_rule]] entries)")
    r.add_argument("--attest", metavar="FILE",
                   help="also write an in-toto attestation covering the snapshot and the report file")
    r.add_argument("--sign-key", metavar="KEY", help="sign the attestation with this SSH private key")
    live_opts(r)
    r.set_defaults(func=cmd_report)

    def release_opts(sp):
        sp.add_argument("current", help="this release: file, directory, snapshot or git:REF:PATH")
        sp.add_argument("--baseline", help="previous release to compare with")
        sp.add_argument("--policy", help="policy file ([[accept]] approvals, [[rule]], [[call_rule]])")
        sp.add_argument("--fail-on", choices=LEVELS + ["none"])
        sp.add_argument("--product", default="")
        sp.add_argument("--release", default="")
        sp.add_argument("--traces", action="append", metavar="FILE",
                        help="include runtime usage from OpenTelemetry traces")
        live_opts(sp)

    a = sub.add_parser("attest", help="write an in-toto attestation of the agent's capabilities "
                                      "(optionally SSH-signed, DSSE)")
    release_opts(a)
    a.add_argument("--subject", action="append", metavar="FILE",
                   help="also attest this file's SHA-256 (e.g. the HTML report); repeatable")
    a.add_argument("--sign-key", metavar="KEY", help="SSH private key for ssh-keygen -Y sign")
    a.add_argument("--predicate-only", action="store_true",
                   help="[experimental] print only the predicate, for cosign attest-blob or actions/attest")
    a.add_argument("-o", "--output")
    a.set_defaults(func=cmd_attest)

    va = sub.add_parser("verify-attestation", help="check an attestation's signature and that it "
                                                   "matches the agent configs")
    va.add_argument("attestation")
    va.add_argument("paths", nargs="*", help="agent configs / snapshot to recompute the snapshot hash from")
    va.add_argument("--file", action="append", metavar="FILE",
                    help="check this attested file's SHA-256 (e.g. the HTML report); repeatable")
    va.add_argument("--allowed-signers", metavar="FILE", help="ssh-keygen allowed_signers file")
    va.add_argument("--identity", help="signer identity in allowed_signers (e.g. release@acme.com)")
    va.add_argument("--skip-signature", action="store_true", help="check contents only")
    live_opts(va)
    va.set_defaults(func=cmd_verify_attestation)

    lk = sub.add_parser("lock", help="pin hashes of every tool's description and schema; "
                                     "--verify alarms when they change (rug pull)")
    lk.add_argument("paths", nargs="+", help="MCP configs, tool lists, snapshots or directories")
    lk.add_argument("--verify", metavar="LOCKFILE", help="compare with this lockfile instead of writing one")
    lk.add_argument("--policy", help="policy file with [[accept]] entries for reviewed changes")
    lk.add_argument("--fail-on", choices=LEVELS + ["none"],
                    help="with --verify: exit 1 on a mismatch at or above this level (default: high)")
    lk.add_argument("-f", "--format", choices=["text", "md", "json"], default="text")
    lk.add_argument("-o", "--output", help="lockfile to write (default: stdout), or report file")
    live_opts(lk)
    lk.set_defaults(func=cmd_lock)

    it = sub.add_parser("init", help="set up capdiff in this repository: capdiff.toml and a GitHub "
                                     "Actions workflow that checks every pull request",
                        description="Finds the agent configs in the current folder and writes "
                                    "capdiff.toml and .github/workflows/capdiff.yml. Existing files "
                                    "are left alone unless --force.")
    it.add_argument("paths", nargs="*", help="agent configs or folders to check (default: detected)")
    it.add_argument("--fail-on", choices=LEVELS + ["none"], default="high",
                    help="level that fails a pull request (default: high)")
    it.add_argument("--no-ci", action="store_true", help="do not write the GitHub Actions workflow")
    it.add_argument("--force", action="store_true", help="overwrite existing files")
    it.add_argument("--dry-run", action="store_true", help="print what would be written")
    it.set_defaults(func=cmd_init)

    sh = sub.add_parser("shell", help="[experimental] interactive shell with guided prompts, Tab completion and "
                                      "history (also: capdiff with no arguments in a terminal)")
    sh.set_defaults(func=cmd_shell)
    return p


def cmd_shell(args) -> int:
    from .shell import run_shell
    experimental("the interactive shell")
    return run_shell()


def main(argv=None) -> int:
    if argv is None and len(sys.argv) == 1 and sys.stdin.isatty() and sys.stdout.isatty():
        return cmd_shell(None)  # bare `capdiff` in a terminal opens the shell
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except (LoadError, PolicyError, UsageError, LockError, AttestError, InitError) as exc:
        sys.stderr.write(f"capdiff: error: {exc}\n")
        return EXIT_ERROR
    except KeyboardInterrupt:
        sys.stderr.write("capdiff: interrupted\n")
        return 130
    except BrokenPipeError:  # `capdiff inventory ... | head`
        return EXIT_OK
    except Exception as exc:  # never let a crash look like a failed gate (exit 1)
        if os.environ.get("CAPDIFF_DEBUG"):
            raise
        sys.stderr.write(
            f"capdiff: internal error: {type(exc).__name__}: {exc}\n"
            "This is a bug in capdiff, not in your config. Re-run with CAPDIFF_DEBUG=1 for the "
            "traceback and report it at https://github.com/yugavka/capdiff/issues\n")
        return EXIT_ERROR


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
