"""`capdiff init`: set capdiff up in a repository in one step.

Finds the agent configs in the current folder, checks that capdiff can read them, and
writes a commented ``capdiff.toml`` and ``.github/workflows/capdiff.yml`` (a pull-request
gate using the capdiff GitHub Action). Existing files are never overwritten without
``--force``.
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

from .loader import LoadError, load


class InitError(Exception):
    pass


# Files an agent's tools are usually configured in, relative to the repository root.
CONFIG_CANDIDATES = (
    ".mcp.json", "mcp.json", ".cursor/mcp.json", ".cursor/cli.json", ".cursor/hooks.json",
    ".vscode/mcp.json", ".vscode/settings.json", ".claude/settings.json", ".codex/config.toml",
    "claude_desktop_config.json", ".gemini/settings.json", "mcp_config.json", ".devin/mcp_config.json",
    ".zed/settings.json", ".continue/config.yaml", ".continue/config.json", ".continue/mcpServers/",
    "docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml",
)
# Python agent code (LangChain MultiServerMCPClient, OpenAI Agents SDK) is found by content
_PY_SKIP = {".git", "node_modules", ".venv", "venv", "env", "__pycache__", "site-packages", ".tox", "dist",
            "build", "tests", "test", "examples", "docs"}
_PY_MAX_FILES = 2000

POLICY_TEMPLATE = """\
# capdiff policy: what fails a pull request, and which changes were reviewed.
# Reference: https://github.com/yugavka/capdiff#policy-accepting-reviewed-changes

# A pull request fails when it adds a change at or above this level that is not
# accepted below: critical | high | medium | low | info | none
fail_on = "{fail_on}"

# Findings below this confidence are shown but never fail the build: low | medium | high
min_confidence = "medium"

# Kinds of change nobody needs to review here (the part of an id before the colon).
# ignore_kinds = ["description_changed"]

# Servers you do not ship, such as local playgrounds (shell-style patterns).
# ignore_servers = ["playground-*"]

# A reviewed change. Copy the id from the "id:" line capdiff prints for the finding.
# [[accept]]
# id = "tool_added:github/create_issue"
# reason = "the triage bot files issues"
# approved_by = "you@example.com"
# date = 2026-12-10
# ticket = "SEC-1"

# A standing rule, checked on every version (capdiff check), not only on changes.
# [[rule]]
# name = "No code execution"
# deny_capabilities = ["exec"]
"""

WORKFLOW_TEMPLATE = """\
# Fails a pull request that widens what the AI agent can do (new tools, servers, scopes,
# unpinned packages, poisoned descriptions) unless the change is accepted in {policy}.
# Written by `capdiff init`; see https://github.com/yugavka/capdiff#github-actions
name: capdiff
on:
  pull_request:
permissions:
  contents: read
  pull-requests: write    # one summary comment per PR, updated on each push (comment: false turns it off)
jobs:
  capdiff:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0          # capdiff reads the configs as they are on the base branch
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"
      - uses: yugavka/capdiff@{action_ref}  # pin a tag (@v{version}) or a commit SHA to stay put
        with:
          path: {paths}
          fail-on: {fail_on}
          policy: {policy}
"""


def _git_toplevel() -> Path | None:
    try:
        out = subprocess.run(["git", "rev-parse", "--show-toplevel"], capture_output=True, text=True)
    except FileNotFoundError:
        return None
    return Path(out.stdout.strip()) if out.returncode == 0 else None


# Looked for below the root when the root has no config (plugins/x/.mcp.json, examples/...)
SUBFOLDER_FILES = (".mcp.json", ".cursor/mcp.json", ".vscode/mcp.json", ".claude/settings.json",
                   ".gemini/settings.json", ".codex/config.toml", "claude_desktop_config.json")
_SUB_SKIP = {".git", "node_modules", ".venv", "venv", "__pycache__", "site-packages", ".tox", "dist",
             "build", "vendor", "target", "test", "tests", "testdata", "fixtures", "__fixtures__",
             "__tests__", "spec"}
_SUB_MAX_DEPTH = 4


def action_ref(version: str) -> str:
    """The Action tag a new workflow should use: the major tag (v0, v1), or the exact tag for a
    release candidate, whose major tag does not exist yet (v1 is created by 1.0.0)."""
    return f"v{version}" if "rc" in version else "v" + version.split(".")[0]


def detect_configs(root: Path) -> list[str]:
    found = [c for c in CONFIG_CANDIDATES if (root / c).is_dir() if c.endswith("/")] \
        + [c for c in CONFIG_CANDIDATES if not c.endswith("/") and (root / c).is_file()]
    found.sort(key=CONFIG_CANDIDATES.index)
    if not found:
        found = _subfolder_configs(root)
    return found + _python_agents(root)


def _subfolder_configs(root: Path) -> list[str]:
    out = []
    for dirpath, dirnames, _ in os.walk(root):
        rel = Path(dirpath).relative_to(root)
        depth = len(rel.parts)
        dirnames[:] = sorted(d for d in dirnames if d not in _SUB_SKIP
                             and (not d.startswith(".") or d in (".cursor", ".vscode", ".claude", ".gemini", ".codex")))
        if depth >= _SUB_MAX_DEPTH:
            dirnames[:] = []
        if depth == 0 or rel.parts[0].startswith("."):
            continue
        out += [(rel / name).as_posix() for name in SUBFOLDER_FILES if (Path(dirpath) / name).is_file()]
    return [p for p in sorted(set(out)) if not _empty_file(root / p)]


def _empty_file(path: Path) -> bool:
    """A subfolder file that is unreadable or holds nothing to check (a docs example with a theme)."""
    try:
        return _empty(load([str(path)]))
    except LoadError:
        return False  # reported as "skipped" by the caller


def _empty(inv: dict) -> bool:
    agent = {k: v for k, v in (inv.get("agent") or {}).items() if k != "host"}
    return not inv.get("servers") and not any(v not in (None, "", [], {}) for v in agent.values())


def _readable(paths: list[str], out) -> list[str]:
    readable = []
    for p in paths:
        try:
            load([p])
            readable.append(p)
        except LoadError as exc:
            print(f"  skipped {p}: {exc}", file=out)
    return readable


def _python_agents(root: Path) -> list[str]:
    from .pyagents import mentions_mcp
    out, seen = [], 0
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in _PY_SKIP and not d.startswith("."))
        for fn in sorted(filenames):
            if not fn.endswith(".py") or fn.startswith("test_"):
                continue
            seen += 1
            if seen > _PY_MAX_FILES:
                return out
            p = Path(dirpath) / fn
            try:
                if mentions_mcp(p.read_text(encoding="utf-8", errors="replace")):
                    out.append(p.relative_to(root).as_posix())
            except OSError:
                continue
    return out


def _summary(inv: dict) -> tuple[int, int, int]:
    servers = inv.get("servers") or {}
    tools = sum(len(s.get("tools") or {}) for s in servers.values())
    unknown = sum(1 for s in servers.values() if not s.get("tools_known"))
    return len(servers), tools, unknown


def cmd_init(args) -> int:
    from . import __version__

    root = _git_toplevel()
    in_git = root is not None
    root = root or Path.cwd()
    cwd = Path.cwd().resolve()
    out = sys.stdout

    if args.paths:
        paths = []
        for p in args.paths:
            full = (cwd / p).resolve()
            if not full.exists():
                raise InitError(f"{p}: no such file or directory")
            try:
                paths.append(full.relative_to(root.resolve()).as_posix() + ("/" if full.is_dir() else ""))
            except ValueError as exc:
                raise InitError(f"{p} is outside the repository at {root}") from exc
    else:
        paths = detect_configs(root)
        if not paths:
            raise InitError(
                "no agent config found in " + str(root) + " (looked for " + ", ".join(CONFIG_CANDIDATES)
                + ", and Python files that configure MCP servers). Pass the files or folders to check, e.g. `capdiff init agent/` or "
                "`capdiff init config/mcp.json tools/`")

    old = os.getcwd()
    try:
        os.chdir(root)
        if not args.paths:  # a detected file that holds no agent config (e.g. editor-only settings)
            readable = _readable(paths, out)
            if any(p in CONFIG_CANDIDATES for p in paths) and (not readable or _empty(load(readable))):
                # the root files are not agent configs, or hold nothing to check yet (a theme)
                sub = _readable(_subfolder_configs(root), out)
                readable += [p for p in sub if p not in readable]
            if not readable:
                raise InitError("none of the detected files is an agent config capdiff can read; "
                                "pass the files or folders to check")
            paths = readable
        try:
            inv = load(paths)
        except LoadError as exc:
            raise InitError(f"capdiff cannot read the config yet: {exc}") from exc
    finally:
        os.chdir(old)

    n_servers, n_tools, n_unknown = _summary(inv)
    joined = ",".join(paths)
    policy_rel = "capdiff.toml"
    files = {policy_rel: POLICY_TEMPLATE.format(fail_on=args.fail_on)}
    if not args.no_ci:
        files[".github/workflows/capdiff.yml"] = WORKFLOW_TEMPLATE.format(
            paths=joined, fail_on=args.fail_on, policy=policy_rel, version=__version__,
            action_ref=action_ref(__version__))

    print(f"Agent config: {joined}  ({n_servers} server(s), {n_tools} tool(s) known)", file=out)
    written, skipped = [], []
    for rel, text in files.items():
        target = root / rel
        if target.exists() and not args.force:
            skipped.append(rel)
            continue
        if args.dry_run:
            print(f"\n--- {rel} (dry run, not written) ---\n{text}", file=out)
            continue
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")
        written.append(rel)
    for rel in written:
        print(f"  wrote   {rel}", file=out)
    for rel in skipped:
        print(f"  kept    {rel} (already exists; --force overwrites it)", file=out)

    steps = [f"capdiff inventory {' '.join(paths)}    # what the agent can do today, with risk levels"]
    if n_unknown:
        steps.append(
            f"Optional: {n_unknown} server(s) have no tool list, so capdiff only sees how they are launched. "
            "To diff their tools too, commit a snapshot: "
            f"capdiff snapshot {' '.join(paths)} --live -o agent.capdiff.json "
            "(--live starts the configured servers) and add agent.capdiff.json to `path:` in the workflow")
    if not args.no_ci:
        steps.append("commit capdiff.toml and .github/workflows/capdiff.yml; every pull request that "
                     "widens the agent's capabilities now fails until the change is accepted in capdiff.toml")
    if not in_git:
        steps.append("this folder is not a git repository: the workflow and git:REF:PATH need one")
    print("\nNext:", file=out)
    for i, step in enumerate(steps, 1):
        print(f"  {i}. {step}", file=out)
    return 0
