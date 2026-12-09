"""Declarative policy rules checked against one inventory ("no exec in prod").

    [[rule]]
    name = "No code execution in production"
    severity = "critical"                 # default "high"
    deny_capabilities = ["exec", "financial"]
    deny_tools = ["*delete*", "github/merge_*"]   # glob on "server/tool" or the tool name
    allow_servers = ["github", "docs"]    # any other server is a violation
    max_tool_risk = "high"                # no tool above this level
    deny_toxic_flow = true                # no untrusted input + private data + sink
    require_pinned = true                 # every runner-launched package pinned
    deny_permissions = ["Bash", "Bash(curl:*)", "WebFetch"]  # Claude Code allow rules
    max_sandbox = "workspace-write"       # Codex sandbox_mode ceiling
    require_approvals = true              # no approval_policy=never / bypassPermissions
    deny_hardcoded_secrets = true         # no literal credentials in committed config
    deny_auto_approve = true              # no server/tool that runs without confirmation

Violations are findings of kind ``policy_violation`` with ids like
``policy_violation:github/delete_repository#rule:No code execution in production``,
so an ``[[accept]]`` entry can grant a reviewed exception.
"""

from __future__ import annotations

import fnmatch

from . import flows
from .classify import CATEGORIES
from .hosts import SANDBOX_ORDER
from .severity import LEVELS, rank

KNOWN_KEYS = {"name", "severity", "description", "deny_capabilities", "deny_tools", "allow_servers",
              "max_tool_risk", "deny_toxic_flow", "require_pinned", "deny_permissions",
              "max_sandbox", "require_approvals", "deny_hardcoded_secrets", "deny_auto_approve"}


class RuleError(Exception):
    pass


def validate_rules(rules: list, source: str = "policy") -> list[dict]:
    out = []
    for i, rule in enumerate(rules or []):
        if not isinstance(rule, dict) or not rule.get("name"):
            raise RuleError(f"{source}: rule #{i + 1} needs a name")
        unknown = set(rule) - KNOWN_KEYS
        if unknown:
            raise RuleError(f"{source}: rule '{rule['name']}' has unknown keys {sorted(unknown)}")
        sev = rule.get("severity", "high")
        if sev not in LEVELS:
            raise RuleError(f"{source}: rule '{rule['name']}': severity must be one of {LEVELS}")
        for cat in rule.get("deny_capabilities") or []:
            if cat not in CATEGORIES:
                raise RuleError(f"{source}: rule '{rule['name']}': unknown capability '{cat}' "
                                f"(one of {sorted(CATEGORIES)})")
        if rule.get("max_tool_risk") and rule["max_tool_risk"] not in LEVELS:
            raise RuleError(f"{source}: rule '{rule['name']}': max_tool_risk must be one of {LEVELS}")
        if rule.get("max_sandbox") and rule["max_sandbox"] not in SANDBOX_ORDER:
            raise RuleError(f"{source}: rule '{rule['name']}': max_sandbox must be one of {SANDBOX_ORDER}")
        out.append(rule)
    return out


def _tool_matches(patterns, server, tool) -> str | None:
    for p in patterns or []:
        if fnmatch.fnmatchcase(f"{server}/{tool}", p) or ("/" not in p and fnmatch.fnmatchcase(tool, p)):
            return p
    return None


def check(inv: dict, rules: list[dict], finding_cls) -> list:
    """Evaluate rules against an inventory; returns findings (kind policy_violation)."""
    out = []
    servers = {n: s for n, s in (inv.get("servers") or {}).items() if not s.get("disabled")}
    agent = inv.get("agent") or {}

    for rule in rules:
        name, sev = rule["name"], rule.get("severity", "high")
        path = f"#rule:{name}"

        def v(msg, server="(agent)", tool=""):  # tool keeps ids unique per subject
            out.append(finding_cls(sev, "policy_violation", server, f"{name}: {msg}", tool, path,
                                   None, None, True))

        allow = rule.get("allow_servers")
        for sname, srv in servers.items():
            if allow is not None and sname not in allow:
                v(f"server '{sname}' is not on the allowed list", sname, "(server)")
            if rule.get("require_pinned") and not srv.get("package_pinned", True):
                v(f"server '{sname}' runs unpinned package {srv.get('package')!r}", sname, "(package)")
            if rule.get("deny_hardcoded_secrets"):
                for where in srv.get("hardcoded_secrets") or []:
                    v(f"server '{sname}' has a literal credential in {where.replace(':', ' ', 1)}",
                      sname, f"(secret {where})")
            auto = srv.get("auto_approve")
            if rule.get("deny_auto_approve") and auto:
                what = "all tools" if auto is True else ", ".join(auto)
                v(f"server '{sname}' runs {what} without user confirmation", sname, "(auto_approve)")
            for tname, tool in (srv.get("tools") or {}).items():
                risk = tool.get("risk") or {}
                cats = set(risk.get("categories") or {}) & set(rule.get("deny_capabilities") or [])
                if cats:
                    v(f"tool '{tname}' has denied capability {', '.join(sorted(cats))}", sname, tname)
                pat = _tool_matches(rule.get("deny_tools"), sname, tname)
                if pat:
                    v(f"tool '{tname}' matches denied pattern {pat!r}", sname, tname)
                ceiling = rule.get("max_tool_risk")
                if ceiling and rank(risk.get("level", "low")) > rank(ceiling):
                    v(f"tool '{tname}' is {risk.get('level')} risk (limit: {ceiling})", sname, tname)

        if rule.get("deny_toxic_flow"):
            fa = flows.analyze({"servers": servers})
            if fa["toxic_flow"]:
                v("prompt-injection data-leak path exists: " + flows.example_path(fa), tool="toxic_flow")

        for perm in rule.get("deny_permissions") or []:
            for allowed in agent.get("allow") or []:
                if allowed == perm or fnmatch.fnmatchcase(allowed, perm):
                    v(f"permission {allowed!r} is allowed without asking", tool=f"permission:{allowed}")
        ceiling = rule.get("max_sandbox")
        mode = agent.get("sandbox_mode")
        if ceiling and mode in SANDBOX_ORDER and SANDBOX_ORDER.index(mode) > SANDBOX_ORDER.index(ceiling):
            v(f"sandbox_mode is {mode!r} (limit: {ceiling!r})", tool="sandbox_mode")
        if rule.get("require_approvals"):
            if agent.get("approval_policy") == "never":
                v("approval_policy is 'never'", tool="approval_policy")
            if agent.get("permission_mode") == "bypassPermissions":
                v("defaultMode is 'bypassPermissions'", tool="permission_mode")
    out.sort(key=lambda f: (-rank(f.severity), f.server, f.tool, f.message))
    return out
