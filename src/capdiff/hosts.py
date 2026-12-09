"""Agent host settings: Claude Code permissions and Codex sandbox/approval config.

These settings decide what the agent may do *without asking*, so loosening
them is a capability change just like adding a tool.
"""

from __future__ import annotations

import fnmatch
import re

from .severity import rank

SANDBOX_ORDER = ["read-only", "workspace-write", "danger-full-access"]
CLAUDE_MODES = {"default": 0, "plan": 0, "acceptEdits": 1, "auto": 2, "bypassPermissions": 3}

_DANGEROUS_CMDS = {"curl", "wget", "ssh", "scp", "nc", "ncat", "rm", "sudo", "docker", "kubectl",
                   "aws", "gcloud", "az", "terraform", "psql", "mysql", "python", "python3", "node",
                   "bash", "sh", "zsh", "eval", "chmod", "chown", "dd", "git push", "npm publish",
                   "pip", "npx", "uvx", "env", "printenv", "cat"}


# Commands that only inspect state (an allow rule for them is low risk)
_READ_ONLY_CMD = re.compile(
    r"^(git (status|log|diff|show|branch|rev-parse|ls-files|blame|remote -v)|ls|pwd|wc|echo|which|whoami|"
    r"date|sort|uniq|grep|rg|tree|du|df|file|stat|"
    r"[\w.-]+ (--version|-v|--help)|(npm|pnpm|yarn|bun) (ls|list|outdated|--version)|"
    r"Get-ChildItem|Get-Location|Select-String)$")


_INTERPRETERS = {"node", "python", "python3", "py", "tsx", "ts-node", "ruby", "php", "bash", "sh", "pwsh"}


def empty_agent() -> dict:
    return {"host": "", "sandbox_mode": "", "approval_policy": "", "network_access": None,
            "writable_roots": [], "permission_mode": "", "allow": [], "ask": [], "deny": [],
            "additional_directories": [], "enable_all_project_mcp_servers": None}


def is_claude_settings(data) -> bool:
    return isinstance(data, dict) and (
        isinstance(data.get("permissions"), dict) or "enableAllProjectMcpServers" in data
        or "enabledMcpjsonServers" in data)


def is_codex_config(data) -> bool:
    return isinstance(data, dict) and (
        isinstance(data.get("mcp_servers"), dict) or "sandbox_mode" in data
        or "approval_policy" in data or "sandbox_workspace_write" in data)


def is_gemini_settings(data) -> bool:
    if not isinstance(data, dict):
        return False
    tools = data.get("tools")
    if isinstance(tools, dict) and any(k in tools for k in ("allowed", "exclude", "core", "sandbox",
                                                              "confirmationRequired")):
        return True
    if any(k in data for k in ("allowedTools", "coreTools", "excludeTools")):
        return True
    general = data.get("general")
    return isinstance(general, dict) and "defaultApprovalMode" in general


def merge_gemini(agent: dict, data: dict):
    agent["host"] = agent["host"] or "gemini-cli"
    tools = data.get("tools") if isinstance(data.get("tools"), dict) else {}
    allow = list(tools.get("allowed") or []) + list(data.get("allowedTools") or [])
    deny = list(tools.get("exclude") or []) + list(data.get("excludeTools") or [])
    agent["allow"] = sorted(set(agent["allow"]) | {str(x) for x in allow})
    agent["deny"] = sorted(set(agent["deny"]) | {str(x) for x in deny})
    mode = (data.get("general") or {}).get("defaultApprovalMode") if isinstance(data.get("general"), dict) else None
    if mode:
        agent["permission_mode"] = {"auto_edit": "acceptEdits", "yolo": "bypassPermissions"}.get(mode, mode)


def merge_claude(agent: dict, data: dict):
    agent["host"] = agent["host"] or "claude-code"
    perms = data.get("permissions") or {}
    for key in ("allow", "ask", "deny"):
        agent[key] = sorted(set(agent[key]) | {str(x) for x in perms.get(key) or []})
    agent["additional_directories"] = sorted(
        set(agent["additional_directories"]) | set(perms.get("additionalDirectories") or []))
    if perms.get("defaultMode"):
        agent["permission_mode"] = perms["defaultMode"]
    if "enableAllProjectMcpServers" in data:
        agent["enable_all_project_mcp_servers"] = bool(data["enableAllProjectMcpServers"])


def merge_codex(agent: dict, data: dict):
    agent["host"] = agent["host"] or "codex"
    if data.get("sandbox_mode"):
        agent["sandbox_mode"] = str(data["sandbox_mode"])
    policy = data.get("approval_policy")
    if isinstance(policy, dict):
        agent["approval_policy"] = "granular"
    elif policy:
        agent["approval_policy"] = str(policy)
    ws = data.get("sandbox_workspace_write") or {}
    if "network_access" in ws:
        agent["network_access"] = bool(ws["network_access"])
    agent["writable_roots"] = sorted(set(agent["writable_roots"]) | set(ws.get("writable_roots") or []))


def codex_server_to_mcp(cfg: dict) -> dict:
    """Translate a Codex [mcp_servers.<id>] table to the common MCP config shape."""
    out = {k: cfg[k] for k in ("command", "args", "env", "url") if k in cfg}
    headers = dict(cfg.get("http_headers") or {})
    for name in (cfg.get("env_http_headers") or {}):
        headers[name] = "${" + str(cfg["env_http_headers"][name]) + "}"
    if cfg.get("bearer_token_env_var"):
        headers["Authorization"] = "Bearer ${" + cfg["bearer_token_env_var"] + "}"
    if headers:
        out["headers"] = headers
    if cfg.get("enabled") is False:
        out["disabled"] = True
    if cfg.get("enabled_tools") is not None:
        out["enabled_tools"] = list(cfg["enabled_tools"])
    if cfg.get("disabled_tools"):
        out["disabled_tools"] = list(cfg["disabled_tools"])
    # approval_mode "approve" runs the tool without asking the user
    if cfg.get("default_tools_approval_mode") == "approve":
        out["autoApprove"] = True
    else:
        per_tool = sorted(t for t, c in (cfg.get("tools") or {}).items()
                          if isinstance(c, dict) and c.get("approval_mode") == "approve")
        if per_tool:
            out["autoApprove"] = per_tool
    return out


def denied_by_claude(server: str, tool: str, deny: list[str]) -> bool:
    for rule in deny:
        if rule in (f"mcp__{server}", f"mcp__{server}__*", f"mcp__{server}__{tool}"):
            return True
        if rule.startswith("mcp__") and fnmatch.fnmatchcase(f"mcp__{server}__{tool}", rule):
            return True
    return False


# ---------------------------------------------------------------------------
# severity of individual permission rules


def rule_severity(rule: str) -> str:
    """How much an *allow* rule (no prompt) widens what the agent does unattended."""
    m = re.match(r"^(\w+)(?:\((.*)\))?$", rule.strip())
    if not m:
        return "medium"
    tool, spec = m.group(1), (m.group(2) or "").strip()
    if tool in ("run_shell_command", "ShellTool", "shell", "PowerShell"):  # Gemini CLI, Windows
        tool = "Bash"
    if tool in ("write_file", "replace", "WriteFileTool", "EditTool"):
        tool = "Edit"
    if tool in ("web_fetch", "WebFetchTool"):
        tool = "WebFetch"
    if tool == "Bash":
        if spec in ("", "*", ":*"):
            return "critical"
        cmd = spec.split(":")[0].strip().rstrip("*").strip()
        first = cmd.split()[0] if cmd else ""
        if _READ_ONLY_CMD.match(cmd) and not re.search(r"[;&|`$><]", spec):
            return "low"
        if not re.search(r"(^|[\s:])\*$", spec):  # one exact command line (no trailing wildcard)
            return "medium" if re.search(r"(\|\s*(ba|z)?sh\b|rm -rf|sudo|curl|wget|ssh)", spec) else "low"
        words = cmd.split()
        # a project script run by an interpreter (`node tools/x.js *`), not inline code (`node -e`)
        if first in _INTERPRETERS and len(words) >= 3 and words[1] == "-m":  # python -m py_compile *
            return "medium"
        if first in _INTERPRETERS and len(words) >= 2 and not words[1].startswith("-") \
                and re.search(r"[\\/]|\.(m?[jt]s|py|sh|rb|ps1)$", words[1]):
            return "medium"
        if first in ("bun", "deno", "uv", "poetry", "pnpm", "yarn", "npm") and len(words) >= 2 \
                and words[1] in ("run", "test", "exec") and len(words) >= 3:
            return "medium"
        # a named tool through a runner (`npx tsc *`), not any package (`npx:*`)
        if first in ("npx", "pnpx", "bunx", "uvx") and len(words) >= 2 and not words[1].startswith("-"):
            return "medium"
        if cmd in _DANGEROUS_CMDS or first in _DANGEROUS_CMDS:
            return "high"
        if _READ_ONLY_CMD.match(cmd) and not re.search(r"[;&|`$><]", spec):
            return "low"
        return "medium"
    if tool == "WebSearch":
        return "medium"
    if tool in ("Glob", "Grep", "LS", "TodoWrite", "Task", "ExitPlanMode"):
        return "low"
    if tool in ("WebFetch",):
        return "medium" if spec.startswith("domain:") and "*" not in spec else "high"
    if tool in ("Edit", "Write", "MultiEdit", "NotebookEdit"):
        broad = spec in ("", "*", "**", "/**", "~/**", "//**")
        return "high" if broad else "medium"
    if tool == "Read":
        sensitive = any(s in spec for s in ("~/.ssh", ".ssh/", ".env", "~/.aws", ".aws/", "secret", "credential",
                                            ".kube", ".gnupg", "id_rsa", ".netrc", ".npmrc", ".pypirc"))
        whole = spec in ("", "*", "**", "//**", "/**", "~/**", "~/*", "//*", "//c//**", "//C//**") \
            or re.fullmatch(r"//[a-zA-Z]//\*\*", spec) is not None or re.fullmatch(r"//(Users|home)/[^/]+//?\*\*", spec) is not None
        if sensitive or whole:
            return "high"
        return "medium" if spec.startswith(("//", "~", "/")) else "low"
    if tool.startswith("mcp__"):
        return "medium"
    return "medium"


def diff_agent(old: dict, new: dict, finding_cls) -> list:
    """Findings for loosened host settings. finding_cls is diff.Finding."""
    old, new = old or empty_agent(), new or empty_agent()
    out = []

    def f(sev, kind, msg, path, o=None, n=None, widening=True):
        out.append(finding_cls(sev, kind, "(agent)", msg, "", path, o, n, widening))

    os_, ns = old.get("sandbox_mode"), new.get("sandbox_mode")
    if ns and ns in SANDBOX_ORDER and (not os_ or os_ not in SANDBOX_ORDER
                                       or SANDBOX_ORDER.index(ns) > SANDBOX_ORDER.index(os_)):
        if os_ or ns != "read-only":
            # unset -> workspace-write is Codex's usual setup for a trusted project, not a real widening
            sev = "critical" if ns == "danger-full-access" else ("medium" if not os_ else "high")
            f(sev, "sandbox_widened",
              f"sandbox widened from {os_ or 'default'!r} to {ns!r}", "#sandbox_mode", os_, ns)
    if new.get("approval_policy") == "never" and old.get("approval_policy") != "never":
        f("high", "approvals_disabled", "agent no longer asks before running commands "
          "(approval_policy = never)", "#approval_policy", old.get("approval_policy"), "never")
    if new.get("network_access") and not old.get("network_access"):
        f("high", "sandbox_network_enabled", "sandboxed commands can now reach the network",
          "#network_access", old.get("network_access"), True)
    for root in sorted(set(new.get("writable_roots") or []) - set(old.get("writable_roots") or [])):
        f("medium", "writable_root_added", f"agent can now write to {root!r}", f"#writable:{root}", None, root)

    om, nm = old.get("permission_mode") or "default", new.get("permission_mode") or "default"
    if CLAUDE_MODES.get(nm, 0) > CLAUDE_MODES.get(om, 0):
        f({1: "medium", 2: "high", 3: "critical"}[CLAUDE_MODES[nm]], "permission_mode_loosened",
          f"default permission mode changed from {om!r} to {nm!r}", "#permission_mode", om, nm)
    for rule in sorted(set(new.get("allow") or []) - set(old.get("allow") or [])):
        f(rule_severity(rule), "permission_allowed",
          f"agent may now use {rule} without asking", f"#allow:{rule}", None, rule)
    for rule in sorted(set(old.get("deny") or []) - set(new.get("deny") or [])):
        sev = rule_severity(rule)
        f(sev if rank(sev) >= rank("medium") else "medium", "deny_rule_removed",
          f"{rule} is no longer denied", f"#deny:{rule}", rule, None)
    for d in sorted(set(new.get("additional_directories") or []) - set(old.get("additional_directories") or [])):
        f("medium", "directory_added", f"agent can now work in {d!r}", f"#dir:{d}", None, d)
    if new.get("enable_all_project_mcp_servers") and not old.get("enable_all_project_mcp_servers"):
        f("medium", "auto_enable_project_servers",
          "every MCP server in the project's .mcp.json is now enabled without review",
          "#enableAllProjectMcpServers", old.get("enable_all_project_mcp_servers"), True)
    for rule in sorted(set(new.get("deny") or []) - set(old.get("deny") or [])):
        f("info", "permission_denied", f"{rule} is now denied", f"#deny:{rule}", None, rule,
          widening=False)
    return out
