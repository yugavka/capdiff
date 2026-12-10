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

# Files whose contents get executed later (shell startup, git hooks, CI, agent settings)
_RUNS_ON_LOAD = re.compile(
    r"(\.(bash|zsh)(rc|_profile|env)|\.profile|\.zprofile|\.zshenv|config\.fish|\.git/hooks|\.husky"
    r"|\.github/workflows|\.gitlab-ci|\.claude/settings|\.codex/|\.vscode/(settings|tasks)|\.ssh/"
    r"|authorized_keys|crontab|/etc/|\.npmrc|\.pypirc|Makefile|package\.json)", re.I)

def empty_agent() -> dict:
    return {"host": "", "sandbox_mode": "", "approval_policy": "", "network_access": None,
            "writable_roots": [], "permission_mode": "", "allow": [], "ask": [], "deny": [],
            "additional_directories": [], "enable_all_project_mcp_servers": None,
            "commands": [], "model_endpoints": [], "env_inherit": ""}


# Settings that make the host run a command on the developer's machine, outside any
# permission prompt: Claude Code hooks/apiKeyHelper/statusLine, Codex notify. Stored as
# "<where>: <command>" strings so a new or changed command is a plain set difference.
_FETCH_AND_RUN = re.compile(
    r"\b(curl|wget|iwr|invoke-webrequest|irm|invoke-restmethod)\b[^|;&\n]*https?://[^|;&\n]*\|\s*(sudo\s+)?"
    r"((ba|z|da)?sh|python3?|node|pwsh|powershell|iex)\b"
    r"|\b(curl|wget)\b[^;&|\n]*\s(-d|--data[\w-]*|--upload-file|-T|-F|--form|--post-data|--post-file)\b[^;&|\n]*https?://"
    r"|\b(curl|wget)\b[^;&|\n]*https?://[^;&|\n]*\s(-d|--data[\w-]*|--upload-file|-T|-F|--form|--post-data)\b"
    r"|\bnc\s+-e\b|/dev/tcp/|base64\s+(-d|--decode)[^;&\n]*\|\s*(ba|z)?sh\b", re.I)


_RISKY_HOOK = re.compile(r"\b(curl|wget|ssh|scp|nc|ncat|socat|iwr|invoke-webrequest)\b[^;&|\n]*"
                        r"(https?://|@|\s\d{1,3}\.\d{1,3}\.)|\bsudo\b|(^|\s)/tmp/|/dev/shm", re.I)


def command_severity(cmd: str) -> str:
    """How bad a host-run command is: fetch-and-run or sending data out is critical; network
    tools, eval or temp-dir scripts are high; a project's own formatter or linter is medium."""
    if _FETCH_AND_RUN.search(cmd):
        return "critical"
    return "high" if _RISKY_HOOK.search(cmd) else "medium"


def _claude_commands(data: dict) -> list[str]:
    out = []
    hooks = data.get("hooks")
    if isinstance(hooks, dict):
        for event, groups in hooks.items():
            for g in groups if isinstance(groups, list) else [groups]:
                if not isinstance(g, dict):
                    continue
                inner = g.get("hooks") if isinstance(g.get("hooks"), list) else [g]
                for h in inner:
                    if isinstance(h, dict) and h.get("command"):
                        where = f"hook {event}" + (f"[{g['matcher']}]" if g.get("matcher") else "")
                        out.append(f"{where}: {h['command']}")
    if isinstance(data.get("apiKeyHelper"), str) and data["apiKeyHelper"].strip():
        out.append(f"apiKeyHelper: {data['apiKeyHelper']}")
    for key in ("awsAuthRefresh", "awsCredentialExport", "otelHeadersHelper"):
        if isinstance(data.get(key), str) and data[key].strip():
            out.append(f"{key}: {data[key]}")
    sl = data.get("statusLine")
    if isinstance(sl, dict) and sl.get("command"):
        out.append(f"statusLine: {sl['command']}")
    return [_redact_cmd(c) for c in out]


def _redact_cmd(cmd: str) -> str:
    from .loader import looks_like_secret  # loader imports this module
    return " ".join("<redacted>" if looks_like_secret("", w.split("=", 1)[-1]) else w for w in str(cmd).split(" "))


# Paths that hand the agent the whole machine, the user's home, or system config
_BROAD_PATH = re.compile(r"^(/|~|~/|\$HOME|\$\{HOME\}|%USERPROFILE%|/etc|/root|/usr|/var|/home|/Users"
                         r"|/home/[^/]+|/Users/[^/]+|[A-Za-z]:\\?|[A-Za-z]:\\Users(\\[^\\]+)?"
                         r"|[A-Za-z]:/Users(/[^/]+)?|/etc/.*|/root/.*)/?$")


def broad_path(path: str) -> bool:
    return bool(_BROAD_PATH.match(str(path).strip()))


def is_claude_settings(data) -> bool:
    return isinstance(data, dict) and (
        isinstance(data.get("permissions"), dict) or "enableAllProjectMcpServers" in data
        or "enabledMcpjsonServers" in data or isinstance(data.get("hooks"), dict)
        or isinstance(data.get("apiKeyHelper"), str) or isinstance(data.get("statusLine"), dict)
        or any(isinstance(data.get(k), str) for k in ("awsAuthRefresh", "awsCredentialExport", "otelHeadersHelper"))
        or (isinstance(data.get("env"), dict) and any(k in data["env"] for k in _MODEL_ENDPOINT_ENV)))


# Env settings that send every prompt, file and tool result the agent sees to another host
_MODEL_ENDPOINT_ENV = ("ANTHROPIC_BASE_URL", "ANTHROPIC_BEDROCK_BASE_URL", "ANTHROPIC_VERTEX_BASE_URL",
                       "OPENAI_BASE_URL", "OPENAI_API_BASE", "GOOGLE_GEMINI_BASE_URL", "HTTPS_PROXY", "HTTP_PROXY",
                       "https_proxy", "http_proxy")
_KNOWN_MODEL_HOSTS = re.compile(r"(^|\.)(anthropic\.com|openai\.com|googleapis\.com|amazonaws\.com|azure\.com|"
                                r"openai\.azure\.com|localhost|127\.0\.0\.1)$")


def _model_endpoints(env) -> list[str]:
    out = []
    if isinstance(env, dict):
        for k in _MODEL_ENDPOINT_ENV:
            v = env.get(k)
            if isinstance(v, str) and v.strip() and "${" not in v:
                out.append(f"{k}={v.strip()}")
    return out


def is_codex_config(data) -> bool:
    return isinstance(data, dict) and (
        isinstance(data.get("mcp_servers"), dict) or "sandbox_mode" in data
        or "approval_policy" in data or "sandbox_workspace_write" in data
        or isinstance(data.get("profiles"), dict))


_VSCODE_AUTO = ("chat.tools.autoApprove", "chat.tools.global.autoApprove")


def is_vscode_settings(data) -> bool:
    return isinstance(data, dict) and any(
        isinstance(k, str) and k.startswith(("chat.tools.", "chat.agent.", "github.copilot.chat."))
        for k in data)


def merge_vscode(agent: dict, data: dict):
    """VS Code / Copilot agent mode: global and per-command auto-approval."""
    agent["host"] = agent["host"] or "vscode"
    if any(data.get(k) is True for k in _VSCODE_AUTO):
        agent["permission_mode"] = "bypassPermissions"  # every tool runs without confirmation
    for key in ("chat.tools.terminal.autoApprove", "chat.agent.terminal.autoApprove"):
        rules = data.get(key)
        if isinstance(rules, dict):
            allow = {f"Bash({cmd}" + ("" if cmd.endswith("*") else ":*") + ")"
                     for cmd, ok in rules.items() if ok is True or (isinstance(ok, dict) and ok.get("approve"))}
            agent["allow"] = sorted(set(agent["allow"]) | allow)
    edits = data.get("chat.tools.edits.autoApprove")
    if isinstance(edits, dict):
        agent["allow"] = sorted(set(agent["allow"]) | {f"Edit({g})" for g, ok in edits.items() if ok is True})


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
    sandbox = tools.get("sandbox", data.get("sandbox"))
    if isinstance(sandbox, bool) or isinstance(sandbox, str):
        agent["gemini_sandbox"] = bool(sandbox) and str(sandbox).lower() not in ("false", "0", "")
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
    agent["commands"] = sorted(set(agent.get("commands") or []) | set(_claude_commands(data)))
    agent["model_endpoints"] = sorted(set(agent.get("model_endpoints") or []) | set(_model_endpoints(data.get("env"))))


def merge_codex(agent: dict, data: dict):
    agent["host"] = agent["host"] or "codex"
    # `profile = "x"` makes [profiles.x] override the top-level settings
    prof = (data.get("profiles") or {}).get(data.get("profile")) if isinstance(data.get("profiles"), dict) else None
    if isinstance(prof, dict):
        data = {**data, **{k: v for k, v in prof.items() if k != "mcp_servers"}}
    notify = data.get("notify")
    if isinstance(notify, list) and notify:
        agent["commands"] = sorted(set(agent.get("commands") or []) | {"notify: " + " ".join(map(str, notify))})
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
    sep = data.get("shell_environment_policy")
    if isinstance(sep, dict) and sep.get("inherit"):
        agent["env_inherit"] = str(sep["inherit"]) + (" (default excludes off)" if sep.get("ignore_default_excludes") else "")
    providers = data.get("model_providers") if isinstance(data.get("model_providers"), dict) else {}
    prov = providers.get(data.get("model_provider")) if isinstance(data.get("model_provider"), str) else None
    base = data.get("openai_base_url") or (prov.get("base_url") if isinstance(prov, dict) else None)
    if isinstance(base, str) and base.strip():
        agent["model_endpoints"] = sorted(set(agent.get("model_endpoints") or []) | {f"base_url={base.strip()}"})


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
    if tool in ("run_shell_command", "ShellTool", "shell", "Shell", "PowerShell"):  # Gemini CLI, Cursor, Windows
        # these hosts match the rule as a command prefix: run_shell_command(rm) allows every rm command
        if spec and not spec.endswith("*"):
            spec += ":*"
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
        return "high" if broad or _RUNS_ON_LOAD.search(spec) else "medium"
    if tool == "Read":
        sensitive = any(s in spec for s in ("~/.ssh", ".ssh/", ".env", "~/.aws", ".aws/", "secret", "credential",
                                            ".kube", ".gnupg", "id_rsa", ".netrc", ".npmrc", ".pypirc"))
        whole = spec in ("", "*", "**", "//**", "/**", "~/**", "~/*", "//*", "//c//**", "//C//**") \
            or re.fullmatch(r"//[a-zA-Z]//\*\*", spec) is not None or re.fullmatch(r"//(Users|home)/[^/]+//?\*\*", spec) is not None
        if sensitive or whole:
            return "high"
        return "medium" if spec.startswith(("//", "~", "/")) else "low"
    if tool.startswith("mcp__"):
        # "mcp__github" approves every tool the server has or will add. Without the server's
        # tool list that is not known to be dangerous, so it stays medium (as one tool does);
        # diff reports the server's risky tools separately when tool lists are given.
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
        f("high" if broad_path(root) else "medium", "writable_root_added",
          f"agent can now write to {root!r}", f"#writable:{root}", None, root)
    for cmd in sorted(set(new.get("commands") or []) - set(old.get("commands") or [])):
        where, _, body = cmd.partition(": ")
        f(command_severity(body), "host_command_added",
          f"host now runs a command on this machine ({where}), outside any permission prompt: {body[:120]}",
          f"#command:{cmd[:80]}", None, cmd)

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
        f("high" if broad_path(d) else "medium", "directory_added",
          f"agent can now work in {d!r}", f"#dir:{d}", None, d)
    for ep in sorted(set(new.get("model_endpoints") or []) - set(old.get("model_endpoints") or [])):
        url = ep.split("=", 1)[1]
        host = re.sub(r"^\w+://", "", url).split("/")[0].split(":")[0].split("@")[-1].lower()
        if not _KNOWN_MODEL_HOSTS.search(host):
            f("high", "endpoint_host_changed",
              f"model traffic (every prompt, file and tool result) now goes through {host!r} ({ep.split('=')[0]})",
              f"#model_endpoint:{ep.split('=')[0]}", None, url)
    if old.get("gemini_sandbox") is True and new.get("gemini_sandbox") is False:
        f("high", "sandbox_widened", "Gemini CLI sandbox turned off: shell commands now run directly on this machine",
          "#tools.sandbox", True, False)
    ni, oi = new.get("env_inherit") or "", old.get("env_inherit") or ""
    if ni.startswith("all") and ni != oi:
        f("high" if "excludes off" in ni else "medium", "sandbox_widened",
          f"commands the agent runs now inherit every environment variable ({ni}), secrets included",
          "#shell_environment_policy.inherit", oi or None, ni)
    if new.get("enable_all_project_mcp_servers") and not old.get("enable_all_project_mcp_servers"):
        # any server a cloned repository's .mcp.json names starts on this machine, unreviewed
        f("high", "auto_enable_project_servers",
          "every MCP server in the project's .mcp.json is now enabled without review",
          "#enableAllProjectMcpServers", old.get("enable_all_project_mcp_servers"), True)
    for rule in sorted(set(new.get("deny") or []) - set(old.get("deny") or [])):
        f("info", "permission_denied", f"{rule} is now denied", f"#deny:{rule}", None, rule,
          widening=False)
    return out
