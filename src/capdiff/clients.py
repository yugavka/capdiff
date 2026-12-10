"""Agent clients whose config is not the plain ``{"mcpServers": {...}}`` shape.

Each reader turns a client's own format into the common MCP server shape that
``loader.normalize_server`` takes, plus host settings for ``hosts.diff_agent``:

* Zed: ``context_servers`` and ``agent.tool_permissions`` / ``agent.profiles`` in
  ``settings.json`` (https://zed.dev/docs/ai/mcp, https://zed.dev/docs/ai/tool-permissions)
* Continue: ``mcpServers`` *lists* in ``config.yaml`` and ``.continue/mcpServers/*.yaml``,
  legacy ``experimental.modelContextProtocolServers`` in ``config.json``
  (https://docs.continue.dev/customize/deep-dives/mcp)
* Cursor CLI: ``permissions.allow/deny`` with ``Shell()``, ``Read()``, ``Write()``,
  ``WebFetch()``, ``Mcp(server:tool)`` in ``.cursor/cli.json`` / ``~/.cursor/cli-config.json``
* Docker Compose: services that run an MCP server, read as the equivalent ``docker run``
"""

from __future__ import annotations

import re
from pathlib import Path

# ---------------------------------------------------------------------------
# Zed


def is_zed_settings(data, path: Path | None = None) -> bool:
    if not isinstance(data, dict):
        return False
    if isinstance(data.get("context_servers"), dict):
        return True
    agent = data.get("agent")
    return isinstance(agent, dict) and any(
        k in agent for k in ("tool_permissions", "always_allow_tool_actions", "profiles", "default_profile"))


def zed_server_to_mcp(cfg) -> dict | None:
    if not isinstance(cfg, dict):
        return None
    out: dict = {}
    cmd = cfg.get("command")
    if isinstance(cmd, dict):  # older Zed: "command": {"path": ..., "args": [...], "env": {...}}
        out["command"] = cmd.get("path") or ""
        out["args"] = cmd.get("args") or []
        if isinstance(cmd.get("env"), dict):
            out["env"] = cmd["env"]
    elif isinstance(cmd, str):
        out["command"] = cmd
    for k in ("args", "env", "url", "headers"):
        if k in cfg and cfg[k] is not None:
            out[k] = cfg[k]
    if cfg.get("enabled") is False:
        out["disabled"] = True
    if not out.get("command") and not out.get("url") and (cfg.get("source") == "extension"
                                                         or isinstance(cfg.get("settings"), dict)):
        # provided by a Zed extension: the extension decides how it starts
        out["command"] = "zed-extension"
        settings = cfg.get("settings") if isinstance(cfg.get("settings"), dict) else {}
        out["env"] = {str(k): v for k, v in settings.items() if isinstance(v, (str, int, float, bool))}
    return out


# Zed's built-in agent tools, as the permission names capdiff scores (hosts.rule_severity)
_ZED_TOOLS = {"terminal": "Bash", "edit_file": "Edit", "write_file": "Edit", "delete_path": "Edit",
              "move_path": "Edit", "copy_path": "Edit", "create_directory": "Edit", "fetch": "WebFetch",
              "search_web": "WebSearch", "read_file": "Read"}
_REGEX_META = set(".^$*+?{}[]()|\\")


def _zed_pattern_rule(tool: str, pattern: str) -> str:
    """A Zed regex rule as a capdiff permission rule: its literal command prefix, or the whole tool."""
    p = pattern.strip()
    anchored = p.startswith("^") or p.startswith("\\A")
    p = p.lstrip("^").removeprefix("\\A")
    lit = []
    i = 0
    while i < len(p):
        c = p[i]
        if c == "\\" and i + 1 < len(p):
            nxt = p[i + 1]
            if nxt == "s":
                lit.append(" ")
                i += 2
                if i < len(p) and p[i] in "+*":
                    i += 1
                continue
            if nxt in _REGEX_META or nxt in "-/ ":
                lit.append(nxt)
                i += 2
                continue
            break
        if c in _REGEX_META:
            break
        lit.append(c)
        i += 1
    prefix = "".join(lit).strip()
    exact = anchored and p[i:] in ("$", "\\z", "\\Z")  # unanchored at the end, "^git" also allows "git push"
    if tool == "Bash":
        # Zed checks each sub-command of a chain (a && b) on its own, so a literal start still
        # names the command; a pattern with no literal start (".*", "\\w+") allows every command
        if not prefix:
            return "Bash"
        return f"Bash({prefix})" if exact else f"Bash({prefix}:*)"
    return f"{tool}({prefix or '**'}{'' if exact else '**'})" if tool in ("Edit", "Read") else f"{tool}({pattern})"


def merge_zed(agent: dict, data: dict) -> tuple[dict, dict]:
    """Host settings into ``agent``; returns (servers, per-server overrides) for the loader."""
    agent["host"] = agent["host"] or "zed"
    servers = {}
    for name, cfg in (data.get("context_servers") or {}).items():
        conv = zed_server_to_mcp(cfg)
        if conv is not None:
            servers[str(name)] = conv
    overrides: dict[str, dict] = {}
    a = data.get("agent") if isinstance(data.get("agent"), dict) else {}
    if a.get("always_allow_tool_actions") is True:
        agent["permission_mode"] = "bypassPermissions"
    tp = a.get("tool_permissions") if isinstance(a.get("tool_permissions"), dict) else {}
    if tp.get("default") == "allow":
        agent["permission_mode"] = "bypassPermissions"
    allow, deny = set(agent["allow"]), set(agent["deny"])
    for tname, rule in (tp.get("tools") or {}).items():
        if not isinstance(rule, dict):
            continue
        tname = str(tname)
        if tname.startswith("mcp:"):
            _, _, rest = tname.partition(":")
            server, _, tool = rest.partition(":")
            if rule.get("default") == "allow":
                o = overrides.setdefault(server, {})
                o.setdefault("autoApprove", []).append(tool or "*")
            elif rule.get("default") == "deny":
                deny.add(f"mcp__{server}__{tool}" if tool else f"mcp__{server}")
            continue
        cap = _ZED_TOOLS.get(tname, tname)
        if rule.get("default") == "allow":
            allow.add(cap)
        elif rule.get("default") == "deny":
            deny.add(cap)
        for key, bucket in (("always_allow", allow), ("always_deny", deny)):
            for item in rule.get(key) or []:
                pat = item.get("pattern") if isinstance(item, dict) else item
                if isinstance(pat, str):
                    bucket.add(_zed_pattern_rule(cap, pat))
    agent["allow"], agent["deny"] = sorted(allow), sorted(deny)
    # the profile in use decides which MCP tools the agent sees
    profiles = a.get("profiles") if isinstance(a.get("profiles"), dict) else {}
    prof = profiles.get(a.get("default_profile") or "write")
    if isinstance(prof, dict):
        all_on = prof.get("enable_all_context_servers", True) is not False
        for server, sc in (prof.get("context_servers") or {}).items():
            tools = sc.get("tools") if isinstance(sc, dict) else None
            if not isinstance(tools, dict):
                continue
            o = overrides.setdefault(str(server), {})
            o["disabledTools"] = sorted(str(t) for t, on in tools.items() if on is False)
            if not all_on:
                o["enabled_tools"] = sorted(str(t) for t, on in tools.items() if on is True)
        if not all_on:
            for server in servers:
                if server not in (prof.get("context_servers") or {}):
                    overrides.setdefault(server, {})["disabled"] = True
    for server, o in overrides.items():
        if server in servers:
            servers[server].update(o)
    return servers, overrides


# ---------------------------------------------------------------------------
# Continue


def is_continue_config(data) -> bool:
    if not isinstance(data, dict):
        return False
    if isinstance(data.get("mcpServers"), list):
        return True
    exp = data.get("experimental")
    return isinstance(exp, dict) and isinstance(exp.get("modelContextProtocolServers"), list)


def _continue_name(entry: dict, i: int) -> str:
    name = entry.get("name") or entry.get("uses")
    if not name:
        tr = entry.get("transport") if isinstance(entry.get("transport"), dict) else entry
        args = [str(a) for a in tr.get("args") or [] if not str(a).startswith("-")]
        name = (args[0] if args else tr.get("url") or tr.get("command") or f"server-{i}")
    return str(name)


def continue_servers(data: dict) -> dict:
    out = {}
    entries = data.get("mcpServers") if isinstance(data.get("mcpServers"), list) else []
    legacy = (data.get("experimental") or {}).get("modelContextProtocolServers") \
        if isinstance(data.get("experimental"), dict) else None
    for i, entry in enumerate(list(entries) + list(legacy or [])):
        if not isinstance(entry, dict):
            continue
        name = _continue_name(entry, i)
        if isinstance(entry.get("transport"), dict):  # legacy config.json
            entry = {**entry["transport"], **{k: v for k, v in entry.items() if k != "transport"}}
        if entry.get("uses"):
            # a block from the Continue Hub: its content lives there and changes there
            ref = str(entry["uses"])
            cfg = {"command": "continue-hub", "args": [ref], "hub_block": ref}
            if isinstance(entry.get("with"), dict):
                cfg["env"] = entry["with"]
        else:
            cfg = {k: entry[k] for k in ("command", "args", "env", "url", "cwd") if entry.get(k) is not None}
            ro = entry.get("requestOptions") if isinstance(entry.get("requestOptions"), dict) else {}
            if isinstance(ro.get("headers"), dict):
                cfg["headers"] = ro["headers"]
            t = entry.get("type")
            if t:
                cfg["type"] = {"streamable-http": "http", "websocket": "ws"}.get(str(t), str(t))
        while name in out:
            name += "_"
        out[name] = cfg
    return out


# ---------------------------------------------------------------------------
# Cursor CLI


_CURSOR_RULE = re.compile(r"^(Shell|Read|Write|WebFetch|Mcp)\((.*)\)$")


def is_cursor_cli(data, path: Path | None = None) -> bool:
    if not isinstance(data, dict) or not isinstance(data.get("permissions"), dict):
        return False
    if path is not None and path.name in ("cli.json", "cli-config.json") and path.parent.name == ".cursor":
        return True
    rules = list(data["permissions"].get("allow") or []) + list(data["permissions"].get("deny") or [])
    return any(isinstance(r, str) and r.startswith(("Shell(", "Mcp(")) for r in rules)


def cursor_rule(rule: str) -> str:
    """A Cursor CLI permission token as a capdiff (Claude Code style) rule."""
    m = _CURSOR_RULE.match(str(rule).strip())
    if not m:
        return str(rule)
    kind, spec = m.group(1), m.group(2).strip()
    if kind == "Mcp":
        server, _, tool = spec.partition(":")
        return f"mcp__{server or '*'}__{tool or '*'}"
    if kind == "Write":
        return f"Edit({spec})"
    if kind == "WebFetch":
        return "WebFetch" if spec in ("", "*") else f"WebFetch(domain:{spec})"
    return f"{kind}({spec})"


def cursor_settings(data: dict) -> dict:
    perms = data["permissions"]
    return {"permissions": {k: [cursor_rule(r) for r in perms.get(k) or [] if isinstance(r, str)]
                            for k in ("allow", "deny")}}


# ---------------------------------------------------------------------------
# Docker Compose


_MCP_WORD = re.compile(r"(^|[^a-z0-9])mcp([^a-z0-9]|$)|mcp[-_]?server|server[-_]mcp", re.I)


def is_compose(data, path: Path | None = None) -> bool:
    if not isinstance(data, dict) or not isinstance(data.get("services"), dict):
        return False
    return any(isinstance(s, dict) and ("image" in s or "build" in s) for s in data["services"].values())


def _looks_mcp(name: str, svc: dict) -> bool:
    cmd = svc.get("command")
    cmd = " ".join(map(str, cmd)) if isinstance(cmd, list) else str(cmd or "")
    labels = svc.get("labels")
    label_text = " ".join(labels) if isinstance(labels, list) else " ".join(map(str, (labels or {}).keys())) \
        if isinstance(labels, dict) else ""
    return any(_MCP_WORD.search(x) for x in (name, str(svc.get("image") or ""), cmd, label_text))


def compose_servers(data: dict) -> dict:
    """MCP-looking services as ``docker run`` launches, so pinning and container checks apply."""
    out = {}
    for name, svc in (data.get("services") or {}).items():
        if not isinstance(svc, dict) or not _looks_mcp(str(name), svc):
            continue
        args = ["run"]
        for vol in svc.get("volumes") or []:
            if isinstance(vol, dict):
                src = vol.get("source")
                if src and vol.get("type", "bind") == "bind":
                    args += ["-v", f"{src}:{vol.get('target', '')}" + (":ro" if vol.get("read_only") else "")]
            elif isinstance(vol, str) and (vol.startswith(("/", "~", ".", "$")) or re.match(r"^[A-Za-z]:\\", vol)):
                args += ["-v", vol]  # named volumes (data:/data) stay inside Docker
        nm = svc.get("network_mode")
        if isinstance(nm, str):
            args.append(f"--network={nm}")
        if svc.get("privileged") is True:
            args.append("--privileged")
        for cap in svc.get("cap_add") or []:
            args.append(f"--cap-add={cap}")
        for key, flag in (("pid", "--pid"), ("ipc", "--ipc"), ("userns_mode", "--userns")):
            if isinstance(svc.get(key), str):
                args.append(f"{flag}={svc[key]}")
        for opt in svc.get("security_opt") or []:
            args.append(f"--security-opt={opt}")
        for dev in svc.get("devices") or []:
            args += ["--device", str(dev)]
        for p in svc.get("ports") or []:
            args += ["-p", str(p) if not isinstance(p, dict) else f"{p.get('published', '')}:{p.get('target', '')}"]
        if svc.get("image"):
            args.append(str(svc["image"]))
        env = svc.get("environment")
        if isinstance(env, list):
            env = dict(str(e).split("=", 1) if "=" in str(e) else (str(e), "${" + str(e) + "}") for e in env)
        cfg = {"command": "docker", "args": args}
        if isinstance(env, dict):
            cfg["env"] = {str(k): ("" if v is None else v) for k, v in env.items()}
        out[str(name)] = cfg
    return out
