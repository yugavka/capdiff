"""Load agent configuration and tool definitions into a normalized inventory.

Supported inputs (JSON, or YAML when PyYAML is installed):
  * MCP client configs: {"mcpServers": {...}} (Claude Desktop, Cursor, Claude Code)
    or {"servers": {...}} (VS Code).
  * MCP tools/list results: {"tools": [...]} or a JSON-RPC response {"result": {"tools": [...]}}.
  * Bare tool lists in MCP, Anthropic ({"input_schema"}) or OpenAI
    ({"type": "function", "function": {...}}) format.
  * A capdiff inventory produced by `capdiff snapshot`.
  * A directory: every *.json / *.yaml / *.yml file in it (recursively).
  * "git:REF:PATH": PATH as it was at git revision REF.

Tool files are attached to the server whose name matches the file stem
(e.g. tools/github.json -> server "github"), or to the server named by a
top-level "server" key in the file.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import tarfile
import tempfile
from pathlib import Path

from . import hosts
from .classify import classify_tool

INVENTORY_SCHEMA = "capdiff/inventory@1"

_SECRET_ENV = re.compile(r"(TOKEN|SECRET|PASSWORD|PASSWD|API_?KEY|PRIVATE|CREDENTIAL|AUTH|DATABASE_URL|DSN|COOKIE)", re.I)
_RUNNERS = {"npx", "pnpx", "bunx", "uvx", "pipx", "docker", "podman", "deno", "uv"}


class LoadError(Exception):
    pass


# ---------------------------------------------------------------------------
# file reading


def _read_structured(path: Path):
    text = path.read_text(encoding="utf-8")
    if path.suffix.lower() == ".toml":
        import tomllib
        try:
            return tomllib.loads(text)
        except tomllib.TOMLDecodeError as exc:
            raise LoadError(f"{path}: invalid TOML ({exc})") from exc
    if path.suffix.lower() in (".yaml", ".yml"):
        try:
            import yaml  # type: ignore
        except ImportError as exc:  # pragma: no cover
            raise LoadError(f"{path}: install PyYAML to read YAML files") from exc
        return yaml.safe_load(text)
    try:
        return json.loads(text)
    except json.JSONDecodeError as exc:
        raise LoadError(f"{path}: invalid JSON ({exc})") from exc


def _iter_files(path: Path):
    if path.is_dir():
        for p in sorted(path.rglob("*")):
            if p.is_file() and p.suffix.lower() in (".json", ".yaml", ".yml", ".toml"):
                yield p
    elif path.is_file():
        yield path
    else:
        raise LoadError(f"{path}: no such file or directory")


# ---------------------------------------------------------------------------
# normalization


def _package_of(command: str, args: list[str]) -> str | None:
    """Best-effort package reference for servers launched through a runner."""
    base = os.path.basename(command or "")
    if base not in _RUNNERS:
        return None
    for arg in args:
        if arg.startswith("-") or arg in ("run", "x", "tool", "--"):
            continue
        return arg
    return None


def package_is_pinned(package: str | None, command: str = "") -> bool:
    """True when a runner-launched package reference names an exact version."""
    if not package or package.startswith(("/", ".")):
        return True
    runner = os.path.basename(command or "")
    if runner in ("docker", "podman"):
        if "@sha256:" in package:
            return True
        last = package.rsplit("/", 1)[-1]
        return ":" in last and last.rsplit(":", 1)[1] not in ("", "latest")
    name = package[1:] if package.startswith("@") else package  # npm scope
    for sep in ("==", "@"):
        if sep in name:
            version = name.split(sep, 1)[1]
            return bool(re.match(r"^v?\d", version))
    return False


def _fs_paths(args: list[str]) -> list[str]:
    out = []
    for a in args:
        if a.startswith("-") or "://" in a:
            continue
        if a.startswith(("/", "~", "./", "../")) or re.match(r"^[A-Za-z]:\\", a) or a in (".", ".."):
            out.append(a)
    return out


def normalize_server(name: str, cfg: dict) -> dict:
    cfg = cfg or {}
    command = cfg.get("command") or ""
    args = [str(a) for a in cfg.get("args") or []]
    url = cfg.get("url") or cfg.get("serverUrl") or ""
    transport = cfg.get("type") or cfg.get("transport") or ("http" if url else "stdio")
    env = cfg.get("env") or {}
    headers = cfg.get("headers") or {}
    package = _package_of(command, args)
    scopes = cfg.get("scopes") or (cfg.get("oauth") or {}).get("scopes") or []
    if isinstance(scopes, str):
        scopes = scopes.split()
    return {
        "transport": transport,
        "command": command,
        "args": args,
        "url": url,
        "package": package,
        "package_pinned": package_is_pinned(package, command),
        "env_keys": sorted(env.keys()),
        "secret_env_keys": sorted(k for k in env if _SECRET_ENV.search(k)),
        "header_keys": sorted(headers.keys()),
        "secret_header_keys": sorted(k for k in headers if _SECRET_ENV.search(k)),
        "fs_paths": _fs_paths(args),
        "scopes": sorted(str(s) for s in scopes),
        "disabled": bool(cfg.get("disabled", False)),
        "enabled_tools": cfg.get("enabled_tools"),
        "disabled_tools": sorted(cfg.get("disabled_tools") or []),
        "tools": {},
        "tools_known": False,
    }


def _empty_server() -> dict:
    s = normalize_server("", {})
    s["transport"] = "unknown"
    return s


def normalize_tool(raw: dict) -> tuple[str, dict]:
    if raw.get("type") == "function" and isinstance(raw.get("function"), dict):
        raw = raw["function"]  # OpenAI chat-completions format
    name = raw.get("name")
    if not name:
        raise LoadError(f"tool without a name: {str(raw)[:80]}")
    schema = (raw.get("inputSchema") or raw.get("input_schema") or raw.get("parameters")
              or {"type": "object", "properties": {}})
    annotations = raw.get("annotations") or {}
    description = raw.get("description") or ""
    tool = {
        "description": description,
        "input_schema": schema,
        "annotations": annotations,
        "risk": classify_tool(name, description, schema, annotations),
    }
    return name, tool


def _looks_like_tool(item) -> bool:
    return isinstance(item, dict) and (
        "name" in item or (item.get("type") == "function" and "function" in item))


def is_hidden(server: str, srv: dict, tool: str, agent: dict | None) -> bool:
    """True when the host config hides this tool from the agent."""
    enabled = srv.get("enabled_tools")
    if enabled is not None and tool not in enabled:
        return True
    if tool in (srv.get("disabled_tools") or []):
        return True
    return hosts.denied_by_claude(server, tool, (agent or {}).get("deny") or [])


class Inventory:
    """Mutable builder for the normalized inventory."""

    def __init__(self):
        self.servers: dict[str, dict] = {}
        self.sources: list[str] = []
        self.agent = hosts.empty_agent()

    def server(self, name: str) -> dict:
        if name not in self.servers:
            self.servers[name] = _empty_server()
        return self.servers[name]

    def add_config(self, servers: dict, source: str):
        for name, cfg in (servers or {}).items():
            existing = self.servers.get(name)
            norm = normalize_server(name, cfg)
            if existing:
                norm["tools"] = existing["tools"]
                norm["tools_known"] = existing["tools_known"]
            self.servers[name] = norm
        self.sources.append(source)

    def add_tools(self, server: str, tools: list, source: str):
        srv = self.server(server)
        for raw in tools:
            name, tool = normalize_tool(raw)
            srv["tools"][name] = tool
        srv["tools_known"] = True
        self.sources.append(source)

    def add_inventory(self, data: dict, source: str):
        for name, srv in (data.get("servers") or {}).items():
            base = _empty_server()
            base.update(srv)
            # re-classify so that older snapshots get current heuristics
            for tname, tool in (base.get("tools") or {}).items():
                tool["risk"] = classify_tool(tname, tool.get("description", ""),
                                             tool.get("input_schema"), tool.get("annotations"))
            self.servers[name] = base
        if data.get("agent"):
            self.agent.update(data["agent"])
        self.sources.append(source)

    def _hidden(self, server: str, srv: dict, tool: str) -> bool:
        return is_hidden(server, srv, tool, self.agent)

    def to_dict(self) -> dict:
        servers = {}
        for name in sorted(self.servers):
            srv = dict(self.servers[name])
            hidden = sorted(t for t in srv["tools"] if self._hidden(name, srv, t))
            srv["tools"] = {t: srv["tools"][t] for t in sorted(srv["tools"]) if t not in hidden}
            if hidden:
                srv["filtered_tools"] = hidden
            servers[name] = srv
        out = {"schema": INVENTORY_SCHEMA, "servers": servers}
        if self.agent.get("host"):
            out["agent"] = self.agent
        return out


def _ingest(inv: Inventory, data, path: Path):
    source = str(path)
    stem = path.stem
    if isinstance(data, dict) and data.get("schema") == INVENTORY_SCHEMA:
        inv.add_inventory(data, source)
        return
    if isinstance(data, dict) and isinstance(data.get("result"), dict):
        data = data["result"]  # JSON-RPC envelope
    if isinstance(data, dict):
        consumed = False
        if hosts.is_codex_config(data):
            servers = {n: hosts.codex_server_to_mcp(c) for n, c in (data.get("mcp_servers") or {}).items()}
            if servers:
                inv.add_config(servers, source)
            hosts.merge_codex(inv.agent, data)
            consumed = True
        if hosts.is_claude_settings(data):
            hosts.merge_claude(inv.agent, data)
            consumed = True
        for key in ("mcpServers", "servers"):
            if isinstance(data.get(key), dict):
                inv.add_config(data[key], source)
                consumed = True
        tools = data.get("tools")
        if isinstance(tools, list):
            inv.add_tools(data.get("server") or stem, tools, source)
            consumed = True
        elif isinstance(tools, dict):  # {"server": [tools]}
            for server, items in tools.items():
                inv.add_tools(server, items or [], source)
            consumed = True
        if consumed:
            return
    if isinstance(data, list) and all(_looks_like_tool(i) for i in data):
        inv.add_tools(stem, data, source)
        return
    raise LoadError(f"{path}: not a recognized MCP config, tool list or capdiff inventory")


def _git_checkout(spec: str) -> tuple[Path, tempfile.TemporaryDirectory]:
    try:
        _, ref, rel = spec.split(":", 2)
    except ValueError as exc:
        raise LoadError(f"bad git spec '{spec}', expected git:REF:PATH") from exc
    tmp = tempfile.TemporaryDirectory(prefix="capdiff-")
    try:
        toplevel = subprocess.run(["git", "rev-parse", "--show-toplevel"], capture_output=True,
                                  text=True, check=True).stdout.strip()
        prefix = os.path.relpath(os.getcwd(), toplevel)
        full = os.path.normpath(os.path.join(prefix, rel)) if prefix != "." else os.path.normpath(rel)
        proc = subprocess.run(["git", "-C", toplevel, "archive", "--format=tar", ref, "--", full],
                              capture_output=True, check=True)
    except subprocess.CalledProcessError as exc:
        tmp.cleanup()
        msg = exc.stderr.decode() if isinstance(exc.stderr, bytes) else exc.stderr
        raise LoadError(f"{spec}: git failed: {(msg or '').strip()}") from exc
    tar_path = Path(tmp.name) / "snapshot.tar"
    tar_path.write_bytes(proc.stdout)
    with tarfile.open(tar_path) as tar:
        tar.extractall(Path(tmp.name) / "tree", filter="data")
    return Path(tmp.name) / "tree" / full, tmp


def load(paths: list[str]) -> dict:
    """Load one or more paths into a single normalized inventory dict."""
    inv = Inventory()
    temps = []
    try:
        for spec in paths:
            if spec.startswith("git:"):
                path, tmp = _git_checkout(spec)
                temps.append(tmp)
            else:
                path = Path(spec)
            files = list(_iter_files(path))
            # configs first, so that tool files can attach to configured servers
            loaded = [(f, _read_structured(f)) for f in files]
            loaded.sort(key=lambda fd: 0 if isinstance(fd[1], dict) and (
                "mcpServers" in fd[1] or "servers" in fd[1] or "mcp_servers" in fd[1]) else 1)
            recognized = 0
            for f, data in loaded:
                if data is None:
                    continue
                try:
                    _ingest(inv, data, f)
                    recognized += 1
                except LoadError:
                    if not path.is_dir():
                        raise
                    # directories may hold unrelated JSON (package.json, ...): skip it
            if path.is_dir() and not recognized:
                raise LoadError(f"{spec}: no MCP configs or tool lists found")
    finally:
        for tmp in temps:
            tmp.cleanup()
    return inv.to_dict()
