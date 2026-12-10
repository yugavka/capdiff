"""MCP servers configured in Python agent code, read statically (the code is never run).

* LangChain / LangGraph: ``MultiServerMCPClient({...})`` from ``langchain-mcp-adapters``
  (https://github.com/langchain-ai/langchain-mcp-adapters)
* OpenAI Agents SDK: ``MCPServerStdio(params=...)``, ``MCPServerSse``,
  ``MCPServerStreamableHttp``, ``HostedMCPTool(tool_config=...)`` and
  ``create_static_tool_filter(allowed_tool_names=..., blocked_tool_names=...)``
  (https://openai.github.io/openai-agents-python/mcp/)

Values that are only known at run time (``os.environ["X"]``, ``f"Bearer {token}"``, a
variable) become ``${...}`` references, which capdiff treats like ``${VAR}`` in a JSON
config: a reference, never a literal secret. Dicts and lists bound to a name in the same
file are followed.
"""

from __future__ import annotations

import ast
import re
from urllib.parse import urlsplit

MARKERS = ("MultiServerMCPClient", "MCPServerStdio", "MCPServerSse", "MCPServerStreamableHttp",
           "HostedMCPTool")
_MARKER_RE = re.compile(r"\b(" + "|".join(MARKERS) + r")\b")


def mentions_mcp(text: str) -> bool:
    return bool(_MARKER_RE.search(text))


class _Eval:
    """Best-effort literal evaluation with run-time values as ``${...}`` references."""

    def __init__(self, tree: ast.AST):
        self.names: dict[str, ast.AST] = {}
        for node in ast.walk(tree):
            if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
                self.names[node.targets[0].id] = node.value
            elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.value is not None:
                self.names[node.target.id] = node.value

    def __call__(self, node, depth: int = 0):
        if depth > 20:
            return "${?}"
        ev = lambda n: self(n, depth + 1)  # noqa: E731
        if isinstance(node, ast.Constant):
            return node.value
        if isinstance(node, ast.Dict):
            out = {}
            for k, v in zip(node.keys, node.values):
                if k is None:  # **other
                    merged = ev(v)
                    if isinstance(merged, dict):
                        out.update(merged)
                    continue
                out[str(ev(k))] = ev(v)
            return out
        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            out = []
            for e in node.elts:
                if isinstance(e, ast.Starred):
                    val = ev(e.value)
                    out.extend(val if isinstance(val, list) else [val])
                else:
                    out.append(ev(e))
            return out
        if isinstance(node, ast.JoinedStr):
            parts = []
            for v in node.values:
                if isinstance(v, ast.Constant):
                    parts.append(str(v.value))
                elif isinstance(v, ast.FormattedValue):
                    parts.append("${" + _src(v.value) + "}")
            return "".join(parts)
        if isinstance(node, ast.Name):
            if node.id in self.names and node.id not in getattr(self, "_seen", set()):
                self._seen = getattr(self, "_seen", set()) | {node.id}
                try:
                    val = ev(self.names[node.id])
                finally:
                    self._seen = self._seen - {node.id}
                return val
            return "${" + node.id + "}"
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            left, right = ev(node.left), ev(node.right)
            if isinstance(left, list) and isinstance(right, list):
                return left + right
            return f"{left}{right}"
        if isinstance(node, ast.Call):
            fn = _src(node.func)
            # os.environ.get("X"), os.getenv("X"), environ.get("X", default)
            if fn.endswith(("environ.get", "getenv")) and node.args and isinstance(node.args[0], ast.Constant):
                return "${" + str(node.args[0].value) + "}"
            if fn in ("dict",):
                return {kw.arg: ev(kw.value) for kw in node.keywords if kw.arg}
            if fn in ("str", "Path", "pathlib.Path") and node.args:
                val = ev(node.args[0])
                return val if isinstance(val, str) else "${" + _src(node) + "}"
            if fn.endswith("Params"):  # MCPServerStdioParams(command=..., args=...)
                return {kw.arg: ev(kw.value) for kw in node.keywords if kw.arg}
            return "${" + _src(node) + "}"
        if isinstance(node, ast.Subscript):
            base = _src(node.value)
            if base.endswith("environ") and isinstance(node.slice, ast.Constant):
                return "${" + str(node.slice.value) + "}"
        return "${" + _src(node) + "}"


def _src(node) -> str:
    try:
        return ast.unparse(node)
    except Exception:  # pragma: no cover
        return "?"


def _callee(node: ast.Call) -> str:
    f = node.func
    if isinstance(f, ast.Attribute):
        return f.attr
    if isinstance(f, ast.Name):
        return f.id
    return ""


def _kw(node: ast.Call, name: str, pos: int | None = None):
    for kw in node.keywords:
        if kw.arg == name:
            return kw.value
    if pos is not None and len(node.args) > pos:
        return node.args[pos]
    return None


def _default_name(cfg: dict, fallback: str) -> str:
    url = cfg.get("url")
    if isinstance(url, str) and url and not url.startswith("${"):
        host = urlsplit(url).hostname
        if host:
            return host
    for a in cfg.get("args") or []:
        a = str(a)
        if a and not a.startswith(("-", "$")):
            return a.rsplit("/", 1)[-1] if a.startswith(("/", ".")) else a
    return str(cfg.get("command") or fallback)


def _approval(value) -> bool | list | None:
    """OpenAI ``require_approval``: "never" runs every tool unasked; {"never": {"tool_names": [...]}} some."""
    if value == "never":
        return True
    if isinstance(value, dict):
        never = value.get("never")
        names = never.get("tool_names") if isinstance(never, dict) else None
        if isinstance(names, list):
            return sorted(str(n) for n in names)
    return None


def _tool_filter(node, ev: _Eval) -> tuple[list | None, list]:
    if isinstance(node, ast.Call) and _callee(node) == "create_static_tool_filter":
        allowed = ev(_kw(node, "allowed_tool_names", 0)) if _kw(node, "allowed_tool_names", 0) else None
        blocked = ev(_kw(node, "blocked_tool_names", 1)) if _kw(node, "blocked_tool_names", 1) else []
        return (allowed if isinstance(allowed, list) else None), (blocked if isinstance(blocked, list) else [])
    if isinstance(node, ast.Dict):  # a ToolFilterStatic dict
        val = ev(node)
        return val.get("allowed_tool_names"), val.get("blocked_tool_names") or []
    return None, []


def extract(text: str, filename: str = "<python>") -> dict:
    """{server name: MCP config} for every MCP server this Python source configures."""
    try:
        tree = ast.parse(text, filename=filename)
    except SyntaxError as exc:
        raise ValueError(f"cannot parse Python: {exc.msg} (line {exc.lineno})") from exc
    ev = _Eval(tree)
    servers: dict[str, dict] = {}

    def add(name: str, cfg: dict):
        base, i = name, 2
        while name in servers and servers[name] != cfg:
            name, i = f"{base}#{i}", i + 1
        servers[name] = cfg

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        callee = _callee(node)
        if callee == "MultiServerMCPClient":
            conns = _kw(node, "connections", 0)
            val = ev(conns) if conns is not None else {}
            if isinstance(val, dict):
                for name, c in val.items():
                    if not isinstance(c, dict):
                        continue
                    cfg = {k: c[k] for k in ("command", "args", "env", "url", "headers", "cwd") if k in c}
                    t = c.get("transport")
                    if isinstance(t, str):
                        cfg["type"] = {"streamable_http": "http", "streamable-http": "http",
                                       "websocket": "ws"}.get(t, t)
                    add(str(name), cfg)
        elif callee in ("MCPServerStdio", "MCPServerSse", "MCPServerStreamableHttp"):
            params = ev(_kw(node, "params", 0)) if _kw(node, "params", 0) is not None else {}
            params = params if isinstance(params, dict) else {}
            cfg = {k: params[k] for k in ("command", "args", "env", "url", "headers", "cwd") if k in params}
            cfg["type"] = {"MCPServerStdio": "stdio", "MCPServerSse": "sse",
                           "MCPServerStreamableHttp": "http"}[callee]
            allowed, blocked = _tool_filter(_kw(node, "tool_filter"), ev)
            if allowed is not None:
                cfg["enabled_tools"] = [str(t) for t in allowed]
            if blocked:
                cfg["disabled_tools"] = [str(t) for t in blocked]
            ra = _kw(node, "require_approval")
            approval = _approval(ev(ra)) if ra is not None else None
            if approval is not None:
                cfg["autoApprove"] = approval
            name = ev(_kw(node, "name")) if _kw(node, "name") is not None else None
            add(str(name) if isinstance(name, str) and not name.startswith("${")
                else _default_name(cfg, callee), cfg)
        elif callee == "HostedMCPTool":
            tc = _kw(node, "tool_config", 0)
            val = ev(tc) if tc is not None else {}
            if not isinstance(val, dict):
                continue
            cfg: dict = {"type": "hosted"}
            if val.get("server_url"):
                cfg["url"] = val["server_url"]
            elif val.get("connector_id"):  # an OpenAI-run connector (Gmail, Google Calendar, ...)
                cfg["command"], cfg["args"] = "openai-connector", [str(val["connector_id"])]
            headers = dict(val.get("headers") or {}) if isinstance(val.get("headers"), dict) else {}
            if val.get("authorization") is not None:
                headers["Authorization"] = val["authorization"]
            if headers:
                cfg["headers"] = headers
            allowed = val.get("allowed_tools")
            if isinstance(allowed, dict):
                allowed = allowed.get("tool_names")
            if isinstance(allowed, list):
                cfg["enabled_tools"] = [str(t) for t in allowed]
            approval = _approval(val.get("require_approval"))
            if approval is not None:
                cfg["autoApprove"] = approval
            label = val.get("server_label")
            add(str(label) if isinstance(label, str) and not label.startswith("${")
                else _default_name(cfg, "hosted-mcp"), cfg)
    return servers
