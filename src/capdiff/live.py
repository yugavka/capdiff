"""Fetch tool lists from running MCP servers (tools/list over JSON-RPC) and remote servers' OAuth metadata."""

from __future__ import annotations

import json
import os
import queue
import re
import signal
import subprocess
import threading
import time

from . import __version__

PROTOCOL_VERSION = "2025-06-18"


class LiveError(Exception):
    pass


def _expand(value: str) -> str:
    return re.sub(r"\$\{(?:env:)?([A-Za-z_][A-Za-z0-9_]*)\}",
                  lambda m: os.environ.get(m.group(1), ""), value)


def list_tools_stdio(command: str, args: list[str], env: dict | None = None,
                     timeout: float = 30.0, base_env: dict | None = None) -> list[dict]:
    full_env = dict(os.environ if base_env is None else base_env)
    full_env.update({k: _expand(str(v)) for k, v in (env or {}).items()})
    try:
        proc = subprocess.Popen([command, *[_expand(a) for a in args]], stdin=subprocess.PIPE,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                env=full_env, text=True, bufsize=1,
                                start_new_session=True)  # runners like npx spawn children
    except OSError as exc:
        raise LiveError(f"cannot start {command}: {exc}") from exc

    lines: queue.Queue = queue.Queue()

    def reader():
        for line in proc.stdout:
            lines.put(line)
        lines.put(None)

    threading.Thread(target=reader, daemon=True).start()

    stderr_tail: list[str] = []

    def err_reader():
        for line in proc.stderr:
            stderr_tail.append(line.rstrip())
            del stderr_tail[:-5]

    threading.Thread(target=err_reader, daemon=True).start()

    def why():
        time.sleep(0.2)
        tail = " | ".join(line for line in stderr_tail if line)[-300:]
        return f": {tail}" if tail else ""

    def send(msg):
        proc.stdin.write(json.dumps(msg) + "\n")
        proc.stdin.flush()

    def wait_for(msg_id):
        while True:
            try:
                line = lines.get(timeout=timeout)
            except queue.Empty as exc:
                raise LiveError(f"timeout waiting for {command}{why()}") from exc
            if line is None:
                raise LiveError(f"{command} exited before answering{why()}")
            try:
                msg = json.loads(line)
            except json.JSONDecodeError:
                continue  # servers sometimes log to stdout
            if msg.get("id") == msg_id:
                if "error" in msg:
                    raise LiveError(f"{command}: {msg['error'].get('message')}")
                return msg.get("result") or {}

    try:
        send({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
            "protocolVersion": PROTOCOL_VERSION, "capabilities": {},
            "clientInfo": {"name": "capdiff", "version": __version__}}})
        wait_for(1)
        send({"jsonrpc": "2.0", "method": "notifications/initialized"})
        tools, cursor, next_id = [], None, 2
        while True:
            params = {"cursor": cursor} if cursor else {}
            send({"jsonrpc": "2.0", "id": next_id, "method": "tools/list", "params": params})
            result = wait_for(next_id)
            tools.extend(result.get("tools") or [])
            cursor = result.get("nextCursor")
            next_id += 1
            if not cursor:
                return tools
    finally:
        _stop(proc)


def _stop(proc):
    """Stop the server and everything it spawned (npx/uvx leave the real server running)."""
    try:
        proc.stdin.close()
    except OSError:  # pragma: no cover
        pass
    for sig in (signal.SIGTERM, signal.SIGKILL):
        try:
            os.killpg(proc.pid, sig)
        except (ProcessLookupError, PermissionError):
            return
        try:
            proc.wait(timeout=5)
            # the group leader is gone; give children a moment, then kill leftovers
            time.sleep(0.2)
            os.killpg(proc.pid, signal.SIGKILL)
        except (subprocess.TimeoutExpired, ProcessLookupError, PermissionError):
            if sig is signal.SIGKILL:
                return
            continue
        return


# ---------------------------------------------------------------------------
# remote servers: Streamable HTTP, with a fallback to the legacy HTTP+SSE transport


def _http_headers(headers: dict | None) -> dict:
    return {k: _expand(str(v)) for k, v in (headers or {}).items()}


def _read_sse_messages(resp):
    """Yield JSON-RPC messages from a text/event-stream response."""
    event, data = "message", []
    for raw in resp:
        line = raw.decode("utf-8", "replace").rstrip("\r\n")
        if not line:
            if data:
                yield event, "\n".join(data)
            event, data = "message", []
            continue
        if line.startswith(":"):
            continue
        field, _, value = line.partition(":")
        value = value[1:] if value.startswith(" ") else value
        if field == "event":
            event = value
        elif field == "data":
            data.append(value)
    if data:
        yield event, "\n".join(data)


def _streamable_request(url, msg, headers, timeout):
    import urllib.error
    import urllib.request
    body = json.dumps(msg).encode()
    req = urllib.request.Request(url, data=body, method="POST", headers={
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
        **headers})
    try:
        resp = urllib.request.urlopen(req, timeout=timeout)
    except urllib.error.HTTPError as exc:
        detail = exc.read()[:200].decode("utf-8", "replace")
        raise _HTTPStatus(exc.code, f"HTTP {exc.code} from {url}: {detail}") from exc
    except (urllib.error.URLError, OSError) as exc:
        raise LiveError(f"cannot reach {url}: {exc}") from exc
    with resp:
        session = resp.headers.get("Mcp-Session-Id")
        if "id" not in msg:  # notification: 202 Accepted, no body
            return None, session
        ctype = resp.headers.get("Content-Type", "")
        if "text/event-stream" in ctype:
            for _, data in _read_sse_messages(resp):
                try:
                    reply = json.loads(data)
                except json.JSONDecodeError:
                    continue
                if isinstance(reply, dict) and reply.get("id") == msg["id"]:
                    return reply, session
            raise LiveError(f"{url}: stream ended without a response to {msg['method']}")
        return json.loads(resp.read() or b"{}"), session


class _HTTPStatus(LiveError):
    def __init__(self, status, message):
        super().__init__(message)
        self.status = status


def _result(reply, url):
    if "error" in reply:
        raise LiveError(f"{url}: {reply['error'].get('message')}")
    return reply.get("result") or {}


def _list_tools_streamable(url, headers, timeout):
    init = {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
        "protocolVersion": PROTOCOL_VERSION, "capabilities": {},
        "clientInfo": {"name": "capdiff", "version": __version__}}}
    reply, session = _streamable_request(url, init, headers, timeout)
    info = _result(reply, url)
    hdrs = dict(headers)
    if session:
        hdrs["Mcp-Session-Id"] = session
    hdrs["MCP-Protocol-Version"] = info.get("protocolVersion", PROTOCOL_VERSION)
    _streamable_request(url, {"jsonrpc": "2.0", "method": "notifications/initialized"}, hdrs, timeout)
    tools, cursor, next_id = [], None, 2
    while True:
        params = {"cursor": cursor} if cursor else {}
        reply, _ = _streamable_request(url, {"jsonrpc": "2.0", "id": next_id,
                                             "method": "tools/list", "params": params}, hdrs, timeout)
        result = _result(reply, url)
        tools.extend(result.get("tools") or [])
        cursor, next_id = result.get("nextCursor"), next_id + 1
        if not cursor:
            break
    if session:  # polite session close; servers may not support it
        import urllib.request
        try:
            urllib.request.urlopen(urllib.request.Request(url, method="DELETE", headers=hdrs),
                                   timeout=5).close()
        except Exception:  # noqa: BLE001
            pass
    return tools


def _list_tools_sse(url, headers, timeout):
    """Legacy transport: GET an event stream, POST requests to the announced endpoint."""
    import urllib.error
    import urllib.parse
    import urllib.request
    try:
        stream = urllib.request.urlopen(urllib.request.Request(
            url, headers={"Accept": "text/event-stream", **headers}), timeout=timeout)
    except (urllib.error.URLError, OSError) as exc:
        raise LiveError(f"cannot open SSE stream at {url}: {exc}") from exc
    messages: queue.Queue = queue.Queue()

    def pump():
        try:
            for event, data in _read_sse_messages(stream):
                messages.put((event, data))
        except Exception:  # noqa: BLE001
            pass
        messages.put(None)

    threading.Thread(target=pump, daemon=True).start()

    def next_message():
        try:
            item = messages.get(timeout=timeout)
        except queue.Empty as exc:
            raise LiveError(f"timeout waiting for {url}") from exc
        if item is None:
            raise LiveError(f"{url}: SSE stream closed")
        return item

    event, data = next_message()
    while event != "endpoint":
        event, data = next_message()
    endpoint = urllib.parse.urljoin(url, data.strip())

    def call(msg):
        req = urllib.request.Request(endpoint, data=json.dumps(msg).encode(), method="POST",
                                     headers={"Content-Type": "application/json", **headers})
        try:
            urllib.request.urlopen(req, timeout=timeout).close()
        except (urllib.error.URLError, OSError) as exc:
            raise LiveError(f"POST {endpoint} failed: {exc}") from exc
        if "id" not in msg:
            return None
        while True:
            _, payload = next_message()
            try:
                reply = json.loads(payload)
            except json.JSONDecodeError:
                continue
            if isinstance(reply, dict) and reply.get("id") == msg["id"]:
                return _result(reply, url)

    try:
        call({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
            "protocolVersion": "2024-11-05", "capabilities": {},
            "clientInfo": {"name": "capdiff", "version": __version__}}})
        call({"jsonrpc": "2.0", "method": "notifications/initialized"})
        tools, cursor, next_id = [], None, 2
        while True:
            params = {"cursor": cursor} if cursor else {}
            result = call({"jsonrpc": "2.0", "id": next_id, "method": "tools/list", "params": params})
            tools.extend(result.get("tools") or [])
            cursor, next_id = result.get("nextCursor"), next_id + 1
            if not cursor:
                return tools
    finally:
        _abort_stream(stream)


def _abort_stream(resp):
    """Close an HTTP response another thread is blocked reading from, without waiting."""
    import socket
    try:
        sock = resp.fp.raw._sock  # type: ignore[attr-defined]
        sock.shutdown(socket.SHUT_RDWR)
    except Exception:  # noqa: BLE001
        pass


def list_tools_http(url: str, headers: dict | None = None, transport: str = "",
                    timeout: float = 30.0) -> list[dict]:
    """Fetch tools from a remote MCP server. transport: "sse" forces the legacy transport."""
    hdrs = _http_headers(headers)
    if transport == "sse":
        return _list_tools_sse(url, hdrs, timeout)
    try:
        return _list_tools_streamable(url, hdrs, timeout)
    except _HTTPStatus as exc:
        if exc.status in (400, 404, 405) and transport != "http" and transport != "streamable-http":
            return _list_tools_sse(url, hdrs, timeout)  # pre-2025 servers
        if exc.status in (401, 403):
            raise LiveError(f"{exc} (add an Authorization header to the server's config)") from exc
        raise


# ---------------------------------------------------------------------------
# OAuth discovery metadata (RFC 9728 / RFC 8414), fetched the way the MCP security best
# practices ask a client to: https only (http on loopback for a local server), no private,
# link-local or metadata addresses unless the MCP server itself is there, no redirects.


class _NoRedirect(__import__("urllib.request").request.HTTPRedirectHandler):
    def redirect_request(self, *a, **kw):  # noqa: D401
        return None


def _get_json(url: str, timeout: float):
    import urllib.request
    opener = urllib.request.build_opener(_NoRedirect)
    req = urllib.request.Request(url, headers={"Accept": "application/json",
                                               "User-Agent": f"capdiff/{__version__}"})
    try:
        with opener.open(req, timeout=timeout) as resp:
            if resp.status != 200:
                return None
            body = resp.read(1_000_000)
        data = json.loads(body)
    except Exception:  # noqa: BLE001 - metadata is optional
        return None
    return data if isinstance(data, dict) else None


def _well_known(base: str, name: str) -> list[str]:
    from urllib.parse import urlsplit
    p = urlsplit(base)
    path = p.path.rstrip("/")
    out = [f"{p.scheme}://{p.netloc}/.well-known/{name}{path}"] if path else []
    return out + [f"{p.scheme}://{p.netloc}/.well-known/{name}"]


def fetch_oauth_metadata(url: str, timeout: float = 10.0) -> dict:
    """{"resource": ..., "auth_server": ...} as published by a remote MCP server, or {}.

    URLs taken from the server's own metadata are checked before they are fetched; a URL that
    fails the check is kept in the snapshot (so `capdiff diff` reports it) but never requested.
    """
    from .mcpsec import _local_private, normalize_oauth_doc, oauth_doc_kind, url_problems
    local_ok, private_ok = _local_private(url)
    out: dict = {}
    for u in _well_known(url, "oauth-protected-resource"):
        data = _get_json(u, timeout)
        if data and oauth_doc_kind(data) == "resource":
            out["resource"] = normalize_oauth_doc("resource", data)
            break
    servers = (out.get("resource") or {}).get("authorization_servers") or []
    if servers and not url_problems(servers[0], local_ok=local_ok, private_ok=private_ok):
        for name in ("oauth-authorization-server", "openid-configuration"):
            for u in _well_known(servers[0], name):
                data = _get_json(u, timeout)
                if data and oauth_doc_kind(data) == "auth_server":
                    out["auth_server"] = normalize_oauth_doc("auth_server", data)
                    return out
    return out
