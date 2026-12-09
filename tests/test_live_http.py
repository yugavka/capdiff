"""Live snapshots of remote MCP servers against in-process fake servers."""
import json
import queue
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from capdiff.cli import main
from capdiff.live import LiveError, list_tools_http

TOOLS = [{"name": "read_note", "inputSchema": {"type": "object"}},
         {"name": "send_email", "inputSchema": {"type": "object", "properties": {"to": {}}}}]


def _answer(msg):
    if msg.get("method") == "initialize":
        return {"protocolVersion": "2025-06-18", "capabilities": {"tools": {}},
                "serverInfo": {"name": "fake"}}
    if msg.get("method") == "tools/list":
        if not (msg.get("params") or {}).get("cursor"):
            return {"tools": TOOLS[:1], "nextCursor": "2"}
        return {"tools": TOOLS[1:]}
    return None


def serve(handler_cls):
    srv = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f"http://127.0.0.1:{srv.server_address[1]}"


def streamable_handler(use_sse: bool, token: str | None = None):
    class H(BaseHTTPRequestHandler):
        sessions = set()

        def log_message(self, *a):
            pass

        def do_POST(self):
            if token and self.headers.get("Authorization") != f"Bearer {token}":
                self.send_response(401)
                self.end_headers()
                return
            msg = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            if msg.get("method") != "initialize" and self.headers.get("Mcp-Session-Id") not in self.sessions:
                self.send_response(400)
                self.end_headers()
                return
            if "id" not in msg:
                self.send_response(202)
                self.end_headers()
                return
            reply = json.dumps({"jsonrpc": "2.0", "id": msg["id"], "result": _answer(msg)})
            self.send_response(200)
            if msg.get("method") == "initialize":
                self.sessions.add("s-1")
                self.send_header("Mcp-Session-Id", "s-1")
            if use_sse:
                body = f"event: message\ndata: {reply}\n\n".encode()
                self.send_header("Content-Type", "text/event-stream")
            else:
                body = reply.encode()
                self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_DELETE(self):
            self.send_response(200)
            self.end_headers()
    return H


def legacy_sse_handler():
    outbox: queue.Queue = queue.Queue()

    class H(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *a):
            pass

        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.end_headers()
            self.wfile.write(b"event: endpoint\ndata: /messages?session=1\n\n")
            self.wfile.flush()
            while True:
                item = outbox.get()
                if item is None:
                    return
                try:
                    self.wfile.write(f"event: message\ndata: {item}\n\n".encode())
                    self.wfile.flush()
                except OSError:
                    return

        def do_POST(self):
            if not self.path.startswith("/messages"):
                self.send_response(404)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            msg = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            self.send_response(202)
            self.send_header("Content-Length", "0")
            self.end_headers()
            if "id" in msg:
                outbox.put(json.dumps({"jsonrpc": "2.0", "id": msg["id"], "result": _answer(msg)}))
    return H, outbox


@pytest.mark.parametrize("use_sse", [False, True])
def test_streamable_http(use_sse):
    srv, url = serve(streamable_handler(use_sse))
    try:
        tools = list_tools_http(url + "/mcp", timeout=5)
        assert [t["name"] for t in tools] == ["read_note", "send_email"]
    finally:
        srv.shutdown()


def test_auth_header_from_env(monkeypatch):
    srv, url = serve(streamable_handler(False, token="s3cret"))
    monkeypatch.setenv("FAKE_TOKEN", "s3cret")
    try:
        with pytest.raises(LiveError, match="Authorization"):
            list_tools_http(url, transport="http", timeout=5)
        tools = list_tools_http(url, {"Authorization": "Bearer ${FAKE_TOKEN}"}, timeout=5)
        assert len(tools) == 2
    finally:
        srv.shutdown()


def test_legacy_sse_fallback():
    handler, outbox = legacy_sse_handler()
    srv, url = serve(handler)
    try:
        tools = list_tools_http(url + "/sse", timeout=5)  # POST /sse -> 404 -> legacy transport
        assert len(tools) == 2
    finally:
        outbox.put(None)
        srv.shutdown()


def test_cli_live_remote_server(tmp_path):
    srv, url = serve(streamable_handler(True))
    try:
        cfg = tmp_path / "mcp.json"
        cfg.write_text(json.dumps({"mcpServers": {"remote": {"type": "http", "url": url + "/mcp"}}}))
        out = tmp_path / "snap.json"
        assert main(["snapshot", str(cfg), "--live", "--timeout", "5", "-o", str(out)]) == 0
        snap = json.loads(out.read_text())["servers"]["remote"]
        assert snap["tools_known"] and set(snap["tools"]) == {"read_note", "send_email"}
    finally:
        srv.shutdown()
