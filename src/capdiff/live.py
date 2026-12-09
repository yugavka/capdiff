"""Fetch tool lists from running stdio MCP servers (tools/list over JSON-RPC)."""

from __future__ import annotations

import json
import os
import queue
import re
import subprocess
import threading

from . import __version__

PROTOCOL_VERSION = "2025-06-18"


class LiveError(Exception):
    pass


def _expand(value: str) -> str:
    return re.sub(r"\$\{(?:env:)?([A-Za-z_][A-Za-z0-9_]*)\}",
                  lambda m: os.environ.get(m.group(1), ""), value)


def list_tools_stdio(command: str, args: list[str], env: dict | None = None,
                     timeout: float = 30.0) -> list[dict]:
    full_env = dict(os.environ)
    full_env.update({k: _expand(str(v)) for k, v in (env or {}).items()})
    try:
        proc = subprocess.Popen([command, *[_expand(a) for a in args]], stdin=subprocess.PIPE,
                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                env=full_env, text=True, bufsize=1)
    except OSError as exc:
        raise LiveError(f"cannot start {command}: {exc}") from exc

    lines: queue.Queue = queue.Queue()

    def reader():
        for line in proc.stdout:
            lines.put(line)
        lines.put(None)

    threading.Thread(target=reader, daemon=True).start()

    def send(msg):
        proc.stdin.write(json.dumps(msg) + "\n")
        proc.stdin.flush()

    def wait_for(msg_id):
        while True:
            try:
                line = lines.get(timeout=timeout)
            except queue.Empty as exc:
                raise LiveError(f"timeout waiting for {command}") from exc
            if line is None:
                raise LiveError(f"{command} exited before answering")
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
        try:
            proc.stdin.close()
            proc.terminate()
            proc.wait(timeout=5)
        except Exception:  # pragma: no cover
            proc.kill()
