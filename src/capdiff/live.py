"""Fetch tool lists from running stdio MCP servers (tools/list over JSON-RPC)."""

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
