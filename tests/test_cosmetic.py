"""Finding ids must not change when a config is only reformatted (1.x contract, docs/STABILITY.md).

Users reference ids in [[accept]]; if reordering keys or saving a file with CRLF line
endings changed an id, every accepted change would come back as new. Each case below is an
rc1 blocker if it fails.
"""

import json
import shutil
from pathlib import Path

import pytest

from capdiff.diff import diff_inventories
from capdiff.loader import load

ROOT = Path(__file__).resolve().parent.parent

CLIENT_FILES = {
    ".mcp.json": {"mcpServers": {
        "gh": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-github@1.2.3"],
               "env": {"GITHUB_PERSONAL_ACCESS_TOKEN": "${GITHUB_TOKEN}"}},
        "remote": {"type": "http", "url": "https://mcp.example.com/mcp",
                   "headers": {"Authorization": "Bearer ${TOKEN}"}}}},
    ".cursor/mcp.json": {"mcpServers": {
        "fs": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem@1.0.0", "/srv/docs"]}}},
    ".vscode/mcp.json": {"servers": {
        "db": {"type": "stdio", "command": "uvx", "args": ["acme-postgres-mcp==0.6.0", "--read-only"]}}},
    ".claude/settings.json": {"permissions": {"allow": ["Bash(git status:*)", "Read(./src/**)"],
                                              "deny": ["Read(./.env)"]},
                              "hooks": {"PostToolUse": [{"matcher": "Edit", "hooks": [
                                  {"type": "command", "command": "ruff format"}]}]}},
    ".gemini/settings.json": {"mcpServers": {"kb": {"command": "node", "args": ["kb.js"], "trust": False}}},
}

CODEX = """model = "o4-mini"
approval_policy = "on-request"
sandbox_mode = "workspace-write"

[mcp_servers.docs]
command = "npx"
args = ["-y", "docs-mcp@2.0.0"]

[mcp_servers.docs.env]
DOCS_TOKEN = "${DOCS_TOKEN}"
"""


def _reorder(obj):
    if isinstance(obj, dict):
        return {k: _reorder(obj[k]) for k in reversed(list(obj))}
    if isinstance(obj, list):
        return [_reorder(x) for x in obj]
    return obj


def json_variants(data: dict) -> dict[str, str]:
    base = json.dumps(data, indent=2)
    return {
        "reordered": json.dumps(_reorder(data), indent=2),
        "indent0": json.dumps(data, separators=(",", ":")),
        "indent4": json.dumps(data, indent=4),
        "crlf": base.replace("\n", "\r\n"),
        "bom": "﻿" + base,
        "comments": "// managed by the platform team\n" + base.replace("{\n", "{\n  /* note */\n", 1),
        "trailing_comma": base.rstrip()[:-1].rstrip() + ",\n}\n",
    }


def toml_variants(text: str) -> dict[str, str]:
    return {
        "comments": "# codex config\n" + text.replace("\n[", "\n# server\n["),
        "blank_lines": text.replace("\n", "\n\n"),
        "crlf": text.replace("\n", "\r\n"),
        "bom": "﻿" + text,
    }


def _write(root: Path, rel: str, text: str) -> Path:
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(text.encode("utf-8"))
    return p


def ids(old: Path, new: Path) -> list[str]:
    return sorted(f.id for f in diff_inventories(load([str(old)]), load([str(new)])))


CASES = [(rel, name, text) for rel, data in CLIENT_FILES.items() for name, text in json_variants(data).items()]
CASES += [(".codex/config.toml", name, text) for name, text in toml_variants(CODEX).items()]


@pytest.mark.parametrize("rel,variant,text", CASES, ids=[f"{c[0]}-{c[1]}" for c in CASES])
def test_variant_has_no_findings(tmp_path, rel, variant, text):
    orig = CODEX if rel.endswith(".toml") else json.dumps(CLIENT_FILES[rel], indent=2)
    a = _write(tmp_path / "a", rel, orig)
    b = _write(tmp_path / "b", rel, text)
    inv = load([str(b)])
    assert inv.get("servers") or any((inv.get("agent") or {}).values()), "variant was not read at all"
    assert ids(a, b) == []


def _variant_dir(src: Path, dst: Path, variant: str) -> Path:
    shutil.copytree(src, dst)
    for p in dst.rglob("*.json"):
        p.write_bytes(json_variants(json.loads(p.read_text()))[variant].encode("utf-8"))
    return dst


@pytest.mark.parametrize("variant", sorted(json_variants({"a": 1})))
def test_variant_keeps_ids_of_a_real_change(tmp_path, variant):
    v1, v2 = ROOT / "examples/v1", ROOT / "examples/v2"
    expected = ids(v1, v2)
    assert expected
    assert ids(_variant_dir(v1, tmp_path / "v1", variant), _variant_dir(v2, tmp_path / "v2", variant)) == expected


def test_server_moved_between_files_of_the_same_format(tmp_path):
    servers = CLIENT_FILES[".mcp.json"]["mcpServers"]
    _write(tmp_path / "a", "agent/mcp.json", json.dumps({"mcpServers": servers}))
    _write(tmp_path / "b", "agent/mcp.json", json.dumps({"mcpServers": {"gh": servers["gh"]}}))
    _write(tmp_path / "b", "agent/remote.mcp.json", json.dumps({"mcpServers": {"remote": servers["remote"]}}))
    assert ids(tmp_path / "a/agent", tmp_path / "b/agent") == []


def test_server_rename_is_not_cosmetic(tmp_path):
    data = CLIENT_FILES[".cursor/mcp.json"]
    a = _write(tmp_path / "a", ".cursor/mcp.json", json.dumps(data))
    b = _write(tmp_path / "b", ".cursor/mcp.json", json.dumps({"mcpServers": {"files": data["mcpServers"]["fs"]}}))
    assert any(i.startswith("server_added:files") for i in ids(a, b))
