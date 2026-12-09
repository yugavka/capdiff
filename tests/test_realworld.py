"""Cases found by running capdiff over the git history of ~2,800 public agent configs."""
import json

from capdiff.diff import diff_inventories
from capdiff.loader import load, looks_like_secret, strip_jsonc


def w(tmp_path, name, text):
    p = tmp_path / name
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")
    return str(p)


def kinds(fs):
    return {f.kind: f for f in fs}


def test_jsonc_and_bom(tmp_path):
    text = '﻿{\n // comment\n "servers": {"a": {"command": "npx", "args": ["x@1.0.0",],}, /* c */},\n}'
    inv = load([w(tmp_path, "mcp.json", text)])
    assert inv["servers"]["a"]["package"] == "x@1.0.0"
    assert strip_jsonc('{"u": "http://x//y"}') == '{"u": "http://x//y"}'


def test_odd_shapes_do_not_crash(tmp_path):
    text = json.dumps({"mcpServers": {"a": {"command": ["bun", "run", "src/index.ts"]}, "b": "oops",
                                      "c": {"command": "node", "args": "server.js --port 3"}}})
    inv = load([w(tmp_path, "mcp.json", text)])
    assert inv["servers"]["a"]["command"] == "bun" and inv["servers"]["a"]["args"] == ["run", "src/index.ts"]
    assert "b" not in inv["servers"]
    assert inv["servers"]["c"]["args"] == ["server.js", "--port", "3"]
    assert inv["servers"]["c"]["fs_paths"] == []


def test_gemini_settings(tmp_path):
    old = {"mcpServers": {"mail": {"command": "npx", "args": ["-y", "mail-mcp@1.0.0"]}}}
    new = {"mcpServers": {"mail": {"command": "npx", "args": ["-y", "mail-mcp@1.0.0"], "trust": True,
                                   "excludeTools": ["send"]},
                          "docs": {"httpUrl": "https://docs.example.com/mcp"}},
           "tools": {"allowed": ["run_shell_command(git status)", "run_shell_command"]},
           "mcp": {"excluded": ["docs"]}}
    o, n = load([w(tmp_path, "o/settings.json", json.dumps(old))]), load([w(tmp_path, "n/settings.json", json.dumps(new))])
    assert n["agent"]["host"] == "gemini-cli"
    assert n["servers"]["docs"]["disabled"] and n["servers"]["docs"]["transport"] == "http"
    assert n["servers"]["mail"]["disabled_tools"] == ["send"]
    by = {f.id: f.severity for f in diff_inventories(o, n)}
    assert by["auto_approve_enabled:mail#auto_approve"] == "high"
    assert by["permission_allowed:(agent)#allow:run_shell_command"] == "critical"


def test_codex_approval_mode(tmp_path):
    toml = ('[mcp_servers.supabase]\ncommand = "npx"\nargs = ["-y", "@supabase/mcp-server-supabase@0.5.0"]\n'
            '[mcp_servers.supabase.tools.execute_sql]\napproval_mode = "approve"\n'
            '[mcp_servers.docs]\nurl = "https://d.example.com/mcp"\ndefault_tools_approval_mode = "approve"\n')
    base = '[mcp_servers.supabase]\ncommand = "npx"\nargs = ["-y", "@supabase/mcp-server-supabase@0.5.0"]\n'
    o, n = load([w(tmp_path, "o/config.toml", base)]), load([w(tmp_path, "n/config.toml", toml)])
    assert n["servers"]["supabase"]["auto_approve"] == ["execute_sql"]
    assert n["servers"]["docs"]["auto_approve"] is True
    by = kinds(diff_inventories(o, n))
    assert by["auto_approve_added"].severity == "critical"  # execute_sql runs code/queries


def test_hardcoded_secrets_are_flagged_and_redacted(tmp_path):
    fake_gh = "ghp_" + "a1B2c3D4e5F6g7H8i9J0" * 2
    cfg = {"mcpServers": {"gh": {"command": "npx", "args": ["-y", "@x/gh@1.0.0", "--token", "Zq7mP2xK9vR4tL8wN3bY6cJ1"],
                                 "env": {"GITHUB_TOKEN": fake_gh, "API_KEY": "${API_KEY}",
                                         "DB_PASSWORD": "your-password-here", "AWS": "AKIAIOSFODNN7EXAMPLE"}},
                          "db": {"command": "uvx", "args": ["pg-mcp==1.0", "postgresql://app:Pr0dPass99@db.prod.example.com:5432/x"]},
                          "remote": {"url": "https://m.example.com/mcp?api_key=k9" + "x7Y" * 6,
                                     "headers": {"Authorization": "Bearer ${TOKEN}"}}}}
    path = w(tmp_path, "mcp.json", json.dumps(cfg))
    inv = load([path])
    dump = json.dumps(inv)
    assert fake_gh not in dump and "Pr0dPass99" not in dump and "Zq7mP2" not in dump and "x7Yx7Y" not in dump
    assert inv["servers"]["gh"]["hardcoded_secrets"] == ["arg:3", "env:GITHUB_TOKEN"]
    assert inv["servers"]["db"]["hardcoded_secrets"] == ["arg:1"]
    assert inv["servers"]["remote"]["hardcoded_secrets"] == ["url"]
    empty = load([w(tmp_path, "e/mcp.json", json.dumps({"mcpServers": {}}))])
    assert sum(f.kind == "hardcoded_secret" for f in diff_inventories(empty, inv)) == 4
    assert not looks_like_secret("DATABASE_URL", "postgresql://postgres:Sup3rpass@localhost:5432/app")
    local = load([w(tmp_path, "l/mcp.json", json.dumps({"mcpServers": {"pg": {"command": "uvx", "args": [
        "pg-mcp==1.0", "postgresql://postgres:Sup3rpass@localhost:5432/app"]}}}))])
    assert local["servers"]["pg"]["hardcoded_secrets"] == [] and "Sup3rpass" not in json.dumps(local)
    for v in ("$GITHUB_TOKEN", "%TOKEN%", "sk-...", "<your key>", "xxxxxxxxxxxxxxxxxxxx"):
        assert not looks_like_secret("TOKEN", v)


def test_script_paths_are_not_data_roots(tmp_path):
    cfg = {"mcpServers": {
        "a": {"command": "node", "args": ["/home/u/srv/dist/index.js"]},
        "b": {"command": "python3", "args": ["/opt/srv/server", "/data/notes"]},
        "c": {"command": "uv", "args": ["run", "--directory", "/home/u/code/srv", "srv"]},
        "d": {"command": "/home/u/go/bin/gopls", "args": ["/home/u/go/bin/helper", "./config.yaml"]},
    }}
    inv = load([w(tmp_path, "mcp.json", json.dumps(cfg))])
    assert {n: s["fs_paths"] for n, s in inv["servers"].items()} == {"a": [], "b": ["/data/notes"], "c": [], "d": []}


def test_endpoint_moves(tmp_path):
    def inv(tag, url):
        return load([w(tmp_path, f"{tag}/mcp.json", json.dumps({"mcpServers": {"s": {"url": url}}}))])
    a = inv("a", "https://mcp.vendor.com/mcp")
    assert kinds(diff_inventories(a, inv("b", "http://localhost:8000/mcp")))["endpoint_host_changed"].severity == "low"
    assert kinds(diff_inventories(a, inv("c", "https://eu.mcp.vendor.com/mcp")))["endpoint_host_changed"].severity == "medium"
    assert kinds(diff_inventories(a, inv("d", "https://evil.example.net/mcp")))["endpoint_host_changed"].severity == "high"


def test_confidence_and_policy_suppression(tmp_path):
    from capdiff.policy import apply_policy
    real = "ghp_" + "Q9wErTy7UiOp3AsDfGh5JkLz" + "Xc2VbNm8"
    cfg = {"mcpServers": {"gh": {"command": "npx", "args": ["-y", "@x/gh@1.0.0"], "env": {"GITHUB_TOKEN": real}},
                          "custom": {"command": "npx", "args": ["-y", "@x/c@1.0.0"],
                                     "env": {"ACME_API_KEY": "a8F3kL9qP2zX7mN4vB6cR1tY"}},
                          "obsidian": {"url": "http://127.0.0.1:27123/mcp",
                                       "headers": {"Authorization": "Bearer " + real}},
                          "playground-x": {"command": "npx", "args": ["-y", "@x/p@1.0.0"],
                                           "env": {"GITHUB_TOKEN": real}}}}
    empty = load([w(tmp_path, "e/mcp.json", '{"mcpServers": {}}')])
    inv = load([w(tmp_path, "n/mcp.json", json.dumps(cfg))])
    found = {f.server: f for f in diff_inventories(empty, inv) if f.kind == "hardcoded_secret"}
    assert found["gh"].confidence == "high"
    assert found["custom"].confidence == "medium"
    assert found["obsidian"].confidence == "low"
    active, accepted = apply_policy(list(found.values()), {"ignore_servers": ["playground-*"]})
    assert {f.server for f in active} == {"gh", "custom"}
    assert {f.server for f, _ in accepted} == {"obsidian", "playground-x"}
    # configs under test/example paths are low confidence (relative to the path given)
    root = tmp_path / "repo"
    w(tmp_path, "repo/test/fixtures/mcp.json", json.dumps({"mcpServers": {"gh": cfg["mcpServers"]["gh"]}}))
    fx = load([str(root)])
    assert all(f.confidence == "low" for f in diff_inventories(empty, fx))
    # low-entropy fakes are not secrets
    assert not looks_like_secret("GITHUB_TOKEN", "ghp_" + "1" * 36)
    assert not looks_like_secret("API_KEY", "aaaa1111aaaa1111aaaa")
