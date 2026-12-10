"""First-run experience: `capdiff init`, clear errors, configs added in a pull request."""

import json
import subprocess
import tomllib

import pytest

from capdiff import __version__, cli
from capdiff.init import action_ref
from capdiff.cli import main
from capdiff.policy import PolicyError, load_policy

GH = {"mcpServers": {"gh": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-github@1.2.3"]}}}
FS = {"mcpServers": {"fs": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem@1.0.0", "~"]}}}


def git(*args, cwd):
    subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True)


@pytest.fixture
def repo(tmp_path, monkeypatch):
    git("init", "-q", cwd=tmp_path)
    git("config", "user.email", "t@example.com", cwd=tmp_path)
    git("config", "user.name", "t", cwd=tmp_path)
    (tmp_path / ".cursor").mkdir()
    (tmp_path / ".cursor/mcp.json").write_text(json.dumps(GH))
    git("add", ".", cwd=tmp_path)
    git("commit", "-qm", "init", cwd=tmp_path)
    monkeypatch.chdir(tmp_path)
    return tmp_path


# --------------------------------------------------------------------------- init

def test_init_writes_policy_and_workflow(repo, capsys):
    assert main(["init"]) == 0
    out = capsys.readouterr().out
    assert ".cursor/mcp.json" in out and "wrote   capdiff.toml" in out
    policy = tomllib.loads((repo / "capdiff.toml").read_text())
    assert policy["fail_on"] == "high"
    load_policy(str(repo / "capdiff.toml"))  # the template is a valid policy
    wf = (repo / ".github/workflows/capdiff.yml").read_text()
    assert "path: .cursor/mcp.json" in wf and "fetch-depth: 0" in wf and f"yugavka/capdiff@{action_ref(__version__)}" in wf
    assert "no tool list" in out  # tells the user how to make tools visible


def test_init_keeps_existing_files_unless_forced(repo, capsys):
    (repo / "capdiff.toml").write_text('fail_on = "critical"\n')
    assert main(["init", "--fail-on", "medium"]) == 0
    assert "kept    capdiff.toml" in capsys.readouterr().out
    assert (repo / "capdiff.toml").read_text() == 'fail_on = "critical"\n'
    assert 'fail-on: medium' in (repo / ".github/workflows/capdiff.yml").read_text()
    assert main(["init", "--force", "--no-ci"]) == 0
    assert 'fail_on = "high"' in (repo / "capdiff.toml").read_text()


def test_init_several_configs_and_explicit_paths(repo, capsys):
    (repo / ".mcp.json").write_text(json.dumps(FS))
    assert main(["init", "--dry-run"]) == 0
    out = capsys.readouterr().out
    assert "path: .mcp.json,.cursor/mcp.json" in out
    assert not (repo / "capdiff.toml").exists()  # dry run writes nothing
    sub = repo / "agent"
    sub.mkdir()
    (sub / "mcp.json").write_text(json.dumps(GH))
    assert main(["init", "agent", "--dry-run"]) == 0
    assert "path: agent/" in capsys.readouterr().out


def test_init_without_config_explains(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    assert main(["init"]) == 2
    err = capsys.readouterr().err
    assert "no agent config found" in err and "capdiff init agent/" in err


def test_init_unreadable_config(repo, capsys):
    (repo / "bad.json").write_text("{nope")
    assert main(["init", "bad.json"]) == 2
    assert "invalid JSON" in capsys.readouterr().err


# --------------------------------------------------------------------------- git base side

def test_config_added_in_pull_request_counts_as_empty(repo, capsys):
    (repo / ".mcp.json").write_text(json.dumps(FS))
    code = main(["diff", "git:HEAD:.cursor/mcp.json,git:HEAD:.mcp.json", ".cursor/mcp.json,.mcp.json"])
    cap = capsys.readouterr()
    assert code == 1  # '~' is a high finding
    assert "does not exist at HEAD" in cap.err and "fs_path_added:fs" in cap.out


def test_unknown_revision_has_ci_hint(repo, capsys):
    assert main(["diff", "git:origin/nope:.cursor/mcp.json", ".cursor/mcp.json"]) == 2
    err = capsys.readouterr().err
    assert "unknown git revision" in err and "fetch-depth: 0" in err


def test_missing_path_on_new_side_is_still_an_error(repo, capsys):
    assert main(["diff", "git:HEAD:.cursor/mcp.json", "git:HEAD:nothere.json"]) == 2
    assert "does not exist at HEAD" in capsys.readouterr().err


# --------------------------------------------------------------------------- errors

def test_malformed_tool_is_an_input_error_not_a_crash(tmp_path, capsys):
    f = tmp_path / "tools.json"
    f.write_text(json.dumps({"tools": [{"name": 3}]}))
    assert main(["inventory", str(f)]) == 2
    assert "tool name must be a string" in capsys.readouterr().err
    d = tmp_path / "dir"
    d.mkdir()
    (d / "tools.json").write_text(json.dumps({"tools": [{"name": "x", "inputSchema": "object"}]}))
    assert main(["inventory", str(d)]) == 2  # not silently skipped inside a folder
    assert "inputSchema must be a JSON object" in capsys.readouterr().err


def test_internal_error_exits_2_not_1(tmp_path, monkeypatch, capsys):
    def boom(args):
        raise ValueError("kaput")
    monkeypatch.setattr(cli, "cmd_inventory", boom)
    parser = cli.build_parser

    def patched():
        p = parser()
        p._subparsers._group_actions[0].choices["inventory"].set_defaults(func=boom)
        return p
    monkeypatch.setattr(cli, "build_parser", patched)
    monkeypatch.delenv("CAPDIFF_DEBUG", raising=False)
    assert main(["inventory", "x"]) == 2
    err = capsys.readouterr().err
    assert "internal error: ValueError: kaput" in err and "CAPDIFF_DEBUG=1" in err


@pytest.mark.parametrize("text,msg", [
    ('ignore_kind = ["x"]\n', "did you mean 'ignore_kinds'"),
    ('failon = "high"\n', "did you mean 'fail_on'"),
    ('ignore_kinds = "description_changed"\n', "must be a list of strings"),
    ('accept = "x"\n', "[[accept]]"),
    ('[[accept]]\nreason = "x"\n', "copy it from the 'id:' line"),
])
def test_policy_mistakes_are_named(tmp_path, text, msg):
    p = tmp_path / "capdiff.toml"
    p.write_text(text)
    with pytest.raises(PolicyError, match=None) as exc:
        load_policy(str(p))
    assert msg in str(exc.value)


# --------------------------------------------------------------------------- found by the adoption simulation

@pytest.mark.parametrize("rel,data", [
    (".gemini/settings.json", {"theme": "Shades Of Purple"}),
    (".gemini/settings.json", {"context": {"fileName": "AGENTS.md"}}),
    ("claude_desktop_config.json", {}),
    (".claude/settings.json", {"model": "opus"}),
])
def test_client_file_without_mcp_settings_is_an_empty_config(tmp_path, rel, data):
    p = tmp_path / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(data))
    from capdiff.loader import load
    assert load([str(p)])["servers"] == {}


def test_diff_when_gemini_settings_gain_mcp_servers(tmp_path, capsys):
    old, new = tmp_path / "a/.gemini/settings.json", tmp_path / "b/.gemini/settings.json"
    old.parent.mkdir(parents=True)
    new.parent.mkdir(parents=True)
    old.write_text(json.dumps({"theme": "GitHub"}))
    new.write_text(json.dumps({"theme": "GitHub", "mcpServers": {"gh": GH["mcpServers"]["gh"]}}))
    assert main(["diff", str(old), str(new), "--fail-on", "none"]) == 0
    assert "server_added:gh" in capsys.readouterr().out


def test_unrelated_json_is_still_rejected(tmp_path):
    p = tmp_path / "package.json"
    p.write_text(json.dumps({"name": "x"}))
    from capdiff.loader import LoadError, load
    with pytest.raises(LoadError, match="not a recognized"):
        load([str(p)])


@pytest.fixture
def plugin_repo(tmp_path, monkeypatch):
    git("init", "-q", cwd=tmp_path)
    for rel in ("plugins/notes/.mcp.json", "examples/claude_desktop_config.json"):
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / rel).write_text(json.dumps(GH))
    (tmp_path / "node_modules/pkg").mkdir(parents=True)
    (tmp_path / "node_modules/pkg/.mcp.json").write_text(json.dumps(GH))
    monkeypatch.chdir(tmp_path)
    return tmp_path


def test_init_finds_configs_in_subfolders_when_root_has_none(plugin_repo, capsys):
    assert main(["init"]) == 0
    out = capsys.readouterr().out
    assert "plugins/notes/.mcp.json" in out and "examples/claude_desktop_config.json" in out
    assert "node_modules" not in out
    wf = (plugin_repo / ".github/workflows/capdiff.yml").read_text()
    assert "plugins/notes/.mcp.json" in wf


def test_init_prefers_root_configs(repo, capsys):
    (repo / "plugins/x").mkdir(parents=True)
    (repo / "plugins/x/.mcp.json").write_text(json.dumps(FS))
    assert main(["init", "--dry-run"]) == 0
    assert "plugins/x/.mcp.json" not in capsys.readouterr().out


def test_init_looks_in_subfolders_when_root_files_are_not_agent_configs(plugin_repo, capsys):
    (plugin_repo / "docker-compose.yml").write_text("services:\n  web:\n    image: nginx\n")
    assert main(["init", "--dry-run"]) == 0
    out = capsys.readouterr().out
    assert "skipped docker-compose.yml" in out and "plugins/notes/.mcp.json" in out


# --------------------------------------------------------------------------- clean-room first run

def test_inventory_summary_has_no_dangling_colon_without_tools(tmp_path, capsys):
    p = tmp_path / ".mcp.json"
    p.write_text(json.dumps(GH))
    main(["inventory", str(p)])
    line = next(ln for ln in capsys.readouterr().out.splitlines() if "server(s)" in ln)
    assert line == "1 server(s), 0 tool(s)"


def test_failed_gate_says_how_to_accept(tmp_path, capsys):
    old, new = tmp_path / "old.json", tmp_path / "new.json"
    old.write_text(json.dumps(GH))
    new.write_text(json.dumps(FS))
    pol = tmp_path / "capdiff.toml"
    pol.write_text('fail_on = "high"\n')
    assert main(["diff", str(old), str(new), "--policy", str(pol)]) == 1
    out = capsys.readouterr().out
    assert "To accept a reviewed change, add to " + str(pol) in out
    assert '[[accept]]\nid = "' in out and 'reason = ' in out


def test_passed_gate_has_no_accept_hint(tmp_path, capsys):
    p = tmp_path / "a.json"
    p.write_text(json.dumps(GH))
    assert main(["diff", str(p), str(p)]) == 0
    assert "To accept" not in capsys.readouterr().out


def test_unreadable_config_names_file_and_line(tmp_path, capsys):
    (tmp_path / ".mcp.json").write_text("{not json")
    assert main(["inventory", str(tmp_path / ".mcp.json")]) == 2
    err = capsys.readouterr().err
    assert ".mcp.json" in err and "line 1" in err


@pytest.mark.parametrize("version,ref", [("0.9.0", "v0"), ("1.0.0rc1", "v1.0.0rc1"), ("1.2.3", "v1")])
def test_workflow_uses_an_action_tag_that_exists(version, ref):
    from capdiff.init import action_ref
    assert action_ref(version) == ref


def test_init_marks_snapshot_step_optional(repo, capsys):
    main(["init", "--dry-run"])
    assert "Optional:" in capsys.readouterr().out


# --------------------------------------------------------------------------- final review fixes

@pytest.mark.parametrize("rel", [".mcp.json", ".cursor/mcp.json", ".vscode/mcp.json"])
def test_typo_in_an_mcp_only_file_is_still_an_error(tmp_path, rel):
    p = tmp_path / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps({"mcpservers": GH["mcpServers"]}))
    from capdiff.loader import LoadError, load
    with pytest.raises(LoadError):
        load([str(p)])


def test_typo_in_a_settings_file_is_still_an_error(tmp_path):
    p = tmp_path / "claude_desktop_config.json"
    p.write_text(json.dumps({"MCPservers": GH["mcpServers"]}))
    from capdiff.loader import LoadError, load
    with pytest.raises(LoadError):
        load([str(p)])


def test_init_looks_in_subfolders_when_root_configs_are_empty(plugin_repo, capsys):
    (plugin_repo / ".gemini").mkdir()
    (plugin_repo / ".gemini/settings.json").write_text(json.dumps({"theme": "dark"}))
    assert main(["init", "--dry-run"]) == 0
    assert "plugins/notes/.mcp.json" in capsys.readouterr().out


def test_init_subfolder_search_skips_test_fixtures_and_empty_files(plugin_repo, capsys):
    for rel, data in (("tests/fixtures/bad/.mcp.json", FS), ("testdata/.mcp.json", FS),
                      ("docs/claude_desktop_config.json", {"theme": "dark"})):
        (plugin_repo / rel).parent.mkdir(parents=True, exist_ok=True)
        (plugin_repo / rel).write_text(json.dumps(data))
    assert main(["init", "--dry-run"]) == 0
    out = capsys.readouterr().out
    assert "plugins/notes/.mcp.json" in out
    assert "tests/fixtures" not in out and "testdata" not in out and "docs/claude_desktop_config.json" not in out
