"""First-run experience: `capdiff init`, clear errors, configs added in a pull request."""

import json
import subprocess
import tomllib

import pytest

from capdiff import cli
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
    assert "path: .cursor/mcp.json" in wf and "fetch-depth: 0" in wf and "yugavka/capdiff@v0" in wf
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
