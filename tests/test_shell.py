import io
import os
import subprocess
import sys
from pathlib import Path

import pytest

from capdiff import shell as sh
from capdiff.cli import main

ROOT = Path(__file__).resolve().parent.parent
EX = ROOT / "examples"


@pytest.fixture
def in_examples(monkeypatch):
    monkeypatch.chdir(EX)
    monkeypatch.setenv("NO_COLOR", "1")


def make_shell(script: str = "") -> sh.Shell:
    return sh.Shell(stdin=io.StringIO(script), stdout=io.StringIO(), use_readline=False)


def complete(line):
    return sh.complete_line(line, line.split(" ")[-1])


# --------------------------------------------------------------------------- completion


def test_complete_commands_with_and_without_slash():
    assert complete("/di") == ["/diff"]
    assert complete("che") == ["check"]
    assert "/inventory" in complete("/") and "/exit" in complete("/")


def test_complete_paths_options_and_choices(in_examples):
    assert complete("/diff v") == ["v1/", "v2/"]
    assert complete("/diff v1/mc") == ["v1/mcp.json"]
    assert "--fail-on" in complete("/diff a b --")
    assert complete("/diff a b --fail-on h") == ["high"]
    assert complete("/inventory x -f ") == ["text", "md", "json"]
    assert complete("/usage x --tr") == ["--traces"]
    assert complete("/set f") == ["format"]
    assert complete("/set format m") == ["md"]
    assert complete("/help rep") == ["report"]


def test_complete_does_not_repeat_used_options(in_examples):
    assert "--policy" not in complete("/diff a b --policy capdiff.toml --")
    assert "--traces" in complete("/usage x --traces a.jsonl --")  # repeatable


def test_complete_git_refs_and_paths(tmp_path, monkeypatch):
    subprocess.run(["git", "init", "-q", "-b", "main"], cwd=tmp_path, check=True)
    (tmp_path / "agent").mkdir()
    (tmp_path / "agent" / "mcp.json").write_text('{"mcpServers": {}}')
    env = dict(os.environ, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@t", GIT_COMMITTER_NAME="t",
               GIT_COMMITTER_EMAIL="t@t")
    subprocess.run(["git", "add", "."], cwd=tmp_path, check=True)
    subprocess.run(["git", "commit", "-qm", "x"], cwd=tmp_path, check=True, env=env)
    subprocess.run(["git", "tag", "v1"], cwd=tmp_path, check=True)
    monkeypatch.chdir(tmp_path)
    assert complete("/diff gi")[0] == "git:"
    refs = complete("/diff git:")
    assert {"git:HEAD:", "git:main:", "git:v1:"} <= set(refs)
    assert complete("/diff git:v1:a") == ["git:v1:agent/"]
    assert complete("/diff git:v1:agent/") == ["git:v1:agent/mcp.json"]
    monkeypatch.chdir(tmp_path / "agent")  # paths are relative to the working folder, like capdiff's
    assert complete("/diff git:HEAD:m") == ["git:HEAD:mcp.json"]


# --------------------------------------------------------------------------- commands


def test_runs_commands_and_reports_gate(in_examples, capsys):
    s = make_shell()
    s.handle("/diff v1/mcp.json v2/mcp.json")
    assert s.last_code == 1
    out = capsys.readouterr().out
    assert "$ capdiff diff v1/mcp.json v2/mcp.json" in s.out.getvalue()
    assert "[CRITICAL]" in out
    assert "gate failed" in s.out.getvalue()
    s.handle("diff v1/mcp.json v2/mcp.json --fail-on none")
    assert s.last_code == 0 and "✓ done" in s.out.getvalue()


def test_pasted_capdiff_line_and_aliases(in_examples, capsys):
    s = make_shell()
    s.handle("capdiff inventory v2/mcp.json")
    assert s.last_code == 0 and "billing" in capsys.readouterr().out
    s.handle("inv v1/mcp.json")
    assert s.last_code == 0
    assert s.handle("q") is False


def test_argparse_errors_do_not_exit_the_shell(in_examples, capsys):
    s = make_shell()
    s.handle("/diff onlyone")
    assert s.last_code == 2
    assert "error" in s.out.getvalue()
    s.handle("/diff --help")
    assert s.last_code == 0 and "usage: capdiff diff" in capsys.readouterr().out


def test_unknown_command_suggests(in_examples):
    s = make_shell()
    s.handle("dif")
    assert "Did you mean /diff?" in s.out.getvalue()
    s.handle("/bad 'quote")
    assert "Can't parse" in s.out.getvalue()


def test_session_defaults_fill_missing_args(in_examples):
    s = make_shell()
    s.handle("/set config v2/mcp.json")
    s.handle("/set policy rules.toml")
    s.handle("/set format md")
    assert s.fill_defaults("check", []) == ["check", "v2/mcp.json", "--policy", "rules.toml", "-f", "md"]
    assert s.fill_defaults("inventory", ["v1", "-f", "json"]) == ["inventory", "v1", "-f", "json"]
    # report only has html/json, so the md default is not forced on it
    assert s.fill_defaults("report", ["-o", "r.html"]) == ["report", "v2/mcp.json", "-o", "r.html",
                                                          "--policy", "rules.toml"]
    s.handle("/unset format")
    assert "format" not in s.settings


def test_check_picks_up_detected_policy(in_examples):
    assert make_shell().fill_defaults("check", ["v2"]) == ["check", "v2", "--policy", "capdiff.toml"]


# --------------------------------------------------------------------------- guided prompts


def test_guided_diff(in_examples, capsys):
    # old, new, fail-on, policy (skip), format
    s = make_shell("v1/mcp.json\nv2/mcp.json\nnone\n\nmd\n")
    s.handle("/diff")
    out = s.out.getvalue()
    assert "$ capdiff diff v1/mcp.json v2/mcp.json --fail-on none --policy capdiff.toml -f md" in out
    assert s.last_code == 0
    assert capsys.readouterr().out.lstrip().startswith("#")


def test_guided_report_writes_html(in_examples, tmp_path):
    target = tmp_path / "r.html"
    s = make_shell(f"v2/mcp.json\nv1/mcp.json\n\nAcme\n1.2\n{target}\n")
    s.handle("/report")
    assert s.last_code == 0
    assert target.read_text().lstrip().lower().startswith("<!doctype html")
    assert f"wrote {target}" in s.out.getvalue()


def test_guided_snapshot_uses_session_config(in_examples, tmp_path):
    target = tmp_path / "snap.json"
    s = make_shell(f"\nn\n{target}\n")  # config (default), --live, output
    s.handle("/set config v2/mcp.json")
    s.handle("/snapshot")
    assert s.last_code == 0 and target.is_file()
    assert "$ capdiff snapshot v2/mcp.json -o" in s.out.getvalue()


def test_guided_prompt_cancel_on_eof(in_examples):
    s = make_shell("")
    s.handle("/diff")
    assert "cancelled" in s.out.getvalue()


def test_guided_prompt_rejects_bad_choice(in_examples):
    s = make_shell("v1/mcp.json\nv2/mcp.json\nhuge\nnone\n\n\n")
    s.handle("/diff")
    assert "choose one of" in s.out.getvalue() and s.last_code == 0


def test_loop_reads_until_eof(in_examples, capsys):
    s = make_shell("/status\n/set config v2/mcp.json\n/inventory v1/mcp.json\n")
    assert s.loop() == 0
    out = s.out.getvalue()
    assert "folder:" in out and "config = v2/mcp.json" in out


# --------------------------------------------------------------------------- entry points


def test_noninteractive_cli_is_unchanged(capsys):
    with pytest.raises(SystemExit) as exc:
        main([])  # no command and not a terminal: argparse error as before
    assert exc.value.code == 2


def test_shell_subcommand_with_piped_input(tmp_path):
    env = dict(os.environ, PYTHONPATH=str(ROOT / "src"), NO_COLOR="1",
               CAPDIFF_HISTORY=str(tmp_path / "hist"))
    r = subprocess.run([sys.executable, "-m", "capdiff", "shell"], cwd=EX, env=env, text=True,
                       input="/diff v1/mcp.json v2/mcp.json\nexit\n", capture_output=True, timeout=60)
    assert r.returncode == 0
    assert "[CRITICAL]" in r.stdout and "gate failed" in r.stdout


def test_bare_capdiff_without_terminal_keeps_usage_error():
    env = dict(os.environ, PYTHONPATH=str(ROOT / "src"))
    r = subprocess.run([sys.executable, "-m", "capdiff"], env=env, text=True, input="",
                       capture_output=True, timeout=60)
    assert r.returncode == 2 and "required: command" in r.stderr


def test_guided_lock_attest_and_verify(in_examples, tmp_path, capsys):
    lockf, att = tmp_path / "capdiff.lock", tmp_path / "a.json"
    s = make_shell(f"v1\nn\n{lockf}\n")
    s.handle("/lock")
    assert s.last_code == 0 and '"lockfile_version": 1' in lockf.read_text()
    s = make_shell(f"v2\n\n\nAcme\n2.0\n\n{att}\n{att}\nv2\n\n")
    s.handle("/attest")
    assert s.last_code == 0 and att.is_file()
    s.handle("/verify-attestation")
    assert s.last_code == 0
    assert "Contents: OK" in capsys.readouterr().out
    s.handle(f"/lock v2 --verify {lockf}")
    assert s.last_code == 1
