"""Release tooling: scripts/release.py and the pre-commit hook."""

import importlib.util
import json
import os
import subprocess
from pathlib import Path

import pytest

from capdiff import __version__, precommit

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("release", ROOT / "scripts" / "release.py")
release = importlib.util.module_from_spec(spec)
spec.loader.exec_module(release)


def test_changelog_has_current_version():
    assert release.current_version() == __version__
    assert release.section((ROOT / "CHANGELOG.md").read_text(encoding="utf-8"), __version__)


def test_bump(tmp_path, monkeypatch):
    init, log = tmp_path / "__init__.py", tmp_path / "CHANGELOG.md"
    init.write_text('__version__ = "1.2.3"\n')
    log.write_text("# Changelog\n\n## Unreleased\n\n- new thing\n\n## 1.2.3: old\n\n- old thing\n")
    monkeypatch.setattr(release, "INIT", init)
    monkeypatch.setattr(release, "CHANGELOG", log)
    with pytest.raises(SystemExit):
        release.bump("1.2.3", None)
    release.bump("1.3.0", "lock")
    assert '"1.3.0"' in init.read_text()
    text = log.read_text()
    assert text.index("## Unreleased") < text.index("## 1.3.0: lock") < text.index("## 1.2.3")
    assert release.section(text, "1.3.0") == "- new thing\n"
    assert release.section(text, "1.2.3") == "- old thing\n"
    with pytest.raises(SystemExit):  # nothing under Unreleased any more
        release.bump("1.4.0", None)


MCP = {"mcpServers": {"fs": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem@1.0.0", "/tmp/x"]}}}


def _git(cwd, *args):
    subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True,
                   env=dict(os.environ, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@t",
                            GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@t"))


def test_pre_commit_hook(tmp_path, monkeypatch, capsys):
    _git(tmp_path, "init", "-q")
    cfg = tmp_path / ".mcp.json"
    cfg.write_text(json.dumps(MCP))
    _git(tmp_path, "add", ".")
    _git(tmp_path, "commit", "-qm", "init")
    monkeypatch.chdir(tmp_path)
    assert precommit.main([".mcp.json"]) == 0           # unchanged
    MCP["mcpServers"]["fs"]["args"][-1] = "/"
    cfg.write_text(json.dumps(MCP))
    assert precommit.main([".mcp.json"]) == 1           # filesystem root: high
    assert precommit.main([".mcp.json", "--fail-on", "critical"]) == 0
    assert precommit.main(["--path", "."]) == 1
    new = tmp_path / "agent" / "mcp.json"               # not in HEAD: compared with an empty config
    new.parent.mkdir()
    new.write_text(json.dumps(MCP))
    assert precommit.main(["agent/mcp.json"]) == 1
    assert precommit.main([]) == 0


def test_prerelease_ordering():
    assert release._key("0.9.0") < release._key("1.0.0rc1") < release._key("1.0.0rc2") < release._key("1.0.0")
    assert release.is_prerelease("1.0.0rc1") and not release.is_prerelease("1.0.0")


def test_bump_to_rc(tmp_path, monkeypatch):
    init, log = tmp_path / "__init__.py", tmp_path / "CHANGELOG.md"
    init.write_text('__version__ = "0.9.0"\n')
    log.write_text("# Changelog\n\n## Unreleased\n\n- freeze\n\n## 0.9.0: old\n\n- old\n")
    monkeypatch.setattr(release, "INIT", init)
    monkeypatch.setattr(release, "CHANGELOG", log)
    release.bump("1.0.0rc1", "release candidate")
    assert '__version__ = "1.0.0rc1"' in init.read_text()
    assert release.section(log.read_text(), "1.0.0rc1") == "- freeze\n"


def test_workflow_rc_tags_are_prereleases_and_keep_major_tags():
    wf = (ROOT / ".github/workflows/release.yml").read_text()
    step = wf.split("Move the major tag", 1)[1].split("\n      - ", 1)[0]
    assert "if: ${{ !contains(github.ref_name, 'rc') }}" in step
    create = wf.split("- name: GitHub release", 1)[1].split("- name: Move the major tag", 1)[0]
    assert "--prerelease" in create and "*rc*" in create
