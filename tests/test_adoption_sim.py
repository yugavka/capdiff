"""research/2026-12-adoption-sim: replaying a repository's config history as pull requests."""

import importlib.util
import json
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SIM = ROOT / "research" / "2026-12-adoption-sim"


def _mod(name):
    spec = importlib.util.spec_from_file_location(name, SIM / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _git(cwd, *args):
    subprocess.run(["git", "-c", "user.email=t@t", "-c", "user.name=t", *args], cwd=cwd, check=True,
                   capture_output=True)


CAPDIFF = [sys.executable, "-m", "capdiff"]


@pytest.fixture
def fake_repo(tmp_path):
    repo = tmp_path / "repo"
    (repo / ".cursor").mkdir(parents=True)
    _git(repo, "init", "-q")
    cfg = repo / ".cursor" / "mcp.json"
    gh = {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-github@1.2.3"]}
    cfg.write_text(json.dumps({"mcpServers": {"gh": gh}}, indent=2))
    _git(repo, "add", ".")
    _git(repo, "commit", "-qm", "add config")
    cfg.write_text(json.dumps({"mcpServers": {"gh": dict(reversed(list(gh.items())))}}, indent=4))
    _git(repo, "commit", "-qam", "reformat")
    shell = {"command": "npx", "args": ["-y", "mcp-shell@1.0.0"]}
    cfg.write_text(json.dumps({"mcpServers": {"gh": gh, "shell": shell}}, indent=2))
    _git(repo, "commit", "-qam", "add shell server")
    return repo


def test_replay_on_fake_repo(fake_repo, monkeypatch):
    monkeypatch.setenv("PYTHONPATH", str(ROOT / "src"))
    sim = _mod("sim")
    records = sim.replay(fake_repo, CAPDIFF, [".cursor/mcp.json"], repo_id="r1", client="cursor")
    assert [r["kind"] for r in records] == ["init", "pr", "pr"]
    init, reformat, add = records
    assert init["init_ok"] and init["exit"] == 0 and init["supported"]
    assert reformat["cosmetic"] and sum(reformat["counts"].values()) == 0 and reformat["exit"] == 0
    assert not add["cosmetic"] and any(i.startswith("server_added:shell") for i in add["ids"])
    assert not any(r["traceback"] for r in records)
    assert all(r["repo"] == "r1" and len(r["commit"]) == 12 for r in records)


def test_summarize():
    agg = _mod("aggregate")
    sev0 = {s: 0 for s in ("critical", "high", "medium", "low", "info")}
    recs = [
        {"repo": "a", "kind": "init", "commit": "c0", "client": "cursor", "init_ok": True, "exit": 0,
         "traceback": False, "counts": sev0, "ids": [], "seconds": 1.0, "cosmetic": False, "supported": True},
        {"repo": "a", "kind": "pr", "commit": "c1", "client": "cursor", "exit": 1, "traceback": False,
         "counts": dict(sev0, high=2), "ids": ["x"], "seconds": 2.0, "cosmetic": False},
        {"repo": "a", "kind": "pr", "commit": "c2", "client": "cursor", "exit": 0, "traceback": False,
         "counts": sev0, "ids": [], "seconds": 3.0, "cosmetic": True},
        {"repo": "b", "kind": "init", "commit": "d0", "client": "codex", "init_ok": False, "exit": 2,
         "traceback": True, "counts": sev0, "ids": [], "seconds": 1.0, "cosmetic": False, "supported": True},
        {"repo": "c", "kind": "init", "commit": "e0", "client": "other", "init_ok": False, "exit": 2,
         "traceback": False, "counts": sev0, "ids": [], "seconds": 1.0, "cosmetic": False, "supported": False},
    ]
    labels = {("a", "c1"): "yes", ("a", "c2"): "no"}
    s = agg.summarize(recs, labels)
    assert s["crashes"] == 1 and s["repos"] == 3
    assert s["init_success_rate"] == 0.333
    assert s["init_success_rate_supported"] == 0.5
    assert s["id_churn"] == 0
    assert s["median_high_on_no_capability_change"] == 0
    assert s["runtime_p50"] == 2.0
    assert s["by_client"]["cursor"]["prs"] == 2


def test_repo_ids_cannot_be_recomputed_from_public_names(monkeypatch):
    import hashlib
    harvest = _mod("harvest")
    monkeypatch.setattr(harvest, "SALT", b"secret-1")
    a = harvest.repo_id("Owner/Repo")
    assert a == harvest.repo_id("owner/repo")
    assert a != hashlib.sha256(b"owner/repo").hexdigest()[:12]
    monkeypatch.setattr(harvest, "SALT", b"secret-2")
    assert harvest.repo_id("owner/repo") != a


def test_published_labels_hold_no_repository_or_commit_ids():
    import csv
    with (SIM / "labels.csv").open() as fh:
        rows = list(csv.DictReader(fh))
    assert len(rows) == 100
    assert set(rows[0]) == {"n", "capability_change", "note"}
