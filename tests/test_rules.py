import json
from pathlib import Path

import pytest

from capdiff.cli import main
from capdiff.diff import Finding, diff_inventories
from capdiff.loader import load
from capdiff.policy import PolicyError, load_policy
from capdiff.rules import check, validate_rules

ROOT = Path(__file__).resolve().parent.parent
EX = ROOT / "examples"


def test_example_rules_flag_exec_and_accept_exception(capsys):
    assert main(["check", str(EX / "v2"), "--policy", str(EX / "rules.toml"), "-f", "json"]) == 1
    data = json.loads(capsys.readouterr().out)
    ids = {f["id"] for f in data["findings"]}
    assert "policy_violation:support-db/execute_sql#rule:No code execution in production" in ids
    assert [a["tool"] for a in data["accepted"]] == ["delete_repository"]


def test_diff_reports_only_new_violations():
    rules = load_policy(str(EX / "rules.toml"))["rule"]
    found = [f for f in diff_inventories(load([str(EX / "v1")]), load([str(EX / "v2")]), rules)
             if f.kind == "policy_violation"]
    ids = {f.id for f in found}
    assert any("execute_sql" in i for i in ids)
    assert not any("(server)" in i for i in ids)          # already violated in v1
    assert not any("toxic_flow" in i for i in ids)        # same flow id in both versions


def _inv(servers=None, agent=None):
    return {"servers": servers or {}, "agent": agent}


def _srv(tools, **kw):
    return dict({"tools": tools, "package_pinned": True}, **kw)


def test_rule_kinds():
    inv = _inv({"a": _srv({"run": {"risk": {"level": "critical", "categories": {"exec": []}}},
                           "get": {"risk": {"level": "low", "categories": {"read": []}}}},
                          package="x@latest", package_pinned=False),
                "off": _srv({"run": {"risk": {"level": "critical", "categories": {"exec": []}}}},
                            disabled=True)},
               {"allow": ["Bash", "Read"], "sandbox_mode": "danger-full-access",
                "approval_policy": "never"})
    rules = validate_rules([
        {"name": "r1", "deny_capabilities": ["exec"]},
        {"name": "r2", "max_tool_risk": "high", "severity": "medium"},
        {"name": "r3", "require_pinned": True, "deny_permissions": ["Bash*"],
         "max_sandbox": "workspace-write", "require_approvals": True},
        {"name": "r4", "allow_servers": ["a"], "deny_tools": ["a/get"]},
    ])
    found = check(inv, rules, Finding)
    msgs = [f.message for f in found]
    assert sum("r1" in m for m in msgs) == 1                   # disabled server skipped
    assert any(m.startswith("r2: tool 'run' is critical") for m in msgs)
    assert {f.tool for f in found if f.message.startswith("r3")} == {
        "(package)", "permission:Bash", "sandbox_mode", "approval_policy"}
    assert [f.tool for f in found if f.message.startswith("r4")] == ["get"]
    assert len({f.id for f in found}) == len(found)


@pytest.mark.parametrize("rule,err", [
    ({"severity": "high"}, "needs a name"),
    ({"name": "x", "deny_capabilites": ["exec"]}, "unknown keys"),
    ({"name": "x", "deny_capabilities": ["shell"]}, "unknown capability"),
    ({"name": "x", "max_sandbox": "yolo"}, "max_sandbox"),
])
def test_rule_validation(tmp_path, rule, err):
    p = tmp_path / "p.json"
    p.write_text(json.dumps({"rule": [rule]}))
    with pytest.raises(PolicyError, match=err):
        load_policy(str(p))


def test_check_requires_rules(tmp_path, capsys):
    p = tmp_path / "p.toml"
    p.write_text('fail_on = "high"\n')
    assert main(["check", str(EX / "v1"), "--policy", str(p)]) == 2


def test_report_without_baseline_shows_violations(capsys):
    assert main(["report", str(EX / "v2"), "--policy", str(EX / "rules.toml"), "-f", "json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert any(f["kind"] == "policy_violation" for f in data["findings"])
