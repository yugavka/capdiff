"""The 1.x stability contract: finding kinds, ids, output shapes (docs/STABILITY.md)."""

from capdiff.kinds import KINDS


def test_kinds_have_descriptions():
    assert KINDS
    assert all(isinstance(d, str) and 10 < len(d) < 200 for d in KINDS.values())


def test_unlisted_kind_fails_the_test_suite():
    import pytest
    from capdiff.diff import Finding
    with pytest.raises(pytest.fail.Exception, match="not listed"):
        Finding("low", "no_such_kind", "srv", "message")


# --------------------------------------------------------------------------- id aliases

import json  # noqa: E402

from capdiff import compat  # noqa: E402
from capdiff.cli import main  # noqa: E402
from capdiff.diff import Finding  # noqa: E402
from capdiff.policy import apply_policy  # noqa: E402


def _scope_broad():
    return Finding("high", "scope_broad", "gh", "broad scope", path="#scope:repo")


def test_renamed_ids_have_legacy_spellings():
    assert _scope_broad().id == "scope_broad:gh#scope:repo"
    assert "scope_broad:gh#scope_broad:repo" in compat.legacy_ids("scope_broad:gh#scope:repo")
    assert "package_unpinned:s#package_pinned" in compat.legacy_ids("package_unpinned:s#package")
    assert "endpoint_insecure:crm#url#http" in compat.legacy_ids("endpoint_insecure:crm#url")
    assert compat.legacy_ids("tool_added:gh/create_issue") == []


def test_old_accept_id_still_accepts(capsys):
    compat.reset_warnings()
    active, accepted = apply_policy([_scope_broad()], {"accept": [{"id": "scope_broad:gh#scope_broad:repo"}]})
    assert not active and accepted
    err = capsys.readouterr().err
    assert "deprecated" in err and "scope_broad:gh#scope:repo" in err


def test_old_accept_pattern_still_accepts(capsys):
    compat.reset_warnings()
    active, accepted = apply_policy([_scope_broad()], {"accept": [{"id": "scope_broad:gh#scope_broad:*"}]})
    assert not active and accepted
    assert "deprecated" in capsys.readouterr().err


def test_current_id_gives_no_warning(capsys):
    compat.reset_warnings()
    active, _ = apply_policy([_scope_broad()], {"accept": [{"id": "scope_broad:gh#scope:repo"}]})
    assert not active and capsys.readouterr().err == ""


def test_deprecation_warning_not_on_stdout_with_json(tmp_path, capsys):
    compat.reset_warnings()
    old, new = tmp_path / "old.json", tmp_path / "new.json"
    old.write_text(json.dumps({"mcpServers": {"s": {"command": "npx", "args": ["-y", "some-mcp@1.2.3"]}}}))
    new.write_text(json.dumps({"mcpServers": {"s": {"command": "npx", "args": ["-y", "some-mcp"]}}}))
    pol = tmp_path / "p.toml"
    pol.write_text('[[accept]]\nid = "package_unpinned:s#package_pinned"\nreason = "x"\n'
                   '[[accept]]\nid = "package_changed:s#package"\nreason = "x"\n')
    rc = main(["diff", str(old), str(new), "-f", "json", "--policy", str(pol), "--fail-on", "low"])
    out, err = capsys.readouterr()
    doc = json.loads(out)
    assert rc == 0, doc["findings"]
    assert "deprecated" in err


# --------------------------------------------------------------------------- golden output shapes

from pathlib import Path  # noqa: E402

import pytest  # noqa: E402

from capdiff.kinds import EXPERIMENTAL_KINDS  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
GOLDEN = ROOT / "tests" / "golden"
EX = ROOT / "examples"


def key_tree(value):
    """The shape of a JSON document: nested keys, list items merged, values dropped."""
    if isinstance(value, dict):
        return {k: key_tree(v) for k, v in sorted(value.items())}
    if isinstance(value, list):
        merged = {}
        for item in value:
            t = key_tree(item)
            if isinstance(t, dict):
                for k, v in t.items():
                    merged.setdefault(k, v)
            elif t is not None:
                return [t]
        return [merged] if merged else []
    return None


def golden(name, value, update):
    path = GOLDEN / name
    if update:
        path.parent.mkdir(exist_ok=True)
        path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n")
    return json.loads(path.read_text())


def run_json(argv, capsys):
    main(argv)
    return json.loads(capsys.readouterr().out)


JSON_COMMANDS = {
    "diff": ["diff", str(EX / "v1"), str(EX / "v2"), "-f", "json"],
    "check": ["check", str(EX / "v2"), "--policy", str(EX / "rules.toml"), "-f", "json"],
    "inventory": ["inventory", str(EX / "v2"), "-f", "json"],
    "report": ["report", str(EX / "v2"), "--baseline", str(EX / "v1"), "-f", "json"],
    "usage": ["usage", str(EX / "v2"), "--traces", str(EX / "traces" / "otlp.jsonl"), "-f", "json"],
}
SCHEMAS = {"diff": "capdiff/diff@1", "check": "capdiff/diff@1", "inventory": "capdiff/inventory@1",
           "report": "capdiff/report@1", "usage": "capdiff/usage@1"}


@pytest.mark.parametrize("name", sorted(JSON_COMMANDS))
def test_json_shape(name, capsys, update_golden):
    doc = run_json(JSON_COMMANDS[name], capsys)
    assert doc["schema"] == SCHEMAS[name]
    assert key_tree(doc) == golden(f"{name}.keys.json", key_tree(doc), update_golden)


def test_lock_file_schema(tmp_path, capsys, update_golden):
    out = tmp_path / "capdiff.lock"
    main(["lock", str(EX / "v2"), "-o", str(out)])
    doc = json.loads(out.read_text())
    assert doc["schema"] == "capdiff/lock@1"
    assert key_tree(doc) == golden("lock.keys.json", key_tree(doc), update_golden)


def test_kinds_golden(update_golden):
    assert sorted(KINDS) == golden("kinds.json", sorted(KINDS), update_golden)


def test_ids_golden(capsys, update_golden):
    doc = run_json(JSON_COMMANDS["diff"], capsys)
    found = sorted(f["id"] for f in doc["findings"])
    assert found == golden("ids.json", found, update_golden)


def test_stability_doc_lists_every_kind():
    text = (ROOT / "docs" / "STABILITY.md").read_text()
    assert all(f"`{k}`" in text for k in KINDS)
    assert all(k in KINDS for k in EXPERIMENTAL_KINDS)


def test_experimental_notice_on_stderr_only(capsys, monkeypatch):
    from capdiff import llm_review
    monkeypatch.setattr(llm_review, "review", lambda old, new, F, model=None: [])
    main(["diff", str(EX / "v1"), str(EX / "v2"), "-f", "json", "--llm-review"])
    out, err = capsys.readouterr()
    json.loads(out)
    assert "--llm-review is experimental" in err


def test_experimental_marked_in_help(capsys):
    with pytest.raises(SystemExit):
        main(["diff", "--help"])
    assert "[experimental]" in capsys.readouterr().out


def cli_flags():
    from capdiff.cli import build_parser
    sub = next(a for a in build_parser()._actions if a.__class__.__name__ == "_SubParsersAction")
    return {name: sorted(o for a in sp._actions for o in a.option_strings) for name, sp in sub.choices.items()}


def test_cli_flags_golden(update_golden):
    flags = cli_flags()
    assert flags == golden("cli.json", flags, update_golden)


# --------------------------------------------------------------------------- CI contract check

import importlib.util  # noqa: E402
import subprocess  # noqa: E402

_spec = importlib.util.spec_from_file_location("check_contract", ROOT / "scripts" / "check_contract.py")


def _load_check():
    mod = importlib.util.module_from_spec(_spec)
    _spec.loader.exec_module(mod)
    return mod


def _git(cwd, *args):
    subprocess.run(["git", "-c", "user.email=t@t", "-c", "user.name=t", *args], cwd=cwd, check=True,
                   capture_output=True)


@pytest.fixture
def contract_repo(tmp_path):
    _git(tmp_path, "init", "-q")
    (tmp_path / "tests/golden").mkdir(parents=True)
    (tmp_path / "tests/golden/kinds.json").write_text("[]\n")
    (tmp_path / "CHANGELOG.md").write_text("# Changelog\n")
    _git(tmp_path, "add", ".")
    _git(tmp_path, "commit", "-qm", "base")
    return tmp_path


def test_contract_check_fails_on_golden_change_without_note(contract_repo):
    (contract_repo / "tests/golden/kinds.json").write_text('["x"]\n')
    _git(contract_repo, "commit", "-qam", "change")
    assert _load_check().check("HEAD~1", cwd=contract_repo) == 1


def test_contract_check_passes_with_changelog_note(contract_repo):
    (contract_repo / "tests/golden/kinds.json").write_text('["x"]\n')
    (contract_repo / "CHANGELOG.md").write_text("# Changelog\n- new kind x\n")
    _git(contract_repo, "commit", "-qam", "change")
    assert _load_check().check("HEAD~1", cwd=contract_repo) == 0


def test_contract_check_ignores_other_changes(contract_repo):
    (contract_repo / "README.md").write_text("hi\n")
    _git(contract_repo, "add", ".")
    _git(contract_repo, "commit", "-qm", "docs")
    assert _load_check().check("HEAD~1", cwd=contract_repo) == 0
