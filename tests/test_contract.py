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
