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
