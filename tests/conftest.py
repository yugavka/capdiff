"""Shared test hooks.

Every Finding created anywhere in the test suite must use a kind listed in
capdiff.kinds.KINDS: the list of kinds is part of the 1.x stability contract
(docs/STABILITY.md). Production code never checks this, so an unlisted kind can
not crash a user; the tests catch it instead.
"""

import pytest

from capdiff import diff


@pytest.fixture(autouse=True)
def _known_finding_kinds(monkeypatch):
    from capdiff.kinds import KINDS
    orig = diff.Finding.__post_init__

    def check(self):
        if self.kind not in KINDS:
            pytest.fail(f"finding kind {self.kind!r} is not listed in capdiff/kinds.py")
        orig(self)

    monkeypatch.setattr(diff.Finding, "__post_init__", check)


def pytest_addoption(parser):
    parser.addoption("--update-golden", action="store_true",
                     help="rewrite tests/golden/*.json from the current output (contract change)")


@pytest.fixture
def update_golden(request):
    return request.config.getoption("--update-golden")
