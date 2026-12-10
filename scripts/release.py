"""Prepare a capdiff release, or print the notes of one.

    python scripts/release.py 0.8.0            # bump version, close "## Unreleased" in CHANGELOG.md
    python scripts/release.py 0.8.0 --title "lockfile"   # "## 0.8.0: lockfile"
    python scripts/release.py --notes 0.8.0    # print that CHANGELOG section (used by the release workflow)

After the bump: open a PR, merge it, then tag the merge commit on main:
    git tag -a v0.8.0 -m "capdiff 0.8.0" && git push origin v0.8.0
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
INIT = ROOT / "src" / "capdiff" / "__init__.py"
CHANGELOG = ROOT / "CHANGELOG.md"
SEMVER = re.compile(r"^\d+\.\d+\.\d+(rc\d+)?$")


def current_version() -> str:
    return re.search(r'__version__ = "(.+?)"', INIT.read_text(encoding="utf-8")).group(1)


def section(text: str, version: str) -> str | None:
    """Body of the '## <version>' section (heading may carry ': title')."""
    m = re.search(rf"^## {re.escape(version)}(?=[:\s]).*?$\n(.*?)(?=^## |\Z)", text, re.M | re.S)
    return m.group(1).strip() + "\n" if m else None


def is_prerelease(v: str) -> bool:
    return "rc" in v


def _key(v: str):
    """Order versions: 1.0.0rc1 < 1.0.0rc2 < 1.0.0."""
    m = re.match(r"^(\d+)\.(\d+)\.(\d+)(?:rc(\d+))?$", v)
    major, minor, patch, rc = m.groups()
    return (int(major), int(minor), int(patch), int(rc) if rc else float("inf"))


def bump(version: str, title: str | None) -> None:
    if not SEMVER.match(version):
        sys.exit(f"release: '{version}' is not X.Y.Z or X.Y.ZrcN")
    old = current_version()
    if _key(version) <= _key(old):
        sys.exit(f"release: {version} is not newer than the current {old}")
    log = CHANGELOG.read_text(encoding="utf-8")
    m = re.search(r"^## Unreleased\s*$\n(.*?)(?=^## |\Z)", log, re.M | re.S)
    if not m or not m.group(1).strip():
        sys.exit("release: CHANGELOG.md has no entries under '## Unreleased'")
    heading = f"## {version}" + (f": {title}" if title else "")
    log = log[:m.start()] + "## Unreleased\n\n" + heading + "\n\n" + m.group(1).strip() + "\n\n" + log[m.end():]
    CHANGELOG.write_text(log, encoding="utf-8")
    INIT.write_text(INIT.read_text(encoding="utf-8").replace(f'__version__ = "{old}"', f'__version__ = "{version}"'),
                    encoding="utf-8")
    print(f"capdiff {old} -> {version}. Next: commit, PR, merge, then on main:\n"
          f'  git tag -a v{version} -m "capdiff {version}" && git push origin v{version}')


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("version")
    ap.add_argument("--title", help="short name after the version in the CHANGELOG heading")
    ap.add_argument("--notes", action="store_true", help="print the CHANGELOG section of VERSION and exit")
    a = ap.parse_args(argv)
    if a.notes:
        body = section(CHANGELOG.read_text(encoding="utf-8"), a.version)
        if body is None:
            sys.exit(f"release: CHANGELOG.md has no '## {a.version}' section")
        sys.stdout.write(body)
        return 0
    bump(a.version, a.title)
    return 0


if __name__ == "__main__":
    sys.exit(main())
