"""Fail a pull request that changes the 1.x contract without saying so.

    python scripts/check_contract.py origin/main

The golden files under tests/golden/ pin what docs/STABILITY.md promises (JSON shapes,
finding kinds, ids, CLI flags). Changing one is sometimes right (a new kind, a new field),
but it must be visible to users: the same pull request has to touch CHANGELOG.md or
docs/STABILITY.md. Exit 1 when it does not.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path


def changed_files(base: str, cwd: Path | str = ".") -> list[str]:
    out = subprocess.run(["git", "diff", "--name-only", f"{base}...HEAD"], cwd=cwd, check=True,
                         capture_output=True, text=True).stdout
    return [line for line in out.splitlines() if line]


def check(base: str, cwd: Path | str = ".") -> int:
    files = changed_files(base, cwd)
    golden = [f for f in files if f.startswith("tests/golden/")]
    if not golden:
        return 0
    if "CHANGELOG.md" in files or "docs/STABILITY.md" in files:
        return 0
    print("check_contract: these files pin the 1.x stability contract and changed:\n  "
          + "\n  ".join(golden)
          + "\nSay what changed for users in CHANGELOG.md (or docs/STABILITY.md) in the same pull request.",
          file=sys.stderr)
    return 1


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__.strip().splitlines()[2].strip())
    sys.exit(check(sys.argv[1]))
