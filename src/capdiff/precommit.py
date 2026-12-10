"""pre-commit hook: block a commit that widens what an agent can do.

pre-commit passes the staged agent config files that changed. Each one is
compared with its version at HEAD (a new file is compared with an empty
config), exactly like ``capdiff diff git:HEAD:FILE FILE``. With ``--path DIR``
the whole directory is compared once instead, so tool lists and configs in
it are read together (toxic flows across servers need that).

Exit codes follow ``capdiff diff``: 0 nothing at or above --fail-on,
1 something needs review, 2 a file could not be read.
"""

from __future__ import annotations

import argparse
import subprocess
import sys
import tempfile
from pathlib import Path

from . import cli


def _in_head(path: str) -> bool:
    return subprocess.run(["git", "cat-file", "-e", f"HEAD:{path}"],
                          capture_output=True).returncode == 0


def _diff(old: str, new: str, args) -> int:
    argv = ["diff", old, new, "--fail-on", args.fail_on]
    if args.policy:
        argv += ["--policy", args.policy]
    if args.min_confidence:
        argv += ["--min-confidence", args.min_confidence]
    return cli.main(argv)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="capdiff-pre-commit", description=__doc__.split("\n")[0])
    ap.add_argument("files", nargs="*", help="changed files (pre-commit passes them)")
    ap.add_argument("--path", help="compare this directory once instead of file by file")
    ap.add_argument("--fail-on", default="high", help="critical | high | medium | low | info | none")
    ap.add_argument("--policy", help="policy file with accepted changes and rules")
    ap.add_argument("--min-confidence", choices=["low", "medium", "high"])
    a = ap.parse_args(argv)

    if a.path:
        targets = [a.path.rstrip("/") or "."]
    else:
        targets = [f for f in a.files if Path(f).is_file()]
    if not targets:
        return 0

    worst = 0
    with tempfile.TemporaryDirectory(prefix="capdiff-pre-commit-") as tmp:
        empty = Path(tmp) / "empty.json"
        empty.write_text('{"mcpServers": {}}\n', encoding="utf-8")
        for target in targets:
            old = f"git:HEAD:{target}" if _in_head(target) else str(empty)
            print(f"capdiff: {target}", flush=True)
            rc = _diff(old, target, a)
            worst = max(worst, rc)
    if worst == 1:
        print("\ncapdiff: review the changes above, accept them in the policy file, "
              "or commit with --no-verify.", file=sys.stderr)
    return worst


if __name__ == "__main__":
    sys.exit(main())
