"""Write the GitHub Action outputs from a capdiff JSON report.

    python -m capdiff.ghoutputs REPORT.json EXIT_CODE

Appends ``result``, counts by severity and ``report-json`` to ``$GITHUB_OUTPUT``. When
capdiff exited with an error (code 2) or the report is missing, the result is ``error``
and every count is 0, so a workflow can always read the outputs.
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

SEVERITIES = ("critical", "high", "medium", "low", "info")


def outputs(report: Path, code: int) -> dict[str, str]:
    doc = None
    if code != 2 and report.is_file():
        try:
            doc = json.loads(report.read_text(encoding="utf-8"))
        except ValueError:
            doc = None
    if not isinstance(doc, dict):
        return {"result": "error", **{s: "0" for s in SEVERITIES}, "report-json": ""}
    summary = doc.get("summary") or {}
    return {"result": str(doc.get("result") or ("fail" if code == 1 else "pass")).lower(),
            **{s: str(int(summary.get(s) or 0)) for s in SEVERITIES},
            "report-json": str(report)}


def main(argv=None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 2:
        sys.stderr.write("usage: python -m capdiff.ghoutputs REPORT.json EXIT_CODE\n")
        return 2
    values = outputs(Path(args[0]), int(args[1]))
    target = os.environ.get("GITHUB_OUTPUT")
    text = "".join(f"{k}={v}\n" for k, v in values.items())
    if target:
        with open(target, "a", encoding="utf-8") as fh:
            fh.write(text)
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
