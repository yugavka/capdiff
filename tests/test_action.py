"""GitHub Action contract: outputs and the JSON report behind them."""

import json
import subprocess
import sys
from pathlib import Path

from capdiff import miniyaml
from capdiff.cli import main

ROOT = Path(__file__).resolve().parent.parent
EX = ROOT / "examples"
OUTPUTS = {"result", "critical", "high", "medium", "low", "info", "report-json"}


def test_diff_writes_json_report_besides_text(tmp_path, capsys):
    report = tmp_path / "r.json"
    rc = main(["diff", str(EX / "v1"), str(EX / "v2"), "--json-report", str(report)])
    assert rc == 1
    assert "Summary:" in capsys.readouterr().out          # the normal text output is unchanged
    doc = json.loads(report.read_text())
    assert doc["schema"] == "capdiff/diff@1" and doc["result"] == "FAIL"


def test_action_declares_outputs():
    action = miniyaml.loads((ROOT / "action.yml").read_text())
    assert set(action["outputs"]) == OUTPUTS
    assert all(v.get("description") and v.get("value") for v in action["outputs"].values())


def _outputs(tmp_path, report, code):
    out = tmp_path / "gh_output"
    out.write_text("")
    subprocess.run([sys.executable, "-m", "capdiff.ghoutputs", str(report), str(code)], check=True,
                   env={"GITHUB_OUTPUT": str(out), "PYTHONPATH": str(ROOT / "src")})
    return dict(line.split("=", 1) for line in out.read_text().splitlines())


def test_outputs_from_report(tmp_path):
    report = tmp_path / "r.json"
    main(["diff", str(EX / "v1"), str(EX / "v2"), "--json-report", str(report)])
    doc = json.loads(report.read_text())
    got = _outputs(tmp_path, report, 1)
    assert got["result"] == "fail"
    assert got["critical"] == str(doc["summary"]["critical"]) and int(got["critical"]) > 0
    assert got["report-json"] == str(report)


def test_outputs_when_capdiff_failed_with_error(tmp_path):
    got = _outputs(tmp_path, tmp_path / "missing.json", 2)
    assert got["result"] == "error"
    assert all(got[s] == "0" for s in ("critical", "high", "medium", "low", "info"))
    assert got["report-json"] == ""
