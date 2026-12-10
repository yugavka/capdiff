"""The detection benchmark (bench/) runs, matches its baseline and catches regressions."""
import json
import sys
from pathlib import Path

BENCH = Path(__file__).resolve().parent.parent / "bench"
sys.path.insert(0, str(BENCH))
import run  # noqa: E402


def test_benchmark_matches_baseline(tmp_path, capsys):
    assert run.main(["--check", str(BENCH / "baseline.json"), "-o", str(tmp_path / "out.txt")]) == 0


def test_check_reports_regressions(tmp_path):
    res = {"capdiff_version": "x", "fail_on": "high", "cases": [], "mcp_scan": run.run_scan("high"),
           "mcp_scan_heldout": run.run_scan("high", folder="mcp-scan-heldout"),
           "mcp_scan_fresh": run.run_scan("high", folder="mcp-scan-fresh"),
           "mcp_scan_fresh3": run.run_scan("high", folder="mcp-scan-fresh3")}
    base = json.loads((BENCH / "baseline.json").read_text())
    res["cases"] = [{"id": cid, "outcome": "fn" if out == "tp" else out, "secret_leaked_into_output": False}
                    for cid, out in base["outcomes"].items()]
    res["cases_score"] = run.score([{**c, "category": c["id"].split("/")[0], "difficulty": "basic", "split": "tuning",
                                     "confidence": None} for c in res["cases"]])
    p = tmp_path / "base.json"
    p.write_text(json.dumps(base))
    problems = run.check(res, p)
    assert any(pr.startswith("case ") and "tp -> fn" in pr for pr in problems)


def test_no_real_looking_credentials_in_cases():
    import re
    text = "".join(p.read_text() for d in ("cases", "heldout") for p in (BENCH / d).glob("*.json"))
    text = text.replace("AKIAIOSFODNN7EXAMPLE", "")  # AWS's documented example key, used as a benign case
    assert not re.search(r"(ghp_|sk-ant-|xox[bp]-|AKIA|sk_live_|AIza|sbp_)[A-Za-z0-9]{8,}", text)


def test_fake_values_are_deterministic():
    a = run.expand_fakes("{{fake:ghp_:36}}", "s")
    assert a == run.expand_fakes("{{fake:ghp_:36}}", "s") and a.startswith("ghp_") and len(a) == 40
