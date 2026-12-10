"""Replay a repository's agent-config history as if it had adopted capdiff.

For one cloned repository and the config paths it holds:

1. at the first commit that has any of the paths, run ``capdiff init`` (does it find the
   configs and write a working policy?);
2. treat every later commit that changes a config as a pull request: run
   ``capdiff diff git:PARENT:path,... git:COMMIT:path,...`` with the policy init wrote,
   the same comparison the GitHub Action makes;
3. record exit code, Python tracebacks, findings by severity, ids, runtime, and whether
   the change was only cosmetic (the parsed config is equal).

Records never hold the repository name, only the id the caller passes (a hash).
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import tempfile
import time
import tomllib
from pathlib import Path

SEVERITIES = ("critical", "high", "medium", "low", "info")
# file names a client actually reads; backups, templates (.bak, .jinja, ...) and copies are not
STANDARD_NAMES = {".mcp.json", "mcp.json", "settings.json", "settings.local.json", "config.toml",
                  "claude_desktop_config.json", "mcp_config.json"}


def supported(paths: list[str]) -> bool:
    return any(Path(p).name in STANDARD_NAMES for p in paths)
TIMEOUT = 180


def git(repo: Path, *args: str, check: bool = True) -> str:
    r = subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True, timeout=600,
                       env=dict(os.environ, GIT_TERMINAL_PROMPT="0", GIT_LFS_SKIP_SMUDGE="1"))
    if check and r.returncode:
        raise RuntimeError(f"git {' '.join(args[:2])}: {r.stderr.strip()[-200:]}")
    return r.stdout


def _parse(text: str, path: str):
    """Parsed config for the cosmetic check, or None if it does not parse."""
    text = text.lstrip("﻿")
    try:
        if path.endswith(".toml"):
            return tomllib.loads(text)
        try:
            return json.loads(text)
        except ValueError:
            sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))
            from capdiff.loader import strip_jsonc
            return json.loads(strip_jsonc(text))
    except Exception:
        return None


def _show(repo: Path, sha: str, path: str) -> str | None:
    r = subprocess.run(["git", "-C", str(repo), "show", f"{sha}:{path}"], capture_output=True, timeout=120)
    return r.stdout.decode("utf-8", "replace") if r.returncode == 0 else None


def _run(cmd: list[str], cwd: Path) -> tuple[int, str, str, float]:
    t = time.monotonic()
    try:
        r = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=TIMEOUT)
        return r.returncode, r.stdout, r.stderr, time.monotonic() - t
    except subprocess.TimeoutExpired:
        return -1, "", "timeout", time.monotonic() - t


def _crashed(stderr: str) -> bool:
    return "internal error" in stderr or "Traceback (most recent call last)" in stderr


def _record(repo_id, kind, sha, client, code, err, secs, **extra) -> dict:
    rec = {"repo": repo_id, "kind": kind, "commit": sha[:12], "client": client, "exit": code,
           "traceback": _crashed(err), "error": err.strip().splitlines()[-1][:300] if code == 2 or code < 0 else "",
           "counts": {s: 0 for s in SEVERITIES}, "ids": [], "seconds": round(secs, 3), "cosmetic": False}
    rec.update(extra)
    return rec


def _sanitize(msg: str, repo: Path) -> str:
    return msg.replace(str(repo), "<repo>")


def replay(repo_dir: Path, capdiff_cmd: list[str], paths: list[str], repo_id: str, client: str,
           max_prs: int = 40) -> list[dict]:
    repo_dir = Path(repo_dir)
    log = git(repo_dir, "log", "--format=%H %P", "--reverse", "--topo-order", "--", *paths)
    commits = [line.split() for line in log.splitlines() if line.strip()]
    if not commits:
        return []
    out: list[dict] = []
    first = commits[0][0]
    head = git(repo_dir, "rev-parse", "HEAD").strip()
    policy = None
    with tempfile.TemporaryDirectory() as tmp:
        git(repo_dir, "checkout", "-q", "--detach", "-f", first)
        try:
            code, so, se, secs = _run([*capdiff_cmd, "init"], repo_dir)
            found = [p for p in paths if p in so]
            out.append(_record(repo_id, "init", first, client, code, _sanitize(se, repo_dir), secs,
                               init_ok=code == 0 and bool(found), supported=supported(paths)))
            pol = repo_dir / "capdiff.toml"
            if code == 0 and pol.is_file():
                policy = Path(tmp) / "capdiff.toml"
                policy.write_text(pol.read_text())
        finally:
            git(repo_dir, "reset", "-q", "--hard", check=False)
            git(repo_dir, "clean", "-qfd", check=False)
            git(repo_dir, "checkout", "-q", "--detach", "-f", head, check=False)
        for sha, *parents in commits[1:max_prs + 1]:
            if not parents:
                continue
            parent = parents[0]
            new_paths = [p for p in paths if _show(repo_dir, sha, p) is not None]
            if not new_paths:
                continue  # the config was deleted
            old_arg = ",".join(f"git:{parent}:{p}" for p in new_paths)
            new_arg = ",".join(f"git:{sha}:{p}" for p in new_paths)
            report = Path(tmp) / "r.json"
            report.unlink(missing_ok=True)
            cmd = [*capdiff_cmd, "diff", old_arg, new_arg, "--json-report", str(report), "-f", "text"]
            if policy:
                cmd += ["--policy", str(policy)]
            code, so, se, secs = _run(cmd, repo_dir)
            olds = [_parse(_show(repo_dir, parent, p) or "", p) for p in new_paths]
            news = [_parse(_show(repo_dir, sha, p) or "", p) for p in new_paths]
            texts_differ = any(_show(repo_dir, parent, p) != _show(repo_dir, sha, p) for p in new_paths)
            cosmetic = texts_differ and None not in olds and None not in news and olds == news
            rec = _record(repo_id, "pr", sha, client, code, _sanitize(se, repo_dir), secs, cosmetic=cosmetic)
            if report.is_file():
                doc = json.loads(report.read_text())
                rec["counts"] = {s: int((doc.get("summary") or {}).get(s) or 0) for s in SEVERITIES}
                rec["ids"] = sorted(f["id"] for f in doc.get("findings") or [])
            out.append(rec)
    return out


def main() -> int:
    """sim.py SAMPLE.json OUT.jsonl  (sample: [{"id", "client", "clone", "paths"}])"""
    sample = json.loads(Path(sys.argv[1]).read_text())
    capdiff_cmd = [sys.executable, "-m", "capdiff"]
    done = set()
    out = Path(sys.argv[2])
    if out.is_file():
        done = {json.loads(line)["repo"] for line in out.read_text().splitlines() if line.strip()}
    with out.open("a") as fh:
        for item in sample:
            if item["id"] in done or not Path(item["clone"]).is_dir():
                continue
            try:
                recs = replay(Path(item["clone"]), capdiff_cmd, item["paths"], item["id"], item["client"])
            except Exception as exc:  # a git problem, not a capdiff one
                recs = [{"repo": item["id"], "kind": "skipped", "client": item["client"],
                         "error": re.sub(r"https://\S+", "<url>", str(exc))[:200]}]
            for r in recs:
                fh.write(json.dumps(r) + "\n")
            fh.flush()
            print(item["id"], len(recs), flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
