"""Sample repositories from the code-search candidates and clone them into /tmp.

    harvest.py [N=300]

Stratified by client (proportional to the candidates, at least 20 per client where that
many exist; seed 20261210). Clones are partial (``--filter=blob:none``): git fetches the
file versions the replay asks for. Writes /tmp/adoption-sim/sample.json with a salted hash per
repository (the salt is random per run and never stored).
"""

from __future__ import annotations

import hashlib
import json
import os
import random
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

WORK = Path("/tmp/adoption-sim")
# A random salt per run, never written down: a hashed id cannot be matched to a repository by
# hashing the (reproducible) code-search results.
SALT = os.urandom(16)
SKIP_SUFFIXES = (".bak", ".html", ".example", ".md", ".sample", ".template")


def client_of(path: str) -> str:
    p = path.lower()
    if p.endswith(".mcp.json"):
        return "claude-code-mcp"
    if ".cursor/" in p:
        return "cursor"
    if ".vscode/" in p:
        return "vscode"
    if ".claude/" in p:
        return "claude-code-settings"
    if ".codex/" in p:
        return "codex"
    if "claude_desktop_config" in p:
        return "claude-desktop"
    if ".gemini/" in p:
        return "gemini"
    return "other"


def repo_id(repo: str) -> str:
    return hashlib.sha256(SALT + repo.lower().encode()).hexdigest()[:12]


def stratified(cand: dict[str, list[str]], n: int, seed: int = 20261210) -> list[dict]:
    by_client: dict[str, list[tuple[str, list[str]]]] = {}
    for repo, paths in sorted(cand.items()):
        paths = [p for p in paths if not p.endswith(SKIP_SUFFIXES)]
        if paths:
            by_client.setdefault(client_of(sorted(paths)[0]), []).append((repo, sorted(paths)))
    total = sum(len(v) for v in by_client.values())
    rng = random.Random(seed)
    quota = {c: max(min(20, len(v)), round(n * len(v) / total)) for c, v in by_client.items()}
    while sum(quota.values()) > n:  # trim the largest strata
        quota[max(quota, key=quota.get)] -= 1
    picked = []
    for c, items in sorted(by_client.items()):
        rng.shuffle(items)
        for repo, paths in items[:quota[c]]:
            picked.append({"repo": repo, "id": repo_id(repo), "client": c, "paths": paths,
                           "clone": str(WORK / "clones" / repo_id(repo))})
    return picked


def clone(item: dict) -> tuple[str, str]:
    dest = Path(item["clone"])
    if (dest / ".git").is_dir():
        return item["id"], "exists"
    r = subprocess.run(["git", "clone", "--quiet", "--filter=blob:none", "--no-checkout",
                        f"https://github.com/{item['repo']}", str(dest)], capture_output=True, text=True,
                       timeout=900, env=dict(os.environ, GIT_TERMINAL_PROMPT="0", GIT_LFS_SKIP_SMUDGE="1"))
    return item["id"], "ok" if r.returncode == 0 else "clone failed"


if __name__ == "__main__":
    n = int(sys.argv[1]) if len(sys.argv) > 1 else 300
    cand = json.loads((WORK / "candidates.json").read_text())
    sample = stratified(cand, n)
    (WORK / "clones").mkdir(parents=True, exist_ok=True)
    with ThreadPoolExecutor(8) as ex:
        status = dict(ex.map(clone, sample))
    sample = [s for s in sample if status[s["id"]] != "clone failed"]
    (WORK / "sample.json").write_text(json.dumps(sample, indent=1))
    counts: dict[str, int] = {}
    for s in sample:
        counts[s["client"]] = counts.get(s["client"], 0) + 1
    print(json.dumps({"cloned": len(sample), "failed": sum(v == "clone failed" for v in status.values()),
                      "by_client": counts}))
