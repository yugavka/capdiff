"""Post or update capdiff's sticky pull request comment (stdlib only).

Used by the GitHub Action::

    python -m capdiff.ghcomment COMMENT.md [--always]

Reads GITHUB_TOKEN, GITHUB_REPOSITORY, GITHUB_EVENT_PATH and GITHUB_API_URL. One comment
per pull request, found by a hidden marker and edited in place on later pushes. Never
fails the job: a missing permission (pull requests from forks get a read-only token) or
an API error prints a warning and exits 0, so the gate result stays the only signal.
"""

from __future__ import annotations

import json
import os
import sys
import urllib.error
import urllib.request

from .report import PR_COMMENT_CLEAN, PR_COMMENT_MARKER

MAX_BODY = 65000   # GitHub limit is 65536 characters


class GitHubError(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(f"HTTP {status}: {message}")
        self.status = status


def _request(method: str, url: str, token: str, body: dict | None = None):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method, headers={
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "capdiff-action",
        **({"Content-Type": "application/json"} if data else {}),
    })
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            raw = resp.read()
    except urllib.error.HTTPError as e:
        try:
            msg = json.loads(e.read() or b"{}").get("message", "")
        except ValueError:
            msg = ""
        raise GitHubError(e.code, msg or e.reason) from None
    return json.loads(raw) if raw else None


def pr_number(event_path: str | None) -> int | None:
    if not event_path or not os.path.isfile(event_path):
        return None
    with open(event_path, encoding="utf-8") as fh:
        event = json.load(fh)
    pr = event.get("pull_request") or {}
    if pr.get("number"):
        return int(pr["number"])
    issue = event.get("issue") or {}
    if issue.get("pull_request") and issue.get("number"):
        return int(issue["number"])
    return None


def find_comment(api: str, repo: str, number: int, token: str):
    page = 1
    while True:
        items = _request("GET", f"{api}/repos/{repo}/issues/{number}/comments?per_page=100&page={page}",
                         token) or []
        for c in items:
            if PR_COMMENT_MARKER in (c.get("body") or ""):
                return c
        if len(items) < 100:
            return None
        page += 1


def upsert(body: str, *, api: str, repo: str, number: int, token: str,
           always: bool = False) -> str:
    """Create or update the sticky comment. Returns created, updated, unchanged or skipped.

    A clean result (nothing to review) only updates an earlier comment, so pull requests
    that never touched the agent's capabilities get no comment at all, unless ``always``.
    """
    if len(body) > MAX_BODY:
        body = body[:MAX_BODY - 200] + "\n\n…(truncated; see the full report)\n"
    existing = find_comment(api, repo, number, token)
    if existing:
        if existing.get("body") == body:
            return "unchanged"
        _request("PATCH", f"{api}/repos/{repo}/issues/comments/{existing['id']}", token, {"body": body})
        return "updated"
    if PR_COMMENT_CLEAN in body and not always:
        return "skipped"
    _request("POST", f"{api}/repos/{repo}/issues/{number}/comments", token, {"body": body})
    return "created"


def main(argv=None, env=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    env = os.environ if env is None else env
    always = "--always" in argv
    files = [a for a in argv if not a.startswith("--")]
    if len(files) != 1:
        print("usage: python -m capdiff.ghcomment COMMENT.md [--always]", file=sys.stderr)
        return 2

    def warn(msg):
        print(f"::warning title=capdiff PR comment::{msg}")
        return 0

    if not os.path.isfile(files[0]):
        return warn("no comment was rendered (capdiff did not finish); see the log above")
    body = open(files[0], encoding="utf-8").read()
    token, repo = env.get("GITHUB_TOKEN", ""), env.get("GITHUB_REPOSITORY", "")
    number = pr_number(env.get("GITHUB_EVENT_PATH"))
    if number is None:
        print("capdiff: not a pull request event, no comment posted")
        return 0
    if not token or not repo:
        return warn("no GitHub token; set `github-token` or `comment: false`")
    api = env.get("GITHUB_API_URL", "https://api.github.com").rstrip("/")
    try:
        what = upsert(body, api=api, repo=repo, number=number, token=token,
                      always=always)
    except GitHubError as e:
        if e.status in (401, 403, 404):
            return warn(f"could not comment on PR #{number} ({e}). Pull requests from forks get a "
                        "read-only token; otherwise add `permissions: pull-requests: write` to the "
                        "workflow. The check result and job summary are unaffected.")
        return warn(f"could not comment on PR #{number}: {e}")
    except (urllib.error.URLError, OSError, ValueError) as e:
        return warn(f"could not reach the GitHub API: {e}")
    if what == "skipped":
        print("capdiff: nothing to report, no comment posted")
    else:
        print(f"capdiff: PR comment {what}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
