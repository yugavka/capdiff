"""Open one GitHub issue per held (unreviewed high/critical) feed release.

    GH_TOKEN=... GITHUB_REPOSITORY=owner/repo python feed/review_issues.py _held.json

An issue is opened only if no issue (open or closed) already has the same title.
"""
from __future__ import annotations

import json
import os
import sys
import urllib.parse
import urllib.request

API = "https://api.github.com"


def _call(method: str, path: str, body: dict | None = None):
    req = urllib.request.Request(
        API + path, method=method,
        data=json.dumps(body).encode() if body is not None else None,
        headers={"Authorization": f"Bearer {os.environ['GH_TOKEN']}",
                 "Accept": "application/vnd.github+json",
                 "X-GitHub-Api-Version": "2022-11-28"})
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.load(r)


def title(entry: dict) -> str:
    return f"Review feed release: {entry['id']} ({entry['max_severity']})"


def body(entry: dict) -> str:
    lines = [f"capdiff rated `{entry['package']}` {entry['from']} → {entry['to']} "
             f"({entry['bump']} release, published {(entry.get('published') or '?')[:10]}) "
             f"**{entry['max_severity']}**. It stays off the public feed until it is reviewed.", "",
             "Findings:", ""]
    lines += [f"- [{f['severity']}] {f['message']}" for f in entry["findings"][:30]]
    lines += ["", "To publish or drop it, add to `feed/reviews.toml`:", "", "```toml",
              "[[review]]", f'id = "{entry["id"]}"',
              'verdict = "confirmed"  # or "cleared" if it adds no real reach',
              'note = "One sentence a reader of the feed can check."', "```"]
    return "\n".join(lines)


def main(path: str) -> None:
    repo = os.environ["GITHUB_REPOSITORY"]
    held = json.load(open(path))
    for entry in held:
        t = title(entry)
        q = urllib.parse.quote(f'repo:{repo} is:issue in:title "{entry["id"]}"')
        found = _call("GET", f"/search/issues?q={q}")
        if any(i["title"] == t for i in found.get("items", [])):
            print(f"exists: {t}")
            continue
        issue = _call("POST", f"/repos/{repo}/issues", {"title": t, "body": body(entry)})
        print(f"opened: {issue['html_url']}")


if __name__ == "__main__":
    main(sys.argv[1])
