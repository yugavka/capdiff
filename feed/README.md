# MCP release feed

An automated, public-ready feed of releases of popular MCP servers that widen
what a connected agent can do. It is the December 2026 research scan
(`research/2026-12-mcp-scan`) turned into a running job: when a watched server
publishes a new version on npm or PyPI, the job starts it with placeholder
credentials, records `tools/list`, diffs it against the previous version with
capdiff and lists the release if it has a widening change rated medium or
higher.

Output: `_site/index.html` (page with severity filter), `_site/feed.xml`
(RSS 2.0) and `_site/releases.json`.

Live page: https://yugavka.github.io/capdiff/ (RSS: `feed.xml`, JSON:
`releases.json`). The workflow scans daily at 06:17 UTC, commits new snapshots
and data to `main`, and deploys the page to GitHub Pages. A push to `main`
that touches `feed/` (for example a new review) redeploys without scanning.

## Files

| Path | What it is |
|---|---|
| `servers.py` | Watched servers: runner, package, launch args, placeholder env (same list as the research scan) |
| `watch.py` | `seed`, `scan` and `build` commands |
| `data/releases.json` | Every widening release found, newest first, with capdiff findings |
| `data/state.json` | Last version seen per server |
| `snapshots/<server>/<version>.json` | `tools/list` of the last version seen (the diff baseline) |
| `reviews.toml` | Hand review: `confirmed` or `cleared` (flagged but no new reach) with a note |
| `review_issues.py` | Opens a review issue for each held high/critical release |
| `../.github/workflows/release-feed.yml` | Daily scan, commit data, build, deploy to Pages |

## Run locally

```bash
pip install -e ".[dev]"
python feed/watch.py build            # page from committed data, offline
python feed/watch.py scan git exa     # check two servers (installs and starts them)
python feed/watch.py scan             # all servers
```

`scan` runs third-party packages. Use a throwaway container or CI runner.
Package lifecycle scripts are disabled, `HOME` is a temporary directory and
token-like environment variables are removed before a server starts. A new
server added to `servers.py` gets a baseline on its first scan and no entry.
At most 3 new versions per server are processed per run (`FEED_MAX_NEW`).

The feed was seeded on 2026-12-10 from the research snapshots with capdiff
main 6c33976: 33 flagged releases, 5 of them cleared on review, 4 high or
critical confirmed.

## Review

Medium entries are published as soon as they are found and marked
*unreviewed* until someone adds them to `reviews.toml`.

High and critical entries are **held**: they are left out of the page, RSS and
JSON until `reviews.toml` has a verdict for them. For each held release the
workflow opens an issue titled `Review feed release: <id> (<severity>)` with
the findings and the TOML snippet to add. `confirmed` publishes it with the
note; `cleared` puts it in the folded "cleared on review" section and keeps it
out of RSS. Merging the review to `main` redeploys the page.

## Hosting

GitHub Pages with "GitHub Actions" as the source (Settings → Pages). The
`github-pages` environment is created on the first deploy. To serve the page
from another URL, set the repository variable `FEED_BASE_URL` so RSS links
point there.

## Caveats

Same as the research scan: heuristic classification from names, schemas,
annotations and descriptions; servers that load tools from a cloud backend,
need real credentials or are remote-only are not covered; default flags only;
tools are matched by name, so renames look new. Nothing in the feed is a
vulnerability report.
