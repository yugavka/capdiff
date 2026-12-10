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

**Status: not published and not scheduled.** The workflow runs only when
started by hand and uploads the page as an artifact.

## Files

| Path | What it is |
|---|---|
| `servers.py` | Watched servers: runner, package, launch args, placeholder env (same list as the research scan) |
| `watch.py` | `seed`, `scan` and `build` commands |
| `data/releases.json` | Every widening release found, newest first, with capdiff findings |
| `data/state.json` | Last version seen per server |
| `snapshots/<server>/<version>.json` | `tools/list` of the last version seen (the diff baseline) |
| `reviews.toml` | Hand review: `confirmed` or `cleared` (flagged but no new reach) with a note |
| `../.github/workflows/release-feed.yml` | Manual workflow: scan, build, upload artifact, optionally commit data |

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

Entries are unreviewed by default, and the page says so. Before an entry is
quoted anywhere else, add it to `reviews.toml`. `cleared` entries move to a
folded section on the page and drop out of RSS. High and critical entries
should always get a review.

## Going live (owner decision)

1. Make the repository public (or host the `_site` artifact elsewhere).
2. Enable GitHub Pages for the repository with "GitHub Actions" as source and
   add a deploy job after `scan`:

   ```yaml
     deploy:
       needs: scan
       runs-on: ubuntu-latest
       permissions: {pages: write, id-token: write}
       environment: github-pages
       steps:
         - uses: actions/download-artifact@v4
           with: {name: release-feed-site, path: _site}
         - uses: actions/upload-pages-artifact@v3
           with: {path: _site}
         - uses: actions/deploy-pages@v4
   ```

   (`actions/upload-pages-artifact` must then replace the plain artifact
   upload, or be added beside it.)
3. Set the repository variable `FEED_BASE_URL` to the page URL; the build
   step already passes it, so RSS links point at the page.
4. Uncomment `schedule` in the workflow. A daily run is enough; most servers
   release weekly at most.

## Caveats

Same as the research scan: heuristic classification from names, schemas,
annotations and descriptions; servers that load tools from a cloud backend,
need real credentials or are remote-only are not covered; default flags only;
tools are matched by name, so renames look new. Nothing in the feed is a
vulnerability report.
