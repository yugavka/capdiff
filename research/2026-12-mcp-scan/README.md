# MCP server release scan (December 2026)

Raw data and scripts behind the report *Silent scope creep: how MCP server
updates widen what AI agents can do*.

For 55 widely used public MCP servers we installed the first published
version and the seven most recent stable versions from npm or PyPI, started
each one over stdio with placeholder credentials, saved its `tools/list`
response, and diffed adjacent versions with capdiff.

## Headline numbers (capdiff main 9eb17d0, 10 December 2026)

| Measure | Value |
|---|---|
| Servers with at least two captured versions | 44 |
| Versions captured | 309 |
| Tools in latest versions | 854 (558 in first versions) |
| Consecutive release pairs analysed | 234 |
| Releases capdiff flags as widening (medium or higher) | 34 (15%) |
| ...after hand review: releases that widened capabilities | 28 (12%), 3 of them annotation-only |
| ...of which shipped as minor or patch versions | 24 |
| Releases with a high or critical widening | 4 (Cloudflare 0.2.0, ExecuteAutomation Playwright 1.0.11, Puppeteer reference 2025.4.7, GitHub reference 2025.1.17) |
| Releases whose descriptions changed (beyond cosmetic edits and parameter rewording) | 46 (20%), 25 servers |
| Servers that form a complete toxic flow on their own | 12 (capdiff flags 13; Stripe left out, see below) |
| Tools with no MCP annotations | 270 (32%) |

The 6 flagged releases left out after review only add usage guidance to a
description (`description_widened`, medium): airtable 1.9.6, azure 3.0.0,
magic-21st 0.1.0, mongodb 3.3.0, railway 0.1.8, shopify-dev 1.18.0. None adds
reach.

Since main 9eb17d0 capdiff also reports a toxic flow for Stripe 0.2.5. Its
untrusted input is `search_stripe_documentation` (Stripe's own docs) and its
sinks are `create_customer` (email) and `create_payment_link` (redirect URL).
We consider the docs search a weak untrusted source and keep the count at 12.

`stats.txt` has the full output, including every widening finding.

## Files

| Path | What it is |
|---|---|
| `servers.py` | The server list: runner, package, launch args, placeholder env |
| `harvest.py` | Installs each version and records `tools/list` into `snapshots/` |
| `snapshots/<server>/<version>.json` | Captured tool lists (`.err` = the version failed to start) |
| `snapshots/<server>/_versions.json` | The versions that were sampled |
| `analyze.py` | Diffs adjacent versions; `findings` and `inventory` modes print details |
| `stats.py` | Computes the numbers above; `-v` lists every widening release |

## Reproduce

```bash
pip install -e ../..        # capdiff from this repository
pip install packaging
python stats.py -v          # recompute from the committed snapshots
python analyze.py findings  # every finding for every version pair
```

To re-harvest (needs Node.js with `npx` and `uv`), run `python harvest.py`
or `python harvest.py <server> ...`. It starts third-party packages, so run
it in a throwaway container. Package lifecycle scripts are disabled, the
servers get a temporary `HOME` and placeholder keys, and credential-looking
variables are removed from their environment.

## Caveats

* Classification is heuristic. Every high and critical finding was reviewed
  by hand; medium findings were spot-checked.
* Old versions were installed with today's transitive dependencies, which can
  change their tool schemas (see `server-filesystem` 2025.7.1 to 2025.8.21).
* Tools are matched by name, so a rename counts as a new tool. The
  `server-everything` 2026.1.14 rewrite (`printEnv` → `get-env`, `zip` →
  `gzip-file-as-resource`) is one such release (rated medium); without it
  the total is 27 widening.
* Between 6cb7509 (27 widening, 3 high) and 6c33976 the MCP Security Best
  Practices checks added ExecuteAutomation Playwright 1.0.11 (HTTP tools gain
  `token` and `headers`, high), and description grading added the 5
  guidance-only releases above (a sixth, shopify-dev 1.18.0, after the
  detector fixes in 9eb17d0).
* Earlier capdiff versions rated 6 to 7 releases high or critical. Hand
  review found renames, annotation-only changes, a read-only virtual shell
  and a tool that sends nothing outside the service; the classifier was
  fixed (see CHANGELOG). The same fixes caught one release earlier versions
  missed: `puppeteer_navigate` gaining `allowDangerous` in 2025.4.7.
* A toxic flow means the three ingredients are present, not that a leak is
  possible in a given deployment.
* None of the findings is a vulnerability disclosure.
