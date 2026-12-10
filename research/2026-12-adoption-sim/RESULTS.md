# Simulated adoption: 300 public repositories (2026-12-10)

capdiff at commit `a886265` (branch for 1.0.0rc1). Question: if these repositories had
adopted capdiff, would it have crashed, flooded their pull requests, or changed finding
ids under them?

## Method

* GitHub code search for committed agent configs (`search.py`, the 12-09 queries plus
  Claude Code hooks): 3,457 candidate repositories.
* Stratified sample of 300 by client, seed 20261210 (`harvest.py`): Claude Code
  `.mcp.json` 34, Claude Code settings 42, Claude Desktop 41, Codex 42, Cursor 38, Gemini
  CLI 41, VS Code 42, other file names 20 (`.mcp.json.bak`, templates, copies).
* For each repository (`sim.py`): `capdiff init` at the first commit that has a config,
  then every later commit that changes a config (at most 40) replayed as a pull request
  with the policy init wrote, the same comparison the GitHub Action makes. 237 pull
  requests in total.
* Hand labels (`label.py`, `labels.csv`): 100 of those commits, picked at random from
  git history and labeled "capability change: yes / no / unsure" from the config diff
  alone, committed before capdiff was run on them (83 yes, 10 no, 7 unsure; 97 of them
  are replayed, 3 delete the config).
* Repositories were identified by a salted hash during the run; nothing committed here
  identifies a repository or commit. Clones lived in /tmp and were deleted.

## rc1 thresholds

| Check | Target | Result | |
|---|---|---|---|
| Crashes (traceback, or exit 2 on a valid config) | 0 | 0 | pass |
| Id churn: findings on cosmetic-only commits (parsed config unchanged) | 0 | 0 of 8 | pass |
| Same ids when the run is repeated | identical | 237 of 237 | pass |
| `init` finds the config, standard file names | ≥ 95% | 97.8% (265 of 271) | pass |
| High+ findings on commits labeled "no capability change" (median) | 0 | 0 (0 of 10 commits have any) | pass |

Other numbers: the gate failed on 9 of 237 pull requests (3.8%); median runtime per pull
request 0.17 s (p95 0.28 s); `init` on all 300 including backup and template file names
88.3%.

## What the simulation changed in capdiff

The first run (before these fixes) found two blockers and fixed them before rc1:

* A `.gemini/settings.json` that holds only a theme or other non-MCP settings was an input
  error, so the pull request that later added MCP servers to it exited 2 (5 pull requests).
  Client files at known locations are now read as an empty config.
* `capdiff init` only looked at the repository root. Configs under `plugins/x/.mcp.json`
  or `examples/claude_desktop_config.json` were not found, and a root `docker-compose.yml`
  without MCP services hid them. init success on standard file names went from 76% to 97.8%.

## Known issues (not blocking rc1)

* **Missed capability changes.** Of the 80 replayed commits labeled "yes", 10 got no
  finding. Six of those only narrow access (hooks or env removed, "ask" rules added) and
  one is a Codex-style `env_vars` key in a Claude config. Three are real misses:
  * Claude Code `enabledPlugins` gaining a plugin (3 commits): a plugin can bring MCP
    servers, hooks and commands; capdiff does not read `enabledPlugins` yet.
  * Gemini CLI `autoAccept: true` (1 commit): tool calls Gemini considers safe run
    without confirmation; capdiff does not read the setting yet.
* **Input errors on broken files are expected:** 22 pull requests exited 2. 17 are files
  that are not configs a client reads (a TypeScript file, a Jinja template, a
  `.connectors-reference` copy) and that the simulation passed on purpose; 5 are commits
  where the config was invalid JSON. `init` never selects such files.
* **Small "no change" sample.** Only 10 labeled commits changed no capability, so the noise
  result is weak evidence; most config commits in public repositories do change something.
* **Same author.** One person (Claude, for this project) wrote capdiff, the sampling code
  and the labels. The labels were committed before the run, but they are not independent.

## Reproduce

```bash
python research/2026-12-adoption-sim/search.py        # needs gh with code search
python research/2026-12-adoption-sim/harvest.py 300
python research/2026-12-adoption-sim/label.py show    # before running sim
PYTHONPATH=src python research/2026-12-adoption-sim/sim.py /tmp/adoption-sim/sample.json records.jsonl
python research/2026-12-adoption-sim/aggregate.py records.jsonl research/2026-12-adoption-sim/labels.csv
```

Code search results change over time, so a new run samples different repositories.
