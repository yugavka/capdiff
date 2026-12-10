# Clean-room first run (2026-12-10)

A fresh virtualenv, `pip install` of the rc1 branch, and only the README's Quickstart,
on four public repositories from the simulated-adoption sample (Cursor, Claude Code
settings with `.mcp.json`, Codex with `.mcp.json` and Claude settings, VS Code with
Claude settings; not named here). In each: `capdiff init`, `capdiff inventory`, then one
edit to the config compared with `capdiff diff git:HEAD:PATH PATH --policy capdiff.toml`,
as the workflow does.

| Step | What happened | Fix |
|---|---|---|
| `capdiff init` | Found every config at the root in all four, wrote both files, printed the next steps. | none |
| Next steps | The second step (commit a `--live` snapshot to diff tools) reads like a required step and is long. | marked "Optional:" |
| Workflow written by init | Uses `yugavka/capdiff@v0`. For a 1.0.0rc1 install that is the 0.x Action, and `@v1` will not exist until 1.0.0. | `init` writes `@v0` for 0.x, the exact tag for a release candidate (`@v1.0.0rc1`), `@v1` for 1.x |
| `capdiff inventory` | With no tool lists: `2 server(s), 0 tool(s): ` with a dangling colon. | colon only when there are counts |
| A PR that widens (`Bash(curl:*)` allowed) | FAIL with the id, but nothing says what to do next unless you have read the README. | on FAIL the text output ends with a ready-to-paste `[[accept]]` entry and the policy file name |
| A PR that adds an exec server by package | Passes at medium ("tools unknown"): from the config alone capdiff cannot see tools. | none: documented; commit a `--live` snapshot (the optional step) to see tools |
| Broken JSON | Error names the file, line and column. | none |
