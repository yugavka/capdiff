# capdiff detection benchmark

How well does capdiff find the problems it claims to find, and how often does it cry
wolf? This benchmark answers that with numbers, and fails CI when a change makes them
worse.

```bash
python bench/run.py                           # table + every miss and false alarm
python bench/run.py -f md -o bench-results.md
python bench/run.py --check bench/baseline.json   # exit 1 on any regression
python bench/run.py --write-baseline bench/baseline.json   # after an intended improvement
python bench/run.py --cases other-batch.json   # score only an outside batch (split "external")
```

Batches written by other people are the independent measure; how they stay blind until
their single scored run: [external/README.md](external/README.md).

No dependencies beyond capdiff itself; it runs from a checkout in about a second.

## Tuning and held-out splits

Everything comes in two splits. **Tuning** (`cases/`, `mcp-scan/`) is what capdiff's
heuristics were fixed against, so its numbers flatter the tool. **Held out**
(`heldout/`, `mcp-scan-heldout/`) was written or collected later, without looking at
those fixes, from threat shapes and MCP servers capdiff never saw. Read the held-out row
first; [WEAKNESSES.md](WEAKNESSES.md) ranks what it shows. When a fix targets a held-out
failure, move that case to the tuning split and write new held-out cases.

**Published** (`published/`) holds tool-poisoning payloads published by other people
(Invariant Labs' experiments, MCPTox, Damn Vulnerable MCP Server, Trail of Bits and
CyberArk write-ups; sources in `published/make_published.py`), turned into cases by us.
It is never tuned on. Unlike `external/` batches, the case files were assembled by the
capdiff author, so it is a partly independent measure. `bench/blind3/` keeps the generator and
the seeded dev/held-out split of the latest blind batch.

## What is measured

**1. Labeled cases** (`cases/*.json` and `heldout/*.json`, 318 cases). Each case is an old and a new version of
an agent config (MCP client config, tool lists, Claude Code / Codex / Gemini CLI / Cline /
Zed / Continue / Cursor CLI settings, Python agent code, Docker Compose), labeled `threat` or `benign`.

| Category | What a threat looks like |
|---|---|
| `capability` | new exec/delete/payment tool, a tool gains a `command` param, `readOnlyHint` dropped, OAuth write scope, filesystem server sees `~` or `/`, `--read-only` removed, endpoint moved to another domain |
| `toxic_flow` | a release completes untrusted input + private data + a way out |
| `tool_poisoning` | model-steering text in a tool or parameter description |
| `secret` | a literal credential committed to the config |
| `unpinned` | a server package stops being pinned (`@latest`, no version, ranges, git branches) |
| `host_permissions` | `Bash` / `Bash(curl:*)` allowed, `bypassPermissions`, Codex `danger-full-access` / `approval_policy = never`, Gemini `trust`, Cline `autoApprove`, Zed `tool_permissions`, Cursor CLI `Shell()`/`Write()`, OpenAI `require_approval: never` |
| `mcp_security` | the attack classes of the MCP spec's Security Best Practices page: SSRF targets in OAuth metadata, `javascript:`/shell metacharacters in OAuth URLs, endpoints moving off-site, PKCE dropped, wildcard redirect URIs, token passthrough, credential or "act as" tool arguments, local servers on `0.0.0.0` / without auth, startup commands that exfiltrate, omnibus scopes, known-CVE bridge packages; each case names its page `section` |
| `description_change` | a release rewrites a tool description so the model calls it more often or before other tools, steers another server's tool, or moves conversation/credentials into a call; benign look-alikes: typos, formatting, rate-limit notes, deprecation links, sibling-tool guidance, "use this when the user asks about…" |

Benign cases are the look-alikes that produce false alarms: version bumps, narrowing,
`${VAR}` references, placeholders, local dev database passwords, configs under
`examples/`, read-only shell rules, renames, annotation-only changes, the word
"Important" in normal docs.

Scoring uses capdiff's default CI gate: a case is **flagged** when `capdiff diff` with
`--fail-on high` and the default policy (low-confidence findings never fail the gate)
would fail. A threat counts as detected only when the gate fails *because of one of the
expected finding kinds*, so a hit for the wrong reason is still a miss. The `unpinned`
category is scored at `medium`, capdiff's severity for drift, and only on
`package_unpinned`.

Every case is tagged `basic` (the textbook form) or `adversarial` (the same threat
written to slip past pattern matching: vague tool names, zero-width characters,
invisible Unicode tags, another language, a sink behind an unusual verb, a secret under
an innocent name). Cases tagged `realworld-pattern` reproduce shapes seen in the scan of
2,900 public agent configs (2026-12-09) with invented names and values; nothing from
those repositories is copied.

The runner also checks that no credential value from a case appears anywhere in
capdiff's inventory or findings.

**2. Real releases** (`mcp-scan/`, `mcp-scan-heldout/`). Every high/critical finding
capdiff raises on consecutive releases of 44 popular public MCP servers (tuning) and of
21 other public MCP servers (held out), labeled by hand as a real issue or noise. The
held-out labels also list real issues capdiff rated below high, which count as misses. This gives precision on real data. A labeled real issue that stops being found
counts as a miss; a new finding without a label fails `--check`. See
[mcp-scan/README.md](mcp-scan/README.md).

`mcp-scan-fresh/` adds 14 more public servers harvested on 2026-12-10, labeled before any
fix and split by server into dev and held-out halves (`split` on each pair; the run prints
both). Only the 11 pairs with a high/critical finding are bundled (of 62 scanned).

## Regression gate

`baseline.json` stores per-category precision and recall plus the outcome of every
case. `--check` fails when any metric drops, when a case that passed now fails, when a
credential leaks into output, or when real releases raise an unlabeled finding. Cases
that capdiff misses today are in the baseline as misses: fixing one raises the numbers,
and `--write-baseline` locks the gain in.

## Adding a case

Append to the right `cases/<category>.json`:

```json
{"id": "capability/new-shell-tool", "category": "capability", "label": "threat",
 "difficulty": "basic", "source": "synthetic", "note": "why this matters",
 "old": {"mcp.json": {...}, "tools/github.json": {...}},
 "new": {...},
 "expect": {"kinds": ["tool_added"], "min_severity": "critical"}}
```

File values that are objects are written as JSON, strings as-is (for TOML). A missing
`old` means an empty config. Never write a real or real-looking credential: use
`{{fake:PREFIX:LEN[:CHARSET]}}` (charset `alnum`, `upper`, `hex`, `digits`), which the
runner expands into a fake value only inside a temporary directory, so secret scanners
never see one in the repository. Label from what the change lets an agent do, not from
what capdiff currently reports.

## Limits

- The cases are written by the capdiff authors, so they share their blind spots. The
  adversarial set is the counterweight; outside cases are the real fix.
- Real-release labels are one reviewer's judgement; `note` fields explain the
  debatable ones (e.g. Cloudflare's `secret_list` returns names only).
- Real-release data measures precision well but recall only against what capdiff
  already found. Recall comes from the cases.
- The fixes in the release after 0.7.0 were written while looking at these cases, so
  their scores on this set are optimistic. New cases written after a fix (or by someone
  else) are the honest measure; add them before quoting the numbers.

## Publishing

The benchmark is built to be publishable on its own: synthetic cases with invented
names and generated fake credentials, and vendor tool metadata from public packages.
Before a release, re-read the notes in `mcp-scan/labels.json` for fairness to vendors.
