# Real releases: public MCP servers

`snapshots/<server>/<version>.json` are `tools/list` results of published releases of
public MCP servers (npm/PyPI/Docker), taken on 2026-12-09 by starting each release with
`npx`/`uvx` and dummy API keys. Tool names, descriptions and schemas are the vendors'
own text, quoted unchanged. No configuration, credential or user data is included.

`labels.json` lists, for each release pair, every high/critical finding capdiff raises
and a hand label:

- `tp`: a real widening (new code execution, deletion, secret access, outbound
  messaging, admin rights, a completed toxic flow, model-steering text) that a reviewer
  should see before approving the upgrade.
- `fp`: noise or a severity that is clearly too high: renames, annotation-only changes,
  read-only tools misread as execution, the account's own queue read as messaging.

Only the 20 pairs with high/critical findings are bundled. The full scan (309 snapshots
of 44 servers, 262 consecutive pairs, 14 MB) is kept outside the repository; with it
unpacked, `python bench/run.py --full-scan DIR` also lists any new high/critical finding
on the 242 pairs that are quiet today.

When capdiff starts raising a finding that has no label, `run.py --check` fails and
prints it, so a heuristics change can't silently add noise: label it here.
