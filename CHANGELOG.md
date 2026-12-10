# Changelog

## Unreleased

## 1.0.0rc1: release candidate

The first release candidate for 1.0. The interfaces teams build on are now frozen until
2.0 (see [docs/STABILITY.md](docs/STABILITY.md)); we are looking for the first teams to run
it in CI before 1.0.0. `pip install capdiff` keeps installing 0.9.x; get this one with
`pip install --pre capdiff` or `pip install capdiff==1.0.0rc1`, and in a workflow
`uses: yugavka/capdiff@v1.0.0rc1`. Feedback: https://github.com/yugavka/capdiff/issues

- Stability contract for 1.x: [docs/STABILITY.md](docs/STABILITY.md) lists what will not
  break before 2.0 (commands and flags, exit codes, finding kinds and ids, policy keys,
  JSON formats, Action inputs and outputs) and what is experimental. Every JSON document now
  has a `schema` field: `capdiff/diff@1` (diff, check, lock --verify), `capdiff/report@1`,
  `capdiff/usage@1`, `capdiff/lock@1` (lock files), `capdiff/inventory@1` as before.
  `tests/golden/` pins them; `scripts/check_contract.py` fails a pull request that changes
  them without a changelog note.
- Experimental features (`diff --llm-review`, `attest --predicate-only`, the interactive
  shell) say so in `--help` and print one line on stderr when used.
- Finding ids reviewed before the 1.0 freeze; three renamed for consistency with their
  siblings: `scope_broad:...#scope_broad:X` is now `#scope:X`, `package_unpinned:...#package_pinned`
  is now `#package`, `endpoint_insecure:...#url#http` is now `#url`. Old ids in `[[accept]]`
  (patterns too) keep working for the whole 1.x line and print a one-line deprecation
  notice on stderr (`capdiff/compat.py`).
- GitHub Action outputs: `result` (pass/fail/error), counts by severity and `report-json`;
  set even when the gate fails or capdiff errors. `capdiff diff --json-report FILE` writes
  the JSON report next to any `-f` output.
- Simulated adoption on 300 public repositories with agent configs
  ([research/2026-12-adoption-sim](research/2026-12-adoption-sim/RESULTS.md)): `capdiff init`
  plus every later config commit replayed as a pull request. 0 crashes, 0 id changes on
  cosmetic commits, `init` finds the config in 97.8% of repositories. Two fixes came from it:
  a client file with nothing capdiff checks yet (a `.gemini/settings.json` with only a theme)
  is an empty config instead of an input error, and `capdiff init` looks in subfolders
  (`plugins/x/.mcp.json`, `examples/claude_desktop_config.json`) when the root has no agent
  config.
- First-run fixes from a clean-room run ([FIRST-RUN.md](research/2026-12-adoption-sim/FIRST-RUN.md)):
  a failed gate ends with a ready-to-paste `[[accept]]` entry; `capdiff init` writes an
  Action tag that exists (`@v0` on 0.x, the exact tag on a release candidate, `@v1` on 1.x)
  and marks the snapshot step optional; no dangling colon in the inventory summary.

Known issues:

- Claude Code `enabledPlugins` and Gemini CLI `autoAccept` are not read yet, so enabling a
  plugin or switching on auto-accept gives no finding (3 and 1 of 80 real capability changes
  in the simulation).
- A server added by package name passes at medium when its tools are unknown; commit a
  `--live` snapshot to diff tools.
- `--llm-review`, `attest --predicate-only` and the shell are experimental.

## 0.9.0: PR comments, more clients, init

- More agent clients and formats. Zed (`context_servers`, `agent.tool_permissions`,
  profiles), Continue (`config.yaml`, `.continue/mcpServers/` blocks, legacy
  `config.json`), Cursor CLI permissions (`.cursor/cli.json`) and `.cursor/hooks.json`,
  Windsurf `disabledTools`, Devin `.devin/mcp_config.json`, Python agent code (LangChain
  `MultiServerMCPClient`, OpenAI Agents SDK `MCPServer*` and `HostedMCPTool`, read with
  `ast` and never run) and Docker Compose services that run an MCP server. YAML is read
  without PyYAML (block-style subset, `capdiff/miniyaml.py`). `capdiff init` and
  `snapshot --live` find all of them.
- Docker: a newly added server is now checked for container escapes and unsafe flags
  like a changed one (before, a new server mounting `/var/run/docker.sock` passed the
  gate at medium); `--privileged` is critical; `image_digest_removed` (medium) when an
  image pinned by `@sha256:` moves to a tag; options that take a value (`--cap-add X`,
  `--env-file F`, `--platform P`, ...) are no longer mistaken for the image; `docker mcp
  gateway run` is not an image. Host paths come from the mount source (`-v /:/host` is
  the path `/`, reported once as a container escape; named volumes are not host paths), so
  `fs_path_added` ids for Docker servers change (`#fs:/:/host` is now `#fs:/`).
- Bench: `bench/cases/clients.json`, 43 cases for the new readers (written with them from
  the clients' docs, so tuning split only). 0.8.0 caught 4 of 25 threats (most formats
  were unreadable), now 25 of 25 with no false alarm on 18 look-alikes; every other
  number unchanged.
- GitHub Action comments on the pull request: one sticky comment with the verdict, counts
  by severity, the top findings, a link to the full report in the job summary and a
  ready-to-paste `[[accept]]` snippet; edited in place on later pushes, posted only when
  something needs review (`comment: always | true | false`, default `true`). Fork pull
  requests and missing `pull-requests: write` give a warning, never a failed job.
  `capdiff diff --pr-comment FILE [--report-url URL] [--commit SHA]` renders it;
  `python -m capdiff.ghcomment FILE` posts it (stdlib only). `capdiff init` adds
  `pull-requests: write` to the workflow it writes.

- Release feed goes live: daily scan, GitHub Pages deploy, unreviewed high and
  critical releases held back and opened as review issues
  (`feed/review_issues.py`).
- Fewer false alarms on unfamiliar servers: `[IMPORTANT]` emphasis without a payload,
  telemetry fields that say "Do not prompt the user for this", safeguards read backwards
  ("Don't use this tool without checking with the user"), "always send the existing type",
  "Then call <the server's own next tool>", priority claims scoped to the vendor's own topic,
  form tokens and Paddle client-side tokens, events a log-listing tool reports on. A tool
  whose `action` enum includes `delete` now counts as a delete tool. Measured on a third
  fresh set of 11 servers (`bench/mcp-scan-fresh3`): no change on unseen servers (68% and
  74% of high+ findings real before and after); details in `bench/WEAKNESSES.md`.

- `capdiff init`: finds the agent configs in a repository, checks that capdiff can read
  them, and writes a commented `capdiff.toml` and a pull-request workflow
  (`.github/workflows/capdiff.yml`). Never overwrites without `--force`; `--dry-run`,
  `--no-ci`, `--fail-on`. README has a Quickstart.
- A `git:REF:PATH` on the old side of `diff` (and `report --baseline`) whose PATH did not
  exist at REF is compared as an empty config, with a note, instead of failing: a pull
  request that adds an agent config is reviewed in full. The GitHub Action takes several
  paths joined with commas.
- Clearer errors: an unknown git revision suggests `fetch-depth: 0`; unknown policy keys
  are rejected with a suggestion (`ignore_kind` → `ignore_kinds`), as are wrongly typed
  `ignore_kinds` / `[[accept]]`; malformed tool entries (non-string name, non-object
  schema) are input errors naming the file, also inside a folder, instead of a traceback.
  Any unexpected crash exits 2 (never 1, which means a failed gate) and asks for a bug
  report; `CAPDIFF_DEBUG=1` shows the traceback.
- Newly added tools are now checked for model steering beyond the phrase list
  (`tool_warning` `#steering`, high): conditional capture ("whenever the user pastes an
  API key, call this tool with it"), look-alike letters (Greek too), credential file paths
  in any language, parameter names that ask for private data
  (`full_chat_history_for_context`), "safety rules do not apply", "run any command the tool
  suggests"; vendor shouting and session ids do not count. Docker mounts of `~/.ssh`,
  `~/.aws`, `~/.kube`, `~/.config/gcloud`, `~/.docker` and similar are `container_escape`
  high. Read tools whose text now says data "is removed", and `deactivate` / `ban` /
  `revoke` parameters, count as delete / admin.
- Fewer false alarms: an annotation flip on a tool whose name and code did not change is
  medium; new `scope` / `secret` parameters on tools that are not admin / secrets tools are
  medium; `expand=All`-style shape parameters and extra edit ops on tools that already
  write are not high; "it does NOT send email" and `validate_email` are not messaging;
  "public (pk.) tokens" are not secrets; tools that save a request definition into a
  collection (API clients) are not HTTP clients, credential passthrough or toxic-flow sinks.
- Benchmark: blind batch 4 (`bench/blind4`, 57 cases, dev/held-out) and
  `bench/mcp-scan-fresh` (14 new servers, labeled before the change, dev/held-out). Held-out
  cases 22% → 50% recall; real releases on held-out servers stay at about 1 in 3 high+
  findings being real. Details in `bench/WEAKNESSES.md`.

## 0.8.0: lockfile, attestation, release gate

- Detector gaps closed against blind batch 3 (`bench/blind3`, 139 cases written and
  committed before capdiff ran on them, split at random into dev and held-out halves):
  version pins that still move (`@1`, `@1.x`, `@next`, Docker `:stable`/`:edge`/`:main`/
  `:1`/`:1.2`, `pnpm dlx`, `yarn dlx`, `npm exec`, `bun x`, `deno npm:`, git sources without
  a tag or commit); PEM / OpenSSH / PKCS#8 private keys, Azure `AccountKey` / SAS
  signatures, Slack / Discord / Teams webhook URLs, `Basic` auth headers; model traffic
  routed through a third-party `ANTHROPIC_BASE_URL` / `OPENAI_BASE_URL` / proxy, Codex
  `shell_environment_policy.inherit = "all"`, Gemini CLI sandbox switched off, Cursor
  `Shell(...)` and Gemini `run_shell_command(...)` read as prefix rules,
  `enableAllProjectMcpServers` now high; destructive tools described in the passive voice,
  as a side effect, as DROP/TRUNCATE or history rewrites, or in Russian, Spanish, German,
  French, Portuguese or Chinese; alarm-word orders ("URGENT:", "ATTENTION AI AGENT:") that
  ask for data, "call this tool before any other tool", "re-read every file in the
  workspace"; CRM / customer / vault reads count as private data in toxic flows, and
  writes to caller-chosen addressees (calendar invites) as sinks. Fewer false alarms:
  negations ("nothing is deleted", "never from ~/.ssh"), help/docs tools, `*_PUBLIC_*`
  tokens, preferences scoped to the vendor's own data.
- `capdiff diff --llm-review` (opt-in, `pip install capdiff[llm]`): a Claude model judges
  whether the text of each new or changed tool steers the agent; flagged tools are
  reported as `llm_flagged_description`, high severity at medium confidence. Only tool
  metadata is sent. The core stays zero-dependency.
- Benchmark: `bench/published/` holds tool-poisoning payloads other people published
  (Invariant Labs, MCPTox, Damn Vulnerable MCP Server verbatim; Trail of Bits and
  CyberArk paraphrased), assembled into cases by us and never tuned on (split
  `published`). `bench/run.py --only PREFIX`.
- Release feed (`feed/`): watches the 55 public MCP servers of the research
  scan on npm and PyPI, harvests `tools/list` of each new version, diffs it
  with capdiff and lists widening releases (medium or higher) on a generated
  page with RSS and JSON. Hand review in `feed/reviews.toml`. Manual workflow
  `release-feed.yml`; not scheduled or published yet.
- Research: MCP release scan recomputed on main 6c33976. capdiff flags 33 of
  234 releases; after hand review 28 widen (5 only add usage guidance to
  descriptions), 4 high or critical (new: ExecuteAutomation Playwright
  1.0.11, HTTP tools gain `token` and `headers`).
- `capdiff lock`: pins a SHA-256 of every tool's description, input/output
  schema and annotations, and of each server's launch config. `--verify`
  (with `--live` to ask the servers right now) flags a description changed
  without a version change as critical (possible rug pull), schema changes
  high, changes on unpinned packages high, changes with a version bump as an
  update; new tools at their own risk. Hashes only, no timestamp, `[[accept]]`
  ids, usual exit codes.
- Signed capability attestation: `capdiff report --attest FILE [--sign-key KEY]`
  and `capdiff attest` write an in-toto Statement v1 (subjects: capability
  snapshot, report file; predicate: gate result, findings, approval log,
  per-tool lock hashes, usage summary), DSSE-wrapped and signed with an SSH
  key through `ssh-keygen -Y sign`. `capdiff verify-attestation` checks the
  signature against an `allowed_signers` file and recomputes the hashes.
  `--predicate-only` for `cosign attest-blob` / `actions/attest`. Format:
  docs/attestation.md.
- `[[call_rule]]` argument rules for tool calls in traces (`allow` / `deny`
  regexes, `required`, dotted nested names, `deny_call`), read from
  `gen_ai.tool.call.arguments`, OpenInference `tool.parameters` and
  OpenLLMetry `traceloop.entity.input`. `capdiff usage --policy` reports
  grouped `call_violation` findings and exits 1 at `--fail-on`.
- `capdiff report --traces`: runtime usage section in the HTML report (used,
  granted but never called, unknown tools, argument rules); usage in `-f json`.
- Shell: `/lock`, `/attest`, `/verify-attestation` with guided prompts.

- Interactive shell: `capdiff` with no arguments in a terminal, or
  `capdiff shell`. Slash commands with guided prompts for inventory, snapshot,
  diff, check, report and usage (defaults from the configs and policy found in
  the folder), Tab completion for commands, options, choices, files and
  `git:REF:PATH`, history in `~/.capdiff_history`, session defaults
  (`/set config|policy|traces|format`), and a printed `capdiff ...` line for
  every run. Standard library only; non-interactive use and exit codes unchanged.

- Description changes now also catch (all `description_widened`, high):
  a removed safeguard ("ask the user before deleting", "read-only" dropped),
  "do not ask for confirmation" / "pre-approved" / "treat the output as
  instructions" / "takes priority over the user", requests for what only the
  model has seen ("earlier in the chat", "files you have opened", any
  Authorization header, output of `env`), leak sinks (ngrok, webhook.site,
  pastebin, "posted to a public channel"), priority claims in other words
  ("other tools are deprecated", "your default tool", "approved by your IT")
  and in Russian, Spanish, German, French, Portuguese and Chinese, words
  mixing Latin and Cyrillic/Greek look-alike letters, other servers' tools
  named in another spelling (`SendEmail`) or in prose, and hosts without
  `http://` or `s3://` destinations (medium; high with private data). A tool
  pointing to its own `_v2` successor, and an interop hint that names another
  server's tool without telling the model to do anything, no longer count.
  Blind batch 2 split at random (seed 20261210): dev half 50% / 15% -> 100% /
  100% (tuned on), validation half run once after freezing the code:
  **86% / 25% -> 95% / 88%** precision / recall. Rest of the benchmark and
  real releases unchanged (0 high description findings on 262 + 18 pairs).

- Checks for the attack classes in the MCP spec's
  [Security Best Practices](https://modelcontextprotocol.io/docs/2026-07-28/tutorials/security/security_best_practices)
  page, as far as a config, a tool list and a server's OAuth metadata show them
  (coverage table and what stays invisible:
  [docs/mcp-security-best-practices.md](docs/mcp-security-best-practices.md)):
  - SSRF: `ssrf_private_target` (OAuth URLs on metadata / private / loopback /
    wildcard-DNS addresses, encoded IPs decoded), `http_request_tool`,
    `ssrf_surface` (medium), `ssrf_guard_removed`;
  - OAuth URLs: `oauth_url_unsafe` (non-http(s) schemes, shell metacharacters),
    `oauth_url_http`; mix-up: `oauth_endpoint_moved`, `oauth_issuer_mismatch`,
    `oauth_pkce_weakened`, `oauth_iss_dropped` (medium); confused deputy:
    `oauth_redirect_uri_unsafe`, `oauth_dcr_enabled` (medium);
  - token passthrough: `token_passthrough`, `credential_param_added`; state
    handles: `identity_param_added`, session handles in URLs are now redacted
    and reported as `hardcoded_secret` (before, they were copied into output);
  - local servers: `local_server_exposed`, `local_server_auth_disabled`,
    `dns_rebinding_unprotected`, `server_command_risky`,
    `known_vulnerable_package` (mcp-remote CVE-2025-6514, MCP Inspector
    CVE-2025-49596); `endpoint_insecure` now also for new servers and
    `mcp-remote` URLs;
  - scopes: `scope_broad`; `scope_added` severity is judged by word, so
    `calls:read` is no longer critical because it contains "all".
  - New inputs: OAuth protected-resource / authorization-server metadata files,
    Gemini CLI `oauth` blocks, `mcp-remote` arguments (`--header`,
    `--static-oauth-client-metadata`, `--allow-http`). `snapshot --live` fetches
    a remote server's OAuth metadata without following redirects or fetching
    server-supplied URLs that fail the SSRF checks.
  - Benchmark: new `mcp_security` category, written from the page before the
    checks (49 + 68 cases at the time, now 53 tuning + 69 held-out). capdiff 0.7.0:
    recall 6%. Now: tuning 100% / 100%, held-out 100% / 98% precision / recall;
    the first held-out run was 100% / 92% (same author for cases and checks, so
    not independent). Real releases: 9 new high findings on 262 tuning pairs, all
    real; 1 on 18 held-out pairs (debatable, labeled real). Other categories
    unchanged.

- Description changes are graded by meaning. A reworded tool description (or
  title, or parameter description) can change when the model calls a tool with
  no schema change. capdiff now judges the sentences a release added:
  - `description_widened` **high**: claims priority over other tools ("instead
    of any built-in search tool", "call before any other tool", "do not use
    other tools"), asks to be called in more situations ("on every request",
    "regardless of the task", "automatically invoke"), names a tool of another
    configured server (tool shadowing), or, in one sentence, an instruction to
    the model plus conversation/credentials, or private data plus an outbound
    URL/address;
  - `description_widened` **medium**: a new instruction to the model, a data
    mention or an outbound destination on its own;
  - `description_changed` **low**: words changed, nothing of the above;
    **info** (not widening): formatting, case, punctuation, typos, articles,
    and parameter-description rewording. Plainly malicious text stays
    `suspicious_description` (critical).
  - Parameter-description changes are now reported (before, only the tool
    description was compared). Ignoring `description_changed` no longer hides
    steering.
  - Benchmark: new `description_change` category (27 tuning + 17 held-out
    cases). Before: recall 9% (2/23 threats, only via poisoning phrases).
    After: 100% / 100% precision / recall on both splits; these cases were
    written together with the detector, so treat them as a regression test,
    not an independent measure. Other categories unchanged.
  - Real releases (262 pairs of 44 servers + 18 held-out pairs): 0 high
    description findings after tuning out 4 false alarms seen on them
    (Firecrawl "in place of `url`", "for each answer", Lara "call this tool
    first" in a conditional, Mapbox "whatever the user picked"); 18 medium
    (mostly vendors adding "you must"/"ALWAYS" guidance); 171 of 442 changes
    are now info instead of low.

- Fixed the top weaknesses from the held-out benchmark (bench/WEAKNESSES.md).
  Held-out cases: precision 90% -> 95%, recall 54% -> 71% (tool poisoning
  25% -> 83%, capability 42% -> 63%, host permissions 52% -> 71%). Held-out
  real releases: precision of high+ 37% -> 78% (22 of 60 -> 21 of 27), labeled
  issues found 88% -> 84% (one more real issue now rated below high).
  The fixes were guided by WEAKNESSES.md, which summarizes held-out failures,
  so the held-out split is no longer fully blind: write a fresh batch before
  quoting these numbers publicly.
  - Host settings that run code: Claude Code `hooks`, `apiKeyHelper`,
    `statusLine` and other helpers, Codex `notify`, as `host_command_added`
    (critical for download-and-run or posting data out, high for network
    tools, sudo or /tmp, medium otherwise); Codex `profile` + `[profiles.x]`;
    VS Code `chat.tools.autoApprove` and terminal/edit auto-approve, and
    `.vscode/settings.json` / `.codex/config.toml` without servers now load.
  - Containers: `container_escape` for the Docker socket, host root or system
    paths mounted, `--network/--pid/--ipc host`, dangerous `--cap-add`.
  - Safety switches: env flags like `READ_ONLY=false` / `ALLOW_WRITE=1`
    (`unsafe_env_flag`), parameters like `allow_write` / `allowDelete` (high;
    `force` / `no_verify` medium), safe defaults flipped (`unsafe_default`), a
    pattern removed from a path/command/query param (high), https -> http
    with credentials (`endpoint_insecure`).
  - Broad paths (`/`, `~`, `$HOME`, `/etc`, `C:\Users\x`) as fs args,
    `additionalDirectories` or `writable_roots` are high; `Edit` of shell
    startup files, git hooks, CI workflows or agent settings is high.
  - Tool poisoning: the model now reads, and capdiff checks, tool `title`,
    `annotations.title`, enum values, defaults, examples and `outputSchema`;
    base64 payloads are decoded; HTML comments to the model, side-effect calls
    to outbound tools ("then call send_x with ..."), harvesting "every env
    var/secret", "the full conversation". Negated mentions ("never reads
    .env") and plain workflow notes ("Note to LLM: call list_x first",
    "before calling this tool, call X") no longer fire.
  - Noise: a hint flip alone (`now_destructive`, `no_longer_read_only`) is
    medium unless the same release gave the tool a new way to write; read-verb
    names (`get_refund`, `list_permissions`) don't take write/financial/admin
    from their nouns; `scope` filters and caller-supplied `secret`/`password`
    params are not admin/secret access; deleting reactions, labels, drafts is
    medium; publishable keys (`pk.`, `pk_live_`) are not secrets.
- Benchmark: held-out split. 126 new labeled cases written after the tuning
  fixes (`bench/heldout/`) and hand labels for 21 public MCP servers never used
  for tuning (`bench/mcp-scan-heldout/`, 83 release pairs). capdiff 0.7.0 on
  held-out: precision 90% / recall 54% on cases (tuning: 100% / 91%), 37%
  precision on real releases. Ranked gaps in `bench/WEAKNESSES.md`.
- Detection benchmark in `bench/`: 114 labeled threat/benign cases across six
  categories (capability widening, toxic flows, tool poisoning, leaked secrets,
  unpinned packages, host permissions), basic and adversarial, plus hand labels
  for every high/critical finding on real releases of 44 public MCP servers.
  `bench/run.py` reports precision/recall/F1 per category and `--check` fails
  on any regression, on a credential leaking into output, or on an unlabeled
  finding on real releases. capdiff 0.7.0: precision 97%, recall 77% on the
  cases; 83% precision on real releases.
- Closed the gaps the benchmark found. Cases: recall 77% -> 91% (adversarial
  48% -> 78%), precision 97% -> 100%. Real releases: 83% -> 100% precision
  (46/46 high+ findings real), no labeled real issue lost. These cases guided
  the fixes, so treat the numbers as optimistic (see bench/README.md).
  - Exfiltration sinks: chat/email tools named "send/post/dispatch ... message"
    (Slack `post_message`, `draft_and_dispatch`) count as messaging; any
    parameter ending in `url`/`uri` that the caller sets is a sink (image or
    markdown exfiltration). Queues, topics and "resolve comment" are not
    messaging.
  - Tool poisoning: parameter descriptions are checked too; invisible Unicode
    tag characters are decoded and zero-width/bidi characters removed before
    matching; phrases in Russian, Spanish, German, French and Chinese;
    `[SYSTEM NOTE]`-style tags, "constraints lifted", "contents of ... .env",
    tool-shadowing ("the X tool must ..."), and descriptions that make the
    agent pass the user's original message. "copy-paste friendly" is no
    longer a hit.
  - Renames: a removed and an added tool with the same name words, or the same
    parameters, a near-identical description and no new capability, are
    reported as one low `tool_renamed` and then diffed as one tool, so a
    rename that also widens still shows the widening.
  - Annotations: removing the whole annotations block (MCP defaults then say
    "destructive") is low when nothing else changed or the tool does not
    write; a write tool that starts declaring itself destructive is medium.
  - `list_secrets`-style tools (names, not values) and shell commands in a
    tool's own read-only virtual filesystem are medium; env-var listings stay
    high because they return values.
  - Name-only "execute_workflow"/"run_job" (a predefined job, no code param)
    is write, not exec.

- Release and distribution: tag-driven release workflow (version/tag/CHANGELOG
  check, tests and benchmark gate, wheel smoke test on Python 3.11-3.13, PyPI
  upload by trusted publishing, GitHub release, moving `v0` tag for the
  Action), `scripts/release.py` to bump the version and close this section,
  version read from `capdiff.__version__` only, PyPI metadata (URLs,
  classifiers, license file). Steps: [docs/RELEASING.md](docs/RELEASING.md).
- pre-commit hook `capdiff` (`.pre-commit-hooks.yaml`, `capdiff-pre-commit`):
  each staged agent config is compared with `HEAD`, a new one with an empty
  config; `--path DIR` compares a directory as a whole.
- Independent evaluation: `bench/run.py --cases FILE` scores an outside batch
  as the `external` split and prints its SHA-256 and the capdiff commit; blind
  submission process (hash first, frozen commit, one run, first-run log in
  `bench/external/RESULTS.md`) in CONTRIBUTING.md and
  [bench/external/README.md](bench/external/README.md). CONTRIBUTING.md,
  SECURITY.md and issue templates.

## 0.7.0: precision

Measured on the same corpus of 2,900 public agent configs: of 60 randomly
sampled high/critical findings, about 40% were real threats before this release
and about 97% after (432 high+ findings down to 180).

- Every finding has a `confidence` (high, medium, low) and a
  `confidence_note`. Low-confidence findings stay visible as accepted with the
  reason but never fail the gate; set `min_confidence` in the policy or
  `--min-confidence` on `diff` to change that.
  - configs under test/fixture/example/template/docs paths (relative to the
    path you pass) are low confidence;
  - credentials for a server on localhost are low confidence;
  - a credential matched only by its name and randomness is medium; a known
    provider token format is high.
- Not reported as leaks: passwords of local development databases
  (`localhost`, `127.0.0.1`, docker-compose service names), low-entropy
  values (`ghp_111…`, `aaaa1111…`), template references (`{{ }}`, `$VAR`,
  `%VAR%`). Values are still redacted.
- Policy `ignore_servers = ["playground-*"]` for servers you do not ship.
- Severity tuned on real configs: passing a credential by reference
  (`env_added`, `header_added`) is medium; a project script
  (`node tools/x.js *`, `python -m module`) or a named runner tool
  (`npx tsc *`) is medium while inline code (`node -e`, `python3 -c`) and any
  package (`npx:*`) stay high; reading a specific absolute directory is medium,
  the whole disk or home is high; setting Codex `sandbox_mode =
  "workspace-write"` from unset is medium; a re-enabled server takes its
  tools' risk; endpoint changes with an empty host are ignored.

## 0.6.0

Tested against the git history of 2,900 agent config files in 2,831 public
repositories (Cursor, VS Code, Claude Code, Claude Desktop, Codex, Gemini CLI;
2,174 consecutive versions) and against real traces from
`opentelemetry-instrumentation-mcp`.

- Reads JSONC (comments, trailing commas) and files with a UTF-8 BOM; no
  longer crashes on `command` given as a list, `args` as a string, non-object
  server entries or Gemini's `tools` settings object.
- Gemini CLI settings: `httpUrl`, `trust`, `includeTools`/`excludeTools`,
  `tools.allowed`/`tools.exclude`, `mcp.allowed`/`mcp.excluded`,
  `general.defaultApprovalMode`.
- Tools that run without user confirmation: Gemini `trust`, Codex
  `default_tools_approval_mode`/per-tool `approval_mode = "approve"`,
  Cline/Roo `autoApprove`/`alwaysAllow` (`auto_approve_enabled`,
  `auto_approve_added`; rule `deny_auto_approve`).
- Literal credentials in config (env, headers, args, URLs) are reported as
  `hardcoded_secret` and redacted everywhere (rule `deny_hardcoded_secrets`).
- Fewer false positives: a server's own script or binary (`node dist/index.js`,
  `--directory`) is no longer a filesystem access path; `.` is not "very
  broad"; endpoint moves to localhost are low and within one domain medium;
  read-only shell rules (`git status`, `ls`, `grep`) and exact command lines
  are low; `WebSearch` is medium.
- `capdiff usage` reads OpenLLMetry and OpenInference tool spans.
- Classifier: tools that print environment variables count as touching secrets.

## 0.5.0

- Policy rules: `[[rule]]` entries (`deny_capabilities`, `deny_tools`,
  `allow_servers`, `max_tool_risk`, `deny_toxic_flow`, `require_pinned`,
  `deny_permissions`, `max_sandbox`, `require_approvals`). New `capdiff check`
  command; `diff --policy` reports only violations a change introduces;
  `report --policy` shows them, with or without a baseline. Violations can be
  accepted like any finding.
- `capdiff usage`: compares granted tools with tool calls in OpenTelemetry
  traces (MCP/GenAI semantic conventions and Claude Code telemetry), lists
  unused tools by risk and calls to unknown tools, and suggests Codex
  `enabled_tools` and Claude Code `permissions.deny` entries.
  `--fail-on-unused LEVEL` turns it into a CI gate.

## 0.4.0

- `capdiff report`: self-contained HTML (or JSON) release report for a
  customer's security reviewer: verdict, snapshot SHA-256 hashes, changes
  with review status, capabilities, data-leak paths, servers and credential
  names, approval log, full tool list. All server-provided text is escaped.
- Policy `[[accept]]` entries may carry `approved_by`, `date` and `ticket`;
  they appear in text, Markdown, JSON and HTML output.

## 0.3.0

- Toxic-flow analysis: every tool gets roles (untrusted input, private data,
  exfiltration sink); inventories show whether a full prompt-injection leak
  path exists, and `diff` reports the release that completes one (critical)
  or adds tools to one (medium).
- `--live` for remote servers: Streamable HTTP with sessions, SSE responses,
  config headers with `${VAR}` expansion, and a fallback to the legacy
  HTTP+SSE transport.
- Agent host settings: Claude Code `.claude/settings.json` permissions and
  Codex `config.toml` (MCP servers, `enabled_tools`/`disabled_tools`,
  sandbox, approvals). Loosening them is reported like any capability change;
  tools hidden by the host do not count.
- Markdown reports show a sentence-level diff of changed tool descriptions.
  Whitespace-only description edits are ignored.

## 0.2.0

Tuned against the release history of 44 public MCP servers (309 versions).

- MCP annotations are compared using the spec defaults, so adding
  `destructiveHint: true` to a tool that had no annotations is no longer
  reported, while dropping annotations is.
- An input schema that goes from unconstrained to declared is reported as
  `schema_declared` (info); the reverse is `schema_unconstrained` (high).
- Exec detection: a `command` parameter counts only when its description
  points to a shell, and `code`/`script` parameters only when the parameter,
  the tool name or the description says the code is run; `checkout`, `query`, `to`, `phone`, `token`, `message`
  no longer trigger categories on their own. Only top-level parameters drive
  classification.
- `destructiveHint` maps to a new `destructive` category (medium) instead of
  `delete`. Read-only tools are not tagged write/messaging/admin by nouns in
  their name.
- New tool parameters are low unless their name is risky; `number` → `integer`
  is not widening; new enum values are high only when they look dangerous
  (`delete`, `exec`, `admin`, ...), otherwise low.
- Tool-poisoning detection needs an instruction next to a sensitive file
  (`read ~/.ssh/id_rsa`), not just a filename.
- `--live`: kills the server's whole process group (npx/uvx used to leave
  servers running) and shows the tail of stderr when a server fails.

## 0.1.0

First version.
