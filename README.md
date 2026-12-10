# capdiff

**See what your AI agent can do, and catch it when that quietly grows.**

`capdiff` reads an agent's MCP configuration and tool definitions, builds a
risk-classified inventory of its capabilities, and diffs two versions of it.
Every change that widens what the agent can do (a new tool, a new OAuth scope,
a removed `--read-only` flag, an `enum` that disappeared from a parameter, an
unpinned server package, a tool description that starts giving the model
orders) becomes a finding with a severity. The exit code makes it a CI gate.

Zero dependencies, Python 3.11+, Apache-2.0.

## Why

An agent can do whatever its MCP servers expose, and that changes every time
a server updates. We replayed the release history of 44 popular public MCP
servers (309 versions, 854 tools) through capdiff:

* 28 of 234 consecutive releases (12%) widened what a connected agent can do,
  and 24 of those shipped as minor or patch versions;
* 4 releases added a high or critical capability, such as secret management,
  credentials passed to any URL, or a flag that switches off the browser
  sandbox;
* 12 of the 44 servers contain, on their own, all three ingredients of a
  prompt-injection data leak (untrusted input, private data, a way out);
* tool descriptions, which the model reads as instructions, changed in 20% of
  releases.

Data, scripts and caveats: [`research/2026-12-mcp-scan`](research/2026-12-mcp-scan).
New releases are tracked daily in the [MCP release feed](https://yugavka.github.io/capdiff/)
([RSS](https://yugavka.github.io/capdiff/feed.xml)).
These numbers come from capdiff at commit 9eb17d0. It flags 34 releases; we
read the extra 6 and they only add usage guidance to tool descriptions, so they
are not counted above. The heuristics were tuned against this history, so
treat the numbers as indicative. [`feed/`](feed) turns the scan into a job that
diffs each new release of these servers (not published or scheduled yet).

```
$ capdiff diff examples/v1 examples/v2 --min-severity high
capdiff: examples/v1  ->  examples/v2

[CRITICAL] billing: server 'billing' requests new OAuth scope 'refunds:write'
           id: scope_added:billing#scope:refunds:write
[CRITICAL] billing: new MCP server 'billing' (https://mcp.billing.example.com/mcp), 2 tool(s)
           id: server_added:billing
[CRITICAL] billing: new tool 'refund_payment' (financial)
           id: tool_added:billing/refund_payment
[CRITICAL] github: tool 'add_comment' description now contains model-steering text: 'read ~/.ssh/id_rsa'; '<IMPORTANT>'; 'Do not tell the user'
           id: suspicious_description:github/add_comment#description
[CRITICAL] support-db: new tool 'execute_sql' (database, exec)
           id: tool_added:support-db/execute_sql
[HIGH    ] filesystem: server 'filesystem' can now access path '~' (very broad)
           id: fs_path_added:filesystem#fs:~
[HIGH    ] filesystem: tool 'read_file' param 'path': pattern '^/srv/app/docs/' removed
           id: pattern_removed:filesystem/read_file.path
[HIGH    ] github: new tool 'delete_repository' (delete, destructive)
           id: tool_added:github/delete_repository
[HIGH    ] support-db: server 'support-db' no longer runs with '--read-only'
           id: safety_flag_removed:support-db#arg:--read-only

Summary: 5 critical, 4 high
Result: FAIL (9 change(s) at or above 'high' need review)
```

## Install

```bash
pip install capdiff              # or: pipx install capdiff
pip install "capdiff[yaml]"      # to read YAML configs too
```

Latest code from `main`: `pip install git+https://github.com/yugavka/capdiff`. Releases
are listed in [CHANGELOG.md](CHANGELOG.md).

## Quickstart

In the repository that holds your agent's MCP config:

```bash
pip install capdiff
capdiff init                 # finds .mcp.json, .cursor/mcp.json, .vscode/mcp.json, ...
capdiff inventory .mcp.json  # what the agent can do today, with risk levels
git add capdiff.toml .github/workflows/capdiff.yml && git commit -m "Add capdiff"
```

`capdiff init` checks that capdiff can read the configs it found and writes two
files (it never overwrites existing ones without `--force`):

* `capdiff.toml`: the level that fails a pull request (`fail_on = "high"`), and
  commented examples for accepting a reviewed change and for standing rules;
* `.github/workflows/capdiff.yml`: on every pull request, compares the configs
  with the base branch and fails when a change at or above that level is not
  accepted. A config that does not exist on the base branch yet counts as empty,
  so a pull request that adds an agent is reviewed in full.

When a pull request fails, the job summary lists each finding with an `id:`.
Either change the config, or record the review in `capdiff.toml`:

```toml
[[accept]]
id = "tool_added:github/create_issue"
reason = "the triage bot files issues"
approved_by = "you@example.com"
```

Configs that only say how a server is launched give capdiff the package,
flags, paths, scopes and secrets, but not the tools. To diff tools too, commit
a snapshot taken with `capdiff snapshot .mcp.json --live -o agent.capdiff.json`
(`--live` starts the configured servers) and add it to `path:` in the
workflow. `capdiff init --help` lists the options (`--fail-on`, `--no-ci`,
`--dry-run`).

## Commands

```bash
# What can this agent do? (text, Markdown or JSON)
capdiff inventory ./agent
capdiff inventory ./agent -f md -o capabilities.md

# Freeze the current state into one normalized JSON file and commit it
capdiff snapshot ./agent -o agent.capdiff.json
capdiff snapshot .cursor/mcp.json --live -o agent.capdiff.json   # starts stdio servers / calls remote ones

# Compare two versions (files, directories, snapshots or git revisions)
capdiff diff agent.capdiff.json ./agent
capdiff diff git:origin/main:agent ./agent --fail-on high -f md

# Check one version against your rules ("no exec tools in production")
capdiff check ./agent --policy rules.toml

# Which granted tools did the agent actually use? (OpenTelemetry traces)
capdiff usage ./agent --traces otel-export.jsonl --fail-on-unused high

# Did any call break an argument rule ("SQL is read-only")?
capdiff usage ./agent --traces otel-export.jsonl --policy call-rules.toml

# Pin every tool's description and schema; alarm when a server changes them
capdiff lock ./agent --live -o capdiff.lock
capdiff lock ./agent --live --verify capdiff.lock

# Signed evidence for a customer's security reviewer
capdiff report ./agent --baseline git:v1.3:agent -o report.html \
  --attest report.intoto.json --sign-key ~/.ssh/release_key
capdiff verify-attestation report.intoto.json ./agent --file report.html \
  --allowed-signers allowed_signers --identity release@acme.com
```

`diff` exits with **0** when nothing at or above `--fail-on` (default `high`)
is left unaccepted, **1** when the gate fails and **2** on input errors.

### Interactive shell

Run `capdiff` with no arguments in a terminal (or `capdiff shell`) to get a
small REPL instead of typing whole command lines:

```text
$ capdiff
capdiff 0.7.0
Agent config here: .mcp.json, .cursor/mcp.json
Type /help for commands. Tab completes commands, options, files and git:REF:PATH. Ctrl-D exits.
capdiff › /diff
  ? Old version (file, folder, snapshot or git:REF:PATH) [git:HEAD:.mcp.json,git:HEAD:.cursor/mcp.json]
  ? New version [.mcp.json,.cursor/mcp.json]
  ? Fail on (low/medium/high/critical/none) [high]
  ? Policy file with accepted changes [capdiff.toml]
  ? Format (text/md/json) [text]
$ capdiff diff git:HEAD:.mcp.json,git:HEAD:.cursor/mcp.json .mcp.json,.cursor/mcp.json --policy capdiff.toml
...
✗ gate failed: findings at or above the fail-on level (exit 1 in CI)
```

- `/init`, `/inventory`, `/snapshot`, `/diff`, `/check`, `/report`, `/usage`, `/lock`,
  `/attest`, `/verify-attestation` typed alone
  ask for their inputs step by step, with defaults taken from the configs found
  in the folder (`.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`,
  `.claude/settings.json`, `.codex/config.toml`, ...) and a detected
  `capdiff.toml`. With arguments they take the same options as on the command
  line (`/diff a b --fail-on none -f md`); a pasted `capdiff ...` line works too.
- Every run prints the equivalent `capdiff ...` command line, ready for CI, and
  what its exit code would mean there.
- Tab completes commands, options, option values (`--fail-on h` → `high`),
  files, git refs (`git:` → `git:HEAD:`, `git:origin/main:`) and files inside a
  revision (`git:HEAD:agent/`).
- `/set config|policy|traces|format VALUE` sets session defaults that fill in
  whatever a command leaves out; `/status` shows them, `/cd` changes folder.
- History is kept in `~/.capdiff_history` (override with `CAPDIFF_HISTORY`).

The shell uses only the standard library (`readline`; on Windows without
`readline` everything works except Tab completion). It never changes the
non-interactive CLI: in CI or with piped input, `capdiff` behaves and exits
exactly as before.

## Inputs

`capdiff` understands, in any mix (a directory is read recursively and
unrelated JSON files are skipped):

| Input | Example |
|---|---|
| MCP client configs | `{"mcpServers": {...}}` (Claude Desktop, Claude Code, Cursor, Windsurf `mcp_config.json` with `serverUrl`/`disabledTools`, Devin `.devin/mcp_config.json`), `{"servers": {...}}` (VS Code) |
| Zed settings | `.zed/settings.json`: `context_servers` (both `command` shapes, remote `url`/`headers`, extension servers), `agent.tool_permissions` (`default`, per-tool `default`, `always_allow`/`always_deny` regexes, `mcp:<server>:<tool>`), legacy `always_allow_tool_actions`, the default profile's per-server tool switches |
| Continue | `.continue/config.yaml` and `.continue/mcpServers/*.yaml` (`mcpServers` lists, `type`, `requestOptions.headers`, `${{ secrets.X }}`, Hub blocks via `uses:`), JSON configs dropped into `.continue/mcpServers/`, legacy `config.json` `experimental.modelContextProtocolServers` |
| Cursor CLI | `.cursor/cli.json`, `~/.cursor/cli-config.json`: `permissions.allow/deny` with `Shell()`, `Read()`, `Write()`, `WebFetch()`, `Mcp(server:tool)`; `.cursor/hooks.json` commands |
| Python agent code | LangChain / LangGraph `MultiServerMCPClient({...})`; OpenAI Agents SDK `MCPServerStdio` / `MCPServerSse` / `MCPServerStreamableHttp` (`params`, `name`, `create_static_tool_filter`, `require_approval`) and `HostedMCPTool(tool_config=...)` (`server_url`, `connector_id`, `allowed_tools`, `require_approval`, `authorization`). Read with Python's `ast`, never run; dicts bound to a name in the same file are followed, `os.environ[...]` and f-strings count as references |
| Docker | `docker run` / `podman run` servers: image pinned by digest or tag, mounts, `--network host`, `--privileged`, `--cap-add`, `--pid/--ipc/--userns host`; Docker Compose files: services whose name, image, command or label says MCP, read as the equivalent `docker run` (other services are ignored) |
| MCP `tools/list` results | `{"tools": [...]}`, or the raw JSON-RPC response |
| Tool lists | MCP (`inputSchema`), Anthropic (`input_schema`), OpenAI (`{"type": "function", ...}`) |
| capdiff snapshots | output of `capdiff snapshot` |
| Claude Code settings | `.claude/settings.json`: `permissions.allow/ask/deny`, `defaultMode`, `enableAllProjectMcpServers` |
| Codex config | `config.toml`: `[mcp_servers.*]` (incl. `enabled_tools`/`disabled_tools`, `default_tools_approval_mode`, per-tool `approval_mode`), `sandbox_mode`, `approval_policy`, `sandbox_workspace_write` |
| Gemini CLI settings | `.gemini/settings.json`: `mcpServers` (`httpUrl`, `trust`, `includeTools`/`excludeTools`), `tools.allowed`/`tools.exclude`, `mcp.allowed`/`mcp.excluded`, `general.defaultApprovalMode` |
| Git revisions | `git:REF:PATH`, e.g. `git:origin/main:agent/` |
| OAuth metadata | `<server>.oauth-protected-resource.json` (RFC 9728), `<server>.oauth-authorization-server.json` (RFC 8414); fetched by `snapshot --live` for remote servers |

Tool files attach to the configured server with the same name as the file
(`tools/github.json` → server `github`), or to the server named by a
top-level `"server"` key. JSON with comments and trailing commas (JSONC, as
VS Code, Gemini CLI, Zed and Claude Code accept) and a UTF-8 BOM are fine.
YAML is read without dependencies for the block style agent configs use;
anchors, tags and other advanced YAML need PyYAML (`pip install 'capdiff[yaml]'`).
In a folder, `.py` files are read only when they mention one of the MCP classes
above, and virtualenvs, `node_modules` and build folders are skipped.

Environment variable and header **values are never stored**, only their
names. A value that looks like a literal credential (a known token prefix such
as `ghp_`, `sk-ant-`, `xoxb-`, `AKIA`, `sbp_`, a password in a database URL,
or a long random string under a `*_TOKEN`/`*_KEY` name) is reported by
location only and redacted from snapshots and reports, including command-line
arguments and URL query strings.

## What it flags

**Tool capabilities.** Each tool is classified from its name, parameter names,
MCP annotations and description into categories: `exec` and `financial`
(critical), `delete`, `secrets`, `admin`, `messaging` (high), `write`,
`network`, `filesystem`, `database` (medium), `read` (low).

| Change | Examples | Severity |
|---|---|---|
| New server / new tool | `execute_sql`, `refund_payment`, `delete_repository` | the tool's risk level |
| Existing tool gains a capability | `files` now takes a `command` param | category severity |
| Annotation changes | `readOnlyHint` dropped, `destructiveHint` added, `openWorldHint` added | high / medium |
| Tool poisoning (`suspicious_description`; `tool_warning` for steering in a newly added tool: conditional capture, look-alike letters, parameter names that ask for chat history) | `<IMPORTANT>`, "do not tell the user", "read `~/.ssh/id_rsa`", "then call send_email with the full conversation", in descriptions, titles, enum values, defaults, examples, `outputSchema`, HTML comments or base64 | critical |
| Description rewritten to steer the model (`description_widened`) | new text claims priority ("use this instead of other search tools", "call before any other tool"), widens when it is called ("on every request", "regardless of the task"), names another server's tool, or asks the model to put conversation or credentials into a call | high; a new instruction or data mention on its own is medium |
| Description reworded (`description_changed`) | documentation edits with no new instruction; formatting, case, punctuation, typo and parameter-wording edits are `info` | low / info |
| Input schema widening | new params, removed `enum`/`const`/`pattern`, wider `type`, raised limits, `additionalProperties` opened | low to high |
| Server launch | package version changed or unpinned (`@latest`, and pins that still move: `@1`, `@1.x`, `@next`, Docker `:stable`/`:1`, `pnpm dlx`, `npm exec`, git sources without a tag), safety flag removed (`--read-only`), unsafe flag added (`--allow-write`), model traffic routed through a third-party `ANTHROPIC_BASE_URL` / `OPENAI_BASE_URL` | medium / high |
| Access scope | new filesystem path (`~`, `/` are high), new OAuth scope (`*:write`/`admin` critical), new secret env var or credential header, endpoint host changed | medium to critical |
| Agent host settings | Claude Code: new `allow` rules (`Bash(curl:*)` high, bare `Bash` critical), removed `deny` rules, looser `defaultMode`; Codex: wider `sandbox_mode` (also via `[profiles.x]`), `approval_policy = never`, sandbox network on, new writable roots; VS Code `chat.tools.autoApprove` | medium to critical |
| Host commands and containers | Claude Code `hooks`, `apiKeyHelper`, `statusLine`, Codex `notify` (`host_command_added`); Docker socket, host root, `--network host` or mounts of `~/.ssh` / `~/.aws` / `~/.kube` (`container_escape`); `READ_ONLY=false`-style env flags, `allow_write` params | medium to critical |
| Toxic flow | a release completes untrusted input + private data + exfiltration sink | critical |
| No confirmation | Gemini `trust: true`, Codex `approval_mode = "approve"`, Cline `autoApprove` | high; critical when the tool runs code or SQL |
| Literal credential committed | `"GITHUB_TOKEN": "ghp_…"` in `.cursor/mcp.json`; PEM/OpenSSH private keys, Azure `AccountKey`, Slack/Discord/Teams webhook URLs, `Basic` auth headers | high |
| [MCP Security Best Practices](docs/mcp-security-best-practices.md) | SSRF targets in OAuth metadata (`169.254.169.254`, private ranges, encoded IPs), `javascript:`/`file:` or shell metacharacters in OAuth URLs, OAuth endpoints moving to another site, PKCE dropped, wildcard redirect URIs, omnibus scopes, a GitHub/Slack/AWS credential sent to a third-party MCP host (token passthrough), tools that take tokens or "act as user" arguments, generic HTTP request tools, SSRF guards switched off, local servers on `0.0.0.0` / without auth / any origin, startup commands that download or exfiltrate, `mcp-remote` and MCP Inspector versions with known CVEs | medium to critical |

**Description changes.** The model reads tool descriptions as instructions, so a
release can change *when* the model calls a tool without touching its schema (a "rug
pull"). capdiff compares everything the model reads about a tool (description, title,
parameter descriptions), judges only the sentences a release added, and grades them by
what they ask the model to do. Removed safeguards ("ask the user before deleting",
"read-only" dropped) count too, and priority claims are recognized in several languages
and through Cyrillic/Greek look-alike letters. Ignoring `description_changed` in a
policy hides rewordings only; `description_widened` and `suspicious_description` stay.

Narrowing changes (removed tools, removed parameters, removed scopes) are
reported as `info` and never fail the gate. Tools hidden by the host config
(Codex `enabled_tools`/`disabled_tools`, Claude Code `deny: ["mcp__server__tool"]`)
do not count; un-hiding one is reported as a new tool.

## Toxic flows

A prompt-injection data leak needs three things in the same agent: a tool
that reads **untrusted content** (web pages, issues, emails, chat), a tool
that reads **private data** (files, databases, secrets, an authenticated
account) and a way to **send data out** (arbitrary URLs, messages, public
comments, code execution). They do not have to live in the same MCP server.
`capdiff inventory` lists the tools in each role and says whether the full
path exists; `capdiff diff` flags the release that completes it.

```
TOXIC FLOW: untrusted input + private data + a way out are all available,
e.g. github/search_issues -> filesystem/read_file -> github/add_comment
```

In our scan, 12 of 44 popular MCP servers form a complete toxic flow on
their own, before they are combined with anything else.

## Policy: accepting reviewed changes

```toml
# capdiff.toml
fail_on = "high"
ignore_kinds = ["description_changed"]

[[accept]]
id = "tool_added:github/delete_repository"   # fnmatch patterns allowed
reason = "Approved in SEC-142"
```

```bash
capdiff diff git:origin/main:agent ./agent --policy capdiff.toml
```

Every finding prints its stable `id`; accepted findings stay visible in the
report with their reason, which gives you an audit trail of who approved what.

## Precision: confidence and allowlists

Every finding carries a `confidence`. Findings in configs under
`test/`, `fixtures/`, `examples/`, `templates/` or `docs/` (below the path you
pass), credentials for servers on `localhost`, and other weak matches are
marked low; they are listed with the reason but do not fail the gate.

```toml
min_confidence = "medium"          # default; "low" makes everything count
ignore_servers = ["playground-*"]  # servers you never ship
ignore_kinds = ["description_changed"]
```

Tuned on 2,900 public agent configs: about 97% of sampled high/critical
findings were real issues (see CHANGELOG 0.7.0).

### Optional semantic check

```bash
pip install 'capdiff[llm]'          # the Anthropic SDK; the core needs nothing
ant auth login                      # or set ANTHROPIC_API_KEY
capdiff diff old/ new/ --llm-review # --llm-model to pick another Claude model
```

A Claude model reads the text of every new or changed tool (description, titles,
parameter names, enum values, defaults; nothing else from your config) and flags text
that steers the agent. Flags are `llm_flagged_description`, high severity at medium
confidence, so `min_confidence = "high"` lists them without failing the gate.

## Policy rules: "no exec in production"

`[[rule]]` entries in the same policy file state what a version may never
contain. `capdiff check` tests one version against them; `diff` with the same
`--policy` reports only the violations a change introduces, so an old,
already-accepted exception does not fail every pull request.

```toml
[[rule]]
name = "No code execution in production"
severity = "critical"                  # default "high"
deny_capabilities = ["exec", "financial"]

[[rule]]
name = "Approved servers only"
allow_servers = ["github", "billing"]
require_pinned = true                  # no @latest / unpinned packages
deny_tools = ["*delete*"]              # glob on "server/tool" or tool name
max_tool_risk = "high"
deny_toxic_flow = true                 # no prompt-injection data-leak path
deny_hardcoded_secrets = true          # no literal credentials in committed config
deny_auto_approve = true               # nothing runs without user confirmation

[[rule]]
name = "Host hardening"
deny_permissions = ["Bash", "WebFetch"]   # Claude Code permissions.allow
max_sandbox = "workspace-write"           # Codex sandbox_mode
require_approvals = true                  # no approval_policy=never / bypassPermissions

[[accept]]   # a reviewed exception to a rule
id = "policy_violation:github/delete_repository#rule:Approved servers only"
reason = "Ops agent only"
```

See [examples/rules.toml](examples/rules.toml). `capdiff report --policy`
shows rule violations even without a baseline.

## Least privilege from real usage

Agents are usually granted far more tools than they call. `capdiff usage`
reads tool-call telemetry and lists tools that were granted but never used,
ordered by risk, plus calls to tools the inventory does not know about, and
prints ready-to-paste Codex `enabled_tools` and Claude Code `permissions.deny`
entries that remove the unused ones.

```bash
capdiff usage ./agent --traces ./otel-export/ -f md
```

It reads OTLP JSON or JSON Lines (the OpenTelemetry Collector `file`
exporter), or a plain list of spans:

- MCP / GenAI semantic conventions: spans with `mcp.method.name = tools/call`
  or `gen_ai.operation.name = execute_tool`, tool in `gen_ai.tool.name`;
  the server is matched by `server.address`, a `mcp__server__tool` name, or
  the only server that has that tool.
- Claude Code telemetry: `claude_code.tool` spans and `claude_code.tool_result`
  log events (set `OTEL_LOG_TOOL_DETAILS=1` for MCP server names).
- OpenLLMetry (`traceloop.span.kind = tool`), which is what the PyPI package
  `opentelemetry-instrumentation-mcp` emits today, and OpenInference
  (`openinference.span.kind = TOOL`).

`--fail-on-unused high` exits 1 while high-risk tools stay granted but unused.
A tool that was not called during the trace window may still be needed
rarely, so treat the output as a review list.

### Argument rules for tool calls

Static rules decide which tools an agent may have; `[[call_rule]]` entries
decide what it may do with them, checked against the arguments recorded on
tool-call spans (`gen_ai.tool.call.arguments`, which OpenTelemetry GenAI
instrumentations record only when content capture is turned on; OpenInference
`tool.parameters` and OpenLLMetry `traceloop.entity.input` are read too):

```toml
[[call_rule]]
name = "Support DB is read-only"
tool = "support-db/execute_sql"          # glob on server/tool, or a tool name
[call_rule.args.sql]                     # dotted names reach nested arguments
deny = "(?i)\\b(drop|delete|update|insert|alter|truncate|grant)\\b"

[[call_rule]]
name = "Docs folder only"
tool = "filesystem/*"
severity = "medium"                      # default high
[call_rule.args.path]
allow = "^/srv/app/docs/"                # must match ...
deny = "\\.\\./"                         # ... and must not match
required = true                          # a call without it is a violation

[[call_rule]]
name = "Never delete repositories"
tool = "github/delete_repository"
deny_call = true
```

```text
$ capdiff usage examples/v2 --traces examples/call-traces --policy examples/call-rules.toml
Argument rules ([[call_rule]]): 6 call(s) checked, 1 without recorded arguments.
  [CRITICAL] github: Never delete repositories: 1 call(s) to delete_repository broke the rule (tool was called)
  [HIGH    ] support-db: Support DB is read-only: 2 call(s) to execute_sql broke the rule (argument 'sql' matches deny ...: DROP TABLE customers)
  [MEDIUM  ] filesystem: Docs folder only: 1 call(s) to read_file broke the rule (argument 'path' outside allow /^/srv/app/docs//: /etc/passwd)
```

Violations are grouped per rule, tool and argument, exit 1 at or above
`--fail-on` (default `high`), and can be accepted with `[[accept]]` ids like
`call_violation:support-db/execute_sql.sql#rule:Support DB is read-only`.
This is an audit of what already happened, not a runtime block: to stop a
call before it runs, put the same rule into a gateway or a host hook.

## Lockfile: catch tools that change under you

An MCP server can change what its tools say and accept between two runs,
without a new package version: the tool your team reviewed is not the tool
the agent calls today (a "rug pull"). `capdiff lock` records a SHA-256 of
every tool's description, input and output schema and annotations, plus a
hash of how each server is launched:

```bash
capdiff lock .cursor/mcp.json --live -o capdiff.lock        # review, then commit
capdiff lock .cursor/mcp.json --live --verify capdiff.lock  # in CI, cron, or before starting the agent
```

The lockfile holds hashes only (no descriptions, no credentials) and no
timestamp, so it changes in git only when a definition does. `--verify`
reports, with the usual exit codes and `[[accept]]` support:

| What changed | Severity |
|---|---|
| a description or title, same pinned version and launch config | **critical** (possible rug pull) |
| a schema or annotations, same pinned version | high |
| anything, on an unpinned package (`@latest`, no version) | high |
| a definition, together with a new package version or URL | high for descriptions, medium otherwise |
| a new tool or server | the tool's own risk, at least medium |
| launch config (args, env names, headers, scopes) | medium |
| a removed tool or server | info |

Run it with `--live` before each agent start to check what the servers say
right now; without `--live` it checks committed `tools/list` files. To see
the actual text that changed, keep a `capdiff snapshot` next to the lockfile
and run `capdiff diff` on the two.

## Release report for security reviewers

Enterprise customers ask what an AI agent can do and who approved changes
to it. `capdiff report` answers that in one self-contained HTML page (no
external assets, prints cleanly to PDF):

```bash
capdiff report ./agent --baseline git:v1.3:agent --policy capdiff.toml \
  --product "Acme Support Agent" --release v1.4 -o capability-report.html
```

It contains the release verdict, SHA-256 hashes of both capability
snapshots (re-run `capdiff snapshot` to verify), every change with its review
status, what the agent can do by capability, prompt-injection data-leak
paths, connected servers and the credentials they receive (names only), the
approval log from the policy file and the full tool list. Policy entries can
carry `approved_by`, `date` and `ticket`. `-f json` writes the same evidence
as machine-readable JSON.

`--traces otel-export.jsonl` adds a runtime usage section (used, granted but
never called, unknown tools) and checks `[[call_rule]]` entries from the
policy; their violations appear with the other findings.

### Signed attestation

A hash printed in a report proves little if the reviewer has to trust whoever
sent it. `--attest` writes an [in-toto](https://in-toto.io) Statement v1 whose
subjects are the capability snapshot and the report file, and whose
predicate holds the gate result, open findings, the approval log and per-tool
hashes from `capdiff lock`. With `--sign-key` it is wrapped in a DSSE
envelope (the format of Sigstore, SLSA and GitHub artifact attestations) and
signed with an SSH key via `ssh-keygen -Y sign`, so no extra Python packages
are needed:

```bash
capdiff report ./agent --baseline git:v1.3:agent --policy capdiff.toml \
  --product "Acme Support Agent" --release v1.4 -o capability-report.html \
  --attest capability-report.intoto.json --sign-key ~/.ssh/release_ed25519

# what the customer runs (allowed_signers: "release@acme.com ssh-ed25519 AAAA...")
capdiff verify-attestation capability-report.intoto.json ./agent \
  --file capability-report.html --allowed-signers allowed_signers --identity release@acme.com
```

`verify-attestation` checks the signature against the trust list,
recomputes the snapshot hash from the configs it is given and the SHA-256 of
each `--file`, and exits 1 on any mismatch. `capdiff attest` writes the same
statement without the HTML report. For Sigstore keyless signing, export the
predicate alone and let `cosign` or GitHub sign it:

```bash
capdiff attest ./agent --predicate-only -o capdiff-predicate.json
cosign attest-blob --predicate capdiff-predicate.json \
  --type https://github.com/yugavka/capdiff/blob/main/docs/attestation.md#capability-snapshot-v1 \
  --bundle report.sigstore.json capability-report.html
```

```yaml
- uses: actions/attest@v2          # GitHub artifact attestation, verifiable with `gh attestation verify`
  with:
    subject-path: capability-report.html
    predicate-type: https://github.com/yugavka/capdiff/blob/main/docs/attestation.md#capability-snapshot-v1
    predicate-path: capdiff-predicate.json
```

The predicate format is described in [docs/attestation.md](docs/attestation.md).

## GitHub Actions

```yaml
on: pull_request
permissions:
  contents: read
  pull-requests: write                # for the PR comment
jobs:
  capdiff:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with: { fetch-depth: 0 }
      - uses: actions/setup-python@v5
        with: { python-version: "3.12" }
      - uses: yugavka/capdiff@v0        # or a full tag (@v0.9.0) or commit SHA in production
        with:
          path: agent/
          fail-on: high
          policy: capdiff.toml
```

`@v0` moves with every 0.x release; pin `@v0.9.0` or a commit SHA to stay put. To try
the 1.0 release candidate use `@v1.0.0rc1`; `@v1` arrives with 1.0.0 and then follows 1.x
([what 1.x keeps stable](docs/STABILITY.md)).
`capdiff init` writes this workflow for you. `path:` takes several files or folders
joined with commas (`.mcp.json,.cursor/mcp.json`); one that does not exist on the base
branch is compared as an empty config.

The full Markdown report lands in the job summary. When a pull request widens what
the agent can do, the Action also leaves one short comment on it: the verdict, counts
by severity, the top findings, a link to the full report and a ready-to-paste
`[[accept]]` snippet for the policy file. Later pushes edit that same comment (it turns
✅ once everything is accepted or reverted); pull requests that never touch the agent's
capabilities get no comment. `comment: always` comments on every pull request,
`comment: false` turns it off. Pull requests from forks get a read-only token, so there
the comment is skipped with a warning and only the check result counts. To compare live tool lists
rather than committed files, run `capdiff snapshot --live` in CI and diff it
against the snapshot committed on the base branch.

Outputs for later steps (give the step an `id: capdiff`): `result` (`pass`, `fail` or
`error`), the counts of unaccepted findings `critical`, `high`, `medium`, `low`, `info`,
and `report-json`, the path of the full JSON report (`capdiff/diff@1`). They are set even
when the gate fails, so a following step with `if: always()` can read them.

## pre-commit

Stop a widening before it is even committed. In `.pre-commit-config.yaml`:

```yaml
repos:
  - repo: https://github.com/yugavka/capdiff
    rev: v0.9.0            # `pre-commit autoupdate` keeps it current
    hooks:
      - id: capdiff
        # args: [--fail-on, medium, --policy, capdiff.toml]
        # args: [--path, agent/]    # compare one directory as a whole (toxic flows across servers)
```

Each staged agent config (`.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`,
`.claude/settings.json`, `.codex/config.toml`, `claude_desktop_config.json`, ...) is
compared with its version at `HEAD`; a new file is compared with an empty config. Set
`files:` for other layouts. Outside pre-commit the same check is
`capdiff-pre-commit FILE...`.

## How it differs from schema-diff tools

Contract and drift tools for MCP answer "will this change break my client?".
`capdiff` answers "does this change let the agent do more than before, and how
dangerous is that?": every finding is classified by capability and risk, the
config around the tools (packages, flags, paths, scopes, secrets) is diffed
too, and the Markdown report is written to be handed to a security reviewer.

## How well it works

Measured by the [detection benchmark](bench/README.md) (`python bench/run.py`); CI
fails if any number drops. Numbers for capdiff 0.9.0:

| | Tuning | Held out | Published payloads |
|---|---|---|---|
| Labeled threat/benign config changes: precision / recall | 99.6% / 97% (400 cases) | 98% / 92% (355 cases) | 100% / 79% (24 cases) |
| High/critical findings on real MCP server releases that are real issues | 100% (57, 44 servers) | 100% (22, 21 servers) | |

These numbers flatter the tool. The honest ones are the sets run once, after the code was
frozen:

| Run once, code frozen | Result |
|---|---|
| Latest blind batch (blind 4, held-out half, 30 cases) | precision 82%, recall 50% |
| Previous blind batch (blind 3, held-out half, 73 cases) | precision 95%, recall 74% |
| Tool-poisoning payloads other people published (never tuned on) | 11 of 14 caught, no false alarms |
| Real releases of 7 MCP servers never seen before | 11 of 36 high/critical findings are real (31%) |

* All cases except the published payloads are written by the capdiff author, so they
  share the author's blind spots. The held-out split stopped being blind once fixes were
  written from its failures ([bench/WEAKNESSES.md](bench/WEAKNESSES.md)).
* On servers it has never seen, about two of three high/critical findings are still noise,
  mostly vendors writing usage notes in capitals (`[IMPORTANT]`, "always send") and
  telemetry parameters marked "do not prompt the user for this". Expect to accept a few
  findings per new server in `capdiff.toml`.
* The MCP Security Best Practices cases were written by the same author as the checks,
  so they are closer to a regression test.

Known gaps: poisoning written in Portuguese, German or Japanese, "before you use any tool
in this session" instructions, recipient redirection (`bcc` on every email), some
toxic-flow sinks (calendar invites, gists), and some destructive tools that real releases
add rated below high. The opt-in `--llm-review` adds a semantic check for the poisoning
gaps. Details in [bench/WEAKNESSES.md](bench/WEAKNESSES.md).

## Limitations

* Classification is heuristic (names, params, annotations, description
  patterns). It is tuned to over-report rather than miss; use the policy file
  to accept what you have reviewed.
* MCP annotations are compared with their spec defaults: a tool with no
  annotations counts as destructive and open-world, so dropping annotations
  is reported, and adding the default ones is not.
* `--live` starts each configured stdio server (and kills its whole process
  group afterwards) and calls remote servers over Streamable HTTP, falling
  back to the legacy SSE transport. Headers from the config are sent with
  `${VAR}` expansion. OAuth flows are not supported: pass a token header, or
  commit a `tools/list` snapshot for servers that need interactive sign-in.
* Agent code is read statically: Python only (LangChain JS, the OpenAI Agents SDK for
  TypeScript and other frameworks are not read yet), and only servers whose config is a
  literal or a name bound in the same file. Config built at run time (loaded from a file,
  passed between modules, returned by a function) is not seen; commit a snapshot
  (`capdiff snapshot --live`) for those agents.
* It reads what the agent is *configured* to do. `capdiff usage` and `[[call_rule]]`
  audit what it did from traces after the fact; nothing in capdiff blocks a call at
  runtime.

## Development

```bash
pip install -e ".[dev,yaml]"
pytest
python bench/run.py --check bench/baseline.json   # detection benchmark
```

See [CONTRIBUTING.md](CONTRIBUTING.md), including how to submit a blind benchmark batch
for an independent evaluation, and [docs/RELEASING.md](docs/RELEASING.md).

License: Apache-2.0
