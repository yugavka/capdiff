# What capdiff 1.x promises not to break

capdiff is a CI gate: teams commit `capdiff.toml` files that accept reviewed findings by
id, parse its JSON output, and pin the GitHub Action. From 1.0.0 until 2.0.0 the things
listed as **stable** below do not change in a way that breaks those uses. Things listed
as **experimental** may change in any release.

## Stable

**Commands and flags.** The command names (`inventory`, `snapshot`, `diff`, `check`,
`usage`, `report`, `attest`, `verify-attestation`, `lock`, `init`) and their documented
flags. A flag may gain new accepted values; it is not removed or renamed.

**Exit codes.** `0` nothing at or above the gate is left unaccepted, `1` the gate fails,
`2` an input error or an internal error. A crash never exits `1`.

**Finding kinds and ids.** Every kind in the table below, and the id format
`kind:server[/tool][.param.path][#detail]` built from it. Users write these ids in
`[[accept]]` and kinds in `ignore_kinds`. New kinds may be added in a minor release. If an
id must change, the old spelling keeps matching `[[accept]]` entries (patterns too) for the
rest of 1.x and prints a one-line deprecation notice on stderr; the list is in
`src/capdiff/compat.py` and in the changelog.

**Severity names**, their order (`info < low < medium < high < critical`) and the meaning
of `fail_on`. The severity a given finding gets is **not** frozen: detection keeps
improving, and a finding can move up or down a level in a minor release. Such moves are
listed in the changelog.

**Policy file keys**: `fail_on`, `min_confidence`, `ignore_kinds`, `ignore_servers`,
`[[accept]]` (`id` plus audit fields such as `reason`, `approved_by`, `date`, `ticket`),
`[[rule]]` and `[[call_rule]]` with the keys documented in `capdiff/rules.py` and
`capdiff/callrules.py`. An unknown top-level key stays an error, so a typo never silently
disables a check.

**File and output formats.** Each JSON document capdiff writes names its format in a
`schema` field: `capdiff/inventory@1` (snapshot and `inventory -f json`), `capdiff/diff@1`
(`diff`, `check` and `lock --verify` with `-f json`), `capdiff/report@1`,
`capdiff/usage@1`, `capdiff/lock@1` (lock files) and the attestation predicate type in
[attestation.md](attestation.md). Within `@1`, fields may be added; none is removed,
renamed or changes type. Snapshots and lock files written by any 1.x release are read by
every later 1.x release.

**GitHub Action.** Inputs and outputs in `action.yml`, used as `yugavka/capdiff@v1`.
`v1` follows the latest 1.x release; `v0` stays on 0.x.

Text output, Markdown output, the HTML report's look and the wording of messages are for
people and may change in any release.

## Experimental

Outside the promise; marked `[experimental]` in `--help` and announced on stderr when used:

* `diff --llm-review` and `--llm-model` (and the `llm_flagged_description` kind);
* `attest --predicate-only` for cosign or `actions/attest` (the SSH-signed path is stable);
* the interactive shell (`capdiff shell`, or `capdiff` with no arguments in a terminal);
* reading Claude Code telemetry in `usage` (implemented from the documentation; not yet
  checked on a real export);
* reading Python agent code (LangChain, OpenAI Agents SDK).

The release feed under `feed/` is a project in this repository, not part of the package.

## How this is enforced

`tests/test_contract.py` pins the JSON shapes, the list of kinds, the CLI flags and the ids
the examples produce against `tests/golden/`; `tests/test_cosmetic.py` checks that
reformatting a config (key order, indentation, CRLF, BOM, comments) never changes an id.
Changing a golden file needs `pytest tests/test_contract.py --update-golden`, and CI
(`scripts/check_contract.py`) fails a pull request that changes `tests/golden/` without a
changelog or STABILITY.md entry.

## Finding kinds

| Kind | Meaning |
|---|---|
| `additional_properties_allowed` | An object parameter now accepts arbitrary extra properties |
| `approvals_disabled` | The agent no longer asks before running commands |
| `args_changed` | The arguments a server is started with changed |
| `auto_approve_added` | Tools were added to the list that runs without user confirmation |
| `auto_approve_enabled` | A server or the whole client now runs tools without confirmation |
| `auto_enable_project_servers` | Every MCP server a project's .mcp.json names is now enabled without review |
| `call_violation` | A traced tool call breaks a [[call_rule]] argument rule |
| `capability_added` | A tool gained a new risk category (write, delete, exec, network, ...) |
| `command_changed` | The command that starts a server changed |
| `const_removed` | A parameter lost its const value |
| `container_escape` | A container gets host access (docker.sock, host root, --privileged, host network) |
| `credential_param_added` | A tool now takes a credential as a parameter |
| `deny_rule_removed` | A deny rule was removed from the client permissions |
| `description_changed` | A tool description changed without widening what the model is told |
| `description_widened` | A tool description now steers the model more (priority, triggers, data or destinations) |
| `directory_added` | A new directory was added to what the agent may read or write |
| `dns_rebinding_unprotected` | A local HTTP server accepts any Origin or Host (DNS rebinding) |
| `endpoint_changed` | The URL of a remote server changed |
| `endpoint_host_changed` | A remote server now points at a different host |
| `endpoint_insecure` | A remote server is reached over plain HTTP |
| `enum_removed` | A parameter lost its enum list and accepts any value |
| `enum_widened` | A parameter accepts new enum values |
| `env_added` | A new environment variable is passed to a server |
| `format_removed` | A parameter lost its format constraint |
| `fs_path_added` | A server can now access a new filesystem path |
| `hardcoded_secret` | A literal credential is written in the config |
| `header_added` | A new HTTP header (often a credential) is sent to a remote server |
| `host_command_added` | The client now runs a command on the host (hook, apiKeyHelper, profile) |
| `http_request_tool` | A tool makes arbitrary HTTP requests |
| `identity_param_added` | A tool now takes a parameter to act as another user |
| `image_digest_removed` | A Docker image pinned by digest now uses a movable tag |
| `known_vulnerable_package` | A server runs a package version with a known CVE (mcp-remote, Inspector) |
| `limit_lowered` | A parameter's maximum was lowered (narrowing) |
| `limit_raised` | A parameter's maximum (length, items, value) was raised |
| `limit_removed` | A parameter's maximum was removed |
| `llm_flagged_description` | The optional LLM review flagged a description change (experimental) |
| `local_server_auth_disabled` | A local MCP server runs without authentication |
| `local_server_exposed` | A local MCP server listens on all interfaces |
| `lock_config_changed` | A server's launch config (args, env, headers, scopes) differs from the lock file |
| `lock_server_added` | A server appeared that the lock file does not list |
| `lock_server_removed` | A server in the lock file is gone |
| `lock_source_changed` | A server's package or endpoint differs from the lock file |
| `lock_tool_added` | A tool appeared that the lock file does not list |
| `lock_tool_changed` | A tool's description or schema differs from the lock file |
| `lock_tool_removed` | A tool in the lock file is gone |
| `lock_tools_unverified` | A server's tools could not be listed to check against the lock file |
| `no_longer_idempotent` | A tool is no longer marked idempotent |
| `no_longer_read_only` | A tool is no longer marked read-only |
| `now_destructive` | A tool is now marked destructive |
| `now_open_world` | A tool now reaches the open world (internet, external systems) |
| `oauth_dcr_enabled` | The server now accepts OAuth dynamic client registration |
| `oauth_endpoint_moved` | An OAuth endpoint moved to a different host |
| `oauth_iss_dropped` | OAuth authorization responses no longer carry the issuer (mix-up protection) |
| `oauth_issuer_mismatch` | OAuth metadata names an issuer different from the server |
| `oauth_pkce_weakened` | PKCE was dropped or weakened to the plain method |
| `oauth_redirect_uri_unsafe` | An OAuth redirect URI is unsafe (wildcard, HTTP, open redirect) |
| `oauth_url_http` | An OAuth URL uses plain HTTP |
| `oauth_url_unsafe` | An OAuth URL has an unsafe scheme, whitespace or shell metacharacters |
| `package_changed` | The package a runner (npx, uvx, docker) starts changed name or version |
| `package_unpinned` | A runner-launched package is not pinned to a version |
| `param_added` | A tool gained a parameter |
| `param_now_optional` | A required tool parameter became optional |
| `param_removed` | A tool parameter was removed |
| `pattern_changed` | A parameter's regex pattern changed |
| `pattern_removed` | A parameter lost its regex pattern |
| `permission_allowed` | A client permission rule now allows a capability |
| `permission_denied` | A client permission rule now denies a capability (narrowing) |
| `permission_mode_loosened` | The client permission mode was loosened |
| `policy_violation` | The configuration breaks a [[rule]] in the policy file |
| `safety_flag_removed` | A safety flag such as --read-only was removed from a server |
| `sandbox_network_enabled` | Network access was enabled inside the sandbox |
| `sandbox_widened` | The sandbox mode was loosened |
| `schema_declared` | A tool now declares an input schema where it had none |
| `schema_unconstrained` | A tool's input schema no longer constrains its input |
| `scope_added` | A server requests a new OAuth scope |
| `scope_broad` | A server requests a very broad OAuth scope |
| `scope_removed` | An OAuth scope was dropped (narrowing) |
| `server_added` | A new MCP server was added to the agent |
| `server_command_risky` | A server's startup command does more than start the server (download and run, shell tricks) |
| `server_enabled` | A server that was disabled is now enabled |
| `server_removed` | An MCP server was removed (narrowing) |
| `ssrf_guard_removed` | A URL-fetching tool now says it reaches local or internal addresses |
| `ssrf_private_target` | A URL the client fetches points at a private or metadata address |
| `ssrf_surface` | A network tool now fetches a URL the caller chooses |
| `suspicious_description` | A tool description contains model-steering text typical of tool poisoning |
| `token_passthrough` | A server sends a provider credential to a host that is not that provider |
| `tool_added` | A new tool is exposed to the agent |
| `tool_removed` | A tool was removed (narrowing) |
| `tool_renamed` | A tool was renamed with the same definition |
| `tool_warning` | A new tool has a property worth review (missing annotations, suspicious text) |
| `toxic_flow_added` | The agent now combines untrusted input, private data and a way out |
| `toxic_flow_extended` | A new tool joins an existing untrusted-input / private-data / exfiltration flow |
| `type_unconstrained` | A parameter lost its type constraint |
| `type_widened` | A parameter accepts more types than before |
| `unsafe_default` | A parameter's default now switches a safeguard off |
| `unsafe_env_flag` | An environment variable that switches off a safeguard was set |
| `unsafe_flag_added` | A flag that switches off a safeguard was added to a server |
| `writable_root_added` | A new writable root was added to the sandbox |
