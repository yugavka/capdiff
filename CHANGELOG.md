# Changelog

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
