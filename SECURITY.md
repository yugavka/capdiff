# Security policy

capdiff is a security tool, so a bug in it can hide a real threat. Please report:

- a way to make capdiff **miss** a widening it claims to detect, when the bypass is
  general (a class of inputs, not one wording) and you would rather not publish it yet;
- capdiff **leaking** a credential from a config into its output or reports;
- code execution or file access by capdiff itself on a crafted config or snapshot
  (note: `--live` deliberately starts the configured MCP servers).

Report privately through
[GitHub private vulnerability reporting](https://github.com/yugavka/capdiff/security/advisories/new).
Expect a first answer within 3 working days. We credit reporters in the changelog unless
asked not to.

Ordinary false alarms and single missed wordings are welcome as public issues.

Only the latest release gets fixes.
