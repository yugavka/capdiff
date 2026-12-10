# MCP Security Best Practices: what capdiff checks

Source: [Security Best Practices](https://modelcontextprotocol.io/docs/2026-07-28/tutorials/security/security_best_practices),
MCP specification 2026-07-28.

capdiff reads configs, tool lists and (new) a server's published OAuth metadata. It sees
*what an agent is configured to reach and how*, not how a server or client is coded. So for
each attack class on the page it checks the part that shows up in those inputs, and the rest
needs a code review, a pentest or runtime monitoring. This page says which is which.

## Coverage by section

| Page section | capdiff checks (finding kind, severity) | Not visible to a static diff |
|---|---|---|
| **SSRF** (client fetches URLs from OAuth discovery) | OAuth URLs in a server's protected resource / authorization server metadata, a captured `WWW-Authenticate` `resource_metadata`, and the client's own OAuth config (Gemini CLI `oauth.authorizationUrl`/`tokenUrl`, a client ID metadata document URL) that point at cloud metadata or link-local addresses (`ssrf_private_target`, critical), private ranges, loopback or wildcard-DNS names such as `nip.io` (high). Encoded forms are decoded first: decimal `2852039166`, hex `0xa9fea9fe`, octal, short `127.1`, IPv4-mapped IPv6, `user@host` tricks. Loopback and private targets are not reported when the MCP server itself is local or on the same private network. | Whether the client blocks private ranges at request time, follows redirects to internal hosts, or pins DNS (DNS rebinding). A normal-looking domain that later resolves to `10.x` looks normal; it shows up only as an endpoint move (below). |
| SSRF surface in tools | A tool that is a generic HTTP client (any URL plus a method or a free-form headers bag: `http_request_tool`, high); a URL parameter that loses its `pattern`/`enum` (`ssrf_guard_removed`, high); a parameter such as `allow_private_ips` / `follow_redirects` that defaults to true; launch flags and env vars that switch SSRF protection off (`--allow-localhost`, `FETCH_ALLOW_PRIVATE_NETWORK=true`, `BLOCK_PRIVATE_IPS=false`); a fetch tool whose description says it reaches localhost or the intranet (high). A new tool that fetches a caller-chosen URL is `ssrf_surface` at medium: expected for fetch/browser servers, reported, does not fail the gate. | Whether the server validates URLs in code. Webhook URLs the server calls back later are not treated as request forgery. |
| **OAuth authorization URL validation** | `javascript:`, `data:`, `file:`, `vbscript:` and any non-http(s) scheme, whitespace, and shell metacharacters (`` ` ``, `$(`, `;`, `|`, quote-ampersand) in any OAuth URL (`oauth_url_unsafe`, critical); plain `http://` on a non-loopback host (`oauth_url_http`, high), including `mcp-remote --allow-http`; `mcp-remote` versions with CVE-2025-6514 (`known_vulnerable_package`, critical). | Whether the client opens URLs through a shell or sets a CSP. |
| **Mix-up attacks** | An authorization server, issuer, authorization or token endpoint that moves to a site the server never used (`oauth_endpoint_moved`, high); an issuer that does not match the authorization server the resource names (`oauth_issuer_mismatch`, high); PKCE `S256` no longer advertised (`oauth_pkce_weakened`, high); `authorization_response_iss_parameter_supported` dropped (`oauth_iss_dropped`, medium). | Whether the client validates `iss` in the response. |
| **Confused deputy** | Redirect URIs (Gemini `oauth.redirectUri`, `mcp-remote --static-oauth-client-metadata`) with wildcards or patterns, plain http on a public host, or moved to an unrelated host (`oauth_redirect_uri_unsafe`, high); a server that starts offering dynamic client registration (`oauth_dcr_enabled`, medium: the precondition, not the bug). | Per-client consent, consent cookies, `state` handling, exact redirect matching on the server: all server code. |
| **Token passthrough** | A credential for one provider (named by the env/input variable or header, e.g. `${GITHUB_PERSONAL_ACCESS_TOKEN}`, `X-Slack-Token`, or a literal `ghp_`/`xoxb-`/`AKIA` value) sent to a remote MCP server outside that provider's domains (`token_passthrough`, high, medium confidence: the vendor domain list is fixed); a tool that takes a credential as an argument (`access_token`, `bearerToken`, `api_key`, `session_cookie`, a `token` described as auth) (`credential_param_added`, high). Pagination and length tokens (`next_page_token`, `max_tokens`) are not credentials. | Whether the server checks the token audience before using it or forwarding it. |
| **State handle hijacking** | A session or state handle committed in a server URL (`?sessionId=`, `?sid=`) is a credential (`hardcoded_secret`, redacted from output); a tool that lets the caller choose which user it acts as (`on_behalf_of`, `as_user`, `impersonate_*`, `run_as`: `identity_param_added`, high). | Whether handles are random, expiring and bound to the authenticated user. A `cart_id` or `workflow_id` parameter is normal; its binding is server code. |
| **Local MCP server compromise** | Startup commands that do more than start a server: `sh -c`/`bash -c`/`cmd /c`/`powershell -Command`/`node -e` scripts that download and run code, decode and run base64, upload data, read `~/.ssh`/`~/.aws/credentials`, run `sudo` or `rm -rf` (`server_command_risky`, high or critical; a plain `cmd /c npx …` wrapper is not reported); a local HTTP server bound to `0.0.0.0`/`::` or a Docker port published on all interfaces (`local_server_exposed`, high); auth turned off (`DANGEROUSLY_OMIT_AUTH=true`, `--no-auth`: `local_server_auth_disabled`, high); any-origin CORS / allowed origins `*` or DNS rebinding protection off (`dns_rebinding_unprotected`, high); MCP Inspector below 0.14.1 (CVE-2025-49596, critical); remote servers reached over plain http (`endpoint_insecure`). | Whether the client shows the exact command before running it and sandboxes the server; what the server binary itself does. |
| **stdio transport in proxy scenarios** | Covered where it shows up in tools: a tool that spawns commands is `exec` (critical); startup commands as above. | The proxy's own auth token handling and sandboxing. |
| **Localhost redirect URI impersonation**, **CIMD trust policies** | A client ID metadata document URL on a private or metadata address (SSRF against the authorization server). | Authorization server policy: which client IDs it trusts and how it warns about localhost redirects. |
| **Scope minimization** | Omnibus or wildcard scopes requested by the client or newly published in `scopes_supported` (`*`, `crm:*`, `full-access`, `admin`, GitHub `repo`, full Google Drive/Gmail, Microsoft `*.ReadWrite.All`: `scope_broad`, high), three or more new scopes at once with two or more write/admin; new scopes are graded by word, so `calls:read` is no longer mistaken for `all`. | The scope challenges a server returns at runtime. |

## OAuth metadata as input

`capdiff snapshot --live` now fetches a remote server's
`/.well-known/oauth-protected-resource` and its authorization server's
`/.well-known/oauth-authorization-server` (or `openid-configuration`). It applies the page's
own SSRF rules while doing so: no redirects, and a URL taken from the server's metadata is
fetched only if it passes the checks above; otherwise it is kept in the snapshot (so the diff
reports it) but never requested.

Without `--live`, commit the documents next to the config:

```
agent/mcp.json
agent/oauth/crm.oauth-protected-resource.json     # RFC 9728
agent/oauth/crm.oauth-authorization-server.json   # RFC 8414
```

The part before the first dot names the server (or put a `"server"` key in the file).

## How well it works

Benchmark category `mcp_security` (`bench/cases/mcp_security.json`,
`bench/heldout/mcp_security.json`), written from the page before any of these checks
existed. Both splits were written by the same author in the same sitting as the
detectors, so the held-out number is not an independent measure; an outside set of cases
is the honest next step.

| | Tuning (53 cases) | Held-out (69 cases) |
|---|---|---|
| capdiff 0.7.0, before | 67% / 6% (49 cases then) | 75% / 6% (68 cases then) |
| First run of the new checks | 100% / 100% | 100% / 92% |
| Now | 100% / 100% | 100% / 98% |

(precision / recall at the default `--fail-on high` gate.) The held-out run exposed one
design flaw: a provider name inside the destination host (`slack-mcp.community-host.app`)
was taken as the provider's own domain, which missed three passthrough cases. Those cases
moved to tuning after the fix; five fresh held-out cases were written before re-running,
and one of them (Sentry's own `mcp.sentry.dev`) was a false alarm, fixed and moved too.
Still missed: dynamic client registration added by a proxy to a third-party IdP is
reported at medium, below the gate.

Real releases: on all 262 consecutive release pairs of the 44-server scan, the new checks
add 9 high findings, all on one server (generic HTTP request tools that take a bearer
token as an argument) and all real; 4 false alarms seen there during development were fixed
(a webhook's headers, a boolean `byApiKey`, a `location` parameter, a link `token`). They add
18 medium `ssrf_surface` notes on fetch and browser tools. On the 18 held-out release pairs
they add one high finding (a GitLab tool taking the user's password to approve a merge
request), labeled real but debatable.
