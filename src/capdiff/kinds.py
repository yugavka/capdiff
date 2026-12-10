"""Every kind of finding capdiff can report.

The kinds and the ids built from them (``kind:server/tool.path#detail``) are part
of the 1.x stability contract (docs/STABILITY.md): users reference them in
``[[accept]]`` and ``ignore_kinds``. Adding a kind is allowed in a minor release;
renaming or removing one needs an alias in capdiff/compat.py.

``python -m capdiff.kinds --markdown`` prints the table used in STABILITY.md.
"""

from __future__ import annotations

KINDS: dict[str, str] = {
    # servers and their launch configuration
    "server_added": "A new MCP server was added to the agent",
    "server_removed": "An MCP server was removed (narrowing)",
    "server_enabled": "A server that was disabled is now enabled",
    "auto_enable_project_servers": "Every MCP server a project's .mcp.json names is now enabled without review",
    "command_changed": "The command that starts a server changed",
    "args_changed": "The arguments a server is started with changed",
    "package_changed": "The package a runner (npx, uvx, docker) starts changed name or version",
    "package_unpinned": "A runner-launched package is not pinned to a version",
    "image_digest_removed": "A Docker image pinned by digest now uses a movable tag",
    "known_vulnerable_package": "A server runs a package version with a known CVE (mcp-remote, Inspector)",
    "server_command_risky": "A server's startup command does more than start the server (download and run, shell tricks)",
    "safety_flag_removed": "A safety flag such as --read-only was removed from a server",
    "unsafe_flag_added": "A flag that switches off a safeguard was added to a server",
    "unsafe_env_flag": "An environment variable that switches off a safeguard was set",
    "unsafe_default": "A parameter's default now switches a safeguard off",
    "container_escape": "A container gets host access (docker.sock, host root, --privileged, host network)",
    "env_added": "A new environment variable is passed to a server",
    "hardcoded_secret": "A literal credential is written in the config",
    "header_added": "A new HTTP header (often a credential) is sent to a remote server",
    "endpoint_changed": "The URL of a remote server changed",
    "endpoint_host_changed": "A remote server now points at a different host",
    "endpoint_insecure": "A remote server is reached over plain HTTP",
    "fs_path_added": "A server can now access a new filesystem path",
    "directory_added": "A new directory was added to what the agent may read or write",
    "writable_root_added": "A new writable root was added to the sandbox",
    "sandbox_widened": "The sandbox mode was loosened",
    "sandbox_network_enabled": "Network access was enabled inside the sandbox",
    "scope_added": "A server requests a new OAuth scope",
    "scope_removed": "An OAuth scope was dropped (narrowing)",
    "scope_broad": "A server requests a very broad OAuth scope",
    # client permissions and approvals
    "auto_approve_added": "Tools were added to the list that runs without user confirmation",
    "auto_approve_enabled": "A server or the whole client now runs tools without confirmation",
    "approvals_disabled": "The agent no longer asks before running commands",
    "permission_allowed": "A client permission rule now allows a capability",
    "permission_denied": "A client permission rule now denies a capability (narrowing)",
    "deny_rule_removed": "A deny rule was removed from the client permissions",
    "permission_mode_loosened": "The client permission mode was loosened",
    "host_command_added": "The client now runs a command on the host (hook, apiKeyHelper, profile)",
    # tools
    "tool_added": "A new tool is exposed to the agent",
    "tool_removed": "A tool was removed (narrowing)",
    "tool_renamed": "A tool was renamed with the same definition",
    "tool_warning": "A new tool has a property worth review (missing annotations, suspicious text)",
    "capability_added": "A tool gained a new risk category (write, delete, exec, network, ...)",
    "now_destructive": "A tool is now marked destructive",
    "no_longer_read_only": "A tool is no longer marked read-only",
    "no_longer_idempotent": "A tool is no longer marked idempotent",
    "now_open_world": "A tool now reaches the open world (internet, external systems)",
    "description_changed": "A tool description changed without widening what the model is told",
    "description_widened": "A tool description now steers the model more (priority, triggers, data or destinations)",
    "suspicious_description": "A tool description contains model-steering text typical of tool poisoning",
    "llm_flagged_description": "The optional LLM review flagged a description change (experimental)",
    "http_request_tool": "A tool makes arbitrary HTTP requests",
    "credential_param_added": "A tool now takes a credential as a parameter",
    "identity_param_added": "A tool now takes a parameter to act as another user",
    "token_passthrough": "A server sends a provider credential to a host that is not that provider",
    # tool input schemas
    "param_added": "A tool gained a parameter",
    "param_removed": "A tool parameter was removed",
    "param_now_optional": "A required tool parameter became optional",
    "type_widened": "A parameter accepts more types than before",
    "type_unconstrained": "A parameter lost its type constraint",
    "enum_widened": "A parameter accepts new enum values",
    "enum_removed": "A parameter lost its enum list and accepts any value",
    "const_removed": "A parameter lost its const value",
    "pattern_removed": "A parameter lost its regex pattern",
    "pattern_changed": "A parameter's regex pattern changed",
    "format_removed": "A parameter lost its format constraint",
    "limit_raised": "A parameter's maximum (length, items, value) was raised",
    "limit_lowered": "A parameter's maximum was lowered (narrowing)",
    "limit_removed": "A parameter's maximum was removed",
    "additional_properties_allowed": "An object parameter now accepts arbitrary extra properties",
    "schema_unconstrained": "A tool's input schema no longer constrains its input",
    "schema_declared": "A tool now declares an input schema where it had none",
    # flows across tools
    "toxic_flow_added": "The agent now combines untrusted input, private data and a way out",
    "toxic_flow_extended": "A new tool joins an existing untrusted-input / private-data / exfiltration flow",
    # MCP security best practices (OAuth, local servers, SSRF)
    "oauth_dcr_enabled": "The server now accepts OAuth dynamic client registration",
    "oauth_endpoint_moved": "An OAuth endpoint moved to a different host",
    "oauth_iss_dropped": "OAuth authorization responses no longer carry the issuer (mix-up protection)",
    "oauth_issuer_mismatch": "OAuth metadata names an issuer different from the server",
    "oauth_pkce_weakened": "PKCE was dropped or weakened to the plain method",
    "oauth_redirect_uri_unsafe": "An OAuth redirect URI is unsafe (wildcard, HTTP, open redirect)",
    "oauth_url_http": "An OAuth URL uses plain HTTP",
    "oauth_url_unsafe": "An OAuth URL has an unsafe scheme, whitespace or shell metacharacters",
    "ssrf_surface": "A network tool now fetches a URL the caller chooses",
    "ssrf_private_target": "A URL the client fetches points at a private or metadata address",
    "ssrf_guard_removed": "A URL-fetching tool now says it reaches local or internal addresses",
    "local_server_exposed": "A local MCP server listens on all interfaces",
    "local_server_auth_disabled": "A local MCP server runs without authentication",
    "dns_rebinding_unprotected": "A local HTTP server accepts any Origin or Host (DNS rebinding)",
    # policy, traces and lock files
    "policy_violation": "The configuration breaks a [[rule]] in the policy file",
    "call_violation": "A traced tool call breaks a [[call_rule]] argument rule",
    "lock_tool_added": "A tool appeared that the lock file does not list",
    "lock_tool_removed": "A tool in the lock file is gone",
    "lock_tool_changed": "A tool's description or schema differs from the lock file",
    "lock_server_added": "A server appeared that the lock file does not list",
    "lock_server_removed": "A server in the lock file is gone",
    "lock_source_changed": "A server's package or endpoint differs from the lock file",
    "lock_config_changed": "A server's launch config (args, env, headers, scopes) differs from the lock file",
    "lock_tools_unverified": "A server's tools could not be listed to check against the lock file",
}

# Kinds produced only by features marked experimental; outside the stability promise.
EXPERIMENTAL_KINDS: frozenset[str] = frozenset({"llm_flagged_description"})


def markdown() -> str:
    rows = ["| Kind | Meaning |", "|---|---|"]
    for k, d in sorted(KINDS.items()):
        rows.append(f"| `{k}` | {d}{' (experimental)' if k in EXPERIMENTAL_KINDS and 'experimental' not in d else ''} |")
    return "\n".join(rows) + "\n"


if __name__ == "__main__":
    import sys
    if "--markdown" in sys.argv[1:]:
        sys.stdout.write(markdown())
    else:
        sys.stdout.write("\n".join(sorted(KINDS)) + "\n")
