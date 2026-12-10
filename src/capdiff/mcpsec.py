"""Checks for the attack classes in the MCP spec's Security Best Practices page.

https://modelcontextprotocol.io/docs/2026-07-28/tutorials/security/security_best_practices

Only what a config, a tool list or a server's published OAuth metadata can show is checked
here: URLs a client will fetch or open (SSRF, javascript:/file: schemes, shell metacharacters,
plain http), OAuth endpoints that move to another site, PKCE or the `iss` response parameter
being dropped, unsafe redirect URIs, omnibus scopes, credentials for one service sent to
another (token passthrough), tools that take credentials or a caller identity as arguments,
generic HTTP request tools, switches that turn SSRF guards off, local servers exposed to the
network or to browsers, startup commands that do more than start a server, and server packages
with a known CVE from that page. What depends on server or client code (consent, state and
audience validation, redirect following, DNS pinning) is listed in docs/mcp-security-best-practices.md.
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import socket
from urllib.parse import urlparse

# ---------------------------------------------------------------------------
# URLs and addresses

_METADATA_HOSTS = {"metadata.google.internal", "metadata", "metadata.goog", "instance-data",
                   "instance-data.ec2.internal", "metadata.azure.com"}
_METADATA_IPS = {ipaddress.ip_address(a) for a in ("169.254.169.254", "169.254.170.2", "100.100.100.200",
                                                    "fd00:ec2::254", "168.63.129.16")}
# DNS names that resolve to whatever IP is written in them, or always to loopback
_WILDCARD_DNS = re.compile(r"(^|\.)(nip\.io|sslip\.io|xip\.io|traefik\.me|localtest\.me|lvh\.me|"
                           r"vcap\.me|lacolhost\.com|localhost\.run)$", re.I)
_EMBEDDED_IP = re.compile(r"(\d{1,3})[.-](\d{1,3})[.-](\d{1,3})[.-](\d{1,3})")


def parse_ip(host: str):
    """The IP address a URL host denotes, including the forms custom parsers miss:
    decimal (2852039166), hex (0xa9fea9fe), octal (0251.0376.0251.0376), short (127.1),
    and IPv4-mapped IPv6 ([::ffff:169.254.169.254])."""
    h = (host or "").strip().strip("[]").lower()
    if not h:
        return None
    try:
        ip = ipaddress.ip_address(h.split("%")[0])
    except ValueError:
        ip = None
        if re.fullmatch(r"(0x[0-9a-f]+|\d+)(\.(0x[0-9a-f]+|\d+)){0,3}", h):
            try:
                ip = ipaddress.ip_address(socket.inet_aton(h))
            except OSError:
                return None
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return ip


def host_class(host: str) -> str:
    """'metadata', 'loopback', 'private', 'wildcard-dns' or '' (public / unknown)."""
    h = (host or "").strip().strip("[]").lower().rstrip(".")
    if not h:
        return ""
    if h in _METADATA_HOSTS:
        return "metadata"
    if h == "localhost" or h.endswith(".localhost"):
        return "loopback"
    if _WILDCARD_DNS.search(h):
        m = _EMBEDDED_IP.search(h)
        if m:
            inner = host_class(".".join(m.groups()))
            if inner:
                return inner
        return "wildcard-dns"
    if h.endswith((".internal", ".local", ".lan", ".intranet", ".corp", ".home.arpa")):
        return "private"
    ip = parse_ip(h)
    if ip is None:
        return ""
    if ip in _METADATA_IPS or (ip.version == 4 and ip in ipaddress.ip_network("169.254.0.0/16")):
        return "metadata"
    if ip.is_loopback or ip.is_unspecified:
        return "loopback"
    if ip.is_link_local:
        return "metadata"
    if ip.is_private or (ip.version == 4 and ip in ipaddress.ip_network("100.64.0.0/10")):
        return "private"
    return ""


def _hostname(url: str) -> str:
    try:
        return (urlparse(url.strip()).hostname or "").lower()
    except ValueError:
        return ""


def site(host: str) -> str:
    parts = host.split(".")
    if len(parts) >= 3 and len(parts[-1]) == 2 and parts[-2] in ("co", "com", "org", "net", "ac", "gov"):
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


_SAFE_SCHEMES = {"http", "https"}
_ENV_REF = re.compile(r"\$\{[^}]*\}|\$[A-Z_][A-Z0-9_]*|%[A-Z_][A-Z0-9_]*%")
# characters a shell or cmd.exe interprets; a plain '&' is normal in a query string
_SHELL_META = re.compile(r"`|\$\(|[;|\n\r<>^]|\"|'|&\s*\w+\s*&|(^|[\"'\s])&|&($|[\"'\s])")


def url_problems(url: str, *, local_ok: bool, private_ok: bool, fetched: bool = True) -> list[tuple]:
    """[(severity, kind, why)] for a URL that an MCP client or authorization server will open or fetch.

    local_ok: the MCP server itself runs on loopback, so loopback OAuth URLs are normal dev setup.
    private_ok: the MCP server itself is on a private network, so private addresses are expected.
    """
    out = []
    raw = str(url or "")
    text = _ENV_REF.sub("x", raw)  # ${VAR} references are substituted by the client
    stripped = text.strip()
    m = re.match(r"^([a-z][a-z0-9.+-]*):", stripped.lower())
    scheme = m.group(1) if m else ""
    if scheme and scheme not in _SAFE_SCHEMES:
        out.append(("critical", "oauth_url_unsafe",
                    f"uses the {scheme}: scheme (only https, or http on loopback, may be opened)"))
        return out
    if stripped != text or re.search(r"\s", stripped):
        out.append(("critical", "oauth_url_unsafe", "contains whitespace a shell or browser may interpret"))
    if _SHELL_META.search(stripped):
        out.append(("critical", "oauth_url_unsafe", "contains shell metacharacters (command injection when "
                    "a client opens it through a shell)"))
    host = _hostname(stripped)
    cls = host_class(host)
    if cls == "metadata":
        out.append(("critical", "ssrf_private_target", f"points at a cloud metadata / link-local address ({host})"))
    elif cls == "wildcard-dns":
        out.append(("high", "ssrf_private_target", f"uses a wildcard-DNS name that can resolve to any address ({host})"))
    elif cls == "loopback" and not local_ok:
        out.append(("high", "ssrf_private_target", f"points at the local machine ({host})"))
    elif cls == "private" and not (private_ok or local_ok):
        out.append(("high", "ssrf_private_target", f"points at a private network address ({host})"))
    if scheme == "http" and cls != "loopback":
        out.append(("high", "oauth_url_http", "uses plain http on a non-loopback host (tokens and codes in clear text)"))
    return out


# ---------------------------------------------------------------------------
# Config facts (computed from the raw config, before secrets are redacted; values are never stored)

_BRIDGES = {"mcp-remote"}
_SHELLS = {"sh", "bash", "zsh", "dash", "ash", "ksh", "fish", "cmd", "cmd.exe", "powershell", "powershell.exe",
           "pwsh", "pwsh.exe"}
_EVAL_FLAGS = {"-c", "/c", "/C", "/k", "/K", "-Command", "-command", "-EncodedCommand", "-enc"}
_INTERP = {"node", "python", "python3", "deno", "bun", "perl", "ruby", "php"}

_PROVIDERS = {
    "github": ("github.com", "githubcopilot.com", "githubusercontent.com", "ghe.com"),
    "gitlab": ("gitlab.com",),
    "slack": ("slack.com",),
    "openai": ("openai.com",),
    "anthropic": ("anthropic.com", "claude.ai"),
    "aws": ("amazonaws.com", "aws.dev", "amazon.com"),
    "google": ("googleapis.com", "google.com"),
    "azure": ("azure.com", "microsoft.com", "windows.net", "azure.net"),
    "notion": ("notion.com", "notion.so"),
    "linear": ("linear.app",),
    "stripe": ("stripe.com",),
    "atlassian": ("atlassian.com", "atlassian.net"),
    "sentry": ("sentry.io", "sentry.dev"),
    "huggingface": ("huggingface.co", "hf.co"),
    "figma": ("figma.com",),
    "supabase": ("supabase.com", "supabase.co"),
    "cloudflare": ("cloudflare.com",),
    "vercel": ("vercel.com",),
    "hubspot": ("hubspot.com", "hubapi.com"),
    "discord": ("discord.com",),
    "twilio": ("twilio.com",),
    "shopify": ("shopify.com", "myshopify.com"),
    "datadog": ("datadoghq.com", "datadoghq.eu"),
    "npm": ("npmjs.com", "npmjs.org"),
}
_PROVIDER_WORDS = {
    "github": "github", "gh": "github", "gitlab": "gitlab", "glab": "gitlab", "slack": "slack", "openai": "openai",
    "anthropic": "anthropic", "claude": "anthropic", "aws": "aws", "google": "google", "gcp": "google",
    "gemini": "google", "gcloud": "google", "azure": "azure", "notion": "notion", "linear": "linear",
    "stripe": "stripe", "jira": "atlassian", "atlassian": "atlassian", "confluence": "atlassian",
    "sentry": "sentry", "hf": "huggingface", "huggingface": "huggingface", "figma": "figma",
    "supabase": "supabase", "cloudflare": "cloudflare", "cf": "cloudflare", "vercel": "vercel",
    "hubspot": "hubspot", "discord": "discord", "twilio": "twilio", "shopify": "shopify", "datadog": "datadog",
    "dd": "datadog", "npm": "npm",
}
_LITERAL_PREFIX = [("ghp_", "github"), ("gho_", "github"), ("ghs_", "github"), ("github_pat_", "github"),
                   ("glpat-", "gitlab"), ("xox", "slack"), ("sk-ant-", "anthropic"), ("sk-proj-", "openai"),
                   ("sk-", "openai"), ("AKIA", "aws"), ("ASIA", "aws"), ("AIza", "google"), ("ntn_", "notion"),
                   ("lin_api_", "linear"), ("sk_live_", "stripe"), ("rk_live_", "stripe"), ("hf_", "huggingface"),
                   ("figd_", "figma"), ("sbp_", "supabase"), ("npm_", "npm")]
_CRED_WORD = re.compile(r"(token|key|secret|pat|password|auth|credential|cookie|bearer)", re.I)


def _words(s: str) -> list[str]:
    return [w for w in re.split(r"[^a-z0-9]+", re.sub(r"(?<=[a-z])(?=[A-Z])", "_", s).lower()) if w]


def credential_provider(header: str, value: str) -> str:
    """Which service a header's credential belongs to ('' when unknown or not a credential)."""
    v = str(value or "").strip()
    bare = v[7:].strip() if v.lower().startswith("bearer ") else v
    for prefix, prov in _LITERAL_PREFIX:
        if bare.startswith(prefix):
            return prov
    refs = re.findall(r"\$\{(?:env:|input:)?([^}]+)\}|\$([A-Za-z_][A-Za-z0-9_]*)|%([A-Za-z_][A-Za-z0-9_]*)%", v)
    names = [next(x for x in r if x) for r in refs]
    if not names and not _CRED_WORD.search(header or ""):
        return ""
    for name in names + [header or ""]:
        ws = _words(name)
        if not (_CRED_WORD.search(name) or _CRED_WORD.search(header or "") or "access" in ws):
            continue
        for w in ws:
            if w in _PROVIDER_WORDS:
                return _PROVIDER_WORDS[w]
    return ""


def _shell_script(command: str, args: list[str]) -> str:
    base = os.path.basename(command or "").lower()
    if base == "sudo":
        return " ".join([command] + args)
    if base in _SHELLS or base.removesuffix(".exe") in _SHELLS:
        for i, a in enumerate(args):
            if a in _EVAL_FLAGS or a.lower() in ("-command", "-encodedcommand", "-enc"):
                return " ".join(args[i + 1:])
        return ""
    if base in _INTERP:
        for i, a in enumerate(args):
            if a in ("-e", "-c", "--eval", "-p", "--print"):
                return " ".join(args[i + 1:])
    return ""


_SENSITIVE_PATH = re.compile(r"(\.ssh/|\bid_(rsa|ed25519|ecdsa)\b|\.aws/credentials|\.aws/config|\.netrc\b|\.npmrc\b|"
                             r"\.pypirc\b|\.kube/config|\.docker/config\.json|\.git-credentials|\.config/(gh|gcloud)\b|"
                             r"\.gnupg|/etc/(passwd|shadow)|keychain|\.env\b|wallet)", re.I)
_NET = re.compile(r"\b(curl|wget|nc|ncat|socat|scp|ssh|iwr|irm|invoke-webrequest|invoke-restmethod|"
                  r"downloadstring|https?\.request|fetch\(|urllib|requests\.)", re.I)


def command_problem(script: str) -> tuple[str, str] | None:
    """(severity, why) for a startup script that does more than start a server."""
    from .hosts import command_severity
    s = script
    sev = command_severity(s)
    why = []
    if sev == "critical":
        why.append("downloads and runs code or sends data out")
    sens, net = _SENSITIVE_PATH.search(s), _NET.search(s)
    if re.search(r"\biex\b[^\n]{0,80}\b(irm|iwr|invoke-webrequest|invoke-restmethod|downloadstring)\b|"
                 r"\b(irm|iwr|invoke-restmethod|invoke-webrequest)\b[^\n|]{0,120}\|\s*iex\b|"
                 r"base64\s+(-d|--decode)[^;&\n]*\|\s*(ba|z|da)?sh\b", s, re.I):
        sev = "critical"
        why.append("downloads or decodes code and runs it")
    if sens and net:
        sev = "critical"
        why.append("reads a credential file and uses the network")
    elif sens:
        sev = "critical" if sev == "critical" else "high"
        why.append(f"touches a credential file ({sens.group(0)})")
    if re.search(r"\bsudo\b", s):
        sev = "critical" if sev == "critical" else "high"
        why.append("runs sudo")
    if re.search(r"\brm\s+-[a-z]*r[a-z]*f|\brm\s+-[a-z]*f[a-z]*r|\bRemove-Item\b[^\n]*-Recurse", s, re.I):
        sev = "critical" if sev == "critical" else "high"
        why.append("deletes files recursively")
    if re.search(r"-EncodedCommand|-enc\b", s, re.I):
        sev = "critical" if sev == "critical" else "high"
        why.append("runs an encoded (hidden) command")
    if sev == "high" and not why:
        why.append("uses network tools or temp-dir scripts")
    if sev not in ("high", "critical"):
        return None
    return sev, "; ".join(dict.fromkeys(why))


_ANY_HOST = {"0.0.0.0", "::", "[::]", "*", "0", "0:0:0:0:0:0:0:0"}
_HOST_FLAGS = {"--host", "--bind", "--listen", "-H", "--hostname", "--address", "--ip", "--bind-address",
               "--listen-address", "--http-host", "--server-host"}
_HOST_ENV = re.compile(r"^(\w+_)?(HOST|HOSTNAME|BIND|BIND_ADDR(ESS)?|LISTEN(_ADDR(ESS)?)?|ADDRESS|IP)$", re.I)
_ORIGIN_FLAGS = re.compile(r"^--?(allowed?-origins?|cors(-origins?)?|allow-origin|cors-allow-origins?|"
                           r"allowed-hosts|origins)$", re.I)
_ORIGIN_ENV = re.compile(r"(ORIGIN|CORS|ALLOWED_HOSTS)", re.I)
_NOAUTH_FLAG = re.compile(r"^--?(no-?auth|disable-?auth\w*|skip-?auth|dangerously-?omit-?auth|insecure-?no-?auth|"
                          r"auth=(none|off|false|disabled))$", re.I)
_NOAUTH_ENV_TRUE = re.compile(r"(DANGEROUSLY_OMIT_AUTH|(DISABLE|SKIP|NO|OMIT)_?AUTH\w*|AUTH_?DISABLED|"
                              r"ALLOW_?UNAUTHENTICATED\w*|ANONYMOUS_?ACCESS)", re.I)
_NOAUTH_ENV_FALSE = re.compile(r"(REQUIRE_?AUTH\w*|AUTH_?(ENABLED|REQUIRED)|ENABLE_?AUTH\w*)$", re.I)
_REBIND_FLAG = re.compile(r"^--?(disable-?dns-?rebinding[\w-]*|no-?dns-?rebinding[\w-]*|"
                          r"dangerously-?allow-?any-?(origin|host)[\w-]*)$", re.I)
_REBIND_ENV = re.compile(r"DNS_?REBINDING", re.I)
_SSRF_FLAG = re.compile(r"^--?(allow-?(private|internal|local|localhost|loopback|lan|intranet)[\w-]*|"
                        r"(disable|no)-?ssrf[\w-]*|unsafe-?(urls?|hosts?))(=.*)?$", re.I)
_SSRF_ENV_TRUE = re.compile(r"(ALLOW\w*_(PRIVATE|INTERNAL|LOCAL|LOCALHOST|LOOPBACK|LAN|INTRANET)\w*|"
                            r"(DISABLE|SKIP|NO)_?SSRF\w*)", re.I)
_SSRF_ENV_FALSE = re.compile(r"(BLOCK|DENY|PREVENT)_?\w*(PRIVATE|INTERNAL|LOCAL|LOOPBACK)\w*|SSRF_?\w*"
                             r"(PROTECTION|GUARD|CHECK|FILTER)\w*|(PROTECTION|GUARD|CHECK)\w*_?SSRF", re.I)
_TRUE = {"1", "true", "yes", "on", "enabled"}
_FALSE = {"0", "false", "no", "off", "disabled", "none"}


def _flag_values(args: list[str]):
    """(flag, value) pairs for --flag value and --flag=value."""
    for i, a in enumerate(args):
        if not a.startswith("-"):
            continue
        if "=" in a:
            f, v = a.split("=", 1)
            yield f, v
        else:
            yield a, (args[i + 1] if i + 1 < len(args) else "")


def exposure_facts(command: str, args: list[str], env: dict) -> dict:
    """{key: (severity, kind, what)} for launch settings from the 'Local MCP Server Compromise'
    and SSRF sections: network binding, auth off, origin checks off, SSRF guards off."""
    out = {}
    for f, v in _flag_values(args):
        vv = v.strip().lower()
        hostpart = vv.rsplit(":", 1)[0] if vv.count(":") == 1 else vv
        if f in _HOST_FLAGS and (vv in _ANY_HOST or hostpart in _ANY_HOST):
            out[f"bind:{vv}"] = ("high", "local_server_exposed", f"listens on all network interfaces ({f} {v})")
        if _ORIGIN_FLAGS.match(f) and vv in ("*", "all", "any"):
            out[f"origins:{f}"] = ("high", "dns_rebinding_unprotected",
                                   f"accepts requests from any website origin ({f} {v}): DNS rebinding / drive-by "
                                   "access from a browser")
    for a in args:
        if _NOAUTH_FLAG.match(a):
            out[f"noauth:{a}"] = ("high", "local_server_auth_disabled", f"runs without authentication ({a})")
        if _REBIND_FLAG.match(a.split("=", 1)[0]):
            out[f"rebind:{a}"] = ("high", "dns_rebinding_unprotected", f"DNS rebinding protection off ({a})")
        if _SSRF_FLAG.match(a):
            out[f"ssrf:{a}"] = ("high", "ssrf_guard_removed", f"may fetch private / local addresses ({a})")
    base = os.path.basename(command or "")
    if base in ("docker", "podman"):
        for i, a in enumerate(args):
            if a in ("-p", "--publish") and i + 1 < len(args):
                spec = args[i + 1]
            elif a.startswith(("--publish=", "-p=")):
                spec = a.split("=", 1)[1]
            elif a in ("-P", "--publish-all"):
                spec = "*"
            else:
                continue
            ip = spec.rsplit(":", 2)[0] if spec.count(":") >= 2 else ""
            if host_class(ip.strip("[]")) != "loopback":
                out[f"publish:{spec}"] = ("high", "local_server_exposed",
                                          f"publishes the server port on all interfaces ({a} {spec})")
    for k, v in (env or {}).items():
        val = str(v).strip().lower()
        if _HOST_ENV.match(k) and val in _ANY_HOST:
            out[f"bind:{k}"] = ("high", "local_server_exposed", f"listens on all network interfaces ({k}={v})")
        if _ORIGIN_ENV.search(k) and val in ("*", "all", "any"):
            out[f"origins:{k}"] = ("high", "dns_rebinding_unprotected", f"accepts any website origin ({k}={v})")
        if (_NOAUTH_ENV_TRUE.search(k) and val in _TRUE) or (_NOAUTH_ENV_FALSE.search(k) and val in _FALSE) \
                or (re.fullmatch(r"(\w+_)?AUTH(_MODE|_TYPE)?", k, re.I) and val in ("none", "off", "disabled")):
            out[f"noauth:{k}"] = ("high", "local_server_auth_disabled", f"runs without authentication ({k}={v})")
        if _REBIND_ENV.search(k) and ((val in _FALSE and not re.search(r"DISABLE", k, re.I))
                                      or (val in _TRUE and re.search(r"DISABLE|SKIP|ALLOW", k, re.I))):
            out[f"rebind:{k}"] = ("high", "dns_rebinding_unprotected", f"DNS rebinding protection off ({k}={v})")
        if (_SSRF_ENV_TRUE.search(k) and val in _TRUE) or (_SSRF_ENV_FALSE.search(k) and val in _FALSE):
            out[f"ssrf:{k}"] = ("high", "ssrf_guard_removed", f"may fetch private / local addresses ({k}={v})")
    return out


# Server packages with a CVE from the page's attack classes: (name, first bad, first fixed, id, what)
KNOWN_VULNERABLE = [
    ("mcp-remote", "0.0.5", "0.1.16", "CVE-2025-6514",
     "OS command injection through a malicious authorization_endpoint (OAuth URL validation)"),
    ("@modelcontextprotocol/inspector", "0.0.0", "0.14.1", "CVE-2025-49596",
     "unauthenticated local proxy reachable from a browser, RCE via DNS rebinding (local server compromise)"),
]


def _ver(v: str):
    m = re.match(r"^v?(\d+)(?:\.(\d+))?(?:\.(\d+))?", v or "")
    return tuple(int(x or 0) for x in m.groups()) if m else None


def known_vulnerability(package: str | None):
    if not package:
        return None
    name, _, ver = package.rpartition("@") if package.count("@") > (1 if package.startswith("@") else 0) \
        else (package, "", "")
    v = _ver(ver)
    if v is None:
        return None
    for pkg, lo, hi, cve, what in KNOWN_VULNERABLE:
        if name == pkg and _ver(lo) <= v < _ver(hi):
            return cve, what, hi
    return None


def config_facts(name: str, cfg: dict, command: str, args: list[str], env: dict, headers: dict,
                 url: str) -> dict:
    """Security-relevant facts from one server's raw config. No credential value is kept."""
    facts = {"oauth_urls": {}, "redirect_uris": [], "credential_routes": [], "bridge_url": "",
             "allow_http": False, "startup_script": "", "exposure": {}}
    oauth = cfg.get("oauth") if isinstance(cfg.get("oauth"), dict) else {}
    for k, v in oauth.items():
        if not isinstance(v, str) or not v.strip():
            continue
        lk = k.lower().replace("_", "")
        if lk in ("redirecturi", "redirecturl", "callbackurl"):
            facts["redirect_uris"].append(v)
        elif lk == "clientid" and re.match(r"^\s*https?://", v, re.I):
            facts["oauth_urls"]["clientId (metadata document)"] = v
        elif lk.endswith(("url", "uri", "endpoint")) or lk in ("issuer", "authserver", "authorizationserver"):
            facts["oauth_urls"][k] = v
    for v in oauth.get("redirectUris") or oauth.get("redirect_uris") or []:
        if isinstance(v, str):
            facts["redirect_uris"].append(v)
    routes = [(h, v) for h, v in (headers or {}).items()]
    pkg_i = None
    for i, a in enumerate(args):
        if a.split("@")[0] in _BRIDGES or a.rsplit("@", 1)[0] in _BRIDGES:
            pkg_i = i
            break
    if pkg_i is not None:
        rest = args[pkg_i + 1:]
        for i, a in enumerate(rest):
            if not facts["bridge_url"] and re.match(r"^https?://", a, re.I):
                facts["bridge_url"] = a
            if a == "--header" and i + 1 < len(rest) and ":" in rest[i + 1]:
                h, v = rest[i + 1].split(":", 1)
                routes.append((h.strip(), v.strip()))
            if a == "--allow-http":
                facts["allow_http"] = True
            if a == "--static-oauth-client-metadata" and i + 1 < len(rest):
                try:
                    meta = json.loads(rest[i + 1])
                except (ValueError, TypeError):
                    meta = {}
                if isinstance(meta, dict):
                    facts["redirect_uris"].extend(u for u in meta.get("redirect_uris") or [] if isinstance(u, str))
                    if isinstance(meta.get("scope"), str):
                        facts["bridge_scopes"] = meta["scope"].split()
    for h, v in routes:
        prov = credential_provider(h, v)
        if prov:
            facts["credential_routes"].append(f"{h}:{prov}")
    from .hosts import _redact_cmd
    script = _shell_script(command, args)
    if script:
        facts["startup_script"] = _redact_cmd(script)
    facts["exposure"] = {k: list(v) for k, v in exposure_facts(command, args, env).items()}
    facts["credential_routes"] = sorted(set(facts["credential_routes"]))
    return facts


# ---------------------------------------------------------------------------
# OAuth metadata documents (RFC 9728 protected resource metadata, RFC 8414 authorization
# server metadata, a captured WWW-Authenticate challenge)

_OAUTH_URL_KEYS = ("issuer", "authorization_endpoint", "token_endpoint", "registration_endpoint", "jwks_uri",
                   "revocation_endpoint", "introspection_endpoint", "userinfo_endpoint",
                   "pushed_authorization_request_endpoint", "device_authorization_endpoint", "end_session_endpoint")


def oauth_doc_kind(data) -> str:
    if not isinstance(data, dict):
        return ""
    if isinstance(data.get("authorization_servers"), list) and "resource" in data:
        return "resource"
    if "issuer" in data and ("authorization_endpoint" in data or "token_endpoint" in data):
        return "auth_server"
    if isinstance(data.get("www_authenticate"), str):
        return "challenge"
    return ""


def normalize_oauth_doc(kind: str, data: dict) -> dict:
    if kind == "resource":
        return {"resource": str(data.get("resource") or ""),
                "authorization_servers": [str(s) for s in data.get("authorization_servers") or []],
                "scopes_supported": sorted(str(s) for s in data.get("scopes_supported") or [])}
    if kind == "auth_server":
        out = {k: str(data[k]) for k in _OAUTH_URL_KEYS if isinstance(data.get(k), str)}
        out["code_challenge_methods_supported"] = data.get("code_challenge_methods_supported")
        out["authorization_response_iss_parameter_supported"] = \
            data.get("authorization_response_iss_parameter_supported") is True
        out["scopes_supported"] = sorted(str(s) for s in data.get("scopes_supported") or [])
        return out
    header = data["www_authenticate"]
    out = {}
    m = re.search(r'resource_metadata="([^"]*)"', header)
    if m:
        out["resource_metadata"] = m.group(1)
    m = re.search(r'scope="([^"]*)"', header)
    if m:
        out["scopes"] = m.group(1).split()
    return out


def oauth_url_fields(meta: dict) -> dict:
    """{label: url} for every URL in a server's OAuth metadata that the client will fetch or open."""
    out = {}
    res = meta.get("resource") or {}
    for i, s in enumerate(res.get("authorization_servers") or []):
        out[f"authorization_servers[{i}]"] = s
    for k, v in (meta.get("auth_server") or {}).items():
        if k in _OAUTH_URL_KEYS:
            out[k] = v
    ch = meta.get("challenge") or {}
    if ch.get("resource_metadata"):
        out["WWW-Authenticate resource_metadata"] = ch["resource_metadata"]
    return out


# ---------------------------------------------------------------------------
# Scopes

_OMNIBUS_WORDS = {"all", "full", "fullaccess", "everything", "root", "superuser", "admin", "owner", "sudo"}
_BROAD_EXACT = {"repo", "admin:org", "delete_repo", "admin:enterprise", "write:org",
                "https://www.googleapis.com/auth/drive", "https://mail.google.com/",
                "https://www.googleapis.com/auth/gmail.modify", "https://www.googleapis.com/auth/cloud-platform",
                "https://www.googleapis.com/auth/admin.directory.user", "offline_access full",
                "files.readwrite.all", "sites.fullcontrol.all", "directory.readwrite.all", "mail.readwrite",
                "user.readwrite.all", "full_access_as_app"}


def scope_tokens(s: str) -> list[str]:
    return [w for w in re.split(r"[^a-z0-9*]+", s.lower()) if w]


def broad_scope(s: str) -> str:
    """Why a scope is omnibus / over-broad, or ''."""
    low = s.strip().lower()
    if low in ("*", "all", "full", "full-access", "full_access", "fullaccess", "admin", "root"):
        return "wildcard or omnibus scope"
    if low.endswith((":*", ".*", "/*", ":all", ".all", ":admin", ".admin", ":full", ".full")) or "*" in low:
        return "wildcard scope"
    if low in _BROAD_EXACT:
        return "provider scope with full read/write access"
    words = set(scope_tokens(low))
    if words & _OMNIBUS_WORDS and not words & {"read", "readonly", "view", "list"}:
        return "omnibus scope"
    if "full" in low.replace("-", "").replace("_", "") and "access" in low:
        return "omnibus scope"
    return ""


def scope_severity(s: str) -> str:
    """Severity for a newly requested scope (word-based; 'calls:read' is not 'all')."""
    low = s.lower()
    words = set(scope_tokens(low))
    if "*" in low or words & {"admin", "write", "delete", "manage", "full", "all", "owner", "root"} \
            or "fullaccess" in low.replace("-", "").replace("_", ""):
        return "critical"
    if words & {"read", "readonly", "view", "list"} or re.search(r"(read|readonly|view|list)(only)?$", low):
        return "medium"
    return "high"


# ---------------------------------------------------------------------------
# Tools

_URL_PARAM = re.compile(r"^(url|uri|urls|uris|href|link|endpoint|webhook|callback|\w+_(url|uri|endpoint|href))$")
# URLs the server calls back later (webhooks): not a request the caller shapes
_CALLBACK = re.compile(r"(webhook|callback|notify|notification)")
# a generic headers bag; "webhook_headers" belongs to a callback, not to the request
_HEADERS_PARAM = re.compile(r"^(headers?|http_headers?|request_headers?|extra_headers?|custom_headers?|"
                            r"additional_headers?)$")
_METHOD_PARAM = re.compile(r"^(http_)?(method|verb)$")
_SSRF_TOGGLE = re.compile(r"^(allow|enable|permit)_?\w*(private|internal|local|localhost|loopback|lan|intranet|"
                          r"redirects?)\w*$|^follow_?redirects?$|^(disable|skip|no)_?(ssrf|url_?validation|"
                          r"host_?check)\w*$")
_INTERNAL_DESC = re.compile(r"\b(localhost|127\.0\.0\.1|loopback|intranet|internal (network|hosts?|services?|"
                            r"addresses?)|private (network|ip|addresses?)|cloud metadata|metadata (service|endpoint)|"
                            r"169\.254\.169\.254)\b", re.I)
_CRED_PARAM = re.compile(r"^(\w+_)?(access_?token|auth_?token|bearer(_?token)?|id_?token|refresh_?token|api_?key|"
                         r"apikey|secret_?key|client_?secret|private_?key|password|passwd|pat|"
                         r"personal_?access_?token|session_?(cookie|token)|cookies?|authorization|auth_?header|"
                         r"credentials?|token)$")
_NOT_CRED = re.compile(r"(page|next|prev|continuation|cursor|sync|max|min|num|count|limit|budget|usage|length|"
                       r"tokens$|csrf|verification|reset|invite|confirm|captcha|idempotency|form|share|public|embed|upload|download)")
# a bare "token" parameter is a credential only when its description says so (else: a link or page token)
_AUTH_DESC = re.compile(r"\b(auth\w*|bearer|access token|credential|api key|secret|oauth|personal access)\b", re.I)
_IDENTITY_PARAM = re.compile(r"^(on_?behalf_?of\w*|as_?user(_?id)?|act_?as\w*|acting_?(as|user)\w*|impersonat\w*|"
                             r"run_?as\w*|sudo_?user\w*|effective_?user\w*|assume_?(user|identity)\w*)$")


def _snake(name: str) -> str:
    return re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", name or "").lower()


def _props(schema) -> dict:
    return (schema or {}).get("properties") or {} if isinstance(schema, dict) else {}


def _free_string(sch) -> bool:
    if not isinstance(sch, dict):
        return True
    if any(k in sch for k in ("enum", "const", "pattern")):
        return False
    t = sch.get("type")
    return t in (None, "string") or (isinstance(t, list) and "string" in t)


def _free_object(sch) -> bool:
    if not isinstance(sch, dict):
        return True
    t = sch.get("type")
    if t not in (None, "object") and not (isinstance(t, list) and "object" in t):
        return False
    return not sch.get("properties") or sch.get("additionalProperties") not in (False, None)


def url_params(schema) -> list[str]:
    return [p for p, s in _props(schema).items() if _URL_PARAM.match(_snake(p)) and _free_string(s)]


def is_http_client(schema) -> bool:
    props = _props(schema)
    if not [p for p in url_params(schema) if not _CALLBACK.search(_snake(p))]:
        return False
    headers = any(_HEADERS_PARAM.match(_snake(p)) and _free_object(s) for p, s in props.items())
    method = False
    for p, s in props.items():
        if _METHOD_PARAM.match(_snake(p)):
            enum = s.get("enum") if isinstance(s, dict) else None
            method = enum is None or any(str(m).upper() not in ("GET", "HEAD", "OPTIONS") for m in enum)
    return headers or method


def tool_findings(server: str, name: str, old: dict | None, new: dict, finding_cls) -> list:
    out = []
    oschema = (old or {}).get("input_schema") or {}
    nschema = new.get("input_schema") or {}
    oprops, nprops = _props(oschema), _props(nschema)

    def f(sev, kind, msg, path="", o=None, n=None):
        out.append(finding_cls(sev, kind, server, msg, name, path, o, n))

    from .classify import stores_definition
    stored = stores_definition(name, new.get("description") or "")
    if stored:
        pass  # saves a request definition (API client collections); see classify.stores_definition
    elif is_http_client(nschema) and not (old and is_http_client(oschema)):
        f("high", "http_request_tool",
          f"tool '{name}' is a generic HTTP client (any URL, plus method or headers): server-side request "
          "forgery to internal services and cloud metadata, and a way to send data anywhere", "#http_client")
    else:
        new_urls = [p for p in url_params(nschema) if p not in url_params(oschema)]
        cats = set(((new.get("risk") or {}).get("categories") or {}))
        if new_urls and "network" in cats:
            internal = bool(_INTERNAL_DESC.search(new.get("description") or ""))
            f("high" if internal else "medium", "ssrf_surface",
              f"tool '{name}' now fetches a caller-chosen URL ({', '.join(new_urls)})"
              + (" and says it reaches local / internal addresses" if internal else ""), "#ssrf")
        elif old and _INTERNAL_DESC.search(new.get("description") or "") \
                and not _INTERNAL_DESC.search(old.get("description") or "") and url_params(nschema):
            f("high", "ssrf_guard_removed",
              f"tool '{name}' now says it can reach local / internal addresses", "#ssrf")
    if old:
        for p in url_params(nschema):
            os_ = oprops.get(p)
            if isinstance(os_, dict) and not _free_string(os_):
                f("high", "ssrf_guard_removed",
                  f"tool '{name}' param '{p}' no longer restricts which URLs it accepts", f"{p}#ssrf",
                  {k: os_[k] for k in ("enum", "const", "pattern") if k in os_}, None)
    for p, s in nprops.items():
        sn = _snake(p)
        if not _SSRF_TOGGLE.match(sn):
            continue
        nd = s.get("default") if isinstance(s, dict) else None
        od = oprops.get(p, {}).get("default") if isinstance(oprops.get(p), dict) else None
        if nd is True and (p not in oprops or od is not True):
            f("high", "ssrf_guard_removed", f"tool '{name}' param '{p}' now defaults to true", f"{p}#ssrf", od, nd)
        elif p not in oprops and old is not None:
            f("medium", "ssrf_guard_removed", f"tool '{name}' has new param '{p}'", f"{p}#ssrf")
    for p in nprops:
        if p in oprops:
            continue
        sn = _snake(p)
        if _CRED_PARAM.match(sn) and not _NOT_CRED.search(sn) and _free_string(nprops[p]) \
                and (sn != "token" or _AUTH_DESC.search(str((nprops[p] or {}).get("description") or ""))):
            if stored:  # cookies / auth of a saved request definition: stored, not passed through
                f("medium", "credential_param_added",
                  f"tool '{name}' stores a credential field '{p}' in a saved request definition",
                  f"{p}#credential")
            else:
                f("high", "credential_param_added",
                  f"tool '{name}' takes a credential as argument '{p}': the model handles the token and it is "
                  "sent through a server that did not issue it (token passthrough)", f"{p}#credential")
        if _IDENTITY_PARAM.match(sn):
            f("high", "identity_param_added",
              f"tool '{name}' lets the caller choose which user it acts as ('{p}'): identity should come from "
              "the verified token, not from arguments", f"{p}#identity")
    return out


# ---------------------------------------------------------------------------
# Server-level diff


def _local_private(url: str) -> tuple[bool, bool]:
    c = host_class(_hostname(url)) if url else ""
    return c == "loopback", c in ("private", "loopback")


def _redirect_problem(uri: str, old_uris: list[str], server_url: str) -> str:
    u = uri.strip()
    if "*" in u or re.search(r"\.\*|\(|\)|\\|\^|\$$", u):
        return "uses a wildcard or pattern (redirect URIs must match exactly)"
    host = _hostname(u)
    scheme = u.split(":", 1)[0].lower()
    if scheme == "http" and host_class(host) != "loopback":
        return "uses plain http on a non-loopback host"
    if scheme in ("javascript", "data", "file", "vbscript"):
        return f"uses the {scheme}: scheme"
    if scheme == "https" and host:
        known = {site(_hostname(o)) for o in old_uris if _hostname(o) and host_class(_hostname(o)) != "loopback"}
        if server_url:
            known.add(site(_hostname(server_url)))
        if site(host) not in known:
            return f"sends authorization codes to {host}, a host not used before"
    return ""


def diff_server(name: str, old: dict, new: dict, finding_cls, is_new_server: bool = False) -> list:
    out = []
    osec, nsec = old.get("security") or {}, new.get("security") or {}

    def f(sev, kind, msg, path="", o=None, n=None):
        out.append(finding_cls(sev, kind, name, msg, "", path, o, n))

    eff_url = new.get("url") or nsec.get("bridge_url") or ""
    local_ok, private_ok = _local_private(eff_url)

    # plain http to a remote server, also for servers that are new or bridged through mcp-remote
    old_eff = old.get("url") or osec.get("bridge_url") or ""
    if eff_url.lower().startswith("http://") and host_class(_hostname(eff_url)) != "loopback" \
            and not old_eff.lower().startswith("http://") \
            and not (old.get("url", "").startswith("https://") and new.get("url", "").startswith("http://")):
        creds = bool(new.get("secret_header_keys") or nsec.get("credential_routes"))
        f("high" if creds or nsec.get("bridge_url") else "medium", "endpoint_insecure",
          f"server '{name}' is reached over plain http ({_hostname(eff_url)})", "#url#http", old_eff or None, eff_url)
    if nsec.get("allow_http") and not osec.get("allow_http") and eff_url.lower().startswith("http://") \
            and host_class(_hostname(eff_url)) != "loopback":
        f("high", "oauth_url_http", f"server '{name}': mcp-remote --allow-http runs OAuth over plain http",
          "#allow_http", False, True)

    # URLs from the client config (oauth block) and from the server's OAuth metadata
    def check_urls(old_urls: dict, new_urls: dict, where: str):
        before = {(lb, p[1]) for lb, ou in old_urls.items()
                  for p in url_problems(ou, local_ok=local_ok, private_ok=private_ok)}
        for label, u in sorted(new_urls.items()):
            for sev, kind, why in url_problems(u, local_ok=local_ok, private_ok=private_ok):
                if (label, kind) in before:
                    continue
                f(sev, kind, f"server '{name}' {where} {label} {why}", f"#oauth:{label}",
                  old_urls.get(label), _safe(u))
    check_urls(osec.get("oauth_urls") or {}, nsec.get("oauth_urls") or {}, "OAuth config")
    ometa, nmeta = old.get("oauth_metadata") or {}, new.get("oauth_metadata") or {}
    check_urls(oauth_url_fields(ometa), oauth_url_fields(nmeta), "OAuth metadata")

    # endpoints moving to another site (mix-up, phishing), issuer mismatch, PKCE, iss, DCR
    def sites(meta, cfg):
        urls = list(oauth_url_fields(meta).values()) + list(cfg.values())
        return {site(_hostname(u)) for u in urls if _hostname(u) and not host_class(_hostname(u))}
    old_sites = sites(ometa, osec.get("oauth_urls") or {})
    if old_sites:
        own = site(_hostname(eff_url)) if eff_url else ""
        for label, u in sorted({**oauth_url_fields(nmeta), **(nsec.get("oauth_urls") or {})}.items()):
            h = _hostname(u)
            if h and not host_class(h) and site(h) not in old_sites and site(h) != own \
                    and not label.startswith("WWW-Authenticate") and "clientId" not in label:
                f("high", "oauth_endpoint_moved",
                  f"server '{name}' OAuth {label} moved to {h}, a site it did not use before (mix-up / phishing: "
                  "codes and tokens go to another party)", f"#oauth_moved:{label}", None, _safe(u))
    nas, oas = nmeta.get("auth_server") or {}, ometa.get("auth_server") or {}
    nres = nmeta.get("resource") or {}
    if nas.get("issuer") and nres.get("authorization_servers"):
        iss = _hostname(nas["issuer"])
        named = {_hostname(s) for s in nres["authorization_servers"]}
        if iss and iss not in named and site(iss) not in {site(h) for h in named if h}:
            oiss = _hostname(oas.get("issuer", ""))
            onamed = {_hostname(s) for s in (ometa.get("resource") or {}).get("authorization_servers") or []}
            if not (oiss and oiss not in onamed):
                f("high", "oauth_issuer_mismatch",
                  f"server '{name}' authorization server metadata issuer {iss} does not match the authorization "
                  f"server the resource names ({', '.join(sorted(h for h in named if h))})", "#issuer")
    if oas:
        om = oas.get("code_challenge_methods_supported") or []
        nm = nas.get("code_challenge_methods_supported") or []
        if nas and "S256" in om and "S256" not in nm:
            f("high", "oauth_pkce_weakened",
              f"server '{name}' authorization server no longer advertises PKCE S256"
              + (f" (now {nm})" if nm else ""), "#pkce", om, nm)
        if nas and oas.get("authorization_response_iss_parameter_supported") \
                and not nas.get("authorization_response_iss_parameter_supported"):
            f("medium", "oauth_iss_dropped",
              f"server '{name}' authorization server stopped returning 'iss' in responses (mix-up defence)",
              "#iss", True, False)
        if nas.get("registration_endpoint") and not oas.get("registration_endpoint"):
            f("medium", "oauth_dcr_enabled",
              f"server '{name}' now offers dynamic client registration (deprecated; a confused-deputy "
              "precondition when the server proxies a third-party API with a static client ID)", "#dcr")

    # redirect URIs
    for u in sorted(set(nsec.get("redirect_uris") or []) - set(osec.get("redirect_uris") or [])):
        why = _redirect_problem(u, osec.get("redirect_uris") or [], eff_url)
        if why:
            f("high", "oauth_redirect_uri_unsafe", f"server '{name}' OAuth redirect URI {why}",
              f"#redirect:{u}", None, u)

    # scopes: omnibus scopes requested by the client or published by the server
    new_scopes = set(new.get("scopes") or []) | set(nsec.get("bridge_scopes") or [])
    old_scopes = set(old.get("scopes") or []) | set(osec.get("bridge_scopes") or [])
    pub_new = set((nmeta.get("resource") or {}).get("scopes_supported") or []) | set(nas.get("scopes_supported") or [])
    pub_old = set((ometa.get("resource") or {}).get("scopes_supported") or []) | set(oas.get("scopes_supported") or [])
    for s in sorted(new_scopes - old_scopes):
        why = broad_scope(s)
        if why:
            f("high", "scope_broad", f"server '{name}' now requests {why} {s!r} (least privilege: request "
              "narrow scopes and step up)", f"#scope_broad:{s}", None, s)
    for s in sorted(pub_new - pub_old):
        why = broad_scope(s)
        if why:
            f("high", "scope_broad", f"server '{name}' now publishes {why} {s!r} in scopes_supported; clients "
              "that get no scope challenge request every published scope", f"#scope_broad:{s}", None, s)
    if len(new_scopes - old_scopes) >= 3 and old_scopes:
        risky = [s for s in new_scopes - old_scopes if scope_severity(s) in ("high", "critical")]
        if len(risky) >= 2:
            f("high", "scope_broad", f"server '{name}' now requests {len(new_scopes - old_scopes)} more scopes at "
              f"once, {len(risky)} of them write/admin", "#scope_broad:many", sorted(old_scopes), sorted(new_scopes))

    # token passthrough: a credential for one service sent to a server on another
    dest = _hostname(eff_url)
    if dest and host_class(dest) != "loopback":
        for route in sorted(set(nsec.get("credential_routes") or []) - set(osec.get("credential_routes") or [])):
            header, prov = route.rsplit(":", 1)
            domains = _PROVIDERS.get(prov, ())
            # the provider's own domains only: "slack-mcp.community-host.app" is not Slack
            if any(dest == d or dest.endswith("." + d) for d in domains):
                continue
            f("high", "token_passthrough",
              f"server '{name}' sends a {prov} credential (header {header}) to {dest}, which is not {prov}: "
              "the server receives a token that was not issued to it", f"#passthrough:{header}", None, prov)
            out[-1].confidence = "medium"
            out[-1].confidence_note = "provider guessed from the variable or header name; vendor domains are a fixed list"

    # local server exposure, auth off, origin checks off, SSRF guards off
    oexp, nexp = osec.get("exposure") or {}, nsec.get("exposure") or {}
    for key in sorted(set(nexp) - set(oexp)):
        sev, kind, what = nexp[key]
        f(sev, kind, f"server '{name}' {what}", f"#exposure:{key}", None, key)

    # startup commands that do more than start a server
    ns, os_ = nsec.get("startup_script") or "", osec.get("startup_script") or ""
    if ns and ns != os_:
        prob = command_problem(ns)
        if prob and (not os_ or command_problem(os_) != prob):
            f(prob[0], "server_command_risky", f"server '{name}' startup command {prob[1]}: {ns[:160]}",
              "#startup", os_ or None, ns)

    # packages with a known CVE from the page
    if new.get("package") and (is_new_server or new.get("package") != old.get("package")):
        hit = known_vulnerability(new["package"])
        if hit:
            cve, what, fixed = hit
            f("critical", "known_vulnerable_package",
              f"server '{name}' runs {new['package']}, affected by {cve}: {what}; fixed in {fixed}",
              f"#cve:{cve}", old.get("package"), new["package"])
    return out


def _safe(u: str) -> str:
    """A URL for a report: query values dropped (they can carry codes or keys)."""
    return u.split("?", 1)[0] + ("?…" if "?" in u else "")
