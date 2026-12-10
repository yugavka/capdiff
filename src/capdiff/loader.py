"""Load agent configuration and tool definitions into a normalized inventory.

Supported inputs (JSON, or YAML when PyYAML is installed):
  * MCP client configs: {"mcpServers": {...}} (Claude Desktop, Cursor, Windsurf, Claude Code)
    or {"servers": {...}} (VS Code); Zed `context_servers`, Continue `mcpServers` lists
    (YAML), Codex `[mcp_servers]` (TOML); see clients.py.
  * Host permission settings: Claude Code, Codex, Gemini CLI, VS Code, Zed, Cursor CLI.
  * Python agent code: LangChain `MultiServerMCPClient`, OpenAI Agents SDK `MCPServer*` /
    `HostedMCPTool` (read statically; see pyagents.py).
  * Docker Compose services that run an MCP server.
  * MCP tools/list results: {"tools": [...]} or a JSON-RPC response {"result": {"tools": [...]}}.
  * Bare tool lists in MCP, Anthropic ({"input_schema"}) or OpenAI
    ({"type": "function", "function": {...}}) format.
  * A capdiff inventory produced by `capdiff snapshot`.
  * A directory: every *.json / *.yaml / *.yml file in it (recursively).
  * "git:REF:PATH": PATH as it was at git revision REF.

Tool files are attached to the server whose name matches the file stem
(e.g. tools/github.json -> server "github"), or to the server named by a
top-level "server" key in the file.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import tarfile
import tempfile
from pathlib import Path

from . import clients, hosts, pyagents
from .classify import classify_tool

INVENTORY_SCHEMA = "capdiff/inventory@1"

_SECRET_ENV = re.compile(r"(TOKEN|SECRET|PASSWORD|PASSWD|API_?KEY|PRIVATE|CREDENTIAL|AUTH|DATABASE_URL|DSN|COOKIE)", re.I)
_TOKEN_PREFIX = re.compile(r"(ghp_|gho_|ghs_|github_pat_|glpat-|sk-ant-|sk-proj-|sk-[A-Za-z0-9]{20}|xox[abposr]-|"
                           r"AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{30}|ntn_|secret_[A-Za-z0-9]{20}|"
                           r"lin_api_|sbp_[0-9a-f]{20}|figd_|ctx7sk-|pk_live_|sk_live_|rk_live_|npm_[A-Za-z0-9]{30}|hf_[A-Za-z]{20}|"
                           r"eyJ[A-Za-z0-9_-]{10,}\.eyJ|"
                           # private keys (PEM, OpenSSH, PKCS#8; also inside an inline service-account JSON)
                           r"-----BEGIN (?:[A-Z]+ )*PRIVATE KEY-----|"
                           # Azure storage / Service Bus connection strings, SAS signatures
                           r"AccountKey=(?=[A-Za-z0-9+/]{30,})|SharedAccessKey=(?=[A-Za-z0-9+/]{20,})|"
                           r"[?&]sig=(?=[A-Za-z0-9%+/]{20,})|"
                           # webhook URLs that carry their own secret
                           r"hooks\.slack\.com/(?:services|workflows|triggers)/T[A-Z0-9]+/|"
                           r"discord(?:app)?\.com/api/webhooks/\d+/|outlook\.office\.com/webhook/|"
                           r"webhook\.office\.com/webhookb2/)")
_PLACEHOLDER = re.compile(r"(\$\{|\{\{|<|your|xxx|\.\.\.|placeholder|example|changeme|replace|insert|"
                          r"dummy|fake|test|todo|here|input:|env:|secret_name)", re.I)
_LOCAL_HOST = re.compile(r"^(localhost|127\.[\d.]+|0\.0\.0\.0|::1|host\.docker\.internal|host|db|postgres|"
                         r"mysql|redis|mongo|database)$", re.I)
# configs that document or test something rather than run an agent
_EXAMPLE_PATH = re.compile(r"(^|/)(tests?|__tests__|fixtures?|examples?|samples?|demos?|docs?|templates?|"
                           r"testdata|spec)(/|$)|\.(example|sample|template|dist)(\.|$)", re.I)
# `docker run` options that take a value as the next argument (so it is not the image)
_DOCKER_VALUE_OPTS = {"--publish", "--cap-add", "--cap-drop", "--env-file", "--platform", "--pull", "--restart",
                      "--label", "-l", "--label-file", "--add-host", "--device", "--dns", "--dns-search",
                      "--hostname", "-h", "--ipc", "--pid", "--userns", "--uts", "--cgroupns", "--security-opt",
                      "--memory", "-m", "--memory-swap", "--cpus", "--cpu-shares", "-c", "--shm-size", "--ulimit",
                      "--tmpfs", "--log-driver", "--log-opt", "--runtime", "--gpus", "--group-add", "--cidfile",
                      "--stop-signal", "--stop-timeout", "--health-cmd", "--health-interval", "--expose",
                      "--mac-address", "--ip", "--ip6", "--network-alias", "--volumes-from", "--link",
                      "--attach", "-a", "--isolation", "--pids-limit", "--sysctl", "--storage-opt",
                      "--volume-driver", "--annotation", "--detach-keys"}
_RUNNERS = {"npx", "pnpx", "bunx", "uvx", "pipx", "docker", "podman", "deno", "uv"}
# package managers that run a package only through a subcommand: `pnpm dlx`, `yarn dlx`, `npm exec`, `bun x`
_RUNNER_SUBCOMMANDS = {"pnpm": {"dlx"}, "yarn": {"dlx"}, "npm": {"exec", "x"}, "bun": {"x"}}


class LoadError(Exception):
    pass


# ---------------------------------------------------------------------------
# file reading


class PythonSource(str):
    """The text of a Python file, for pyagents.extract."""


def _read_structured(path: Path):
    text = path.read_text(encoding="utf-8-sig")
    if path.suffix.lower() == ".py":
        return PythonSource(text)
    if path.suffix.lower() == ".toml":
        import tomllib
        try:
            return tomllib.loads(text)
        except tomllib.TOMLDecodeError as exc:
            raise LoadError(f"{path}: invalid TOML ({exc})") from exc
    if path.suffix.lower() in (".yaml", ".yml"):
        try:
            import yaml  # type: ignore
        except ImportError:
            from . import miniyaml  # the block-style subset agent configs use; no dependency
            try:
                return miniyaml.loads(text)
            except miniyaml.YAMLSubsetError as exc:
                raise LoadError(f"{path}: {exc}; install PyYAML (pip install 'capdiff[yaml]') "
                                "to read every YAML feature") from exc
        try:
            return yaml.safe_load(text)
        except yaml.YAMLError as exc:
            raise LoadError(f"{path}: invalid YAML ({str(exc).splitlines()[0]})") from exc
    try:
        return json.loads(text)
    except json.JSONDecodeError as exc:
        try:  # VS Code, Gemini CLI and Claude Code accept comments and trailing commas
            return json.loads(strip_jsonc(text))
        except json.JSONDecodeError:
            raise LoadError(f"{path}: invalid JSON ({exc})") from exc


def strip_jsonc(text: str) -> str:
    """Remove // and /* */ comments and trailing commas outside strings (JSONC)."""
    out, i, n, in_str = [], 0, len(text), False
    while i < n:
        c = text[i]
        if in_str:
            out.append(c)
            if c == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 1
            elif c == '"':
                in_str = False
        elif c == '"':
            in_str = True
            out.append(c)
        elif text.startswith("//", i):
            while i < n and text[i] != "\n":
                i += 1
            continue
        elif text.startswith("/*", i):
            end = text.find("*/", i + 2)
            i = n if end < 0 else end + 2
            continue
        else:
            out.append(c)
        i += 1
    return re.sub(r",(\s*[}\]])", r"\1", "".join(out))


_SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "env", "__pycache__", "site-packages", ".tox",
              "dist", "build", ".mypy_cache", ".pytest_cache"}


def _iter_files(path: Path):
    if path.is_dir():
        for p in sorted(path.rglob("*")):
            if not p.is_file() or _SKIP_DIRS & set(p.relative_to(path).parts[:-1]):
                continue
            suffix = p.suffix.lower()
            if suffix in (".json", ".yaml", ".yml", ".toml"):
                yield p
            elif suffix == ".py":  # agent code that configures MCP servers; other Python is not read
                try:
                    if pyagents.mentions_mcp(p.read_text(encoding="utf-8", errors="replace")):
                        yield p
                except OSError:
                    continue
    elif path.is_file():
        yield path
    else:
        raise LoadError(f"{path}: no such file or directory")


# ---------------------------------------------------------------------------
# normalization


def _package_of(command: str, args: list[str]) -> str | None:
    """Best-effort package reference for servers launched through a runner."""
    base = os.path.basename(command or "").lower()
    for ext in (".cmd", ".exe"):
        base = base[:-len(ext)] if base.endswith(ext) else base
    if base in _RUNNER_SUBCOMMANDS:
        sub = next((a for a in args if not a.startswith("-")), None)
        if sub not in _RUNNER_SUBCOMMANDS[base]:
            return None
        args = args[args.index(sub) + 1:]
    elif base not in _RUNNERS:
        return None
    takes_value = {"-p", "--package", "--from", "--with", "--python", "--name", "-e", "--env", "-v", "--volume",
                   "--mount", "--network", "--net", "--entrypoint", "-w", "--workdir", "--user", "-u"}
    if base in ("docker", "podman"):
        if args[:1] == ["mcp"]:  # `docker mcp gateway run`: Docker's MCP Toolkit, not an image
            return None
        takes_value = takes_value | _DOCKER_VALUE_OPTS
    skip = False
    for i, arg in enumerate(args):
        if skip:
            skip = False
            continue
        if base in ("docker", "podman") and arg in takes_value:
            skip = True
            continue
        if arg.startswith("-") or arg in ("run", "x", "tool", "--", "exec", "dlx"):
            continue
        if base == "deno" and not arg.startswith(("npm:", "jsr:")):
            return None if arg.startswith(("/", ".", "http")) or arg.endswith((".ts", ".js")) else arg
        return arg
    return None


# an exact release: 1.2.3, v1.2.3, 2025.1.17, 1.2.3-beta.1, 1.2.3-alpine; not 1, 1.2, 1.x, ^1, ~1, next
_EXACT_VERSION = re.compile(r"^v?\d+\.\d+\.\d+([-+.][0-9A-Za-z.-]+)?$")
_COMMIT = re.compile(r"^[0-9a-f]{7,40}$")


def package_is_pinned(package: str | None, command: str = "") -> bool:
    """True when a runner-launched package reference names an exact version."""
    if not package or package.startswith(("/", ".")):
        return True
    runner = os.path.basename(command or "").lower()
    if runner in ("docker", "podman", "docker.exe", "podman.exe"):
        if "@sha256:" in package:
            return True
        last = package.rsplit("/", 1)[-1]
        if ":" not in last:
            return False
        tag = last.rsplit(":", 1)[1]
        # mutable tags (latest, stable, edge, main, 1, 1.2) move; a full version or a commit sha does not
        return bool(_EXACT_VERSION.match(tag) or re.match(r"^(sha-)?[0-9a-f]{7,40}$", tag)
                     or re.match(r"^v?\d+\.\d+\.\d+", tag) or re.match(r"^\d{8}", tag))
    if package.startswith(("npm:", "jsr:")):
        package = package.split(":", 1)[1]
    if package.startswith(("git+", "https://", "http://", "git@")) or "://" in package:
        ref = package.rsplit("@", 1)[1] if "@" in package.split("://", 1)[-1] else ""
        return bool(_EXACT_VERSION.match(ref) or _COMMIT.match(ref))  # a branch name moves
    name = package[1:] if package.startswith("@") else package  # npm scope
    if "==" in name:
        return bool(re.match(r"^v?\d", name.split("==", 1)[1])) and not re.search(r"[*,<>]", name)
    if "@" in name:
        return bool(_EXACT_VERSION.match(name.split("@", 1)[1]))
    return False


_INTERPRETERS = {"node", "nodejs", "python", "python3", "py", "bash", "sh", "zsh", "pwsh", "powershell",
                 "deno", "bun", "tsx", "ts-node", "ruby", "php", "java", "dotnet", "go", "cmd", "cmd.exe"}
_CODE_EXT = re.compile(r"\.(m?[jt]sx?|cjs|py|pyw|sh|bash|ps1|bat|cmd|exe|jar|dll|rb|php|go|toml|ya?ml|json|"
                       r"ini|cfg|conf|env|lock|txt|md|log|csproj|sln|fsproj)$", re.I)


def _fs_paths(args: list[str], command: str = "") -> list[str]:
    """Directories/files handed to the server as data roots (not its own script or binary)."""
    out = []
    base = os.path.basename(command or "").lower()
    if base in ("docker", "podman", "docker.exe", "podman.exe"):
        return _docker_mount_sources(args)
    skip_first = base in _INTERPRETERS
    for i, a in enumerate(args):
        if a.startswith("-") or "://" in a:
            continue
        if i and args[i - 1] in ("--directory", "--project", "--prefix", "--from", "--with", "-C", "--cwd"):
            continue  # where the server's own code lives
        if skip_first:
            skip_first = False
            continue
        if _CODE_EXT.search(a) or re.search(r"[\\/]bin[\\/]", a) or "/path/to" in a.lower():
            continue
        if a.startswith(("/", "~", "./", "../", "$HOME", "${HOME}", "%USERPROFILE%", "$env:USERPROFILE",
                         "${userHome}", "${workspaceFolder}")) \
                or re.match(r"^[A-Za-z]:\\", a) or a in (".", ".."):
            out.append(a)
    return out


def _docker_mount_sources(args: list[str]) -> list[str]:
    """Host paths a container gets through -v/--volume/--mount (the socket is a container escape,
    reported on its own; paths inside the image are not the host's)."""
    out = []
    for i, a in enumerate(args):
        nxt = args[i + 1] if i + 1 < len(args) else ""
        if a in ("-v", "--volume", "--mount"):
            vol = nxt
        elif a.startswith(("--volume=", "--mount=")):
            vol = a.split("=", 1)[1]
        elif a.startswith("-v") and len(a) > 2 and ":" in a:
            vol = a[2:].lstrip("=")
        else:
            continue
        m = re.search(r"(?:^|,)(?:source|src)=([^,]+)", vol)
        if m:
            src = m.group(1)
        elif vol.startswith("type="):
            continue
        else:
            src = re.match(r"^([A-Za-z]:\\[^:]*|[^:]+)", vol).group(1) if vol else ""
        if not src or "docker.sock" in src or "podman.sock" in src:
            continue
        if src.startswith(("/", "~", ".", "$", "%")) or re.match(r"^[A-Za-z]:[\\/]", src):
            out.append(src)  # a bare name (data:/data) is a Docker volume, not a host path
    return out


def _image_digest(command: str, package: str | None) -> bool | None:
    """For a container image: pinned by content digest (True) or by a tag that can move (False)."""
    if os.path.basename(command or "").lower() not in ("docker", "podman", "docker.exe", "podman.exe") \
            or not package:
        return None
    return "@sha256:" in package


def _entropy(v: str) -> float:
    import math
    if not v:
        return 0.0
    counts = {c: v.count(c) for c in set(v)}
    return -sum(n / len(v) * math.log2(n / len(v)) for n in counts.values())


def looks_like_secret(key: str, value) -> bool:
    """True when a config value looks like a literal credential (not a ${VAR} reference)."""
    return bool(secret_kind(key, value))


def secret_kind(key: str, value) -> str:
    """"known" (provider token format), "heuristic" (secret-looking value under a secret name) or ""."""
    if not isinstance(value, str):
        return ""
    v = value.strip()
    if v.lower().startswith(("bearer ", "basic ", "token ")):
        v = v.split(None, 1)[1].strip() if " " in v else ""
    if v.startswith(("$", "%")) or "${" in v or "$(" in v or "{{" in v:
        return ""
    if re.match(r"^(pk\.eyJ|pk_(live|test)_|pub_|NEXT_PUBLIC_)", v):  # publishable keys, public by design
        return ""
    m = _TOKEN_PREFIX.search(v)
    if m:
        rest = v[m.end():]
        if re.search(r"(x{5,}|\*{3,}|\.\.\.|<|your|example|placeholder|replace|dummy|fake|test)", v, re.I):
            return ""
        if len(rest) >= 8 and _entropy(rest) < 2.5:  # sk-ant-aaaaaaaa, ghp_1234512345...
            return ""
        return "known"
    return "heuristic" if _heuristic_secret(key, v) else ""


def _heuristic_secret(key: str, v: str) -> bool:
    if "=" in v and v.startswith("-"):  # --token=abc
        key, v = v.split("=", 1)
    m = re.search(r"^(postgres(ql)?|mysql|mongodb(\+srv)?|redis|amqp)s?://[^/@\s:]+:([^/@\s]+)@([^/:?\s]*)", v)
    if m:  # password in a connection URL; a local dev database is not a leak
        if _LOCAL_HOST.match(m.group(5) or ""):
            return False
        return not _PLACEHOLDER.search(m.group(4)) and len(m.group(4)) >= 6
    if re.match(r"^(/|~|\.{1,2}[\\/]|[A-Za-z]:[\\/])", v):  # a file path, e.g. TOKEN_PATH
        return False
    if not _SECRET_ENV.search((key or "").replace("-", "_")) or len(v) < 16 or _PLACEHOLDER.search(v) \
            or re.search(r"PUBLIC|PUBLISHABLE", key or "", re.I):  # MAPBOX_PUBLIC_TOKEN: public by design
        return False
    if "://" in v:
        return False
    if _entropy(v) < 3.0:  # aaaa1111..., 1234567890abcdef
        return False
    return bool(re.search(r"[A-Za-z]", v) and re.search(r"\d", v)) and " " not in v


# a state/session handle in a URL works like a bearer credential for whoever holds it
_SESSION_KEY = re.compile(r"^(session|session_?id|sessionid|sid|session_?token|state_?handle|handle)$", re.I)


def _redact_url(url: str) -> tuple[str, bool]:
    """Strip passwords and secret-looking query values from a URL."""
    from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit
    try:
        parts = urlsplit(url)
    except ValueError:
        return url, False
    found = False
    netloc = parts.netloc
    if _LOCAL_HOST.match(parts.hostname or ""):
        return url, False
    if parts.password and not _PLACEHOLDER.search(parts.password):
        netloc = netloc.replace(":" + parts.password + "@", ":<redacted>@")
        found = True
    query = parse_qsl(parts.query, keep_blank_values=True)
    clean = []
    for k, v in query:
        if (_SESSION_KEY.match(k) and len(v) >= 16 and not _PLACEHOLDER.search(v)) or looks_like_secret(k, v) or (_SECRET_ENV.search(k.replace("-", "_")) and len(v) >= 12
                                       and not _PLACEHOLDER.search(v)):
            clean.append((k, "<redacted>"))
            found = True
        else:
            clean.append((k, v))
    if not found:
        return url, False
    return urlunsplit((parts.scheme, netloc, parts.path, urlencode(clean, safe="<>"), parts.fragment)), True


_ENV_UNSAFE = re.compile(r"(ALLOW|ENABLE|PERMIT)_?\w*(WRITE|DELETE|EXEC|SHELL|MUTATION|DANGEROUS|UNSAFE|ADMIN|DDL|ALL)"
                         r"|UNSAFE|DANGEROUS|YOLO|BYPASS|SKIP_?(CONFIRM|APPROVAL|SAFETY|VERIFY)", re.I)
_ENV_SAFE = re.compile(r"READ_?ONLY|SAFE_?MODE|DRY_?RUN|SANDBOX|REQUIRE_?(APPROVAL|CONFIRM)", re.I)
_TRUE = {"1", "true", "yes", "on", "enabled"}
_FALSE = {"0", "false", "no", "off", "disabled"}


def _env_flags(env: dict) -> list[str]:
    """Env switches that turn a server's safety off (values are booleans, never secrets)."""
    out = []
    for k, v in env.items():
        val = str(v).strip().lower()
        if _ENV_UNSAFE.search(k) and not _SECRET_ENV.search(k) and val in _TRUE:
            out.append(f"{k}={v}")
        elif _ENV_SAFE.search(k) and val in _FALSE:
            out.append(f"{k}={v}")
    return sorted(out)


def _as_dict(x) -> dict:
    return x if isinstance(x, dict) else {}


def normalize_server(name: str, cfg: dict) -> dict:
    cfg = _as_dict(cfg)
    command = cfg.get("command") or ""
    raw_args = cfg.get("args") or []
    if isinstance(raw_args, str):
        import shlex
        try:
            raw_args = shlex.split(raw_args)
        except ValueError:
            raw_args = raw_args.split()
    args = [str(a) for a in raw_args] if isinstance(raw_args, list) else []
    if isinstance(command, list):  # some clients accept ["node", "server.js"]
        args = [str(a) for a in command[1:]] + args
        command = str(command[0]) if command else ""
    command = str(command)
    url = cfg.get("url") or cfg.get("serverUrl") or cfg.get("httpUrl") or ""
    url = url if isinstance(url, str) else ""
    transport = cfg.get("type") or cfg.get("transport") or (
        "http" if cfg.get("httpUrl") else ("sse" if url and "/sse" in url else ("http" if url else "stdio")))
    env = _as_dict(cfg.get("env"))
    headers = _as_dict(cfg.get("headers"))
    auto = cfg.get("autoApprove", cfg.get("alwaysAllow"))
    if cfg.get("trust") is True:
        auto = True
    if isinstance(auto, list):
        auto = sorted(str(t) for t in auto) or None
    elif auto is not True:
        auto = None
    enabled = cfg.get("enabled_tools", cfg.get("includeTools"))
    disabled = cfg.get("disabled_tools") or cfg.get("excludeTools") or cfg.get("disabledTools") or []
    from . import mcpsec
    security = mcpsec.config_facts(name, cfg, command, list(args), env, headers, url)
    secret_args = [i for i, a in enumerate(args) if looks_like_secret("", a) or looks_like_secret(
        args[i - 1] if i and args[i - 1].startswith("-") else "", a)]
    for i in secret_args:  # never copy a credential into snapshots or reports
        args[i] = (args[i].split("=", 1)[0] + "=<redacted>") if args[i].startswith("-") and "=" in args[i] \
            else "<redacted>"
    args = [re.sub(r"(://[^/@\s:]+:)[^/@\s]+@", r"\1<redacted>@", a) for a in args]  # any URL password
    url, url_secret = _redact_url(url)
    weak = sorted({f"env:{k}" for k, v in env.items() if secret_kind(k, v) == "heuristic"}
                  | {f"header:{k}" for k, v in headers.items() if secret_kind(k, v) == "heuristic"})
    hardcoded = sorted({f"env:{k}" for k, v in env.items() if looks_like_secret(k, v)}
                       | {f"header:{k}" for k, v in headers.items() if looks_like_secret(k, v)}
                       | {f"arg:{i}" for i in secret_args} | ({"url"} if url_secret else set()))
    package = _package_of(command, args)
    scopes = cfg.get("scopes") or (cfg.get("oauth") or {}).get("scopes") or []
    if isinstance(scopes, str):
        scopes = scopes.split()
    return {
        "transport": transport,
        "command": command,
        "args": args,
        "url": url,
        "package": package,
        "package_pinned": package_is_pinned(package, command),
        "image_digest": _image_digest(command, package),
        "env_keys": sorted(env.keys()),
        "env_flags": _env_flags(env),
        "secret_env_keys": sorted(k for k in env if _SECRET_ENV.search(k)),
        "header_keys": sorted(headers.keys()),
        "secret_header_keys": sorted(k for k in headers if _SECRET_ENV.search(k)),
        "hardcoded_secrets": hardcoded,
        "hardcoded_secrets_unverified": weak,  # matched by name and randomness, not a known token format
        "auto_approve": auto,
        "fs_paths": _fs_paths(args, command),
        "scopes": sorted(str(s) for s in scopes),
        "disabled": bool(cfg.get("disabled", False)),
        "enabled_tools": list(enabled) if isinstance(enabled, list) else None,
        "disabled_tools": sorted(str(t) for t in disabled) if isinstance(disabled, list) else [],
        "security": security,
        "oauth_metadata": {},
        "tools": {},
        "tools_known": False,
    }


def _empty_server() -> dict:
    s = normalize_server("", {})
    s["transport"] = "unknown"
    return s


def normalize_tool(raw: dict) -> tuple[str, dict]:
    if raw.get("type") == "function" and isinstance(raw.get("function"), dict):
        raw = raw["function"]  # OpenAI chat-completions format
    name = raw.get("name")
    if not name:
        raise LoadError(f"tool without a name: {str(raw)[:80]}")
    if not isinstance(name, str):
        raise LoadError(f"tool name must be a string, got {type(name).__name__}: {str(raw)[:80]}")
    schema = (raw.get("inputSchema") or raw.get("input_schema") or raw.get("parameters")
              or {"type": "object", "properties": {}})
    if not isinstance(schema, dict):
        raise LoadError(f"tool '{name}': inputSchema must be a JSON object, got {type(schema).__name__}")
    annotations = raw.get("annotations") or {}
    if not isinstance(annotations, dict):
        raise LoadError(f"tool '{name}': annotations must be a JSON object, got {type(annotations).__name__}")
    description = raw.get("description") or ""
    if not isinstance(description, str):
        raise LoadError(f"tool '{name}': description must be a string, got {type(description).__name__}")
    output_schema = raw.get("outputSchema") or raw.get("output_schema")
    if output_schema is not None and not isinstance(output_schema, dict):
        output_schema = None
    title = raw.get("title") if isinstance(raw.get("title"), str) else None
    tool = {
        "description": description,
        "input_schema": schema,
        "annotations": annotations,
        "risk": classify_tool(name, description, schema, annotations, output_schema, title),
    }
    if output_schema:
        tool["output_schema"] = output_schema
    if title:
        tool["title"] = title
    return name, tool


def _looks_like_tool(item) -> bool:
    return isinstance(item, dict) and (
        "name" in item or (item.get("type") == "function" and "function" in item))


def is_hidden(server: str, srv: dict, tool: str, agent: dict | None) -> bool:
    """True when the host config hides this tool from the agent."""
    enabled = srv.get("enabled_tools")
    if enabled is not None and tool not in enabled:
        return True
    if tool in (srv.get("disabled_tools") or []):
        return True
    return hosts.denied_by_claude(server, tool, (agent or {}).get("deny") or [])


class Inventory:
    """Mutable builder for the normalized inventory."""

    def __init__(self):
        self.servers: dict[str, dict] = {}
        self.sources: list[str] = []
        self.agent = hosts.empty_agent()

    def server(self, name: str) -> dict:
        if name not in self.servers:
            self.servers[name] = _empty_server()
        return self.servers[name]

    def add_config(self, servers: dict, source: str):
        for name, cfg in (servers or {}).items():
            if not isinstance(cfg, dict):
                continue
            existing = self.servers.get(name)
            norm = normalize_server(name, cfg)
            # only the part below the path the user gave counts (`capdiff diff examples/v1 ...` is fine)
            if _EXAMPLE_PATH.search(getattr(self, "rel_path", "").replace("\\", "/")):
                norm["example_config"] = True
            if existing:
                norm["tools"] = existing["tools"]
                norm["tools_known"] = existing["tools_known"]
            self.servers[name] = norm
        self.sources.append(source)

    def add_tools(self, server: str, tools: list, source: str):
        srv = self.server(server)
        for raw in tools:
            try:
                name, tool = normalize_tool(raw)
            except LoadError as exc:
                raise MalformedToolList(f"{source}: {exc}") from exc
            srv["tools"][name] = tool
        srv["tools_known"] = True
        self.sources.append(source)

    def add_inventory(self, data: dict, source: str):
        for name, srv in (data.get("servers") or {}).items():
            base = _empty_server()
            base.update(srv)
            # re-classify so that older snapshots get current heuristics
            for tname, tool in (base.get("tools") or {}).items():
                tool["risk"] = classify_tool(tname, tool.get("description", ""),
                                             tool.get("input_schema"), tool.get("annotations"))
            self.servers[name] = base
        if data.get("agent"):
            self.agent.update(data["agent"])
        self.sources.append(source)

    def _hidden(self, server: str, srv: dict, tool: str) -> bool:
        return is_hidden(server, srv, tool, self.agent)

    def to_dict(self) -> dict:
        servers = {}
        for name in sorted(self.servers):
            srv = dict(self.servers[name])
            hidden = sorted(t for t in srv["tools"] if self._hidden(name, srv, t))
            srv["tools"] = {t: srv["tools"][t] for t in sorted(srv["tools"]) if t not in hidden}
            if hidden:
                srv["filtered_tools"] = hidden
            servers[name] = srv
        out = {"schema": INVENTORY_SCHEMA, "servers": servers}
        if self.agent.get("host"):
            out["agent"] = self.agent
        return out


def _ingest(inv: Inventory, data, path: Path):
    source = str(path)
    stem = path.stem
    if isinstance(data, PythonSource):
        try:
            servers = pyagents.extract(str(data), source)
        except ValueError as exc:
            raise LoadError(f"{path}: {exc}") from exc
        if not servers:
            raise LoadError(f"{path}: no MCP servers found in this Python file (capdiff reads "
                            "MultiServerMCPClient, MCPServerStdio/Sse/StreamableHttp and HostedMCPTool "
                            "calls with literal or same-file config)")
        inv.add_config(servers, source)
        return
    if isinstance(data, dict) and data.get("schema") == INVENTORY_SCHEMA:
        inv.add_inventory(data, source)
        return
    if isinstance(data, dict) and isinstance(data.get("result"), dict):
        data = data["result"]  # JSON-RPC envelope
    from . import mcpsec
    kind = mcpsec.oauth_doc_kind(data)
    if kind:  # <server>.oauth-protected-resource.json, <server>.oauth-authorization-server.json, ...
        server = data.get("server") if isinstance(data.get("server"), str) else stem.split(".")[0]
        inv.server(server)["oauth_metadata"][kind] = mcpsec.normalize_oauth_doc(kind, data)
        inv.sources.append(source)
        return
    if isinstance(data, dict):
        consumed = False
        codex_file = path.name == "config.toml" and path.parent.name == ".codex"
        vscode_file = path.name == "settings.json" and path.parent.name == ".vscode"
        if hosts.is_codex_config(data) or codex_file:
            servers = {n: hosts.codex_server_to_mcp(c) for n, c in (data.get("mcp_servers") or {}).items()}
            if servers:
                inv.add_config(servers, source)
            hosts.merge_codex(inv.agent, data)
            consumed = True
        in_cursor = path.parent.name == ".cursor"
        if clients.is_cursor_cli(data, path):
            inv.agent["host"] = inv.agent["host"] or "cursor"
            hosts.merge_claude(inv.agent, clients.cursor_settings(data))
            consumed = True
        elif hosts.is_claude_settings(data):
            if in_cursor:  # .cursor/hooks.json
                inv.agent["host"] = inv.agent["host"] or "cursor"
            hosts.merge_claude(inv.agent, data)
            consumed = True
        if clients.is_zed_settings(data):
            servers, _ = clients.merge_zed(inv.agent, data)
            if servers:
                inv.add_config(servers, source)
            consumed = True
        if clients.is_continue_config(data):
            inv.add_config(clients.continue_servers(data), source)
            consumed = True
        if clients.is_compose(data):
            servers = clients.compose_servers(data)
            if not servers:
                raise LoadError(f"{path}: a Docker Compose file with no service that looks like an MCP "
                                "server (by name, image, command or label containing 'mcp')")
            inv.add_config(servers, source)
            consumed = True
        if hosts.is_gemini_settings(data):
            hosts.merge_gemini(inv.agent, data)
            consumed = True
        if hosts.is_vscode_settings(data) or vscode_file:
            hosts.merge_vscode(inv.agent, data)
            consumed = True
        for key in ("mcpServers", "servers"):
            if isinstance(data.get(key), dict):
                inv.add_config(data[key], source)
                consumed = True
        tools = data.get("tools")
        if isinstance(tools, list) and all(_looks_like_tool(t) for t in tools):
            inv.add_tools(data.get("server") or stem, tools, source)
            consumed = True
        elif isinstance(tools, dict) and tools and all(
                isinstance(v, list) and all(_looks_like_tool(t) for t in v) for v in tools.values()):
            for server, items in tools.items():  # {"server": [tools]}
                inv.add_tools(server, items, source)
            consumed = True
        mcp = data.get("mcp") if isinstance(data.get("mcp"), dict) else {}
        if isinstance(mcp.get("servers"), dict):  # VS Code user settings: "mcp": {"servers": {...}}
            inv.add_config(mcp["servers"], source)
            consumed = True
        for sname in mcp.get("excluded") or []:  # Gemini CLI server allow/deny lists
            if sname in inv.servers:
                inv.servers[sname]["disabled"] = True
        if isinstance(mcp.get("allowed"), list):
            for sname, srv in inv.servers.items():
                if sname not in mcp["allowed"]:
                    srv["disabled"] = True
        if consumed:
            return
    if isinstance(data, list) and all(_looks_like_tool(i) for i in data):
        inv.add_tools(stem, data, source)
        return
    if isinstance(data, dict) and is_client_file(path) and not any("server" in str(k).lower() for k in data):
        # e.g. .gemini/settings.json with only a theme: an agent config with nothing to check yet.
        # A key that looks like a misspelt "mcpServers" stays an error, so a typo never passes.
        inv.sources.append(source)
        return
    raise LoadError(f"{path}: not a recognized MCP config, tool list or capdiff inventory "
                    "(expected e.g. {\"mcpServers\": {...}}, {\"servers\": {...}}, {\"tools\": [...]} "
                    "or a capdiff snapshot; see `Inputs` in the README)")


# Settings files that hold much more than MCP servers: one with no MCP settings yet is an empty
# agent config, not an error. MCP-only files (.mcp.json, .cursor/mcp.json, ...) stay strict.
CLIENT_FILES = (".claude/settings.json", ".claude/settings.local.json", ".gemini/settings.json",
                ".zed/settings.json", "claude_desktop_config.json")


def is_client_file(path: Path) -> bool:
    p = Path(path).as_posix()
    return any(p == c or p.endswith("/" + c) for c in CLIENT_FILES)


def live_client_servers(data, path: Path) -> dict:
    """Servers from Zed, Continue and Python agent configs that `--live` can start or reach
    (not Continue Hub blocks, Zed extensions, OpenAI-hosted tools or Compose services)."""
    out = {}
    try:
        if isinstance(data, PythonSource):
            out = pyagents.extract(str(data), str(path))
        elif clients.is_zed_settings(data):
            out = clients.merge_zed(hosts.empty_agent(), data)[0]
        elif clients.is_continue_config(data):
            out = clients.continue_servers(data)
    except ValueError:
        return {}
    return {n: c for n, c in out.items() if c.get("command") not in ("continue-hub", "zed-extension", "openai-connector")
            and c.get("type") != "hosted"}


class MalformedToolList(LoadError):
    """A file that is a tool list but has a broken entry: reported even inside a directory."""


class MissingAtRevision(LoadError):
    """The path did not exist at that git revision (e.g. a config added in this pull request)."""


def _git(*args: str, cwd: str | None = None) -> subprocess.CompletedProcess:
    try:
        return subprocess.run(["git", *(["-C", cwd] if cwd else []), *args], capture_output=True)
    except FileNotFoundError as exc:
        raise LoadError("git:REF:PATH needs git, and git is not installed") from exc


def _git_checkout(spec: str) -> tuple[Path, tempfile.TemporaryDirectory]:
    try:
        _, ref, rel = spec.split(":", 2)
    except ValueError as exc:
        raise LoadError(f"bad git spec '{spec}', expected git:REF:PATH") from exc
    if not ref or not rel:
        raise LoadError(f"bad git spec '{spec}', expected git:REF:PATH (e.g. git:origin/main:.mcp.json)")
    top = _git("rev-parse", "--show-toplevel")
    if top.returncode:
        raise LoadError(f"{spec}: {os.getcwd()} is not inside a git repository")
    toplevel = top.stdout.decode().strip()
    if _git("rev-parse", "--verify", "--quiet", f"{ref}^{{commit}}", cwd=toplevel).returncode:
        hint = ("; in CI, check out with full history (actions/checkout: fetch-depth: 0) "
                f"or run `git fetch origin {ref.removeprefix('origin/')}` first")
        raise LoadError(f"{spec}: unknown git revision '{ref}'{hint}")
    prefix = os.path.relpath(os.getcwd(), toplevel)
    full = os.path.normpath(os.path.join(prefix, rel)) if prefix != "." else os.path.normpath(rel)
    if _git("cat-file", "-e", f"{ref}:{full}", cwd=toplevel).returncode:
        raise MissingAtRevision(f"{spec}: '{rel}' does not exist at {ref}")
    tmp = tempfile.TemporaryDirectory(prefix="capdiff-")
    proc = _git("archive", "--format=tar", ref, "--", full, cwd=toplevel)
    if proc.returncode:
        tmp.cleanup()
        raise LoadError(f"{spec}: git failed: {proc.stderr.decode(errors='replace').strip()}")
    tar_path = Path(tmp.name) / "snapshot.tar"
    tar_path.write_bytes(proc.stdout)
    with tarfile.open(tar_path) as tar:
        tar.extractall(Path(tmp.name) / "tree", filter="data")
    return Path(tmp.name) / "tree" / full, tmp


def load(paths: list[str], missing_ok: bool = False, notes: list[str] | None = None) -> dict:
    """Load one or more paths into a single normalized inventory dict.

    With ``missing_ok``, a ``git:REF:PATH`` whose PATH did not exist at REF counts as an empty
    config (the base side of a pull request that adds the config); a note goes to ``notes``.
    """
    inv = Inventory()
    temps = []
    try:
        for spec in paths:
            if spec.startswith("git:"):
                try:
                    path, tmp = _git_checkout(spec)
                except MissingAtRevision as exc:
                    if not missing_ok:
                        raise
                    if notes is not None:
                        notes.append(f"{exc}; compared as an empty config (everything in it is new)")
                    continue
                temps.append(tmp)
            else:
                path = Path(spec)
            files = list(_iter_files(path))
            # configs first, so that tool files can attach to configured servers
            loaded = [(f, _read_structured(f)) for f in files]
            loaded.sort(key=lambda fd: 0 if isinstance(fd[1], PythonSource) or isinstance(fd[1], dict) and (
                "mcpServers" in fd[1] or "servers" in fd[1] or "mcp_servers" in fd[1]
                or "context_servers" in fd[1] or "services" in fd[1]) else 1)
            recognized = 0
            for f, data in loaded:
                if data is None:
                    continue
                inv.rel_path = str(f.relative_to(path)) if path.is_dir() else ""
                try:
                    _ingest(inv, data, f)
                    recognized += 1
                except MalformedToolList:
                    raise
                except LoadError:
                    if not path.is_dir():
                        raise
                    # directories may hold unrelated JSON (package.json, ...): skip it
            if path.is_dir() and not recognized:
                raise LoadError(f"{spec}: no MCP configs or tool lists found")
    finally:
        for tmp in temps:
            tmp.cleanup()
    return inv.to_dict()
