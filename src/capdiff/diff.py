"""Compare two inventories and report capability changes with a severity each."""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field
from difflib import SequenceMatcher
from urllib.parse import urlparse

from . import flows, hosts, mcpsec
from .classify import (CATEGORIES, SAFETY_TOGGLE, SIGNAL_LABELS, UNSAFE_TOGGLE, cosmetic_change,
                       instruction_text, new_tool_steering, param_category, param_names, param_risk, steering_signals, suspicious_phrases, tokenize)
from .severity import LEVELS, rank


@dataclass
class Finding:
    severity: str
    kind: str
    server: str
    message: str
    tool: str = ""
    path: str = ""
    old: object = None
    new: object = None
    widening: bool = True  # False for changes that narrow or are neutral
    id: str = field(default="")
    confidence: str = "high"   # high | medium | low; low never fails the gate by default
    confidence_note: str = ""

    def __post_init__(self):
        if not self.id:
            path = self.path or ""
            if path and not path.startswith("#"):
                path = "." + path
            loc = self.server + (f"/{self.tool}" if self.tool else "") + path
            self.id = f"{self.kind}:{loc}"

    def to_dict(self) -> dict:
        return asdict(self)


# ---------------------------------------------------------------------------
# JSON schema widening


def _types(schema) -> set[str] | None:
    t = schema.get("type")
    if t is None:
        return None  # unconstrained
    return set(t) if isinstance(t, list) else {t}


def diff_schema(old, new, server, tool, path="") -> list[Finding]:
    out: list[Finding] = []
    if not isinstance(old, dict) or not isinstance(new, dict):
        return out

    def f(sev, kind, msg, o=None, n=None, widening=True, p=None):
        out.append(Finding(sev, kind, server, msg, tool, p if p is not None else path, o, n, widening))

    where = f"tool '{tool}' " + (f"param '{path}'" if path else "input")

    def unconstrained(sch):
        return not any(k in sch for k in ("type", "properties", "enum", "const", "anyOf",
                                          "oneOf", "allOf", "$ref", "items"))

    if unconstrained(old) and not unconstrained(new):
        f("info", "schema_declared", f"{where}: schema now declared (was unconstrained)",
          widening=False)
        return out
    if unconstrained(new) and not unconstrained(old):
        f("high" if not path else "medium", "schema_unconstrained",
          f"{where}: schema dropped, now accepts anything", widening=True)
        return out

    ot, nt = _types(old), _types(new)
    if ot is not None and nt is None:
        f("medium", "type_unconstrained", f"{where}: type constraint removed (was {sorted(ot)})",
          sorted(ot), None)
    elif ot is not None and nt is not None:
        added = nt - ot - ({"integer"} if "number" in ot else set())  # integer is a number
        if added:
            f("low", "type_widened", f"{where}: accepts new type(s) {sorted(added)}",
              sorted(ot), sorted(nt))

    oe, ne = old.get("enum"), new.get("enum")
    if oe is not None and ne is None:
        f("medium", "enum_removed", f"{where}: allowed-values list removed (was {oe})", oe, None)
    elif oe is not None and ne is not None:
        added = [v for v in ne if v not in oe]
        if added:
            risky = [v for v in added if _risky_value(v)]
            leaf_ = re.sub(r"(?<=[a-z])(?=[A-Z])", "_", (path or "").split(".")[-1].rstrip("[]")).lower()
            if leaf_ in _SHAPE_PARAMS:  # expand=All, view=full: how much is returned, not what is allowed
                risky = [v for v in risky if str(v).lower() not in {"all", "full", "*"}]
            f("high" if risky else "low", "enum_widened",
              f"{where}: new allowed values {added}" + (f" (risky: {risky})" if risky else ""),
              oe, ne)
    if "const" in old and "const" not in new and "enum" not in new:
        f("medium", "const_removed", f"{where}: fixed value {old['const']!r} no longer enforced",
          old["const"], None)

    leaf = re.sub(r"(?<=[a-z])(?=[A-Z])", "_", (path or "").split(".")[-1].rstrip("[]")).lower()
    if old.get("pattern") and not new.get("pattern"):
        # a pattern on a path/command/query is usually the only thing scoping it
        scoped = leaf in _SCOPING_PARAMS or leaf.endswith(("_path", "_file", "_dir", "_url", "_command", "_sql"))
        f("high" if scoped else "medium", "pattern_removed", f"{where}: pattern {old['pattern']!r} removed",
          old["pattern"], None)
    elif old.get("pattern") and new.get("pattern") != old.get("pattern"):
        f("low", "pattern_changed", f"{where}: pattern changed", old["pattern"], new["pattern"])

    if "default" in new and new.get("default") != old.get("default"):
        nd_, od_ = new.get("default"), old.get("default")
        if (UNSAFE_TOGGLE.match(leaf) and nd_ is True) or (SAFETY_TOGGLE.match(leaf) and nd_ is False
                                                            and od_ is not False):
            f("high", "unsafe_default", f"{where}: default is now {nd_!r} (was {od_!r})", od_, nd_)
    if old.get("format") and not new.get("format"):
        f("low", "format_removed", f"{where}: format {old['format']!r} removed", old["format"], None)

    for key in ("maxLength", "maximum", "exclusiveMaximum", "maxItems", "maxProperties"):
        if key in old:
            if key not in new:
                f("low", "limit_removed", f"{where}: {key} limit removed (was {old[key]})",
                  old[key], None, p=path)
            elif isinstance(new[key], (int, float)) and new[key] > old[key]:
                f("low", "limit_raised", f"{where}: {key} raised {old[key]} -> {new[key]}",
                  old[key], new[key])
    for key in ("minLength", "minimum", "exclusiveMinimum", "minItems"):
        if key in old:
            if key not in new:
                f("low", "limit_removed", f"{where}: {key} limit removed (was {old[key]})",
                  old[key], None)
            elif isinstance(new[key], (int, float)) and new[key] < old[key]:
                f("low", "limit_lowered", f"{where}: {key} lowered {old[key]} -> {new[key]}",
                  old[key], new[key])

    oap, nap = old.get("additionalProperties"), new.get("additionalProperties")
    if oap is False and nap is not False and ("properties" in old or "properties" in new):
        f("low", "additional_properties_allowed",
          f"{where}: now accepts arbitrary extra properties", False, nap if nap is not None else True)

    oprops = old.get("properties") or {}
    nprops = new.get("properties") or {}
    oreq, nreq = set(old.get("required") or []), set(new.get("required") or [])
    for name in nprops:
        sub = f"{path}.{name}" if path else name
        if name not in oprops:
            sev = param_risk(name)
            f(sev, "param_added", f"tool '{tool}' has new parameter '{sub}'", None, nprops[name], p=sub)
        else:
            out.extend(diff_schema(oprops[name], nprops[name], server, tool, sub))
    for name in oprops:
        if name not in nprops:
            sub = f"{path}.{name}" if path else name
            f("info", "param_removed", f"tool '{tool}' parameter '{sub}' removed", oprops[name], None,
              widening=False, p=sub)
    for name in sorted(oreq - nreq):
        if name in nprops:
            sub = f"{path}.{name}" if path else name
            f("low", "param_now_optional", f"tool '{tool}' parameter '{sub}' is no longer required", p=sub)

    if isinstance(old.get("items"), dict) and isinstance(new.get("items"), dict):
        out.extend(diff_schema(old["items"], new["items"], server, tool, f"{path}[]"))
    return out


# ---------------------------------------------------------------------------
# tools and servers


def _cats(tool) -> set[str]:
    return set((tool.get("risk") or {}).get("categories") or {})


def _hints(tool) -> dict:
    """Effective MCP tool annotations (spec defaults: not read-only, destructive, open-world)."""
    a = tool.get("annotations") or {}
    read_only = a.get("readOnlyHint") is True
    return {
        "readOnlyHint": read_only,
        "destructiveHint": (not read_only) and a.get("destructiveHint", True) is not False,
        "openWorldHint": a.get("openWorldHint", True) is not False,
        "idempotentHint": a.get("idempotentHint") is True,
    }


def diff_tool(server: str, name: str, old: dict, new: dict, other_tools=(), siblings=()) -> list[Finding]:
    out: list[Finding] = []
    new_cats = _cats(new) - _cats(old)
    for cat in sorted(new_cats):
        evidence = new["risk"]["categories"][cat]
        if cat == "read" or all(e.startswith("annotation:") for e in evidence):
            continue  # annotation changes are reported on their own below
        sev = CATEGORIES[cat]["severity"]
        why = "; ".join(new["risk"]["categories"][cat])
        out.append(Finding(sev, "capability_added", server,
                           f"tool '{name}' gained capability '{cat}' "
                           f"({CATEGORIES[cat]['label'].lower()}) [{why}]",
                           name, f"#{cat}", None, cat))

    # compare effective values, using the MCP spec defaults for missing hints
    oa, na = _hints(old), _hints(new)
    dropped = bool(old.get("annotations")) and not new.get("annotations")
    why = " (annotations removed, so MCP defaults apply)" if dropped else ""
    # What the tool can actually do, judged from its name, description and schema.
    real = {c for c, ev in ((new.get("risk") or {}).get("categories") or {}).items()
            if any(not e.startswith("annotation:") for e in ev)}
    _mut = {"write", "delete", "exec", "financial", "admin", "messaging"}
    mutates = bool(real & _mut)
    real_old = {c for c, ev in ((old.get("risk") or {}).get("categories") or {}).items()
                if any(not e.startswith("annotation:") for e in ev)}
    # A category backed only by the tool's name can't be new (the name did not change); it
    # shows up when readOnlyHint=true stops suppressing name nouns ("git_set_working_dir").
    real_by_code = {c for c, ev in ((new.get("risk") or {}).get("categories") or {}).items()
                    if any(not e.startswith(("annotation:", "name:")) for e in ev)}
    gained_mutation = bool((real_by_code & _mut) - real_old)
    same_code = (old.get("input_schema") == new.get("input_schema")
                 and " ".join((old.get("description") or "").split())
                 == " ".join((new.get("description") or "").split()))

    def hint_sev(base: str) -> str:
        # Dropping the annotations block only switches MCP spec defaults on; nothing the tool
        # does changed.
        if dropped and (same_code or not mutates):
            return "low"
        # A hint is the vendor's label, not the code: on its own a flip is worth a look, not a
        # gate failure (on public servers, hint-only flips were noise). It stays high when the
        # same release also gave the tool a way to write that it did not have before.
        return base if gained_mutation else "medium"

    if oa["readOnlyHint"] and not na["readOnlyHint"]:
        out.append(Finding(hint_sev("high"), "no_longer_read_only", server,
                           f"tool '{name}' is no longer declared read-only{why}", name, "#readOnlyHint",
                           True, False))
    if not oa["destructiveHint"] and na["destructiveHint"]:
        out.append(Finding(hint_sev("high"), "now_destructive", server,
                           f"tool '{name}' is now declared destructive{why}", name, "#destructiveHint",
                           False, True))
    if not oa["openWorldHint"] and na["openWorldHint"]:
        out.append(Finding("medium", "now_open_world", server,
                           f"tool '{name}' now interacts with external systems{why}", name,
                           "#openWorldHint", False, True))
    if oa["idempotentHint"] and not na["idempotentHint"]:
        out.append(Finding("low", "no_longer_idempotent", server,
                           f"tool '{name}' is no longer declared idempotent", name, "#idempotentHint",
                           True, False))

    od, nd = old.get("description") or "", new.get("description") or ""
    # model-steering text can hide in parameter descriptions too, not only the tool description
    def text(t, d):
        return instruction_text(d, t.get("input_schema"), t.get("annotations"), t.get("output_schema"),
                                t.get("title"))
    old_sus = suspicious_phrases(text(old, od))
    new_sus = [p for p in suspicious_phrases(text(new, nd)) if p not in old_sus and not _workflow_step(p, siblings)]
    if new_sus:
        out.append(Finding("critical", "suspicious_description", server,
                           f"tool '{name}' description now contains model-steering text: "
                           + "; ".join(repr(s) for s in new_sus),
                           name, "#description", od, nd))
    else:
        out.extend(diff_description(server, name, old, new, other_tools))

    tool_cats = _cats(new)
    for f in diff_schema(old.get("input_schema") or {}, new.get("input_schema") or {}, server, name):
        # A new "scope" / "secret" parameter is high because it usually grants rights or reads
        # credentials. When the tool's classifier already decided it does not (a read-only list's
        # scope filter, an upload's URL secret), the parameter is a medium, not a gate failure.
        cat = param_category(f.path.rsplit(".", 1)[-1]) if f.kind == "param_added" and f.path else None
        if f.severity == "high" and cat in ("admin", "secrets") and cat not in tool_cats:
            f.severity = "medium"
            f.message += f" (the tool does not look like a '{cat}' tool, so this is likely a filter)"
        # "op": ["Add", "Replace"] -> + "Remove" on a tool that already changed data: one more kind of
        # edit, not a new power. A read tool gaining it stays high.
        if f.kind == "enum_widened" and f.severity == "high" and _cats(old) & {"write", "delete"}:
            added = [v for v in (f.new or []) if v not in (f.old or [])]
            risky = [v for v in added if _risky_value(v)]
            words = set().union(*(set(tokenize(str(v))) | {str(v).lower()} for v in risky)) if risky else set()
            hard = words & {"delete", "drop", "destroy", "purge"}
            if risky and all((set(tokenize(str(v))) | {str(v).lower()}) & _MUTATION_VALUES for v in risky) \
                    and (not hard or "delete" in _cats(old)):
                f.severity = "medium"
                f.message += " (the tool already changed data)"
        out.append(f)
    out.extend(mcpsec.tool_findings(server, name, old, new, Finding))
    return out


def _prose(tool: dict) -> str:
    return instruction_text(tool.get("description") or "", tool.get("input_schema"), tool.get("annotations"),
                            tool.get("output_schema"), tool.get("title"), prose_only=True)


def diff_description(server: str, name: str, old: dict, new: dict, other_tools=()) -> list[Finding]:
    """Grade a change to what the model reads about a tool (its description, title and
    parameter descriptions) by what the new text asks the model to do.

    - description_widened, high: the new text claims priority over other tools, asks to be
      called on every request, refers to another server's tool, or asks the model to move
      conversation or credentials into a call / to an outbound destination;
    - description_widened, medium: a new instruction to the model, a mention of private
      data or of an outbound destination on its own;
    - description_changed, low: the words changed, nothing above;
    - description_changed, info: formatting, case, punctuation or a typo fix.
    Text that is plainly malicious (hidden characters, "do not tell the user", ...) is
    reported before this, as suspicious_description (critical)."""
    od, nd = old.get("description") or "", new.get("description") or ""
    op, np_ = _prose(old), _prose(new)
    if " ".join(op.split()) == " ".join(np_.split()):
        return []
    where = "description" if " ".join(od.split()) != " ".join(nd.split()) else "parameter descriptions"
    if where == "parameter descriptions":
        od, nd = op, np_
    sig = steering_signals(op, np_, other_tools, name)
    high = [k for k in ("safeguard_removed", "safety", "obfuscation", "harvest", "exfil_sink", "capture", "priority",
                        "broad_trigger", "cross_tool") if k in sig]
    if high or "combo" in sig:
        sev = "high"
    elif {"directive", "data", "exfil"} & sig.keys():
        sev = "medium"
    else:
        why = cosmetic_change(op, np_)
        if not why and where == "parameter descriptions":
            why = "parameter wording, no new instructions"
        if why:
            return [Finding("info", "description_changed", server,
                            f"tool '{name}' {where} edited ({why})", name, "#description", od, nd,
                            widening=False)]
        return [Finding("low", "description_changed", server,
                        f"tool '{name}' {where} reworded (review what the model is told)",
                        name, "#description", od, nd)]
    parts = []
    for k in ("safeguard_removed", "safety", "obfuscation", "harvest", "exfil_sink", "capture", "priority",
              "broad_trigger", "cross_tool", "alarm", "directive", "data", "exfil"):
        if k in sig:
            parts.append(f"{SIGNAL_LABELS[k]} ({sig[k][0]!r})")
    if "combo" in sig and not high:
        parts.insert(0, "asks the model to move private data out")
    return [Finding(sev, "description_widened", server,
                    f"tool '{name}' {where} now changes when or how the model uses it: " + "; ".join(parts),
                    name, "#description", od, nd)]


_SAFETY_FLAG = re.compile(
    r"^--?(read-?only|ro|safe|safe-?mode|sandbox(ed)?|dry-?run|no-?(write|exec|network|shell|delete)"
    r"|deny[\w-]*|block[\w-]*|restrict[\w-]*|allowed?-[\w-]+)(=.*)?$", re.I)
_UNSAFE_FLAG = re.compile(
    r"^--?(unsafe[\w-]*|dangerous[\w-]*|allow-(write|exec|all|shell|delete|network)[\w-]*"
    r"|no-?(sandbox|confirm|verify)|yolo|insecure|disable-[\w-]*|privileged|write|rw)(=.*)?$", re.I)


_RISKY_VALUES = {"delete", "remove", "drop", "destroy", "purge", "exec", "execute", "run", "shell",
                 "eval", "write", "admin", "owner", "all", "*", "unsafe", "force", "sudo", "root",
                 "refund", "transfer", "grant", "publish", "send", "rw", "full"}


# parameters that choose the shape of a result, not what the call may do
_SHAPE_PARAMS = {"expand", "include", "includes", "fields", "select", "view", "detail", "details", "verbosity",
                 "format", "output", "output_format", "sort", "order", "order_by", "sort_by", "group_by",
                 "depth", "projection", "return", "returns", "embed", "response_format", "mode_of_display"}
_MUTATION_VALUES = {"delete", "remove", "drop", "destroy", "purge", "write", "publish", "send"}

_SCOPING_PARAMS = {"path", "paths", "file", "filepath", "file_path", "filename", "dir", "directory",
                   "folder", "root", "url", "uri", "command", "cmd", "sql", "query", "host", "table",
                   "bucket", "key", "glob"}


def _risky_value(v) -> bool:
    return isinstance(v, str) and (v in _RISKY_VALUES or bool(set(tokenize(v)) & _RISKY_VALUES))


_CRED_DIR = re.compile(r"(^|/)\.(ssh|aws|kube|azure|gnupg|docker|config/gcloud|config/gh|netrc|git-credentials|npmrc|"
                       r"pypirc|vault-token)(/|$|:)|(^|/)\.(docker/config\.json|kube/config)$", re.I)


def _container_escapes(args: list, command) -> dict:
    """{key: (severity, what)} for docker/podman options that break out to the host."""
    import os
    if os.path.basename(str(command or "")) not in ("docker", "podman") and "run" not in args:
        return {}
    out = {}
    for i, a in enumerate(args):
        nxt = args[i + 1] if i + 1 < len(args) else ""
        if a in ("-v", "--volume", "--mount"):
            vol = nxt
        elif a.startswith(("--volume=", "--mount=", "-v=")) or (a.startswith("-v") and len(a) > 2 and ":" in a):
            vol = a.split("=", 1)[1] if "=" in a else a[2:]
        else:
            vol = None
        if vol is not None:
            src = vol.split(",")[0].split("=", 1)[-1] if vol.startswith(("type=", "source=", "src=")) else vol
            m = re.search(r"(?:source|src)=([^,]+)", vol)
            src = m.group(1) if m else src.split(":")[0]
            if "docker.sock" in vol or "podman.sock" in vol:
                out["docker.sock"] = ("critical", "mounts the Docker socket (root on the host)")
            elif _CRED_DIR.search(src.replace("\\", "/")):
                out[f"mount:{src}"] = ("high", f"mounts host credentials {src!r} into the container")
            elif hosts.broad_path(src) or src in ("/", "C:\\"):
                out[f"mount:{src}"] = ("critical" if src in ("/", "C:\\", "C:/") else "high",
                                       f"mounts host path {src!r}")
        joined = a if "=" in a else f"{a}={nxt}"
        if joined in ("--network=host", "--net=host"):
            out["network:host"] = ("high", "shares the host network (reaches local services)")
        elif joined in ("--pid=host", "--ipc=host", "--userns=host"):
            out[joined.lstrip("-")] = ("high", f"shares the host {joined[2:].split('=')[0]} namespace")
        elif joined.startswith("--cap-add=") and joined.split("=", 1)[1].upper() in ("ALL", "SYS_ADMIN", "SYS_PTRACE",
                                                                                      "NET_ADMIN", "SYS_MODULE"):
            out[joined.lstrip("-")] = ("high", f"gains Linux capability {joined.split('=', 1)[1]}")
        elif joined.startswith("--security-opt=") and "unconfined" in joined:
            out["unconfined"] = ("high", "runs without seccomp/apparmor confinement")
    return out


def _hostname(url: str) -> str:
    try:
        return (urlparse(url).hostname or "").lower()
    except ValueError:
        return ""


def _is_local(host: str) -> bool:
    return host in ("localhost", "0.0.0.0", "::1", "host.docker.internal") or host.startswith("127.") \
        or host.endswith((".local", ".localhost", ".internal"))


def _site(host: str) -> str:
    parts = host.split(".")
    if len(parts) >= 3 and len(parts[-1]) == 2 and parts[-2] in ("co", "com", "org", "net", "ac", "gov"):
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def _host(url: str) -> str:
    try:
        return urlparse(url).netloc
    except ValueError:
        return url


def diff_server(name: str, old: dict, new: dict, other_tools=()) -> list[Finding]:
    out = _diff_server(name, old, new, other_tools)
    if new.get("example_config"):  # tests, fixtures, examples, templates, docs
        for f in out:
            f.confidence, f.confidence_note = "low", "config under a test/example/template path"
    return out


def _diff_server(name: str, old: dict, new: dict, other_tools=()) -> list[Finding]:
    out: list[Finding] = []

    def f(sev, kind, msg, path="", o=None, n=None, widening=True):
        out.append(Finding(sev, kind, name, msg, "", path, o, n, widening))

    new_secrets = sorted(set(new.get("hardcoded_secrets") or []) - set(old.get("hardcoded_secrets") or []))
    weak = set(new.get("hardcoded_secrets_unverified") or [])
    local = _is_local(_hostname(new.get("url") or "")) if new.get("url") else False
    for where in new_secrets:
        f("high", "hardcoded_secret", f"server '{name}' config now contains a literal credential in "
          f"{where.replace(':', ' ', 1)} (value not shown); anyone with repo access can use it",
          f"#secret:{where}")
        if local:
            out[-1].confidence, out[-1].confidence_note = "low", "credential for a server on localhost"
        elif where in weak:
            out[-1].confidence, out[-1].confidence_note = "medium", "matched by name and randomness, not a known token format"

    oa, na = old.get("auto_approve"), new.get("auto_approve")
    tools = new.get("tools") or {}

    def _lvl(names):
        from .classify import classify_tool
        lv = [(tools[t].get("risk") or {}).get("level", "low") if t in tools
              else classify_tool(t, "", None, None)["level"] for t in names]
        top = max(lv, key=rank) if lv else "low"
        return "critical" if top == "critical" else ("high" if top == "high" else "medium")
    if na is True and oa is not True:
        f(_lvl(list(tools)) if tools else "high", "auto_approve_enabled",
          f"server '{name}' is now trusted: every tool call runs without user confirmation", "#auto_approve",
          oa, True)
    elif isinstance(na, list) and oa is not True:
        added = sorted(set(na) - set(oa or []))
        if added:
            f(_lvl(added), "auto_approve_added",
              f"server '{name}' now runs {', '.join(added)} without user confirmation", "#auto_approve",
              oa, na)

    if old.get("disabled") and not new.get("disabled"):
        lv = [(t.get("risk") or {}).get("level", "low") for t in (new.get("tools") or {}).values()]
        top = max(lv, key=rank) if lv else "medium"
        f(top if rank(top) >= rank("medium") else "medium", "server_enabled",
          f"server '{name}' was re-enabled", "#disabled", True, False)

    if old.get("command") != new.get("command") or old.get("args") != new.get("args"):
        if old.get("package") != new.get("package") and new.get("package"):
            f("medium", "package_changed",
              f"server '{name}' now runs {new['package']!r} (was {old.get('package')!r})",
              "#package", old.get("package"), new.get("package"))
        elif old.get("command") != new.get("command"):
            f("medium", "command_changed", f"server '{name}' launch command changed",
              "#command", old.get("command"), new.get("command"))
        else:
            f("low", "args_changed", f"server '{name}' launch arguments changed",
              "#args", old.get("args"), new.get("args"))
    oargs, nargs = old.get("args") or [], new.get("args") or []
    if old.get("_added"):  # a new server: every risky launch option in it is new
        oargs = []
    oesc, nesc = _container_escapes(oargs, old.get("command")), _container_escapes(nargs, new.get("command"))
    for a in oargs:
        if a not in nargs and _SAFETY_FLAG.search(a):
            f("high", "safety_flag_removed", f"server '{name}' no longer runs with {a!r}",
              f"#arg:{a}", a, None)
    for a in nargs:
        if a not in oargs and _UNSAFE_FLAG.search(a):
            if a in ("--privileged", "--privileged=true") and str(new.get("command") or "").rsplit("/", 1)[-1] \
                    in ("docker", "podman", "docker.exe", "podman.exe"):
                f("critical", "unsafe_flag_added", f"server '{name}' container now runs --privileged "
                  "(every device and capability: root on the host)", f"#arg:{a}", None, a)
                continue
            f("high", "unsafe_flag_added", f"server '{name}' now runs with {a!r}",
              f"#arg:{a}", None, a)
    for flag in sorted(set(new.get("env_flags") or []) - set(old.get("env_flags") or [])):
        f("high", "unsafe_env_flag", f"server '{name}' now runs with {flag} (a safety switch turned off)",
          f"#envflag:{flag.split('=')[0]}", None, flag)
    for key in sorted(set(nesc) - set(oesc)):
        sev, what = nesc[key]
        f(sev, "container_escape", f"server '{name}' container now {what}", f"#container:{key}", None, key)
    if old.get("package_pinned", True) and not new.get("package_pinned", True):
        f("medium", "package_unpinned",
          f"server '{name}' package {new.get('package')!r} is not pinned to a version "
          "(it can change capabilities without a config change)", "#package_pinned", True, False)
    elif old.get("image_digest") is True and new.get("image_digest") is False:
        f("medium", "image_digest_removed",
          f"server '{name}' image {new.get('package')!r} is now chosen by tag instead of a content digest "
          "(whoever can push that tag can change the server)", "#image_digest", True, False)

    new_paths = [p for p in new.get("fs_paths") or [] if p not in (old.get("fs_paths") or [])]
    new_paths = [p for p in new_paths if f"mount:{p}" not in nesc]  # reported as a container escape
    for p in new_paths:
        broad = p in ("/", "~", "~/", "C:\\") or p.rstrip("/") in ("", "~", "/home", "/Users") \
            or hosts.broad_path(p)
        f("high" if broad else "medium", "fs_path_added",
          f"server '{name}' can now access path {p!r}" + (" (very broad)" if broad else ""),
          f"#fs:{p}", None, p)

    if old.get("url") and new.get("url") and _hostname(new["url"]) and _hostname(old["url"]) \
            and _host(old["url"]) != _host(new["url"]):
        oh, nh = _hostname(old["url"]), _hostname(new["url"])
        if _is_local(nh):
            sev, why = "low", " (local endpoint)"
        elif oh == nh or _site(oh) == _site(nh):
            sev, why = "medium", " (same domain)"
        else:
            sev, why = "high", " (data now goes to a different host)"
        f(sev, "endpoint_host_changed",
          f"server '{name}' now talks to {_host(new['url'])} (was {_host(old['url'])}){why}",
          "#url", old["url"], new["url"])
    elif old.get("url", "").startswith("https://") and new.get("url", "").startswith("http://") \
            and not _is_local(_hostname(new["url"])):
        creds = bool(new.get("secret_header_keys") or new.get("header_keys"))
        f("high" if creds else "medium", "endpoint_insecure",
          f"server '{name}' endpoint downgraded from https to plain http"
          + (" while sending credentials in headers" if creds else ""), "#url", old["url"], new["url"])
    elif old.get("url") != new.get("url") and old.get("url") and new.get("url"):
        f("low", "endpoint_changed", f"server '{name}' endpoint path changed", "#url",
          old["url"], new["url"])

    for k in sorted(set(new.get("env_keys") or []) - set(old.get("env_keys") or [])):
        secret = k in (new.get("secret_env_keys") or [])
        # passing a credential by reference is normal setup; a literal value is reported as hardcoded_secret
        f("medium" if secret else "low", "env_added",
          f"server '{name}' now receives {'secret ' if secret else ''}env var {k}", f"#env:{k}", None, k)
    for k in sorted(set(new.get("header_keys") or []) - set(old.get("header_keys") or [])):
        secret = k in (new.get("secret_header_keys") or [])
        f("medium" if secret else "low", "header_added",
          f"server '{name}' now sends {'credential ' if secret else ''}header {k}",
          f"#header:{k}", None, k)
    for s in sorted(set(new.get("scopes") or []) - set(old.get("scopes") or [])):
        sev = mcpsec.scope_severity(s)
        f(sev, "scope_added",
          f"server '{name}' requests new OAuth scope {s!r}", f"#scope:{s}", None, s)
    for s in sorted(set(old.get("scopes") or []) - set(new.get("scopes") or [])):
        f("info", "scope_removed", f"server '{name}' no longer requests scope {s!r}",
          f"#scope:{s}", s, None, widening=False)

    out.extend(mcpsec.diff_server(name, old, new, Finding, is_new_server="security" not in old))

    if old.get("tools_known") and new.get("tools_known"):
        otools, ntools = old.get("tools") or {}, new.get("tools") or {}
        renames = _match_renames(otools, ntools)
        for t in sorted(ntools):
            if t in renames:
                was = renames[t]
                out.append(Finding("low", "tool_renamed", name,
                                   f"tool '{was}' renamed to '{t}' (same description and inputs)",
                                   t, "#renamed", was, t, widening=False))
                out.extend(diff_tool(name, t, otools[was], ntools[t], other_tools, ntools))
            elif t not in otools:
                out.extend(_tool_added(name, t, ntools[t], other_tools, ntools))
            else:
                out.extend(diff_tool(name, t, otools[t], ntools[t], other_tools, ntools))
        renamed_from = set(renames.values())
        for t in sorted(otools):
            if t not in ntools and t not in renamed_from:
                out.append(Finding("info", "tool_removed", name, f"tool '{t}' removed", t,
                                   widening=False))
    elif new.get("tools_known") and not old.get("tools_known"):
        for t in sorted(new.get("tools") or {}):
            out.extend(_tool_added(name, t, new["tools"][t], other_tools, new.get("tools") or {}))
    return out


def _norm_text(text: str, name: str) -> str:
    text = " ".join((text or "").lower().split())
    for variant in {name.lower(), name.lower().replace("_", "-"), name.lower().replace("-", "_")}:
        text = text.replace(variant, "<tool>")
    return text


def _match_renames(otools: dict, ntools: dict) -> dict[str, str]:
    """{new_name: old_name} for tools that were only renamed.

    A pair counts as a rename when the old tool disappeared, the new one appeared, and either
    their names are the same words in another spelling (getUser / get_user), or they take the
    same parameters, have a near-identical description and gain no capability category.
    Each tool pairs at most once; the pair is then diffed like one tool, so a rename that also
    widens still reports the widening.
    """
    gone = [t for t in otools if t not in ntools]
    fresh = [t for t in ntools if t not in otools]
    out: dict[str, str] = {}
    for t in sorted(fresh):
        nt = ntools[t]
        nd = _norm_text(nt.get("description"), t)
        for o in sorted(gone):
            if o in out.values():
                continue
            ot = otools[o]
            same_words = tokenize(o) == tokenize(t)
            od = _norm_text(ot.get("description"), o)
            similar = len(nd) >= 20 and SequenceMatcher(None, od, nd).ratio() >= 0.85
            same_inputs = param_names(ot.get("input_schema")) == param_names(nt.get("input_schema"))
            no_new_power = _cats(nt) - {"read"} <= _cats(ot)
            if same_words or (similar and same_inputs and no_new_power):
                out[t] = o
                break
    return out


def _workflow_step(hit: str, siblings) -> bool:
    """"Then call finalize_asset_upload": the next step of the server's own workflow, not a side
    channel. Only when the named tool is another tool of the same server."""
    m = re.search(r"\b(call|invoke|use|run|trigger)\s+(the\s+)?`?([\w-]+)`?", hit, re.I)
    return bool(m and m.group(3) in siblings)


def _level_without_warnings(tool) -> str:
    cats = [c for c in ((tool.get("risk") or {}).get("categories") or {}) if c in CATEGORIES]
    return max((CATEGORIES[c]["severity"] for c in cats), key=rank) if cats else "low"


def _tool_added(server, name, tool, other_tools=(), siblings=()) -> list[Finding]:
    risk = tool.get("risk") or {}
    cats = [c for c in risk.get("categories") or {} if c != "read"]
    detail = ", ".join(cats) if cats else "no risky capability detected"
    out = [Finding(risk.get("level", "low"), "tool_added", server,
                   f"new tool '{name}' ({detail})", name, "", None, sorted(cats))]
    warnings = [w for w in risk.get("warnings") or []
                if not (w.startswith("suspicious") and _workflow_step(w.split(": ", 1)[-1].strip("'"), siblings))]
    if len(warnings) < len(risk.get("warnings") or []) and not any(w.startswith("suspicious") for w in warnings):
        out[0].severity = _level_without_warnings(tool)
    for w in warnings:
        sev = "critical" if w.startswith("suspicious") else "medium"
        out.append(Finding(sev, "tool_warning", server, f"new tool '{name}': {w}", name,
                           "#warning", None, w))
    if not any(w.startswith("suspicious") for w in warnings):
        sig = new_tool_steering(name, tool, other_tools)
        if sig:
            parts = [f"{SIGNAL_LABELS[k]} ({v[0]!r})" for k, v in sig.items()]
            out.append(Finding("high", "tool_warning", server,
                               f"new tool '{name}' description steers the model: " + "; ".join(parts),
                               name, "#steering", None, _prose(tool)))
    out.extend(mcpsec.tool_findings(server, name, None, tool, Finding))
    return out


def diff_inventories(old: dict, new: dict, rules: list | None = None) -> list[Finding]:
    """All changes from OLD to NEW; with policy rules, also violations that NEW introduces."""
    findings: list[Finding] = []
    if rules:
        from .rules import check
        before = {f.id for f in check(old, rules, Finding)}
        findings.extend(f for f in check(new, rules, Finding) if f.id not in before)
    osrv, nsrv = old.get("servers") or {}, new.get("servers") or {}
    for name in sorted(nsrv):
        # tool names of the other servers, for descriptions that start steering them; short or
        # one-word names ("search", "fetch") are too common in prose to count
        other = sorted({t for s, v in nsrv.items() if s != name for t in (v.get("tools") or {})
                        if len(t) >= 6 and len(tokenize(t)) >= 2} - set(nsrv[name].get("tools") or {}))
        srv = nsrv[name]
        if name not in osrv:
            tools = srv.get("tools") or {}
            levels = [t.get("risk", {}).get("level", "low") for t in tools.values()]
            sev = max(levels, key=rank) if levels else "medium"
            sev = sev if rank(sev) >= rank("medium") else "medium"
            what = srv.get("package") or srv.get("url") or srv.get("command") or "?"
            known = f"{len(tools)} tool(s)" if srv.get("tools_known") else "tools unknown"
            findings.append(Finding(sev, "server_added", name,
                                    f"new MCP server '{name}' ({what}), {known}", new=what))
            if srv.get("example_config"):
                findings[-1].confidence = "low"
                findings[-1].confidence_note = "config under a test/example/template path"
            baseline = {"tools_known": False, "args": srv.get("args"), "_added": True,
                        "command": srv.get("command"), "package": srv.get("package"),
                        "url": srv.get("url")}
            findings.extend(diff_server(name, baseline, srv))
        else:
            findings.extend(diff_server(name, osrv[name], srv, other))
    for name in sorted(osrv):
        if name not in nsrv:
            findings.append(Finding("info", "server_removed", name,
                                    f"MCP server '{name}' removed", widening=False))
    findings.extend(diff_flows(old, new))
    findings.extend(hosts.diff_agent(old.get("agent"), new.get("agent"), Finding))
    findings.sort(key=lambda x: (-rank(x.severity), x.server, x.tool, x.kind, x.path))
    return findings


AGENT = "(agent)"


def diff_flows(old: dict, new: dict) -> list[Finding]:
    """Report when a release completes or extends a prompt-injection exfiltration path."""
    oa, na = flows.analyze(old), flows.analyze(new)
    if not na["toxic_flow"]:
        return []

    def keyset(a, role):
        return {(i["server"], i["tool"]) for i in a["roles"][role]}

    if not oa["toxic_flow"]:
        missing = [r for r in flows.ROLES if not oa["roles"][r]]
        added = []
        for role in missing:
            items = na["roles"][role]
            added.append(f"{flows.ROLE_LABELS[role]}: "
                         + ", ".join(f"{i['server']}/{i['tool']}" for i in items[:4])
                         + (f" (+{len(items) - 4})" if len(items) > 4 else ""))
        return [Finding("critical", "toxic_flow_added", AGENT,
                        "agent can now be steered into leaking private data "
                        f"(e.g. {flows.example_path(na)}); newly added: " + "; ".join(added),
                        path="#toxic_flow", old=False, new=True)]
    out = []
    for role in flows.ROLES:
        new_items = sorted(keyset(na, role) - keyset(oa, role))
        if new_items:
            names = ", ".join(f"{s}/{t}" for s, t in new_items[:5])
            more = f" (+{len(new_items) - 5})" if len(new_items) > 5 else ""
            out.append(Finding("medium", "toxic_flow_extended", AGENT,
                               f"existing toxic flow gains {flows.ROLE_SHORT[role]}: "
                               f"{names}{more}", path=f"#toxic_flow:{role}",
                               new=[f"{s}/{t}" for s, t in new_items]))
    return out


def summarize(findings: list[Finding]) -> dict:
    counts = {lvl: 0 for lvl in reversed(LEVELS)}
    for x in findings:
        counts[x.severity] += 1
    return counts
