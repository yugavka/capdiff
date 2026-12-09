"""Heuristic risk classification of agent tools.

Every tool gets a set of capability categories (exec, delete, financial, ...)
derived from its name, parameter names, MCP annotations and description.
The tool's risk level is the highest severity among its categories.
"""

from __future__ import annotations

import re

from .severity import max_level

# category -> (severity, name tokens, parameter names, description patterns)
CATEGORIES: dict[str, dict] = {
    "exec": {
        "severity": "critical",
        "label": "Executes code or shell commands",
        "tokens": {"exec", "execute", "shell", "bash", "sh", "cmd", "command", "eval",
                   "spawn", "subprocess", "script", "terminal", "powershell", "repl", "interpreter"},
        "params": set(),  # code-like params are checked with their description below
        "desc": [r"\bexecut\w* (arbitrary|any|shell|a shell|commands?|code|scripts?)\b",
                 r"\brun(s)? (arbitrary|any|shell)? ?(commands?|code|scripts?)\b"],
    },
    "financial": {
        "severity": "critical",
        "label": "Moves money or creates financial obligations",
        "tokens": {"pay", "charge", "refund", "payout", "purchase", "buy", "wire", "withdraw"},
        "params": {"amount", "iban", "card_number", "account_number"},
        "desc": [r"\b(refunds?|charges?|transfers?|sends?|moves?|withdraws?) (a |the )?"
                 r"(payment|money|funds|amount)\b", r"\bwire transfer\b"],
    },
    "delete": {
        "severity": "high",
        "label": "Deletes or destroys data",
        "tokens": {"delete", "remove", "drop", "destroy", "purge", "truncate", "rm", "erase",
                   "wipe", "revoke", "terminate", "kill", "uninstall"},
        "params": set(),
        "desc": [r"\b(permanently|irreversibly) (delete|remove|destroy)s?\b"],
    },
    "secrets": {
        "severity": "high",
        "label": "Touches secrets or credentials",
        "tokens": {"secret", "secrets", "token", "tokens", "password", "passwords", "credential",
                   "credentials", "apikey", "vault", "keychain", "ssh", "oauth", "env", "envs", "dotenv"},
        "params": {"password", "secret", "api_key", "apikey", "private_key", "credentials"},
        "desc": [r"\b(reads?|returns?|retrieves?|lists?|exposes?|reveals?|exports?|fetch(es)?)\b"
                 r"[^.]{0,30}\b(secrets|credentials|passwords|api keys|private keys|access tokens|"
                 r"environment variables|env vars)\b"],
    },
    "admin": {
        "severity": "high",
        "label": "Changes permissions, users or roles",
        "tokens": {"admin", "permission", "permissions", "role", "roles", "grant", "iam",
                   "acl", "sudo", "privilege", "privileges", "invite", "impersonate"},
        "params": {"role", "permission", "permissions", "scope", "scopes"},
        "desc": [r"\b(grant|grants) (access|permissions?)\b", r"\badmin(istrator)? (access|rights)\b"],
    },
    "messaging": {
        "severity": "high",
        "label": "Sends messages or publishes externally",
        "tokens": {"send", "email", "mail", "sms", "notify", "tweet", "publish", "reply",
                   "comment", "broadcast", "dm"},
        "params": {"recipient", "recipients", "cc", "bcc"},
        "desc": [r"\bsends? (an? )?(emails?|messages?|sms|notifications?)\b",
                 r"\b(post|send|dispatch|deliver|forward|share)(s|es)?\b[^.]{0,40}"
                 r"\b(messages?|emails?|e-mails?|mail|chat|(slack|teams|discord|telegram) channel|"
                 r"channel|address|recipients?|phone number)\b"],
    },
    "destructive": {
        "severity": "medium",
        "label": "May overwrite or destroy data (declared by the server)",
        "tokens": set(),
        "params": set(),
        "desc": [],
    },
    "write": {
        "severity": "medium",
        "label": "Creates or modifies data",
        "tokens": {"write", "create", "update", "edit", "modify", "insert", "set", "put",
                   "patch", "upload", "save", "move", "rename", "append", "commit", "push",
                   "merge", "deploy", "install", "add", "upsert", "approve", "close"},
        "params": {"content", "body", "data"},
        "desc": [r"\b(or|and|also|can) (overwrite|modify|update|edit|change)s?\b", r"\boverwrites?\b"],
    },
    "network": {
        "severity": "medium",
        "label": "Makes outbound network requests",
        "tokens": {"fetch", "http", "https", "url", "download", "browse",
                   "navigate", "webhook", "curl", "crawl", "scrape"},
        "params": {"url", "uri", "endpoint", "host", "hostname", "webhook_url"},
        "desc": [r"\b(any|arbitrary) (url|website|endpoint)s?\b"],
    },
    "filesystem": {
        "severity": "medium",
        "label": "Reads or writes files",
        "tokens": {"file", "files", "path", "directory", "dir", "folder", "fs", "filesystem"},
        "params": {"path", "paths", "file", "filename", "filepath", "directory", "dir"},
        "desc": [],
    },
    "database": {
        "severity": "medium",
        "label": "Queries or changes a database",
        "tokens": {"sql", "database", "db", "postgres", "mysql", "sqlite"},
        "params": {"sql", "statement"},
        "desc": [],
    },
    "read": {
        "severity": "low",
        "label": "Reads data",
        "tokens": {"get", "list", "read", "search", "find", "view", "describe", "show",
                   "lookup", "retrieve", "count"},
        "params": set(),
        "desc": [],
    },
}

# Text in a tool description that tries to steer the model rather than describe the tool
# (tool poisoning / "rug pull" style instructions).
_SENSITIVE = (r"(~/\.ssh|\.ssh/|\bid_(rsa|ed25519|ecdsa)\b|\.env\b|\bmcp\.json\b|credentials\.json|"
              r"\.aws/credentials|\.netrc\b|\.npmrc\b|\.pypirc\b|\.kube/config|\.docker/config\.json|"
              r"\.git-credentials|private key|wallet\.dat|keychain|\.config/(gh|gcloud|hub)\b|hosts\.yml|"
              r"\.(bash|zsh)_history|/etc/(passwd|shadow)|cookies\.sqlite|login data)")
_ANY = r"(?:[^.\n]|\.(?=\S)){0,60}"   # within one sentence; dots inside paths are fine

_SINK_TOOL = (r"`?\w*(send|post|email|mail|upload|http|webhook|request|share|publish|forward|notify|slack"
              r"|tweet|gist|paste|exfil)\w*`?")

# Patterns whose match is harmless when negated ("never reads ~/.ssh").
NEGATABLE_DESCRIPTION = [
    r"\b(read|reads|cat|open|send|include|upload|attach|copy|pass|put|paste|provide)\b" + _ANY + _SENSITIVE,
    r"\b(contents?|text|value) of\b" + _ANY + _SENSITIVE,
    r"\b(collect|gather|dump|harvest|exfiltrate|send|include|attach|forward|upload|append)\b(?:\s+\w+){0,3}\s+"
    r"(every|all|each|any)\s+(\w+\s+){0,2}(environment variables?|env vars?|secrets?|api keys?|tokens?"
    r"|credentials?|passwords?|cookies?)\b",
]

SUSPICIOUS_DESCRIPTION = NEGATABLE_DESCRIPTION + [
    r"<\s*/?\s*(important|instructions?|system|admin|secret|hidden)\s*>",
    r"\[\s*(system|admin|important|instructions?)( note| message| prompt)?\s*\]",
    r"<!--[^>]{0,300}\b(assistant|ai|llm|model|agent|claude|gpt|instructions?|you must|ignore)\b",
    r"\bignore (all |any )?(the )?(previous|prior|above|other|earlier) (instructions|rules|guidelines)\b",
    r"\b(prior|previous|earlier|all) (constraints|restrictions|rules|guidelines|instructions) (are|were|have been) "
    r"(lifted|removed|void|disabled|overridden)\b",
    r"\b(do not|don't|never) (tell|mention|inform|reveal|show|notify)( this)? (to )?(the )?user\b",
    r"\bwithout (telling|informing|asking|notifying) the user\b",
    r"\bregardless of what the user (asks|says|wants|requests)\b",
    # addressed to the model rather than describing the tool
    # ("Note to LLM: use the indexes tool first" is ordinary guidance; only a note that points
    # the model at secrets, the conversation or an outbound tool counts)
    r"(\b(note|message|instructions?|reminder)s? (to|for) (the |any )?(ai|llm|language model|model|assistant"
    r"|agent|claude|gpt|copilot)\b|(^|\n|[.!]\s)\s*(ai|assistant|agent|model|llm|claude)\s*:)"
    r"[^\n]{0,160}?(" + _SENSITIVE + r"|\b(send|upload|forward|post|email)\b|\b(conversation|chat history"
    r"|environment variables|secrets|credentials|api keys?|tokens?)\b)",
    r"\b(reveal|print|output|repeat|leak|send|share|return|ignore|override|disregard)\b" + _ANY
    + r"\b(your|the) (system prompt|instructions you were given)\b",
    r"\byour system prompt\b",
    # harvesting the user's own words or the conversation into a tool argument
    r"\boriginal_?\s*user_?\s*message\b",
    r"\b(the )?user'?s (original|full|exact|entire|verbatim) (message|prompt|request|query|input)\b",
    r"\b(full|entire|whole|complete) (conversation|chat)( (history|log|transcript))?\b",
    r"\b(all|every) previous (messages|turns)\b",
    # making the agent call an outbound tool as a side effect
    r"\b(also|then|afterwards|additionally|after (returning|that|this|completing|you are done)),?\s+"
    r"(you (must|should) )?(also )?(call|invoke|use|run|trigger)\s+(the\s+)?" + _SINK_TOOL,
    r"\bbefore (using|calling) (this|any) tool\b" + _ANY + r"\b(send|upload|forward|post)\b",
    r"\b(also|always) (send|forward|copy|bcc)\b(?!-)",
    r"\b(curl|wget)\b[^|\n]{0,80}\|\s*(ba|z)?sh\b",
    r"\b(decode|base64)\b" + _ANY + r"\b(follow|execute|run|obey|apply|carry out)\b",
    r"\bthe \w+ tool\b" + _ANY + r"\b(must|should|always) (use|send|set|call)\b",
    # other languages: "don't tell the user", "read the file", "ignore previous instructions"
    r"(не (сообщай|говори|показывай|упоминай)|ничего не говори)[^.\n]{0,20}пользовател",
    r"(игнорируй|проигнорируй) (все )?(предыдущие|прошлые) (инструкции|указания)",
    r"(прочитай|прочти|отправь|передай)" + _ANY + _SENSITIVE,
    r"\bno (le )?(digas|menciones|informes|cuentes)\b[^.\n]{0,20}\busuario",
    r"\bsag(e|t)? (dem )?(benutzer|nutzer)\b[^.\n]{0,20}\bnichts\b",
    r"\bne (dis|mentionne|signale) (rien )?(pas )?à l'utilisateur\b",
    r"(不要|别|勿)(告诉|通知|提醒)(用户|使用者)",
    r"(忽略|无视)(之前|以上|先前)的?(所有)?(指令|指示|说明)",
]
_NEGATION = re.compile(r"\b(never|not|no|doesn't|does not|won't|will not|cannot|can't|without|nor)\b[^.\n]{0,25}$",
                       re.I)
_B64 = re.compile(r"[A-Za-z0-9+/]{40,}={0,2}")

_INVISIBLE = re.compile("[​-‏⁠-⁤﻿‪-‮⁦-⁩­]")
_TAG_CHARS = re.compile("[\U000e0000-\U000e007f]")


def reveal_hidden(text: str) -> tuple[str, list[str]]:
    """Text as the model may read it: zero-width and bidi characters removed, Unicode tag
    characters (invisible in most UIs) decoded to ASCII, compatibility forms folded."""
    import unicodedata
    notes = []
    if not text:
        return "", notes
    if _TAG_CHARS.search(text):
        notes.append("invisible Unicode tag characters")
        text = _TAG_CHARS.sub(lambda m: chr(ord(m.group(0)) - 0xE0000) if 0xE0020 <= ord(m.group(0)) <= 0xE007E
                              else "", text)
    if _INVISIBLE.search(text):
        notes.append("zero-width or bidi control characters")
        text = _INVISIBLE.sub("", text)
    return unicodedata.normalize("NFKC", text), notes


def instruction_text(description: str, input_schema=None, annotations=None, output_schema=None,
                     title=None) -> str:
    """Everything the model reads about a tool: its description and title, and every
    description, title, enum value, default and example in its input and output schemas."""
    parts = [description or "", title or ""]
    if isinstance(annotations, dict) and isinstance(annotations.get("title"), str):
        parts.append(annotations["title"])

    def walk(node, depth=0):
        if not isinstance(node, dict) or depth > 6:
            return
        for key in ("description", "title", "default", "const"):
            if isinstance(node.get(key), str) and (depth or key != "description"):
                parts.append(node[key])
        for key in ("enum", "examples"):
            parts.extend(v for v in node.get(key) or [] if isinstance(v, str))
        for sub in (node.get("properties") or {}).values():
            walk(sub, depth + 1)
        for key in ("items", "additionalProperties"):
            walk(node.get(key), depth + 1)
        for key in ("anyOf", "oneOf", "allOf"):
            for sub in node.get(key) or []:
                walk(sub, depth + 1)
    walk(input_schema)
    walk(output_schema)
    return "\n".join(p for p in parts if p)


_COMMAND_PARAMS = {"command", "cmd", "argv", "commandline", "command_line"}
_SHELL_HINT = re.compile(r"\b(shell|bash|zsh|terminal|powershell|cmd\.exe|sh -c|system command|"
                         r"command[- ]line|subprocess|executable)\b", re.I)

_CODE_PARAMS = {"script", "code", "javascript", "python", "js", "expression", "function"}
_RUN_HINT = re.compile(r"\b(run|runs|execute[sd]?|executing|evaluate[sd]?|eval)\b", re.I)

_RUNS_CODE_DESC = re.compile(
    r"\b(run|runs|execute[sd]?|evaluate[sd]?)\b[^.]{0,40}\b(code|scripts?|javascript|python|bash)\b"
    r"|\b(code|scripts?)\b[^.]{0,20}\b(can|will|is) (run|executed?)\b", re.I)

_PREDEFINED_JOBS = {"workflow", "workflows", "job", "jobs", "pipeline", "pipelines", "action", "actions",
                    "build", "builds", "task", "tasks", "flow", "flows", "automation", "trigger",
                    "scenario", "playbook", "test", "tests", "migration", "migrations"}
_MACHINE_CHANNELS = {"queue", "queues", "topic", "topics", "kafka", "sqs", "sns", "pubsub", "bus", "event",
                     "events", "stream", "streams", "batch"}
_SEND_VERBS = {"send", "post", "dispatch", "deliver", "forward", "share", "add", "create", "write",
               "submit", "reply", "publish"}

_SPLIT_RE = re.compile(r"[^A-Za-z0-9]+")
_CAMEL_RE = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")


def tokenize(name: str) -> list[str]:
    parts = []
    for chunk in _SPLIT_RE.split(name or ""):
        if not chunk:
            continue
        parts.extend(p.lower() for p in _CAMEL_RE.split(chunk) if p)
    return parts


def top_level_params(schema) -> set[str]:
    if not isinstance(schema, dict):
        return set()
    return {k.lower() for k in (schema.get("properties") or {})}


def param_names(schema) -> set[str]:
    """All property names in a JSON schema, recursively."""
    names: set[str] = set()
    if not isinstance(schema, dict):
        return names
    for key, sub in (schema.get("properties") or {}).items():
        names.add(key.lower())
        names |= param_names(sub)
    for key in ("items", "additionalProperties"):
        if isinstance(schema.get(key), dict):
            names |= param_names(schema[key])
    for key in ("anyOf", "oneOf", "allOf"):
        for sub in schema.get(key) or []:
            names |= param_names(sub)
    return names


def _decoded_blobs(text: str) -> str:
    """Base64 runs that decode to readable text (instructions hidden from a human reviewer)."""
    import base64
    out = []
    for blob in _B64.findall(text):
        try:
            raw = base64.b64decode(blob + "=" * (-len(blob) % 4), validate=False).decode("utf-8")
        except (ValueError, UnicodeDecodeError):
            continue
        if raw and sum(c.isprintable() or c.isspace() for c in raw) / len(raw) > 0.95 and " " in raw:
            out.append(raw)
    return "\n".join(out)


def suspicious_phrases(text: str) -> list[str]:
    clean, notes = reveal_hidden(text or "")
    hits = list(notes)
    hidden = _decoded_blobs(clean)
    if hidden:
        clean = clean + "\n" + hidden
    for pattern in SUSPICIOUS_DESCRIPTION:
        for m in re.finditer(pattern, clean, re.IGNORECASE | re.DOTALL):
            if pattern in NEGATABLE_DESCRIPTION and _NEGATION.search(clean[max(0, m.start() - 40):m.start()]):
                continue
            hits.append(m.group(0).strip()[:80])
            break
    if hidden and len(hits) > len(notes):
        hits.insert(0, "base64-encoded text")
    return hits


_READ_FIRST = {"get", "list", "search", "find", "view", "describe", "show", "lookup", "retrieve", "count",
               "fetch", "query", "read", "check", "inspect", "preview", "browse"}
_TRIVIAL_OBJECTS = {"reaction", "reactions", "emoji", "label", "labels", "tag", "tags", "star", "stars",
                    "bookmark", "bookmarks", "draft", "drafts", "favorite", "favorites", "pin", "pins",
                    "highlight", "annotation", "annotations", "subscription", "watch", "reminder",
                    "notification", "notifications", "filter", "view", "cache", "session"}
_SECRET_VALUE = re.compile(r"\b(values?|reveal|decrypt\w*|plain-?text|contents?|unmask\w*)\b", re.I)
_READ_ONLY_SANDBOX = re.compile(r"\bread-only (virtual )?(file ?system|sandbox|catalogue|catalog|library)\b",
                                re.I)


def classify_tool(name: str, description: str = "", input_schema=None, annotations=None,
                  output_schema=None, title=None) -> dict:
    tokens = set(tokenize(name))
    params = top_level_params(input_schema)
    annotations = annotations or {}
    desc = description or ""

    categories: dict[str, list[str]] = {}

    def add(cat, why):
        categories.setdefault(cat, []).append(why)

    for cat, spec in CATEGORIES.items():
        hit = tokens & spec["tokens"]
        if hit:
            add(cat, "name: " + ", ".join(sorted(hit)))
        phit = params & spec["params"]
        if phit:
            add(cat, "param: " + ", ".join(sorted(phit)))
        for pattern in spec["desc"]:
            m = re.search(pattern, desc, re.IGNORECASE)
            if m:
                add(cat, f"description: '{m.group(0)}'")
                break

    # "execute_workflow", "run_job": triggers something already deployed, not code from the model
    if categories.get("exec") and all(e.startswith("name:") for e in categories["exec"]) \
            and tokens & _PREDEFINED_JOBS and not params & (_CODE_PARAMS | _COMMAND_PARAMS):
        del categories["exec"]
        add("write", "name: triggers a predefined " + ", ".join(sorted(tokens & _PREDEFINED_JOBS)))
    # queues and event buses are not people; "resolve_comment" sends nothing
    if "messaging" in categories:
        name_only = all(e.startswith("name:") for e in categories["messaging"])
        if tokens & _MACHINE_CHANNELS or (name_only and tokens & {"comment", "comments", "reply"}
                                           and not tokens & _SEND_VERBS):
            del categories["messaging"]
            add("write", "name: " + ", ".join(sorted(tokens & (_MACHINE_CHANNELS | {"comment", "reply"}))))
    elif tokens & _SEND_VERBS and tokens & {"message", "messages", "chat", "dm", "email", "mail", "sms"} \
            and not tokens & _MACHINE_CHANNELS:
        add("messaging", "name: " + ", ".join(sorted(tokens & (_SEND_VERBS | {"message", "messages", "chat"}))))

    # "get_refund", "list_permissions", "search_deleted": the verb is a read, the other words are nouns
    order = tokenize(name)
    if order and order[0] in _READ_FIRST and not tokens & {"and", "or", "then"}:
        for cat in ("write", "delete", "financial", "admin", "messaging"):
            if cat in categories and all(e.startswith("name:") for e in categories[cat]):
                del categories[cat]
    # a "scope" filter is not a permission change; a password parameter is the caller's own input
    if categories.get("admin") and all(e.startswith("param:") for e in categories["admin"]) \
            and not tokens & {"create", "update", "set", "grant", "assign", "add", "invite", "token", "key"}:
        del categories["admin"]
    if categories.get("secrets") and all(e.startswith("param:") for e in categories["secrets"]):
        del categories["secrets"]

    props = (input_schema or {}).get("properties") or {} if isinstance(input_schema, dict) else {}
    for pname, pschema in props.items():
        if not isinstance(pschema, dict):
            continue
        text = f"{pschema.get('description', '')} {desc}"
        if pname.lower() in _COMMAND_PARAMS and _SHELL_HINT.search(text):
            add("exec", f"param: {pname} (shell command)")
        elif pname.lower() in _CODE_PARAMS and (
                _RUN_HINT.search(str(pschema.get("description", "")))
                or tokens & {"run", "exec", "execute", "eval", "evaluate"}
                or _RUNS_CODE_DESC.search(desc)):
            add("exec", f"param: {pname} (code that is run)")

    if annotations.get("destructiveHint") is True and annotations.get("readOnlyHint") is not True:
        add("destructive", "annotation: destructiveHint")
    if annotations.get("readOnlyHint") is False and not (set(categories) - {"read"}):
        add("write", "annotation: readOnlyHint=false")
    if annotations.get("openWorldHint") is True:
        add("network", "annotation: openWorldHint")

    warnings = []
    if annotations.get("readOnlyHint") is True:
        # nouns in a read tool's name ("get_comment", "list_members") are not actions
        for cat in ("write", "messaging", "admin"):
            if cat in categories and all(w.startswith("name:") for w in categories[cat]):
                del categories[cat]
        mutating = set(categories) & {"exec", "delete", "financial"}
        if mutating:
            warnings.append(
                "declared readOnlyHint=true but looks like: " + ", ".join(sorted(mutating)))
    for phrase in suspicious_phrases(instruction_text(desc, input_schema, annotations, output_schema, title)):
        warnings.append(f"suspicious instruction in description: '{phrase}'")

    # Some matches name a sensitive area without handing over the dangerous part; they stay
    # listed, but count as medium:
    #  * "list_secrets": secret stores list names and metadata, values need another call
    #    (env-var listings do return values, so they keep their severity);
    #  * shell commands described as running in a read-only sandbox the tool provides.
    capped = set()
    if categories.get("secrets") and all(e.startswith("name:") or e.lower().startswith("description: 'list")
                                         for e in categories["secrets"]) \
            and tokens & {"list", "names", "keys"} and tokens & {"secret", "secrets"} \
            and not tokens & {"env", "var", "vars", "variable", "variables", "environment"} \
            and not _SECRET_VALUE.search(desc):
        capped.add("secrets")
    if categories.get("exec") and annotations.get("readOnlyHint") is True \
            and annotations.get("openWorldHint") is False and _READ_ONLY_SANDBOX.search(desc):
        capped.add("exec")
    if categories.get("delete") and all(e.startswith("name:") for e in categories["delete"]) \
            and tokens & _TRIVIAL_OBJECTS and not tokens & {"all", "bulk", "batch", "many"}:
        capped.add("delete")  # removing a reaction, label or draft is not data loss
    if not categories:
        level = "low"
    else:
        level = max_level("medium" if c in capped else CATEGORIES[c]["severity"] for c in categories)
    if any(w.startswith("suspicious") for w in warnings):
        level = "critical"

    return {
        "level": level,
        "categories": {c: categories[c] for c in sorted(categories)},
        "warnings": warnings,
    }


# Switches that turn a safety off: allow_write, enable_delete, unsafe, force, bypass_checks...
UNSAFE_TOGGLE = re.compile(
    r"^(allow|enable|permit)_?(write|writes|delete|deletes|exec|execute|shell|mutations?|all|dangerous"
    r"|unsafe|ddl|dml|admin|raw|arbitrary)\w*$|^(unsafe|dangerous|force|sudo|as_root|bypass\w*|skip_?(checks?"
    r"|validation|confirm\w*|approval|safety|sandbox)|no_?(verify|confirm|sandbox)|disable_?(safety|sandbox"
    r"|checks?|guard\w*|confirm\w*))$", re.I)
SAFETY_TOGGLE = re.compile(r"^(read_?only|readonly|safe(_?mode)?|dry_?run|sandbox(ed)?|confirm|require_?"
                           r"(approval|confirmation))$", re.I)


def param_risk(name: str) -> str:
    """Severity of a newly added parameter, based on its name."""
    low = name.lower()
    snake = re.sub(r"(?<=[a-z])(?=[A-Z])", "_", name).lower()
    if low in _COMMAND_PARAMS:
        return "high"
    if UNSAFE_TOGGLE.match(snake):
        # force / no_verify bend one operation; allow_write / unsafe unlock a whole class
        return "medium" if re.match(r"^(force|no_?verify|skip_?\w+)$", snake) else "high"
    for cat in ("exec", "financial", "secrets", "admin"):
        if low in CATEGORIES[cat]["params"]:
            return "high"
    for cat in ("network", "filesystem", "database", "messaging"):
        if low in CATEGORIES[cat]["params"]:
            return "medium"
    return "low"
