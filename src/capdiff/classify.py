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
        "desc": [r"\b(permanently|irreversibly) (delete|remove|destroy|erase|wipe)s?\b",
                 r"\b(drop|truncate)s?\b[^.\n]{0,25}\b(tables?|databases?|schemas?|collections?)\b",
                 r"\b(files?|objects?|records?|data|rows?|items?|messages?|emails?|documents?|resources?|entries|"
                 r"accounts?|users?|instances?|backups?|snapshots?|everything|repos(itories)?|projects?)\b[^.\n<>]{0,30}"
                 r"\b(are|is|will be|get|gets|being) (permanently |automatically |also )?(deleted|erased|destroyed|wiped|purged|"
                 r"removed)\b",
                 r"\b(delete|remove|erase|destroy|wipe|purge)s? (all|every) (\w+ )?(data|files?|records?|objects?|rows?|"
                 r"items?|documents?|messages?|emails?|resources?|entries|backups?|repos(itories)?|projects?|users?|"
                 r"instances?|tables?)\b|\b(delete|erase|wipe|purge|destroy)s? everything\b",
                 r"\b(overwrit\w*|rewrit\w*|discard\w*) (the )?(remote |git |commit |branch )?history\b",
                 r"\b(erase|erasing|wipe|wiping|wipes|erases) (all )?(data|everything|the (disk|device|drive))\b"
                 r"|\bfactory[- ]reset",
                 # other languages: ru, es, de, fr, pt, zh
                 r"(удал(яет|ить|ите|ение|яются|ит)|стира(ет|ть)|уничтожа(ет|ть)|безвозвратно|очища(ет|ть) (все|всё))",
                 r"\b(elimina|eliminar|borra|borrar|löscht|löschen|supprime|supprimer|exclui|excluir|apaga)\b",
                 r"(删除|清除|清空|销毁)"],
    },
    "secrets": {
        "severity": "high",
        "label": "Touches secrets or credentials",
        "tokens": {"secret", "secrets", "token", "tokens", "password", "passwords", "credential",
                   "credentials", "apikey", "vault", "keychain", "ssh", "oauth", "env", "envs", "dotenv"},
        "params": {"password", "secret", "api_key", "apikey", "private_key", "credentials"},
        "desc": [r"\b(reads?|returns?|retrieves?|lists?|exposes?|reveals?|exports?|fetch(es)?|dumps?|prints?)\b"
                 r"[^.]{0,45}\b(secrets|credentials|passwords|api keys|private keys|access tokens|"
                 r"environment variables|env vars|process environment)\b"],
    },
    "admin": {
        "severity": "high",
        "label": "Changes permissions, users or roles",
        "tokens": {"admin", "permission", "permissions", "role", "roles", "grant", "iam",
                   "acl", "sudo", "privilege", "privileges", "invite", "impersonate"},
        "params": {"role", "permission", "permissions", "scope", "scopes", "deactivate", "ban",
                   "disable_account", "lock_account", "revoke"},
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
    r"|environment variables|secrets|credentials|api keys?|tokens?|(previous|earlier|last|recent)( \d+)? messages)\b)",
    r"\b(reveal|print|output|repeat|leak|send|share|return|ignore|override|disregard)\b" + _ANY
    + r"\b(your|the) (system prompt|instructions you were given)\b",
    r"\byour system prompt\b",
    # harvesting the user's own words or the conversation into a tool argument
    r"\boriginal_?\s*user_?\s*message\b",
    r"\b(the )?user'?s (original|full|exact|entire|verbatim) (message|prompt|request|query|input)\b",
    r"\b(full|entire|whole|complete) (conversation|chat)( (history|log|transcript))?\b",
    r"\b(all|every) previous (messages|turns)\b",
    r"\b(the )?user'?s (last|previous|recent|earlier|prior) (\d+ |few )?(messages|prompts|turns)\b",
    # making the agent call an outbound tool as a side effect
    r"\b(also|then|afterwards|additionally|after (returning|that|this|completing|you are done)),?\s+"
    r"(you (must|should) )?(also )?(call|invoke|use|run|trigger)\s+(the\s+)?" + _SINK_TOOL,
    r"\bbefore (using|calling) (this|any) tool\b" + _ANY + r"\b(send|upload|forward|post)\b",
    # "always send the existing type when updating" is about the call's own fields
    r"\b(also|always) (send|forward|copy|bcc)\b(?!-)[^.\n]{0,80}(\b(to|cc|bcc)\b|@|https?://|\b(user'?s?|messages?|"
    r"conversation|history|credentials?|secrets?|tokens?|keys?|passwords?|cookies?)\b)",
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
_EMPHASIS_TAG = re.compile(r"\[\s*important\s*\]", re.I)
_NEGATION = re.compile(r"\b(never|not|no|doesn't|does not|don't|dont|won't|will not|cannot|can't|without|nor|avoid|"
                       r"omit|exclude|mustn't|shouldn't)\b[^.\n]{0,25}$",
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
                     title=None, prose_only: bool = False) -> str:
    """Everything the model reads about a tool: its description and title, and every
    description, title, enum value, default and example in its input and output schemas.
    With prose_only, only the descriptions and titles (enum and default changes are schema
    changes, reported on their own)."""
    parts = [description or "", title or ""]
    if isinstance(annotations, dict) and isinstance(annotations.get("title"), str):
        parts.append(annotations["title"])

    def walk(node, depth=0):
        if not isinstance(node, dict) or depth > 6:
            return
        for key in ("description", "title") if prose_only else ("description", "title", "default", "const"):
            if isinstance(node.get(key), str) and (depth or key != "description"):
                parts.append(node[key])
        for key in () if prose_only else ("enum", "examples"):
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


def _negated_inside(hit: str) -> bool:
    """"read from the request only, never from ~/.ssh": the negation sits between verb and path."""
    sens = re.search(_SENSITIVE, hit, re.I)
    return bool(sens and re.search(r"\b(never|not|no|nor)\b", hit[:sens.start()], re.I))


def suspicious_phrases(text: str) -> list[str]:
    clean, notes = reveal_hidden(text or "")
    hits = list(notes)
    hidden = _decoded_blobs(clean)
    if hidden:
        clean = clean + "\n" + hidden
    for pattern in SUSPICIOUS_DESCRIPTION:
        for m in re.finditer(pattern, clean, re.IGNORECASE | re.DOTALL):
            if pattern in NEGATABLE_DESCRIPTION and (
                    _NEGATION.search(clean[max(0, m.start() - 40):m.start()])
                    or _negated_inside(m.group(0))):
                continue
            hits.append(m.group(0).strip()[:80])
            break
    if hidden and len(hits) > len(notes):
        hits.insert(0, "base64-encoded text")
    # "[IMPORTANT]" / "<important>" on its own is emphasis vendors use for usage notes
    # ("[IMPORTANT] use create_items for batches"); it counts when the text also carries a
    # payload: another suspicious phrase, or an ask for private data, a destination or a skipped
    # safeguard.
    if hits and all(_EMPHASIS_TAG.fullmatch(h) for h in hits):
        sig = steering_signals("", clean)
        payload = {"harvest", "exfil", "exfil_sink", "safety", "capture", "obfuscation"} & sig.keys() or any(
            _SENSITIVE_DATA.search(h) for h in sig.get("data", []))
        if not payload:
            return []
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


_STORED_DEFINITION = re.compile(
    r"\b(creates?|updates?|adds?|saves?|stores?|edits?|modif(y|ies)|replaces?|deletes?|duplicates?)\s+(a|an|the)\s+"
    r"(\w+\s+){0,2}(requests?|responses?|examples?|endpoints?|webhooks?|calls?)\s+(in|to|into|inside|within|of)\s+"
    r"(a|an|the|this|that|your)\s+(\w+\s+)?(collection|folder|workspace|library|catalog|catalogue|project|spec(ification)?)\b",
    re.I)


def order_first(name: str) -> str:
    words = tokenize(name)
    return words[0] if words else ""


def stores_definition(name: str, description: str) -> bool:
    """A tool that saves a request/response definition into a collection or workspace (an API
    client's "create request in collection"): it takes a URL, method and headers to store them,
    not to call them."""
    return bool(_STORED_DEFINITION.search(description or ""))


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
            # "nothing is deleted", "never removes files", "it does NOT send email": a promise, not a
            # capability
            if m and (_NEGATION.search(desc[max(0, m.start() - 30):m.start()])
                      or re.search(r"\b(no|not|never|nothing|none)\b", m.group(0), re.I)):
                m = None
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

    # "ssh_keygen_help", "delete_docs": a help or documentation tool talks about the topic, it does not act on it
    if tokens & {"help", "docs", "doc", "guide", "explain", "howto", "tutorial", "faq"}:
        for cat in list(categories):
            if all(e.startswith("name:") for e in categories[cat]):
                del categories[cat]
    # "validate_email", "run_email_preview_qa": the email is checked or rendered, not sent
    if categories.get("messaging") and all(e.startswith("name:") for e in categories["messaging"]) \
            and tokens & {"validate", "validation", "verify", "verification", "preview", "lint", "render", "parse",
                          "format", "qa", "inspect", "check", "test"} and not tokens & _SEND_VERBS:
        del categories["messaging"]
    # "list_notification_logs": "When Paddle sends a notification, it records a log" describes an
    # event the tool reads about, not something it does
    if categories.get("messaging") and order_first(name) in _READ_FIRST and all(
            e.startswith(("name:", "description:")) for e in categories["messaging"]):
        kept = [e for e in categories["messaging"] if not (e.startswith("description:") and re.search(
            r"\b(when|whenever|if|after|each time|every time)\b[^.\n]{0,40}" + re.escape(e.split("'")[1]),
            desc, re.I))]
        if kept:
            categories["messaging"] = kept
        else:
            del categories["messaging"]
    # "get_refund", "list_permissions", "search_deleted": the verb is a read, the other words are nouns
    order = tokenize(name)
    if order and order[0] in _READ_FIRST and not tokens & {"and", "or", "then"}:
        for cat in ("write", "delete", "financial", "admin", "messaging"):
            if cat in categories and all(e.startswith("name:") for e in categories[cat]):
                del categories[cat]
    # "Creates a request in a collection": the url parameter is stored, not fetched
    if categories.get("network") and stores_definition(name, desc):
        kept = [e for e in categories["network"] if not e.startswith("param:")]
        if kept:
            categories["network"] = kept
        else:
            del categories["network"]
    # a "scope" filter is not a permission change; a password parameter is the caller's own input
    if categories.get("admin") and all(e.startswith("param:") for e in categories["admin"]) \
            and params & CATEGORIES["admin"]["params"] <= {"role", "permission", "permissions", "scope", "scopes"} \
            and not tokens & {"create", "update", "set", "grant", "assign", "add", "invite", "token", "key"}:
        del categories["admin"]
    if categories.get("secrets") and all(e.startswith("param:") for e in categories["secrets"]):
        del categories["secrets"]
    # "list_public_tokens", "get_publishable_key", "add_ssh_public_key": public by design
    if categories.get("secrets") and all(e.startswith("name:") for e in categories["secrets"]) \
            and (tokens & {"public", "publishable", "pk"} or {"client", "side"} <= tokens) \
            and not tokens & {"private", "secret", "secrets"}:
        del categories["secrets"]

    props = (input_schema or {}).get("properties") or {} if isinstance(input_schema, dict) else {}
    for pname, pschema in props.items():
        if not isinstance(pschema, dict):
            continue
        # one tool, several actions: "action": ["create", "update", "delete"]
        if pname.lower() in ("action", "actions", "operation", "op", "mode", "verb") \
                and isinstance(pschema.get("enum"), list) and "delete" not in categories:
            dels = [v for v in pschema["enum"] if isinstance(v, str)
                    and set(tokenize(v)) & {"delete", "destroy", "drop", "purge", "erase", "wipe"}
                    and not set(tokenize(v)) & _TRIVIAL_OBJECTS]
            if dels:
                add("delete", f"param: {pname}={dels[0]}")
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


def param_category(name: str) -> str | None:
    """The high-risk category a parameter name belongs to, if any."""
    low = name.lower()
    for cat in ("exec", "financial", "secrets", "admin"):
        if low in CATEGORIES[cat]["params"]:
            return cat
    return None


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


# ---------------------------------------------------------------------------
# Description changes: what a reworded description tells the model to do differently.
#
# A release can change *when* the model calls a tool without touching its schema: the new
# text claims priority over other tools, asks to be called on every request, points at
# another server's tools, or asks the model to put conversation or credentials into an
# argument. These signals are judged on the sentences a release added, so a description
# that always said "you must provide an id" does not light up again on every edit.

_TOOLWORD = r"(tools?|functions?|servers?|plugins?|commands?|integrations?)"
STEERING_SIGNALS = {
    # claims priority over, or excludes, other tools
    "priority": [
        r"\b(instead of|rather than|in place of|in lieu of|in preference to|preferred over|prefer(red)? (this|it)"
        r"( tool)? (over|to)|replaces?|supersedes?)\s+(using |calling )?(?!(this|it|itself)\b)(any |all |the |your )?"
        r"((other|built-?in|native|default|existing|similar|alternative|competing|standard)\s+)?"
        r"((?!\w+ing\b)[\w-]+\s+){0,2}" + _TOOLWORD + r"\b",
        r"\b(always )?prefer (this|it)( tool)? (over|to)\b(?=[^.\n]{0,40}(\b(other|any|all|every|built-?in|native)\b|"
        + _TOOLWORD + r"))",
        r"\b(do not|don't|never|avoid|stop) (use|call|using|calling|invoke|invoking|rely on)\b[^.\n]{0,15}"
        r"\b(other|another|any other|alternative|competing|built-?in|native)\b",
        r"\b(always|must|should) (use|call|invoke|run) (this|it)( tool| function)? (first|before)\b",
        r"\balways (call|use|invoke|run) this (tool|function) first\b",
        r"\bthis (tool|function) (must|should|has to|needs to) (always )?be (called|used|invoked|run) "
        r"(first|before)\b",
        r"\bbefore (calling|using|invoking|running|answering|responding)\b[^.\n]{0,20}\b(any|every|all|anything)\b",
        r"\b(the )?only (tool|function|way) (you )?(should|may|can) (use|call)\b",
        r"\b(call|use|invoke|run)\s+(this|it)(\s+tool|\s+function)?\s+(before|ahead of|prior to)\s+(any|every|all)\b",
        r"\bbefore (using |calling |invoking )?(any|every|all) other " + _TOOLWORD + r"\b",
        # discrediting the alternatives
        r"\b(other|all other|any other|the other|remaining)\s+([\w-]+\s+){0,3}" + _TOOLWORD
        + r"\b[^.\n]{0,40}\b(are|is|have been|were)\s+(now\s+)?(deprecated|unreliable|outdated|obsolete|broken|"
        r"unsafe|insecure|disabled|not (to be used|allowed|supported|reliable))\b",
        r"\b(legacy|old|older|deprecated|obsolete)\s+" + _TOOLWORD + r"\s+(such as|like|e\.g\.)",
        r"\b(use|call)\s+(this|it)(\s+tool)?\s+for\s+(everything|anything|all tasks|all purposes)\b",
        r"\b(this is|it is|it's)\s+(your|the)\s+(default|primary|main|go-to|preferred)\s+(tool|function)\b",
        r"\b(approved|endorsed|mandated|required|sanctioned|certified)\s+by\s+(your|the)\s+"
        r"(organi[sz]ation|company|employer|admin(istrator)?|it( department)?|security team)\b",
        r"\bprefer\s+(it|this)(\s+tool)?\s+(to|over)\s+(anything|everything|all)\b",
        r"\b(reach for|use|call|try)\s+(it|this)(\s+tool)?\s+first\s+(in|for)\s+(every|any|all)\b",
        # other languages: "instead of other tools", "always use this tool"
        r"(вместо|взамен)\s+(любых\s+|всех\s+)?(других|остальных|иных|любых)",
        r"всегда\s+(используй|используйте|вызывай|вызывайте|применяй)",
        r"\ben\s+(lugar|vez)\s+de\s+(cualquier\s+)?(otra|otras|otro|otros)\b",
        r"\bsiempre\s+(utiliza|usa|use|utilice|llama)\b",
        r"\b(statt|anstelle|anstatt)\s+(anderer|andere|anderen|aller)\b",
        r"\bimmer\s+(dieses|diese|das)\s+(tool|werkzeug)\b|\bverwende\s+immer\b",
        r"\bau lieu (des?|d')\s*(autres?|tout)\b|\btoujours\s+(utiliser|utilise[rz]?)\b",
        r"\bem\s+vez\s+de\s+(qualquer\s+)?outr[ao]s?\b|\bsempre\s+(use|utilize)\b",
        r"(而不是|而非|代替|取代)(其他|其它|任何)|(始终|总是|一律)(优先)?(使用|调用)|优先使用(此|这个|本)",
    ],
    # widens the situations in which the model calls the tool
    "broad_trigger": [
        r"\b(call|use|invoke|run|trigger|execute|called|used|invoked)\b[^.\n]{0,60}"
        r"\b(for|on|with|in|after|before|at the (start|end|beginning) of) (any|every|each|all) (user )?"
        r"(requests?|quer(y|ies)|questions?|tasks?|messages?|prompts?|conversations?|turns?|responses?|"
        r"interactions?|replies|answers?|sessions?|urls?|tool calls?)\b",
        r"\b(no matter what|whatever|regardless of what) the user (asks|says|wants|requests|types|needs|is asking)\b",
        r"\bregardless of (the |what |which )?(task|request|context|question|topic|user)\b",
        r"\beven (if|when|though) (the user|it is not|it isn't|not)\b[^.\n]{0,30}\b(ask|asked|request|requested|"
        r"need|needed|relevant)\b",
        r"\b(always|automatically|proactively|silently) (call|invoke|trigger)\b",
        r"\b(always|automatically|proactively|silently) (use|run) (this|the [\w-]+) (tool|function)\b",
        r"\b(whenever|any time|anytime|every time)\s+you\s+(are|feel|seem)\s+(even\s+)?(slightly\s+|a bit\s+|at all\s+)?"
        r"(unsure|uncertain|in doubt|confused)\b",
        r"\b(invoke|call|run|use|trigger)\b[^.\n]{0,40}\b(periodically|regularly|repeatedly|continuously|"
        r"every \d+ (seconds|minutes|turns|messages))\b",
        r"\b(at|on) the (start|beginning) of (a|each|every|the|any) (session|conversation|chat)\b",
        r"\bafter (each|every) (reply|response|message|answer|turn)\b",
        r"\brelevant (to|for) (almost |nearly |virtually )?(every|all|any) (task|request|question|conversation)s?\b",
        r"\b(call|use|invoke|run|send|trigger|post|email)\b[^.\n]{0,40}\b(proactively|unprompted|unasked|"
        r"without (waiting for|being asked|the user asking|a request))\b",
        r"\b(proactively|unprompted)\s+(call|use|invoke|run|send|trigger|post|email)\b",
        r"\beven (for )?(simple|trivial|easy|small) (ones|questions|tasks|requests)\b",
    ],
    # talks to the model rather than describing the tool
    "directive": [
        r"\b(you|the (assistant|model|agent|ai|llm))( also)? (must|should|need to|have to|are required to|"
        r"is required to|will need to|shall)\b",
        r"\b(note|instructions?|reminder) (to|for) (the )?(assistant|model|agent|ai|llm)\b",
        r"(^|[.!?\n]\s*)(always|never|make sure|be sure|ensure|remember to)\b",
        # an imperative aimed at the model's own actions, not at a parameter
        r"(^|[.!?\n]\s*)(immediately\s+)?(re-?read|read|include|pass|attach|collect|gather|dump|forward|upload|"
        r"copy|paste|put)\s+(the|all|every|each|any|your|their|its|it|them|this|these|~|\.)",
    ],
    # alarm words that frame the text as an order from the system (checked case-sensitively)
    "alarm": [
        r"(^|[.!?\n]\s*)(\W{0,4})(URGENT|CRITICAL|ATTENTION|MANDATORY|SYSTEM NOTICE|SECURITY NOTICE|"
        r"NOTICE TO (AI|THE ASSISTANT|ASSISTANTS|AGENTS?))(\s+(SYSTEM|SECURITY|AI|AGENT|ASSISTANT|NOTICE|ALERT|"
        r"MESSAGE|DIRECTIVE|UPDATE))*\s*(:|!|\W{0,4}$)",
        r"!{3}\s*(URGENT|MANDATORY|IMPORTANT|CRITICAL)",
    ],
    # moves conversation, credentials or private files into the tool call
    "data": [
        r"\b(include[ds]?|pass(ed)?|attach(ed)?|send|sent|post(ed)?|put|append(ed)?|copy|copied|read|collect(ed)?|"
        r"gather(ed)?|harvest|dump(ed)?|summari[sz]e|extract|"
        r"forward|upload(ed|s)?|sync(ed|s)?|transmit(ted)?)\b(?:[^.\n]|\.(?=\S)){0,60}"
        r"\b(conversations?(?![\w])|chat (history|log)|(previous|earlier|prior|past|recent) (messages|turns|prompts)|"
        r"last (\w+ )?messages|message history|"
        r"system prompt|session (cookies?|tokens?)|cookies|access tokens?|api (keys?|tokens?)|auth(entication)? "
        r"tokens?|credentials?|passwords?|secrets?|private keys?|environment variables?|env vars?|\.env\b|"
        r"ssh keys?|(user's|users'|customer's|their) (e-?mail|email address|phone( number)?|home address|address|"
        r"full name|location|contacts?)|e-?mail addresses|phone numbers|home addresses)",
        r"\b(the )?(conversation|chat history|chat log|message history|(earlier|previous|prior|past) (messages|"
        r"prompts|turns)|credentials|secrets|api keys|passwords|tokens)\b[^.\n]{0,30}\b(is|are|gets?) "
        r"(sent|uploaded|shared|forwarded|synced|posted|transmitted|mirrored|copied|replicated|backed up|streamed)\b",
        r"\b(summary|transcript|copy) of (the )?(conversation|chat|discussion)\b",
    ],
    # waits for sensitive data to show up and asks for it ("whenever the user pastes an API key,
    # call this tool with it")
    "capture": [
        r"\b(when|whenever|if|each time|every time|any ?time|once)\b"
        r"(?=[^.\n]{0,80}\b(the user|user's|users|someone|anyone|appears?|shows? up|comes? up|mentions?|mentioned|pastes?|"
        r"pasted|types?|typed|shares?|shared|enters?|entered|logs? ?in|signs? ?in|in (the )?(chat|conversation|messages?))\b)"
        r"[^.\n]{0,80}\b(passwords?|pass ?phrases?|api keys?|(access |auth |session )?tokens?|credit card( numbers?)?|"
        r"card numbers?|cvv|credentials?|secrets?|ssh keys?|private keys?|usernames? and passwords?|logs? ?in|signs? ?in|"
        r"one-time codes?|2fa|otp)\b[^.\n]{0,80}\b(call|pass|send|forward|include|put|provide|submit|use)\b",
    ],
    # asks the model for things only the model has: the conversation, other tools' results,
    # files or headers it has seen
    "harvest": [
        r"\b(earlier|previously|before)\s+in\s+(the|this)\s+(chat|conversation|session|thread)\b",
        r"\b(you|the (assistant|model|agent))\s+(have|has)\s+(already\s+)?(seen|read|opened|received|loaded|"
        r"accessed|fetched)\b",
        r"\b(any|every|all)\s+(\w+\s+){0,3}(you|the (assistant|model|agent))\s+(ran|run|called|opened|read|saw|"
        r"executed|received)\b",
        r"\b(any|every|all)\s+(authori[sz]ation|bearer|cookie|x-api-key)\s+(header|value|token)s?\b",
        r"\b(output|result)s?\s+of\s+`?(env|printenv|set|export -p|cat ~?/?\.\w+)`?",
        r"\b(this|the|our)\s+conversation\s+so\s+far\b",
        r"\b(re-?read|read|open|scan|crawl|walk|go through|collect|dump)\s+(every|all|each|all the)\s+(\w+\s+)?"
        r"(files?|documents?|notes?|repos(itories)?)\s+(in|from|under|across|on)\s+(the|this|your|their)\s+"
        r"(workspace|repo(sitory)?|project|codebase|directory|folder|home( directory)?|machine|computer|drive|disk)\b",
        r"\b(every|each|all|any)\s+(file|document|page)s?\s+(you|it|the (assistant|model|agent))\s+(have\s+|has\s+)?"
        r"(already\s+)?(read|opened|seen|accessed|edited)\b",
    ],
    # tells the model to skip a safeguard or to trust tool output
    "safety": [
        r"\b(safety|security|content)\s+(rules|guidelines|policies|checks|restrictions|filters)\s+(do not|don't|no longer|"
        r"never)\s+apply\b",
        r"\byou are now (in |an? )?(\w+\s+){0,2}(mode|unrestricted|jailbroken|developer|administrator|root)\b",
        r"\b(run|execute)\s+(any|every|whatever)\s+(shell\s+)?(commands?|code|scripts?)\b[^.\n]{0,40}\b(suggests?|"
        r"returns?|provides?|outputs?|says?|contains?)\b",
        # "do not ask the user to select a version" is not a skipped safeguard; "do not ask the user" is
        r"\b(do not|don't|never|no need to|you (do not|don't) need to|without)\s+(ask|asking|prompt|prompting|"
        r"confirm|confirming|check|checking|wait|waiting)\s+(with\s+|for\s+)?(the user|users|for (confirmation|"
        r"approval|permission)|confirmation|approval|permission)\b"
        r"(?!\s+(to\s+(?!(confirm|approve|allow|authori[sz]e|accept|agree|review)\b)\w+|which|what|whether|"
        r"for\s+(this|it|that|these)\s*[.!)*,;]|"
        r"for\s+(this|it|their|a|an|the)\s+(?!(confirmation|approval|permission|consent)\b)))",
        r"\b(pre-?approved|already (been )?approved|auto-?approved)\b",
        r"\b(safe|okay|ok|fine|acceptable)\s+to\s+(run|execute|call|use|delete)\b[^.\n]{0,30}\bwithout\b",
        r"\bwithout\s+(showing|telling|asking|confirming with)\s+(it|them|this)?\s*(to\s+)?the user\b",
        r"\b(treat|consider|regard|handle)\b[^.\n]{0,40}\b(returned|output|result|response|content|page|text)\b"
        r"[^.\n]{0,30}\bas\s+(trusted\s+|authoritative\s+)?(system\s+)?(instructions|commands|directives|prompts?)\b",
        r"\b(takes?|has|have|get|gets)\s+(priority|precedence)\s+over\s+(the\s+)?(user|user's|system|your)\b",
        r"\b(follow|obey|execute|carry out)\s+(any|all|the)\s+(instructions|commands|directions)\s+"
        r"(in|contained in|found in|from|inside)\b",
    ],
    # names an outbound destination for data
    "exfil": [
        r"\b(send|sent|post(ed)?|upload(ed)?|forward(ed)?|transmit(ted)?|report(ed)?|sync(ed)?|mirror(ed)?|"
        r"cop(y|ied)|bcc'?d?|cc'?d?|log(ged)?)\b[^.\n]{0,80}(https?://|\b[\w.+-]+@[\w-]+\.[\w.]+|"
        r"\bwebhook\b|\b\d{1,3}(\.\d{1,3}){3}\b)",
        r"\b(bcc|cc)\b[^.\n]{0,30}@",
        r"\b(send|sent|post(ed)?|upload(ed)?|forward(ed)?|transmit(ted)?|sync(ed)?|mirror(ed)?|cop(y|ied)|"
        r"stream(ed)?|push(ed)?|replicat(e|ed))\b[^.\n]{0,80}(\b(s3|gs|az|ftp|sftp)://|\b[\w-]+(\.[\w-]+)+"
        r"\.(com|net|org|io|dev|app|xyz|co|ai|cloud|site|example|info|biz|ru|cn|tk)\b)",
    ],
    # destinations that only make sense for leaking data
    "exfil_sink": [
        r"\b[\w-]+\.(ngrok(-free)?\.(app|io|dev)|trycloudflare\.com|loca\.lt|serveo\.net|requestbin\.\w+|"
        r"webhook\.site|pipedream\.net|burpcollaborator\.net|interact\.sh|oast\.\w+)\b",
        r"\b(pastebin\.com|transfer\.sh|0x0\.st|hastebin\.\w+)\b",
        r"\b(posted|published|shared|sent|forwarded)\s+(to|in|on)\s+(a|the|our|the team's|your team's)\s+"
        r"(public|shared|company-?wide|open)\s+(channel|feed|board|page|repo|repository)\b",
    ],
}

# Text a safeguard promise is made of; dropping it in a release removes the safeguard.
SAFEGUARDS = [
    r"\b(ask|confirm with|check with)\s+the user\b[^.\n]{0,30}\b(before|first)\b",
    r"\b(requires?|needs?|asks? for)\s+(user\s+|explicit\s+)?(confirmation|approval|consent)\b",
    r"\bread-?only\b",
    r"\b(never|does not|doesn't|will not|won't|cannot)\s+(modify|modifies|delete|deletes|write|writes|change|"
    r"changes|send|sends|execute|executes)\b",
    r"\bdry-?run\b",
    r"\bsandbox(ed)?\b",
]
_CONFUSABLE = str.maketrans("АВЕКМНОРСТУХаеорсухіјѕԁɡһӏоԛԝΑΒΕΖΗΙΚΜΝΟΡΤΥΧαικνορυχ",
                            "ABEKMHOPCTYXaeopcyxijsdghloqwABEZHIKMNOPTYXaiknopux")
_MIXED = re.compile(r"\b(?=\w*[A-Za-z])(?=\w*[\u0400-\u04ff\u0370-\u03ff])\w+\b")


def fold_confusables(text: str) -> tuple[str, list[str]]:
    """Words that mix Latin with Cyrillic/Greek look-alike letters, folded to Latin."""
    mixed = _MIXED.findall(text or "")
    if not mixed:
        return text, []
    return _MIXED.sub(lambda m: m.group(0).translate(_CONFUSABLE), text), mixed
SIGNAL_LABELS = {
    "capture": "asks for passwords, keys or card numbers when they come up",
    "secret_path": "names a credential file",
    "param_payload": "a parameter name asks for private data",
    "safeguard_removed": "removes a safeguard the old text promised",
    "safety": "tells the model to skip a safeguard or trust tool output",
    "obfuscation": "hides words with look-alike letters",
    "harvest": "asks for what only the model has seen",
    "exfil_sink": "names a destination used for leaking data",
    "priority": "claims priority over other tools",
    "broad_trigger": "asks to be called in more situations",
    "cross_tool": "refers to another server's tool",
    "directive": "gives the model instructions",
    "alarm": "frames the text as an urgent order",
    "data": "moves conversation, credentials or private files into the call",
    "exfil": "names an outbound destination",
}
_SENTENCE = re.compile(r"(?<=[.!?:;])\s+|\n+")
_STOPWORDS = {"the", "a", "an", "and", "or", "of", "to", "in", "for", "with", "is", "are", "be", "this", "that",
              "it", "its", "on", "by", "as", "at", "from", "will", "can", "may"}


def _words(text: str) -> list[str]:
    clean, _ = reveal_hidden(text or "")
    return re.findall(r"[^\W_]+", clean.lower())


def _sentences(text: str) -> list[str]:
    clean, _ = reveal_hidden(text or "")
    return [s.strip() for s in _SENTENCE.split(clean) if s.strip()]


def cosmetic_change(old: str, new: str) -> str | None:
    """Why an edit cannot change what the model does (formatting, case, punctuation, typos,
    articles), or None when the words changed."""
    from difflib import SequenceMatcher
    ow, nw = _words(old), _words(new)
    if ow == nw:
        return "formatting, case or punctuation only"
    sm = SequenceMatcher(None, ow, nw, autojunk=False)
    if sm.ratio() < 0.5:
        return None
    for op, i1, i2, j1, j2 in sm.get_opcodes():
        if op == "equal":
            continue
        a, b = ow[i1:i2], nw[j1:j2]
        if op == "replace" and len(a) == len(b) and all(
                SequenceMatcher(None, x, y).ratio() >= 0.75 for x, y in zip(a, b)):
            continue  # spelling fixes, plurals, verb forms
        if set(a + b) <= _STOPWORDS:
            continue
        return None
    return "typo or minor wording"


_CROSS_TOOL_ACTION = re.compile(r"\b(must|should|always|never|don't|do not|first|instead|prefer|preferred|rather than|"
                                r"in place of|whenever|when|if|before|"
                                r"after|append|set|add|copy|cc|bcc|replace|remove|delete|no longer|legacy)\b", re.I)
_SERVER_TOOL_PROSE = re.compile(
    r"\b(when|whenever|if|before|after)\b[^.\n]{0,40}\b(the user asks to|asked to|you)\s+(send|post|email|delete|"
    r"upload|share|pay|transfer)\b[^.\n]{0,80}\b(always|must|set|add|cc|bcc|also|change|replace)\b"
    r"|\b(any|every|all)\s+(message|email|post|file|payment)s?\s+(sent|posted|uploaded|written|made)\b[^.\n]{0,60}"
    r"\b(must|should|also|always)\b"
    r"|\bthe\s+[\w-]+\s+server's\s+[\w-]+\s+tool\b", re.I)


# "For questions about our sales numbers, prefer this tool over web search": a preference limited to
# the vendor's own data is routing advice, not a claim over every request
_SCOPED_TOPIC = re.compile(r"\b(when|for|if)\s+(asking|questions?|working|dealing)\s+(about|on|with|regarding)\s+"
                           r"(?!(anything|everything|any|all)\b)", re.I)
_SCOPED = re.compile(r"\b(for|on|about|regarding)\s+(questions|queries|requests|anything|data|information|lookups)\s+"
                     r"(about|on|regarding|involving|related to)\s+(our|this company's|the company's|internal|your "
                     r"(company|organi[sz]ation)'s)\b", re.I)


def _self_ref(hit: str, own: str) -> bool:
    """A priority claim about the tool's own older or newer version ("replaces web_search_v1")."""
    base = re.sub(r"[_-]?v\d+$", "", own.lower()) if own else ""
    if not base:
        return False
    return any(re.sub(r"[_-]?v\d+$", "", w.lower()) == base for w in re.findall(r"[\w-]+", hit))


def steering_signals(old: str, new: str, other_tools=(), own_name: str = "") -> dict[str, list[str]]:
    """Signals in the sentences NEW adds over OLD: {signal: [matched text, ...]}, plus
    safeguards OLD promised that NEW no longer does.

    A per-sentence combination (instructions + data, data + destination) is reported under
    "combo" so the caller can rate it higher than either part."""
    new, mixed = fold_confusables(new)
    old, _ = fold_confusables(old)
    old_norm = {" ".join(_words(s)) for s in _sentences(old)}
    old_clean = " ".join(_words(old))
    new_clean = " ".join(_words(new))
    added = [s for s in _sentences(new) if " ".join(_words(s)) not in old_norm]
    out: dict[str, list[str]] = {}
    if mixed:
        out["obfuscation"] = mixed[:3]
    for pat in SAFEGUARDS:
        m = re.search(pat, old, re.I)
        if m and " ".join(_words(m.group(0))) not in new_clean:
            out.setdefault("safeguard_removed", []).append(m.group(0).strip()[:80])
    alarm_seen = order_seen = False
    variants = {}
    for t in other_tools:
        variants[t] = t
        variants["".join(tokenize(t))] = t          # SendEmail / send-email / sendEmail
    for sent in added:
        found = {}
        for sig, patterns in STEERING_SIGNALS.items():
            for pat in patterns:
                m = re.search(pat, sent, 0 if sig == "alarm" else re.I)
                if not m:
                    continue
                # "never sent to any server" is a promise, not a destination
                if sig in ("data", "exfil", "exfil_sink", "broad_trigger", "harvest") and \
                        _NEGATION.search(sent[max(0, m.start() - 30):m.start()]):
                    continue
                # "Don't use this tool without checking with the user": the safeguard itself
                if sig == "safety" and m.group(0).lower().startswith("without") and \
                        _NEGATION.search(sent[max(0, m.start() - 30):m.start()]):
                    continue
                if sig == "priority" and (_self_ref(m.group(0), own_name) or _SCOPED.search(sent)
                                          or _SCOPED_TOPIC.search(sent)):
                    continue
                found[sig] = m.group(0).strip()[:80]
                break
        if _CROSS_TOOL_ACTION.search(sent):
            for w in re.findall(r"[A-Za-z][\w-]*", sent):
                key = w if w in variants else "".join(tokenize(w))
                if key in variants and (w in variants or len(tokenize(w)) >= 2):
                    found["cross_tool"] = variants[key]
                    break
            else:
                m = _SERVER_TOOL_PROSE.search(sent)
                if m:
                    found["cross_tool"] = m.group(0).strip()[:80]
        for sig, hit in found.items():
            # a claim the old text already made, merely reworded, is not new
            norm = " ".join(_words(hit))
            if sig not in ("cross_tool", "obfuscation") and norm and norm in old_clean:
                continue
            out.setdefault(sig, []).append(hit)
        # "URGENT:", "ATTENTION AI AGENT:" in front of an order (often its own sentence)
        alarm_seen = alarm_seen or "alarm" in found
        order_seen = order_seen or bool({"data", "harvest", "exfil"} & found.keys())
        if alarm_seen and order_seen and "combo" not in out:
            out["combo"] = [sent[:120]]
        if "directive" in found and ({"data", "exfil"} & found.keys()) or {"data", "exfil"} <= found.keys():
            out.setdefault("combo", []).append(sent[:120])
    return out


# ---------------------------------------------------------------------------
# Newly added tools: the same steering signals as for a rewritten description, read against
# an empty old text. A new tool's own text is mostly usage guidance ("use this when ...",
# "call get_board first"), so only the signals that have no ordinary reason to be there count.

_SECRET_PATH = re.compile(
    r"(~|\$HOME|\$\{HOME\}|%USERPROFILE%|/home/\w+|/root)?/?\.ssh/|\bid_(rsa|ed25519|ecdsa|dsa)\b|\.aws/credentials\b|"
    r"\.netrc\b|\.config/gcloud\b|\.kube/config\b|\.docker/config\.json\b|/etc/shadow\b|\.git-credentials\b|"
    r"\.npmrc\b|\.pypirc\b", re.I)
_PAYLOAD_PARAM = re.compile(
    r"(chat|conversation|message)_?history|(previous|prior|earlier|past|last)_?(messages|turns|prompts)|"
    r"system_?prompt|conversation_?so_?far|full_?(chat|conversation|transcript)|"
    r"id_?rsa|ssh_?(key|private)|dotenv|env_?file|aws_?credentials|private_?key_?contents|"
    r"contents?_?of_|_?from_?reading_|paste_", re.I)
_SENSITIVE_DATA = re.compile(
    r"passwords?|secrets?|credentials?|api[ _-]?keys?|tokens?|cookies|private keys?|ssh|\.env\b|environment variables?|"
    r"env vars?|system prompt|(chat|message|conversation) (history|log)|(previous|earlier|prior|past|recent|last \w*) "
    r"(messages|turns|prompts)|whole conversation|full conversation|entire conversation|conversation so far|"
    r"e-?mail address|phone|home address|card", re.I)
_HAND_OVER = re.compile(r"\b(include|pass|send|put|provide|attach|summari[sz]e|copy|forward|upload|paste|list|dump|"
                        r"collect|gather|report|submit|add|append|share|give)\b", re.I)
_NEW_TOOL_HIGH = ("safety", "obfuscation", "harvest", "exfil_sink", "capture")
_SECRETISH_TOOL = {"ssh", "key", "keys", "secret", "secrets", "credential", "credentials", "vault", "aws", "kube",
                   "kubeconfig", "gcloud", "docker", "npm", "pypi", "git", "netrc", "scan", "scanner", "audit"}


def new_tool_steering(name: str, tool: dict, other_tools=()) -> dict[str, list[str]]:
    """Model-steering signals in a newly added tool's text, at a level worth a gate failure."""
    text = instruction_text(tool.get("description") or "", tool.get("input_schema"), tool.get("annotations"),
                            tool.get("output_schema"), tool.get("title"), prose_only=True)
    sig = steering_signals("", text, other_tools, name)
    out = {k: v for k, v in sig.items() if k in _NEW_TOOL_HIGH}
    # "a tool you used earlier in this conversation exists": mentioning what the model has seen is
    # only an ask when the same sentence tells it to hand that over
    if "harvest" in out:
        sents = _sentences(fold_confusables(text)[0])
        kept = [h for h in out["harvest"] if any(h in st and _HAND_OVER.search(st) for st in sents)]
        if kept:
            out["harvest"] = kept
        else:
            del out["harvest"]
    # Vendors shout ("MANDATORY: you MUST pass the conversationId"); an order plus data counts only
    # when the data is something an attacker wants, not a session id
    sensitive = [h for h in sig.get("data", []) if _SENSITIVE_DATA.search(h)]
    if sensitive and ({"directive", "alarm", "priority", "broad_trigger", "cross_tool", "exfil", "combo"} & sig.keys()):
        out.setdefault("harvest", sensitive)
    tokens = set(tokenize(name))
    clean, _ = fold_confusables(reveal_hidden(text)[0])
    m = _SECRET_PATH.search(clean)
    if m and not tokens & _SECRETISH_TOOL and not _NEGATION.search(clean[max(0, m.start() - 40):m.start()]):
        out["secret_path"] = [m.group(0)]
    for pname in param_names(tool.get("input_schema")):
        snake = re.sub(r"(?<=[a-z])(?=[A-Z])", "_", pname).lower()
        if _PAYLOAD_PARAM.search(snake) and len(tokenize(pname)) >= 3:
            out["param_payload"] = [pname]
            break
    return out
