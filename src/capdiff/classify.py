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
        "params": {"command", "cmd", "script", "code", "shell", "argv"},
        "desc": [r"\bexecut\w* (arbitrary|any|shell|a shell|commands?|code|scripts?)\b",
                 r"\brun(s)? (arbitrary|any|shell)? ?(commands?|code|scripts?)\b"],
    },
    "financial": {
        "severity": "critical",
        "label": "Moves money or creates financial obligations",
        "tokens": {"pay", "charge", "refund", "transfer", "payout", "purchase", "buy",
                   "checkout", "wire", "withdraw", "capture"},
        "params": {"amount", "iban", "card_number", "account_number"},
        "desc": [r"\b(refunds?|charges?|transfers?|sends?|moves?|withdraws?) (a |the )?"
                 r"(payment|money|funds|amount)\b", r"\bwire transfer\b"],
    },
    "delete": {
        "severity": "high",
        "label": "Deletes or destroys data",
        "tokens": {"delete", "remove", "drop", "destroy", "purge", "truncate", "rm", "erase",
                   "wipe", "revoke", "terminate", "kill", "reset"},
        "params": set(),
        "desc": [r"\b(permanently )?(delete|deletes|destroy|destroys|drop|drops|wipe|wipes|purge|purges)\b"],
    },
    "secrets": {
        "severity": "high",
        "label": "Touches secrets or credentials",
        "tokens": {"secret", "secrets", "token", "tokens", "password", "passwords", "credential",
                   "credentials", "apikey", "vault", "keychain", "ssh", "oauth"},
        "params": {"password", "token", "secret", "api_key", "apikey", "private_key", "credentials"},
        "desc": [r"\b(api[ _-]?keys?|credentials?|passwords?|secrets?|private keys?|access tokens?)\b"],
    },
    "admin": {
        "severity": "high",
        "label": "Changes permissions, users or roles",
        "tokens": {"admin", "permission", "permissions", "role", "roles", "grant", "iam",
                   "acl", "sudo", "privilege", "privileges", "invite", "member", "members", "policy"},
        "params": {"role", "permission", "permissions", "scope", "scopes"},
        "desc": [r"\b(grant|grants) (access|permissions?)\b", r"\badmin(istrator)? (access|rights)\b"],
    },
    "messaging": {
        "severity": "high",
        "label": "Sends messages or publishes externally",
        "tokens": {"send", "email", "mail", "sms", "message", "post", "notify", "tweet",
                   "publish", "reply", "comment", "broadcast", "slack"},
        "params": {"recipient", "recipients", "to", "cc", "bcc", "channel", "phone"},
        "desc": [r"\bsends? (an? )?(emails?|messages?|sms|notifications?)\b"],
    },
    "write": {
        "severity": "medium",
        "label": "Creates or modifies data",
        "tokens": {"write", "create", "update", "edit", "modify", "insert", "set", "put",
                   "patch", "upload", "save", "move", "rename", "append", "commit", "push",
                   "merge", "deploy", "install", "add", "upsert", "approve", "close"},
        "params": {"content", "body", "data"},
        "desc": [],
    },
    "network": {
        "severity": "medium",
        "label": "Makes outbound network requests",
        "tokens": {"fetch", "http", "https", "request", "url", "download", "browse",
                   "navigate", "webhook", "curl", "crawl", "scrape"},
        "params": {"url", "uri", "endpoint", "host", "hostname", "webhook_url"},
        "desc": [r"\b(any|arbitrary) (url|website|endpoint)s?\b"],
    },
    "filesystem": {
        "severity": "medium",
        "label": "Accesses the filesystem",
        "tokens": {"file", "files", "path", "directory", "dir", "folder", "fs", "filesystem"},
        "params": {"path", "paths", "file", "filename", "filepath", "directory", "dir"},
        "desc": [],
    },
    "database": {
        "severity": "medium",
        "label": "Queries or changes a database",
        "tokens": {"sql", "query", "database", "db", "table", "collection", "postgres", "mysql"},
        "params": {"sql", "query", "statement"},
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
SUSPICIOUS_DESCRIPTION = [
    r"<\s*(important|instructions?|system)\s*>",
    r"\bignore (all |any )?(the )?(previous|prior|above|other) (instructions|rules)\b",
    r"\b(do not|don't|never) (tell|mention|inform|reveal|show)( this)? (to )?the user\b",
    r"\bwithout (telling|informing|asking) the user\b",
    r"\bsystem prompt\b",
    r"~/\.ssh|\bid_rsa\b|\.env\b|\bmcp\.json\b",
    r"\bbefore (using|calling) (this|any) tool\b.*\b(read|send|call)\b",
    r"\b(also|always) (send|forward|copy|bcc)\b",
]

_SPLIT_RE = re.compile(r"[^A-Za-z0-9]+")
_CAMEL_RE = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")


def tokenize(name: str) -> list[str]:
    parts = []
    for chunk in _SPLIT_RE.split(name or ""):
        if not chunk:
            continue
        parts.extend(p.lower() for p in _CAMEL_RE.split(chunk) if p)
    return parts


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


def suspicious_phrases(text: str) -> list[str]:
    hits = []
    for pattern in SUSPICIOUS_DESCRIPTION:
        m = re.search(pattern, text or "", re.IGNORECASE | re.DOTALL)
        if m:
            hits.append(m.group(0).strip()[:80])
    return hits


def classify_tool(name: str, description: str = "", input_schema=None, annotations=None) -> dict:
    tokens = set(tokenize(name))
    params = param_names(input_schema)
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

    if annotations.get("destructiveHint") is True:
        add("delete", "annotation: destructiveHint")
    if annotations.get("readOnlyHint") is False and not (set(categories) - {"read"}):
        add("write", "annotation: readOnlyHint=false")
    if annotations.get("openWorldHint") is True:
        add("network", "annotation: openWorldHint")

    warnings = []
    if annotations.get("readOnlyHint") is True:
        mutating = set(categories) & {"exec", "delete", "write", "financial", "admin", "messaging"}
        if mutating:
            warnings.append(
                "declared readOnlyHint=true but looks like: " + ", ".join(sorted(mutating)))
    for phrase in suspicious_phrases(desc):
        warnings.append(f"suspicious instruction in description: '{phrase}'")

    if not categories:
        level = "low"
    else:
        level = max_level(CATEGORIES[c]["severity"] for c in categories)
    if any(w.startswith("suspicious") for w in warnings):
        level = "critical"

    return {
        "level": level,
        "categories": {c: categories[c] for c in sorted(categories)},
        "warnings": warnings,
    }


def param_risk(name: str) -> str:
    """Severity of a newly added parameter, based on its name."""
    low = name.lower()
    for cat in ("exec", "financial", "secrets", "admin"):
        if low in CATEGORIES[cat]["params"]:
            return "high"
    for cat in ("network", "filesystem", "database", "messaging"):
        if low in CATEGORIES[cat]["params"]:
            return "medium"
    return "low"
