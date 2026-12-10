"""Toxic-flow analysis: can the agent be steered into leaking private data?

A prompt-injection leak needs three things available to the same agent:

  * an **untrusted input**: a tool that brings third-party text into the
    context (web pages, emails, issues, chat messages, tickets);
  * **private data**: a tool that reads things the attacker should not see
    (files, databases, secrets, an authenticated SaaS account);
  * an **exfiltration sink**: a tool that can send data out (arbitrary URLs,
    messages, public comments) or run code.

Each tool gets zero or more of these roles from its capability categories,
name and parameters. When all three roles are present (in any servers), the
agent has a toxic flow.
"""

from __future__ import annotations

from .classify import stores_definition, tokenize, top_level_params

ROLES = ("untrusted_input", "private_data", "exfil_sink")
ROLE_SHORT = {
    "untrusted_input": "untrusted input",
    "private_data": "private data",
    "exfil_sink": "exfiltration sink",
}
ROLE_LABELS = {
    "untrusted_input": "reads untrusted third-party content",
    "private_data": "reads private data",
    "exfil_sink": "can send data out",
}

_UNTRUSTED_NOUNS = {"email", "emails", "mail", "inbox", "message", "messages", "issue", "issues",
                    "comment", "comments", "ticket", "tickets", "thread", "threads", "page",
                    "pages", "web", "website", "url", "html", "feed", "rss", "post", "posts",
                    "review", "reviews", "chat", "channel", "conversation", "pr", "pull",
                    "transcript", "youtube", "news", "browser", "document", "documents", "doc",
                    "docs", "search", "console", "network", "attachment", "attachments"}
_PRIVATE_NOUNS = {"file", "files", "repo", "repository", "repositories", "secret", "secrets",
                  "database", "db", "sql", "customer", "customers", "user", "users", "record",
                  "records", "table", "tables", "document", "documents", "page", "pages",
                  "issue", "issues", "invoice", "invoices", "contact", "contacts", "deal",
                  "deals", "env", "credential", "credentials", "memory", "entities", "notes",
                  "project", "projects", "workspace", "drive", "folder", "bucket", "object",
                  "query", "collection", "account", "accounts", "log", "logs", "event", "events"}
# records that are private whoever hosts them: reading them is private data even when the
# server carries no credential in the config (OAuth, a remote session, a local database)
_ALWAYS_PRIVATE = {"customer", "customers", "contact", "contacts", "invoice", "invoices", "deal", "deals",
                   "secret", "secrets", "credential", "credentials", "patient", "patients", "employee",
                   "employees", "payroll", "salary", "salaries", "vault", "password", "passwords", "crm"}
# a write that reaches a caller-chosen person is a way out even without a URL
_ADDRESSEE_PARAMS = {"to", "recipient", "recipients", "attendees", "attendee", "invitees", "invitee", "guests",
                     "cc", "bcc", "email", "emails", "participants"}
_SINK_PARAMS = {"url", "uri", "endpoint", "webhook", "webhook_url", "callback_url", "host",
                "to", "recipient", "recipients", "email", "channel", "channel_id"}
_PUBLIC_WRITE_NOUNS = {"comment", "issue", "post", "gist", "pr", "pull", "page", "message",
                       "tweet", "review", "release", "discussion"}
_READ_VERBS = {"get", "list", "read", "search", "find", "view", "fetch", "query", "retrieve",
               "describe", "show", "lookup", "browse", "navigate", "scrape", "crawl", "download",
               "snapshot", "open"}


def tool_roles(name: str, tool: dict, server: dict) -> dict[str, str]:
    """Return {role: reason} for one tool."""
    cats = set((tool.get("risk") or {}).get("categories") or {})
    tokens = set(tokenize(name))
    params = top_level_params(tool.get("input_schema"))
    authenticated = bool(server.get("secret_env_keys") or server.get("secret_header_keys")
                         or server.get("scopes"))
    reads = "read" in cats or bool(tokens & _READ_VERBS)
    url_params = {p for p in params if p.lower().endswith(("url", "uri")) or p.lower() == "href"}
    if stores_definition(name, tool.get("description") or ""):
        url_params = set()  # "Creates a request in a collection": the URL is saved, not requested
    reads_local = bool(cats & {"filesystem", "database"})
    roles: dict[str, str] = {}

    if "exec" in cats:
        roles["private_data"] = "runs code"
        roles["exfil_sink"] = "runs code"
    risk_cats = (tool.get("risk") or {}).get("categories") or {}
    real_network = any(not e.startswith("annotation:") for e in risk_cats.get("network", []))
    if real_network and (reads or not cats - {"network", "read"}):
        roles["untrusted_input"] = "fetches external content"
    elif reads and tokens & _UNTRUSTED_NOUNS:
        roles["untrusted_input"] = "reads " + ", ".join(sorted(tokens & _UNTRUSTED_NOUNS))

    if cats & {"filesystem", "database", "secrets"} and reads:
        roles.setdefault("private_data", "reads " + ", ".join(sorted(cats & {"filesystem", "database", "secrets"})))
    elif reads and authenticated and tokens & _PRIVATE_NOUNS:
        roles.setdefault("private_data", "reads an authenticated account")
    elif reads and tokens & _ALWAYS_PRIVATE:
        roles.setdefault("private_data", "reads " + ", ".join(sorted(tokens & _ALWAYS_PRIVATE)))

    if "messaging" in cats:
        roles.setdefault("exfil_sink", "sends messages")
    elif (params & _SINK_PARAMS or url_params) and real_network:
        roles.setdefault("exfil_sink", "takes a destination: "
                         + ", ".join(sorted((params & _SINK_PARAMS) | url_params)))
    elif url_params and not reads_local:
        # any request to an attacker-chosen URL leaks data in the URL itself (image/markdown exfil)
        roles.setdefault("exfil_sink", "requests a caller-chosen URL: " + ", ".join(sorted(url_params)))
    elif "write" in cats and {p.lower() for p in params} & _ADDRESSEE_PARAMS and not tokens & _READ_VERBS:
        roles.setdefault("exfil_sink", "sends to a caller-chosen address: "
                         + ", ".join(sorted({p.lower() for p in params} & _ADDRESSEE_PARAMS)))
    elif "write" in cats and tokens & _PUBLIC_WRITE_NOUNS:
        roles.setdefault("exfil_sink", "publishes " + ", ".join(sorted(tokens & _PUBLIC_WRITE_NOUNS)))
    return roles


def analyze(inv: dict) -> dict:
    """Roles of every tool plus whether the full trifecta is present."""
    by_role: dict[str, list[dict]] = {r: [] for r in ROLES}
    for sname, srv in (inv.get("servers") or {}).items():
        if srv.get("disabled"):
            continue
        for tname, tool in (srv.get("tools") or {}).items():
            for role, why in tool_roles(tname, tool, srv).items():
                by_role[role].append({"server": sname, "tool": tname, "why": why})
    complete = all(by_role[r] for r in ROLES)
    return {"toxic_flow": complete, "roles": by_role}


def example_path(analysis: dict) -> str:
    """One short human-readable example of the flow, using distinct tools when possible."""
    used, parts = set(), []
    for role in ROLES:
        items = analysis["roles"][role]
        if not items:
            return ""
        pick = next((i for i in items if (i["server"], i["tool"]) not in used), items[0])
        used.add((pick["server"], pick["tool"]))
        parts.append(f"{pick['server']}/{pick['tool']}")
    return " -> ".join(parts)
