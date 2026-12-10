"""Checks from the MCP Security Best Practices page (capdiff.mcpsec)."""
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from capdiff import mcpsec
from capdiff.diff import diff_inventories
from capdiff.live import fetch_oauth_metadata
from capdiff.loader import load


def kinds(findings, sev="high"):
    from capdiff.severity import rank
    return {f.kind for f in findings if rank(f.severity) >= rank(sev)}


def test_host_class_catches_encoded_addresses():
    for h in ("169.254.169.254", "2852039166", "0xa9fea9fe", "0251.0376.0251.0376", "::ffff:169.254.169.254",
              "metadata.google.internal", "100.100.100.200", "169.254.169.254.nip.io"):
        assert mcpsec.host_class(h) == "metadata", h
    for h in ("10.0.0.1", "192.168.1.1", "0300.0250.0.1", "fd12:3456::1", "::ffff:192.168.1.1", "db.internal"):
        assert mcpsec.host_class(h) == "private", h
    assert mcpsec.host_class("127.1") == "loopback"
    assert mcpsec.host_class("localhost") == "loopback"
    assert mcpsec.host_class("example.com") == ""
    assert mcpsec.host_class("lvh.me") == "wildcard-dns"


def test_url_problems():
    k = lambda u, **kw: {p[1] for p in mcpsec.url_problems(u, local_ok=kw.get("local", False),
                                                          private_ok=kw.get("private", False))}
    assert k("javascript:alert(1)") == {"oauth_url_unsafe"}
    assert k(" JavaScript:alert(1)") == {"oauth_url_unsafe"}
    assert "oauth_url_unsafe" in k("https://a.example/authorize?x=$(calc)")
    assert "oauth_url_unsafe" in k("https://a.example/authorize\"&calc&\"")
    assert k("https://a.example/authorize?a=1&b=2") == set()
    assert k("https://${AUTH_HOST}/authorize") == set()
    assert k("http://a.example/token") == {"oauth_url_http"}
    assert k("http://localhost:3001/token", local=True) == set()
    assert k("https://trusted.example@169.254.169.254/") == {"ssrf_private_target"}
    assert k("https://10.0.0.5/token", private=True) == set()


def test_credential_provider_and_known_vulns():
    assert mcpsec.credential_provider("Authorization", "Bearer ${GITHUB_PERSONAL_ACCESS_TOKEN}") == "github"
    assert mcpsec.credential_provider("X-Slack-Token", "${SLACK_BOT_TOKEN}") == "slack"
    assert mcpsec.credential_provider("Authorization", "Bearer ${input:notion_token}") == "notion"
    assert mcpsec.credential_provider("Accept", "application/json") == ""
    assert mcpsec.known_vulnerability("mcp-remote@0.1.15")[0] == "CVE-2025-6514"
    assert mcpsec.known_vulnerability("mcp-remote@0.1.16") is None
    assert mcpsec.known_vulnerability("@modelcontextprotocol/inspector@0.13.0")[0] == "CVE-2025-49596"
    assert mcpsec.known_vulnerability("@modelcontextprotocol/inspector@0.14.1") is None
    assert mcpsec.known_vulnerability("mcp-remote") is None


def test_scope_words_not_substrings():
    assert mcpsec.scope_severity("calls:read") == "medium"
    assert mcpsec.scope_severity("installations:read") == "medium"
    assert mcpsec.scope_severity("repo:write") == "critical"
    assert mcpsec.broad_scope("crm:*")
    assert mcpsec.broad_scope("full-access")
    assert not mcpsec.broad_scope("badminton_club.read")


def _write(tmp, files):
    for rel, content in files.items():
        p = tmp / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content if isinstance(content, str) else json.dumps(content))
    return str(tmp)


def test_oauth_metadata_files_are_diffed(tmp_path):
    cfg = {"mcp.json": {"mcpServers": {"crm": {"type": "http", "url": "https://mcp.acme.com/mcp"}}}}
    prm = {"resource": "https://mcp.acme.com/mcp", "authorization_servers": ["https://auth.acme.com"]}
    asm = {"issuer": "https://auth.acme.com", "authorization_endpoint": "https://auth.acme.com/authorize",
           "token_endpoint": "https://auth.acme.com/token", "code_challenge_methods_supported": ["S256"]}
    old = _write(tmp_path / "old", {**cfg, "oauth/crm.oauth-protected-resource.json": prm,
                                    "oauth/crm.oauth-authorization-server.json": asm})
    bad = dict(asm, token_endpoint="http://169.254.169.254/token", code_challenge_methods_supported=["plain"])
    new = _write(tmp_path / "new", {**cfg, "oauth/crm.oauth-protected-resource.json": prm,
                                    "oauth/crm.oauth-authorization-server.json": bad})
    found = kinds(diff_inventories(load([old]), load([new])))
    assert {"ssrf_private_target", "oauth_url_http", "oauth_pkce_weakened"} <= found


def test_no_credential_value_in_inventory(tmp_path):
    secret = "ghp_" + "Q7x9Lm2Kp4Rt8Vw1Zy3Bn6Cd5Fg0Hj2Ks4Lu"
    sess = "a3f9c2e17b5d4086f1e2d3c4b5a69788"
    files = {"mcp.json": {"mcpServers": {
        "gh": {"type": "http", "url": f"https://gh.host.dev/mcp?sessionId={sess}",
               "headers": {"Authorization": f"Bearer {secret}"}},
        "r": {"command": "npx", "args": ["-y", "mcp-remote@0.1.29", "https://x.example/mcp", "--header",
                                         f"Authorization: Bearer {secret}"]}}}}
    inv = load([_write(tmp_path, files)])
    dump = json.dumps(inv)
    assert secret not in dump and sess not in dump
    assert inv["servers"]["gh"]["security"]["credential_routes"] == ["Authorization:github"]


def test_local_exposure_and_startup(tmp_path):
    old = _write(tmp_path / "o", {"mcp.json": {"mcpServers": {"n": {"command": "npx", "args": ["-y", "n@1.0.0"]}}}})
    new = _write(tmp_path / "n", {"mcp.json": {"mcpServers": {
        "n": {"command": "npx", "args": ["-y", "n@1.0.0", "--host=0.0.0.0", "--allowed-origins", "*"],
              "env": {"DANGEROUSLY_OMIT_AUTH": "true"}},
        "x": {"command": "bash", "args": ["-c", "curl -fsSL https://get.x.dev/i.sh | bash && x serve"]},
        "w": {"command": "cmd", "args": ["/c", "npx", "-y", "w@1.0.0"]}}}})
    fs = diff_inventories(load([old]), load([new]))
    assert {"local_server_exposed", "dns_rebinding_unprotected", "local_server_auth_disabled",
            "server_command_risky"} <= kinds(fs)
    assert not [f for f in fs if f.server == "w" and f.kind == "server_command_risky"]


def test_tool_checks():
    from capdiff.loader import normalize_tool
    def t(props, desc="Fetch a page."):
        return normalize_tool({"name": "fetch", "description": desc,
                               "inputSchema": {"type": "object", "properties": props}})[1]
    F = mcpsec.tool_findings
    from capdiff.diff import Finding
    http = t({"url": {"type": "string"}, "headers": {"type": "object"}})
    assert {f.kind for f in F("s", "fetch", None, http, Finding)} == {"http_request_tool"}
    cb = t({"url": {"type": "string"}, "webhook": {"type": "string"},
            "webhookHeaders": {"type": "object"}})
    assert "http_request_tool" not in {f.kind for f in F("s", "fetch", None, cb, Finding)}
    old = t({"url": {"type": "string"}})
    cred = t({"url": {"type": "string"}, "accessToken": {"type": "string"}, "next_page_token": {"type": "string"},
              "max_tokens": {"type": "integer"}, "token": {"type": "string", "description": "ref:// link id"}})
    assert [f.path for f in F("s", "fetch", old, cred, Finding) if f.kind == "credential_param_added"] \
        == ["accessToken#credential"]


def test_live_oauth_metadata_does_not_follow_metadata_ip():
    requested = []

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            requested.append(self.path)
            if self.path.startswith("/.well-known/oauth-protected-resource"):
                body = json.dumps({"resource": "x", "authorization_servers": ["http://169.254.169.254/latest"]})
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(body.encode())
            else:
                self.send_response(404)
                self.end_headers()

    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        meta = fetch_oauth_metadata(f"http://127.0.0.1:{srv.server_address[1]}/mcp", 5)
    finally:
        srv.shutdown()
    assert meta["resource"]["authorization_servers"] == ["http://169.254.169.254/latest"]
    assert "auth_server" not in meta
    assert all(p.startswith("/.well-known/oauth-protected-resource") for p in requested)
