"""Sticky pull request comment: rendering and the GitHub API upsert (fake server)."""

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from capdiff import ghcomment
from capdiff.cli import main
from capdiff.report import PR_COMMENT_CLEAN, PR_COMMENT_MARKER

GH = {"mcpServers": {"gh": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-github@1.2.3"]}}}
WIDE = {"mcpServers": {
    "gh": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-github"]},
    "fs": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem@1.0.0", "/"]},
}}


def _write(p, data):
    p.write_text(json.dumps(data))
    return str(p)


@pytest.fixture
def configs(tmp_path):
    return _write(tmp_path / "old.json", GH), _write(tmp_path / "new.json", WIDE)


def test_comment_lists_top_findings_and_accept_snippet(tmp_path, configs):
    old, new = configs
    out = tmp_path / "c.md"
    code = main(["diff", old, new, "--pr-comment", str(out), "--report-url", "https://example.test/run/1",
                 "--commit", "abcdef1234567"])
    body = out.read_text()
    assert code == 1
    assert body.startswith(PR_COMMENT_MARKER) and PR_COMMENT_CLEAN not in body
    assert "❌" in body and "widens what the agent can do" in body
    assert "| | Where | Change |" in body and "`fs`" in body
    assert "[Full report](https://example.test/run/1)" in body
    assert "[[accept]]" in body and 'id = "' in body
    assert "commit abcdef1" in body
    assert len(body) < 6000


def test_comment_for_clean_diff_is_marked_clean(tmp_path, configs):
    old, _ = configs
    out = tmp_path / "c.md"
    assert main(["diff", old, old, "--pr-comment", str(out)]) == 0
    body = out.read_text()
    assert PR_COMMENT_CLEAN in body and "✅" in body and "[[accept]]" not in body


def test_comment_caps_rows(tmp_path):
    from capdiff.diff import Finding
    from capdiff.report import pr_comment_markdown
    findings = [Finding("high", "tool_added", "s", f"new tool t{i}", tool=f"t{i}") for i in range(30)]
    body = pr_comment_markdown(findings, [], "high", report_url="https://x.test")
    assert body.count("| 🟠 high |") == 8
    assert "…and 22 more in the [full report](https://x.test)." in body
    assert "10 more ids" in body


def test_below_gate_comment_is_a_warning_not_a_failure(tmp_path, configs):
    old, new = configs
    out = tmp_path / "c.md"
    assert main(["diff", old, new, "--fail-on", "none", "--pr-comment", str(out)]) == 0
    assert out.read_text().splitlines()[1].startswith("⚠️")


# --------------------------------------------------------------------------- posting


class FakeGitHub:
    def __init__(self, comments=None, status=None):
        self.comments = list(comments or [])
        self.status = status
        self.calls = []

    def __enter__(self):
        fake = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _send(self, code, obj):
                raw = json.dumps(obj).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def _body(self):
                n = int(self.headers.get("Content-Length") or 0)
                return json.loads(self.rfile.read(n)) if n else None

            def handle_one(self):
                body = self._body()
                fake.calls.append((self.command, self.path, body, self.headers.get("Authorization")))
                if fake.status:
                    return self._send(fake.status, {"message": "Resource not accessible by integration"})
                if self.command == "GET":
                    page = int(self.path.rsplit("page=", 1)[1])
                    return self._send(200, fake.comments[(page - 1) * 100: page * 100])
                if self.command == "POST":
                    c = {"id": 1000 + len(fake.comments), "body": body["body"]}
                    fake.comments.append(c)
                    return self._send(201, c)
                if self.command == "PATCH":
                    cid = int(self.path.rsplit("/", 1)[1])
                    for c in fake.comments:
                        if c["id"] == cid:
                            c["body"] = body["body"]
                    return self._send(200, {"id": cid})

            do_GET = do_POST = do_PATCH = handle_one

        self.server = HTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.api = f"http://127.0.0.1:{self.server.server_port}"
        return self

    def __exit__(self, *a):
        self.server.shutdown()


def _env(tmp_path, api, event=None):
    ev = tmp_path / "event.json"
    ev.write_text(json.dumps(event if event is not None else {"pull_request": {"number": 7}}))
    return {"GITHUB_TOKEN": "t0k", "GITHUB_REPOSITORY": "o/r", "GITHUB_EVENT_PATH": str(ev),
            "GITHUB_API_URL": api}


def _body(tmp_path, clean=False, text="finding"):
    p = tmp_path / "c.md"
    p.write_text(PR_COMMENT_MARKER + ("\n" + PR_COMMENT_CLEAN if clean else "") + "\n" + text + "\n")
    return str(p)


def test_creates_then_updates_same_comment(tmp_path, capsys):
    others = [{"id": i, "body": "unrelated"} for i in range(150)]   # forces a second page
    with FakeGitHub(others) as gh:
        env = _env(tmp_path, gh.api)
        assert ghcomment.main([_body(tmp_path, text="v1")], env) == 0
        assert ghcomment.main([_body(tmp_path, text="v2")], env) == 0
        assert ghcomment.main([_body(tmp_path, text="v2")], env) == 0
    mine = [c for c in gh.comments if PR_COMMENT_MARKER in c["body"]]
    assert len(mine) == 1 and "v2" in mine[0]["body"]
    assert [m for m, *_ in gh.calls].count("POST") == 1
    assert [m for m, *_ in gh.calls].count("PATCH") == 1
    assert all(auth == "Bearer t0k" for *_, auth in gh.calls)
    assert "/repos/o/r/issues/7/comments" in gh.calls[0][1]
    out = capsys.readouterr().out
    assert "created" in out and "updated" in out and "unchanged" in out


def test_clean_result_does_not_start_a_comment(tmp_path, capsys):
    with FakeGitHub() as gh:
        assert ghcomment.main([_body(tmp_path, clean=True)], _env(tmp_path, gh.api)) == 0
    assert gh.comments == [] and "no comment posted" in capsys.readouterr().out


def test_clean_result_updates_existing_comment(tmp_path):
    with FakeGitHub([{"id": 5, "body": PR_COMMENT_MARKER + "\nold finding"}]) as gh:
        assert ghcomment.main([_body(tmp_path, clean=True, text="all good")], _env(tmp_path, gh.api)) == 0
    assert "all good" in gh.comments[0]["body"]


def test_always_posts_clean_result(tmp_path):
    with FakeGitHub() as gh:
        assert ghcomment.main([_body(tmp_path, clean=True), "--always"], _env(tmp_path, gh.api)) == 0
    assert len(gh.comments) == 1


def test_read_only_token_warns_and_exits_zero(tmp_path, capsys):
    with FakeGitHub(status=403) as gh:
        assert ghcomment.main([_body(tmp_path)], _env(tmp_path, gh.api)) == 0
    out = capsys.readouterr().out
    assert out.startswith("::warning") and "forks" in out and "pull-requests: write" in out


def test_not_a_pull_request_does_nothing(tmp_path, capsys):
    with FakeGitHub() as gh:
        assert ghcomment.main([_body(tmp_path)], _env(tmp_path, gh.api, event={"ref": "refs/heads/main"})) == 0
    assert gh.calls == [] and "not a pull request" in capsys.readouterr().out


def test_missing_comment_file_warns(tmp_path, capsys):
    assert ghcomment.main([str(tmp_path / "nope.md")], {}) == 0
    assert "::warning" in capsys.readouterr().out


def test_unreachable_api_warns(tmp_path, capsys):
    env = _env(tmp_path, "http://127.0.0.1:9")
    assert ghcomment.main([_body(tmp_path)], env) == 0
    assert "::warning" in capsys.readouterr().out


def test_init_workflow_can_comment(tmp_path):
    from capdiff.init import WORKFLOW_TEMPLATE
    assert "pull-requests: write" in WORKFLOW_TEMPLATE
