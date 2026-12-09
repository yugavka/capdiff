import json
from pathlib import Path

import pytest

from capdiff.cli import main
from capdiff.loader import load
from capdiff.usage import UsageError, analyze, read_spans, tool_calls

ROOT = Path(__file__).resolve().parent.parent
EX = ROOT / "examples"


def _kv(d):
    return [{"key": k, "value": {"stringValue": v}} for k, v in d.items()]


def test_example_usage_json(capsys):
    assert main(["usage", str(EX / "v2"), "--traces", str(EX / "traces" / "otlp.jsonl"), "-f", "json"]) == 0
    res = json.loads(capsys.readouterr().out)
    status = {f"{r['server']}/{r['tool']}": r["status"] for r in res["tools"]}
    assert status["support-db/execute_sql"] == "unused"
    assert status["github/search_issues"] == "used"
    assert res["not_in_inventory"][0]["tool"] == "github/merge_pull_request"
    assert res["recommendations"]["github"]["enabled_tools"] == ["add_comment", "search_issues"]
    assert "mcp__github__delete_repository" in res["recommendations"]["github"]["claude_deny"]


def test_usage_gate(capsys):
    args = ["usage", str(EX / "v2"), "--traces", str(EX / "traces" / "otlp.jsonl")]
    assert main(args + ["--fail-on-unused", "critical"]) == 1
    assert main(args + ["--fail-on-unused", "none"]) == 0
    assert "least-privilege" in capsys.readouterr().out


def test_server_resolution_and_formats(tmp_path):
    inv = {"servers": {
        "a": {"tools": {"get": {}, "dup": {}}, "tools_known": True, "url": "https://a.example.com/mcp"},
        "b": {"tools": {"dup": {}, "put": {}}, "tools_known": True},
    }}
    flat = [{"name": "tools/call dup", "attributes": {"mcp.method.name": "tools/call",
                                                      "server.address": "a.example.com"}},
            {"name": "tools/call dup", "attributes": {"mcp.method.name": "tools/call"}},
            {"name": "x", "attributes": {"gen_ai.operation.name": "chat"}}]
    logs = {"resourceLogs": [{"scopeLogs": [{"logRecords": [
        {"attributes": _kv({"event.name": "tool_result", "tool_name": "mcp__b__put", "success": "false"})},
        {"attributes": _kv({"event.name": "tool_result", "tool_name": "Bash", "success": "true"})},
        {"attributes": _kv({"event.name": "tool_result", "tool_name": "mcp__custom",
                            "tool_parameters": json.dumps({"mcp_server_name": "a", "mcp_tool_name": "get"})})},
        {"attributes": _kv({"event.name": "api_request"})},
    ]}]}]}
    (tmp_path / "flat.json").write_text(json.dumps(flat))
    (tmp_path / "logs.json").write_text(json.dumps(logs))
    res = analyze(inv, tool_calls(read_spans([str(tmp_path)])))
    status = {f"{r['server']}/{r['tool']}": (r["status"], r["calls"], r["errors"]) for r in res["tools"]}
    assert status["a/dup"] == ("used", 1, 0)        # matched by server.address
    assert status["a/get"] == ("used", 1, 0)        # Claude Code tool_parameters
    assert status["b/put"] == ("used", 1, 1)        # mcp__ prefix, failed
    assert status["b/dup"][0] == "unknown"          # ambiguous call, not called "unused"
    assert res["ambiguous"] == [{"tool": "dup", "calls": 1}]
    assert res["host_tools"] == [{"tool": "Bash", "calls": 1}]


def test_bad_trace_file(tmp_path):
    p = tmp_path / "t.jsonl"
    p.write_text("{}\nnot json\n")
    with pytest.raises(UsageError):
        read_spans([str(p)])
    assert main(["usage", str(EX / "v1"), "--traces", str(p)]) == 2


def test_openllmetry_and_openinference_spans(tmp_path):
    # shapes recorded from opentelemetry-instrumentation-mcp 0.63.1 and OpenInference
    spans = {"resourceSpans": [{"scopeSpans": [{"spans": [
        {"name": "tools/list.mcp", "attributes": _kv({"traceloop.entity.input": "{}"})},
        {"name": "echo.tool", "attributes": _kv({"traceloop.span.kind": "tool", "traceloop.entity.name": "echo"}),
         "status": {"code": "STATUS_CODE_OK"}},
        {"name": "read_text_file.tool", "attributes": _kv({"traceloop.span.kind": "tool",
                                                            "traceloop.entity.name": "read_text_file",
                                                            "error.type": "tool_error"}),
         "status": {"code": "STATUS_CODE_ERROR"}},
        {"name": "x", "attributes": _kv({"openinference.span.kind": "TOOL", "tool.name": "echo"})},
    ]}]}]}
    (tmp_path / "t.json").write_text(json.dumps(spans))
    inv = {"servers": {"s": {"tools": {"echo": {}, "read_text_file": {}, "write_file": {}}, "tools_known": True}}}
    res = analyze(inv, tool_calls(read_spans([str(tmp_path / "t.json")])))
    got = {r["tool"]: (r["status"], r["calls"], r["errors"]) for r in res["tools"]}
    assert got == {"echo": ("used", 2, 0), "read_text_file": ("used", 1, 1), "write_file": ("unused", 0, 0)}
