"""MCP server: protocol handshake, tool listing, read-only tool calls, citation checks, audit."""
from __future__ import annotations

import io
import json
from pathlib import Path

from sleuthsoc.context.store import ContextStore
from sleuthsoc.mcp.server import McpServer, serve
from sleuthsoc.tools.audit import verify_audit_file

ROOT = Path(__file__).resolve().parents[1]


def _server(telemetry_db, tmp_path) -> McpServer:
    return McpServer(db_path=telemetry_db, context=ContextStore.from_dir(ROOT / "data" / "context"),
                     audit_path=tmp_path / "audit.jsonl")


def _call(server, name, arguments, msg_id=1):
    return server.handle({"jsonrpc": "2.0", "id": msg_id, "method": "tools/call",
                          "params": {"name": name, "arguments": arguments}})["result"]


def test_handshake_and_listing(telemetry_db, tmp_path):
    server = _server(telemetry_db, tmp_path)
    init = server.handle({"jsonrpc": "2.0", "id": 1, "method": "initialize",
                          "params": {"protocolVersion": "2025-03-26", "capabilities": {}}})
    assert init["result"]["protocolVersion"] == "2025-03-26"
    assert "untrusted" in init["result"]["instructions"]
    assert server.handle({"jsonrpc": "2.0", "method": "notifications/initialized"}) is None
    names = {t["name"] for t in server.handle({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})["result"]["tools"]}
    assert {"search_auth_events", "get_process_tree", "lookup_asset", "check_allowlist", "check_citations", "get_record"} <= names
    err = server.handle({"jsonrpc": "2.0", "id": 3, "method": "resources/write"})
    assert err["error"]["code"] == -32601


def test_tool_calls_are_wrapped_and_audited(telemetry_db, tmp_path):
    server = _server(telemetry_db, tmp_path)
    res = _call(server, "search_auth_events", {"user_id": "U22", "start_utc": "2026-11-22T00:00:00Z",
                                               "end_utc": "2026-11-22T03:00:00Z"})
    assert not res["isError"] and "UNTRUSTED TOOL DATA" in res["content"][0]["text"]
    assert {r["event_id"] for r in res["structuredContent"]["rows"]} == {"a-101", "a-102"}
    bad = _call(server, "search_auth_events", {"user_id": "U22"})
    assert bad["isError"]
    ctx = _call(server, "get_record", {"record_id": "ctx:asset:W05"})
    assert ctx["structuredContent"]["result"]["record"]["role"] == "admin workstation"
    assert _call(server, "get_record", {"record_id": "nope"})["isError"]
    ok, head = verify_audit_file(tmp_path / "audit.jsonl")
    assert ok and len((tmp_path / "audit.jsonl").read_text().splitlines()) == 4


def test_check_citations_runs_the_verifier(telemetry_db, tmp_path):
    server = _server(telemetry_db, tmp_path)
    res = _call(server, "check_citations", {"claims": [
        {"text": "U22 logged on to W05 from 10.0.5.10", "cited_record_ids": ["a-101"],
         "subject": "U22", "object": "W05", "attributes": {"src_ip": "10.0.5.10"}},
        {"text": "U22 logged on from 6.6.6.6", "cited_record_ids": ["a-101"], "attributes": {"src_ip": "6.6.6.6"}},
        {"text": "made up", "cited_record_ids": ["a-999"]},
    ]})["structuredContent"]["result"]
    assert [c["verified"] for c in res["claims"]] == [True, False, False]
    assert res["missing_records"] == ["a-999"] and res["verified"] == 1


def test_stdio_loop(telemetry_db, tmp_path):
    server = _server(telemetry_db, tmp_path)
    stdin = io.StringIO(
        json.dumps({"jsonrpc": "2.0", "id": 1, "method": "ping"}) + "\n"
        + json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}) + "\n"
        + "not json\n"
    )
    stdout = io.StringIO()
    serve(server, stdin, stdout)
    lines = [json.loads(x) for x in stdout.getvalue().splitlines()]
    assert lines[0] == {"jsonrpc": "2.0", "id": 1, "result": {}}
    assert lines[1]["error"]["code"] == -32700 and len(lines) == 2
