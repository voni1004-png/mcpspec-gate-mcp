"""Real MCP stdio client-server end-to-end tests and CLI tests for mcpspec-gate-mcp."""

from __future__ import annotations

import asyncio
import json
import os
import subprocess
import sys
from pathlib import Path

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from conftest import FAKE_OPENAI, GOOD_TOOLS, no_leak

TOOLS = ["mcpspec_audit_schema_compat", "mcpspec_budget_tokens", "mcpspec_check_manifest_sync", "mcpspec_scan_hidden_chars", "mcpspec_score_discoverability"]
SRC = str(Path(__file__).resolve().parents[1] / "src")


def _payload(result) -> dict:
    if getattr(result, "structuredContent", None):
        sc = result.structuredContent
        if isinstance(sc, dict) and "result" in sc and isinstance(sc["result"], str):
            return json.loads(sc["result"])
    return json.loads(result.content[0].text)


def test_mcp_stdio_all_5_tools_e2e(ws: Path) -> None:
    async def _run() -> None:
        env = dict(os.environ)
        env["MCPSPEC_ALLOWED_DIRS"] = str(ws)
        env["PYTHONPATH"] = SRC
        params = StdioServerParameters(command=sys.executable, args=["-m", "mcpspec_gate_mcp"], env=env, cwd=str(ws))
        async with stdio_client(params) as (read_stream, write_stream):
            async with ClientSession(read_stream, write_stream) as session:
                await session.initialize()
                tools = await session.list_tools()
                assert sorted(t.name for t in tools.tools) == TOOLS
                for t in tools.tools:
                    assert t.description and t.inputSchema
                    assert t.inputSchema.get("type") == "object"

                res = _payload(await session.call_tool("mcpspec_audit_schema_compat", {"path": "tools.json"}))
                assert res["summary"]["tools_checked"] == 2
                for key in ("schema_version", "ok", "status", "summary", "issues", "next_action", "truncated"):
                    assert key in res
                bad = {"tools": [{"name": "demo_a", "description": "d", "inputSchema": {"type": "object", "properties": {"a": {"$ref": "#/$defs/A"}}}}]}
                res = _payload(await session.call_tool("mcpspec_audit_schema_compat", {"content": json.dumps(bad), "verbose": True}))
                assert res["summary"]["input_kind"] == "tools_json"
                res = _payload(await session.call_tool("mcpspec_audit_schema_compat", {"path": "server.py", "targets": ["gemini"]}))
                assert res["summary"]["input_kind"] == "python_source" and res["summary"]["tools_checked"] == 3
                res = _payload(await session.call_tool("mcpspec_budget_tokens", {"content": json.dumps(GOOD_TOOLS), "budget": 10}))
                assert res["summary"]["is_approximate"] is True and res["status"] == "WARN"
                res = _payload(await session.call_tool("mcpspec_check_manifest_sync", {"directory": "proj"}))
                assert res["summary"]["tools_found"] == 5
                res = _payload(await session.call_tool("mcpspec_scan_hidden_chars", {"content": "abc\u202edef"}))
                assert res["status"] == "FAIL" and res["summary"]["advisory"] is True
                res = _payload(await session.call_tool("mcpspec_scan_hidden_chars", {"content": f"key {FAKE_OPENAI}"}))
                no_leak(res)
                res = _payload(await session.call_tool("mcpspec_score_discoverability", {"directory": "proj"}))
                assert res["data"]["scope"] == "repository"
                res = _payload(await session.call_tool("mcpspec_audit_schema_compat", {"path": "../tools.json"}))
                assert res["ok"] is False and res["error"]["code"] == "MCG_PATH_DENIED"
                res = _payload(await session.call_tool("mcpspec_audit_schema_compat", {"path": "https://example.com/tools.json"}))
                assert res["ok"] is False and res["error"]["code"] == "MCG_PATH_INVALID"

    asyncio.run(_run())


def _cli(ws: Path, *args):
    env = dict(os.environ)
    env["MCPSPEC_ALLOWED_DIRS"] = str(ws)
    env["PYTHONPATH"] = SRC
    return subprocess.run([sys.executable, "-m", "mcpspec_gate_mcp.cli", *args], cwd=ws, env=env, capture_output=True, text=True)


def test_cli_exit_codes_and_json(ws: Path) -> None:
    p = _cli(ws, "compat", "tools.json", "--json")
    assert p.returncode in (0, 1), p.stderr
    assert json.loads(p.stdout)["summary"]["tools_checked"] == 2
    p = _cli(ws, "compat", "server.py", "--targets", "claude", "--json")
    assert p.returncode == 0, p.stdout
    p = _cli(ws, "tokens", "tools.json", "--budget", "5", "--json", "--strict")
    assert p.returncode == 1
    p = _cli(ws, "manifest", "proj", "--json")
    assert p.returncode == 0, p.stdout
    p = _cli(ws, "hidden", "tools.json", "--json")
    assert p.returncode == 0
    p = _cli(ws, "discover", "proj", "--json")
    assert p.returncode == 0, p.stdout
    p = _cli(ws, "compat", "../tools.json", "--json")
    assert p.returncode == 3
    p = _cli(ws, "compat", "tools.json")
    assert "[PASS]" in p.stdout or "[WARN]" in p.stdout or "[FAIL]" in p.stdout
    p = _cli(ws, "--version")
    assert "0.1.0" in p.stdout
    p = _cli(ws, "--help")
    assert "manifest" in p.stdout and "discover" in p.stdout
    p = _cli(ws, "compat", "--content", json.dumps(GOOD_TOOLS), "--json")
    assert json.loads(p.stdout)["summary"]["input_mode"] == "inline"


def test_cli_directory_argument_and_allowed_dir(ws: Path) -> None:
    p = _cli(ws, "manifest", ".", "--json")
    assert p.returncode in (0, 1)
    env = dict(os.environ)
    env.pop("MCPSPEC_ALLOWED_DIRS", None)
    env["PYTHONPATH"] = SRC
    p = subprocess.run([sys.executable, "-m", "mcpspec_gate_mcp.cli", "compat", "tools.json", "--json", "--allowed-dir", str(ws)], cwd=ws.parent, env=env, capture_output=True, text=True)
    assert p.returncode in (0, 1), p.stderr
