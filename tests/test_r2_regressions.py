from __future__ import annotations

import json
import subprocess
import sys
import time
from pathlib import Path

import pytest

from conftest import FAKE_GH, FAKE_OPENAI, codes
from mcpspec_gate_mcp import service as s
from mcpspec_gate_mcp.extract import extract_python


def tj(schema, **extra):
    t = {"name": "demo_tool", "description": "Use when testing the schema.", "inputSchema": schema}
    t.update(extra)
    return json.dumps({"tools": [t]})


def compat(content, targets=None, **kw):
    return s.mcpspec_audit_schema_compat(content=content, targets=targets, verbose=True, **kw)


def test_homoglyph_flood_is_capped_and_fast():
    t0 = time.time()
    r = s.mcpspec_scan_hidden_chars(content="a\u0430 " * 40000, verbose=True)
    assert time.time() - t0 < 3.0
    assert sum(1 for c in codes(r) if c.startswith("MCH_HOMOGLYPH")) <= 200


def test_draft07_definitions_resolve():
    sch = {"type": "object", "definitions": {"A": {"type": "string"}}, "properties": {"a": {"$ref": "#/definitions/A"}}}
    r = compat(tj(sch), ["claude"])
    assert "MCS_REF_UNRESOLVED" not in codes(r) and "MCS_REF_CIRCULAR" not in codes(r)


def test_draft07_cycle_detected():
    sch = {"type": "object", "definitions": {"A": {"$ref": "#/definitions/A"}}, "properties": {"a": {"$ref": "#/definitions/A"}}}
    assert "MCS_REF_CIRCULAR" in codes(compat(tj(sch), ["claude"]))


def test_missing_input_schema_high_for_all_targets():
    r = compat(json.dumps({"tools": [{"name": "demo_tool", "description": "x"}]}))
    miss = [i for i in r["issues"] if i["code"] == "MCS_INPUT_SCHEMA_MISSING"]
    assert len(miss) == 3 and all(i["severity"] == "HIGH" for i in miss)


def test_gemini_null_in_anyof_is_medium():
    sch = {"type": "object", "properties": {"a": {"anyOf": [{"type": "string"}, {"type": "null"}]}}}
    r = compat(tj(sch), ["gemini"])
    hits = [i for i in r["issues"] if i["code"] == "MCS_GEMINI_NULL_TYPE"]
    assert hits and hits[0]["severity"] == "MEDIUM"


def test_gemini_exclusive_hint_mentions_minimum():
    sch = {"type": "object", "properties": {"a": {"type": "number", "exclusiveMinimum": 0}}}
    r = compat(tj(sch), ["gemini"])
    hints = [i["fix_hint"] for i in r["issues"] if "exclusiveMinimum" in i["message"]]
    assert hints and all("boolean" not in h for h in hints)


@pytest.mark.parametrize("kw,val", [("uniqueItems", True), ("multipleOf", 2), ("patternProperties", {"^a": {"type": "string"}})])
def test_gemini_extra_unsupported_keywords(kw, val):
    sch = {"type": "object", "properties": {"a": {"type": "array", "items": {"type": "string"}, kw: val}}}
    assert "MCS_GEMINI_UNSUPPORTED_KEYWORD" in codes(compat(tj(sch), ["gemini"]))


def test_output_schema_not_checked_with_provider_rules():
    out = {"type": "object", "properties": {"x": {"type": "array", "items": {"type": "string"}}}, "additionalProperties": False}
    r = compat(tj({"type": "object", "properties": {"a": {"type": "string"}}}, outputSchema=out), ["gemini", "claude"])
    assert not [i for i in r["issues"] if "outputSchema" in str(i["location"]) and i["code"].startswith(("MCS_GEMINI", "MCS_CLAUDE"))]


def test_output_schema_common_rules_once():
    out = {"type": "array", "items": {"type": "string"}}
    r = compat(tj({"type": "object", "properties": {"a": {"type": "string"}}}, outputSchema=out))
    hits = [i for i in r["issues"] if i["code"] == "MCS_OUTPUT_ROOT_NOT_OBJECT"]
    assert len(hits) == 1


def test_openai_object_without_properties():
    assert "MCS_OPENAI_OBJECT_NO_PROPERTIES" in codes(compat(tj({"type": "object"}), ["openai_strict"]))


def test_openai_extra_unsupported_keyword():
    sch = {"type": "object", "properties": {"a": {"type": "string", "contentEncoding": "base64"}}, "required": ["a"], "additionalProperties": False}
    r = compat(tj(sch), ["openai_strict"])
    assert any("contentEncoding" in i["message"] for i in r["issues"])


def test_nan_with_duplicate_key_rejected():
    raw = '{"tools": [{"name": "a", "name": "b", "inputSchema": {"type": "object", "x": NaN}}]}'
    with pytest.raises(Exception) as ei:
        compat(raw)
    assert "MCG_PARSE_ERROR" in str(getattr(ei.value, "code", "")) + type(ei.value).__name__ + str(ei.value)


def _ast(src):
    tools, meta = extract_python([("srv.py", src)])
    return {t.name: t for t in tools}


HEAD = "from typing import Required, NotRequired, TypedDict, Annotated\nfrom mcp.server.fastmcp import FastMCP, Context\nmcp = FastMCP('x')\n"


def test_ast_tuple_prefix_items():
    t = _ast(HEAD + "@mcp.tool()\ndef t1(pair: tuple[str, int]) -> str:\n    'Use when.'\n    return ''\n")["t1"]
    assert t.input_schema["properties"]["pair"]["prefixItems"] == [{"type": "string"}, {"type": "integer"}]


def test_ast_required_marker_unwraps():
    src = HEAD + "class TD(TypedDict, total=False):\n    a: str\n    b: Required[int]\n@mcp.tool()\ndef t1(td: TD) -> str:\n    'Use when.'\n    return ''\n"
    td = _ast(src)["t1"].input_schema["$defs"]["TD"]
    assert td["properties"]["b"] == {"type": "integer"} and td.get("required") == ["b"] and "a" in td["properties"]


def test_ast_optional_context_skipped():
    src = HEAD + "@mcp.tool()\ndef t1(a: str, ctx: Context | None = None) -> str:\n    'Use when.'\n    return ''\n"
    assert "ctx" not in _ast(src)["t1"].input_schema["properties"]


def test_ast_annotated_context_skipped():
    src = HEAD + "@mcp.tool()\ndef t1(a: str, ctx: Annotated[Context, 'inj']) -> str:\n    'Use when.'\n    return ''\n"
    assert "ctx" not in _ast(src)["t1"].input_schema["properties"]


def test_ast_add_tool_positional_name():
    src = HEAD + "def legacy(x: str) -> str:\n    return x\nmcp.add_tool(legacy, 'legacy_name', 'Legacy description')\n"
    tools = _ast(src)
    assert "legacy_name" in tools and tools["legacy_name"].description == "Legacy description"


def test_ast_configdict_extra_forbid():
    src = HEAD + "from pydantic import BaseModel, ConfigDict\nclass M(BaseModel):\n    model_config = ConfigDict(extra='forbid')\n    a: str\n@mcp.tool()\ndef t1(m: M) -> str:\n    'Use when.'\n    return ''\n"
    assert _ast(src)["t1"].input_schema["$defs"]["M"].get("additionalProperties") is False


def test_ast_tool_output_schema():
    src = "import mcp.types as types\nTOOLS = [types.Tool(name='demo_tool', description='d', inputSchema={'type': 'object'}, outputSchema={'type': 'object', 'properties': {'o': {'type': 'string'}}})]\n"
    t = _ast(src)["demo_tool"]
    assert t.output_schema == {"type": "object", "properties": {"o": {"type": "string"}}}


def test_ast_value_alias_does_not_shadow_model():
    src = HEAD + "from pydantic import BaseModel\nclass Color(BaseModel):\n    c: str\nColor = 5\n@mcp.tool()\ndef t1(c: Color) -> str:\n    'Use when.'\n    return ''\n"
    sch = _ast(src)["t1"].input_schema
    assert sch["properties"]["c"] == {"$ref": "#/$defs/Color"}


def run_cli(*args, cwd):
    return subprocess.run([sys.executable, "-m", "mcpspec_gate_mcp.cli", *args], cwd=cwd, capture_output=True, text=True, timeout=60)


def test_cli_content_and_target_conflict(tmp_path):
    p = run_cli("compat", str(tmp_path), "--content", "{}", "--json", cwd=tmp_path)
    assert p.returncode == 3 and "not both" in p.stdout


def test_cli_directory_target(tmp_path):
    (tmp_path / "tools.json").write_text(tj({"type": "object", "properties": {"a": {"type": "string"}}}))
    p = run_cli("compat", ".", "--json", cwd=tmp_path)
    assert p.returncode in (0, 1) and json.loads(p.stdout)["tool"] == "mcpspec_audit_schema_compat"


def test_hidden_bom_file(ws):
    tmp_path = ws
    f = tmp_path / "a.txt"
    f.write_bytes(b"\xef\xbb\xbfhello")
    r = s.mcpspec_scan_hidden_chars(path=str(f))
    assert "MCH_BOM" in codes(r)


def test_hidden_context_escapes_invisibles():
    r = s.mcpspec_scan_hidden_chars(content="ab\u200bcd\u3164ef\u202egh", verbose=True)
    blob = json.dumps(r, ensure_ascii=False)
    for ch in ("\u200b", "\u3164", "\u202e"):
        assert ch not in blob


def test_secret_in_dict_key_and_tool_name_masked():
    raw = json.dumps({"tools": [{"name": "t_" + FAKE_OPENAI, "description": "d", "inputSchema": {"type": "object", "properties": {FAKE_GH: {"type": "string"}}}}]})
    for fn in (s.mcpspec_audit_schema_compat, s.mcpspec_budget_tokens, s.mcpspec_scan_hidden_chars):
        blob = json.dumps(fn(content=raw, verbose=True))
        assert FAKE_OPENAI not in blob and FAKE_GH not in blob


def test_spaced_host_path_masked():
    r = s.mcpspec_scan_hidden_chars(content="saved at C:\\Users\\John Doe\\secret\\a.txt and /Users/John Doe/x/y", verbose=True)
    blob = json.dumps(r)
    assert "John Doe" not in blob


def test_directory_size_limit(ws, monkeypatch):
    tmp_path = ws
    monkeypatch.setenv("MCPSPEC_MAX_FILE_BYTES", "2000")
    (tmp_path / "tools.json").write_text(json.dumps({"tools": [{"name": "demo_tool", "description": "x" * 5000, "inputSchema": {"type": "object"}}]}))
    with pytest.raises(Exception) as ei:
        s.mcpspec_audit_schema_compat(directory=str(tmp_path))
    assert getattr(ei.value, "code", "") == "MCG_SIZE_LIMIT"


def _manifest_dir(tmp_path):
    (tmp_path / "pyproject.toml").write_text('[project]\nname = "demo-mcp"\nversion = "0.1.0"\n')
    return tmp_path


def test_manifest_identifier_mismatch(ws):
    tmp_path = ws
    d = _manifest_dir(tmp_path)
    (d / "server.json").write_text(json.dumps({"name": "io.github.x/demo-mcp", "version": "0.1.0", "description": "d", "packages": [{"registryType": "pypi", "identifier": "other-pkg", "version": "0.1.0"}]}))
    assert "MCM_PACKAGE_IDENTIFIER_MISMATCH" in codes(s.mcpspec_check_manifest_sync(directory=str(d), verbose=True))


def test_manifest_undocumented_substring(ws):
    tmp_path = ws
    d = _manifest_dir(tmp_path)
    (d / "tools.json").write_text(json.dumps({"tools": [{"name": "demo_get_item", "description": "d", "inputSchema": {"type": "object"}}]}))
    (d / "llms.txt").write_text("# demo\n- demo_get_item_v2 does things\n")
    assert "MCM_TOOL_UNDOCUMENTED" in codes(s.mcpspec_check_manifest_sync(directory=str(d), verbose=True))


def test_manifest_smithery_broken(ws):
    tmp_path = ws
    d = _manifest_dir(tmp_path)
    (d / "smithery.yaml").write_text('startCommand:\n  type: "stdio\n  ]bad\n')
    assert "MCM_SMITHERY_INVALID" in codes(s.mcpspec_check_manifest_sync(directory=str(d), verbose=True))


def test_manifest_git_url_in_json_array(ws):
    tmp_path = ws
    d = _manifest_dir(tmp_path)
    (d / "README.md").write_text('# demo\n\x60\x60\x60json\n{"args": ["uvx", "--from", "git+https://github.com/a/one-mcp"]}\n\x60\x60\x60\nuvx --from git+https://github.com/a/two-mcp demo\n')
    assert "MCM_INSTALL_REPO_MISMATCH" in codes(s.mcpspec_check_manifest_sync(directory=str(d), verbose=True))


def test_import_safety_all_modules():
    import ast
    root = Path(__file__).resolve().parents[1] / "src" / "mcpspec_gate_mcp"
    banned = {"socket", "http", "requests", "subprocess", "httpx"}
    for f in root.glob("*.py"):
        tree = ast.parse(f.read_text())
        for n in ast.walk(tree):
            if isinstance(n, ast.Import):
                assert not ({a.name.split(".")[0] for a in n.names} & banned), f.name
            elif isinstance(n, ast.ImportFrom) and n.module:
                assert n.module.split(".")[0] not in banned, f.name


def test_self_discoverability_reasonable():
    root = Path(__file__).resolve().parents[1]
    r = s.mcpspec_score_discoverability(directory=str(root))
    assert r["summary"]["score"] >= 60
