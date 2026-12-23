from __future__ import annotations

import json
from pathlib import Path

from conftest import FAKE_EMAIL, FAKE_GH, FAKE_OPENAI, GOOD_TOOLS, codes, no_leak, target_codes, write
from mcpspec_gate_mcp import service as svc


def compat(content=None, **kw):
    return svc.run_guarded(svc.T_COMPAT, svc.mcpspec_audit_schema_compat, content=content, **kw)


def tool(name, schema, desc="Does a thing. Use when needed."):
    return json.dumps({"tools": [{"name": name, "description": desc, "inputSchema": schema}]})


OBJ = {"type": "object", "properties": {"a": {"type": "string"}}, "required": ["a"], "additionalProperties": False}


# ---------------------------------------------------------------- envelope & inputs

def test_envelope_keys_and_pass():
    r = compat(tool("demo_ok", OBJ))
    assert r["schema_version"] == "1.0.0" and r["status"] == "PASS" and r["ok"] is True
    for k in ("schema_version", "ok", "status", "summary", "issues", "data", "next_action", "truncated"):
        assert k in r
    assert set(r["data"]["matrix"]["demo_ok"]) == {"claude", "openai_strict", "gemini"}


def test_good_tools_snapshot_pass():
    r = compat(json.dumps(GOOD_TOOLS))
    assert r["summary"]["tools_checked"] == 2
    assert "claude" in r["summary"]["per_target"]


def test_requires_exactly_one_input():
    r = compat()
    assert r["error"]["code"] == "MCG_INPUT_INVALID"
    r = compat("{}", path="x")
    assert r["error"]["code"] == "MCG_INPUT_INVALID"


def test_input_shapes():
    t = GOOD_TOOLS["tools"]
    for payload in (t, {"result": {"tools": t}}, {"jsonrpc": "2.0", "id": 1, "result": {"tools": t}},
                    {"tools": [{"type": "function", "function": {"name": x["name"], "description": x["description"], "parameters": x["inputSchema"]}} for x in t]},
                    {"functionDeclarations": [{"name": x["name"], "description": x["description"], "parameters": x["inputSchema"]} for x in t]}):
        r = compat(json.dumps(payload))
        assert r["summary"]["tools_checked"] == 2, payload


def test_anthropic_input_schema_key():
    r = compat(json.dumps([{"name": "demo_a", "description": "d", "input_schema": OBJ}]))
    assert r["status"] == "PASS"


def test_invalid_json_and_no_tools():
    r = compat("{not json")
    assert r["error"]["code"] == "MCG_PARSE_ERROR"
    r = compat(json.dumps({"foo": 1}))
    assert r["error"]["code"] == "MCG_PARSE_ERROR"


def test_duplicate_keys_reported():
    r = compat('{"tools": [{"name": "demo_a", "name": "demo_b", "description": "Use when x", "inputSchema": {"type": "object"}}]}')
    assert "MCS_JSON_DUPLICATE_KEYS" in codes(r)


def test_json_depth_limit():
    deep = "[" * 70 + "]" * 70
    r = compat('{"tools": [], "x": ' + deep + "}")
    assert r["error"]["code"] == "MCG_SIZE_LIMIT"


def test_file_and_directory_inputs(ws: Path):
    r = svc.mcpspec_audit_schema_compat(path="tools.json")
    assert r["summary"]["input_mode"] == "file" and r["summary"]["tools_checked"] == 2
    r = svc.mcpspec_audit_schema_compat(directory=".")
    assert r["summary"]["tools_checked"] == 2 and r["summary"]["input_kind"] == "tools_json"
    r = svc.mcpspec_audit_schema_compat(path=".")
    assert r["summary"]["input_mode"] == "directory"


# ---------------------------------------------------------------- names

def test_name_digit_start_gemini_only():
    r = compat(tool("1_calc", OBJ), verbose=True)
    assert r["data"]["matrix"]["1_calc"]["gemini"] == "incompatible"
    assert r["data"]["matrix"]["1_calc"]["claude"] != "incompatible"
    assert r["data"]["matrix"]["1_calc"]["openai_strict"] != "incompatible"


def test_name_dot_gemini_ok_others_not():
    r = compat(tool("math.add", OBJ))
    m = r["data"]["matrix"]["math.add"]
    assert m["gemini"] != "incompatible" and m["claude"] == "incompatible" and m["openai_strict"] == "incompatible"


def test_duplicate_and_missing_names():
    r = compat(json.dumps({"tools": [{"name": "demo_a", "description": "x", "inputSchema": OBJ}, {"name": "demo_a", "description": "x", "inputSchema": OBJ}, {"description": "x", "inputSchema": OBJ}]}))
    assert "MCS_TOOL_NAME_DUPLICATE" in codes(r) and "MCS_TOOL_NAME_INVALID" in codes(r)


def test_description_missing_is_low():
    r = compat(json.dumps({"tools": [{"name": "demo_a", "inputSchema": OBJ}]}))
    assert r["status"] == "WARN" and "MCS_TOOL_DESCRIPTION_MISSING" in codes(r)


# ---------------------------------------------------------------- common schema rules

def test_root_not_object_all_targets():
    r = compat(tool("demo_a", {"type": "array", "items": {"type": "string"}}))
    assert set(r["data"]["matrix"]["demo_a"].values()) == {"incompatible"}


def test_required_unknown_property():
    r = compat(tool("demo_a", {"type": "object", "properties": {"a": {"type": "string"}}, "required": ["b"]}))
    assert codes(r).count("MCS_REQUIRED_UNKNOWN_PROPERTY") == 3


def test_invalid_type():
    r = compat(tool("demo_a", {"type": "object", "properties": {"a": {"type": "dict"}}}))
    assert "MCS_TYPE_INVALID" in codes(r)


def test_unresolved_and_external_refs():
    r = compat(tool("demo_a", {"type": "object", "properties": {"a": {"$ref": "#/$defs/Missing"}}}))
    assert "MCS_REF_UNRESOLVED" in codes(r)
    r = compat(tool("demo_a", {"type": "object", "properties": {"a": {"$ref": "https://example.com/s.json"}}}))
    assert "MCS_REF_EXTERNAL" in codes(r)


def test_circular_ref_detected_without_hang():
    s = {"type": "object", "$defs": {"A": {"$ref": "#/$defs/B"}, "B": {"$ref": "#/$defs/A"}}, "properties": {"a": {"$ref": "#/$defs/A"}}}
    r = compat(tool("demo_a", s))
    assert "MCS_REF_CIRCULAR" in codes(r)


def test_exponential_ref_dag_bounded():
    defs = {}
    n = 26
    for i in range(n):
        nxt = f"#/$defs/D{i+1}"
        defs[f"D{i}"] = {"type": "object", "properties": {"x": {"$ref": nxt}, "y": {"$ref": nxt}}} if i < n - 1 else {"type": "string"}
    s = {"type": "object", "$defs": defs, "properties": {"a": {"$ref": "#/$defs/D0"}}}
    r = compat(tool("demo_a", s), targets=["claude"])
    assert "MCS_REF_EXPANSION_LIMIT" in codes(r)


def test_schema_walk_depth_limit():
    s = {"type": "object", "properties": {}}
    cur = s
    for _ in range(60):
        nxt = {"type": "object", "properties": {}}
        cur["properties"]["a"] = nxt
        cur = nxt
    r = compat(tool("demo_a", s))
    assert r["error"]["code"] == "MCG_SIZE_LIMIT"


# ---------------------------------------------------------------- OpenAI strict

def test_openai_additional_properties_and_optional():
    r = compat(tool("demo_a", {"type": "object", "properties": {"a": {"type": "string"}}}))
    oc = target_codes(r, "openai_strict")
    assert "MCS_OPENAI_ADDITIONAL_PROPERTIES" in oc and "MCS_OPENAI_OPTIONAL_NOT_REQUIRED" in oc
    assert r["data"]["matrix"]["demo_a"]["openai_strict"] == "incompatible"
    assert r["data"]["matrix"]["demo_a"]["claude"] != "incompatible"


def test_openai_optional_nullable_still_must_be_required():
    s = {"type": "object", "properties": {"a": {"anyOf": [{"type": "string"}, {"type": "null"}]}}, "additionalProperties": False}
    r = compat(tool("demo_a", s))
    assert "MCS_OPENAI_OPTIONAL_NOT_REQUIRED" in target_codes(r, "openai_strict")


def test_openai_dict_additional_properties_schema():
    s = {"type": "object", "properties": {"m": {"type": "object", "additionalProperties": {"type": "string"}}}, "required": ["m"], "additionalProperties": False}
    r = compat(tool("demo_a", s))
    assert "MCS_OPENAI_ADDITIONAL_PROPERTIES" in target_codes(r, "openai_strict")


def test_openai_unsupported_keywords():
    for kw, val in (("oneOf", [{"type": "string"}]), ("minLength", 2), ("uniqueItems", True), ("allOf", [{"type": "string"}]), ("prefixItems", [{"type": "string"}])):
        s = {"type": "object", "properties": {"a": {"type": "string", kw: val}}, "required": ["a"], "additionalProperties": False}
        r = compat(tool("demo_a", s))
        assert "MCS_OPENAI_UNSUPPORTED_KEYWORD" in target_codes(r, "openai_strict"), kw


def test_openai_ref_siblings():
    s = {"type": "object", "$defs": {"X": {"type": "string"}}, "properties": {"a": {"$ref": "#/$defs/X", "description": "d"}}, "required": ["a"], "additionalProperties": False}
    r = compat(tool("demo_a", s))
    assert "MCS_OPENAI_REF_SIBLINGS" in target_codes(r, "openai_strict")


def test_openai_root_anyof():
    r = compat(tool("demo_a", {"type": "object", "anyOf": [OBJ], "additionalProperties": False}))
    assert "MCS_OPENAI_ROOT_ANYOF" in target_codes(r, "openai_strict")


def test_openai_format_unsupported_medium():
    s = {"type": "object", "properties": {"a": {"type": "string", "format": "binary"}}, "required": ["a"], "additionalProperties": False}
    r = compat(tool("demo_a", s))
    assert "MCS_OPENAI_FORMAT_UNSUPPORTED" in target_codes(r, "openai_strict")
    assert r["data"]["matrix"]["demo_a"]["openai_strict"] == "warning"


def test_openai_deep_nesting_warning():
    s = OBJ
    for _ in range(6):
        s = {"type": "object", "properties": {"a": s}, "required": ["a"], "additionalProperties": False}
    r = compat(tool("demo_a", s))
    assert "MCS_OPENAI_NESTING_DEEP" in target_codes(r, "openai_strict")


# ---------------------------------------------------------------- Gemini

def test_gemini_type_array_and_items():
    r = compat(tool("demo_a", {"type": "object", "properties": {"a": {"type": ["string", "null"]}, "b": {"type": "array"}}}))
    gc = target_codes(r, "gemini")
    assert "MCS_GEMINI_TYPE_ARRAY" in gc and "MCS_GEMINI_ARRAY_NO_ITEMS" in gc


def test_gemini_nullable_anyof_branch_not_flagged():
    r = compat(tool("demo_a", {"type": "object", "properties": {"a": {"anyOf": [{"type": "string"}, {"type": "null"}]}}}))
    assert "MCS_GEMINI_TYPE_ARRAY" not in codes(r)


def test_gemini_refs_and_unsupported():
    s = {"type": "object", "$defs": {"X": {"type": "string"}}, "properties": {"a": {"$ref": "#/$defs/X"}, "b": {"const": "x"}, "c": {"type": "string", "enum": [1, 2]},
         "d": {"type": "object", "additionalProperties": False}, "e": {"oneOf": [{"type": "string"}]}, "f": {"type": "integer", "exclusiveMinimum": 3}}}
    r = compat(tool("demo_a", s), verbose=True)
    gc = target_codes(r, "gemini")
    for c in ("MCS_GEMINI_REF_UNSUPPORTED", "MCS_GEMINI_UNSUPPORTED_KEYWORD", "MCS_GEMINI_ENUM_NON_STRING", "MCS_GEMINI_EXCLUSIVE_NUMERIC"):
        assert c in gc, c
    r2 = compat(tool("demo_a", s), targets=["gemini_json_schema"], verbose=True)
    assert "MCS_GEMINI_REF_UNSUPPORTED" not in codes(r2)


def test_targets_validation_and_aliases():
    r = compat(tool("demo_a", OBJ), targets=["openai", "anthropic", "gemini"])
    assert r["summary"]["targets"] == ["openai_strict", "claude", "gemini"]
    r = compat(tool("demo_a", OBJ), targets="claude,gemini_json_schema")
    assert r["summary"]["targets"] == ["claude", "gemini_json_schema"]
    r = compat(tool("demo_a", OBJ), targets=["bogus"])
    assert r["error"]["code"] == "MCG_INPUT_INVALID"


def test_strict_and_status_rules():
    r = compat(json.dumps({"tools": [{"name": "demo_a", "inputSchema": OBJ}]}))
    assert r["status"] == "WARN"
    r = compat(json.dumps({"tools": [{"name": "demo_a", "inputSchema": OBJ}]}), strict=True)
    assert r["status"] == "FAIL"
    r = compat(tool("demo_a", OBJ), strict=True)
    assert r["status"] == "PASS"


def test_max_issues_truncation_and_validation():
    tools = [{"name": f"demo_{i}", "inputSchema": {"type": "object", "properties": {}}} for i in range(30)]
    r = compat(json.dumps({"tools": tools}), max_issues=5)
    assert len(r["issues"]) == 5 and r["truncated"] is True
    assert r["summary"]["counts"]["issue_count_total"] > 5
    r = compat(json.dumps({"tools": tools}), max_issues=0)
    assert r["error"]["code"] == "MCG_INPUT_INVALID"


# ---------------------------------------------------------------- Python AST

def test_python_extraction_never_executes(ws: Path):
    r = svc.mcpspec_audit_schema_compat(path="server.py", verbose=True)
    assert r["summary"]["input_kind"] == "python_source"
    names = [t["name"] for t in r["data"]["tools"]]
    assert sorted(names) == ["demo_plain", "demo_renamed", "demo_search"]
    assert "MCS_AST_INJECTED_PARAM_SKIPPED" in codes(r)


def test_python_schema_shapes(ws: Path):
    from mcpspec_gate_mcp.extract import extract_python
    from conftest import PY_SERVER
    tools, meta = extract_python([("s.py", PY_SERVER)])
    by = {t.name: t for t in tools}
    s = by["demo_search"].input_schema
    assert "ctx" not in s["properties"]
    assert s["required"] == ["query"]
    assert s["properties"]["limit"]["type"] == "integer" and s["properties"]["limit"]["default"] == 10
    assert s["properties"]["mode"]["enum"] == ["a", "b"]
    assert s["properties"]["tags"] == {"anyOf": [{"type": "array", "items": {"type": "string"}}, {"type": "null"}], "default": None}
    assert s["properties"]["n"]["minimum"] == 1 and s["properties"]["n"]["description"] == "count"
    assert s["properties"]["color"] == {"$ref": "#/$defs/Color"}
    assert s["$defs"]["Color"]["enum"] == ["red", "blue"]
    r = by["demo_renamed"]
    assert r.description.startswith("Renamed tool")
    assert "req" in r.input_schema["required"] and "flag" not in r.input_schema["required"]
    assert r.input_schema["properties"]["opt"]["anyOf"][1] == {"type": "null"}


def test_python_future_annotations_and_models():
    src = '''
from __future__ import annotations
from pydantic import BaseModel
from mcp.server.fastmcp import FastMCP
mcp = FastMCP("x")

class Item(BaseModel):
    name: str
    qty: int = 1

@mcp.tool()
def demo_add(item: "Item", when: "datetime") -> str:
    """Add an item. Use when storing."""
    return item.name
'''
    from mcpspec_gate_mcp.extract import extract_python
    tools, _ = extract_python([("s.py", src)])
    s = tools[0].input_schema
    assert s["properties"]["item"] == {"$ref": "#/$defs/Item"}
    assert s["$defs"]["Item"]["required"] == ["name"]
    assert s["properties"]["when"]["format"] == "date-time"


def test_python_syntax_error_partial(ws: Path):
    d = ws / "pysrc"
    write(d / "ok.py", "from mcp.server.fastmcp import FastMCP\nmcp = FastMCP('x')\n\n@mcp.tool()\ndef demo_ok(a: str) -> str:\n    'Do it. Use when needed.'\n    return a\n")
    write(d / "broken.py", "def broken(:\n")
    r = svc.mcpspec_audit_schema_compat(directory="pysrc", verbose=True)
    assert r["summary"]["tools_checked"] == 1
    assert "MCG_PARSE_ERROR" in codes(r)


def test_python_add_tool_and_tool_object_and_variadic():
    src = '''
from mcp.server.fastmcp import FastMCP
from mcp import types
mcp = FastMCP("x")

def demo_added(a: str, *args) -> str:
    """Added later. Use when needed."""
    return a

mcp.add_tool(demo_added)

T = types.Tool(name="demo_static", description="Static. Use when needed.", inputSchema={"type": "object", "properties": {}})
'''
    from mcpspec_gate_mcp.extract import extract_python
    tools, _ = extract_python([("s.py", src)])
    names = sorted(t.name for t in tools)
    assert names == ["demo_added", "demo_static"]
    r = compat(src, content_format="python_source")
    assert "MCS_AST_VARIADIC_PARAMS" in codes(r)


def test_python_docstring_args_not_used_as_param_description():
    from mcpspec_gate_mcp.extract import extract_python
    from conftest import PY_SERVER
    tools, _ = extract_python([("s.py", PY_SERVER)])
    s = {t.name: t for t in tools}["demo_search"].input_schema
    assert "description" not in s["properties"]["query"]
