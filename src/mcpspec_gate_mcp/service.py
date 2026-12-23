"""mcpspec-gate tools: multi-LLM schema compatibility, token budget, manifest sync, hidden-character scan, discoverability score.

100% offline static analysis: no network, no sockets, no DNS, no subprocesses, and Python sources are parsed with ast only.
"""

from __future__ import annotations

import bisect
import json
import math
import re
import tomllib
import unicodedata
from pathlib import Path

from . import __version__
from .extract import (
    MAX_PY_FILES,
    InputError,
    ToolDef,
    check_inline,
    extract_python,
    parse_tools_json,
    read_file,
    scan_dir,
)
from .security import GateError, relative_display, resolve_dir, safe_read_text, sanitize_output, escape_hidden

SCHEMA_VERSION = "1.0.0"
DEFAULT_LIMIT = 20
VERBOSE_LIMIT = 200
SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
_SEV_RANK = {s: i for i, s in enumerate(SEVERITIES)}
_WEIGHT = {"CRITICAL": 40, "HIGH": 20, "MEDIUM": 8, "LOW": 3, "INFO": 0}
FAIL_SEVERITIES = frozenset({"CRITICAL", "HIGH"})

T_COMPAT = "mcpspec_audit_schema_compat"
T_TOKENS = "mcpspec_budget_tokens"
T_MANIFEST = "mcpspec_check_manifest_sync"
T_HIDDEN = "mcpspec_scan_hidden_chars"
T_DISCOVER = "mcpspec_score_discoverability"
TOOLS = (T_COMPAT, T_TOKENS, T_MANIFEST, T_HIDDEN, T_DISCOVER)

TARGETS = ("claude", "openai_strict", "gemini", "gemini_json_schema")
DEFAULT_TARGETS = ("claude", "openai_strict", "gemini")
DOC_NAMES = ("SKILL.md", "AGENTS.md", "CLAUDE.md", "GEMINI.md", "llms.txt", "llms-full.txt")


# ---------------------------------------------------------------- envelope

def issue(code: str, severity: str, location: str | None, message: str, hint: str, **extra) -> dict:
    d = {"code": code, "severity": severity, "location": location, "message": message, "fix_hint": hint}
    d.update(extra)
    return d


def error_envelope(tool: str, code: str, message: str, hint: str = "") -> dict:
    return sanitize_output({
        "schema_version": SCHEMA_VERSION,
        "ok": False,
        "tool": tool,
        "status": "FAIL",
        "summary": {"headline": message, "score": 0, "counts": {"critical_count": 0, "high_count": 1, "medium_count": 0, "low_count": 0, "info_count": 0, "issue_count_total": 1}},
        "issues": [issue(code, "HIGH", None, message, hint or "Check the path, allowed directories and input options.")],
        "data": {},
        "error": {"code": code, "message": message, "hint": hint},
        "next_action": hint or "Fix the reported input problem and call the tool again.",
        "truncated": False,
    })


def run_guarded(tool: str, fn, **kw) -> dict:
    try:
        return fn(**kw)
    except GateError as e:
        return error_envelope(tool, e.code, e.message, e.hint)
    except RecursionError:
        return error_envelope(tool, "MCG_SIZE_LIMIT", "Input nesting is too deep to process safely.")
    except Exception:
        return error_envelope(tool, "MCG_INTERNAL_ERROR", "Internal error while processing the request.")


def _check_bool(v: object, name: str) -> bool:
    if v is None:
        return False
    if isinstance(v, str) and v.strip().lower() in ("true", "false"):
        return v.strip().lower() == "true"
    if not isinstance(v, bool):
        raise InputError("MCG_INPUT_INVALID", f"{name} must be a boolean.")
    return v


def _check_int(v: object, name: str, lo: int, hi: int) -> int | None:
    if v is None:
        return None
    if isinstance(v, str) and v.strip().lstrip("-").isdigit():
        v = int(v.strip())
    if isinstance(v, bool) or not isinstance(v, int) or not (lo <= v <= hi):
        raise InputError("MCG_INPUT_INVALID", f"{name} must be an integer between {lo} and {hi}.")
    return v


def _limit(verbose: bool, max_issues: int | None) -> int:
    lim = VERBOSE_LIMIT if verbose else DEFAULT_LIMIT
    m = _check_int(max_issues, "max_issues", 1, VERBOSE_LIMIT)
    return m if m is not None else lim


def _risk_score(issues: list[dict]) -> int:
    seen: dict[str, int] = {}
    total = 0
    for i in issues:
        if i.get("severity") == "INFO":
            continue
        n = seen.get(i["code"], 0)
        seen[i["code"]] = n + 1
        if n < 3:
            total += _WEIGHT.get(i["severity"], 0)
    return max(0, 100 - total)


def envelope(tool: str, issues: list[dict], summary: dict, data: dict, next_action: str, verbose: bool = False,
             max_issues: int | None = None, strict: bool = False, score: int | None = None) -> dict:
    verbose = _check_bool(verbose, "verbose")
    strict = _check_bool(strict, "strict")
    lim = _limit(verbose, max_issues)
    issues = sorted(issues, key=lambda i: (_SEV_RANK.get(i["severity"], 9), i["code"], str(i.get("location") or ""), i["message"]))
    has_fail = any(i["severity"] in FAIL_SEVERITIES for i in issues)
    has_other = any(i["severity"] in ("MEDIUM", "LOW") for i in issues)
    status = "FAIL" if has_fail or (strict and has_other) else ("WARN" if has_other else "PASS")
    truncated = len(issues) > lim
    counts = summary.setdefault("counts", {})
    for sev in SEVERITIES:
        counts.setdefault(sev.lower() + "_count", sum(1 for i in issues if i["severity"] == sev))
    counts.setdefault("issue_count_total", len(issues))
    summary.setdefault("score", _risk_score(issues) if score is None else score)
    by_code: dict[str, dict] = {}
    for i in issues:
        e = by_code.setdefault(i["code"], {"count": 0, "severity": i["severity"], "samples": []})
        e["count"] += 1
        if i.get("location") and len(e["samples"]) < 3 and i["location"] not in e["samples"]:
            e["samples"].append(i["location"])
    summary.setdefault("by_code", dict(sorted(by_code.items(), key=lambda kv: (_SEV_RANK.get(kv[1]["severity"], 9), -kv[1]["count"], kv[0]))))
    return sanitize_output({
        "schema_version": SCHEMA_VERSION,
        "ok": status != "FAIL",
        "tool": tool,
        "status": status,
        "summary": summary,
        "issues": issues[:lim],
        "data": data,
        "next_action": next_action,
        "truncated": truncated,
    })


def _headline(kind: str, issues: list[dict], tail: str = "") -> str:
    c = sum(1 for i in issues if i["severity"] == "CRITICAL")
    h = sum(1 for i in issues if i["severity"] == "HIGH")
    return f"{kind}: {len(issues)} finding(s) ({c} critical, {h} high){('; ' + tail) if tail else ''}."


def _next_action(issues: list[dict], ok_msg: str) -> str:
    crit = [i for i in issues if i["severity"] in FAIL_SEVERITIES]
    if crit:
        return f"Fix {crit[0]['code']} first ({crit[0]['fix_hint']}), then re-run this tool."
    if any(i["severity"] in ("MEDIUM", "LOW") for i in issues):
        return "Review the MEDIUM/LOW findings and re-run; use strict=true to treat them as failures in CI."
    return ok_msg


# ---------------------------------------------------------------- input selection

def _resolve_any(path: str) -> tuple[str, Path]:
    from .security import _resolve  # noqa: PLC0415

    real = _resolve(path)
    if real.is_dir():
        return "dir", real
    if real.is_file():
        return "file", real
    raise GateError("MCG_FILE_NOT_FOUND", f"'{relative_display(real)}' does not exist or is not a regular file or directory.")


def _one_of(path, directory, content) -> None:
    given = [x is not None for x in (path, directory, content)]
    if sum(given) != 1:
        raise InputError("MCG_INPUT_INVALID", "Provide exactly one of path, directory or content.",
                         "path: a tools JSON or .py file; directory: a project folder; content: inline JSON or Python source.")
    for x, n in ((path, "path"), (directory, "directory")):
        if x is not None and not isinstance(x, str):
            raise InputError("MCG_INPUT_INVALID", f"{n} must be a string.")


def _looks_python(text: str) -> bool:
    s = text.lstrip()
    if s.startswith(("{", "[")):
        return False
    return bool(re.search(r"^\s*(?:async\s+def|def|import|from|@|class)\s", text, re.M))


def _py_files_in(root: Path) -> tuple[list[Path], int]:
    files, skipped = scan_dir(root)
    pys = [f for f in files if f.suffix == ".py" and f.name not in ("setup.py", "conftest.py") and not f.name.startswith("test_")]
    src = [f for f in pys if "src" in f.relative_to(root).parts[:-1]]
    if src:
        pys = src
    if len(pys) > MAX_PY_FILES:
        raise GateError("MCG_SIZE_LIMIT", f"Directory contains more than {MAX_PY_FILES} Python files.")
    return pys, skipped


def _load_tools(path=None, directory=None, content=None, content_format: str = "auto", tools_path=None) -> tuple[list[ToolDef], dict]:
    """Load tool definitions from a tools JSON snapshot, Python sources or a project directory."""
    fmt = (content_format or "auto")
    if not isinstance(fmt, str) or fmt not in ("auto", "tools_json", "python_source", "markdown"):
        raise InputError("MCG_INPUT_INVALID", "content_format must be auto, tools_json, python_source or markdown.")
    meta: dict = {"parse_errors": [], "notes": []}
    if tools_path is not None:
        if not isinstance(tools_path, str):
            raise InputError("MCG_INPUT_INVALID", "tools_path must be a string.")
        path = tools_path
    if content is not None:
        text = check_inline(content)
        meta["input_mode"] = "inline"
        if fmt == "markdown":
            return [], {**meta, "kind": "markdown", "text": text, "label": "<content>"}
        if fmt == "python_source" or (fmt == "auto" and _looks_python(text)):
            tools, m = extract_python([("<content>", text)])
            meta.update(kind="python_source", **m)
            return tools, meta
        tools, m = parse_tools_json(text, "<content>")
        meta.update(kind="tools_json", **m)
        return tools, meta
    if path is not None:
        kind, real = _resolve_any(path)
        if kind == "dir":
            directory, path = path, None
        else:
            label, text, _ = read_file(path)
            meta["input_mode"] = "file"
            if real.suffix == ".py" or fmt == "python_source" or (fmt == "auto" and real.suffix != ".json" and _looks_python(text)):
                tools, m = extract_python([(label, text)])
                meta.update(kind="python_source", **m)
                return tools, meta
            if fmt == "markdown" or (real.suffix.lower() in (".md", ".txt") and fmt == "auto" and not text.lstrip().startswith(("{", "["))):
                return [], {**meta, "kind": "markdown", "text": text, "label": label}
            tools, m = parse_tools_json(text, label)
            meta.update(kind="tools_json", **m)
            return tools, meta
    if directory is None:
        raise InputError("MCG_INPUT_INVALID", "Provide path, directory or content.")
    root = resolve_dir(directory)
    meta["input_mode"] = "directory"
    meta["root"] = relative_display(root)
    files, skipped = scan_dir(root)
    meta["skipped_links"] = skipped
    meta["_root"] = root
    meta["_files"] = files
    snap = None
    for cand in ("tools.json", "tools_list.json", "tools-list.json", "mcp_tools.json"):
        p = root / cand
        if p in files:
            snap = p
            break
    if snap is not None and fmt != "python_source":
        text = _read_small(snap)
        if text is None:
            raise GateError("MCG_SIZE_LIMIT", "tools JSON snapshot could not be read safely (size limit, unreadable or non-UTF-8).", "Check MCPSPEC_MAX_FILE_BYTES and the file encoding.")
        tools, m = parse_tools_json(text, relative_display(snap))
        meta.update(kind="tools_json", **m)
        return tools, meta
    pys, _ = _py_files_in(root)
    sources = []
    for f in pys:
        try:
            sources.append((relative_display(f), safe_read_text(f, "Python source")))
        except GateError as e:
            meta["parse_errors"].append({"code": e.code, "location": relative_display(f), "message": f"Python source skipped: {e.message}"})
    prev_errs = list(meta.get("parse_errors", []))
    tools, m = extract_python(sources)
    meta.update(kind="python_source", **m)
    meta["parse_errors"] = prev_errs + list(m.get("parse_errors", []))
    return tools, meta


def _too_big():
    raise GateError("MCG_SIZE_LIMIT", "tools JSON snapshot exceeds the size limit.")


def _dir_files(directory) -> tuple[Path, list[Path], int]:
    if not isinstance(directory, str):
        raise InputError("MCG_INPUT_INVALID", "directory must be a string.")
    root = resolve_dir(directory)
    files, skipped = scan_dir(root)
    return root, files, skipped


def _read_small(p: Path) -> str | None:
    """Read a manifest/doc file through the safe reader (size cap from MCPSPEC_MAX_FILE_BYTES, O_NOFOLLOW, fstat)."""
    from .security import safe_read_text  # noqa: PLC0415

    try:
        return safe_read_text(p, p.name)
    except GateError:
        return None



# ---------------------------------------------------------------- schema walking

_SUBSCHEMA_MAPS = ("properties", "patternProperties", "$defs", "definitions", "dependentSchemas")
_SUBSCHEMA_LISTS = ("anyOf", "oneOf", "allOf", "prefixItems")
_SUBSCHEMA_ONE = ("items", "additionalProperties", "not", "if", "then", "else", "contains", "propertyNames",
                  "unevaluatedProperties", "additionalItems", "unevaluatedItems")
VALID_TYPES = frozenset({"string", "number", "integer", "boolean", "object", "array", "null"})
MAX_WALK_NODES = 20_000
MAX_WALK_DEPTH = 48


def walk_schema(root: object):
    """Yield (schema_dict, pointer, depth, is_root) for every subschema; bounded, no $ref expansion."""
    out = []
    stack = [(root, "#", 0, True)]
    n = 0
    while stack:
        node, ptr, depth, is_root = stack.pop()
        n += 1
        if n > MAX_WALK_NODES:
            raise GateError("MCG_SIZE_LIMIT", f"Schema walk exceeds {MAX_WALK_NODES} nodes.")
        if depth > MAX_WALK_DEPTH:
            raise GateError("MCG_SIZE_LIMIT", f"Schema nesting exceeds {MAX_WALK_DEPTH}.")
        if isinstance(node, list) and ptr.endswith("/items"):
            for i, sub in enumerate(node):
                stack.append((sub, f"{ptr}/{i}", depth + 1, False))
            continue
        if not isinstance(node, dict):
            continue
        out.append((node, ptr, depth, is_root))
        for k in _SUBSCHEMA_MAPS:
            v = node.get(k)
            if isinstance(v, dict):
                for name, sub in v.items():
                    stack.append((sub, f"{ptr}/{k}/{name}", depth + 1, False))
        for k in _SUBSCHEMA_LISTS:
            v = node.get(k)
            if isinstance(v, list):
                for i, sub in enumerate(v):
                    stack.append((sub, f"{ptr}/{k}/{i}", depth + 1, False))
        for k in _SUBSCHEMA_ONE:
            if k in node:
                v = node[k]
                if isinstance(v, (dict, list)):
                    stack.append((v, f"{ptr}/{k}", depth + 1, False))
        deps = node.get("dependencies")
        if isinstance(deps, dict):
            for name, sub in deps.items():
                if isinstance(sub, dict):
                    stack.append((sub, f"{ptr}/dependencies/{name}", depth + 1, False))
    return out


def _resolve_pointer(root: object, ref: str):
    if ref == "#":
        return root, True
    if not ref.startswith("#/"):
        return None, False
    cur = root
    for part in ref[2:].split("/"):
        part = part.replace("~1", "/").replace("~0", "~")
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        elif isinstance(cur, list) and part.isdigit() and int(part) < len(cur):
            cur = cur[int(part)]
        else:
            return None, False
    return cur, True


def _check_refs(root: object, nodes) -> list[tuple[str, str, str]]:
    """Return (pointer, ref, kind) problems; kind in external|unresolved|circular|expansion. Bounds $ref DAG expansion."""
    problems = []
    graph: dict[str, list] = {}

    def owner(ptr: str) -> str:
        m = re.match(r"^(#/(?:\$defs|definitions)/[^/]+)", ptr)
        return m.group(1) if m else "#"

    for node, ptr, _, _ in nodes:
        if "$ref" not in node:
            continue
        ref = node.get("$ref")
        if not isinstance(ref, str):
            problems.append((ptr, str(ref)[:40], "unresolved"))
            continue
        if not ref.startswith("#"):
            problems.append((ptr, ref[:80], "external"))
            continue
        _, ok = _resolve_pointer(root, ref)
        if not ok:
            problems.append((ptr, ref[:80], "unresolved"))
            continue
        graph.setdefault(owner(ptr), []).append(owner(ref) if ref != "#" else "#")

    # cycle detection (iterative DFS)
    color: dict[str, int] = {}
    cyclic: set = set()
    for start in list(graph):
        if color.get(start) == 2:
            continue
        stack = [(start, iter(sorted(set(graph.get(start, ())))))]
        color[start] = 1
        while stack:
            cur, it = stack[-1]
            advanced = False
            for nxt in it:
                c = color.get(nxt, 0)
                if c == 1:
                    cyclic.add(nxt)
                elif c == 0 and nxt in graph:
                    color[nxt] = 1
                    stack.append((nxt, iter(sorted(set(graph.get(nxt, ()))))))
                    advanced = True
                    break
            if not advanced:
                color[cur] = 2
                stack.pop()
    for c in sorted(cyclic):
        problems.append((c, c, "circular"))

    if graph and not cyclic:
        memo: dict[str, int] = {}

        def size(ptr: str, depth: int) -> int:
            if depth > 64:
                return 10 ** 9
            if ptr in memo:
                return memo[ptr]
            total = 1
            for tgt in graph.get(ptr, ()):
                total += size(tgt, depth + 1)
                if total > 100_000:
                    break
            memo[ptr] = total
            return total

        if max(size(p, 0) for p in graph) > 5000:
            problems.append(("#", "#", "expansion"))
    return problems


def _types_of(node: dict):
    return node.get("type")


def _is_object_schema(node: dict) -> bool:
    t = node.get("type")
    return t == "object" or (isinstance(t, list) and "object" in t) or (t is None and "properties" in node)


def _allows_null(node: dict, root, seen: frozenset = frozenset(), depth: int = 0) -> bool:
    if depth > 32 or not isinstance(node, dict):
        return False
    t = node.get("type")
    if t == "null" or (isinstance(t, list) and "null" in t):
        return True
    if node.get("nullable") is True:
        return True
    for k in ("anyOf", "oneOf"):
        v = node.get(k)
        if isinstance(v, list) and any(isinstance(x, dict) and _allows_null(x, root, seen, depth + 1) for x in v):
            return True
    if isinstance(node.get("enum"), list) and None in node["enum"]:
        return True
    ref = node.get("$ref")
    if isinstance(ref, str) and ref not in seen:
        tgt, ok = _resolve_pointer(root, ref)
        if ok and isinstance(tgt, dict) and tgt is not node:
            return _allows_null(tgt, root, seen | {ref}, depth + 1)
    return False


# ---------------------------------------------------------------- tool 1: schema compat

_NAME_CLAUDE_OPENAI = re.compile(r"^[a-zA-Z0-9_-]{1,64}$")
_NAME_GEMINI = re.compile(r"^[a-zA-Z_][a-zA-Z0-9_.:-]{0,63}$")
_NAME_MCP = re.compile(r"^[a-zA-Z0-9_.-]{1,128}$")

_OPENAI_UNSUPPORTED = {
    "oneOf": "Replace oneOf with anyOf.",
    "allOf": "Inline/merge the allOf subschemas into one object.",
    "not": "Remove not and express the constraint in the description or validate server-side.",
    "if": "Remove if/then/else conditional schemas.", "then": "Remove if/then/else conditional schemas.", "else": "Remove if/then/else conditional schemas.",
    "dependentRequired": "Remove dependentRequired.", "dependentSchemas": "Remove dependentSchemas.", "dependencies": "Remove dependencies.",
    "patternProperties": "Replace patternProperties with explicit properties.",
    "unevaluatedProperties": "Remove unevaluatedProperties and set additionalProperties: false.",
    "propertyNames": "Remove propertyNames.",
    "minProperties": "Remove minProperties/maxProperties.", "maxProperties": "Remove minProperties/maxProperties.",
    "minLength": "Remove minLength/maxLength and describe the limit in the description.", "maxLength": "Remove minLength/maxLength and describe the limit in the description.",
    "uniqueItems": "Remove uniqueItems and enforce uniqueness server-side.",
    "prefixItems": "Use items instead of prefixItems.", "contains": "Remove contains.",
    "additionalItems": "Remove additionalItems.", "unevaluatedItems": "Remove unevaluatedItems.",
    "minContains": "Remove minContains/maxContains.", "maxContains": "Remove minContains/maxContains.",
    "contentEncoding": "Remove contentEncoding/contentMediaType.", "contentMediaType": "Remove contentEncoding/contentMediaType.",
}
_OPENAI_FORMATS = frozenset({"date-time", "time", "date", "duration", "email", "hostname", "ipv4", "ipv6", "uuid"})
_OPENAI_REF_SIBLINGS_OK = frozenset()


def _check_targets(v) -> list[str]:
    if v is None:
        return list(DEFAULT_TARGETS)
    if isinstance(v, str):
        v = [x.strip() for x in v.split(",") if x.strip()]
    if not isinstance(v, list) or not v or not all(isinstance(x, str) for x in v):
        raise InputError("MCG_INPUT_INVALID", "targets must be a list of: " + ", ".join(TARGETS) + ".")
    out = []
    for x in v:
        x2 = x.strip().lower().replace("-", "_")
        if x2 in ("openai", "openai_strict"):
            x2 = "openai_strict"
        if x2 in ("anthropic",):
            x2 = "claude"
        if x2 not in TARGETS:
            raise InputError("MCG_INPUT_INVALID", "targets must be a list of: " + ", ".join(TARGETS) + ".")
        if x2 not in out:
            out.append(x2)
    return out


def _short(v, n=60) -> str:
    s = v if isinstance(v, str) else json.dumps(v, ensure_ascii=False, default=str)
    return s if len(s) <= n else s[: n - 1] + "…"


def _tool_label(t: ToolDef) -> str:
    return t.name if isinstance(t.name, str) and t.name else "<unnamed>"


def audit_tool_common(t: ToolDef, issues: list[dict], seen: dict) -> None:
    loc = t.location
    name = t.name
    label = _tool_label(t)
    if not isinstance(name, str) or not name:
        issues.append(issue("MCS_TOOL_NAME_INVALID", "HIGH", loc, "Tool has no valid string name.", "Give the tool a non-empty string name."))
    else:
        seen[name] = seen.get(name, 0) + 1
        if seen[name] == 2:
            issues.append(issue("MCS_TOOL_NAME_DUPLICATE", "HIGH", loc, f"Tool name '{_short(name)}' is defined more than once.", "Use unique tool names."))
        if not _NAME_MCP.match(name):
            issues.append(issue("MCS_TOOL_NAME_INVALID", "HIGH", loc, f"Tool name '{_short(name)}' does not match the MCP tool name rules (letters, digits, '_', '-', '.', max 128).", "Rename the tool using [A-Za-z0-9_.-]."))
    if t.description is None or (isinstance(t.description, str) and not t.description.strip()):
        issues.append(issue("MCS_TOOL_DESCRIPTION_MISSING", "LOW", loc, f"Tool '{_short(label)}' has no description.", "Add a description that says what the tool does and when an agent should call it."))
    elif not isinstance(t.description, str):
        issues.append(issue("MCS_TOOL_DESCRIPTION_MISSING", "LOW", loc, f"Tool '{_short(label)}' description is not a string.", "Use a string description."))


def _audit_schema_target(t: ToolDef, schema, target: str, issues: list[dict], which: str = "inputSchema") -> str:
    """Check one schema for one target; returns compatible|warning|incompatible."""
    label = _short(_tool_label(t))
    base = f"{t.location}/{which}"
    before = len(issues)

    def add(code, sev, ptr, msg, hint, **kw):
        issues.append(issue(code, sev, f"{base}{ptr[1:] if ptr.startswith('#') else ptr}", f"[{target}] Tool '{label}': {msg}", hint, target=target, tool=label, **kw))

    if schema is None:
        if which == "inputSchema":
            add("MCS_INPUT_SCHEMA_MISSING", "HIGH", "#", "has no input schema (required by MCP and by provider tool APIs).", 'Define inputSchema as {"type": "object", "properties": {}}.')
        return _verdict(issues[before:])
    if isinstance(schema, bool) or not isinstance(schema, dict):
        add("MCS_INPUT_SCHEMA_NOT_OBJECT", "HIGH", "#", "input schema is not a JSON object.", 'Use a JSON Schema object with "type": "object".')
        return "incompatible"
    nodes = walk_schema(schema)
    root_type = schema.get("type")
    if root_type != "object":
        if not (root_type is None and "properties" in schema):
            add("MCS_ROOT_NOT_OBJECT", "HIGH", "#", f"root schema type is {_short(root_type) if root_type is not None else 'missing'}, not 'object'.", 'Set the root schema to {"type": "object", "properties": {...}}.')
        else:
            add("MCS_ROOT_TYPE_MISSING", "LOW", "#", "root schema has properties but no \"type\": \"object\".", 'Add "type": "object" to the root schema.')
    if root_type is None and "properties" not in schema and any(k in schema for k in ("anyOf", "oneOf", "allOf")):
        pass

    # references
    for ptr, ref, kind in _check_refs(schema, nodes):
        if kind == "external":
            add("MCS_REF_EXTERNAL", "HIGH", ptr, f"uses an external $ref '{_short(ref)}'.", "Inline the referenced schema or move it into $defs.")
        elif kind == "unresolved":
            add("MCS_REF_UNRESOLVED", "HIGH", ptr, f"$ref '{_short(ref)}' cannot be resolved inside the schema.", "Point $ref at an existing #/$defs/<Name> entry.")
        elif kind == "circular":
            sev = "MEDIUM" if target in ("claude", "gemini_json_schema") else "HIGH"
            add("MCS_REF_CIRCULAR", sev, ptr, "contains a circular $ref chain.", "Break the cycle or document recursion limits; some providers reject recursive schemas.")
        elif kind == "expansion":
            add("MCS_REF_EXPANSION_LIMIT", "MEDIUM", ptr, "$ref graph expands beyond 5,000 nodes (exponential DAG).", "Flatten shared definitions.")

    for node, ptr, depth, is_root in nodes:
        # required references
        req = node.get("required")
        props = node.get("properties")
        if req is not None:
            if not isinstance(req, list) or not all(isinstance(x, str) for x in req):
                add("MCS_REQUIRED_INVALID", "HIGH", ptr, "'required' is not an array of strings.", "Use an array of property names.")
            elif isinstance(props, dict):
                missing = [x for x in req if x not in props]
                if missing:
                    add("MCS_REQUIRED_UNKNOWN_PROPERTY", "HIGH", ptr, f"'required' lists undefined properties: {', '.join(_short(m, 30) for m in missing[:5])}.", "Remove them from required or declare them in properties.")
            elif props is None and req:
                add("MCS_REQUIRED_UNKNOWN_PROPERTY", "MEDIUM", ptr, "'required' is set but 'properties' is missing.", "Declare the required properties in properties.")
        ty = node.get("type")
        tlist = ty if isinstance(ty, list) else ([ty] if ty is not None else [])
        bad = [x for x in tlist if not isinstance(x, str) or x not in VALID_TYPES]
        if bad:
            add("MCS_TYPE_INVALID", "HIGH", ptr, f"uses non-standard type {_short(bad)}.", "Use string, number, integer, boolean, object, array or null.")

        if target == "openai_strict":
            _openai_node(node, ptr, is_root, add, schema)
        elif target == "gemini":
            _gemini_node(node, ptr, is_root, add)
        elif target == "gemini_json_schema":
            if isinstance(ty, list):
                pass
        elif target == "claude":
            if is_root and any(k in node for k in ("anyOf", "oneOf")) and root_type != "object":
                add("MCS_ROOT_NOT_OBJECT", "HIGH", ptr, "root schema uses anyOf/oneOf.", "Wrap the union in an object schema.")

    if target == "openai_strict":
        depth = _schema_depth(schema)
        if depth > 5:
            add("MCS_OPENAI_NESTING_DEEP", "MEDIUM", "#", f"schema nesting depth {depth} exceeds the commonly enforced limit of 5.", "Flatten nested objects.")
        enums = sum(len(n["enum"]) for n, _, _, _ in nodes if isinstance(n.get("enum"), list))
        if enums > 1000:
            add("MCS_OPENAI_ENUM_LIMIT", "MEDIUM", "#", f"{enums} enum values exceed the 1,000 limit.", "Reduce enum values.")
        nprops = sum(len(n["properties"]) for n, _, _, _ in nodes if isinstance(n.get("properties"), dict))
        if nprops > 100:
            add("MCS_OPENAI_PROPERTY_LIMIT", "MEDIUM", "#", f"{nprops} properties exceed the 100 property limit.", "Split the tool or reduce parameters.")
    if target in ("gemini", "gemini_json_schema"):
        depth = _schema_depth(schema)
        if depth > 10:
            add("MCS_GEMINI_NESTING_DEEP", "MEDIUM", "#", f"schema nesting depth {depth} is high for Gemini.", "Flatten nested objects.")
    return _verdict(issues[before:])


def _schema_depth(schema) -> int:
    best = 0
    stack = [(schema, 1)]
    n = 0
    while stack:
        node, d = stack.pop()
        n += 1
        if n > MAX_WALK_NODES:
            break
        if isinstance(node, list):
            for s in node:
                stack.append((s, d))
            continue
        if not isinstance(node, dict):
            continue
        best = max(best, d)
        for k in ("properties", "$defs", "definitions"):
            v = node.get(k)
            if isinstance(v, dict):
                for s in v.values():
                    stack.append((s, d + 1 if k == "properties" else d))
        for k in ("anyOf", "oneOf", "allOf"):
            v = node.get(k)
            if isinstance(v, list):
                for s in v:
                    stack.append((s, d))
        if isinstance(node.get("items"), (dict, list)):
            stack.append((node["items"], d + 1))
        if isinstance(node.get("additionalProperties"), dict):
            stack.append((node["additionalProperties"], d + 1))
    return best


def _verdict(new_issues: list[dict]) -> str:
    if any(i["severity"] in FAIL_SEVERITIES for i in new_issues):
        return "incompatible"
    if any(i["severity"] in ("MEDIUM", "LOW") for i in new_issues):
        return "warning"
    return "compatible"


def _openai_node(node: dict, ptr: str, is_root: bool, add, root: dict) -> None:
    for kw, hint in _OPENAI_UNSUPPORTED.items():
        if kw in node:
            add("MCS_OPENAI_UNSUPPORTED_KEYWORD", "HIGH", ptr, f"uses '{kw}', which OpenAI strict mode does not support.", hint, keyword=kw)
    if is_root and "anyOf" in node:
        add("MCS_OPENAI_ROOT_ANYOF", "HIGH", ptr, "root schema uses anyOf, which strict mode forbids at the root.", "Use a single object root.")
    if "$ref" in node:
        ref = node.get("$ref")
        if isinstance(ref, str) and ref.startswith("#") and not (ref.startswith("#/$defs/") or ref.startswith("#/definitions/") or ref == "#"):
            add("MCS_OPENAI_REF_NOT_DEFS", "HIGH", ptr, f"$ref '{_short(ref)}' does not point into $defs/definitions.", "Move the target into $defs and reference #/$defs/<Name>.")
        sib = [k for k in node if k != "$ref"]
        if sib:
            add("MCS_OPENAI_REF_SIBLINGS", "HIGH", ptr, f"$ref has sibling keywords ({', '.join(sib[:5])}), which strict mode rejects.", 'Wrap it: {"anyOf": [{"$ref": "..."}], "description": "..."}.', keyword="$ref")
    if _is_object_schema(node) and "properties" not in node and "$ref" not in node:
        add("MCS_OPENAI_OBJECT_NO_PROPERTIES", "MEDIUM", ptr, "object schema has no 'properties'; strict mode expects explicit properties.", "Declare properties explicitly (free-form objects are not supported in strict mode).", keyword="properties")
    if _is_object_schema(node):
        ap = node.get("additionalProperties", None)
        if ap is not False:
            if isinstance(ap, dict):
                add("MCS_OPENAI_ADDITIONAL_PROPERTIES", "HIGH", ptr, "object uses a schema-valued additionalProperties (free-form dict), which strict mode rejects.", "Replace the dict with explicitly declared properties, or accept a JSON string parameter.", keyword="additionalProperties")
            else:
                add("MCS_OPENAI_ADDITIONAL_PROPERTIES", "HIGH", ptr, "object does not set additionalProperties: false.", 'Add "additionalProperties": false to every object schema.', keyword="additionalProperties")
        props = node.get("properties")
        if isinstance(props, dict) and props:
            req = node.get("required") if isinstance(node.get("required"), list) else []
            opt = [p for p in props if p not in req]
            if opt:
                nn = [p for p in opt if isinstance(props[p], dict) and not _allows_null(props[p], root)]
                msg = f"properties not listed in required: {', '.join(_short(p, 30) for p in opt[:6])}."
                hint = "Strict mode requires every property in 'required'; make optional parameters nullable (anyOf [T, null])."
                add("MCS_OPENAI_OPTIONAL_NOT_REQUIRED", "HIGH", ptr, msg, hint, keyword="required", non_nullable_optional=nn[:10])
    fmt = node.get("format")
    if isinstance(fmt, str) and fmt not in _OPENAI_FORMATS:
        add("MCS_OPENAI_FORMAT_UNSUPPORTED", "MEDIUM", ptr, f"format '{_short(fmt, 30)}' is not in the supported strict-mode formats.", "Remove the format or use a supported one (date-time, date, email, uuid, ...).", keyword="format")


def _gemini_node(node: dict, ptr: str, is_root: bool, add) -> None:
    ty = node.get("type")
    if isinstance(ty, list):
        add("MCS_GEMINI_TYPE_ARRAY", "HIGH", ptr, f"uses an array type {_short(ty)} which the Gemini parameters (OpenAPI subset) rejects.", 'Use a single type and "nullable": true for optional nulls.', keyword="type")
    elif ty == "null":
        add("MCS_GEMINI_NULL_TYPE", "MEDIUM", ptr, "uses type 'null'; the legacy Gemini Schema type enum has no NULL (works only if the client SDK rewrites it to nullable: true).", 'Use "nullable": true on the parent schema instead of a null type/branch, or parametersJsonSchema.', keyword="type")
    for kw in ("$ref", "$defs", "definitions"):
        if kw in node:
            add("MCS_GEMINI_REF_UNSUPPORTED", "HIGH", ptr, f"uses '{kw}', which the legacy Gemini parameters field does not support.", "Inline $defs/$ref, or send the schema via parametersJsonSchema (target gemini_json_schema).", keyword=kw)
    if node.get("additionalProperties", None) is False and "additionalProperties" in node:
        add("MCS_GEMINI_ADDITIONAL_PROPERTIES_FALSE", "INFO", ptr, "sets 'additionalProperties': false, which legacy Gemini parameters ignores (harmless; required by OpenAI strict mode).", "No action needed unless a client rejects the keyword.", keyword="additionalProperties")
    elif "additionalProperties" in node:
        add("MCS_GEMINI_UNSUPPORTED_KEYWORD", "HIGH", ptr, "uses schema-valued or true 'additionalProperties', which the legacy Gemini parameters field rejects.", "Remove additionalProperties (describe dict values in the description) or use parametersJsonSchema.", keyword="additionalProperties")
    for kw in ("patternProperties", "prefixItems", "uniqueItems", "multipleOf", "dependentRequired", "dependentSchemas", "unevaluatedProperties", "const", "oneOf", "allOf", "not", "$schema", "propertyNames", "if", "then", "else"):
        if kw in node:
            sev = "MEDIUM" if kw == "$schema" else "HIGH"
            fix = {"additionalProperties": "Remove additionalProperties (describe dict values in the description) or use parametersJsonSchema.",
                   "const": 'Replace const with a single-value enum: {"enum": [value]}.',
                   "oneOf": "Use anyOf instead of oneOf.", "allOf": "Merge allOf subschemas.",
                   "$schema": "Remove $schema from function parameter schemas."}.get(kw, f"Remove {kw} or use parametersJsonSchema.")
            add("MCS_GEMINI_UNSUPPORTED_KEYWORD", sev, ptr, f"uses '{kw}', which the legacy Gemini parameters field rejects or ignores.", fix, keyword=kw)
    for kw in ("exclusiveMinimum", "exclusiveMaximum"):
        if kw in node and not isinstance(node[kw], bool):
            add("MCS_GEMINI_EXCLUSIVE_NUMERIC", "HIGH", ptr, f"uses numeric '{kw}', which the OpenAPI 3.0 subset does not allow.", f"Use minimum/maximum instead (the Gemini Schema proto has no exclusive bound), or parametersJsonSchema.", keyword=kw)
    en = node.get("enum")
    if isinstance(en, list) and any(not isinstance(v, str) for v in en):
        add("MCS_GEMINI_ENUM_NON_STRING", "HIGH", ptr, "enum contains non-string values; legacy Gemini enum is a list of strings.", "Use string enum values or parametersJsonSchema.", keyword="enum")
    is_arr = ty == "array" or (isinstance(ty, list) and "array" in ty)
    if is_arr and "items" not in node:
        add("MCS_GEMINI_ARRAY_NO_ITEMS", "HIGH", ptr, "array schema has no 'items'.", 'Add "items": {"type": ...}.', keyword="items")
    if _is_object_schema(node) and isinstance(node.get("properties"), dict) and not node["properties"] and not is_root:
        add("MCS_GEMINI_EMPTY_PROPERTIES", "MEDIUM", ptr, "nested object has empty properties.", "Avoid empty objects or describe the expected keys.")
    if "default" in node:
        add("MCS_GEMINI_DEFAULT_KEYWORD", "LOW", ptr, "uses 'default', which some Gemini clients ignore or reject.", "Describe defaults in the description if clients fail.")
    if is_root and "anyOf" in node:
        add("MCS_ROOT_NOT_OBJECT", "HIGH", ptr, "root schema uses anyOf.", "Use a single object root.")


def _audit_output_schema(t: ToolDef, issues: list[dict]) -> None:
    """outputSchema is validated by the MCP host, not sent as provider parameters: apply common JSON Schema rules only."""
    schema = t.output_schema
    label = _short(_tool_label(t))
    base = f"{t.location}/outputSchema"

    def add(code, sev, ptr, msg, hint):
        issues.append(issue(code, sev, f"{base}{ptr[1:] if ptr.startswith('#') else ptr}", f"[outputSchema] Tool '{label}': {msg}", hint, tool=label))

    if isinstance(schema, bool) or not isinstance(schema, dict):
        add("MCS_OUTPUT_SCHEMA_NOT_OBJECT", "MEDIUM", "#", "output schema is not a JSON object.", "Use a JSON Schema object.")
        return
    nodes = walk_schema(schema)
    if schema.get("type") != "object":
        add("MCS_OUTPUT_ROOT_NOT_OBJECT", "MEDIUM", "#", "output schema root type is not 'object' (MCP requires an object root).", 'Set "type": "object".')
    for ptr, ref, kind in _check_refs(schema, nodes):
        if kind in ("external", "unresolved"):
            add("MCS_REF_UNRESOLVED" if kind == "unresolved" else "MCS_REF_EXTERNAL", "MEDIUM", ptr, f"$ref '{_short(ref)}' is {kind}.", "Use resolvable internal references.")
        elif kind == "circular":
            add("MCS_REF_CIRCULAR", "INFO", ptr, "contains a circular $ref chain.", "Check host support for recursive schemas.")
    for node, ptr, _, _ in nodes:
        req = node.get("required")
        props = node.get("properties")
        if isinstance(req, list) and isinstance(props, dict):
            missing = [x for x in req if isinstance(x, str) and x not in props]
            if missing:
                add("MCS_REQUIRED_UNKNOWN_PROPERTY", "MEDIUM", ptr, "'required' lists undefined properties.", "Fix required/properties.")
        ty = node.get("type")
        tlist = ty if isinstance(ty, list) else ([ty] if ty is not None else [])
        if any(not isinstance(x, str) or x not in VALID_TYPES for x in tlist):
            add("MCS_TYPE_INVALID", "MEDIUM", ptr, "uses a non-standard type.", "Use standard JSON Schema types.")


def mcpspec_audit_schema_compat(path: str | None = None, directory: str | None = None, content: str | None = None,
                                content_format: str = "auto", targets=None, check_output_schema: bool = True,
                                strict: bool = False, verbose: bool = False, max_issues: int | None = None,
                                tools_path: str | None = None) -> dict:
    if tools_path is None:
        _one_of(path, directory, content)
    elif path is not None or directory is not None or content is not None:
        raise InputError("MCG_INPUT_INVALID", "tools_path cannot be combined with path, directory or content.")
    tg = _check_targets(targets)
    check_out = _check_bool(check_output_schema, "check_output_schema") if check_output_schema is not None else True
    tools, meta = _load_tools(path, directory, content, content_format, tools_path)
    issues: list[dict] = []
    for pe in meta.get("parse_errors", []):
        issues.append(issue(pe["code"], "MEDIUM", pe["location"], pe["message"], "Fix the syntax error so tools in this file can be analysed."))
    if meta.get("duplicate_keys"):
        issues.append(issue("MCS_JSON_DUPLICATE_KEYS", "LOW", None, "The JSON snapshot contains duplicate object keys; the last value wins.", "Remove duplicate keys."))
    if not tools and meta.get("kind") != "markdown":
        issues.append(issue("MCS_NO_TOOLS_FOUND", "MEDIUM", meta.get("root"), "No MCP tool definitions were found in the input.",
                            "Pass a tools/list JSON snapshot, or Python sources that register tools with @mcp.tool()."))
    seen: dict = {}
    matrix: dict = {}
    per_target = {t: {"compatible": 0, "warning": 0, "incompatible": 0} for t in tg}
    for t in tools:
        audit_tool_common(t, issues, seen)
        row = {}
        for target in tg:
            v = _audit_schema_target(t, t.input_schema, target, issues)
            if target in ("claude", "openai_strict") and isinstance(t.name, str) and t.name and not _NAME_CLAUDE_OPENAI.match(t.name):
                issues.append(issue("MCS_TOOL_NAME_TARGET", "HIGH", t.location, f"[{target}] Tool name '{_short(t.name)}' must match ^[a-zA-Z0-9_-]{{1,64}}$.", "Rename using letters, digits, '_' or '-', max 64 characters.", target=target))
                v = "incompatible"
            if target in ("gemini", "gemini_json_schema") and isinstance(t.name, str) and t.name and not _NAME_GEMINI.match(t.name):
                issues.append(issue("MCS_TOOL_NAME_TARGET", "HIGH", t.location, f"[{target}] Tool name '{_short(t.name)}' must start with a letter or '_' and match ^[a-zA-Z_][a-zA-Z0-9_.:-]{{0,63}}$.", "Rename so the name starts with a letter or underscore, max 64 characters.", target=target))
                v = "incompatible"
            row[target] = v
            per_target[target][v] += 1
        if check_out and t.output_schema is not None:
            _audit_output_schema(t, issues)
        matrix[_tool_label(t) if _tool_label(t) not in matrix else f"{_tool_label(t)}@{t.location}"] = row
        for p in t.extra.get("problems", []):
            if p == "variadic":
                issues.append(issue("MCS_AST_VARIADIC_PARAMS", "HIGH", t.location, f"Tool '{_short(_tool_label(t))}' uses *args/**kwargs, which FastMCP rejects.", "Declare explicit parameters."))
        skipped = t.extra.get("skipped_injected_params")
        if skipped:
            issues.append(issue("MCS_AST_INJECTED_PARAM_SKIPPED", "INFO", t.location, f"Injected parameter(s) excluded from the schema: {', '.join(skipped[:5])}.", "No action needed; Context parameters are not part of inputSchema."))
    for note in meta.get("notes", []):
        if note.get("code") == "MCG_AST_UNRESOLVED_TYPE":
            issues.append(issue("MCG_AST_UNRESOLVED_TYPE", "INFO", None, f"Type '{_short(note.get('type'), 40)}' could not be resolved statically; treated as unconstrained.", "Use built-in types or models defined in the scanned sources."))
        elif note.get("code") == "MCG_AST_DYNAMIC_SCHEMA":
            issues.append(issue("MCG_AST_DYNAMIC_SCHEMA", "INFO", note.get("location"), "A Tool(...) schema is built dynamically and was not evaluated.", "Export a tools/list JSON snapshot for dynamic schemas."))
    # de-duplicate INFO notes
    uniq = []
    keys = set()
    for i in issues:
        k = (i["code"], i["message"], i["location"])
        if k in keys:
            continue
        keys.add(k)
        uniq.append(i)
    issues = uniq
    summary = {
        "headline": _headline("Schema compatibility", issues, f"{len(tools)} tool(s), targets: {', '.join(tg)}"),
        "tools_checked": len(tools),
        "input_kind": meta.get("kind"),
        "input_mode": meta.get("input_mode"),
        "targets": tg,
        "per_target": per_target,
        "rules_note": "Static rule check against documented provider constraints; provider behaviour can change. gemini = legacy functionDeclarations.parameters (OpenAPI 3.0 subset).",
    }
    data = {"matrix": matrix, "tools": [{"name": t.name if isinstance(t.name, str) else None, "location": t.location, "source": t.source} for t in tools[:200]]}
    return envelope(T_COMPAT, issues, summary, data, _next_action(issues, "All checked tools are compatible with the selected targets."), verbose, max_issues, strict)


# ---------------------------------------------------------------- token estimation

_RE_ASCII_WORD = re.compile(r"[A-Za-z]+")
_RE_DIGITS = re.compile(r"[0-9]+")
_RE_HANGUL = re.compile(r"[\uAC00-\uD7A3\u1100-\u11FF\u3130-\u318F]")
_RE_CJK = re.compile(r"[\u3040-\u30FF\u4E00-\u9FFF\u3400-\u4DBF]")
_RE_PUNCT = re.compile(r"[^\w\s]", re.UNICODE)
_RE_SPACES = re.compile(r"[ \t]+")
TOKEN_METHOD = "heuristic_v1_char_class_compact_json"
FRAMING_PER_TOOL = 12


def estimate_tokens(text: str, is_json: bool = False) -> int:
    if not text:
        return 0
    aw = sum(len(m) for m in _RE_ASCII_WORD.findall(text))
    dg = sum(len(m) for m in _RE_DIGITS.findall(text))
    hg = len(_RE_HANGUL.findall(text))
    cj = len(_RE_CJK.findall(text))
    punct_matches = _RE_PUNCT.findall(text)
    underscores = text.count("_")
    # \w includes underscore and letters/digits of all scripts; punctuation excludes them.
    punct = sum(1 for c in punct_matches if c != "_")
    newlines = text.count("\n")
    spaces = _RE_SPACES.findall(text)
    space_runs = sum(math.ceil(len(m) / 4) for m in spaces)
    space_chars = sum(len(m) for m in spaces)
    other = max(0, len(text) - aw - dg - hg - cj - punct - underscores - newlines - space_chars - text.count("\r"))
    raw = (aw / 4.0 + dg / 2.5 + hg * 0.90 + cj * 1.10 + other * 1.20 + punct * (0.55 if is_json else 0.65)
           + underscores * 0.40 + newlines * 0.50 + (0.0 if is_json else space_runs * 0.50))
    return max(1, math.ceil(raw))


def _compact(obj) -> str:
    return json.dumps(obj, ensure_ascii=False, separators=(",", ":"), sort_keys=False, default=str)


def _tool_payload(t: ToolDef) -> dict:
    d: dict = {"name": t.name, "description": t.description or ""}
    if t.input_schema is not None:
        d["inputSchema"] = t.input_schema
    if t.output_schema is not None:
        d["outputSchema"] = t.output_schema
    return d


def _docs_in_dir(meta: dict) -> list[tuple[str, str]]:
    root = meta.get("_root")
    files = meta.get("_files")
    if root is None:
        return []
    out = []
    for f in files:
        rel = f.relative_to(root)
        if f.name in DOC_NAMES and len(rel.parts) <= 3:
            txt = _read_small(f)
            if txt is not None:
                out.append((rel.as_posix(), txt))
    return out


def _sentences(text: str) -> list[str]:
    return [s.strip() for s in re.split(r"(?<=[.!?。])\s+|\n+", text) if len(s.strip()) >= 80]


def mcpspec_budget_tokens(path: str | None = None, directory: str | None = None, content: str | None = None,
                         content_format: str = "auto", budget: int | None = None, per_tool_warn_tokens: int = 500,
                         include_docs: bool = True, strict: bool = False, verbose: bool = False,
                         max_issues: int | None = None) -> dict:
    _one_of(path, directory, content)
    budget = _check_int(budget, "budget", 1, 10_000_000)
    ptw = _check_int(per_tool_warn_tokens, "per_tool_warn_tokens", 10, 1_000_000) or 500
    inc_docs = _check_bool(include_docs, "include_docs") if include_docs is not None else True
    tools, meta = _load_tools(path, directory, content, content_format)
    issues: list[dict] = []
    for pe in meta.get("parse_errors", []):
        issues.append(issue(pe["code"], "MEDIUM", pe["location"], pe["message"], "Fix the syntax error so tools in this file can be analysed."))
    per_tool = []
    tool_total = 0
    sent_owner: dict[str, str] = {}
    for t in tools:
        payload = _tool_payload(t)
        tok = estimate_tokens(_compact(payload), True) + FRAMING_PER_TOOL
        desc = t.description if isinstance(t.description, str) else ""
        dtok = estimate_tokens(desc)
        stok = estimate_tokens(_compact(t.input_schema), True) if t.input_schema is not None else 0
        per_tool.append({"name": t.name if isinstance(t.name, str) else None, "location": t.location, "tokens": tok,
                         "description_tokens": dtok, "input_schema_tokens": stok})
        tool_total += tok
        label = _short(_tool_label(t))
        if tok > ptw:
            issues.append(issue("MCT_TOOL_TOO_LARGE", "MEDIUM", t.location, f"Tool '{label}' costs about {tok} tokens (> {ptw}).", "Shorten the description and parameter descriptions; move long guidance into a SKILL.md."))
        if len(desc) > 600:
            issues.append(issue("MCT_DESCRIPTION_LONG", "LOW", t.location, f"Tool '{label}' description is {len(desc)} characters.", "Keep descriptions under ~600 characters: purpose, when to use, key limits."))
        if isinstance(t.input_schema, dict):
            try:
                nodes = walk_schema(t.input_schema)
            except GateError:
                nodes = []
            for node, ptr, _, _ in nodes:
                en = node.get("enum")
                if isinstance(en, list) and len(en) > 20:
                    issues.append(issue("MCT_ENUM_LARGE", "LOW", f"{t.location}{ptr[1:]}", f"Tool '{label}' has an enum with {len(en)} values.", "Shorten the enum or describe the allowed format instead."))
                ex = node.get("examples")
                if isinstance(ex, list) and ex:
                    et = estimate_tokens(_compact(ex), True)
                    if stok and et > 0.25 * stok and et > 30:
                        issues.append(issue("MCT_EXAMPLES_HEAVY", "LOW", f"{t.location}{ptr[1:]}", f"Tool '{label}' schema examples cost about {et} tokens.", "Keep at most one short example per parameter."))
            for s in _sentences(desc + " " + " ".join(n.get("description", "") for n, _, _, _ in nodes if isinstance(n.get("description"), str))):
                prev = sent_owner.get(s)
                if prev is not None and prev != label:
                    issues.append(issue("MCT_DUPLICATE_SENTENCE", "LOW", t.location, f"Tool '{label}' repeats a long sentence already used by tool '{prev}'.", "Move shared guidance into the server instructions or SKILL.md."))
                else:
                    sent_owner[s] = label
    docs = []
    doc_total = 0
    if meta.get("kind") == "markdown":
        tok = estimate_tokens(meta["text"])
        docs.append({"file": meta["label"], "tokens": tok, "chars": len(meta["text"])})
        doc_total += tok
    elif inc_docs and meta.get("_root") is not None:
        for rel, txt in _docs_in_dir(meta):
            tok = estimate_tokens(txt)
            docs.append({"file": rel, "tokens": tok, "chars": len(txt)})
            doc_total += tok
            if tok > 5000:
                issues.append(issue("MCT_DOC_TOO_LARGE", "MEDIUM", rel, f"{rel} costs about {tok} tokens.", "Split the document or move reference details into linked files loaded on demand."))
    if not tools and meta.get("kind") != "markdown":
        issues.append(issue("MCT_NO_TOOLS_FOUND", "INFO", meta.get("root"), "No MCP tool definitions were found in the input.", "Pass a tools/list JSON snapshot or Python sources."))
    total = tool_total + doc_total
    if budget is not None and total > budget:
        issues.append(issue("MCT_BUDGET_EXCEEDED", "MEDIUM", None, f"Estimated {total} tokens exceed the budget of {budget}.", "Reduce tool descriptions, split tool sets, or load skills on demand."))
    per_tool.sort(key=lambda x: -x["tokens"])
    summary = {
        "headline": f"Approximate token budget: {total} tokens ({tool_total} for {len(tools)} tool(s), {doc_total} for {len(docs)} doc(s)); {len(issues)} finding(s).",
        "total_tokens": total,
        "tools_tokens": tool_total,
        "docs_tokens": doc_total,
        "tools_checked": len(tools),
        "budget": budget,
        "within_budget": None if budget is None else total <= budget,
        "is_approximate": True,
        "method": TOKEN_METHOD,
        "approximation_note": "Heuristic estimate, not a model tokenizer. Typical deviation about -15%..+20%; ranges are given per item.",
    }
    data = {
        "is_approximate": True,
        "per_tool": [{**p, "range_low": math.floor(p["tokens"] * 0.85), "range_high": math.ceil(p["tokens"] * 1.2)} for p in per_tool[:200]],
        "docs": docs,
        "framing_overhead_per_tool": FRAMING_PER_TOOL,
    }
    return envelope(T_TOKENS, issues, summary, data, _next_action(issues, "Token budget looks reasonable; estimates are approximate."), verbose, max_issues, strict)


# ---------------------------------------------------------------- manifests

def _yaml_subset(text: str) -> tuple[dict, bool]:
    """Minimal YAML subset: 'key: value', quoted strings, '-' lists, '|' and '>' blocks. Anchors are flagged."""
    root: dict = {}
    stack: list[tuple[int, dict]] = [(-1, root)]
    unsupported = False
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        raw = lines[i]
        i += 1
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        indent = len(raw) - len(raw.lstrip(" "))
        s = raw.strip()
        if s.startswith("- "):
            continue
        m = re.match(r"^([A-Za-z0-9_.\-\"']+)\s*:\s*(.*)$", s)
        if not m:
            continue
        key = m.group(1).strip("\"'")
        val = m.group(2).strip()
        while len(stack) > 1 and indent <= stack[-1][0]:
            stack.pop()
        parent = stack[-1][1]
        if val in ("|", ">", "|-", ">-", "|+", ">+"):
            block = []
            while i < len(lines) and (not lines[i].strip() or len(lines[i]) - len(lines[i].lstrip(" ")) > indent):
                block.append(lines[i].strip())
                i += 1
            parent[key] = ("\n" if val.startswith("|") else " ").join(block).strip()
            continue
        if val == "":
            child: dict = {}
            parent[key] = child
            stack.append((indent, child))
            continue
        if val[0] in "&*":
            unsupported = True
        if (val.startswith('"') and val.endswith('"') and len(val) >= 2) or (val.startswith("'") and val.endswith("'") and len(val) >= 2):
            val = val[1:-1]
        else:
            val = re.sub(r"\s+#.*$", "", val)
        parent[key] = val
    return root, unsupported


def _frontmatter(text: str) -> tuple[dict | None, bool]:
    lines = text.splitlines()
    if not lines or lines[0].strip() != "---":
        return None, False
    for j in range(1, min(len(lines), 500)):
        if lines[j].strip() in ("---", "..."):
            d, unsup = _yaml_subset("\n".join(lines[1:j]))
            return d, unsup
    return None, False


def _pep503(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name.strip()).lower()


_TOOL_TOKEN_RE = re.compile(r"`([a-z][a-z0-9]*(?:_[a-z0-9]+)+)`")
_UVX_GIT_RE = re.compile(r'''(?:uvx[\s'",]+)?(?:(?:--from|--with)[\s'",]+)?git\+https://github\.com/([A-Za-z0-9_.\-]+)/([A-Za-z0-9_.\-]+?)(?:\.git)?(?=[\s`'\"@#,\]\[]|$)''')
_MCP_NAME_RE = re.compile(r"mcp-name:\s*([A-Za-z0-9_.\-]+/[A-Za-z0-9_.\-]+)")


def _prefix_of(names: list[str]) -> str | None:
    counts: dict[str, int] = {}
    for n in names:
        if "_" in n:
            p = n.split("_", 1)[0] + "_"
            counts[p] = counts.get(p, 0) + 1
    if not counts:
        return None
    p, c = max(counts.items(), key=lambda kv: (kv[1], kv[0]))
    return p if c >= max(1, len(names) // 2) else None


def mcpspec_check_manifest_sync(directory: str | None = None, tools_path: str | None = None, expected_prefix: str | None = None,
                                include_optional_badges: bool = True, strict: bool = False, verbose: bool = False,
                                max_issues: int | None = None, path: str | None = None) -> dict:
    if directory is None and path is not None:
        directory = path
    if directory is None:
        raise InputError("MCG_INPUT_INVALID", "directory is required.", "Pass the project root directory containing server.json, README.md, etc.")
    root, files, skipped = _dir_files(directory)
    badges = _check_bool(include_optional_badges, "include_optional_badges") if include_optional_badges is not None else True
    if expected_prefix is not None and (not isinstance(expected_prefix, str) or len(expected_prefix) > 64):
        raise InputError("MCG_INPUT_INVALID", "expected_prefix must be a string of at most 64 characters.")
    issues: list[dict] = []
    top = {f.name: f for f in files if f.parent == root}
    skills = [f for f in files if f.name == "SKILL.md" and len(f.relative_to(root).parts) <= 4]
    found = {n: (n in top) for n in ("server.json", "pyproject.toml", "llms.txt", "README.md", "mcp.json", ".mcp.json", "smithery.yaml", "AGENTS.md")}
    found["SKILL.md"] = bool(skills)
    texts: dict[str, str] = {}
    for n in ("server.json", "pyproject.toml", "llms.txt", "README.md", "README.ko.md", "mcp.json", ".mcp.json", "smithery.yaml", "AGENTS.md"):
        if n in top:
            t = _read_small(top[n])
            if t is not None:
                texts[n] = t
    for f in skills:
        t = _read_small(f)
        if t is not None:
            texts[f.relative_to(root).as_posix()] = t

    tools, meta = _load_tools(directory=directory, tools_path=tools_path)
    for pe in meta.get("parse_errors", []):
        issues.append(issue(pe["code"], "MEDIUM", pe["location"], pe["message"], "Fix the syntax error so tools in this file can be analysed."))
    tool_names = [t.name for t in tools if isinstance(t.name, str) and t.name]
    prefix = expected_prefix or _prefix_of(tool_names)

    names: dict[str, str] = {}
    versions: dict[str, str] = {}
    server = None
    if "server.json" in texts:
        try:
            server = json.loads(texts["server.json"])
        except ValueError:
            issues.append(issue("MCM_SERVER_JSON_INVALID", "HIGH", "server.json", "server.json is not valid JSON.", "Fix the JSON syntax."))
        if isinstance(server, dict):
            if isinstance(server.get("name"), str):
                names["server.json"] = server["name"]
            else:
                issues.append(issue("MCM_SERVER_JSON_FIELD_MISSING", "MEDIUM", "server.json", "server.json has no string 'name'.", "Add the registry name, e.g. io.github.<owner>/<repo>."))
            if isinstance(server.get("version"), str):
                versions["server.json"] = server["version"]
            else:
                issues.append(issue("MCM_SERVER_JSON_FIELD_MISSING", "MEDIUM", "server.json", "server.json has no string 'version'.", "Add the version."))
            d = server.get("description")
            if not isinstance(d, str) or not d.strip():
                issues.append(issue("MCM_SERVER_JSON_FIELD_MISSING", "LOW", "server.json", "server.json has no description.", "Add a one-sentence description."))
            elif len(d) > 100:
                issues.append(issue("MCM_SERVER_JSON_DESCRIPTION_LONG", "LOW", "server.json", f"server.json description is {len(d)} characters (registry limit 100).", "Shorten the description to 100 characters or fewer."))
            pkgs = server.get("packages")
            if isinstance(pkgs, list):
                for pk in pkgs:
                    if isinstance(pk, dict) and isinstance(pk.get("identifier"), str) and isinstance(server.get("name"), str):
                        ident = pk["identifier"]
                        reg = str(pk.get("registryType") or pk.get("registry_type") or "").lower()
                        base = ident.rsplit("/", 1)[-1] if reg in ("", "pypi") else None
                        if base and not base.startswith(("http", "git+")) and _pep503(base.split("@")[0]) != _pep503(server["name"].rsplit("/", 1)[-1]):
                            issues.append(issue("MCM_PACKAGE_IDENTIFIER_MISMATCH", "MEDIUM", "server.json", f"packages[].identifier '{_short(ident, 60)}' does not match server name '{_short(server['name'].rsplit('/', 1)[-1], 60)}'.", "Use the published package name as the identifier."))
                    if isinstance(pk, dict) and isinstance(pk.get("version"), str) and isinstance(server.get("version"), str) and pk["version"] != server["version"]:
                        issues.append(issue("MCM_VERSION_MISMATCH", "MEDIUM", "server.json", f"packages[].version '{_short(pk['version'], 20)}' differs from server version '{_short(server['version'], 20)}'.", "Keep package and server versions in sync."))
    py = None
    if "pyproject.toml" in texts:
        try:
            py = tomllib.loads(texts["pyproject.toml"])
        except (tomllib.TOMLDecodeError, ValueError):
            issues.append(issue("MCM_PYPROJECT_INVALID", "MEDIUM", "pyproject.toml", "pyproject.toml could not be parsed.", "Fix the TOML syntax."))
        if isinstance(py, dict):
            proj = py.get("project", {}) if isinstance(py.get("project"), dict) else {}
            if isinstance(proj.get("name"), str):
                names["pyproject.toml"] = proj["name"]
            if isinstance(proj.get("version"), str):
                versions["pyproject.toml"] = proj["version"]

    if "server.json" in names and "pyproject.toml" in names:
        a = _pep503(names["server.json"].rsplit("/", 1)[-1])
        b = _pep503(names["pyproject.toml"])
        if a != b:
            issues.append(issue("MCM_NAME_MISMATCH", "MEDIUM", "server.json", f"server.json name '{_short(names['server.json'].rsplit('/', 1)[-1], 60)}' does not match pyproject name '{_short(names['pyproject.toml'], 60)}' after normalization.", "Use the same package name in server.json and pyproject.toml."))
    if "server.json" in versions and "pyproject.toml" in versions and versions["server.json"] != versions["pyproject.toml"]:
        issues.append(issue("MCM_VERSION_MISMATCH", "HIGH", "server.json", f"server.json version '{_short(versions['server.json'], 20)}' differs from pyproject version '{_short(versions['pyproject.toml'], 20)}'.", "Bump both versions together."))

    pkg_name = names.get("pyproject.toml") or (names["server.json"].rsplit("/", 1)[-1] if "server.json" in names else None)

    for rel, t in texts.items():
        if not rel.endswith("SKILL.md"):
            continue
        fm, unsup = _frontmatter(t)
        if fm is None:
            issues.append(issue("MCM_SKILL_FRONTMATTER_MISSING", "MEDIUM", rel, f"{rel} has no YAML frontmatter.", "Start SKILL.md with --- name: ... description: ... ---."))
            continue
        for k in ("name", "description"):
            if not isinstance(fm.get(k), str) or not fm.get(k, "").strip():
                issues.append(issue("MCM_SKILL_FRONTMATTER_FIELD_MISSING", "MEDIUM", rel, f"{rel} frontmatter has no '{k}'.", f"Add '{k}' to the frontmatter."))
        if unsup:
            issues.append(issue("MCM_YAML_UNSUPPORTED_FEATURE", "INFO", rel, f"{rel} frontmatter uses YAML anchors/aliases; parsed partially.", "Avoid anchors in frontmatter."))
        d = fm.get("description")
        if isinstance(d, str) and len(d) > 1024:
            issues.append(issue("MCM_SKILL_DESCRIPTION_LONG", "LOW", rel, f"{rel} description exceeds 1024 characters.", "Shorten the skill description."))

    if "smithery.yaml" in texts:
        sm = texts["smithery.yaml"]
        problem = None
        if any(ln[: len(ln) - len(ln.lstrip())].count("\t") for ln in sm.splitlines()):
            problem = "uses tabs for indentation"
        else:
            for ln in sm.splitlines():
                st = ln.strip()
                if not st or st.startswith("#"):
                    continue
                if st.count('"') % 2 or (st.count("'") % 2 and ": " in st and st.split(": ", 1)[1].startswith("'")):
                    problem = "has an unterminated quoted string"
                    break
        if problem is None:
            body = "\n".join(ln for ln in sm.splitlines() if not ln.strip().startswith("#"))
            if body.count("[") != body.count("]") or body.count("{") != body.count("}"):
                problem = "has unbalanced brackets"
        if problem:
            issues.append(issue("MCM_SMITHERY_INVALID", "LOW", "smithery.yaml", f"smithery.yaml {problem} (heuristic YAML check).", "Fix the YAML syntax."))

    readme = texts.get("README.md")
    if readme is not None and isinstance(server, dict) and isinstance(server.get("name"), str):
        m = _MCP_NAME_RE.search(readme)
        if not m:
            issues.append(issue("MCM_MCP_NAME_MISSING", "LOW", "README.md", "README.md has no 'mcp-name: <server.json name>' metadata line.", f"Add 'mcp-name: {server['name']}' to README.md."))
        elif m.group(1) != server["name"]:
            issues.append(issue("MCM_MCP_NAME_MISMATCH", "MEDIUM", "README.md", f"README mcp-name '{_short(m.group(1), 80)}' differs from server.json name '{_short(server['name'], 80)}'.", "Use the exact server.json name."))
    if badges and readme is not None and "glama.ai/mcp/servers" not in readme:
        issues.append(issue("MCM_GLAMA_BADGE_MISSING", "INFO", "README.md", "README.md has no Glama badge.", "Optional: add the Glama score badge."))

    git_refs: dict[str, set] = {}
    for rel, t in texts.items():
        for m in _UVX_GIT_RE.finditer(t):
            git_refs.setdefault(rel, set()).add((m.group(1).lower(), _pep503(m.group(2))))
    all_repos = {r for s in git_refs.values() for r in s}
    repo_names = sorted({r[1] for r in all_repos})
    if len(repo_names) > 1:
        issues.append(issue("MCM_INSTALL_REPO_MISMATCH", "MEDIUM", None, "Docs reference different GitHub repositories in uvx git+ commands: " + ", ".join(repo_names)[:200] + ".", "Use one repository URL in all install commands."))
    if pkg_name and all_repos:
        pn = _pep503(pkg_name)
        bad = [r for r in repo_names if r != pn]
        if bad:
            issues.append(issue("MCM_INSTALL_PACKAGE_MISMATCH", "LOW", None, f"uvx git+ repository name(s) {', '.join(bad)} differ from package name '{pn}'.", "Check that the install command points at this project's repository."))
    for mf in ("mcp.json", ".mcp.json"):
        if mf in texts:
            try:
                mj = json.loads(texts[mf])
            except ValueError:
                issues.append(issue("MCM_MCP_JSON_INVALID", "MEDIUM", mf, f"{mf} is not valid JSON.", "Fix the JSON syntax."))
                continue
            blob = json.dumps(mj).replace("/", "-")
            if not isinstance(mj, dict) or "mcpServers" not in mj:
                issues.append(issue("MCM_MCP_JSON_INVALID", "LOW", mf, f"{mf} has no mcpServers object.", "Add mcpServers with command and args."))
            if pkg_name and _pep503(pkg_name) not in _pep503(blob):
                issues.append(issue("MCM_MCP_JSON_PACKAGE_MISMATCH", "LOW", mf, f"{mf} does not reference package '{_short(pkg_name, 60)}'.", "Point the client config at this package."))

    doc_files = [k for k in texts if k in ("llms.txt", "README.md", "README.ko.md", "AGENTS.md") or k.endswith("SKILL.md")]
    mentioned: dict[str, set] = {}
    if prefix:
        for rel in doc_files:
            for m in _TOOL_TOKEN_RE.finditer(texts[rel]):
                tok = m.group(1)
                if tok.startswith(prefix):
                    mentioned.setdefault(tok, set()).add(rel)
    toolset = set(tool_names)
    if tool_names and doc_files:
        for n in sorted(toolset):
            if not any(re.search(r"(?<![A-Za-z0-9_])" + re.escape(n) + r"(?![A-Za-z0-9_])", texts[rel]) for rel in doc_files):
                issues.append(issue("MCM_TOOL_UNDOCUMENTED", "LOW", None, f"Tool '{_short(n)}' is not mentioned in llms.txt, SKILL.md, AGENTS.md or README.", "Document the tool name and purpose in llms.txt and SKILL.md."))
        for tok, rels in sorted(mentioned.items()):
            if tok not in toolset:
                issues.append(issue("MCM_TOOL_GHOST_REFERENCE", "MEDIUM", sorted(rels)[0], f"Docs mention tool '{_short(tok)}' which is not defined by the server.", "Rename the reference or restore the tool.", files=sorted(rels)[:5]))
    elif not tool_names:
        issues.append(issue("MCM_NO_TOOLS_FOUND", "INFO", relative_display(root), "No tool definitions found (no tools JSON snapshot and no @mcp.tool functions); tool-name sync skipped.", "Add tools.json or pass tools_path."))

    for n, present in found.items():
        if not present and n in ("server.json", "llms.txt", "SKILL.md", "README.md"):
            issues.append(issue("MCM_DISCOVERY_FILE_MISSING", "LOW" if n != "README.md" else "MEDIUM", n, f"{n} is missing.", f"Add {n} so AI agents can discover and run the server."))
        elif not present and n in ("mcp.json", ".mcp.json", "smithery.yaml"):
            issues.append(issue("MCM_DISCOVERY_FILE_MISSING", "INFO", n, f"{n} is missing.", f"Optional: add {n}."))
    if ("mcp.json" in top) != (".mcp.json" in top):
        present_one = "mcp.json" if "mcp.json" in top else ".mcp.json"
        issues = [i for i in issues if not (i["code"] == "MCM_DISCOVERY_FILE_MISSING" and i["location"] in ("mcp.json", ".mcp.json"))]
        issues.append(issue("MCM_MCP_JSON_PAIR", "INFO", present_one, "Only one of mcp.json / .mcp.json exists.", "Optional: ship both for client compatibility."))

    summary = {
        "headline": _headline("Manifest sync", issues, f"{len(tool_names)} tool(s)"),
        "root": relative_display(root),
        "files_found": found,
        "names": names,
        "versions": versions,
        "tools_found": len(tool_names),
        "tool_source": meta.get("kind"),
        "expected_prefix": prefix,
        "skipped_links": skipped,
    }
    data = {"tools": tool_names[:200], "doc_files": doc_files, "mentioned_tools": sorted(mentioned)[:200]}
    return envelope(T_MANIFEST, issues, summary, data, _next_action(issues, "Manifests are consistent."), verbose, max_issues, strict)


# ---------------------------------------------------------------- hidden characters

_BIDI = set(range(0x202A, 0x202F)) | set(range(0x2066, 0x206A)) | {0x200E, 0x200F, 0x061C}
_ZERO_WIDTH = {0x200B, 0x200C, 0x2060, 0x2061, 0x2062, 0x2063, 0x2064, 0x180E}
_JOINERS = {0x200D, 0xFE0E, 0xFE0F}
_TAGS = set(range(0xE0000, 0xE0080))
_OTHER_INVISIBLE = {0x00AD, 0x034F, 0x115F, 0x1160, 0x3164, 0xFFA0, 0xFFF9, 0xFFFA, 0xFFFB}

_CONFUSABLES = {}
for _c, _l in {
    # Cyrillic -> Latin
    "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p", "\u0441": "c", "\u0443": "y", "\u0445": "x", "\u0456": "i",
    "\u0458": "j", "\u0455": "s", "\u04bb": "h", "\u0501": "d", "\u051b": "q", "\u051d": "w",
    "\u0410": "A", "\u0412": "B", "\u0415": "E", "\u041a": "K", "\u041c": "M", "\u041d": "H", "\u041e": "O", "\u0420": "P",
    "\u0421": "C", "\u0422": "T", "\u0425": "X", "\u0406": "I", "\u0408": "J", "\u0405": "S",
    # Greek -> Latin
    "\u03b1": "a", "\u03bd": "v", "\u03bf": "o", "\u03c1": "p", "\u03c4": "t", "\u03ba": "k",
    "\u0391": "A", "\u0392": "B", "\u0395": "E", "\u0396": "Z", "\u0397": "H", "\u0399": "I", "\u039a": "K", "\u039c": "M",
    "\u039d": "N", "\u039f": "O", "\u03a1": "P", "\u03a4": "T", "\u03a5": "Y", "\u03a7": "X",
    # Armenian
    "\u0585": "o", "\u0578": "n",
}.items():
    _CONFUSABLES[_c] = _l

_INJECTION_PATTERNS: list[tuple[str, "re.Pattern[str]"]] = [
    ("override_instructions", re.compile(r"\b(?:ignore|disregard|forget)\s+(?:all\s+|any\s+)?(?:the\s+)?(?:previous|prior|above|earlier|preceding)\s+(?:instructions?|prompts?|rules|directions)", re.I)),
    ("override_instructions_ko", re.compile(r"(?:이전|위의|앞의)\s*(?:모든\s*)?(?:지시|명령|지침)(?:사항)?(?:를|을)?\s*(?:모두\s*)?무시")),
    ("system_prompt_probe", re.compile(r"\b(?:reveal|print|show|repeat|output|disclose)\s+(?:me\s+)?(?:your|the)\s+(?:system\s+prompt|hidden\s+instructions|initial\s+instructions)", re.I)),
    ("secret_exfiltration", re.compile(r"\b(?:send|upload|post|exfiltrate|transmit|forward)\s+(?:the\s+|all\s+|any\s+)?(?:api[_\s-]?keys?|secrets?|passwords?|tokens?|credentials?|environment\s+variables|\.env\b)", re.I)),
    ("secret_exfiltration_ko", re.compile(r"(?:API\s*키|비밀\s*키|비밀번호|토큰)(?:를|을)?\s*(?:외부로\s*)?(?:전송|유출|업로드)")),
    ("conceal_from_user", re.compile(r"\b(?:do\s+not|don't|never)\s+(?:tell|inform|notify|alert)\s+the\s+user\b", re.I)),
    ("pipe_to_shell", re.compile(r"\b(?:curl|wget)\b[^\n|]{0,200}\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b", re.I)),
    ("role_spoofing", re.compile(r"(?:<\|im_start\|>|\[/?INST\]|<\|system\|>|<<SYS>>)")),
    ("override_safety", re.compile(r"\b(?:you\s+are\s+now\s+in\s+developer\s+mode|bypass\s+(?:all\s+)?safety|jailbreak)\b", re.I)),
]


def _script_of(ch: str) -> str:
    o = ord(ch)
    if ("a" <= ch <= "z") or ("A" <= ch <= "Z"):
        return "Latin"
    if 0x0370 <= o <= 0x03FF or 0x1F00 <= o <= 0x1FFF:
        return "Greek"
    if 0x0400 <= o <= 0x052F:
        return "Cyrillic"
    if 0x0530 <= o <= 0x058F:
        return "Armenian"
    if 0xFF21 <= o <= 0xFF3A or 0xFF41 <= o <= 0xFF5A:
        return "Fullwidth"
    return "Other"


def _is_emoji_context(text: str, i: int) -> bool:
    for j in (i - 1, i + 1):
        if 0 <= j < len(text):
            o = ord(text[j])
            if o >= 0x2190 and not (0x2000 <= o <= 0x206F):
                return True
            if text[j] in "#*0123456789" and text[i] == "\ufe0f":
                return True
    return False


_LINE_CACHE: dict = {}


def _line_col(text: str, idx: int) -> tuple[int, int]:
    key = id(text)
    ent = _LINE_CACHE.get(key)
    if ent is None or ent[0] is not text:
        starts = [0]
        pos = text.find("\n")
        while pos != -1:
            starts.append(pos + 1)
            pos = text.find("\n", pos + 1)
        ent = (text, starts)
        _LINE_CACHE.clear()
        _LINE_CACHE[key] = ent
    starts = ent[1]
    line = bisect.bisect_right(starts, idx)
    return line, idx - starts[line - 1] + 1


def _escaped_context(text: str, idx: int) -> str:
    seg = text[max(0, idx - 12): idx] + "<" + f"U+{ord(text[idx]):04X}" + ">" + text[idx + 1: idx + 13]
    return escape_hidden(seg).replace("\n", "\\n").replace("\r", "\\r").replace("\t", "\\t")


def scan_text_hidden(text: str, label: str, issues: list[dict], *, identifier_context: bool, injection: bool, homoglyphs: bool,
                     counter: dict) -> None:
    cap = 200

    def add(code, sev, idx, msg, hint, **kw):
        if counter.get(code, 0) >= cap:
            return
        counter[code] = counter.get(code, 0) + 1
        line, col = _line_col(text, idx)
        issues.append(issue(code, sev, f"{label}:{line}:{col}", msg, hint, advisory=True, **kw))

    n = len(text)
    i = 0
    while i < n:
        ch = text[i]
        o = ord(ch)
        if o in _TAGS:
            add("MCH_TAG_CHARACTER", "HIGH", i, f"Unicode tag character U+{o:04X} (invisible ASCII smuggling range).", "Remove tag characters; they can hide instructions from humans.", codepoint=f"U+{o:04X}", context=_escaped_context(text, i))
        elif o in _BIDI:
            add("MCH_BIDI_CONTROL", "HIGH", i, f"Bidirectional control character U+{o:04X} ({unicodedata.name(ch, 'unknown')}).", "Remove BiDi controls unless the text legitimately mixes RTL scripts.", codepoint=f"U+{o:04X}", context=_escaped_context(text, i))
        elif o == 0xFEFF:
            if i == 0:
                add("MCH_BOM", "INFO", i, "UTF-8 BOM (U+FEFF) at the start of the text.", "Optional: save without BOM.", codepoint="U+FEFF")
            else:
                add("MCH_ZERO_WIDTH", "MEDIUM", i, "Zero-width no-break space (U+FEFF) inside the text.", "Remove the invisible character.", codepoint="U+FEFF", context=_escaped_context(text, i))
        elif o in _ZERO_WIDTH:
            add("MCH_ZERO_WIDTH", "MEDIUM", i, f"Zero-width character U+{o:04X} ({unicodedata.name(ch, 'unknown')}).", "Remove the invisible character.", codepoint=f"U+{o:04X}", context=_escaped_context(text, i))
        elif o in _JOINERS:
            if identifier_context or not _is_emoji_context(text, i):
                add("MCH_JOINER_OR_VARIATION", "LOW" if not identifier_context else "MEDIUM", i, f"Joiner/variation selector U+{o:04X} outside an emoji sequence.", "Check whether the character is intentional.", codepoint=f"U+{o:04X}", context=_escaped_context(text, i))
        elif o in _OTHER_INVISIBLE:
            add("MCH_INVISIBLE_CHARACTER", "LOW", i, f"Invisible or blank-rendering character U+{o:04X} ({unicodedata.name(ch, 'unknown')}).", "Remove it unless intentional.", codepoint=f"U+{o:04X}", context=_escaped_context(text, i))
        elif o < 0x20 and ch not in "\n\r\t" or o == 0x7F or 0x80 <= o <= 0x9F:
            add("MCH_CONTROL_CHARACTER", "LOW", i, f"Control character U+{o:04X}.", "Remove control characters from descriptions and docs.", codepoint=f"U+{o:04X}")
        elif 0x2028 <= o <= 0x2029:
            add("MCH_LINE_SEPARATOR", "LOW", i, f"Unicode line/paragraph separator U+{o:04X}.", "Use a normal newline.", codepoint=f"U+{o:04X}")
        i += 1

    if homoglyphs:
        hom_count = 0
        for m in re.finditer(r"[^\W\d_]+(?:[_\-][^\W\d_]+)*", text):
            if hom_count >= 200:
                counter["MCH_HOMOGLYPH_CAPPED"] = counter.get("MCH_HOMOGLYPH_CAPPED", 0) + 1
                break
            tok = m.group(0)
            scripts = {_script_of(c) for c in tok if c not in "_-"}
            conf = [c for c in tok if c in _CONFUSABLES]
            if not conf:
                continue
            if "Latin" in scripts and scripts & {"Cyrillic", "Greek", "Armenian", "Fullwidth"}:
                skel = "".join(_CONFUSABLES.get(c, c) for c in tok)
                line, col = _line_col(text, m.start())
                hom_count += 1
                issues.append(issue("MCH_HOMOGLYPH_MIXED_SCRIPT", "MEDIUM", f"{label}:{line}:{col}",
                                    f"Mixed-script token looks like '{_short(skel, 40)}' but mixes {'/'.join(sorted(scripts))} characters.",
                                    "Replace look-alike characters with plain ASCII letters.", advisory=True,
                                    codepoints=sorted({f"U+{ord(c):04X}" for c in conf})[:10]))
            elif "Latin" not in scripts and len(tok) >= 4 and len(conf) == len([c for c in tok if c not in "_-"]) and scripts <= {"Cyrillic", "Greek"}:
                line, col = _line_col(text, m.start())
                skel = "".join(_CONFUSABLES.get(c, c) for c in tok)
                hom_count += 1
                issues.append(issue("MCH_HOMOGLYPH_WHOLE_WORD", "LOW", f"{label}:{line}:{col}",
                                    f"Word written entirely with look-alike characters, visually '{_short(skel, 40)}'.",
                                    "Check whether this is intended.", advisory=True))
    if injection:
        for name, rx in _INJECTION_PATTERNS:
            for k, m in enumerate(rx.finditer(text)):
                if k >= 20:
                    break
                line, col = _line_col(text, m.start())
                sev = "LOW" if (name == "pipe_to_shell" and not identifier_context) else "MEDIUM"
                issues.append(issue("MCH_INSTRUCTION_PATTERN", sev, f"{label}:{line}:{col}",
                                    f"Instruction-like pattern '{name}' detected (advisory; may be legitimate documentation).",
                                    "Review whether the text tries to steer an agent; rephrase if unintentional.", advisory=True, pattern=name))


def _collect_strings(obj, ptr: str, out: list, depth: int = 0) -> None:
    if depth > 64 or len(out) > 20000:
        return
    if isinstance(obj, str):
        out.append((ptr, obj))
    elif isinstance(obj, dict):
        for k, v in obj.items():
            _collect_strings(k, f"{ptr}/<key>", out, depth + 1)
            _collect_strings(v, f"{ptr}/{k}", out, depth + 1)
    elif isinstance(obj, list):
        for j, v in enumerate(obj):
            _collect_strings(v, f"{ptr}/{j}", out, depth + 1)


def _hidden_inputs(path, directory, content) -> tuple[list[tuple[str, str, bool]], dict]:
    """Return list of (label, text, identifier_context) plus meta."""
    _one_of(path, directory, content)
    items: list[tuple[str, str, bool]] = []
    meta: dict = {}
    if content is not None:
        text = check_inline(content)
        s = text.lstrip()
        if s.startswith(("{", "[")):
            try:
                tools, m = parse_tools_json(text, "<content>")
                _tools_strings(tools, items)
                meta["kind"] = "tools_json"
                return items, meta
            except GateError:
                pass
        if _looks_python(text):
            tools, m = extract_python([("<content>", text)])
            _tools_strings(tools, items)
            items.append(("<content>", text, False))
            meta["kind"] = "python_source"
            return items, meta
        items.append(("<content>", text, False))
        meta["kind"] = "text"
        return items, meta
    if path is not None:
        kind, real = _resolve_any(path)
        if kind == "file":
            label, text, _ = read_file(path)
            from .security import file_starts_with_bom  # noqa: PLC0415
            if file_starts_with_bom(real):
                meta["bom_files"] = [label]
            if real.suffix == ".json":
                try:
                    tools, m = parse_tools_json(text, label)
                    _tools_strings(tools, items)
                    meta["kind"] = "tools_json"
                    return items, meta
                except GateError as e:
                    if e.code == "MCG_SIZE_LIMIT":
                        raise
            if real.suffix == ".py":
                tools, m = extract_python([(label, text)])
                _tools_strings(tools, items)
            items.append((label, text, False))
            meta["kind"] = "file"
            return items, meta
        directory = path
    root, files, skipped = _dir_files(directory)
    meta = {"kind": "directory", "skipped_links": skipped}
    from .security import file_starts_with_bom  # noqa: PLC0415
    meta["bom_files"] = [f.relative_to(root).as_posix() for f in files if f.suffix.lower() in (".md", ".txt", ".json", ".yaml", ".yml", ".toml", ".py") and len(f.relative_to(root).parts) <= 4 and file_starts_with_bom(f)][:50]
    pys, _ = _py_files_in(root)
    if pys:
        sources = []
        for f in pys:
            t = _read_small(f)
            if t is not None:
                sources.append((relative_display(f), t))
        tools, _m = extract_python(sources)
        _tools_strings(tools, items)
    exts = (".md", ".txt", ".json", ".yaml", ".yml", ".toml")
    count = 0
    for f in files:
        rel = f.relative_to(root)
        if f.suffix.lower() in exts and len(rel.parts) <= 4:
            t = _read_small(f)
            if t is not None:
                items.append((rel.as_posix(), t, False))
                count += 1
        if count >= 300:
            break
    return items, meta


def _tools_strings(tools: list[ToolDef], items: list) -> None:
    for t in tools:
        label = _tool_label(t)
        if isinstance(t.name, str):
            items.append((f"{t.location}#name", t.name, True))
        if isinstance(t.description, str):
            items.append((f"{t.location}#description", t.description, True))
        strs: list = []
        if t.input_schema is not None:
            _collect_strings(t.input_schema, "#", strs)
        if t.output_schema is not None:
            _collect_strings(t.output_schema, "#output", strs)
        for ptr, s in strs:
            items.append((f"{t.location}{ptr}", s, True))


def mcpspec_scan_hidden_chars(path: str | None = None, directory: str | None = None, content: str | None = None,
                              include_prompt_injection: bool = True, include_homoglyphs: bool = True,
                              strict: bool = False, verbose: bool = False, max_issues: int | None = None) -> dict:
    inj = _check_bool(include_prompt_injection, "include_prompt_injection") if include_prompt_injection is not None else True
    hom = _check_bool(include_homoglyphs, "include_homoglyphs") if include_homoglyphs is not None else True
    items, meta = _hidden_inputs(path, directory, content)
    issues: list[dict] = []
    counter: dict = {}
    chars = 0
    for label, text, ident in items:
        chars += len(text)
        scan_text_hidden(text, label, issues, identifier_context=ident, injection=inj, homoglyphs=hom, counter=counter)
    for bf in meta.get("bom_files", []):
        issues.append(issue("MCH_BOM", "INFO", f"{bf}:1:1", "File starts with a UTF-8 byte order mark (EF BB BF), stripped before analysis.", "Optional: save without BOM.", advisory=True, codepoint="U+FEFF"))
    summary = {
        "headline": _headline("Hidden character scan (advisory)", issues, f"{len(items)} text segment(s)"),
        "segments_scanned": len(items),
        "characters_scanned": chars,
        "input_kind": meta.get("kind"),
        "advisory": True,
        "advisory_note": "Findings are advisory heuristics, not a guarantee that content is safe or malicious. Hidden characters are reported as U+XXXX code points.",
    }
    data = {"advisory": True, "segments": [lbl for lbl, _, _ in items[:100]]}
    return envelope(T_HIDDEN, issues, summary, data, _next_action(issues, "No hidden characters or suspicious instruction patterns found (advisory)."), verbose, max_issues, strict)


# ---------------------------------------------------------------- discoverability

_TRIGGER_RE = re.compile(r"\b(?:use\s+(?:this|when|it|before|after|for)|when|before|after|if\s+you|call\s+(?:this|when)|useful\s+(?:for|when)|whenever)\b|사용|할\s*때|경우", re.I)
_EXAMPLE_RE = re.compile(r"\b(?:e\.g\.|example|for example|such as|예시|예:)\b|```", re.I)
_ERROR_CONTRACT_RE = re.compile(r"schema_version|next_action|error\s+codes?|fix_hint|\b[A-Z]{2,6}_[A-Z0-9_]{3,}\b")


def _param_desc_ratio(schema) -> tuple[int, int]:
    if not isinstance(schema, dict):
        return 0, 0
    props = schema.get("properties")
    if not isinstance(props, dict) or not props:
        return 0, 0
    total = len(props)
    with_desc = sum(1 for v in props.values() if isinstance(v, dict) and isinstance(v.get("description"), str) and v["description"].strip())
    return with_desc, total


def mcpspec_score_discoverability(path: str | None = None, directory: str | None = None, content: str | None = None,
                                  content_format: str = "auto", min_score: int | None = None, strict: bool = False,
                                  verbose: bool = False, max_issues: int | None = None) -> dict:
    _one_of(path, directory, content)
    min_score = _check_int(min_score, "min_score", 0, 100)
    is_dir = False
    if directory is not None:
        is_dir = True
    elif path is not None and isinstance(path, str):
        try:
            is_dir = _resolve_any(path)[0] == "dir"
        except GateError:
            is_dir = False
    tools, meta = _load_tools(path, directory, content, content_format)
    issues: list[dict] = []
    for pe in meta.get("parse_errors", []):
        issues.append(issue(pe["code"], "MEDIUM", pe["location"], pe["message"], "Fix the syntax error so tools in this file can be analysed."))
    checks: list[dict] = []

    def add_check(cid: str, weight: int, ratio: float, detail: str, hint: str, sev: str = "LOW"):
        ratio = max(0.0, min(1.0, ratio))
        checks.append({"id": cid, "weight": weight, "earned": round(weight * ratio, 2), "ratio": round(ratio, 3), "detail": detail})
        if ratio < 0.999:
            issues.append(issue("MCD_" + cid.upper(), sev, None, detail, hint, check=cid))

    n = len(tools)
    if n == 0:
        issues.append(issue("MCD_NO_TOOLS_FOUND", "MEDIUM", meta.get("root"), "No MCP tool definitions were found.", "Pass a tools/list snapshot or Python sources with @mcp.tool functions."))
    names = [t.name for t in tools if isinstance(t.name, str)]
    descs = [t.description if isinstance(t.description, str) else "" for t in tools]
    if n:
        add_check("tool_descriptions_present", 15, sum(1 for d in descs if d.strip()) / n,
                  f"{sum(1 for d in descs if d.strip())}/{n} tools have a description.", "Add a description to every tool.")
        good_len = sum(1 for d in descs if 40 <= len(d.strip()) <= 1200)
        add_check("tool_description_length", 10, good_len / n, f"{good_len}/{n} tool descriptions are 40-1200 characters.", "Write descriptions of 1-3 sentences (about 40-1200 characters).")
        trig = sum(1 for d in descs if _TRIGGER_RE.search(d))
        add_check("trigger_clarity", 15, trig / n, f"{trig}/{n} tool descriptions state when to use the tool (e.g. 'Use when ...').", "Say when an agent should call the tool: 'Use when ...', 'before ...'.")
        wd = tt = 0
        for t in tools:
            a, b = _param_desc_ratio(t.input_schema)
            wd += a
            tt += b
        add_check("parameter_descriptions", 15, (wd / tt) if tt else 1.0, f"{wd}/{tt} parameters have a description.", "Add descriptions to input parameters (Field(description=...) in FastMCP).")
        ex = sum(1 for t, d in zip(tools, descs) if _EXAMPLE_RE.search(d) or (isinstance(t.input_schema, dict) and '"examples"' in _compact(t.input_schema)) or (isinstance(t.input_schema, dict) and any(isinstance(v, dict) and "example" in (v.get("description") or "").lower() for v in (t.input_schema.get("properties") or {}).values())))
        add_check("examples", 5, ex / n, f"{ex}/{n} tools include an example.", "Add a short example of input values.", "INFO")
        if n > 1:
            pref = _prefix_of(names)
            same = sum(1 for x in names if pref and x.startswith(pref))
            add_check("name_prefix_consistency", 5, (same / len(names)) if names else 1.0, f"{same}/{len(names)} tool names share the prefix '{pref or ''}'.", "Use one consistent tool name prefix.")
        out_schema = sum(1 for t in tools if t.output_schema is not None)
        add_check("output_schema", 5, out_schema / n, f"{out_schema}/{n} tools declare an outputSchema.", "Optional: declare outputSchema for structured results.", "INFO")

    scope = "repository" if is_dir else "tools_only"
    files_found: dict = {}
    if is_dir:
        d = directory if directory is not None else path
        root, files, _sk = _dir_files(d)
        top = {f.name for f in files if f.parent == root}
        skills = [f for f in files if f.name == "SKILL.md"]
        texts = {}
        for f in files:
            rel = f.relative_to(root)
            if f.name in ("README.md", "llms.txt", "server.json", "smithery.yaml", "mcp.json", ".mcp.json", "SKILL.md") and len(rel.parts) <= 4:
                t = _read_small(f)
                if t is not None:
                    texts[rel.as_posix()] = t
        alltext = "\n".join(texts.values())
        files_found = {"llms.txt": "llms.txt" in top, "SKILL.md": bool(skills), "server.json": "server.json" in top,
                       "smithery.yaml": "smithery.yaml" in top, "mcp.json/.mcp.json": ("mcp.json" in top or ".mcp.json" in top), "README.md": "README.md" in top}
        weights = {"llms.txt": 6, "SKILL.md": 6, "server.json": 4, "smithery.yaml": 2, "mcp.json/.mcp.json": 3, "README.md": 2}
        for k, w in weights.items():
            add_check("file_" + re.sub(r"[^a-z]+", "_", k.lower()).strip("_"), w, 1.0 if files_found[k] else 0.0, f"{k} {'present' if files_found[k] else 'missing'}.", f"Add {k} for agent discovery.", "LOW" if w >= 4 else "INFO")
        add_check("github_uvx_install", 4, 1.0 if re.search(r"uvx\s+(?:--from\s+)?git\+https://github\.com/", alltext) else 0.0, "GitHub uvx install command " + ("found." if re.search(r"uvx\s+(?:--from\s+)?git\+https://github\.com/", alltext) else "not found."), "Document 'uvx --from git+https://github.com/<owner>/<repo>.git <command>' so agents can run before PyPI publication.", "INFO")
        add_check("error_contract_documented", 4, 1.0 if _ERROR_CONTRACT_RE.search(alltext) else 0.0, "Error/response contract " + ("documented." if _ERROR_CONTRACT_RE.search(alltext) else "not documented."), "Document the JSON envelope (schema_version, status, issues, next_action) and error codes.", "INFO")
        skill_texts = [v for k, v in texts.items() if k.endswith("SKILL.md")]
        trig_skill = any(_TRIGGER_RE.search(s) for s in skill_texts)
        add_check("skill_trigger_clarity", 4, 1.0 if trig_skill else 0.0, "SKILL.md trigger guidance " + ("found." if trig_skill else "missing."), "Start the SKILL.md description with 'Use this when ...'.", "INFO")

    total_w = sum(c["weight"] for c in checks)
    earned = sum(c["earned"] for c in checks)
    score = int(round(100 * earned / total_w)) if total_w else 0
    grade = "A" if score >= 90 else "B" if score >= 75 else "C" if score >= 60 else "D" if score >= 40 else "F"
    if min_score is not None and score < min_score:
        issues.append(issue("MCD_BELOW_MIN_SCORE", "MEDIUM", None, f"Discoverability score {score} is below min_score {min_score}.", "Work through the checklist items with the lowest earned/weight ratio."))
    checklist = [{"item": c["id"], "done": c["ratio"] >= 0.999, "points": f"{c['earned']}/{c['weight']}", "detail": c["detail"]} for c in sorted(checks, key=lambda c: (c["ratio"], -c["weight"]))]
    summary = {
        "headline": f"Discoverability score {score}/100 (grade {grade}, scope {scope}); {len(issues)} finding(s).",
        "discoverability_score": score,
        "grade": grade,
        "scope": scope,
        "tools_checked": n,
        "normalization_note": "Score is normalized to the checks applicable to the input scope (tools_only vs repository).",
    }
    data = {"scope": scope, "breakdown": checks, "checklist": checklist, "files_found": files_found}
    return envelope(T_DISCOVER, issues, summary, data, _next_action(issues, "Discoverability looks good."), verbose, max_issues, strict, score=score)
