"""Input loading and static tool extraction for mcpspec-gate-mcp.

Three input layers, all offline and never executed:
1. tools/list JSON snapshots (MCP, JSON-RPC, OpenAI function calling, Gemini functionDeclarations).
2. Python source analysed with ast.parse only (no import, exec or eval).
3. Repository manifest directories (handled in service.py).
"""

from __future__ import annotations

import ast
import json
import os
from dataclasses import dataclass, field
from pathlib import Path

from .security import (
    GateError,
    check_text_limits,
    is_link_or_junction,
    relative_display,
    resolve_dir,
    resolve_input_file,
    safe_read_text,
)

MAX_JSON_DEPTH = 64
MAX_TOOLS = 2000
MAX_PY_FILES = 500
MAX_SCHEMA_NODES = 50_000
SKIP_DIRS = frozenset({".git", "node_modules", ".hg", ".svn", "__pycache__", ".cache", ".venv", "venv", ".tox", ".mypy_cache",
                       ".pytest_cache", "dist", "build", ".ruff_cache", "site-packages", "tests", "test", "testing", "examples", "example", "docs"})
PY_SKIP_NAMES = frozenset({"setup.py", "conftest.py"})


class InputError(GateError):
    pass


# ------------------------------------------------------------------ JSON helpers

def json_depth_exceeds(text: str, limit: int = MAX_JSON_DEPTH) -> bool:
    depth = 0
    in_str = False
    esc = False
    for ch in text:
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
            continue
        if ch == '"':
            in_str = True
        elif ch in "[{":
            depth += 1
            if depth > limit:
                return True
        elif ch in "]}":
            depth -= 1
    return False


class DuplicateKeyError(ValueError):
    def __init__(self, key: str) -> None:
        super().__init__(key)
        self.key = key


def load_json_strict(text: str):
    def hook(pairs):
        seen = set()
        for k, _ in pairs:
            if k in seen:
                raise DuplicateKeyError(k)
            seen.add(k)
        return dict(pairs)

    def bad_const(c):
        raise ValueError(f"non-standard JSON constant {c}")

    return json.loads(text, object_pairs_hook=hook, parse_constant=bad_const)


def count_nodes(obj, limit: int = MAX_SCHEMA_NODES) -> int:
    n = 0
    stack = [obj]
    while stack:
        cur = stack.pop()
        n += 1
        if n > limit:
            raise GateError("MCG_SIZE_LIMIT", f"Input contains more than {limit} JSON nodes.")
        if isinstance(cur, dict):
            stack.extend(cur.values())
        elif isinstance(cur, list):
            stack.extend(cur)
    return n


# ------------------------------------------------------------------ path helpers

def _resolve_any(path: str) -> tuple[str, Path]:
    from .security import _resolve  # noqa: PLC0415 - internal helper reused deliberately

    real = _resolve(path)
    if real.is_dir():
        return "dir", real
    if real.is_file():
        return "file", real
    raise GateError("MCG_FILE_NOT_FOUND", f"'{relative_display(real)}' does not exist or is not a regular file or directory.")


def scan_dir(root: Path, max_entries: int = 50_000, max_depth: int = 24) -> tuple[list[Path], int]:
    """Regular files under root (links never followed) and the count of skipped links."""
    out: list[Path] = []
    skipped = 0
    entries = 0
    stack = [(root, 0)]
    while stack:
        d, depth = stack.pop()
        try:
            with os.scandir(d) as it:
                items = sorted(it, key=lambda e: e.name)
        except OSError:
            continue
        for e in items:
            entries += 1
            if entries > max_entries:
                raise GateError("MCG_SIZE_LIMIT", f"Directory scan exceeds {max_entries} entries.")
            p = Path(e.path)
            if is_link_or_junction(p):
                skipped += 1
                continue
            try:
                if e.is_dir(follow_symlinks=False):
                    if e.name in SKIP_DIRS:
                        continue
                    if depth + 1 > max_depth:
                        raise GateError("MCG_SIZE_LIMIT", f"Directory nesting exceeds {max_depth}.")
                    stack.append((p, depth + 1))
                elif e.is_file(follow_symlinks=False):
                    out.append(p)
            except OSError:
                continue
    return sorted(out), skipped


def read_file(path: object, label: str = "file") -> tuple[str, str, Path]:
    if not isinstance(path, str):
        raise InputError("MCG_INPUT_INVALID", f"{label} path must be a string.")
    p = resolve_input_file(path, label)
    return relative_display(p), safe_read_text(p, label), p


def check_inline(content: object, label: str = "content") -> str:
    if isinstance(content, (dict, list)):
        content = json.dumps(content, ensure_ascii=False)
    if not isinstance(content, str):
        raise InputError("MCG_INPUT_INVALID", f"{label} must be a string.")
    check_text_limits(content, label)
    return content


# ------------------------------------------------------------------ tool model

@dataclass
class ToolDef:
    name: object
    description: object = None
    input_schema: object = None
    output_schema: object = None
    location: str = ""
    source: str = "tools_json"
    extra: dict = field(default_factory=dict)


def _schema_of(d: dict, keys=("inputSchema", "input_schema", "parameters", "parametersJsonSchema", "parameters_json_schema")):
    for k in keys:
        if k in d:
            return d[k], k
    return None, None


def _tool_from_obj(obj: object, loc: str) -> ToolDef | None:
    if not isinstance(obj, dict):
        return None
    if isinstance(obj.get("function"), dict) and obj.get("type", "function") == "function":
        fn = obj["function"]
        sch, _ = _schema_of(fn)
        return ToolDef(fn.get("name"), fn.get("description"), sch, fn.get("outputSchema"), loc, extra={"strict": fn.get("strict")})
    if "name" not in obj and "function" not in obj:
        if any(k in obj for k in ("inputSchema", "input_schema", "parameters", "description")):
            return ToolDef(None, obj.get("description"), _schema_of(obj)[0], obj.get("outputSchema"), loc)
        return None
    sch, key = _schema_of(obj)
    out = obj.get("outputSchema", obj.get("output_schema"))
    return ToolDef(obj.get("name"), obj.get("description"), sch, out, loc,
                   extra={"schema_key": key, "annotations": obj.get("annotations"), "title": obj.get("title")})


def parse_tools_json(text: str, label: str) -> tuple[list[ToolDef], dict]:
    """Parse a tools/list snapshot in any common wrapper shape."""
    if text.startswith("\ufeff"):
        text = text[1:]
    if json_depth_exceeds(text):
        raise GateError("MCG_SIZE_LIMIT", f"{label}: JSON nesting exceeds {MAX_JSON_DEPTH}.")
    dup: list[str] = []
    try:
        data = load_json_strict(text)
    except DuplicateKeyError as e:
        dup.append(str(e.key)[:60])
        try:
            data = json.loads(text, parse_constant=lambda c: (_ for _ in ()).throw(ValueError(c)))
        except (ValueError, RecursionError) as e2:
            raise GateError("MCG_PARSE_ERROR", f"{label}: invalid JSON ({type(e2).__name__}).") from None
    except RecursionError:
        raise GateError("MCG_SIZE_LIMIT", f"{label}: JSON nesting is too deep.") from None
    except ValueError as e:
        msg = getattr(e, "msg", "invalid JSON")
        line = getattr(e, "lineno", None)
        col = getattr(e, "colno", None)
        where = f" at line {line}, column {col}" if line else ""
        raise GateError("MCG_PARSE_ERROR", f"{label}: invalid JSON ({msg}){where}.", "Pass a valid tools/list JSON snapshot or a Python source file.") from None
    count_nodes(data)

    items: list | None = None
    shape = ""
    if isinstance(data, list):
        items, shape = data, "array"
    elif isinstance(data, dict):
        cur = data
        for wrap in ("result",):
            if isinstance(cur.get(wrap), (dict, list)):
                cur = cur[wrap]
        if isinstance(cur, list):
            items, shape = cur, "jsonrpc_result_array"
        elif isinstance(cur, dict):
            for key in ("tools", "functions", "functionDeclarations", "function_declarations"):
                if isinstance(cur.get(key), list):
                    items, shape = cur[key], key
                    break
            if items is None and "name" in cur:
                items, shape = [cur], "single_tool"
    if items is None:
        raise GateError("MCG_PARSE_ERROR", f"{label}: no tool list found.",
                        'Expected {"tools":[...]}, a JSON-RPC tools/list response, an array of tools, or one tool object.')
    if len(items) > MAX_TOOLS:
        raise GateError("MCG_SIZE_LIMIT", f"{label}: more than {MAX_TOOLS} tools.")
    tools: list[ToolDef] = []
    skipped = 0
    for idx, it in enumerate(items):
        t = _tool_from_obj(it, f"{label}#tools[{idx}]")
        if t is None:
            skipped += 1
            continue
        tools.append(t)
    return tools, {"shape": shape, "duplicate_keys": dup, "skipped_entries": skipped}


# ------------------------------------------------------------------ Python AST extraction

_PRIM = {
    "str": {"type": "string"}, "int": {"type": "integer"}, "float": {"type": "number"}, "bool": {"type": "boolean"},
    "bytes": {"type": "string"}, "None": {"type": "null"}, "NoneType": {"type": "null"},
    "datetime": {"type": "string", "format": "date-time"}, "date": {"type": "string", "format": "date"},
    "time": {"type": "string", "format": "time"}, "UUID": {"type": "string", "format": "uuid"},
    "Path": {"type": "string"}, "PurePath": {"type": "string"}, "Decimal": {"type": "number"},
}
_LISTY = {"list", "List", "Sequence", "Iterable", "MutableSequence", "tuple", "Tuple", "set", "Set", "FrozenSet", "frozenset", "Collection"}
_DICTY = {"dict", "Dict", "Mapping", "MutableMapping", "DefaultDict", "OrderedDict"}
_INJECTED = {"Context", "CurrentContext", "FastMCP", "ServerSession"}

_FIELD_MAP = {"ge": "minimum", "gt": "exclusiveMinimum", "le": "maximum", "lt": "exclusiveMaximum", "min_length": "minLength",
              "max_length": "maxLength", "pattern": "pattern", "description": "description", "title": "title",
              "multiple_of": "multipleOf", "examples": "examples"}


def _is_type_alias(node: ast.AST) -> bool:
    if isinstance(node, (ast.Subscript, ast.BinOp, ast.Name, ast.Attribute)):
        return True
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return True
    return False


def _contains_injected(ann: ast.AST) -> bool:
    """True if the annotation is (or wraps in Optional/Union/Annotated/quotes) an injected Context type."""
    stack = [ann]
    n = 0
    while stack and n < 200:
        cur = stack.pop()
        n += 1
        if isinstance(cur, ast.Constant) and isinstance(cur.value, str):
            try:
                cur = ast.parse(cur.value.strip(), mode="eval").body
            except (SyntaxError, ValueError, MemoryError, RecursionError):
                continue
        if isinstance(cur, (ast.Name, ast.Attribute)):
            if _name_of(cur) in _INJECTED:
                return True
        elif isinstance(cur, ast.Subscript):
            base = _name_of(cur.value)
            args = cur.slice.elts if isinstance(cur.slice, ast.Tuple) else [cur.slice]
            if base in _INJECTED:
                return True
            if base in ("Optional", "Union", "Annotated"):
                stack.extend(args[:1] if base == "Annotated" else args)
        elif isinstance(cur, ast.BinOp) and isinstance(cur.op, ast.BitOr):
            stack.extend([cur.left, cur.right])
    return False


def _name_of(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    return ""


def _literal(node: ast.AST):
    try:
        v = ast.literal_eval(node)
    except (ValueError, TypeError, SyntaxError, MemoryError, RecursionError):
        return None, False
    if isinstance(v, (str, int, float, bool)) or v is None:
        return v, True
    if isinstance(v, (list, tuple)) and all(isinstance(x, (str, int, float, bool)) or x is None for x in v):
        return list(v), True
    if isinstance(v, dict) and all(isinstance(k, str) for k in v):
        return v, True
    return None, False


@dataclass
class _Model:
    name: str
    kind: str  # basemodel | typeddict | dataclass | enum | literal_alias
    node: ast.AST
    module: str


class PyExtractor:
    """Static extraction of MCP tool definitions from Python sources using ast only."""

    def __init__(self) -> None:
        self.models: dict[str, _Model] = {}
        self.aliases: dict[str, ast.AST] = {}
        self.functions: dict[str, ast.AST] = {}
        self.notes: list[dict] = []
        self.tools: list[ToolDef] = []
        self.defs_used: set[str] = set()

    # ---- collection
    def add_module(self, tree: ast.Module, module: str) -> None:
        for node in tree.body:
            self._collect_top(node, module)
        for node in tree.body:
            if isinstance(node, ast.ClassDef):
                for sub in node.body:
                    if isinstance(sub, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        self.functions.setdefault(sub.name, sub)

    def _collect_top(self, node: ast.AST, module: str) -> None:
        if isinstance(node, ast.ClassDef):
            bases = [_name_of(b) for b in node.bases]
            kind = None
            if any(b in ("BaseModel", "RootModel") for b in bases):
                kind = "basemodel"
            elif "TypedDict" in bases:
                kind = "typeddict"
            elif "Enum" in bases or "StrEnum" in bases or "IntEnum" in bases:
                kind = "enum"
            elif any(isinstance(d, ast.Name) and d.id == "dataclass" or isinstance(d, ast.Call) and _name_of(d.func) == "dataclass" for d in node.decorator_list):
                kind = "dataclass"
            if kind:
                self.models[node.name] = _Model(node.name, kind, node, module)
            for sub in node.body:
                if isinstance(sub, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    self._collect_top(sub, module)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            self.functions.setdefault(node.name, node)
        elif isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            self.aliases[node.targets[0].id] = node.value
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.value is not None:
            self.aliases[node.target.id] = node.value

    # ---- annotations -> schema
    def ann_schema(self, node: ast.AST | None, defs: dict, depth: int = 0, seen: tuple = ()) -> dict:
        if node is None:
            return {}
        if depth > 24:
            return {}
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            try:
                inner = ast.parse(node.value.strip(), mode="eval").body
            except (SyntaxError, ValueError, MemoryError, RecursionError):
                return {}
            return self.ann_schema(inner, defs, depth + 1, seen)
        if isinstance(node, ast.Constant) and node.value is None:
            return {"type": "null"}
        if isinstance(node, ast.Name):
            n = node.id
            if n in _PRIM:
                return dict(_PRIM[n])
            if n in ("Any", "object"):
                return {}
            if n in ("list", "tuple", "set", "frozenset"):
                return {"type": "array"}
            if n == "dict":
                return {"type": "object", "additionalProperties": True}
            if n in self.aliases and n not in seen and n not in self.models and _is_type_alias(self.aliases[n]):
                a = self.aliases[n]
                if isinstance(a, ast.Subscript) and _name_of(a.value) == "Literal":
                    return self.ann_schema(a, defs, depth + 1, seen + (n,))
                sch = self.ann_schema(a, defs, depth + 1, seen + (n,))
                return sch
            if n in self.models and n not in seen:
                return self._model_ref(n, defs, depth, seen)
            self.notes.append({"code": "MCG_AST_UNRESOLVED_TYPE", "type": n})
            return {}
        if isinstance(node, ast.Attribute):
            n = node.attr
            if n in _PRIM:
                return dict(_PRIM[n])
            if n in self.models:
                return self._model_ref(n, defs, depth, seen)
            return {}
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr):
            parts = []
            self._flatten_union(node, parts)
            return self._union(parts, defs, depth, seen)
        if isinstance(node, ast.Subscript):
            base = _name_of(node.value)
            args = node.slice.elts if isinstance(node.slice, ast.Tuple) else [node.slice]
            if base == "Annotated":
                sch = self.ann_schema(args[0], defs, depth + 1, seen) if args else {}
                for meta in args[1:]:
                    self._apply_meta(sch, meta)
                return sch
            if base == "Optional":
                sch = self.ann_schema(args[0], defs, depth + 1, seen) if args else {}
                return {"anyOf": [sch, {"type": "null"}]}
            if base == "Union":
                return self._union(list(args), defs, depth, seen)
            if base == "Literal":
                vals = []
                for a in args:
                    v, ok = _literal(a)
                    if ok:
                        vals.append(v)
                types = {type(v) for v in vals}
                sch: dict = {"enum": vals}
                if types == {str}:
                    sch["type"] = "string"
                elif types <= {int} and types:
                    sch["type"] = "integer"
                elif types == {bool}:
                    sch["type"] = "boolean"
                return sch
            if base in _LISTY:
                sch = {"type": "array"}
                if base in ("tuple", "Tuple") and args and not (len(args) == 2 and isinstance(args[1], ast.Constant) and args[1].value is Ellipsis) and not (len(args) == 1 and isinstance(args[0], ast.Tuple)):
                    sch["prefixItems"] = [self.ann_schema(a, defs, depth + 1, seen) for a in args]
                    sch["minItems"] = len(args)
                    sch["maxItems"] = len(args)
                elif args:
                    sch["items"] = self.ann_schema(args[0], defs, depth + 1, seen)
                if base in ("set", "Set", "frozenset", "FrozenSet"):
                    sch["uniqueItems"] = True
                return sch
            if base in _DICTY:
                sch = {"type": "object"}
                if len(args) == 2:
                    vt = args[1]
                    if isinstance(vt, ast.Name) and vt.id == "Any":
                        sch["additionalProperties"] = True
                    else:
                        sch["additionalProperties"] = self.ann_schema(vt, defs, depth + 1, seen) or True
                else:
                    sch["additionalProperties"] = True
                return sch
            if base in ("type", "Type"):
                return {}
            if base in ("Required", "NotRequired", "ReadOnly", "Final", "ClassVar"):
                return self.ann_schema(args[0], defs, depth + 1, seen) if args else {}
            return {}
        return {}

    def _flatten_union(self, node: ast.AST, out: list) -> None:
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr):
            self._flatten_union(node.left, out)
            self._flatten_union(node.right, out)
        else:
            out.append(node)

    def _union(self, parts: list, defs: dict, depth: int, seen: tuple) -> dict:
        subs = [self.ann_schema(p, defs, depth + 1, seen) for p in parts]
        if len(subs) == 1:
            return subs[0]
        return {"anyOf": subs}

    def _apply_meta(self, sch: dict, meta: ast.AST) -> None:
        if isinstance(meta, ast.Constant) and isinstance(meta.value, str):
            sch.setdefault("description", meta.value)
            return
        if isinstance(meta, ast.Call) and _name_of(meta.func) in ("Field", "Doc", "Body", "Query", "Path"):
            for kw in meta.keywords:
                if kw.arg in _FIELD_MAP:
                    v, ok = _literal(kw.value)
                    if ok:
                        sch.setdefault(_FIELD_MAP[kw.arg], v)

    def _model_ref(self, name: str, defs: dict, depth: int, seen: tuple) -> dict:
        m = self.models[name]
        if name not in defs:
            defs[name] = {}
            defs[name] = self._model_schema(m, defs, depth + 1, seen + (name,))
        return {"$ref": f"#/$defs/{name}"}

    def _model_schema(self, m: _Model, defs: dict, depth: int, seen: tuple) -> dict:
        node = m.node
        if m.kind == "enum":
            vals = []
            for st in node.body:  # type: ignore[attr-defined]
                if isinstance(st, ast.Assign):
                    v, ok = _literal(st.value)
                    if ok and not isinstance(st.targets[0], ast.Tuple):
                        vals.append(v)
            sch: dict = {"enum": vals, "title": m.name}
            if vals and all(isinstance(v, str) for v in vals):
                sch["type"] = "string"
            elif vals and all(isinstance(v, int) and not isinstance(v, bool) for v in vals):
                sch["type"] = "integer"
            return sch
        props: dict = {}
        req: list[str] = []
        total = True
        extra_forbid = False
        for kw in getattr(node, "keywords", []):
            if kw.arg == "total" and isinstance(kw.value, ast.Constant) and kw.value.value is False:
                total = False
        for st in node.body:  # type: ignore[attr-defined]
            if isinstance(st, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "model_config" for t in st.targets) and isinstance(st.value, ast.Call):
                for kw in st.value.keywords:
                    if kw.arg == "extra" and isinstance(kw.value, ast.Constant) and kw.value.value == "forbid":
                        extra_forbid = True
            if isinstance(st, ast.AnnAssign) and isinstance(st.target, ast.Name):
                fname = st.target.id
                if fname.startswith("_") or fname == "model_config":
                    continue
                ann_node = st.annotation
                marker = _name_of(ann_node.value) if isinstance(ann_node, ast.Subscript) else ""
                sch = self.ann_schema(st.annotation, defs, depth + 1, seen)
                required = total if m.kind == "typeddict" else True
                if m.kind == "typeddict" and marker == "NotRequired":
                    required = False
                elif m.kind == "typeddict" and marker == "Required":
                    required = True
                if st.value is not None:
                    if isinstance(st.value, ast.Call) and _name_of(st.value.func) == "Field":
                        info = self._field_info(st.value)
                        for k, v in info["schema"].items():
                            sch.setdefault(k, v)
                        required = info["required"]
                        if not required and info["has_default"]:
                            sch.setdefault("default", info["default"])
                    else:
                        v, ok = _literal(st.value)
                        required = False
                        if ok:
                            sch.setdefault("default", v)
                        if isinstance(st.value, ast.Call) and _name_of(st.value.func) in ("default_factory",):
                            pass
                props[fname] = sch
                if required:
                    req.append(fname)
        out: dict = {"type": "object", "properties": props, "title": m.name}
        if req:
            out["required"] = req
        if extra_forbid:
            out["additionalProperties"] = False
        doc = ast.get_docstring(node)  # type: ignore[arg-type]
        if doc:
            out["description"] = doc.strip()
        return out

    def _field_info(self, call: ast.Call) -> dict:
        info = {"required": True, "has_default": False, "default": None, "schema": {}}
        if call.args:
            a0 = call.args[0]
            if isinstance(a0, ast.Constant) and a0.value is Ellipsis:
                info["required"] = True
            else:
                v, ok = _literal(a0)
                info.update(required=False, has_default=ok, default=v)
        for kw in call.keywords:
            if kw.arg == "default":
                if isinstance(kw.value, ast.Constant) and kw.value.value is Ellipsis:
                    info["required"] = True
                else:
                    v, ok = _literal(kw.value)
                    info.update(required=False, has_default=ok, default=v)
            elif kw.arg == "default_factory":
                info.update(required=False)
            elif kw.arg in _FIELD_MAP:
                v, ok = _literal(kw.value)
                if ok:
                    info["schema"][_FIELD_MAP[kw.arg]] = v
        return info

    # ---- tool detection
    def _is_tool_decorator(self, dec: ast.AST) -> tuple[bool, ast.Call | None]:
        target = dec.func if isinstance(dec, ast.Call) else dec
        if isinstance(target, ast.Attribute) and target.attr == "tool":
            return True, dec if isinstance(dec, ast.Call) else None
        if isinstance(target, ast.Name) and target.id == "tool":
            return True, dec if isinstance(dec, ast.Call) else None
        return False, None

    def extract_tools(self, tree: ast.Module, label: str) -> None:
        registered: list[tuple[ast.AST, ast.Call | None, str]] = []
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                for dec in node.decorator_list:
                    ok, call = self._is_tool_decorator(dec)
                    if ok:
                        registered.append((node, call, f"{label}:{node.lineno}"))
                        break
            elif isinstance(node, ast.Call) and _name_of(node.func) == "add_tool" and node.args:
                fn = self.functions.get(_name_of(node.args[0]))
                if fn is not None:
                    shifted = ast.Call(func=node.func, args=list(node.args[1:]), keywords=node.keywords)
                    registered.append((fn, shifted, f"{label}:{node.lineno}"))
            elif isinstance(node, ast.Call) and _name_of(node.func) == "Tool":
                t = self._tool_from_call(node, f"{label}:{node.lineno}")
                if t is not None:
                    self.tools.append(t)
        for fn, call, loc in registered:
            self.tools.append(self._tool_from_func(fn, call, loc))  # type: ignore[arg-type]

    def _tool_from_call(self, node: ast.Call, loc: str) -> ToolDef | None:
        kw = {k.arg: k.value for k in node.keywords if k.arg}
        if "name" not in kw:
            return None
        name, ok = _literal(kw["name"])
        if not ok:
            self.notes.append({"code": "MCG_AST_DYNAMIC_SCHEMA", "location": loc})
            return None
        desc = None
        if "description" in kw:
            desc, _ = _literal(kw["description"])
        sch = None
        for key in ("inputSchema", "input_schema", "parameters"):
            if key in kw:
                sch, ok = _literal_any(kw[key])
                if not ok:
                    self.notes.append({"code": "MCG_AST_DYNAMIC_SCHEMA", "location": loc})
                    sch = None
                break
        out = None
        for key in ("outputSchema", "output_schema"):
            if key in kw:
                out, ok2 = _literal_any(kw[key])
                if not ok2:
                    out = None
                break
        return ToolDef(name, desc, sch, out, loc, "python_ast")

    def _tool_from_func(self, fn: ast.FunctionDef | ast.AsyncFunctionDef, call: ast.Call | None, loc: str) -> ToolDef:
        name: object = fn.name
        desc: object = ast.get_docstring(fn, clean=True)
        if call is not None:
            for i, a in enumerate(call.args):
                v, ok = _literal(a)
                if ok and isinstance(v, str):
                    if i == 0:
                        name = v
                    elif i == 1:
                        desc = v
            for kw in call.keywords:
                if kw.arg == "name":
                    v, ok = _literal(kw.value)
                    if ok and isinstance(v, str):
                        name = v
                elif kw.arg == "description":
                    v, ok = _literal(kw.value)
                    if ok and isinstance(v, str):
                        desc = v
        defs: dict = {}
        props: dict = {}
        req: list[str] = []
        skipped: list[str] = []
        problems: list[str] = []
        a = fn.args
        positional = list(a.posonlyargs) + list(a.args)
        defaults = list(a.defaults)
        pad = [None] * (len(positional) - len(defaults)) + defaults
        pairs = list(zip(positional, pad)) + list(zip(a.kwonlyargs, a.kw_defaults))
        if a.vararg is not None or a.kwarg is not None:
            problems.append("variadic")
        for idx, (arg, default) in enumerate(pairs):
            if arg.arg in ("self", "cls") and idx == 0:
                continue
            ann = arg.annotation
            if ann is not None and _contains_injected(ann):
                skipped.append(arg.arg)
                continue
            sch = self.ann_schema(ann, defs, 0)
            required = default is None
            if default is not None and isinstance(default, ast.Call) and _name_of(default.func) == "Field":
                info = self._field_info(default)
                for k, v in info["schema"].items():
                    sch.setdefault(k, v)
                required = info["required"]
                if not required and info["has_default"]:
                    sch.setdefault("default", info["default"])
            elif default is not None:
                v, ok = _literal(default)
                required = False
                if ok:
                    sch.setdefault("default", v)
            props[arg.arg] = sch
            if required:
                req.append(arg.arg)
        schema: dict = {"type": "object", "properties": props}
        if req:
            schema["required"] = req
        if defs:
            schema["$defs"] = defs
        t = ToolDef(name, desc, schema, None, loc, "python_ast")
        t.extra = {"skipped_injected_params": skipped, "problems": problems, "docstring": desc or ""}
        return t


def _literal_any(node: ast.AST):
    try:
        return ast.literal_eval(node), True
    except (ValueError, TypeError, SyntaxError, MemoryError, RecursionError):
        return None, False


def extract_python(sources: list[tuple[str, str]]) -> tuple[list[ToolDef], dict]:
    """sources: list of (label, text). Never imports or executes the code."""
    ex = PyExtractor()
    trees: list[tuple[str, ast.Module]] = []
    errors: list[dict] = []
    for label, text in sources:
        if text.startswith("\ufeff"):
            text = text[1:]
        try:
            tree = ast.parse(text, filename="<source>")
        except SyntaxError as e:
            errors.append({"code": "MCG_PARSE_ERROR", "location": f"{label}:{e.lineno or 0}", "message": "Python syntax error; file skipped."})
            continue
        except (ValueError, MemoryError, RecursionError):
            errors.append({"code": "MCG_PARSE_ERROR", "location": label, "message": "Python source could not be parsed; file skipped."})
            continue
        trees.append((label, tree))
        ex.add_module(tree, label)
    for label, tree in trees:
        try:
            ex.extract_tools(tree, label)
        except RecursionError:
            errors.append({"code": "MCG_SIZE_LIMIT", "location": label, "message": "Python source nesting too deep; file skipped."})
    # de-duplicate tools registered twice (decorator + add_tool)
    seen = set()
    tools = []
    for t in ex.tools:
        key = (t.name, t.location)
        if key in seen:
            continue
        seen.add(key)
        tools.append(t)
    if len(tools) > MAX_TOOLS:
        raise GateError("MCG_SIZE_LIMIT", f"More than {MAX_TOOLS} tools extracted.")
    return tools, {"files_parsed": len(trees), "parse_errors": errors, "notes": ex.notes[:200]}
