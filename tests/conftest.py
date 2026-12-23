from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest

# Runtime-assembled, fake credential values (never real secrets).
FAKE_OPENAI = "sk-" + "proj-" + "AbCdEf123456" + "GhIjKlMnOpQr"
FAKE_GH = "ghp" + "_" + "AbCdEf1234567890" + "GhIjKlMnOpQrStUv"
FAKE_EMAIL = "jane.doe" + "@" + "example" + ".org"
SECRETS = [FAKE_OPENAI, FAKE_GH, FAKE_EMAIL]

ROOT = Path(__file__).resolve().parents[1]


def no_leak(obj) -> None:
    s = json.dumps(obj, ensure_ascii=False)
    for sec in SECRETS:
        assert sec not in s, f"leak: {sec[:3]}..."


def codes(res) -> list[str]:
    return [i["code"] for i in res["issues"]]


def target_codes(res, target) -> list[str]:
    return [i["code"] for i in res["issues"] if i.get("target") == target]


GOOD_TOOLS = {
    "tools": [
        {
            "name": "demo_get_item",
            "description": "Get one item by id. Use when you already know the item id.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "item_id": {"type": "string", "description": "Item identifier"},
                    "verbose": {"type": "boolean", "description": "Include details"},
                },
                "required": ["item_id"],
            },
        },
        {
            "name": "demo_list_items",
            "description": "List items with an optional limit. Use when browsing the catalog.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "limit": {"type": "integer", "description": "Maximum number of items"},
                    "tags": {"type": "array", "items": {"type": "string"}, "description": "Filter tags"},
                },
            },
        },
    ]
}

PY_SERVER = '''
raise SystemExit(3)
import os
os.environ["X"] = "y"
from mcp.server.fastmcp import FastMCP, Context
from pydantic import Field
from typing import Annotated, Optional, Literal
from enum import Enum

mcp = FastMCP("demo")


class Color(str, Enum):
    RED = "red"
    BLUE = "blue"


@mcp.tool()
async def demo_search(query: str, ctx: Context, limit: int = 10, mode: Literal["a", "b"] = "a",
                      tags: list[str] | None = None,
                      n: Annotated[int, Field(ge=1, description="count")] = 3,
                      color: Color = Color.RED) -> str:
    """Search things. Use when looking something up.

    Args:
        query: the text
    """
    return query


@mcp.tool
def demo_plain(x: str) -> str:
    """Plain decorator without parentheses. Use when needed."""
    return x


@mcp.tool(name="demo_renamed", description="Renamed tool. Use when testing names.")
def original_name(flag: bool = False, req: str = Field(...), opt: Optional[int] = None) -> str:
    return req
'''

PY_BAD_SYNTAX = "def broken(:\n    pass\n"


def write(p: Path, text: str) -> None:
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")


@pytest.fixture
def ws(tmp_path: Path, monkeypatch) -> Path:
    monkeypatch.setenv("MCPSPEC_ALLOWED_DIRS", str(tmp_path))
    write(tmp_path / "tools.json", json.dumps(GOOD_TOOLS))
    write(tmp_path / "server.py", PY_SERVER)
    proj = tmp_path / "proj"
    proj.mkdir()
    for item in ROOT.iterdir():
        if item.name in (".venv", ".git", "dist", ".pytest_cache", "__pycache__"):
            continue
        if item.is_symlink():
            continue
        if item.is_dir():
            shutil.copytree(item, proj / item.name, symlinks=True, ignore=shutil.ignore_patterns("__pycache__", "*.pyc", ".venv"))
        else:
            shutil.copy2(item, proj / item.name)
    return tmp_path
