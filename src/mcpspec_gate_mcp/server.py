"""MCP stdio server for mcpspec-gate-mcp."""

from __future__ import annotations

import json

from mcp.server.fastmcp import FastMCP

from . import service as svc

mcp = FastMCP("mcpspec-gate-mcp")

_CONTENT_KEYS = {"content"}


def _norm(kwargs):
    """Content accepts inline text (some MCP clients pre-parse JSON-looking strings into objects/arrays)."""
    for k, v in list(kwargs.items()):
        if k in _CONTENT_KEYS and isinstance(v, (dict, list)):
            kwargs[k] = json.dumps(v, ensure_ascii=False)
    return kwargs


def _dump(res: dict) -> str:
    return json.dumps(res, ensure_ascii=False)


@mcp.tool()
def mcpspec_audit_schema_compat(path: str | None = None, directory: str | None = None, content: str | dict | list | None = None,
                                content_format: str = "auto", targets: list[str] | str | None = None,
                                check_output_schema: bool = True, strict: bool = False, verbose: bool = False,
                                max_issues: int | None = None) -> str:
    """Use before publishing or installing an MCP server: check tool JSON Schemas against Claude, OpenAI strict mode and Gemini (legacy parameters, plus gemini_json_schema) offline. Input: exactly one of path (tools/list JSON snapshot or Python source), directory (project folder; tools.json or static ast extraction of @mcp.tool functions, never executed) or content (inline JSON/Python). Reports tool names per target, root type, required/properties mismatch, unsupported keywords (oneOf, additionalProperties, $ref siblings, minLength...), nullable types, Gemini $ref/$defs/enum rules, unresolved refs, with a tool x target matrix and fix hints."""
    if isinstance(targets, str):
        targets = [x.strip() for x in targets.split(",") if x.strip()]
    return _dump(svc.run_guarded(svc.T_COMPAT, lambda **kw: svc.mcpspec_audit_schema_compat(**_norm(kw)), path=path, directory=directory, content=content, content_format=content_format, targets=targets, check_output_schema=check_output_schema, strict=strict, verbose=verbose, max_issues=max_issues))


@mcp.tool()
def mcpspec_budget_tokens(path: str | None = None, directory: str | None = None, content: str | dict | list | None = None,
                          content_format: str = "auto", budget: int | None = None, per_tool_warn_tokens: int = 500,
                          include_docs: bool = True, strict: bool = False, verbose: bool = False,
                          max_issues: int | None = None) -> str:
    """Use when tool definitions, SKILL.md, AGENTS.md or llms.txt may consume too much context: estimate their token cost with a deterministic character-class heuristic (always is_approximate=true, not a model tokenizer). Input: exactly one of path, directory or content. Returns per-tool and per-document estimates with ranges, total vs optional budget, and compression hints (large tools, long descriptions, large enums, heavy examples, duplicated sentences)."""
    return _dump(svc.run_guarded(svc.T_TOKENS, lambda **kw: svc.mcpspec_budget_tokens(**_norm(kw)), path=path, directory=directory, content=content, content_format=content_format, budget=budget, per_tool_warn_tokens=per_tool_warn_tokens, include_docs=include_docs, strict=strict, verbose=verbose, max_issues=max_issues))


@mcp.tool()
def mcpspec_check_manifest_sync(directory: str | None = None, tools_path: str | None = None, expected_prefix: str | None = None,
                                include_optional_badges: bool = True, strict: bool = False, verbose: bool = False,
                                max_issues: int | None = None) -> str:
    """Use before a release to verify that server.json, pyproject.toml, llms.txt, SKILL.md, README, mcp.json and the tool definitions agree: package name (PEP 503 normalized) and version mismatches, tools missing from docs, documented tools that do not exist, uvx install command and mcp.json package mismatches, mcp-name metadata, SKILL.md frontmatter, missing discovery files. Tools come from tools_path, tools.json or static Python ast extraction."""
    return _dump(svc.run_guarded(svc.T_MANIFEST, lambda **kw: svc.mcpspec_check_manifest_sync(**kw), directory=directory, tools_path=tools_path, expected_prefix=expected_prefix, include_optional_badges=include_optional_badges, strict=strict, verbose=verbose, max_issues=max_issues))


@mcp.tool()
def mcpspec_scan_hidden_chars(path: str | None = None, directory: str | None = None, content: str | dict | list | None = None,
                              include_prompt_injection: bool = True, include_homoglyphs: bool = True,
                              strict: bool = False, verbose: bool = False, max_issues: int | None = None) -> str:
    """Use before adopting a third-party MCP server or skill: scan tool names, descriptions, schemas and docs for hidden Unicode (BiDi controls, zero-width characters, Unicode tag characters, unexpected joiners), mixed-script homoglyphs and instruction-override or secret-exfiltration phrasing. Advisory heuristics only; findings are reported as U+XXXX code points without echoing hidden characters. Input: exactly one of path (file or folder), directory or content."""
    return _dump(svc.run_guarded(svc.T_HIDDEN, lambda **kw: svc.mcpspec_scan_hidden_chars(**_norm(kw)), path=path, directory=directory, content=content, include_prompt_injection=include_prompt_injection, include_homoglyphs=include_homoglyphs, strict=strict, verbose=verbose, max_issues=max_issues))


@mcp.tool()
def mcpspec_score_discoverability(path: str | None = None, directory: str | None = None, content: str | dict | list | None = None,
                                  content_format: str = "auto", min_score: int | None = None, strict: bool = False,
                                  verbose: bool = False, max_issues: int | None = None) -> str:
    """Use when preparing an MCP server or skill for AI agent discovery: score 0-100 how easily agents can find and call it. Checks tool description presence, length and trigger wording ('Use when...'), parameter descriptions, examples, name prefix consistency, outputSchema, and for directories the discovery files (llms.txt, SKILL.md, server.json, smithery.yaml, mcp.json, README), GitHub uvx install command and documented error contract. Returns a breakdown and prioritized checklist; score is normalized to the input scope."""
    return _dump(svc.run_guarded(svc.T_DISCOVER, lambda **kw: svc.mcpspec_score_discoverability(**_norm(kw)), path=path, directory=directory, content=content, content_format=content_format, min_score=min_score, strict=strict, verbose=verbose, max_issues=max_issues))


def main() -> None:
    mcp.run()


if __name__ == "__main__":
    main()
