# mcpspec-gate-mcp

[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-voni1004-png-mcpspec-gate-mcp-08dd0683/badge.svg)](https://www.tensorblock.co/mcp/servers/github-voni1004-png-mcpspec-gate-mcp-08dd0683)

[![smithery badge](https://smithery.ai/badge/mcpspec-gate-mcp)](https://smithery.ai/server/mcpspec-gate-mcp)
[![Glama](https://glama.ai/mcp/servers/voni1004-png/mcpspec-gate-mcp/badges/score.svg)](https://glama.ai/mcp/servers/voni1004-png/mcpspec-gate-mcp)

Offline MCP server and CLI that gates **MCP servers and Agent Skills before release or adoption**. It checks tool JSON Schemas against **Claude, OpenAI strict mode and Gemini** (legacy `functionDeclarations.parameters` plus `gemini_json_schema`), estimates the **context token budget** of tool definitions and skill documents, checks that **`server.json`, `pyproject.toml`, `llms.txt`, `SKILL.md`, `README` and `mcp.json` agree**, scans tool descriptions and docs for **hidden Unicode and suspicious instruction patterns** (advisory), and **scores agent discoverability**. It never runs the inspected server, never imports or executes Python sources (`ast.parse` only), and never uses the network or subprocesses.

mcp-name: io.github.voni1004-png/mcpspec-gate-mcp

## For AI Agents

- **Discovery files**: [`llms.txt`](llms.txt), [`skills/mcpspec-gate/SKILL.md`](skills/mcpspec-gate/SKILL.md), [`server.json`](server.json), [`smithery.yaml`](smithery.yaml), [`mcp.json`](mcp.json), [`.mcp.json`](.mcp.json).
- **Run from GitHub (works now, before PyPI publication)**:
  ```bash
  uvx --from git+https://github.com/voni1004-png/mcpspec-gate-mcp.git mcpspec-gate-mcp
  ```
- **Run from PyPI (after publication)**: `uvx mcpspec-gate-mcp`
- **Machine-friendly output**: every tool returns a JSON envelope with `schema_version`, `ok`, `status` (PASS/WARN/FAIL), `summary` (including `by_code` aggregates), `issues[]` (`code`, `severity`, `location`, `message`, `fix_hint`), `next_action`, `truncated`; structured error codes (`MCG_*`) tell the agent what to fix next. Use `max_issues` / `verbose` to control token usage.
- **Inputs**: a `tools/list` JSON snapshot (MCP, JSON-RPC response, OpenAI function calling or Gemini `functionDeclarations` shapes), a Python MCP server source file or project directory (static `ast` extraction of `@mcp.tool`, `@mcp.tool()` `add_tool` and `types.Tool(name=..., inputSchema=...)`), or inline `content`. Paths are resolved inside `MCPSPEC_ALLOWED_DIRS` (default: current directory; in GUI MCP clients whose working directory is the app folder, set it to the absolute project path). Remote URLs are rejected.

### MCP client configuration
```json
{
  "mcpServers": {
    "mcpspec-gate": {
      "command": "uvx",
      "args": ["--from", "git+https://github.com/voni1004-png/mcpspec-gate-mcp.git", "mcpspec-gate-mcp"],
      "env": { "MCPSPEC_ALLOWED_DIRS": "." }
    }
  }
}
```

## Tools

| Tool | Purpose |
|---|---|
| `mcpspec_audit_schema_compat` | Cross-checks each tool schema against `claude`, `openai_strict`, `gemini` and optionally `gemini_json_schema`: tool name rules per provider, root type, `required` referencing unknown properties, invalid types, unresolved/external/circular `$ref`, OpenAI strict rules (`additionalProperties: false`, all properties `required`, unsupported keywords such as `oneOf`, `minLength`, `uniqueItems`, `$ref` siblings, limits), Gemini legacy rules (array/null `type`, `$ref`/`$defs`, `additionalProperties`, `const`, non-string enums, arrays without `items`). Returns a tool x target matrix (`compatible` / `warning` / `incompatible`) and fix hints. |
| `mcpspec_budget_tokens` | Approximate token cost (`is_approximate: true`) of each tool definition, `SKILL.md`, `AGENTS.md` and `llms.txt` using a deterministic character-class heuristic on compact JSON; compares with an optional `budget` and suggests compression points (large tools, long descriptions, large enums, heavy examples, duplicated sentences). |
| `mcpspec_check_manifest_sync` | Compares `server.json`, `pyproject.toml`, `llms.txt`, `SKILL.md`, `README`, `mcp.json`/`.mcp.json` and the tool definitions: package name (PEP 503 normalized) and version mismatches, tools missing from docs, documented tools that do not exist, `uvx` install command and `mcp.json` mismatches, `mcp-name` metadata, `SKILL.md` frontmatter, missing discovery files. |
| `mcpspec_scan_hidden_chars` | Advisory scan for BiDi controls, zero-width characters, Unicode tag characters, misplaced joiners/variation selectors, mixed-script homoglyphs, and instruction-override or secret-exfiltration phrasing. Findings are reported as `U+XXXX` code points without echoing hidden characters. |
| `mcpspec_score_discoverability` | Scores 0-100 how easily agents can find and call the server: description presence, length and trigger wording, parameter descriptions, examples, prefix consistency, `outputSchema`, and for project directories the discovery files, GitHub `uvx` install command and documented error contract. Returns a breakdown and prioritized checklist; normalized to the input scope. |

## CLI

```bash
uvx --from git+https://github.com/voni1004-png/mcpspec-gate-mcp.git mcpspec-gate compat tools.json --json
uvx --from git+https://github.com/voni1004-png/mcpspec-gate-mcp.git mcpspec-gate compat src/my_server/server.py --targets claude,openai_strict,gemini,gemini_json_schema --json
uvx --from git+https://github.com/voni1004-png/mcpspec-gate-mcp.git mcpspec-gate tokens . --budget 8000 --json
uvx --from git+https://github.com/voni1004-png/mcpspec-gate-mcp.git mcpspec-gate manifest . --json
uvx --from git+https://github.com/voni1004-png/mcpspec-gate-mcp.git mcpspec-gate hidden third_party_skill/ --json
uvx --from git+https://github.com/voni1004-png/mcpspec-gate-mcp.git mcpspec-gate discover . --min-score 70 --json
```

`python -m mcpspec_gate_mcp` starts the MCP stdio server (`mcpspec-gate serve` also works). Exit codes: `0` PASS/WARN, `1` FAIL, `3` input or security error. Common options: `--json`, `--verbose`, `--max-issues N`, `--strict`, `--allowed-dir DIR`.

## Response format

```json
{
  "schema_version": "1.0.0",
  "ok": false,
  "tool": "mcpspec_audit_schema_compat",
  "status": "FAIL",
  "summary": { "headline": "...", "score": 60, "per_target": { "gemini": { "compatible": 3, "warning": 1, "incompatible": 1 } }, "by_code": { "MCS_GEMINI_REF_UNSUPPORTED": { "count": 1, "severity": "HIGH", "samples": ["tools.json#tools[0]/inputSchema/properties/item"] } } },
  "issues": [
    { "code": "MCS_GEMINI_REF_UNSUPPORTED", "severity": "HIGH", "location": "tools.json#tools[0]/inputSchema/properties/item", "message": "...", "fix_hint": "..." }
  ],
  "data": { "matrix": { "my_tool": { "claude": "compatible", "openai_strict": "warning", "gemini": "incompatible" } } },
  "next_action": "...",
  "truncated": false
}
```

Status: FAIL if any CRITICAL/HIGH issue (or any MEDIUM/LOW with `strict=true`; INFO never fails); WARN if only MEDIUM/LOW; otherwise PASS. Issues are sorted by severity before truncation, and counts/status use the full list.

## Security defaults

- Fully offline: no network, sockets, DNS lookups or subprocesses. Inspected MCP servers are never started.
- Python sources are parsed with `ast.parse` only; they are never imported, executed, `eval`-ed or compiled for execution.
- Paths are confined to `MCPSPEC_ALLOWED_DIRS`; `..`, symbolic links/junctions, UNC paths, URLs, `~`, reserved names and control characters are rejected. Directory scans never follow links and skip `.venv`, `node_modules`, `.git`, `tests`, `docs` and `examples`.
- Limits: 2 MiB per file (`MCPSPEC_MAX_FILE_BYTES` can lower it), JSON depth 64, 50,000 JSON nodes, schema walk depth 48, `$ref` cycle and exponential `$ref` DAG detection, 500 Python files and 50,000 directory entries.
- Zero-leak: token patterns, emails and host absolute paths are masked in every output field; hidden characters are reported only as code points.

## Limitations

Static heuristic checks only: provider schema rules change over time and client SDKs may rewrite schemas, so treat results as a pre-release gate, not a certification. Token counts are approximations, not model tokenizers. Hidden-character and instruction-pattern findings are advisory and can flag legitimate documentation. Python extraction approximates FastMCP/Pydantic schema generation; for exact runtime schemas export a `tools/list` snapshot. Non-Python servers are supported through `tools/list` JSON snapshots. Schemas generated by FastMCP commonly omit `additionalProperties: false` and leave optional parameters out of `required`, so FastMCP servers (including this one) are usually reported incompatible with `openai_strict`; this server also accepts `content` as `str | dict | list`, which FastMCP turns into union/`anyOf` and list schemas that the legacy `gemini` target flags. These are properties of the generated schema, not runtime failures.

## Development

```bash
pip install -e ".[dev]"
pytest -q
```

## License

MIT
