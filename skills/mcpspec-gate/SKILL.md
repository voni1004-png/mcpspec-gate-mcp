---
name: mcpspec-gate
description: Check MCP tool schemas against Claude, OpenAI strict mode and Gemini, estimate token budgets, verify manifest and docs sync, scan for hidden Unicode, and score agent discoverability with the mcpspec-gate-mcp MCP server or CLI. Fully offline.
---

# mcpspec-gate skill

Use this skill before publishing an MCP server or Agent Skill, when tool definitions use too much context, and before adopting a third-party MCP server or skill.

## Start the server
```
uvx --from git+https://github.com/voni1004-png/mcpspec-gate-mcp.git mcpspec-gate-mcp
```
Set `MCPSPEC_ALLOWED_DIRS` to the project directory if it is not the working directory.

## Tools
| Tool | Use when |
|---|---|
| `mcpspec_audit_schema_compat` | Check whether tool schemas are accepted by Claude, OpenAI strict mode and Gemini before release |
| `mcpspec_budget_tokens` | Estimate context cost of tools, SKILL.md, AGENTS.md and llms.txt and find compression points |
| `mcpspec_check_manifest_sync` | Verify server.json, pyproject.toml, llms.txt, SKILL.md, README and tool names/versions agree |
| `mcpspec_scan_hidden_chars` | Look for hidden Unicode, homoglyphs and suspicious instructions in third-party servers or skills (advisory) |
| `mcpspec_score_discoverability` | Score how easily agents can discover and call the server and get a checklist |

## Workflow
1. Export a `tools/list` snapshot (for example `tools.json`) or point at the Python server source or project directory.
2. Call `mcpspec_audit_schema_compat` and fix HIGH findings per target.
3. Call `mcpspec_budget_tokens` with a `budget` if context size matters.
4. Call `mcpspec_check_manifest_sync` on the project directory.
5. Call `mcpspec_scan_hidden_chars` on third-party content.
6. Call `mcpspec_score_discoverability` and work through the checklist.

## Reading results
- `status`: PASS / WARN / FAIL. `ok=false` with `error` means an input or security error.
- `issues[]` sorted by severity; default max 20, use `verbose=true` for up to 200. `summary.by_code` aggregates repeated findings.
- `data.matrix` shows compatibility per tool and target.
- Token numbers are approximate; hidden-character findings are advisory.
- `next_action` suggests the next step.

## CLI
```
uvx --from git+https://github.com/voni1004-png/mcpspec-gate-mcp.git mcpspec-gate compat tools.json --json
uvx --from git+https://github.com/voni1004-png/mcpspec-gate-mcp.git mcpspec-gate manifest . --json
```
