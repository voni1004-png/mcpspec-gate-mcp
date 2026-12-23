"""Command-line interface for mcpspec-gate-mcp."""

from __future__ import annotations

import argparse
import json
import os
import sys

from . import __version__
from . import service as svc


def _common(p: argparse.ArgumentParser) -> None:
    p.add_argument("--json", action="store_true", help="print the JSON envelope")
    p.add_argument("--verbose", action="store_true", help="show up to 200 issues")
    p.add_argument("--max-issues", type=int, default=None, help="maximum issues to include (1-200)")
    p.add_argument("--strict", action="store_true", help="treat MEDIUM/LOW findings as failures")
    p.add_argument("--allowed-dir", action="append", default=None, help="allowed directory (repeatable)")


def _inputs(p: argparse.ArgumentParser) -> None:
    p.add_argument("target", nargs="?", default=None, help="file or directory")
    p.add_argument("--directory", default=None, help="project directory")
    p.add_argument("--content", default=None, help="inline JSON, Python source or text")
    p.add_argument("--format", dest="content_format", default="auto", help="auto, tools_json, python_source or markdown")


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="mcpspec-gate", description="Offline MCP tool schema compatibility, token budget, manifest sync, hidden character and discoverability gate.")
    ap.add_argument("--version", action="version", version=f"mcpspec-gate-mcp {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("compat", help="check tool schemas against Claude, OpenAI strict and Gemini")
    _inputs(p)
    p.add_argument("--targets", default=None, help="comma-separated: claude,openai_strict,gemini,gemini_json_schema")
    _common(p)
    p = sub.add_parser("tokens", help="estimate token cost of tools and docs")
    _inputs(p)
    p.add_argument("--budget", type=int, default=None)
    _common(p)
    p = sub.add_parser("manifest", help="check manifest and documentation sync")
    p.add_argument("target", nargs="?", default=".")
    p.add_argument("--tools", dest="tools_path", default=None, help="tools/list JSON snapshot")
    p.add_argument("--prefix", dest="expected_prefix", default=None)
    _common(p)
    p = sub.add_parser("hidden", help="scan for hidden characters and suspicious instructions (advisory)")
    _inputs(p)
    _common(p)
    p = sub.add_parser("discover", help="score agent discoverability")
    _inputs(p)
    p.add_argument("--min-score", type=int, default=None)
    _common(p)
    sub.add_parser("serve", help="run the MCP stdio server")
    return ap


def _print_human(res: dict) -> None:
    print(f"[{res['status']}] {res['tool']}: {res['summary'].get('headline', '')}")
    for i in res.get("issues", []):
        print(f"  - {i['severity']:8} {i['code']} {i.get('location') or ''} {i['message']}")
    if res.get("next_action"):
        print(f"  next: {res['next_action']}")
    if res.get("truncated"):
        print("  (output truncated; use --verbose or --json)")


def _split(target, directory):
    if directory is not None:
        return None, directory
    # Never touch the filesystem here: the service resolves and validates the path
    # (allowed roots, symlinks/junctions, UNC) before any stat/open.
    return target, None


def _conflict(**_kw):
    raise svc.InputError("MCG_INPUT_INVALID", "Pass either a target path or --content, not both.", "Remove the target path or drop --content.")


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[union-attr]
        except (AttributeError, ValueError):
            pass
    a = build_parser().parse_args(argv)
    if a.cmd == "serve":
        from .server import main as serve

        serve()
        return 0
    if a.allowed_dir:
        os.environ["MCPSPEC_ALLOWED_DIRS"] = os.pathsep.join(a.allowed_dir)
    common = {"verbose": a.verbose, "max_issues": a.max_issues, "strict": a.strict}
    if a.cmd == "manifest":
        res = svc.run_guarded(svc.T_MANIFEST, svc.mcpspec_check_manifest_sync, directory=a.target, tools_path=a.tools_path, expected_prefix=a.expected_prefix, **common)
    else:
        path, directory = _split(a.target, a.directory)
        content = a.content
        if content is not None and a.target is not None:
            res = svc.run_guarded(getattr(svc, {"compat": "T_COMPAT", "tokens": "T_TOKENS", "hidden": "T_HIDDEN", "discover": "T_DISCOVER"}[a.cmd]),
                                  _conflict)
        else:
            if a.cmd == "compat":
                res = svc.run_guarded(svc.T_COMPAT, svc.mcpspec_audit_schema_compat, path=path, directory=directory, content=content, content_format=a.content_format, targets=a.targets, **common)
            elif a.cmd == "tokens":
                res = svc.run_guarded(svc.T_TOKENS, svc.mcpspec_budget_tokens, path=path, directory=directory, content=content, content_format=a.content_format, budget=a.budget, **common)
            elif a.cmd == "hidden":
                res = svc.run_guarded(svc.T_HIDDEN, svc.mcpspec_scan_hidden_chars, path=path, directory=directory, content=content, **common)
            else:
                res = svc.run_guarded(svc.T_DISCOVER, svc.mcpspec_score_discoverability, path=path, directory=directory, content=content, content_format=a.content_format, min_score=a.min_score, **common)
    if a.json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
    else:
        _print_human(res)
    if "error" in res:
        return 3
    return 1 if res["status"] == "FAIL" else 0


if __name__ == "__main__":
    sys.exit(main())
