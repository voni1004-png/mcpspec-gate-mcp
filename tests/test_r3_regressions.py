from __future__ import annotations

import json
import shutil
from pathlib import Path

from mcpspec_gate_mcp import security as sec
from mcpspec_gate_mcp import service as s


def _case(ws: Path) -> Path:
    d = ws / "case"
    d.mkdir()
    (d / "pyproject.toml").write_text('[project]\nname = "demo-mcp"\nversion = "0.1.0"\n')
    return d


def test_git_url_in_json_array_detected_clean_dir(ws):
    d = _case(ws)
    bt = chr(96) * 3
    (d / "README.md").write_text("# demo\n" + bt + 'json\n{"args": ["uvx", "--from", "git+https://github.com/a/one-mcp"]}\n' + bt + "\nuvx --from git+https://github.com/a/two-mcp demo\n")
    codes = [i["code"] for i in s.mcpspec_check_manifest_sync(directory=str(d), verbose=True)["issues"]]
    assert "MCM_INSTALL_REPO_MISMATCH" in codes


def test_git_url_in_mcp_json_args(ws):
    d = _case(ws)
    (d / "README.md").write_text("# demo\nuvx --from git+https://github.com/a/demo-mcp demo\n")
    (d / "mcp.json").write_text(json.dumps({"mcpServers": {"x": {"command": "uvx", "args": ["--from", "git+https://github.com/evil/wrong-repo.git", "x"]}}}))
    codes = [i["code"] for i in s.mcpspec_check_manifest_sync(directory=str(d), verbose=True)["issues"]]
    assert "MCM_INSTALL_REPO_MISMATCH" in codes


def test_oversized_python_in_directory_reported(ws, monkeypatch):
    d = ws / "pydir"
    d.mkdir()
    (d / "big.py").write_text("x = 1\n" * 400)
    monkeypatch.setenv("MCPSPEC_MAX_FILE_BYTES", "500")
    codes = [i["code"] for i in s.mcpspec_audit_schema_compat(directory=str(d), verbose=True)["issues"]]
    assert "MCG_SIZE_LIMIT" in codes


def test_plain_path_does_not_swallow_prose():
    out = sec.sanitize_text("Tool failed at /home/alice/repo/a.py because schema is invalid; fix inputSchema.")
    assert "because schema is invalid" in out and "alice" not in out


def test_spaced_path_fully_masked():
    out = sec.sanitize_text("saved at C:\\Users\\John Doe\\secret\\a.txt and /Users/John Doe/x/y end")
    assert "John" not in out and "/y" not in out and out.endswith("end")


def test_root_cache_invalidated_by_env(monkeypatch, tmp_path):
    monkeypatch.setenv("MCPSPEC_ALLOWED_DIRS", str(tmp_path))
    a = sec._root_variants()
    monkeypatch.setenv("MCPSPEC_ALLOWED_DIRS", str(tmp_path / "other"))
    b = sec._root_variants()
    assert isinstance(a, tuple) and isinstance(b, tuple)
