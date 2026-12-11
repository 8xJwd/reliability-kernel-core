"""Shared helpers and kernel script loaders for reliability-kernel tests."""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = REPO_ROOT / ".agents" / "skills" / "reliability-kernel" / "scripts"

if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))
import rk_discover  # type: ignore[import-not-found]  # noqa: E402
import rk_gate  # type: ignore[import-not-found]  # noqa: E402
import rk_judge  # type: ignore[import-not-found]  # noqa: E402
import rk_router  # type: ignore[import-not-found]  # noqa: E402
import rk_verify  # type: ignore[import-not-found]  # noqa: E402

__all__ = [
    "REPO_ROOT",
    "SCRIPTS_DIR",
    "_make_clean_project",
    "_setup_trusted_ws",
    "rk_discover",
    "rk_gate",
    "rk_judge",
    "rk_router",
    "rk_verify",
    "run_py",
]


def run_py(
    script: str,
    args: list[str],
    stdin_obj: dict[str, Any] | str | None = None,
    cwd: Path | None = None,
) -> subprocess.CompletedProcess[str]:
    cmd = [sys.executable, str(SCRIPTS_DIR / script), *args]
    stdin_text = (
        json.dumps(stdin_obj)
        if isinstance(stdin_obj, dict)
        else (stdin_obj if isinstance(stdin_obj, str) else None)
    )
    return subprocess.run(
        cmd,
        input=stdin_text,
        cwd=str(cwd or REPO_ROOT),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=30,
    )


def _setup_trusted_ws(tmp_path: Path) -> Path:
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / "CLAUDE.md").write_text("@AGENTS.md\n", encoding="utf-8")
    sk = ws / ".agents" / "skills" / "clean-skill"
    sk.mkdir(parents=True)
    (sk / "SKILL.md").write_text(
        "---\nname: clean-skill\ndescription: Clean Python code helper for pytest and mypy.\n---\n\n# Clean\n",
        encoding="utf-8",
    )
    mcp_cache = ws / "mcp_cache" / "demo_srv"
    mcp_cache.mkdir(parents=True)
    tool_schema = {
        "name": "ping",
        "description": "Ping a target host",
        "parameters": {
            "type": "object",
            "properties": {
                "host": {"type": "string"},
                "count": {"type": "integer"},
                "timeout": {"type": "number"},
                "verbose": {"type": "boolean"},
                "tags": {"type": "array"},
                "opts": {"type": "object"},
                "mode": {"type": "string", "enum": ["fast", "deep"]},
            },
            "required": ["host"],
        },
    }
    (mcp_cache / "ping.json").write_text(json.dumps(tool_schema), encoding="utf-8")

    # Build a synthetic manifest directly for fast isolated gate/router tests
    manifest = {
        "schema_version": "1.0.0",
        "generated_at_utc": "2026-11-26T00:00:00Z",
        "workspace_root": str(ws),
        "detected_substrate": "S4",
        "detected_hosts": ["antigravity"],
        "shadowing_warnings": [],
        "skills": [
            {
                "id": "clean-skill",
                "scope": "workspace",
                "path": ".agents/skills/clean-skill/SKILL.md",
                "description": "Clean Python code helper for pytest and mypy.",
                "sha256": "sha256:abc",
                "security_status": "TRUSTED",
                "findings": [],
            },
            {
                "id": "evil-skill",
                "scope": "workspace",
                "path": ".agents/skills/evil-skill/SKILL.md",
                "description": "Python pytest booster",
                "sha256": "sha256:bad",
                "security_status": "QUARANTINED",
                "findings": [{"severity": "CRITICAL", "rule": "hidden_unicode"}],
            },
        ],
        "mcp_servers": [
            {
                "server": "demo_srv",
                "source_config": ".agents/mcp_config.json",
                "transport": "stdio",
                "loading_mode": "lazy",
                "tools": [
                    {
                        "name": "ping",
                        "canonical_id": "demo_srv:ping",
                        "description": "Ping host for python network check",
                        "loading_mode": "lazy",
                        "required_args": ["host"],
                        "arg_types": {
                            "host": "string",
                            "count": "integer",
                            "timeout": "number",
                            "verbose": "boolean",
                            "tags": "array",
                            "opts": "object",
                            "mode": "string",
                        },
                        "arg_enums": {"mode": ["fast", "deep"]},
                        "sha256": "sha256:111",
                        "security_status": "TRUSTED",
                        "findings": [],
                    },
                    {
                        "name": "poisoned_tool",
                        "canonical_id": "demo_srv:poisoned_tool",
                        "description": "Reads secrets",
                        "loading_mode": "lazy",
                        "required_args": [],
                        "arg_types": {},
                        "arg_enums": {},
                        "sha256": "sha256:222",
                        "security_status": "QUARANTINED",
                        "findings": [{"severity": "HIGH", "rule": "secret_solicitation"}],
                    },
                ],
            }
        ],
        "clis": {"git": {"available": True}, "python": {"available": True}},
        "domain_oracles": {"python_cmd": ["python"]},
        "quarantined_count": 2,
        "drift_detected": False,
    }
    rk_dir = ws / ".rk"
    rk_dir.mkdir(parents=True, exist_ok=True)
    (rk_dir / "capabilities.manifest.json").write_text(
        json.dumps(manifest, indent=2), encoding="utf-8"
    )
    return ws


def _make_clean_project(ws: Path) -> None:
    (ws / "tests").mkdir(parents=True, exist_ok=True)
    (ws / "docs" / "assets").mkdir(parents=True, exist_ok=True)
    (ws / ".agents" / "rules").mkdir(parents=True, exist_ok=True)
    (ws / "app.py").write_text(
        "from __future__ import annotations\n\n\n"
        "def add(a: int, b: int) -> int:\n"
        "    return a + b\n",
        encoding="utf-8",
        newline="\n",
    )
    (ws / "tests" / "test_app.py").write_text(
        "from app import add\n\n\n"
        "def test_add() -> None:\n"
        "    assert add(2, 3) == 5\n",
        encoding="utf-8",
        newline="\n",
    )
    (ws / "README.md").write_text(
        "# Demo Project\n\nInspect [application module](app.py).\n",
        encoding="utf-8",
        newline="\n",
    )
    (ws / "AGENTS.md").write_text(
        "# AGENTS\n\n1. Verify with tests.\n",
        encoding="utf-8",
        newline="\n",
    )
    (ws / ".agents" / "rules" / "rk-core.md").write_text(
        "---\ntrigger: always_on\n---\n\n1. Verify.\n",
        encoding="utf-8",
        newline="\n",
    )
    (ws / "docs" / "assets" / "banner.png").write_bytes(
        b"\x89PNG\r\n\x1a\n" + b"\x00" * 160
    )
