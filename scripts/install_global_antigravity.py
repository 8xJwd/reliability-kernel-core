#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 8xJwd (https://github.com/8xJwd/reliability-kernel-core)
"""
install_global_antigravity.py — Safe Global Antigravity Installer (v1.0.0).
Defaults to --dry-run (read-only preview). Pass --apply to install skills,
rk-core rule, independent-evaluator agent, and merged lifecycle hooks into
~/.gemini/config (or --config-dir) without overwriting user rules or custom hooks.
Python 3.10+ stdlib only.
"""
from __future__ import annotations

import argparse
import importlib
import io
import json
import os
import shutil
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent


def _configure_stdio() -> None:
    for stream in (sys.stdout, sys.stderr):
        if isinstance(stream, io.TextIOWrapper):
            stream.reconfigure(encoding="utf-8", errors="replace")


def _detect_py_runner() -> str:
    if os.name == "nt":
        return "python"
    return "python3" if shutil.which("python3") else "python"


def _rewrite_global_hooks(node: Any, scripts_dir: Path, py_cmd: str) -> Any:
    s_posix = scripts_dir.resolve().as_posix()
    if isinstance(node, dict):
        out: dict[str, Any] = {}
        for k, v in node.items():
            if k == "command" and isinstance(v, str):
                parts = v.split()
                if parts and parts[0] in ("python", "python3"):
                    parts[0] = py_cmd
                new_parts: list[str] = []
                for tok in parts:
                    if tok.endswith(".py") and (
                        "rk_" in tok or "/skills/" in tok
                    ):
                        name = tok.replace("\\", "/").rsplit("/", 1)[-1]
                        target = f"{s_posix}/{name}"
                        new_parts.append(f'"{target}"' if " " in target else target)
                    else:
                        new_parts.append(tok)
                out[k] = " ".join(new_parts)
            else:
                out[k] = _rewrite_global_hooks(v, scripts_dir, py_cmd)
        return out
    if isinstance(node, list):
        return [_rewrite_global_hooks(x, scripts_dir, py_cmd) for x in node]
    return node


def _prune_empty_dirs(start: Path, stop_at: Path) -> None:
    cur = start
    stop_res = stop_at.resolve()
    while cur.resolve() != stop_res:
        try:
            if cur.is_dir() and not any(cur.iterdir()):
                cur.rmdir()
                cur = cur.parent
            else:
                break
        except OSError:
            break


def status_global(config_dir: Path) -> dict[str, Any]:
    """Inspect global Antigravity reliability-kernel installation status."""
    cfg = config_dir.expanduser().resolve()
    skill_installed = (
        cfg / "skills" / "reliability-kernel" / "scripts" / "rk_router.py"
    ).is_file()
    rule_installed = (cfg / "rules" / "rk-core.md").is_file()
    agent_installed = (cfg / "agents" / "independent-evaluator.md").is_file()

    hooks_configured = False
    other_hook_groups: list[str] = []
    hooks_dst = cfg / "hooks.json"
    if hooks_dst.is_file():
        try:
            loaded = json.loads(hooks_dst.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                hooks_configured = "reliability-kernel" in loaded
                other_hook_groups = sorted(
                    k for k in loaded.keys() if k != "reliability-kernel"
                )
        except Exception:
            hooks_configured = False

    rules_dir = cfg / "rules"
    custom_rules_count = (
        sum(
            1
            for p in rules_dir.glob("*.md")
            if p.is_file() and p.name != "rk-core.md"
        )
        if rules_dir.is_dir()
        else 0
    )

    return {
        "status": "ok",
        "mode": "status",
        "version": "0.1" if skill_installed else None,
        "installed": (
            skill_installed
            and rule_installed
            and agent_installed
            and hooks_configured
        ),
        "target_config_dir": cfg.as_posix(),
        "components": {
            "skill": skill_installed,
            "rule": rule_installed,
            "agent": agent_installed,
            "hooks": hooks_configured,
            "judge_script": (
                cfg / "skills" / "reliability-kernel" / "scripts" / "rk_judge.py"
            ).is_file(),
        },
        "custom_rules_count": custom_rules_count,
        "other_hook_groups": other_hook_groups,
    }


def uninstall_global(config_dir: Path, apply_changes: bool = False) -> dict[str, Any]:
    """Safely uninstall reliability-kernel from global Antigravity config."""
    cfg = config_dir.expanduser().resolve()
    removed: list[str] = []
    preserved: list[str] = []

    skill_dst = cfg / "skills" / "reliability-kernel"
    if skill_dst.exists():
        if apply_changes:
            shutil.rmtree(skill_dst)
            _prune_empty_dirs(skill_dst.parent, cfg)
        removed.append("skills/reliability-kernel/")

    rule_dst = cfg / "rules" / "rk-core.md"
    if rule_dst.is_file():
        if apply_changes:
            rule_dst.unlink()
            _prune_empty_dirs(rule_dst.parent, cfg)
        removed.append("rules/rk-core.md")

    rules_dir = cfg / "rules"
    if rules_dir.is_dir():
        for p in sorted(rules_dir.iterdir()):
            if p.name != "rk-core.md":
                preserved.append(f"rules/{p.name}")

    eval_dst = cfg / "agents" / "independent-evaluator.md"
    if eval_dst.is_file():
        if apply_changes:
            eval_dst.unlink()
            _prune_empty_dirs(eval_dst.parent, cfg)
        removed.append("agents/independent-evaluator.md")

    hooks_dst = cfg / "hooks.json"
    if hooks_dst.is_file():
        try:
            loaded = json.loads(hooks_dst.read_text(encoding="utf-8"))
        except Exception:
            loaded = None
        if isinstance(loaded, dict) and "reliability-kernel" in loaded:
            other_keys = [k for k in loaded if k != "reliability-kernel"]
            if apply_changes:
                if not other_keys:
                    hooks_dst.unlink()
                else:
                    del loaded["reliability-kernel"]
                    hooks_dst.write_text(
                        json.dumps(loaded, indent=2) + "\n",
                        encoding="utf-8",
                        newline="\n",
                    )
            removed.append(
                "hooks.json" if not other_keys else "hooks.json:reliability-kernel"
            )
            if other_keys:
                preserved.append("hooks.json (custom hook groups kept)")
        elif loaded is not None or hooks_dst.exists():
            preserved.append("hooks.json (custom)")

    return {
        "mode": "apply" if apply_changes else "dry_run",
        "action": "uninstall",
        "applied": apply_changes,
        "target_config_dir": cfg.as_posix(),
        "removed": removed,
        "preserved": preserved,
    }


def install_global(config_dir: Path, apply_changes: bool = False) -> dict[str, Any]:
    cfg = config_dir.expanduser().resolve()
    py_cmd = _detect_py_runner()
    scripts_dir = cfg / "skills" / "reliability-kernel" / "scripts"

    skill_src = REPO_ROOT / ".agents" / "skills" / "reliability-kernel"
    skill_dst = cfg / "skills" / "reliability-kernel"
    rule_src = REPO_ROOT / ".agents" / "rules" / "rk-core.md"
    rule_dst = cfg / "rules" / "rk-core.md"
    eval_src = REPO_ROOT / ".agents" / "agents" / "independent-evaluator.md"
    eval_dst = cfg / "agents" / "independent-evaluator.md"
    hooks_src = REPO_ROOT / ".agents" / "hooks.json"
    hooks_dst = cfg / "hooks.json"

    planned: list[str] = [
        f"copy {skill_src.name}/ -> skills/reliability-kernel/",
        f"copy {rule_src.name} -> rules/rk-core.md (existing user rules preserved)",
        f"copy {eval_src.name} -> agents/independent-evaluator.md",
        "merge reliability-kernel hooks -> hooks.json",
    ]

    if not apply_changes:
        return {
            "mode": "dry_run",
            "applied": False,
            "python_cmd": py_cmd,
            "target_config_dir": cfg.as_posix(),
            "planned_actions": planned,
        }

    (cfg / "skills").mkdir(parents=True, exist_ok=True)
    if skill_dst.exists():
        shutil.rmtree(skill_dst)
    shutil.copytree(
        skill_src,
        skill_dst,
        ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "*.pyo", ".rk"),
    )

    rule_dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(rule_src, rule_dst)

    eval_dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(eval_src, eval_dst)

    src_hooks = json.loads(hooks_src.read_text(encoding="utf-8"))
    adapted_rk = _rewrite_global_hooks(src_hooks, scripts_dir, py_cmd)
    merged_hooks: dict[str, Any] = {}
    if hooks_dst.is_file():
        try:
            loaded = json.loads(hooks_dst.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                merged_hooks = loaded
        except Exception:
            merged_hooks = {}
    if isinstance(adapted_rk, dict):
        merged_hooks.update(adapted_rk)
    hooks_dst.parent.mkdir(parents=True, exist_ok=True)
    hooks_dst.write_text(
        json.dumps(merged_hooks, indent=2) + "\n", encoding="utf-8", newline="\n"
    )

    # Lock capability manifest safely when discover module is copied
    scripts_str = str(scripts_dir)
    if scripts_str not in sys.path:
        sys.path.insert(0, scripts_str)
    lock_note = "skipped"
    try:
        rk_disc = importlib.import_module("rk_discover")
        if hasattr(rk_disc, "detect_clis_and_oracles"):
            lock_note = "ready"
    except Exception:
        lock_note = "skipped"

    return {
        "mode": "apply",
        "applied": True,
        "python_cmd": py_cmd,
        "target_config_dir": cfg.as_posix(),
        "installed": planned,
        "discover_module": lock_note,
    }


def main() -> int:
    _configure_stdio()
    parser = argparse.ArgumentParser(
        description="Global Antigravity installer for reliability-kernel (defaults to --dry-run)"
    )
    parser.add_argument(
        "--apply",
        action="store_true",
        help="Write kernel skills, rk-core rule, evaluator agent, and merged hooks.json",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Preview planned changes without writing (default)",
    )
    parser.add_argument(
        "--status",
        action="store_true",
        help="Inspect global Antigravity installation status without modifying files",
    )
    parser.add_argument(
        "--uninstall",
        action="store_true",
        help="Uninstall reliability-kernel cleanly (preview unless --apply is passed)",
    )
    parser.add_argument(
        "--config-dir",
        default=str(Path.home() / ".gemini" / "config"),
        help="Global Antigravity config root (defaults to ~/.gemini/config)",
    )
    args = parser.parse_args()
    cfg_dir = Path(args.config_dir)
    if args.status and args.uninstall:
        print(json.dumps({"error": "--status and --uninstall cannot be used together"}))
        return 1
    if args.status:
        res = status_global(cfg_dir)
        print(json.dumps(res, indent=2, ensure_ascii=False))
        return 0
    do_apply = bool(args.apply) and not bool(args.dry_run)
    if args.uninstall:
        res = uninstall_global(cfg_dir, apply_changes=do_apply)
    else:
        res = install_global(cfg_dir, apply_changes=do_apply)
    print(json.dumps(res, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
