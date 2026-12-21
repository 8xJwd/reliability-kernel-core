#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 8xJwd (https://github.com/8xJwd/reliability-kernel-core)
"""
install.py — Portable 1-Command Installer for reliability-kernel (v1.0.0).
Installs the skill bundle, rules, subagent, platform lifecycle hooks, .gitignore rules,
optional stdio MCP config, and locks capabilities without overwriting existing user files.
Python 3.10+ stdlib only. Zero machine-specific paths or PII.
"""
from __future__ import annotations

import argparse
import importlib.util
import io
import json
import os
import re
import shutil
import stat
import subprocess
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent

PLATFORM_FILES: dict[str, str] = {
    "antigravity": ".agents/hooks.json",
    "claude": ".claude/settings.json",
    "cursor": ".cursor/hooks.json",
    "gemini": ".gemini/settings.json",
    "codex": ".codex/hooks.json",
    "openhands": ".openhands/hooks.json",
    "copilot": ".github/hooks/hooks.json",
}

PLATFORM_MCP_FILES: dict[str, str] = {
    "antigravity": ".agents/mcp_config.json",
    "claude": ".mcp.json",
    "cursor": ".cursor/mcp.json",
}

AGENTS_START = "<!-- reliability-kernel:start -->"
AGENTS_END = "<!-- reliability-kernel:end -->"

RK_GITIGNORE_ENTRIES: list[str] = [
    ".rk/capabilities.manifest.json",
    ".rk/capabilities.local.lock.json",
    ".rk/install_receipt.json",
    ".rk/feature_list.json",
    ".rk/progress.log",
    ".rk/handoff_*.json",
    ".rk/gate_audit.log",
    ".rk/last_verify.json",
    ".rk/stop_verify.json",
    ".rk/last_failure.json",
    ".rk/lessons.json",
    ".rk/session_pulse.json",
    ".rk/pending_alert.json",
    ".rk/requirements.json",
    ".rk/stop_loop.json",
    ".rk/judge_report.json",
    ".rk/symbol_index.json",
    ".rk/cost_telemetry.json",
    ".rk/profile.json",
    ".rk/KERNEL_TAMPERED",
    ".agents/.rk/",
]


def _configure_stdio() -> None:
    for stream in (sys.stdout, sys.stderr):
        if isinstance(stream, io.TextIOWrapper):
            stream.reconfigure(encoding="utf-8", errors="replace")


def _detect_py_runner() -> str:
    if os.name == "nt":
        return "python"
    return "python3" if shutil.which("python3") else "python"


_HOOK_SCRIPT_RX = re.compile(
    r"(?:(?:/ABS/PATH|[A-Za-z]:/[^\s\"']+|/[^\s\"']+)?/?(?:\.agents/)?skills/reliability-kernel/scripts/([^\s\"']+))"
)


def _adapt_hook_commands(node: Any, py_cmd: str, platform: str = "") -> Any:
    if isinstance(node, dict):
        out: dict[str, Any] = {}
        for k, v in node.items():
            if k in ("command", "bash", "powershell") and isinstance(v, str):
                preserve_env = any(
                    env_pfx in v
                    for env_pfx in (
                        "$CLAUDE_PROJECT_DIR/",
                        "$GEMINI_PROJECT_DIR/",
                        "$OPENHANDS_PROJECT_DIR/",
                    )
                )
                if preserve_env:
                    s = v
                else:
                    target_prefix = (
                        r"skills/reliability-kernel/scripts/\1"
                        if platform == "antigravity"
                        else r".agents/skills/reliability-kernel/scripts/\1"
                    )
                    s = _HOOK_SCRIPT_RX.sub(target_prefix, v)
                runner = py_cmd
                if s.startswith("python3 "):
                    out[k] = f"{runner} " + s[len("python3 ") :]
                elif s.startswith("python "):
                    out[k] = f"{runner} " + s[len("python ") :]
                else:
                    out[k] = s
            else:
                out[k] = _adapt_hook_commands(v, py_cmd, platform=platform)
        return out
    if isinstance(node, list):
        return [_adapt_hook_commands(item, py_cmd, platform=platform) for item in node]
    return node


_RK_MARKERS = (
    "rk_context.py",
    "rk_ground.py",
    "rk_gate.py",
    "rk_verify_gate.py",
    "rk_discover.py",
    "rk_judge.py",
    "rk_mcp.py",
    "rk_reqs.py",
    "rk_router.py",
    "rk_state.py",
    "rk_verify.py",
)

_KERNEL_AGENTS_RE = re.compile(
    rf"{re.escape(AGENTS_START)}[\s\S]*?{re.escape(AGENTS_END)}\s*"
)


def _is_rk_hook_entry(node: Any) -> bool:
    if not isinstance(node, dict):
        return False
    for key in ("command", "bash", "powershell"):
        val = node.get(key)
        if isinstance(val, str) and any(m in val for m in _RK_MARKERS):
            return True
    sub = node.get("hooks")
    if isinstance(sub, list) and sub:
        return all(_is_rk_hook_entry(x) for x in sub)
    return False


def _strip_rk_hooks_tracked(node: Any) -> tuple[Any, bool]:
    """Strip RK hooks cleanly while keeping pre-existing empty user keys."""
    if isinstance(node, list):
        kept: list[Any] = []
        removed_any = False
        for item in node:
            if _is_rk_hook_entry(item):
                removed_any = True
                continue
            cleaned, sub_removed = _strip_rk_hooks_tracked(item)
            if sub_removed:
                removed_any = True
            if (
                sub_removed
                and isinstance(cleaned, dict)
                and "hooks" in cleaned
                and not cleaned["hooks"]
            ):
                continue
            kept.append(cleaned)
        return kept, removed_any
    if isinstance(node, dict):
        out: dict[str, Any] = {}
        removed_any = False
        for k, v in node.items():
            cleaned, sub_removed = _strip_rk_hooks_tracked(v)
            if sub_removed:
                removed_any = True
            if (
                sub_removed
                and isinstance(cleaned, (list, dict))
                and not cleaned
                and k != "version"
            ):
                continue
            out[k] = cleaned
        return out, removed_any
    return node, False


def _strip_rk_hooks(node: Any) -> Any:
    return _strip_rk_hooks_tracked(node)[0]


def _contains_rk_hooks(node: Any) -> bool:
    if isinstance(node, dict):
        if _is_rk_hook_entry(node):
            return True
        return any(_contains_rk_hooks(v) for v in node.values())
    if isinstance(node, list):
        return any(_contains_rk_hooks(x) for x in node)
    return False


def _merge_hook_trees(existing: Any, incoming: Any) -> Any:
    """Merge incoming kernel hook config cleanly without dropping non-kernel user hooks."""
    cleaned = _strip_rk_hooks(existing)
    if not isinstance(cleaned, dict) or not isinstance(incoming, dict):
        return incoming
    merged = json.loads(json.dumps(cleaned))
    for k, v in incoming.items():
        if k == "hooks" and isinstance(v, dict):
            dst_hooks = merged.get("hooks")
            if not isinstance(dst_hooks, dict):
                merged["hooks"] = v
            else:
                for ev, entries in v.items():
                    prev_list = dst_hooks.get(ev)
                    if isinstance(prev_list, list) and isinstance(entries, list):
                        dst_hooks[ev] = prev_list + entries
                    else:
                        dst_hooks[ev] = entries
        elif isinstance(merged.get(k), list) and isinstance(v, list):
            merged[k] = merged[k] + v
        elif k not in merged:
            merged[k] = v
    return merged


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


def _sync_agents_md(
    src_agents: Path, dst_agents: Path, dry_run: bool, update: bool = False
) -> str:
    kernel_body = src_agents.read_text(encoding="utf-8").strip()
    marked_block = f"{AGENTS_START}\n{kernel_body}\n{AGENTS_END}"
    if not dst_agents.is_file():
        if not dry_run:
            dst_agents.write_text(kernel_body + "\n", encoding="utf-8", newline="\n")
        return "created"
    existing = dst_agents.read_text(encoding="utf-8")
    if AGENTS_START in existing and AGENTS_END in existing:
        updated = _KERNEL_AGENTS_RE.sub(lambda _m: marked_block + "\n", existing)
        if not updated.endswith("\n"):
            updated += "\n"
        if not dry_run and updated != existing:
            dst_agents.write_text(updated, encoding="utf-8", newline="\n")
        return "updated"
    if "# AGENTS.md — reliability-kernel" in existing:
        if update:
            if not dry_run:
                dst_agents.write_text(kernel_body + "\n", encoding="utf-8", newline="\n")
            return "updated"
        return "already_present"
    sep = "\n\n" if existing.strip() else ""
    if not dry_run:
        dst_agents.write_text(
            existing.rstrip() + sep + marked_block + "\n", encoding="utf-8", newline="\n"
        )
    return "appended"


def _sync_gitignore(dst_ignore: Path, dry_run: bool) -> str:
    existing = dst_ignore.read_text(encoding="utf-8") if dst_ignore.is_file() else ""
    existing_lines = {ln.strip() for ln in existing.splitlines()}
    missing = [e for e in RK_GITIGNORE_ENTRIES if e not in existing_lines]
    if not missing:
        return "unchanged"
    header = (
        ""
        if "# Transient reliability-kernel" in existing
        else "# Transient reliability-kernel runtime files\n"
    )
    sep = "\n\n" if existing.strip() else ""
    block = header + "\n".join(missing) + "\n"
    if not dry_run:
        dst_ignore.write_text(
            existing.rstrip() + sep + block, encoding="utf-8", newline="\n"
        )
    return f"added_{len(missing)}"


def _sync_mcp_config(dst_mcp: Path, py_cmd: str, dry_run: bool) -> str:
    doc: dict[str, Any] = {}
    if dst_mcp.is_file():
        try:
            loaded = json.loads(dst_mcp.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                doc = loaded
        except Exception:
            doc = {}
    servers = doc.get("mcpServers")
    if not isinstance(servers, dict):
        servers = {}
        doc["mcpServers"] = servers
    servers["reliability-kernel"] = {
        "command": py_cmd,
        "args": [
            ".agents/skills/reliability-kernel/scripts/rk_mcp.py",
            "--workspace",
            ".",
        ],
    }
    if not dry_run:
        dst_mcp.parent.mkdir(parents=True, exist_ok=True)
        dst_mcp.write_text(
            json.dumps(doc, indent=2) + "\n", encoding="utf-8", newline="\n"
        )
    return "configured"


def _copy_skill_bundle(skill_src: Path, skill_dst: Path, update: bool) -> None:
    if update and skill_dst.exists():
        shutil.rmtree(skill_dst)
    shutil.copytree(
        skill_src,
        skill_dst,
        dirs_exist_ok=True,
        ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "*.pyo"),
    )


def status_kernel(target: Path) -> dict[str, Any]:
    """Inspect whether reliability-kernel is installed in target workspace (zero PII)."""
    target = target.resolve()
    skill_dir = target / ".agents" / "skills" / "reliability-kernel"
    scripts_dir = skill_dir / "scripts"
    scripts = (
        sorted(p.name for p in scripts_dir.glob("rk_*.py"))
        if scripts_dir.is_dir()
        else []
    )
    platforms_installed: list[str] = []
    for plat, rel in PLATFORM_FILES.items():
        hp = target / rel
        if hp.is_file():
            try:
                data = json.loads(hp.read_text(encoding="utf-8"))
                if _contains_rk_hooks(data):
                    platforms_installed.append(plat)
            except Exception:
                pass
    agents_state = "absent"
    ap = target / "AGENTS.md"
    if ap.is_file():
        txt = ap.read_text(encoding="utf-8", errors="replace")
        if AGENTS_START in txt and AGENTS_END in txt:
            agents_state = "marked"
        elif "# AGENTS.md — reliability-kernel" in txt:
            agents_state = "standalone"
        else:
            agents_state = "custom_only"

    mcp_configs_configured: list[str] = []
    for rel_mcp in dict.fromkeys(PLATFORM_MCP_FILES.values()):
        mp = target / rel_mcp
        if mp.is_file():
            try:
                doc = json.loads(mp.read_text(encoding="utf-8"))
                if isinstance(doc, dict) and isinstance(
                    doc.get("mcpServers", {}).get("reliability-kernel"), dict
                ):
                    mcp_configs_configured.append(rel_mcp)
            except Exception:
                pass
    mcp_ok = bool(mcp_configs_configured)

    lessons_count = 0
    lp = target / ".rk" / "lessons.json"
    if lp.is_file():
        try:
            ldoc = json.loads(lp.read_text(encoding="utf-8"))
            lessons_count = len(ldoc.get("lessons") or [])
        except Exception:
            lessons_count = 0

    return {
        "status": "ok",
        "version": "1.0.0" if scripts else None,
        "installed": (scripts_dir / "rk_router.py").is_file(),
        "target": target.name,
        "skill_scripts_count": len(scripts),
        "platforms_installed": platforms_installed,
        "agents_md": agents_state,
        "mcp_configured": mcp_ok,
        "mcp_configs_configured": mcp_configs_configured,
        "lock_present": (target / ".rk" / "capabilities.lock.json").is_file(),
        "verify_receipt_present": (target / ".rk" / "last_verify.json").is_file(),
        "judge_report_present": (target / ".rk" / "judge_report.json").is_file(),
        "profile": _read_profile(target),
        "lessons_count": lessons_count,
    }


def _read_profile(target: Path) -> str:
    pf = target / ".rk" / "profile.json"
    if not pf.is_file():
        return "balanced"
    try:
        doc = json.loads(pf.read_text(encoding="utf-8"))
        val = str(doc.get("profile", "balanced")).strip().lower() if isinstance(doc, dict) else "balanced"
        return val if val in ("eco", "balanced", "strict") else "balanced"
    except Exception:
        return "balanced"


def _collect_kernel_lock_targets(target: Path) -> list[Path]:
    targets: list[Path] = []
    skill_dir = target / ".agents" / "skills" / "reliability-kernel"
    if skill_dir.is_dir():
        targets.extend(p for p in sorted(skill_dir.rglob("*")) if p.is_file())
    for rel in (
        ".agents/rules/rk-core.md",
        ".agents/agents/independent-evaluator.md",
        ".agents/plugins/reliability-kernel/plugin.json",
        ".rk/capabilities.lock.json",
        ".rk/capabilities.local.lock.json",
        *PLATFORM_FILES.values(),
    ):
        p = target / rel
        if p.exists():
            targets.append(p)
    return targets


def _set_paths_readonly(paths: list[Path], readonly: bool) -> None:
    mode = (stat.S_IRUSR | stat.S_IRGRP | stat.S_IROTH) if readonly else (
        stat.S_IRUSR | stat.S_IWUSR | stat.S_IRGRP | stat.S_IROTH
    )
    for p in paths:
        try:
            if p.is_file():
                os.chmod(p, mode)
        except OSError:
            pass


def install_kernel(
    target: Path,
    platforms: list[str],
    with_mcp: bool = False,
    dry_run: bool = False,
    force: bool = False,
    update: bool = False,
    lock_readonly: bool = True,
    profile: str = "balanced",
) -> dict[str, Any]:
    norm_profile = profile.strip().lower()
    if norm_profile not in ("eco", "balanced", "strict"):
        raise ValueError(f"Invalid profile '{profile}'; expected eco, balanced, or strict.")
    target = target.resolve()
    if not target.exists() and not dry_run:
        target.mkdir(parents=True, exist_ok=True)
    if not dry_run:
        _set_paths_readonly(_collect_kernel_lock_targets(target), readonly=False)

    py_cmd = _detect_py_runner()
    installed: list[str] = []
    skipped: list[str] = []

    skill_src = REPO_ROOT / ".agents" / "skills" / "reliability-kernel"
    skill_dst = target / ".agents" / "skills" / "reliability-kernel"
    if not dry_run and skill_src.resolve() != skill_dst.resolve():
        _copy_skill_bundle(skill_src, skill_dst, update=update)
    installed.append(".agents/skills/reliability-kernel/")

    static_files = (
        ".agents/rules/rk-core.md",
        ".agents/agents/independent-evaluator.md",
        ".agents/plugins/reliability-kernel/plugin.json",
    )
    for rel in static_files:
        src = REPO_ROOT / rel
        dst = target / rel
        if src.resolve() == dst.resolve():
            skipped.append(rel)
            continue
        if dst.exists() and not (force or update) and rel != ".agents/rules/rk-core.md":
            skipped.append(rel)
            continue
        if not dry_run:
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, dst)
        installed.append(rel)

    receipt_path = target / ".rk" / "install_receipt.json"
    added_top_keys: dict[str, list[str]] = {}
    added_claude_env: list[str] = []
    empty_hook_events: dict[str, list[str]] = {}
    if receipt_path.is_file():
        try:
            loaded_rcp = json.loads(receipt_path.read_text(encoding="utf-8"))
            if isinstance(loaded_rcp, dict):
                raw_top = loaded_rcp.get("added_top_keys")
                if isinstance(raw_top, dict):
                    added_top_keys = {
                        str(k): [str(x) for x in v]
                        for k, v in raw_top.items()
                        if isinstance(v, list)
                    }
                raw_env = loaded_rcp.get("added_claude_env")
                if isinstance(raw_env, list):
                    added_claude_env = [str(x) for x in raw_env]
                raw_empty = loaded_rcp.get("empty_hook_events")
                if isinstance(raw_empty, dict):
                    empty_hook_events = {
                        str(k): [str(x) for x in v]
                        for k, v in raw_empty.items()
                        if isinstance(v, list)
                    }
        except Exception:
            pass

    for plat in platforms:
        rel_hook = PLATFORM_FILES.get(plat)
        if not rel_hook:
            continue
        src_h = REPO_ROOT / rel_hook
        dst_h = target / rel_hook
        if not src_h.is_file():
            continue
        if src_h.resolve() == dst_h.resolve():
            skipped.append(rel_hook)
            continue
        prev_data: Any = None
        has_rk_already = False
        if dst_h.is_file():
            try:
                prev_data = json.loads(dst_h.read_text(encoding="utf-8"))
                has_rk_already = _contains_rk_hooks(prev_data)
            except Exception:
                prev_data = None
        if dst_h.exists() and (has_rk_already or prev_data is None) and not (force or update):
            skipped.append(rel_hook)
            continue
        if not dry_run:
            data = json.loads(src_h.read_text(encoding="utf-8"))
            adapted = _adapt_hook_commands(data, py_cmd, platform=plat)
            if dst_h.is_file() and prev_data is not None and not force:
                adapted = _merge_hook_trees(prev_data, adapted)
            if not has_rk_already:
                prev_dict = (
                    prev_data
                    if isinstance(prev_data, dict) and not force
                    else {}
                )
                if isinstance(adapted, dict):
                    top_added = [
                        str(k)
                        for k in adapted
                        if k not in prev_dict
                        and k not in ("hooks", "reliability-kernel")
                    ]
                    added_top_keys[rel_hook] = list(dict.fromkeys(top_added))
                    if (
                        rel_hook == ".claude/settings.json"
                        and isinstance(adapted.get("env"), dict)
                    ):
                        prev_env_raw = prev_dict.get("env")
                        prev_env = (
                            prev_env_raw if isinstance(prev_env_raw, dict) else {}
                        )
                        added_claude_env = list(
                            dict.fromkeys(
                                [
                                    *added_claude_env,
                                    *(
                                        str(ek)
                                        for ek in adapted["env"]
                                        if ek not in prev_env
                                    ),
                                ]
                            )
                        )
                prev_hooks = prev_dict.get("hooks")
                if isinstance(prev_hooks, dict):
                    empties = [
                        str(ev) for ev, val in prev_hooks.items() if val == []
                    ]
                    if empties:
                        empty_hook_events[rel_hook] = list(dict.fromkeys(empties))
            dst_h.parent.mkdir(parents=True, exist_ok=True)
            dst_h.write_text(
                json.dumps(adapted, indent=2) + "\n", encoding="utf-8", newline="\n"
            )
        installed.append(rel_hook)

    if not dry_run and target.resolve() != REPO_ROOT.resolve() and (
        added_top_keys or added_claude_env or empty_hook_events
    ):
        receipt_path.parent.mkdir(parents=True, exist_ok=True)
        receipt_doc = {
            "added_top_keys": added_top_keys,
            "added_claude_env": added_claude_env,
            "empty_hook_events": empty_hook_events,
        }
        receipt_path.write_text(
            json.dumps(receipt_doc, indent=2) + "\n", encoding="utf-8", newline="\n"
        )

    agents_status = _sync_agents_md(
        REPO_ROOT / "AGENTS.md", target / "AGENTS.md", dry_run, update=update
    )
    claude_shim = target / "CLAUDE.md"
    if not claude_shim.exists() or force or (
        update and claude_shim.is_file() and claude_shim.read_text(encoding="utf-8").strip() == "@AGENTS.md"
    ):
        if not dry_run:
            claude_shim.write_text("@AGENTS.md\n", encoding="utf-8", newline="\n")
        installed.append("CLAUDE.md")
    else:
        skipped.append("CLAUDE.md")

    gitignore_status = _sync_gitignore(target / ".gitignore", dry_run)
    mcp_rel_targets: list[str] = []
    if with_mcp:
        mcp_candidates = [".agents/mcp_config.json"] + [
            PLATFORM_MCP_FILES[p] for p in platforms if p in PLATFORM_MCP_FILES
        ]
        mcp_rel_targets = list(dict.fromkeys(mcp_candidates))
    elif update:
        for rel_mcp in dict.fromkeys(PLATFORM_MCP_FILES.values()):
            mp_existing = target / rel_mcp
            if mp_existing.is_file():
                try:
                    mcp_doc = json.loads(mp_existing.read_text(encoding="utf-8"))
                    if isinstance(mcp_doc, dict) and "reliability-kernel" in (
                        mcp_doc.get("mcpServers") or {}
                    ):
                        mcp_rel_targets.append(rel_mcp)
                except Exception:
                    pass
    configured_mcp: list[str] = []
    for rel_mcp in mcp_rel_targets:
        _sync_mcp_config(target / rel_mcp, py_cmd, dry_run)
        configured_mcp.append(rel_mcp)
    mcp_status = "configured" if configured_mcp else "skipped"

    lock_status = "dry_run"
    if not dry_run:
        _set_paths_readonly(
            [
                target / ".rk" / "capabilities.lock.json",
                target / ".rk" / "capabilities.local.lock.json",
            ],
            readonly=False,
        )
        proc = subprocess.run(
            [
                sys.executable,
                str(skill_dst / "scripts" / "rk_discover.py"),
                "--mode",
                "lock",
                "--scope",
                "workspace",
                "--workspace",
                str(target),
            ],
            cwd=str(target),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=30,
        )
        lock_status = "PASS" if proc.returncode == 0 else f"FAIL:{proc.returncode}"
        lock_file = target / ".rk" / "capabilities.lock.json"
        if lock_file.is_file():
            raw_lock = lock_file.read_bytes()
            if b"\r\n" in raw_lock:
                lock_file.write_bytes(raw_lock.replace(b"\r\n", b"\n"))
        if lock_readonly and proc.returncode == 0:
            _set_paths_readonly(_collect_kernel_lock_targets(target), readonly=True)

    if not dry_run:
        pf = target / ".rk" / "profile.json"
        pf.parent.mkdir(parents=True, exist_ok=True)
        pf.write_text(
            json.dumps({"schema_version": "1.0.0", "profile": norm_profile}, indent=2) + "\n",
            encoding="utf-8",
            newline="\n",
        )
        installed.append(".rk/profile.json")

    return {
        "status": "dry_run" if dry_run else ("updated" if update else "ok"),
        "version": "1.0.0",
        "target": target.name,
        "python_cmd": py_cmd,
        "profile": norm_profile,
        "installed": installed,
        "skipped": skipped,
        "agents_md": agents_status,
        "gitignore": gitignore_status,
        "mcp_config": mcp_status,
        "mcp_configs": configured_mcp,
        "lock_status": lock_status,
        "lock_readonly": bool(lock_readonly and not dry_run),
    }


def uninstall_kernel(target: Path, dry_run: bool = False) -> dict[str, Any]:
    """Cleanly remove reliability-kernel artifacts while preserving all user files/configs."""
    target = target.resolve()
    if target == REPO_ROOT.resolve():
        return {
            "status": "refused",
            "error": "Refusing to uninstall inside the reliability-kernel source repository.",
            "target": target.name,
        }
    if not target.exists():
        return {"status": "not_found", "target": target.name, "removed": []}
    if not dry_run:
        _set_paths_readonly(_collect_kernel_lock_targets(target), readonly=False)

    removed: list[str] = []
    preserved: list[str] = []

    skill_dst = target / ".agents" / "skills" / "reliability-kernel"
    if skill_dst.exists():
        if not dry_run:
            shutil.rmtree(skill_dst)
        removed.append(".agents/skills/reliability-kernel/")

    for rel in (
        ".agents/rules/rk-core.md",
        ".agents/agents/independent-evaluator.md",
        ".agents/plugins/reliability-kernel/plugin.json",
    ):
        p = target / rel
        if p.is_file():
            if not dry_run:
                p.unlink()
                _prune_empty_dirs(p.parent, target)
            removed.append(rel)

    receipt_path = target / ".rk" / "install_receipt.json"
    receipt_present = False
    added_top_keys: dict[str, list[str]] = {}
    added_claude_env: list[str] = []
    empty_hook_events: dict[str, list[str]] = {}
    if receipt_path.is_file():
        try:
            loaded_rcp = json.loads(receipt_path.read_text(encoding="utf-8"))
            if isinstance(loaded_rcp, dict):
                receipt_present = True
                raw_top = loaded_rcp.get("added_top_keys")
                if isinstance(raw_top, dict):
                    added_top_keys = {
                        str(k): [str(x) for x in v]
                        for k, v in raw_top.items()
                        if isinstance(v, list)
                    }
                raw_env = loaded_rcp.get("added_claude_env")
                if isinstance(raw_env, list):
                    added_claude_env = [str(x) for x in raw_env]
                raw_empty = loaded_rcp.get("empty_hook_events")
                if isinstance(raw_empty, dict):
                    empty_hook_events = {
                        str(k): [str(x) for x in v]
                        for k, v in raw_empty.items()
                        if isinstance(v, list)
                    }
        except Exception:
            pass

    for rel_hook in PLATFORM_FILES.values():
        hp = target / rel_hook
        if not hp.is_file():
            continue
        try:
            doc = json.loads(hp.read_text(encoding="utf-8"))
        except Exception:
            preserved.append(rel_hook)
            continue
        if not _contains_rk_hooks(doc):
            preserved.append(rel_hook)
            continue
        cleaned = _strip_rk_hooks(doc)
        if isinstance(cleaned, dict):
            for ev in empty_hook_events.get(rel_hook, []):
                hooks_map = cleaned.get("hooks")
                if not isinstance(hooks_map, dict):
                    hooks_map = {}
                    cleaned["hooks"] = hooks_map
                if isinstance(hooks_map, dict):
                    hooks_map.setdefault(ev, [])
        if rel_hook == ".claude/settings.json" and isinstance(cleaned, dict):
            env_obj = cleaned.get("env")
            if isinstance(env_obj, dict):
                eligible = (
                    set(added_claude_env)
                    if receipt_present
                    else {"ENABLE_TOOL_SEARCH", "CLAUDE_CODE_ENABLE_TELEMETRY"}
                )
                removed_env = False
                if (
                    "ENABLE_TOOL_SEARCH" in eligible
                    and env_obj.get("ENABLE_TOOL_SEARCH") == "auto:5"
                ):
                    del env_obj["ENABLE_TOOL_SEARCH"]
                    removed_env = True
                if (
                    "CLAUDE_CODE_ENABLE_TELEMETRY" in eligible
                    and env_obj.get("CLAUDE_CODE_ENABLE_TELEMETRY") == "1"
                ):
                    del env_obj["CLAUDE_CODE_ENABLE_TELEMETRY"]
                    removed_env = True
                env_was_added = "env" in added_top_keys.get(rel_hook, [])
                if (removed_env or env_was_added) and not env_obj:
                    del cleaned["env"]
        elif rel_hook == ".gemini/settings.json" and isinstance(cleaned, dict):
            if rel_hook in added_top_keys:
                rec_keys = set(added_top_keys[rel_hook])
                if (
                    "context" in rec_keys
                    and cleaned.get("context")
                    == {"fileName": ["AGENTS.md", "GEMINI.md"]}
                ):
                    del cleaned["context"]
                if (
                    "hooksConfig" in rec_keys
                    and cleaned.get("hooksConfig") == {"enabled": True}
                    and not cleaned.get("hooks")
                ):
                    del cleaned["hooksConfig"]
            else:
                gemini_defaults: dict[str, Any] = {
                    "context": {"fileName": ["AGENTS.md", "GEMINI.md"]},
                    "hooksConfig": {"enabled": True},
                }
                if cleaned and all(
                    k in gemini_defaults and cleaned[k] == gemini_defaults[k]
                    for k in cleaned
                ):
                    cleaned = {}
        is_empty = (
            not cleaned
            or (
                isinstance(cleaned, dict)
                and set(cleaned.keys()) <= {"version"}
                and len(cleaned) <= 1
                and not cleaned.get("hooks")
            )
        )
        if not dry_run:
            if is_empty:
                hp.unlink()
                _prune_empty_dirs(hp.parent, target)
            else:
                hp.write_text(
                    json.dumps(cleaned, indent=2) + "\n", encoding="utf-8", newline="\n"
                )
        if is_empty:
            removed.append(rel_hook)
        else:
            preserved.append(f"{rel_hook} (user config kept)")

    for rel_mcp in dict.fromkeys(PLATFORM_MCP_FILES.values()):
        mcp_path = target / rel_mcp
        if mcp_path.is_file():
            try:
                doc = json.loads(mcp_path.read_text(encoding="utf-8"))
                servers = doc.get("mcpServers") if isinstance(doc, dict) else None
                if isinstance(servers, dict) and "reliability-kernel" in servers:
                    if not dry_run:
                        del servers["reliability-kernel"]
                        if not servers and set(doc.keys()) == {"mcpServers"}:
                            mcp_path.unlink()
                            _prune_empty_dirs(mcp_path.parent, target)
                            removed.append(rel_mcp)
                        else:
                            mcp_path.write_text(
                                json.dumps(doc, indent=2) + "\n",
                                encoding="utf-8",
                                newline="\n",
                            )
                            preserved.append(f"{rel_mcp} (other servers kept)")
                    else:
                        removed.append(f"{rel_mcp}:reliability-kernel")
            except Exception:
                preserved.append(rel_mcp)

    agents_path = target / "AGENTS.md"
    if agents_path.is_file():
        txt = agents_path.read_text(encoding="utf-8", errors="replace")
        if AGENTS_START in txt and AGENTS_END in txt:
            stripped_doc = _KERNEL_AGENTS_RE.sub("", txt).strip()
            if not dry_run:
                if not stripped_doc:
                    agents_path.unlink()
                else:
                    agents_path.write_text(
                        stripped_doc + "\n", encoding="utf-8", newline="\n"
                    )
            removed.append("AGENTS.md" if not stripped_doc else "AGENTS.md (kernel block)")
            if stripped_doc:
                preserved.append("AGENTS.md (user content kept)")
        elif "# AGENTS.md — reliability-kernel" in txt and txt.count("\n# ") == 0:
            if not dry_run:
                agents_path.unlink()
            removed.append("AGENTS.md")
        else:
            preserved.append("AGENTS.md (custom)")

    claude_shim = target / "CLAUDE.md"
    if claude_shim.is_file():
        if claude_shim.read_text(encoding="utf-8", errors="replace").strip() == "@AGENTS.md":
            if not dry_run:
                claude_shim.unlink()
            removed.append("CLAUDE.md")
        else:
            preserved.append("CLAUDE.md (custom)")

    gi_path = target / ".gitignore"
    if gi_path.is_file():
        rk_set = set(RK_GITIGNORE_ENTRIES) | {"# Transient reliability-kernel runtime files"}
        old_lines = gi_path.read_text(encoding="utf-8", errors="replace").splitlines()
        new_lines = [ln for ln in old_lines if ln.strip() not in rk_set]
        if len(new_lines) != len(old_lines):
            trimmed = "\n".join(new_lines).strip()
            if not dry_run:
                if not trimmed:
                    gi_path.unlink()
                else:
                    gi_path.write_text(trimmed + "\n", encoding="utf-8", newline="\n")
            removed.append(".gitignore (kernel entries)")
            if trimmed:
                preserved.append(".gitignore (user rules kept)")

    rk_dir = target / ".rk"
    if rk_dir.is_dir():
        known_rk = {
            "capabilities.lock.json",
            "capabilities.manifest.json",
            "capabilities.local.lock.json",
            "install_receipt.json",
            "feature_list.json",
            "progress.log",
            "gate_audit.log",
            "ab_benchmark_report.json",
            "last_verify.json",
            "stop_verify.json",
            "last_failure.json",
            "lessons.json",
            "session_pulse.json",
            "pending_alert.json",
            "requirements.json",
            "stop_loop.json",
            "judge_report.json",
            "symbol_index.json",
            "cost_telemetry.json",
            "profile.json",
            "KERNEL_TAMPERED",
        }
        if not dry_run:
            for item in list(rk_dir.iterdir()):
                if item.name in known_rk or item.name.startswith("handoff_"):
                    if item.is_file():
                        item.unlink()
            _prune_empty_dirs(rk_dir, target)
            _prune_empty_dirs(target / ".agents", target)
        removed.append(".rk/ (kernel state)")

    agents_rk_dir = target / ".agents" / ".rk"
    if agents_rk_dir.is_dir():
        if not dry_run:
            shutil.rmtree(agents_rk_dir)
            _prune_empty_dirs(target / ".agents", target)
        removed.append(".agents/.rk/")

    if not dry_run and (target / ".agents").is_dir():
        _prune_empty_dirs(skill_dst.parent, target)

    return {
        "status": "dry_run" if dry_run else "uninstalled",
        "version": "1.0.0",
        "target": target.name,
        "removed": removed,
        "preserved": preserved,
    }


def doctor_kernel(target: Path) -> dict[str, Any]:
    """Run a non-destructive environment and lockfile diagnostic (zero PII)."""
    target = target.resolve()
    py_ver = (
        f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}"
    )
    py_ok = sys.version_info >= (3, 10)
    git_ok = shutil.which("git") is not None
    core_tools: dict[str, Any] = {
        "python": _detect_py_runner(),
        "git": git_ok,
    }
    optional_tools: dict[str, bool] = {
        "pytest": importlib.util.find_spec("pytest") is not None,
        "mypy": importlib.util.find_spec("mypy") is not None,
        "ruff": shutil.which("ruff") is not None
        or importlib.util.find_spec("ruff") is not None,
        "node": shutil.which("node") is not None,
        "bwrap": shutil.which("bwrap") is not None,
    }
    workspace = status_kernel(target)

    lock_path = target / ".rk" / "capabilities.lock.json"
    discover_script = (
        target / ".agents" / "skills" / "reliability-kernel" / "scripts" / "rk_discover.py"
    )
    lf_ok = False
    json_ok = False
    audit_status = "not_installed"
    drift_detected: bool | None = None
    if lock_path.is_file():
        raw = lock_path.read_bytes()
        lf_ok = b"\r\n" not in raw
        try:
            parsed = json.loads(raw.decode("utf-8"))
            json_ok = isinstance(parsed, dict)
        except Exception:
            json_ok = False
        if discover_script.is_file():
            proc = subprocess.run(
                [
                    sys.executable,
                    str(discover_script),
                    "--mode",
                    "audit",
                    "--scope",
                    "workspace",
                    "--workspace",
                    str(target),
                ],
                cwd=str(target),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=30,
            )
            try:
                audit_doc = json.loads(proc.stdout)
                audit_status = str(audit_doc.get("status", "FAIL"))
                drift_detected = bool(audit_doc.get("drift_detected", True))
            except Exception:
                audit_status = f"FAIL:{proc.returncode}"
                drift_detected = True
        else:
            audit_status = "missing_discover_script"
    elif workspace["installed"]:
        audit_status = "missing_lockfile"

    recommendations: list[str] = []
    if not py_ok:
        recommendations.append("Upgrade Python to 3.10+ for core kernel compatibility.")
    if not git_ok:
        recommendations.append("Install git so 2-Strikes rollback and LF checks work.")
    lock_healthy = True
    if lock_path.is_file() or workspace["installed"]:
        lock_healthy = (
            lf_ok
            and json_ok
            and audit_status == "PASS"
            and not bool(drift_detected)
        )
        if not lf_ok:
            recommendations.append(
                "Normalize .rk/capabilities.lock.json to strict LF line endings."
            )
        if not json_ok:
            recommendations.append("Fix invalid JSON in .rk/capabilities.lock.json.")
        if audit_status != "PASS" or bool(drift_detected):
            recommendations.append(
                "Run `python .agents/skills/reliability-kernel/scripts/rk_discover.py "
                "--mode lock --scope workspace --workspace .` to re-pin capabilities."
            )
    missing_opt = [name for name, ok in optional_tools.items() if not ok]
    if missing_opt:
        recommendations.append(
            f"Optional domain tools not detected ({', '.join(missing_opt)}); "
            "core kernel remains functional."
        )

    windows_python3_warning = False
    if os.name == "nt" and target.resolve() != REPO_ROOT.resolve():
        py3_path = shutil.which("python3") or ""
        py3_missing_or_stub = (not py3_path) or ("WindowsApps" in py3_path)
        if py3_missing_or_stub:
            for plat in workspace.get("platforms_installed") or []:
                rel_h = PLATFORM_FILES.get(str(plat))
                if not rel_h:
                    continue
                hp = target / rel_h
                if hp.is_file():
                    raw_h = hp.read_text(encoding="utf-8", errors="ignore")
                    if plat == "copilot":
                        try:
                            doc_c = json.loads(raw_h)
                            ps_vals = [
                                str(item.get("powershell", ""))
                                for ev_list in (doc_c.get("hooks") or {}).values()
                                if isinstance(ev_list, list)
                                for item in ev_list
                                if isinstance(item, dict)
                            ]
                            if any("python3 " in v for v in ps_vals):
                                windows_python3_warning = True
                        except Exception:
                            pass
                    elif "python3 " in raw_h:
                        windows_python3_warning = True
            if windows_python3_warning:
                recommendations.append(
                    "Windows hook configs reference 'python3'; re-run install.py "
                    "--target . --update --platforms all to normalize hooks to 'python'."
                )

    overall_ok = py_ok and git_ok and lock_healthy
    return {
        "status": "ok",
        "overall_status": "HEALTHY" if overall_ok else "DEGRADED",
        "target": target.name,
        "platform": sys.platform,
        "python_version": py_ver,
        "python_ok": py_ok,
        "core_tools": core_tools,
        "optional_tools": optional_tools,
        "workspace": workspace,
        "windows_python3_warning": windows_python3_warning,
        "lockfile_audit": {
            "lock_present": lock_path.is_file(),
            "lf_ok": lf_ok,
            "json_ok": json_ok,
            "audit_status": audit_status,
            "drift_detected": drift_detected,
        },
        "recommendations": recommendations,
    }


def main() -> int:
    _configure_stdio()
    parser = argparse.ArgumentParser(
        description="Portable 1-command lifecycle manager for reliability-kernel v1.0.0"
    )
    parser.add_argument("--target", default=None, help="Target workspace directory")
    parser.add_argument(
        "--platforms",
        default="antigravity",
        help="Comma-separated platforms (antigravity,claude,cursor,gemini,codex,openhands,copilot) or 'all'",
    )
    parser.add_argument(
        "--with-mcp",
        action="store_true",
        help="Write portable MCP config (.agents/mcp_config.json, .mcp.json, .cursor/mcp.json)",
    )
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--force", action="store_true", help="Overwrite existing hook/config files")
    parser.add_argument(
        "--profile",
        choices=("eco", "balanced", "strict"),
        default="balanced",
        help="Efficiency/rigor profile stored in .rk/profile.json (default: balanced)",
    )
    parser.add_argument(
        "--lock-readonly",
        dest="lock_readonly",
        action="store_true",
        default=True,
        help="Apply OS read-only permissions (0444) to installed hook configs, lockfile, and rk_*.py scripts (default: enabled)",
    )
    parser.add_argument(
        "--no-lock-readonly",
        dest="lock_readonly",
        action="store_false",
        help="Keep installed hook configs and kernel scripts writable instead of applying 0444 read-only permissions",
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--status", action="store_true", help="Inspect installation status in target")
    mode.add_argument("--doctor", action="store_true", help="Diagnose environment, tools, and lockfile health")
    mode.add_argument("--update", action="store_true", help="Update existing kernel bundle and hooks in target")
    mode.add_argument("--uninstall", action="store_true", help="Remove kernel artifacts cleanly without deleting user files")
    args = parser.parse_args()

    if not args.doctor and not args.target:
        parser.error("the following arguments are required: --target")

    target = Path(args.target or ".")
    if args.doctor:
        res = doctor_kernel(target)
        print(json.dumps(res, indent=2, ensure_ascii=False))
        return 0 if res.get("overall_status") == "HEALTHY" else 1
    if args.status:
        res = status_kernel(target)
        print(json.dumps(res, indent=2, ensure_ascii=False))
        return 0
    if args.uninstall:
        res = uninstall_kernel(target, dry_run=args.dry_run)
        print(json.dumps(res, indent=2, ensure_ascii=False))
        return 0 if res.get("status") != "refused" else 1

    raw_plats = [p.strip().lower() for p in args.platforms.split(",") if p.strip()]
    if args.update and args.platforms == "antigravity":
        cur_plats = status_kernel(target).get("platforms_installed") or []
        plats = list(dict.fromkeys(["antigravity", *cur_plats]))
    elif "all" in raw_plats:
        plats = list(PLATFORM_FILES.keys())
    else:
        invalid = [p for p in raw_plats if p not in PLATFORM_FILES]
        if invalid:
            print(json.dumps({"error": f"Unknown platform(s): {invalid}"}))
            return 1
        plats = raw_plats

    res = install_kernel(
        target,
        platforms=plats,
        with_mcp=args.with_mcp,
        dry_run=args.dry_run,
        force=args.force,
        update=args.update,
        lock_readonly=args.lock_readonly,
        profile=args.profile,
    )
    print(json.dumps(res, indent=2, ensure_ascii=False))
    return 0 if res["lock_status"] in ("PASS", "dry_run") else 1


if __name__ == "__main__":
    sys.exit(main())
