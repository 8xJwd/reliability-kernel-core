#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 8xJwd (https://github.com/8xJwd/reliability-kernel-core)
"""
rk_verify_gate.py — Independent pre-execution SHA-256 verifier for rk_gate.py.
Runs BEFORE rk_gate.py in PreToolUse hooks so a tampered rk_gate.py cannot
suppress or forge its own integrity verification.
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import subprocess
import sys
import time
from pathlib import Path
from typing import Any


def _configure_stdio() -> None:
    for stream in (sys.stdout, sys.stderr):
        if isinstance(stream, io.TextIOWrapper):
            stream.reconfigure(encoding="utf-8", errors="replace")


def resolve_project_root(raw_ws: Path) -> Path:
    resolved = raw_ws.resolve()
    for cand in (resolved, *resolved.parents):
        if (cand / ".rk").is_dir():
            return cand
    for env_key in (
        "CLAUDE_PROJECT_DIR",
        "GEMINI_PROJECT_DIR",
        "OPENHANDS_PROJECT_DIR",
    ):
        env_val = os.environ.get(env_key, "").strip()
        if env_val:
            ep = Path(env_val).resolve()
            if (ep / ".rk").is_dir():
                return ep
    return resolved


def _atomic_write_json(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False) + "\n", encoding="utf-8")
    delays = (0.02, 0.05, 0.1, 0.2)
    for idx, delay in enumerate(delays):
        try:
            os.replace(tmp, path)
            return
        except PermissionError:
            if idx == len(delays) - 1:
                try:
                    tmp.unlink(missing_ok=True)
                except OSError:
                    pass
                raise
            time.sleep(delay)


def verify_gate_integrity(workspace: Path, is_dev_env: bool = False) -> str | None:
    """Verify rk_gate.py and locked integrity files independently before PreToolUse."""
    if is_dev_env:
        return None
    tamper_flag = workspace / ".rk" / "KERNEL_TAMPERED"
    if tamper_flag.is_file():
        return (
            "Fail-closed PreToolUse veto [kernel_tampered]: "
            ".rk/KERNEL_TAMPERED is present (lockfile drift detected); "
            "human audit and re-lock required."
        )
    ws_gate = (
        workspace
        / ".agents"
        / "skills"
        / "reliability-kernel"
        / "scripts"
        / "rk_gate.py"
    )
    manifest_path = workspace / ".rk" / "capabilities.manifest.json"
    lock_path = workspace / ".rk" / "capabilities.lock.json"
    if ws_gate.is_file() and manifest_path.is_file() and not lock_path.is_file():
        try:
            _atomic_write_json(tamper_flag, {"reason": "missing_lockfile"})
        except OSError:
            pass
        return (
            "Fail-closed PreToolUse veto [missing_lockfile]: "
            ".rk/capabilities.lock.json is missing for installed kernel."
        )
    if not lock_path.is_file():
        return None
    try:
        lock_doc = json.loads(lock_path.read_text(encoding="utf-8"))
    except Exception:
        return (
            "Fail-closed PreToolUse veto [corrupted_lockfile]: "
            ".rk/capabilities.lock.json could not be parsed."
        )
    if not isinstance(lock_doc, dict):
        return None
    exp_sha = lock_doc.get("gate_sha256")
    if ws_gate.is_file() and (
        not isinstance(exp_sha, str) or not exp_sha.startswith("sha256:")
    ):
        return (
            "Fail-closed PreToolUse veto [gate_hash_missing]: "
            ".rk/capabilities.lock.json is missing valid gate_sha256."
        )
    ws_res = workspace.resolve()
    if isinstance(exp_sha, str) and exp_sha.startswith("sha256:"):
        candidates: list[Path] = []
        if ws_gate.is_file():
            candidates.append(ws_gate)
        sibling_gate = Path(__file__).resolve().with_name("rk_gate.py")
        if (
            sibling_gate.is_file()
            and sibling_gate.is_relative_to(ws_res)
            and sibling_gate not in candidates
        ):
            candidates.append(sibling_gate)
        for gp in candidates:
            try:
                actual = "sha256:" + hashlib.sha256(gp.read_bytes()).hexdigest()
                if actual != exp_sha:
                    try:
                        _atomic_write_json(
                            tamper_flag,
                            {
                                "reason": "gate_self_hash_mismatch",
                                "expected": exp_sha,
                                "actual": actual,
                            },
                        )
                    except OSError:
                        pass
                    return (
                        "Fail-closed PreToolUse veto [gate_self_hash_mismatch]: "
                        "rk_gate.py hash mismatch against .rk/capabilities.lock.json."
                    )
            except OSError:
                pass
    entries = lock_doc.get("entries")
    if ws_gate.is_file() and isinstance(entries, dict):
        for entry_id, meta in entries.items():
            if not str(entry_id).startswith("agent:") or not isinstance(meta, dict):
                continue
            raw_rel = str(meta.get("path") or "").replace("\\", "/")
            exp_e = meta.get("sha256")
            if (
                not raw_rel
                or not isinstance(exp_e, str)
                or not exp_e.startswith("sha256:")
            ):
                continue
            cand_p = workspace / raw_rel
            if not cand_p.is_file() and raw_rel.startswith("agents/"):
                cand_p = workspace / ("." + raw_rel)
            if cand_p.is_file() and cand_p.resolve().is_relative_to(ws_res):
                try:
                    actual_e = "sha256:" + hashlib.sha256(cand_p.read_bytes()).hexdigest()
                    if actual_e != exp_e:
                        try:
                            _atomic_write_json(
                                tamper_flag,
                                {
                                    "reason": "locked_entry_hash_mismatch",
                                    "entry": str(entry_id),
                                },
                            )
                        except OSError:
                            pass
                        return (
                            f"Fail-closed PreToolUse veto [locked_entry_hash_mismatch]: "
                            f"'{entry_id}' hash mismatch against .rk/capabilities.lock.json."
                        )
                except OSError:
                    pass
    return None


def _format_deny(platform: str, reason: str) -> str:
    if platform in ("antigravity", "gemini"):
        return json.dumps({"decision": "deny", "reason": reason})
    if platform == "cursor":
        return json.dumps({"permission": "deny", "userMessage": reason})
    return json.dumps(
        {"permissionDecision": "deny", "permissionDecisionReason": reason}
    )


def main() -> int:
    _configure_stdio()
    parser = argparse.ArgumentParser(
        description="Independent pre-execution SHA-256 verifier for rk_gate.py."
    )
    parser.add_argument(
        "--platform",
        default="claude",
        choices=(
            "antigravity",
            "claude",
            "cursor",
            "gemini",
            "codex",
            "openhands",
            "copilot",
        ),
    )
    parser.add_argument(
        "--event",
        default="pre_tool",
        choices=("pre_tool", "post_tool", "stop", "pre_invocation", "post_invocation"),
    )
    parser.add_argument("--workspace", default=".")
    parser.add_argument(
        "--check-only",
        action="store_true",
        help="Verify gate integrity and exit 0 (allow) or 2 (deny) without invoking rk_gate.py.",
    )
    args = parser.parse_args()

    raw_stdin = ""
    if not args.check_only or not sys.stdin.isatty():
        try:
            raw_stdin = sys.stdin.read()
        except Exception:
            raw_stdin = ""

    ws_cand = Path(args.workspace)
    if raw_stdin.strip():
        try:
            parsed = json.loads(raw_stdin)
            if isinstance(parsed, dict) and isinstance(parsed.get("cwd"), str) and parsed["cwd"].strip():
                ws_cand = Path(parsed["cwd"])
        except Exception:
            pass

    ws = resolve_project_root(ws_cand)
    is_dev_env = os.environ.get("RK_ALLOW_KERNEL_SELF_EDIT") == "1"
    err = verify_gate_integrity(ws, is_dev_env=is_dev_env)
    if err:
        print(_format_deny(args.platform, err))
        return 2

    if args.check_only:
        return 0

    gate_script = Path(__file__).resolve().with_name("rk_gate.py")
    proc = subprocess.run(
        [
            sys.executable,
            str(gate_script),
            "--platform",
            args.platform,
            "--event",
            args.event,
            "--workspace",
            args.workspace,
        ],
        input=raw_stdin,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    return int(proc.returncode)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:
        print(
            json.dumps(
                {
                    "permissionDecision": "deny",
                    "permissionDecisionReason": f"Fail-closed verifier error: {exc}",
                }
            )
        )
        sys.exit(2)
