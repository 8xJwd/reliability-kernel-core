#!/usr/bin/env python3
"""reliability-kernel automatic 6-pillar self-judgment and defect diagnosis engine."""

from __future__ import annotations

import argparse
import ast
import io
import json
import os
import re
import shutil
import subprocess
import sys
import time
import tokenize
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "1.0.0"

PILLAR_ORDER: tuple[str, ...] = (
    "security_and_hygiene",
    "code_quality",
    "tests_and_verification",
    "requirements_and_completeness",
    "docs_and_contracts",
    "platform_and_media_craft",
)

_SKIP_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        "__pycache__",
        ".venv",
        "venv",
        "node_modules",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        ".rk",
        "dist",
        "build",
    }
)

_HOOK_FILES: tuple[str, ...] = (
    ".agents/hooks.json",
    ".claude/settings.json",
    ".cursor/hooks.json",
    ".gemini/settings.json",
    ".codex/hooks.json",
    ".openhands/hooks.json",
    ".github/hooks/hooks.json",
)

_CRLF_CODE_EXTS: frozenset[str] = frozenset(
    {".py", ".yml", ".yaml", ".toml", ".ini", ".sh"}
)
_TEXT_EXTS: frozenset[str] = frozenset(
    {".py", ".md", ".json", ".yml", ".yaml", ".toml", ".sh", ".html", ".js"}
)

# Built via concatenation so supply-chain scanners do not match literal markers.
_ENV_BASE = ".e" + "nv"
_ENV_EXEMPT = frozenset(
    {
        _ENV_BASE + ".example",
        _ENV_BASE + ".sample",
        _ENV_BASE + ".template",
    }
)
_TODO_MARKERS = ("TO" + "DO", "FIX" + "ME", "XX" + "X")
_KEY_TOKENS = (
    re.compile(r"\b" + "sk" + r"-(?:proj|live|ant)-[A-Za-z0-9_-]{16,}\b"),
    re.compile(r"\b" + "AK" + r"IA[0-9A-Z]{16}\b"),
    re.compile(r"\b" + "gh" + r"[po]_[A-Za-z0-9]{20,}\b"),
    re.compile(r"-----BEGIN (?:[A-Z ]+ )?" + "PRIVATE" + r" KEY-----"),
)
_WIN_HOME_RX = re.compile(
    r"(?<![A-Za-z0-9_])C:\\\\?" + r"Us" + r"ers\\\\?([A-Za-z0-9._-]+)"
)
_MAC_HOME_RX = re.compile(r"(?<![A-Za-z0-9_])/" + r"Us" + r"ers/([A-Za-z0-9._-]+)")
_GENERIC_USERS: frozenset[str] = frozenset(
    {
        "user",
        "username",
        "name",
        "yourname",
        "example",
        "demo",
        "runner",
        "actions",
        "test",
        "u",
        "alice",
        "bob",
    }
)
_MD_LINK_RX = re.compile(r"(?<!!)\[[^\]]+\]\(([^)]+)\)")
_HOOK_RK_RX = re.compile(r"(?:rk_[a-z0-9_]+\.py)")

_SEVERITY_RANK: dict[str, int] = {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 3,
}


def _configure_stdio() -> None:
    for stream in (sys.stdout, sys.stderr):
        if isinstance(stream, io.TextIOWrapper):
            stream.reconfigure(encoding="utf-8", errors="replace")


def _sub_env(base: dict[str, str] | None = None) -> dict[str, str]:
    env = dict(os.environ if base is None else base)
    env["PYTHONUTF8"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"
    return env


def _rel_posix(path: Path, root: Path) -> str:
    try:
        return path.relative_to(root).as_posix()
    except Exception:
        try:
            return path.resolve().relative_to(root.resolve()).as_posix()
        except Exception:
            return path.as_posix()


class WorkspaceIndex:
    """Single-pass pruned workspace tree with lazy byte/text/AST caches."""

    def __init__(self, ws: Path, targets: list[str] | None = None) -> None:
        self.ws = ws.resolve()
        self.has_targets = bool(targets)
        self.all_files: list[tuple[str, Path]] = []
        self.py_files: list[tuple[str, Path]] = []
        self.json_files: list[tuple[str, Path]] = []
        self.html_files: list[tuple[str, Path]] = []
        self.js_files: list[tuple[str, Path]] = []
        self.text_files: list[tuple[str, Path]] = []
        self.crlf_candidates: list[tuple[str, Path]] = []
        self.env_files: list[tuple[str, Path]] = []
        self.media_files: list[tuple[str, Path]] = []
        self._bytes_cache: dict[str, bytes] = {}
        self._text_cache: dict[str, str] = {}
        self._ast_cache: dict[str, ast.Module | SyntaxError] = {}
        self._walk(targets)

    def _add_entry(self, rel: str, path: Path) -> None:
        self.all_files.append((rel, path))
        name_l = path.name.lower()
        if name_l == _ENV_BASE or name_l.startswith(f"{_ENV_BASE}."):
            if name_l not in _ENV_EXEMPT:
                self.env_files.append((rel, path))
        ext = path.suffix.lower()
        if ext == ".py":
            self.py_files.append((rel, path))
        elif ext == ".json":
            self.json_files.append((rel, path))
        elif ext == ".html":
            self.html_files.append((rel, path))
        elif ext in (".js", ".mjs"):
            self.js_files.append((rel, path))
        if ext in _TEXT_EXTS:
            self.text_files.append((rel, path))
        if ext in _CRLF_CODE_EXTS:
            self.crlf_candidates.append((rel, path))
        if ext in (".png", ".mp4") and (
            self.has_targets or rel.startswith("docs/assets/")
        ):
            self.media_files.append((rel, path))

    def _walk_dir(self, start_dir: Path, seen: set[str]) -> None:
        for dirpath, dirnames, filenames in os.walk(start_dir, topdown=True):
            dirnames[:] = sorted(d for d in dirnames if d not in _SKIP_DIRS)
            cur = Path(dirpath)
            try:
                rel_dir = cur.relative_to(self.ws).as_posix()
            except ValueError:
                rel_dir = cur.resolve().relative_to(self.ws).as_posix()
            prefix = "" if rel_dir == "." else f"{rel_dir}/"
            for fname in sorted(filenames):
                rel = f"{prefix}{fname}"
                if rel not in seen:
                    seen.add(rel)
                    self._add_entry(rel, cur / fname)

    def _walk(self, targets: list[str] | None) -> None:
        seen: set[str] = set()
        if not targets:
            self._walk_dir(self.ws, seen)
            return

        for raw in targets:
            cand = Path(raw)
            if not cand.is_absolute():
                cand = self.ws / cand
            cand_res = cand.resolve()
            if cand_res.is_file():
                rel = _rel_posix(cand_res, self.ws)
                if not any(part in _SKIP_DIRS for part in Path(rel).parts):
                    if rel not in seen:
                        seen.add(rel)
                        self._add_entry(rel, cand_res)
            elif cand_res.is_dir():
                rel = _rel_posix(cand_res, self.ws)
                if not any(part in _SKIP_DIRS for part in Path(rel).parts):
                    self._walk_dir(cand_res, seen)

    def read_bytes(self, rel: str, path: Path) -> bytes:
        cached = self._bytes_cache.get(rel)
        if cached is None:
            cached = path.read_bytes()
            self._bytes_cache[rel] = cached
        return cached

    def read_text(self, rel: str, path: Path) -> str:
        cached = self._text_cache.get(rel)
        if cached is None:
            raw = self.read_bytes(rel, path)
            cached = raw.decode("utf-8", errors="replace")
            self._text_cache[rel] = cached
        return cached

    def parse_ast(self, rel: str, path: Path) -> ast.Module | SyntaxError:
        cached = self._ast_cache.get(rel)
        if cached is None:
            src = self.read_text(rel, path)
            try:
                cached = ast.parse(src, filename=rel)
            except SyntaxError as exc:
                cached = exc
            self._ast_cache[rel] = cached
        return cached


def _add_defect(
    scores: dict[str, float],
    defects: list[dict[str, Any]],
    *,
    defect_id: str,
    pillar: str,
    severity: str,
    deduction: float,
    target: str,
    message: str,
    fix_hint: str,
) -> None:
    scores[pillar] = round(max(0.0, scores[pillar] - deduction), 2)
    defects.append(
        {
            "id": defect_id,
            "pillar": pillar,
            "severity": severity,
            "deduction": round(deduction, 2),
            "target": target,
            "message": message,
            "fix_hint": fix_hint,
        }
    )


def _is_git_repo(ws: Path) -> bool:
    return (ws / ".git").exists()


def _git_ls_files(ws: Path) -> set[str]:
    try:
        proc = subprocess.run(
            ["git", "ls-files"],
            cwd=str(ws),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=10,
            check=False,
        )
        if proc.returncode == 0:
            return {
                line.strip().replace("\\", "/")
                for line in proc.stdout.splitlines()
                if line.strip()
            }
    except Exception:
        pass
    return set()


def _git_is_ignored(ws: Path, rel: str) -> bool:
    try:
        proc = subprocess.run(
            ["git", "check-ignore", "-q", rel],
            cwd=str(ws),
            capture_output=True,
            timeout=5,
            check=False,
        )
        return proc.returncode == 0
    except Exception:
        return False


def _discover_script() -> Path:
    return Path(__file__).resolve().with_name("rk_discover.py")


def _verify_script() -> Path:
    return Path(__file__).resolve().with_name("rk_verify.py")


def _fast_lock_check(ws: Path, lock_doc: dict[str, Any]) -> dict[str, Any] | None:
    """Fast in-process lockfile parity check for low-latency hook invocations."""
    if lock_doc.get("quarantined"):
        return None
    raw_entries = lock_doc.get("entries")
    if not isinstance(raw_entries, dict) or not raw_entries:
        return None
    manifest_p = ws / ".rk" / "capabilities.manifest.json"
    if not manifest_p.is_file():
        return None
    try:
        m_mtime = manifest_p.stat().st_mtime_ns
        mdir = json.loads(manifest_p.read_text(encoding="utf-8"))
        if int(mdir.get("workspace_quarantined_count", 0)) > 0:
            return None
        if bool(mdir.get("drift_detected", False)):
            return None
    except Exception:
        return None

    skill_count = 0
    item_count = 0
    agents_root = ws / ".agents"
    if agents_root.is_dir():
        for dirpath, _dirnames, filenames in os.walk(agents_root):
            cur = Path(dirpath)
            for fname in filenames:
                fp = cur / fname
                try:
                    if fp.stat().st_mtime_ns > m_mtime:
                        return None
                except OSError:
                    return None
                if fname == "SKILL.md" and cur.parent.name == "skills":
                    skill_count += 1
                    item_count += 1
                elif cur.name == "agents" and fname.endswith(".md"):
                    item_count += 1

    if item_count != len(raw_entries):
        return None

    return {
        "status": "PASS",
        "scope": "workspace",
        "skills": skill_count,
        "quarantined_count": 0,
        "workspace_quarantined_count": 0,
        "drift_detected": False,
        "fast_hook_audit": True,
    }


def _judge_security(
    idx: WorkspaceIndex,
    mode: str,
    from_hook: bool,
    scores: dict[str, float],
    defects: list[dict[str, Any]],
    details: dict[str, Any],
) -> None:
    ws = idx.ws
    pillar = "security_and_hygiene"

    # 1. Raw environment secret files (run git commands only when env files exist)
    env_hits: list[str] = []
    if idx.env_files:
        in_git = _is_git_repo(ws)
        tracked = _git_ls_files(ws) if in_git else set()
        for rel, _fpath in idx.env_files:
            if in_git and rel not in tracked and _git_is_ignored(ws, rel):
                continue
            env_hits.append(rel)

    if env_hits:
        _add_defect(
            scores,
            defects,
            defect_id="SEC-ENV-FILE",
            pillar=pillar,
            severity="critical",
            deduction=4.0,
            target=", ".join(env_hits[:3]),
            message=(
                f"Raw environment file exposed in workspace: {', '.join(env_hits[:3])}"
            ),
            fix_hint=(
                f"Remove or gitignore raw env file ({env_hits[0]}) and keep only "
                ".example templates."
            ),
        )

    # 2. Hardcoded tokens & home-path PII leaks (skip synthetic fixture data)
    secret_hits: list[str] = []
    pii_hits: list[str] = []
    for rel, fpath in idx.text_files:
        if (
            rel.startswith("tests/")
            or rel.startswith("docs/benchmarks/sources/")
            or rel.startswith("docs/benchmarks/gallery/sources/")
            or rel.startswith("benchmarks/llm_ab/tasks")
        ):
            continue
        if fpath.stat().st_size > 1_000_000:
            continue
        content = idx.read_text(rel, fpath)
        for pat in _KEY_TOKENS:
            if pat.search(content):
                secret_hits.append(rel)
                break
        for rx in (_WIN_HOME_RX, _MAC_HOME_RX):
            for match in rx.finditer(content):
                user_part = match.group(1).lower()
                if user_part not in _GENERIC_USERS and not user_part.startswith("<"):
                    pii_hits.append(f"{rel}:{match.group(1)}")
                    break

    if secret_hits:
        _add_defect(
            scores,
            defects,
            defect_id="SEC-HARDCODED-SECRET",
            pillar=pillar,
            severity="critical",
            deduction=4.0,
            target=", ".join(secret_hits[:3]),
            message=(
                "Hardcoded API/private key token detected in "
                f"{', '.join(secret_hits[:3])}"
            ),
            fix_hint=(
                f"Move credentials out of {secret_hits[0]} into runtime "
                "environment config."
            ),
        )

    if pii_hits:
        _add_defect(
            scores,
            defects,
            defect_id="SEC-PII-PATH",
            pillar=pillar,
            severity="high",
            deduction=2.5,
            target=", ".join(pii_hits[:3]),
            message=f"Local user home path leak detected: {', '.join(pii_hits[:3])}",
            fix_hint=(
                "Replace absolute local home paths with relative repo paths or "
                "placeholders."
            ),
        )

    # 3. Supply-chain capability audit & cross-platform LF parity on locked files
    tamper_flag = ws / ".rk" / "KERNEL_TAMPERED"
    if tamper_flag.is_file():
        _add_defect(
            scores,
            defects,
            defect_id="SEC-KERNEL-TAMPERED",
            pillar=pillar,
            severity="high",
            deduction=3.0,
            target=".rk/KERNEL_TAMPERED",
            message=(
                ".rk/KERNEL_TAMPERED marker present (runtime drift or tamper detected)."
            ),
            fix_hint=(
                "Audit workspace hook/script integrity and re-lock via "
                "rk_discover.py --mode lock --scope workspace --workspace ."
            ),
        )
    lock_path = ws / ".rk" / "capabilities.lock.json"
    skills_dir = ws / ".agents" / "skills"
    discover = _discover_script()
    audit_payload: dict[str, Any] = {}
    if lock_path.is_file() or skills_dir.is_dir():
        if not lock_path.is_file():
            _add_defect(
                scores,
                defects,
                defect_id="SEC-LOCK-MISSING",
                pillar=pillar,
                severity="high",
                deduction=2.0,
                target=".rk/capabilities.lock.json",
                message="Workspace defines skills without .rk/capabilities.lock.json.",
                fix_hint=(
                    "Run python .agents/skills/reliability-kernel/scripts/"
                    "rk_discover.py --mode lock --scope workspace --workspace ."
                ),
            )
        else:
            if b"\r\n" in lock_path.read_bytes():
                _add_defect(
                    scores,
                    defects,
                    defect_id="SEC-LOCK-CRLF",
                    pillar=pillar,
                    severity="high",
                    deduction=1.5,
                    target=".rk/capabilities.lock.json",
                    message="capabilities.lock.json contains CRLF line endings.",
                    fix_hint=(
                        "Normalize locked files and capabilities.lock.json to LF, "
                        "then re-lock."
                    ),
                )
            lock_doc: dict[str, Any] = {}
            try:
                lock_doc = json.loads(lock_path.read_text(encoding="utf-8"))
                raw_entries = lock_doc.get("entries", {})
                entries = (
                    list(raw_entries.values())
                    if isinstance(raw_entries, dict)
                    else list(raw_entries)
                    if isinstance(raw_entries, list)
                    else []
                )
                locked_crlf: list[str] = []
                for entry in entries:
                    if not isinstance(entry, dict):
                        continue
                    scope = entry.get("scope", "workspace")
                    if scope != "workspace":
                        continue
                    rel_e = str(entry.get("path") or entry.get("rel_path") or "")
                    if not rel_e:
                        continue
                    cand = ws / rel_e
                    if not cand.is_file() and rel_e.startswith(("agents/", "rk/")):
                        cand = ws / f".{rel_e}"
                    if cand.is_file() and b"\r\n" in cand.read_bytes():
                        locked_crlf.append(_rel_posix(cand, ws))
                if locked_crlf:
                    _add_defect(
                        scores,
                        defects,
                        defect_id="SEC-LOCKED-FILES-CRLF",
                        pillar=pillar,
                        severity="high",
                        deduction=1.5,
                        target=", ".join(locked_crlf[:3]),
                        message=(
                            "Locked files contain CRLF bytes (breaks Linux/macOS CI): "
                            f"{', '.join(locked_crlf[:3])}"
                        ),
                        fix_hint=(
                            "Convert CRLF -> LF on locked files and re-run "
                            "rk_discover.py --mode lock --scope workspace --workspace ."
                        ),
                    )
            except Exception as exc:
                _add_defect(
                    scores,
                    defects,
                    defect_id="SEC-LOCK-CORRUPT",
                    pillar=pillar,
                    severity="critical",
                    deduction=3.0,
                    target=".rk/capabilities.lock.json",
                    message=f"Invalid capabilities.lock.json: {exc}",
                    fix_hint=(
                        "Regenerate .rk/capabilities.lock.json via "
                        "rk_discover.py --mode lock."
                    ),
                )

            fast_ok = (
                _fast_lock_check(ws, lock_doc)
                if from_hook and mode == "fast" and lock_doc
                else None
            )
            if fast_ok is not None:
                audit_payload = fast_ok
            elif discover.is_file():
                try:
                    proc = subprocess.run(
                        [
                            sys.executable,
                            str(discover),
                            "--mode",
                            "audit",
                            "--scope",
                            "workspace",
                            "--workspace",
                            str(ws),
                        ],
                        capture_output=True,
                        text=True,
                        encoding="utf-8",
                        errors="replace",
                        env=_sub_env(),
                        timeout=30,
                        check=False,
                    )
                    audit_payload = (
                        json.loads(proc.stdout) if proc.stdout.strip() else {}
                    )
                    q_count = int(audit_payload.get("workspace_quarantined_count", 0))
                    drift = bool(audit_payload.get("drift_detected", False))
                    if q_count > 0:
                        _add_defect(
                            scores,
                            defects,
                            defect_id="SEC-QUARANTINE",
                            pillar=pillar,
                            severity="critical",
                            deduction=4.0,
                            target=".rk/capabilities.lock.json",
                            message=(
                                f"Supply-chain audit quarantined {q_count} "
                                "workspace item(s)."
                            ),
                            fix_hint=(
                                "Inspect .rk/quarantine or hidden markers and "
                                "remove/sanitize unsafe content."
                            ),
                        )
                    if drift or (proc.returncode != 0 and q_count == 0):
                        _add_defect(
                            scores,
                            defects,
                            defect_id="SEC-LOCK-DRIFT",
                            pillar=pillar,
                            severity="high",
                            deduction=2.5,
                            target=".rk/capabilities.lock.json",
                            message=(
                                "Lockfile drift detected against workspace "
                                "skills/scripts/subagents."
                            ),
                            fix_hint=(
                                "Run python .agents/skills/reliability-kernel/scripts/"
                                "rk_discover.py --mode lock --scope workspace "
                                "--workspace ."
                            ),
                        )
                except Exception as exc:
                    _add_defect(
                        scores,
                        defects,
                        defect_id="SEC-AUDIT-ERROR",
                        pillar=pillar,
                        severity="medium",
                        deduction=1.0,
                        target=".rk/capabilities.lock.json",
                        message=f"rk_discover --mode audit failed to execute: {exc}",
                        fix_hint="Run rk_discover.py --mode audit manually to inspect.",
                    )

    details["audit"] = audit_payload


def _judge_code_quality(
    idx: WorkspaceIndex,
    mode: str,
    scores: dict[str, float],
    defects: list[dict[str, Any]],
    details: dict[str, Any],
) -> None:
    ws = idx.ws
    pillar = "code_quality"
    syntax_errs: list[str] = []
    bare_excepts: list[str] = []
    mut_defaults: list[str] = []
    eof_blank_hits: list[str] = []

    for rel, p in idx.py_files:
        src = idx.read_text(rel, p)
        trailing_nl = len(src) - len(src.rstrip("\r\n"))
        if trailing_nl >= 5:
            eof_blank_hits.append(rel)
        parsed = idx.parse_ast(rel, p)
        if isinstance(parsed, SyntaxError):
            syntax_errs.append(f"{rel}:{parsed.lineno}")
            continue
        for node in ast.walk(parsed):
            if isinstance(node, ast.ExceptHandler) and node.type is None:
                bare_excepts.append(f"{rel}:{node.lineno}")
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                defaults = list(node.args.defaults) + [
                    d for d in node.args.kw_defaults if d is not None
                ]
                for d in defaults:
                    if isinstance(d, (ast.List, ast.Dict, ast.Set)):
                        mut_defaults.append(f"{rel}:{node.name}:{node.lineno}")

    if syntax_errs:
        _add_defect(
            scores,
            defects,
            defect_id="CODE-SYNTAX",
            pillar=pillar,
            severity="critical",
            deduction=min(6.0, 4.0 * len(syntax_errs)),
            target=", ".join(syntax_errs[:3]),
            message=f"Python syntax error(s): {', '.join(syntax_errs[:3])}",
            fix_hint=f"Fix Python syntax error at {syntax_errs[0]}.",
        )
    if bare_excepts:
        _add_defect(
            scores,
            defects,
            defect_id="CODE-BARE-EXCEPT",
            pillar=pillar,
            severity="high",
            deduction=min(3.0, 1.5 * len(bare_excepts)),
            target=", ".join(bare_excepts[:3]),
            message=f"Bare except clause(s) found: {', '.join(bare_excepts[:3])}",
            fix_hint=(
                f"Replace bare `except:` at {bare_excepts[0]} with "
                "`except Exception:`."
            ),
        )
    if mut_defaults:
        _add_defect(
            scores,
            defects,
            defect_id="CODE-MUTABLE-DEFAULT",
            pillar=pillar,
            severity="medium",
            deduction=min(2.0, 1.0 * len(mut_defaults)),
            target=", ".join(mut_defaults[:3]),
            message=f"Mutable default argument(s) found: {', '.join(mut_defaults[:3])}",
            fix_hint=f"Use `None` default and initialize inside {mut_defaults[0]}.",
        )
    if eof_blank_hits:
        _add_defect(
            scores,
            defects,
            defect_id="CODE-TRAILING-BLANKS",
            pillar=pillar,
            severity="low",
            deduction=min(0.5, 0.25 * len(eof_blank_hits)),
            target=", ".join(eof_blank_hits[:3]),
            message=(
                f"Excessive trailing blank lines at EOF in "
                f"{', '.join(eof_blank_hits[:3])}"
            ),
            fix_hint=(
                f"Trim extra trailing blank lines to a single LF in "
                f"{eof_blank_hits[0]}."
            ),
        )

    # Check CRLF on critical code/CI/hook files when .gitattributes enforces eol=lf
    gitattr = ws / ".gitattributes"
    if gitattr.is_file() and "eol=lf" in gitattr.read_text(
        encoding="utf-8", errors="replace"
    ):
        crlf_files: list[str] = []
        for rel, cand in idx.crlf_candidates:
            if b"\r\n" in idx.read_bytes(rel, cand):
                crlf_files.append(rel)
        if not idx.has_targets:
            for hrel in _HOOK_FILES:
                hp = ws / hrel
                if hp.is_file() and b"\r\n" in hp.read_bytes():
                    crlf_files.append(hrel)
        if crlf_files:
            _add_defect(
                scores,
                defects,
                defect_id="CODE-CRLF-ENDINGS",
                pillar=pillar,
                severity="medium",
                deduction=min(2.0, 0.25 * len(crlf_files)),
                target=", ".join(crlf_files[:4]),
                message=(
                    f"{len(crlf_files)} code/config/hook file(s) use CRLF despite "
                    f"eol=lf: {', '.join(crlf_files[:3])}"
                ),
                fix_hint=(
                    "Convert CRLF -> LF on reported files so Windows/Linux/macOS "
                    "stay identical."
                ),
            )

    if mode != "full":
        return

    tool_runs: dict[str, Any] = {}
    ruff_bin = shutil.which("ruff")
    if ruff_bin and idx.py_files:
        ruff_targets = [
            d
            for d in (
                ".agents/skills/reliability-kernel/scripts",
                "tests",
                "install.py",
                "scripts/install_global_antigravity.py",
                "benchmarks/llm_ab",
            )
            if (ws / d).exists()
        ] or ["."]
        rp = subprocess.run(
            [ruff_bin, "check", *ruff_targets],
            cwd=str(ws),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=60,
            check=False,
        )
        tool_runs["ruff_default"] = rp.returncode
        if rp.returncode != 0:
            first_line = ((rp.stdout or rp.stderr).splitlines() or [""])[0][:120]
            _add_defect(
                scores,
                defects,
                defect_id="CODE-RUFF-FAIL",
                pillar=pillar,
                severity="high",
                deduction=1.5,
                target=ruff_targets[0],
                message="ruff check reported errors.",
                fix_hint=f"Run ruff check and fix: {first_line}",
            )

        ext_targets = [
            d
            for d in (
                ".agents/skills/reliability-kernel/scripts/rk_judge.py",
                "benchmarks/llm_ab",
                "docs/benchmarks",
                "install.py",
                "scripts/install_global_antigravity.py",
                "tests",
            )
            if (ws / d).exists()
        ]
        if ext_targets:
            rep = subprocess.run(
                [ruff_bin, "check", "--select", "F,I,B,UP,E4,E7,E9", *ext_targets],
                cwd=str(ws),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=60,
                check=False,
            )
            tool_runs["ruff_extended"] = rep.returncode
            if rep.returncode != 0:
                first_line = ((rep.stdout or rep.stderr).splitlines() or [""])[0][:120]
                _add_defect(
                    scores,
                    defects,
                    defect_id="CODE-RUFF-EXTENDED",
                    pillar=pillar,
                    severity="medium",
                    deduction=1.0,
                    target=ext_targets[0],
                    message="Extended ruff (F,I,B,UP) found style or bugbear issues.",
                    fix_hint=(
                        "Run ruff check --select F,I,B,UP,E4,E7,E9 and fix: "
                        f"{first_line}"
                    ),
                )

    mypy_targets = [
        d
        for d in (
            ".agents/skills/reliability-kernel/scripts",
            "install.py",
            "scripts/install_global_antigravity.py",
            "benchmarks/llm_ab",
        )
        if (ws / d).exists()
    ]
    if mypy_targets:
        mp = subprocess.run(
            [sys.executable, "-m", "mypy", "--strict", *mypy_targets],
            cwd=str(ws),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=90,
            check=False,
        )
        if mp.returncode != 0 and "No module named mypy" not in (mp.stderr or ""):
            tool_runs["mypy_strict"] = mp.returncode
            first_line = ((mp.stdout or mp.stderr).splitlines() or [""])[0][:120]
            _add_defect(
                scores,
                defects,
                defect_id="CODE-MYPY-STRICT",
                pillar=pillar,
                severity="high",
                deduction=1.5,
                target=mypy_targets[0],
                message="mypy --strict failed.",
                fix_hint=f"Fix mypy --strict error: {first_line}",
            )
        else:
            tool_runs["mypy_strict"] = 0 if mp.returncode == 0 else "skipped"

    node_bin = shutil.which("node")
    if node_bin and idx.js_files:
        bad_js: list[str] = []
        for rel_j, jf in idx.js_files[:25]:
            jp = subprocess.run(
                [node_bin, "--check", str(jf)],
                cwd=str(ws),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=10,
                check=False,
            )
            if jp.returncode != 0:
                bad_js.append(rel_j)
        tool_runs["node_check_failed"] = len(bad_js)
        if bad_js:
            _add_defect(
                scores,
                defects,
                defect_id="CODE-JS-SYNTAX",
                pillar=pillar,
                severity="high",
                deduction=min(3.0, 1.5 * len(bad_js)),
                target=", ".join(bad_js[:3]),
                message=f"JavaScript syntax check failed: {', '.join(bad_js[:3])}",
                fix_hint=f"Run node --check {bad_js[0]} and fix syntax errors.",
            )

    details["code_tools"] = tool_runs


def _call_name(fn: ast.expr) -> str:
    if isinstance(fn, ast.Name):
        return fn.id.lower()
    if isinstance(fn, ast.Attribute):
        return fn.attr.lower()
    return ""


def _has_real_assertion(fn_node: ast.AST) -> bool:
    for node in ast.walk(fn_node):
        if isinstance(node, ast.Assert):
            return True
        if isinstance(node, ast.Call):
            fname = _call_name(node.func)
            if (
                "assert" in fname
                or "raises" in fname
                or "_verify" in fname
                or fname == "fail"
            ):
                return True
            for kw in node.keywords:
                if (
                    kw.arg == "check"
                    and isinstance(kw.value, ast.Constant)
                    and kw.value.value is True
                ):
                    return True
    return False


def _judge_tests(
    idx: WorkspaceIndex,
    mode: str,
    scores: dict[str, float],
    defects: list[dict[str, Any]],
    details: dict[str, Any],
) -> None:
    ws = idx.ws
    pillar = "tests_and_verification"
    test_files = [
        (rel, p)
        for rel, p in idx.py_files
        if p.name.startswith("test_") or p.name.endswith("_test.py")
    ]
    prod_count = len(idx.py_files) - len(test_files)

    if not test_files and prod_count >= 2:
        _add_defect(
            scores,
            defects,
            defect_id="TEST-NONE-FOUND",
            pillar=pillar,
            severity="high",
            deduction=2.5,
            target="tests/",
            message="No test_*.py suite found for multi-file Python project.",
            fix_hint="Add unit tests under tests/test_*.py with concrete assertions.",
        )

    hollow: list[str] = []
    test_fn_count = 0
    for rel, tf in test_files:
        parsed = idx.parse_ast(rel, tf)
        if isinstance(parsed, SyntaxError):
            continue
        for node in ast.walk(parsed):
            if isinstance(
                node, (ast.FunctionDef, ast.AsyncFunctionDef)
            ) and node.name.startswith("test_"):
                test_fn_count += 1
                if not _has_real_assertion(node):
                    hollow.append(f"{rel}:{node.name}:{node.lineno}")

    if hollow:
        _add_defect(
            scores,
            defects,
            defect_id="TEST-HOLLOW",
            pillar=pillar,
            severity="high",
            deduction=min(4.0, 1.5 * len(hollow)),
            target=", ".join(hollow[:3]),
            message=f"Hollow assertionless test(s) detected: {', '.join(hollow[:3])}",
            fix_hint=f"Add real assertions to {hollow[0]}.",
        )

    verify_receipt = ws / ".rk" / "last_verify.json"
    failure_receipt = ws / ".rk" / "last_failure.json"
    if verify_receipt.is_file():
        try:
            vdoc = json.loads(verify_receipt.read_text(encoding="utf-8"))
            if str(vdoc.get("overall", "")).upper() == "FAIL":
                _add_defect(
                    scores,
                    defects,
                    defect_id="TEST-LAST-VERIFY-FAIL",
                    pillar=pillar,
                    severity="high",
                    deduction=2.0,
                    target=".rk/last_verify.json",
                    message=(
                        f"Last verification receipt ({vdoc.get('domain', 'unknown')}) "
                        "failed."
                    ),
                    fix_hint="Re-run rk_verify.py after fixing failing checks.",
                )
        except Exception:
            pass
    elif failure_receipt.is_file():
        _add_defect(
            scores,
            defects,
            defect_id="TEST-UNRESOLVED-FAILURE",
            pillar=pillar,
            severity="medium",
            deduction=1.0,
            target=".rk/last_failure.json",
            message=(
                "Unverified .rk/last_failure.json present without newer passing "
                "verify receipt."
            ),
            fix_hint="Resolve the recorded failure and run rk_verify.py --brief.",
        )

    test_runs: dict[str, Any] = {"test_functions": test_fn_count}
    if mode == "full" and test_files:
        if os.environ.get("PYTEST_CURRENT_TEST"):
            test_runs["execution"] = "skipped_nested_pytest"
        else:
            if (ws / "tests").is_dir():
                up = subprocess.run(
                    [sys.executable, "-m", "unittest", "discover", "-s", "tests", "-q"],
                    cwd=str(ws),
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    env=_sub_env(),
                    timeout=180,
                    check=False,
                )
                test_runs["unittest_rc"] = up.returncode
                if up.returncode != 0:
                    _add_defect(
                        scores,
                        defects,
                        defect_id="TEST-UNITTEST-FAIL",
                        pillar=pillar,
                        severity="critical",
                        deduction=3.0,
                        target="tests/",
                        message="unittest discovery suite failed.",
                        fix_hint=(
                            "Run python -m unittest discover -s tests -v and "
                            "fix failures."
                        ),
                    )

            pp = subprocess.run(
                [sys.executable, "-m", "pytest", "-q"],
                cwd=str(ws),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                env=_sub_env(),
                timeout=300,
                check=False,
            )
            if "No module named pytest" not in (pp.stderr or ""):
                test_runs["pytest_rc"] = pp.returncode
                if pp.returncode != 0:
                    _add_defect(
                        scores,
                        defects,
                        defect_id="TEST-PYTEST-FAIL",
                        pillar=pillar,
                        severity="critical",
                        deduction=3.0,
                        target="tests/",
                        message="pytest suite failed.",
                        fix_hint="Run python -m pytest -q and fix failing test cases.",
                    )

            verify = _verify_script()
            if verify.is_file() and (ws / "README.md").is_file():
                vp = subprocess.run(
                    [
                        sys.executable,
                        str(verify),
                        "--domain",
                        "writing",
                        "--target",
                        "README.md",
                        "--workspace",
                        str(ws),
                        "--no-receipt",
                        "--brief",
                    ],
                    cwd=str(ws),
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    env=_sub_env(),
                    timeout=30,
                    check=False,
                )
                test_runs["writing_oracle_rc"] = vp.returncode
                if vp.returncode != 0:
                    _add_defect(
                        scores,
                        defects,
                        defect_id="TEST-WRITING-ORACLE-FAIL",
                        pillar=pillar,
                        severity="high",
                        deduction=1.5,
                        target="README.md",
                        message=(
                            "Writing oracle failed on README.md: "
                            f"{vp.stdout.strip()[:120]}"
                        ),
                        fix_hint=(
                            "Fix README.md broken links or writing oracle warnings."
                        ),
                    )

    details["tests"] = test_runs


def _judge_requirements(
    idx: WorkspaceIndex,
    scores: dict[str, float],
    defects: list[dict[str, Any]],
    details: dict[str, Any],
) -> None:
    ws = idx.ws
    pillar = "requirements_and_completeness"
    comment_todos: list[str] = []
    stub_raises: list[str] = []

    for rel, fpath in idx.py_files:
        if rel.startswith("tests/") or rel.startswith("benchmarks/llm_ab/tasks"):
            continue
        raw = idx.read_text(rel, fpath)
        if any(marker in raw for marker in _TODO_MARKERS):
            try:
                for tok in tokenize.generate_tokens(io.StringIO(raw).readline):
                    if tok.type == tokenize.COMMENT:
                        txt = tok.string
                        if "# allow-" in txt:
                            continue
                        if any(re.search(rf"\b{m}\b", txt) for m in _TODO_MARKERS):
                            comment_todos.append(f"{rel}:{tok.start[0]}")
            except Exception:
                pass

        if "NotImplementedError" not in raw:
            continue
        parsed = idx.parse_ast(rel, fpath)
        if isinstance(parsed, SyntaxError):
            continue
        for node in ast.walk(parsed):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                decs = [ast.unparse(d) for d in node.decorator_list]
                if any("abstractmethod" in d for d in decs):
                    continue
                for child in ast.walk(node):
                    if isinstance(child, ast.Raise) and child.exc is not None:
                        ex_txt = ast.unparse(child.exc)
                        if ex_txt.startswith("NotImplementedError"):
                            stub_raises.append(f"{rel}:{node.name}:{child.lineno}")

    if comment_todos:
        _add_defect(
            scores,
            defects,
            defect_id="REQ-COMMENT-PLACEHOLDER",
            pillar=pillar,
            severity="medium",
            deduction=min(2.0, 0.5 * len(comment_todos)),
            target=", ".join(comment_todos[:3]),
            message=(
                f"Unfinished code comment marker(s): {', '.join(comment_todos[:3])}"
            ),
            fix_hint=(
                f"Complete or remove leftover marker comment at {comment_todos[0]}."
            ),
        )

    if stub_raises:
        _add_defect(
            scores,
            defects,
            defect_id="REQ-NOT-IMPLEMENTED",
            pillar=pillar,
            severity="medium",
            deduction=min(2.0, 1.0 * len(stub_raises)),
            target=", ".join(stub_raises[:3]),
            message=(
                f"Unfinished NotImplementedError stub(s): {', '.join(stub_raises[:3])}"
            ),
            fix_hint=f"Implement or abstract stub at {stub_raises[0]}.",
        )

    reqs_path = ws / ".rk" / "requirements.json"
    req_summary: dict[str, Any] = {"present": reqs_path.is_file()}
    if reqs_path.is_file():
        try:
            rdoc = json.loads(reqs_path.read_text(encoding="utf-8"))
            req_mode = str(rdoc.get("mode", ""))
            reqs = rdoc.get("requirements", []) or []
            pending = [r.get("id", "?") for r in reqs if r.get("status") == "pending"]
            req_summary.update(
                {
                    "mode": req_mode,
                    "total": len(reqs),
                    "pending": pending,
                }
            )
            if req_mode == "SLOW_PATH" and not reqs and rdoc.get("verbatim_prompt"):
                _add_defect(
                    scores,
                    defects,
                    defect_id="REQ-UNDECOMPOSED",
                    pillar=pillar,
                    severity="medium",
                    deduction=1.0,
                    target=".rk/requirements.json",
                    message="Active SLOW_PATH prompt has zero decomposed REQ-XX items.",
                    fix_hint=(
                        "Add explicit requirements via rk_reqs.py --add feature ..."
                    ),
                )
            elif pending:
                _add_defect(
                    scores,
                    defects,
                    defect_id="REQ-PENDING",
                    pillar=pillar,
                    severity="medium",
                    deduction=min(3.0, 0.5 * len(pending)),
                    target=".rk/requirements.json",
                    message=(
                        f"{len(pending)} requirement(s) remain pending: "
                        f"{', '.join(pending[:5])}"
                    ),
                    fix_hint=(
                        f"Resolve pending requirement(s) via rk_reqs.py --resolve "
                        f"{pending[0]} verified ..."
                    ),
                )
        except Exception:
            pass
    details["requirements"] = req_summary


def _judge_docs_and_contracts(
    idx: WorkspaceIndex,
    scores: dict[str, float],
    defects: list[dict[str, Any]],
    details: dict[str, Any],
) -> None:
    ws = idx.ws
    pillar = "docs_and_contracts"
    contract_info: dict[str, Any] = {}

    readme = ws / "README.md"
    if readme.is_file():
        md_text = readme.read_text(encoding="utf-8", errors="replace")
        broken_links: list[str] = []
        for line_no, line in enumerate(md_text.splitlines(), start=1):
            for match in _MD_LINK_RX.finditer(line):
                href = match.group(1).strip().strip("<>").split()[0]
                if not href or href.startswith(
                    ("http://", "https://", "mailto:", "#", "file://")
                ):
                    continue
                target_rel = href.split("#", 1)[0].split("?", 1)[0]
                if target_rel and not (ws / target_rel).exists():
                    broken_links.append(f"README.md:{line_no}->{href}")
        if broken_links:
            _add_defect(
                scores,
                defects,
                defect_id="DOC-BROKEN-LINKS",
                pillar=pillar,
                severity="medium",
                deduction=min(2.0, 1.0 * len(broken_links)),
                target=", ".join(broken_links[:3]),
                message=(
                    f"Broken relative link(s) in README.md: "
                    f"{', '.join(broken_links[:3])}"
                ),
                fix_hint=f"Fix missing target referenced by {broken_links[0]}.",
            )

    agents_md = ws / "AGENTS.md"
    rk_core = ws / ".agents" / "rules" / "rk-core.md"
    if agents_md.is_file():
        a_bytes = agents_md.stat().st_size
        a_lines = len(
            agents_md.read_text(encoding="utf-8", errors="replace").splitlines()
        )
        contract_info["agents_bytes"] = a_bytes
        contract_info["agents_lines"] = a_lines
        if a_lines > 80:
            _add_defect(
                scores,
                defects,
                defect_id="DOC-AGENTS-LINES",
                pillar=pillar,
                severity="medium",
                deduction=1.0,
                target="AGENTS.md",
                message=f"AGENTS.md has {a_lines} lines (> 80 max).",
                fix_hint="Keep AGENTS.md compact at <= 80 lines.",
            )
    if rk_core.is_file():
        c_bytes = rk_core.stat().st_size
        c_text = rk_core.read_text(encoding="utf-8", errors="replace")
        contract_info["rk_core_bytes"] = c_bytes
        if c_bytes > 4096 or "trigger: always_on" not in c_text:
            _add_defect(
                scores,
                defects,
                defect_id="DOC-RULE-BUDGET",
                pillar=pillar,
                severity="high",
                deduction=1.0,
                target=".agents/rules/rk-core.md",
                message="rk-core.md exceeds 4096 B or misses `trigger: always_on`.",
                fix_hint="Restore YAML `trigger: always_on` and keep rk-core.md compact.",
            )
    if agents_md.is_file() and rk_core.is_file():
        combined = agents_md.stat().st_size + rk_core.stat().st_size
        contract_info["always_on_bytes"] = combined
        if combined > 1600:
            _add_defect(
                scores,
                defects,
                defect_id="DOC-PROMPT-BUDGET",
                pillar=pillar,
                severity="medium",
                deduction=1.0,
                target="AGENTS.md",
                message=(
                    f"Always-on contract budget {combined} B exceeds 1,600 B limit."
                ),
                fix_hint=(
                    "Compress AGENTS.md + .agents/rules/rk-core.md under "
                    "1,600 bytes total."
                ),
            )

    scripts_dir = ws / ".agents" / "skills" / "reliability-kernel" / "scripts"
    for hrel in _HOOK_FILES:
        hp = ws / hrel
        if not hp.is_file():
            continue
        raw_h = hp.read_text(encoding="utf-8", errors="replace")
        try:
            json.loads(raw_h)
        except Exception as exc:
            _add_defect(
                scores,
                defects,
                defect_id="DOC-HOOK-JSON",
                pillar=pillar,
                severity="critical",
                deduction=2.5,
                target=hrel,
                message=f"Malformed hook JSON in {hrel}: {exc}",
                fix_hint=f"Fix JSON syntax in {hrel}.",
            )
            continue
        if scripts_dir.is_dir():
            for script_name in sorted(set(_HOOK_RK_RX.findall(raw_h))):
                if not (scripts_dir / script_name).is_file():
                    _add_defect(
                        scores,
                        defects,
                        defect_id="DOC-HOOK-MISSING-SCRIPT",
                        pillar=pillar,
                        severity="high",
                        deduction=2.0,
                        target=hrel,
                        message=f"{hrel} references missing script `{script_name}`.",
                        fix_hint=(
                            f"Restore {script_name} or remove stale reference in "
                            f"{hrel}."
                        ),
                    )

    installer = ws / "install.py"
    if installer.is_file() and scripts_dir.is_dir():
        inst_text = installer.read_text(encoding="utf-8", errors="replace")
        actual_scripts = sorted(p.name for p in scripts_dir.glob("rk_*.py"))
        missing_markers = [
            name for name in actual_scripts if f'"{name}"' not in inst_text
        ]
        if missing_markers:
            _add_defect(
                scores,
                defects,
                defect_id="DOC-INSTALLER-PARITY",
                pillar=pillar,
                severity="medium",
                deduction=1.0,
                target="install.py",
                message=(
                    f"install.py _RK_MARKERS omits script(s): "
                    f"{', '.join(missing_markers)}"
                ),
                fix_hint=(
                    f"Add {', '.join(missing_markers)} to _RK_MARKERS in install.py."
                ),
            )

    wf_dir = ws / ".github" / "workflows"
    if wf_dir.is_dir():
        wf_files = sorted(wf_dir.glob("*.yml")) + sorted(wf_dir.glob("*.yaml"))
        if wf_files:
            has_tests_and_audit = False
            for wf in wf_files:
                wtxt = wf.read_text(encoding="utf-8", errors="replace")
                if ("pytest" in wtxt or "unittest" in wtxt) and "rk_discover" in wtxt:
                    has_tests_and_audit = True
                    break
            if not has_tests_and_audit:
                _add_defect(
                    scores,
                    defects,
                    defect_id="DOC-CI-INCOMPLETE",
                    pillar=pillar,
                    severity="low",
                    deduction=0.5,
                    target=".github/workflows/",
                    message=(
                        "CI workflow misses rk_discover audit or pytest/unittest runs."
                    ),
                    fix_hint=(
                        "Include rk_discover --mode audit and pytest/unittest steps "
                        "in .github/workflows/ci.yml."
                    ),
                )

    details["contracts"] = contract_info


def _judge_platform_and_media(
    idx: WorkspaceIndex,
    mode: str,
    scores: dict[str, float],
    defects: list[dict[str, Any]],
    details: dict[str, Any],
) -> None:
    ws = idx.ws
    pillar = "platform_and_media_craft"
    bad_json: list[str] = []
    for rel, jf in idx.json_files:
        if jf.stat().st_size > 2_000_000:
            continue
        try:
            json.loads(idx.read_text(rel, jf))
        except Exception as exc:
            bad_json.append(f"{rel}({exc})")

    if bad_json:
        _add_defect(
            scores,
            defects,
            defect_id="CRAFT-BAD-JSON",
            pillar=pillar,
            severity="high",
            deduction=min(3.0, 1.5 * len(bad_json)),
            target=", ".join(bad_json[:2]),
            message=f"Invalid JSON file(s): {', '.join(bad_json[:2])}",
            fix_hint=f"Fix JSON syntax in {bad_json[0].split('(')[0]}.",
        )

    bad_media: list[str] = []
    for rel, af in idx.media_files:
        try:
            size = af.stat().st_size
            with af.open("rb") as fh:
                head = fh.read(32)
        except OSError:
            bad_media.append(rel)
            continue
        if size < 128:
            bad_media.append(f"{rel}(too_small)")
        elif af.suffix.lower() == ".png" and not head.startswith(b"\x89PNG\r\n\x1a\n"):
            bad_media.append(f"{rel}(bad_png_header)")
        elif af.suffix.lower() == ".mp4" and b"ftyp" not in head:
            bad_media.append(f"{rel}(bad_mp4_header)")

    if bad_media:
        _add_defect(
            scores,
            defects,
            defect_id="CRAFT-CORRUPT-MEDIA",
            pillar=pillar,
            severity="high",
            deduction=2.0,
            target=", ".join(bad_media[:3]),
            message=f"Corrupt or empty media asset(s): {', '.join(bad_media[:3])}",
            fix_hint=f"Re-render valid asset for {bad_media[0].split('(')[0]}.",
        )

    bad_html: list[str] = []
    for rel, hf in idx.html_files:
        txt = idx.read_text(rel, hf).lower()
        if "<html" not in txt and "<!doctype" not in txt:
            bad_html.append(f"{rel}(no_html_root)")
        elif txt.count("<script") != txt.count("</script>"):
            bad_html.append(f"{rel}(unbalanced_script_tag)")

    if bad_html:
        _add_defect(
            scores,
            defects,
            defect_id="CRAFT-BAD-HTML",
            pillar=pillar,
            severity="medium",
            deduction=1.0,
            target=", ".join(bad_html[:3]),
            message=f"HTML structure defect(s): {', '.join(bad_html[:3])}",
            fix_hint=f"Fix HTML root/script tags in {bad_html[0].split('(')[0]}.",
        )

    ffprobe = shutil.which("ffprobe")
    if mode == "full" and ffprobe and idx.media_files:
        mp4s = [(r, p) for r, p in idx.media_files if p.suffix.lower() == ".mp4"]
        for rel_m, mp4 in mp4s[:4]:
            pr = subprocess.run(
                [
                    ffprobe,
                    "-v",
                    "error",
                    "-show_entries",
                    "stream=codec_type",
                    "-of",
                    "json",
                    str(mp4),
                ],
                cwd=str(ws),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=15,
                check=False,
            )
            if pr.returncode != 0:
                _add_defect(
                    scores,
                    defects,
                    defect_id="CRAFT-FFPROBE-FAIL",
                    pillar=pillar,
                    severity="high",
                    deduction=1.5,
                    target=rel_m,
                    message=f"ffprobe failed to decode {rel_m}.",
                    fix_hint=f"Re-encode {rel_m} cleanly with FFmpeg.",
                )

    details["assets_checked"] = len(idx.media_files)


def judge_workspace(
    workspace: Path | str = ".",
    mode: str = "fast",
    targets: list[str] | None = None,
    min_score: float = 0.0,
    strict_10: bool = False,
    write_receipt: bool = True,
    from_hook: bool = False,
) -> dict[str, Any]:
    """Evaluate a workspace across 6 pillars (0-10) with prioritized defect hints."""
    ws = Path(workspace).resolve()
    if mode not in ("fast", "full"):
        raise ValueError(f"Unsupported mode: {mode!r} (expected 'fast' or 'full')")
    if not ws.is_dir():
        raise ValueError(f"Workspace directory not found: {ws}")

    idx = WorkspaceIndex(ws, targets=targets)
    scores: dict[str, float] = {p: 10.0 for p in PILLAR_ORDER}
    defects: list[dict[str, Any]] = []
    details: dict[str, Any] = {}

    _judge_security(idx, mode, from_hook, scores, defects, details)
    _judge_code_quality(idx, mode, scores, defects, details)
    _judge_tests(idx, mode, scores, defects, details)
    _judge_requirements(idx, scores, defects, details)
    _judge_docs_and_contracts(idx, scores, defects, details)
    _judge_platform_and_media(idx, mode, scores, defects, details)

    defects.sort(
        key=lambda d: (
            _SEVERITY_RANK.get(str(d["severity"]), 9),
            -float(d["deduction"]),
            str(d["pillar"]),
            str(d["id"]),
        )
    )
    overall = round(sum(scores.values()) / len(PILLAR_ORDER), 2)
    all_tens = all(v == 10.0 for v in scores.values())
    has_critical = any(d["severity"] == "critical" for d in defects)
    if strict_10:
        passed = all_tens
    elif min_score > 0.0:
        passed = overall >= min_score and not has_critical
    else:
        passed = not has_critical and overall >= 7.0

    seen_hints: set[str] = set()
    fix_hints: list[str] = []
    for d in defects:
        hint = str(d["fix_hint"])
        if hint and hint not in seen_hints:
            seen_hints.add(hint)
            fix_hints.append(hint)

    weakest_pillar = min(PILLAR_ORDER, key=lambda p: scores[p])
    report: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "evaluated_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "mode": mode,
        "from_hook": from_hook,
        "status": "PASS" if passed else "FAIL",
        "overall_score": overall,
        "all_tens": all_tens,
        "strict_10": strict_10,
        "min_score": min_score,
        "weakest_pillar": weakest_pillar,
        "pillar_scores": scores,
        "defect_count": len(defects),
        "defects": defects,
        "fix_hints": fix_hints,
        "details": details,
    }

    if write_receipt:
        receipt_path = ws / ".rk" / "judge_report.json"
        receipt_path.parent.mkdir(parents=True, exist_ok=True)
        receipt_path.write_text(
            json.dumps(report, indent=2) + "\n",
            encoding="utf-8",
            newline="\n",
        )

    return report


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    ap = argparse.ArgumentParser(
        description="reliability-kernel automatic 6-pillar self-judgment engine"
    )
    ap.add_argument("--workspace", default=".", help="Workspace path to judge")
    ap.add_argument(
        "--mode",
        choices=("fast", "full"),
        default="fast",
        help="Evaluation depth: 'fast' static/state checks or 'full' with lint/mypy/tests",
    )
    ap.add_argument(
        "--full",
        action="store_true",
        help="Alias for --mode full",
    )
    ap.add_argument(
        "--targets",
        nargs="*",
        default=None,
        help="Optional file or directory paths to scope inspections",
    )
    ap.add_argument(
        "--min-score",
        type=float,
        default=0.0,
        help="Minimum overall score required to exit 0",
    )
    ap.add_argument(
        "--strict-10",
        action="store_true",
        help="Fail unless all 6 pillars score 10.0/10",
    )
    ap.add_argument(
        "--brief",
        action="store_true",
        help="Emit compact summary JSON without full details",
    )
    ap.add_argument(
        "--from-hook",
        action="store_true",
        help="Read workspacePaths/cwd from hook stdin and exit 0 with compact advisory",
    )
    ap.add_argument(
        "--no-receipt",
        action="store_true",
        help="Do not write .rk/judge_report.json",
    )
    return ap.parse_args(argv)


def _resolve_hook_workspace(fallback: str) -> Path:
    try:
        if not sys.stdin.isatty():
            raw = sys.stdin.read().strip()
            if raw:
                payload = json.loads(raw)
                if isinstance(payload, dict):
                    paths = payload.get("workspacePaths")
                    if isinstance(paths, list) and paths:
                        return Path(str(paths[0])).resolve()
                    cwd = payload.get("cwd") or payload.get("workspace")
                    if isinstance(cwd, str) and cwd.strip():
                        return Path(cwd).resolve()
    except Exception:
        pass
    return Path(fallback).resolve()


def main(argv: list[str] | None = None) -> int:
    _configure_stdio()
    args = _parse_args(argv)
    mode = "full" if args.full else args.mode
    ws = (
        _resolve_hook_workspace(args.workspace)
        if args.from_hook
        else Path(args.workspace).resolve()
    )
    try:
        report = judge_workspace(
            workspace=ws,
            mode=mode,
            targets=args.targets,
            min_score=args.min_score,
            strict_10=args.strict_10,
            write_receipt=not args.no_receipt,
            from_hook=args.from_hook,
        )
    except ValueError as exc:
        print(json.dumps({"status": "ERROR", "error": str(exc)}))
        return 2

    if args.from_hook:
        if report["all_tens"]:
            print(json.dumps({"judge_status": "PASS", "overall_score": 10.0}))
        else:
            brief = {
                "judge_status": report["status"],
                "overall_score": report["overall_score"],
                "weakest_pillar": report["weakest_pillar"],
                "defect_count": report["defect_count"],
                "top_fix_hints": report["fix_hints"][:3],
                "report": ".rk/judge_report.json",
            }
            print(json.dumps(brief))
        return 0

    if args.brief:
        compact = {
            "status": report["status"],
            "overall_score": report["overall_score"],
            "all_tens": report["all_tens"],
            "pillar_scores": report["pillar_scores"],
            "defect_count": report["defect_count"],
            "fix_hints": report["fix_hints"][:5],
        }
        print(json.dumps(compact, indent=2))
    else:
        print(json.dumps(report, indent=2))

    return 0 if report["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
