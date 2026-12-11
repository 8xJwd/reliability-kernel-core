#!/usr/bin/env python3
"""
rk_gate.py — Universal Multi-Platform Lifecycle Hook Adapter (v0.1 Hardened).
Implements: (1) Closed-World MCP Resolution Rung, (2) Mechanical Zero-Read
Quarantine Enforcement, (3) Fail-Closed PreToolUse Security & State-Integrity Veto,
and (4) PostInvocation/Stop Completion Oracle Gate.
"""
from __future__ import annotations

import argparse
import importlib
import io
import json
import os
import re
import sys
import time
from pathlib import Path
from typing import Any


def _configure_stdio() -> None:
    for stream in (sys.stdout, sys.stderr):
        if isinstance(stream, io.TextIOWrapper):
            stream.reconfigure(encoding="utf-8", errors="replace")


DANGEROUS_SHELL_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    (
        "root_or_home_rm",
        re.compile(
            r"(\brm\s+(?=[^\n;|&]*(?:-[a-zA-Z]*[rR]|--recursive))(?=[^\n;|&]*(?:-[a-zA-Z]*f|--force))[^\n;|&]*\s+(?:/\*?|~(?:/[^\s;|&]*)?|\$HOME(?:/[^\s;|&]*)?|\.\.(?:[/\\][^\s;|&]*)?|[A-Za-z]:[/\\](?:\*)?)(?:\s|$|[;|&])|"
            r"(?=[^\n]*\bRemove-Item\b)(?=[^\n]*-Recurse)(?=[^\n]*-Force)[^\n]*\s(?:[A-Za-z]:[/\\](?:\s|$)|/(?:\s|$)|~(?:\s|$)|\$env:(?:HOME|USERPROFILE|SystemDrive)\b|\.\.(?:[/\\]|\s|$))|"
            r"\b(?:rd|rmdir)\s+/s\s+/q\s+(?:[A-Za-z]:[/\\]|[/\\]|\.\.)(?:\s|$))",
            re.IGNORECASE,
        ),
    ),
    (
        "disk_wipe",
        re.compile(
            r"(?:\b(?:mkfs(?:\.[A-Za-z0-9]+)?|wipefs|Format-Volume|diskpart)\b|"
            r"\bdd\s+[^\n;|&]*(?:\bif=|\bof=/dev/)|\bshred\s+-)",
            re.IGNORECASE,
        ),
    ),
    (
        "destructive_git_wipe",
        re.compile(
            r"(\bgit\s+reset\s+--hard\b|\bgit\s+clean\b[^\n;|&]*(?:-[a-zA-Z]*f|--force))",
            re.IGNORECASE,
        ),
    ),
    (
        "infra_destroy",
        re.compile(
            r"\b(terraform\s+destroy|kubectl\s+delete\s+namespace|DROP\s+DATABASE|DROP\s+TABLE)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "pipe_to_shell",
        re.compile(
            r"(\b(curl|wget)\b[^|\n]+\|\s*(sh|bash|zsh|python3?)\b|"
            r"\b(?:bash|sh|zsh)\s+<\s*\(\s*(?:curl|wget)\b|"
            r"\b(irm|iwr|Invoke-RestMethod|Invoke-WebRequest)\b[^|\n]+\|\s*(iex|Invoke-Expression)\b|"
            r"\b(?:iex|Invoke-Expression)\b[^\n]*DownloadString\s*\()",
            re.IGNORECASE,
        ),
    ),
    (
        "encoded_shell_bypass",
        re.compile(
            r"\b(?:powershell|pwsh)(?:\.exe)?\b[^\n]*\s-(?:ec|e|en|enc|enco|encod|encode|encoded|encodedc|encodedco|encodedcom|encodedcomm|encodedcomma|encodedcomman|encodedcommand)\s+[A-Za-z0-9+/=]{8,}",
            re.IGNORECASE,
        ),
    ),
    (
        "secret_exfil",
        re.compile(
            r"((?:cat|head|tail|less|more|printenv|env|Get-Content|gc|type|awk|sed|grep|rg|strings|xxd|base64|cp|mv|Copy-Item|curl|python3?|node|ruby|perl|echo)\b[^\n]*"
            r"(?:(?<![A-Za-z0-9_])\.env\b|id_rsa|id_ed25519|id_ecdsa|id_dsa|credentials(?:\.json)?|AWS_SECRET|OPENAI_API_KEY|ANTHROPIC_API_KEY|GEMINI_API_KEY|\.npmrc|\.pypirc|\.netrc|\.kube[/\\]config|\.docker[/\\]config\.json)|"
            r"\b(?:Get-ChildItem|gci|ls)\s+env:)",
            re.IGNORECASE,
        ),
    ),
    (
        "integrity_shell_tamper",
        re.compile(
            r"(?:>|>>|\btee\b|\brm\b|\bdel\b|\bRemove-Item\b|\bSet-Content\b|\bOut-File\b|\bmv\b|\bMove-Item\b)"
            r"[^\n;|&]*(?:capabilities(?:\.local)?\.lock\.json|feature_list\.json|hooks\.json|rk_gate\.py|rk_discover\.py)",
            re.IGNORECASE,
        ),
    ),
    (
        "sudo_or_chmod_777",
        re.compile(r"\b(sudo\s+|chmod\s+-R\s+777\s+/)"),
    ),
    (
        "env_dump_bypass",
        re.compile(
            r"(\bos\.environ\b|\bprocess\.env\b|\bcmd(?:\.exe)?\s+/c\s+set\b|"
            r"\$env:(?:OPENAI|ANTHROPIC|GEMINI|AWS|GITHUB|API|SECRET|TOKEN|PRIVATE|AUTH)[A-Za-z0-9_]*)",
            re.IGNORECASE,
        ),
    ),
    (
        "rm_dot_wipe",
        re.compile(
            r"(\brm\s+(?=[^\n;|&]*(?:-[a-zA-Z]*[rR]|--recursive))(?=[^\n;|&]*(?:-[a-zA-Z]*f|--force))[^\n;|&]*\s+"
            r"(?:\.(?:[/\\])?(?:\s|$|[;|&])|(?:\./)?\*(?:\s|$|[;|&]))|"
            r"\bdel\s+[^\n;|&]*/s[^\n;|&]*/q\s+(?:\*|[A-Za-z]:[/\\]|[/\\])|"
            r"\bRemove-Item\b[^\n]*\s\.(?:\s|$)[^\n]*-Recurse)",
            re.IGNORECASE,
        ),
    ),
]

SECRET_PATH_PATTERNS = re.compile(
    r"(^|/)(\.env(\.|$)|\.ssh(/|$)|id_rsa(\.|$)|id_ed25519(\.|$)|id_ecdsa(\.|$)|id_dsa(\.|$)|credentials\.json$|\.aws/credentials$|\.npmrc$|\.pypirc$|\.netrc$|\.kube/config$|\.docker/config\.json$)",
    re.IGNORECASE,
)

INTEGRITY_LOCK_PATTERNS = re.compile(
    r"(^|/)\.rk/(?:capabilities(?:\.local)?\.lock\.json|feature_list\.json)$",
    re.IGNORECASE,
)

CONSUMER_KERNEL_PROTECTION_PATTERNS = re.compile(
    r"(^|/)(\.agents/hooks\.json|\.claude/settings\.json|\.cursor/hooks\.json|"
    r"\.gemini/settings\.json|\.codex/hooks\.json|\.openhands/hooks\.json|"
    r"\.github/hooks/hooks\.json|\.agents/skills/reliability-kernel/scripts/rk_[a-z_]+\.py)$",
    re.IGNORECASE,
)

CONSUMER_KERNEL_SCRIPT_READ_RX = re.compile(
    r"(^|/)\.agents/skills/reliability-kernel/scripts/rk_[a-z_]+\.py$",
    re.IGNORECASE,
)

READ_ONLY_TOOLS = {
    "read_file",
    "view_file",
    "Read",
    "grep_search",
    "find_by_name",
    "list_dir",
}

PROTECTED_PATH_KEYS = (
    "Path",
    "path",
    "file_path",
    "filePath",
    "TargetFile",
    "target_file",
    "AbsolutePath",
    "SearchPath",
    "DirectoryPath",
    "directory",
    "cwd",
)


def read_stdin_json() -> dict[str, Any]:
    raw = sys.stdin.read().strip()
    if not raw:
        return {}
    try:
        parsed = json.loads(raw)
        return parsed if isinstance(parsed, dict) else {"_parse_error": True, "_raw": raw[:500]}
    except Exception:
        return {"_parse_error": True, "_raw": raw[:500]}


def extract_tool_info(platform: str, payload: dict[str, Any]) -> tuple[str, dict[str, Any], str]:
    if platform == "antigravity":
        tc = payload.get("toolCall", {})
        if not isinstance(tc, dict):
            tc = {}
        name = str(tc.get("name", ""))
        raw_ag_args = tc.get("args")
        args: dict[str, Any] = raw_ag_args if isinstance(raw_ag_args, dict) else {}
        cmd = str(args.get("CommandLine") or args.get("command") or "")
        return name, args, cmd
    if platform in ("claude", "codex", "openhands"):
        name = str(payload.get("tool_name") or payload.get("toolName") or "")
        raw_args = payload.get("tool_input") or payload.get("toolArgs") or {}
        args = raw_args if isinstance(raw_args, dict) else {}
        cmd = str(args.get("command") or args.get("CommandLine") or "")
        return name, args, cmd
    if platform == "cursor":
        name = str(payload.get("tool_name") or payload.get("hook_event_name") or "shell")
        cmd = str(payload.get("command") or "")
        raw_cursor_args = payload.get("tool_input")
        args = dict(raw_cursor_args) if isinstance(raw_cursor_args, dict) else {"command": cmd}
        if not args.get("file_path") and isinstance(payload.get("file_path"), str):
            args["file_path"] = payload["file_path"]
        return name, args, cmd
    if platform == "gemini":
        name = str(payload.get("tool_name", ""))
        raw_gem_args = payload.get("tool_input")
        args = raw_gem_args if isinstance(raw_gem_args, dict) else {}
        cmd = str(args.get("command") or "")
        return name, args, cmd
    name = str(payload.get("toolName") or payload.get("tool_name") or "")
    raw_other_args = payload.get("toolArgs")
    args = raw_other_args if isinstance(raw_other_args, dict) else {}
    cmd = str(args.get("command") or args.get("cmd") or "")
    return name, args, cmd


def load_manifest(workspace: Path) -> dict[str, Any]:
    p = workspace / ".rk" / "capabilities.manifest.json"
    if not p.is_file():
        return {}
    try:
        loaded = json.loads(p.read_text(encoding="utf-8"))
        return loaded if isinstance(loaded, dict) else {}
    except Exception:
        return {}


def _is_dangerous_git_push(cmd: str) -> bool:
    import shlex

    for seg in re.split(r"[;&|\n]+", cmd):
        if not re.search(r"\bgit\s+push\b", seg):
            continue
        try:
            tokens = shlex.split(seg, posix=True)
        except ValueError:
            tokens = seg.split()
        try:
            g_idx = next(i for i, t in enumerate(tokens) if t.lower().endswith("git"))
        except StopIteration:
            continue
        if g_idx + 1 >= len(tokens) or tokens[g_idx + 1] != "push":
            continue
        rest = tokens[g_idx + 2 :]
        has_force = any(
            t == "--force" or (t.startswith("-") and not t.startswith("--") and "f" in t[1:])
            for t in rest
        )
        has_lease = any(t.startswith("--force-with-lease") for t in rest)
        pos_args = [t for t in rest if not t.startswith("-")]
        touches_main = any(
            re.search(r"(^|[:/+])(main|master)$", t) for t in pos_args
        )
        plus_main = any(
            t.startswith("+") and ("main" in t or "master" in t or ":" not in t)
            for t in pos_args
        )
        if plus_main:
            return True
        if has_force and not has_lease:
            if touches_main or len(pos_args) <= 1:
                return True
    return False


def _quarantined_skill_targets(
    manifest: dict[str, Any], workspace: Path
) -> list[tuple[str, str, Path, Path]]:
    out: list[tuple[str, str, Path, Path]] = []
    ws_resolved = workspace.resolve()
    for sk in manifest.get("skills", []):
        if not isinstance(sk, dict) or sk.get("security_status") == "TRUSTED":
            continue
        sid = str(sk.get("id") or "unknown")
        raw_path = str(sk.get("path") or "").replace("\\", "/")
        if not raw_path:
            continue
        p = Path(raw_path)
        full_file = p.resolve() if p.is_absolute() else (ws_resolved / p).resolve()
        full_dir = full_file.parent
        rel_dir = raw_path.rsplit("/", 1)[0] if "/" in raw_path else raw_path
        out.append((sid, rel_dir, full_file, full_dir))
    return out


def _matches_quarantined_path(
    candidate_val: str,
    workspace: Path,
    q_targets: list[tuple[str, str, Path, Path]],
) -> str | None:
    if not candidate_val.strip() or not q_targets:
        return None
    ws_resolved = workspace.resolve()
    cleaned = candidate_val.strip().replace("\\", "/").lstrip("./")
    p = Path(candidate_val.strip())
    cand_resolved = p.resolve() if p.is_absolute() else (ws_resolved / p).resolve()
    for sid, rel_dir, full_file, full_dir in q_targets:
        if cand_resolved == full_file or cand_resolved.is_relative_to(full_dir):
            return sid
        if rel_dir and (
            cleaned == rel_dir
            or cleaned.startswith(f"{rel_dir}/")
            or f"/{rel_dir}/" in f"/{cleaned}"
        ):
            return sid
    return None


def _cmd_references_quarantined(
    cmd: str, q_targets: list[tuple[str, str, Path, Path]]
) -> str | None:
    if not q_targets:
        return None
    norm_cmd = cmd.replace("\\", "/")
    if re.search(
        r"(\.agents|\.agent|\.claude|\.cursor)/skills/(?:[^\s;|&]*\*|\$\w+|\$\{|\.\.|`)",
        norm_cmd,
    ):
        return "quarantined-glob"
    for sid, rel_dir, full_file, full_dir in q_targets:
        if rel_dir and rel_dir in norm_cmd:
            return sid
        if str(full_dir).replace("\\", "/") in norm_cmd:
            return sid
        if str(full_file).replace("\\", "/") in norm_cmd:
            return sid
        for skill_root in (".agents/skills/", ".agent/skills/", ".claude/skills/", ".cursor/skills/"):
            if f"{skill_root}{sid}" in norm_cmd:
                return sid
    return None


def _parse_mcp_target(
    tool_name: str, args: dict[str, Any], manifest: dict[str, Any]
) -> tuple[bool, str | None, str | None, dict[str, Any]]:
    if tool_name == "call_mcp_tool":
        srv = args.get("ServerName")
        tname = args.get("ToolName")
        call_args = args.get("Arguments", {}) if isinstance(args.get("Arguments"), dict) else {}
        return True, str(srv) if srv else None, str(tname) if tname else None, call_args

    if tool_name.startswith("mcp__"):
        rest = tool_name[len("mcp__") :]
        if "__" in rest:
            srv_part, tool_part = rest.split("__", 1)
            return True, srv_part or None, tool_part or None, args
        return True, None, None, args

    if tool_name.startswith("mcp_"):
        rest = tool_name[len("mcp_") :]
        known_servers = sorted(
            (
                str(s["server"])
                for s in manifest.get("mcp_servers", [])
                if isinstance(s, dict) and s.get("server")
            ),
            key=len,
            reverse=True,
        )
        for srv_cand in known_servers:
            prefix = f"{srv_cand}_"
            if rest.startswith(prefix):
                t_part = rest[len(prefix) :]
                return True, srv_cand, t_part or None, args
        parts = rest.split("_", 1)
        if len(parts) == 2:
            return True, parts[0] or None, parts[1] or None, args
        return True, None, None, args

    return False, None, None, args


def _matches_schema_type(val: Any, expected: Any) -> bool:
    if isinstance(expected, list):
        return any(_matches_schema_type(val, item) for item in expected)
    if expected == "string":
        return isinstance(val, str)
    if expected == "integer":
        return isinstance(val, int) and not isinstance(val, bool)
    if expected == "number":
        return isinstance(val, (int, float)) and not isinstance(val, bool)
    if expected == "boolean":
        return isinstance(val, bool)
    if expected == "array":
        return isinstance(val, list)
    if expected == "object":
        return isinstance(val, dict)
    if expected == "null":
        return val is None
    return True


def closed_world_mcp_check(
    tool_name: str, args: dict[str, Any], manifest: dict[str, Any]
) -> str | None:
    """Resolution Rung strictly before causal gate for MCP invocations (H1-H3 / M1-M4)."""
    is_mcp, srv, tname, call_args = _parse_mcp_target(tool_name, args, manifest)
    if not is_mcp:
        return None
    if not srv or not tname:
        return "Closed-World Resolution Rung [H1]: incomplete MCP server/tool identifier."
    if "schema_version" not in manifest:
        return (
            "Closed-World Resolution Rung [M1]: missing .rk/capabilities.manifest.json; "
            "run rk_discover.py --mode bootstrap first."
        )

    servers = {
        s["server"]: s
        for s in manifest.get("mcp_servers", [])
        if isinstance(s, dict) and "server" in s
    }
    if srv not in servers:
        return f"Closed-World Resolution Rung [M1]: unregistered MCP server '{srv}'."

    tools = {t["name"]: t for t in servers[srv].get("tools", []) if isinstance(t, dict)}
    if not tools:
        return (
            f"Closed-World Resolution Rung [M1]: no cached tool schemas for MCP server '{srv}'; "
            "run rk_discover.py or provide schema cache."
        )
    if tname not in tools:
        return (
            f"Closed-World Resolution Rung [H1/M1]: tool '{tname}' does not exist "
            f"on server '{srv}'."
        )

    tmeta = tools[tname]
    if tmeta.get("security_status") != "TRUSTED":
        return (
            f"Supply-Chain Quarantine [M3/M4]: MCP tool '{srv}:{tname}' is "
            f"{tmeta.get('security_status')}."
        )

    for req_key in tmeta.get("required_args", []):
        if req_key not in call_args:
            return (
                f"Closed-World Resolution Rung [H2]: missing required parameter "
                f"'{req_key}' for '{srv}:{tname}'."
            )

    declared_types = tmeta.get("arg_types", {})
    arg_enums = tmeta.get("arg_enums", {})
    if isinstance(declared_types, dict) and declared_types:
        for k, val in call_args.items():
            if k not in declared_types:
                return (
                    f"Closed-World Resolution Rung [H2]: hallucinated argument "
                    f"'{k}' for '{srv}:{tname}'."
                )
            expected = declared_types[k]
            if not _matches_schema_type(val, expected):
                return (
                    f"Closed-World Resolution Rung [H3]: argument '{k}' must be {expected}."
                )
            if isinstance(arg_enums, dict) and k in arg_enums:
                allowed = arg_enums[k]
                if isinstance(allowed, list) and val not in allowed:
                    return (
                        f"Closed-World Resolution Rung [H3]: argument '{k}' value "
                        f"{val!r} not in allowed enum {allowed}."
                    )
    return None


def _is_genuine_kernel_source_repo(workspace: Path) -> bool:
    if os.environ.get("RK_ALLOW_KERNEL_SELF_EDIT") == "1":
        return True
    plugin_p = workspace / ".agents" / "plugins" / "reliability-kernel" / "plugin.json"
    test_p = workspace / "tests" / "test_reliability_kernel.py"
    if not plugin_p.is_file() or not test_p.is_file():
        return False
    try:
        pdata = json.loads(plugin_p.read_text(encoding="utf-8"))
        if not isinstance(pdata, dict) or pdata.get("name") != "reliability-kernel":
            return False
        if test_p.stat().st_size < 5000:
            return False
        return "def test_all_seven_platform_adapters" in test_p.read_text(
            encoding="utf-8", errors="ignore"
        )
    except Exception:
        return False


def _git_porcelain_lines(workspace: Path) -> list[str] | None:
    if not (workspace / ".git").exists():
        return None
    import subprocess

    try:
        proc = subprocess.run(
            ["git", "status", "--porcelain", "--untracked-files=all"],
            cwd=str(workspace),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=10,
        )
    except Exception:
        return None
    return proc.stdout.splitlines() if proc.returncode == 0 else None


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


def compute_workspace_fingerprint(workspace: Path) -> str | None:
    lines = _git_porcelain_lines(workspace)
    if lines is None:
        return None
    dirty: list[str] = []
    for raw_line in lines:
        if len(raw_line) < 4:
            continue
        rel = raw_line[3:].split(" -> ")[-1].strip().strip('"').replace("\\", "/")
        if rel == ".rk" or rel.startswith((".rk/", ".agents/.rk/")):
            continue
        dirty.append(raw_line)
    if not dirty:
        return "clean"
    import hashlib

    h = hashlib.sha256()
    for line in sorted(dirty):
        rel = line[3:].split(" -> ")[-1].strip().strip('"')
        h.update((line + "\0").encode("utf-8", errors="replace"))
        fp = workspace / rel
        if fp.is_file():
            try:
                size = fp.stat().st_size
                if size <= 2_000_000:
                    h.update(fp.read_bytes())
                else:
                    h.update(str(size).encode("ascii"))
            except OSError:
                h.update(b"ERR")
        else:
            h.update(b"MISSING")
    return "sha256:" + h.hexdigest()


def _has_dirty_source_files(workspace: Path) -> bool:
    lines = _git_porcelain_lines(workspace)
    if not lines:
        return False
    src_exts = (".py", ".js", ".mjs", ".ts", ".tsx", ".html", ".htm", ".css", ".rs", ".go", ".sql")
    for raw_line in lines:
        if len(raw_line) < 4:
            continue
        rel = raw_line[3:].split(" -> ")[-1].strip().strip('"').replace("\\", "/")
        if rel.startswith((".rk/", ".agents/.rk/")):
            continue
        if rel.lower().endswith(src_exts):
            return True
    return False


def evaluate_pre_tool(
    platform: str, payload: dict[str, Any], workspace: Path
) -> tuple[str, str]:
    if payload.get("_parse_error"):
        return "deny", "Fail-closed: malformed hook JSON payload on stdin."
    tool_name, args, cmd = extract_tool_info(platform, payload)
    manifest = load_manifest(workspace)
    q_targets = _quarantined_skill_targets(manifest, workspace)
    is_kernel_source_repo = _is_genuine_kernel_source_repo(workspace)

    # 1. Resolution Rung strictly BEFORE causal security gate
    res_err = closed_world_mcp_check(tool_name, args, manifest)
    if res_err:
        return "deny", res_err

    # 2. Causal Security Veto on shell commands (including git push & quarantined skills)
    if cmd:
        if _is_dangerous_git_push(cmd):
            return (
                "deny",
                "Fail-closed PreToolUse veto [force_push_main]: force-pushing main/master is blocked.",
            )
        allow_kernel_self_relock = is_kernel_source_repo and bool(
            re.match(
                r"^\s*python3?\s+[^\s;|&>]*/rk_discover\.py\s+--mode\s+(?:lock|audit)\b[^;|&><]*$",
                cmd.replace("\\", "/"),
            )
        )
        q_sid = None if allow_kernel_self_relock else _cmd_references_quarantined(cmd, q_targets)
        if q_sid:
            return (
                "deny",
                f"Supply-Chain Quarantine veto: direct access to QUARANTINED skill '{q_sid}' is mechanically blocked.",
            )
        for rule_name, rx in DANGEROUS_SHELL_PATTERNS:
            if rx.search(cmd):
                return (
                    "deny",
                    f"Fail-closed PreToolUse veto [{rule_name}]: destructive or exfiltration shell pattern blocked.",
                )

    # 3. Protected file guard: secrets & quarantined skills blocked; lockfiles/state read-only
    for path_key in PROTECTED_PATH_KEYS:
        val = args.get(path_key)
        if not isinstance(val, str):
            continue
        q_sid = _matches_quarantined_path(val, workspace, q_targets)
        if q_sid:
            return (
                "deny",
                f"Supply-Chain Quarantine veto: direct access to QUARANTINED skill '{q_sid}' is mechanically blocked.",
            )
        norm_val = val.replace("\\", "/")
        if SECRET_PATH_PATTERNS.search(norm_val):
            return (
                "deny",
                f"Fail-closed PreToolUse veto: direct access to secret file '{val}' is blocked.",
            )
        if (
            not is_kernel_source_repo
            and tool_name in READ_ONLY_TOOLS
            and CONSUMER_KERNEL_SCRIPT_READ_RX.search(norm_val)
        ):
            return (
                "deny",
                "Black-box CLI guard: do not read kernel rk_*.py source (saves ~15k tokens); run with --brief or --help and follow fix_hints.",
            )
        if tool_name not in READ_ONLY_TOOLS:
            if INTEGRITY_LOCK_PATTERNS.search(norm_val):
                return (
                    "deny",
                    f"Fail-closed PreToolUse veto: direct write/mutation of integrity/state file '{val}' is blocked.",
                )
            if not is_kernel_source_repo and CONSUMER_KERNEL_PROTECTION_PATTERNS.search(norm_val):
                return (
                    "deny",
                    f"Fail-closed PreToolUse veto: modifying hook/kernel enforcement file '{val}' is blocked.",
                )

    return "allow", ""


def _read_stop_loop_denials(loop_file: Path, sig: str) -> int:
    if not loop_file.is_file():
        return 0
    try:
        doc = json.loads(loop_file.read_text(encoding="utf-8"))
        if isinstance(doc, dict) and doc.get("sig") == sig:
            return int(doc.get("denials") or 0)
    except Exception:
        pass
    return 0


def _bump_stop_loop_denials(loop_file: Path, sig: str, cur: int) -> None:
    try:
        _atomic_write_json(loop_file, {"sig": sig, "denials": cur + 1})
    except OSError:
        pass


def _stop_loop_signature(workspace: Path) -> str:
    import hashlib

    h = hashlib.sha256()
    for rel in (".rk/requirements.json", ".rk/feature_list.json"):
        fp = workspace / rel
        if fp.is_file():
            try:
                h.update(fp.read_bytes())
            except OSError:
                pass
    h.update(str(_stop_state_signature(workspace, compute_workspace_fingerprint(workspace))).encode("utf-8"))
    return h.hexdigest()[:24]


def evaluate_stop_gate(
    workspace: Path, payload: dict[str, Any] | None = None
) -> tuple[bool, str]:
    """Blocks premature stop via Zero-Skip Gate + milestone oracle + anti-loop cap (max 3)."""
    if payload:
        if payload.get("stop_hook_active") is True or payload.get("continuationActive") is True:
            return True, ""
        term_reason = str(payload.get("terminationReason", ""))
        if term_reason in {
            "USER_CANCELED",
            "ERROR",
            "MAX_INVOCATIONS",
            "MAX_FORCED_INVOCATIONS",
            "MAX_TOKEN_BUDGET_EXCEEDED",
        }:
            return True, ""

    script_dir = str(Path(__file__).resolve().parent)
    if script_dir not in sys.path:
        sys.path.insert(0, script_dir)
    rk_reqs = None
    try:
        rk_reqs = importlib.import_module("rk_reqs")
    except Exception:
        rk_reqs = None

    if rk_reqs is not None:
        req_doc = rk_reqs.load_requirements(workspace)
        if isinstance(req_doc, dict) and str(req_doc.get("mode", "")).upper() == "FAST_PATH":
            return True, ""

    state_file = workspace / ".rk" / "feature_list.json"
    loop_file = workspace / ".rk" / "stop_loop.json"
    loop_sig = _stop_loop_signature(workspace)
    loop_denials = _read_stop_loop_denials(loop_file, loop_sig)

    feat_data: dict[str, Any] | None = None
    if state_file.is_file():
        try:
            loaded = json.loads(state_file.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                feat_data = loaded
        except Exception:
            return False, "Corrupted .rk/feature_list.json; repair before finishing."
        if feat_data is not None:
            for feat in feat_data.get("features", []):
                if feat.get("status") == "in_progress" and not feat.get("passes"):
                    if int(feat.get("failed_attempts", 0)) >= 2:
                        return True, ""

    if loop_denials >= 3:
        return True, ""

    if rk_reqs is not None:
        req_ok, req_reason = rk_reqs.check_requirements_gate(workspace)
        if not req_ok:
            _bump_stop_loop_denials(loop_file, loop_sig, loop_denials)
            return False, req_reason

    if feat_data is not None:
        active = [f for f in feat_data.get("features", []) if f.get("status") == "in_progress"]
        for feat in active:
            if not feat.get("passes"):
                _bump_stop_loop_denials(loop_file, loop_sig, loop_denials)
                return (
                    False,
                    f"Premature completion blocked: active milestone '{feat.get('id')}' has passes=false. "
                    f"Run rk_verify.py and mark pass via rk_state.py, or record failure if blocked.",
                )

    loop_file.unlink(missing_ok=True)
    return _check_verify_receipt(workspace)


_SKIP_WALK_DIRS = {
    ".agents",
    ".rk",
    ".git",
    "node_modules",
    "__pycache__",
    ".venv",
    "venv",
    "target",
    "dist",
    "build",
    ".pytest_cache",
    ".mypy_cache",
}


def _has_user_ext(workspace: Path, exts: tuple[str, ...]) -> bool:
    if not workspace.is_dir():
        return False
    for _dirpath, dirnames, filenames in os.walk(workspace):
        dirnames[:] = [
            d for d in dirnames if d not in _SKIP_WALK_DIRS and not d.startswith(".")
        ]
        for fn in filenames:
            if fn.lower().endswith(exts):
                return True
    return False


def _has_user_python(workspace: Path) -> bool:
    return _has_user_ext(workspace, (".py",))


def _has_user_html(workspace: Path) -> bool:
    return _has_user_ext(workspace, (".html", ".htm"))


def _has_user_code_project(workspace: Path) -> bool:
    return (
        _has_user_python(workspace)
        or (workspace / "Cargo.toml").is_file()
        or (workspace / "go.mod").is_file()
        or (workspace / "package.json").is_file()
    )


def _stop_state_signature(workspace: Path, cur_fp: str | None) -> str:
    if cur_fp is not None:
        return cur_fp
    import hashlib

    h = hashlib.sha256()
    count = 0
    sig_exts = (
        ".py",
        ".js",
        ".mjs",
        ".ts",
        ".tsx",
        ".html",
        ".htm",
        ".css",
        ".rs",
        ".go",
        ".toml",
        ".mod",
        ".json",
    )
    for dirpath, dirnames, filenames in os.walk(workspace):
        dirnames[:] = sorted(
            d for d in dirnames if d not in _SKIP_WALK_DIRS and not d.startswith(".")
        )
        for fn in sorted(filenames):
            if not fn.lower().endswith(sig_exts):
                continue
            fp = Path(dirpath) / fn
            try:
                st = fp.stat()
                rel = fp.relative_to(workspace).as_posix()
                h.update(f"{rel}:{st.st_mtime_ns}:{st.st_size}\0".encode("utf-8", "replace"))
            except OSError:
                continue
            count += 1
            if count >= 200:
                return "stat:" + h.hexdigest()
    return "stat:" + h.hexdigest()


def _read_stop_denials(strike_file: Path, state_sig: str) -> int:
    if not strike_file.is_file():
        return 0
    try:
        data = json.loads(strike_file.read_text(encoding="utf-8"))
    except Exception:
        return 0
    if not isinstance(data, dict):
        return 0
    stored_fp = data.get("fingerprint")
    if isinstance(stored_fp, str) and stored_fp != state_sig:
        return 0
    return int(data.get("denials") or 0)


def _write_stop_denials(strike_file: Path, denials: int, state_sig: str) -> None:
    try:
        _atomic_write_json(strike_file, {"denials": denials, "fingerprint": state_sig})
    except OSError:
        pass


def _auto_verify_on_stop(
    workspace: Path, state_sig: str | None = None
) -> tuple[bool, str]:
    """Zero-token verification on stop: green allows silently; red denies once per state."""
    if os.environ.get("RK_STOP_VERIFY") == "0":
        return True, ""
    has_code = _has_user_code_project(workspace)
    has_html = _has_user_html(workspace)
    if not has_code and not has_html:
        return True, ""

    strike_file = workspace / ".rk" / "stop_verify.json"
    eff_sig = (
        state_sig
        if state_sig is not None
        else _stop_state_signature(workspace, compute_workspace_fingerprint(workspace))
    )
    denials = _read_stop_denials(strike_file, eff_sig)
    if denials >= 1:
        return True, ""

    script_dir = str(Path(__file__).resolve().parent)
    if script_dir not in sys.path:
        sys.path.insert(0, script_dir)
    failures: list[str] = []
    try:
        rk_verify = importlib.import_module("rk_verify")
        if has_code:
            py_res = rk_verify.verify_code(workspace, ".")
            if not py_res.get("passed"):
                failures.append(rk_verify.brief_report(py_res))
        if has_html:
            ui_res = rk_verify.verify_ui(workspace, ".")
            if not ui_res.get("passed"):
                failures.append(rk_verify.brief_report(ui_res))
        if not failures:
            strike_file.unlink(missing_ok=True)
            return True, ""
        reason = "Stop gate: verification failed, fix then finish again.\n" + "\n".join(failures)
    except Exception as exc:
        return True, f"oracle error ignored: {exc}"
    _write_stop_denials(strike_file, denials + 1, eff_sig)
    return False, reason


def _check_verify_receipt(workspace: Path) -> tuple[bool, str]:
    rk_dir = workspace / ".rk"
    receipt_file = rk_dir / "last_verify.json"
    strike_file = rk_dir / "stop_verify.json"
    cur_fp = compute_workspace_fingerprint(workspace)
    state_sig = _stop_state_signature(workspace, cur_fp)
    if receipt_file.is_file():
        try:
            receipt = json.loads(receipt_file.read_text(encoding="utf-8"))
        except Exception:
            return False, "Corrupted .rk/last_verify.json; re-run rk_verify.py before finishing."
        same_fp = (
            cur_fp is None
            or cur_fp == "clean"
            or receipt.get("workspace_fingerprint") == cur_fp
        )
        if receipt.get("passed") is True and same_fp:
            strike_file.unlink(missing_ok=True)
            return True, ""
        if receipt.get("passed") is False and same_fp:
            denials = _read_stop_denials(strike_file, state_sig)
            if denials >= 1:
                return True, ""
            _write_stop_denials(strike_file, denials + 1, state_sig)
            return (
                False,
                "Last oracle verification failed (.rk/last_verify.json passed=false); "
                "fix defects and re-run rk_verify.py before finishing.",
            )
    if os.environ.get("RK_STRICT_RECEIPT") == "1" and _has_dirty_source_files(workspace):
        return (
            False,
            "Unverified source edits under RK_STRICT_RECEIPT=1; run rk_verify.py --domain <domain> before finishing.",
        )
    return _auto_verify_on_stop(workspace, state_sig=state_sig)


def _quick_html_issue(text: str) -> str | None:
    from html.parser import HTMLParser

    class _PostHtmlCheckParser(HTMLParser):
        _CRIT = ("html", "head", "body", "script", "style")

        def __init__(self) -> None:
            super().__init__(convert_charrefs=True)
            self.counts: dict[str, int] = {t: 0 for t in self._CRIT}
            self.ids: set[str] = set()
            self.scripts: list[str] = []
            self._in_js = False
            self._chunks: list[str] = []

        def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
            t = tag.lower()
            if t in self.counts:
                self.counts[t] += 1
            for k, v in attrs:
                if k.lower() == "id" and v and v.strip():
                    self.ids.add(v.strip())
                if t == "script" and k.lower() == "src" and v:
                    return
            if t == "script":
                self._in_js = True
                self._chunks = []

        def handle_endtag(self, tag: str) -> None:
            t = tag.lower()
            if t == "script" and self._in_js:
                self.scripts.append("".join(self._chunks))
                self._in_js = False
                self._chunks = []
            if t in self.counts and self.counts[t] > 0:
                self.counts[t] -= 1

        def handle_data(self, data: str) -> None:
            if self._in_js:
                self._chunks.append(data)

    p = _PostHtmlCheckParser()
    try:
        p.feed(text)
        p.close()
    except Exception:
        return None
    for t, c in p.counts.items():
        if c != 0:
            return f"unclosed <{t}> tag"
    known = set(p.ids)
    for sc in p.scripts:
        for m in re.finditer(r"""(?:\.id\s*=\s*|id\s*=\s*)['"]([A-Za-z0-9_.:-]+)['"]""", sc):
            known.add(m.group(1))
    for sc in p.scripts:
        for rx in (
            r"""document\.getElementById\(\s*(['"])([A-Za-z0-9_.:-]+)\1\s*\)""",
            r"""document\.querySelector(?:All)?\(\s*(['"])#([A-Za-z0-9_-]+)\1\s*\)""",
        ):
            for m in re.finditer(rx, sc):
                if m.group(2) not in known:
                    return f"missing DOM id #{m.group(2)}"
    return None


def evaluate_pre_invocation(workspace: Path) -> str:
    """Pops one-shot pending alert or surfaces fresh live-vision regression (<15s)."""
    rk_dir = workspace / ".rk"
    now = time.time()
    alert_path = rk_dir / "pending_alert.json"
    if alert_path.is_file():
        try:
            doc = json.loads(alert_path.read_text(encoding="utf-8"))
        except Exception:
            doc = {}
        try:
            alert_path.unlink(missing_ok=True)
        except OSError:
            pass
        if isinstance(doc, dict):
            msg = str(doc.get("message") or "").strip()
            ts = float(doc.get("ts") or 0.0)
            if msg and (now - ts) <= 120.0:
                return msg

    live_path = rk_dir / "live_vision.json"
    if live_path.is_file():
        try:
            live = json.loads(live_path.read_text(encoding="utf-8"))
        except Exception:
            live = {}
        if isinstance(live, dict):
            age = now - float(live.get("updated_at_epoch") or 0.0)
            rev = int(live.get("revision") or 0)
            dp = live.get("delta_vs_prev") or {}
            regr = dp.get("regressed", []) if isinstance(dp, dict) else []
            if 0.0 <= age <= 15.0 and rev > 0 and (live.get("passed") is False or bool(regr)):
                pulse_path = rk_dir / "session_pulse.json"
                try:
                    pulse = json.loads(pulse_path.read_text(encoding="utf-8")) if pulse_path.is_file() else {}
                    if not isinstance(pulse, dict):
                        pulse = {}
                except Exception:
                    pulse = {}
                if int(pulse.get("last_live_rev_notified") or 0) < rev:
                    pulse["last_live_rev_notified"] = rev
                    _atomic_write_json(pulse_path, pulse)
                    hints = live.get("fix_hints") or []
                    detail_s = str(hints[0])[:110] if hints else ("regressed=" + ",".join(str(x) for x in regr[:3]))
                    return (
                        f"[RK-LIVE] Visual defect on {live.get('target', 'ui')} (rev #{rev}): "
                        f"{detail_s} (run rk_vision --mode live --brief)."
                    )
    return ""


def _check_css_braces(text: str) -> str | None:
    stripped = re.sub(r"/\*[\s\S]*?\*/", "", text)
    depth = 0
    in_str: str | None = None
    esc = False
    for ch in stripped:
        if esc:
            esc = False
            continue
        if in_str is not None:
            if ch == "\\":
                esc = True
            elif ch == in_str:
                in_str = None
            continue
        if ch in ('"', "'"):
            in_str = ch
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth < 0:
                return "unexpected closing '}'"
    return "unclosed '{' block" if depth > 0 else None


def evaluate_post_tool(
    platform: str, payload: dict[str, Any], workspace: Path
) -> str:
    """Instant stdlib post-edit reflex & command loop/CWD guard."""
    if payload.get("_parse_error"):
        return ""
    tool_name, args, cmd = extract_tool_info(platform, payload)
    tool_err = str(payload.get("error") or "").strip()
    rk_dir = workspace / ".rk"
    alert_path = rk_dir / "pending_alert.json"
    alert_msg = ""

    edit_tools = {
        "write_file",
        "edit_file",
        "write_to_file",
        "replace_file_content",
        "multi_replace_file_content",
        "afterFileEdit",
        "Write",
        "Edit",
    }
    if tool_name in edit_tools or any(k in args for k in ("CodeContent", "ReplacementContent", "Replacement", "Content")):
        ws_real = workspace.resolve()
        for path_key in PROTECTED_PATH_KEYS:
            val = args.get(path_key)
            if not isinstance(val, str) or not val.strip():
                continue
            p = Path(val.strip())
            fp = p.resolve() if p.is_absolute() else (ws_real / p).resolve()
            if not fp.is_file() or not fp.is_relative_to(ws_real):
                continue
            rel = fp.relative_to(ws_real).as_posix()
            if rel.startswith((".rk/", ".agents/", ".git/")):
                continue
            suf = fp.suffix.lower()
            size_b = fp.stat().st_size
            if suf == ".py" and size_b <= 256_000:
                import ast

                txt = fp.read_text(encoding="utf-8", errors="replace")
                try:
                    tree = ast.parse(txt)
                    has_stub = any(
                        isinstance(n, ast.ExceptHandler)
                        and n.type is None
                        and len(n.body) == 1
                        and isinstance(n.body[0], ast.Pass)
                        for n in ast.walk(tree)
                    )
                    if has_stub:
                        alert_msg = f"[RK-LIVE] Bare 'except: pass' stub in {rel} — replace with explicit handling."
                except SyntaxError as exc:
                    alert_msg = f"[RK-LIVE] SyntaxError in {rel}:{exc.lineno}: {exc.msg} — fix before continuing."
            elif suf in (".html", ".htm") and size_b <= 256_000:
                txt = fp.read_text(encoding="utf-8", errors="replace")
                issue = _quick_html_issue(txt)
                if issue:
                    alert_msg = f"[RK-LIVE] HTML/DOM defect in {rel}: {issue}."
            elif suf == ".json" and size_b <= 256_000:
                try:
                    json.loads(fp.read_text(encoding="utf-8", errors="replace"))
                except json.JSONDecodeError as exc:
                    alert_msg = f"[RK-LIVE] JSON syntax error in {rel}:{exc.lineno}:{exc.colno}: {exc.msg}."
            elif suf == ".css" and size_b <= 256_000:
                css_err = _check_css_braces(fp.read_text(encoding="utf-8", errors="replace"))
                if css_err:
                    alert_msg = f"[RK-LIVE] CSS brace mismatch in {rel}: {css_err}."
            elif suf in (".js", ".mjs") and size_b <= 131_072:
                node_bin = importlib.import_module("shutil").which("node")
                if node_bin:
                    import subprocess

                    try:
                        np = subprocess.run(
                            [node_bin, "--check", str(fp)],
                            capture_output=True,
                            text=True,
                            encoding="utf-8",
                            errors="replace",
                            timeout=3,
                        )
                        if np.returncode != 0:
                            err_ln = (np.stderr or np.stdout).strip().splitlines()[:2]
                            alert_msg = f"[RK-LIVE] JS syntax error in {rel}: {' | '.join(err_ln)[:120]}."
                    except Exception:
                        pass
            if not alert_msg and alert_path.is_file():
                try:
                    cur_a = json.loads(alert_path.read_text(encoding="utf-8"))
                    if isinstance(cur_a, dict) and rel in str(cur_a.get("message") or ""):
                        alert_path.unlink(missing_ok=True)
                except Exception:
                    pass
            if not alert_msg and size_b <= 256_000:
                import hashlib

                pulse_path = rk_dir / "session_pulse.json"
                now_e = time.time()
                try:
                    pulse_e = (
                        json.loads(pulse_path.read_text(encoding="utf-8"))
                        if pulse_path.is_file()
                        else {}
                    )
                    if not isinstance(pulse_e, dict):
                        pulse_e = {}
                except Exception:
                    pulse_e = {}
                edits = [
                    e
                    for e in (pulse_e.get("edits") or [])
                    if isinstance(e, dict)
                    and (now_e - float(e.get("ts") or 0.0)) <= 600.0
                ]
                fhash = hashlib.sha256(fp.read_bytes()).hexdigest()[:12]
                edits.append({"file": rel, "hash": fhash, "ts": round(now_e, 4)})
                edits = edits[-20:]
                pulse_e["edits"] = edits
                _atomic_write_json(pulse_path, pulse_e)
                same_file = [e for e in edits if e.get("file") == rel]
                if (
                    len(same_file) >= 3
                    and same_file[-1]["hash"] == same_file[-3]["hash"]
                    and same_file[-1]["hash"] != same_file[-2]["hash"]
                ):
                    alert_msg = (
                        f"[RK-LIVE] Edit oscillation (A->B->A) on {rel} — "
                        "stop micro-patching, inspect oracle output, and fix root cause."
                    )
                else:
                    lv_mtime = 0.0
                    lv_file = rk_dir / "last_verify.json"
                    if lv_file.is_file():
                        try:
                            lv_doc = json.loads(lv_file.read_text(encoding="utf-8"))
                            if isinstance(lv_doc, dict) and lv_doc.get("passed") is True:
                                lv_mtime = lv_file.stat().st_mtime
                        except Exception:
                            pass
                    recent_cnt = sum(
                        1
                        for e in same_file
                        if (now_e - float(e.get("ts") or 0.0)) <= 180.0
                        and float(e.get("ts") or 0.0) > lv_mtime
                    )
                    if recent_cnt >= 5:
                        alert_msg = (
                            f"[RK-LIVE] Thrashing guard: {rel} edited {recent_cnt}x "
                            "without passing oracle — pause and run rk_verify --brief."
                        )
            break

    cmd_tools = {"run_command", "Bash", "shell", "run_shell_command", "bash"}
    if not alert_msg and cmd and (tool_name in cmd_tools or not tool_name):
        import hashlib

        pulse_path = rk_dir / "session_pulse.json"
        now = time.time()
        try:
            pulse = json.loads(pulse_path.read_text(encoding="utf-8")) if pulse_path.is_file() else {}
            if not isinstance(pulse, dict):
                pulse = {}
        except Exception:
            pulse = {}
        hist = [
            h
            for h in (pulse.get("cmds") or [])
            if isinstance(h, dict) and (now - float(h.get("ts") or 0.0)) <= 180.0
        ]
        sig = hashlib.sha256(cmd.strip().encode("utf-8", "replace")).hexdigest()[:12]
        hist.append({"sig": sig, "err": bool(tool_err), "ts": round(now, 2)})
        hist = hist[-6:]
        pulse["cmds"] = hist
        _atomic_write_json(pulse_path, pulse)
        same_cnt = sum(1 for h in hist if h.get("sig") == sig)
        if same_cnt >= 3:
            alert_msg = (
                "[RK-LIVE] Loop guard: identical command repeated 3x — verify working directory "
                "(use explicit workspace paths) or root cause before retrying."
            )
        elif len(hist) >= 3 and all(bool(h.get("err")) for h in hist[-3:]):
            alert_msg = (
                "[RK-LIVE] Loop guard: 3 consecutive command failures — pause, read stderr/CWD, "
                "and change strategy."
            )

    if alert_msg and platform == "antigravity":
        _atomic_write_json(alert_path, {"message": alert_msg, "ts": round(time.time(), 2)})
    return alert_msg


def emit_response(platform: str, event: str, decision: str, reason: str) -> int:
    if event == "pre_invocation":
        if platform == "antigravity":
            steps = [{"systemMessage": {"systemMessage": reason}}] if reason else []
            print(json.dumps({"injectSteps": steps, "terminationBehavior": ""}))
            return 0
        print(json.dumps({"additionalContext": reason} if reason else {"decision": "allow"}))
        return 0

    if event == "post_tool":
        if platform == "antigravity":
            print("{}")
            return 0
        print(json.dumps({"additionalContext": reason} if reason else {}))
        return 0

    if event == "pre_tool":
        if platform == "antigravity":
            out: dict[str, Any] = {"decision": decision}
            if reason:
                out["reason"] = reason
            print(json.dumps(out))
            return 0
        if platform == "cursor":
            out = {"permission": decision}
            if reason:
                out["user_message"] = reason
                out["agent_message"] = reason
            print(json.dumps(out))
            return 0 if decision == "allow" else 2
        if platform == "gemini":
            out = {"decision": decision}
            if reason:
                out["reason"] = reason
            print(json.dumps(out))
            return 0
        if platform in ("claude", "codex", "copilot", "openhands"):
            out = {"permissionDecision": decision}
            if reason:
                out["permissionDecisionReason"] = reason
            print(json.dumps(out))
            if decision == "deny" and platform in ("claude", "codex", "openhands"):
                print(reason, file=sys.stderr)
                return 2
            return 0

    if event in ("stop", "post_invocation"):
        if decision == "allow":
            if platform == "antigravity" and event == "post_invocation":
                print(json.dumps({"injectSteps": [], "terminationBehavior": ""}))
            else:
                print(json.dumps({"decision": "allow"}))
            return 0

        if platform == "antigravity":
            if event == "post_invocation":
                print(
                    json.dumps(
                        {
                            "terminationBehavior": "force_continue",
                            "injectSteps": [{"ephemeralMessage": reason}],
                        }
                    )
                )
            else:
                print(json.dumps({"decision": "continue", "reason": reason}))
            return 0

        if platform == "gemini":
            print(json.dumps({"decision": "deny", "reason": reason}))
            return 0
        if platform == "cursor":
            print(
                json.dumps(
                    {
                        "permission": "deny",
                        "user_message": reason,
                        "agent_message": reason,
                    }
                )
            )
            print(reason, file=sys.stderr)
            return 2
        if platform in ("claude", "codex", "openhands"):
            print(json.dumps({"decision": "deny", "reason": reason}))
            print(reason, file=sys.stderr)
            return 2
        print(json.dumps({"permissionDecision": "deny", "reason": reason}))
        return 0

    print("{}")
    return 0


def main() -> int:
    _configure_stdio()
    parser = argparse.ArgumentParser(description="reliability-kernel universal hook gate")
    parser.add_argument(
        "--platform",
        required=True,
        choices=(
            "antigravity",
            "claude",
            "cursor",
            "gemini",
            "codex",
            "copilot",
            "openhands",
        ),
    )
    parser.add_argument(
        "--event",
        required=True,
        choices=(
            "pre_invocation",
            "pre_tool",
            "post_tool",
            "post_invocation",
            "stop",
            "stop_audit",
        ),
    )
    parser.add_argument("--workspace", default=".")
    args = parser.parse_args()

    payload = read_stdin_json()
    ws = Path(args.workspace).resolve()
    if (
        "workspacePaths" in payload
        and isinstance(payload["workspacePaths"], list)
        and payload["workspacePaths"]
    ):
        ws = Path(payload["workspacePaths"][0]).resolve()
    elif "cwd" in payload and isinstance(payload["cwd"], str):
        ws = Path(payload["cwd"]).resolve()

    if args.event == "pre_invocation":
        raw_prompt = (
            payload.get("lastUserInput")
            or payload.get("prompt")
            or payload.get("userInput")
            or ""
        )
        if isinstance(raw_prompt, str) and raw_prompt.strip():
            script_dir = str(Path(__file__).resolve().parent)
            if script_dir not in sys.path:
                sys.path.insert(0, script_dir)
            try:
                req_mod = importlib.import_module("rk_reqs")
                req_mod.capture_prompt(ws, raw_prompt.strip())
            except Exception:
                pass
        rk_dir_fast = ws / ".rk"
        if not (rk_dir_fast / "pending_alert.json").is_file() and not (
            rk_dir_fast / "live_vision.json"
        ).is_file():
            return emit_response(args.platform, "pre_invocation", "allow", "")
        msg = evaluate_pre_invocation(ws)
        return emit_response(args.platform, "pre_invocation", "allow", msg)

    if args.event == "post_tool":
        msg = evaluate_post_tool(args.platform, payload, ws)
        return emit_response(args.platform, "post_tool", "allow", msg)

    if args.event == "pre_tool":
        dec, reason = evaluate_pre_tool(args.platform, payload, ws)
        return emit_response(args.platform, "pre_tool", dec, reason)

    if args.event in ("stop", "post_invocation"):
        ok, reason = evaluate_stop_gate(ws, payload)
        return emit_response(
            args.platform, args.event, "allow" if ok else "deny", reason
        )

    return emit_response(args.platform, args.event, "allow", "")


if __name__ == "__main__":
    sys.exit(main())
