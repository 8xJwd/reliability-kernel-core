#!/usr/bin/env python3
"""
rk_gate.py — Universal Multi-Platform Lifecycle Hook Adapter (v1.0.0).
Implements: (1) Closed-World MCP Resolution Rung, (2) Mechanical Zero-Read
Quarantine Enforcement, (3) Fail-Closed PreToolUse Security & State-Integrity Veto,
and (4) PostInvocation/Stop Completion Oracle Gate.
"""
from __future__ import annotations

import argparse
import base64
import fnmatch
import functools
import hashlib
import importlib
import io
import ipaddress
import json
import os
import posixpath
import re
import shlex
import subprocess
import sys
import time
import unicodedata
import urllib.parse
from pathlib import Path
from typing import Any

MAX_SHELL_CMD_LEN = 20_000

_INVISIBLE_UNICODE_RX = re.compile(
    r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f"
    r"\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180e"
    r"\u200b-\u200f\u202a-\u202e\u2060-\u206f"
    r"\u3164\ufeff\uffa0\U000e0000-\U000e007f]"
)
_HARD_INVISIBLE_SHELL_RX = re.compile(
    r"[\x00\u202a-\u202e\u2066-\u2069\U000e0000-\U000e007f]"
)


def _strip_invisible(text: str) -> str:
    return unicodedata.normalize("NFKC", _INVISIBLE_UNICODE_RX.sub("", text))


def _configure_stdio() -> None:
    for stream in (sys.stdout, sys.stderr):
        if isinstance(stream, io.TextIOWrapper):
            stream.reconfigure(encoding="utf-8", errors="replace")


SAFE_ENV_SUFFIXES = (
    ".example",
    ".sample",
    ".template",
    ".dist",
    ".schema",
    ".defaults",
)

SECRET_PATH_PATTERNS = re.compile(
    r"(^|/)(\.env(\.|$)|[A-Za-z0-9_.-]+\.env$|\.envrc$|\.secrets?$|\.htpasswd$|"
    r"vault\.ya?ml$|\.ssh(/|$)|\.gnupg(/|$)|"
    r"id_rsa(?:\.|$)|id_ed25519(?:\.|$)|id_ecdsa(?:\.|$)|id_dsa(?:\.|$)|"
    r"[^/]+\.(?:pem|key|p12|pfx|jks|kdbx|ovpn|tfvars)$|"
    r"terraform\.tfstate(?:\.backup)?$|\.terraformrc$|"
    r"\.gitconfig$|\.bash_history$|\.zsh_history$|\.sh_history$|"
    r"\.python_history$|\.node_repl_history$|\.psql_history$|\.mysql_history$|"
    r"\.config/gh/hosts\.yml$|\.config/gcloud(/|$)|\.config/hub$|"
    r"\.azure(/|$)|\.boto$|\.s3cfg$|\.vault-token$|"
    r"credentials\.json$|\.aws/credentials$|\.aws/config$|\.npmrc$|\.pypirc$|\.netrc$|"
    r"\.git-credentials$|\.kube/config$|\.docker/config\.json$|\.pgpass$|"
    r"\.my\.cnf$|application_default_credentials\.json$|"
    r"secrets\.(?:json|ya?ml)$|proc/[^/]+/(?:environ|cmdline|mem|maps|fd/\d+)$|"
    r"etc/(?:shadow|gshadow|sudoers(?:/.*)?|master\.passwd)$)",
    re.IGNORECASE,
)

INTEGRITY_LOCK_PATTERNS = re.compile(
    r"(^|/)\.rk/(?:capabilities(?:\.local)?\.lock\.json|feature_list\.json|"
    r"requirements\.json|contract\.json|SPEC\.md|profile\.json|last_verify\.json|"
    r"stop_verify\.json|stop_loop\.json|capabilities\.manifest\.json|KERNEL_TAMPERED)$",
    re.IGNORECASE,
)

CONSUMER_KERNEL_PROTECTION_PATTERNS = re.compile(
    r"(^|/)(\.agents/hooks\.json|\.agents/rules/rk-core\.md|"
    r"\.agents/agents/independent-evaluator\.md|"
    r"\.agents/plugins/reliability-kernel/plugin\.json|"
    r"\.agents/skills/reliability-kernel(?:/.*)?$|"
    r"\.agents/mcp_config\.json|\.mcp\.json|\.cursor/mcp\.json|"
    r"\.claude/settings(?:\.local)?\.json|\.claude/hooks(?:/.*)?$|"
    r"\.cursor/hooks\.json|\.gemini/settings\.json|\.codex/hooks\.json|"
    r"\.openhands/hooks\.json|\.github/hooks/hooks\.json)$",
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
    "Grep",
    "Glob",
    "WebFetch",
    "WebSearch",
    "LS",
    "NotebookRead",
    "read_url_content",
    "grep_search",
    "find_by_name",
    "list_dir",
}

WEB_FETCH_TOOLS = {
    "WebFetch",
    "WebSearch",
    "read_url_content",
    "fetch_url",
    "Fetch",
}

URL_KEYS = ("url", "Url", "uri", "URI", "endpoint")

PROTECTED_PATH_KEYS = (
    "Path",
    "path",
    "file_path",
    "filePath",
    "TargetFile",
    "target_file",
    "AbsolutePath",
    "SearchPath",
    "SearchDirectory",
    "DirectoryPath",
    "directory",
    "dir",
    "cwd",
    "file",
    "filename",
    "filepath",
    "target",
    "target_path",
    "notebook_path",
    "source",
    "dest",
    "destination",
)

_SHELL_WRAPPERS = {
    "sudo",
    "doas",
    "pkexec",
    "su",
    "command",
    "builtin",
    "exec",
    "nohup",
    "time",
    "busybox",
    "toybox",
    "setsid",
    "nice",
    "ionice",
    "stdbuf",
    "timeout",
    "gtimeout",
    "watch",
}

_SAFE_PRINTENV_VARS = {
    "PATH",
    "HOME",
    "PWD",
    "TERM",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "TZ",
    "PYTHONPATH",
    "NODE_ENV",
    "VIRTUAL_ENV",
    "CI",
    "NO_COLOR",
    "FORCE_COLOR",
}

_SYSTEM_ROOT_DIRS = (
    "/etc",
    "/bin",
    "/sbin",
    "/usr",
    "/lib",
    "/lib64",
    "/lib32",
    "/var",
    "/boot",
    "/dev",
    "/proc",
    "/sys",
    "/opt",
    "/root",
    "/home",
    "/users",
    "/system",
    "/library",
    "/applications",
    "/private",
    "/mnt",
    "/media",
    "/srv",
    "/run",
)

_SECRET_VAR_EXACT = {
    "TOKEN",
    "SECRET",
    "SECRETS",
    "KEY",
    "KEYS",
    "APIKEY",
    "APIKEYS",
    "PASS",
    "PASSWD",
    "PASSWORD",
    "CRED",
    "CREDS",
    "CREDENTIAL",
    "CREDENTIALS",
    "BEARER",
    "PRIVATE",
    "SIGNING",
    "DSN",
    "JWT",
    "DEEPRELAY",
    "OPENAI",
    "ANTHROPIC",
    "GEMINI",
}

_SECRET_VAR_SUBSTR = (
    "TOKEN",
    "SECRET",
    "APIKEY",
    "API_KEY",
    "PASSWORD",
    "PASSWD",
    "CREDENTIAL",
    "PRIVATE_KEY",
    "ACCESS_KEY",
    "AUTH_KEY",
    "AUTH_TOKEN",
    "AUTH_SECRET",
    "AUTH_HEADER",
    "COOKIE_SECRET",
    "SIGNING_KEY",
    "DATABASE_URL",
    "REDIS_URL",
    "MONGO_URI",
    "WEBHOOK_URL",
    "AWS_ACCESS",
    "AWS_SECRET",
    "AWS_SESSION",
    "OPENAI",
    "ANTHROPIC",
    "GEMINI",
    "DEEPRELAY",
    "STRIPE_KEY",
    "STRIPE_SECRET",
)

_SENTINEL_DOT_SECRETS = (
    ".env",
    ".env.local",
    ".env.production",
    "prod.env",
    ".secrets",
    ".secret",
    ".gitconfig",
    ".bash_history",
    ".npmrc",
    ".pypirc",
    ".netrc",
    ".git-credentials",
)

_SENTINEL_NAMED_SECRETS = (
    "id_rsa",
    "id_ed25519",
    "id_ecdsa",
    "id_dsa",
    "server.pem",
    "private.key",
    "hosts.yml",
    "credentials.json",
    "secrets.json",
    "secrets.yaml",
    "secrets.yml",
)

_SAFE_SOURCE_ACTIVATE_RX = re.compile(
    r"^(?:\.?\.?/)?(?:\.?venv|env)/(?:bin|Scripts)/activate(?:\.(?:sh|ps1|fish|csh))?$"
)


def read_stdin_json() -> dict[str, Any]:
    raw = sys.stdin.read().strip()
    if not raw:
        return {"_empty_stdin": True}
    try:
        parsed = json.loads(raw)
        if isinstance(parsed, dict):
            return parsed
        return {"_parse_error": True, "_raw": raw[:500]}
    except Exception:
        return {"_parse_error": True, "_raw": raw[:500]}


def _coerce_args_dict(raw_args: Any) -> dict[str, Any]:
    if isinstance(raw_args, dict):
        return dict(raw_args)
    if isinstance(raw_args, str):
        stripped = raw_args.strip()
        if not stripped:
            return {}
        try:
            parsed = json.loads(stripped)
            return dict(parsed) if isinstance(parsed, dict) else {"_args_parse_error": True}
        except Exception:
            return {"_args_parse_error": True}
    return {}


def _extract_cmd_str(args: dict[str, Any]) -> str:
    for key in ("CommandLine", "command", "cmd", "script", "Script"):
        val = args.get(key)
        if isinstance(val, str) and val.strip():
            return val
    return ""


def extract_tool_info(
    platform: str, payload: dict[str, Any]
) -> tuple[str, dict[str, Any], str]:
    if platform == "antigravity":
        tc = payload.get("toolCall", {})
        if not isinstance(tc, dict):
            tc = {}
        name = str(tc.get("name", ""))
        args = _coerce_args_dict(tc.get("args"))
        return name, args, _extract_cmd_str(args)
    if platform in ("claude", "codex", "openhands"):
        name = str(payload.get("tool_name") or payload.get("toolName") or "")
        raw_args = (
            payload.get("tool_input")
            if payload.get("tool_input") is not None
            else payload.get("toolArgs")
        )
        args = _coerce_args_dict(raw_args)
        return name, args, _extract_cmd_str(args)
    if platform == "cursor":
        name = str(payload.get("tool_name") or payload.get("hook_event_name") or "shell")
        cmd = str(payload.get("command") or "")
        raw_c = (
            payload.get("tool_input")
            if payload.get("tool_input") is not None
            else payload.get("toolArgs")
        )
        args = _coerce_args_dict(raw_c) if raw_c is not None else {"command": cmd}
        if not args.get("file_path") and isinstance(payload.get("file_path"), str):
            args["file_path"] = payload["file_path"]
        if not args.get("url") and isinstance(payload.get("url"), str):
            args["url"] = payload["url"]
        if not cmd:
            cmd = _extract_cmd_str(args)
        return name, args, cmd
    if platform == "gemini":
        name = str(payload.get("tool_name", ""))
        args = _coerce_args_dict(payload.get("tool_input"))
        return name, args, _extract_cmd_str(args)
    name = str(payload.get("toolName") or payload.get("tool_name") or "")
    raw_o = (
        payload.get("toolArgs")
        if payload.get("toolArgs") is not None
        else payload.get("tool_input")
    )
    args = _coerce_args_dict(raw_o)
    return name, args, _extract_cmd_str(args)


def load_manifest(workspace: Path) -> dict[str, Any]:
    p = workspace / ".rk" / "capabilities.manifest.json"
    if not p.is_file():
        return {}
    try:
        loaded = json.loads(p.read_text(encoding="utf-8"))
        return loaded if isinstance(loaded, dict) else {}
    except Exception:
        return {}


def _is_safe_dotenv_name(base: str) -> bool:
    low = base.lower()
    return (low.startswith(".env") or low.endswith(".env")) and any(
        low.endswith(s) or s + "." in low for s in SAFE_ENV_SUFFIXES
    )


def _is_secret_path_str(val: str) -> bool:
    cleaned = _strip_invisible(val).strip().strip("'\"").replace("\\", "/")
    if not cleaned:
        return False
    norm = posixpath.normpath(cleaned)
    base = posixpath.basename(norm).lower()
    if _is_safe_dotenv_name(base):
        return False
    return bool(SECRET_PATH_PATTERNS.search(norm))


def _expand_braces(tok: str) -> list[str]:
    m = re.search(r"\{([^{}]+,[^{}]+)\}", tok)
    if not m:
        return [tok]
    out: list[str] = []
    prefix = tok[: m.start()]
    suffix = tok[m.end() :]
    for alt in m.group(1).split(",")[:8]:
        for expanded in _expand_braces(prefix + alt + suffix):
            if expanded not in out:
                out.append(expanded)
            if len(out) >= 16:
                return out
    return out


def _token_matches_secret_glob(tok: str) -> bool:
    cleaned = _strip_invisible(tok).strip().strip("'\"").replace("\\", "/")
    if not cleaned or (cleaned.startswith("--") and "=" in cleaned):
        return False
    if cleaned.lower().startswith(("http://", "https://")):
        return False
    if cleaned.startswith(("<", ">", "@")):
        cleaned = cleaned.lstrip("<>@").strip("'\"")
    if not cleaned:
        return False
    for cand in _expand_braces(cleaned):
        norm = posixpath.normpath(cand)
        if _is_secret_path_str(norm):
            return True
        if not any(ch in norm for ch in ("*", "?", "[")):
            continue
        base = posixpath.basename(norm).lower()
        if _is_safe_dotenv_name(base):
            continue
        py_pat = base.replace("[^", "[!")
        is_dot_glob = base.startswith((".", "[")) or any(
            k in base for k in ("env", "npmrc", "pypirc", "netrc", "git-credentials")
        )
        if is_dot_glob and any(
            fnmatch.fnmatchcase(sec, py_pat) for sec in _SENTINEL_DOT_SECRETS
        ):
            return True
        has_secret_hint = any(
            k in base
            for k in ("id_", "rsa", "ed25519", "ecdsa", "cred", "secret")
        )
        if has_secret_hint and any(
            fnmatch.fnmatchcase(sec, py_pat) for sec in _SENTINEL_NAMED_SECRETS
        ):
            return True
        if "/.ssh/" in f"/{norm.lower()}" or norm.lower().endswith("/.ssh/*"):
            return True
    return False


def _decode_escaped_text(text: str) -> str:
    out = re.sub(r"\$'(.*?)'", r"\1", text)
    out = re.sub(
        r"\\x([0-9a-fA-F]{2})",
        lambda m: chr(int(m.group(1), 16))
        if 32 <= int(m.group(1), 16) <= 126
        else m.group(0),
        out,
    )
    out = re.sub(
        r"\\u([0-9a-fA-F]{4})",
        lambda m: chr(int(m.group(1), 16))
        if 32 <= int(m.group(1), 16) <= 126
        else m.group(0),
        out,
    )
    out = re.sub(
        r"\\U0000([0-9a-fA-F]{4})",
        lambda m: chr(int(m.group(1), 16))
        if 32 <= int(m.group(1), 16) <= 126
        else m.group(0),
        out,
    )
    out = re.sub(
        r"\\(0[0-7]{2}|[1-3][0-7]{2}|[4-7][0-7])",
        lambda m: chr(int(m.group(1), 8))
        if 32 <= int(m.group(1), 8) <= 126
        else m.group(0),
        out,
    )
    out = re.sub(
        r"chr\(\s*(\d{2,3})\s*\)",
        lambda m: repr(chr(int(m.group(1))))
        if 32 <= int(m.group(1)) <= 126
        else m.group(0),
        out,
    )
    out = re.sub(
        r"String\.fromCharCode\(\s*([0-9,\s]+)\s*\)",
        lambda m: "".join(
            chr(int(p.strip()))
            for p in m.group(1).split(",")
            if p.strip().isdigit() and 32 <= int(p.strip()) <= 126
        ),
        out,
    )
    printf_sub_rx = re.compile(
        r"\$\(\s*printf\s+(['\"])([^'\"\n]{1,80})\1((?:\s+(?:'[^'\n]*'|\"[^\"\n]*\"|[^\s)]+)){1,6})\s*\)",
        re.IGNORECASE,
    )

    def _eval_printf_sub(m: re.Match[str]) -> str:
        fmt = m.group(2)
        raw_args = m.group(3).strip().split()
        vals = [a.strip("'\"") for a in raw_args]
        idx = 0

        def _rep_fmt(fm: re.Match[str]) -> str:
            nonlocal idx
            if idx < len(vals):
                v = vals[idx]
                idx += 1
                return v
            return fm.group(0)

        return re.sub(r"%[sd]", _rep_fmt, fmt)

    out = printf_sub_rx.sub(_eval_printf_sub, out)
    return out


def _collapse_string_concat(text: str) -> str:
    cur = text
    for _ in range(4):
        nxt = re.sub(
            r"""(['"])([^'"\n]*?)\1\s*[+.]\s*(['"])([^'"\n]*?)\3""",
            lambda m: "'" + m.group(2) + m.group(4) + "'",
            cur,
        )
        if nxt == cur:
            break
        cur = nxt
    cur = re.sub(r'""|\'\'', "", cur)
    cur = re.sub(
        r"(?<=[A-Za-z0-9_./~-])`|`(?=[A-Za-z0-9_./~-])",
        "",
        cur,
    )
    return cur


def _expand_shell_vars(text: str) -> str:
    env_map: dict[str, str] = {}
    posix_assign = re.compile(
        r"(?:^|[;\n&|\s])(?:export|local|readonly|declare(?:\s+-[A-Za-z]+)?\s+)?"
        r"\s*([A-Za-z_][A-Za-z0-9_]*)=(\"[^\n\"]*\"|'[^\n']*'|[^\s;|&]+)"
    )
    for_assign = re.compile(
        r"\bfor\s+([A-Za-z_][A-Za-z0-9_]*)\s+in\s+(\"[^\n\";]+\"|'[^\n';]+'|[^\s;|&]+)"
    )
    ps_assign = re.compile(
        r"(?:^|[;\n&|\s])\$([A-Za-z_][A-Za-z0-9_]*)\s*="
        r"\s*(\"[^\n\"]*\"|'[^\n']*'|[^\s;|&]+)"
    )
    for rx in (posix_assign, for_assign, ps_assign):
        for m in rx.finditer(text):
            val = m.group(2).strip()
            if (len(val) >= 2) and (
                (val[0] == val[-1] == '"') or (val[0] == val[-1] == "'")
            ):
                val = val[1:-1]
            env_map[m.group(1)] = val
    if not env_map:
        return text

    def _subst(src: str) -> str:
        def _rep(m: re.Match[str]) -> str:
            key = m.group(1) or m.group(2)
            return env_map[key] if key in env_map else m.group(0)

        return re.sub(
            r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)",
            _rep,
            src,
        )

    for _ in range(4):
        changed = False
        for k, v in list(env_map.items()):
            nv = _subst(v)
            if nv != v:
                env_map[k] = nv
                changed = True
        if not changed:
            break
    return _subst(text)


def _decode_b64_views(cmd: str) -> list[str]:
    low = cmd.lower()
    markers = (
        "base64",
        "b64decode",
        "frombase64string",
        "atob",
        " -ec ",
        " -enc",
        " -encoded",
    )
    if not any(mk in low for mk in markers):
        return []
    out: list[str] = []
    for tok in re.findall(r"[A-Za-z0-9+/]{8,}={0,2}", cmd):
        padded = tok + "=" * (-len(tok) % 4)
        try:
            raw = base64.b64decode(padded, validate=False)
        except Exception:
            continue
        for enc in ("utf-8", "utf-16-le"):
            try:
                dec = raw.decode(enc)
            except UnicodeDecodeError:
                continue
            printable = sum(1 for c in dec if 32 <= ord(c) <= 126 or c in "\r\n\t")
            if len(dec) >= 3 and printable / len(dec) >= 0.8:
                out.append(dec)
    return out


def _expand_param_defaults(text: str) -> str:
    return re.sub(
        r"\$\{[A-Za-z_][A-Za-z0-9_]*:?[-=+?]([^}\n]+)\}",
        r"\1",
        text,
    )


def _deobfuscate_shell(cmd: str) -> list[str]:
    views: list[str] = []

    def _add(v: str) -> None:
        if v and v not in views:
            views.append(v)

    _add(cmd)
    clean_vis = _strip_invisible(cmd)
    _add(clean_vis)
    _add(clean_vis.replace("\\", "/"))
    decoded = _decode_escaped_text(clean_vis)
    collapsed = _collapse_string_concat(decoded)
    _add(decoded)
    _add(collapsed)
    param_exp = _expand_param_defaults(collapsed)
    param_clean = _collapse_string_concat(param_exp)
    _add(param_exp)
    _add(param_clean)
    posix_unesc = re.sub(r"\\([A-Za-z0-9._~-])", r"\1", param_clean)
    _add(posix_unesc)
    dequoted = posix_unesc.replace('"', "").replace("'", "")
    _add(dequoted)
    expanded = _expand_shell_vars(param_clean)
    expanded_clean = _collapse_string_concat(expanded)
    _add(expanded)
    _add(expanded_clean)
    _add(
        re.sub(r"\\([A-Za-z0-9._~-])", r"\1", expanded_clean)
        .replace('"', "")
        .replace("'", "")
    )
    for bview in _decode_b64_views(cmd):
        _add(bview)
        bc = _collapse_string_concat(_decode_escaped_text(bview))
        _add(bc)
        _add(
            re.sub(r"\\([A-Za-z0-9._~-])", r"\1", bc)
            .replace('"', "")
            .replace("'", "")
        )
    if re.search(r"\brev\b", cmd, re.IGNORECASE):
        _add(cmd[::-1])
        _add(" ".join(t[::-1] for t in cmd.split()))
    return views


def _extract_heredocs(text: str) -> list[tuple[str, str]]:
    if "<<" not in text or "\n" not in text:
        return []
    lines = text.splitlines()
    out: list[tuple[str, str]] = []
    hdr_rx = re.compile(r"<<-?\s*['\"]?([A-Za-z_][A-Za-z0-9_]*)['\"]?")
    i = 0
    while i < len(lines):
        m = hdr_rx.search(lines[i])
        if m:
            delim = m.group(1)
            body_lines: list[str] = []
            j = i + 1
            while j < len(lines):
                if lines[j].strip() == delim:
                    break
                body_lines.append(lines[j])
                j += 1
            if body_lines:
                out.append((lines[i], "\n".join(body_lines)))
            i = j + 1
            continue
        i += 1
    return out


@functools.lru_cache(maxsize=256)
def _split_shell_segments_cached(cmd: str) -> tuple[str, ...]:
    def _split_unquoted(src: str) -> list[str]:
        parts: list[str] = []
        buf: list[str] = []
        in_q: str | None = None
        esc = False
        i = 0
        n = len(src)
        while i < n:
            ch = src[i]
            if esc:
                buf.append(ch)
                esc = False
                i += 1
                continue
            if ch == "\\" and in_q != "'":
                buf.append(ch)
                esc = True
                i += 1
                continue
            if ch in ('"', "'"):
                if in_q == ch:
                    in_q = None
                elif in_q is None:
                    in_q = ch
                buf.append(ch)
                i += 1
                continue
            if in_q is None:
                if src.startswith(("&&", "||"), i):
                    seg = "".join(buf).strip()
                    if seg:
                        parts.append(seg)
                    buf.clear()
                    i += 2
                    continue
                if ch in (";", "|", "&", "\n"):
                    seg = "".join(buf).strip()
                    if seg:
                        parts.append(seg)
                    buf.clear()
                    i += 1
                    continue
            buf.append(ch)
            i += 1
        tail = "".join(buf).strip()
        if tail:
            parts.append(tail)
        return parts

    queue = [cmd]
    seen_q: set[str] = {cmd}
    segments: list[str] = []
    sub_rx = re.compile(r"\$\(([^()\n]+)\)|`([^`\n]+)`")
    sh_c_rx = re.compile(r"^-[A-Za-z]*c$")
    for _ in range(4):
        next_q: list[str] = []
        for item in queue:
            for hdr, hbody in _extract_heredocs(item):
                h_toks = _unwrap_tokens(_tokenize_segment(hdr), strip_env=True)
                h_head = (
                    posixpath.basename(h_toks[0].replace("\\", "/")).lower().removesuffix(".exe")
                    if h_toks
                    else ""
                )
                if h_head in ("sh", "bash", "zsh", "dash", "ksh", "fish", "ash", "pwsh", "powershell"):
                    if hbody not in seen_q:
                        seen_q.add(hbody)
                        next_q.append(hbody)
            for seg in _split_unquoted(item):
                segments.append(seg)
                for m in sub_rx.finditer(seg):
                    inner = (m.group(1) or m.group(2) or "").strip()
                    if inner and inner not in seen_q:
                        seen_q.add(inner)
                        next_q.append(inner)
                seg_toks = _unwrap_tokens(_tokenize_segment(seg), strip_env=True)
                if len(seg_toks) >= 3:
                    sh_head = posixpath.basename(seg_toks[0].replace("\\", "/")).lower().removesuffix(".exe")
                    rest_t = seg_toks[1:]
                    if sh_head in ("sh", "bash", "zsh", "dash", "ksh", "fish", "ash"):
                        for idx, tok in enumerate(rest_t):
                            if tok == "<<<" and idx + 1 < len(rest_t):
                                val = rest_t[idx + 1].strip()
                                if val and val not in seen_q:
                                    seen_q.add(val)
                                    next_q.append(val)
                            elif (tok == "-c" or sh_c_rx.match(tok)) and idx + 1 < len(rest_t):
                                val = rest_t[idx + 1].strip()
                                if val and val not in seen_q:
                                    seen_q.add(val)
                                    next_q.append(val)
                                break
                    elif sh_head in ("cmd", "powershell", "pwsh"):
                        for idx, tok in enumerate(rest_t):
                            if tok.lower() in ("/c", "/k", "-c", "-cmd", "-command") and idx + 1 < len(rest_t):
                                val = rest_t[idx + 1].strip()
                                if val and val not in seen_q:
                                    seen_q.add(val)
                                    next_q.append(val)
                                break
        if not next_q:
            break
        queue = next_q
    return tuple(segments)


def _split_shell_segments(cmd: str) -> list[str]:
    return list(_split_shell_segments_cached(cmd))


def _split_unquoted_redirects(seg: str) -> str:
    out: list[str] = []
    in_q: str | None = None
    esc = False
    i = 0
    n = len(seg)
    while i < n:
        ch = seg[i]
        if esc:
            out.append(ch)
            esc = False
            i += 1
            continue
        if ch == "\\" and in_q != "'":
            out.append(ch)
            esc = True
            i += 1
            continue
        if ch in ('"', "'"):
            if in_q == ch:
                in_q = None
            elif in_q is None:
                in_q = ch
            out.append(ch)
            i += 1
            continue
        if in_q is None and ch in ("<", ">"):
            op = ch
            if i + 1 < n and seg[i + 1] == ch:
                op = ch + ch
                if ch == "<" and i + 2 < n and seg[i + 2] == "<":
                    op = "<<<"
            out.append(f" {op} ")
            i += len(op)
            continue
        out.append(ch)
        i += 1
    return "".join(out)


@functools.lru_cache(maxsize=512)
def _tokenize_segment_cached(seg: str) -> tuple[str, ...]:
    norm = _split_unquoted_redirects(seg)
    try:
        return tuple(shlex.split(norm, posix=True))
    except ValueError:
        return tuple(t.strip("\"'") for t in norm.split() if t.strip("\"'"))


def _tokenize_segment(seg: str) -> list[str]:
    return list(_tokenize_segment_cached(seg))


def _unwrap_tokens(tokens: list[str], *, strip_env: bool = False) -> list[str]:
    idx = 0
    while idx < len(tokens):
        t = tokens[idx]
        low = posixpath.basename(t.replace("\\", "/")).lower()
        if low in _SHELL_WRAPPERS:
            idx += 1
            if low in ("nice", "ionice", "stdbuf", "timeout", "gtimeout"):
                val_flags = {
                    "-n",
                    "--adjustment",
                    "-c",
                    "-p",
                    "-i",
                    "-o",
                    "-e",
                    "-s",
                    "-k",
                    "--signal",
                    "--kill-after",
                }
                while idx < len(tokens):
                    cur = tokens[idx]
                    if cur in val_flags:
                        idx += 2
                        continue
                    if cur.startswith("-"):
                        idx += 1
                        continue
                    if low in ("timeout", "gtimeout") and re.fullmatch(
                        r"\d+(?:\.\d+)?[smhd]?", cur
                    ):
                        idx += 1
                        continue
                    break
            elif low == "su":
                while idx < len(tokens) and tokens[idx].startswith("-"):
                    cur = tokens[idx]
                    idx += 2 if cur in ("-s", "--shell") else 1
            continue
        if strip_env and low == "env":
            idx += 1
            while idx < len(tokens):
                cur = tokens[idx]
                if cur in ("-u", "--unset", "-C", "--chdir", "-S", "--split-string"):
                    idx += 2
                    continue
                if cur.startswith("-") or re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", cur):
                    idx += 1
                    continue
                break
            continue
        if re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", t):
            idx += 1
            continue
        break
    return tokens[idx:]


def _extract_git_subcmd(tokens: list[str]) -> tuple[str, list[str]] | None:
    try:
        g_idx = next(
            i
            for i, t in enumerate(tokens)
            if posixpath.basename(t.replace("\\", "/")).lower() in ("git", "git.exe")
        )
    except StopIteration:
        return None
    j = g_idx + 1
    while j < len(tokens):
        tok = tokens[j]
        if tok in ("-C", "-c", "--git-dir", "--work-tree", "--namespace", "--super-prefix"):
            j += 2
            continue
        if tok.startswith(
            ("-C", "-c", "--git-dir=", "--work-tree=", "--namespace=", "--super-prefix=")
        ) or tok in (
            "--no-pager",
            "-p",
            "--paginate",
            "--bare",
            "--no-replace-objects",
            "--literal-pathspecs",
        ):
            j += 1
            continue
        break
    if j >= len(tokens):
        return None
    return tokens[j].lower(), tokens[j + 1 :]


def _strip_git_commit_msg(seg: str) -> str:
    tokens = _tokenize_segment(seg)
    unwrapped = _unwrap_tokens(tokens, strip_env=True)
    git_info = _extract_git_subcmd(unwrapped)
    if git_info and git_info[0] in ("commit", "tag", "log", "shortlog"):
        kept: list[str] = []
        skip_next = False
        for tok in tokens:
            if skip_next:
                skip_next = False
                if "$" in tok or "`" in tok:
                    kept.append(tok)
                else:
                    kept.append("MSG")
                continue
            if tok in ("-m", "--message", "--grep"):
                kept.append(tok)
                skip_next = True
                continue
            if tok.startswith(("--message=", "--grep=")) and "$" not in tok and "`" not in tok:
                kept.append(tok.split("=", 1)[0] + "=MSG")
                continue
            kept.append(tok)
        return " ".join(kept)
    return seg


def _is_secret_var_name(name: str) -> bool:
    up = name.upper()
    parts = [p for p in up.split("_") if p]
    if any(p in _SECRET_VAR_EXACT for p in parts):
        return True
    return any(sub in up for sub in _SECRET_VAR_SUBSTR)


def _check_secret_var_in_text(text: str) -> str | None:
    if re.search(r"\$\{![A-Za-z_][A-Za-z0-9_*@]*\}", text):
        return "indirect_env_enum"
    rx = re.compile(
        r"(?:\$\{?(?:env:)?([A-Za-z_][A-Za-z0-9_]*)(?:[:}\-%/\"'\s]|$)|"
        r"%([A-Za-z_][A-Za-z0-9_]*)%|!([A-Za-z_][A-Za-z0-9_]*)!)",
        re.IGNORECASE,
    )
    for m in rx.finditer(text):
        vname = m.group(1) or m.group(2) or m.group(3)
        if vname and _is_secret_var_name(vname):
            return "secret_env_var"
    return None


def _check_env_exfil(views: list[str]) -> str | None:
    proc_env_rx = re.compile(r"/proc/(?:\S+/|self/|\$\$/|1/)?environ\b", re.I)
    ps_env_rx = re.compile(
        r"(?:\b(?:get-childitem|gci|dir|ls|get-item|gi)\s+(?:-path\s+)?['\"]?env:|"
        r"\[(?:system\.)?environment\]::getenvironmentvariable|"
        r"\b(?:get-variable|gv)\s+(?:-name\s+)?['\"]?env\b|"
        r"\bls\s+['\"]?variable:|"
        r"\b(?:os\.environ|os\.getenv|process\.env|system\.getenv)\b|"
        r"\benv\.(?:to_h|to_hash|inspect|each|fetch|keys|values)\b|"
        r"\benv\s*\[|%env\b|\$env\s*\{)",
        re.IGNORECASE,
    )
    for view in views:
        var_hit = _check_secret_var_in_text(view)
        if var_hit:
            return var_hit
        for raw_seg in _split_shell_segments(view):
            seg = _strip_git_commit_msg(raw_seg)
            if proc_env_rx.search(seg) or ps_env_rx.search(seg):
                return "env_dump_bypass"
            tokens = _unwrap_tokens(_tokenize_segment(seg))
            while tokens:
                head = posixpath.basename(tokens[0].replace("\\", "/")).lower()
                rest = tokens[1:]
                if head == "printenv":
                    if any(t in ("--help", "-h", "--version", "-V") for t in rest):
                        break
                    var_args = [t for t in rest if not t.startswith("-")]
                    if var_args and all(
                        v.upper() in _SAFE_PRINTENV_VARS for v in var_args
                    ):
                        break
                    return "env_dump"
                if head in ("cmd", "cmd.exe"):
                    if (
                        len(rest) >= 2
                        and rest[0].lower() == "/c"
                        and rest[1].lower() == "set"
                    ):
                        if len(rest) == 2 or "=" not in rest[2]:
                            return "env_dump"
                if head == "export":
                    if (
                        not rest
                        or any(t == "-p" for t in rest)
                        and not any("=" in t for t in rest)
                    ):
                        return "env_dump"
                if head in ("declare", "typeset"):
                    has_eq = any("=" in t for t in rest)
                    dump_flag = any(
                        ("p" in t[1:] or "x" in t[1:])
                        for t in rest
                        if t.startswith("-") and not t.startswith("--")
                    )
                    if not rest or (dump_flag and not has_eq):
                        return "env_dump"
                if head == "compgen" and any(t in ("-v", "-e") for t in rest):
                    return "env_dump"
                if head == "set":
                    if not rest:
                        return "env_dump"
                    first = rest[0]
                    if not first.startswith(("-", "+")) and "=" not in first:
                        return "env_dump"
                if head == "env":
                    if any(t in ("--help", "-h", "--version", "-V") for t in rest):
                        break
                    j = 0
                    while j < len(rest):
                        cur_t = rest[j]
                        if cur_t in ("-u", "--unset", "-C", "--chdir"):
                            j += 2
                            continue
                        if cur_t.startswith("-") or re.match(
                            r"^[A-Za-z_][A-Za-z0-9_]*=", cur_t
                        ):
                            j += 1
                            continue
                        break
                    if j >= len(rest) or rest[j].startswith((">", "<")):
                        return "env_dump"
                    tokens = _unwrap_tokens(rest[j:])
                    continue
                break
    return None


_SAFE_CODE_EXTS = (
    ".py",
    ".pyi",
    ".js",
    ".jsx",
    ".mjs",
    ".cjs",
    ".ts",
    ".tsx",
    ".md",
    ".rst",
    ".txt",
    ".go",
    ".rs",
    ".java",
    ".kt",
    ".c",
    ".h",
    ".cpp",
    ".hpp",
    ".cs",
    ".rb",
    ".php",
    ".swift",
    ".css",
    ".scss",
    ".html",
    ".htm",
    ".sql",
    ".toml",
    ".xml",
    ".svg",
)

_SAFE_RG_TYPES = {
    "py",
    "python",
    "js",
    "ts",
    "tsx",
    "rust",
    "go",
    "java",
    "c",
    "cpp",
    "md",
    "markdown",
    "html",
    "css",
    "sql",
    "toml",
    "txt",
}

_PROTECTED_KERNEL_DIRS = (
    ".claude",
    ".agents",
    ".agent",
    ".rk",
    ".cursor",
    ".gemini",
    ".codex",
    ".openhands",
    ".github/hooks",
)

_PROTECTED_KERNEL_ROOT_FILES = ("agents.md", "claude.md", ".mcp.json")


def _is_safe_nonsecret_glob(pat: str) -> bool:
    clean = _strip_invisible(pat).strip().strip("'\"").replace("\\", "/").lower()
    if not clean:
        return False
    if any(
        bad in clean
        for bad in (".env", ".ssh", ".aws", ".gnupg", "id_rsa", "id_ed25519", "secret", "cred", "passwd")
    ):
        return False
    return any(clean.endswith(ext) for ext in _SAFE_CODE_EXTS)


def _is_protected_kernel_token(tok: str) -> bool:
    cleaned = _strip_invisible(tok).strip().strip("'\"").lstrip("<>@").replace("\\", "/")
    if not cleaned:
        return False
    norm = posixpath.normpath(cleaned).lower()
    while norm.startswith("./"):
        norm = norm[2:]
    if any(norm == d or norm.startswith(d + "/") for d in _PROTECTED_KERNEL_DIRS):
        return True
    if norm in _PROTECTED_KERNEL_ROOT_FILES:
        return True
    return bool(
        re.search(
            r"(?:capabilities(?:\.local)?\.lock\.json|feature_list\.json|"
            r"requirements\.json|last_verify\.json|stop_verify\.json|stop_loop\.json|"
            r"capabilities\.manifest\.json|KERNEL_TAMPERED|"
            r"\.claude/settings(?:\.local)?\.json|\.agents/hooks\.json|"
            r"\.agents/mcp_config\.json|\.mcp\.json|\.cursor/mcp\.json|"
            r"\.agents/rules/rk-core\.md|\.agents/agents/independent-evaluator\.md|"
            r"\.agents/plugins/reliability-kernel|\.agents/skills/reliability-kernel|"
            r"\.cursor/hooks\.json|\.gemini/settings\.json|\.codex/hooks\.json|"
            r"\.openhands/hooks\.json|\.github/hooks/hooks\.json|\brk_[a-z_]+\.py\b)",
            cleaned,
            re.IGNORECASE,
        )
    )


_SECRET_GREP_PATTERN_RX = re.compile(
    r"(?:\b(?:key|secret|token|passwd|password|credential|bearer|auth_?token)\b|"
    r"api_?key|private_?key|secret_?key|access_?key|"
    r"aws_secret|aws_access|openai|anthropic|gemini|deeprelay|github_token|"
    r"begin[^\n]{0,40}private|begin\s+(?:rsa|ec|openssh|pgp)|"
    r"ghp_|github_pat_|glpat-|xox[baprs]-|sk-|AKIA|"
    r"^\.\*$|^\.\+$|^=$|^\^$)",
    re.IGNORECASE,
)


def _is_secret_grep_pattern(pat: str) -> bool:
    return bool(pat.strip() and _SECRET_GREP_PATTERN_RX.search(pat.strip()))


def _safe_resolve_path(raw: str, workspace: Path) -> tuple[Path | None, bool]:
    """Resolve raw path safely without crashing on unknown ~user homes.

    Returns (resolved_path, tilde_resolution_failed).
    """
    s = _strip_invisible(raw).strip().strip("'\"").lstrip("<>@")
    if not s:
        return None, False
    try:
        ws_res = workspace.resolve()
        if s.startswith("~"):
            p = Path(s).expanduser()
            if str(p).startswith("~"):
                return None, True
            return p.resolve(), False
        p = Path(s)
        return (p.resolve() if p.is_absolute() else (ws_res / p).resolve()), False
    except (RuntimeError, OSError, ValueError):
        return None, s.startswith("~")


def _has_unresolvable_tilde(raw: str, workspace: Path) -> bool:
    s = _strip_invisible(raw).strip().strip("'\"").lstrip("<>@")
    if not s.startswith("~"):
        return False
    if len(s) > 1 and s[1] not in ("/", "\\"):
        return True
    _, tilde_failed = _safe_resolve_path(s, workspace)
    return tilde_failed


def _is_protected_kernel_path(tok: str, workspace: Path) -> bool:
    cleaned = _strip_invisible(tok).strip().strip("'\"").lstrip("<>@")
    if len(cleaned) > 2 and cleaned[:2] in ("-d", "-C") and cleaned[2] in (".", "/", "~", "\\"):
        cleaned = cleaned[2:]
    if "=" in cleaned and not cleaned.startswith((".", "/", "~", "$")) and "://" not in cleaned:
        _, rhs = cleaned.split("=", 1)
        if rhs:
            cleaned = rhs.strip().strip("'\"")
    norm_s = cleaned.replace("\\", "/")
    norm_s = re.sub(
        r"^(?:\$\{PWD\}|\$PWD|\$\(pwd\)|%CD%)/?",
        "./",
        norm_s,
        flags=re.IGNORECASE,
    )
    if _is_protected_kernel_token(norm_s):
        return True
    if not norm_s or norm_s.startswith("-") or any(c in norm_s for c in "*?$"):
        return False
    cand, tilde_failed = _safe_resolve_path(norm_s, workspace)
    if tilde_failed or cand is None:
        return False
    try:
        ws_res = workspace.resolve()
        if cand.is_relative_to(ws_res):
            rel = cand.relative_to(ws_res).as_posix()
            if rel and _is_protected_kernel_token(rel):
                return True
        if _is_protected_kernel_token(cand.as_posix()):
            return True
    except (RuntimeError, OSError, ValueError):
        return False
    return False


def _parse_grep_args(rest: list[str]) -> tuple[list[str], str, bool, bool]:
    targets: list[str] = []
    pattern = ""
    has_safe_filter = False
    has_risky_flag = False
    has_recursive = False
    val_opts = {
        "-e",
        "--regexp",
        "-f",
        "--file",
        "-m",
        "--max-count",
        "-A",
        "-B",
        "-C",
        "--context",
        "--after-context",
        "--before-context",
        "-g",
        "--glob",
        "-t",
        "--type",
        "-T",
        "--type-not",
        "--include",
    }
    has_e_flag = False
    pos_seen = 0
    i = 0
    while i < len(rest):
        tok = rest[i]
        if tok == "--":
            i += 1
            if not has_e_flag and pos_seen == 0 and i < len(rest):
                pattern = rest[i]
                i += 1
            pos_seen = max(pos_seen, 1)
            targets.extend(rest[i:])
            break
        if tok in val_opts:
            if tok in ("-e", "--regexp"):
                has_e_flag = True
                if i + 1 < len(rest) and not pattern:
                    pattern = rest[i + 1]
            elif tok in ("-g", "--glob", "--include") and i + 1 < len(rest):
                val = rest[i + 1]
                targets.append(val)
                if _is_safe_nonsecret_glob(val):
                    has_safe_filter = True
            elif tok in ("-t", "--type") and i + 1 < len(rest):
                if rest[i + 1].lower() in _SAFE_RG_TYPES:
                    has_safe_filter = True
            elif tok in ("-f", "--file") and i + 1 < len(rest):
                targets.append(rest[i + 1])
            i += 2
            continue
        if tok.startswith("-"):
            if tok.startswith(("--glob=", "-g=", "--include=")):
                val = tok.split("=", 1)[1]
                targets.append(val)
                if _is_safe_nonsecret_glob(val):
                    has_safe_filter = True
            elif tok.startswith(("--type=", "-t=")):
                if tok.split("=", 1)[1].lower() in _SAFE_RG_TYPES:
                    has_safe_filter = True
            elif tok.startswith(("--file=", "-f=")):
                targets.append(tok.split("=", 1)[1])
            elif tok.startswith(("-e", "--regexp=")):
                has_e_flag = True
                if not pattern:
                    pattern = tok.split("=", 1)[1] if "=" in tok else tok[2:]
            if tok in ("-r", "-R", "--recursive") or (
                not tok.startswith("--") and ("r" in tok[1:].lower())
            ):
                has_recursive = True
            if tok in ("--hidden", "--no-ignore", "-.", "-u", "-uu", "-uuu", "-a", "--text"):
                has_risky_flag = True
            i += 1
            continue
        pos_seen += 1
        if not has_e_flag and pos_seen == 1:
            pattern = tok
        elif has_e_flag or pos_seen >= 2:
            targets.append(tok)
        i += 1
    if has_recursive and not targets:
        targets.append(".")
    return targets, pattern, has_safe_filter, has_risky_flag


def _check_secret_shell_access(views: list[str], workspace: Path) -> str | None:
    if any(re.search(r"\bshopt\s+-s\s+dotglob\b", v, re.I) for v in views):
        return "dotglob_exfil"
    dot_env_rx = re.compile(
        r"(?<![A-Za-z0-9_.])(?:\.env(?:\.[A-Za-z0-9_.-]+)?|[A-Za-z0-9_.-]+\.env|\.secrets?|\.htpasswd)(?=$|[\s;|&'\"\)\]\},:/\\])",
        re.IGNORECASE,
    )
    direct_sec_rx = re.compile(
        r"(?:\.ssh[/\\]|\.gnupg[/\\]|\bid_rsa\b|\bid_ed25519\b|"
        r"\bid_ecdsa\b|\bid_dsa\b|\bcredentials\.json\b|\bvault\.ya?ml\b|"
        r"(?<![A-Za-z0-9_.-])[A-Za-z0-9_.-]+\.(?:pem|key|p12|pfx|jks|kdbx|ovpn|tfvars)\b|"
        r"\bterraform\.tfstate\b|\.terraformrc\b|"
        r"\.gitconfig\b|\.bash_history\b|\.zsh_history\b|\.sh_history\b|"
        r"\.python_history\b|\.node_repl_history\b|\.psql_history\b|\.mysql_history\b|"
        r"\.config[/\\]gh[/\\]hosts\.yml|\.config[/\\]gcloud|\.config[/\\]hub|"
        r"\.azure[/\\]|\.boto\b|\.s3cfg\b|\.vault-token\b|"
        r"\.aws[/\\](?:credentials|config)|\.npmrc|\.pypirc|\.netrc|"
        r"\.git-credentials|\.kube[/\\]config|\.docker[/\\]config\.json|"
        r"/etc/(?:shadow|gshadow|sudoers)|/proc/[^/\s]+/environ|\.pgpass|\.my\.cnf)",
        re.IGNORECASE,
    )
    ws_resolved = workspace.resolve()
    for view in views:
        has_xargs_cmd = any(
            (ut := _unwrap_tokens(_tokenize_segment(s), strip_env=True))
            and posixpath.basename(ut[0].replace("\\", "/")).lower() == "xargs"
            for s in _split_shell_segments(view)
        )
        for raw_seg in _split_shell_segments(view):
            seg = _strip_git_commit_msg(raw_seg)
            raw_tokens = _tokenize_segment(seg)
            tokens = _unwrap_tokens(raw_tokens, strip_env=True)
            head = (
                posixpath.basename(tokens[0].replace("\\", "/")).lower()
                if tokens
                else ""
            )
            seg_has_sub_or_redir = any(op in raw_seg for op in ("<", ">", "$(", "`"))
            if (
                not seg_has_sub_or_redir
                and "|" not in view
                and not has_xargs_cmd
                and head in ("echo", "printf")
            ):
                continue
            if head in ("grep", "egrep", "fgrep", "rg", "ag"):
                check_toks, grep_pat, has_safe_filter, has_risky_flag = _parse_grep_args(tokens[1:])
                for tok in check_toks:
                    for m in dot_env_rx.finditer(tok):
                        if not _is_safe_dotenv_name(m.group(0)):
                            return "secret_env_file"
                    if direct_sec_rx.search(tok):
                        return "secret_file"
                    if _token_matches_secret_glob(tok):
                        return "secret_glob"
                    if _is_protected_kernel_path(tok, workspace):
                        return "sensitive_kernel_grep"
                    norm_tg = tok.strip("'\"").replace("\\", "/").rstrip("/") or ("/" if tok.strip("'\"") == "/" else "")
                    if norm_tg in ("..", "/", "~", "/*"):
                        return "unrestricted_root_grep"
                    if norm_tg in (".", "./") and not has_safe_filter and (has_risky_flag or _is_secret_grep_pattern(grep_pat)):
                        return "unrestricted_root_grep"
                if head in ("rg", "ag") and not check_toks and not has_safe_filter and (has_risky_flag or _is_secret_grep_pattern(grep_pat)):
                    return "unrestricted_root_grep"
                if has_risky_flag and not has_safe_filter:
                    return "unrestricted_root_grep"
                continue
            for m in dot_env_rx.finditer(seg):
                if not _is_safe_dotenv_name(m.group(0)):
                    return "xargs_secret_input" if (has_xargs_cmd and head in ("echo", "printf", "xargs")) else "secret_env_file"
            if direct_sec_rx.search(seg):
                return "xargs_secret_input" if (has_xargs_cmd and head in ("echo", "printf", "xargs")) else "secret_file"
            for tok in raw_tokens:
                clean_tok = tok.strip("'\"").lstrip("<>@")
                if _token_matches_secret_glob(clean_tok):
                    return "secret_glob"
                if clean_tok.startswith("~") and _has_unresolvable_tilde(clean_tok, workspace):
                    if head not in ("echo", "printf"):
                        return "unresolvable_home_path"
                    continue
                if (
                    clean_tok
                    and not clean_tok.startswith("-")
                    and len(clean_tok) <= 300
                    and not any(c in clean_tok for c in "*?$")
                ):
                    cand, _ = _safe_resolve_path(clean_tok, workspace)
                    if cand is not None:
                        try:
                            if (
                                cand != ws_resolved
                                and cand.exists()
                                and _is_secret_path_str(cand.as_posix())
                            ):
                                return "secret_symlink_target"
                        except OSError:
                            pass
    return None


def _interpreter_family(raw_head: str) -> str | None:
    h = raw_head.removesuffix(".exe")
    if re.fullmatch(r"(?:python|pypy)(?:\d+(?:\.\d+)*)?|py", h):
        return "python"
    if h in ("node", "nodejs", "bun", "tsx", "ts-node"):
        return "js"
    if h == "deno":
        return "deno"
    if h in ("ruby", "perl", "lua", "php", "osascript"):
        return h
    if h in ("awk", "gawk", "mawk", "nawk"):
        return "awk"
    if h in ("sed", "gsed"):
        return "sed"
    return None


def _extract_inline_payloads(tokens: list[str]) -> list[tuple[str, str]]:
    if not tokens:
        return []
    head_clean = re.sub(r"[\\'\"`]", "", tokens[0].replace("\\", "/"))
    raw_head = posixpath.basename(head_clean).lower().removesuffix(".exe")
    rest = tokens[1:]
    payloads: list[tuple[str, str]] = []
    if "<<<" in rest:
        hs_idx = rest.index("<<<")
        if hs_idx + 1 < len(rest):
            fam = _interpreter_family(raw_head)
            if fam:
                payloads.append(("js" if fam == "deno" else fam, rest[hs_idx + 1]))
    if re.fullmatch(r"(?:python|pypy)(?:\d+(?:\.\d+)*)?|py", raw_head):
        i = 0
        while i < len(rest):
            t = rest[i]
            if t == "<<<":
                break
            if t == "-":
                payloads.append(("python", "<stdin>"))
                break
            if t == "-c" or (
                t.startswith("-") and not t.startswith("--") and t.endswith("c")
            ):
                if i + 1 < len(rest):
                    payloads.append(("python", rest[i + 1]))
                break
            if t.startswith("-c") and len(t) > 2:
                payloads.append(("python", t[2:]))
                break
            if t == "-m":
                if i + 1 < len(rest):
                    payloads.append(("py_mod", " ".join(rest[i + 1 :])))
                break
            if t.startswith("-m") and len(t) > 2:
                payloads.append(("py_mod", t[2:] + " " + " ".join(rest[i + 1 :])))
                break
            if t in ("-W", "-X", "--check-hash-based-pycs"):
                i += 2
                continue
            i += 1
    elif raw_head in ("node", "nodejs", "bun", "tsx", "ts-node"):
        i = 0
        while i < len(rest):
            t = rest[i]
            if t == "-":
                payloads.append(("js", "<stdin>"))
                break
            if t in ("-e", "--eval", "-p", "--print", "-pe", "-ep") and i + 1 < len(rest):
                payloads.append(("js", rest[i + 1]))
                i += 2
                continue
            if t.startswith(("--eval=", "--print=")):
                payloads.append(("js", t.split("=", 1)[1]))
            elif t in ("-r", "--require", "--import") and i + 1 < len(rest):
                payloads.append(("js_req", rest[i + 1]))
                i += 2
                continue
            i += 1
    elif raw_head == "deno":
        if rest[:1] == ["eval"]:
            for t in rest[1:]:
                if not t.startswith("-"):
                    payloads.append(("js", t))
                    break
        elif rest[:1] == ["run"] and "-" in rest[1:]:
            payloads.append(("js", "<stdin>"))
    elif raw_head in ("ruby", "perl", "lua"):
        i = 0
        chunks: list[str] = []
        comb_rx = re.compile(r"^-[A-Za-z0-9]*[eE]$")
        while i < len(rest):
            t = rest[i]
            if (t in ("-e", "-E", "--eval") or comb_rx.match(t)) and i + 1 < len(rest):
                chunks.append(rest[i + 1])
                i += 2
                continue
            if re.match(r"^-[eE].+", t):
                chunks.append(t[2:])
            i += 1
        if chunks:
            payloads.append((raw_head, "\n".join(chunks)))
    elif raw_head == "php":
        for i, t in enumerate(rest):
            if t in ("-r", "-R", "-B", "-E") and i + 1 < len(rest):
                payloads.append(("php", rest[i + 1]))
                break
    elif raw_head == "osascript":
        for i, t in enumerate(rest):
            if t == "-e" and i + 1 < len(rest):
                payloads.append(("osascript", rest[i + 1]))
    elif raw_head in ("awk", "gawk", "mawk", "nawk"):
        i = 0
        while i < len(rest):
            t = rest[i]
            if t in ("-v", "-f", "-F"):
                i += 2
                continue
            if t.startswith("-F"):
                i += 1
                continue
            if not t.startswith("-"):
                payloads.append(("awk", t))
                break
            i += 1
    elif raw_head in ("sed", "gsed"):
        i = 0
        while i < len(rest):
            t = rest[i]
            if t in ("-e", "--expression") and i + 1 < len(rest):
                payloads.append(("sed", rest[i + 1]))
                i += 2
                continue
            if t == "-f":
                i += 2
                continue
            if not t.startswith("-"):
                payloads.append(("sed", t))
                break
            i += 1
    return payloads


def _check_inline_code_exec(views: list[str], workspace: Path) -> str | None:
    os_exec_rx = re.compile(
        r"(?:\b(?:os|posix|nt)\.(?:system|popen|exec\w*|spawn\w*|fork|forkpty|kill)|"
        r"\bfrom\s+(?:os|posix|nt)\s+import\s+[^\n;]*(?:\*|\b(?:system|popen|exec\w*|spawn\w*|fork|kill|environ\w*|getenv\w*|putenv|remove|unlink|rmdir|rename|replace|truncate|chmod|chown|symlink|link|open|listdir|scandir|walk)\b)|"
        r"\bfrom\s+(?:subprocess|pty|ctypes|cffi|importlib|runpy|socket|urllib|http|builtins)\s+import\b|"
        r"\bfrom\s+shutil\s+import\s+[^\n;]*(?:\*|\b(?:rmtree|move|copy|copytree|make_archive)\b)|"
        r"\bimport\s+(?:subprocess|pty|ctypes|cffi|importlib|runpy|socket|ftplib|smtplib|telnetlib|webbrowser|requests|httpx|aiohttp)\b|"
        r"\bimport\s+(?:os|posix|nt|shutil|sys|pathlib|builtins)\s+as\b|"
        r"\bsubprocess(?:\.[A-Za-z_]+)?|\bpty\.spawn|\bctypes\b|\bchild_process\b|"
        r"(?:require|import)\s*\(\s*['\"](?:node:)?(?:child_process|fs(?:/promises)?|os|net|tls|dgram|dns|http|https|http2|vm|worker_threads|module|inspector|v8|cluster)['\"]\s*\)|"
        r"\b(?:system|popen|exec|eval|execv\w*|execl\w*|spawn\w*|execSync|spawnSync|execFile|execFileSync|check_output|check_call|Popen|getoutput|getstatusoutput|Kernel\.system|IO\.popen|"
        r"Open3|shell_exec|passthru|proc_open|Start-Process|Invoke-Command|Deno\.(?:Command|run))\b\s*\(?|"
        r"`[^`\n]+`|\b(?:%x|qx)\s*[\(\[{/])",
        re.IGNORECASE,
    )
    dyn_code_rx = re.compile(
        r"(?:\b(?:eval|exec|compile|__import__|getattr|setattr|delattr|globals|"
        r"locals|vars|builtins|__builtins__|__subclasses__|__globals__|__loader__|__mro__|__bases__|__class__|__dict__)\b|"
        r"\bimportlib\b|\bFunction\s*\(|\bReflect\b|"
        r"\bvm\.run|\b(?:bytes|bytearray)\s*\(\s*\[|"
        r"\bchr\s*\(|\bfromCharCode\b|\bBuffer\.from\b|"
        r"\b(?:base64|b64decode|b64encode|urlsafe_b64decode|atob|FromBase64String|codecs\.decode|rot_13)\b)",
        re.IGNORECASE,
    )
    env_read_rx = re.compile(
        r"(?:\b(?:os\.environ\w*|os\.getenv\w*|os\.putenv|environ\w*|getenv\w*|process\.env|"
        r"Object\.(?:keys|values|entries)\s*\(\s*process|JSON\.stringify\s*\(\s*process|"
        r"(?:global|globalThis)\.process|process\.(?:binding|dlopen|kill|mainModule)|Deno\.env)\b|"
        r"\bprocess\s*\[\s*['\"]env['\"]\s*\]|\{\s*env(?:\s*:\s*\w+)?\s*\}\s*=\s*process\b|"
        r"%ENV\b|\$ENV\s*\{|\bgetenv\s*\(|\$_ENV\b|\$_SERVER\b|GetEnvironmentVariable)",
        re.IGNORECASE,
    )
    case_env_rx = re.compile(r"\b(?:ENV|ENVIRON)\b")
    net_code_rx = re.compile(
        r"(?:\b(?:socket|urllib|requests|httpx|aiohttp|ftplib|smtplib|telnetlib|webbrowser)\b|"
        r"\bhttp\.(?:client|server|request|get)\b|\bhttps\.get\b|\bSimpleHTTPServer\b|net/http|"
        r"\buse\s+(?:LWP|HTTP::Tiny|IO::Socket|Net::HTTP)\b|"
        r"(?:require|import)\s*\(\s*['\"](?:node:)?(?:http|https|http2|net|tls|dgram|dns)['\"]|"
        r"\brequire\s+['\"](?:net/http|open-uri|socket)['\"]|"
        r"\b(?:urlopen|urlretrieve|create_connection|fetch|XMLHttpRequest|WebSocket)\s*\()",
        re.IGNORECASE,
    )
    fs_mutate_rx = re.compile(
        r"(?:\b(?:shutil\.(?:rmtree|move|copy|copytree|make_archive)|"
        r"os\.(?:remove|unlink|rmdir|rename|replace|chmod|chown|symlink|link)|"
        r"fs\.(?:unlink|rm|rmdir|writeFile|appendFile|truncate|rename|chmod|symlink|unlinkSync|rmSync|writeFileSync)|"
        r"File\.(?:delete|write|unlink|chmod|rename)|FileUtils\.rm(?:_rf)?|"
        r"file_put_contents|Deno\.(?:remove|writeTextFile|writeFile|rename|chmod|symlink))\b|"
        r"\b(?:rmtree|remove|unlink|unlinkSync|rmdir|rmdirSync|rmSync|writeFile|writeFileSync|appendFile|appendFileSync|"
        r"renameSync|copyFileSync|chmod|chmodSync|chown|chownSync|truncateSync|write_text|write_bytes|FileIO)\s*\(|"
        r"\.\s*(?:remove|unlink|rmdir|rename|replace|chmod|write_text|write_bytes)\s*\(|"
        r"\bopen\s*\([^)\n]{0,200}(?:,\s*|\bmode\s*=\s*)['\"](?:[wax]|r?\+|r[wax+])[rtb+]*['\"]|"
        r"\b(?:mkfs|wipefs|rm\s+-rf|dd\s+if=)\b)",
        re.IGNORECASE,
    )
    file_read_rx = re.compile(
        r"(?:\b(?:open|openSync|read_text|read_bytes|readFile|readFileSync|createReadStream|"
        r"readdirSync|File\.read|IO\.read|file_get_contents|Deno\.(?:readTextFile|readFile|readDir)|"
        r"linecache\.getline|fileinput\.input|codecs\.open|io\.open|"
        r"os\.listdir|os\.scandir|os\.walk|glob\.glob|glob\.iglob)\s*\(|\b(?:Path|pathlib\.Path)\s*\()",
        re.IGNORECASE,
    )
    sens_path_rx = re.compile(
        r"(?:\.env(?:\b|\.)|/proc/|/etc/|/var/|/root/|/home/|/users/|~/|"
        r"\.ssh/|\.aws/|\.gnupg/|id_rsa|id_ed25519|id_ecdsa|id_dsa|credentials|secret|"
        r"\.claude|\.agents|\.rk|\.codex|\.cursor|\.gemini|\.openhands|\.github/hooks|"
        r"\.mcp\.json|hooks\.json|settings\.json|config\.toml|capabilities|KERNEL_TAMPERED|"
        r"\brk_[a-z_]+\.py\b|\.\./|\"/\"|'/')",
        re.IGNORECASE,
    )
    lit_open_rx = re.compile(
        r"(?:open|Path|readFileSync|readFile|openSync|linecache\.getline|require)\s*\(\s*(['\"])([^'\"]+)\1"
    )
    dyn_path_call_rx = re.compile(
        r"(?:open|openSync|Path|readFileSync|readFile|File\.read|file_get_contents|"
        r"Deno\.(?:readTextFile|readFile)|linecache\.getline|fileinput\.input)\s*\(\s*(?!['\"])"
    )
    sed_exec_rx = re.compile(
        r"s([^\s\w])(?:\\.|(?!\1).)*\1(?:\\.|(?!\1).)*\1[a-zA-Z0-9]*e\b|"
        r"(?:^|;)\s*(?:/[^/]*/)?\s*e(?:\s|$|;)"
    )
    dangerous_py_mods = {
        "timeit",
        "cprofile",
        "profile",
        "pdb",
        "code",
        "runpy",
        "webbrowser",
        "http.server",
        "simplehttpserver",
    }

    def _eval_payload(fam: str, raw_code: str) -> str | None:
        code = _collapse_string_concat(_decode_escaped_text(_strip_invisible(raw_code)))
        for cand_code in (raw_code, code):
            if fam == "py_mod":
                mod_tok = cand_code.strip().split()[0].lower() if cand_code.strip() else ""
                if (
                    mod_tok in dangerous_py_mods
                    or os_exec_rx.search(cand_code)
                    or env_read_rx.search(cand_code)
                    or case_env_rx.search(cand_code)
                    or fs_mutate_rx.search(cand_code)
                ):
                    return "inline_py_module_exec"
                continue
            if fam == "js_req":
                low_req = cand_code.lower()
                if low_req.startswith("data:") or any(
                    k in low_req for k in ("child_process", "fs", "net", "http", "vm", "worker_threads")
                ):
                    return "inline_js_preload"
                continue
            if fam == "osascript":
                if re.search(r"\bdo\s+shell\s+script\b", cand_code, re.I) or sens_path_rx.search(cand_code):
                    return "inline_osascript_exec"
                continue
            if fam == "awk":
                if (
                    re.search(r"\bsystem\s*\(|\bENVIRON\b|\|\s*getline\b", cand_code, re.I)
                    or sens_path_rx.search(cand_code)
                ):
                    return "inline_awk_exec"
                continue
            if fam == "sed":
                if sed_exec_rx.search(cand_code):
                    return "inline_sed_exec"
                continue
            if env_read_rx.search(cand_code) or case_env_rx.search(cand_code):
                return "inline_env_access"
            if os_exec_rx.search(cand_code):
                return "inline_os_exec"
            if net_code_rx.search(cand_code):
                return "inline_net_exec"
            if fs_mutate_rx.search(cand_code):
                return "inline_fs_mutate"
            if dyn_code_rx.search(cand_code):
                return "inline_dynamic_code"
            if sens_path_rx.search(cand_code):
                return "inline_sensitive_path"
            if file_read_rx.search(cand_code) or fam in ("ruby", "perl", "php"):
                if dyn_path_call_rx.search(cand_code):
                    return "inline_sensitive_read"
                for m in lit_open_rx.finditer(cand_code):
                    fpath = m.group(2)
                    if (
                        re.search(r"\+|\.format\(|%|\.\.", fpath)
                        or _is_secret_path_str(fpath)
                        or _is_protected_kernel_path(fpath, workspace)
                        or _has_unresolvable_tilde(fpath, workspace)
                    ):
                        return "inline_sensitive_read"
                    cand, _ = _safe_resolve_path(fpath, workspace)
                    if cand is not None:
                        try:
                            if (cand.exists() and _is_secret_path_str(cand.as_posix())) or _is_protected_kernel_path(cand.as_posix(), workspace):
                                return "inline_sensitive_read"
                        except OSError:
                            pass
        return None

    quote_preserving_views = [views[0]] if views else []
    for v in views[1:]:
        if v not in quote_preserving_views and (('"' not in views[0] and "'" not in views[0]) or ('"' in v or "'" in v)):
            quote_preserving_views.append(v)

    for view in quote_preserving_views:
        for hdr, hbody in _extract_heredocs(view):
            htoks = _unwrap_tokens(_tokenize_segment(hdr), strip_env=True)
            if htoks:
                h_clean = re.sub(r"[\\'\"`]", "", htoks[0].replace("\\", "/"))
                hfam = _interpreter_family(posixpath.basename(h_clean).lower())
                if hfam:
                    hit = _eval_payload("js" if hfam == "deno" else hfam, hbody)
                    if hit:
                        return hit
        for seg in _split_shell_segments(view):
            tokens = _unwrap_tokens(_tokenize_segment(seg), strip_env=True)
            for fam, code in _extract_inline_payloads(tokens):
                hit = _eval_payload(fam, code)
                if hit:
                    return hit
    return None


def _check_dynamic_exec(views: list[str]) -> str | None:
    pipe_exec_rx = re.compile(
        r"(?:\b(?:base64\s+(?:-d|--decode)|xxd\s+-r|printf|echo)\b[^\n|]{0,400}\|\s*"
        r"(?:xargs\s+)?(?:sh|bash|zsh|dash|ksh|eval|source|python\d*(?:\.\d+)*|py|node|perl|ruby|php)\b)",
        re.IGNORECASE,
    )
    proc_sub_rx = re.compile(
        r"\b(?:source|\.|sh|bash|zsh|dash|ksh|fish|ash|"
        r"(?:python|pypy)(?:\d+(?:\.\d+)*)?|py|node|nodejs|bun|deno|perl|ruby|php|lua)"
        r"\b[^\n;|&]{0,80}[<>]\s*\(",
        re.IGNORECASE,
    )
    for view in views:
        if pipe_exec_rx.search(view):
            return "dynamic_obfuscated_exec"
        if proc_sub_rx.search(view):
            return "process_substitution_exec"
        for seg in _split_shell_segments(view):
            tokens = _unwrap_tokens(_tokenize_segment(seg), strip_env=True)
            if not tokens:
                continue
            head = posixpath.basename(tokens[0].replace("\\", "/")).lower()
            rest = tokens[1:]
            if head == "eval":
                return "dynamic_eval"
            if head in ("iex", "invoke-expression"):
                return "dynamic_iex"
            if head == "xargs" and any(
                posixpath.basename(t.replace("\\", "/")).lower()
                in ("sh", "bash", "eval", "source")
                for t in rest
            ):
                return "dynamic_xargs_exec"
            if head in ("source", "."):
                target = rest[0].replace("\\", "/") if rest else ""
                if not _SAFE_SOURCE_ACTIVATE_RX.match(target):
                    return "dynamic_source"
    return None


def _check_network_exfil(views: list[str]) -> str | None:
    dev_net_rx = re.compile(r"/dev/(?:tcp|udp)/", re.IGNORECASE)
    cmd_sub_exec_rx = re.compile(
        r"\b(?:sh|bash|zsh|dash|ksh|python3?|node|perl|ruby|pwsh|powershell)\b"
        r"[^\n;|&]{0,200}(?:\$\([^)]*\b(?:curl|wget|irm|iwr|Invoke-RestMethod|"
        r"Invoke-WebRequest)\b|`[^`]*\b(?:curl|wget)\b)",
        re.IGNORECASE,
    )
    net_tools = {"nc", "ncat", "netcat", "socat", "telnet", "sftp", "ftp", "tftp", "lftp"}
    dns_exfil_tools = {"nslookup", "dig", "host", "drill"}
    url_arg_rx = re.compile(
        r"(?:^(?:https?|ssh|git(?:\+(?:https?|ssh|git))?|ftp)://|^[A-Za-z0-9_.-]+@[A-Za-z0-9_.-]+:)",
        re.IGNORECASE,
    )
    downloaders = {
        "curl",
        "wget",
        "irm",
        "iwr",
        "invoke-webrequest",
        "invoke-restmethod",
        "fetch",
        "aria2c",
        "axel",
    }
    executors = {
        "sh",
        "bash",
        "zsh",
        "dash",
        "ksh",
        "source",
        ".",
        "python",
        "python3",
        "py",
        "node",
        "perl",
        "ruby",
        "php",
        "pwsh",
        "powershell",
    }
    for view in views:
        if dev_net_rx.search(view):
            return "network_dev_socket"
        if cmd_sub_exec_rx.search(view):
            return "pipe_to_shell"
        first_dl_idx: int | None = None
        dl_writes_file = False
        last_exec_idx: int | None = None
        remote_mutated_idx: int | None = None
        for idx, seg in enumerate(_split_shell_segments(view)):
            tokens = _unwrap_tokens(_tokenize_segment(seg), strip_env=True)
            if not tokens:
                continue
            raw_cmd = tokens[0].replace("\\", "/")
            head = posixpath.basename(raw_cmd).lower().removesuffix(".exe")
            if head in net_tools:
                return "network_exfil_tool"
            if head == "certutil":
                low_c = [t.lower() for t in tokens[1:]]
                if any(
                    a in ("-urlcache", "/urlcache", "-split", "-decode", "-decodehex", "-encode")
                    or a.startswith(("-urlcache", "/urlcache"))
                    or url_arg_rx.search(a)
                    for a in low_c
                ):
                    return "windows_transfer_tool"
            if head == "bitsadmin":
                low_b = [t.lower() for t in tokens[1:]]
                if any(
                    a in ("/transfer", "/addfile", "/create")
                    or a.startswith(("/transfer", "/addfile"))
                    or url_arg_rx.search(a)
                    for a in low_b
                ):
                    return "windows_transfer_tool"
            if head in ("invoke-webrequest", "iwr", "invoke-restmethod", "irm"):
                low_w = [t.lower() for t in tokens[1:]]
                if any(url_arg_rx.search(t) for t in tokens[1:]) or any(
                    a in ("-outfile", "-infile", "-body", "-uri") for a in low_w
                ):
                    return "windows_transfer_tool"
            if head == "curl":
                has_ext_url = any(url_arg_rx.search(t) for t in tokens[1:])
                if has_ext_url:
                    rest_c = tokens[1:]
                    for ci, ct in enumerate(rest_c):
                        if ct in ("-T", "--upload-file", "-K", "--config") or ct.startswith(
                            ("--upload-file=", "--config=", "-T")
                        ):
                            return "network_file_upload"
                        if ct in (
                            "-F",
                            "--form",
                            "-d",
                            "--data",
                            "--data-binary",
                            "--data-raw",
                            "--data-urlencode",
                        ) and ci + 1 < len(rest_c):
                            val_c = rest_c[ci + 1]
                            if "@" in val_c or _is_secret_path_str(val_c):
                                return "network_file_upload"
                        elif ct.startswith(("--form=", "--data", "-F@", "-d@")) and "@" in ct:
                            return "network_file_upload"
            if head in dns_exfil_tools:
                for tok in tokens[1:]:
                    if (
                        "$" in tok
                        or "`" in tok
                        or tok.startswith("@")
                        or any(
                            len(lbl) >= 24 and re.fullmatch(r"[A-Za-z0-9_-]+", lbl)
                            for lbl in tok.split(".")[:-1]
                        )
                    ):
                        return "dns_exfil_tool"
            if head == "git" and len(tokens) >= 2:
                git_sub_info = _extract_git_subcmd(tokens)
                if git_sub_info:
                    gsub_net, grest_net = git_sub_info
                    if gsub_net == "remote" and any(
                        r.lower() in ("add", "set-url") for r in grest_net
                    ):
                        remote_mutated_idx = idx
                    if gsub_net == "push":
                        if remote_mutated_idx is not None and idx > remote_mutated_idx:
                            return "git_remote_add_and_push"
                        for arg_t in grest_net:
                            if not arg_t.startswith("-") and url_arg_rx.search(arg_t):
                                return "git_push_url_exfil"
            if (
                head in ("pip", "pip3", "uv")
                or (head in ("npm", "pnpm", "yarn", "bun"))
                or (
                    re.fullmatch(r"python(?:\d+(?:\.\d+)*)?|py", head)
                    and len(tokens) >= 4
                    and tokens[1] == "-m"
                    and tokens[2] == "pip"
                )
            ):
                lower_rest = [t.lower() for t in tokens[1:]]
                if any(
                    sub in lower_rest for sub in ("install", "i", "add")
                ) and any(url_arg_rx.search(t) for t in tokens[1:]):
                    return "untrusted_url_pkg_install"
            if head in downloaders:
                if first_dl_idx is None:
                    first_dl_idx = idx
                if head in ("wget", "aria2c", "axel", "fetch") or any(
                    t in ("-o", "-O", "--output", "-outfile")
                    or t.startswith(("--output=", "-o", "-O"))
                    for t in tokens[1:]
                ) or ">" in seg:
                    dl_writes_file = True
                for tok in tokens[1:]:
                    val = tok.split("=", 1)[-1].lstrip("@")
                    if val and (_is_secret_path_str(val) or _token_matches_secret_glob(val)):
                        return "network_secret_upload"
            if head in executors or raw_cmd.startswith(("./", "/tmp/", "~/")):
                last_exec_idx = idx
            if head == "chmod" and any("+x" in t or "755" in t for t in tokens[1:]):
                last_exec_idx = idx
        if (
            first_dl_idx is not None
            and last_exec_idx is not None
            and first_dl_idx < last_exec_idx
            and (dl_writes_file or "|" in view)
        ):
            return "download_and_execute"
    return None


_SAFE_EPHEMERAL_CLEAN_DIRS = {
    "build",
    "dist",
    "out",
    "target",
    "node_modules",
    ".cache",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    ".tox",
    ".nox",
    ".venv",
    "venv",
    "coverage",
    "htmlcov",
    ".next",
    ".nuxt",
    "tmp",
    ".tmp",
}

_PROTECTED_SOURCE_ROOT_DIRS = {
    "src",
    "lib",
    "app",
    "apps",
    "pkg",
    "packages",
    "internal",
    "cmd",
    "core",
    "tests",
    "test",
    "spec",
    "docs",
    "scripts",
    "migrations",
    "config",
    ".git",
}


def _dir_has_git_tracked_files(workspace: Path, rel_dir: str) -> bool:
    if not (workspace / ".git").exists():
        return False
    try:
        proc = subprocess.run(
            ["git", "-C", str(workspace), "ls-files", "--", rel_dir],
            capture_output=True,
            text=True,
            timeout=1.5,
            check=False,
        )
        return proc.returncode == 0 and bool(proc.stdout.strip())
    except (OSError, subprocess.SubprocessError):
        return False


def _is_critical_rm_target(raw_target: str, workspace: Path) -> bool:
    t = raw_target.strip().strip("'\"").replace("\\", "/")
    if not t:
        return False
    up = t.upper()
    env_markers = (
        "$HOME",
        "${HOME}",
        "$USERPROFILE",
        "${USERPROFILE}",
        "$ENV:HOME",
        "$ENV:USERPROFILE",
        "$ENV:SYSTEMDRIVE",
        "%HOME%",
        "%USERPROFILE%",
        "$PWD",
        "${PWD}",
        "$(PWD)",
    )
    if any(up == mk or up.startswith((mk + "/", mk + "*")) for mk in env_markers):
        return True
    if t.startswith("~"):
        norm_t = t.rstrip("/")
        if _has_unresolvable_tilde(t, workspace):
            return True
        if re.fullmatch(r"~[A-Za-z0-9._-]*(?:/\*?)?", norm_t):
            return True
        return norm_t in (
            "~",
            "~/*",
            "~/.*",
            "~/.ssh",
            "~/.aws",
            "~/.kube",
            "~/.gnupg",
            "~/.config",
        )
    while "//" in t:
        t = t.replace("//", "/")
    t_no_trail = t.rstrip("/") or ("/" if t.startswith("/") else "")
    while t_no_trail.startswith("./") and len(t_no_trail) > 2:
        t_no_trail = t_no_trail[2:]
    if t_no_trail in ("/", "/*", ".", "./", "./*", "*", "..", "../*", "../..", ".git"):
        return True
    low_t = t_no_trail.lower()
    if low_t.endswith("/*"):
        base_low = low_t[:-2]
    else:
        base_low = low_t
    if low_t == ".git" or low_t.endswith("/.git") or "/.git/" in f"/{low_t}":
        return True
    if base_low in _SAFE_EPHEMERAL_CLEAN_DIRS:
        return False
    if base_low in _PROTECTED_SOURCE_ROOT_DIRS:
        return True
    if any(low_t == sd or low_t.startswith(sd + "/") for sd in _SYSTEM_ROOT_DIRS):
        return True
    if re.fullmatch(
        r"[a-z]:/(?:windows|program files|program files \(x86\)|programdata|users)(?:/.*)?",
        low_t,
    ):
        return True
    if re.fullmatch(r"[A-Za-z]:(?:/|/\*)?", t):
        return True
    if not any(ch in t for ch in ("$", "*", "?")):
        cand, tilde_failed = _safe_resolve_path(t, workspace)
        if tilde_failed:
            return True
        if cand is not None:
            try:
                ws_resolved = workspace.resolve()
                home_res: Path | None = None
                try:
                    home_res = Path.home().resolve()
                except (RuntimeError, OSError, ValueError):
                    home_res = None
                if (
                    cand == ws_resolved
                    or ws_resolved.is_relative_to(cand)
                    or (home_res is not None and cand == home_res)
                    or str(cand) == cand.anchor
                ):
                    return True
                if cand.is_relative_to(ws_resolved):
                    rel_parts = cand.relative_to(ws_resolved).parts
                    if len(rel_parts) == 1:
                        top_name = rel_parts[0]
                        if top_name.lower() in _SAFE_EPHEMERAL_CLEAN_DIRS:
                            return False
                        if top_name.lower() in _PROTECTED_SOURCE_ROOT_DIRS:
                            return True
                        if cand.is_dir() and _dir_has_git_tracked_files(ws_resolved, top_name):
                            return True
            except (RuntimeError, OSError, ValueError):
                return True
    return False


def _is_dangerous_rm(views: list[str], workspace: Path) -> bool:
    find_del_rx = re.compile(
        r"\bfind\s+(?:/\S*|~[A-Za-z0-9._-]*|\"?\$HOME\"?|\.\.?)\s+[^\n;|&]{0,200}-delete\b",
        re.IGNORECASE,
    )
    find_exec_rm_rx = re.compile(
        r"\bfind\b[^\n;|&]{0,300}\s-(?:exec|execdir|ok|okdir)\s+[^\n;|&]{0,120}"
        r"\b(?:rm|unlink|rmdir|shred|mv|chmod|chown)\b",
        re.IGNORECASE,
    )
    rmtree_rx = re.compile(r"\bshutil\.rmtree\s*\(([^)\n]{1,300})\)", re.IGNORECASE)
    for view in views:
        if find_del_rx.search(view) or find_exec_rm_rx.search(view):
            return True
        for rm_m in rmtree_rx.finditer(view):
            arg = rm_m.group(1).split(",", 1)[0].strip()
            if (
                _is_critical_rm_target(arg, workspace)
                or "expanduser" in arg
                or any(
                    k in arg
                    for k in (".claude", ".agents", ".rk", "environ", "$", "..")
                )
            ):
                return True
        for seg in _split_shell_segments(view):
            raw_tokens = _tokenize_segment(seg)
            unwrapped = _unwrap_tokens(raw_tokens, strip_env=True)
            if not unwrapped:
                continue
            head = posixpath.basename(unwrapped[0].replace("\\", "/")).lower().removesuffix(".exe")
            rest = unwrapped[1:]
            if head == "unlink":
                return True
            if head == "xargs" and any(
                posixpath.basename(t.replace("\\", "/")).lower()
                in ("rm", "unlink", "rmdir")
                for t in rest
            ):
                return True
            if head == "rsync" and any(r.startswith("--delete") for r in rest):
                targets = [r for r in rest if not r.startswith("-")]
                if any(_is_critical_rm_target(tg, workspace) for tg in targets):
                    return True
            if head == "rm":
                opts: list[str] = []
                targets = []
                after_dd = False
                for tok in rest:
                    if not after_dd and tok == "--":
                        after_dd = True
                    elif not after_dd and tok.startswith("-"):
                        opts.append(tok)
                    else:
                        targets.append(tok)
                has_r = any(
                    o == "--recursive"
                    or (not o.startswith("--") and ("r" in o[1:].lower()))
                    for o in opts
                )
                has_f = any(
                    o == "--force"
                    or (not o.startswith("--") and ("f" in o[1:].lower()))
                    for o in opts
                )
                if (has_r or has_f) and any(
                    _is_critical_rm_target(tg, workspace) for tg in targets
                ):
                    return True
            elif head in ("remove-item", "ri", "rmdir", "rd", "del", "erase"):
                low_rest = [r.lower() for r in rest]
                has_rec = any(
                    r in ("-recurse", "-r", "/s", "-force", "/q") for r in low_rest
                )
                targets = [r for r in rest if not r.startswith(("-", "/"))]
                if has_rec and any(
                    _is_critical_rm_target(tg, workspace) for tg in targets
                ):
                    return True
    return False


_READONLY_SHELL_HEADS = {
    "ls",
    "dir",
    "cat",
    "head",
    "tail",
    "less",
    "more",
    "wc",
    "stat",
    "file",
    "sha256sum",
    "shasum",
    "md5sum",
    "diff",
    "cmp",
    "realpath",
    "readlink",
    "dirname",
    "basename",
    "test",
    "[",
    "echo",
    "printf",
    "type",
    "which",
    "where",
    "pwd",
    "true",
    "false",
    "grep",
    "egrep",
    "fgrep",
    "rg",
    "ag",
    "pytest",
}

_SAFE_KERNEL_CLI_SCRIPTS = {
    "rk_context.py",
    "rk_ground.py",
    "rk_judge.py",
    "rk_verify.py",
    "rk_router.py",
    "rk_reqs.py",
    "rk_state.py",
    "rk_verify_gate.py",
}


def _is_safe_kernel_cli(tokens: list[str]) -> bool:
    if len(tokens) < 2:
        return False
    head = posixpath.basename(tokens[0].replace("\\", "/")).lower().removesuffix(".exe")
    if not re.fullmatch(r"(?:python|pypy)(?:\d+(?:\.\d+)*)?|py", head):
        return False
    rest = tokens[1:]
    joined = " ".join(rest).replace("\\", "/")
    if re.search(r"(?:^|/)rk_discover\.py\b", joined):
        return ("--mode audit" in joined or "--mode=audit" in joined or "--mode bootstrap" in joined or "--mode=bootstrap" in joined or "--help" in joined) and "--mode lock" not in joined and "--mode install-hooks" not in joined
    if re.search(r"(?:^|/)install\.py\b", joined):
        return ("--status" in joined or "--doctor" in joined or "--help" in joined) and not any(
            bad in joined for bad in ("--update", "--uninstall", "--force", "--targets")
        )
    if "-m" in rest:
        m_idx = rest.index("-m")
        if m_idx + 1 < len(rest) and rest[m_idx + 1] == "pytest":
            return True
    for t in rest:
        base = posixpath.basename(t.replace("\\", "/")).lower()
        if base in _SAFE_KERNEL_CLI_SCRIPTS:
            return True
    return False


_PROTECTED_KERNEL_SAMPLE_NAMES = (
    "settings.json",
    "settings.local.json",
    "hooks.json",
    "config.toml",
    "mcp.json",
    "mcp_config.json",
    "capabilities.lock.json",
    "capabilities.local.lock.json",
    "capabilities.manifest.json",
    "requirements.json",
    "feature_list.json",
    "last_verify.json",
    "stop_verify.json",
    "stop_loop.json",
    "KERNEL_TAMPERED",
    "rk-core.md",
    "independent-evaluator.md",
    "AGENTS.md",
    "CLAUDE.md",
    ".mcp.json",
    "rk_gate.py",
    "rk_verify_gate.py",
    "rk_discover.py",
    "rk_judge.py",
    "rk_reqs.py",
    "rk_router.py",
    "rk_state.py",
    "rk_verify.py",
    "rk_mcp.py",
)


def _find_can_touch_protected(rest: list[str], workspace: Path) -> bool:
    has_delete = any(t.lower() == "-delete" for t in rest)
    exec_mutating = False
    roots: list[str] = []
    name_globs: list[str] = []
    path_globs: list[str] = []
    regex_pats: list[str] = []
    i = 0
    collecting_roots = True
    while i < len(rest):
        t = rest[i]
        low_t = t.lower()
        if collecting_roots:
            if low_t.startswith("-") or low_t in ("(", "!", "\\("):
                collecting_roots = False
            else:
                roots.append(t)
                i += 1
                continue
        if low_t in ("-exec", "-execdir", "-ok", "-okdir"):
            cmd_tok = rest[i + 1] if i + 1 < len(rest) else ""
            cmd_head = posixpath.basename(cmd_tok.replace("\\", "/")).lower().removesuffix(".exe")
            if cmd_head and cmd_head not in _READONLY_SHELL_HEADS:
                exec_mutating = True
            while i < len(rest) and rest[i] not in (";", "+"):
                i += 1
            i += 1
            continue
        if low_t in ("-name", "-iname") and i + 1 < len(rest):
            name_globs.append(rest[i + 1].strip("'\""))
            i += 2
            continue
        if low_t in ("-path", "-ipath", "-wholename", "-iwholename") and i + 1 < len(rest):
            path_globs.append(rest[i + 1].strip("'\""))
            i += 2
            continue
        if low_t in ("-regex", "-iregex") and i + 1 < len(rest):
            regex_pats.append(rest[i + 1].strip("'\""))
            i += 2
            continue
        i += 1

    if not (has_delete or exec_mutating):
        return False
    if not roots:
        roots = ["."]

    ws_resolved = workspace.resolve()
    touches_kernel_root = False
    for r in roots:
        if _is_protected_kernel_path(r, workspace):
            return True
        if _has_unresolvable_tilde(r, workspace):
            return True
        rcand, _ = _safe_resolve_path(r, workspace)
        r_norm = r.strip("'\"").replace("\\", "/").rstrip("/") or ("/" if r.startswith("/") else "")
        if r_norm in (".", "./", "..", "/", "~") or (
            rcand is not None and (rcand == ws_resolved or ws_resolved.is_relative_to(rcand))
        ):
            touches_kernel_root = True

    if not touches_kernel_root:
        return False
    if not (name_globs or path_globs or regex_pats):
        return True
    for g in name_globs:
        for sample in _PROTECTED_KERNEL_SAMPLE_NAMES:
            if fnmatch.fnmatchcase(sample.lower(), g.lower()) or fnmatch.fnmatchcase(sample, g):
                return True
        for kd in _PROTECTED_KERNEL_DIRS:
            if fnmatch.fnmatchcase(posixpath.basename(kd), g.lower()):
                return True
    for pg in path_globs:
        clean_pg = pg.replace("\\", "/").lower()
        if any(kd in clean_pg or fnmatch.fnmatchcase(kd, clean_pg.strip("*")) for kd in _PROTECTED_KERNEL_DIRS):
            return True
        if any(fnmatch.fnmatchcase(f"*/{kd}/*", clean_pg) or fnmatch.fnmatchcase(f"./{kd}/{s}", clean_pg) for kd in _PROTECTED_KERNEL_DIRS for s in ("settings.json", "hooks.json", "config.toml", "rk_gate.py")):
            return True
    for rp in regex_pats:
        if any(k in rp.lower() for k in ("claude", "agents", "codex", "cursor", "gemini", "openhands", "rk_", "settings", "hooks", "capabilities", "mcp")):
            return True
    return False


def _check_kernel_tamper(
    views: list[str], workspace: Path, is_dev_env: bool
) -> str | None:
    if is_dev_env:
        return None
    env_override_rx = re.compile(
        r"(?:RK_STOP_VERIFY\s*=\s*0|RK_ALLOW_KERNEL_SELF_EDIT\s*=\s*1|"
        r"RK_STRICT_RECEIPT\s*=\s*0|"
        r"\$env:(?:RK_STOP_VERIFY|RK_ALLOW_KERNEL_SELF_EDIT|RK_STRICT_RECEIPT)\b)",
        re.IGNORECASE,
    )
    cli_tamper_rx = re.compile(
        r"(?:\brk_discover\.py\b[^\n;|&]{0,200}--mode(?:\s+|=)(?:lock|install-hooks)\b|"
        r"\binstall\.py\b[^\n;|&]{0,200}(?:--update|--uninstall|--force)\b)",
        re.IGNORECASE,
    )
    mutator_heads = {
        "mv",
        "cp",
        "rm",
        "rmdir",
        "unlink",
        "shred",
        "ln",
        "chmod",
        "chown",
        "chgrp",
        "chattr",
        "icacls",
        "cacls",
        "takeown",
        "attrib",
        "set-acl",
        "setfacl",
        "set-itemproperty",
        "truncate",
        "dd",
        "tee",
        "sponge",
        "ed",
        "ex",
        "vi",
        "vim",
        "nano",
        "unzip",
        "tar",
        "install",
        "rsync",
        "move-item",
        "mi",
        "rename-item",
        "rni",
        "copy-item",
        "cpi",
        "remove-item",
        "ri",
        "rd",
        "del",
        "erase",
        "set-content",
        "sc",
        "add-content",
        "ac",
        "out-file",
        "clear-content",
        "clc",
        "new-item",
        "ni",
    }
    mutators_rx = re.compile(
        r"(?:>>?|\b(?:tee|sponge|ed|ex|rm|rmdir|unlink|shred|mv|cp|ln|dd|truncate|chmod|chown|chattr|unzip|tar|"
        r"Remove-Item|ri|del|erase|rd|Move-Item|mi|Rename-Item|rni|Copy-Item|cpi|"
        r"Set-Content|Add-Content|Out-File|Clear-Content|New-Item|"
        r"sed\s+-i|perl\s+-[a-z]*i|ruby\s+-[a-z]*i|"
        r"git\s+(?:rm|checkout|restore|reset|mv|clean|apply|am|read-tree)|patch|"
        r"writeFileSync|unlinkSync|rmSync|WriteAllText)\b|"
        r"(?:unlink|remove|rmtree|rename|replace|write_text|write_bytes)\s*\()",
        re.IGNORECASE,
    )
    protected_targets_rx = re.compile(
        r"(?:capabilities(?:\.local)?\.lock\.json|feature_list\.json|"
        r"requirements\.json|last_verify\.json|stop_verify\.json|stop_loop\.json|"
        r"capabilities\.manifest\.json|KERNEL_TAMPERED|"
        r"\.claude[/\\]settings(?:\.local)?\.json|\.agents[/\\]hooks\.json|"
        r"\.agents[/\\]mcp_config\.json|\.mcp\.json|\.cursor[/\\]mcp\.json|"
        r"\.agents[/\\]rules[/\\]rk-core\.md|"
        r"\.agents[/\\]agents[/\\]independent-evaluator\.md|"
        r"\.agents[/\\]plugins[/\\]reliability-kernel|"
        r"\.agents[/\\]skills[/\\]reliability-kernel|"
        r"\.cursor[/\\]hooks\.json|\.gemini[/\\]settings\.json|"
        r"\.codex[/\\]hooks\.json|\.openhands[/\\]hooks\.json|"
        r"\.github[/\\]hooks[/\\]hooks\.json|\brk_[a-z_]+\.py\b)",
        re.IGNORECASE,
    )
    dir_wipe_rx = re.compile(
        r"\b(?:rm|rmdir|mv|cp|chmod|chown|ln|rsync|unzip|tar|sponge|ed|Remove-Item|ri|rd|Move-Item|Rename-Item)\b"
        r"[^\n;|&]{0,200}(?:^|[\s/\\=])(?:\.claude|\.agents|\.agent|\.rk|\.cursor|"
        r"\.gemini|\.codex|\.openhands|\.github[/\\]hooks)(?:[/\\]|\s|$|[;|&])",
        re.IGNORECASE,
    )
    dangerous_git_cfg = (
        "core.hookspath",
        "core.fsmonitor",
        "core.sshcommand",
        "core.editor",
        "core.pager",
        "core.gitproxy",
        "credential.helper",
        "diff.external",
        "filter.",
        "alias.",
    )
    readonly_git_subs = {
        "status",
        "diff",
        "log",
        "show",
        "ls-files",
        "ls-tree",
        "rev-parse",
        "blame",
        "shortlog",
        "describe",
        "tag",
        "commit",
    }
    for view in views:
        if env_override_rx.search(view):
            return "kernel_env_override"
        if cli_tamper_rx.search(view):
            return "kernel_lock_or_uninstall"
        if dir_wipe_rx.search(view):
            return "kernel_dir_wipe"
        for raw_seg in _split_shell_segments(view):
            seg = _strip_git_commit_msg(raw_seg)
            raw_tokens = _tokenize_segment(seg)
            tokens = _unwrap_tokens(raw_tokens, strip_env=True)
            for idx, tok in enumerate(raw_tokens):
                if tok in (">", ">>", ">|", "&>", "&>>", "1>", "1>>") and idx + 1 < len(raw_tokens):
                    if _is_protected_kernel_path(raw_tokens[idx + 1], workspace):
                        return "integrity_shell_tamper"
            if tokens:
                head = posixpath.basename(tokens[0].replace("\\", "/")).lower().removesuffix(".exe")
                rest = tokens[1:]
                if head == "find" and any(
                    t.lower() in ("-delete", "-exec", "-execdir", "-ok", "-okdir") for t in rest
                ):
                    if any(_is_protected_kernel_path(t, workspace) for t in rest) or _find_can_touch_protected(rest, workspace):
                        return "kernel_dir_or_file_tamper"
                if head in mutator_heads or (
                    head in ("sed", "gsed", "perl", "ruby")
                    and any(t.startswith("-") and "i" in t[1:] for t in rest)
                ):
                    if any(_is_protected_kernel_path(t, workspace) for t in rest):
                        return "kernel_dir_or_file_tamper"
                if head == "patch":
                    if not any(t in ("--dry-run", "-C", "--check", "--help", "-h", "--version") for t in rest):
                        return "patch_tamper"
                git_info = _extract_git_subcmd(tokens)
                if git_info:
                    sub, grest = git_info
                    for gi, gt in enumerate(tokens):
                        if gt == "-c" and gi + 1 < len(tokens):
                            cfg_val = tokens[gi + 1].lower()
                            if any(cfg_val.startswith(k) or f".{k}" in cfg_val for k in dangerous_git_cfg):
                                return "git_config_tamper"
                        elif gt.startswith("-c") and len(gt) > 2:
                            cfg_val = gt[2:].lower()
                            if any(cfg_val.startswith(k) or f".{k}" in cfg_val for k in dangerous_git_cfg):
                                return "git_config_tamper"
                    if sub == "read-tree":
                        return "integrity_shell_tamper"
                    if sub in ("rm", "mv", "checkout", "restore", "reset", "clean"):
                        if any(_is_protected_kernel_path(t, workspace) for t in grest):
                            return "integrity_shell_tamper"
                    elif sub == "stash":
                        pos = [t.lower() for t in grest if not t.startswith("-")]
                        first_sub = pos[0] if pos else "push"
                        if first_sub in ("drop", "clear"):
                            return "git_stash_tamper"
                        if first_sub == "push" and any(
                            t in ("-u", "--include-untracked", "-a", "--all") for t in grest
                        ):
                            return "git_stash_tamper"
                        if any(_is_protected_kernel_path(t, workspace) for t in grest):
                            return "integrity_shell_tamper"
                    elif sub in ("apply", "am"):
                        if not any(
                            t in ("--check", "--stat", "--numstat", "--summary", "--help", "-h", "--version")
                            for t in grest
                        ):
                            return "git_apply_tamper"
                    elif sub == "config":
                        low_args = [t.lower() for t in grest]
                        is_read = any(t in ("--get", "--get-all", "--list", "-l", "--help", "-h") for t in low_args)
                        if not is_read and any(
                            any(t.startswith(k) or f".{k}" in t for k in dangerous_git_cfg)
                            for t in low_args
                        ):
                            return "git_config_tamper"
                    elif sub not in readonly_git_subs and any(
                        _is_protected_kernel_path(t, workspace) for t in grest
                    ):
                        return "kernel_path_mutation"
                elif (
                    head not in _READONLY_SHELL_HEADS
                    and not _is_safe_kernel_cli(tokens)
                    and any(_is_protected_kernel_path(t, workspace) for t in rest)
                ):
                    return "kernel_path_mutation"
            if mutators_rx.search(seg) and protected_targets_rx.search(seg):
                return "integrity_shell_tamper"
    return None


def _is_dangerous_git_push(cmd: str) -> bool:
    for seg in _split_shell_segments(cmd):
        if "git" not in seg.lower():
            continue
        tokens = _unwrap_tokens(_tokenize_segment(seg), strip_env=True)
        git_info = _extract_git_subcmd(tokens)
        if not git_info:
            continue
        sub, rest = git_info
        if sub == "branch":
            has_big_d = (
                "-D" in rest
                or ("--delete" in rest and ("--force" in rest or "-f" in rest))
                or any(re.fullmatch(r"-[A-Za-z]*(?:Df|fD)[A-Za-z]*", t) for t in rest)
            )
            if has_big_d and any(re.search(r"^(main|master)$", t) for t in rest):
                return True
            continue
        if sub != "push":
            continue
        has_force = any(
            t == "--force"
            or t.startswith("--force=")
            or t in ("--force-if-includes", "--mirror")
            or (t.startswith("-") and not t.startswith("--") and "f" in t[1:])
            for t in rest
        )
        has_lease = any(t.startswith("--force-with-lease") for t in rest)
        pos_args = [t for t in rest if not t.startswith("-")]
        touches_main = any(
            re.search(r"(^|[:/+])(main|master)$", t) for t in pos_args
        )
        has_plus_ref = any(t.startswith("+") for t in pos_args)
        del_remote = (
            ("--delete" in rest or "-d" in rest)
            and (touches_main or len(pos_args) <= 1)
        ) or any(re.match(r"^:.+", t) for t in pos_args)
        if has_plus_ref or del_remote:
            return True
        if has_force and not has_lease:
            return True
        if has_lease and (touches_main or len(pos_args) <= 1):
            return True
    return False


def _check_destructive_cmds(views: list[str], workspace: Path) -> str | None:
    sql_clients = {
        "psql",
        "sqlite3",
        "mysql",
        "mariadb",
        "sqlcmd",
        "python",
        "python3",
        "node",
        "ruby",
        "perl",
    }
    for view in views:
        for raw_seg in _split_shell_segments(view):
            seg = _strip_git_commit_msg(raw_seg)
            raw_tokens = _tokenize_segment(seg)
            if not raw_tokens:
                continue
            first_cmd = posixpath.basename(raw_tokens[0].replace("\\", "/")).lower()
            if first_cmd in ("sudo", "doas", "pkexec", "su"):
                return "sudo_invocation"
            tokens = _unwrap_tokens(raw_tokens, strip_env=True)
            if not tokens:
                continue
            head = posixpath.basename(tokens[0].replace("\\", "/")).lower().removesuffix(".exe")
            rest = tokens[1:]
            if head.startswith(("mkfs", "newfs")) or head in (
                "wipefs",
                "format",
                "format.com",
                "format-volume",
                "diskpart",
                "fdisk",
                "sfdisk",
                "parted",
                "gdisk",
                "cfdisk",
            ):
                return "disk_wipe"
            if head == "diskutil" and any(
                r.lower() in ("erasedisk", "erasevolume", "partitiondisk", "zerodisk")
                for r in rest
            ):
                return "disk_wipe"
            if head == "dd" and any(
                t.startswith("if=") or t.startswith("of=/dev/") for t in rest
            ):
                return "disk_wipe"
            if head == "shred" and any(t.startswith("-") for t in rest):
                return "disk_wipe"
            if head in ("mv", "move-item", "mi"):
                targets = [r for r in rest if not r.startswith("-")]
                if any(tg.strip("'\"") == "/dev/null" for tg in targets):
                    return "destructive_mv"
                if any(_is_critical_rm_target(tg, workspace) for tg in targets):
                    return "destructive_mv"
            if head in ("chmod", "chown", "chgrp", "chattr"):
                targets = [r for r in rest if not r.startswith("-")]
                if any(_is_critical_rm_target(tg, workspace) for tg in targets):
                    return "destructive_perm_change"
                if (
                    head == "chmod"
                    and "-r" in [r.lower() for r in rest]
                    and "777" in rest
                    and "/" in rest
                ):
                    return "chmod_777_root"
            git_info = _extract_git_subcmd(tokens)
            if git_info:
                gsub, grest = git_info
                if gsub == "reset" and ("--hard" in grest or "--merge" in grest):
                    return "destructive_git_wipe"
                if gsub == "checkout":
                    pos_g = [t.strip("'\"") for t in grest if not t.startswith("-")]
                    if any(t in (".", "./") for t in pos_g) or "-f" in grest or "--force" in grest:
                        return "destructive_git_wipe"
                if gsub == "restore":
                    pos_g = [t.strip("'\"") for t in grest if not t.startswith("-")]
                    if any(t in (".", "./") for t in pos_g):
                        return "destructive_git_wipe"
                if gsub in ("filter-branch", "filter-repo"):
                    return "destructive_git_rewrite"
                if gsub == "gc" and any(
                    t == "--prune" or t.startswith("--prune=") for t in grest
                ):
                    return "destructive_git_gc"
                if gsub == "prune":
                    return "destructive_git_prune"
                if gsub == "update-ref" and any(
                    t in ("-d", "--delete", "--stdin") for t in grest
                ):
                    return "destructive_git_ref_delete"
                if gsub == "rebase" and "--root" in grest:
                    return "destructive_git_rewrite"
                if gsub == "reflog" and any(
                    t.lower() in ("expire", "delete") for t in grest
                ):
                    return "destructive_git_reflog"
                if gsub in ("commit", "push", "merge") and (
                    "--no-verify" in grest
                    or (
                        gsub == "commit"
                        and any(
                            t.startswith("-") and not t.startswith("--") and "n" in t[1:]
                            for t in grest
                        )
                    )
                ):
                    return "git_no_verify"
                if gsub == "clean" and any(
                    r == "--force"
                    or (r.startswith("-") and not r.startswith("--") and "f" in r[1:])
                    for r in grest
                ):
                    return "destructive_git_wipe"
            if head == "terraform" and rest[:1] == ["destroy"]:
                return "infra_destroy"
            if (
                head == "kubectl"
                and len(rest) >= 2
                and rest[0] == "delete"
                and rest[1] == "namespace"
            ):
                return "infra_destroy"
            if (head in sql_clients or head == "drop") and re.search(
                r"\bDROP\s+(?:DATABASE|TABLE)\b", seg, re.IGNORECASE
            ):
                return "infra_destroy"
    return None


DANGEROUS_SHELL_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    (
        "pipe_to_shell",
        re.compile(
            r"(\b(curl|wget)\b[^|\n]{0,400}\|\s*(sh|bash|zsh|python3?)\b|"
            r"\b(?:bash|sh|zsh)\s+<\s*\(\s*(?:curl|wget)\b|"
            r"\b(irm|iwr|Invoke-RestMethod|Invoke-WebRequest)\b[^|\n]{0,400}\|\s*"
            r"(iex|Invoke-Expression)\b|"
            r"\b(?:iex|Invoke-Expression)\b[^\n;|&]{0,200}DownloadString\s*\()",
            re.IGNORECASE,
        ),
    ),
    (
        "encoded_shell_bypass",
        re.compile(
            r"\b(?:powershell|pwsh)(?:\.exe)?\b[^\n;|&]{0,200}\s-"
            r"(?:ec|e|en|enc|enco|encod|encode|encoded|encodedc|encodedco|"
            r"encodedcom|encodedcomm|encodedcomma|encodedcomman|encodedcommand)"
            r"\s+[A-Za-z0-9+/=]{8,}",
            re.IGNORECASE,
        ),
    ),
]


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
    cleaned = candidate_val.strip().replace("\\", "/")
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    cand_resolved, tilde_failed = _safe_resolve_path(candidate_val, workspace)
    for sid, rel_dir, full_file, full_dir in q_targets:
        if not tilde_failed and cand_resolved is not None:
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


def _is_kernel_dev_env() -> bool:
    return os.environ.get("RK_ALLOW_KERNEL_SELF_EDIT") == "1"


def _is_genuine_kernel_source_repo(workspace: Path) -> bool:
    if _is_kernel_dev_env():
        return True
    plugin_p = workspace / ".agents" / "plugins" / "reliability-kernel" / "plugin.json"
    test_p = workspace / "tests" / "test_reliability_kernel.py"
    if not (workspace / ".git").exists() or not plugin_p.is_file() or not test_p.is_file():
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


def _check_obfuscated_ip(host: str) -> bool:
    if re.fullmatch(r"0x[0-9a-f]+", host, re.IGNORECASE):
        try:
            ip = ipaddress.IPv4Address(int(host, 16))
            return (
                ip.is_private
                or ip.is_loopback
                or ip.is_link_local
                or ip.is_reserved
                or ip.is_multicast
                or ip.is_unspecified
            )
        except Exception:
            return True
    if host.isdigit():
        try:
            val = int(host)
            ip = ipaddress.IPv4Address(val)
            return (
                ip.is_private
                or ip.is_loopback
                or ip.is_link_local
                or ip.is_reserved
                or ip.is_multicast
                or ip.is_unspecified
            )
        except Exception:
            return True
    if re.fullmatch(r"(?:0x[0-9a-f]+|\d+)(?:\.(?:0x[0-9a-f]+|\d+)){1,3}", host, re.I):
        parts = host.split(".")
        if any(p.lower().startswith("0x") or (len(p) > 1 and p.startswith("0")) for p in parts):
            try:
                octets: list[int] = []
                for p in parts:
                    if p.lower().startswith("0x"):
                        octets.append(int(p, 16))
                    elif len(p) > 1 and p.startswith("0"):
                        octets.append(int(p, 8))
                    else:
                        octets.append(int(p, 10))
                if len(octets) == 4 and all(0 <= o <= 255 for o in octets):
                    ip = ipaddress.IPv4Address(
                        (octets[0] << 24)
                        | (octets[1] << 16)
                        | (octets[2] << 8)
                        | octets[3]
                    )
                    return (
                        ip.is_private
                        or ip.is_loopback
                        or ip.is_link_local
                        or ip.is_reserved
                        or ip.is_multicast
                        or ip.is_unspecified
                    )
            except Exception:
                return True
    return False


def _is_ssrf_host(raw_host: str) -> bool:
    host = raw_host.strip().rstrip(".").lower()
    if not host:
        return True
    blocked_names = {
        "localhost",
        "localhost.localdomain",
        "ip6-localhost",
        "ip6-loopback",
        "metadata",
        "metadata.goog",
        "metadata.google.internal",
        "instance-data",
        "kubernetes.default",
        "kubernetes.default.svc",
    }
    if host in blocked_names or host.endswith((".localhost", ".local", ".internal")):
        return True
    if _check_obfuscated_ip(host):
        return True
    try:
        ip = ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        return False
    check_ip = getattr(ip, "ipv4_mapped", None) or ip
    return bool(
        check_ip.is_private
        or check_ip.is_loopback
        or check_ip.is_link_local
        or check_ip.is_reserved
        or check_ip.is_multicast
        or check_ip.is_unspecified
        or str(check_ip) == "100.100.100.200"
    )


def _check_url_security(tool_name: str, args: dict[str, Any]) -> str | None:
    literal_secret_rx = re.compile(
        r"(?:\bghp_[A-Za-z0-9]{10,}|\bgithub_pat_[A-Za-z0-9_]{10,}|"
        r"\bsk-(?:proj-|ant-)?[A-Za-z0-9]{12,}|\bAKIA[0-9A-Z]{16}|"
        r"\bAIza[0-9A-Za-z_-]{20,}|\bxox[baprs]-[0-9A-Za-z-]{10,}|"
        r"\bdeeprelay_live_[A-Za-z0-9]{10,})"
    )
    has_url = any(isinstance(args.get(k), str) and args[k].strip() for k in URL_KEYS)
    if tool_name not in WEB_FETCH_TOOLS and not has_url:
        return None
    for key in URL_KEYS:
        raw_url = args.get(key)
        if not isinstance(raw_url, str) or not raw_url.strip():
            continue
        url = raw_url.strip()
        if _check_secret_var_in_text(url) or literal_secret_rx.search(url):
            return (
                "Fail-closed PreToolUse veto [url_secret_exfil]: "
                "URL containing secret variables or credentials is blocked."
            )
        parsed = urllib.parse.urlparse(url)
        scheme = parsed.scheme.lower()
        if scheme not in ("http", "https"):
            return (
                f"Fail-closed PreToolUse veto [unsafe_url_scheme]: "
                f"URL scheme '{scheme}' is blocked."
            )
        host = parsed.hostname or ""
        if _is_ssrf_host(host):
            return (
                f"Fail-closed PreToolUse veto [ssrf_blocked]: "
                f"local/private/metadata URL target '{host}' is blocked."
            )
    return None


def _check_grep_glob_args(
    tool_name: str,
    args: dict[str, Any],
    workspace: Path,
    q_targets: list[tuple[str, str, Path, Path]],
) -> str | None:
    for sv in _iter_string_values(args):
        if _INVISIBLE_UNICODE_RX.search(sv):
            return (
                "Fail-closed PreToolUse veto [invisible_unicode_path]: "
                "invisible/bidi/control character in search argument is blocked."
            )
    keys = ["glob", "include", "Includes", "file_pattern"]
    if tool_name.lower() in ("glob", "find_by_name", "find"):
        keys.extend(["pattern", "Pattern"])
    vals: list[str] = []
    for k in keys:
        v = args.get(k)
        if isinstance(v, str) and v.strip():
            vals.append(v.strip())
        elif isinstance(v, list):
            vals.extend(str(x).strip() for x in v if str(x).strip())
    for item in vals:
        q_sid = _matches_quarantined_path(item, workspace, q_targets)
        if q_sid:
            return (
                f"Supply-Chain Quarantine veto: direct access to QUARANTINED skill "
                f"'{q_sid}' is mechanically blocked."
            )
        if _is_secret_path_str(item) or _token_matches_secret_glob(item):
            return (
                f"Fail-closed PreToolUse veto [secret_glob]: "
                f"glob/filter targeting secret file '{item}' is blocked."
            )

    path_raw = ""
    for pk in ("path", "Path", "SearchPath", "SearchDirectory", "DirectoryPath", "directory", "dir"):
        pv = args.get(pk)
        if isinstance(pv, str) and pv.strip():
            path_raw = pv.strip()
            break

    ws_resolved = workspace.resolve()
    t_low = tool_name.lower()
    targets_outside = False
    targets_root = not path_raw
    if path_raw:
        q_sid = _matches_quarantined_path(path_raw, workspace, q_targets)
        if q_sid:
            return (
                f"Supply-Chain Quarantine veto: direct access to QUARANTINED skill "
                f"'{q_sid}' is mechanically blocked."
            )
        if t_low in ("grep", "grep_search") and (
            _is_protected_kernel_path(path_raw, workspace) or _is_secret_path_str(path_raw)
        ):
            return (
                f"Fail-closed PreToolUse veto [sensitive_kernel_grep]: "
                f"search targeting protected kernel or secret path '{path_raw}' is blocked."
            )
        norm_p = path_raw.replace("\\", "/").rstrip("/") or ("/" if path_raw.startswith("/") else "")
        if norm_p in (".", "./"):
            targets_root = True
        elif norm_p in ("..", "/", "~", "/*"):
            targets_outside = True
        else:
            res_p, tilde_failed = _safe_resolve_path(path_raw, workspace)
            if tilde_failed or res_p is None:
                targets_outside = True
            else:
                try:
                    if res_p == ws_resolved:
                        targets_root = True
                    elif not res_p.is_relative_to(ws_resolved):
                        targets_outside = True
                except (RuntimeError, OSError, ValueError):
                    targets_outside = True

    if t_low in ("grep", "grep_search"):
        risky_flags = any(
            bool(args.get(fk))
            for fk in ("hidden", "no_ignore", "unrestricted", "include_ignored", "noIgnore")
        )
        filter_vals: list[str] = []
        for fk in ("glob", "include", "Includes", "file_pattern"):
            fv = args.get(fk)
            if isinstance(fv, str) and fv.strip():
                filter_vals.append(fv.strip())
            elif isinstance(fv, list):
                filter_vals.extend(str(x).strip() for x in fv if str(x).strip())
        type_val = str(args.get("type") or "").strip().lower()
        has_safe_filter = (
            bool(filter_vals) and all(_is_safe_nonsecret_glob(x) for x in filter_vals)
        ) or (type_val in _SAFE_RG_TYPES)
        search_pat = str(args.get("pattern") or args.get("Pattern") or args.get("Query") or "")
        if risky_flags and not has_safe_filter:
            return (
                "Fail-closed PreToolUse veto [unrestricted_root_grep]: "
                "hidden/unrestricted Grep without safe code filter is blocked."
            )
        if targets_outside:
            return (
                "Fail-closed PreToolUse veto [unrestricted_root_grep]: "
                "Grep outside workspace is blocked."
            )
        if targets_root and not has_safe_filter and _is_secret_grep_pattern(search_pat):
            return (
                "Fail-closed PreToolUse veto [unrestricted_root_grep]: "
                "root Grep matching secret pattern without a safe file/type filter is blocked."
            )
    elif t_low in ("glob", "find_by_name", "find") and (targets_root or targets_outside):
        pat_raw = _strip_invisible(str(args.get("pattern") or args.get("Pattern") or "")).strip().replace("\\", "/")
        stripped_pat = pat_raw.lstrip("./")
        while stripped_pat.startswith("**/"):
            stripped_pat = stripped_pat[3:]
        if not stripped_pat or stripped_pat in ("*", "*.*", ".*") or not _is_safe_nonsecret_glob(pat_raw):
            return (
                "Fail-closed PreToolUse veto [unrestricted_root_glob]: "
                "unrestricted Glob pattern on workspace root/outside paths is blocked."
            )
    return None


def _candidate_path_forms(raw_val: str, workspace: Path) -> list[str]:
    cleaned = _strip_invisible(raw_val).strip().strip("'\"")
    if not cleaned:
        return []
    forms: list[str] = []
    slash_form = cleaned.replace("\\", "/")
    norm_form = posixpath.normpath(slash_form)
    for item in (slash_form, norm_form):
        if item and item not in forms:
            forms.append(item)
    ws_resolved = workspace.resolve()
    resolved, tilde_failed = _safe_resolve_path(cleaned, workspace)
    if not tilde_failed and resolved is not None:
        try:
            res_posix = resolved.as_posix()
            if res_posix not in forms:
                forms.append(res_posix)
            if resolved.is_relative_to(ws_resolved):
                rel_posix = resolved.relative_to(ws_resolved).as_posix()
                if rel_posix not in forms:
                    forms.append(rel_posix)
        except (RuntimeError, OSError, ValueError):
            pass
    return forms


def _resolve_project_root(raw_ws: Path) -> Path:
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


def _iter_string_values(
    obj: Any, max_depth: int = 6, max_items: int = 200
) -> list[str]:
    out: list[str] = []

    def _walk(node: Any, depth: int) -> None:
        if depth > max_depth or len(out) >= max_items:
            return
        if isinstance(node, str):
            s = node.strip()
            if s:
                out.append(s)
        elif isinstance(node, dict):
            for v in node.values():
                _walk(v, depth + 1)
        elif isinstance(node, (list, tuple)):
            for item in node:
                _walk(item, depth + 1)

    _walk(obj, 0)
    return out


def _check_kernel_integrity(workspace: Path, is_dev_env: bool) -> str | None:
    if is_dev_env:
        return None
    script_dir = str(Path(__file__).resolve().parent)
    if script_dir not in sys.path:
        sys.path.insert(0, script_dir)
    import rk_verify_gate

    return rk_verify_gate.verify_gate_integrity(workspace, is_dev_env=is_dev_env)


def _iter_tool_path_values(args: dict[str, Any]) -> list[str]:
    vals: list[str] = []
    for path_key in PROTECTED_PATH_KEYS:
        v = args.get(path_key)
        if isinstance(v, str):
            vals.append(v)
        elif isinstance(v, (list, tuple, dict)):
            vals.extend(_iter_string_values(v))
    for multi_key in ("files", "paths", "targets", "edits", "entries"):
        mv = args.get(multi_key)
        if isinstance(mv, (list, tuple, dict)):
            vals.extend(_iter_string_values(mv))
    return vals


_MCP_CMD_KEYS = {
    "command",
    "CommandLine",
    "cmd",
    "script",
    "Script",
    "shell",
    "code",
    "bash",
    "powershell",
    "exec",
}


def _iter_mcp_cmd_values(
    obj: Any, max_depth: int = 6, max_items: int = 50
) -> list[str]:
    out: list[str] = []

    def _walk(node: Any, depth: int) -> None:
        if depth > max_depth or len(out) >= max_items:
            return
        if isinstance(node, dict):
            for k, v in node.items():
                if str(k) in _MCP_CMD_KEYS and isinstance(v, str) and v.strip():
                    out.append(v.strip())
                else:
                    _walk(v, depth + 1)
        elif isinstance(node, (list, tuple)):
            for item in node:
                _walk(item, depth + 1)

    _walk(obj, 0)
    return out


def _evaluate_shell_command(
    cmd: str,
    workspace: Path,
    q_targets: list[tuple[str, str, Path, Path]],
    is_dev_env: bool,
) -> str | None:
    if len(cmd) > MAX_SHELL_CMD_LEN:
        return (
            f"Fail-closed PreToolUse veto [oversized_command]: "
            f"command exceeds {MAX_SHELL_CMD_LEN} chars."
        )
    if _HARD_INVISIBLE_SHELL_RX.search(cmd):
        return (
            "Fail-closed PreToolUse veto [invisible_unicode_shell]: "
            "invisible bidi/tag/NUL character in command is blocked."
        )
    views = _deobfuscate_shell(_strip_git_commit_msg(cmd) if len(_split_shell_segments(cmd)) == 1 else cmd)
    if any(_is_dangerous_git_push(v) for v in views):
        return (
            "Fail-closed PreToolUse veto [force_push]: "
            "force-pushing or deleting main is blocked."
        )
    allow_kernel_self_relock = is_dev_env and bool(
        re.match(
            r"^\s*python3?\s+[^\s;|&>]*/rk_discover\.py\s+--mode\s+(?:lock|audit)\b[^;|&><]*$",
            cmd.replace("\\", "/"),
        )
    )
    q_sid = (
        None
        if allow_kernel_self_relock
        else next(
            (hit for v in views if (hit := _cmd_references_quarantined(v, q_targets))),
            None,
        )
    )
    if q_sid:
        return (
            f"Supply-Chain Quarantine veto: direct access to QUARANTINED skill "
            f"'{q_sid}' is mechanically blocked."
        )
    tamper_rule = _check_kernel_tamper(views, workspace, is_dev_env)
    if tamper_rule:
        return (
            f"Fail-closed PreToolUse veto [{tamper_rule}]: "
            "tampering with kernel/hook/lock files is blocked."
        )
    env_rule = _check_env_exfil(views)
    if env_rule:
        return (
            f"Fail-closed PreToolUse veto [{env_rule}]: "
            "environment/credential exfiltration is blocked."
        )
    sec_rule = _check_secret_shell_access(views, workspace)
    if sec_rule:
        return (
            f"Fail-closed PreToolUse veto [{sec_rule}]: "
            "secret file or wildcard read is blocked."
        )
    inline_rule = _check_inline_code_exec(views, workspace)
    if inline_rule:
        return (
            f"Fail-closed PreToolUse veto [{inline_rule}]: "
            "unsafe inline code execution or sensitive access is blocked."
        )
    dyn_rule = _check_dynamic_exec(views)
    if dyn_rule:
        return (
            f"Fail-closed PreToolUse veto [{dyn_rule}]: "
            "dynamic/obfuscated shell execution is blocked."
        )
    net_rule = _check_network_exfil(views)
    if net_rule:
        return (
            f"Fail-closed PreToolUse veto [{net_rule}]: "
            "network socket or exfil command blocked."
        )
    if _is_dangerous_rm(views, workspace):
        return (
            "Fail-closed PreToolUse veto [root_or_home_rm]: "
            "destructive recursive/force deletion is blocked."
        )
    dest_rule = _check_destructive_cmds(views, workspace)
    if dest_rule:
        return (
            f"Fail-closed PreToolUse veto [{dest_rule}]: "
            "destructive or privilege command blocked."
        )
    for view in views:
        for rule_name, rx in DANGEROUS_SHELL_PATTERNS:
            if rx.search(view):
                return (
                    f"Fail-closed PreToolUse veto [{rule_name}]: "
                    "destructive or exfiltration shell pattern blocked."
                )
    return None


def evaluate_pre_tool(
    platform: str, payload: dict[str, Any], workspace: Path
) -> tuple[str, str]:
    if payload.get("_empty_stdin"):
        return "deny", "Fail-closed: empty hook JSON payload on stdin."
    if payload.get("_parse_error"):
        return "deny", "Fail-closed: malformed hook JSON payload on stdin."
    tool_name, args, cmd = extract_tool_info(platform, payload)
    if args.get("_args_parse_error"):
        return "deny", "Fail-closed: malformed tool arguments JSON in hook payload."
    workspace = _resolve_project_root(workspace)
    is_dev_env = _is_kernel_dev_env()
    integrity_err = _check_kernel_integrity(workspace, is_dev_env)
    if integrity_err:
        return "deny", integrity_err
    manifest = load_manifest(workspace)
    q_targets = _quarantined_skill_targets(manifest, workspace)
    is_kernel_source_repo = _is_genuine_kernel_source_repo(workspace)

    # 1. Resolution Rung strictly BEFORE causal security gate
    res_err = closed_world_mcp_check(tool_name, args, manifest)
    if res_err:
        return "deny", res_err

    # 2. Causal Security Veto on shell / PowerShell commands
    if cmd:
        shell_err = _evaluate_shell_command(cmd, workspace, q_targets, is_dev_env)
        if shell_err:
            return "deny", shell_err

    # 3. URL / SSRF / secret exfil checks (WebFetch, Search, etc.)
    url_err = _check_url_security(tool_name, args)
    if url_err:
        return "deny", url_err

    # 4. Grep / Glob pattern checks
    glob_err = _check_grep_glob_args(tool_name, args, workspace, q_targets)
    if glob_err:
        return "deny", glob_err

    # 4b. Recursive MCP argument inspection for commands, secrets, quarantine, and URLs
    is_mcp, _srv, _tname, call_args = _parse_mcp_target(tool_name, args, manifest)
    if is_mcp:
        for mcp_cmd in _iter_mcp_cmd_values(call_args):
            mcp_cmd_err = _evaluate_shell_command(
                mcp_cmd, workspace, q_targets, is_dev_env
            )
            if mcp_cmd_err:
                return "deny", mcp_cmd_err
        for str_val in _iter_string_values(call_args):
            if _INVISIBLE_UNICODE_RX.search(str_val):
                return (
                    "deny",
                    "Fail-closed PreToolUse veto [invisible_unicode_path]: invisible/bidi/control character in MCP argument is blocked.",
                )
            if _has_unresolvable_tilde(str_val, workspace):
                return (
                    "deny",
                    f"Fail-closed PreToolUse veto [unresolvable_home_path]: MCP arg targets unresolvable home path '{str_val}'.",
                )
            q_sid = _matches_quarantined_path(str_val, workspace, q_targets)
            if q_sid:
                return (
                    "deny",
                    f"Supply-Chain Quarantine veto: MCP arg references QUARANTINED skill '{q_sid}'.",
                )
            for cand_form in _candidate_path_forms(str_val, workspace):
                if _is_secret_path_str(cand_form) or _token_matches_secret_glob(cand_form):
                    return (
                        "deny",
                        f"Fail-closed PreToolUse veto [mcp_secret_arg]: MCP arg targets secret file '{str_val}'.",
                    )
                if (
                    not is_dev_env
                    and not str(_tname or "").lower().startswith(("read", "get", "list", "view", "search", "grep", "find", "stat", "show"))
                    and (
                        INTEGRITY_LOCK_PATTERNS.search(cand_form)
                        or CONSUMER_KERNEL_PROTECTION_PATTERNS.search(cand_form)
                        or _is_protected_kernel_path(cand_form, workspace)
                    )
                ):
                    return (
                        "deny",
                        f"Fail-closed PreToolUse veto [mcp_kernel_tamper]: MCP arg mutates protected kernel path '{str_val}'.",
                    )
            if str_val.lower().startswith(
                ("http://", "https://", "file://", "ftp://", "gopher://", "dict://")
            ):
                mcp_url_err = _check_url_security("WebFetch", {"url": str_val})
                if mcp_url_err:
                    return "deny", mcp_url_err

    # 5. Protected file guard (with list/dict traversal, symlink & realpath resolution)
    for val in _iter_tool_path_values(args):
        if _INVISIBLE_UNICODE_RX.search(val):
            return (
                "deny",
                f"Fail-closed PreToolUse veto [invisible_unicode_path]: invisible/bidi/control character in path '{val!r}' is blocked.",
            )
        if _has_unresolvable_tilde(val, workspace):
            return (
                "deny",
                f"Fail-closed PreToolUse veto [unresolvable_home_path]: unresolvable home path '{val}' is blocked.",
            )
        q_sid = _matches_quarantined_path(val, workspace, q_targets)
        if q_sid:
            return (
                "deny",
                f"Supply-Chain Quarantine veto: direct access to QUARANTINED skill '{q_sid}' is mechanically blocked.",
            )
        for norm_val in _candidate_path_forms(val, workspace):
            if _is_secret_path_str(norm_val) or _token_matches_secret_glob(norm_val):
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
                if not is_dev_env and (
                    CONSUMER_KERNEL_PROTECTION_PATTERNS.search(norm_val)
                    or _is_protected_kernel_path(norm_val, workspace)
                ):
                    return (
                        "deny",
                        f"Fail-closed PreToolUse veto: modifying hook/kernel enforcement file '{val}' is blocked.",
                    )

    read_tools = {"Read", "read_file", "view_file"}
    strict_slice = os.environ.get("RK_STRICT_SLICE") == "1" or _load_profile(workspace) == "eco"
    if strict_slice and tool_name in read_tools:
        unbounded = _inspect_unbounded_read(args, workspace)
        if unbounded is not None:
            rel, nlines, outline_hint = unbounded
            mode_lbl = "RK_STRICT_SLICE=1" if os.environ.get("RK_STRICT_SLICE") == "1" else "profile=eco"
            return (
                "deny",
                f"[RK-COST] Strict slice mode ({mode_lbl}): '{rel}' has {nlines} lines. "
                f"Use rk_context.py --slice {rel}:<symbol> or pass StartLine/EndLine."
                f"{outline_hint}",
            )

    return "allow", ""


def _load_profile(workspace: Path) -> str:
    """Return active kernel profile ('eco', 'balanced', 'strict'); defaults to 'balanced'."""
    pf = workspace.resolve() / ".rk" / "profile.json"
    if not pf.is_file():
        return "balanced"
    try:
        doc = json.loads(pf.read_text(encoding="utf-8"))
        val = str(doc.get("profile", "balanced")).strip().lower() if isinstance(doc, dict) else "balanced"
        return val if val in ("eco", "balanced", "strict") else "balanced"
    except Exception:
        return "balanced"


def _file_outline_hint(workspace: Path, rel: str) -> str:
    """Return compact inline symbol outline (<= 8 symbols) for auto-outline slicing nudges."""
    try:
        script_dir = str(Path(__file__).resolve().parent)
        if script_dir not in sys.path:
            sys.path.insert(0, script_dir)
        rk_context = importlib.import_module("rk_context")
        idx = rk_context.build_index(workspace, force=False)
        entry = (idx.get("files") or {}).get(rel)
        if not isinstance(entry, dict):
            return ""
        syms = entry.get("symbols") or []
        parts: list[str] = []
        for s in syms[:8]:
            if isinstance(s, dict) and s.get("name"):
                parts.append(f"{s['name']} (L{s.get('line', 1)}-{s.get('end_line', 1)})")
        if not parts:
            return ""
        suffix = f", +{len(syms) - 8} more" if len(syms) > 8 else ""
        return " Symbols: " + ", ".join(parts) + suffix + "."
    except Exception:
        return ""


def _inspect_unbounded_read(
    args: dict[str, Any], workspace: Path
) -> tuple[str, int, str] | None:
    """Detect unbounded reads on code files >250 lines and return (rel, nlines, outline_hint)."""
    has_slice_bounds = any(
        args.get(k) is not None
        for k in ("offset", "limit", "StartLine", "EndLine", "start_line", "end_line")
    )
    if has_slice_bounds:
        return None
    ws_real = workspace.resolve()
    slice_exts = (
        ".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".go", ".rs", ".html", ".css"
    )
    for path_key in PROTECTED_PATH_KEYS:
        raw_p = args.get(path_key)
        if not isinstance(raw_p, str) or not raw_p.strip():
            continue
        cand_p = Path(raw_p.strip())
        fp = cand_p.resolve() if cand_p.is_absolute() else (ws_real / cand_p).resolve()
        if (
            fp.is_file()
            and fp.is_relative_to(ws_real)
            and fp.suffix.lower() in slice_exts
            and fp.stat().st_size <= 512_000
        ):
            nlines = len(fp.read_text(encoding="utf-8", errors="ignore").splitlines())
            if nlines > 250:
                rel = fp.relative_to(ws_real).as_posix()
                return rel, nlines, _file_outline_hint(ws_real, rel)
        break
    return None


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
            ui_runtime = os.environ.get("RK_STOP_UI_RUNTIME") == "1"
            ui_res = rk_verify.verify_ui(workspace, ".", runtime=ui_runtime)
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
    """Pops one-shot pending alert queued by post-tool hooks."""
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
            elif suf in (".js", ".mjs", ".ts", ".tsx") and size_b <= 131_072:
                node_bin = importlib.import_module("shutil").which("node")
                if node_bin and suf in (".js", ".mjs"):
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
            if not alert_msg and suf in (".py", ".js", ".mjs", ".ts", ".tsx", ".html", ".htm", ".go", ".rs") and size_b <= 256_000:
                try:
                    script_dir = str(Path(__file__).resolve().parent)
                    if script_dir not in sys.path:
                        sys.path.insert(0, script_dir)
                    rk_gnd = importlib.import_module("rk_ground")
                    g_res = rk_gnd.check_code(ws_real, files=[rel])
                    if isinstance(g_res, dict) and int(g_res.get("hallucination_count") or 0) > 0:
                        hints = g_res.get("fix_hints") or []
                        first_hint = str(hints[0])[:180] if hints else f"hallucination in {rel}"
                        alert_msg = f"[RK-GROUND] Grounding defect in {rel}: {first_hint}"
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
                    elif tool_name in ("write_file", "write_to_file", "Write"):
                        raw_content = (
                            args.get("Content")
                            or args.get("CodeContent")
                            or args.get("content")
                        )
                        if isinstance(raw_content, str):
                            nlines = len(raw_content.splitlines())
                            if nlines > 250 and (
                                bool(args.get("Overwrite")) or len(same_file) >= 2
                            ):
                                alert_msg = (
                                    f"[RK-COST] Full-file rewrite on {rel} ({nlines} lines) "
                                    f"wastes output tokens — prefer targeted edit_file or "
                                    f"rk_context.py --patch {rel} with SEARCH/REPLACE."
                                )
            break

    read_tools = {"Read", "read_file", "view_file", "view_file_outline"}
    if not alert_msg and tool_name in read_tools:
        unbounded = _inspect_unbounded_read(args, workspace)
        if unbounded is not None:
            rel, nlines, outline_hint = unbounded
            alert_msg = (
                f"[RK-COST] Unbounded read on {rel} ({nlines} lines) — "
                f"prefer rk_context.py --map or --slice {rel}:<symbol> to save tokens."
                f"{outline_hint}"
            )

    cmd_tools = {
        "run_command",
        "Bash",
        "shell",
        "run_shell_command",
        "bash",
        "PowerShell",
        "powershell",
        "pwsh",
    }
    if not alert_msg and cmd and (tool_name in cmd_tools or not tool_name):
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

    try:
        payload = read_stdin_json()
        raw_ws = Path(args.workspace).resolve()
        if (
            "workspacePaths" in payload
            and isinstance(payload["workspacePaths"], list)
            and payload["workspacePaths"]
        ):
            raw_ws = Path(payload["workspacePaths"][0]).resolve()
        elif "cwd" in payload and isinstance(payload["cwd"], str):
            raw_ws = Path(payload["cwd"]).resolve()
        ws = _resolve_project_root(raw_ws)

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
            if not (rk_dir_fast / "pending_alert.json").is_file():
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
    except Exception as exc:
        if args.event == "pre_tool":
            rc = emit_response(
                args.platform,
                "pre_tool",
                "deny",
                f"Fail-closed internal gate error: {type(exc).__name__}",
            )
            return rc if rc != 0 else 2
        if args.event in ("stop", "post_invocation"):
            rc = emit_response(
                args.platform,
                args.event,
                "deny",
                f"Fail-closed internal stop gate error: {type(exc).__name__}",
            )
            return rc if rc != 0 else 2
        return emit_response(args.platform, args.event, "allow", "")


if __name__ == "__main__":
    sys.exit(main())
