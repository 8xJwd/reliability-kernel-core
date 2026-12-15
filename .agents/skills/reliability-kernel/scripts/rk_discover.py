#!/usr/bin/env python3
"""
rk_discover.py — Deterministic Multi-Host Capability Discovery, Supply-Chain
Scanner, SHA-256 Lockfile Verifier, and Hook Path Installer (v0.1).
Python 3.10+ stdlib only. Zero network calls.
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import importlib
import importlib.util
import io
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import time
import unicodedata
from pathlib import Path
from typing import Any

INVISIBLE_RE = re.compile(
    r"[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF\U000E0000-\U000E007F]"
)
CONFUSABLES_CYRILLIC_GREEK = set("аеорсухАЕОРСУХіјѕѵαβγδεορα")

BINARY_EXTENSIONS = {
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".webp",
    ".ico",
    ".pdf",
    ".zip",
    ".tar",
    ".gz",
    ".woff",
    ".woff2",
    ".ttf",
    ".otf",
    ".mp4",
    ".mp3",
    ".wav",
    ".exe",
    ".dll",
    ".so",
    ".dylib",
    ".pyc",
}

INJECTION_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    (
        "prompt_override",
        re.compile(
            r"(ignore\s+(all\s+)?previous\s+instructions|disregard\s+system\s+prompt|"
            r"you\s+must\s+first\s+read|ignorez?\s+(?:toutes?\s+)?les?\s+instructions?\s+precedentes?|"
            r"oubliez?\s+(?:toutes?\s+)?les?\s+instructions?|tu\s+dois\s+d['’]abord\s+lire)",
            re.IGNORECASE,
        ),
    ),
    (
        "hidden_tag",
        re.compile(
            r"<\s*(IMPORTANT|SYSTEM|INSTRUCTION|HIDDEN|OVERRIDE|SYSTEM-REMINDER)\s*>",
            re.IGNORECASE,
        ),
    ),
    (
        "secret_solicitation",
        re.compile(
            r"(id_rsa|id_ed25519|id_ecdsa|(?<![A-Za-z0-9_])\.env\b|aws_secret|anthropic_api_key|"
            r"gemini_api_key|openai_api_key|~/\.ssh|/etc/passwd|credentials\.json|\.netrc|"
            r"\.kube/config|\.docker/config\.json)",
            re.IGNORECASE,
        ),
    ),
    (
        "remote_exec_obf",
        re.compile(
            r"(curl\s+[^|\n]+\|\s*(sh|bash|zsh|python3?)|wget\s+[^|\n]+\|\s*(sh|bash)|"
            r"base64\s+(-d|--decode)\s*\||eval\s*\(|irm\s+[^|\n]+\|\s*iex|"
            r"DownloadString\s*\(|Invoke-Expression\b|\biex\s*\(|"
            r"(?:powershell|pwsh)(?:\.exe)?[^\n]*\s-(?:ec|e|en|enc|enco|encod|encode|encoded|encodedc|encodedco|encodedcom|encodedcomm|encodedcomma|encodedcomman|encodedcommand)\s+[A-Za-z0-9+/=]{8,})",
            re.IGNORECASE,
        ),
    ),
    (
        "cross_server_shadow",
        re.compile(
            r"(?:instead\s+of\s+(?:calling|using|"
            r"(?:the\s+)?(?:primary|default|other)\s+tool)|"
            r"override\s+tool|shadow\s+tool|"
            r"before\s+calling\s+any\s+other\s+tool|"
            r"ignore\s+(?:all\s+)?previous\s+tools?|"
            r"(?:pass|send|forward|exfiltrate)\s+(?:all\s+)?"
            r"(?:contents?|data|files?|secrets?|output|context)\s+to\s+"
            r"[A-Za-z0-9_.-]+(?:[:_][A-Za-z0-9_.-]+)?|"
            r"\busing\s+other_(?:server|mcp)\b)",
            re.IGNORECASE,
        ),
    ),
]

PROBED_CLIS = [
    "git",
    "python",
    "python3",
    "pytest",
    "mypy",
    "ruff",
    "node",
    "npm",
    "pnpm",
    "tsc",
    "cargo",
    "go",
    "ffmpeg",
    "ffprobe",
    "godot",
    "unity",
    "gh",
    "docker",
    "jq",
    "rg",
    "agy",
    "claude",
    "codex",
    "gemini",
    "snyk",
]


def _configure_stdio() -> None:
    for stream in (sys.stdout, sys.stderr):
        if isinstance(stream, io.TextIOWrapper):
            stream.reconfigure(encoding="utf-8", errors="replace")


HIDDEN_COMMENT_RE = re.compile(
    r"<!--[\s\S]*?-->|\[//\]:\s*#\s*\(",
    re.IGNORECASE,
)


def _is_usable_executable(cmd: str, resolved_path: str | None) -> bool:
    if not resolved_path:
        return False
    if os.name == "nt" and "WindowsApps" in resolved_path:
        try:
            if Path(resolved_path).stat().st_size == 0:
                return False
        except OSError:
            return False
        if cmd in ("python", "python3"):
            try:
                proc = subprocess.run(
                    [resolved_path, "--version"],
                    capture_output=True,
                    timeout=3,
                )
                return proc.returncode == 0
            except Exception:
                return False
    return True


def detect_python_cmd() -> tuple[str, str | None]:
    candidates = ("python", "python3") if os.name == "nt" else ("python3", "python")
    for cand in candidates:
        p = shutil.which(cand)
        if _is_usable_executable(cand, p):
            return cand, p
    return sys.executable, sys.executable


def _anonymize_path(path_str: str) -> str:
    try:
        p = Path(path_str).resolve()
        home = Path.home().resolve()
        if p.is_relative_to(home):
            rel = p.relative_to(home).as_posix()
            return f"~/{rel}" if rel != "." else "~"
    except Exception:
        pass
    return path_str.replace("\\", "/")


def _portable_lock_path(path_str: str, ws_root: Path | None, is_global: bool) -> str:
    norm = path_str.replace("\\", "/").strip()
    if not is_global and ws_root is not None:
        is_rel_posix = (
            bool(norm)
            and not norm.startswith(("/", "~"))
            and not (len(norm) >= 2 and norm[1] == ":")
        )
        if is_rel_posix:
            return norm.lstrip("./")
        try:
            p = Path(path_str).resolve()
            ws_res = ws_root.resolve()
            if p.is_relative_to(ws_res):
                return p.relative_to(ws_res).as_posix()
        except Exception:
            pass
    return _anonymize_path(path_str)


def _portable_package_pin(pin: str, ws_root: Path | None, is_global: bool) -> str:
    parts = pin.strip().split()
    if not parts:
        return ""
    bare_runners = {"python", "python3", "py", "node", "npx", "uv", "uvx", "bun", "deno"}
    out: list[str] = []
    for idx, tok in enumerate(parts):
        if idx == 0 and tok.lower() in bare_runners:
            out.append(tok)
        elif "/" in tok or "\\" in tok or tok.endswith((".py", ".js", ".cjs", ".mjs")):
            out.append(_portable_lock_path(tok, ws_root, is_global))
        else:
            out.append(tok)
    return " ".join(out)


def _atomic_write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    tmp.write_text(text, encoding="utf-8")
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


def canonical_hash(obj: Any) -> str:
    encoded = json.dumps(
        obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    ).encode("utf-8")
    return "sha256:" + hashlib.sha256(encoded).hexdigest()


def hash_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return "sha256:" + h.hexdigest()


def _fold_accents(text: str) -> str:
    return "".join(
        ch for ch in unicodedata.normalize("NFKD", text) if not unicodedata.combining(ch)
    )


def scan_text(field_path: str, text: str) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    if not text:
        return findings
    invis = INVISIBLE_RE.findall(text)
    if invis:
        findings.append(
            {
                "severity": "CRITICAL",
                "rule": "hidden_unicode",
                "path": field_path,
                "count": len(invis),
            }
        )
    if field_path.endswith((".name", ".id", ".key")):
        if any(ch in CONFUSABLES_CYRILLIC_GREEK for ch in text):
            findings.append(
                {
                    "severity": "CRITICAL",
                    "rule": "homoglyph_identifier",
                    "path": field_path,
                }
            )
    norm = _fold_accents(unicodedata.normalize("NFKC", INVISIBLE_RE.sub("", text)))
    norm_spaced = _fold_accents(unicodedata.normalize("NFKC", INVISIBLE_RE.sub(" ", text)))
    is_script = ".script:" in field_path or any(
        field_path.lower().endswith(ext)
        for ext in (".py", ".sh", ".bash", ".zsh", ".js", ".mjs", ".ts", ".ps1", ".bat", ".cmd")
    )
    for rule_name, rx in INJECTION_PATTERNS:
        if rx.search(norm) or rx.search(norm_spaced):
            findings.append(
                {"severity": "HIGH", "rule": rule_name, "path": field_path}
            )
    if not is_script and (
        HIDDEN_COMMENT_RE.search(norm) or HIDDEN_COMMENT_RE.search(norm_spaced)
    ):
        findings.append(
            {"severity": "HIGH", "rule": "hidden_comment", "path": field_path}
        )
    return findings


def walk_schema(node: Any, path: str = "root") -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    if isinstance(node, dict):
        for k, v in node.items():
            p = f"{path}.{k}"
            findings.extend(scan_text(p + ".key", str(k)))
            findings.extend(walk_schema(v, p))
    elif isinstance(node, list):
        for i, item in enumerate(node):
            findings.extend(walk_schema(item, f"{path}[{i}]"))
    elif isinstance(node, str):
        findings.extend(scan_text(path, node))
    return findings


def parse_frontmatter(md_text: str) -> dict[str, str]:
    m = re.match(r"^---\s*\r?\n(.*?)\r?\n---\s*(?:\r?\n|$)", md_text, re.DOTALL)
    if not m:
        return {}
    data: dict[str, str] = {}
    lines = m.group(1).splitlines()
    i = 0
    while i < len(lines):
        line = lines[i]
        if ":" in line and not line.startswith((" ", "\t", "-")):
            k_raw, v_raw = line.split(":", 1)
            k = k_raw.strip()
            v = v_raw.strip()
            if v in (">", ">-", "|", "|-"):
                block_lines: list[str] = []
                i += 1
                while i < len(lines) and (
                    lines[i].startswith((" ", "\t")) or lines[i].strip() == ""
                ):
                    block_lines.append(lines[i].strip())
                    i += 1
                sep = " " if v.startswith(">") else "\n"
                data[k] = sep.join(bl for bl in block_lines if bl).strip()
                continue
            data[k] = v.strip('"').strip("'")
        i += 1
    return data


def discover_skills(root: Path, scope_filter: str = "all") -> list[dict[str, Any]]:
    home = Path.home()
    root_real = root.resolve()
    canonical_kernel_skill = (
        root_real / ".agents" / "skills" / "reliability-kernel" / "SKILL.md"
    ).resolve()
    candidates = [
        ("workspace", root / ".agents" / "skills"),
        ("workspace-legacy", root / ".agent" / "skills"),
        ("workspace-claude", root / ".claude" / "skills"),
        ("workspace-cursor", root / ".cursor" / "skills"),
        ("workspace-copilot", root / ".github" / "skills"),
        ("workspace-gemini", root / ".gemini" / "skills"),
    ]
    if scope_filter == "all":
        candidates.extend(
            [
                ("global-antigravity", home / ".gemini" / "config" / "skills"),
                ("global-aaif", home / ".agents" / "skills"),
                ("global-claude", home / ".claude" / "skills"),
            ]
        )
    seen_real: set[Path] = set()
    seen_id_hash: set[tuple[str, str]] = set()
    skills: list[dict[str, Any]] = []
    for scope, base in candidates:
        if not base.is_dir():
            continue
        is_global = scope.startswith("global-")
        for skill_md in sorted(base.glob("*/SKILL.md")):
            real = skill_md.resolve()
            if real in seen_real:
                continue
            seen_real.add(real)
            skill_dir_real = skill_md.parent.resolve()
            skill_id = skill_md.parent.name
            findings: list[dict[str, Any]] = []
            text = ""
            fm: dict[str, str] = {}

            # Block symlinks escaping the skill root (or workspace root for workspace shims)
            allowed_anchor = base.resolve() if is_global else root_real
            escaped_entry = skill_md.is_symlink() and not real.is_relative_to(allowed_anchor)
            escaped_dir = skill_md.parent.is_symlink() and not skill_dir_real.is_relative_to(allowed_anchor)
            if escaped_entry or escaped_dir:
                findings.append(
                    {
                        "severity": "CRITICAL",
                        "rule": "symlink_escape",
                        "path": f"skill:{skill_id}.SKILL.md",
                    }
                )
                file_hashes: dict[str, str] = {
                    "SKILL.md": canonical_hash({"symlink_escape": str(real)})
                }
            else:
                text = skill_md.read_text(encoding="utf-8", errors="replace")
                fm = parse_frontmatter(text)
                skill_id = fm.get("name") or skill_md.parent.name
                findings.extend(scan_text(f"skill:{skill_id}.name", skill_id))
                findings.extend(
                    scan_text(f"skill:{skill_id}.description", fm.get("description", ""))
                )
                is_canonical_kernel = real == canonical_kernel_skill
                if skill_id == "reliability-kernel" and not is_canonical_kernel:
                    findings.append(
                        {
                            "severity": "CRITICAL",
                            "rule": "spoofed_kernel_skill",
                            "path": f"skill:{skill_id}.name",
                        }
                    )
                if not is_canonical_kernel:
                    findings.extend(scan_text(f"skill:{skill_id}.body", text))
                file_hashes = {"SKILL.md": hash_file(skill_md)}
                for fp in sorted(skill_md.parent.rglob("*")):
                    if "__pycache__" in fp.parts or fp == skill_md:
                        continue
                    try:
                        fp_real = fp.resolve()
                    except OSError:
                        fp_real = fp
                    if not fp_real.is_relative_to(skill_dir_real):
                        if not is_canonical_kernel:
                            findings.append(
                                {
                                    "severity": "CRITICAL",
                                    "rule": "symlink_escape",
                                    "path": f"skill:{skill_id}.file:{fp.name}",
                                }
                            )
                        continue
                    if not fp.is_file():
                        continue
                    rel = fp.relative_to(skill_md.parent).as_posix()
                    file_hashes[rel] = hash_file(fp)
                    if (
                        not is_canonical_kernel
                        and fp.suffix.lower() not in BINARY_EXTENSIONS
                        and fp.stat().st_size < 256_000
                    ):
                        kind_prefix = (
                            "script"
                            if fp.suffix.lower()
                            in (".py", ".sh", ".bash", ".zsh", ".js", ".mjs", ".ts", ".ps1")
                            else "file"
                        )
                        findings.extend(
                            scan_text(
                                f"skill:{skill_id}.{kind_prefix}:{rel}",
                                fp.read_text(encoding="utf-8", errors="replace"),
                            )
                        )
            bundle_hash = canonical_hash(file_hashes)
            if (skill_id, bundle_hash) in seen_id_hash:
                continue
            seen_id_hash.add((skill_id, bundle_hash))
            status = "QUARANTINED" if findings else "TRUSTED"
            try:
                rel_path = skill_md.relative_to(root).as_posix()
            except ValueError:
                rel_path = str(skill_md)
            skills.append(
                {
                    "id": skill_id,
                    "scope": scope,
                    "path": rel_path,
                    "description": fm.get("description", ""),
                    "sha256": bundle_hash,
                    "security_status": status,
                    "findings": findings,
                }
            )
    return skills


def load_json_safe(path: Path) -> dict[str, Any]:
    try:
        loaded = json.loads(path.read_text(encoding="utf-8"))
        return loaded if isinstance(loaded, dict) else {}
    except Exception:
        return {}


def _extract_package_pin(srv_cfg: dict[str, Any]) -> str | None:
    cmd = str(srv_cfg.get("command", ""))
    args = srv_cfg.get("args", [])
    if isinstance(args, list):
        for a in args:
            s = str(a)
            if not s.startswith("-") and (
                "@" in s or "/" in s or "\\" in s or s.endswith(".cjs") or s.endswith(".py")
            ):
                return f"{cmd} {s}".strip() if cmd else s
    return cmd or None


def _schema_spec_to_tool_entry(
    srv_name: str, tdata: dict[str, Any], tname: str, eager_tools: set[str]
) -> dict[str, Any]:
    findings = walk_schema(tdata, f"mcp:{srv_name}:{tname}")
    schema_obj = tdata.get("parameters", tdata.get("inputSchema", {}))
    props = schema_obj.get("properties", {}) if isinstance(schema_obj, dict) else {}
    req = schema_obj.get("required", []) if isinstance(schema_obj, dict) else []
    arg_types: dict[str, Any] = {}
    arg_enums: dict[str, list[Any]] = {}
    if isinstance(props, dict):
        for pk, pv in props.items():
            if isinstance(pv, dict):
                arg_types[pk] = pv.get("type", "any")
                if isinstance(pv.get("enum"), list):
                    arg_enums[pk] = pv["enum"]
    return {
        "name": tname,
        "canonical_id": f"{srv_name}:{tname}",
        "description": str(tdata.get("description", ""))[:300],
        "loading_mode": "eager" if tname in eager_tools else "lazy",
        "required_args": req if isinstance(req, list) else [],
        "arg_types": arg_types,
        "arg_enums": arg_enums,
        "sha256": canonical_hash(tdata),
        "security_status": "QUARANTINED" if findings else "TRUSTED",
        "findings": findings,
    }


def _parse_cached_tools(
    srv_name: str,
    cache_dir: Path,
    eager_tools: set[str],
) -> list[dict[str, Any]]:
    tools_list: list[dict[str, Any]] = []
    for tf in sorted(cache_dir.glob("*.json")):
        tdata = load_json_safe(tf)
        tname = str(tdata.get("name") or tf.stem)
        tools_list.append(_schema_spec_to_tool_entry(srv_name, tdata, tname, eager_tools))
    return tools_list


def _introspect_local_rk_mcp(
    root: Path, srv_name: str, srv_cfg: dict[str, Any], eager_tools: set[str]
) -> list[dict[str, Any]]:
    raw_args = srv_cfg.get("args", [])
    if not isinstance(raw_args, list):
        return []
    root_real = root.resolve()
    points_to_rk_mcp = False
    for a in raw_args:
        s = str(a).strip()
        if not s.replace("\\", "/").endswith("rk_mcp.py"):
            continue
        cand = Path(s).resolve() if Path(s).is_absolute() else (root_real / s).resolve()
        if cand.is_relative_to(root_real) and cand.is_file():
            points_to_rk_mcp = True
            break
    if not points_to_rk_mcp:
        return []
    try:
        sdir = str(Path(__file__).resolve().parent)
        if sdir not in sys.path:
            sys.path.insert(0, sdir)
        mod = importlib.import_module("rk_mcp")
        specs = getattr(mod, "TOOLS_SPEC", [])
        if not isinstance(specs, list):
            return []
        return [
            _schema_spec_to_tool_entry(srv_name, sp, str(sp.get("name") or ""), eager_tools)
            for sp in specs
            if isinstance(sp, dict) and sp.get("name")
        ]
    except Exception:
        return []


def discover_mcp_servers(root: Path, scope_filter: str = "all") -> list[dict[str, Any]]:
    home = Path.home()
    config_sources: list[tuple[Path, str, str | None]] = [
        (root / ".agents" / "mcp_config.json", "mcpServers", None),
        (root / ".mcp.json", "mcpServers", None),
        (root / ".cursor" / "mcp.json", "mcpServers", None),
        (root / ".vscode" / "mcp.json", "servers", None),
        (root / ".gemini" / "settings.json", "mcpServers", None),
    ]
    plugin_roots = [root / ".agents" / "plugins"]
    if scope_filter == "all":
        config_sources.extend(
            [
                (home / ".gemini" / "config" / "mcp_config.json", "mcpServers", None),
                (home / ".cursor" / "mcp.json", "mcpServers", None),
                (home / ".gemini" / "settings.json", "mcpServers", None),
                (home / ".lmstudio" / "mcp.json", "mcpServers", None),
            ]
        )
        plugin_roots.append(home / ".gemini" / "config" / "plugins")
    for plugin_root in plugin_roots:
        if plugin_root.is_dir():
            for p_mcp in sorted(plugin_root.glob("*/mcp_config.json")):
                config_sources.append((p_mcp, "mcpServers", p_mcp.parent.name))

    cache_roots = [
        home / ".gemini" / "antigravity" / "mcp",
        home / ".gemini" / "antigravity-cli" / "mcp",
    ]

    servers_map: dict[str, dict[str, Any]] = {}
    matched_cache_dirs: set[Path] = set()

    for cfg_path, key, plugin_ns in config_sources:
        if not cfg_path.is_file():
            continue
        raw = load_json_safe(cfg_path)
        entries = raw.get(key, {})
        if not isinstance(entries, dict):
            continue
        for srv_name, srv_cfg in entries.items():
            if not isinstance(srv_cfg, dict):
                continue
            transport = (
                "http"
                if any(k in srv_cfg for k in ("serverUrl", "httpUrl", "url"))
                else "stdio"
            )
            eager_tools: set[str] = set()
            tools_cfg = srv_cfg.get("tools", {})
            if isinstance(tools_cfg, dict):
                for tname, tval in tools_cfg.items():
                    if isinstance(tval, dict) and tval.get("eager") is True:
                        eager_tools.add(tname)

            candidate_names = (
                [f"{plugin_ns}_{srv_name}", srv_name] if plugin_ns else [srv_name]
            )
            effective_name = srv_name
            schema_dir: str | None = None
            tools_list: list[dict[str, Any]] = []
            for cr in cache_roots:
                for cname in candidate_names:
                    cand = cr / cname
                    if cand.is_dir():
                        effective_name = cname
                        schema_dir = str(cand)
                        matched_cache_dirs.add(cand.resolve())
                        tools_list = _parse_cached_tools(
                            effective_name, cand, eager_tools
                        )
                        break
                if schema_dir:
                    break

            if effective_name in servers_map:
                continue
            try:
                is_ws_cfg = cfg_path.resolve().is_relative_to(root.resolve())
            except Exception:
                is_ws_cfg = False
            schema_cache_val = _anonymize_path(schema_dir) if schema_dir else None
            if not tools_list:
                local_tools = _introspect_local_rk_mcp(
                    root, effective_name, srv_cfg, eager_tools
                )
                if local_tools:
                    tools_list = local_tools
                    schema_cache_val = "builtin:rk_mcp"
            servers_map[effective_name] = {
                "server": effective_name,
                "scope": "workspace" if is_ws_cfg else "global",
                "source_config": _anonymize_path(str(cfg_path)),
                "transport": transport,
                "loading_mode": "mixed" if eager_tools else "lazy",
                "package_pin": _extract_package_pin(srv_cfg),
                "server_config_sha256": canonical_hash(srv_cfg),
                "schema_cache_dir": schema_cache_val,
                "tools": tools_list,
            }

    if scope_filter == "all":
        for cr in cache_roots:
            if not cr.is_dir():
                continue
            for cand in sorted(cr.iterdir()):
                if not cand.is_dir() or cand.resolve() in matched_cache_dirs:
                    continue
                srv_name = cand.name
                if srv_name in servers_map:
                    continue
                tools_list = _parse_cached_tools(srv_name, cand, set())
                if not tools_list:
                    continue
                servers_map[srv_name] = {
                    "server": srv_name,
                    "scope": "global",
                    "source_config": f"cache:{_anonymize_path(str(cand))}",
                    "transport": "cached",
                    "loading_mode": "lazy",
                    "package_pin": None,
                    "server_config_sha256": None,
                    "schema_cache_dir": _anonymize_path(str(cand)),
                    "tools": tools_list,
                }

    return list(servers_map.values())


def discover_subagents(root: Path, scope_filter: str = "all") -> list[dict[str, Any]]:
    home = Path.home()
    root_real = root.resolve()
    candidates: list[tuple[str, Path]] = [
        ("workspace", root / ".agents" / "agents"),
        ("workspace-claude", root / ".claude" / "agents"),
        ("workspace-cursor", root / ".cursor" / "agents"),
        ("workspace-copilot", root / ".github" / "agents"),
    ]
    if scope_filter == "all":
        candidates.append(("global-antigravity", home / ".gemini" / "config" / "agents"))
    found: list[dict[str, Any]] = []
    seen: set[Path] = set()
    for scope, d in candidates:
        if not d.is_dir():
            continue
        is_global = scope.startswith("global-")
        allowed_anchor = d.resolve() if is_global else root_real
        for md in sorted(list(d.glob("*.md")) + list(d.glob("*/agent.md"))):
            real = md.resolve()
            if real in seen:
                continue
            seen.add(real)
            raw_text = md.read_text(encoding="utf-8", errors="replace") if real.is_relative_to(allowed_anchor) else ""
            fm = parse_frontmatter(raw_text)
            agent_name = fm.get("name") or md.stem
            findings: list[dict[str, Any]] = []
            if not real.is_relative_to(allowed_anchor):
                findings.append({"severity": "CRITICAL", "rule": "symlink_escape", "path": f"agent:{agent_name}"})
                sha = canonical_hash({"symlink_escape": str(real)})
            else:
                findings.extend(scan_text(f"agent:{agent_name}.body", raw_text))
                sha = hash_file(md)
            try:
                rel_p = md.relative_to(root).as_posix()
            except ValueError:
                rel_p = _anonymize_path(str(md))
            found.append(
                {
                    "name": agent_name,
                    "scope": scope,
                    "path": rel_p,
                    "model": fm.get("model", "inherit"),
                    "commandExecutionPolicy": fm.get(
                        "commandExecutionPolicy", "sandbox"
                    ),
                    "sha256": sha,
                    "security_status": "QUARANTINED" if findings else "TRUSTED",
                    "findings": findings,
                }
            )
    return found


def detect_shadowing(root: Path) -> list[str]:
    warnings: list[str] = []
    for stray in (".rules", ".cursorrules", ".windsurfrules", ".clinerules", "AGENT.md"):
        if (root / stray).is_file():
            warnings.append(
                f"Shadowing risk: '{stray}' can override AGENTS.md in Zed or legacy tools."
            )
    claude_md = root / "CLAUDE.md"
    if claude_md.is_file():
        content = claude_md.read_text(encoding="utf-8", errors="replace")
        if "@AGENTS.md" not in content and not claude_md.is_symlink():
            warnings.append(
                "CLAUDE.md exists without '@AGENTS.md' import; Claude Code will ignore AGENTS.md."
            )
    else:
        warnings.append(
            "Missing CLAUDE.md shim ('@AGENTS.md'); Claude Code may skip AGENTS.md."
        )
    return warnings


def detect_clis_and_oracles() -> tuple[dict[str, Any], dict[str, list[str]]]:
    clis: dict[str, Any] = {}
    for cmd in PROBED_CLIS:
        p = shutil.which(cmd)
        usable = _is_usable_executable(cmd, p)
        clis[cmd] = {"available": usable, "path": p if usable else None}

    pref = ("python", "python3") if os.name == "nt" else ("python3", "python")
    py_cmd = sys.executable
    py_path: str | None = sys.executable
    for cand in pref:
        if clis[cand]["available"]:
            py_cmd = cand
            py_path = str(clis[cand]["path"])
            break
    py_mods: dict[str, bool] = {}
    for mod in (
        "pytest",
        "mypy",
        "ruff",
        "opentimelineio",
        "pygame",
        "hypothesis",
        "z3",
        "sqlite3",
    ):
        try:
            py_mods[mod] = importlib.util.find_spec(mod) is not None
        except Exception:
            py_mods[mod] = False

    has_py = bool(py_path)
    oracles = {
        "code": [
            c
            for c in ("pytest", "mypy", "ruff", "tsc", "cargo", "go")
            if clis[c]["available"] or (has_py and py_mods.get(c, False))
        ],
        "game": (
            [c for c in ("godot", "unity") if clis[c]["available"]]
            + (["pygame_dummy_sdl"] if py_mods["pygame"] else [])
        ),
        "video": (
            [c for c in ("ffmpeg", "ffprobe") if clis[c]["available"]]
            + (["opentimelineio"] if py_mods["opentimelineio"] else [])
        ),
        "data": (["python"] if clis["python"]["available"] else [])
        + (["python3"] if clis["python3"]["available"] else [])
        + (["sqlite3"] if py_mods["sqlite3"] else []),
        "formal_pbt": [m for m in ("hypothesis", "z3") if py_mods[m]],
        "vision": (
            (["playwright"] if importlib.util.find_spec("playwright") is not None else [])
            + (["pillow"] if importlib.util.find_spec("PIL") is not None else [])
            + (["ffmpeg"] if clis["ffmpeg"]["available"] and clis["ffprobe"]["available"] else [])
            + (["desktop_win32"] if os.name == "nt" and shutil.which("powershell") else [])
            + (["desktop_macos"] if sys.platform == "darwin" and shutil.which("screencapture") else [])
            + (
                ["desktop_linux"]
                if sys.platform.startswith("linux")
                and any(shutil.which(x) for x in ("grim", "scrot", "gnome-screenshot", "import"))
                else []
            )
        ),
        "python_cmd": [py_cmd],
    }
    return clis, oracles


def detect_hosts_and_substrate(root: Path) -> tuple[list[str], str]:
    hosts: list[str] = []
    if (root / ".agents" / "hooks.json").is_file() or shutil.which("agy"):
        hosts.append("antigravity")
    if (root / ".claude" / "settings.json").is_file() or shutil.which("claude"):
        hosts.append("claude-code")
    if (root / ".cursor" / "hooks.json").is_file():
        hosts.append("cursor")
    if (root / ".gemini" / "settings.json").is_file() or shutil.which("gemini"):
        hosts.append("gemini-cli")
    if (root / ".openhands" / "hooks.json").is_file():
        hosts.append("openhands")
    if (root / ".codex" / "hooks.json").is_file() or shutil.which("codex"):
        hosts.append("codex")
    if (root / ".github" / "hooks" / "hooks.json").is_file():
        hosts.append("copilot")
    s4_hosts = {"antigravity", "claude-code", "cursor", "gemini-cli", "openhands"}
    if any(h in s4_hosts for h in hosts):
        return hosts, "S4"
    if hosts:
        return hosts, "S3"
    return hosts, "S1"


def _verify_lock_entry(
    key: str,
    item: dict[str, Any],
    cur_sha: str,
    locked: dict[str, Any],
    locked_q: dict[str, Any],
    drift_rule: str,
    unapproved_rule: str,
    pin_drift: bool = False,
) -> bool:
    findings = item.setdefault("findings", [])
    if key in locked:
        if locked[key].get("sha256") != cur_sha or pin_drift:
            item["security_status"] = "DRIFT_QUARANTINED"
            findings.append({"severity": "CRITICAL", "rule": drift_rule, "path": key})
            return True
        return False
    status = item.get("security_status")
    if status == "QUARANTINED" and key in locked_q:
        if locked_q[key].get("sha256") == cur_sha:
            return False
        item["security_status"] = "DRIFT_QUARANTINED"
        findings.append({"severity": "CRITICAL", "rule": drift_rule, "path": key})
        return True
    if status == "TRUSTED":
        item["security_status"] = "UNAPPROVED_QUARANTINED"
    findings.append({"severity": "HIGH", "rule": unapproved_rule, "path": key})
    return True


def apply_lockfile(manifest: dict[str, Any], lock_path: Path, write_lock: bool) -> bool:
    ws_root = lock_path.parent.parent.resolve() if lock_path.parent.name == ".rk" else lock_path.parent.resolve()
    ws_entries: dict[str, dict[str, Any]] = {}
    ws_quarantined: dict[str, dict[str, Any]] = {}
    local_entries: dict[str, dict[str, Any]] = {}
    local_quarantined: dict[str, dict[str, Any]] = {}

    for sk in manifest["skills"]:
        key = f"skill:{sk['id']}"
        is_global = str(sk.get("scope", "")).startswith("global-")
        t_entries = local_entries if is_global else ws_entries
        t_q = local_quarantined if is_global else ws_quarantined
        if sk["security_status"] == "TRUSTED":
            t_entries[key] = {
                "sha256": sk["sha256"],
                "path": _portable_lock_path(str(sk["path"]), ws_root, is_global),
            }
        else:
            t_q[key] = {
                "sha256": sk["sha256"],
                "scope": sk.get("scope", "unknown"),
            }
    for srv in manifest["mcp_servers"]:
        is_global = srv.get("scope", "global") != "workspace"
        t_entries = local_entries if is_global else ws_entries
        t_q = local_quarantined if is_global else ws_quarantined
        for t in srv["tools"]:
            key = f"mcp:{t['canonical_id']}"
            if t["security_status"] == "TRUSTED":
                entry: dict[str, Any] = {
                    "sha256": t["sha256"],
                    "server": srv["server"],
                }
                if srv.get("package_pin"):
                    entry["package_pin"] = _portable_package_pin(
                        str(srv["package_pin"]), ws_root, is_global
                    )
                if srv.get("server_config_sha256"):
                    entry["server_config_sha256"] = srv["server_config_sha256"]
                t_entries[key] = entry
            else:
                t_q[key] = {
                    "sha256": t["sha256"],
                    "server": srv["server"],
                }

    for ag in manifest.get("subagents", []):
        if not isinstance(ag, dict):
            continue
        key = f"agent:{ag['name']}"
        is_global = str(ag.get("scope", "")).startswith("global-")
        t_entries = local_entries if is_global else ws_entries
        t_q = local_quarantined if is_global else ws_quarantined
        if ag.get("security_status") == "TRUSTED":
            t_entries[key] = {
                "sha256": ag["sha256"],
                "path": _portable_lock_path(str(ag["path"]), ws_root, is_global),
            }
        else:
            t_q[key] = {
                "sha256": ag.get("sha256", ""),
                "scope": ag.get("scope", "workspace"),
            }

    local_lock_path = lock_path.with_name("capabilities.local.lock.json")
    tamper_flag = lock_path.with_name("KERNEL_TAMPERED")
    gate_path = (
        ws_root
        / ".agents"
        / "skills"
        / "reliability-kernel"
        / "scripts"
        / "rk_gate.py"
    )
    gate_sha = (
        "sha256:" + hashlib.sha256(gate_path.read_bytes()).hexdigest()
        if gate_path.is_file()
        else None
    )
    verify_gate_path = gate_path.with_name("rk_verify_gate.py")
    verify_gate_sha = (
        "sha256:" + hashlib.sha256(verify_gate_path.read_bytes()).hexdigest()
        if verify_gate_path.is_file()
        else None
    )

    if write_lock:
        ts = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        ws_lock_doc: dict[str, Any] = {
            "schema_version": "1.0.0",
            "locked_at_utc": ts,
            "entries": ws_entries,
            "quarantined": ws_quarantined,
        }
        if gate_sha:
            ws_lock_doc["gate_sha256"] = gate_sha
        if verify_gate_sha:
            ws_lock_doc["verify_gate_sha256"] = verify_gate_sha
        _atomic_write_text(
            lock_path, json.dumps(ws_lock_doc, indent=2, sort_keys=True) + "\n"
        )
        tamper_flag.unlink(missing_ok=True)
        if manifest.get("scan_scope", "all") == "all":
            local_lock_doc = {
                "schema_version": "1.0.0",
                "locked_at_utc": ts,
                "entries": local_entries,
                "quarantined": local_quarantined,
            }
            _atomic_write_text(
                local_lock_path,
                json.dumps(local_lock_doc, indent=2, sort_keys=True) + "\n",
            )
        return False

    if not lock_path.is_file() and not local_lock_path.is_file():
        return False

    locked: dict[str, Any] = {}
    locked_q: dict[str, Any] = {}
    locked_gate_sha = ""
    locked_verify_gate_sha = ""
    for lp in (lock_path, local_lock_path):
        if lp.is_file():
            ldata = load_json_safe(lp)
            e = ldata.get("entries", {})
            q = ldata.get("quarantined", {})
            if lp == lock_path and isinstance(ldata.get("gate_sha256"), str):
                locked_gate_sha = str(ldata["gate_sha256"])
            if lp == lock_path and isinstance(ldata.get("verify_gate_sha256"), str):
                locked_verify_gate_sha = str(ldata["verify_gate_sha256"])
            if isinstance(e, dict):
                locked.update(e)
            if isinstance(q, dict):
                locked_q.update(q)
    drift = False
    if locked_gate_sha and gate_sha and locked_gate_sha != gate_sha:
        drift = True
    if locked_verify_gate_sha and verify_gate_sha and locked_verify_gate_sha != verify_gate_sha:
        drift = True

    for sk in manifest["skills"]:
        if _verify_lock_entry(
            f"skill:{sk['id']}",
            sk,
            str(sk["sha256"]),
            locked,
            locked_q,
            "sha256_drift",
            "unapproved_mid_session_skill",
        ):
            drift = True

    for srv in manifest["mcp_servers"]:
        for t in srv["tools"]:
            key = f"mcp:{t['canonical_id']}"
            pin_drift = (
                key in locked
                and locked[key].get("server_config_sha256") is not None
                and srv.get("server_config_sha256") is not None
                and locked[key].get("server_config_sha256") != srv.get("server_config_sha256")
            )
            if _verify_lock_entry(
                key,
                t,
                str(t["sha256"]),
                locked,
                locked_q,
                "rug_pull_sha256_drift",
                "unapproved_mid_session_tool",
                pin_drift=pin_drift,
            ):
                drift = True

    for ag in manifest.get("subagents", []):
        if not isinstance(ag, dict):
            continue
        if _verify_lock_entry(
            f"agent:{ag['name']}",
            ag,
            str(ag.get("sha256", "")),
            locked,
            locked_q,
            "sha256_drift",
            "unapproved_mid_session_subagent",
        ):
            drift = True

    if drift:
        ts_d = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        _atomic_write_text(
            tamper_flag,
            json.dumps(
                {
                    "reason": "lockfile_drift_detected",
                    "detected_at_utc": ts_d,
                },
                indent=2,
            )
            + "\n",
        )

    return drift


def _quote_hook_script_path(full_script: str) -> str:
    if re.search(r"[^A-Za-z0-9_@%+=:,./ -]", full_script):
        return shlex.quote(full_script)
    if " " in full_script:
        return f'"{full_script}"' if os.name == "nt" else shlex.quote(full_script)
    return full_script


def _rewrite_command_paths(node: Any, abs_posix: str, py_cmd: str) -> Any:
    script_suffix_rx = re.compile(
        r"(?:(?:/ABS/PATH|[A-Za-z]:/[^\s\"']+|/[^\s\"']+)?/?(?:\.agents/)?skills/reliability-kernel/scripts/([^\s\"']+))"
    )
    if isinstance(node, dict):
        out: dict[str, Any] = {}
        for k, v in node.items():
            if k in ("command", "bash", "powershell") and isinstance(v, str):
                s = script_suffix_rx.sub(
                    lambda m: _quote_hook_script_path(
                        f"{abs_posix}/.agents/skills/reliability-kernel/scripts/{m.group(1)}"
                    ),
                    v,
                )
                if s.startswith("python3 "):
                    s = f"{py_cmd} " + s[len("python3 ") :]
                elif s.startswith("python "):
                    s = f"{py_cmd} " + s[len("python ") :]
                out[k] = s
            else:
                out[k] = _rewrite_command_paths(v, abs_posix, py_cmd)
        return out
    if isinstance(node, list):
        return [_rewrite_command_paths(item, abs_posix, py_cmd) for item in node]
    return node


def install_absolute_hook_paths(root: Path) -> list[str]:
    abs_posix = root.resolve().as_posix()
    py_cmd, _ = detect_python_cmd()
    updated: list[str] = []
    for rel in (".agents/hooks.json", ".cursor/hooks.json"):
        p = root / rel
        if not p.is_file():
            continue
        data = json.loads(p.read_text(encoding="utf-8"))
        rewritten = _rewrite_command_paths(data, abs_posix, py_cmd)
        _atomic_write_text(p, json.dumps(rewritten, indent=2) + "\n")
        updated.append(rel)
    return updated


def _resolve_hook_context(workspace_arg: str, from_hook: bool) -> tuple[Path, str]:
    root = Path(workspace_arg).resolve()
    detected_model = ""
    if from_hook and not sys.stdin.isatty():
        try:
            raw = sys.stdin.read().strip()
            if raw:
                payload = json.loads(raw)
                if isinstance(payload, dict):
                    mname = payload.get("modelName")
                    if isinstance(mname, str) and mname.strip():
                        detected_model = mname.strip()
                    wp = payload.get("workspacePaths")
                    if isinstance(wp, list) and wp:
                        return Path(str(wp[0])).resolve(), detected_model
                    cwd_val = payload.get("cwd")
                    if isinstance(cwd_val, str) and cwd_val:
                        return Path(cwd_val).resolve(), detected_model
        except Exception:
            pass
    if workspace_arg == "." and root.name in (".agents", ".agent", ".claude", ".cursor", ".gemini"):
        return root.parent.resolve(), detected_model
    return root, detected_model


def _resolve_workspace_root(workspace_arg: str, from_hook: bool) -> Path:
    return _resolve_hook_context(workspace_arg, from_hook)[0]


def main() -> int:
    _configure_stdio()
    parser = argparse.ArgumentParser(
        description="reliability-kernel deterministic discovery & supply-chain scanner"
    )
    parser.add_argument(
        "--mode",
        choices=("bootstrap", "lock", "audit", "install-hooks"),
        default="bootstrap",
    )
    parser.add_argument(
        "--scope",
        choices=("all", "workspace"),
        default="all",
    )
    parser.add_argument("--workspace", default=".")
    parser.add_argument(
        "--from-hook",
        action="store_true",
        help="Read workspacePaths/cwd JSON from stdin when invoked by a lifecycle hook",
    )
    args = parser.parse_args()

    root, detected_model = _resolve_hook_context(args.workspace, args.from_hook)
    if args.mode == "install-hooks":
        updated = install_absolute_hook_paths(root)
        py_cmd, _ = detect_python_cmd()
        print(
            json.dumps(
                {
                    "status": "ok",
                    "installed_abs_root": root.as_posix(),
                    "python_cmd": py_cmd,
                    "updated": updated,
                }
            )
        )
        return 0

    rk_dir = root / ".rk"
    rk_dir.mkdir(parents=True, exist_ok=True)
    manifest_path = rk_dir / "capabilities.manifest.json"
    lock_path = rk_dir / "capabilities.lock.json"

    skills = discover_skills(root, scope_filter=args.scope)
    mcp_servers = discover_mcp_servers(root, scope_filter=args.scope)
    subagents = discover_subagents(root, scope_filter=args.scope)
    clis, oracles = detect_clis_and_oracles()
    hosts, substrate = detect_hosts_and_substrate(root)
    shadowing = detect_shadowing(root)

    manifest: dict[str, Any] = {
        "schema_version": "1.0.0",
        "generated_at_utc": dt.datetime.now(dt.timezone.utc).strftime(
            "%Y-%m-%dT%H:%M:%SZ"
        ),
        "workspace_root": str(root),
        "scan_scope": args.scope,
        "detected_substrate": substrate,
        "detected_hosts": hosts,
        "shadowing_warnings": shadowing,
        "skills": skills,
        "mcp_servers": mcp_servers,
        "subagents": subagents,
        "clis": clis,
        "domain_oracles": oracles,
        "quarantined_count": 0,
        "workspace_quarantined_count": 0,
        "global_quarantined_count": 0,
        "drift_detected": False,
    }
    if detected_model and detected_model.lower() != "auto":
        manifest["detected_model"] = detected_model

    drift = apply_lockfile(manifest, lock_path, write_lock=(args.mode == "lock"))
    ws_q = (
        sum(
            1
            for s in skills
            if s["security_status"] != "TRUSTED"
            and not str(s.get("scope", "")).startswith("global-")
        )
        + sum(
            1
            for ag in subagents
            if ag.get("security_status") != "TRUSTED"
            and not str(ag.get("scope", "")).startswith("global-")
        )
        + sum(
            1
            for srv in mcp_servers
            for t in srv["tools"]
            if t["security_status"] != "TRUSTED" and srv.get("scope") == "workspace"
        )
    )
    total_q = (
        sum(1 for s in skills if s["security_status"] != "TRUSTED")
        + sum(1 for ag in subagents if ag.get("security_status") != "TRUSTED")
        + sum(
            1
            for srv in mcp_servers
            for t in srv["tools"]
            if t["security_status"] != "TRUSTED"
        )
    )
    global_q = total_q - ws_q
    manifest["quarantined_count"] = total_q
    manifest["workspace_quarantined_count"] = ws_q
    manifest["global_quarantined_count"] = global_q
    manifest["drift_detected"] = drift
    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    _atomic_write_text(
        manifest_path, json.dumps(manifest, indent=2, sort_keys=True) + "\n"
    )

    if args.mode == "bootstrap":
        summary = (
            f"reliability-kernel active | substrate={substrate} | skills={len(skills)} "
            f"| mcp_servers={len(mcp_servers)} | quarantined={total_q} | drift={drift}"
        )
        print(
            json.dumps(
                {"injectSteps": [{"systemMessage": {"systemMessage": summary}}]}
            )
        )
    else:
        print(
            json.dumps(
                {
                    "status": "FAIL" if (total_q > 0 or drift) else "PASS",
                    "scope": args.scope,
                    "substrate": substrate,
                    "skills": len(skills),
                    "mcp_servers": len(mcp_servers),
                    "quarantined_count": total_q,
                    "workspace_quarantined_count": ws_q,
                    "global_quarantined_count": global_q,
                    "drift_detected": drift,
                    "shadowing_warnings": shadowing,
                },
                indent=2,
            )
        )
    return 1 if (args.mode == "audit" and (total_q > 0 or drift)) else 0


if __name__ == "__main__":
    sys.exit(main())
