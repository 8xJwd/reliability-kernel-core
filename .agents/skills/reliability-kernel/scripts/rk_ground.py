#!/usr/bin/env python3
"""
rk_ground.py — Deterministic Anti-Hallucination Grounding Engine.
Prevents LLM fabrications before completion across 3 surfaces:
  1. Code & Dependency Grounding (--check-code): syntax, local/relative imports,
     declared/installed packages, cross-module symbol exports, keyword args, JS/TS paths.
  2. Report & Claim Grounding (--check-claim / --require-receipt): cited file existence,
     exact line-range bounds, Class.method / mod.func existence, verified test receipts.
  3. CLI Flag Grounding (--check-cli): validates invoked --flags against real argparse specs.
Python 3.10+ stdlib only, zero external dependencies, 0 MB VRAM.
"""
from __future__ import annotations

import argparse
import ast
import difflib
import importlib
import importlib.util
import io
import json
import os
import posixpath
import re
import shlex
import subprocess
import sys
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent


def _rk_context() -> Any:
    if str(SCRIPT_DIR) not in sys.path:
        sys.path.insert(0, str(SCRIPT_DIR))
    return importlib.import_module("rk_context")

_PKG_IMPORT_TO_DIST = {
    "pil": "pillow",
    "yaml": "pyyaml",
    "bs4": "beautifulsoup4",
    "sklearn": "scikit_learn",
    "cv2": "opencv_python",
    "dotenv": "python_dotenv",
    "jwt": "pyjwt",
    "fitz": "pymupdf",
    "magic": "python_magic",
    "dateutil": "python_dateutil",
}

_BUILTIN_EXTRA_MODS = {
    "__future__",
    "_thread",
    "_winapi",
    "_io",
    "_collections_abc",
    "builtins",
    "sys",
}

_GENERIC_PLACEHOLDERS = {
    "file.py",
    "foo.py",
    "bar.py",
    "example.py",
    "script.py",
    "module.py",
    "app.js",
    "index.ts",
    "your-project",
    "path/to/file.py",
}

_FILE_EXTS = {
    "py",
    "pyi",
    "js",
    "mjs",
    "cjs",
    "ts",
    "tsx",
    "jsx",
    "json",
    "toml",
    "md",
    "yml",
    "yaml",
    "sh",
    "go",
    "rs",
    "html",
    "css",
    "sql",
    "csv",
}

_CODE_LANGUAGES = {"python", "javascript", "typescript", "html", "go", "rust"}

_PASS_CLAIM_RX = re.compile(
    r"\b(?:all\s+(?:\d+\s+)?tests?\s+passed|\d+\s+(?:tests?\s+)?passed|pytest\s+passed|"
    r"0\s+errors?|100%\s+pass|compiled\s+cleanly|lint\s+clean|mypy\s+clean|ruff\s+clean|"
    r"all\s+checks\s+passed|verified\s+responsive|verified\s+structurally|"
    r"(?:no|0|zero)\s+horizontal\s+overflow|(?:0|zero)\s+overflow|"
    r"verified\s+working|tested\s+and\s+working|works\s+out\s+of\s+the\s+box|audit\s+passed|"
    r"tous\s+les\s+tests\s+(?:passent|verts|réussis)|zéro\s+erreur|"
    r"vérifié\s+sans\s+erreur|aucun\s+débordement)\b",
    re.IGNORECASE,
)


def _configure_stdio() -> None:
    for stream in (sys.stdout, sys.stderr):
        if isinstance(stream, io.TextIOWrapper):
            stream.reconfigure(encoding="utf-8", errors="replace")


def _hint(name: str, pool: list[str]) -> list[str]:
    return difflib.get_close_matches(name, sorted(set(pool)), n=3, cutoff=0.45)


def _build_module_lookup(
    index: dict[str, Any],
) -> tuple[dict[str, str], dict[str, list[str]], dict[str, dict[str, Any]], dict[str, list[str]]]:
    files_idx: dict[str, dict[str, Any]] = index.get("files", {})
    dotted_map: dict[str, str] = {}
    stem_map: dict[str, list[str]] = {}
    class_members: dict[str, list[str]] = {}

    for rel, finfo in sorted(files_idx.items()):
        if finfo.get("language") != "python":
            continue
        p = Path(rel)
        stem = "__init__" if p.name == "__init__.py" else p.stem
        if stem != "__init__":
            stem_map.setdefault(stem, []).append(rel)
        no_ext = rel[:-4] if rel.endswith(".pyi") else rel[:-3]
        parts = [pt for pt in no_ext.split("/") if pt]
        if parts and parts[-1] == "__init__":
            parts = parts[:-1]
        if parts:
            dotted = ".".join(parts)
            dotted_map[dotted] = rel
            if parts[0] in ("src", "lib") and len(parts) > 1:
                dotted_map[".".join(parts[1:])] = rel
        for sym in finfo.get("symbols", []):
            if sym.get("kind") == "class":
                cname = str(sym.get("name") or "")
                members = [str(m) for m in sym.get("members", [])]
                if cname:
                    class_members[cname] = sorted(set(class_members.get(cname, []) + members))

    return dotted_map, stem_map, files_idx, class_members


def _resolve_relative_module(
    cur_rel: str,
    level: int,
    mod_name: str,
    files_idx: dict[str, dict[str, Any]],
) -> str | None:
    cur_dir = posixpath.dirname(cur_rel)
    parts = [p for p in cur_dir.split("/") if p]
    up = max(0, level - 1)
    if up > len(parts):
        return None
    anchor_parts = parts[: len(parts) - up] if up else parts
    if mod_name:
        target_parts = anchor_parts + mod_name.split(".")
    else:
        target_parts = anchor_parts
    if not target_parts:
        return None
    base = "/".join(target_parts)
    for cand in (f"{base}.py", f"{base}/__init__.py", f"{base}.pyi"):
        if cand in files_idx:
            return cand
    return None


def _resolve_top_local_module(
    mod_name: str,
    cur_rel: str,
    dotted_map: dict[str, str],
    stem_map: dict[str, list[str]],
    files_idx: dict[str, dict[str, Any]],
) -> str | None:
    if mod_name in dotted_map:
        return dotted_map[mod_name]
    if "." not in mod_name:
        cands = stem_map.get(mod_name, [])
        if not cands:
            return None
        cur_dir = posixpath.dirname(cur_rel)
        for c in cands:
            if posixpath.dirname(c) == cur_dir:
                return c
        if len(cands) == 1:
            return cands[0]
        return cands[0]
    head = mod_name.split(".", 1)[0]
    slash_mod = mod_name.replace(".", "/")
    for cand in (f"{slash_mod}.py", f"{slash_mod}/__init__.py", f"src/{slash_mod}.py", f"src/{slash_mod}/__init__.py"):
        if cand in files_idx:
            return cand
    if head in dotted_map:
        parent_dir = posixpath.dirname(dotted_map[head])
        tail = mod_name.split(".", 1)[1].replace(".", "/")
        for cand in (f"{parent_dir}/{tail}.py", f"{parent_dir}/{tail}/__init__.py"):
            if cand in files_idx:
                return cand
    return None


def _iter_non_try_nodes(body: list[ast.stmt]) -> list[ast.stmt]:
    out: list[ast.stmt] = []
    for stmt in body:
        if isinstance(stmt, ast.Try):
            # Optional fallbacks inside try/except ImportError should not be treated as hallucinations.
            continue
        out.append(stmt)
        if isinstance(stmt, (ast.If, ast.For, ast.AsyncFor, ast.While, ast.With, ast.AsyncWith)):
            out.extend(_iter_non_try_nodes(stmt.body))
            out.extend(_iter_non_try_nodes(getattr(stmt, "orelse", [])))
        elif isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            out.extend(_iter_non_try_nodes(stmt.body))
    return out


def _check_python_ast(
    rel: str,
    text: str,
    dotted_map: dict[str, str],
    stem_map: dict[str, list[str]],
    files_idx: dict[str, dict[str, Any]],
    declared_py: set[str],
    strict_deps: bool,
) -> tuple[list[dict[str, Any]], int]:
    hallucinations: list[dict[str, Any]] = []
    checks = 1
    try:
        tree = ast.parse(text)
    except SyntaxError as exc:
        hallucinations.append(
            {
                "kind": "HALLUCINATED_SYNTAX",
                "file": rel,
                "line": int(exc.lineno or 1),
                "ref": str(exc.text or "").strip()[:80],
                "message": f"Python SyntaxError: {exc.msg}",
                "did_you_mean": [],
            }
        )
        return hallucinations, checks

    stdlib_names = set(getattr(sys, "stdlib_module_names", frozenset())) | _BUILTIN_EXTRA_MODS
    mod_aliases: dict[str, str] = {}
    fn_aliases: dict[str, dict[str, Any]] = {}

    cur_info = files_idx.get(rel) or _rk_context()._extract_python_file(text)
    same_file_fns: dict[str, dict[str, Any]] = {}
    dup_fn_names: set[str] = set()
    for sym in cur_info.get("symbols", []):
        if sym.get("kind") == "function":
            fname = str(sym.get("name") or "")
            if fname in same_file_fns:
                dup_fn_names.add(fname)
            else:
                same_file_fns[fname] = sym
    for d in dup_fn_names:
        same_file_fns.pop(d, None)

    has_try_import = any(isinstance(n, ast.Try) for n in ast.walk(tree))
    stmts_to_check = _iter_non_try_nodes(tree.body) if has_try_import else list(ast.walk(tree))

    def _pkg_available(top_pkg: str) -> bool:
        if top_pkg in stdlib_names:
            return True
        norm = top_pkg.lower().replace("-", "_")
        mapped = _PKG_IMPORT_TO_DIST.get(norm, norm)
        if norm in declared_py or mapped in declared_py:
            return True
        if strict_deps:
            return False
        try:
            return importlib.util.find_spec(top_pkg) is not None
        except (ImportError, ValueError, OSError):
            return False

    for node in stmts_to_check:
        if isinstance(node, ast.Import):
            for alias in node.names:
                checks += 1
                mod = alias.name
                top = mod.split(".", 1)[0]
                bound = alias.asname or top
                local_target = _resolve_top_local_module(mod, rel, dotted_map, stem_map, files_idx)
                if local_target is not None:
                    mod_aliases[bound] = local_target
                    continue
                if "." in mod:
                    parent_local = _resolve_top_local_module(top, rel, dotted_map, stem_map, files_idx)
                    if parent_local is not None:
                        hallucinations.append(
                            {
                                "kind": "HALLUCINATED_IMPORT",
                                "file": rel,
                                "line": node.lineno,
                                "ref": mod,
                                "message": f"Local module '{mod}' does not exist under '{top}'.",
                                "did_you_mean": _hint(mod, list(dotted_map.keys())),
                            }
                        )
                        continue
                if not _pkg_available(top):
                    hallucinations.append(
                        {
                            "kind": "HALLUCINATED_PACKAGE",
                            "file": rel,
                            "line": node.lineno,
                            "ref": mod,
                            "message": f"Package '{top}' is not stdlib, local workspace code, declared in dependencies"
                            + ("." if strict_deps else ", or installed."),
                            "did_you_mean": _hint(top, sorted(declared_py) + sorted(stdlib_names)[:30]),
                        }
                    )

        elif isinstance(node, ast.ImportFrom):
            checks += 1
            lvl = int(node.level or 0)
            mod = node.module or ""
            target_rel: str | None = None
            if lvl > 0:
                target_rel = _resolve_relative_module(rel, lvl, mod, files_idx)
                if target_rel is None:
                    hallucinations.append(
                        {
                            "kind": "HALLUCINATED_IMPORT",
                            "file": rel,
                            "line": node.lineno,
                            "ref": ("." * lvl) + mod,
                            "message": f"Relative import '{'.' * lvl}{mod}' does not resolve to an existing file in workspace.",
                            "did_you_mean": [],
                        }
                    )
                    continue
            else:
                target_rel = _resolve_top_local_module(mod, rel, dotted_map, stem_map, files_idx)
                top = mod.split(".", 1)[0]
                if target_rel is None:
                    if top in dotted_map or top in stem_map:
                        hallucinations.append(
                            {
                                "kind": "HALLUCINATED_IMPORT",
                                "file": rel,
                                "line": node.lineno,
                                "ref": mod,
                                "message": f"Local submodule '{mod}' does not exist.",
                                "did_you_mean": _hint(mod, list(dotted_map.keys())),
                            }
                        )
                        continue
                    if not _pkg_available(top):
                        hallucinations.append(
                            {
                                "kind": "HALLUCINATED_PACKAGE",
                                "file": rel,
                                "line": node.lineno,
                                "ref": mod,
                                "message": f"Package '{top}' is not stdlib, local workspace code, declared in dependencies"
                                + ("." if strict_deps else ", or installed."),
                                "did_you_mean": _hint(top, sorted(declared_py)),
                            }
                        )
                    continue

            if target_rel is not None and target_rel in files_idx:
                tinfo = files_idx[target_rel]
                exports = set(tinfo.get("exports", []))
                pkg_dir = posixpath.dirname(target_rel) if posixpath.basename(target_rel) == "__init__.py" else ""
                fn_map = {
                    str(s.get("name")): s
                    for s in tinfo.get("symbols", [])
                    if s.get("kind") == "function"
                }
                for a in node.names:
                    if a.name == "*":
                        continue
                    checks += 1
                    is_subpkg = bool(
                        pkg_dir
                        and (f"{pkg_dir}/{a.name}.py" in files_idx or f"{pkg_dir}/{a.name}/__init__.py" in files_idx)
                    )
                    if a.name not in exports and not is_subpkg:
                        hallucinations.append(
                            {
                                "kind": "HALLUCINATED_FROM_IMPORT",
                                "file": rel,
                                "line": node.lineno,
                                "ref": f"from {mod or '.'} import {a.name}",
                                "message": f"Symbol '{a.name}' does not exist in '{target_rel}'.",
                                "did_you_mean": _hint(a.name, list(exports)),
                            }
                        )
                    elif a.name in fn_map:
                        fn_aliases[a.asname or a.name] = fn_map[a.name]

    # Second pass: verify local module member access (mod.sym) and kwargs on known functions.
    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
            alias_target = mod_aliases.get(node.value.id)
            if alias_target and alias_target in files_idx:
                checks += 1
                exports = set(files_idx[alias_target].get("exports", []))
                if node.attr not in exports:
                    hallucinations.append(
                        {
                            "kind": "HALLUCINATED_MEMBER",
                            "file": rel,
                            "line": node.lineno,
                            "ref": f"{node.value.id}.{node.attr}",
                            "message": f"Module '{alias_target}' has no attribute '{node.attr}'.",
                            "did_you_mean": _hint(node.attr, list(exports)),
                        }
                    )
        if isinstance(node, ast.Call) and node.keywords:
            sym_rec: dict[str, Any] | None = None
            call_label = ""
            if isinstance(node.func, ast.Name):
                call_label = node.func.id
                sym_rec = fn_aliases.get(node.func.id) or same_file_fns.get(node.func.id)
            elif isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name):
                alias_target = mod_aliases.get(node.func.value.id)
                if alias_target and alias_target in files_idx:
                    call_label = f"{node.func.value.id}.{node.func.attr}"
                    for s in files_idx[alias_target].get("symbols", []):
                        if s.get("kind") == "function" and s.get("name") == node.func.attr:
                            sym_rec = s
                            break
            if sym_rec is not None and not sym_rec.get("has_varkw", False):
                allowed_kw = set(sym_rec.get("params", [])) | set(sym_rec.get("kwonly", []))
                for kw in node.keywords:
                    if kw.arg is None:
                        continue
                    checks += 1
                    if kw.arg not in allowed_kw:
                        hallucinations.append(
                            {
                                "kind": "HALLUCINATED_KWARG",
                                "file": rel,
                                "line": node.lineno,
                                "ref": f"{call_label}(..., {kw.arg}=...)",
                                "message": f"Unexpected keyword argument '{kw.arg}' for '{call_label}'. Valid params: {sorted(allowed_kw)}.",
                                "did_you_mean": _hint(kw.arg, list(allowed_kw)),
                            }
                        )

    return hallucinations, checks


_NODE_BUILTIN_MODS: frozenset[str] = frozenset(
    {
        "assert",
        "async_hooks",
        "buffer",
        "child_process",
        "cluster",
        "console",
        "constants",
        "crypto",
        "dgram",
        "diagnostics_channel",
        "dns",
        "domain",
        "events",
        "fs",
        "http",
        "http2",
        "https",
        "inspector",
        "module",
        "net",
        "os",
        "path",
        "perf_hooks",
        "process",
        "punycode",
        "querystring",
        "readline",
        "repl",
        "stream",
        "string_decoder",
        "sys",
        "test",
        "timers",
        "tls",
        "trace_events",
        "tty",
        "url",
        "util",
        "v8",
        "vm",
        "wasi",
        "worker_threads",
        "zlib",
    }
)

_ASSET_EXTS_JS = (
    ".css",
    ".scss",
    ".sass",
    ".less",
    ".svg",
    ".png",
    ".jpg",
    ".jpeg",
    ".webp",
    ".gif",
    ".json",
    ".wasm",
)


def _strip_jsonc(raw: str) -> str:
    """Strip /* ... */, // ... comments outside strings, and trailing commas."""
    out: list[str] = []
    i = 0
    n = len(raw)
    in_str = False
    esc = False
    while i < n:
        ch = raw[i]
        if in_str:
            out.append(ch)
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
            i += 1
            continue
        if ch == '"':
            in_str = True
            out.append(ch)
            i += 1
            continue
        if ch == "/" and i + 1 < n and raw[i + 1] == "/":
            i += 2
            while i < n and raw[i] != "\n":
                i += 1
            continue
        if ch == "/" and i + 1 < n and raw[i + 1] == "*":
            i += 2
            while i + 1 < n and not (raw[i] == "*" and raw[i + 1] == "/"):
                i += 1
            i += 2
            continue
        out.append(ch)
        i += 1
    no_comments = "".join(out)
    return re.sub(r",\s*([}\]])", r"\1", no_comments)


def _load_ts_path_aliases(workspace: Path) -> tuple[Path, list[tuple[str, list[str]]]]:
    """Load baseUrl and paths aliases from tsconfig.json (fallback jsconfig.json)."""
    ws = workspace.resolve()
    for cfg_name in ("tsconfig.json", "jsconfig.json"):
        cfg_p = ws / cfg_name
        if not cfg_p.is_file():
            continue
        try:
            raw = cfg_p.read_text(encoding="utf-8", errors="ignore")
            doc = json.loads(_strip_jsonc(raw))
        except (ValueError, OSError):
            continue
        if not isinstance(doc, dict):
            continue
        co = doc.get("compilerOptions")
        if not isinstance(co, dict):
            continue
        base_raw = str(co.get("baseUrl") or ".")
        try:
            base_dir = (ws / base_raw).resolve()
            if not base_dir.is_relative_to(ws):
                base_dir = ws
        except (RuntimeError, OSError, ValueError):
            base_dir = ws
        paths_obj = co.get("paths")
        aliases: list[tuple[str, list[str]]] = []
        if isinstance(paths_obj, dict):
            for pat, targets in paths_obj.items():
                if isinstance(pat, str) and isinstance(targets, list):
                    t_list = [str(t) for t in targets if isinstance(t, str)]
                    if t_list:
                        aliases.append((pat, t_list))
        return base_dir, aliases
    return ws, []


def _split_top_level_csv(blob: str, *, balance_angles: bool = True) -> list[str]:
    """Split comma-separated items while balancing brackets/generics and quotes."""
    parts: list[str] = []
    buf: list[str] = []
    paren = bracket = brace = angle = 0
    quote = ""
    esc = False
    for ch in blob:
        if quote:
            buf.append(ch)
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == quote:
                quote = ""
            continue
        if ch in ("'", '"', "`"):
            quote = ch
            buf.append(ch)
            continue
        if ch == "(":
            paren += 1
        elif ch == ")" and paren > 0:
            paren -= 1
        elif ch == "[":
            bracket += 1
        elif ch == "]" and bracket > 0:
            bracket -= 1
        elif ch == "{":
            brace += 1
        elif ch == "}" and brace > 0:
            brace -= 1
        elif balance_angles and ch == "<":
            angle += 1
        elif balance_angles and ch == ">" and angle > 0:
            angle -= 1
        elif ch == "," and paren == 0 and bracket == 0 and brace == 0 and angle == 0:
            item = "".join(buf).strip()
            if item:
                parts.append(item)
            buf = []
            continue
        buf.append(ch)
    tail = "".join(buf).strip()
    if tail:
        parts.append(tail)
    return parts


def _extract_balanced_parens(text: str, open_idx: int) -> tuple[str, int] | None:
    """Return (inside_text, close_idx) for the '(' at open_idx, or None."""
    if open_idx < 0 or open_idx >= len(text) or text[open_idx] != "(":
        return None
    depth = 0
    quote = ""
    esc = False
    for i in range(open_idx, len(text)):
        ch = text[i]
        if quote:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == quote:
                quote = ""
            continue
        if ch in ("'", '"', "`"):
            quote = ch
            continue
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return text[open_idx + 1 : i], i
    return None


def _has_top_level_equals(param: str) -> bool:
    paren = bracket = brace = angle = 0
    quote = ""
    esc = False
    for i, ch in enumerate(param):
        if quote:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == quote:
                quote = ""
            continue
        if ch in ("'", '"', "`"):
            quote = ch
            continue
        if ch == "(":
            paren += 1
        elif ch == ")" and paren > 0:
            paren -= 1
        elif ch == "[":
            bracket += 1
        elif ch == "]" and bracket > 0:
            bracket -= 1
        elif ch == "{":
            brace += 1
        elif ch == "}" and brace > 0:
            brace -= 1
        elif ch == "<":
            angle += 1
        elif ch == ">" and angle > 0:
            angle -= 1
        elif ch == "=" and paren == 0 and bracket == 0 and brace == 0 and angle == 0:
            prev_ch = param[i - 1] if i > 0 else ""
            next_ch = param[i + 1] if i + 1 < len(param) else ""
            if prev_ch not in ("=", "!", "<", ">") and next_ch not in ("=", ">"):
                return True
    return False


def _extract_js_ts_fn_arities(target_text: str) -> dict[str, tuple[int, int | None]]:
    """Extract (min_args, max_args | None) for non-overloaded exported JS/TS functions."""
    raw_arities: dict[str, tuple[int, int | None]] = {}
    counts: dict[str, int] = {}

    decl_patterns = (
        re.compile(
            r"\bexport\s+(?:default\s+)?(?:async\s+)?function\s*\*?\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*(?:<[^>]*>)?\s*\("
        ),
        re.compile(
            r"\bexport\s+const\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*(?::[^=]+)?=\s*(?:async\s*)?(?:<[^>]*>)?\s*\("
        ),
    )

    def _compute_arity(params_str: str) -> tuple[int, int | None]:
        params = _split_top_level_csv(params_str, balance_angles=True)
        min_a = 0
        max_a: int | None = 0
        for p in params:
            ps = p.strip()
            if not ps:
                continue
            if ps.startswith("..."):
                max_a = None
                continue
            lhs = ps.split(":", 1)[0].strip()
            if lhs == "this":
                continue
            if max_a is not None:
                max_a += 1
            if not _has_top_level_equals(ps) and not lhs.endswith("?"):
                min_a += 1
        return min_a, max_a

    for pat in decl_patterns:
        for m in pat.finditer(target_text):
            name = m.group(1)
            counts[name] = counts.get(name, 0) + 1
            open_idx = m.end() - 1
            bal = _extract_balanced_parens(target_text, open_idx)
            if bal is None:
                continue
            params_str, close_idx = bal
            if pat is decl_patterns[1]:
                tail = target_text[close_idx + 1 : close_idx + 160]
                if "=>" not in tail:
                    counts[name] -= 1
                    continue
            raw_arities[name] = _compute_arity(params_str)

    return {k: v for k, v in raw_arities.items() if counts.get(k, 0) == 1}


def _strip_js_comments_keep_lines(text: str) -> str:
    """Replace // and /* ... */ comments with spaces while preserving newlines."""
    out: list[str] = []
    i = 0
    n = len(text)
    quote = ""
    esc = False
    while i < n:
        ch = text[i]
        if quote:
            out.append(ch)
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == quote:
                quote = ""
            i += 1
            continue
        if ch in ("'", '"', "`"):
            quote = ch
            out.append(ch)
            i += 1
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "/":
            i += 2
            while i < n and text[i] != "\n":
                out.append(" ")
                i += 1
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "*":
            i += 2
            while i + 1 < n and not (text[i] == "*" and text[i + 1] == "/"):
                out.append("\n" if text[i] == "\n" else " ")
                i += 1
            i += 2
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _extract_js_ts_exports(target_text: str) -> tuple[set[str], bool]:
    """Extract exported symbol names from JS/TS source; return (exports, has_wildcard)."""
    has_wildcard = bool(re.search(r"\bexport\s+\*\s+from\b", target_text))
    exports: set[str] = set()
    decl_rx = re.compile(
        r"\bexport\s+(?:default\s+)?(?:declare\s+)?(?:async\s+)?"
        r"(?:function\*?|class|const|let|var|type|interface|enum)\s+"
        r"([A-Za-z_$][A-Za-z0-9_$]*)"
    )
    for m in decl_rx.finditer(target_text):
        exports.add(m.group(1))
    brace_rx = re.compile(r"\bexport\s+(?:type\s+)?\{([^}]+)\}")
    for m in brace_rx.finditer(target_text):
        for raw_item in m.group(1).split(","):
            item = re.sub(r"^\s*type\s+", "", raw_item.strip()).strip()
            if not item:
                continue
            parts = re.split(r"\s+as\s+", item)
            exported_name = parts[-1].strip()
            if re.fullmatch(r"[A-Za-z_$][A-Za-z0-9_$]*", exported_name):
                exports.add(exported_name)
    for m in re.finditer(r"\bexports\.([A-Za-z_$][A-Za-z0-9_$]*)\s*=", target_text):
        exports.add(m.group(1))
    for m in re.finditer(r"\bmodule\.exports\s*=\s*\{([^}]+)\}", target_text):
        for raw_item in m.group(1).split(","):
            tok = raw_item.strip().split(":", 1)[0].strip()
            if re.fullmatch(r"[A-Za-z_$][A-Za-z0-9_$]*", tok):
                exports.add(tok)
    return exports, has_wildcard


def _check_js_ts_imports(
    rel: str,
    text: str,
    workspace: Path,
    declared_node: set[str] | None = None,
    strict_deps: bool = False,
) -> tuple[list[dict[str, Any]], int]:
    hallucinations: list[dict[str, Any]] = []
    checks = 0
    ws = workspace.resolve()
    cur_dir = (ws / rel).parent
    base_dir, ts_aliases = _load_ts_path_aliases(ws)
    has_pkg_json = (ws / "package.json").is_file()
    decl_set = declared_node or set()

    imp_rx = re.compile(
        r"""(?:import\s+(?:type\s+)?(?:[^'"\n;]+\s+from\s+)?|require\s*\(\s*)['"]([^'"\n]+)['"]"""
    )
    named_imp_rx = re.compile(
        r"""import\s+(type\s+)?\{([^}]+)\}\s+from\s+['"]([^'"\n]+)['"]"""
    )

    def _probe_file(base: Path) -> Path | None:
        candidates = [
            base,
            Path(str(base) + ".ts"),
            Path(str(base) + ".tsx"),
            Path(str(base) + ".js"),
            Path(str(base) + ".jsx"),
            Path(str(base) + ".mjs"),
            Path(str(base) + ".cjs"),
            Path(str(base) + ".d.ts"),
            base / "index.ts",
            base / "index.tsx",
            base / "index.js",
            base / "index.jsx",
        ]
        for c in candidates:
            try:
                cres = c.resolve()
                if cres.is_relative_to(ws) and cres.is_file():
                    return cres
            except (RuntimeError, OSError, ValueError):
                continue
        return None

    def _matches_alias(spec: str) -> bool:
        for pat, _ in ts_aliases:
            if "*" in pat:
                pre, suf = pat.split("*", 1)
                if spec.startswith(pre) and spec.endswith(suf):
                    return True
            elif spec == pat:
                return True
        return False

    def _resolve_target(spec: str) -> Path | None:
        if spec.startswith(("./", "../")):
            return _probe_file(cur_dir / spec)
        for pat, targets in ts_aliases:
            if "*" in pat:
                pre, suf = pat.split("*", 1)
                if spec.startswith(pre) and spec.endswith(suf):
                    mid = spec[len(pre) : len(spec) - len(suf) if suf else len(spec)]
                    for t in targets:
                        mapped = t.replace("*", mid)
                        found = _probe_file(base_dir / mapped)
                        if found is not None:
                            return found
            elif spec == pat:
                for t in targets:
                    found = _probe_file(base_dir / t)
                    if found is not None:
                        return found
        return None

    def _npm_pkg_root(spec: str) -> str:
        if spec.startswith("@"):
            bits = spec.split("/")
            return "/".join(bits[:2]) if len(bits) >= 2 else spec
        return spec.split("/", 1)[0]

    for idx, line in enumerate(text.splitlines(), start=1):
        for m in imp_rx.finditer(line):
            spec = m.group(1)
            is_rel = spec.startswith(("./", "../"))
            is_alias = (not is_rel) and _matches_alias(spec)
            if is_rel or is_alias:
                checks += 1
                if _resolve_target(spec) is None:
                    kind_label = "Relative" if is_rel else "Aliased"
                    hallucinations.append(
                        {
                            "kind": "HALLUCINATED_IMPORT",
                            "file": rel,
                            "line": idx,
                            "ref": spec,
                            "message": f"{kind_label} JS/TS import '{spec}' in '{rel}' does not exist.",
                            "did_you_mean": [],
                        }
                    )
            elif strict_deps and has_pkg_json:
                low_spec = spec.lower()
                if (
                    spec.startswith(("/", "#", "http:", "https:", "data:", "virtual:", "node:"))
                    or low_spec.endswith(_ASSET_EXTS_JS)
                ):
                    continue
                pkg_root = _npm_pkg_root(spec)
                if not pkg_root:
                    continue
                checks += 1
                if pkg_root not in _NODE_BUILTIN_MODS and pkg_root not in decl_set:
                    hallucinations.append(
                        {
                            "kind": "HALLUCINATED_PACKAGE",
                            "file": rel,
                            "line": idx,
                            "ref": spec,
                            "message": f"Package '{pkg_root}' is not a Node builtin or declared in package.json.",
                            "did_you_mean": _hint(pkg_root, sorted(decl_set)),
                        }
                    )

    imported_fns: dict[str, tuple[str, str, int, int | None]] = {}
    for nm in named_imp_rx.finditer(text):
        is_type_imp = bool(nm.group(1))
        names_raw = nm.group(2)
        spec = nm.group(3)
        target_file = _resolve_target(spec)
        if target_file is None:
            continue
        target_text = target_file.read_text(encoding="utf-8", errors="ignore")
        exports, has_wildcard = _extract_js_ts_exports(target_text)
        fn_arities = _extract_js_ts_fn_arities(target_text)
        line_no = text[: nm.start()].count("\n") + 1
        for raw_item in names_raw.split(","):
            stripped_item = raw_item.strip()
            if not stripped_item:
                continue
            item_is_type = is_type_imp or bool(re.match(r"^type\s+", stripped_item))
            item = re.sub(r"^\s*type\s+", "", stripped_item).strip()
            alias_parts = re.split(r"\s+as\s+", item)
            orig_name = alias_parts[0].strip()
            local_alias = alias_parts[-1].strip()
            if not re.fullmatch(r"[A-Za-z_$][A-Za-z0-9_$]*", orig_name):
                continue
            if not has_wildcard and exports:
                checks += 1
                if orig_name not in exports:
                    hallucinations.append(
                        {
                            "kind": "HALLUCINATED_SYMBOL",
                            "file": rel,
                            "line": line_no,
                            "ref": f"{spec}:{orig_name}",
                            "message": f"Named import '{orig_name}' is not exported by '{spec}'.",
                            "did_you_mean": _hint(orig_name, sorted(exports)),
                        }
                    )
                    continue
            if not item_is_type and orig_name in fn_arities:
                min_a, max_a = fn_arities[orig_name]
                imported_fns[local_alias] = (spec, orig_name, min_a, max_a)

    if imported_fns:
        stripped_text = _strip_js_comments_keep_lines(text)
        for local_alias, (spec, orig_name, min_a, max_a) in imported_fns.items():
            esc = re.escape(local_alias)
            call_rx = re.compile(rf"(?<![.\w$]){esc}\s*\(")
            for cm in call_rx.finditer(stripped_text):
                ln_start = stripped_text.rfind("\n", 0, cm.start()) + 1
                ln_end = stripped_text.find("\n", cm.start())
                ln_txt = stripped_text[ln_start : ln_end if ln_end != -1 else len(stripped_text)].strip()
                if re.match(
                    rf"^(?:import\b|(?:export\s+)?(?:default\s+)?(?:async\s+)?function\s*\*?\s*{esc}\b|"
                    rf"(?:export\s+)?(?:const|let|var)\s+{esc}\s*=|class\s+{esc}\b)",
                    ln_txt,
                ):
                    continue
                bal = _extract_balanced_parens(stripped_text, cm.end() - 1)
                if bal is None:
                    continue
                arg_blob, close_idx = bal
                if stripped_text[cm.start() : close_idx + 1].count("\n") > 6:
                    continue
                raw_args = _split_top_level_csv(arg_blob, balance_angles=False)
                if any(a.strip().startswith("...") for a in raw_args):
                    continue
                n_args = len(raw_args)
                checks += 1
                too_few = n_args < min_a
                too_many = max_a is not None and n_args > max_a
                if too_few or too_many:
                    c_line = stripped_text[: cm.start()].count("\n") + 1
                    expect = f"{min_a}+" if max_a is None else (str(min_a) if min_a == max_a else f"{min_a}-{max_a}")
                    hallucinations.append(
                        {
                            "kind": "HALLUCINATED_ARITY",
                            "file": rel,
                            "line": c_line,
                            "ref": f"{local_alias}({n_args} args)",
                            "message": f"Function '{orig_name}' from '{spec}' expects {expect} arg(s), got {n_args}.",
                            "did_you_mean": [],
                        }
                    )
    return hallucinations, checks


def _check_go_file(
    rel: str,
    text: str,
    workspace: Path,
) -> tuple[list[dict[str, Any]], int]:
    hallucinations: list[dict[str, Any]] = []
    checks = 0
    go_mod = workspace.resolve() / "go.mod"
    if not go_mod.is_file():
        return hallucinations, checks
    mod_match = re.search(r"^module\s+(\S+)", go_mod.read_text(encoding="utf-8", errors="ignore"), re.MULTILINE)
    if not mod_match:
        return hallucinations, checks
    mod_path = mod_match.group(1).strip().rstrip("/")
    prefix = mod_path + "/"
    ws = workspace.resolve()

    imp_entries: list[tuple[int, str]] = []
    for m in re.finditer(r'^\s*import\s+(?:[A-Za-z_.]+\s+)?"([^"]+)"', text, re.MULTILINE):
        imp_entries.append((text[: m.start()].count("\n") + 1, m.group(1)))
    for blk in re.finditer(r"\bimport\s*\(([\s\S]*?)\)", text):
        base_line = text[: blk.start(1)].count("\n") + 1
        for off, ln in enumerate(blk.group(1).splitlines()):
            lm = re.search(r'"([^"]+)"', ln)
            if lm and not ln.strip().startswith("//"):
                imp_entries.append((base_line + off, lm.group(1)))

    for line_no, pkg in imp_entries:
        if not pkg.startswith(prefix):
            continue
        sub = pkg[len(prefix) :].strip("/")
        checks += 1
        sub_dir = (ws / sub).resolve()
        has_go = sub_dir.is_dir() and sub_dir.is_relative_to(ws) and any(sub_dir.glob("*.go"))
        if not has_go:
            hallucinations.append(
                {
                    "kind": "HALLUCINATED_IMPORT",
                    "file": rel,
                    "line": line_no,
                    "ref": pkg,
                    "message": f"Local Go package import '{pkg}' in '{rel}' does not exist.",
                    "did_you_mean": [],
                }
            )
    return hallucinations, checks


def _check_rust_file(
    rel: str,
    text: str,
    workspace: Path,
) -> tuple[list[dict[str, Any]], int]:
    hallucinations: list[dict[str, Any]] = []
    checks = 0
    ws = workspace.resolve()
    cur_dir = (ws / rel).parent

    def _find_mod_file(mod_name: str) -> Path | None:
        for cand in (
            cur_dir / f"{mod_name}.rs",
            cur_dir / mod_name / "mod.rs",
            ws / "src" / f"{mod_name}.rs",
            ws / "src" / mod_name / "mod.rs",
        ):
            if cand.is_file():
                return cand
        return None

    for m in re.finditer(
        r"^\s*(?:pub(?:\([^)]*\))?\s+)?mod\s+([A-Za-z_][A-Za-z0-9_]*)\s*;",
        text,
        re.MULTILINE,
    ):
        mod_name = m.group(1)
        checks += 1
        if _find_mod_file(mod_name) is None:
            line_no = text[: m.start()].count("\n") + 1
            hallucinations.append(
                {
                    "kind": "HALLUCINATED_IMPORT",
                    "file": rel,
                    "line": line_no,
                    "ref": mod_name,
                    "message": f"Rust module 'mod {mod_name};' in '{rel}' has no backing file.",
                    "did_you_mean": [],
                }
            )

    use_rx = re.compile(
        r"\buse\s+crate::([A-Za-z_][A-Za-z0-9_]*)::([A-Za-z_][A-Za-z0-9_]*)"
        r"(?:\s+as\s+[A-Za-z_][A-Za-z0-9_]*)?\s*;"
    )
    decl_rx = re.compile(
        r"\b(?:fn|struct|enum|trait|type|const|static|mod|macro_rules!)\s+([A-Za-z_][A-Za-z0-9_]*)\b"
    )
    for um in use_rx.finditer(text):
        mod_name = um.group(1)
        sym = um.group(2)
        mod_file = _find_mod_file(mod_name)
        if mod_file is None:
            continue
        mod_text = mod_file.read_text(encoding="utf-8", errors="ignore")
        if re.search(r"\bpub\s+use\s+[^;]*::\*", mod_text):
            continue
        declared = {d.group(1) for d in decl_rx.finditer(mod_text)}
        for re_m in re.finditer(r"\bpub\s+use\s+[^;]*::([A-Za-z_][A-Za-z0-9_]*)\s*;", mod_text):
            declared.add(re_m.group(1))
        if not declared:
            continue
        checks += 1
        if sym not in declared:
            line_no = text[: um.start()].count("\n") + 1
            hallucinations.append(
                {
                    "kind": "HALLUCINATED_SYMBOL",
                    "file": rel,
                    "line": line_no,
                    "ref": f"crate::{mod_name}::{sym}",
                    "message": f"Symbol '{sym}' not found in Rust module 'crate::{mod_name}'.",
                    "did_you_mean": _hint(sym, sorted(declared)),
                }
            )
    return hallucinations, checks


def _check_html_file(
    rel: str,
    text: str,
    workspace: Path,
) -> tuple[list[dict[str, Any]], int]:
    hallucinations: list[dict[str, Any]] = []
    checks = 1
    ws = workspace.resolve()
    cur_dir = (ws / rel).parent

    # 1. CSS brace balance inside <style> blocks
    style_blocks = list(re.finditer(r"<style\b[^>]*>([\s\S]*?)</style>", text, re.IGNORECASE))
    for sb in style_blocks:
        checks += 1
        css_txt = re.sub(r"/\*[\s\S]*?\*/", "", sb.group(1))
        css_txt = re.sub(r"""(["'])(?:\\.|(?!\1).)*\1""", "", css_txt)
        bal = css_txt.count("{") - css_txt.count("}")
        if bal != 0:
            line_no = text[: sb.start()].count("\n") + 1
            hallucinations.append(
                {
                    "kind": "HALLUCINATED_SYNTAX",
                    "file": rel,
                    "line": line_no,
                    "ref": "<style>",
                    "message": f"Unbalanced CSS braces in <style> block (delta={bal:+d}).",
                    "did_you_mean": [],
                }
            )

    # 2. Local <script src> / <link href> / <img src> asset paths
    asset_rx = re.compile(
        r"""<(?:script|link|img|source)\b[^>]*?\b(?:src|href)\s*=\s*["']([^"']+)["']""",
        re.IGNORECASE,
    )
    for idx, line in enumerate(text.splitlines(), start=1):
        for m in asset_rx.finditer(line):
            ref = m.group(1).strip()
            low = ref.lower()
            if not ref or low.startswith(("http://", "https://", "//", "data:", "#", "mailto:", "javascript:", "tel:", "blob:")):
                continue
            if "{" in ref or "$" in ref:
                continue
            clean_ref = ref.split("?", 1)[0].split("#", 1)[0]
            if not clean_ref:
                continue
            checks += 1
            cand = (ws / clean_ref.lstrip("/")).resolve() if clean_ref.startswith("/") else (cur_dir / clean_ref).resolve()
            if not cand.is_relative_to(ws) or not cand.is_file():
                hallucinations.append(
                    {
                        "kind": "HALLUCINATED_ASSET",
                        "file": rel,
                        "line": idx,
                        "ref": ref,
                        "message": f"HTML asset reference '{ref}' in '{rel}' does not exist.",
                        "did_you_mean": [],
                    }
                )

    # 3. HTML <-> inline JS DOM ID cross-grounding
    static_ids = set(re.findall(r"""\bid\s*=\s*["']([A-Za-z_][A-Za-z0-9_:-]*)["']""", text))
    dyn_ids = set(re.findall(r"""setAttribute\(\s*["']id["']\s*,\s*["']([A-Za-z_][A-Za-z0-9_:-]*)["']""", text))
    dyn_ids.update(re.findall(r"""\.id\s*=\s*["']([A-Za-z_][A-Za-z0-9_:-]*)["']""", text))
    all_ids = static_ids | dyn_ids
    has_dynamic_dom = bool(
        re.search(r"(?:\.id\s*=|setAttribute\s*\(|createElement\s*\(|innerHTML\s*[+]?=)", text)
    )

    dom_q_rx = re.compile(
        r"""(?:document\.getElementById\(\s*["']([A-Za-z_][A-Za-z0-9_:-]*)["']\s*\)|"""
        r"""document\.querySelector(?:All)?\(\s*["']#([A-Za-z_][A-Za-z0-9_:-]*)["']\s*\))"""
    )
    if static_ids or not has_dynamic_dom:
        for sb in re.finditer(r"<script\b(?![^>]*\bsrc=)[^>]*>([\s\S]*?)</script>", text, re.IGNORECASE):
            base_line = text[: sb.start(1)].count("\n") + 1
            for qm in dom_q_rx.finditer(sb.group(1)):
                target_id = qm.group(1) or qm.group(2)
                if not target_id:
                    continue
                checks += 1
                if target_id not in all_ids:
                    q_line = base_line + sb.group(1)[: qm.start()].count("\n")
                    hallucinations.append(
                        {
                            "kind": "HALLUCINATED_DOM_ID",
                            "file": rel,
                            "line": q_line,
                            "ref": f"#{target_id}",
                            "message": f"DOM selector '#{target_id}' in '{rel}' matches no HTML id.",
                            "did_you_mean": _hint(target_id, sorted(all_ids)),
                        }
                    )

    # 4. WebGL1 UNSIGNED_INT without OES_element_index_uint footgun
    for sb in re.finditer(r"<script\b(?![^>]*\bsrc=)[^>]*>([\s\S]*?)</script>", text, re.IGNORECASE):
        sc = sb.group(1)
        has_webgl1 = bool(re.search(r"""getContext\(\s*["'](?:experimental-)?webgl["']""", sc))
        has_webgl2 = bool(re.search(r"""getContext\(\s*["']webgl2["']""", sc))
        if has_webgl1 and not has_webgl2 and "OES_element_index_uint" not in sc:
            um = re.search(r"\bUNSIGNED_INT\b", sc)
            if um:
                checks += 1
                u_line = text[: sb.start(1)].count("\n") + 1 + sc[: um.start()].count("\n")
                hallucinations.append(
                    {
                        "kind": "HALLUCINATED_WEBGL_API",
                        "file": rel,
                        "line": u_line,
                        "ref": "UNSIGNED_INT",
                        "message": (
                            "WebGL1 context uses UNSIGNED_INT without enabling "
                            "'OES_element_index_uint' (causes GL_INVALID_ENUM and blank canvas). "
                            "Enable gl.getExtension('OES_element_index_uint'), use Uint16Array + "
                            "UNSIGNED_SHORT, or switch to getContext('webgl2')."
                        ),
                        "did_you_mean": ["OES_element_index_uint", "UNSIGNED_SHORT", "webgl2"],
                    }
                )
    return hallucinations, checks


def _newest_source_mtime(ws: Path) -> float:
    skip = {".git", ".rk", "__pycache__", "node_modules", ".venv", "venv"}
    exts = {".py", ".pyi", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".html", ".htm", ".css", ".go", ".rs"}
    newest = 0.0
    for dirpath, dirnames, filenames in os.walk(ws):
        dirnames[:] = [d for d in dirnames if d not in skip and not d.startswith(".")]
        for fn in filenames:
            if Path(fn).suffix.lower() not in exts:
                continue
            try:
                mt = (Path(dirpath) / fn).stat().st_mtime
                if mt > newest:
                    newest = mt
            except OSError:
                continue
    return newest


def _check_verify_receipt_fresh(ws: Path) -> tuple[bool, bool]:
    receipt_p = ws / ".rk" / "last_verify.json"
    if not receipt_p.is_file():
        return False, False
    try:
        rec = json.loads(receipt_p.read_text(encoding="utf-8"))
    except (ValueError, OSError):
        return False, False
    if not isinstance(rec, dict) or not rec.get("passed"):
        return False, False
    raw_ts = rec.get("ts_epoch")
    if isinstance(raw_ts, (int, float)) and float(raw_ts) > 0.0:
        if _newest_source_mtime(ws) > float(raw_ts) + 0.5:
            return False, True
    return True, False


def _changed_code_files(workspace: Path) -> list[str]:
    if not (workspace / ".git").exists():
        return []
    try:
        proc = subprocess.run(
            ["git", "-C", str(workspace), "status", "--porcelain"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        if proc.returncode != 0:
            return []
        out: list[str] = []
        for line in proc.stdout.splitlines():
            if len(line) < 4:
                continue
            raw_p = line[3:].strip().strip('"')
            if " -> " in raw_p:
                raw_p = raw_p.split(" -> ", 1)[1].strip().strip('"')
            if raw_p.endswith((".py", ".pyi", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".html", ".htm", ".go", ".rs")):
                out.append(raw_p)
        return out
    except (OSError, subprocess.SubprocessError):
        return []


def check_code(
    workspace: Path,
    files: list[str] | str | None = None,
    use_diff: bool = False,
    strict_deps: bool = False,
) -> dict[str, Any]:
    rk_ctx = _rk_context()
    index = rk_ctx.build_index(workspace, force=True)
    dotted_map, stem_map, files_idx, _ = _build_module_lookup(index)
    deps_info = index.get("deps", {})
    declared_py = {str(p).lower().replace("-", "_") for p in deps_info.get("python_deps", [])}
    declared_node = {str(p) for p in deps_info.get("node_deps", [])}
    ws = workspace.resolve()

    raw_files: list[str] | None = [files] if isinstance(files, str) else files
    targets: list[str]
    if raw_files:
        targets = []
        seen_t: set[str] = set()
        for f in raw_files:
            clean = f.strip().strip("'\"").replace("\\", "/")
            if clean:
                try:
                    p = Path(clean)
                    cand = p.resolve() if p.is_absolute() else (ws / p).resolve()
                except (RuntimeError, OSError, ValueError):
                    cand = None
                if (
                    cand is not None
                    and cand.is_dir()
                    and cand.is_relative_to(ws)
                    and not rk_ctx._is_secret_rel_path(clean)
                ):
                    rel_dir = cand.relative_to(ws).as_posix()
                    prefix = "" if rel_dir == "." else rel_dir.rstrip("/") + "/"
                    for idx_rel, fi in sorted(files_idx.items()):
                        if fi.get("language") in _CODE_LANGUAGES and (
                            not prefix or idx_rel.startswith(prefix)
                        ):
                            if idx_rel not in seen_t:
                                seen_t.add(idx_rel)
                                targets.append(idx_rel)
                    continue
            _, rel, err = rk_ctx._resolve_workspace_file(workspace, f)
            if err:
                return {
                    "status": "FAIL",
                    "files_checked": 0,
                    "checks_run": 1,
                    "hallucination_count": 1,
                    "hallucinations": [
                        {
                            "kind": "HALLUCINATED_FILE",
                            "file": f,
                            "line": 1,
                            "ref": f,
                            "message": err,
                            "did_you_mean": [],
                        }
                    ],
                    "fix_hints": [f"Verify target path '{f}' exists inside workspace."],
                }
            if rel not in seen_t:
                seen_t.add(rel)
                targets.append(rel)
    elif use_diff:
        targets = _changed_code_files(workspace)
        if not targets:
            return {
                "status": "PASS",
                "files_checked": 0,
                "checks_run": 0,
                "hallucination_count": 0,
                "hallucinations": [],
                "fix_hints": [],
                "note": "No modified code files in git status.",
            }
    else:
        targets = [
            rel
            for rel, fi in sorted(files_idx.items())
            if fi.get("language") in _CODE_LANGUAGES
        ]

    all_h: list[dict[str, Any]] = []
    checks_total = 0
    for rel in targets:
        p = ws / rel
        if not p.is_file():
            all_h.append(
                {
                    "kind": "HALLUCINATED_FILE",
                    "file": rel,
                    "line": 1,
                    "ref": rel,
                    "message": f"Target file '{rel}' does not exist.",
                    "did_you_mean": [],
                }
            )
            continue
        text = p.read_text(encoding="utf-8", errors="ignore")
        ext = p.suffix.lower()
        if ext in (".py", ".pyi"):
            hs, cnt = _check_python_ast(
                rel, text, dotted_map, stem_map, files_idx, declared_py, strict_deps
            )
            all_h.extend(hs)
            checks_total += cnt
        elif ext in (".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx"):
            hs, cnt = _check_js_ts_imports(
                rel, text, ws, declared_node=declared_node, strict_deps=strict_deps
            )
            all_h.extend(hs)
            checks_total += cnt
        elif ext in (".html", ".htm"):
            hs, cnt = _check_html_file(rel, text, ws)
            all_h.extend(hs)
            checks_total += cnt
        elif ext == ".go":
            hs, cnt = _check_go_file(rel, text, ws)
            all_h.extend(hs)
            checks_total += cnt
        elif ext == ".rs":
            hs, cnt = _check_rust_file(rel, text, ws)
            all_h.extend(hs)
            checks_total += cnt

    hints = [
        f"{h['file']}:L{h['line']} [{h['kind']}] {h['message']}"
        + (f" Did you mean: {', '.join(h['did_you_mean'])}?" if h.get("did_you_mean") else "")
        for h in all_h[:20]
    ]
    return {
        "status": "PASS" if not all_h else "FAIL",
        "files_checked": len(targets),
        "checks_run": checks_total,
        "hallucination_count": len(all_h),
        "hallucinations": all_h,
        "fix_hints": hints,
    }


def check_cli(workspace: Path, command: str) -> dict[str, Any]:
    index = _rk_context().build_index(workspace)
    _, stem_map, files_idx, _ = _build_module_lookup(index)
    try:
        tokens = shlex.split(command.strip(), posix=True)
    except ValueError:
        tokens = command.strip().split()
    if not tokens:
        return {
            "status": "PASS",
            "script": None,
            "checked_flags": 0,
            "hallucinations": [],
            "fix_hints": [],
        }

    script_rel: str | None = None
    script_idx = -1
    for i, tok in enumerate(tokens):
        clean_t = tok.strip("'\"").replace("\\", "/")
        if clean_t.endswith(".py"):
            cand_rel = posixpath.normpath(clean_t)
            while cand_rel.startswith("./"):
                cand_rel = cand_rel[2:]
            if cand_rel in files_idx:
                script_rel = cand_rel
                script_idx = i
                break
            stem = Path(clean_t).stem
            if stem in stem_map:
                script_rel = stem_map[stem][0]
                script_idx = i
                break

    if script_rel is None:
        return {
            "status": "PASS",
            "script": None,
            "checked_flags": 0,
            "hallucinations": [],
            "fix_hints": [],
        }

    valid_flags = set(files_idx.get(script_rel, {}).get("cli_flags", [])) | {"-h", "--help"}
    hallucinations: list[dict[str, Any]] = []
    checked = 0
    for tok in tokens[script_idx + 1 :]:
        if tok.startswith("--"):
            flag = tok.split("=", 1)[0]
            checked += 1
            if valid_flags - {"-h", "--help"} and flag not in valid_flags:
                hallucinations.append(
                    {
                        "kind": "HALLUCINATED_CLI_FLAG",
                        "file": script_rel,
                        "line": 1,
                        "ref": flag,
                        "message": f"Unknown CLI flag '{flag}' for '{script_rel}'.",
                        "did_you_mean": _hint(flag, list(valid_flags)),
                    }
                )
    hints = [
        f"{h['message']}"
        + (f" Did you mean: {', '.join(h['did_you_mean'])}?" if h.get("did_you_mean") else "")
        for h in hallucinations
    ]
    return {
        "status": "PASS" if not hallucinations else "FAIL",
        "script": script_rel,
        "checked_flags": checked,
        "hallucination_count": len(hallucinations),
        "hallucinations": hallucinations,
        "fix_hints": hints,
    }


def check_claim(
    workspace: Path,
    text: str,
    require_receipt: bool = False,
) -> dict[str, Any]:
    rk_ctx = _rk_context()
    index = rk_ctx.build_index(workspace)
    _, stem_map, files_idx, class_members = _build_module_lookup(index)
    ws = workspace.resolve()
    agent_skill_files: dict[str, Path] = {}
    skills_dir = ws / ".agents" / "skills"
    if skills_dir.is_dir():
        for afp in sorted(skills_dir.rglob("*")):
            if afp.is_file() and "__pycache__" not in afp.parts:
                arel = afp.relative_to(ws).as_posix()
                if not rk_ctx._is_secret_rel_path(arel):
                    agent_skill_files.setdefault(afp.name, afp)

    def _resolve_cited_file(clean_norm: str) -> tuple[Path | None, str]:
        direct = ws / clean_norm
        if direct.is_file():
            return direct, clean_norm
        if "/" not in clean_norm:
            by_idx = [r for r in sorted(files_idx) if posixpath.basename(r) == clean_norm]
            if by_idx:
                return ws / by_idx[0], by_idx[0]
            if clean_norm in agent_skill_files:
                afp = agent_skill_files[clean_norm]
                return afp, afp.relative_to(ws).as_posix()
        return None, clean_norm

    cleaned_text = re.sub(r"```[\s\S]*?```", " ", text)
    cleaned_text = re.sub(r"https?://[^\s)\]]+", " ", cleaned_text)

    hallucinations: list[dict[str, Any]] = []
    verified = 0

    def _verify_file_and_lines(rel_raw: str, s_line: int | None, e_line: int | None) -> None:
        nonlocal verified
        clean = rel_raw.strip().strip("'\"").replace("\\", "/")
        if clean.lower().startswith("file:///"):
            uri_path = Path(clean[8:] if len(clean) > 10 and clean[9] == ":" else "/" + clean[8:])
            try:
                resolved = uri_path.resolve()
                if not resolved.is_relative_to(ws):
                    return
                clean = resolved.relative_to(ws).as_posix()
            except (RuntimeError, OSError, ValueError):
                return
        clean_norm = posixpath.normpath(clean)
        while clean_norm.startswith("./"):
            clean_norm = clean_norm[2:]
        if (
            not clean_norm
            or clean_norm.lower() in _GENERIC_PLACEHOLDERS
            or clean_norm.startswith(("/", "path/to/", "<", "{", "*"))
            or any(c in clean_norm for c in ("*", "?", "<", ">", "$", "{", "}"))
        ):
            return
        fp, resolved_rel = _resolve_cited_file(clean_norm)
        if fp is None or not fp.is_file():
            all_paths = list(files_idx.keys()) + [
                p.relative_to(ws).as_posix() for p in agent_skill_files.values()
            ]
            hallucinations.append(
                {
                    "kind": "HALLUCINATED_FILE",
                    "file": clean_norm,
                    "line": 1,
                    "ref": rel_raw,
                    "message": f"Cited file '{clean_norm}' does not exist in workspace.",
                    "did_you_mean": _hint(clean_norm, all_paths),
                }
            )
            return
        verified += 1
        if s_line is not None:
            total_lines = len(fp.read_text(encoding="utf-8", errors="ignore").splitlines())
            end_val = e_line if e_line is not None else s_line
            if s_line < 1 or end_val < s_line or end_val > max(1, total_lines):
                hallucinations.append(
                    {
                        "kind": "HALLUCINATED_LINE_RANGE",
                        "file": resolved_rel,
                        "line": s_line,
                        "ref": f"{clean_norm}:L{s_line}" + (f"-L{e_line}" if e_line else ""),
                        "message": f"Cited line range L{s_line}-L{end_val} exceeds '{resolved_rel}' length ({total_lines} lines).",
                        "did_you_mean": [],
                    }
                )
            else:
                verified += 1

    # 1. Markdown links [label](target)
    for m in re.finditer(r"\[[^\]]+\]\(([^)\s]+)\)", cleaned_text):
        target = m.group(1)
        lm = re.search(r"#L(\d+)(?:-L?(\d+))?$", target)
        if lm:
            _verify_file_and_lines(
                target[: lm.start()],
                int(lm.group(1)),
                int(lm.group(2)) if lm.group(2) else None,
            )
        elif "/" in target or target.endswith((".py", ".md", ".json", ".toml", ".ts", ".js", ".yml")):
            _verify_file_and_lines(target, None, None)

    # 2. Inline file:line or path citations inside backticks or prose
    file_line_rx = re.compile(
        r"(?<![A-Za-z0-9_./])([A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*\.(?:py|pyi|js|mjs|ts|tsx|json|toml|md|yml|yaml|sh|go|rs))"
        r"(?::L?(\d+)(?:-L?(\d+))?)?(?=$|[\s`'\"),.;:!?])"
    )
    for m in file_line_rx.finditer(cleaned_text):
        fpart = m.group(1)
        if m.group(2) or "/" in fpart:
            _verify_file_and_lines(
                fpart,
                int(m.group(2)) if m.group(2) else None,
                int(m.group(3)) if m.group(3) else None,
            )

    # 3. Backtick-quoted citations (`file.py:sym`, bare `file.py`, `Class.method`, CLI commands)
    for bm in re.finditer(r"`([^`\n]{2,140})`", cleaned_text):
        span = bm.group(1).strip()
        if ".py " in span and "--" in span:
            cli_res = check_cli(ws, span)
            if cli_res["status"] == "FAIL":
                hallucinations.extend(cli_res["hallucinations"])
            elif cli_res.get("checked_flags", 0) > 0:
                verified += cli_res["checked_flags"]
            continue

        file_sym_m = re.fullmatch(
            r"([A-Za-z0-9_./-]+\.(?:py|pyi|js|mjs|cjs|ts|tsx|jsx|go|rs)):([A-Za-z_][A-Za-z0-9_.]*)(?:\(\))?",
            span,
        )
        if file_sym_m and not re.fullmatch(r"L\d+(?:-L?\d+)?", file_sym_m.group(2)):
            fpath_raw, sym_raw = file_sym_m.group(1), file_sym_m.group(2)
            fnorm = posixpath.normpath(fpath_raw.replace("\\", "/"))
            while fnorm.startswith("./"):
                fnorm = fnorm[2:]
            matched_fp, matched_rel = _resolve_cited_file(fnorm)
            if matched_fp is None:
                _verify_file_and_lines(fnorm, None, None)
            else:
                verified += 1
                finfo = files_idx.get(matched_rel)
                if finfo is None:
                    lang = str(rk_ctx._SUPPORTED_EXTS.get(matched_fp.suffix.lower(), "python"))
                    finfo = rk_ctx._extract_file_entry(matched_fp, lang)
                sym_pool = [
                    str(s.get("qualname") or s.get("name"))
                    for s in finfo.get("symbols", [])
                ] + [str(s.get("name")) for s in finfo.get("symbols", [])] + [
                    str(e) for e in finfo.get("exports", [])
                ]
                sym_set = set(sym_pool)
                if sym_raw in sym_set or (
                    "." in sym_raw and sym_raw.split(".", 1)[-1] in sym_set
                ):
                    verified += 1
                else:
                    hallucinations.append(
                        {
                            "kind": "HALLUCINATED_SYMBOL",
                            "file": matched_rel,
                            "line": 1,
                            "ref": span,
                            "message": f"Symbol '{sym_raw}' does not exist in '{matched_rel}'.",
                            "did_you_mean": _hint(sym_raw, sym_pool),
                        }
                    )
            continue

        bare_file_m = re.fullmatch(
            r"([A-Za-z0-9_.-]+\.(?:py|pyi|js|mjs|cjs|ts|tsx|json|toml|md|yml|yaml|sh|go|rs))",
            span,
        )
        if bare_file_m:
            fname = bare_file_m.group(1)
            if fname.lower() not in _GENERIC_PLACEHOLDERS:
                matched_fp, _ = _resolve_cited_file(fname)
                if matched_fp is not None:
                    verified += 1
                else:
                    all_paths = list(files_idx.keys()) + [
                        p.relative_to(ws).as_posix() for p in agent_skill_files.values()
                    ]
                    hallucinations.append(
                        {
                            "kind": "HALLUCINATED_FILE",
                            "file": fname,
                            "line": 1,
                            "ref": span,
                            "message": f"Cited file '{fname}' does not exist in workspace.",
                            "did_you_mean": _hint(fname, all_paths),
                        }
                    )
            continue

        qual_m = re.fullmatch(r"([A-Za-z_][A-Za-z0-9_]*)\.([A-Za-z_][A-Za-z0-9_]*)(?:\(\))?", span)
        if qual_m:
            owner, member = qual_m.group(1), qual_m.group(2)
            if member.lower() in _FILE_EXTS:
                continue
            if owner in class_members:
                members = class_members[owner]
                if member in members:
                    verified += 1
                else:
                    hallucinations.append(
                        {
                            "kind": "HALLUCINATED_SYMBOL",
                            "file": "(claim)",
                            "line": 1,
                            "ref": span,
                            "message": f"Class '{owner}' has no member '{member}'.",
                            "did_you_mean": _hint(member, members),
                        }
                    )
            elif owner in stem_map:
                exports_pool: list[str] = []
                for mod_rel in stem_map[owner]:
                    exports_pool.extend(str(e) for e in files_idx[mod_rel].get("exports", []))
                if member in set(exports_pool):
                    verified += 1
                else:
                    hallucinations.append(
                        {
                            "kind": "HALLUCINATED_SYMBOL",
                            "file": stem_map[owner][0],
                            "line": 1,
                            "ref": span,
                            "message": f"Module '{stem_map[owner][0]}' does not define '{member}'.",
                            "did_you_mean": _hint(member, exports_pool),
                        }
                    )

    # 4. Require fresh verification receipt if completion/pass claims are asserted
    if require_receipt and _PASS_CLAIM_RX.search(cleaned_text):
        ok_receipt, is_stale = _check_verify_receipt_fresh(ws)
        if ok_receipt:
            verified += 1
        elif is_stale:
            hallucinations.append(
                {
                    "kind": "UNVERIFIED_CLAIM",
                    "file": "(claim)",
                    "line": 1,
                    "ref": "stale_verify_receipt",
                    "message": "Verification receipt .rk/last_verify.json is stale (source edited after verify); re-run rk_verify.py.",
                    "did_you_mean": [],
                }
            )
        else:
            hallucinations.append(
                {
                    "kind": "UNVERIFIED_CLAIM",
                    "file": "(claim)",
                    "line": 1,
                    "ref": "test_pass_claim",
                    "message": "Claim asserts passing verification without a verified PASS receipt in .rk/last_verify.json.",
                    "did_you_mean": [],
                }
            )

    total_checked = verified + len(hallucinations)
    score_pct = round((verified / total_checked) * 100.0, 2) if total_checked > 0 else 100.0
    hints = [
        f"{h['file']}:L{h['line']} [{h['kind']}] {h['message']}"
        + (f" Did you mean: {', '.join(h['did_you_mean'])}?" if h.get("did_you_mean") else "")
        for h in hallucinations[:20]
    ]
    return {
        "status": "PASS" if not hallucinations else "FAIL",
        "grounding_score_pct": score_pct,
        "verified_count": verified,
        "hallucination_count": len(hallucinations),
        "hallucinations": hallucinations,
        "fix_hints": hints,
    }


def main(argv: list[str] | None = None) -> int:
    _configure_stdio()
    parser = argparse.ArgumentParser(
        description="Deterministic anti-hallucination verifier for code, claims, and CLI flags."
    )
    parser.add_argument("--workspace", default=".", help="Workspace directory root.")
    parser.add_argument(
        "--check-code",
        nargs="*",
        default=None,
        help="Verify code files (or all indexed files if no paths given; combine with --diff for git changes).",
    )
    parser.add_argument("--diff", action="store_true", help="Restrict --check-code to git-modified files.")
    parser.add_argument(
        "--strict-deps",
        action="store_true",
        help="Require non-stdlib packages to be explicitly declared in manifests.",
    )
    parser.add_argument("--check-claim", default=None, help="Verify file/line/symbol/CLI citations in text.")
    parser.add_argument("--check-claim-file", default=None, help="Verify citations inside a markdown/text file.")
    parser.add_argument(
        "--require-receipt",
        action="store_true",
        help="Fail --check-claim if test-pass claims lack a PASS .rk/last_verify.json receipt.",
    )
    parser.add_argument("--check-cli", default=None, help="Verify CLI flags against a workspace script's argparse.")
    parser.add_argument("--brief", action="store_true", help="Emit ultra-compact output.")
    args = parser.parse_args(argv)

    ws = Path(args.workspace).resolve()
    if not ws.is_dir():
        print(json.dumps({"status": "FAIL", "error": f"Workspace not found: {ws}"}))
        return 2

    res: dict[str, Any]
    if args.check_cli is not None:
        res = check_cli(ws, args.check_cli)
    elif args.check_claim is not None or args.check_claim_file is not None:
        if args.check_claim_file is not None:
            cand, _, err = _rk_context()._resolve_workspace_file(ws, args.check_claim_file)
            if err or cand is None:
                res = {
                    "status": "FAIL",
                    "hallucination_count": 1,
                    "hallucinations": [{"kind": "HALLUCINATED_FILE", "message": err or "Missing claim file"}],
                    "fix_hints": [err or "Missing claim file"],
                }
            else:
                res = check_claim(
                    ws,
                    cand.read_text(encoding="utf-8", errors="ignore"),
                    require_receipt=args.require_receipt,
                )
        else:
            res = check_claim(ws, str(args.check_claim), require_receipt=args.require_receipt)
    else:
        files_arg = args.check_code if args.check_code else None
        res = check_code(
            ws,
            files=files_arg,
            use_diff=bool(args.diff),
            strict_deps=bool(args.strict_deps),
        )

    if args.brief:
        print(
            f"GROUND_{res['status']} hallucinations={res.get('hallucination_count', 0)}"
            + (f" checks={res.get('checks_run')}" if "checks_run" in res else "")
            + (f" score={res.get('grounding_score_pct')}%" if "grounding_score_pct" in res else "")
        )
        for hint in res.get("fix_hints", [])[:8]:
            print(f" - {hint}")
    else:
        print(json.dumps(res, indent=2, ensure_ascii=False))
    return 0 if res.get("status") == "PASS" else 2


if __name__ == "__main__":
    raise SystemExit(main())
