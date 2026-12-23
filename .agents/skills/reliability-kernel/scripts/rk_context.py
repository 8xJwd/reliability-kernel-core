#!/usr/bin/env python3
"""
rk_context.py — Surgical AST Context Slicer & Polyglot Symbol Indexer.
Cuts LLM input token costs by replacing blind whole-file reads with:
  1. Budgeted typed repo-map outlines (--map --query ... --budget 1200)
  2. Exact symbol & line-range surgical slicing (--slice file.py:sym / file.py:L10-L45)
  3. Fast cached symbol lookup & dependency manifest inventory (--symbol / --deps)
Python 3.10+ stdlib only, zero external dependencies, 0 MB VRAM.
"""
from __future__ import annotations

import argparse
import ast
import difflib
import io
import json
import os
import posixpath
import re
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "1.0.0"

_SKIP_DIRS = {
    ".git",
    ".hg",
    ".svn",
    ".rk",
    ".agents",
    ".agent",
    ".claude",
    ".cursor",
    ".codex",
    ".gemini",
    ".openhands",
    "__pycache__",
    "node_modules",
    ".venv",
    "venv",
    "env",
    "dist",
    "build",
    "out",
    "target",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    ".tox",
    ".nox",
    ".next",
    ".nuxt",
    "coverage",
    "htmlcov",
}

_SUPPORTED_EXTS = {
    ".py": "python",
    ".pyi": "python",
    ".js": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".ts": "typescript",
    ".tsx": "typescript",
    ".jsx": "javascript",
    ".go": "go",
    ".rs": "rust",
    ".html": "html",
    ".htm": "html",
}

_SECRET_PATH_RX = re.compile(
    r"(^|/)(?:\.env(?:\.(?!example$|sample$|template$|dist$|schema$|defaults$)[^/]+)?$|"
    r"[A-Za-z0-9_.-]+\.env$|\.envrc$|\.secrets?$|\.htpasswd$|vault\.ya?ml$|"
    r"\.ssh(/|$)|\.gnupg(/|$)|id_(?:rsa|ed25519|ecdsa|dsa)(?:\.|$)|"
    r"[^/]+\.(?:pem|key|p12|pfx|jks|kdbx|ovpn|tfvars)$|"
    r"terraform\.tfstate(?:\.backup)?$|credentials\.json$|\.aws/(?:credentials|config)$|"
    r"\.npmrc$|\.pypirc$|\.netrc$|\.git-credentials$|\.kube/config$|"
    r"\.docker/config\.json$|\.pgpass$|\.my\.cnf$)",
    re.IGNORECASE,
)

_MAX_INDEX_FILE_BYTES = 512_000


def _configure_stdio() -> None:
    for stream in (sys.stdout, sys.stderr):
        if isinstance(stream, io.TextIOWrapper):
            stream.reconfigure(encoding="utf-8", errors="replace")


def _is_secret_rel_path(rel_posix: str) -> bool:
    norm = posixpath.normpath(rel_posix.replace("\\", "/"))
    while norm.startswith("./"):
        norm = norm[2:]
    return bool(_SECRET_PATH_RX.search(norm))


def _resolve_workspace_file(workspace: Path, raw_file: str) -> tuple[Path | None, str, str | None]:
    clean = raw_file.strip().strip("'\"").replace("\\", "/")
    if not clean:
        return None, "", "Empty file path."
    if _is_secret_rel_path(clean):
        return None, clean, f"Blocked access to secret path '{clean}'."
    ws_res = workspace.resolve()
    try:
        p = Path(clean)
        cand = p.resolve() if p.is_absolute() else (ws_res / p).resolve()
    except (RuntimeError, OSError, ValueError) as exc:
        return None, clean, f"Unresolvable path '{clean}': {exc}"
    if not cand.is_relative_to(ws_res):
        return None, clean, f"Blocked path escaping workspace: '{clean}'."
    rel = cand.relative_to(ws_res).as_posix()
    if _is_secret_rel_path(rel):
        return None, rel, f"Blocked access to secret path '{rel}'."
    if not cand.is_file():
        return None, rel, f"File not found: '{rel}'."
    return cand, rel, None


def _unparse_safe(node: ast.AST | None) -> str:
    if node is None:
        return ""
    try:
        txt = ast.unparse(node)
        return txt if len(txt) <= 48 else txt[:45] + "..."
    except Exception:
        return ""


def _format_py_signature(
    name: str,
    node: ast.FunctionDef | ast.AsyncFunctionDef,
    is_method: bool = False,
) -> tuple[str, list[str], list[str], bool, bool]:
    args = node.args
    pos_args = list(args.posonlyargs) + list(args.args)
    kwonly_args = list(args.kwonlyargs)
    decorators = {_unparse_safe(d) for d in node.decorator_list}
    drop_self = (
        is_method
        and bool(pos_args)
        and pos_args[0].arg in ("self", "cls")
        and "staticmethod" not in decorators
    )
    rendered_parts: list[str] = []
    n_pos = len(pos_args)
    n_def = len(args.defaults)
    first_def_idx = n_pos - n_def

    for idx, arg in enumerate(pos_args):
        ann = _unparse_safe(arg.annotation)
        part = f"{arg.arg}: {ann}" if ann else arg.arg
        if idx >= first_def_idx:
            part += "=..."
        rendered_parts.append(part)
    if args.vararg is not None:
        rendered_parts.append(f"*{args.vararg.arg}")
    elif kwonly_args:
        rendered_parts.append("*")
    for idx, arg in enumerate(kwonly_args):
        ann = _unparse_safe(arg.annotation)
        part = f"{arg.arg}: {ann}" if ann else arg.arg
        if idx < len(args.kw_defaults) and args.kw_defaults[idx] is not None:
            part += "=..."
        rendered_parts.append(part)
    if args.kwarg is not None:
        rendered_parts.append(f"**{args.kwarg.arg}")

    ret = _unparse_safe(node.returns)
    prefix = "async def" if isinstance(node, ast.AsyncFunctionDef) else "def"
    sig = f"{prefix} {name}({', '.join(rendered_parts)})"
    if ret:
        sig += f" -> {ret}"

    callable_pos = [a.arg for a in (pos_args[1:] if drop_self else pos_args)]
    callable_kw = [a.arg for a in kwonly_args]
    return sig, callable_pos, callable_kw, args.kwarg is not None, args.vararg is not None


def _extract_python_file(text: str) -> dict[str, Any]:
    lines = text.splitlines()
    try:
        tree = ast.parse(text)
    except SyntaxError as exc:
        return {
            "language": "python",
            "lines": len(lines),
            "bytes": len(text.encode("utf-8", errors="ignore")),
            "syntax_error": f"L{exc.lineno or 1}: {exc.msg}",
            "imports": [],
            "symbols": [],
            "exports": [],
            "cli_flags": [],
        }

    imports: list[dict[str, Any]] = []
    symbols: list[dict[str, Any]] = []
    exports: list[str] = []
    seen_exports: set[str] = set()
    all_explicit: list[str] = []

    def _add_export(sym_name: str) -> None:
        if sym_name and sym_name not in seen_exports:
            seen_exports.add(sym_name)
            exports.append(sym_name)

    def _extract_target_names(target: ast.AST) -> list[str]:
        if isinstance(target, ast.Name):
            return [target.id]
        if isinstance(target, (ast.Tuple, ast.List)):
            out: list[str] = []
            for elt in target.elts:
                out.extend(_extract_target_names(elt))
            return out
        return []

    for node in tree.body:
        if isinstance(node, ast.Import):
            for alias in node.names:
                bound = alias.asname or alias.name.split(".", 1)[0]
                _add_export(bound)
                imports.append(
                    {
                        "module": alias.name,
                        "names": [],
                        "level": 0,
                        "line": node.lineno,
                    }
                )
        elif isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            names = [a.name for a in node.names]
            for a in node.names:
                if a.name != "*":
                    _add_export(a.asname or a.name)
            imports.append(
                {
                    "module": mod,
                    "names": names,
                    "level": int(node.level or 0),
                    "line": node.lineno,
                }
            )
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            _add_export(node.name)
            sig, params, kwonly, has_varkw, has_vararg = _format_py_signature(
                node.name, node, is_method=False
            )
            symbols.append(
                {
                    "name": node.name,
                    "qualname": node.name,
                    "kind": "function",
                    "line": node.lineno,
                    "end_line": int(getattr(node, "end_lineno", node.lineno) or node.lineno),
                    "signature": sig,
                    "params": params,
                    "kwonly": kwonly,
                    "has_varkw": has_varkw,
                    "has_vararg": has_vararg,
                }
            )
        elif isinstance(node, ast.ClassDef):
            _add_export(node.name)
            bases = [_unparse_safe(b) for b in node.bases if _unparse_safe(b)]
            csig = f"class {node.name}({', '.join(bases)})" if bases else f"class {node.name}"
            members: list[str] = []
            method_entries: list[dict[str, Any]] = []
            for sub in node.body:
                if isinstance(sub, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    members.append(sub.name)
                    msig, mparams, mkwonly, mvarkw, mvararg = _format_py_signature(
                        sub.name, sub, is_method=True
                    )
                    method_entries.append(
                        {
                            "name": sub.name,
                            "qualname": f"{node.name}.{sub.name}",
                            "kind": "method",
                            "line": sub.lineno,
                            "end_line": int(getattr(sub, "end_lineno", sub.lineno) or sub.lineno),
                            "signature": msig,
                            "params": mparams,
                            "kwonly": mkwonly,
                            "has_varkw": mvarkw,
                            "has_vararg": mvararg,
                        }
                    )
                elif isinstance(sub, ast.Assign):
                    for tg in sub.targets:
                        members.extend(_extract_target_names(tg))
                elif isinstance(sub, ast.AnnAssign):
                    members.extend(_extract_target_names(sub.target))
            symbols.append(
                {
                    "name": node.name,
                    "qualname": node.name,
                    "kind": "class",
                    "line": node.lineno,
                    "end_line": int(getattr(node, "end_lineno", node.lineno) or node.lineno),
                    "signature": csig,
                    "params": [],
                    "kwonly": [],
                    "has_varkw": False,
                    "has_vararg": False,
                    "members": sorted(set(members)),
                }
            )
            symbols.extend(method_entries)
        elif isinstance(node, ast.Assign):
            for tg in node.targets:
                for tname in _extract_target_names(tg):
                    _add_export(tname)
                    if tname == "__all__" and isinstance(node.value, (ast.List, ast.Tuple, ast.Set)):
                        for elt in node.value.elts:
                            if isinstance(elt, ast.Constant) and isinstance(elt.value, str):
                                all_explicit.append(elt.value)
                    elif tname.isupper():
                        symbols.append(
                            {
                                "name": tname,
                                "qualname": tname,
                                "kind": "const",
                                "line": node.lineno,
                                "end_line": int(getattr(node, "end_lineno", node.lineno) or node.lineno),
                                "signature": tname,
                                "params": [],
                                "kwonly": [],
                                "has_varkw": False,
                                "has_vararg": False,
                            }
                        )
        elif isinstance(node, ast.AnnAssign):
            for tname in _extract_target_names(node.target):
                _add_export(tname)
                if tname.isupper():
                    symbols.append(
                        {
                            "name": tname,
                            "qualname": tname,
                            "kind": "const",
                            "line": node.lineno,
                            "end_line": int(getattr(node, "end_lineno", node.lineno) or node.lineno),
                            "signature": tname,
                            "params": [],
                            "kwonly": [],
                            "has_varkw": False,
                            "has_vararg": False,
                        }
                    )

    for exp in all_explicit:
        _add_export(exp)

    cli_flags: set[str] = set()
    for walk_node in ast.walk(tree):
        if isinstance(walk_node, ast.Call) and isinstance(walk_node.func, ast.Attribute):
            if walk_node.func.attr in ("add_argument", "add_option"):
                for arg in walk_node.args:
                    if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                        if arg.value.startswith("-"):
                            cli_flags.add(arg.value)

    return {
        "language": "python",
        "lines": len(lines),
        "bytes": len(text.encode("utf-8", errors="ignore")),
        "imports": imports,
        "symbols": symbols,
        "exports": exports,
        "cli_flags": sorted(cli_flags),
    }


def _extract_js_ts_file(text: str, lang: str) -> dict[str, Any]:
    lines = text.splitlines()
    imports: list[dict[str, Any]] = []
    symbols: list[dict[str, Any]] = []
    exports: list[str] = []

    imp_rx = re.compile(
        r"""(?:import\s+(?:type\s+)?(?:[^'"\n;]+\s+from\s+)?|require\s*\(\s*)['"]([^'"\n]+)['"]"""
    )
    fn_rx = re.compile(
        r"^\s*(?:export\s+(?:default\s+)?)?(?:async\s+)?function\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*\(([^)\n]{0,120})\)"
    )
    arrow_rx = re.compile(
        r"^\s*(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(?:async\s*)?(?:\(([^)\n]{0,120})\)|([A-Za-z_$][A-Za-z0-9_$]*))\s*=>"
    )
    cls_rx = re.compile(
        r"^\s*(?:export\s+(?:default\s+)?)?(?:class|interface|type)\s+([A-Za-z_$][A-Za-z0-9_$]*)"
    )

    for idx, line in enumerate(lines, start=1):
        for m in imp_rx.finditer(line):
            imports.append({"module": m.group(1), "names": [], "level": 0, "line": idx})
        if m_fn := fn_rx.match(line):
            name = m_fn.group(1)
            params = [p.strip().split(":", 1)[0].split("=", 1)[0].strip() for p in m_fn.group(2).split(",") if p.strip()]
            symbols.append(
                {
                    "name": name,
                    "qualname": name,
                    "kind": "function",
                    "line": idx,
                    "end_line": idx,
                    "signature": f"function {name}({m_fn.group(2).strip()})",
                    "params": params,
                    "kwonly": [],
                    "has_varkw": False,
                    "has_vararg": False,
                }
            )
            exports.append(name)
        elif m_ar := arrow_rx.match(line):
            name = m_ar.group(1)
            raw_p = m_ar.group(2) if m_ar.group(2) is not None else (m_ar.group(3) or "")
            params = [p.strip().split(":", 1)[0].split("=", 1)[0].strip() for p in raw_p.split(",") if p.strip()]
            symbols.append(
                {
                    "name": name,
                    "qualname": name,
                    "kind": "function",
                    "line": idx,
                    "end_line": idx,
                    "signature": f"const {name} = ({raw_p.strip()}) =>",
                    "params": params,
                    "kwonly": [],
                    "has_varkw": False,
                    "has_vararg": False,
                }
            )
            exports.append(name)
        elif m_cl := cls_rx.match(line):
            name = m_cl.group(1)
            symbols.append(
                {
                    "name": name,
                    "qualname": name,
                    "kind": "class",
                    "line": idx,
                    "end_line": idx,
                    "signature": line.strip()[:96],
                    "params": [],
                    "kwonly": [],
                    "has_varkw": False,
                    "has_vararg": False,
                }
            )
            exports.append(name)

    return {
        "language": lang,
        "lines": len(lines),
        "bytes": len(text.encode("utf-8", errors="ignore")),
        "imports": imports,
        "symbols": symbols,
        "exports": sorted(set(exports)),
        "cli_flags": [],
    }


def _extract_go_rust_file(text: str, lang: str) -> dict[str, Any]:
    lines = text.splitlines()
    symbols: list[dict[str, Any]] = []
    exports: list[str] = []
    if lang == "go":
        fn_rx = re.compile(r"^\s*func\s+(?:\([^)]+\)\s*)?([A-Za-z_][A-Za-z0-9_]*)\s*\(")
        ty_rx = re.compile(r"^\s*type\s+([A-Za-z_][A-Za-z0-9_]*)\s+(?:struct|interface)\b")
    else:
        fn_rx = re.compile(r"^\s*(?:pub\s+)?(?:async\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(")
        ty_rx = re.compile(r"^\s*(?:pub\s+)?(?:struct|enum|trait)\s+([A-Za-z_][A-Za-z0-9_]*)\b")
    for idx, line in enumerate(lines, start=1):
        if m_fn := fn_rx.match(line):
            name = m_fn.group(1)
            symbols.append(
                {
                    "name": name,
                    "qualname": name,
                    "kind": "function",
                    "line": idx,
                    "end_line": idx,
                    "signature": line.strip()[:96],
                    "params": [],
                    "kwonly": [],
                    "has_varkw": False,
                    "has_vararg": False,
                }
            )
            exports.append(name)
        elif m_ty := ty_rx.match(line):
            name = m_ty.group(1)
            symbols.append(
                {
                    "name": name,
                    "qualname": name,
                    "kind": "class",
                    "line": idx,
                    "end_line": idx,
                    "signature": line.strip()[:96],
                    "params": [],
                    "kwonly": [],
                    "has_varkw": False,
                    "has_vararg": False,
                }
            )
            exports.append(name)
    return {
        "language": lang,
        "lines": len(lines),
        "bytes": len(text.encode("utf-8", errors="ignore")),
        "imports": [],
        "symbols": symbols,
        "exports": sorted(set(exports)),
        "cli_flags": [],
    }


def _extract_html_file(text: str) -> dict[str, Any]:
    lines = text.splitlines()
    symbols: list[dict[str, Any]] = []
    exports: list[str] = []
    dom_ids: list[dict[str, Any]] = []
    dom_queries: list[dict[str, Any]] = []
    assets: list[dict[str, Any]] = []
    seen_ids: set[str] = set()

    id_rx = re.compile(r"""\bid\s*=\s*["']([A-Za-z_][A-Za-z0-9_:-]*)["']""")
    asset_rx = re.compile(
        r"""<(?:script|link|img|source)\b[^>]*?\b(?:src|href)\s*=\s*["']([^"']+)["']""",
        re.IGNORECASE,
    )
    dom_q_rx = re.compile(
        r"""(?:document\.getElementById\(\s*["']([A-Za-z_][A-Za-z0-9_:-]*)["']\s*\)|"""
        r"""document\.querySelector(?:All)?\(\s*["']#([A-Za-z_][A-Za-z0-9_:-]*)["']\s*\))"""
    )
    dyn_id_rx = re.compile(
        r"""(?:\.id\s*=|setAttribute\(\s*["']id["']\s*,\s*["']([A-Za-z_][A-Za-z0-9_:-]*)["'])"""
    )

    for idx, line in enumerate(lines, start=1):
        for m in id_rx.finditer(line):
            dom_id = m.group(1)
            dom_ids.append({"id": dom_id, "line": idx})
            if dom_id not in seen_ids:
                seen_ids.add(dom_id)
                exports.append(dom_id)
                symbols.append(
                    {
                        "name": dom_id,
                        "qualname": f"#{dom_id}",
                        "kind": "dom_id",
                        "line": idx,
                        "end_line": idx,
                        "signature": f"#{dom_id}",
                        "params": [],
                        "kwonly": [],
                        "has_varkw": False,
                        "has_vararg": False,
                    }
                )
        for m in asset_rx.finditer(line):
            assets.append({"ref": m.group(1), "line": idx})
        for m in dom_q_rx.finditer(line):
            target_id = m.group(1) or m.group(2)
            if target_id:
                dom_queries.append({"id": target_id, "line": idx})
        for m in dyn_id_rx.finditer(line):
            if m.group(1):
                dom_ids.append({"id": m.group(1), "line": idx})

    return {
        "language": "html",
        "lines": len(lines),
        "bytes": len(text.encode("utf-8", errors="ignore")),
        "imports": [],
        "symbols": symbols,
        "exports": exports,
        "cli_flags": [],
        "dom_ids": dom_ids,
        "dom_queries": dom_queries,
        "assets": assets,
    }


def _extract_file_entry(path: Path, lang: str) -> dict[str, Any]:
    text = path.read_text(encoding="utf-8", errors="ignore")
    if lang == "python":
        return _extract_python_file(text)
    if lang in ("javascript", "typescript"):
        return _extract_js_ts_file(text, lang)
    if lang == "html":
        return _extract_html_file(text)
    return _extract_go_rust_file(text, lang)


def _norm_pkg_name(raw: str) -> str:
    base = re.split(r"[<>=!~;\[\s@]", raw.strip(), maxsplit=1)[0]
    return base.strip().lower().replace("-", "_")


def extract_declared_deps(workspace: Path) -> dict[str, Any]:
    ws = workspace.resolve()
    python_deps: set[str] = set()
    node_deps: set[str] = set()
    rust_deps: set[str] = set()
    go_deps: set[str] = set()

    for req_file in sorted(ws.glob("requirements*.txt")):
        if not req_file.is_file():
            continue
        for line in req_file.read_text(encoding="utf-8", errors="ignore").splitlines():
            s = line.split("#", 1)[0].strip()
            if not s or s.startswith(("-", "--")):
                continue
            pkg = _norm_pkg_name(s)
            if pkg:
                python_deps.add(pkg)

    pyproject = ws / "pyproject.toml"
    if pyproject.is_file():
        txt = pyproject.read_text(encoding="utf-8", errors="ignore")
        in_dep_array = False
        in_poetry_deps = False
        for line in txt.splitlines():
            clean = line.split("#", 1)[0].strip()
            if not clean:
                continue
            if clean.startswith("["):
                low_sec = clean.lower()
                in_poetry_deps = low_sec in (
                    "[tool.poetry.dependencies]",
                    "[tool.poetry.dev-dependencies]",
                    "[tool.poetry.group.dev.dependencies]",
                )
                in_dep_array = False
                continue
            if re.match(r"^(?:dependencies|optional-dependencies|[A-Za-z0-9_.-]+)\s*=\s*\[", clean):
                in_dep_array = not clean.endswith("]")
                for item in re.findall(r"['\"]([^'\"]+)['\"]", clean):
                    pkg = _norm_pkg_name(item)
                    if pkg and pkg != "python":
                        python_deps.add(pkg)
                continue
            if in_dep_array:
                for item in re.findall(r"['\"]([^'\"]+)['\"]", clean):
                    pkg = _norm_pkg_name(item)
                    if pkg and pkg != "python":
                        python_deps.add(pkg)
                if "]" in clean:
                    in_dep_array = False
                continue
            if in_poetry_deps and "=" in clean:
                lhs = clean.split("=", 1)[0].strip().strip("\"'")
                pkg = _norm_pkg_name(lhs)
                if pkg and pkg != "python":
                    python_deps.add(pkg)

    setup_cfg = ws / "setup.cfg"
    if setup_cfg.is_file():
        in_req = False
        for line in setup_cfg.read_text(encoding="utf-8", errors="ignore").splitlines():
            stripped = line.strip()
            if stripped.startswith("["):
                in_req = False
            elif stripped.startswith("install_requires"):
                in_req = True
            elif in_req and stripped and not stripped.startswith("#"):
                pkg = _norm_pkg_name(stripped)
                if pkg:
                    python_deps.add(pkg)

    pkg_json = ws / "package.json"
    if pkg_json.is_file():
        try:
            doc = json.loads(pkg_json.read_text(encoding="utf-8", errors="ignore"))
            if isinstance(doc, dict):
                for section in ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies"):
                    sec = doc.get(section)
                    if isinstance(sec, dict):
                        for k in sec:
                            node_deps.add(str(k))
        except (ValueError, OSError):
            pass

    cargo = ws / "Cargo.toml"
    if cargo.is_file():
        in_cdeps = False
        for line in cargo.read_text(encoding="utf-8", errors="ignore").splitlines():
            clean = line.split("#", 1)[0].strip()
            if clean.startswith("["):
                in_cdeps = "dependencies" in clean.lower()
            elif in_cdeps and "=" in clean:
                crate = clean.split("=", 1)[0].strip().strip("\"'")
                if crate:
                    rust_deps.add(crate.lower().replace("-", "_"))

    gomod = ws / "go.mod"
    if gomod.is_file():
        for line in gomod.read_text(encoding="utf-8", errors="ignore").splitlines():
            s = line.strip()
            if s.startswith("require ") or ("/" in s and not s.startswith(("module ", "go ", "//", ")"))):
                toks = s.removeprefix("require ").strip("() ").split()
                if toks:
                    go_deps.add(toks[0])

    local_modules: set[str] = set()
    for p in ws.iterdir():
        if p.name.startswith(".") or p.name in _SKIP_DIRS:
            continue
        if p.is_file() and p.suffix == ".py":
            local_modules.add(p.stem)
        elif p.is_dir() and (p / "__init__.py").is_file():
            local_modules.add(p.name)

    return {
        "python_deps": sorted(python_deps),
        "node_deps": sorted(node_deps),
        "rust_deps": sorted(rust_deps),
        "go_deps": sorted(go_deps),
        "local_modules": sorted(local_modules),
        "stdlib_count": len(getattr(sys, "stdlib_module_names", frozenset())),
    }


def build_index(workspace: Path, force: bool = False) -> dict[str, Any]:
    t0 = time.monotonic()
    ws = workspace.resolve()
    cache_path = ws / ".rk" / "symbol_index.json"
    cached_files: dict[str, dict[str, Any]] = {}
    if not force and cache_path.is_file():
        try:
            old_doc = json.loads(cache_path.read_text(encoding="utf-8"))
            if isinstance(old_doc, dict) and isinstance(old_doc.get("files"), dict):
                cached_files = {
                    str(k): v
                    for k, v in old_doc["files"].items()
                    if isinstance(v, dict)
                }
        except (ValueError, OSError):
            cached_files = {}

    new_files: dict[str, dict[str, Any]] = {}
    cache_hits = 0
    reindexed = 0

    for dirpath, dirnames, filenames in os.walk(ws):
        dirnames[:] = sorted(
            d for d in dirnames if d not in _SKIP_DIRS and not d.startswith(".")
        )
        for fn in sorted(filenames):
            ext = Path(fn).suffix.lower()
            lang = _SUPPORTED_EXTS.get(ext)
            if not lang:
                continue
            full_p = Path(dirpath) / fn
            try:
                st = full_p.stat()
            except OSError:
                continue
            if st.st_size > _MAX_INDEX_FILE_BYTES:
                continue
            rel = full_p.relative_to(ws).as_posix()
            if _is_secret_rel_path(rel):
                continue
            mtime_ns = int(getattr(st, "st_mtime_ns", int(st.st_mtime * 1e9)))
            prev = cached_files.get(rel)
            if (
                prev is not None
                and int(prev.get("mtime_ns") or -1) == mtime_ns
                and int(prev.get("bytes") or -1) == int(st.st_size)
            ):
                new_files[rel] = prev
                cache_hits += 1
                continue
            entry = _extract_file_entry(full_p, lang)
            entry["mtime_ns"] = mtime_ns
            entry["bytes"] = int(st.st_size)
            new_files[rel] = entry
            reindexed += 1

    deps = extract_declared_deps(ws)
    doc: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "workspace_name": ws.name,
        "file_count": len(new_files),
        "symbol_count": sum(len(f.get("symbols", [])) for f in new_files.values()),
        "cache_hits": cache_hits,
        "reindexed": reindexed,
        "build_ms": round((time.monotonic() - t0) * 1000.0, 2),
        "deps": deps,
        "files": new_files,
    }

    if (ws / ".rk").is_dir() and (reindexed > 0 or not cache_path.is_file()):
        try:
            cache_path.write_text(
                json.dumps(doc, indent=2, ensure_ascii=False) + "\n",
                encoding="utf-8",
                newline="\n",
            )
        except OSError:
            pass
    return doc


def build_or_load_index(workspace: Path, force: bool = False) -> dict[str, Any]:
    return build_index(workspace, force=force)


def estimate_tokens(text: str) -> int:
    if not text:
        return 0
    return max(1, (len(text.encode("utf-8", errors="ignore")) + 3) // 4)


def record_cost_saving(
    workspace: Path,
    mode: str,
    raw_tokens: int,
    kept_tokens: int,
) -> dict[str, Any]:
    saved = max(0, raw_tokens - kept_tokens)
    rk_dir = workspace.resolve() / ".rk"
    telem_path = rk_dir / "cost_telemetry.json"
    doc: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "calls": 0,
        "full_tokens": 0,
        "sliced_tokens": 0,
        "tokens_saved": 0,
        "last_mode": mode,
    }
    if telem_path.is_file():
        try:
            old = json.loads(telem_path.read_text(encoding="utf-8"))
            if isinstance(old, dict):
                doc.update({
                    "calls": int(old.get("calls") or 0),
                    "full_tokens": int(old.get("full_tokens") or 0),
                    "sliced_tokens": int(old.get("sliced_tokens") or 0),
                    "tokens_saved": int(old.get("tokens_saved") or 0),
                })
        except (ValueError, OSError):
            pass
    doc["calls"] = int(doc["calls"]) + 1
    doc["full_tokens"] = int(doc["full_tokens"]) + max(0, raw_tokens)
    doc["sliced_tokens"] = int(doc["sliced_tokens"]) + max(0, kept_tokens)
    doc["tokens_saved"] = int(doc["tokens_saved"]) + saved
    doc["last_mode"] = mode
    doc["updated_at_epoch"] = round(time.time(), 3)
    if rk_dir.is_dir():
        try:
            telem_path.write_text(
                json.dumps(doc, indent=2, ensure_ascii=False) + "\n",
                encoding="utf-8",
                newline="\n",
            )
        except OSError:
            pass
    return doc


def summarize_savings(workspace: Path) -> dict[str, Any]:
    """Summarize cumulative token & USD ROI from .rk/cost_telemetry.json."""
    telem_path = workspace.resolve() / ".rk" / "cost_telemetry.json"
    calls = full_tok = sliced_tok = saved_tok = 0
    if telem_path.is_file():
        try:
            old = json.loads(telem_path.read_text(encoding="utf-8"))
            if isinstance(old, dict):
                calls = int(old.get("calls") or 0)
                full_tok = int(old.get("full_tokens") or 0)
                sliced_tok = int(old.get("sliced_tokens") or 0)
                saved_tok = int(old.get("tokens_saved") or max(0, full_tok - sliced_tok))
        except (ValueError, OSError):
            pass
    pct = round(saved_tok * 100.0 / full_tok, 2) if full_tok > 0 else 0.0
    m = saved_tok / 1_000_000.0
    return {
        "schema_version": SCHEMA_VERSION,
        "calls": calls,
        "full_tokens": full_tok,
        "sliced_tokens": sliced_tok,
        "tokens_saved": saved_tok,
        "reduction_pct": pct,
        "est_usd_saved": {
            "deepseek_flash": round(m * 0.06, 4),
            "gpt4o": round(m * 2.50, 4),
            "claude_sonnet": round(m * 3.00, 4),
            "claude_opus": round(m * 15.00, 4),
        },
    }


def _query_terms(query: str) -> list[str]:
    toks = re.findall(r"[a-zA-Z0-9_]{2,}", query.lower())
    seen: set[str] = set()
    out: list[str] = []
    for t in toks:
        if t not in seen:
            seen.add(t)
            out.append(t)
    return out


def repo_map(
    workspace: Path,
    query: str = "",
    budget_tokens: int = 1200,
    max_files: int = 25,
) -> dict[str, Any]:
    index = build_or_load_index(workspace)
    files_dict: dict[str, dict[str, Any]] = index.get("files", {})
    terms = _query_terms(query)

    scored: list[tuple[float, bool, str, dict[str, Any], list[dict[str, Any]]]] = []
    for rel, finfo in files_dict.items():
        low_rel = rel.lower()
        is_test = low_rel.startswith(("tests/", "test/", "benchmarks/", "spec/"))
        syms: list[dict[str, Any]] = list(finfo.get("symbols", []))
        sym_scores: list[tuple[float, dict[str, Any]]] = []
        file_score = 0.0
        for t in terms:
            if t in low_rel:
                file_score += 4.0
        for s in syms:
            s_text = f"{s.get('qualname', '')} {s.get('signature', '')}".lower()
            sc = sum(3.0 for t in terms if t in s_text)
            file_score += min(sc, 6.0)
            sym_scores.append((sc, s))

        if terms:
            if file_score <= 0.0:
                continue
            sym_scores.sort(key=lambda pair: (-pair[0], int(pair[1].get("line") or 0)))
            ordered_syms = [pair[1] for pair in sym_scores if pair[0] > 0] or [
                pair[1] for pair in sym_scores
            ]
        else:
            ordered_syms = syms
            file_score = 1.0 if not is_test else 0.1

        scored.append((-file_score, is_test, rel, finfo, ordered_syms))

    scored.sort(key=lambda x: (x[0], x[1], x[2]))
    if not scored and terms:
        # Fallback to compact non-test project outline if query had no keyword overlap
        for rel, finfo in sorted(files_dict.items()):
            is_test = rel.lower().startswith(("tests/", "test/", "benchmarks/"))
            scored.append((0.0, is_test, rel, finfo, list(finfo.get("symbols", []))))
        scored.sort(key=lambda x: (x[1], x[2]))

    char_budget = max(budget_tokens, 80) * 4
    outline_lines: list[str] = []
    selected_entries: list[dict[str, Any]] = []
    raw_bytes = 0
    used_chars = 0

    for _, _, rel, finfo, ordered_syms in scored[:max_files]:
        header = f"{rel} ({int(finfo.get('lines') or 0)} lines)"
        entry_lines: list[str] = [header]
        kept_syms: list[dict[str, Any]] = []
        for s in ordered_syms[:12]:
            line_num = int(s.get("line") or 0)
            end_line = int(s.get("end_line") or line_num)
            span = f"L{line_num}-L{end_line}" if end_line > line_num else f"L{line_num}"
            entry_lines.append(f"  {span} {s.get('signature', s.get('name', ''))}")
            kept_syms.append(
                {
                    "name": s.get("name"),
                    "qualname": s.get("qualname"),
                    "kind": s.get("kind"),
                    "line": line_num,
                    "end_line": end_line,
                    "signature": s.get("signature"),
                }
            )
        block = "\n".join(entry_lines)
        if outline_lines and used_chars + len(block) + 1 > char_budget:
            if used_chars + len(header) + 1 <= char_budget:
                outline_lines.append(header)
                used_chars += len(header) + 1
                raw_bytes += int(finfo.get("bytes") or 0)
                selected_entries.append({"path": rel, "lines": finfo.get("lines", 0), "symbols": []})
            break
        outline_lines.append(block)
        used_chars += len(block) + 1
        raw_bytes += int(finfo.get("bytes") or 0)
        selected_entries.append(
            {
                "path": rel,
                "lines": finfo.get("lines", 0),
                "bytes": finfo.get("bytes", 0),
                "symbols": kept_syms,
            }
        )

    outline = "\n".join(outline_lines)
    out_bytes = len(outline.encode("utf-8"))
    est_raw = max(1, (raw_bytes + 3) // 4) if raw_bytes else 0
    est_map = (out_bytes + 3) // 4 if out_bytes else 0
    reduction = (
        round(((raw_bytes - out_bytes) / raw_bytes) * 100.0, 2)
        if raw_bytes > 0
        else 0.0
    )
    record_cost_saving(workspace, "map", est_raw, est_map)
    return {
        "status": "PASS",
        "query": query,
        "budget_tokens": budget_tokens,
        "matched_files": len(selected_entries),
        "total_indexed_files": index.get("file_count", 0),
        "matched_files_raw_bytes": raw_bytes,
        "outline_bytes": out_bytes,
        "est_tokens_raw": est_raw,
        "est_tokens_map": est_map,
        "token_reduction_pct": reduction,
        "files": selected_entries,
        "outline": outline,
    }


def _parse_slice_spec(spec: str) -> tuple[str, str]:
    raw = spec.strip()
    if ":" not in raw:
        return raw, ""
    if len(raw) >= 3 and raw[1] == ":" and raw[2] in ("/", "\\"):
        # Windows drive prefix C:\...
        idx = raw.find(":", 2)
        if idx == -1:
            return raw, ""
        return raw[:idx], raw[idx + 1 :]
    file_part, sel_part = raw.rsplit(":", 1)
    return file_part, sel_part


def slice_targets(
    workspace: Path,
    specs: list[str],
    context_lines: int = 2,
    include_imports: bool = True,
) -> dict[str, Any]:
    index = build_index(workspace)
    files_idx: dict[str, dict[str, Any]] = index.get("files", {})
    slices_out: list[dict[str, Any]] = []
    errors: list[str] = []
    seen_raw_files: dict[str, int] = {}
    slice_bytes_total = 0

    for raw_spec in specs:
        file_raw, sel = _parse_slice_spec(raw_spec)
        cand, rel, err = _resolve_workspace_file(workspace, file_raw)
        if err or cand is None:
            errors.append(err or f"Invalid slice spec: '{raw_spec}'.")
            continue
        file_text = cand.read_text(encoding="utf-8", errors="ignore")
        all_lines = file_text.splitlines()
        total_lines = len(all_lines)
        seen_raw_files[rel] = len(file_text.encode("utf-8"))

        finfo = files_idx.get(rel) or _extract_file_entry(
            cand, _SUPPORTED_EXTS.get(cand.suffix.lower(), "python")
        )
        start_line = 1
        end_line = total_lines
        matched_sym: dict[str, Any] | None = None

        range_m = re.fullmatch(r"L?(\d+)(?:-L?(\d+))?", sel.strip(), re.IGNORECASE)
        if not sel.strip():
            start_line = 1
            end_line = min(total_lines, 60)
        elif range_m:
            s_num = int(range_m.group(1))
            e_num = int(range_m.group(2)) if range_m.group(2) else s_num
            if s_num < 1 or e_num < s_num or s_num > max(1, total_lines):
                errors.append(
                    f"Line range L{s_num}-L{e_num} out of bounds for '{rel}' ({total_lines} lines)."
                )
                continue
            start_line = max(1, s_num - context_lines)
            end_line = min(total_lines, e_num + context_lines)
        else:
            syms: list[dict[str, Any]] = list(finfo.get("symbols", []))
            exact = [
                s
                for s in syms
                if s.get("qualname") == sel or s.get("name") == sel
            ]
            if not exact:
                cand_names = [str(s.get("qualname") or s.get("name")) for s in syms]
                hints = difflib.get_close_matches(sel, cand_names, n=3, cutoff=0.4)
                hint_txt = f" Did you mean: {', '.join(hints)}?" if hints else ""
                errors.append(f"Symbol '{sel}' not found in '{rel}'.{hint_txt}")
                continue
            matched_sym = exact[0]
            s_line = int(matched_sym.get("line") or 1)
            e_line = int(matched_sym.get("end_line") or s_line)
            if e_line <= s_line:
                e_line = min(total_lines, s_line + 30)
            start_line = max(1, s_line - context_lines)
            end_line = min(total_lines, e_line + context_lines)

        header_lines: list[str] = [f"### {rel} L{start_line}-L{end_line} (of {total_lines})"]
        if include_imports and finfo.get("imports"):
            imp_mods = [str(im.get("module") or ".") for im in finfo["imports"][:10]]
            header_lines.append("# imports: " + ", ".join(imp_mods))
        numbered = [
            f"L{ln}: {all_lines[ln - 1]}"
            for ln in range(start_line, min(end_line, total_lines) + 1)
        ]
        snippet = "\n".join(header_lines + numbered)
        snippet_bytes = len(snippet.encode("utf-8"))
        slice_bytes_total += snippet_bytes
        slices_out.append(
            {
                "spec": raw_spec,
                "path": rel,
                "symbol": matched_sym.get("qualname") if matched_sym else sel or None,
                "start_line": start_line,
                "end_line": min(end_line, total_lines),
                "total_lines": total_lines,
                "bytes": snippet_bytes,
                "content": snippet,
            }
        )

    raw_bytes_total = sum(seen_raw_files.values())
    est_raw = (raw_bytes_total + 3) // 4 if raw_bytes_total else 0
    est_slice = (slice_bytes_total + 3) // 4 if slice_bytes_total else 0
    est_saved = max(0, est_raw - est_slice)
    reduction = (
        round(((raw_bytes_total - slice_bytes_total) / raw_bytes_total) * 100.0, 2)
        if raw_bytes_total > 0 and slice_bytes_total <= raw_bytes_total
        else 0.0
    )
    status = "PASS" if slices_out and not errors else ("PARTIAL" if slices_out else "FAIL")
    record_cost_saving(workspace, "slice", est_raw, est_slice)
    return {
        "status": status,
        "slices": slices_out,
        "errors": errors,
        "raw_bytes": raw_bytes_total,
        "slice_bytes": slice_bytes_total,
        "est_tokens_raw": est_raw,
        "est_tokens_slice": est_slice,
        "est_tokens_saved": est_saved,
        "token_reduction_pct": reduction,
    }


def find_symbol(workspace: Path, name: str, kind: str = "all") -> dict[str, Any]:
    index = build_index(workspace)
    files_idx: dict[str, dict[str, Any]] = index.get("files", {})
    q = name.strip()
    q_low = q.lower()
    exact_matches: list[dict[str, Any]] = []
    partial_matches: list[dict[str, Any]] = []
    all_names: list[str] = []

    for rel, finfo in sorted(files_idx.items()):
        for sym in finfo.get("symbols", []):
            s_kind = str(sym.get("kind") or "")
            if kind != "all" and s_kind != kind:
                continue
            s_name = str(sym.get("name") or "")
            s_qual = str(sym.get("qualname") or s_name)
            all_names.append(s_qual)
            rec = {
                "path": rel,
                "name": s_name,
                "qualname": s_qual,
                "kind": s_kind,
                "line": int(sym.get("line") or 0),
                "end_line": int(sym.get("end_line") or 0),
                "signature": sym.get("signature", ""),
            }
            if s_name == q or s_qual == q:
                exact_matches.append(rec)
            elif q_low in s_name.lower() or q_low in s_qual.lower():
                partial_matches.append(rec)

    matches = (exact_matches + partial_matches)[:30]
    did_you_mean = (
        difflib.get_close_matches(q, sorted(set(all_names)), n=5, cutoff=0.45)
        if not matches
        else []
    )
    return {
        "status": "PASS" if matches else "FAIL",
        "query": name,
        "kind": kind,
        "match_count": len(matches),
        "matches": matches,
        "did_you_mean": did_you_mean,
    }


def list_deps(workspace: Path) -> dict[str, Any]:
    deps = extract_declared_deps(workspace)
    return {"status": "PASS", **deps}


def _find_enclosing_symbol(syms: list[dict[str, Any]], line_no: int) -> str:
    best_name = ""
    best_span = 10**9
    for sym in syms:
        s_l = int(sym.get("line") or 0)
        e_l = int(sym.get("end_line") or s_l)
        if s_l > 0 and s_l <= line_no <= e_l:
            span = e_l - s_l
            if span < best_span:
                best_span = span
                best_name = str(sym.get("qualname") or sym.get("name") or "")
    return best_name


def find_callers(
    workspace: Path,
    symbol: str,
    max_hits: int = 25,
) -> dict[str, Any]:
    """Locate 1-hop definitions and call/import sites for a symbol across indexed files."""
    q = symbol.strip()
    if not q:
        return {
            "status": "FAIL",
            "symbol": symbol,
            "definitions": [],
            "caller_count": 0,
            "callers": [],
            "est_tokens_raw": 0,
            "est_tokens_callers": 0,
            "token_reduction_pct": 0.0,
        }
    ws = workspace.resolve()
    index = build_index(ws)
    files_idx: dict[str, dict[str, Any]] = index.get("files", {})
    definitions: list[dict[str, Any]] = []
    for rel, finfo in sorted(files_idx.items()):
        for sym in finfo.get("symbols", []):
            s_name = str(sym.get("name") or "")
            s_qual = str(sym.get("qualname") or s_name)
            if s_name == q or s_qual == q:
                definitions.append(
                    {
                        "path": rel,
                        "line": int(sym.get("line") or 0),
                        "end_line": int(sym.get("end_line") or 0),
                        "qualname": s_qual,
                        "signature": str(sym.get("signature") or s_qual),
                    }
                )

    if "." in q:
        _, method_part = q.rsplit(".", 1)
        esc = re.escape(method_part)
        call_rx = re.compile(rf"(?:\.|\b){esc}\s*\(")
        def_rx = re.compile(
            rf"^(?:async\s+)?def\s+{esc}\b|^(?:export\s+)?(?:default\s+)?(?:async\s+)?function\s+{esc}\b"
        )
    else:
        esc = re.escape(q)
        call_rx = re.compile(
            rf"(?<![.\w$]){esc}\s*\(|"
            rf"\bfrom\s+\S+\s+import\b[^\n#]*\b{esc}\b|"
            rf"\bimport\s*\{{[^}}]*\b{esc}\b"
        )
        def_rx = re.compile(
            rf"^(?:async\s+)?def\s+{esc}\b|"
            rf"^class\s+{esc}\b|"
            rf"^(?:export\s+)?(?:default\s+)?(?:async\s+)?function\s+{esc}\b|"
            rf"^(?:export\s+)?(?:const|let|var)\s+{esc}\s*="
        )

    callers: list[dict[str, Any]] = []
    touched_bytes: dict[str, int] = {}
    for rel, finfo in sorted(files_idx.items()):
        if len(callers) >= max_hits:
            break
        fp = ws / rel
        if not fp.is_file() or _is_secret_rel_path(rel):
            continue
        try:
            text = fp.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        syms: list[dict[str, Any]] = list(finfo.get("symbols", []))
        file_bytes = int(finfo.get("bytes") or len(text.encode("utf-8", errors="ignore")))
        for ln_no, line in enumerate(text.splitlines(), start=1):
            if len(callers) >= max_hits:
                break
            stripped = line.strip()
            if not stripped or stripped.startswith(("#", "//", "*")):
                continue
            if def_rx.match(stripped):
                continue
            if call_rx.search(line):
                enclosing = _find_enclosing_symbol(syms, ln_no)
                callers.append(
                    {
                        "path": rel,
                        "line": ln_no,
                        "enclosing": enclosing,
                        "snippet": stripped[:120],
                    }
                )
                touched_bytes[rel] = file_bytes

    for d in definitions:
        drel = str(d["path"])
        if drel in files_idx and drel not in touched_bytes:
            touched_bytes[drel] = int(files_idx[drel].get("bytes") or 0)

    raw_bytes = sum(touched_bytes.values())
    est_raw = (raw_bytes + 3) // 4 if raw_bytes else 0
    compact_lines = [
        f"DEF {d['path']}:L{d['line']} {d['signature']}" for d in definitions
    ] + [
        f"{c['path']}:L{c['line']} [{c['enclosing']}] {c['snippet']}" for c in callers
    ]
    out_text = "\n".join(compact_lines)
    est_out = estimate_tokens(out_text)
    red_pct = (
        round(((est_raw - est_out) / est_raw) * 100.0, 2)
        if est_raw > 0 and est_out <= est_raw
        else 0.0
    )
    record_cost_saving(ws, "callers", est_raw, est_out)
    return {
        "status": "PASS" if (callers or definitions) else "FAIL",
        "symbol": symbol,
        "definitions": definitions,
        "caller_count": len(callers),
        "callers": callers,
        "est_tokens_raw": est_raw,
        "est_tokens_callers": est_out,
        "token_reduction_pct": red_pct,
    }


def parse_search_replace_blocks(patch_text: str) -> list[tuple[str, str]]:
    """Parse standard <<<<<<< SEARCH ... ======= ... >>>>>>> REPLACE blocks."""
    norm = patch_text.replace("\r\n", "\n")
    rx = re.compile(
        r"<{5,}\s*SEARCH[ \t]*\n(.*?)\n={5,}[ \t]*\n(.*?)\n>{5,}\s*REPLACE",
        re.DOTALL,
    )
    blocks: list[tuple[str, str]] = []
    for m in rx.finditer(norm):
        blocks.append((m.group(1), m.group(2)))
    return blocks


def apply_patch_file(
    workspace: Path,
    rel_file: str,
    patch_text: str,
) -> dict[str, Any]:
    """Apply SEARCH/REPLACE blocks to a single workspace file and track output-token savings."""
    cand, rel, err = _resolve_workspace_file(workspace, rel_file)
    if err or cand is None:
        return {
            "status": "FAIL",
            "path": rel,
            "error": err or f"Invalid target file: '{rel_file}'.",
            "applied_count": 0,
            "failed_count": 0,
            "tiers": [],
            "est_tokens_raw": 0,
            "est_tokens_patch": 0,
            "token_reduction_pct": 0.0,
        }
    blocks = parse_search_replace_blocks(patch_text)
    if not blocks:
        return {
            "status": "FAIL",
            "path": rel,
            "error": "No valid SEARCH/REPLACE blocks found in patch input.",
            "applied_count": 0,
            "failed_count": 0,
            "tiers": [],
            "est_tokens_raw": 0,
            "est_tokens_patch": 0,
            "token_reduction_pct": 0.0,
        }
    original_text = cand.read_text(encoding="utf-8", errors="ignore")
    updated_text, applied = apply_search_replace_blocks(original_text, blocks)
    est_raw = estimate_tokens(original_text)
    est_patch = estimate_tokens(patch_text)
    red_pct = (
        round(((est_raw - est_patch) / est_raw) * 100.0, 2)
        if est_raw > 0 and est_patch <= est_raw
        else 0.0
    )
    if applied:
        cand.write_text(updated_text, encoding="utf-8", newline="\n")
        record_cost_saving(workspace, "patch", est_raw, est_patch)
    failed_count = len(blocks) - len(applied)
    status = "PASS" if (applied and failed_count == 0) else ("PARTIAL" if applied else "FAIL")
    return {
        "status": status,
        "path": rel,
        "applied_count": len(applied),
        "failed_count": failed_count,
        "tiers": [str(a["tier"]) for a in applied],
        "est_tokens_raw": est_raw,
        "est_tokens_patch": est_patch,
        "token_reduction_pct": red_pct,
    }


def _parse_changed_hunks(ws: Path) -> dict[str, list[tuple[int, int]]]:
    hunks: dict[str, list[tuple[int, int]]] = {}
    for cmd in (["git", "diff", "-U0", "--no-color"], ["git", "diff", "--cached", "-U0", "--no-color"]):
        try:
            proc = subprocess.run(cmd, cwd=str(ws), capture_output=True, text=True, timeout=8, check=False)
        except OSError:
            continue
        cur_file = ""
        for line in proc.stdout.splitlines():
            if line.startswith("+++ b/"):
                cur_file = line[6:].strip().replace("\\", "/")
            elif line.startswith("@@ ") and cur_file:
                if m := re.search(r"\+(\d+)(?:,(\d+))?", line):
                    start = max(1, int(m.group(1)))
                    cnt = int(m.group(2)) if m.group(2) is not None else 1
                    end = max(start, start + max(0, cnt - 1))
                    hunks.setdefault(cur_file, []).append((start, end))
    try:
        untracked = subprocess.run(
            ["git", "ls-files", "--others", "--exclude-standard"],
            cwd=str(ws),
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        for ln in untracked.stdout.splitlines():
            rel = ln.strip().replace("\\", "/")
            if rel and Path(rel).suffix.lower() in _SUPPORTED_EXTS and not _is_secret_rel_path(rel):
                hunks.setdefault(rel, [])
    except OSError:
        pass
    return hunks


def changed_context(
    workspace: Path,
    budget_tokens: int = 1200,
    context_lines: int = 2,
) -> dict[str, Any]:
    ws = workspace.resolve()
    hunks = _parse_changed_hunks(ws)
    if not hunks:
        return {
            "status": "PASS",
            "changed_files": 0,
            "specs": [],
            "slices": [],
            "est_tokens_raw": 0,
            "est_tokens_slice": 0,
            "est_tokens_saved": 0,
            "token_reduction_pct": 0.0,
        }

    index = build_index(ws)
    files_idx: dict[str, dict[str, Any]] = index.get("files", {})
    specs: list[str] = []
    for rel, ranges in sorted(hunks.items()):
        if Path(rel).suffix.lower() not in _SUPPORTED_EXTS or _is_secret_rel_path(rel):
            continue
        finfo = files_idx.get(rel) or {}
        syms: list[dict[str, Any]] = list(finfo.get("symbols", []))
        if ranges and syms:
            matched_syms: list[str] = []
            seen_q: set[str] = set()
            for r_s, r_e in ranges:
                for sym in syms:
                    s_l = int(sym.get("line") or 0)
                    e_l = int(sym.get("end_line") or s_l)
                    qn = str(sym.get("qualname") or sym.get("name") or "")
                    if qn and s_l <= r_e and e_l >= r_s and qn not in seen_q:
                        seen_q.add(qn)
                        matched_syms.append(qn)
            if matched_syms:
                for qn in matched_syms[:6]:
                    specs.append(f"{rel}:{qn}")
                continue
        if ranges:
            for r_s, r_e in ranges[:4]:
                specs.append(f"{rel}:L{r_s}-L{r_e}")
        else:
            specs.append(f"{rel}:L1-L40")

    if not specs:
        return {
            "status": "PASS",
            "changed_files": len(hunks),
            "specs": [],
            "slices": [],
            "est_tokens_raw": 0,
            "est_tokens_slice": 0,
            "est_tokens_saved": 0,
            "token_reduction_pct": 0.0,
        }

    sliced = slice_targets(ws, specs, context_lines=context_lines)
    kept_slices: list[dict[str, Any]] = []
    used_tok = 0
    for sl in sliced.get("slices", []):
        sl_tok = estimate_tokens(str(sl.get("content") or ""))
        if kept_slices and used_tok + sl_tok > budget_tokens:
            break
        kept_slices.append(sl)
        used_tok += sl_tok
    return {
        "status": "PASS",
        "changed_files": len(hunks),
        "specs": specs,
        "slices": kept_slices,
        "est_tokens_raw": sliced.get("est_tokens_raw", 0),
        "est_tokens_slice": used_tok,
        "est_tokens_saved": max(0, int(sliced.get("est_tokens_raw") or 0) - used_tok),
        "token_reduction_pct": sliced.get("token_reduction_pct", 0.0),
    }


def apply_search_replace_blocks(
    content: str,
    blocks: list[tuple[str, str]],
) -> tuple[str, list[dict[str, Any]]]:
    """Apply SEARCH/REPLACE patches with 3-tier matching: exact, whitespace, fuzzy."""
    updated = content.replace("\r\n", "\n")
    applied: list[dict[str, Any]] = []
    for raw_src, raw_dst in blocks:
        src = raw_src.replace("\r\n", "\n")
        dst = raw_dst.replace("\r\n", "\n")
        # Strip accidental L123: line-number prefixes copied from slice_error_context()
        pfx_rx = re.compile(r"^L\d+:[ \t]?")
        src_nonempty = [ln for ln in src.split("\n") if ln.strip()]
        if src_nonempty and all(pfx_rx.match(ln) for ln in src_nonempty):
            src = "\n".join(pfx_rx.sub("", ln) for ln in src.split("\n"))
            dst_nonempty = [ln for ln in dst.split("\n") if ln.strip()]
            if dst_nonempty and all(pfx_rx.match(ln) for ln in dst_nonempty):
                dst = "\n".join(pfx_rx.sub("", ln) for ln in dst.split("\n"))
        if not src or src == dst:
            continue
        # Reject corrupted replacement blocks containing stray conflict markers
        if re.search(r"^(?:<{5,}|={5,}|>{5,})(?:[ \t].*)?$", dst, re.MULTILINE):
            continue
        # Tier 1: exact substring match
        if src in updated:
            updated = updated.replace(src, dst, 1)
            applied.append({"tier": "exact", "search": src[:400], "replace": dst[:400]})
            continue
        src_lines = src.split("\n")
        dst_lines = dst.split("\n")
        u_lines = updated.split("\n")
        win = len(src_lines)
        if win == 0 or win > len(u_lines):
            continue
        norm_src = [ln.strip() for ln in src_lines]
        # Tier 2: line-by-line whitespace-normalized exact sequence
        tier2_idx = -1
        for i in range(len(u_lines) - win + 1):
            if [ln.strip() for ln in u_lines[i : i + win]] == norm_src:
                tier2_idx = i
                break
        if tier2_idx >= 0:
            u_lines[tier2_idx : tier2_idx + win] = dst_lines
            updated = "\n".join(u_lines)
            applied.append(
                {
                    "tier": "whitespace_normalized",
                    "search": src[:400],
                    "replace": dst[:400],
                }
            )
            continue
        # Tier 3: unique fuzzy anchor match (ratio >= 0.88, margin >= 0.03)
        if win >= 2:
            src_blob = "\n".join(norm_src)
            best_ratio = 0.0
            second_ratio = 0.0
            best_idx = -1
            for i in range(len(u_lines) - win + 1):
                win_blob = "\n".join(ln.strip() for ln in u_lines[i : i + win])
                ratio = difflib.SequenceMatcher(None, src_blob, win_blob).ratio()
                if ratio > best_ratio:
                    second_ratio = best_ratio
                    best_ratio = ratio
                    best_idx = i
                elif ratio > second_ratio:
                    second_ratio = ratio
            if best_idx >= 0 and best_ratio >= 0.88 and (best_ratio - second_ratio) >= 0.03:
                u_lines[best_idx : best_idx + win] = dst_lines
                updated = "\n".join(u_lines)
                applied.append(
                    {
                        "tier": "fuzzy_anchor",
                        "ratio": round(best_ratio, 3),
                        "search": src[:400],
                        "replace": dst[:400],
                    }
                )
    return updated, applied


def _format_numbered_lines(lines: list[str], selected: list[int]) -> str:
    out: list[str] = []
    prev = -1
    for ln_no in selected:
        if prev != -1 and ln_no > prev + 1:
            out.append("...")
        out.append(f"L{ln_no}: {lines[ln_no - 1]}")
        prev = ln_no
    return "\n".join(out)


def _find_const_reassignments(lines: list[str]) -> set[int]:
    """Locate const declarations paired with later reassignments in JS/TS."""
    const_decls: dict[str, list[int]] = {}
    decl_rx = re.compile(r"\bconst\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=")
    for idx, ln in enumerate(lines, start=1):
        for m in decl_rx.finditer(ln):
            name = m.group(1)
            const_decls.setdefault(name, []).append(idx)

    hits: set[int] = set()
    n = len(lines)
    for name, decl_lines in const_decls.items():
        first_decl = decl_lines[0]
        esc = re.escape(name)
        reassign_rx = re.compile(
            rf"(?<![.\w$]){esc}\s*(?:=(?![=>])|\+=|-=|\*=|/=|%=|\+\+|--)"
            rf"|(?:\+\+|--)\s*{esc}(?![\w$])"
        )
        reassigned: list[int] = []
        for idx in range(first_decl + 1, n + 1):
            ln_txt = lines[idx - 1]
            if re.search(rf"\b(?:let|var|const)\s+{esc}\s*=", ln_txt):
                continue
            stripped = ln_txt.strip()
            if stripped.startswith("//"):
                continue
            if reassign_rx.search(ln_txt):
                reassigned.append(idx)
        if reassigned:
            for d_ln in decl_lines:
                for k in range(max(1, d_ln - 4), min(n, d_ln + 4) + 1):
                    hits.add(k)
            for r_ln in reassigned[:4]:
                for k in range(max(1, r_ln - 4), min(n, r_ln + 4) + 1):
                    hits.add(k)
    return hits


def slice_error_context(
    content: str,
    defects: list[str],
    *,
    max_lines: int = 160,
) -> str:
    """Extract ultra-compact numbered line slices for JS syntax/runtime or visual defects."""
    lines = content.splitlines()
    n = len(lines)
    if n <= max_lines:
        return "\n".join(f"L{i + 1}: {ln}" for i, ln in enumerate(lines))

    joined = "\n".join(defects)
    low = joined.lower()
    is_syntax_or_runtime = any(
        cue in low
        for cue in (
            "syntax error",
            "pageerror",
            "unexpected",
            "is not defined",
            "assignment to constant",
            "cannot read",
            "typeerror",
            "referenceerror",
        )
    )

    wanted: set[int] = set()
    line_rx = re.compile(r"(?:\bL|:)(\d+)(?::\d+)?\b")
    for m in line_rx.finditer(joined):
        ln_no = int(m.group(1))
        if 1 <= ln_no <= n:
            for k in range(max(1, ln_no - 26), min(n, ln_no + 10) + 1):
                wanted.add(k)

    if is_syntax_or_runtime:
        if "assignment to constant" in low:
            wanted.update(_find_const_reassignments(lines))
        if "is not defined" in low or "referenceerror" in low:
            missing_ids = {
                m.group(1)
                for m in re.finditer(r"\b([A-Za-z_$][A-Za-z0-9_$]*)\s+is not defined", joined)
            }
            for ident in missing_ids:
                decl_rx = re.compile(
                    rf"\b(?:const|let|var|function)\s+{re.escape(ident)}\b"
                )
                for idx, ln in enumerate(lines, start=1):
                    if decl_rx.search(ln):
                        for k in range(max(1, idx - 4), min(n, idx + 4) + 1):
                            wanted.add(k)
        if any(tok in low for tok in ("nan", "could not be parsed as a color", "addcolorstop")):
            color_rx = re.compile(
                r"(?:function\s+|const\s+|let\s+)(?:mix\w*|lerp\w*|rgb\w*|hsl\w*|color\w*|palette\w*)\s*[=(]",
                re.IGNORECASE,
            )
            for idx, ln in enumerate(lines, start=1):
                if color_rx.search(ln):
                    for k in range(max(1, idx - 2), min(n, idx + 6) + 1):
                        wanted.add(k)
        if wanted:
            selected = sorted(wanted)[:max_lines]
            return _format_numbered_lines(lines, selected)

    # Visual/VLM or unlocated defect path: prioritize critical geometry/culling lines first
    high_patterns: list[str] = []
    patterns: list[str] = []
    if any(k in low for k in ("upside", "invert", "float", "ground", "water", "moat", "occlud", "slice", "edge-on", "wedge", "sliver", "missing", "tiny", "angle", "camera", "clip", "margin")):
        high_patterns.extend([r"backface", r"cull", r"area\s*[<>]", r"\.sort\s*\(", r"z-?sort", r"function\s+project\s*\("])
        patterns.extend([r"worldToCam", r"lookAt", r"pitch", r"elev", r"cam\s*[:=]", r"water", r"moat", r"terrace", r"depth"])
    if any(k in low for k in ("float", "lighthouse", "tree", "pine", "cliff", "rock", "cloud", "sun", "water", "reflect", "shimmer", "ground", "slab", "midground", "band", "layer")):
        high_patterns.extend([r"cliff|terrain|island|lighthouse|pine|cloud|reflect|shimmer"])
        patterns.extend([r"function\s+draw\w*\s*\(", r"rock|tree|sun|water"])
    if any(k in low for k in ("contrast", "wcag", "transparent", "headline", "text", "h1", "cta")):
        patterns.extend([r"<h1", r"h1\s*\{", r"color\s*:", r"text-fill-color", r"background-clip", r"opacity"])
    if any(k in low for k in ("black", "unlit", "dark", "shadow", "light", "normal", "shade", "sun", "overexposed", "clipped", "albedo", "diffuse")):
        patterns.extend([r"shade", r"light", r"normal", r"sunDir", r"ambient", r"litCol", r"fragColor"])
    if any(k in low for k in ("crop", "margin", "z-fighting", "striping", "coplanar", "camera")):
        patterns.extend([r"dist\b", r"target\b", r"persp\b", r"fov\b", r"drawElements", r"WATER_Y", r"frame\s*\("])
    if any(k in low for k in ("webgl", "gluniform", "invalid_operation", "invalid_value", "enablevertexattribarray", "vertexattribpointer", "drawarrays", "drawelements", "no buffer is bound", "1281", "1282", "shader", "program")):
        high_patterns.extend([r"gl\.uniform\w*\s*\(", r"getUniformLocation", r"getAttribLocation", r"enableVertexAttribArray", r"disableVertexAttribArray", r"vertexAttribPointer", r"gl\.draw(?:Arrays|Elements)", r"blendFunc", r"uAlpha|uEmissive"])
    if any(k in low for k in ("canvas", "phone", "screen", "dot", "render", "draw", "castle", "chateau", "tree", "roof", "tower")):
        patterns.extend([r"function\s+(?:draw|render|shade|project|build|paint)\w*\s*\("])
    if not patterns and not high_patterns:
        patterns = [r"function\s+draw", r"function\s+render", r"getContext", r"<h1"]

    if high_patterns:
        hrx = re.compile("|".join(high_patterns), re.IGNORECASE)
        for idx, ln in enumerate(lines, start=1):
            if len(wanted) >= max_lines:
                break
            if hrx.search(ln):
                for k in range(max(1, idx - 3), min(n, idx + 14) + 1):
                    wanted.add(k)

    if patterns and len(wanted) < max_lines:
        rx = re.compile("|".join(patterns), re.IGNORECASE)
        for idx, ln in enumerate(lines, start=1):
            if len(wanted) >= max_lines:
                break
            if rx.search(ln):
                for k in range(max(1, idx - 3), min(n, idx + 14) + 1):
                    wanted.add(k)
    selected = sorted(wanted)[:max_lines] or list(range(1, min(n, max_lines) + 1))
    return _format_numbered_lines(lines, selected)


def main(argv: list[str] | None = None) -> int:
    _configure_stdio()
    parser = argparse.ArgumentParser(
        description="Surgical AST context slicer and symbol indexer (zero external deps)."
    )
    parser.add_argument("--workspace", default=".", help="Workspace directory root.")
    parser.add_argument("--map", action="store_true", help="Print budgeted typed repo map.")
    parser.add_argument("--query", default="", help="Rank repo-map entries by task query.")
    parser.add_argument("--budget", type=int, default=1200, help="Token budget for --map output.")
    parser.add_argument("--max-files", type=int, default=25, help="Max files in --map output.")
    parser.add_argument("--slice", nargs="+", default=None, help="Specs file.py:sym or file.py:L10-L40.")
    parser.add_argument("--context", type=int, default=2, help="Extra context lines around slice.")
    parser.add_argument("--no-imports", action="store_true", help="Omit compact import header in slices.")
    parser.add_argument("--symbol", default=None, help="Look up exact/partial symbol locations.")
    parser.add_argument("--callers", default=None, help="Find 1-hop definitions and call/import sites for a symbol.")
    parser.add_argument("--max-hits", type=int, default=25, help="Max caller hits returned by --callers.")
    parser.add_argument("--patch", default=None, help="Target workspace file for SEARCH/REPLACE patch application.")
    parser.add_argument("--patch-file", default=None, help="Path to SEARCH/REPLACE patch text ('-' reads stdin).")
    parser.add_argument(
        "--kind",
        default="all",
        choices=("all", "function", "class", "method", "const"),
        help="Symbol kind filter for --symbol.",
    )
    parser.add_argument("--deps", action="store_true", help="List declared dependencies & local modules.")
    parser.add_argument("--changed", action="store_true", help="Slice only symbols/lines touched in git diff.")
    parser.add_argument("--rebuild", action="store_true", help="Force rebuild of .rk/symbol_index.json.")
    parser.add_argument("--savings", action="store_true", help="Show cumulative token & USD ROI from .rk/cost_telemetry.json.")
    parser.add_argument("--brief", action="store_true", help="Emit ultra-compact text output to save tokens.")
    args = parser.parse_args(argv)

    ws = Path(args.workspace).resolve()
    if not ws.is_dir():
        print(json.dumps({"status": "FAIL", "error": f"Workspace not found: {ws}"}))
        return 2

    if args.savings:
        sav = summarize_savings(ws)
        if args.brief:
            u = sav["est_usd_saved"]
            print(
                f"SAVINGS calls={sav['calls']} saved={sav['tokens_saved']}/{sav['full_tokens']} tok "
                f"(-{sav['reduction_pct']}%) | ~${u['deepseek_flash']:.4f} DeepSeek · "
                f"~${u['claude_sonnet']:.4f} Sonnet · ~${u['claude_opus']:.4f} Opus"
            )
        else:
            print(json.dumps(sav, indent=2, ensure_ascii=False))
        return 0

    if args.rebuild:
        idx = build_index(ws, force=True)
        if not (args.map or args.slice or args.symbol or args.deps or args.changed or args.callers or args.patch):
            if args.brief:
                print(
                    f"INDEX_OK files={idx['file_count']} symbols={idx['symbol_count']} ms={idx['build_ms']}"
                )
            else:
                print(json.dumps({k: v for k, v in idx.items() if k != "files"}, indent=2))
            return 0

    if args.patch:
        if not args.patch_file:
            print(json.dumps({"status": "FAIL", "error": "--patch-file is required with --patch (use '-' for stdin)."}))
            return 2
        if args.patch_file == "-":
            patch_text = sys.stdin.read()
        else:
            p_fp = Path(args.patch_file)
            if not p_fp.is_file():
                print(json.dumps({"status": "FAIL", "error": f"Patch file not found: {args.patch_file}"}))
                return 2
            patch_text = p_fp.read_text(encoding="utf-8", errors="replace")
        res = apply_patch_file(ws, args.patch, patch_text)
        if args.brief:
            tot = int(res["applied_count"]) + int(res["failed_count"])
            tiers = ",".join(res["tiers"]) or "none"
            print(
                f"PATCH_{res['status']} {res['path']} applied={res['applied_count']}/{tot} "
                f"tiers={tiers} (-{res['token_reduction_pct']}% out tok)"
            )
            if res.get("error"):
                print(f"ERROR: {res['error']}", file=sys.stderr)
        else:
            print(json.dumps(res, indent=2, ensure_ascii=False))
        return 0 if res["status"] == "PASS" else 2

    if args.callers:
        res = find_callers(ws, args.callers, max_hits=max(1, int(args.max_hits)))
        if args.brief:
            for d in res["definitions"]:
                print(f"DEF {d['path']}:L{d['line']} {d['signature']}")
            for c in res["callers"]:
                enc = f" [{c['enclosing']}]" if c["enclosing"] else ""
                print(f"{c['path']}:L{c['line']}{enc} {c['snippet']}")
            print(
                f"# callers_stats: defs={len(res['definitions'])} callers={res['caller_count']} "
                f"{res['est_tokens_callers']}/{res['est_tokens_raw']} tok (-{res['token_reduction_pct']}%)"
            )
        else:
            print(json.dumps(res, indent=2, ensure_ascii=False))
        return 0 if res["status"] == "PASS" else 1

    if args.changed:
        res = changed_context(ws, budget_tokens=args.budget, context_lines=max(0, args.context))
        if args.brief:
            for sl in res["slices"]:
                print(sl["content"])
            print(
                f"# changed_stats: files={res['changed_files']} {res['est_tokens_slice']}/{res['est_tokens_raw']} tok (-{res['token_reduction_pct']}%)"
            )
        else:
            print(json.dumps(res, indent=2, ensure_ascii=False))
        return 0

    if args.slice:
        res = slice_targets(
            ws,
            list(args.slice),
            context_lines=max(0, args.context),
            include_imports=not args.no_imports,
        )
        if args.brief:
            for sl in res["slices"]:
                print(sl["content"])
            for err in res["errors"]:
                print(f"ERROR: {err}", file=sys.stderr)
            print(
                f"# slice_stats: {res['est_tokens_slice']}/{res['est_tokens_raw']} tok (-{res['token_reduction_pct']}%)"
            )
        else:
            print(json.dumps(res, indent=2, ensure_ascii=False))
        return 0 if res["status"] == "PASS" else 2

    if args.symbol:
        res = find_symbol(ws, args.symbol, kind=args.kind)
        if args.brief:
            for m in res["matches"]:
                print(f"{m['path']}:L{m['line']}-L{m['end_line']} {m['signature']}")
            if res["did_you_mean"]:
                print(f"did_you_mean: {', '.join(res['did_you_mean'])}")
        else:
            print(json.dumps(res, indent=2, ensure_ascii=False))
        return 0 if res["status"] == "PASS" else 1

    if args.deps:
        res = list_deps(ws)
        if args.brief:
            print(
                f"python={','.join(res['python_deps'])} node={','.join(res['node_deps'])} local={','.join(res['local_modules'])}"
            )
        else:
            print(json.dumps(res, indent=2, ensure_ascii=False))
        return 0

    res = repo_map(ws, query=args.query, budget_tokens=args.budget, max_files=args.max_files)
    if args.brief:
        print(res["outline"])
        print(
            f"# map_stats: {res['matched_files']}/{res['total_indexed_files']} files, "
            f"{res['est_tokens_map']}/{res['est_tokens_raw']} tok (-{res['token_reduction_pct']}%)"
        )
    else:
        print(json.dumps(res, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
