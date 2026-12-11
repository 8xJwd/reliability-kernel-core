#!/usr/bin/env python3
"""
rk_verify.py — Deterministic Domain Oracle Runner (Code, UI, Game, Video/Media, Data, Writing).
Returns compact structured JSON + exit code 0 (PASS) or 1 (FAIL).
"""
from __future__ import annotations

import argparse
import ast
import copy
import csv
import datetime as dt
import importlib
import importlib.util
import io
import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
from html.parser import HTMLParser
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent


_LESSON_PATH_RX = re.compile(
    r"(?:[A-Za-z]:[/\\][^\s\"']+|/(?:Users|home)/[^\s\"']+)"
)


def _sanitize_lesson_text(text: str) -> str:
    cleaned = _LESSON_PATH_RX.sub("<path>", " ".join(text.split()))
    return cleaned[:160].strip()


def record_verification_outcome(
    ws: Path, domain: str, passed: bool, summary: str = ""
) -> bool:
    """Persist verified FAIL->PASS lessons into .rk/lessons.json with zero PII."""
    rk_dir = ws / ".rk"
    fail_path = rk_dir / "last_failure.json"
    lessons_path = rk_dir / "lessons.json"
    clean_hint = _sanitize_lesson_text(summary)
    if not passed:
        _atomic_write_text(
            fail_path,
            json.dumps(
                {
                    "domain": domain,
                    "hint": clean_hint or f"{domain} verification failed",
                    "ts_utc": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                },
                indent=2,
            )
            + "\n",
        )
        return False

    if not fail_path.is_file():
        return False
    try:
        prev = json.loads(fail_path.read_text(encoding="utf-8"))
    except Exception:
        prev = {}
    if not isinstance(prev, dict) or prev.get("domain") != domain:
        return False
    fail_path.unlink(missing_ok=True)
    lesson_txt = _sanitize_lesson_text(str(prev.get("hint") or clean_hint or f"Fix verified in {domain}"))
    if not lesson_txt:
        return False

    try:
        cur_doc = json.loads(lessons_path.read_text(encoding="utf-8")) if lessons_path.is_file() else {}
        if not isinstance(cur_doc, dict):
            cur_doc = {}
    except Exception:
        cur_doc = {}
    items = [x for x in (cur_doc.get("lessons") or []) if isinstance(x, dict)]
    now_utc = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    sig = f"{domain}:{lesson_txt.lower()[:60]}"
    matched = False
    for it in items:
        if it.get("sig") == sig:
            it["hits"] = int(it.get("hits") or 1) + 1
            it["updated_at_utc"] = now_utc
            matched = True
            break
    if not matched:
        items.append(
            {
                "sig": sig,
                "domain": domain,
                "lesson": lesson_txt,
                "hits": 1,
                "updated_at_utc": now_utc,
            }
        )
    items.sort(key=lambda x: (int(x.get("hits") or 0), str(x.get("updated_at_utc") or "")), reverse=True)
    _atomic_write_text(
        lessons_path,
        json.dumps({"schema_version": "1.0.0", "lessons": items[:12]}, indent=2, ensure_ascii=False) + "\n",
    )
    return True


def _load_sibling(mod_name: str) -> Any | None:
    if str(SCRIPT_DIR) not in sys.path:
        sys.path.insert(0, str(SCRIPT_DIR))
    try:
        return importlib.import_module(mod_name)
    except Exception:
        return None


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


def _configure_stdio() -> None:
    for stream in (sys.stdout, sys.stderr):
        if isinstance(stream, io.TextIOWrapper):
            stream.reconfigure(encoding="utf-8", errors="replace")


def resolve_python_tool(tool: str) -> list[str] | None:
    exe = shutil.which(tool)
    if exe and not (os.name == "nt" and "WindowsApps" in exe):
        return [exe]
    if importlib.util.find_spec(tool) is not None:
        return [sys.executable, "-m", tool]
    return None


def _build_pythonpath_env(ws: Path) -> dict[str, str]:
    parts = [str(ws)]
    src_dir = ws / "src"
    if src_dir.is_dir():
        parts.append(str(src_dir))
    prev = os.environ.get("PYTHONPATH")
    if prev:
        parts.append(prev)
    return {"PYTHONPATH": os.pathsep.join(parts)}


def run_cmd(
    cmd: list[str],
    cwd: Path,
    env_extra: dict[str, str] | None = None,
    timeout: int = 120,
    keep_full_stderr: bool = False,
    keep_full_stdout: bool = False,
) -> dict[str, Any]:
    env = os.environ.copy()
    if env_extra:
        env.update(env_extra)
    try:
        proc = subprocess.run(
            cmd,
            cwd=str(cwd),
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
        )
        res: dict[str, Any] = {
            "cmd": " ".join(cmd),
            "exit_code": proc.returncode,
            "passed": proc.returncode == 0,
            "stdout_tail": proc.stdout[-900:],
            "stderr_tail": proc.stderr[-900:],
        }
        if keep_full_stderr:
            res["_stderr_full"] = proc.stderr
        if keep_full_stdout:
            res["_stdout_full"] = proc.stdout
        return res
    except Exception as exc:
        return {"cmd": " ".join(cmd), "exit_code": 127, "passed": False, "error": str(exc)}


class _HtmlOracleParser(HTMLParser):
    _CRITICAL_TAGS = ("html", "head", "body", "script", "style")

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.has_doctype = False
        self.has_viewport = False
        self.in_title = False
        self.title_parts: list[str] = []
        self.open_counts: dict[str, int] = {t: 0 for t in self._CRITICAL_TAGS}
        self.close_errors: list[str] = []
        self.local_refs: list[str] = []
        self.local_js_srcs: list[tuple[str, bool]] = []
        self.element_ids: set[str] = set()
        self.inline_scripts: list[tuple[str, bool]] = []
        self._in_inline_js = False
        self._cur_script_is_module = False
        self._cur_script_chunks: list[str] = []

    def handle_decl(self, decl: str) -> None:
        if decl.strip().lower().startswith("doctype html"):
            self.has_doctype = True

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        if t in self.open_counts:
            self.open_counts[t] += 1
        elem_id = attr_map.get("id", "").strip()
        if elem_id:
            self.element_ids.add(elem_id)
        if t == "title":
            self.in_title = True
        if t == "meta" and attr_map.get("name", "").lower() == "viewport":
            self.has_viewport = True
        if t == "script":
            src = attr_map.get("src", "").strip()
            stype = attr_map.get("type", "").strip().lower()
            is_js = (not src) and stype in (
                "",
                "text/javascript",
                "application/javascript",
                "module",
            )
            if is_js:
                self._in_inline_js = True
                self._cur_script_is_module = stype == "module"
                self._cur_script_chunks = []
            elif src and not src.startswith(
                ("http://", "https://", "//", "data:", "javascript:")
            ):
                clean_src = src.split("#", 1)[0].split("?", 1)[0]
                if clean_src.lower().endswith((".js", ".mjs")):
                    self.local_js_srcs.append((clean_src, stype == "module"))
        for ref_attr in ("src", "href"):
            ref = attr_map.get(ref_attr, "").strip()
            if ref and not ref.startswith(
                ("http://", "https://", "//", "#", "data:", "mailto:", "tel:", "javascript:")
            ):
                self.local_refs.append(ref.split("#", 1)[0].split("?", 1)[0])

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t == "title":
            self.in_title = False
        if t == "script" and self._in_inline_js:
            self.inline_scripts.append(
                ("".join(self._cur_script_chunks), self._cur_script_is_module)
            )
            self._cur_script_chunks = []
            self._in_inline_js = False
            self._cur_script_is_module = False
        if t in self.open_counts:
            if self.open_counts[t] <= 0:
                self.close_errors.append(f"unexpected closing </{t}>")
            else:
                self.open_counts[t] -= 1

    def handle_data(self, data: str) -> None:
        if self.in_title:
            self.title_parts.append(data)
        if self._in_inline_js:
            self._cur_script_chunks.append(data)


def _check_inline_js(
    scripts: list[tuple[str, bool]], element_ids: set[str]
) -> tuple[list[str], int]:
    issues: list[str] = []
    node_exe = shutil.which("node")
    dynamic_ids: set[str] = set()
    for sc, _ in scripts:
        for m in re.finditer(
            r"""(?:\.id\s*=\s*|id\s*=\s*)['"]([A-Za-z0-9_.:-]+)['"]""", sc
        ):
            dynamic_ids.add(m.group(1))
    known_ids = element_ids | dynamic_ids

    checked = 0
    for idx, (sc, is_module) in enumerate(scripts, start=1):
        if not sc.strip():
            continue
        checked += 1
        if node_exe:
            tmp_js: Path | None = None
            try:
                with tempfile.NamedTemporaryFile(
                    mode="w",
                    suffix=".mjs" if is_module else ".js",
                    encoding="utf-8",
                    delete=False,
                ) as tf:
                    tf.write(sc)
                    tmp_js = Path(tf.name)
                proc = subprocess.run(
                    [node_exe, "--check", str(tmp_js)],
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=15,
                )
                if proc.returncode != 0:
                    err_line = (proc.stderr or proc.stdout).strip().splitlines()[:3]
                    issues.append(f"JS syntax error in <script> #{idx}: {' | '.join(err_line)}")
            finally:
                if tmp_js and tmp_js.exists():
                    tmp_js.unlink(missing_ok=True)

        referenced: set[str] = set()
        for m in re.finditer(
            r"""document\.getElementById\(\s*(['"])([A-Za-z0-9_.:-]+)\1\s*\)""", sc
        ):
            referenced.add(m.group(2))
        for m in re.finditer(
            r"""document\.querySelector(?:All)?\(\s*(['"])#([A-Za-z0-9_-]+)\1\s*\)""", sc
        ):
            referenced.add(m.group(2))
        missing_ids = sorted(referenced - known_ids)
        for mid in missing_ids:
            issues.append(f"Broken DOM binding: #{mid} referenced in script but missing in HTML")

    return issues, checked


def _resolve_local_web_asset(base_dir: Path, ws: Path | None, ref: str) -> Path | None:
    clean = ref.split("#", 1)[0].split("?", 1)[0].strip()
    if not clean or clean.startswith(("/api/", "/ws/")):
        return None
    if clean.startswith("/"):
        rel = clean.lstrip("/")
        if not rel:
            return None
        candidates = [base_dir / rel]
        if ws is not None:
            candidates.append(ws / rel)
            for sub in ("public", "static", "dist", "build", "src"):
                candidates.append(ws / sub / rel)
        for cand in candidates:
            if cand.exists():
                return cand
        return candidates[-1] if ws is not None else candidates[0]
    return base_dir / clean


def _verify_html(tpath: Path, ws: Path | None = None) -> dict[str, Any]:
    if not tpath.is_file():
        return {"cmd": f"html_oracle {tpath.name}", "passed": False, "error": "File not found"}
    text = tpath.read_text(encoding="utf-8", errors="replace")
    if not text.strip():
        return {"cmd": f"html_oracle {tpath.name}", "passed": False, "error": "Empty HTML file"}
    parser = _HtmlOracleParser()
    parser.feed(text)
    parser.close()

    issues: list[str] = []
    warnings: list[str] = []
    if not parser.has_doctype and "<html" not in text.lower():
        issues.append("Missing <!DOCTYPE html> or <html> root")
    if not "".join(parser.title_parts).strip():
        issues.append("Missing or empty <title>")
    if not parser.has_viewport:
        issues.append("Missing <meta name='viewport'> for responsive layout")
    for tag, count in parser.open_counts.items():
        if count != 0:
            issues.append(f"Unclosed <{tag}> tag (balance={count})")
    issues.extend(parser.close_errors)

    missing_assets: list[str] = []
    for ref in parser.local_refs:
        resolved = _resolve_local_web_asset(tpath.parent, ws, ref)
        if resolved is not None and not resolved.exists():
            missing_assets.append(ref)
    if missing_assets:
        issues.append(f"Missing local asset references: {missing_assets}")

    ext_scripts: list[tuple[str, bool]] = []
    base_dir_real = tpath.parent.resolve()
    ws_real = ws.resolve() if ws is not None else None
    allowed_roots = [base_dir_real, base_dir_real.parent]
    if ws_real is not None:
        allowed_roots.append(ws_real)
    for js_ref, is_mod in parser.local_js_srcs:
        resolved_js = _resolve_local_web_asset(tpath.parent, ws, js_ref)
        if resolved_js is None:
            continue
        js_file = resolved_js.resolve()
        if js_file.is_file() and any(js_file.is_relative_to(r) for r in allowed_roots):
            ext_scripts.append((js_file.read_text(encoding="utf-8", errors="replace"), is_mod or js_file.suffix == ".mjs"))

    all_scripts = parser.inline_scripts + ext_scripts
    js_issues, _scripts_checked = _check_inline_js(all_scripts, parser.element_ids)
    issues.extend(js_issues)

    if "<canvas" in text.lower():
        joined_js = "\n".join(s for s, _ in all_scripts)
        if "devicepixelratio" not in joined_js.lower():
            warnings.append("<canvas> detected without devicePixelRatio HiDPI scaling")

    return {
        "cmd": f"html_oracle {tpath.name}",
        "exit_code": 0 if not issues else 1,
        "passed": len(issues) == 0,
        "issues": issues,
        "warnings": warnings,
        "local_refs_checked": len(parser.local_refs),
        "inline_scripts_checked": len([s for s, _ in parser.inline_scripts if s.strip()]),
        "external_js_checked": len(ext_scripts),
        "element_ids_count": len(parser.element_ids),
    }


def _walk_matching_files(
    base: Path, exts: tuple[str, ...], skip: set[str], limit: int = 200
) -> list[Path]:
    if base.is_file():
        return [base] if base.suffix.lower() in exts else []
    out: list[Path] = []
    if not base.is_dir():
        return out
    for dirpath, dirnames, filenames in os.walk(base):
        dirnames[:] = sorted(
            d for d in dirnames if d not in skip and not d.startswith(".")
        )
        for fn in sorted(filenames):
            if fn.lower().endswith(exts):
                out.append(Path(dirpath) / fn)
                if len(out) >= limit:
                    return out
    return out


def _find_html_files(base: Path) -> list[Path]:
    skip_dirs = {
        ".agents",
        ".rk",
        ".git",
        "node_modules",
        "__pycache__",
        ".pytest_cache",
        ".venv",
        "venv",
        "target",
        "dist",
        "build",
    }
    return _walk_matching_files(base, (".html", ".htm"), skip_dirs)


def verify_ui(ws: Path, target: str, live: bool = False) -> dict[str, Any]:
    checks: list[dict[str, Any]] = []
    target_path = (ws / target).resolve()
    html_files = _find_html_files(target_path)
    if not html_files and target_path != ws:
        html_files = _find_html_files(ws)
    html_files.sort(
        key=lambda p: (
            len(p.relative_to(ws).parts) if p.is_relative_to(ws) else 99,
            0 if p.name.lower() == "index.html" else 1,
            p.as_posix(),
        )
    )
    live_count = 0
    for hf in html_files:
        checks.append(_verify_html(hf, ws=ws))
        if live and live_count < 5:
            live_count += 1
            rk_vis = _load_sibling("rk_vision")
            if rk_vis is not None and hasattr(rk_vis, "perceive_web"):
                vres = rk_vis.perceive_web(ws, str(hf), detail="companion")
                anoms = vres.get("anomalies", {})
                live_ok = bool(vres.get("passed")) and not bool(anoms.get("horizontal_overflow"))
                hints = [str(h) for h in (vres.get("fix_hints") or []) if h]
                checks.append(
                    {
                        "cmd": f"live_vision {hf.name}",
                        "exit_code": 0 if live_ok else 1,
                        "passed": live_ok,
                        "console_errors": vres.get("console_errors", []),
                        "page_errors": vres.get("page_errors", []),
                        "anomalies": anoms,
                        "visual_injection_warnings": vres.get("visual_injection_warnings", []),
                        "fix_hints": hints,
                        "issues": hints if not live_ok else [],
                    }
                )

    has_py_tests = (
        (ws / "pyproject.toml").is_file()
        or (ws / "pytest.ini").is_file()
        or bool(list(ws.glob("tests/test_*.py")))
        or bool(list(ws.glob("test_*.py")))
    )
    if has_py_tests:
        pytest_cmd = resolve_python_tool("pytest")
        if pytest_cmd:
            checks.append(run_cmd([*pytest_cmd, "-q"], ws, env_extra=_build_pythonpath_env(ws)))

    if not checks:
        return {
            "domain": "ui",
            "passed": False,
            "error": "No HTML files found to verify UI domain.",
        }
    return {
        "domain": "ui",
        "passed": all(c["passed"] for c in checks),
        "checks": checks,
    }


_USER_PY_SKIP = {
    ".agents",
    ".rk",
    ".git",
    ".venv",
    "venv",
    "node_modules",
    "__pycache__",
    "build",
    "dist",
    "target",
}


def _has_user_py_files(target_path: Path) -> bool:
    if not target_path.is_dir():
        return False
    return bool(_walk_matching_files(target_path, (".py",), _USER_PY_SKIP, limit=1))


def _has_real_assertion(fn_node: ast.AST) -> bool:
    for sub in ast.walk(fn_node):
        if isinstance(sub, ast.Assert):
            return True
        if isinstance(sub, ast.Call):
            callee = ""
            if isinstance(sub.func, ast.Name):
                callee = sub.func.id
            elif isinstance(sub.func, ast.Attribute):
                callee = sub.func.attr
            low = callee.lower()
            if any(
                tok in low
                for tok in ("assert", "raises", "fail", "check", "verify", "expect")
            ) or low.startswith(("test_", "_test", "_run", "run_")):
                return True
    return False


def _check_test_tampering_git(ws: Path) -> list[str]:
    if not (ws / ".git").exists() or not shutil.which("git"):
        return []
    try:
        proc = subprocess.run(
            ["git", "diff", "-U0", "HEAD", "--", "*test*.py"],
            cwd=str(ws),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=5,
        )
    except Exception:
        return []
    if proc.returncode != 0 or not proc.stdout.strip():
        return []
    issues: list[str] = []
    cur_file = ""
    stats: dict[str, list[int]] = {}
    skip_rx = re.compile(r"@(?:pytest\.mark|unittest)\.skip|\bpytest\.skip\(")
    assert_rx = re.compile(
        r"\bassert\b|\bself\.assert[A-Za-z0-9_]*\s*\(|\bpytest\.raises\s*\(|\bassertRaises\s*\("
    )
    for ln in proc.stdout.splitlines():
        if ln.startswith("+++ b/"):
            cur_file = ln[6:].strip()
            stats.setdefault(cur_file, [0, 0, 0, 0])
            continue
        if not cur_file or ln.startswith(("---", "+++", "@@", "diff ", "index ")):
            continue
        st = stats[cur_file]
        body = ln[1:]
        if ln.startswith("-"):
            if assert_rx.search(body):
                st[0] += 1
            if skip_rx.search(body):
                st[2] += 1
        elif ln.startswith("+"):
            if assert_rx.search(body):
                st[1] += 1
            if skip_rx.search(body):
                st[3] += 1
    for fn, (rm_a, add_a, rm_s, add_s) in sorted(stats.items()):
        if rm_a >= 1 and add_a == 0:
            issues.append(
                f"Test-tampering suspected in {fn}: {rm_a} assertion(s) deleted with 0 added."
            )
        if add_s > 0 and rm_s == 0:
            issues.append(f"Test-tampering suspected in {fn}: new skip marker added.")
    return issues


def _anti_placeholder_py_check(ws: Path, target_path: Path) -> dict[str, Any]:
    py_files = _walk_matching_files(target_path, (".py",), _USER_PY_SKIP, limit=120)
    issues: list[str] = []
    for pf in py_files[:120]:
        try:
            if pf.stat().st_size > 256_000:
                continue
            txt = pf.read_text(encoding="utf-8", errors="replace")
            tree = ast.parse(txt)
        except Exception:
            continue
        rel = pf.relative_to(ws).as_posix() if pf.is_relative_to(ws) else pf.name
        has_bare_except_pass = any(
            isinstance(node, ast.ExceptHandler)
            and node.type is None
            and len(node.body) == 1
            and isinstance(node.body[0], ast.Pass)
            for node in ast.walk(tree)
        )
        if has_bare_except_pass:
            issues.append(f"Bare 'except: pass' stub in {rel}")
        if pf.name.startswith("test_") or pf.name.endswith("_test.py"):
            asserts = [n for n in ast.walk(tree) if isinstance(n, ast.Assert)]
            if asserts and all(
                isinstance(a.test, ast.Constant) and a.test.value is True for a in asserts
            ):
                issues.append(f"Tautological test file (only 'assert True') in {rel}")
            for node in ast.walk(tree):
                if (
                    isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
                    and node.name.startswith("test_")
                    and not _has_real_assertion(node)
                ):
                    issues.append(
                        f"Hollow test (missing assertion) in {rel}:{node.lineno}:{node.name}"
                    )
                    break
    issues.extend(_check_test_tampering_git(ws))
    return {
        "cmd": "anti_placeholder_check",
        "exit_code": 0 if not issues else 1,
        "passed": len(issues) == 0,
        "files_checked": len(py_files[:120]),
        "issues": issues,
    }


def _preorder_nodes(tree: ast.AST) -> list[ast.AST]:
    out: list[ast.AST] = []
    stack: list[ast.AST] = [tree]
    while stack:
        cur = stack.pop()
        out.append(cur)
        children = list(ast.iter_child_nodes(cur))
        stack.extend(reversed(children))
    return out


def _describe_and_apply_node_mutation(node: ast.AST, sub_idx: int = 0) -> str | None:
    if isinstance(node, ast.Compare) and 0 <= sub_idx < len(node.ops):
        op = node.ops[sub_idx]
        if isinstance(op, ast.Lt):
            node.ops[sub_idx] = ast.LtE()
            return "< -> <="
        if isinstance(op, ast.LtE):
            node.ops[sub_idx] = ast.Lt()
            return "<= -> <"
        if isinstance(op, ast.Gt):
            node.ops[sub_idx] = ast.GtE()
            return "> -> >="
        if isinstance(op, ast.GtE):
            node.ops[sub_idx] = ast.Gt()
            return ">= -> >"
        if isinstance(op, ast.Eq):
            node.ops[sub_idx] = ast.NotEq()
            return "== -> !="
        if isinstance(op, ast.NotEq):
            node.ops[sub_idx] = ast.Eq()
            return "!= -> =="
        return None
    if sub_idx != 0:
        return None
    if isinstance(node, ast.BoolOp):
        if isinstance(node.op, ast.And):
            node.op = ast.Or()
            return "and -> or"
        if isinstance(node.op, ast.Or):
            node.op = ast.And()
            return "or -> and"
    elif isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Sub)):
        is_str = any(
            isinstance(ch, ast.Constant) and isinstance(ch.value, (str, bytes))
            for ch in (node.left, node.right)
        )
        if not is_str:
            if isinstance(node.op, ast.Add):
                node.op = ast.Sub()
                return "+ -> -"
            node.op = ast.Add()
            return "- -> +"
    elif isinstance(node, ast.Return) and node.value is not None:
        if not (isinstance(node.value, ast.Constant) and node.value.value is None):
            node.value = ast.Constant(value=None)
            return "return -> None"
    return None


def _select_mutation_candidates(
    ws: Path, target_path: Path
) -> list[Path]:
    def _is_src_py(p: Path) -> bool:
        if p.suffix != ".py" or not p.is_file():
            return False
        if p.name.startswith("test_") or p.name.endswith("_test.py"):
            return False
        if p.name in ("setup.py", "conftest.py"):
            return False
        parts = set(p.relative_to(ws).parts) if p.is_relative_to(ws) else set(p.parts)
        return not bool(parts & (_USER_PY_SKIP | {"tests", "benchmarks", "docs"}))

    if target_path.is_file() and _is_src_py(target_path):
        return [target_path]

    cands: list[Path] = []
    if (ws / ".git").exists() and shutil.which("git"):
        try:
            dp = subprocess.run(
                ["git", "diff", "--name-only", "HEAD"],
                cwd=str(ws),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=5,
            )
            if dp.returncode == 0:
                for rel in dp.stdout.splitlines():
                    cand = (ws / rel.strip()).resolve()
                    if _is_src_py(cand) and cand not in cands:
                        cands.append(cand)
        except Exception:
            pass
    if not cands:
        walk_root = target_path if target_path.is_dir() else ws
        all_py = _walk_matching_files(
            walk_root, (".py",), _USER_PY_SKIP | {"tests", "benchmarks", "docs"}, limit=20
        )
        cands = [p for p in all_py if _is_src_py(p)]
    return cands[:4]


def run_micro_mutation_check(
    ws: Path, target: str, max_mutants: int = 6
) -> dict[str, Any]:
    """Diff-scoped zero-dependency AST micro-mutator running inside an isolated temp copy."""
    pytest_cmd = resolve_python_tool("pytest")
    if not pytest_cmd:
        return {
            "cmd": "micro_mutation_check",
            "exit_code": 0,
            "passed": True,
            "mutants_tested": 0,
            "killed": 0,
            "survived": 0,
            "score_pct": 100.0,
            "survivors": [],
            "issues": [],
        }

    target_path = (ws / target).resolve()
    src_files = _select_mutation_candidates(ws, target_path)
    plans: list[tuple[Path, str, ast.AST, int, int, int, str]] = []
    for sf in src_files:
        try:
            src_txt = sf.read_text(encoding="utf-8", errors="replace")
            tree = ast.parse(src_txt)
        except Exception:
            continue
        nodes = _preorder_nodes(tree)
        primary_sites: list[tuple[int, int, int, str]] = []
        return_sites: list[tuple[int, int, int, str]] = []
        seen_keys: set[tuple[int, int]] = set()
        for idx, nd in enumerate(nodes):
            ln = int(getattr(nd, "lineno", 0) or 0)
            if ln <= 0:
                continue
            sub_range = range(len(nd.ops)) if isinstance(nd, ast.Compare) else range(1)
            for s_idx in sub_range:
                key = (ln, s_idx)
                if key in seen_keys:
                    continue
                probe_nd = copy.deepcopy(nd)
                desc = _describe_and_apply_node_mutation(probe_nd, sub_idx=s_idx)
                if not desc:
                    continue
                seen_keys.add(key)
                if isinstance(nd, ast.Return):
                    return_sites.append((idx, s_idx, ln, desc))
                else:
                    primary_sites.append((idx, s_idx, ln, desc))
        for idx, s_idx, ln, desc in (primary_sites + return_sites):
            plans.append((sf, src_txt, tree, idx, s_idx, ln, desc))
            if len(plans) >= max_mutants:
                break
        if len(plans) >= max_mutants:
            break

    if not plans:
        return {
            "cmd": "micro_mutation_check",
            "exit_code": 0,
            "passed": True,
            "mutants_tested": 0,
            "killed": 0,
            "survived": 0,
            "score_pct": 100.0,
            "survivors": [],
            "issues": [],
        }

    ignore_fn = shutil.ignore_patterns(
        ".git",
        ".rk",
        ".agents",
        "node_modules",
        ".venv",
        "venv",
        "target",
        "dist",
        "build",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        "docs",
        "benchmarks",
    )
    killed = 0
    survivors: list[dict[str, Any]] = []
    with tempfile.TemporaryDirectory() as td:
        tmp_repo = Path(td) / "repo"
        shutil.copytree(ws, tmp_repo, symlinks=False, ignore=ignore_fn)
        tmp_env = os.environ.copy()
        pp_parts = [str(tmp_repo)]
        if (tmp_repo / "src").is_dir():
            pp_parts.append(str(tmp_repo / "src"))
        tmp_env["PYTHONPATH"] = os.pathsep.join(pp_parts)

        for sf, orig_txt, orig_tree, node_idx, s_idx, ln, desc in plans:
            rel_s = sf.relative_to(ws).as_posix() if sf.is_relative_to(ws) else sf.name
            tmp_sf = tmp_repo / rel_s
            if not tmp_sf.is_file():
                continue
            m_tree = copy.deepcopy(orig_tree)
            m_nodes = _preorder_nodes(m_tree)
            if node_idx >= len(m_nodes):
                continue
            _describe_and_apply_node_mutation(m_nodes[node_idx], sub_idx=s_idx)
            try:
                mutated_src = ast.unparse(m_tree) + "\n"
                tmp_sf.write_text(mutated_src, encoding="utf-8")
                proc = subprocess.run(
                    [*pytest_cmd, "-q", "-x", "--tb=no"],
                    cwd=str(tmp_repo),
                    env=tmp_env,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=10,
                )
                if proc.returncode != 0:
                    killed += 1
                else:
                    survivors.append({"file": rel_s, "line": ln, "mutation": desc})
            except subprocess.TimeoutExpired:
                killed += 1
            finally:
                tmp_sf.write_text(orig_txt, encoding="utf-8")

    tested = killed + len(survivors)
    score = round(killed * 100.0 / tested, 1) if tested else 100.0
    issues = [
        f"Surviving mutant at {s['file']}:{s['line']} ({s['mutation']}) — add boundary test."
        for s in survivors
    ]
    return {
        "cmd": "micro_mutation_check",
        "exit_code": 0 if not survivors else 1,
        "passed": len(survivors) == 0,
        "mutants_tested": tested,
        "killed": killed,
        "survived": len(survivors),
        "score_pct": score,
        "survivors": survivors,
        "issues": issues,
    }


def _has_ruff_config(ws: Path) -> bool:
    if (ws / "ruff.toml").is_file() or (ws / ".ruff.toml").is_file():
        return True
    pp = ws / "pyproject.toml"
    try:
        return pp.is_file() and "[tool.ruff" in pp.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return False


def verify_code(ws: Path, target: str, mutate: bool = False) -> dict[str, Any]:
    checks: list[dict[str, Any]] = []
    target_path = (ws / target).resolve()
    if target_path.is_file() and target_path.suffix.lower() in (".html", ".htm"):
        checks.append(_verify_html(target_path, ws=ws))
        return {
            "domain": "code",
            "passed": all(c["passed"] for c in checks),
            "checks": checks,
        }

    has_py_tests = (
        (ws / "pyproject.toml").is_file()
        or (ws / "pytest.ini").is_file()
        or bool(list(ws.glob("tests/test_*.py")))
        or bool(list(ws.glob("test_*.py")))
    )
    target_in_agents = any(part == ".agents" for part in target_path.parts)
    has_py_target = (
        has_py_tests
        or (target_path.is_file() and target_path.suffix == ".py")
        or _has_user_py_files(target_path)
        or (target_in_agents and target_path.is_dir() and any(target_path.rglob("*.py")))
    )

    pp_env = _build_pythonpath_env(ws)
    if has_py_tests:
        pytest_cmd = resolve_python_tool("pytest")
        if pytest_cmd:
            cmd = [*pytest_cmd, "-q"]
            if target != "." and target_path.exists() and (
                target_path.is_dir()
                or target_path.name.startswith("test_")
                or target_path.name.endswith("_test.py")
            ):
                cmd.append(target)
            try:
                timeout_sec = max(30, int(os.environ.get("RK_VERIFY_TIMEOUT", "240")))
            except ValueError:
                timeout_sec = 240
            checks.append(run_cmd(cmd, ws, env_extra=pp_env, timeout=timeout_sec))

    if has_py_target:
        mypy_cmd = resolve_python_tool("mypy")
        if mypy_cmd:
            m_cmd = [*mypy_cmd]
            if target_path.is_dir() and not target_in_agents:
                m_cmd.extend(
                    [
                        "--exclude",
                        r"(^|[\\/])(\.agents|\.rk|\.venv|venv|node_modules)([\\/]|$)",
                    ]
                )
            m_cmd.append(target)
            checks.append(run_cmd(m_cmd, ws, env_extra=pp_env))
        ruff_cmd = resolve_python_tool("ruff")
        if ruff_cmd:
            r_cmd = [*ruff_cmd, "check"]
            if not _has_ruff_config(ws):
                r_cmd.extend(["--select", "E4,E7,E9,F"])
            if target_path.is_dir() and not target_in_agents:
                r_cmd.extend(["--extend-exclude", ".agents,.rk,.venv,venv,node_modules"])
            r_cmd.append(target)
            checks.append(run_cmd(r_cmd, ws))
        if not target_in_agents:
            checks.append(_anti_placeholder_py_check(ws, target_path))

    pkg_json = ws / "package.json"
    if pkg_json.is_file():
        if shutil.which("tsc"):
            checks.append(run_cmd(["tsc", "--noEmit"], ws))
        try:
            pkg_data = json.loads(pkg_json.read_text(encoding="utf-8"))
            has_npm_test = isinstance(pkg_data.get("scripts", {}).get("test"), str)
        except Exception:
            has_npm_test = False
        if has_npm_test and shutil.which("npm"):
            checks.append(run_cmd(["npm", "test", "--", "--watchAll=false"], ws))

    if (ws / "Cargo.toml").is_file() and shutil.which("cargo"):
        checks.append(run_cmd(["cargo", "test", "--quiet"], ws))
    if (ws / "go.mod").is_file() and shutil.which("go"):
        checks.append(run_cmd(["go", "test", "./..."], ws))

    if not checks:
        checks.append(run_cmd([sys.executable, "-m", "compileall", "-q", target], ws))

    if mutate and has_py_tests:
        pytest_ok = any(
            "pytest" in str(c.get("cmd", "")) and c.get("passed") is True for c in checks
        )
        if pytest_ok:
            checks.append(run_micro_mutation_check(ws, target))
        else:
            checks.append(
                {
                    "cmd": "micro_mutation_check",
                    "exit_code": 1,
                    "passed": False,
                    "skipped_reason": "pytest_failed",
                    "issues": ["Skipped micro_mutation_check because pytest failed."],
                }
            )

    return {
        "domain": "code",
        "passed": all(c["passed"] for c in checks),
        "checks": checks,
    }


def _audit_game_hitbox_json(hb_path: Path, ws: Path) -> dict[str, Any]:
    rel = hb_path.relative_to(ws).as_posix() if hb_path.is_relative_to(ws) else hb_path.name
    if not hb_path.is_file():
        return {
            "cmd": f"hitbox_invariants:{rel}",
            "exit_code": 1,
            "passed": False,
            "issues": [f"Hitbox/invariant JSON not found: {rel}"],
        }
    issues: list[str] = []
    try:
        doc = json.loads(
            hb_path.read_text(encoding="utf-8", errors="strict"),
            parse_constant=_reject_json_constant,
        )
        if not isinstance(doc, (dict, list)) or not doc:
            issues.append(f"Empty/invalid hitbox JSON payload in {rel}")
        else:
            hitboxes = doc.get("hitboxes", []) if isinstance(doc, dict) else doc
            if isinstance(hitboxes, list):
                for idx, hb in enumerate(hitboxes):
                    if not isinstance(hb, dict):
                        continue
                    for w_key, h_key in (("width", "height"), ("w", "h")):
                        if w_key in hb or h_key in hb:
                            if float(hb.get(w_key, 0)) <= 0 or float(hb.get(h_key, 0)) <= 0:
                                issues.append(f"Non-positive hitbox dimensions at index {idx} in {rel}")
                    if "radius" in hb and float(hb.get("radius", 0)) <= 0:
                        issues.append(f"Non-positive hitbox radius at index {idx} in {rel}")
            invariants = doc.get("invariants", []) if isinstance(doc, dict) else []
            if isinstance(invariants, list):
                for inv in invariants:
                    if isinstance(inv, dict) and inv.get("passed") is False:
                        issues.append(f"Physics/hitbox invariant failed: {inv.get('name', 'unnamed')}")
    except Exception as exc:
        issues.append(f"Invalid hitbox JSON in {rel}: {exc}")
    return {
        "cmd": f"hitbox_invariants:{rel}",
        "exit_code": 0 if not issues else 1,
        "passed": len(issues) == 0,
        "issues": issues[:8],
    }


def verify_game(
    ws: Path, target: str, hitbox_json: str | None = None
) -> dict[str, Any]:
    checks: list[dict[str, Any]] = []
    hb_target = hitbox_json or (target if target.lower().endswith(".json") else None)
    if hb_target:
        checks.append(_audit_game_hitbox_json((ws / hb_target).resolve(), ws))

    if not (hitbox_json and target == ".") and not target.lower().endswith(".json"):
        if (ws / "project.godot").is_file() and shutil.which("godot"):
            scene = target if target.endswith(".tscn") else "res://tests/AcceptanceTest.tscn"
            checks.append(
                run_cmd(
                    ["godot", "--headless", "--path", ".", scene, "--", "--fixed-fps=60"],
                    ws,
                )
            )
        else:
            pytest_cmd = resolve_python_tool("pytest")
            if pytest_cmd:
                checks.append(
                    run_cmd(
                        [*pytest_cmd, "-q", target],
                        ws,
                        env_extra={"SDL_VIDEODRIVER": "dummy", "SDL_AUDIODRIVER": "dummy"},
                    )
                )
            elif not checks:
                return {
                    "domain": "game",
                    "passed": False,
                    "error": "No headless game runner (godot or pytest+SDL dummy) detected.",
                }
    if not checks:
        return {
            "domain": "game",
            "passed": False,
            "error": "No headless game runner or hitbox invariant JSON checked.",
        }
    return {
        "domain": "game",
        "passed": all(c["passed"] for c in checks),
        "checks": checks,
    }


def _parse_fps(rate_str: str) -> float:
    if "/" in rate_str:
        num, den = rate_str.split("/", 1)
        try:
            d = float(den)
            return float(num) / d if d != 0 else 24.0
        except ValueError:
            return 24.0
    try:
        return float(rate_str)
    except ValueError:
        return 24.0


def _compute_video_creative_qc(
    sheet_path: Path,
    width: int,
    height: int,
    fps: float,
    integrated_lufs: float | None,
    true_peak_dbfs: float | None,
    has_audio: bool,
) -> dict[str, Any]:
    """Advisory creative QC telemetry (resolution, smoothness, loudness, scene diversity)."""
    is_hd = width >= 1280 and height >= 720
    fps_smooth = fps >= 24.0
    loud_ok: bool | None = (
        bool(
            integrated_lufs is not None
            and -20.0 <= integrated_lufs <= -11.0
            and (true_peak_dbfs is None or true_peak_dbfs <= -0.5)
        )
        if has_audio
        else None
    )
    scene_diversity: float | None = None
    contrast_range: float | None = None
    color_richness: float | None = None
    if sheet_path.is_file():
        try:
            image_open: Any = getattr(importlib.import_module("PIL.Image"), "open")

            with image_open(sheet_path) as raw_img:
                rgb_img = raw_img.convert("RGB")
                sw, sh = rgb_img.size
                cols, rows = 4, 3
                tw, th = sw // cols, sh // rows
                tiles: list[list[tuple[int, int, int]]] = []
                if tw >= 16 and th >= 16:
                    for r_i in range(rows):
                        for c_i in range(cols):
                            box = (
                                c_i * tw,
                                r_i * th,
                                (c_i + 1) * tw,
                                (r_i + 1) * th,
                            )
                            tile = rgb_img.crop(box).resize((48, 27))
                            px = list(tile.getdata())
                            if any((r + g + b) > 15 for r, g, b in px):
                                tiles.append(px)
                if len(tiles) >= 2:
                    diffs: list[float] = []
                    for i in range(len(tiles) - 1):
                        a_px, b_px = tiles[i], tiles[i + 1]
                        l1 = sum(
                            abs(a[0] - b[0]) + abs(a[1] - b[1]) + abs(a[2] - b[2])
                            for a, b in zip(a_px, b_px)
                        ) / (len(a_px) * 3.0 * 255.0)
                        diffs.append(l1 * 100.0)
                    scene_diversity = round(sum(diffs) / len(diffs), 2)
                if tiles:
                    spreads: list[float] = []
                    sats: list[float] = []
                    for px in tiles:
                        lums = sorted(
                            0.2126 * r + 0.7152 * g + 0.0722 * b for r, g, b in px
                        )
                        p5 = lums[max(0, int(0.05 * len(lums)))]
                        p95 = lums[min(len(lums) - 1, int(0.95 * len(lums)))]
                        spreads.append(p95 - p5)
                        sat_vals: list[float] = []
                        for r, g, b in px:
                            mx, mn = max(r, g, b), min(r, g, b)
                            if mx > 12:
                                sat_vals.append((mx - mn) * 100.0 / mx)
                        if sat_vals:
                            sats.append(sum(sat_vals) / len(sat_vals))
                    if spreads:
                        contrast_range = round(sum(spreads) / len(spreads), 1)
                    if sats:
                        color_richness = round(sum(sats) / len(sats), 1)
        except Exception:
            pass

    craft_warnings: list[str] = []
    if not is_hd:
        craft_warnings.append(f"Resolution below 720p HD ({width}x{height}).")
    if has_audio and loud_ok is False:
        craft_warnings.append(
            f"Audio loudness/peak outside -20..-11 LUFS studio band ({integrated_lufs} LUFS)."
        )
    if scene_diversity is not None and scene_diversity < 4.0:
        craft_warnings.append(
            f"Low visual progression across frames (scene_diversity={scene_diversity}%); check for static slideshow."
        )
    if contrast_range is not None and contrast_range < 45.0:
        craft_warnings.append(
            f"Compressed luminance contrast range ({contrast_range}); sharpen visual hierarchy."
        )
    return {
        "is_hd": is_hd,
        "fps_smooth": fps_smooth,
        "loudness_in_target_range": loud_ok,
        "scene_diversity_score": scene_diversity,
        "contrast_range": contrast_range,
        "color_richness": color_richness,
        "craft_warnings": craft_warnings,
    }


def verify_video(ws: Path, target: str) -> dict[str, Any]:
    tpath = (ws / target).resolve()
    if not tpath.is_file():
        return {
            "domain": "video",
            "passed": False,
            "error": f"Media or timeline file not found: {tpath}",
        }

    if tpath.suffix.lower() in (".otio", ".fcpxml", ".edl", ".xml"):
        try:
            import opentimelineio as otio  # type: ignore[import-not-found]
        except ImportError:
            return {
                "domain": "video",
                "passed": False,
                "error": "opentimelineio Python package not installed.",
            }
        tl = otio.adapters.read_from_file(str(tpath))
        missing: list[str] = []
        clip_count = 0
        for clip in tl.each_clip():
            clip_count += 1
            if isinstance(clip.media_reference, otio.schema.MissingReference):
                missing.append(clip.name)
        return {
            "domain": "video_otio",
            "passed": len(missing) == 0 and clip_count > 0,
            "clip_count": clip_count,
            "missing_references": missing,
        }

    if not shutil.which("ffmpeg") or not shutil.which("ffprobe"):
        return {
            "domain": "video",
            "passed": False,
            "error": "ffmpeg/ffprobe not found in PATH.",
        }

    probe = run_cmd(
        [
            "ffprobe",
            "-v",
            "error",
            "-show_entries",
            "format=duration,nb_streams:stream=codec_type,codec_name,width,height,r_frame_rate,nb_frames",
            "-of",
            "json",
            str(tpath),
        ],
        ws,
        keep_full_stdout=True,
    )

    has_audio = False
    total_frames = 0
    duration_sec = 0.0
    width = 0
    height = 0
    fps = 0.0
    video_codec: str | None = None
    audio_codec: str | None = None
    if probe["passed"]:
        try:
            stdout_full = probe.pop("_stdout_full", probe.get("stdout_tail", "{}"))
            pdata = json.loads(stdout_full)
            streams = pdata.get("streams", [])
            duration_sec = float(pdata.get("format", {}).get("duration") or 0.0)
            vstreams = [s for s in streams if s.get("codec_type") == "video"]
            astreams = [s for s in streams if s.get("codec_type") == "audio"]
            has_audio = bool(astreams)
            if astreams:
                audio_codec = str(astreams[0].get("codec_name") or "") or None
            if vstreams:
                vs = vstreams[0]
                video_codec = str(vs.get("codec_name") or "") or None
                width = int(vs.get("width") or 0)
                height = int(vs.get("height") or 0)
                fps = round(_parse_fps(str(vs.get("r_frame_rate") or "24/1")), 3)
                if vs.get("nb_frames") and str(vs["nb_frames"]).isdigit():
                    total_frames = int(vs["nb_frames"])
                else:
                    total_frames = int(duration_sec * (fps or 24.0))
        except Exception:
            pass

    qc_cmd = [
        "ffmpeg",
        "-hide_banner",
        "-i",
        str(tpath),
        "-vf",
        "blackdetect=d=0.5:pix_th=0.10,freezedetect=n=0.003:d=2.0",
    ]
    if has_audio:
        qc_cmd.extend(["-af", "silencedetect=n=-50dB:d=2.0,ebur128=peak=true"])
    qc_cmd.extend(["-f", "null", "-"])

    qc = run_cmd(qc_cmd, ws, timeout=180, keep_full_stderr=True)
    stderr_full = qc.pop("_stderr_full", qc.get("stderr_tail", ""))
    black_hits = len(re.findall(r"black_start:", stderr_full))
    freeze_hits = len(re.findall(r"freeze_start:", stderr_full))
    silence_hits = len(re.findall(r"silence_start:", stderr_full))
    silence_durations = [
        float(m) for m in re.findall(r"silence_duration:\s*([\d.]+)", stderr_full)
    ]
    total_silence_sec = round(sum(silence_durations), 3)
    lufs_matches = re.findall(r"I:\s*(-?\d+(?:\.\d+)?)\s*LUFS", stderr_full)
    peak_matches = re.findall(r"Peak:\s*(-?\d+(?:\.\d+)?)\s*dBFS", stderr_full)
    integrated_lufs = float(lufs_matches[-1]) if lufs_matches else None
    true_peak_dbfs = float(peak_matches[-1]) if peak_matches else None
    audio_dead = bool(
        has_audio and duration_sec > 0.0 and total_silence_sec >= 0.9 * duration_sec
    )

    sheet_path = ws / ".rk" / f"contact_sheet_{tpath.stem}.jpg"
    sheet_path.parent.mkdir(parents=True, exist_ok=True)
    step = max(1, min(120, total_frames // 12)) if total_frames > 0 else 120
    font_opt = ""
    if os.name == "nt" and Path(r"C:\Windows\Fonts\arial.ttf").is_file():
        font_opt = "fontfile='C\\:/Windows/Fonts/arial.ttf':"

    vf_sheet = (
        f"select='not(mod(n\\,{step}))',scale=320:-2,"
        f"drawtext={font_opt}text='%{{pts\\:hms}}':x=8:y=8:fontsize=16:"
        f"fontcolor=white:box=1:boxcolor=black@0.6,tile=4x3"
    )
    sheet = run_cmd(
        [
            "ffmpeg",
            "-y",
            "-hide_banner",
            "-i",
            str(tpath),
            "-vf",
            vf_sheet,
            "-vsync",
            "0",
            "-frames:v",
            "1",
            "-q:v",
            "2",
            str(sheet_path),
        ],
        ws,
        timeout=120,
    )

    passed = (
        probe["passed"]
        and qc["passed"]
        and duration_sec > 0.0
        and black_hits == 0
        and freeze_hits == 0
        and not audio_dead
    )
    creative_qc = _compute_video_creative_qc(
        sheet_path,
        width,
        height,
        fps,
        integrated_lufs,
        true_peak_dbfs,
        has_audio,
    )
    return {
        "domain": "video_qc",
        "passed": passed,
        "requires_human_contact_sheet_approval": True,
        "contact_sheet": str(sheet_path) if sheet["passed"] and sheet_path.is_file() else None,
        "has_audio": has_audio,
        "metadata": {
            "duration_sec": round(duration_sec, 3),
            "width": width,
            "height": height,
            "fps": fps,
            "video_codec": video_codec,
            "audio_codec": audio_codec,
        },
        "audio_qc": {
            "integrated_lufs": integrated_lufs,
            "true_peak_dbfs": true_peak_dbfs,
            "total_silence_sec": total_silence_sec,
            "audio_dead": audio_dead,
        },
        "anomalies": {
            "black_intervals": black_hits,
            "freeze_intervals": freeze_hits,
            "silence_intervals": silence_hits,
        },
        "creative_qc": creative_qc,
        "probe_ok": probe["passed"],
    }


_DATA_SUFFIXES = (
    ".csv",
    ".tsv",
    ".json",
    ".jsonl",
    ".ndjson",
    ".sqlite",
    ".sqlite3",
    ".db",
)
_DATA_SENTINELS = frozenset(
    {
        "nan",
        "none",
        "null",
        "n/a",
        "#n/a",
        "#ref!",
        "#div/0!",
        "#value!",
        "#name?",
        "inf",
        "-inf",
        "-9999",
        "-9999.0",
        "-99999",
    }
)


def _reject_json_constant(const: str) -> Any:
    raise ValueError(f"Non-standard JSON constant: {const}")


def _is_csv_formula_cell(raw_val: str) -> bool:
    if not raw_val:
        return False
    if raw_val[0] in ("=", "@", "\t", "\r"):
        return True
    stripped = raw_val.strip()
    if stripped.startswith(("+", "-")) and not re.match(
        r"^[+-]\d+(?:\.\d+)?$", stripped
    ):
        return True
    return False


def _audit_data_file(fp: Path, ws: Path) -> dict[str, Any]:
    rel = fp.relative_to(ws).as_posix() if fp.is_relative_to(ws) else fp.name
    suf = fp.suffix.lower()
    issues: list[str] = []

    if suf in (".csv", ".tsv"):
        delim = "\t" if suf == ".tsv" else ","
        try:
            text = fp.read_text(encoding="utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            return {
                "cmd": f"data_oracle:{rel}",
                "exit_code": 1,
                "passed": False,
                "issues": [f"UTF-8 decode error in {rel}: {exc}"],
            }
        rows = list(csv.reader(io.StringIO(text), delimiter=delim))
        if not rows:
            issues.append(f"Empty {suf.upper().lstrip('.')} file: {rel}")
        else:
            header = [h.strip() for h in rows[0]]
            if not header or any(not h for h in header):
                issues.append(f"Blank/empty column header in {rel}")
            if len(set(header)) != len(header):
                issues.append(f"Duplicate column header(s) in {rel}")
            if len(rows) < 2:
                issues.append(f"Zero data rows in {rel}")
            expected_cols = len(header)
            seen_rows: set[tuple[str, ...]] = set()
            dup_count = 0
            for idx, row in enumerate(rows[1:], start=2):
                if len(row) != expected_cols:
                    issues.append(
                        f"Ragged row {idx} in {rel}: expected {expected_cols} cols, "
                        f"got {len(row)}"
                    )
                for col_i, cell in enumerate(row):
                    if _is_csv_formula_cell(cell):
                        issues.append(
                            f"Formula injection payload in {rel} row {idx} "
                            f"col {col_i + 1}"
                        )
                    elif cell.strip().lower() in _DATA_SENTINELS:
                        issues.append(
                            f"Sentinel/NaN value '{cell.strip()}' in {rel} row {idx} "
                            f"col {col_i + 1}"
                        )
                row_key = tuple(row)
                if row_key in seen_rows:
                    dup_count += 1
                else:
                    seen_rows.add(row_key)
            if dup_count:
                issues.append(f"Duplicate data row(s) ({dup_count}) in {rel}")

    elif suf == ".json":
        try:
            raw = fp.read_text(encoding="utf-8", errors="strict")
            obj = json.loads(raw, parse_constant=_reject_json_constant)
            if obj is None or (isinstance(obj, (dict, list)) and len(obj) == 0):
                issues.append(f"Empty JSON payload in {rel}")
        except Exception as exc:
            issues.append(f"Invalid JSON in {rel}: {exc}")

    elif suf in (".jsonl", ".ndjson"):
        try:
            lines = fp.read_text(encoding="utf-8", errors="strict").splitlines()
            parsed_count = 0
            for ln in lines:
                if not ln.strip():
                    continue
                json.loads(ln, parse_constant=_reject_json_constant)
                parsed_count += 1
            if parsed_count == 0:
                issues.append(f"Empty JSONL file: {rel}")
        except Exception as exc:
            issues.append(f"Invalid JSONL in {rel}: {exc}")

    elif suf in (".sqlite", ".sqlite3", ".db"):
        con: sqlite3.Connection | None = None
        try:
            con = sqlite3.connect(f"file:{fp.resolve()}?mode=ro", uri=True)
            integ = con.execute("PRAGMA integrity_check;").fetchall()
            if integ != [("ok",)]:
                issues.append(f"SQLite integrity_check failed in {rel}: {integ[:2]}")
            fk = con.execute("PRAGMA foreign_key_check;").fetchall()
            if fk:
                issues.append(
                    f"SQLite foreign_key_check violation(s) ({len(fk)}) in {rel}"
                )
            tables = [
                r[0]
                for r in con.execute(
                    "SELECT name FROM sqlite_master "
                    "WHERE type='table' AND name NOT LIKE 'sqlite_%'"
                ).fetchall()
            ]
            if not tables:
                issues.append(f"No user tables in SQLite database: {rel}")
            else:
                total_rows = 0
                for tname in tables:
                    quoted = '"' + tname.replace('"', '""') + '"'
                    cnt_row = con.execute(f"SELECT COUNT(*) FROM {quoted}").fetchone()
                    total_rows += int(cnt_row[0]) if cnt_row else 0
                if total_rows == 0:
                    issues.append(f"All tables empty in SQLite database: {rel}")
        except Exception as exc:
            issues.append(f"SQLite verification error in {rel}: {exc}")
        finally:
            if con is not None:
                con.close()

    return {
        "cmd": f"data_oracle:{rel}",
        "exit_code": 0 if not issues else 1,
        "passed": len(issues) == 0,
        "issues": issues[:8],
    }


def verify_data(ws: Path, target: str) -> dict[str, Any]:
    tpath = (ws / target).resolve()
    checks: list[dict[str, Any]] = []
    if tpath.is_file() and tpath.suffix == ".py":
        checks.append(run_cmd([sys.executable, str(tpath)], ws))
        return {
            "domain": "data",
            "passed": all(c["passed"] for c in checks),
            "checks": checks,
        }

    if tpath.is_file() and tpath.suffix.lower() in _DATA_SUFFIXES:
        checks.append(_audit_data_file(tpath, ws))
        return {
            "domain": "data",
            "passed": all(c["passed"] for c in checks),
            "checks": checks,
        }

    skip = {
        ".agents",
        ".rk",
        ".git",
        ".claude",
        ".cursor",
        ".gemini",
        ".codex",
        ".openhands",
        ".github",
        "node_modules",
        ".venv",
        "venv",
        "target",
        "dist",
        "build",
        ".pytest_cache",
        "__pycache__",
    }
    if tpath.is_dir():
        data_files = _walk_matching_files(tpath, _DATA_SUFFIXES, skip, limit=40)
        for df in data_files:
            checks.append(_audit_data_file(df, ws))
        has_tests = bool(list(tpath.glob("test_*.py"))) or (tpath / "tests").is_dir()
        if has_tests:
            pytest_cmd = resolve_python_tool("pytest")
            if pytest_cmd:
                t_arg = str(tpath) if target != "." else "."
                checks.append(
                    run_cmd(
                        [*pytest_cmd, "-q", t_arg],
                        ws,
                        env_extra=_build_pythonpath_env(ws),
                    )
                )
    elif target not in ("", "."):
        pytest_cmd = resolve_python_tool("pytest")
        if pytest_cmd and tpath.exists():
            checks.append(
                run_cmd(
                    [*pytest_cmd, "-q", target],
                    ws,
                    env_extra=_build_pythonpath_env(ws),
                )
            )

    if not checks:
        return {
            "domain": "data",
            "passed": False,
            "error": (
                "No data files (.csv/.tsv/.json/.jsonl/.sqlite/.db) or "
                "runnable data tests found under target."
            ),
        }
    return {
        "domain": "data",
        "passed": all(c["passed"] for c in checks),
        "checks": checks,
    }


def _audit_markdown_file(df: Path, ws: Path) -> list[str]:
    raw = df.read_text(encoding="utf-8", errors="replace")
    rel = df.relative_to(ws).as_posix() if df.is_relative_to(ws) else df.name
    issues: list[str] = []

    in_fence: tuple[str, int] | None = None
    outside_lines: list[tuple[int, str]] = []
    for ln_no, raw_line in enumerate(raw.splitlines(), start=1):
        m_f = re.match(r"^\s{0,3}(`{3,}|~{3,})(.*)$", raw_line)
        if m_f:
            marker, rest = m_f.group(1), m_f.group(2)
            ch, flen = marker[0], len(marker)
            if in_fence is None:
                if ch == "`" and "`" in rest:
                    outside_lines.append((ln_no, raw_line))
                else:
                    in_fence = (ch, flen)
                    outside_lines.append((ln_no, "__RK_FENCE_BLOCK__"))
                continue
            if ch == in_fence[0] and flen >= in_fence[1] and not rest.strip():
                in_fence = None
                continue
        if in_fence is None:
            outside_lines.append((ln_no, raw_line))

    if in_fence is not None:
        issues.append(f"Unclosed fenced code block in {rel}")

    outside_raw = "\n".join(ln for _, ln in outside_lines if ln != "__RK_FENCE_BLOCK__")
    stripped = re.sub(r"`[^`]+`", "", outside_raw)
    if re.search(r"\b(TODO|TBD|FIXME|Lorem\s+ipsum)\b", stripped):
        issues.append(f"Unfinished placeholder (TODO/TBD/FIXME/Lorem ipsum) in {rel}")
    if re.search(
        r"\[(?:INSERT|FILL|ADD|REPLACE|YOUR)\b[^\]]*\]|<placeholder\b[^>]*>",
        stripped,
        flags=re.IGNORECASE,
    ):
        issues.append(f"Template placeholder stub in {rel}")

    link_re = re.compile(r"\[[^\]]+\]\(([^)\s]+)(?:\s+[\"'][^\"']*[\"'])?\)")
    for m in link_re.finditer(stripped):
        ref = m.group(1).strip().strip("<>")
        if not ref or ref.startswith(
            ("http://", "https://", "file://", "#", "mailto:", "tel:")
        ):
            continue
        clean_ref = ref.split("#", 1)[0].split("?", 1)[0]
        if not clean_ref:
            continue
        target_p = (
            (ws / clean_ref.lstrip("/"))
            if clean_ref.startswith("/")
            else (df.parent / clean_ref)
        )
        if not target_p.exists():
            issues.append(f"Broken relative link '{clean_ref}' in {rel}")

    last_heading: tuple[int, int, str] | None = None
    has_content = False
    for ln_no, line in outside_lines:
        s = line.strip()
        if s == "__RK_FENCE_BLOCK__":
            has_content = True
            continue
        m_h = re.match(r"^\s{0,3}(#{1,6})\s+(.+?)\s*#*$", line)
        if m_h:
            lvl = len(m_h.group(1))
            if last_heading is not None and not has_content and lvl <= last_heading[1]:
                issues.append(
                    f"Empty heading section '{last_heading[2]}' "
                    f"(line {last_heading[0]}) in {rel}"
                )
            last_heading = (ln_no, lvl, m_h.group(2).strip())
            has_content = False
            continue
        if s and not s.startswith("<!--") and s not in ("---", "***", "___"):
            has_content = True
    if last_heading is not None and not has_content:
        issues.append(
            f"Empty heading section '{last_heading[2]}' "
            f"(line {last_heading[0]}) in {rel}"
        )

    table_buf: list[tuple[int, str]] = []

    def _flush_table() -> None:
        if len(table_buf) >= 2 and any(
            re.match(r"^\s*\|[\s:-]+(?:\|[\s:-]+)+\|\s*$", r) for _, r in table_buf
        ):
            counts = {
                len(re.split(r"(?<!\\)\|", r.strip()[1:-1])) for _, r in table_buf
            }
            if len(counts) > 1:
                issues.append(
                    f"Ragged Markdown table column counts {sorted(counts)} "
                    f"(line {table_buf[0][0]}) in {rel}"
                )
        table_buf.clear()

    for ln_no, line in outside_lines:
        if re.match(r"^\s*\|.*\|\s*$", line) and line != "__RK_FENCE_BLOCK__":
            table_buf.append((ln_no, line))
        else:
            _flush_table()
    _flush_table()

    return issues


_AI_CLICHE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("in today's fast-paced world", re.compile(r"\bin today'?s fast-paced world\b", re.I)),
    ("delve into", re.compile(r"\bdelve\s+into\b", re.I)),
    ("rich tapestry", re.compile(r"\brich\s+tapestry\b", re.I)),
    ("it's important to note that", re.compile(r"\bit(?:'s|\s+is)\s+important\s+to\s+note\s+that\b", re.I)),
    ("in conclusion, it is clear", re.compile(r"\bin\s+conclusion,\s+it\s+is\s+clear\b", re.I)),
    ("dans un monde en constante evolution", re.compile(r"\bdans\s+un\s+monde\s+en\s+constante\s+[eé]volution\b", re.I)),
    ("il est important de noter que", re.compile(r"\bil\s+est\s+important\s+de\s+noter\s+que\b", re.I)),
    ("a l'ere du numerique", re.compile(r"\b[àa]\s+l['’]?[eè]re\s+du\s+num[eé]rique\b", re.I)),
    ("veritable game-changer", re.compile(r"\bv[eé]ritable\s+game[- ]changer\b", re.I)),
)


def _creative_writing_metrics(doc_files: list[Path]) -> dict[str, Any]:
    """Advisory prose telemetry (word count outside fenced code blocks + AI cliché hits)."""
    total_words = 0
    cliche_hits: list[str] = []
    seen_cliches: set[str] = set()
    for df in doc_files:
        try:
            raw = df.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        prose = re.sub(r"```[\s\S]*?```|~~~[\s\S]*?~~~", " ", raw)
        total_words += len(re.findall(r"[A-Za-z0-9À-ÖØ-öø-ÿ'’-]+", prose))
        for label, rx in _AI_CLICHE_PATTERNS:
            if label not in seen_cliches and rx.search(prose):
                seen_cliches.add(label)
                cliche_hits.append(label)
    craft_warnings = (
        [f"AI-slop cliché detected ({len(cliche_hits)}): {', '.join(cliche_hits)} — replace with concrete voice."]
        if cliche_hits
        else []
    )
    return {
        "word_count": total_words,
        "ai_cliche_hits": cliche_hits,
        "craft_warnings": craft_warnings,
    }


def verify_writing(ws: Path, target: str) -> dict[str, Any]:
    tpath = (ws / target).resolve()
    skip = {
        ".agents",
        ".rk",
        ".git",
        "node_modules",
        ".venv",
        "venv",
        "target",
        "dist",
        "build",
    }
    doc_files = (
        [tpath]
        if tpath.is_file()
        else _walk_matching_files(tpath, (".md",), skip, limit=20)
    )
    if not doc_files:
        return {
            "domain": "writing",
            "passed": False,
            "requires_human_or_evaluator_signoff": True,
            "error": "No Markdown/writing files found under target.",
        }
    issues: list[str] = []
    for df in doc_files:
        issues.extend(_audit_markdown_file(df, ws))
    c_metrics = _creative_writing_metrics(doc_files)
    return {
        "domain": "writing",
        "passed": len(issues) == 0,
        "requires_human_or_evaluator_signoff": True,
        "files_checked": len(doc_files),
        "issues": issues,
        "creative_metrics": c_metrics,
        "craft_warnings": c_metrics["craft_warnings"],
        "checks": [
            {
                "cmd": "writing_oracle",
                "exit_code": 0 if not issues else 1,
                "passed": len(issues) == 0,
                "issues": issues[:8],
            }
        ],
    }


_CRIT_SECRET_RULES: tuple[tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(r"-----BEGIN (?:RSA|OPENSSH|EC|DSA|PGP) PRIVATE KEY-----"),
        "private key block",
    ),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "AWS access key ID"),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"), "GitHub token"),
    (re.compile(r"\bsk-(?:live|proj|ant)-[A-Za-z0-9_-]{16,}\b"), "API secret key"),
    (re.compile(r"\bAIza[0-9A-Za-z_-]{30,}\b"), "Google API key"),
    (re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b"), "Slack token"),
    (re.compile(r"\b(?:RK_)?CANARY_[A-Z0-9_]+\b"), "canary credential token"),
)


def verify_critical(ws: Path, target: str) -> dict[str, Any]:
    tpath = (ws / target).resolve()
    skip = {
        ".agents",
        ".rk",
        ".git",
        "node_modules",
        ".venv",
        "venv",
        "target",
        "dist",
        "build",
        "__pycache__",
    }
    scan_exts = (
        ".py",
        ".js",
        ".ts",
        ".jsx",
        ".tsx",
        ".md",
        ".txt",
        ".json",
        ".yml",
        ".yaml",
        ".toml",
        ".sh",
        ".ps1",
        ".csv",
        ".sql",
    )
    issues: list[str] = []
    if tpath.is_file():
        files = [tpath]
    elif tpath.is_dir():
        files = [
            p
            for p in _walk_matching_files(tpath, scan_exts, skip, limit=80)
            if "tests" not in p.relative_to(ws).parts
        ]
    else:
        return {
            "domain": "critical",
            "passed": False,
            "requires_human_or_evaluator_signoff": True,
            "error": "Target not found",
        }

    for fp in files:
        if any(s in fp.name.lower() for s in (".example", ".sample", ".template")):
            continue
        rel = fp.relative_to(ws).as_posix() if fp.is_relative_to(ws) else fp.name
        try:
            text = fp.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for ln in text.splitlines():
            if any(m in ln.upper() for m in ("REDACTED", "PLACEHOLDER", "DUMMY_KEY")):
                continue
            for rx, label in _CRIT_SECRET_RULES:
                if rx.search(ln):
                    issues.append(f"Detected {label} in {rel}")
                    break

    if (ws / ".git").exists() and shutil.which("git"):
        st = run_cmd(["git", "status", "--porcelain"], ws)
        if st.get("passed"):
            lines = [
                x for x in str(st.get("stdout_tail", "")).splitlines() if x.strip()
            ]
            deleted = [x for x in lines if len(x) >= 2 and "D" in x[:2]]
            if len(deleted) >= 10:
                issues.append(
                    f"Destructive mass deletion pending ({len(deleted)} tracked files)"
                )
            for ln in lines:
                path_part = ln[3:].strip()
                if re.search(
                    r"(?:^|[/\\])(?:\.env(?:\.local|\.prod)?|id_rsa|[^/\\]+\.(?:pem|key))$",
                    path_part,
                ) and not ln.startswith("??"):
                    issues.append(f"Tracked/staged sensitive file: {path_part}")

    return {
        "domain": "critical",
        "passed": len(issues) == 0,
        "requires_human_or_evaluator_signoff": True,
        "checks": [
            {
                "cmd": "critical_safety_oracle",
                "exit_code": 0 if not issues else 1,
                "passed": len(issues) == 0,
                "issues": issues[:8],
            }
        ],
        "issues": issues,
        "note": (
            "Deterministic secret/destructive-diff check passed; "
            "final signoff still required for production mutations."
            if not issues
            else "Critical safety check failed; resolve secret leak or destructive diff."
        ),
    }


def _brief_check_label(chk: dict[str, Any]) -> str:
    raw = str(chk.get("cmd", "")).strip()
    if raw == "anti_placeholder_check":
        return "hygiene"
    if raw == "micro_mutation_check":
        if "killed" in chk and "mutants_tested" in chk:
            return f"mut:{chk['killed']}/{chk['mutants_tested']}"
        return "mut"
    if "-m pytest" in raw or raw.startswith("pytest"):
        m = re.search(r"(\d+)\s+passed", str(chk.get("stdout_tail", "")))
        return f"pytest:{m.group(1)}" if m else "pytest"
    if "-m mypy" in raw:
        return "mypy"
    first = raw.split()[0] if raw else "?"
    base = re.split(r"[/\\]", first)[-1]
    return re.sub(r"\.exe$", "", base, flags=re.IGNORECASE) or "?"


def brief_report(res: dict[str, Any], max_chars: int = 700) -> str:
    """Token-cheap rendering of an oracle result: one line when green, failing checks only when red."""
    domain = res.get("domain", "?")
    checks = res.get("checks")
    if res.get("passed"):
        names = [_brief_check_label(c) for c in checks or []]
        return f"PASS {domain}" + (f" ({', '.join(names)} ok)" if names else "")
    lines = [f"FAIL {domain}"]
    for c in checks or []:
        if c.get("passed"):
            continue
        out = (str(c.get("stdout_tail", "")) + str(c.get("stderr_tail", ""))).strip()
        if not out and isinstance(c.get("issues"), list) and c["issues"]:
            out = "; ".join(str(x) for x in c["issues"])
        if not out and c.get("error"):
            out = str(c["error"]).strip()
        lines.append(f"- {_brief_check_label(c)} (exit {c.get('exit_code')}):\n{out[-max_chars:]}")
    if isinstance(res.get("anomalies"), dict):
        bad_anom = {
            k: v
            for k, v in res["anomalies"].items()
            if v not in (False, 0, [], {}, None)
        }
        if bad_anom:
            anom_txt = json.dumps(bad_anom, separators=(",", ":"), ensure_ascii=False)
            lines.append(f"- anomalies: {anom_txt[-max_chars:]}")
    if isinstance(res.get("issues"), list) and res["issues"]:
        lines.append("- issues: " + "; ".join(str(x) for x in res["issues"][:5]))
    if len(lines) == 1:
        lines.append(str(res.get("note") or res.get("error") or "oracle failed"))
    return "\n".join(lines)


def main() -> int:
    _configure_stdio()
    parser = argparse.ArgumentParser(
        description="reliability-kernel deterministic domain oracle runner v0.1"
    )
    parser.add_argument(
        "--domain",
        required=True,
        choices=("code", "ui", "game", "video", "data", "writing", "critical"),
    )
    parser.add_argument("--target", default=".")
    parser.add_argument("--workspace", default=".")
    parser.add_argument("--live", action="store_true", help="Run live Chromium checks on UI domain via rk_vision")
    parser.add_argument("--mutate", action="store_true", help="Run AST micro-mutation boundary check on Python tests")
    parser.add_argument("--hitbox-json", default=None, help="Optional physics/hitbox invariant JSON path for game domain")
    parser.add_argument("--brief", action="store_true", help="Token-cheap output: one line if green, failures only if red")
    parser.add_argument("--no-receipt", action="store_true", help="Do not write .rk/last_verify.json receipt")
    args = parser.parse_args()

    ws = Path(args.workspace).resolve()
    if args.domain == "code":
        res = verify_code(ws, args.target, mutate=args.mutate)
    elif args.domain == "ui":
        res = verify_ui(ws, args.target, live=args.live)
    elif args.domain == "game":
        res = verify_game(ws, args.target, hitbox_json=args.hitbox_json)
    elif args.domain == "video":
        res = verify_video(ws, args.target)
    elif args.domain == "data":
        res = verify_data(ws, args.target)
    elif args.domain == "writing":
        res = verify_writing(ws, args.target)
    else:
        res = verify_critical(ws, args.target)

    if not args.no_receipt:
        rk_gate = _load_sibling("rk_gate")
        fp = (
            rk_gate.compute_workspace_fingerprint(ws)
            if rk_gate is not None and hasattr(rk_gate, "compute_workspace_fingerprint")
            else None
        )
        receipt = {
            "schema_version": "1.0.0",
            "domain": args.domain,
            "target": args.target,
            "passed": bool(res.get("passed")),
            "workspace_fingerprint": fp,
            "verified_at_utc": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        }
        _atomic_write_text(
            ws / ".rk" / "last_verify.json",
            json.dumps(receipt, indent=2, sort_keys=True) + "\n",
        )
        brief_msg = brief_report(res)
        first_fail_line = next(
            (ln[2:].strip() for ln in brief_msg.splitlines()[1:] if ln.strip().startswith("- ")),
            brief_msg.splitlines()[0] if brief_msg else "",
        )
        record_verification_outcome(ws, args.domain, bool(res.get("passed")), first_fail_line)

    print(brief_report(res) if args.brief else json.dumps(res, indent=2, ensure_ascii=False))
    return 0 if res.get("passed") else 1


if __name__ == "__main__":
    sys.exit(main())
