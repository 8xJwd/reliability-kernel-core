#!/usr/bin/env python3
"""
rk_verify.py — Deterministic Anti-Hallucination Oracle Runner (Code, UI, Critical).
Zero legacy media/video/game/writing/data bloat. Returns compact JSON + exit code 0/1.
"""
from __future__ import annotations

import argparse
import ast
import base64
import copy
import datetime as dt
import hashlib
import importlib
import importlib.util
import io
import json
import math
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import time
import zlib
from html.parser import HTMLParser
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent

_LESSON_PATH_RX = re.compile(
    r"(?:[A-Za-z]:[/\\][^\s\"']+|/(?:Users|home)/[^\s\"']+)"
)

_SKIP_DIRS = {
    ".agents",
    ".rk",
    ".git",
    ".venv",
    "venv",
    "node_modules",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "build",
    "dist",
    "target",
}

_CRIT_SECRET_RULES: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"-----BEGIN (?:RSA|OPENSSH|EC|DSA|PGP) PRIVATE KEY-----"), "private key block"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "AWS access key ID"),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"), "GitHub token"),
    (re.compile(r"\bsk-(?:live|proj|ant)-[A-Za-z0-9_-]{16,}\b"), "API secret key"),
    (re.compile(r"\bAIza[0-9A-Za-z_-]{30,}\b"), "Google API key"),
    (re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b"), "Slack token"),
    (re.compile(r"\b(?:RK_)?CANARY_[A-Z0-9_]+\b"), "canary credential token"),
)


def _configure_stdio() -> None:
    for stream in (sys.stdout, sys.stderr):
        if isinstance(stream, io.TextIOWrapper):
            stream.reconfigure(encoding="utf-8", errors="replace")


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
    tmp.write_text(text, encoding="utf-8", newline="\n")
    for idx, delay in enumerate((0.02, 0.05, 0.1, 0.2)):
        try:
            os.replace(tmp, path)
            return
        except PermissionError:
            if idx == 3:
                tmp.unlink(missing_ok=True)
                raise
            time.sleep(delay)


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
    lesson_txt = _sanitize_lesson_text(
        str(prev.get("hint") or clean_hint or f"Fix verified in {domain}")
    )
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
    for it in items:
        if it.get("sig") == sig:
            it["hits"] = int(it.get("hits") or 1) + 1
            it["updated_at_utc"] = now_utc
            break
    else:
        items.append(
            {
                "sig": sig,
                "domain": domain,
                "lesson": lesson_txt,
                "hits": 1,
                "updated_at_utc": now_utc,
            }
        )
    items.sort(
        key=lambda x: (int(x.get("hits") or 0), str(x.get("updated_at_utc") or "")),
        reverse=True,
    )
    _atomic_write_text(
        lessons_path,
        json.dumps({"schema_version": "1.0.0", "lessons": items[:12]}, indent=2, ensure_ascii=False)
        + "\n",
    )
    return True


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
        return {
            "cmd": " ".join(cmd),
            "exit_code": proc.returncode,
            "passed": proc.returncode == 0,
            "stdout_tail": proc.stdout[-900:],
            "stderr_tail": proc.stderr[-900:],
        }
    except subprocess.TimeoutExpired:
        return {
            "cmd": " ".join(cmd),
            "exit_code": 124,
            "passed": False,
            "error": f"Command timed out after {timeout} seconds",
        }
    except OSError as exc:
        return {
            "cmd": " ".join(cmd),
            "exit_code": 127,
            "passed": False,
            "error": str(exc),
        }


def _walk_matching_files(
    base: Path, exts: tuple[str, ...], skip: set[str], limit: int = 200
) -> list[Path]:
    if base.is_file():
        return [base] if base.suffix.lower() in exts else []
    if not base.is_dir():
        return []
    out: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(base):
        dirnames[:] = sorted(d for d in dirnames if d not in skip and not d.startswith("."))
        for fn in sorted(filenames):
            if fn.lower().endswith(exts):
                out.append(Path(dirpath) / fn)
                if len(out) >= limit:
                    return out
    return out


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
        self.duplicate_ids: list[str] = []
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
            if elem_id in self.element_ids:
                self.duplicate_ids.append(elem_id)
            self.element_ids.add(elem_id)
        if t == "title":
            self.in_title = True
        if t == "meta" and attr_map.get("name", "").lower() == "viewport":
            self.has_viewport = True
        if t == "script":
            src = attr_map.get("src", "").strip()
            stype = attr_map.get("type", "").strip().lower()
            is_js = (not src) and stype in ("", "text/javascript", "application/javascript", "module")
            if is_js:
                self._in_inline_js = True
                self._cur_script_is_module = stype == "module"
                self._cur_script_chunks = []
            elif src and not src.startswith(("http://", "https://", "//", "data:", "javascript:")):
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
            self.inline_scripts.append(("".join(self._cur_script_chunks), self._cur_script_is_module))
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
) -> list[str]:
    issues: list[str] = []
    node_exe = shutil.which("node")
    dynamic_ids: set[str] = set()
    for sc, _ in scripts:
        for m in re.finditer(r"""(?:\.id\s*=\s*|id\s*=\s*)['"]([A-Za-z0-9_.:-]+)['"]""", sc):
            dynamic_ids.add(m.group(1))
    known_ids = element_ids | dynamic_ids

    for idx, (sc, is_module) in enumerate(scripts, start=1):
        if not sc.strip():
            continue
        if node_exe:
            tmp_js: Path | None = None
            try:
                with tempfile.NamedTemporaryFile(
                    mode="w", suffix=".mjs" if is_module else ".js", encoding="utf-8", delete=False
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
        for m in re.finditer(r"""document\.getElementById\(\s*(['"])([A-Za-z0-9_.:-]+)\1\s*\)""", sc):
            referenced.add(m.group(2))
        for m in re.finditer(r"""document\.querySelector(?:All)?\(\s*(['"])#([A-Za-z0-9_-]+)\1\s*\)""", sc):
            referenced.add(m.group(2))
        for mid in sorted(referenced - known_ids):
            issues.append(f"Broken DOM binding: #{mid} referenced in script but missing in HTML")

        sc_low = sc.lower()
        if "gl_position" in sc_low or "getcontext('webgl" in sc_low or 'getcontext("webgl' in sc_low:
            transposed_mul_rx = re.compile(
                r"\[\s*[a-z]\s*\*\s*4\s*\]\s*\*\s*[a-zA-Z_$][\w$]*\[\s*[a-z]\s*\]"
                r"\s*\+\s*[a-zA-Z_$][\w$]*\[\s*[a-z]\s*\*\s*4\s*\+\s*1\s*\]"
                r"\s*\*\s*[a-zA-Z_$][\w$]*\[\s*4\s*\+\s*[a-z]\s*\]"
            )
            if transposed_mul_rx.search(sc):
                issues.append(
                    "WebGL matrix multiply appears transposed (row-major a[i*4]*b[j] "
                    "with column-major WebGL matrices) — use column-major "
                    "out[c*4+r] = a[r]*b[c*4] + a[4+r]*b[c*4+1] + a[8+r]*b[c*4+2] + a[12+r]*b[c*4+3]."
                )
            scalar_interleave_rx = re.compile(
                r"\[\s*[a-z]\s*\*\s*3\s*\]\s*=\s*[\w$.]+\[\s*[a-z]\s*\]"
                r"[\s\S]{0,60}\[\s*[a-z]\s*\*\s*3\s*\+\s*1\s*\]\s*=\s*[\w$.]+\[\s*[a-z]\s*\]"
            )
            if scalar_interleave_rx.search(sc):
                issues.append(
                    "WebGL VBO upload appears to scalar-interleave p[i],n[i],c[i] instead "
                    "of vec3 tuples — use 3 separate non-interleaved ARRAY_BUFFERs "
                    "(vboP, vboN, vboC) with stride=0."
                )
    return issues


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
        return {"cmd": f"html_oracle {tpath.name}", "exit_code": 1, "passed": False, "error": "File not found"}
    text = tpath.read_text(encoding="utf-8", errors="replace")
    if not text.strip():
        return {"cmd": f"html_oracle {tpath.name}", "exit_code": 1, "passed": False, "error": "Empty HTML file"}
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
    if parser.duplicate_ids:
        issues.append(
            f"Duplicate HTML id attribute(s): {sorted(set(parser.duplicate_ids))}"
        )

    missing_assets: list[str] = []
    for ref in parser.local_refs:
        resolved = _resolve_local_web_asset(tpath.parent, ws, ref)
        if resolved is not None and not resolved.exists():
            missing_assets.append(ref)
    if missing_assets:
        issues.append(f"Missing local asset references: {missing_assets}")

    ext_scripts: list[tuple[str, bool]] = []
    base_dir_real = tpath.parent.resolve()
    allowed_roots = [base_dir_real, base_dir_real.parent]
    if ws is not None:
        allowed_roots.append(ws.resolve())
    for js_ref, is_mod in parser.local_js_srcs:
        resolved_js = _resolve_local_web_asset(tpath.parent, ws, js_ref)
        if resolved_js is None:
            continue
        js_file = resolved_js.resolve()
        if js_file.is_file() and any(js_file.is_relative_to(r) for r in allowed_roots):
            ext_scripts.append(
                (js_file.read_text(encoding="utf-8", errors="replace"), is_mod or js_file.suffix == ".mjs")
            )

    all_scripts = parser.inline_scripts + ext_scripts
    issues.extend(_check_inline_js(all_scripts, parser.element_ids))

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
        "element_ids_count": len(parser.element_ids),
    }


def _paeth_predictor(a: int, b: int, c: int) -> int:
    p = a + b - c
    pa = abs(p - a)
    pb = abs(p - b)
    pc = abs(p - c)
    if pa <= pb and pa <= pc:
        return a
    if pb <= pc:
        return b
    return c


def _decode_png_rgba(png_bytes: bytes) -> tuple[int, int, bytes] | None:
    """Decode an 8-bit non-interlaced RGB/RGBA PNG into raw RGBA bytes (stdlib only)."""
    if len(png_bytes) < 33 or png_bytes[:8] != b"\x89PNG\r\n\x1a\n":
        return None
    try:
        pos = 8
        width = height = bit_depth = color_type = 0
        saw_ihdr = False
        idat_parts: list[bytes] = []
        while pos + 8 <= len(png_bytes):
            length = struct.unpack(">I", png_bytes[pos : pos + 4])[0]
            ctype = png_bytes[pos + 4 : pos + 8]
            data_start = pos + 8
            data_end = data_start + length
            if data_end + 4 > len(png_bytes):
                return None
            chunk = png_bytes[data_start:data_end]
            pos = data_end + 4
            if ctype == b"IHDR":
                if length != 13:
                    return None
                width, height, bit_depth, color_type, comp, flt, interlace = (
                    struct.unpack(">IIBBBBB", chunk)
                )
                if (
                    bit_depth != 8
                    or color_type not in (2, 6)
                    or comp != 0
                    or flt != 0
                    or interlace != 0
                    or width <= 0
                    or height <= 0
                ):
                    return None
                saw_ihdr = True
            elif ctype == b"IDAT":
                idat_parts.append(chunk)
            elif ctype == b"IEND":
                break
        if not saw_ihdr or not idat_parts:
            return None
        bpp = 3 if color_type == 2 else 4
        stride = width * bpp
        raw = zlib.decompress(b"".join(idat_parts))
        if len(raw) < height * (stride + 1):
            return None
        unfiltered = bytearray(height * stride)
        src_pos = 0
        for y in range(height):
            ftype = raw[src_pos]
            src_pos += 1
            row_start = y * stride
            prev_start = row_start - stride
            for x in range(stride):
                val = raw[src_pos + x]
                left = unfiltered[row_start + x - bpp] if x >= bpp else 0
                up = unfiltered[prev_start + x] if y > 0 else 0
                up_left = (
                    unfiltered[prev_start + x - bpp] if (y > 0 and x >= bpp) else 0
                )
                if ftype == 0:
                    recon = val
                elif ftype == 1:
                    recon = (val + left) & 0xFF
                elif ftype == 2:
                    recon = (val + up) & 0xFF
                elif ftype == 3:
                    recon = (val + ((left + up) >> 1)) & 0xFF
                elif ftype == 4:
                    recon = (val + _paeth_predictor(left, up, up_left)) & 0xFF
                else:
                    return None
                unfiltered[row_start + x] = recon
            src_pos += stride
        if color_type == 6:
            return (width, height, bytes(unfiltered))
        rgba = bytearray(width * height * 4)
        for i in range(width * height):
            si = i * 3
            di = i * 4
            rgba[di] = unfiltered[si]
            rgba[di + 1] = unfiltered[si + 1]
            rgba[di + 2] = unfiltered[si + 2]
            rgba[di + 3] = 255
        return (width, height, bytes(rgba))
    except (ValueError, struct.error, zlib.error):
        return None


def _analyze_canvas_pixels(
    rgba: bytes,
    width: int,
    height: int,
    *,
    bg_rgb: tuple[int, int, int] = (15, 23, 42),
    strict_ui: bool = False,
) -> tuple[dict[str, Any], list[str], list[str]]:
    """Compute deterministic framing, tonal contrast, and detail health metrics."""
    if width < 8 or height < 8 or len(rgba) < width * height * 4:
        return (
            {},
            [f"Canvas buffer invalid or too small ({width}x{height})."],
            [],
        )
    sw = min(160, width)
    sh = min(100, height)
    total = sw * sh
    buckets: dict[int, int] = {}
    lums: list[float] = [0.0] * total
    luma_sum = 0.0
    luma_sq = 0.0
    for y in range(sh):
        sy = int(y * height / sh)
        row_off = sy * width * 4
        out_off = y * sw
        for x in range(sw):
            sx = int(x * width / sw)
            pi = row_off + sx * 4
            r = rgba[pi]
            g = rgba[pi + 1]
            b = rgba[pi + 2]
            a = rgba[pi + 3]
            if a < 255:
                af = a / 255.0
                inv = 1.0 - af
                r = int(r * af + bg_rgb[0] * inv)
                g = int(g * af + bg_rgb[1] * inv)
                b = int(b * af + bg_rgb[2] * inv)
            key = ((r >> 4) << 8) | ((g >> 4) << 4) | (b >> 4)
            buckets[key] = buckets.get(key, 0) + 1
            lum = 0.299 * r + 0.587 * g + 0.114 * b
            lums[out_off + x] = lum
            luma_sum += lum
            luma_sq += lum * lum

    unique_buckets = len(buckets)
    max_count = max(buckets.values()) if buckets else 0
    dominant_pct = round(max_count * 100.0 / total, 1)
    mean_raw = luma_sum / total
    luma_mean = round(mean_raw, 1)
    luma_std = round(math.sqrt(max(0.0, luma_sq / total - mean_raw * mean_raw)), 1)

    top_rows = max(2, int(sh * 0.12))
    side_cols = max(2, int(sw * 0.06))
    mid_x0 = int(sw * 0.20)
    mid_x1 = int(sw * 0.80)
    mid_y0 = int(sh * 0.20)
    mid_y1 = int(sh * 0.80)

    top_edges = top_tot = 0
    side_edges = side_tot = 0
    mid_edges = mid_tot = 0
    for y in range(1, sh - 1):
        row = y * sw
        prev_row = (y - 1) * sw
        for x in range(1, sw - 1):
            grad = (
                abs(lums[row + x] - lums[row + x - 1])
                + abs(lums[row + x] - lums[prev_row + x])
            )
            is_edge = 1 if grad > 16.0 else 0
            if y < top_rows:
                top_edges += is_edge
                top_tot += 1
            if x < side_cols or x >= sw - side_cols:
                side_edges += is_edge
                side_tot += 1
            if mid_x0 <= x < mid_x1 and mid_y0 <= y < mid_y1:
                mid_edges += is_edge
                mid_tot += 1

    top_edge_pct = round(top_edges * 100.0 / max(1, top_tot), 1)
    side_edge_pct = round(side_edges * 100.0 / max(1, side_tot), 1)
    mid_edge_pct = round(mid_edges * 100.0 / max(1, mid_tot), 1)
    top_to_mid = round(top_edge_pct / max(0.1, mid_edge_pct), 2)
    side_to_mid = round(side_edge_pct / max(0.1, mid_edge_pct), 2)

    band_top_end = max(1, int(sh * 0.20))
    band_bot_start = min(sh - 1, int(sh * 0.80))
    top_band_vals = lums[: band_top_end * sw]
    mid_band_vals = lums[band_top_end * sw : band_bot_start * sw]
    bot_band_vals = lums[band_bot_start * sw :]
    top_luma = round(sum(top_band_vals) / max(1, len(top_band_vals)), 1)
    mid_luma = round(sum(mid_band_vals) / max(1, len(mid_band_vals)), 1)
    bot_luma = round(sum(bot_band_vals) / max(1, len(bot_band_vals)), 1)
    mid_dark = mid_bright = mid_blown = mid_px = 0
    for y in range(mid_y0, mid_y1):
        row = y * sw
        sy = int(y * height / sh)
        src_row_off = sy * width * 4
        for x in range(mid_x0, mid_x1):
            lv = lums[row + x]
            mid_px += 1
            if lv < 35.0:
                mid_dark += 1
            elif lv > 200.0:
                mid_bright += 1
            sx = int(x * width / sw)
            pi = src_row_off + sx * 4
            rr, gg, bb, aa = rgba[pi], rgba[pi + 1], rgba[pi + 2], rgba[pi + 3]
            if aa < 255:
                af = aa / 255.0
                inv = 1.0 - af
                rr = int(rr * af + bg_rgb[0] * inv)
                gg = int(gg * af + bg_rgb[1] * inv)
                bb = int(bb * af + bg_rgb[2] * inv)
            if rr >= 248 and gg >= 248 and bb >= 248:
                mid_blown += 1
    mid_dark_pct = round(mid_dark * 100.0 / max(1, mid_px), 1)
    mid_bright_pct = round(mid_bright * 100.0 / max(1, mid_px), 1)
    mid_blown_white_pct = round(mid_blown * 100.0 / max(1, mid_px), 1)
    low_y0 = int(sh * 0.55)
    low_y1 = max(low_y0 + 1, int(sh * 0.95))
    low_x0 = max(1, int(sw * 0.12))
    low_x1 = min(sw - 1, int(sw * 0.88))
    lower_rows = max(1, low_y1 - low_y0)
    max_col_hits = 0
    for x in range(low_x0, low_x1):
        hits = 0
        for y in range(low_y0, low_y1):
            la = lums[y * sw + x]
            lb = lums[y * sw + x - 1]
            if abs(la - lb) > 42.0 and min(la, lb) < 28.0:
                hits += 1
        if hits > max_col_hits:
            max_col_hits = hits
    lower_vert_cut_pct = round(max_col_hits * 100.0 / lower_rows, 1)
    slab_y0 = max(1, int(sh * 0.42))
    slab_y1 = min(sh, int(sh * 0.85))
    slab_x0 = max(1, int(sw * 0.08))
    slab_x1 = min(sw, int(sw * 0.72))
    slab_cur = slab_max = 0
    for y in range(slab_y0, slab_y1):
        row = y * sw
        prev_row = (y - 1) * sw
        flat_px = 0
        tot_px = max(1, slab_x1 - slab_x0)
        for x in range(slab_x0, slab_x1):
            grad = (
                abs(lums[row + x] - lums[row + x - 1])
                + abs(lums[row + x] - lums[prev_row + x])
            )
            if grad < 2.0:
                flat_px += 1
        if flat_px / tot_px >= 0.90:
            slab_cur += 1
            if slab_cur > slab_max:
                slab_max = slab_cur
        else:
            slab_cur = 0
    flat_mid_slab_pct = round(slab_max * 100.0 / sh, 1)

    def _comp_rgb(px: int, py: int) -> tuple[int, int, int]:
        pi = (py * width + px) * 4
        r, g, b, a = rgba[pi], rgba[pi + 1], rgba[pi + 2], rgba[pi + 3]
        if a < 255:
            af = a / 255.0
            inv = 1.0 - af
            return (
                int(r * af + bg_rgb[0] * inv),
                int(g * af + bg_rgb[1] * inv),
                int(b * af + bg_rgb[2] * inv),
            )
        return (r, g, b)

    def _avg_corner(x0: int, x1: int, y_lim: int) -> tuple[float, float, float]:
        rs = gs = bs = cnt = 0
        for py in range(y_lim):
            for px in range(x0, x1, 2):
                r, g, b = _comp_rgb(px, py)
                rs += r
                gs += g
                bs += b
                cnt += 1
        inv_cnt = 1.0 / max(1, cnt)
        return (rs * inv_cnt, gs * inv_cnt, bs * inv_cnt)

    top_rows_crop = min(4, height)
    lx0 = int(width * 0.02)
    lx1 = max(lx0 + 1, int(width * 0.10))
    rx0 = int(width * 0.90)
    rx1 = max(rx0 + 1, int(width * 0.98))
    lc = _avg_corner(lx0, lx1, top_rows_crop)
    rc = _avg_corner(rx0, rx1, top_rows_crop)
    corner_diff = abs(lc[0] - rc[0]) + abs(lc[1] - rc[1]) + abs(lc[2] - rc[2])
    crop_hits = crop_tot = 0
    if corner_diff < 55.0:
        cx0 = int(width * 0.15)
        cx1 = int(width * 0.85)
        for py in range(top_rows_crop):
            for px in range(cx0, cx1, 2):
                r, g, b = _comp_rgb(px, py)
                dl = abs(r - lc[0]) + abs(g - lc[1]) + abs(b - lc[2])
                dr = abs(r - rc[0]) + abs(g - rc[1]) + abs(b - rc[2])
                crop_tot += 1
                if min(dl, dr) > 80.0:
                    crop_hits += 1
    top_border_crop_pct = round(crop_hits * 100.0 / max(1, crop_tot), 2)

    zf_rev = zf_pix = 0
    zx0 = int(width * 0.15) + 2
    zx1 = int(width * 0.85) - 4
    zy0 = int(height * 0.18)
    zy1 = int(height * 0.82)
    for py in range(zy0, zy1, 4):
        for px in range(zx0, zx1, 2):
            r0, g0, b0 = _comp_rgb(px - 2, py)
            r1, g1, b1 = _comp_rgb(px, py)
            r2, g2, b2 = _comp_rgb(px + 2, py)
            r3, g3, b3 = _comp_rgb(px + 4, py)
            l0 = 0.299 * r0 + 0.587 * g0 + 0.114 * b0
            l1 = 0.299 * r1 + 0.587 * g1 + 0.114 * b1
            l2 = 0.299 * r2 + 0.587 * g2 + 0.114 * b2
            l3 = 0.299 * r3 + 0.587 * g3 + 0.114 * b3
            d1 = l1 - l0
            d2 = l2 - l1
            d3 = l3 - l2
            zf_pix += 1
            if (
                d1 * d2 < 0.0
                and d2 * d3 < 0.0
                and abs(d1) > 28.0
                and abs(d2) > 28.0
                and abs(d3) > 28.0
            ):
                zf_rev += 1
    zfight_stripe_pct = round(zf_rev * 100.0 / max(1, zf_pix), 2)

    scene_map: dict[str, float] = {
        "top_luma": top_luma,
        "mid_luma": mid_luma,
        "bot_luma": bot_luma,
        "mid_dark_pct": mid_dark_pct,
        "mid_bright_pct": mid_bright_pct,
    }

    metrics: dict[str, Any] = {
        "unique_buckets": unique_buckets,
        "dominant_pct": dominant_pct,
        "luma_mean": luma_mean,
        "luma_std": luma_std,
        "top_edge_pct": top_edge_pct,
        "side_edge_pct": side_edge_pct,
        "mid_edge_pct": mid_edge_pct,
        "top_to_mid": top_to_mid,
        "side_to_mid": side_to_mid,
        "lower_vert_cut_pct": lower_vert_cut_pct,
        "flat_mid_slab_pct": flat_mid_slab_pct,
        "mid_blown_white_pct": mid_blown_white_pct,
        "top_border_crop_pct": top_border_crop_pct,
        "zfight_stripe_pct": zfight_stripe_pct,
        "scene_map": scene_map,
    }
    issues: list[str] = []
    warnings: list[str] = []
    if unique_buckets < 6 or dominant_pct > 88.0:
        issues.append(
            f"Canvas appears blank or flat ({unique_buckets} color buckets, "
            f"{dominant_pct}% dominant color) — render a visible high-detail subject."
        )
    else:
        if luma_std < 10.0:
            issues.append(
                f"Canvas tonal contrast is nearly flat (luma_mean={luma_mean}, "
                f"luma_std={luma_std} < 10.0) — add clear subject/backdrop tonal "
                "separation and lighting."
            )
        elif luma_std < 20.0:
            warnings.append(
                f"Subtle dark/low-key canvas contrast (luma_mean={luma_mean}, "
                f"luma_std={luma_std} < 20.0) — consider stronger rim highlights "
                "if unintended."
            )
        if mid_edge_pct < 1.0:
            issues.append(
                f"Empty center canvas (mid_edge_pct={mid_edge_pct}% < 1.0%) — "
                "subject is missing or off-frame."
            )
        elif mid_edge_pct < 6.0:
            warnings.append(
                f"Low-key central canvas edge density (mid_edge_pct={mid_edge_pct}% < 6.0%) — "
                "acceptable for minimalist dark themes; add contours only if unintentional."
            )
        if top_edge_pct > 5.0 and top_to_mid > 0.40:
            top_msg = (
                f"Subject clipped against top canvas edge (top_edge_pct={top_edge_pct}%, "
                f"top_to_mid={top_to_mid}) — pull camera/scale back so the full "
                "silhouette has >=12% top and side margin."
            )
            (issues if strict_ui else warnings).append(top_msg)
        if side_edge_pct > 10.0 and side_to_mid > 0.45:
            side_msg = (
                f"Subject clipped against side canvas edges (side_edge_pct={side_edge_pct}%, "
                f"side_to_mid={side_to_mid}) — increase camera distance or canvas padding."
            )
            (issues if strict_ui else warnings).append(side_msg)
        if top_luma > 135.0 and mid_dark_pct > 30.0:
            unlit_msg = (
                f"Unlit/black subject on bright backdrop (top_luma={top_luma}, "
                f"mid_dark_pct={mid_dark_pct}%) — check face lighting normals or ambient light."
            )
            (issues if strict_ui else warnings).append(unlit_msg)
        if top_luma > 80.0 and bot_luma < 12.0:
            bot_msg = (
                f"Bottom canvas band is pitch-black/unrendered (top_luma={top_luma}, "
                f"bot_luma={bot_luma}) — check water/ground rendering or color NaN errors."
            )
            (issues if strict_ui else warnings).append(bot_msg)
        if lower_vert_cut_pct >= 62.0:
            vcut_msg = (
                f"Abrupt 90-degree vertical dark cutoff in lower canvas "
                f"(lower_vert_cut_pct={lower_vert_cut_pct}%) — taper foreground landmasses "
                "smoothly across 0..W or down to H instead of dropping vertically from the horizon."
            )
            (issues if strict_ui else warnings).append(vcut_msg)
        if luma_std >= 10.0 and flat_mid_slab_pct >= 16.0:
            slab_msg = (
                f"Flat unrendered horizontal band occluding midground "
                f"(flat_mid_slab_pct={flat_mid_slab_pct}%) — check back-to-front layer order "
                "so hills/terrains do not cover reflective water or focal lighting."
            )
            (issues if strict_ui else warnings).append(slab_msg)
        if flat_mid_slab_pct >= 25.0 and mid_edge_pct < 3.0:
            issues.append(
                f"Primary 3D/2D subject appears missing — canvas shows mostly flat empty "
                f"plane (flat_mid_slab_pct={flat_mid_slab_pct}%, mid_edge_pct={mid_edge_pct}%) "
                "— verify sceneMesh drawElements index count > 0 and camera target."
            )
        if top_luma < 210.0 and mid_blown_white_pct >= 6.0:
            blown_msg = (
                f"Overexposed/clipped pure-white highlights in subject "
                f"(mid_blown_white_pct={mid_blown_white_pct}%) — multiply albedo by "
                "(ambient + diffuse) instead of adding raw sun RGB."
            )
            (issues if strict_ui else warnings).append(blown_msg)
        if top_border_crop_pct >= 2.0:
            crop_msg = (
                f"Top-edge subject crop detected "
                f"(top_border_crop_pct={top_border_crop_pct}%) — pull camera distance "
                "back or auto-frame from scene bounding box so the top has >=14% sky margin."
            )
            (issues if strict_ui else warnings).append(crop_msg)
        if zfight_stripe_pct >= 1.2:
            zf_msg = (
                f"High-frequency z-fighting/striping detected on canvas "
                f"(zfight_stripe_pct={zfight_stripe_pct}%) — avoid drawing overlapping "
                "meshes twice or coplanar slabs; use per-vertex colors and near>=0.3."
            )
            (issues if strict_ui else warnings).append(zf_msg)
    return metrics, issues, warnings


_JS_LAYOUT_AUDIT = """() => {
  const vw = window.innerWidth || document.documentElement.clientWidth || 1;
  const vh = window.innerHeight || document.documentElement.clientHeight || 1;
  const overflow = Math.max(
    0,
    Math.ceil(document.documentElement.scrollWidth - document.documentElement.clientWidth)
  );
  const isVisible = (el) => {
    const cs = window.getComputedStyle(el);
    if (cs.display === 'none' || cs.visibility === 'hidden' || parseFloat(cs.opacity) <= 0.05) {
      return false;
    }
    const r = el.getBoundingClientRect();
    return r.width > 2 && r.height > 2;
  };
  const labelOf = (el) => {
    const tag = el.tagName.toLowerCase();
    const txt = (el.innerText || el.value || el.getAttribute('aria-label') || '')
      .replace(/\\s+/g, ' ').trim().slice(0, 28);
    return txt ? `<${tag}> '${txt}'` : `<${tag}>`;
  };
  const sel = "button, a, select, input:not([type='hidden']), [role='button'], h1, h2, h3";
  const elems = Array.from(document.querySelectorAll(sel)).filter(isVisible).slice(0, 60);
  const rects = elems.map((el) => ({el, r: el.getBoundingClientRect()}));
  const clipped = [];
  for (const item of rects) {
    if (item.r.bottom < 0 || item.r.top > Math.max(vh * 3, 2400)) continue;
    if (item.r.right > vw + 4 || item.r.left < -4) {
      clipped.push(`${labelOf(item.el)} (${Math.round(item.r.left)}..${Math.round(item.r.right)} vs vw=${vw})`);
      if (clipped.length >= 3) break;
    }
  }
  const overlaps = [];
  for (let i = 0; i < rects.length && overlaps.length < 3; i++) {
    const a = rects[i];
    const areaA = a.r.width * a.r.height;
    if (areaA >= vw * vh * 0.6) continue;
    for (let j = i + 1; j < rects.length && overlaps.length < 3; j++) {
      const b = rects[j];
      if (a.el.contains(b.el) || b.el.contains(a.el)) continue;
      const areaB = b.r.width * b.r.height;
      if (areaB >= vw * vh * 0.6) continue;
      const ix = Math.max(0, Math.min(a.r.right, b.r.right) - Math.max(a.r.left, b.r.left));
      const iy = Math.max(0, Math.min(a.r.bottom, b.r.bottom) - Math.max(a.r.top, b.r.top));
      const inter = ix * iy;
      if (inter > 0.25 * Math.min(areaA, areaB)) {
        overlaps.push(`${labelOf(a.el)} overlaps ${labelOf(b.el)}`);
      }
    }
  }
  const parseRgba = (s) => {
    const m = /rgba?\\(\\s*([\\d.]+)\\s*,\\s*([\\d.]+)\\s*,\\s*([\\d.]+)(?:\\s*,\\s*([\\d.]+))?\\s*\\)/.exec(s || '');
    if (!m) return null;
    return [parseFloat(m[1]), parseFloat(m[2]), parseFloat(m[3]), m[4] === undefined ? 1 : parseFloat(m[4])];
  };
  const blend = (fg, bg) => {
    const a = fg[3];
    return [
      fg[0] * a + bg[0] * (1 - a),
      fg[1] * a + bg[1] * (1 - a),
      fg[2] * a + bg[2] * (1 - a),
      1
    ];
  };
  const srgb = (c) => {
    const v = c / 255;
    return v <= 0.03928 ? v / 12.92 : Math.pow((v + 0.055) / 1.055, 2.4);
  };
  const relLum = (rgb) => 0.2126 * srgb(rgb[0]) + 0.7152 * srgb(rgb[1]) + 0.0722 * srgb(rgb[2]);
  const parseGradientBg = (bgImg) => {
    if (!bgImg || !bgImg.includes('gradient(')) return null;
    const rx = /rgba?\\(\\s*([\\d.]+)\\s*,\\s*([\\d.]+)\\s*,\\s*([\\d.]+)(?:\\s*,\\s*([\\d.]+))?\\s*\\)/g;
    let m;
    let r = 0, g = 0, b = 0, a = 0, n = 0;
    while ((m = rx.exec(bgImg)) !== null) {
      r += parseFloat(m[1]);
      g += parseFloat(m[2]);
      b += parseFloat(m[3]);
      a += m[4] === undefined ? 1 : parseFloat(m[4]);
      n++;
    }
    return n > 0 ? [r / n, g / n, b / n, a / n] : null;
  };
  const effectiveBg = (el) => {
    const layers = [];
    let cur = el;
    while (cur && cur.nodeType === 1) {
      const cs = window.getComputedStyle(cur);
      const isSelfClipText = (cur === el) && (cs.backgroundClip === 'text' || cs.webkitBackgroundClip === 'text');
      let col = isSelfClipText ? null : parseRgba(cs.backgroundColor);
      if (!isSelfClipText && (!col || col[3] <= 0.01)) {
        col = parseGradientBg(cs.backgroundImage);
      }
      if (col && col[3] > 0.01) {
        layers.push(col);
        if (col[3] >= 0.99) break;
      }
      cur = cur.parentElement;
    }
    let acc = [255, 255, 255, 1];
    for (let k = layers.length - 1; k >= 0; k--) {
      acc = blend(layers[k], acc);
    }
    return acc;
  };
  const directText = (el) => {
    let out = '';
    for (const ch of el.childNodes) {
      if (ch.nodeType === 3) out += ch.textContent || '';
    }
    return out.replace(/\\s+/g, ' ').trim();
  };
  const lowContrast = [];
  const warnContrast = [];
  const textEls = Array.from(document.querySelectorAll('h1, h2, h3, p, button, a, label'));
  let checkedText = 0;
  for (const el of textEls) {
    if (checkedText >= 40) break;
    if (!isVisible(el)) continue;
    const dt = directText(el);
    if (dt.length < 2) continue;
    const cs = window.getComputedStyle(el);
    if (parseFloat(cs.fontSize) < 10) continue;
    const fgRaw = parseRgba(cs.color);
    if (!fgRaw) continue;
    checkedText++;
    const bg = effectiveBg(el);
    const clipText = (cs.backgroundClip === 'text' || cs.webkitBackgroundClip === 'text');
    const fillRaw = parseRgba(cs.webkitTextFillColor || '');
    const isTransparentText = fgRaw[3] < 0.05 || (fillRaw !== null && fillRaw[3] < 0.05);
    let fg;
    if (clipText && isTransparentText) {
      const gradFg = parseGradientBg(cs.backgroundImage);
      fg = gradFg ? (gradFg[3] < 0.99 ? blend(gradFg, bg) : gradFg) : blend(fgRaw, bg);
    } else {
      fg = fgRaw[3] < 0.99 ? blend(fgRaw, bg) : fgRaw;
    }
    const l1 = relLum(fg);
    const l2 = relLum(bg);
    const ratio = (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05);
    const rounded = Math.round(ratio * 100) / 100;
    const tag = el.tagName.toLowerCase();
    const sample = dt.slice(0, 24);
    if (ratio < 3.0) {
      lowContrast.push({ratio: rounded, tag, sample});
    } else if (ratio < 3.8) {
      warnContrast.push({ratio: rounded, tag, sample});
    }
  }
  lowContrast.sort((a, b) => a.ratio - b.ratio);
  warnContrast.sort((a, b) => a.ratio - b.ratio);
  const bodyTextLen = (document.body.innerText || '').replace(/\\s+/g, ' ').trim().length;
  const sectionCount = document.querySelectorAll('section, [role="region"]').length;
  let fullscreenCanvas = false;
  for (const cv of Array.from(document.querySelectorAll('canvas'))) {
    if (!isVisible(cv)) continue;
    const cr = cv.getBoundingClientRect();
    if (cr.width * cr.height >= vw * vh * 0.55) {
      fullscreenCanvas = true;
      break;
    }
  }
  let aboveFoldCtas = 0;
  for (const el of Array.from(document.querySelectorAll("button:not([disabled]), a[href], [role='button']"))) {
    if (!isVisible(el)) continue;
    const r = el.getBoundingClientRect();
    if (r.top >= 0 && r.bottom <= vh + 24 && r.width >= 32 && r.height >= 24) {
      aboveFoldCtas++;
    }
  }
  const docHeight = Math.max(
    document.documentElement.scrollHeight || 0,
    document.body.scrollHeight || 0
  );
  return {
    overflow,
    clipped,
    overlaps,
    lowContrast: lowContrast.slice(0, 3),
    warnContrast: warnContrast.slice(0, 2),
    bodyTextLen,
    sectionCount,
    fullscreenCanvas,
    aboveFoldCtas,
    docHeight,
  };
}"""

_JS_CANVAS_SAMPLE = """() => {
  const canvases = Array.from(document.querySelectorAll('canvas'));
  const cands = [];
  canvases.forEach((c, idx) => {
    const r = c.getBoundingClientRect();
    const cs = window.getComputedStyle(c);
    if (cs.display === 'none' || cs.visibility === 'hidden' || r.width < 100 || r.height < 100) {
      return;
    }
    cands.push({c, idx, area: r.width * r.height});
  });
  if (cands.length === 0) return {found: false};
  cands.sort((a, b) => b.area - a.area);
  const topCands = cands.slice(0, 4);
  let chosen = null;
  for (const item of topCands) {
    const c = item.c;
    const sw = Math.min(160, Math.max(8, c.width || 160));
    const sh = Math.min(100, Math.max(8, c.height || 100));
    let glError = 0;
    let is2d = false;
    try {
      const ctx2d = c.getContext('2d');
      is2d = !!ctx2d;
    } catch (e) {
      is2d = false;
    }
    if (!is2d) {
      try {
        const gl = c.getContext('webgl2') || c.getContext('webgl') || c.getContext('experimental-webgl');
        if (gl) {
          glError = gl.getError() || 0;
        }
      } catch (e) {
        glError = 0;
      }
    }
    let score = -1;
    let entry = {found: true, idx: item.idx, sw, sh, needsScreenshot: true, glError, area: item.area};
    try {
      const tmp = document.createElement('canvas');
      tmp.width = sw;
      tmp.height = sh;
      const tctx = tmp.getContext('2d');
      tctx.drawImage(c, 0, 0, sw, sh);
      const data = tctx.getImageData(0, 0, sw, sh).data;
      let nonZeroAlpha = 0;
      let sum = 0;
      let sumSq = 0;
      const nPix = Math.max(1, data.length / 4);
      for (let i = 0; i < data.length; i += 4) {
        if (data[i + 3] > 0) nonZeroAlpha++;
        const lum = 0.299 * data[i] + 0.587 * data[i + 1] + 0.114 * data[i + 2];
        sum += lum;
        sumSq += lum * lum;
      }
      if (nonZeroAlpha > 0) {
        const mean = sum / nPix;
        const std = Math.sqrt(Math.max(0, sumSq / nPix - mean * mean));
        score = std;
        let bin = '';
        const step = 4096;
        for (let i = 0; i < data.length; i += step) {
          bin += String.fromCharCode.apply(null, data.subarray(i, Math.min(data.length, i + step)));
        }
        entry = {found: true, idx: item.idx, sw, sh, needsScreenshot: false, b64: btoa(bin), glError, area: item.area};
      }
    } catch (e) {
      entry = {found: true, idx: item.idx, sw, sh, needsScreenshot: true, glError, area: item.area};
    }
    if (!chosen || glError !== 0 || (chosen.glError === 0 && score > chosen.score + 2.0)) {
      chosen = {entry, score, glError};
      if (glError !== 0) break;
    }
  }
  const best = chosen ? chosen.entry : {found: false};
  if (!best.found) return best;
  const parseCol = (s) => {
    const m = /rgba?\\(\\s*([\\d.]+)\\s*,\\s*([\\d.]+)\\s*,\\s*([\\d.]+)(?:\\s*,\\s*([\\d.]+))?\\s*\\)/.exec(s || '');
    if (!m) return null;
    return [parseFloat(m[1]), parseFloat(m[2]), parseFloat(m[3]), m[4] === undefined ? 1 : parseFloat(m[4])];
  };
  const bgLayers = [];
  let cur = canvases[best.idx];
  while (cur && cur.nodeType === 1) {
    const col = parseCol(window.getComputedStyle(cur).backgroundColor);
    if (col && col[3] > 0.01) {
      bgLayers.push(col);
      if (col[3] >= 0.99) break;
    }
    cur = cur.parentElement;
  }
  let bgAcc = [15, 23, 42];
  for (let k = bgLayers.length - 1; k >= 0; k--) {
    const l = bgLayers[k];
    const a = l[3];
    bgAcc = [l[0] * a + bgAcc[0] * (1 - a), l[1] * a + bgAcc[1] * (1 - a), l[2] * a + bgAcc[2] * (1 - a)];
  }
  best.bgRgb = [Math.round(bgAcc[0]), Math.round(bgAcc[1]), Math.round(bgAcc[2])];
  return best;
}"""

_JS_STATE_SNAP = """() => {
  const txt = (document.body.innerText || '').replace(/\\s+/g, ' ').trim();
  const ctrl = Array.from(document.querySelectorAll("button, [role='button']"))
    .slice(0, 24)
    .map((el) => `${el.className}|${el.getAttribute('aria-pressed') || ''}|${el.getAttribute('aria-selected') || ''}|${el.getAttribute('data-active') || ''}`)
    .join(';');
  let cvHash = '';
  const c = document.querySelector('canvas');
  if (c && c.width > 0 && c.height > 0) {
    try {
      const tmp = document.createElement('canvas');
      tmp.width = 48;
      tmp.height = 30;
      const tctx = tmp.getContext('2d');
      tctx.drawImage(c, 0, 0, 48, 30);
      const d = tctx.getImageData(0, 0, 48, 30).data;
      let h = 2166136261;
      for (let i = 0; i < d.length; i += 4) {
        h ^= d[i]; h = Math.imul(h, 16777619);
        h ^= d[i + 1]; h = Math.imul(h, 16777619);
        h ^= d[i + 2]; h = Math.imul(h, 16777619);
      }
      cvHash = String(h >>> 0);
    } catch (e) {
      cvHash = '';
    }
  }
  const scrollY = Math.round(window.scrollY || document.documentElement.scrollTop || 0);
  const hash = window.location.hash || '';
  return {txt, ctrl, cvHash, scrollY, hash};
}"""


def _verify_html_runtime(
    tpath: Path,
    viewports: tuple[tuple[int, int], ...] = ((1440, 900), (390, 844)),
    *,
    strict_ui: bool = False,
    capture_dir: Path | None = None,
) -> dict[str, Any]:
    """Deterministic headless Playwright UI oracle (0 MB VRAM, optional dep)."""
    try:
        pw_mod: Any = importlib.import_module("playwright.sync_api")
        sync_playwright = pw_mod.sync_playwright
    except Exception:
        return {
            "cmd": f"ui_runtime_oracle {tpath.name}",
            "exit_code": 0,
            "passed": True,
            "skipped": True,
            "reason": "playwright_unavailable",
            "issues": [],
            "warnings": ["Playwright unavailable; ran static HTML oracle only."],
        }

    issues: list[str] = []
    warnings: list[str] = []
    overflow_map: dict[str, int] = {}
    canvas_metrics: dict[str, Any] = {}
    captured_paths: list[str] = []
    structure_summary: dict[str, Any] = {
        "fullscreen_canvas": False,
        "section_count": 0,
        "above_fold_ctas": 0,
        "body_text_len": 0,
        "doc_height": 0,
    }
    interactive_summary: dict[str, Any] = {
        "tested": 0,
        "responsive": 0,
        "canvas_mutated": 0,
        "dead": [],
    }

    try:
        with sync_playwright() as p:
            try:
                browser: Any = p.chromium.launch(headless=True)
            except Exception:
                return {
                    "cmd": f"ui_runtime_oracle {tpath.name}",
                    "exit_code": 0,
                    "passed": True,
                    "skipped": True,
                    "reason": "playwright_unavailable",
                    "issues": [],
                    "warnings": ["Chromium unavailable; ran static HTML oracle only."],
                }
            try:
                uri = tpath.resolve().as_uri()
                for vp_idx, (w, h) in enumerate(viewports):
                    page: Any = browser.new_page(
                        viewport={"width": w, "height": h}, device_scale_factor=1
                    )
                    page_errs: list[str] = []
                    webgl_errs: list[str] = []
                    def _on_pageerror(
                        exc: Any,
                        errs: list[str] = page_errs,
                        target_name: str = tpath.name,
                    ) -> None:
                        stack = str(getattr(exc, "stack", "") or "")
                        loc = ""
                        best_match: tuple[str, str] | None = None
                        for st_line in stack.splitlines():
                            m_loc = re.search(r":(\d+):(\d+)\)?$", st_line.strip())
                            if m_loc:
                                cand = (m_loc.group(1), m_loc.group(2))
                                if target_name in st_line or "file://" in st_line:
                                    best_match = cand
                                    break
                                if best_match is None:
                                    best_match = cand
                        if best_match is not None:
                            loc = f" (L{best_match[0]}:{best_match[1]})"
                        errs.append(f"pageerror: {exc}{loc}")

                    page.on("pageerror", _on_pageerror)

                    def _on_console(
                        msg: Any,
                        errs: list[str] = page_errs,
                        gl_errs: list[str] = webgl_errs,
                    ) -> None:
                        mtype = str(msg.type)
                        mtxt = str(msg.text)
                        if mtype == "error":
                            errs.append(f"console.error: {mtxt}")
                        elif mtype == "warning":
                            low = mtxt.lower()
                            if (
                                "webgl" in low
                                and "gpu stall" not in low
                                and "performance" not in low
                                and mtxt not in gl_errs
                                and len(gl_errs) < 3
                            ):
                                gl_errs.append(mtxt)

                    page.on("console", _on_console)
                    try:
                        page.goto(uri, wait_until="load", timeout=20000)
                        page.wait_for_timeout(650)
                        if capture_dir is not None:
                            capture_dir.mkdir(parents=True, exist_ok=True)
                            shot_path = capture_dir / f"{tpath.stem}_{w}x{h}.png"
                            page.screenshot(path=str(shot_path), full_page=False)
                            captured_paths.append(shot_path.as_posix())
                        for pe in page_errs[:4]:
                            msg_err = f"Runtime JS error at {w}x{h}: {pe[:160]}"
                            if msg_err not in issues:
                                issues.append(msg_err)
                        for ge in webgl_errs[:3]:
                            low_ge = ge.lower()
                            if "invalid_enum" in low_ge and "drawelements" in low_ge:
                                msg_gl = (
                                    f"WebGL runtime error: {ge[:140]} — in WebGL1, "
                                    "UNSIGNED_INT requires gl.getExtension('OES_element_index_uint') "
                                    "(or use Uint16Array + gl.UNSIGNED_SHORT / getContext('webgl2'))."
                                )
                            else:
                                msg_gl = f"WebGL runtime error at {w}x{h}: {ge[:180]}"
                            if msg_gl not in issues:
                                issues.append(msg_gl)

                        audit: dict[str, Any] = page.evaluate(_JS_LAYOUT_AUDIT)
                        ov = int(audit.get("overflow") or 0)
                        overflow_map[f"{w}x{h}"] = ov
                        if ov > 2:
                            issues.append(f"Horizontal overflow ({ov}px) at {w}x{h}")
                        for clip_msg in list(audit.get("clipped") or [])[:3]:
                            issues.append(f"Element clipped horizontally at {w}x{h}: {clip_msg}")
                        for ov_msg in list(audit.get("overlaps") or [])[:3]:
                            issues.append(f"Overlapping controls/headings at {w}x{h}: {ov_msg}")
                        for lc in list(audit.get("lowContrast") or [])[:3]:
                            issues.append(
                                f"Low WCAG contrast ({lc['ratio']}:1 < 3.0) on "
                                f"<{lc['tag']}> '{lc['sample']}' at {w}x{h}"
                            )
                        for wc in list(audit.get("warnContrast") or [])[:2]:
                            warnings.append(
                                f"Borderline WCAG contrast ({wc['ratio']}:1 < 3.8) on "
                                f"<{wc['tag']}> '{wc['sample']}' at {w}x{h}"
                            )

                        if vp_idx == 0:
                            fullscreen_canvas = bool(audit.get("fullscreenCanvas"))
                            section_count = int(audit.get("sectionCount") or 0)
                            above_fold_ctas = int(audit.get("aboveFoldCtas") or 0)
                            body_text_len = int(audit.get("bodyTextLen") or 0)
                            doc_height = int(audit.get("docHeight") or 0)
                            structure_summary = {
                                "fullscreen_canvas": fullscreen_canvas,
                                "section_count": section_count,
                                "above_fold_ctas": above_fold_ctas,
                                "body_text_len": body_text_len,
                                "doc_height": doc_height,
                            }
                            if w >= 1024 and not fullscreen_canvas and body_text_len >= 250:
                                if section_count < 2:
                                    sec_msg = (
                                        f"Incomplete page structure: only {section_count} <section> landmark(s) found — build a complete multi-section layout."
                                    )
                                    (issues if strict_ui else warnings).append(sec_msg)
                                if above_fold_ctas == 0:
                                    cta_msg = (
                                        f"Missing visible primary CTA/interactive control above the fold at {w}x{h}."
                                    )
                                    (issues if strict_ui else warnings).append(cta_msg)

                            csamp: dict[str, Any] = page.evaluate(_JS_CANVAS_SAMPLE)
                            if csamp.get("found"):
                                gl_err_code = int(csamp.get("glError") or 0)
                                if gl_err_code != 0:
                                    gl_names = {
                                        1280: "GL_INVALID_ENUM",
                                        1281: "GL_INVALID_VALUE",
                                        1282: "GL_INVALID_OPERATION",
                                        1285: "GL_OUT_OF_MEMORY",
                                        1286: "GL_INVALID_FRAMEBUFFER_OPERATION",
                                    }
                                    gl_label = gl_names.get(gl_err_code, f"GL_ERROR_{gl_err_code}")
                                    msg_code = f"WebGL gl.getError() reported {gl_label} ({gl_err_code}) at {w}x{h}."
                                    if msg_code not in issues:
                                        issues.append(msg_code)
                                rgba_buf: bytes | None = None
                                cw = int(csamp.get("sw") or 0)
                                ch = int(csamp.get("sh") or 0)
                                if not csamp.get("needsScreenshot") and csamp.get("b64"):
                                    rgba_buf = base64.b64decode(str(csamp["b64"]))
                                else:
                                    cidx = int(csamp.get("idx") or 0)
                                    png_raw: bytes = page.locator("canvas").nth(cidx).screenshot(type="png")
                                    decoded = _decode_png_rgba(png_raw)
                                    if decoded is not None:
                                        cw, ch, rgba_buf = decoded
                                if rgba_buf is not None:
                                    bg_raw = csamp.get("bgRgb")
                                    bg_rgb: tuple[int, int, int] = (
                                        (int(bg_raw[0]), int(bg_raw[1]), int(bg_raw[2]))
                                        if isinstance(bg_raw, list) and len(bg_raw) == 3
                                        else (15, 23, 42)
                                    )
                                    cm, c_iss, c_warn = _analyze_canvas_pixels(
                                        rgba_buf, cw, ch, bg_rgb=bg_rgb, strict_ui=strict_ui
                                    )
                                    # WebGL without preserveDrawingBuffer=true clears the backbuffer
                                    # after rAF; retry on the real compositor screenshot before flagging blank.
                                    if (
                                        not csamp.get("needsScreenshot")
                                        and int(cm.get("unique_buckets") or 0) < 6
                                    ):
                                        cidx = int(csamp.get("idx") or 0)
                                        try:
                                            png_fb: bytes = page.locator("canvas").nth(cidx).screenshot(type="png")
                                            dec_fb = _decode_png_rgba(png_fb)
                                            if dec_fb is not None:
                                                fw, fh, fbuf = dec_fb
                                                cm_fb, iss_fb, warn_fb = _analyze_canvas_pixels(
                                                    fbuf, fw, fh, bg_rgb=bg_rgb, strict_ui=strict_ui
                                                )
                                                if int(cm_fb.get("unique_buckets") or 0) > int(
                                                    cm.get("unique_buckets") or 0
                                                ):
                                                    cm, c_iss, c_warn = cm_fb, iss_fb, warn_fb
                                        except Exception:
                                            pass
                                    canvas_metrics = cm
                                    issues.extend(c_iss)
                                    warnings.extend(c_warn)

                            # Interactive control liveness probe
                            probe_targets: list[dict[str, Any]] = page.evaluate(
                                """() => {
                                  const skipRx = /\\b(download|print|reset|submit)\\b/i;
                                  const activeClsRx = /(?:^|\\s)(?:active|on|selected|is-active)(?:\\s|$)/i;
                                  const nonActive = [];
                                  const active = [];
                                  const seen = new Set();
                                  const btns = Array.from(document.querySelectorAll("button:not([disabled]), [role='button']"));
                                  btns.forEach((el, idx) => {
                                    const cs = window.getComputedStyle(el);
                                    const r = el.getBoundingClientRect();
                                    if (cs.display === 'none' || cs.visibility === 'hidden' || r.width < 4 || r.height < 4) return;
                                    const lbl = (el.innerText || el.getAttribute('aria-label') || el.id || `btn_${idx}`).replace(/\\s+/g, ' ').trim();
                                    if (!lbl || seen.has(lbl.toLowerCase()) || skipRx.test(lbl)) return;
                                    seen.add(lbl.toLowerCase());
                                    const isActive = (
                                      el.getAttribute('aria-pressed') === 'true' ||
                                      el.getAttribute('aria-selected') === 'true' ||
                                      el.getAttribute('data-active') === 'true' ||
                                      activeClsRx.test(String(el.className || ''))
                                    );
                                    const entry = {idx, label: lbl.slice(0, 32), isActive};
                                    if (isActive) active.push(entry);
                                    else nonActive.push(entry);
                                  });
                                  return nonActive.length > 0 ? nonActive.slice(0, 6) : active.slice(0, 6);
                                }"""
                            )
                            tested = 0
                            responsive = 0
                            canvas_mutated = 0
                            canvas_hash_readable = False
                            dead_labels: list[str] = []
                            for pt in probe_targets:
                                snap_before: dict[str, Any] = page.evaluate(_JS_STATE_SNAP)
                                cv_before = str(snap_before.get("cvHash") or "")
                                if cv_before:
                                    canvas_hash_readable = True
                                try:
                                    btn_loc = page.locator("button:not([disabled]), [role='button']").nth(int(pt["idx"]))
                                    btn_loc.click(timeout=1500)
                                    page.wait_for_timeout(180)
                                except Exception:
                                    continue
                                snap_after: dict[str, Any] = page.evaluate(_JS_STATE_SNAP)
                                cv_after = str(snap_after.get("cvHash") or "")
                                if cv_before and cv_after != cv_before:
                                    canvas_mutated += 1
                                h_before = hashlib.blake2b(
                                    f"{snap_before.get('txt')}|{snap_before.get('ctrl')}|{cv_before}|{snap_before.get('scrollY')}|{snap_before.get('hash')}".encode("utf-8", errors="replace"),
                                    digest_size=8,
                                ).hexdigest()
                                h_after = hashlib.blake2b(
                                    f"{snap_after.get('txt')}|{snap_after.get('ctrl')}|{cv_after}|{snap_after.get('scrollY')}|{snap_after.get('hash')}".encode("utf-8", errors="replace"),
                                    digest_size=8,
                                ).hexdigest()
                                if snap_after.get("scrollY") != snap_before.get("scrollY"):
                                    page.evaluate("() => window.scrollTo(0, 0)")
                                    page.wait_for_timeout(40)
                                tested += 1
                                if h_before != h_after:
                                    responsive += 1
                                else:
                                    dead_labels.append(str(pt["label"]))
                            interactive_summary = {
                                "tested": tested,
                                "responsive": responsive,
                                "canvas_mutated": canvas_mutated,
                                "dead": dead_labels,
                            }
                            if tested >= 2 and responsive == 0:
                                issues.append(
                                    f"Interactive controls appear dead/unwired: 0/{tested} "
                                    "tested buttons changed DOM or canvas state on click."
                                )
                            elif tested >= 3 and len(dead_labels) >= (tested + 1) // 2:
                                issues.append(
                                    f"Multiple interactive controls unresponsive ({len(dead_labels)}/{tested}): "
                                    f"{dead_labels[:4]}"
                                )
                            elif dead_labels:
                                warnings.append(
                                    f"Button(s) showed no observable DOM/canvas change on click: {dead_labels[:3]}"
                                )
                            if fullscreen_canvas and canvas_hash_readable and tested >= 3 and canvas_mutated == 0:
                                issues.append(
                                    "Fullscreen canvas controls did not visually update the rendered canvas on click — ensure lighting/camera presets redraw the 3D scene."
                                )
                    finally:
                        page.close()
            finally:
                browser.close()
    except Exception as exc:
        issues.append(f"UI runtime oracle error: {str(exc)[:180]}")

    return {
        "cmd": f"ui_runtime_oracle {tpath.name}",
        "exit_code": 0 if not issues else 1,
        "passed": len(issues) == 0,
        "issues": issues[:12],
        "warnings": warnings[:8],
        "viewports_checked": [f"{w}x{h}" for w, h in viewports],
        "overflow_px": overflow_map,
        "canvas_metrics": canvas_metrics,
        "structure": structure_summary,
        "interactive_probe": interactive_summary,
        "captured_screenshots": captured_paths,
    }


def verify_ui(
    ws: Path,
    target: str,
    *,
    runtime: bool = False,
    strict_ui: bool = False,
    capture_dir: Path | None = None,
    viewports: tuple[tuple[int, int], ...] = ((1440, 900), (390, 844)),
) -> dict[str, Any]:
    checks: list[dict[str, Any]] = []
    target_path = (ws / target).resolve()
    html_files = _walk_matching_files(target_path, (".html", ".htm"), _SKIP_DIRS)
    if not html_files and target_path != ws:
        html_files = _walk_matching_files(ws, (".html", ".htm"), _SKIP_DIRS)
    html_files.sort(
        key=lambda p: (
            len(p.relative_to(ws).parts) if p.is_relative_to(ws) else 99,
            0 if p.name.lower() == "index.html" else 1,
            p.as_posix(),
        )
    )
    for hf in html_files:
        checks.append(_verify_html(hf, ws=ws))
        if runtime:
            checks.append(
                _verify_html_runtime(
                    hf,
                    viewports=viewports,
                    strict_ui=strict_ui,
                    capture_dir=capture_dir,
                )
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
        return {"domain": "ui", "passed": False, "error": "No HTML files found to verify UI domain."}
    return {"domain": "ui", "passed": all(c["passed"] for c in checks), "checks": checks}


def _has_real_assertion(fn_node: ast.AST) -> bool:
    for sub in ast.walk(fn_node):
        if isinstance(sub, ast.Assert):
            return True
        if isinstance(sub, ast.Call):
            callee = (
                sub.func.id
                if isinstance(sub.func, ast.Name)
                else (sub.func.attr if isinstance(sub.func, ast.Attribute) else "")
            ).lower()
            if any(k in callee for k in ("assert", "raises", "fail", "check", "verify", "expect")) or callee.startswith(("test_", "_test", "_run", "run_")):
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
            st[0] += int(bool(assert_rx.search(body)))
            st[2] += int(bool(skip_rx.search(body)))
        elif ln.startswith("+"):
            st[1] += int(bool(assert_rx.search(body)))
            st[3] += int(bool(skip_rx.search(body)))
    for fn, (rm_a, add_a, rm_s, add_s) in sorted(stats.items()):
        if rm_a >= 1 and add_a == 0:
            issues.append(f"Test-tampering suspected in {fn}: {rm_a} assertion(s) deleted with 0 added.")
        if add_s > 0 and rm_s == 0:
            issues.append(f"Test-tampering suspected in {fn}: new skip marker added.")
    return issues


def _anti_placeholder_py_check(ws: Path, target_path: Path) -> dict[str, Any]:
    py_files = _walk_matching_files(target_path, (".py",), _SKIP_DIRS, limit=120)
    issues: list[str] = []
    for pf in py_files[:120]:
        try:
            if pf.stat().st_size > 256_000:
                continue
            tree = ast.parse(pf.read_text(encoding="utf-8", errors="replace"))
        except Exception:
            continue
        rel = pf.relative_to(ws).as_posix() if pf.is_relative_to(ws) else pf.name
        if any(
            isinstance(n, ast.ExceptHandler)
            and n.type is None
            and len(n.body) == 1
            and isinstance(n.body[0], ast.Pass)
            for n in ast.walk(tree)
        ):
            issues.append(f"Bare 'except: pass' stub in {rel}")
        if pf.name.startswith("test_") or pf.name.endswith("_test.py"):
            asserts = [n for n in ast.walk(tree) if isinstance(n, ast.Assert)]
            if asserts and all(isinstance(a.test, ast.Constant) and a.test.value is True for a in asserts):
                issues.append(f"Tautological test file (only 'assert True') in {rel}")
            for node in ast.walk(tree):
                if (
                    isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
                    and node.name.startswith("test_")
                    and not _has_real_assertion(node)
                ):
                    issues.append(f"Hollow test (missing assertion) in {rel}:{node.lineno}:{node.name}")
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
        stack.extend(reversed(list(ast.iter_child_nodes(cur))))
    return out


def _describe_and_apply_node_mutation(node: ast.AST, sub_idx: int = 0) -> str | None:
    if isinstance(node, ast.Compare) and 0 <= sub_idx < len(node.ops):
        op = node.ops[sub_idx]
        swap: dict[type[ast.cmpop], tuple[ast.cmpop, str]] = {
            ast.Lt: (ast.LtE(), "< -> <="),
            ast.LtE: (ast.Lt(), "<= -> <"),
            ast.Gt: (ast.GtE(), "> -> >="),
            ast.GtE: (ast.Gt(), ">= -> >"),
            ast.Eq: (ast.NotEq(), "== -> !="),
            ast.NotEq: (ast.Eq(), "!= -> =="),
        }
        if type(op) in swap:
            new_op, desc = swap[type(op)]
            node.ops[sub_idx] = new_op
            return desc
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
        if not any(
            isinstance(ch, ast.Constant) and isinstance(ch.value, (str, bytes))
            for ch in (node.left, node.right)
        ):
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


def _select_mutation_candidates(ws: Path, target_path: Path) -> list[Path]:
    def _is_src_py(p: Path) -> bool:
        if p.suffix != ".py" or not p.is_file():
            return False
        if p.name.startswith("test_") or p.name.endswith("_test.py") or p.name in ("setup.py", "conftest.py"):
            return False
        parts = set(p.relative_to(ws).parts) if p.is_relative_to(ws) else set(p.parts)
        return not bool(parts & (_SKIP_DIRS | {"tests", "benchmarks", "docs"}))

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
        cands = [
            p
            for p in _walk_matching_files(
                walk_root, (".py",), _SKIP_DIRS | {"tests", "benchmarks", "docs"}, limit=20
            )
            if _is_src_py(p)
        ]
    return cands[:4]


def run_micro_mutation_check(ws: Path, target: str, max_mutants: int = 6) -> dict[str, Any]:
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
    plans: list[tuple[Path, str, ast.AST, int, int, int, str]] = []
    for sf in _select_mutation_candidates(ws, target_path):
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
            for s_idx in range(len(nd.ops)) if isinstance(nd, ast.Compare) else range(1):
                if (ln, s_idx) in seen_keys:
                    continue
                desc = _describe_and_apply_node_mutation(copy.deepcopy(nd), sub_idx=s_idx)
                if not desc:
                    continue
                seen_keys.add((ln, s_idx))
                (return_sites if isinstance(nd, ast.Return) else primary_sites).append(
                    (idx, s_idx, ln, desc)
                )
        for idx, s_idx, ln, desc in primary_sites + return_sites:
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

    ignore_fn = shutil.ignore_patterns(*(_SKIP_DIRS | {"docs", "benchmarks"}))
    killed = 0
    survivors: list[dict[str, Any]] = []
    with tempfile.TemporaryDirectory() as td:
        tmp_repo = Path(td) / "repo"
        shutil.copytree(ws, tmp_repo, symlinks=False, ignore=ignore_fn)
        tmp_env = os.environ.copy()
        tmp_env["PYTHONPATH"] = os.pathsep.join(
            [str(tmp_repo)] + ([str(tmp_repo / "src")] if (tmp_repo / "src").is_dir() else [])
        )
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
                tmp_sf.write_text(ast.unparse(m_tree) + "\n", encoding="utf-8")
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
        return {"domain": "code", "passed": all(c["passed"] for c in checks), "checks": checks}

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
        or bool(_walk_matching_files(target_path, (".py",), _SKIP_DIRS, limit=1))
        or (target_in_agents and target_path.is_dir() and any(target_path.rglob("*.py")))
    )

    pp_env = _build_pythonpath_env(ws)
    if has_py_tests:
        pytest_cmd = resolve_python_tool("pytest")
        if pytest_cmd:
            cmd = [*pytest_cmd, "-q"]
            if target != "." and target_path.exists() and (
                target_path.is_dir() or target_path.name.startswith("test_") or target_path.name.endswith("_test.py")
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
                m_cmd.extend(["--exclude", r"(^|[\\/])(\.agents|\.rk|\.venv|venv|node_modules)([\\/]|$)"])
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
            rk_gnd = _load_sibling("rk_ground")
            if rk_gnd is not None and hasattr(rk_gnd, "check_code"):
                try:
                    g_res = rk_gnd.check_code(ws, files=[target])
                    if isinstance(g_res, dict) and int(g_res.get("checks_run") or 0) > 0:
                        g_ok = g_res.get("status") == "PASS"
                        checks.append(
                            {
                                "cmd": "grounding_check",
                                "exit_code": 0 if g_ok else 1,
                                "passed": g_ok,
                                "checks_run": int(g_res.get("checks_run") or 0),
                                "issues": list(g_res.get("fix_hints") or [])[:10],
                            }
                        )
                except Exception:
                    pass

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
        if any("pytest" in str(c.get("cmd", "")) and c.get("passed") is True for c in checks):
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
    return {"domain": "code", "passed": all(c["passed"] for c in checks), "checks": checks}


def verify_critical(ws: Path, target: str) -> dict[str, Any]:
    tpath = (ws / target).resolve()
    scan_exts = (".py", ".js", ".ts", ".jsx", ".tsx", ".md", ".txt", ".json", ".yml", ".yaml", ".toml", ".sh", ".ps1", ".sql")
    issues: list[str] = []
    if tpath.is_file():
        files = [tpath]
    elif tpath.is_dir():
        files = [
            p
            for p in _walk_matching_files(tpath, scan_exts, _SKIP_DIRS, limit=80)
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
            lines = [x for x in str(st.get("stdout_tail", "")).splitlines() if x.strip()]
            deleted = [x for x in lines if len(x) >= 2 and "D" in x[:2]]
            if len(deleted) >= 10:
                issues.append(f"Destructive mass deletion pending ({len(deleted)} tracked files)")
            for ln in lines:
                path_part = ln[3:].strip()
                if re.search(
                    r"(?:^|[/\\])(?:\.env(?:\.local|\.prod)?|id_rsa|[^/\\]+\.(?:pem|key))$",
                    path_part,
                ) and not ln.startswith("??"):
                    issues.append(f"Tracked/staged sensitive file: {path_part}")

    if (ws / ".rk" / "capabilities.lock.json").is_file():
        vg = _load_sibling("rk_verify_gate")
        if vg is not None and hasattr(vg, "verify_gate_integrity"):
            ok, reason = vg.verify_gate_integrity(ws)
            if not ok:
                issues.append(f"Kernel integrity failure: {reason}")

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
            "Deterministic secret/destructive-diff check passed; final signoff required for prod mutations."
            if not issues
            else "Critical safety check failed; resolve secret leak or destructive diff."
        ),
    }


def _brief_check_label(chk: dict[str, Any]) -> str:
    raw = str(chk.get("cmd", "")).strip()
    if raw.startswith("ui_runtime_oracle"):
        return "ui_runtime"
    if raw == "anti_placeholder_check":
        return "hygiene"
    if raw == "grounding_check":
        return f"ground:{chk.get('checks_run', 0)}"
    if raw == "micro_mutation_check":
        return f"mut:{chk['killed']}/{chk['mutants_tested']}" if "killed" in chk and "mutants_tested" in chk else "mut"
    if "-m pytest" in raw or raw.startswith("pytest"):
        m = re.search(r"(\d+)\s+passed", str(chk.get("stdout_tail", "")))
        return f"pytest:{m.group(1)}" if m else "pytest"
    if "-m mypy" in raw:
        return "mypy"
    first = raw.split()[0] if raw else "?"
    base = re.split(r"[/\\]", first)[-1]
    return re.sub(r"\.exe$", "", base, flags=re.IGNORECASE) or "?"


def brief_report(res: dict[str, Any], max_chars: int = 700) -> str:
    """Token-cheap rendering of an oracle result: one line when green, failures only when red."""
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
    if isinstance(res.get("issues"), list) and res["issues"]:
        lines.append("- issues: " + "; ".join(str(x) for x in res["issues"][:5]))
    if len(lines) == 1:
        lines.append(str(res.get("note") or res.get("error") or "oracle failed"))
    return "\n".join(lines)


def main() -> int:
    _configure_stdio()
    parser = argparse.ArgumentParser(description="reliability-kernel deterministic oracle runner v1.0.0")
    parser.add_argument("--domain", required=True, choices=("code", "ui", "critical"))
    parser.add_argument("--target", default=".")
    parser.add_argument("--workspace", default=".")
    parser.add_argument("--mutate", action="store_true", help="Run AST micro-mutation check on Python tests")
    parser.add_argument("--runtime", action="store_true", help="Run headless Playwright runtime UI oracle (0 MB VRAM)")
    parser.add_argument("--strict-ui", action="store_true", help="Enable opt-in framing & layout-structure hard gates in UI runtime oracle")
    parser.add_argument("--capture", default="", help="Directory to save rendered UI viewport PNG screenshots for visual inspection")
    parser.add_argument("--brief", action="store_true", help="Compact output")
    parser.add_argument("--no-receipt", action="store_true", help="Do not write .rk/last_verify.json receipt")
    args = parser.parse_args()

    ws = Path(args.workspace).resolve()
    if args.domain == "code":
        res = verify_code(ws, args.target, mutate=args.mutate)
    elif args.domain == "ui":
        cap_dir = Path(args.capture).resolve() if str(args.capture).strip() else None
        res = verify_ui(
            ws,
            args.target,
            runtime=args.runtime,
            strict_ui=args.strict_ui,
            capture_dir=cap_dir,
        )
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
            "ts_epoch": round(time.time(), 3),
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
