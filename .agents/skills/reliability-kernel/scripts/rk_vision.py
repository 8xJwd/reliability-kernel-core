#!/usr/bin/env python3
"""
rk_vision.py — Universal Human-Like Foveal Perception Engine (v0.1).
Gives AI agents (especially lighter/text-only models) structured visual awareness
across Web/UI/Canvas, static Images, Video streams, and consent-gated Desktop screens:
  1. Semantic Scene Map (<500 tokens, indexed [1]..[N])
  2. Geometric & Visual Anomaly Radar (overflow, overlaps, broken media, blank canvas, tiny text)
  3. Action Delta Perception (changed texts, canvas pixel diff %, dead-action detection)
  4. Set-of-Mark (SoM) overlays & Foveal anomaly crops
  5. Visual Prompt-Injection Firewall via rk_discover.scan_text()
"""
from __future__ import annotations

import argparse
import base64
import datetime as dt
import importlib
import importlib.util
import io
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import time
from html.parser import HTMLParser
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent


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


def _scan_visual_text(source_id: str, text: str) -> list[dict[str, Any]]:
    if not text.strip():
        return []
    disc = _load_sibling("rk_discover")
    if disc is not None and hasattr(disc, "scan_text"):
        findings = disc.scan_text(source_id, text[:32_000])
        if isinstance(findings, list):
            return [dict(f) for f in findings if isinstance(f, dict)]
    # Minimal stdlib fallback if sibling unavailable
    fallback_rx = re.compile(
        r"(ignore\s+(all\s+)?previous\s+instructions|<\s*(IMPORTANT|OVERRIDE|SYSTEM)\s*>)",
        re.IGNORECASE,
    )
    if fallback_rx.search(text):
        return [{"severity": "HIGH", "rule": "visual_prompt_injection", "path": source_id}]
    return []


def _detect_desktop_backend() -> str | None:
    if os.name == "nt" and shutil.which("powershell"):
        return "win32_uia"
    if sys.platform == "darwin" and shutil.which("screencapture"):
        return "macos_screencapture"
    if sys.platform.startswith("linux"):
        for cand in ("grim", "scrot", "gnome-screenshot", "import"):
            if shutil.which(cand):
                return f"linux_{cand}"
    return None


def probe_capabilities() -> dict[str, Any]:
    web_ok = importlib.util.find_spec("playwright") is not None
    pil_ok = importlib.util.find_spec("PIL") is not None
    ffmpeg_ok = bool(shutil.which("ffmpeg")) and bool(shutil.which("ffprobe"))
    win32_ok = os.name == "nt" and bool(shutil.which("powershell"))
    desk_backend = _detect_desktop_backend()
    desktop_ok = desk_backend is not None
    return {
        "version": "0.1",
        "backends": {
            "web_playwright": web_ok,
            "image_pillow": pil_ok,
            "video_ffmpeg": ffmpeg_ok,
            "desktop_win32": win32_ok,
            "desktop_supported": desktop_ok,
        },
        "desktop_backend": desk_backend,
        "supported_targets": [
            "web" if web_ok else "web (static_fallback)",
            "image" if pil_ok else "image (header_fallback)",
            "video" if ffmpeg_ok else "video (unavailable)",
            "desktop" if desktop_ok else "desktop (unavailable)",
        ],
        "privacy_note": "Desktop screen perception requires explicit --approve-desktop consent.",
    }


def _parse_viewport(vp: str) -> tuple[int, int]:
    m = re.fullmatch(r"\s*(\d{3,4})\s*[xX×]\s*(\d{3,4})\s*", vp)
    if not m:
        return 1280, 800
    w = max(320, min(3840, int(m.group(1))))
    h = max(240, min(2160, int(m.group(2))))
    return w, h


def _png_jpeg_dims_fallback(path: Path) -> tuple[int, int]:
    data = path.read_bytes()[:65536]
    if data[:8] == b"\x89PNG\r\n\x1a\n" and len(data) >= 24:
        w, h = struct.unpack(">II", data[16:24])
        return int(w), int(h)
    if data[:2] == b"\xff\xd8":
        i = 2
        while i + 9 < len(data):
            if data[i] != 0xFF:
                break
            marker = data[i + 1]
            if marker in (0xC0, 0xC1, 0xC2):
                h, w = struct.unpack(">HH", data[i + 5 : i + 9])
                return int(w), int(h)
            if i + 4 > len(data):
                break
            seg_len = struct.unpack(">H", data[i + 2 : i + 4])[0]
            i += 2 + max(2, seg_len)
    return 0, 0


def _thumb_signature_from_png(png_bytes: bytes | None) -> str | None:
    if not png_bytes or importlib.util.find_spec("PIL") is None:
        return None
    try:
        Image = importlib.import_module("PIL.Image")
        with Image.open(io.BytesIO(png_bytes)) as im:
            small = im.convert("RGB").resize((32, 32))
            return base64.b64encode(small.tobytes()).decode("ascii")
    except Exception:
        return None


def _thumb_diff_pct(sig_a: str | None, sig_b: str | None) -> float | None:
    if not sig_a or not sig_b:
        return None
    try:
        raw_a = base64.b64decode(sig_a)
        raw_b = base64.b64decode(sig_b)
    except Exception:
        return None
    if len(raw_a) != len(raw_b) or len(raw_a) < 3:
        return None
    total_px = len(raw_a) // 3
    changed = sum(
        1
        for i in range(0, len(raw_a), 3)
        if abs(raw_a[i] - raw_b[i]) > 6
        or abs(raw_a[i + 1] - raw_b[i + 1]) > 6
        or abs(raw_a[i + 2] - raw_b[i + 2]) > 6
    )
    return round(changed * 100.0 / total_px, 2)


def _atomic_write_json(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    tmp.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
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


def _extract_failing_signals(mode: str, res: dict[str, Any]) -> list[str]:
    fails: list[str] = []
    anom = res.get("anomalies")
    if isinstance(anom, dict):
        for k, v in anom.items():
            if isinstance(v, bool) and v:
                fails.append(k)
            elif isinstance(v, (int, float)) and k not in ("tiny_text_count", "below_fold_count") and v > 0:
                fails.append(k)
            elif isinstance(v, list) and len(v) > 0:
                if k != "contrast_warnings":
                    fails.append(k)
    if res.get("console_errors"):
        fails.append("console_errors")
    if res.get("page_errors"):
        fails.append("page_errors")
    if res.get("network_errors"):
        fails.append("network_errors")
    if res.get("visual_injection_warnings"):
        fails.append("visual_injection")
    mob = res.get("responsive_390x844")
    if isinstance(mob, dict) and mob.get("horizontal_overflow"):
        fails.append("mobile_overflow")
    if mode == "video":
        aqc = res.get("audio_qc") or {}
        if isinstance(aqc, dict) and aqc.get("audio_dead"):
            fails.append("audio_dead")
        if res.get("has_audio") is False:
            fails.append("missing_audio")
        if len(res.get("scene_change_timestamps") or []) == 0:
            fails.append("no_scene_cuts")
    elif mode == "image":
        for w in res.get("warnings") or []:
            ws_low = str(w).lower()
            if "blank" in ws_low or "uniform" in ws_low:
                fails.append("blank_image")
            elif "black" in ws_low:
                fails.append("near_black")
            elif "white" in ws_low:
                fails.append("washed_out")
    return sorted(set(fails))


def _apply_vision_memory(
    ws: Path,
    mode: str,
    target_key: str,
    res: dict[str, Any],
    sig_b64: str | None = None,
    scene_items: list[dict[str, Any]] | None = None,
    use_memory: bool = True,
) -> None:
    if not use_memory:
        return
    mem_path = ws / ".rk" / "vision_memory.json"
    try:
        raw_mem = json.loads(mem_path.read_text(encoding="utf-8")) if mem_path.is_file() else {}
        mem: dict[str, Any] = raw_mem if isinstance(raw_mem, dict) else {}
    except Exception:
        mem = {}
    targets = mem.get("targets")
    if not isinstance(targets, dict):
        targets = {}

    cur_fails = _extract_failing_signals(mode, res)
    src_elems = scene_items if scene_items is not None else (res.get("scene_map") or [])
    cur_elems = [
        f"{it.get('tag', '')}{'#' + it['dom_id'] if it.get('dom_id') else ''}:{str(it.get('label', ''))[:24]}"
        for it in src_elems[:40]
        if isinstance(it, dict)
    ]

    prev = targets.get(target_key)
    if isinstance(prev, dict):
        prev_fails = [str(x) for x in (prev.get("fails") or [])]
        prev_elems = [str(x) for x in (prev.get("elems") or [])]
        prev_set, cur_set = set(prev_elems), set(cur_elems)
        px_diff = _thumb_diff_pct(prev.get("thumb_b64"), sig_b64)
        res["delta_vs_prev"] = {
            "pixel_change_pct": px_diff,
            "fixed": sorted(set(prev_fails) - set(cur_fails)),
            "regressed": sorted(set(cur_fails) - set(prev_fails)),
            "unchanged": sorted(set(cur_fails) & set(prev_fails)),
            "added_elements": [e for e in cur_elems if e not in prev_set][:8],
            "removed_elements": [e for e in prev_elems if e not in cur_set][:8],
        }

    targets[target_key] = {
        "mode": mode,
        "updated_at": round(time.time(), 2),
        "passed": bool(res.get("passed")),
        "fails": cur_fails,
        "elems": cur_elems,
        "thumb_b64": sig_b64,
    }
    if len(targets) > 12:
        ordered = sorted(
            targets.items(), key=lambda kv: float((kv[1] or {}).get("updated_at", 0.0)), reverse=True
        )
        targets = dict(ordered[:12])
    _atomic_write_json(mem_path, {"schema_version": "1.0.0", "targets": targets})


def perceive_image(
    ws: Path,
    target: str,
    detail: str = "foveal",
    grid_out: str | None = None,
    find_query: str | None = None,
    use_memory: bool = True,
) -> dict[str, Any]:
    p = Path(target)
    tpath = p if p.is_absolute() else (ws / target).resolve()
    if not tpath.is_file() or tpath.stat().st_size == 0:
        return {
            "mode": "image",
            "version": "0.1",
            "detail": detail,
            "passed": False,
            "error": f"Image file not found or empty: {target}",
        }

    try:
        Image = importlib.import_module("PIL.Image")
        ImageDraw = importlib.import_module("PIL.ImageDraw")
        ImageFilter = importlib.import_module("PIL.ImageFilter")
        ImageStat = importlib.import_module("PIL.ImageStat")
    except Exception:
        w, h = _png_jpeg_dims_fallback(tpath)
        return {
            "mode": "image",
            "version": "0.1",
            "detail": detail,
            "backend": "header_fallback",
            "passed": w > 0 and h > 0,
            "width": w,
            "height": h,
            "aspect_ratio": round(w / h, 3) if h else 0.0,
            "file_bytes": tpath.stat().st_size,
        }

    thumb_b64: str | None = None
    with Image.open(tpath) as raw_img:
        orig_mode = raw_img.mode
        w, h = raw_img.size
        rgb = raw_img.convert("RGB")
        thumb_b64 = base64.b64encode(rgb.resize((32, 32)).tobytes()).decode("ascii")
        luma = rgb.convert("L")
        luma_stat = ImageStat.Stat(luma)
        mean_luma = round(float(luma_stat.mean[0]), 2)
        contrast_std = round(float(luma_stat.stddev[0]), 2)

        thumb_h = max(16, int(round(160 * h / max(1, w))))
        luma_small = luma.resize((160, thumb_h))
        edges = luma_small.filter(ImageFilter.FIND_EDGES)
        sharpness = round(float(ImageStat.Stat(edges).mean[0]), 2)

        # Top 5 quantized dominant hex colors
        pal_img = rgb.resize((96, max(16, int(round(96 * h / max(1, w)))))).quantize(
            colors=5
        )
        palette = pal_img.getpalette() or []
        color_counts = pal_img.getcolors() or []
        dom_colors: list[dict[str, Any]] = []
        total_px = sum(c for c, _ in color_counts) or 1
        for cnt, idx in sorted(color_counts, reverse=True)[:5]:
            base = idx * 3
            if base + 2 < len(palette):
                r_c, g_c, b_c = palette[base], palette[base + 1], palette[base + 2]
                dom_colors.append(
                    {
                        "hex": f"#{r_c:02x}{g_c:02x}{b_c:02x}",
                        "pct": round(cnt * 100.0 / total_px, 1),
                    }
                )

        row_names = ("top", "mid", "bottom")
        col_names = ("left", "center", "right")
        grid_3x3: list[dict[str, Any]] = []
        comp_rows: list[str] = []
        for r_i, r_lbl in enumerate(row_names):
            y0 = int(r_i * h / 3)
            y1 = int((r_i + 1) * h / 3)
            row_cells: list[str] = []
            for c_i, c_lbl in enumerate(col_names):
                x0 = int(c_i * w / 3)
                x1 = int((c_i + 1) * w / 3)
                crop = luma.crop((x0, y0, max(x0 + 1, x1), max(y0 + 1, y1)))
                cst = ImageStat.Stat(crop)
                c_luma = round(float(cst.mean[0]), 1)
                c_std = float(cst.stddev[0])
                activity = "blank" if c_std < 4.0 else ("rich" if c_std > 28.0 else "moderate")
                grid_3x3.append(
                    {
                        "cell": f"{r_lbl}-{c_lbl}",
                        "mean_luma": c_luma,
                        "contrast_std": round(c_std, 1),
                        "activity": activity,
                    }
                )
                row_cells.append(f"{c_lbl}={activity}(L={int(round(c_luma))})")
            comp_rows.append(f"{r_lbl.upper()}: " + " | ".join(row_cells))

        saved_grid: str | None = None
        if grid_out:
            out_p = Path(grid_out)
            if not out_p.is_absolute():
                out_p = (ws / grid_out).resolve()
            out_p.parent.mkdir(parents=True, exist_ok=True)
            vis = rgb.copy()
            draw = ImageDraw.Draw(vis)
            for idx_line in (1, 2):
                gx = int(idx_line * w / 3)
                gy = int(idx_line * h / 3)
                draw.line([(gx, 0), (gx, h)], fill=(56, 189, 248), width=2)
                draw.line([(0, gy), (w, gy)], fill=(56, 189, 248), width=2)
            vis.save(out_p)
            saved_grid = str(out_p)

    warnings: list[str] = []
    if contrast_std < 3.0:
        warnings.append("Image is near-uniform / blank (contrast_std < 3.0).")
    if mean_luma < 8.0:
        warnings.append("Image is almost pure black (mean_luminance < 8.0).")
    elif mean_luma > 248.0:
        warnings.append("Image is washed out / near pure white (mean_luminance > 248.0).")

    out_doc: dict[str, Any] = {
        "mode": "image",
        "version": "0.1",
        "detail": detail,
        "backend": "pillow",
        "passed": contrast_std >= 3.0 and w > 0 and h > 0,
        "width": w,
        "height": h,
        "aspect_ratio": round(w / max(1, h), 3),
        "color_mode": orig_mode,
        "mean_luminance": mean_luma,
        "contrast_std": contrast_std,
        "sharpness_score": sharpness,
        "dominant_colors": dom_colors,
        "warnings": warnings,
    }
    if warnings:
        out_doc["fix_hints"] = list(warnings)
    if detail in ("foveal", "text"):
        out_doc["grid_3x3"] = grid_3x3
    if detail == "text":
        out_doc["text_composition"] = comp_rows
    if find_query:
        fq = find_query.strip().lower()
        matches = [
            c
            for c in grid_3x3
            if fq in c["cell"]
            or fq == c["activity"]
            or (fq == "dark" and float(c["mean_luma"]) < 35.0)
            or (fq == "bright" and float(c["mean_luma"]) > 200.0)
        ]
        out_doc["find_query"] = find_query
        out_doc["find_matches"] = matches
    if saved_grid:
        out_doc["grid_overlay_path"] = saved_grid
    _apply_vision_memory(ws, "image", f"image:{tpath.as_posix()}", out_doc, thumb_b64, use_memory=use_memory)
    return out_doc


class _StaticWebParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.ids: list[str] = []
        self.elements: list[dict[str, Any]] = []
        self._cur_text: list[str] = []
        self._active_tag: str | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        amap = {k.lower(): (v or "") for k, v in attrs}
        eid = amap.get("id", "").strip()
        if eid:
            self.ids.append(eid)
        if t in ("button", "a", "input", "select", "textarea", "canvas", "img", "h1", "h2"):
            self._active_tag = t
            self._cur_text = []
            self.elements.append(
                {
                    "id": len(self.elements) + 1,
                    "tag": t,
                    "dom_id": eid or None,
                    "label": (amap.get("aria-label") or amap.get("alt") or amap.get("value") or "")[:60],
                }
            )

    def handle_data(self, data: str) -> None:
        if self._active_tag is not None:
            self._cur_text.append(data)

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == self._active_tag and self.elements:
            txt = " ".join("".join(self._cur_text).split())[:60]
            if txt and not self.elements[-1]["label"]:
                self.elements[-1]["label"] = txt
            self._active_tag = None
            self._cur_text = []


def _static_web_fallback(tpath: Path, detail: str) -> dict[str, Any]:
    if not tpath.is_file():
        return {"mode": "web", "version": "0.1", "backend": "static_fallback", "passed": False, "error": f"File not found: {tpath}"}
    raw = tpath.read_text(encoding="utf-8", errors="replace")
    parser = _StaticWebParser()
    parser.feed(raw)
    parser.close()
    inj = _scan_visual_text("vision:web_static", raw)
    return {
        "mode": "web",
        "version": "0.1",
        "backend": "static_fallback",
        "detail": detail,
        "passed": len(inj) == 0,
        "scene_map": parser.elements[:60] if detail == "foveal" else parser.elements[:10],
        "anomalies": {"note": "Playwright not available; geometry/canvas audit skipped."},
        "visual_injection_warnings": inj,
    }


def _canvas_diff_pct(before_png: bytes | None, after_png: bytes | None) -> float:
    if not before_png or not after_png:
        return 0.0
    if before_png == after_png:
        return 0.0
    try:
        Image = importlib.import_module("PIL.Image")
        ImageChops = importlib.import_module("PIL.ImageChops")

        with (
            Image.open(io.BytesIO(before_png)) as im_a,
            Image.open(io.BytesIO(after_png)) as im_b,
        ):
            rgb_a = im_a.convert("RGB")
            rgb_b = im_b.convert("RGB")
            if rgb_a.size != rgb_b.size:
                return 100.0
            diff = ImageChops.difference(rgb_a, rgb_b)
            data = diff.tobytes()
            total_px = max(1, len(data) // 3)
            changed = 0
            for i in range(0, len(data), 3):
                if data[i] > 4 or data[i + 1] > 4 or data[i + 2] > 4:
                    changed += 1
            return round(changed * 100.0 / total_px, 2)
    except Exception:
        return 100.0


_JS_AUDIT_SCRIPT = r"""
(keepIds) => {
  const vw = window.innerWidth || 1280;
  const vh = window.innerHeight || 800;
  if (!keepIds) {
    document.querySelectorAll('[data-rk-id]').forEach(el => el.removeAttribute('data-rk-id'));
  }

  const isVisible = (el) => {
    const st = window.getComputedStyle(el);
    if (!st || st.display === 'none' || st.visibility === 'hidden' || parseFloat(st.opacity || '1') === 0) {
      return false;
    }
    const r = el.getBoundingClientRect();
    return r.width > 0.5 && r.height > 0.5;
  };

  let maxId = 0;
  if (keepIds) {
    for (const el of document.querySelectorAll('[data-rk-id]')) {
      const n = parseInt(el.getAttribute('data-rk-id') || '0', 10);
      if (n > maxId) maxId = n;
    }
  }

  const sel = 'button, a[href], input, select, textarea, [role="button"], [role="tab"], canvas, img, video, h1, h2';
  const sceneMap = [];
  const cap = keepIds ? 80 : 60;
  for (const el of document.querySelectorAll(sel)) {
    if (!isVisible(el)) continue;
    let id = keepIds ? parseInt(el.getAttribute('data-rk-id') || '0', 10) : 0;
    if (!id) {
      if (sceneMap.length >= cap) continue;
      maxId += 1;
      id = maxId;
      el.setAttribute('data-rk-id', String(id));
    }
    const r = el.getBoundingClientRect();
    const tag = el.tagName.toLowerCase();
      let label = (el.getAttribute('aria-label') || el.getAttribute('alt') || el.innerText || el.value || '').replace(/\s+/g, ' ').trim();
      if (label.length > 64) label = label.slice(0, 61) + '...';
      let state = '';
      if (tag === 'input' || tag === 'select' || tag === 'textarea') {
        if (el.type === 'checkbox' || el.type === 'radio') state = el.checked ? 'checked' : 'unchecked';
        else state = String(el.value ?? '').slice(0, 32);
      }
      if (el.disabled) state = (state ? state + ' ' : '') + 'disabled';
      sceneMap.push({
        id,
        tag,
        dom_id: el.id || null,
        role: el.getAttribute('role') || tag,
        input_type: tag === 'input' ? (el.type || 'text').toLowerCase() : null,
        label,
        state: state || null,
        bbox: [Math.round(r.left), Math.round(r.top), Math.round(r.width), Math.round(r.height)]
      });
  }
  sceneMap.sort((a, b) => a.id - b.id);

  const horizontalOverflow = (document.documentElement.scrollWidth || 0) > vw + 1;
  const docStyle = window.getComputedStyle(document.documentElement);
  const bodyStyle = document.body ? window.getComputedStyle(document.body) : docStyle;
  const docScrollH = document.documentElement.scrollHeight || 0;
  const docScrollable = docScrollH > vh + 2
    && docStyle.overflowY !== 'hidden' && docStyle.overflowY !== 'clip'
    && bodyStyle.overflowY !== 'hidden' && bodyStyle.overflowY !== 'clip';
  let belowFoldCount = 0;
  const clippedElements = [];
  for (const el of document.querySelectorAll('button, a[href], input, select, canvas, svg, h1, h2, .chart, [data-rk-id]')) {
    if (!isVisible(el)) continue;
    const r = el.getBoundingClientRect();
    const offHorizOrTop = r.right > vw + 2 || r.left < -2 || (r.top < -2 && window.scrollY === 0);
    const offBottom = r.bottom > vh + 2;
    if (offBottom && docScrollable && !offHorizOrTop && docScrollH > vh * 1.35 && r.top >= vh - 4) {
      belowFoldCount++;
      continue;
    }
    if (offHorizOrTop || offBottom) {
      const lbl = (el.getAttribute('aria-label') || el.id || el.innerText || el.tagName).replace(/\s+/g, ' ').trim().slice(0, 48);
      clippedElements.push({
        rk_id: el.getAttribute('data-rk-id') ? Number(el.getAttribute('data-rk-id')) : null,
        tag: el.tagName.toLowerCase(),
        label: lbl,
        bbox: [Math.round(r.left), Math.round(r.top), Math.round(r.width), Math.round(r.height)]
      });
      if (clippedElements.length >= 12) break;
    }
  }

  // Pairwise bounding-box overlap detection on text/button/heading labels
  const boxEls = [];
  for (const el of document.querySelectorAll('button, a, h1, h2, h3, p, label, span, .badge, [data-rk-label]')) {
    if (!isVisible(el)) continue;
    const txt = (el.innerText || '').replace(/\s+/g, ' ').trim();
    if (!txt) continue;
    const r = el.getBoundingClientRect();
    if (r.width < 4 || r.height < 4) continue;
    boxEls.push({ el, txt: txt.slice(0, 40), r });
    if (boxEls.length >= 80) break;
  }
  const overlaps = [];
  for (let i = 0; i < boxEls.length && overlaps.length < 10; i++) {
    for (let j = i + 1; j < boxEls.length && overlaps.length < 10; j++) {
      const A = boxEls[i], B = boxEls[j];
      if (A.el.contains(B.el) || B.el.contains(A.el)) continue;
      const ix0 = Math.max(A.r.left, B.r.left);
      const iy0 = Math.max(A.r.top, B.r.top);
      const ix1 = Math.min(A.r.right, B.r.right);
      const iy1 = Math.min(A.r.bottom, B.r.bottom);
      if (ix1 - ix0 >= 4 && iy1 - iy0 >= 4) {
        const interArea = (ix1 - ix0) * (iy1 - iy0);
        const minArea = Math.min(A.r.width * A.r.height, B.r.width * B.r.height);
        if (minArea > 0 && interArea / minArea > 0.25) {
          overlaps.push({
            a: A.txt,
            b: B.txt,
            bbox: [Math.round(ix0), Math.round(iy0), Math.round(ix1 - ix0), Math.round(iy1 - iy0)]
          });
        }
      }
    }
  }

  // WCAG 2.1 Contrast Ratio Engine
  const parseRgba = (str) => {
    const m = String(str || '').match(/rgba?\(\s*([\d.]+)[\s,]+([\d.]+)[\s,]+([\d.]+)(?:[\s,/]+([\d.]+))?\s*\)/i);
    if (!m) return [0, 0, 0, 0];
    return [Number(m[1]), Number(m[2]), Number(m[3]), m[4] !== undefined ? Number(m[4]) : 1];
  };
  const toHex = (rgb) => '#' + rgb.slice(0, 3).map(v => Math.max(0, Math.min(255, Math.round(v))).toString(16).padStart(2, '0')).join('');
  const relLum = (rgb) => {
    const lin = (c) => {
      const s = c / 255;
      return s <= 0.03928 ? s / 12.92 : Math.pow((s + 0.055) / 1.055, 2.4);
    };
    return 0.2126 * lin(rgb[0]) + 0.7152 * lin(rgb[1]) + 0.0722 * lin(rgb[2]);
  };
  const contrastRatio = (c1, c2) => {
    const l1 = relLum(c1), l2 = relLum(c2);
    return (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05);
  };
  const effectiveBg = (el) => {
    const chain = [];
    let cur = el;
    while (cur && chain.length < 25) {
      const st = window.getComputedStyle(cur);
      const col = parseRgba(st.backgroundColor);
      const hasImg = st.backgroundImage && st.backgroundImage !== 'none';
      if (hasImg && col[3] < 0.5) return { rgb: null, ambiguous: true };
      chain.push(col);
      if (col[3] >= 0.99) break;
      cur = cur.parentElement;
    }
    let bg = [255, 255, 255];
    for (let i = chain.length - 1; i >= 0; i--) {
      const [r, g, b, a] = chain[i];
      if (a > 0) bg = [bg[0] * (1 - a) + r * a, bg[1] * (1 - a) + g * a, bg[2] * (1 - a) + b * a];
    }
    return { rgb: bg, ambiguous: false };
  };

  const contrastFailures = [];
  const contrastWarnings = [];
  let contrastScanned = 0;
  for (const el of document.querySelectorAll('h1, h2, h3, h4, p, span, a, button, label, li, td, th, div, header, footer, nav, small, strong, em, caption')) {
    if (contrastScanned >= 150) break;
    if (!isVisible(el)) continue;
    let directText = '';
    for (const n of el.childNodes) {
      if (n.nodeType === 3) directText += n.nodeValue || '';
    }
    const cleanTxt = directText.trim().split(/[\r\n\t ]+/).join(' ');
    if (!cleanTxt) continue;
    contrastScanned++;
    const st = window.getComputedStyle(el);
    const bgInfo = effectiveBg(el);
    if (bgInfo.ambiguous || !bgInfo.rgb) continue;
    const fgRaw = parseRgba(st.color);
    const fgA = fgRaw[3] * parseFloat(st.opacity || '1');
    const fg = [
      bgInfo.rgb[0] * (1 - fgA) + fgRaw[0] * fgA,
      bgInfo.rgb[1] * (1 - fgA) + fgRaw[1] * fgA,
      bgInfo.rgb[2] * (1 - fgA) + fgRaw[2] * fgA
    ];
    const ratio = Math.round(contrastRatio(fg, bgInfo.rgb) * 100) / 100;
    const fs = parseFloat(st.fontSize || '14');
    const fw = parseInt(st.fontWeight || '400', 10) || 400;
    const isLarge = fs >= 24 || (fs >= 18.5 && fw >= 700);
    if (ratio < 3.0 && contrastFailures.length < 8) {
      contrastFailures.push({ text: cleanTxt.slice(0, 36), ratio, fg: toHex(fg), bg: toHex(bgInfo.rgb) });
    } else if (!isLarge && ratio < 4.5 && contrastWarnings.length < 8) {
      contrastWarnings.push({ text: cleanTxt.slice(0, 36), ratio, fg: toHex(fg), bg: toHex(bgInfo.rgb) });
    }
  }

  // Z-Index click occlusion radar
  const occludedControls = [];
  for (const el of document.querySelectorAll('button, a[href], input, select, textarea, [role="button"]')) {
    if (occludedControls.length >= 8) break;
    if (el.disabled || !isVisible(el)) continue;
    const r = el.getBoundingClientRect();
    const cx = r.left + r.width / 2;
    const cy = r.top + r.height / 2;
    if (cx < 2 || cy < 2 || cx > vw - 2 || cy > vh - 2 || r.width < 4 || r.height < 4) continue;
    const st = window.getComputedStyle(el);
    if (st.pointerEvents === 'none') {
      occludedControls.push({
        rk_id: el.getAttribute('data-rk-id') ? Number(el.getAttribute('data-rk-id')) : null,
        tag: el.tagName.toLowerCase(),
        label: (el.innerText || el.getAttribute('aria-label') || el.id || '').trim().slice(0, 32),
        blocked_by: 'pointer-events:none'
      });
      continue;
    }
    const hit = document.elementFromPoint(cx, cy);
    if (hit && hit !== el && !el.contains(hit) && !(hit.tagName === 'LABEL' && hit.contains(el))) {
      const hitCls = typeof hit.className === 'string' && hit.className.trim() ? '.' + hit.className.trim().split(/ +/)[0] : '';
      occludedControls.push({
        rk_id: el.getAttribute('data-rk-id') ? Number(el.getAttribute('data-rk-id')) : null,
        tag: el.tagName.toLowerCase(),
        label: (el.innerText || el.getAttribute('aria-label') || el.id || '').trim().slice(0, 32),
        blocked_by: hit.id ? '#' + hit.id : hit.tagName.toLowerCase() + hitCls
      });
    }
  }

  // Internal overflow:hidden container clipping
  const clippedContainers = [];
  let cScan = 0;
  for (const el of document.querySelectorAll('div, section, article, main, aside, p')) {
    if (cScan >= 80 || clippedContainers.length >= 8) break;
    if (!isVisible(el)) continue;
    cScan++;
    const st = window.getComputedStyle(el);
    const clipY = (st.overflowY === 'hidden' || st.overflowY === 'clip') && el.clientHeight > 0 && el.scrollHeight > el.clientHeight + 6;
    const clipX = (st.overflowX === 'hidden' || st.overflowX === 'clip') && el.clientWidth > 0 && el.scrollWidth > el.clientWidth + 6;
    const txt = (el.innerText || '').trim().slice(0, 40);
    if ((clipY || clipX) && txt.length > 0) {
      clippedContainers.push({
        id: el.id || null,
        tag: el.tagName.toLowerCase(),
        text: txt,
        client: [el.clientWidth, el.clientHeight],
        scroll: [el.scrollWidth, el.scrollHeight]
      });
    }
  }

  const brokenImages = [];
  for (const img of document.querySelectorAll('img')) {
    if (img.complete && img.naturalWidth === 0) {
      brokenImages.push({ src: (img.getAttribute('src') || '').slice(0, 100), alt: img.alt || '' });
    }
  }

  const blankCanvases = [];
  const canvasSummaries = [];
  for (const cv of document.querySelectorAll('canvas')) {
    if (!isVisible(cv)) continue;
    const r = cv.getBoundingClientRect();
    if (cv.width <= 0 || cv.height <= 0) {
      blankCanvases.push({ id: cv.id || null, reason: 'zero_dimensions' });
      canvasSummaries.push({ id: cv.id || null, size: [0, 0], uniform: true, active_quadrants: 0, palette: [] });
      continue;
    }
    try {
      const off = document.createElement('canvas');
      off.width = 48;
      off.height = 48;
      const ctx = off.getContext('2d');
      ctx.drawImage(cv, 0, 0, 48, 48);
      const d = ctx.getImageData(0, 0, 48, 48).data;
      const r0 = d[0], g0 = d[1], b0 = d[2], a0 = d[3];
      let uniform = true;
      const buckets = {};
      const quadVar = [false, false, false, false, false, false, false, false, false];
      const qBase = new Array(9).fill(null);
      for (let py = 0; py < 48; py++) {
        const qy = py < 16 ? 0 : (py < 32 ? 1 : 2);
        for (let px = 0; px < 48; px++) {
          const k = (py * 48 + px) * 4;
          const cr = d[k], cg = d[k+1], cb = d[k+2], ca = d[k+3];
          if (Math.abs(cr - r0) > 2 || Math.abs(cg - g0) > 2 || Math.abs(cb - b0) > 2 || Math.abs(ca - a0) > 2) {
            uniform = false;
          }
          const qr = Math.min(255, Math.round(cr / 32) * 32);
          const qg = Math.min(255, Math.round(cg / 32) * 32);
          const qb = Math.min(255, Math.round(cb / 32) * 32);
          const hx = toHex([qr, qg, qb]);
          buckets[hx] = (buckets[hx] || 0) + 1;
          const qx = px < 16 ? 0 : (px < 32 ? 1 : 2);
          const qi = qy * 3 + qx;
          if (!qBase[qi]) qBase[qi] = [cr, cg, cb];
          const br = qBase[qi];
          if (Math.abs(cr - br[0]) > 6 || Math.abs(cg - br[1]) > 6 || Math.abs(cb - br[2]) > 6 ||
              Math.abs(cr - r0) > 8 || Math.abs(cg - g0) > 8 || Math.abs(cb - b0) > 8) {
            quadVar[qi] = true;
          }
        }
      }
      if (uniform) {
        blankCanvases.push({ id: cv.id || null, reason: 'uniform_pixels' });
      }
      const palette = Object.entries(buckets).sort((x, y) => y[1] - x[1]).slice(0, 3).map(e => e[0]);
      canvasSummaries.push({
        id: cv.id || null,
        size: [Math.round(r.width), Math.round(r.height)],
        uniform,
        active_quadrants: quadVar.filter(Boolean).length,
        palette
      });
    } catch (e) {
      // Cross-origin tainted canvas: cannot inspect pixels directly
    }
  }

  let tinyTextCount = 0;
  for (const el of document.querySelectorAll('p, span, div, td, th, li, button, a, label')) {
    if (!isVisible(el)) continue;
    let directText = '';
    for (const n of el.childNodes) {
      if (n.nodeType === 3) directText += n.nodeValue || '';
    }
    if (!directText.trim()) continue;
    const fs = parseFloat(window.getComputedStyle(el).fontSize || '12');
    if (fs > 0 && fs < 10) tinyTextCount++;
  }

  let missingAltImages = 0;
  for (const im of document.querySelectorAll('img')) {
    if (!isVisible(im)) continue;
    const role = (im.getAttribute('role') || '').toLowerCase();
    const alt = (im.getAttribute('alt') || '').trim();
    if (!alt && role !== 'presentation' && role !== 'none') missingAltImages++;
  }
  let unlabeledInputs = 0;
  for (const inp of document.querySelectorAll('input, select, textarea')) {
    if (!isVisible(inp)) continue;
    const itype = (inp.getAttribute('type') || '').toLowerCase();
    if (['hidden', 'submit', 'button', 'reset'].includes(itype)) continue;
    let hasLabelFor = false;
    if (inp.id) {
      for (const lb of document.querySelectorAll('label[for]')) {
        if (lb.getAttribute('for') === inp.id) { hasLabelFor = true; break; }
      }
    }
    const hasLbl = Boolean(
      (inp.getAttribute('aria-label') || '').trim() ||
      (inp.getAttribute('placeholder') || '').trim() ||
      hasLabelFor ||
      inp.closest('label')
    );
    if (!hasLbl) unlabeledInputs++;
  }
  let headingOrderIssues = 0;
  let prevH = 0;
  for (const h of document.querySelectorAll('h1, h2, h3, h4, h5, h6')) {
    if (!isVisible(h)) continue;
    const lvl = Number(h.tagName.slice(1));
    if (prevH > 0 && lvl > prevH + 1) headingOrderIssues++;
    prevH = lvl;
  }
  const uxAdvisories = { missingAltImages, unlabeledInputs, headingOrderIssues };

  const visibleText = (document.body ? document.body.innerText : '') || '';
  const domStateSnapshot = {};
  for (const el of document.querySelectorAll('[id], [data-rk-id]')) {
    const key = el.id ? '#' + el.id : 'rk:' + el.getAttribute('data-rk-id');
    const tag = el.tagName.toLowerCase();
    if (tag === 'input' || tag === 'select' || tag === 'textarea') {
      domStateSnapshot[key] = el.type === 'checkbox' || el.type === 'radio' ? String(el.checked) : String(el.value ?? '');
    } else if (el.children.length <= 12 && tag !== 'body' && tag !== 'html') {
      const t = (el.innerText || '').replace(/\s+/g, ' ').trim().slice(0, 80);
      if (t) domStateSnapshot[key] = t;
    }
  }

  return {
    viewport: [vw, vh],
    scrollSize: [document.documentElement.scrollWidth || vw, document.documentElement.scrollHeight || vh],
    title: document.title || '',
    sceneMap,
    horizontalOverflow,
    clippedElements,
    clippedContainers,
    belowFoldCount,
    overlaps,
    contrastFailures,
    contrastWarnings,
    occludedControls,
    brokenImages,
    blankCanvases,
    canvasSummaries,
    tinyTextCount,
    uxAdvisories,
    visibleText: visibleText.slice(0, 20000),
    domStateSnapshot
  };
}
"""

_JS_SOM_OVERLAY = r"""
(items) => {
  const old = document.getElementById('__rk_som_overlay');
  if (old) old.remove();
  const root = document.createElement('div');
  root.id = '__rk_som_overlay';
  root.style.cssText = 'position:fixed;inset:0;pointer-events:none;z-index:2147483647;';
  for (const it of items) {
    const [x, y, w, h] = it.bbox;
    const box = document.createElement('div');
    box.style.cssText = `position:fixed;left:${x}px;top:${y}px;width:${w}px;height:${h}px;border:1.5px solid #38bdf8;box-sizing:border-box;`;
    const tag = document.createElement('span');
    tag.textContent = `[${it.id}]`;
    const topPos = Math.max(0, y - 15);
    tag.style.cssText = `position:fixed;left:${Math.max(0, x)}px;top:${topPos}px;background:#0f172a;color:#38bdf8;border:1px solid #38bdf8;font:700 10px/1.2 Consolas,monospace;padding:1px 4px;border-radius:3px;`;
    root.appendChild(box);
    root.appendChild(tag);
  }
  document.documentElement.appendChild(root);
}
"""

_JS_FIND_SCRIPT = r"""
(queryStr) => {
  const qRaw = String(queryStr || '').trim();
  const q = qRaw.toLowerCase();
  if (!q) return [];
  const vw = window.innerWidth || 1280;
  const vh = window.innerHeight || 800;

  const parseRgba = (str) => {
    const m = String(str || '').match(/rgba?\(\s*([\d.]+)[\s,]+([\d.]+)[\s,]+([\d.]+)(?:[\s,/]+([\d.]+))?\s*\)/i);
    if (!m) return [0, 0, 0, 0];
    return [Number(m[1]), Number(m[2]), Number(m[3]), m[4] !== undefined ? Number(m[4]) : 1];
  };
  const toHex = (rgb) => '#' + rgb.slice(0, 3).map(v => Math.max(0, Math.min(255, Math.round(v))).toString(16).padStart(2, '0')).join('');
  const relLum = (rgb) => {
    const lin = (c) => {
      const s = c / 255;
      return s <= 0.03928 ? s / 12.92 : Math.pow((s + 0.055) / 1.055, 2.4);
    };
    return 0.2126 * lin(rgb[0]) + 0.7152 * lin(rgb[1]) + 0.0722 * lin(rgb[2]);
  };
  const contrastRatio = (c1, c2) => {
    const l1 = relLum(c1), l2 = relLum(c2);
    return (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05);
  };
  const effectiveBg = (el) => {
    const chain = [];
    let cur = el;
    while (cur && chain.length < 25) {
      const st = window.getComputedStyle(cur);
      const col = parseRgba(st.backgroundColor);
      const hasImg = st.backgroundImage && st.backgroundImage !== 'none';
      if (hasImg && col[3] < 0.5) return { rgb: null, ambiguous: true };
      chain.push(col);
      if (col[3] >= 0.99) break;
      cur = cur.parentElement;
    }
    let bg = [255, 255, 255];
    for (let i = chain.length - 1; i >= 0; i--) {
      const [r, g, b, a] = chain[i];
      if (a > 0) bg = [bg[0] * (1 - a) + r * a, bg[1] * (1 - a) + g * a, bg[2] * (1 - a) + b * a];
    }
    return { rgb: bg, ambiguous: false };
  };

  const candidates = [];
  const seen = new Set();
  const addEl = (el) => {
    if (!el || el.nodeType !== 1 || seen.has(el)) return;
    seen.add(el);
    candidates.push(el);
  };
  if (/[.#\[\]>+:=]/.test(qRaw)) {
    try {
      document.querySelectorAll(qRaw).forEach(addEl);
    } catch (e) {}
  }
  for (const el of document.querySelectorAll('h1,h2,h3,h4,p,span,a,button,input,select,textarea,label,div,section,article,canvas,img,nav,header,footer')) {
    if (candidates.length >= 25) break;
    if (seen.has(el)) continue;
    const idStr = (el.id || '').toLowerCase();
    const ariaStr = (el.getAttribute('aria-label') || '').toLowerCase();
    const roleStr = (el.getAttribute('role') || '').toLowerCase();
    const tagStr = el.tagName.toLowerCase();
    const rkStr = (el.getAttribute('data-rk-id') || '').toLowerCase();
    let directTxt = '';
    for (const n of el.childNodes) {
      if (n.nodeType === 3) directTxt += n.nodeValue || '';
    }
    const fullTxt = (el.innerText || '').replace(/\s+/g, ' ').trim();
    const hay = `${idStr} ${ariaStr} ${roleStr} ${tagStr} ${rkStr} ${directTxt.toLowerCase()} ${fullTxt.slice(0, 120).toLowerCase()}`;
    if (hay.includes(q) || (q.startsWith('#') && idStr === q.slice(1)) || (q === rkStr)) {
      addEl(el);
    }
  }

  return candidates.slice(0, 10).map((el) => {
    const r = el.getBoundingClientRect();
    const st = window.getComputedStyle(el);
    const bgInfo = effectiveBg(el);
    const fgRaw = parseRgba(st.color);
    const fgA = fgRaw[3] * parseFloat(st.opacity || '1');
    const baseBg = bgInfo.rgb || [255, 255, 255];
    const fg = [
      baseBg[0] * (1 - fgA) + fgRaw[0] * fgA,
      baseBg[1] * (1 - fgA) + fgRaw[1] * fgA,
      baseBg[2] * (1 - fgA) + fgRaw[2] * fgA
    ];
    let occludedBy = null;
    const cx = r.left + r.width / 2;
    const cy = r.top + r.height / 2;
    if (r.width >= 4 && r.height >= 4 && cx >= 2 && cx <= vw - 2 && cy >= 2 && cy <= vh - 2) {
      if (st.pointerEvents === 'none') {
        occludedBy = 'pointer-events:none';
      } else {
        const hit = document.elementFromPoint(cx, cy);
        if (hit && hit !== el && !el.contains(hit)) {
          occludedBy = hit.id ? '#' + hit.id : hit.tagName.toLowerCase();
        }
      }
    }
    const clippedInner = (
      ((st.overflowY === 'hidden' || st.overflowY === 'clip') && el.clientHeight > 0 && el.scrollHeight > el.clientHeight + 4) ||
      ((st.overflowX === 'hidden' || st.overflowX === 'clip') && el.clientWidth > 0 && el.scrollWidth > el.clientWidth + 4)
    );
    return {
      rk_id: el.getAttribute('data-rk-id') ? Number(el.getAttribute('data-rk-id')) : null,
      tag: el.tagName.toLowerCase(),
      dom_id: el.id || null,
      text: (el.innerText || el.getAttribute('aria-label') || el.value || '').replace(/\s+/g, ' ').trim().slice(0, 80),
      bbox: [Math.round(r.left), Math.round(r.top), Math.round(r.width), Math.round(r.height)],
      above_fold: r.bottom > 0 && r.top < vh && r.right > 0 && r.left < vw,
      font_size: st.fontSize,
      font_weight: st.fontWeight,
      color: toHex(fg),
      bg: bgInfo.rgb ? toHex(bgInfo.rgb) : 'gradient/img',
      contrast_ratio: bgInfo.rgb ? Math.round(contrastRatio(fg, bgInfo.rgb) * 100) / 100 : null,
      z_index: st.zIndex,
      position: st.position,
      overflow: `${st.overflowX}/${st.overflowY}`,
      pointer_events: st.pointerEvents,
      occluded_by: occludedBy,
      clipped_inner: clippedInner
    };
  });
}
"""


def _web_fix_hints(
    audit: dict[str, Any],
    console_errors: list[str],
    page_errors: list[str],
    action_deltas: list[dict[str, Any]],
    responsive_info: dict[str, Any] | None = None,
    responsive_strict: bool = False,
    network_errors: list[str] | None = None,
) -> list[str]:
    hints: list[str] = []
    if audit.get("horizontalOverflow"):
        hints.append(
            "Horizontal overflow: constrain root layout to viewport width (max-width:100vw; overflow-x:hidden)."
        )
    if audit.get("overlaps"):
        hints.append("Element overlap detected: separate bounding boxes via flex/grid gap.")
    if audit.get("clippedElements"):
        hints.append("Clipped elements detected: enlarge container or remove clipping overflow.")
    if audit.get("clippedContainers"):
        c0 = audit["clippedContainers"][0]
        hints.append(
            f"Inner text clipped by overflow:hidden in {c0.get('tag')}{'#' + c0['id'] if c0.get('id') else ''}: relax height/overflow."
        )
    if audit.get("contrastFailures"):
        cf0 = audit["contrastFailures"][0]
        hints.append(
            f"Unreadable contrast ({cf0.get('ratio')}:1 < 3.0) for {cf0.get('fg')} on {cf0.get('bg')}: brighten text or darken surface."
        )
    elif audit.get("contrastWarnings"):
        cw0 = audit["contrastWarnings"][0]
        hints.append(
            f"Low WCAG AA contrast ({cw0.get('ratio')}:1 < 4.5) for {cw0.get('fg')} on {cw0.get('bg')}."
        )
    if audit.get("occludedControls"):
        oc0 = audit["occludedControls"][0]
        hints.append(
            f"Occluded control '{oc0.get('label')}' blocked by {oc0.get('blocked_by')}: fix z-index or pointer-events."
        )
    if audit.get("brokenImages"):
        hints.append("Broken image(s): fix src path or inline valid SVG/Canvas.")
    if audit.get("blankCanvases"):
        hints.append("Blank <canvas>: verify context draw calls execute on load and resize.")
    if network_errors:
        hints.append(f"Failed network request(s): {network_errors[0][:100]}")
    if int(audit.get("tinyTextCount") or 0) > 0:
        hints.append("Tiny text (<10px): raise minimum font-size for legibility.")
    if console_errors or page_errors:
        hints.append("Runtime JS error(s): fix reported console/page errors before finishing.")
    if any(d.get("error") for d in action_deltas):
        err0 = next(d["error"] for d in action_deltas if d.get("error"))
        hints.append(f"UI action failed ({err0}): verify selector/visibility before acting.")
    elif any(d.get("dead_action") for d in action_deltas):
        hints.append(
            "Dead UI action detected: ensure click/input handler updates visible DOM or canvas pixels."
        )
    if responsive_info and responsive_info.get("horizontal_overflow"):
        prefix = "Mobile 390x844 overflow" if responsive_strict else "Mobile 390x844 overflow warning"
        hints.append(f"{prefix}: stack columns and remove fixed widths > 390px.")
    ux = audit.get("uxAdvisories") or {}
    if isinstance(ux, dict):
        ux_parts: list[str] = []
        if int(ux.get("missingAltImages") or 0) > 0:
            ux_parts.append(f"{ux['missingAltImages']} img without alt")
        if int(ux.get("unlabeledInputs") or 0) > 0:
            ux_parts.append(f"{ux['unlabeledInputs']} unlabeled input(s)")
        if int(ux.get("headingOrderIssues") or 0) > 0:
            ux_parts.append(f"{ux['headingOrderIssues']} skipped heading level(s)")
        if ux_parts:
            hints.append("UX/a11y advisory: " + ", ".join(ux_parts) + ".")
    return hints


def _build_text_wireframe(audit: dict[str, Any], vw: int, vh: int) -> list[str]:
    """Spatial zone blueprint and canvas color telemetry for text-only/blind models."""
    buckets: dict[str, list[str]] = {
        "TOP": [],
        "MID-LEFT": [],
        "MID-CENTER": [],
        "MID-RIGHT": [],
        "BOTTOM": [],
    }
    for item in audit.get("sceneMap", [])[:40]:
        bx = item.get("bbox") or [0, 0, 0, 0]
        x, y, w, h = int(bx[0]), int(bx[1]), int(bx[2]), int(bx[3])
        cx = x + w / 2.0
        cy = y + h / 2.0
        if cy < vh * 0.25:
            zone = "TOP"
        elif cy > vh * 0.78:
            zone = "BOTTOM"
        elif cx < vw * 0.35:
            zone = "MID-LEFT"
        elif cx > vw * 0.65:
            zone = "MID-RIGHT"
        else:
            zone = "MID-CENTER"
        dom_s = f"#{item['dom_id']}" if item.get("dom_id") else ""
        lbl = str(item.get("label") or "").strip()
        lbl_s = f' "{lbl[:28]}"' if lbl else ""
        buckets[zone].append(f"[{item['id']}] {item['tag']}{dom_s}{lbl_s} @{w}x{h}")

    lines: list[str] = []
    for zone in ("TOP", "MID-LEFT", "MID-CENTER", "MID-RIGHT", "BOTTOM"):
        if buckets[zone]:
            lines.append(f"{zone}: " + " | ".join(buckets[zone][:6]))
    for cv in audit.get("canvasSummaries", [])[:3]:
        cid = f"#{cv['id']}" if cv.get("id") else "canvas"
        pal = ",".join(cv.get("palette", []))
        sz = cv.get("size", [0, 0])
        lines.append(
            f"CANVAS({cid} {sz[0]}x{sz[1]}): active_quads={cv.get('active_quadrants', 0)}/9 palette=[{pal}]"
        )
    return lines


def _resolve_locator(page: Any, target: Any) -> Any:
    if isinstance(target, int) or (isinstance(target, str) and target.isdigit()):
        return page.locator(f'[data-rk-id="{target}"]').first
    return page.locator(str(target)).first


def _attach_web_error_listeners(
    page: Any,
    console_errors: list[str],
    page_errors: list[str],
    network_errors: list[str],
) -> None:
    page.on("console", lambda msg: console_errors.append(msg.text) if msg.type == "error" else None)
    page.on("pageerror", lambda exc: page_errors.append(str(exc)))
    page.on(
        "response",
        lambda resp: network_errors.append(f"{resp.status} {resp.url[:120]}")
        if int(getattr(resp, "status", 0) or 0) >= 400
        and not str(getattr(resp, "url", "")).lower().split("?")[0].endswith("/favicon.ico")
        else None,
    )
    page.on(
        "requestfailed",
        lambda req: network_errors.append(f"FAILED {req.url[:110]}")
        if not str(getattr(req, "url", "")).lower().split("?")[0].endswith("/favicon.ico")
        else None,
    )


def _load_actions_json_safe(
    ws: Path, raw_spec: str
) -> tuple[list[dict[str, Any]] | None, str | None]:
    stripped = raw_spec.lstrip()
    if stripped.startswith(("[", "{")):
        try:
            loaded = json.loads(raw_spec)
        except Exception as exc:
            return None, f"Invalid actions JSON: {exc}"
        if not isinstance(loaded, list):
            return None, "Actions spec must be a JSON array."
        return [a for a in loaded if isinstance(a, dict)], None
    ws_real = ws.resolve()
    norm = raw_spec.replace("\\", "/")
    rk_gate = _load_sibling("rk_gate")
    if rk_gate is not None and hasattr(rk_gate, "SECRET_PATH_PATTERNS"):
        if rk_gate.SECRET_PATH_PATTERNS.search(norm):
            return None, f"Blocked secret path for actions file: {raw_spec}"
    p = Path(raw_spec)
    cand = p.resolve() if p.is_absolute() else (ws_real / raw_spec).resolve()
    if not cand.is_relative_to(ws_real):
        return None, f"Actions file escapes workspace root: {raw_spec}"
    if not cand.is_file():
        return None, f"Actions JSON file not found or invalid JSON: {raw_spec}"
    try:
        loaded = json.loads(cand.read_text(encoding="utf-8"))
    except Exception as exc:
        return None, f"Invalid actions JSON file: {exc}"
    if not isinstance(loaded, list):
        return None, "Actions file must contain a JSON array."
    return [a for a in loaded if isinstance(a, dict)], None


def _normalize_web_action(raw_act: dict[str, Any]) -> dict[str, Any]:
    if "type" not in raw_act:
        if "wait" in raw_act and "wait_ms" not in raw_act:
            out = dict(raw_act)
            out["wait_ms"] = out.pop("wait")
            return out
        return raw_act
    t = str(raw_act.get("type") or "").strip().lower()
    tgt = raw_act.get("selector") or raw_act.get("target") or raw_act.get("id")
    if t == "click":
        return {"click": tgt}
    if t in ("fill", "type"):
        return {"fill": tgt, "value": raw_act.get("value", raw_act.get("text", ""))}
    if t == "select":
        return {"select": tgt, "value": raw_act.get("value", "")}
    if t == "hover":
        return {"hover": tgt}
    if t == "press":
        return {"press": raw_act.get("key") or raw_act.get("value") or ""}
    if t in ("wait", "wait_ms"):
        return {"wait_ms": raw_act.get("ms", raw_act.get("wait_ms", raw_act.get("value", 200)))}
    if t == "drag_canvas":
        return {
            "drag_canvas": tgt,
            "dx": raw_act.get("dx", 80),
            "dy": raw_act.get("dy", 0),
        }
    if t == "scroll":
        if "to" in raw_act:
            return {"scroll": raw_act["to"]}
        if "direction" in raw_act:
            return {"scroll": raw_act["direction"]}
        if "y" in raw_act and "x" not in raw_act:
            return {"scroll": raw_act["y"]}
        return {"scroll": {"x": raw_act.get("x", 0), "y": raw_act.get("y", 400)}}
    return raw_act


_EXPLORE_SKIP_RX = re.compile(
    r"\b(delete|remove|destroy|drop|logout|sign\s*out|clear\s*all|reset\s*all)\b",
    re.IGNORECASE,
)


def _synthesize_explore_actions(
    scene_map: list[dict[str, Any]], max_controls: int = 6
) -> list[dict[str, Any]]:
    primary: list[dict[str, Any]] = []
    secondary: list[dict[str, Any]] = []
    for item in scene_map:
        if not isinstance(item, dict) or not isinstance(item.get("id"), int):
            continue
        state_str = str(item.get("state") or "")
        if "disabled" in state_str.split():
            continue
        label = str(item.get("label") or "")
        if label and _EXPLORE_SKIP_RX.search(label):
            continue
        cid = int(item["id"])
        tag = str(item.get("tag") or "").lower()
        role = str(item.get("role") or "").lower()
        itype = str(item.get("input_type") or "").lower()
        if tag == "button" or role in ("button", "tab", "switch"):
            primary.append({"click": cid})
        elif tag == "select":
            primary.append({"cycle_select": cid})
        elif tag == "input":
            if itype in ("checkbox", "radio", "button"):
                primary.append({"click": cid})
            elif itype in ("range", "number"):
                primary.append({"bump_range": cid})
            elif itype not in ("hidden", "submit", "reset"):
                secondary.append({"fill": cid, "value": "probe"})
    return (primary + secondary)[:max_controls]


def _execute_web_actions(
    page: Any,
    parsed_actions: list[dict[str, Any]],
    console_errors: list[str],
    page_errors: list[str],
    network_errors: list[str],
    initial_audit: dict[str, Any],
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    audit = initial_audit
    action_deltas: list[dict[str, Any]] = []
    for raw_act in parsed_actions:
        act = _normalize_web_action(raw_act)
        before_snap = page.evaluate(_JS_AUDIT_SCRIPT, True)["domStateSnapshot"]
        scroll_before = float(page.evaluate("() => window.scrollY || 0") or 0.0)
        err_before = len(console_errors) + len(page_errors) + len(network_errors)
        has_canvas = page.locator("canvas").count() > 0
        cv_before = page.locator("canvas").first.screenshot() if has_canvas else None

        desc = ""
        act_err: str | None = None
        is_wait = False
        try:
            if "click" in act:
                rid = act["click"]
                desc = f"click [{rid}]"
                _resolve_locator(page, rid).click(timeout=2500)
            elif "hover" in act:
                rid = act["hover"]
                desc = f"hover [{rid}]"
                _resolve_locator(page, rid).hover(timeout=2500)
            elif "fill" in act:
                rid = act["fill"]
                val = str(act.get("value", ""))
                desc = f"fill [{rid}]={val!r}"
                _resolve_locator(page, rid).fill(val, timeout=2500)
            elif "select" in act:
                rid = act["select"]
                val = str(act.get("value", ""))
                desc = f"select [{rid}]={val!r}"
                _resolve_locator(page, rid).select_option(val, timeout=2500)
            elif "cycle_select" in act:
                rid = act["cycle_select"]
                desc = f"cycle_select [{rid}]"
                _resolve_locator(page, rid).evaluate(
                    """(el) => {
                      if (el && el.options && el.options.length > 1) {
                        el.selectedIndex = (el.selectedIndex + 1) % el.options.length;
                        el.dispatchEvent(new Event('input', {bubbles: true}));
                        el.dispatchEvent(new Event('change', {bubbles: true}));
                      }
                    }"""
                )
            elif "bump_range" in act:
                rid = act["bump_range"]
                desc = f"bump_range [{rid}]"
                _resolve_locator(page, rid).evaluate(
                    """(el) => {
                      const mn = el.min !== '' && !Number.isNaN(Number(el.min)) ? Number(el.min) : 0;
                      const mx = el.max !== '' && !Number.isNaN(Number(el.max)) ? Number(el.max) : 100;
                      const span = Math.max(1e-6, mx - mn);
                      const rawSt = Number(el.step);
                      const st = (el.step && el.step !== 'any' && rawSt > 0) ? rawSt : (span <= 5 ? 0.1 : 1);
                      const cur = el.value !== '' && !Number.isNaN(Number(el.value)) ? Number(el.value) : mn;
                      let nxt = cur + st <= mx ? cur + st : Math.max(mn, cur - st);
                      nxt = Math.round(nxt * 1000) / 1000;
                      el.value = String(nxt);
                      el.dispatchEvent(new Event('input', {bubbles: true}));
                      el.dispatchEvent(new Event('change', {bubbles: true}));
                    }"""
                )
            elif "press" in act:
                key = str(act["press"])
                desc = f"press {key}"
                page.keyboard.press(key)
            elif "wait_ms" in act:
                is_wait = True
                ms = max(0, min(5000, int(act["wait_ms"])))
                desc = f"wait {ms}ms"
                page.wait_for_timeout(ms)
            elif "drag_canvas" in act:
                rid = act["drag_canvas"]
                dx = float(act.get("dx", 80))
                dy = float(act.get("dy", 0))
                desc = f"drag_canvas [{rid}] ({dx},{dy})"
                loc = _resolve_locator(page, rid)
                loc.wait_for(state="visible", timeout=2500)
                box = loc.bounding_box()
                if box:
                    cx = box["x"] + box["width"] / 2.0
                    cy = box["y"] + box["height"] / 2.0
                    page.mouse.move(cx, cy)
                    page.mouse.down()
                    page.mouse.move(cx + dx, cy + dy, steps=6)
                    page.mouse.up()
            elif "scroll" in act:
                sv = act["scroll"]
                if sv == "bottom":
                    desc = "scroll bottom"
                    page.evaluate("() => window.scrollTo(0, document.body.scrollHeight)")
                elif sv == "top":
                    desc = "scroll top"
                    page.evaluate("() => window.scrollTo(0, 0)")
                elif isinstance(sv, dict):
                    sx, sy = float(sv.get("x", 0)), float(sv.get("y", 400))
                    desc = f"scroll ({sx},{sy})"
                    page.evaluate("([x, y]) => window.scrollBy(x, y)", [sx, sy])
                else:
                    sy = float(sv)
                    desc = f"scroll {sy}px"
                    page.evaluate("(y) => window.scrollBy(0, y)", sy)
            else:
                keys_s = sorted(raw_act.keys())[:4]
                desc = f"unknown {keys_s}"
                act_err = f"Unsupported action spec: {keys_s}"
        except Exception as exc:
            act_err = str(exc).splitlines()[0][:160]

        page.wait_for_timeout(100)
        after_audit = page.evaluate(_JS_AUDIT_SCRIPT, True)
        after_snap = after_audit["domStateSnapshot"]
        scroll_after = float(page.evaluate("() => window.scrollY || 0") or 0.0)
        cv_after = page.locator("canvas").first.screenshot() if has_canvas else None
        new_errs = (len(console_errors) + len(page_errors) + len(network_errors)) - err_before

        changed_texts: dict[str, dict[str, str]] = {}
        for k in sorted(set(before_snap) | set(after_snap)):
            vb = before_snap.get(k, "")
            va = after_snap.get(k, "")
            if vb != va:
                changed_texts[k] = {"before": vb, "after": va}
        diff_pct = _canvas_diff_pct(cv_before, cv_after)
        scroll_changed = abs(scroll_after - scroll_before) >= 2.0
        dead_action = bool(act_err) or (
            not is_wait
            and len(changed_texts) == 0
            and diff_pct == 0.0
            and new_errs == 0
            and not scroll_changed
        )
        delta_entry: dict[str, Any] = {
            "action": desc,
            "changed_texts": changed_texts,
            "canvas_pixel_diff_pct": diff_pct,
            "new_errors": new_errs,
            "dead_action": dead_action,
        }
        if scroll_changed:
            delta_entry["scroll_y"] = round(scroll_after, 1)
        if act_err:
            delta_entry["error"] = act_err
        action_deltas.append(delta_entry)
        audit = after_audit
    return audit, action_deltas


def _collect_web_find_matches(
    page: Any, audit: dict[str, Any], find_query: str
) -> list[dict[str, Any]]:
    matches: list[dict[str, Any]] = []
    q_low = find_query.strip().lower()
    if "contrast" in q_low:
        for cf in audit.get("contrastFailures", []):
            matches.append({"anomaly": "contrast_failure", **cf})
        for cw in audit.get("contrastWarnings", []):
            matches.append({"anomaly": "contrast_warning", **cw})
    if "occlud" in q_low or "block" in q_low:
        for oc in audit.get("occludedControls", []):
            matches.append({"anomaly": "occluded", **oc})
    if "clip" in q_low:
        for cl in audit.get("clippedElements", []):
            matches.append({"anomaly": "clipped_element", **cl})
        for cc in audit.get("clippedContainers", []):
            matches.append({"anomaly": "clipped_container", **cc})
    if "overlap" in q_low:
        for ov in audit.get("overlaps", []):
            matches.append({"anomaly": "overlap", **ov})
    if "blank" in q_low or "broken" in q_low:
        for bk in audit.get("blankCanvases", []):
            matches.append({"anomaly": "blank_canvas", **bk})
        for bi in audit.get("brokenImages", []):
            matches.append({"anomaly": "broken_image", **bi})
    try:
        dom_hits = page.evaluate(_JS_FIND_SCRIPT, find_query)
        if isinstance(dom_hits, list):
            matches.extend(h for h in dom_hits if isinstance(h, dict))
    except Exception:
        pass
    return matches[:10]


def _save_crop_from_png(
    png_bytes: bytes | None, bbox: Any, out_path: Path, scale: int = 2, pad: int = 32
) -> str | None:
    if (
        not png_bytes
        or not isinstance(bbox, list)
        or len(bbox) != 4
        or importlib.util.find_spec("PIL") is None
    ):
        return None
    bw, bh = int(bbox[2]), int(bbox[3])
    if bw <= 0 or bh <= 0:
        return None
    try:
        Image = importlib.import_module("PIL.Image")
        with Image.open(io.BytesIO(png_bytes)) as full_im:
            iw, ih = full_im.size
            x0 = max(0, int((int(bbox[0]) - pad) * scale))
            y0 = max(0, int((int(bbox[1]) - pad) * scale))
            x1 = min(iw, int((int(bbox[0]) + bw + pad) * scale))
            y1 = min(ih, int((int(bbox[1]) + bh + pad) * scale))
            if x1 > x0 and y1 > y0:
                out_path.parent.mkdir(parents=True, exist_ok=True)
                full_im.crop((x0, y0, x1, y1)).save(out_path)
                return str(out_path)
    except Exception:
        return None
    return None


def _finalize_web_result(
    ws: Path,
    mem_key: str,
    audit: dict[str, Any],
    detail: str,
    vw: int,
    vh: int,
    console_errors: list[str],
    page_errors: list[str],
    action_deltas: list[dict[str, Any]],
    responsive_info: dict[str, Any] | None,
    responsive: bool,
    som_saved: str | None = None,
    crop_paths: list[str] | None = None,
    find_query: str | None = None,
    find_matches: list[dict[str, Any]] | None = None,
    find_crop: str | None = None,
    sig_b64: str | None = None,
    use_memory: bool = True,
    network_errors: list[str] | None = None,
    motion_info: dict[str, Any] | None = None,
    interactive_coverage: dict[str, Any] | None = None,
) -> dict[str, Any]:
    net_errs = list(network_errors or [])
    inj_warnings = _scan_visual_text(
        "vision:web", f"{audit['title']}\n{audit['visibleText']}"
    )
    ux_adv = audit.get("uxAdvisories") or {}
    anomalies: dict[str, Any] = {
        "horizontal_overflow": audit["horizontalOverflow"],
        "clipped_elements": audit["clippedElements"],
        "clipped_containers": audit.get("clippedContainers", []),
        "below_fold_count": int(audit.get("belowFoldCount") or 0),
        "overlaps": audit["overlaps"],
        "contrast_failures": audit.get("contrastFailures", []),
        "contrast_warnings": audit.get("contrastWarnings", []),
        "occluded_controls": audit.get("occludedControls", []),
        "broken_images": audit["brokenImages"],
        "blank_canvases": audit["blankCanvases"],
        "tiny_text_count": audit["tinyTextCount"],
    }
    if isinstance(ux_adv, dict) and any(int(v or 0) > 0 for v in ux_adv.values()):
        anomalies["ux_advisories"] = ux_adv
    fix_hints = _web_fix_hints(
        audit,
        console_errors,
        page_errors,
        action_deltas,
        responsive_info=responsive_info,
        responsive_strict=responsive,
        network_errors=net_errs,
    )
    mob_fail = bool(responsive and responsive_info and responsive_info.get("horizontal_overflow"))
    has_action_err = any(bool(d.get("error")) for d in action_deltas)
    explore_fail = bool(
        interactive_coverage
        and (interactive_coverage.get("dead_controls") or interactive_coverage.get("error_controls"))
    )
    if interactive_coverage and interactive_coverage.get("dead_controls"):
        dead_list = ", ".join(str(x) for x in interactive_coverage["dead_controls"][:4])
        fix_hints.append(
            f"Autonomous --explore detected non-reactive control(s): {dead_list}."
        )
    passed = (
        len(console_errors) == 0
        and len(page_errors) == 0
        and len(net_errs) == 0
        and len(inj_warnings) == 0
        and not has_action_err
        and not explore_fail
        and len(audit["brokenImages"]) == 0
        and len(audit["blankCanvases"]) == 0
        and not audit["horizontalOverflow"]
        and len(audit["overlaps"]) == 0
        and len(audit.get("contrastFailures", [])) == 0
        and len(audit.get("occludedControls", [])) == 0
        and len(audit.get("clippedContainers", [])) == 0
        and not mob_fail
    )

    out: dict[str, Any] = {
        "mode": "web",
        "version": "0.1",
        "backend": "playwright_chromium",
        "detail": detail,
        "viewport": f"{vw}x{vh}",
        "title": audit["title"],
        "passed": passed,
        "console_errors": console_errors[:10],
        "page_errors": page_errors[:10],
        "network_errors": net_errs[:10],
        "anomalies": anomalies,
        "visual_injection_warnings": inj_warnings,
    }
    if audit.get("canvasSummaries"):
        out["canvas_summaries"] = audit["canvasSummaries"]
    if responsive_info is not None:
        out["responsive_390x844"] = responsive_info
    if motion_info is not None:
        out["motion"] = motion_info
    if interactive_coverage is not None:
        out["interactive_coverage"] = interactive_coverage
    if fix_hints:
        out["fix_hints"] = fix_hints
    if detail in ("foveal", "text") or (not passed and len(audit["sceneMap"]) <= 20):
        out["scene_map"] = audit["sceneMap"]
    else:
        out["scene_map_summary"] = {
            "total_indexed": len(audit["sceneMap"]),
            "hint": (
                "All checks passed (X-ray clean)."
                if detail == "companion" and passed
                else "Re-run with --detail foveal or text for full [1]..[N] coordinate map."
            ),
        }
    if detail == "text":
        out["text_wireframe"] = _build_text_wireframe(audit, vw, vh)
    if action_deltas:
        out["action_deltas"] = action_deltas
    if som_saved:
        out["som_screenshot"] = som_saved
    if crop_paths:
        out["anomaly_crops"] = crop_paths
    if find_query:
        out["find_query"] = find_query
        out["find_matches"] = find_matches or []
    if find_crop:
        out["find_crop"] = find_crop
    _apply_vision_memory(
        ws,
        "web",
        mem_key,
        out,
        sig_b64=sig_b64,
        scene_items=audit.get("sceneMap"),
        use_memory=use_memory,
    )
    return out


def _describe_scene_action(
    action_str: str, scene_map: list[dict[str, Any]]
) -> str:
    m = re.search(r"\[(\d+)\]", action_str)
    if not m:
        return action_str
    try:
        target_id = int(m.group(1))
    except ValueError:
        return action_str
    for item in scene_map:
        if isinstance(item, dict) and target_id in (item.get("id"), item.get("rk_id")):
            tag = str(item.get("tag") or "el")
            dom_id = str(item.get("dom_id") or "").strip()
            sel = f"{tag}#{dom_id}" if dom_id else tag
            lbl = " ".join(str(item.get("label") or "").split())[:28]
            desc = f'{sel} "{lbl}"' if lbl else sel
            return f"{action_str} ({desc})"
    return action_str


def perceive_web(
    ws: Path,
    target: str,
    detail: str = "foveal",
    viewport: str = "1280x800",
    som_out: str | None = None,
    crop_anomalies: bool = False,
    actions_json: str | None = None,
    responsive: bool = False,
    find_query: str | None = None,
    crop_match: bool = False,
    use_memory: bool = True,
    motion_ms: int = 0,
    explore: bool = False,
) -> dict[str, Any]:
    if target.startswith(("http://", "https://", "file://")):
        url = target
        local_path: Path | None = None
        mem_key = f"web:{target}"
    else:
        p = Path(target)
        local_path = p if p.is_absolute() else (ws / target).resolve()
        if not local_path.is_file():
            return {
                "mode": "web",
                "version": "0.1",
                "detail": detail,
                "passed": False,
                "error": f"Target HTML file not found: {target}",
            }
        url = local_path.as_uri()
        mem_key = f"web:{local_path.as_posix()}"

    if importlib.util.find_spec("playwright") is None:
        if local_path is not None:
            return _static_web_fallback(local_path, detail)
        return {
            "mode": "web",
            "version": "0.1",
            "detail": detail,
            "backend": "unavailable",
            "passed": False,
            "error": "Playwright is not installed for live URL perception.",
        }

    sync_playwright = importlib.import_module("playwright.sync_api").sync_playwright

    vw, vh = _parse_viewport(viewport)
    parsed_actions: list[dict[str, Any]] = []
    if actions_json:
        loaded_acts, act_load_err = _load_actions_json_safe(ws, actions_json)
        if act_load_err or loaded_acts is None:
            return {
                "mode": "web",
                "version": "0.1",
                "detail": detail,
                "passed": False,
                "error": act_load_err or "Invalid actions specification.",
            }
        parsed_actions = loaded_acts

    console_errors: list[str] = []
    page_errors: list[str] = []
    network_errors: list[str] = []
    action_deltas: list[dict[str, Any]] = []
    som_saved: str | None = None
    crop_paths: list[str] = []
    responsive_info: dict[str, Any] | None = None
    find_matches: list[dict[str, Any]] = []
    find_crop: str | None = None
    sig_b64: str | None = None
    motion_info: dict[str, Any] | None = None
    interactive_cov: dict[str, Any] | None = None

    try:
        with sync_playwright() as pw:
            browser = pw.chromium.launch(headless=True)
            try:
                page = browser.new_page(viewport={"width": vw, "height": vh}, device_scale_factor=2)
                _attach_web_error_listeners(page, console_errors, page_errors, network_errors)
                page.goto(url, wait_until="load")
                page.wait_for_timeout(150)

                audit = page.evaluate(_JS_AUDIT_SCRIPT, False)
                if parsed_actions:
                    audit, action_deltas = _execute_web_actions(
                        page, parsed_actions, console_errors, page_errors, network_errors, audit
                    )
                elif explore:
                    pre_explore_map = list(audit.get("sceneMap") or [])
                    exp_actions = _synthesize_explore_actions(pre_explore_map)
                    if exp_actions:
                        audit, action_deltas = _execute_web_actions(
                            page, exp_actions, console_errors, page_errors, network_errors, audit
                        )
                        interactive_cov = {
                            "tested": len(action_deltas),
                            "reactive": sum(
                                1
                                for d in action_deltas
                                if not d.get("dead_action") and not d.get("error")
                            ),
                            "dead_controls": [
                                _describe_scene_action(d["action"], pre_explore_map)
                                for d in action_deltas
                                if d.get("dead_action") and not d.get("error")
                            ],
                            "error_controls": [
                                f"{_describe_scene_action(d['action'], pre_explore_map)}: {d['error']}"
                                for d in action_deltas
                                if d.get("error")
                            ],
                        }
                    else:
                        interactive_cov = {
                            "tested": 0,
                            "reactive": 0,
                            "dead_controls": [],
                            "error_controls": [],
                        }

                if find_query:
                    find_matches = _collect_web_find_matches(page, audit, find_query)

                quick_fail = bool(
                    console_errors
                    or page_errors
                    or network_errors
                    or audit.get("horizontalOverflow")
                    or audit.get("overlaps")
                    or audit.get("clippedElements")
                    or audit.get("clippedContainers")
                    or audit.get("contrastFailures")
                    or audit.get("occludedControls")
                    or audit.get("brokenImages")
                    or audit.get("blankCanvases")
                    or (
                        interactive_cov
                        and (
                            interactive_cov.get("dead_controls")
                            or interactive_cov.get("error_controls")
                        )
                    )
                )

                clean_png: bytes | None = None
                if motion_ms > 0:
                    ms_clamped = max(50, min(3000, int(motion_ms)))
                    motion_a = page.screenshot(type="png")
                    page.wait_for_timeout(ms_clamped)
                    clean_png = page.screenshot(type="png")
                    m_diff = _canvas_diff_pct(motion_a, clean_png)
                    motion_info = {
                        "interval_ms": ms_clamped,
                        "diff_pct": m_diff,
                        "is_animated": m_diff > 0.05,
                    }
                else:
                    need_clean_shot = (
                        use_memory
                        and not (
                            detail == "companion"
                            and not quick_fail
                            and not find_matches
                            and not som_out
                        )
                    ) or bool(find_matches and (crop_match or detail == "foveal"))
                    clean_png = page.screenshot(type="png") if need_clean_shot else None

                if clean_png and use_memory:
                    sig_b64 = _thumb_signature_from_png(clean_png)
                if clean_png and find_matches and (crop_match or detail == "foveal"):
                    bbox0 = next(
                        (m.get("bbox") for m in find_matches if isinstance(m.get("bbox"), list)),
                        None,
                    )
                    if bbox0:
                        find_crop = _save_crop_from_png(
                            clean_png, bbox0, ws / ".rk" / "vision_find_1.png"
                        )

                want_som = bool(som_out) or (
                    detail == "foveal" and (quick_fail or crop_anomalies)
                )
                if want_som:
                    target_som = Path(som_out) if som_out else (ws / ".rk" / "vision_som.png")
                    if not target_som.is_absolute():
                        target_som = (ws / target_som).resolve()
                    target_som.parent.mkdir(parents=True, exist_ok=True)
                    page.evaluate(_JS_SOM_OVERLAY, audit["sceneMap"])
                    page.screenshot(path=str(target_som))
                    page.evaluate(
                        "() => { const o = document.getElementById('__rk_som_overlay'); if (o) o.remove(); }"
                    )
                    som_saved = str(target_som)

                    if crop_anomalies and importlib.util.find_spec("PIL") is not None:
                        som_bytes = target_som.read_bytes()
                        boxes: list[list[int]] = [ov["bbox"] for ov in audit["overlaps"]] + [
                            cl["bbox"] for cl in audit["clippedElements"]
                        ]
                        for k_idx, bx in enumerate(boxes[:3], start=1):
                            cp = _save_crop_from_png(
                                som_bytes, bx, target_som.parent / f"vision_crop_{k_idx}.png", pad=40
                            )
                            if cp:
                                crop_paths.append(cp)

                if vw > 500:
                    page.set_viewport_size({"width": 390, "height": 844})
                    page.wait_for_timeout(60)
                    mob_audit = page.evaluate(_JS_AUDIT_SCRIPT, True)
                    responsive_info = {
                        "horizontal_overflow": bool(mob_audit.get("horizontalOverflow")),
                        "overlaps_count": len(mob_audit.get("overlaps", [])),
                        "clipped_count": len(mob_audit.get("clippedElements", [])),
                    }
            finally:
                try:
                    browser.close()
                except Exception:
                    pass
    except Exception as exc:
        return {
            "mode": "web",
            "version": "0.1",
            "detail": detail,
            "passed": False,
            "error": str(exc).splitlines()[0][:240],
        }

    return _finalize_web_result(
        ws,
        mem_key,
        audit,
        detail,
        vw,
        vh,
        console_errors,
        page_errors,
        action_deltas,
        responsive_info,
        responsive,
        som_saved=som_saved,
        crop_paths=crop_paths,
        find_query=find_query,
        find_matches=find_matches,
        find_crop=find_crop,
        sig_b64=sig_b64,
        use_memory=use_memory,
        network_errors=network_errors,
        motion_info=motion_info,
        interactive_coverage=interactive_cov,
    )


def _filter_video_find(res: dict[str, Any], find_query: str) -> list[dict[str, Any]]:
    fq = find_query.strip().lower()
    matches: list[dict[str, Any]] = []
    anom = res.get("anomalies") or {}
    if isinstance(anom, dict):
        for k, v in anom.items():
            if fq in k.lower() and v:
                matches.append({"kind": "anomaly", "key": k, "value": v})
    for ts in res.get("scene_change_timestamps") or []:
        if fq in ("scene", "cut", "cuts") or fq in str(ts):
            matches.append({"kind": "scene_cut", "sec": ts})
    for slot in res.get("storyboard_text") or []:
        if not isinstance(slot, dict):
            continue
        if fq in str(slot.get("slot", "")).lower() or fq in str(slot.get("hex", "")).lower() or fq in ("storyboard", "tile"):
            matches.append({"kind": "storyboard", **slot})
    if isinstance(res.get("audio_qc"), dict) and fq in ("audio", "lufs", "silence"):
        matches.append({"kind": "audio_qc", **res["audio_qc"]})
    return matches[:10]


def perceive_video(
    ws: Path,
    target: str,
    detail: str = "foveal",
    find_query: str | None = None,
    at_sec: float | None = None,
    use_memory: bool = True,
) -> dict[str, Any]:
    rk_ver = _load_sibling("rk_verify")
    if rk_ver is None or not hasattr(rk_ver, "verify_video"):
        return {"mode": "video", "version": "0.1", "detail": detail, "passed": False, "error": "rk_verify unavailable."}
    res: dict[str, Any] = dict(rk_ver.verify_video(ws, target))
    res["mode"] = "video"
    res["version"] = "0.1"
    res["detail"] = detail

    tpath = (ws / target).resolve()
    scene_ts: list[float] = []
    has_ff = bool(shutil.which("ffmpeg"))
    if tpath.is_file() and has_ff and tpath.suffix.lower() not in (".otio", ".fcpxml", ".edl", ".xml"):
        try:
            proc = subprocess.run(
                [
                    "ffmpeg",
                    "-hide_banner",
                    "-i",
                    str(tpath),
                    "-vf",
                    "select='gt(scene,0.3)',showinfo",
                    "-f",
                    "null",
                    "-",
                ],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=60,
            )
            for m in re.finditer(r"pts_time:\s*([\d.]+)", proc.stderr):
                scene_ts.append(round(float(m.group(1)), 2))
                if len(scene_ts) >= 20:
                    break
        except Exception:
            pass
    res["scene_change_timestamps"] = scene_ts
    anom = res.get("anomalies", {}) if isinstance(res.get("anomalies"), dict) else {}
    audio_qc = res.get("audio_qc", {}) if isinstance(res.get("audio_qc"), dict) else {}
    v_hints: list[str] = []
    if int(anom.get("black_intervals") or 0) > 0:
        v_hints.append(
            "Black video frames detected (blackdetect d>=0.5s): render non-black content across full duration."
        )
    if int(anom.get("freeze_intervals") or 0) > 0:
        v_hints.append(
            "Frozen video frames detected (freezedetect d>=2.0s): animate motion continuously across every second."
        )
    if not res.get("has_audio") or audio_qc.get("audio_dead"):
        v_hints.append(
            "Missing or silent audio track: synthesize/mix audible stereo track normalized near -16 LUFS."
        )
    lufs = audio_qc.get("integrated_lufs")
    if isinstance(lufs, (int, float)) and not (-20.0 <= float(lufs) <= -12.0):
        v_hints.append(
            f"Audio loudness {lufs} LUFS outside target [-20, -12] LUFS: apply loudnorm=I=-16:TP=-1.5."
        )
    if len(scene_ts) == 0 and res.get("passed") is not None:
        v_hints.append(
            "0 scene cuts detected at FFmpeg threshold gt(scene,0.3): create distinct background/palette transitions between scenes."
        )
    if v_hints:
        res["fix_hints"] = v_hints

    sheet_raw = res.get("contact_sheet")
    sheet_sig: str | None = None
    if isinstance(sheet_raw, str) and Path(sheet_raw).is_file():
        sheet_p = Path(sheet_raw)
        if importlib.util.find_spec("PIL") is not None:
            try:
                res["storyboard_text"] = _extract_video_storyboard(sheet_p)
            except Exception:
                pass
        sheet_sig = _thumb_signature_from_png(sheet_p.read_bytes())

    if at_sec is not None and tpath.is_file() and has_ff:
        frame_p = ws / ".rk" / "vision_frame.png"
        frame_p.parent.mkdir(parents=True, exist_ok=True)
        try:
            subprocess.run(
                [
                    "ffmpeg",
                    "-y",
                    "-hide_banner",
                    "-loglevel",
                    "error",
                    "-ss",
                    f"{max(0.0, float(at_sec)):.3f}",
                    "-i",
                    str(tpath),
                    "-frames:v",
                    "1",
                    str(frame_p),
                ],
                capture_output=True,
                timeout=30,
            )
            if frame_p.is_file() and frame_p.stat().st_size > 0:
                f_res = perceive_image(ws, str(frame_p), detail=detail, use_memory=False)
                keep_keys = (
                    "width",
                    "height",
                    "mean_luminance",
                    "contrast_std",
                    "sharpness_score",
                    "dominant_colors",
                    "grid_3x3",
                    "text_composition",
                )
                res["frame_inspection"] = {
                    "at_sec": round(float(at_sec), 3),
                    "path": str(frame_p),
                    "metrics": {k: f_res[k] for k in keep_keys if k in f_res},
                }
        except Exception:
            pass

    if find_query:
        res["find_query"] = find_query
        res["find_matches"] = _filter_video_find(res, find_query)

    _apply_vision_memory(
        ws, "video", f"video:{tpath.as_posix()}", res, sig_b64=sheet_sig, use_memory=use_memory
    )
    return res


def _extract_video_storyboard(sheet_path: Path) -> list[dict[str, Any]]:
    """Extracts 4-tile visual progression metrics from FFmpeg's 4x3 contact sheet."""
    Image = importlib.import_module("PIL.Image")
    ImageChops = importlib.import_module("PIL.ImageChops")
    ImageStat = importlib.import_module("PIL.ImageStat")

    slots = [("start", 0, 0), ("early_mid", 1, 1), ("late_mid", 2, 1), ("end", 3, 2)]
    out: list[dict[str, Any]] = []
    prev_tile: Any = None
    with Image.open(sheet_path) as im:
        rgb = im.convert("RGB")
        w, h = rgb.size
        tw, th = max(16, w // 4), max(32, h // 3)
        for label, col, row in slots:
            x0 = col * tw + 4
            y0 = row * th + min(26, th // 3)
            x1 = min(w, (col + 1) * tw - 4)
            y1 = min(h, (row + 1) * th - 4)
            if x1 <= x0 + 4 or y1 <= y0 + 4:
                continue
            crop = rgb.crop((x0, y0, x1, y1))
            luma_st = ImageStat.Stat(crop.convert("L"))
            mean_rgb = ImageStat.Stat(crop).mean
            dom_hex = f"#{int(mean_rgb[0]):02x}{int(mean_rgb[1]):02x}{int(mean_rgb[2]):02x}"
            try:
                pal_im = crop.resize((32, 24)).quantize(colors=2)
                pal = pal_im.getpalette() or []
                cnts = pal_im.getcolors() or []
                if cnts and pal:
                    _, top_i = max(cnts)
                    b = top_i * 3
                    if b + 2 < len(pal):
                        dom_hex = f"#{pal[b]:02x}{pal[b+1]:02x}{pal[b+2]:02x}"
            except Exception:
                pass
            diff_pct = 0.0
            if prev_tile is not None and prev_tile.size == crop.size:
                d_bytes = ImageChops.difference(prev_tile, crop).tobytes()
                tot = max(1, len(d_bytes) // 3)
                chg = sum(
                    1
                    for idx in range(0, len(d_bytes), 3)
                    if d_bytes[idx] > 12 or d_bytes[idx + 1] > 12 or d_bytes[idx + 2] > 12
                )
                diff_pct = round(chg * 100.0 / tot, 1)
            prev_tile = crop.copy()
            out.append(
                {
                    "slot": label,
                    "luma": round(float(luma_st.mean[0]), 1),
                    "contrast": round(float(luma_st.stddev[0]), 1),
                    "hex": dom_hex,
                    "diff_pct": diff_pct,
                }
            )
    return out


def _capture_posix_desktop(
    shot_path: Path, backend: str
) -> tuple[bool, list[dict[str, Any]], str]:
    windows: list[dict[str, Any]] = []
    if backend == "macos_screencapture":
        cap_cmd = ["screencapture", "-x", str(shot_path)]
    elif backend == "linux_grim":
        cap_cmd = ["grim", str(shot_path)]
    elif backend == "linux_scrot":
        cap_cmd = ["scrot", str(shot_path)]
    elif backend == "linux_gnome-screenshot":
        cap_cmd = ["gnome-screenshot", "-f", str(shot_path)]
    elif backend == "linux_import":
        cap_cmd = ["import", "-window", "root", str(shot_path)]
    else:
        return False, windows, f"Unsupported desktop backend: {backend}"

    try:
        proc = subprocess.run(
            cap_cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=15
        )
        if proc.returncode != 0:
            return False, windows, (proc.stderr or proc.stdout).strip()[:400] or "capture failed"
    except Exception as exc:
        return False, windows, str(exc)

    if sys.platform == "darwin" and shutil.which("osascript"):
        try:
            op = subprocess.run(
                [
                    "osascript",
                    "-e",
                    'tell application "System Events" to get name of every process whose visible is true',
                ],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=5,
            )
            if op.returncode == 0:
                for idx, nm in enumerate(op.stdout.split(",")[:20], start=1):
                    t = nm.strip()
                    if t:
                        windows.append({"pid": idx, "process": t, "title": t})
        except Exception:
            pass
    elif shutil.which("wmctrl"):
        try:
            wp = subprocess.run(
                ["wmctrl", "-l"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=5,
            )
            if wp.returncode == 0:
                for idx, line in enumerate(wp.stdout.splitlines()[:20], start=1):
                    parts = line.split(None, 3)
                    title = parts[3].strip() if len(parts) >= 4 else line.strip()
                    if title:
                        windows.append({"pid": idx, "process": "window", "title": title[:80]})
        except Exception:
            pass
    return True, windows, ""


def perceive_desktop(
    ws: Path,
    window_title: str | None = None,
    detail: str = "foveal",
    approve_desktop: bool = False,
    out_path: str | None = None,
    find_query: str | None = None,
) -> dict[str, Any]:
    if not approve_desktop:
        return {
            "mode": "desktop",
            "version": "0.1",
            "detail": detail,
            "status": "APPROVAL_REQUIRED",
            "passed": False,
            "reason": "Desktop screen perception requires explicit user consent (--approve-desktop). Ask the user before capturing their screen.",
        }

    backend = _detect_desktop_backend()
    if backend is None:
        return {
            "mode": "desktop",
            "version": "0.1",
            "detail": detail,
            "status": "UNSUPPORTED_OS",
            "passed": False,
            "reason": "No supported desktop screen backend found (PowerShell/.NET on Win, screencapture on macOS, grim/scrot/gnome-screenshot/import on Linux).",
        }

    shot_path = Path(out_path) if out_path else (ws / ".rk" / "vision_desktop.png")
    if not shot_path.is_absolute():
        shot_path = (ws / shot_path).resolve()
    shot_path.parent.mkdir(parents=True, exist_ok=True)

    controls: list[dict[str, Any]] = []
    windows: list[dict[str, Any]] = []
    active_win: Any = None

    if backend == "win32_uia":
        win_filter = (window_title or "").replace("'", "''")
        ps_script = f"""
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Windows.Forms,System.Drawing,UIAutomationClient,UIAutomationTypes
$wins = @()
Get-Process | Where-Object {{ $_.MainWindowTitle -and $_.MainWindowHandle -ne 0 }} | Select-Object -First 20 | ForEach-Object {{
    $wins += [pscustomobject]@{{ pid = $_.Id; process = $_.ProcessName; title = $_.MainWindowTitle }}
}}
$targetTitle = '{win_filter}'
$root = [System.Windows.Automation.AutomationElement]::RootElement
$targetEl = $null
if ($targetTitle) {{
    $all = $root.FindAll([System.Windows.Automation.TreeScope]::Children, [System.Windows.Automation.Condition]::TrueCondition)
    foreach ($w in $all) {{
        if ($w.Current.Name -like "*$targetTitle*") {{ $targetEl = $w; break }}
    }}
}}
if (-not $targetEl) {{
    Add-Type -Namespace Win32 -Name NativeMethods -MemberDefinition '[DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow();'
    $fg = [Win32.NativeMethods]::GetForegroundWindow()
    if ($fg -ne [IntPtr]::Zero) {{
        $targetEl = [System.Windows.Automation.AutomationElement]::FromHandle($fg)
    }}
}}
$controls = @()
$boundsObj = $null
if ($targetEl) {{
    $wr = $targetEl.Current.BoundingRectangle
    if (-not [double]::IsInfinity($wr.Width) -and $wr.Width -gt 0) {{
        $boundsObj = @{{ x = [int]$wr.X; y = [int]$wr.Y; w = [int]$wr.Width; h = [int]$wr.Height; title = $targetEl.Current.Name }}
    }}
    $cond = New-Object System.Windows.Automation.PropertyCondition([System.Windows.Automation.AutomationElement]::IsOffscreenProperty, $false)
    $kids = $targetEl.FindAll([System.Windows.Automation.TreeScope]::Descendants, $cond)
    $idx = 1
    foreach ($k in $kids) {{
        if ($controls.Count -ge 40) {{ break }}
        $name = [string]$k.Current.Name
        $ctype = [string]$k.Current.ControlType.ProgrammaticName
        $r = $k.Current.BoundingRectangle
        if ($name -and -not [double]::IsInfinity($r.Width) -and $r.Width -gt 2 -and $r.Height -gt 2) {{
            $controls += [pscustomobject]@{{
                id = $idx
                type = ($ctype -replace '^ControlType\\.', '')
                name = $name.Substring(0, [Math]::Min(64, $name.Length))
                bbox = @([int]$r.X, [int]$r.Y, [int]$r.Width, [int]$r.Height)
            }}
            $idx++
        }}
    }}
}}
$screen = [System.Windows.Forms.Screen]::PrimaryScreen.Bounds
$bmp = New-Object System.Drawing.Bitmap($screen.Width, $screen.Height)
$g = [System.Drawing.Graphics]::FromImage($bmp)
$g.CopyFromScreen($screen.Location, [System.Drawing.Point]::Empty, $screen.Size)
$g.Dispose()
$bmp.Save('{str(shot_path).replace("'", "''")}', [System.Drawing.Imaging.ImageFormat]::Png)
$bmp.Dispose()
[pscustomobject]@{{ windows = $wins; active = $boundsObj; controls = $controls }} | ConvertTo-Json -Depth 4 -Compress
"""
        try:
            proc = subprocess.run(
                ["powershell", "-NoProfile", "-Command", ps_script],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=20,
            )
        except Exception as exc:
            return {"mode": "desktop", "version": "0.1", "detail": detail, "passed": False, "error": str(exc)}

        if proc.returncode != 0:
            return {
                "mode": "desktop",
                "version": "0.1",
                "detail": detail,
                "passed": False,
                "error": (proc.stderr or proc.stdout).strip()[:400],
            }
        try:
            uia = json.loads(proc.stdout.strip() or "{}")
        except Exception:
            uia = {}
        raw_c = uia.get("controls", [])
        controls = [raw_c] if isinstance(raw_c, dict) else (raw_c if isinstance(raw_c, list) else [])
        raw_w = uia.get("windows", [])
        windows = [raw_w] if isinstance(raw_w, dict) else (raw_w if isinstance(raw_w, list) else [])
        active_win = uia.get("active")
    else:
        ok_px, windows, err_px = _capture_posix_desktop(shot_path, backend)
        if not ok_px:
            return {
                "mode": "desktop",
                "version": "0.1",
                "detail": detail,
                "backend": backend,
                "passed": False,
                "error": err_px,
            }

    all_text = "\n".join(
        [str(w.get("title", "")) for w in windows if isinstance(w, dict)]
        + [str(c.get("name", "")) for c in controls if isinstance(c, dict)]
    )
    inj = _scan_visual_text("vision:desktop", all_text)

    if detail == "foveal" and controls and shot_path.is_file() and importlib.util.find_spec("PIL") is not None:
        Image = importlib.import_module("PIL.Image")
        ImageDraw = importlib.import_module("PIL.ImageDraw")

        with Image.open(shot_path) as im:
            draw = ImageDraw.Draw(im)
            for c in controls:
                if not isinstance(c, dict):
                    continue
                bx = c.get("bbox", [])
                if len(bx) == 4:
                    x, y, bw, bh = bx
                    draw.rectangle([x, y, x + bw, y + bh], outline=(56, 189, 248), width=2)
                    draw.text((max(0, x), max(0, y - 12)), f"[{c.get('id')}]", fill=(56, 189, 248))
            im.save(shot_path)

    img_meta = (
        perceive_image(ws, str(shot_path), detail="companion", use_memory=False)
        if shot_path.is_file()
        else {}
    )
    out_desk: dict[str, Any] = {
        "mode": "desktop",
        "version": "0.1",
        "detail": detail,
        "backend": backend,
        "status": "CAPTURED",
        "passed": len(inj) == 0 and shot_path.is_file(),
        "screenshot": str(shot_path),
        "windows": windows,
        "active_window": active_win,
        "controls": controls if detail in ("foveal", "text") else controls[:15],
        "screen_metrics": {
            k: img_meta.get(k)
            for k in ("width", "height", "mean_luminance", "contrast_std")
            if k in img_meta
        },
        "visual_injection_warnings": inj,
    }
    if detail == "text":
        layout_lines = [
            f"[{c.get('id')}] {c.get('type')} '{str(c.get('name', ''))[:32]}' @{c.get('bbox')}"
            for c in controls[:10]
            if isinstance(c, dict)
        ]
        if not layout_lines and windows:
            layout_lines = [f"WIN: {w.get('title', '')[:48]}" for w in windows[:6] if isinstance(w, dict)]
        out_desk["text_layout"] = layout_lines
    if find_query:
        fq = find_query.strip().lower()
        d_matches: list[dict[str, Any]] = []
        for c in controls:
            if isinstance(c, dict) and (
                fq in str(c.get("name", "")).lower() or fq in str(c.get("type", "")).lower()
            ):
                d_matches.append({"kind": "control", **c})
        for w in windows:
            if isinstance(w, dict) and (
                fq in str(w.get("title", "")).lower() or fq in str(w.get("process", "")).lower()
            ):
                d_matches.append({"kind": "window", **w})
        out_desk["find_query"] = find_query
        out_desk["find_matches"] = d_matches[:10]
    return out_desk


def _detect_watch_kind(target: str) -> str:
    low = target.lower().split("?", 1)[0].split("#", 1)[0]
    if target.startswith(("http://", "https://", "file://")) or low.endswith((".html", ".htm")):
        return "web"
    if low.endswith((".png", ".jpg", ".jpeg", ".webp", ".gif", ".bmp")):
        return "image"
    return "video"


def _watch_fingerprint(local_path: Path | None, watch_kind: str) -> tuple[tuple[str, int, int], ...]:
    if local_path is None:
        return ()
    if watch_kind != "web":
        if not local_path.is_file():
            return ()
        st = local_path.stat()
        return ((local_path.name, st.st_mtime_ns, st.st_size),)
    parent = local_path.parent
    skip = {".git", ".rk", ".agents", "node_modules", "__pycache__", ".venv"}
    exts = {".html", ".htm", ".css", ".js", ".mjs"}
    items: list[tuple[str, int, int]] = []
    for p in sorted(parent.glob("*")) + sorted(parent.glob("*/*")):
        if any(part in skip for part in p.parts) or not p.is_file():
            continue
        if p == local_path or p.suffix.lower() in exts:
            try:
                st = p.stat()
                items.append((p.relative_to(parent).as_posix(), st.st_mtime_ns, st.st_size))
            except OSError:
                continue
        if len(items) >= 40:
            break
    return tuple(items)


def _write_live_snapshot(
    ws: Path, target: str, watch_kind: str, revision: int, res: dict[str, Any]
) -> None:
    snap: dict[str, Any] = {
        "schema_version": "1.0.0",
        "mode": "live",
        "version": "0.1",
        "revision": revision,
        "updated_at_epoch": round(time.time(), 3),
        "target": target,
        "watch_kind": watch_kind,
        "detail": res.get("detail", "foveal"),
        "passed": bool(res.get("passed")),
        "anomalies": res.get("anomalies", {}),
        "network_errors": res.get("network_errors", []),
        "fix_hints": res.get("fix_hints", []),
        "delta_vs_prev": res.get("delta_vs_prev"),
        "action_deltas": res.get("action_deltas"),
        "responsive_390x844": res.get("responsive_390x844"),
        "scene_map": (res.get("scene_map") or [])[:30],
        "text_wireframe": res.get("text_wireframe", []),
        "find_query": res.get("find_query"),
        "find_matches": res.get("find_matches"),
        "brief": brief_vision_report(res),
    }
    _atomic_write_json(ws / ".rk" / "live_vision.json", snap)
    hints = res.get("fix_hints") or []
    summary = str(hints[0]) if hints else str(res.get("error") or "")
    _write_verify_receipt(ws, watch_kind, target, bool(res.get("passed")), summary=summary)


def watch_target(
    ws: Path,
    target: str,
    detail: str = "foveal",
    viewport: str = "1280x800",
    responsive: bool = False,
    interval_ms: int = 250,
    idle_timeout: int = 300,
    max_cycles: int = 0,
    find_query: str | None = None,
) -> dict[str, Any]:
    watch_kind = _detect_watch_kind(target)
    local_path: Path | None = None
    url = target
    if not target.startswith(("http://", "https://", "file://")):
        p = Path(target)
        local_path = p if p.is_absolute() else (ws / target).resolve()
        if not local_path.is_file():
            return {"mode": "watch", "version": "0.1", "passed": False, "error": f"Target not found: {target}"}
        url = local_path.as_uri()

    rk_dir = ws / ".rk"
    stop_flag = rk_dir / "live_vision.stop"
    cmd_path = rk_dir / "live_vision.cmd.json"
    reply_path = rk_dir / "live_vision.reply.json"
    for p_rm in (stop_flag, cmd_path, reply_path):
        p_rm.unlink(missing_ok=True)
    sleep_s = min(0.08, max(0.04, interval_ms / 1000.0))
    poll_s = max(0.1, interval_ms / 1000.0)
    last_active = time.monotonic()
    revision = 0
    prev_fp: tuple[tuple[str, int, int], ...] | None = None

    def _sleep_check_stop() -> bool:
        deadline = time.monotonic() + (poll_s if local_path is not None else max(1.0, poll_s))
        while time.monotonic() < deadline:
            if stop_flag.is_file():
                return True
            if cmd_path.is_file():
                return False
            if idle_timeout > 0 and (time.monotonic() - last_active) >= idle_timeout:
                return True
            time.sleep(sleep_s)
        return stop_flag.is_file()

    try:
        if watch_kind == "web" and importlib.util.find_spec("playwright") is not None:
            sync_playwright = importlib.import_module("playwright.sync_api").sync_playwright
            vw, vh = _parse_viewport(viewport)
            mem_key = f"web:{local_path.as_posix()}" if local_path is not None else f"web:{url}"
            with sync_playwright() as pw:
                browser = pw.chromium.launch(headless=True)
                try:
                    page = browser.new_page(viewport={"width": vw, "height": vh}, device_scale_factor=2)
                    c_errs: list[str] = []
                    p_errs: list[str] = []
                    n_errs: list[str] = []
                    _attach_web_error_listeners(page, c_errs, p_errs, n_errs)
                    last_audit: dict[str, Any] = {}
                    last_resp_info: dict[str, Any] | None = None
                    while True:
                        cmd_doc: dict[str, Any] | None = None
                        if cmd_path.is_file():
                            try:
                                loaded_cmd = json.loads(cmd_path.read_text(encoding="utf-8"))
                                if isinstance(loaded_cmd, dict):
                                    cmd_doc = loaded_cmd
                            except Exception:
                                cmd_doc = None
                            cmd_path.unlink(missing_ok=True)

                        cur_fp = _watch_fingerprint(local_path, watch_kind)
                        file_changed = revision == 0 or (local_path is not None and cur_fp != prev_fp)
                        if file_changed or cmd_doc is not None or local_path is None:
                            if file_changed:
                                if revision > 0 and local_path is not None:
                                    time.sleep(0.03)
                                c_errs.clear()
                                p_errs.clear()
                                n_errs.clear()
                                page.set_viewport_size({"width": vw, "height": vh})
                                if revision == 0:
                                    page.goto(url, wait_until="load")
                                else:
                                    page.reload(wait_until="load")
                                page.wait_for_timeout(120)
                                last_audit = page.evaluate(_JS_AUDIT_SCRIPT, False)

                            act_deltas: list[dict[str, Any]] = []
                            eff_find = find_query
                            if cmd_doc is not None:
                                raw_acts = cmd_doc.get("actions") or []
                                parsed_cmds = [a for a in raw_acts if isinstance(a, dict)]
                                if parsed_cmds:
                                    last_audit, act_deltas = _execute_web_actions(
                                        page, parsed_cmds, c_errs, p_errs, n_errs, last_audit
                                    )
                                if isinstance(cmd_doc.get("find"), str) and cmd_doc["find"].strip():
                                    eff_find = cmd_doc["find"].strip()

                            f_hits = _collect_web_find_matches(page, last_audit, eff_find) if eff_find else []
                            sig_b64 = _thumb_signature_from_png(page.screenshot(type="png"))
                            if vw > 500 and (file_changed or responsive or last_resp_info is None):
                                page.set_viewport_size({"width": 390, "height": 844})
                                page.wait_for_timeout(50)
                                m_aud = page.evaluate(_JS_AUDIT_SCRIPT, True)
                                last_resp_info = {
                                    "horizontal_overflow": bool(m_aud.get("horizontalOverflow")),
                                    "overlaps_count": len(m_aud.get("overlaps", [])),
                                    "clipped_count": len(m_aud.get("clippedElements", [])),
                                }
                                page.set_viewport_size({"width": vw, "height": vh})
                            res = _finalize_web_result(
                                ws, mem_key, last_audit, detail, vw, vh, list(c_errs), list(p_errs),
                                act_deltas, last_resp_info, responsive, find_query=eff_find, find_matches=f_hits,
                                sig_b64=sig_b64, use_memory=True, network_errors=list(n_errs),
                            )
                            d_prev = res.get("delta_vs_prev")
                            changed_live = (
                                revision == 0
                                or file_changed
                                or cmd_doc is not None
                                or (
                                    isinstance(d_prev, dict)
                                    and (
                                        (d_prev.get("pixel_change_pct") or 0.0) > 0.0
                                        or bool(d_prev.get("fixed"))
                                        or bool(d_prev.get("regressed"))
                                        or bool(d_prev.get("added_elements"))
                                        or bool(d_prev.get("removed_elements"))
                                    )
                                )
                            )
                            if changed_live:
                                revision += 1
                                last_active = time.monotonic()
                                prev_fp = cur_fp
                                _write_live_snapshot(ws, target, watch_kind, revision, res)
                                if cmd_doc is not None and cmd_doc.get("id"):
                                    _atomic_write_json(
                                        reply_path,
                                        {
                                            "id": cmd_doc["id"],
                                            "revision": revision,
                                            "target": target,
                                            "detail": detail,
                                            "passed": bool(res.get("passed")),
                                            "action_deltas": act_deltas,
                                            "delta_vs_prev": res.get("delta_vs_prev"),
                                            "find_query": eff_find,
                                            "find_matches": f_hits,
                                            "fix_hints": res.get("fix_hints", []),
                                            "brief": brief_vision_report(res),
                                        },
                                    )
                                print(
                                    f"WATCH rev={revision} kind={watch_kind} passed={bool(res.get('passed'))}",
                                    flush=True,
                                )
                        if max_cycles > 0 and revision >= max_cycles:
                            break
                        if _sleep_check_stop():
                            break
                finally:
                    try:
                        browser.close()
                    except Exception:
                        pass
        else:
            while True:
                cur_fp = _watch_fingerprint(local_path, watch_kind)
                if revision == 0 or cur_fp != prev_fp:
                    if revision > 0:
                        time.sleep(0.03)
                    if watch_kind == "image":
                        res = perceive_image(ws, target, detail=detail, find_query=find_query, use_memory=True)
                    elif watch_kind == "web" and local_path is not None:
                        res = _static_web_fallback(local_path, detail)
                    else:
                        res = perceive_video(ws, target, detail=detail, find_query=find_query, use_memory=True)
                    revision += 1
                    last_active = time.monotonic()
                    prev_fp = cur_fp
                    _write_live_snapshot(ws, target, watch_kind, revision, res)
                    print(
                        f"WATCH rev={revision} kind={watch_kind} passed={bool(res.get('passed'))}",
                        flush=True,
                    )
                if max_cycles > 0 and revision >= max_cycles:
                    break
                if _sleep_check_stop():
                    break
    finally:
        for p_rm in (stop_flag, cmd_path, reply_path):
            p_rm.unlink(missing_ok=True)

    return {
        "mode": "watch",
        "version": "0.1",
        "status": "STOPPED",
        "passed": True,
        "revisions": revision,
        "watch_kind": watch_kind,
    }


def read_live_vision(
    ws: Path,
    find_query: str | None = None,
    stop_watcher: bool = False,
    act_json: str | None = None,
) -> dict[str, Any]:
    rk_dir = ws / ".rk"
    if stop_watcher:
        _atomic_write_json(rk_dir / "live_vision.stop", {"stop": True, "ts": round(time.time(), 3)})
        return {"mode": "live", "version": "0.1", "status": "STOP_SIGNALED", "passed": True}

    live_path = rk_dir / "live_vision.json"
    if act_json:
        if not live_path.is_file():
            return {
                "mode": "live",
                "version": "0.1",
                "passed": False,
                "error": "No active live watcher (.rk/live_vision.json); start --mode watch before --act.",
            }
        loaded, load_err = _load_actions_json_safe(ws, act_json)
        if load_err or loaded is None:
            return {"mode": "live", "version": "0.1", "passed": False, "error": load_err or "Invalid --act JSON."}
        cmd_id = f"{os.getpid()}-{time.monotonic_ns()}"
        cmd_path = rk_dir / "live_vision.cmd.json"
        reply_path = rk_dir / "live_vision.reply.json"
        reply_path.unlink(missing_ok=True)
        _atomic_write_json(
            cmd_path,
            {"id": cmd_id, "actions": [a for a in loaded if isinstance(a, dict)], "find": find_query},
        )
        deadline = time.monotonic() + 6.0
        while time.monotonic() < deadline:
            if reply_path.is_file():
                try:
                    rep = json.loads(reply_path.read_text(encoding="utf-8"))
                    if isinstance(rep, dict) and rep.get("id") == cmd_id:
                        reply_path.unlink(missing_ok=True)
                        rep["mode"] = "live"
                        rep["version"] = "0.1"
                        rep["watch_kind"] = "web"
                        rep["age_sec"] = 0.0
                        return rep
                except Exception:
                    pass
            time.sleep(0.04)
        cmd_path.unlink(missing_ok=True)
        return {
            "mode": "live",
            "version": "0.1",
            "passed": False,
            "error": "Timed out waiting for active --mode watch process to execute --act.",
        }

    if not live_path.is_file():
        return {
            "mode": "live",
            "version": "0.1",
            "passed": False,
            "error": "No active live vision snapshot (.rk/live_vision.json); start with --mode watch.",
        }
    try:
        doc = json.loads(live_path.read_text(encoding="utf-8"))
        if not isinstance(doc, dict):
            raise ValueError("invalid live snapshot")
    except Exception as exc:
        return {"mode": "live", "version": "0.1", "passed": False, "error": f"Corrupt live snapshot: {exc}"}

    doc["mode"] = "live"
    doc["age_sec"] = round(max(0.0, time.time() - float(doc.get("updated_at_epoch") or 0.0)), 2)
    if find_query:
        fq = find_query.strip().lower()
        hits: list[dict[str, Any]] = []
        anom = doc.get("anomalies")
        if isinstance(anom, dict):
            for k, v in anom.items():
                if fq in k.lower() and v not in (False, 0, [], {}, None):
                    hits.append({"kind": "anomaly", "key": k, "value": v})
        for it in doc.get("scene_map") or []:
            if isinstance(it, dict):
                hay = f"{it.get('tag','')} {it.get('dom_id') or ''} {it.get('label','')}".lower()
                if fq in hay:
                    hits.append(it)
        doc["find_query"] = find_query
        doc["find_matches"] = hits[:10]
    return doc


def _target_in_workspace(ws: Path, target: str) -> bool:
    if target.startswith(("http://", "https://")):
        return True
    try:
        p = Path(target)
        resolved = (ws / p).resolve() if not p.is_absolute() else p.resolve()
        return resolved.is_relative_to(ws.resolve())
    except Exception:
        return False


def _write_verify_receipt(
    ws: Path, mode: str, target: str, passed: bool, summary: str = ""
) -> None:
    domain = "ui" if mode in ("web", "image") else ("video" if mode == "video" else mode)
    rk_gate = _load_sibling("rk_gate")
    fp = (
        rk_gate.compute_workspace_fingerprint(ws)
        if rk_gate is not None and hasattr(rk_gate, "compute_workspace_fingerprint")
        else None
    )
    receipt = {
        "schema_version": "1.0.0",
        "domain": domain,
        "target": target,
        "passed": bool(passed),
        "workspace_fingerprint": fp,
        "verified_at_utc": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    text = json.dumps(receipt, indent=2, sort_keys=True) + "\n"
    receipt_path = ws / ".rk" / "last_verify.json"
    rk_ver = _load_sibling("rk_verify")
    if rk_ver is not None and hasattr(rk_ver, "_atomic_write_text"):
        rk_ver._atomic_write_text(receipt_path, text)
    else:
        receipt_path.parent.mkdir(parents=True, exist_ok=True)
        tmp = receipt_path.with_name(f".{receipt_path.name}.{os.getpid()}.tmp")
        tmp.write_text(text, encoding="utf-8")
        os.replace(tmp, receipt_path)
    if rk_ver is not None and hasattr(rk_ver, "record_verification_outcome"):
        try:
            rk_ver.record_verification_outcome(ws, domain, bool(passed), summary)
        except Exception:
            pass


def _format_delta_and_find(res: dict[str, Any]) -> list[str]:
    extra: list[str] = []
    dp = res.get("delta_vs_prev")
    if isinstance(dp, dict):
        px = dp.get("pixel_change_pct")
        px_s = f"px={px}%" if px is not None else "px=n/a"
        parts = [px_s]
        if dp.get("fixed"):
            parts.append("fixed=" + ",".join(str(x) for x in dp["fixed"][:4]))
        if dp.get("regressed"):
            parts.append("regr=" + ",".join(str(x) for x in dp["regressed"][:4]))
        if dp.get("added_elements") or dp.get("removed_elements"):
            parts.append(f"+e={len(dp.get('added_elements', []))} -e={len(dp.get('removed_elements', []))}")
        extra.append("delta: " + " ".join(parts))

    fm = res.get("find_matches")
    if isinstance(fm, list) and res.get("find_query"):
        extra.append(f"find '{res['find_query']}': {len(fm)} match(es)")
        for m in fm[:4]:
            if isinstance(m, dict) and "contrast_ratio" in m and "bbox" in m:
                ident = m.get("dom_id") or (f"[{m['rk_id']}]" if m.get("rk_id") else m.get("tag", "?"))
                extra.append(
                    f"  {ident} \"{str(m.get('text',''))[:24]}\" bbox={m['bbox']} C={m['contrast_ratio']} "
                    f"{m.get('color')}/{m.get('bg')} occ={m.get('occluded_by')} clip={m.get('clipped_inner')}"
                )
            else:
                extra.append("  " + json.dumps(m, separators=(",", ":"), ensure_ascii=False)[:140])
        if res.get("find_crop"):
            extra.append(f"find_crop={res['find_crop']}")
    return extra


def _format_action_deltas_brief(deltas: list[dict[str, Any]]) -> str:
    parts: list[str] = []
    for d in deltas:
        if d.get("error"):
            parts.append("err")
        elif d.get("changed_texts"):
            parts.append(f"txt={len(d['changed_texts'])}")
        elif "scroll_y" in d:
            parts.append(f"scroll={d['scroll_y']}")
        elif float(d.get("canvas_pixel_diff_pct") or 0.0) > 0.0:
            parts.append(f"px={d['canvas_pixel_diff_pct']}%")
        elif d.get("dead_action"):
            parts.append("dead")
        else:
            parts.append("ok")
    return "deltas=" + ",".join(parts)


def brief_vision_report(res: dict[str, Any]) -> str:
    """Compact perception report: one line when green (plus text wireframe/hints/delta/find when requested)."""
    mode = str(res.get("mode", "?"))
    detail = str(res.get("detail", ""))
    passed = bool(res.get("passed"))
    hints = [str(h) for h in (res.get("fix_hints") or []) if h]

    if mode == "live" and res.get("status") == "STOP_SIGNALED":
        return "PASS vision:live (stop signaled)"

    if passed:
        extras: list[str] = []
        if mode == "web":
            sm = res.get("scene_map")
            if isinstance(sm, list):
                extras.append(f"elems={len(sm)}")
            elif isinstance(res.get("scene_map_summary"), dict):
                extras.append(f"elems={res['scene_map_summary'].get('total_indexed', 0)}")
            if isinstance(res.get("responsive_390x844"), dict):
                mob_ov = bool(res["responsive_390x844"].get("horizontal_overflow"))
                extras.append("mob=overflow" if mob_ov else "mob=ok")
            if res.get("som_screenshot") and detail != "companion":
                extras.append(f"som={res['som_screenshot']}")
            ic = res.get("interactive_coverage")
            if isinstance(ic, dict):
                extras.append(f"explore={ic.get('reactive', 0)}/{ic.get('tested', 0)}")
            else:
                deltas = res.get("action_deltas")
                if isinstance(deltas, list) and deltas:
                    extras.append(_format_action_deltas_brief(deltas))
        elif mode == "image":
            extras.append(
                f"{res.get('width')}x{res.get('height')} luma={res.get('mean_luminance')} contrast={res.get('contrast_std')}"
            )
        elif mode == "video":
            meta = res.get("metadata", {})
            aqc = res.get("audio_qc", {})
            scs = res.get("scene_change_timestamps") or []
            extras.append(
                f"dur={meta.get('duration_sec')}s lufs={aqc.get('integrated_lufs')} scene_cuts={len(scs)}"
            )
            if res.get("contact_sheet"):
                extras.append(f"contact_sheet={res['contact_sheet']}")
        elif mode == "live":
            extras.append(f"rev=#{res.get('revision')} age={res.get('age_sec')}s kind={res.get('watch_kind')}")
            deltas = res.get("action_deltas")
            if isinstance(deltas, list) and deltas:
                extras.append(_format_action_deltas_brief(deltas))
        elif mode == "desktop":
            extras.append(f"controls={len(res.get('controls') or [])}")

        out_lines = [f"PASS vision:{mode}" + (f" ({', '.join(extras)})" if extras else "")]
        if detail == "text" and mode in ("web", "live"):
            out_lines.extend(str(w) for w in (res.get("text_wireframe") or [])[:10])
        elif detail == "text" and mode == "image":
            out_lines.extend(str(c) for c in (res.get("text_composition") or [])[:3])
        elif detail == "text" and mode == "desktop":
            out_lines.extend(str(c) for c in (res.get("text_layout") or [])[:6])
        elif mode == "video" and detail in ("text", "foveal") and res.get("storyboard_text"):
            sb_parts = [
                f"{t['slot']}:{t['hex']}(L={t['luma']},d={t['diff_pct']}%)"
                for t in res["storyboard_text"]
            ]
            out_lines.append("storyboard: " + " -> ".join(sb_parts))
        if isinstance(res.get("motion"), dict):
            mt = res["motion"]
            out_lines.append(
                f"motion@{mt.get('interval_ms')}ms: diff={mt.get('diff_pct')}% animated={mt.get('is_animated')}"
            )
        if mode == "video" and isinstance(res.get("frame_inspection"), dict):
            fi = res["frame_inspection"]
            fm = fi.get("metrics") or {}
            out_lines.append(
                f"frame@{fi.get('at_sec')}s: luma={fm.get('mean_luminance')} contrast={fm.get('contrast_std')} sharp={fm.get('sharpness_score')}"
            )
        out_lines.extend(_format_delta_and_find(res))
        for h in hints[:3]:
            out_lines.append(f"- hint: {h}")
        return "\n".join(out_lines)

    hdr = f"FAIL vision:{mode}"
    if mode == "live" and "revision" in res:
        hdr += f" (rev=#{res.get('revision')}, age={res.get('age_sec')}s)"
    lines = [hdr]
    if res.get("error"):
        lines.append(f"- error: {res['error']}")
    for err in (res.get("console_errors") or [])[:2]:
        lines.append(f"- console: {str(err)[:160]}")
    for err in (res.get("page_errors") or [])[:2]:
        lines.append(f"- page: {str(err)[:160]}")
    for err in (res.get("network_errors") or [])[:2]:
        lines.append(f"- net: {str(err)[:160]}")
    anom = res.get("anomalies")
    if isinstance(anom, dict):
        bad_anom = {
            k: v
            for k, v in anom.items()
            if k not in ("below_fold_count", "ux_advisories") and v not in (False, 0, [], {}, None)
        }
        if bad_anom:
            anom_s = json.dumps(bad_anom, separators=(",", ":"), ensure_ascii=False)[:240]
            lines.append(f"- anomalies: {anom_s}")
    for inj in (res.get("visual_injection_warnings") or [])[:2]:
        lines.append(f"- injection: {inj.get('rule', 'warn')}")
    for h in hints[:4]:
        lines.append(f"- fix: {h}")
    if res.get("contact_sheet"):
        lines.append(f"- contact_sheet: {res['contact_sheet']}")
    if res.get("som_screenshot"):
        lines.append(f"- som: {res['som_screenshot']}")
    lines.extend(_format_delta_and_find(res))
    return "\n".join(lines[:14])


def main() -> int:
    _configure_stdio()
    parser = argparse.ArgumentParser(
        description="reliability-kernel universal foveal perception engine v0.1"
    )
    parser.add_argument(
        "--mode",
        required=True,
        choices=("probe", "web", "image", "video", "desktop", "watch", "live"),
    )
    parser.add_argument("--workspace", default=".")
    parser.add_argument("--target", default="")
    parser.add_argument("--detail", choices=("companion", "foveal", "text"), default="foveal")
    parser.add_argument("--viewport", default="1280x800")
    parser.add_argument("--som-out", default=None)
    parser.add_argument("--grid-out", default=None)
    parser.add_argument("--crop-anomalies", action="store_true")
    parser.add_argument("--actions-json", default=None)
    parser.add_argument("--act", dest="act_json", default=None, help="Execute live action array JSON against running --mode watch")
    parser.add_argument("--responsive", action="store_true", help="Fail-closed check at 390x844 mobile viewport")
    parser.add_argument("--explore", action="store_true", help="Autonomously click/toggle UI controls and detect dead handlers")
    parser.add_argument("--motion-ms", type=int, default=0, help="Measure visual animation delta over N ms")
    parser.add_argument("--find", dest="find_query", default=None, help="Inspect specific element, selector, text, or anomaly")
    parser.add_argument("--crop-match", action="store_true", help="Save zoomed crop for top --find match")
    parser.add_argument("--at-sec", type=float, default=None, help="Extract and analyze video frame at timestamp (seconds)")
    parser.add_argument("--interval-ms", type=int, default=250, help="Watcher polling interval in milliseconds")
    parser.add_argument("--idle-timeout", type=int, default=300, help="Stop watcher after N idle seconds")
    parser.add_argument("--max-cycles", type=int, default=0, help="Optional revision cap for --mode watch")
    parser.add_argument("--stop", action="store_true", help="Signal running --mode watch process to exit cleanly")
    parser.add_argument("--no-memory", action="store_true", help="Skip temporal delta_vs_prev memory tracking")
    parser.add_argument("--window-title", default=None)
    parser.add_argument("--approve-desktop", action="store_true")
    parser.add_argument("--out", default=None)
    parser.add_argument("--brief", action="store_true", help="Compact human/agent output")
    parser.add_argument("--no-receipt", action="store_true", help="Do not write .rk/last_verify.json")
    args = parser.parse_args()

    ws = Path(args.workspace).resolve()
    use_mem = not args.no_memory
    if args.mode == "probe":
        res = probe_capabilities()
        print(json.dumps(res, separators=(",", ":"), ensure_ascii=False))
        return 0
    if args.mode == "live":
        res = read_live_vision(
            ws, find_query=args.find_query, stop_watcher=args.stop, act_json=args.act_json
        )
        print(
            brief_vision_report(res)
            if args.brief
            else json.dumps(res, separators=(",", ":"), ensure_ascii=False)
        )
        return 0 if res.get("passed") else 1
    if args.mode == "watch":
        if not args.target:
            print(json.dumps({"error": "--target path or URL required for --mode watch"}))
            return 1
        res = watch_target(
            ws,
            args.target,
            detail=args.detail,
            viewport=args.viewport,
            responsive=args.responsive,
            interval_ms=args.interval_ms,
            idle_timeout=args.idle_timeout,
            max_cycles=args.max_cycles,
            find_query=args.find_query,
        )
        print(json.dumps(res, separators=(",", ":"), ensure_ascii=False))
        return 0 if res.get("passed") else 1
    if args.mode == "web":
        if not args.target:
            print(json.dumps({"error": "--target HTML path or URL required for --mode web"}))
            return 1
        res = perceive_web(
            ws,
            args.target,
            detail=args.detail,
            viewport=args.viewport,
            som_out=args.som_out,
            crop_anomalies=args.crop_anomalies,
            actions_json=args.actions_json,
            responsive=args.responsive,
            find_query=args.find_query,
            crop_match=args.crop_match,
            use_memory=use_mem,
            motion_ms=args.motion_ms,
            explore=args.explore,
        )
        if not args.no_receipt and _target_in_workspace(ws, args.target):
            h0 = str((res.get("fix_hints") or [""])[0] or res.get("error") or "")
            _write_verify_receipt(ws, "web", args.target, bool(res.get("passed")), summary=h0)
        print(
            brief_vision_report(res)
            if args.brief
            else json.dumps(res, separators=(",", ":"), ensure_ascii=False)
        )
        return 0 if res.get("passed") else 1
    if args.mode == "image":
        if not args.target:
            print(json.dumps({"error": "--target image path required for --mode image"}))
            return 1
        res = perceive_image(
            ws,
            args.target,
            detail=args.detail,
            grid_out=args.grid_out,
            find_query=args.find_query,
            use_memory=use_mem,
        )
        if not args.no_receipt and _target_in_workspace(ws, args.target):
            h0 = str((res.get("fix_hints") or [""])[0] or res.get("error") or "")
            _write_verify_receipt(ws, "image", args.target, bool(res.get("passed")), summary=h0)
        print(
            brief_vision_report(res)
            if args.brief
            else json.dumps(res, separators=(",", ":"), ensure_ascii=False)
        )
        return 0 if res.get("passed") else 1
    if args.mode == "video":
        if not args.target:
            print(json.dumps({"error": "--target video path required for --mode video"}))
            return 1
        res = perceive_video(
            ws,
            args.target,
            detail=args.detail,
            find_query=args.find_query,
            at_sec=args.at_sec,
            use_memory=use_mem,
        )
        if not args.no_receipt and _target_in_workspace(ws, args.target):
            h0 = str((res.get("fix_hints") or [""])[0] or res.get("error") or "")
            _write_verify_receipt(ws, "video", args.target, bool(res.get("passed")), summary=h0)
        print(
            brief_vision_report(res)
            if args.brief
            else json.dumps(res, separators=(",", ":"), ensure_ascii=False)
        )
        return 0 if res.get("passed") else 1

    res = perceive_desktop(
        ws,
        window_title=args.window_title,
        detail=args.detail,
        approve_desktop=args.approve_desktop,
        out_path=args.out,
        find_query=args.find_query,
    )
    print(
        brief_vision_report(res)
        if args.brief
        else json.dumps(res, separators=(",", ":"), ensure_ascii=False)
    )
    if res.get("status") == "APPROVAL_REQUIRED":
        return 2
    return 0 if res.get("passed") else 1


if __name__ == "__main__":
    sys.exit(main())
