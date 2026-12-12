#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 8xJwd (https://github.com/8xJwd/reliability-kernel-core)
"""0-VRAM universal vision bridge for images and video contact sheets.

100% Python 3.10+ stdlib (zero pip dependencies, zero mandatory local GPU VRAM).
Allows text-only / weak AI models to inspect images and FFmpeg video storyboards
via:
  - ``cloud``        : any OpenAI-compatible remote VLM (0 MB local VRAM/RAM)
  - ``ollama-cpu``   : local CPU-only Ollama (e.g. moondream ~816 MB RAM)
  - ``llamacpp-cpu`` : local CPU-only llama.cpp server (e.g. SmolVLM2-256M)
  - ``offline``      : pure stdlib header/dimension/metadata audit (+ FFmpeg sheet)
"""
from __future__ import annotations

import argparse
import base64
import json
import math
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

IMAGE_EXTS = {".png", ".jpg", ".jpeg", ".webp"}
VIDEO_EXTS = {".mp4", ".mov", ".mkv", ".webm", ".avi"}
VALID_PROFILES = ("cloud", "ollama-cpu", "llamacpp-cpu", "offline")

_MIME_BY_EXT = {
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".webp": "image/webp",
}

_DEFAULT_PROMPTS = {
    "image": (
        "Inspect this image precisely for UI/visual QA. List visible elements, "
        "legible text, color contrast issues, overlaps/clipping, blank areas, "
        "or rendering defects in short bullet points."
    ),
    "video": (
        "Inspect only the video scenes shown in these frames (each tile has an "
        "'SXX @timestamp (start-end)' badge). Write 1 concise bullet (<= 35 words) "
        "per scene SXX in order: copy main headlines, key metrics, URLs, and CLI "
        "commands verbatim (write '[unclear]' if blurred; never guess or list tiny "
        "decorative sub-labels), plus any black/frozen/clipping/contrast defects."
    ),
}

_RECOMMENDED_CPU_MODELS = {
    "moondream_0_5b_int4": "~816 MB RAM (object detection, pointing, VQA)",
    "smolvlm2_256m_gguf": "<1.6 GB RAM (Apache-2.0, multi-frame & OCR)",
    "fastvlm_0_5b": "~1.0-1.5 GB RAM (high-res UI & document OCR)",
}

_FOCUS_BOXES: dict[str, tuple[float, float, float, float]] = {
    "top-left": (0.0, 0.0, 0.34, 0.34),
    "top-center": (0.33, 0.0, 0.34, 0.34),
    "top-right": (0.66, 0.0, 0.34, 0.34),
    "mid-left": (0.0, 0.33, 0.34, 0.34),
    "center": (0.33, 0.33, 0.34, 0.34),
    "mid-right": (0.66, 0.33, 0.34, 0.34),
    "bottom-left": (0.0, 0.66, 0.34, 0.34),
    "bottom-center": (0.33, 0.66, 0.34, 0.34),
    "bottom-right": (0.66, 0.66, 0.34, 0.34),
}

_QUADRANT_NAMES: tuple[tuple[str, ...], ...] = (
    ("top-left", "top-center", "top-right"),
    ("mid-left", "center", "mid-right"),
    ("bottom-left", "bottom-center", "bottom-right"),
)


def _parse_focus(
    focus: str,
) -> tuple[str, tuple[float, float, float, float] | None]:
    """Parse named quadrant, 'auto', or normalized 'x,y,w,h' foveal region."""
    raw = focus.strip().lower()
    if raw == "auto":
        return "auto", None
    if raw in _FOCUS_BOXES:
        return raw, _FOCUS_BOXES[raw]
    parts = raw.split(",")
    if len(parts) == 4:
        try:
            x, y, w, h = (float(p.strip()) for p in parts)
        except ValueError as exc:
            raise ValueError(f"Invalid focus box {focus!r}") from exc
        if (
            0.0 <= x < 1.0
            and 0.0 <= y < 1.0
            and 0.0 < w <= 1.0
            and 0.0 < h <= 1.0
            and x + w <= 1.01
            and y + h <= 1.01
        ):
            return "custom", (x, y, min(w, 1.0 - x), min(h, 1.0 - y))
    opts = ", ".join(["auto", *_FOCUS_BOXES.keys(), "x,y,w,h"])
    raise ValueError(f"Invalid focus {focus!r}; expected one of: {opts}")


def _compute_rgb_retina(
    rgb: bytes, width: int = 90, height: int = 60
) -> dict[str, Any]:
    """Compute 3x3 spatial pixel metrics (0 VRAM, pure stdlib) from RGB24 bytes."""
    expected = width * height * 3
    if len(rgb) != expected or width < 3 or height < 3:
        return {"spatial_available": False}
    luma = [0.0] * (width * height)
    for idx in range(width * height):
        off = idx * 3
        rv, gv, bv = rgb[off], rgb[off + 1], rgb[off + 2]
        luma[idx] = 0.2126 * rv + 0.7152 * gv + 0.0722 * bv

    def _region_stats(x0: int, y0: int, x1: int, y1: int) -> dict[str, Any]:
        cnt = max(1, (x1 - x0) * (y1 - y0))
        sum_l = sum_l2 = 0.0
        sum_r = sum_g = sum_b = 0
        edge_sum = 0.0
        edge_cnt = 0
        for yy in range(y0, y1):
            row_off = yy * width
            for xx in range(x0, x1):
                i = row_off + xx
                lv = luma[i]
                sum_l += lv
                sum_l2 += lv * lv
                poff = i * 3
                sum_r += rgb[poff]
                sum_g += rgb[poff + 1]
                sum_b += rgb[poff + 2]
                if xx + 1 < x1:
                    edge_sum += abs(lv - luma[i + 1])
                    edge_cnt += 1
                if yy + 1 < y1:
                    edge_sum += abs(lv - luma[i + width])
                    edge_cnt += 1
        mean_l = sum_l / cnt
        var_l = max(0.0, (sum_l2 / cnt) - (mean_l * mean_l))
        std_l = math.sqrt(var_l)
        edge_d = edge_sum / max(1, edge_cnt)
        dom_hex = f"#{sum_r // cnt:02x}{sum_g // cnt:02x}{sum_b // cnt:02x}"
        return {
            "mean_luma": round(mean_l, 1),
            "contrast_std": round(std_l, 1),
            "edge_density": round(edge_d, 2),
            "dominant_hex": dom_hex,
            "is_blank": bool(std_l < 6.0 and edge_d < 3.0),
        }

    glob = _region_stats(0, 0, width, height)
    quadrants: list[dict[str, Any]] = []
    cw, ch = width // 3, height // 3
    for ry in range(3):
        y0, y1 = ry * ch, height if ry == 2 else (ry + 1) * ch
        for rx in range(3):
            x0, x1 = rx * cw, width if rx == 2 else (rx + 1) * cw
            q = _region_stats(x0, y0, x1, y1)
            q["name"] = _QUADRANT_NAMES[ry][rx]
            quadrants.append(q)

    blank_quads = [q["name"] for q in quadrants if q["is_blank"]]
    busiest = max(quadrants, key=lambda q: float(q["edge_density"]))["name"]
    flags: list[str] = []
    if len(blank_quads) >= 7:
        flags.append("mostly_blank")
    if float(glob["mean_luma"]) < 18.0:
        flags.append("mostly_dark")
    if float(glob["contrast_std"]) < 12.0:
        flags.append("low_contrast")
    return {
        "spatial_available": True,
        "sample_size": f"{width}x{height}",
        "global": {k: v for k, v in glob.items() if k != "is_blank"},
        "quadrants": quadrants,
        "blank_quadrants": blank_quads,
        "busiest_quadrant": busiest,
        "flags": flags,
    }


def analyze_image_retina(image_path: Path) -> dict[str, Any]:
    """Decode image to 90x60 RGB24 via FFmpeg and compute 3x3 spatial retina."""
    ffmpeg = shutil.which("ffmpeg")
    if not ffmpeg:
        return {"spatial_available": False}
    proc = subprocess.run(
        [
            ffmpeg,
            "-v",
            "error",
            "-i",
            str(image_path),
            "-vf",
            "scale=90:60",
            "-f",
            "rawvideo",
            "-pix_fmt",
            "rgb24",
            "-",
        ],
        capture_output=True,
        timeout=20,
        check=False,
    )
    if (
        proc.returncode != 0
        or not isinstance(proc.stdout, (bytes, bytearray))
        or len(proc.stdout) != 90 * 60 * 3
    ):
        return {"spatial_available": False}
    return _compute_rgb_retina(bytes(proc.stdout), 90, 60)


def _crop_focus_image(
    image_path: Path, box: tuple[float, float, float, float], tmp_dir: Path
) -> Path | None:
    """Apply 0-VRAM foveal crop via FFmpeg using normalized (x, y, w, h) box."""
    ffmpeg = shutil.which("ffmpeg")
    if not ffmpeg:
        return None
    x, y, w, h = box
    out_path = tmp_dir / "focus.png"
    vf = f"crop=iw*{w:.4f}:ih*{h:.4f}:iw*{x:.4f}:ih*{y:.4f}"
    proc = subprocess.run(
        [ffmpeg, "-y", "-v", "error", "-i", str(image_path), "-vf", vf, str(out_path)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=20,
        check=False,
    )
    return out_path if proc.returncode == 0 and out_path.is_file() else None


def _debounce_cuts(raw_cuts: list[float], min_gap: float = 0.8) -> list[float]:
    """Collapse multi-frame crossfade cut detections within min_gap seconds."""
    kept: list[float] = []
    for ts in sorted(raw_cuts):
        if not kept or (ts - kept[-1]) >= min_gap:
            kept.append(ts)
    return kept


def _build_scene_segments(
    cuts: list[float],
    duration_sec: float | None,
    blacks: list[dict[str, float]],
) -> list[dict[str, Any]]:
    """Build contiguous scene intervals and pick non-black sample timestamps."""
    if not cuts:
        return []
    end_dur = (
        duration_sec
        if duration_sec is not None and duration_sec > 0.0
        else round(cuts[-1] + 2.0, 2)
    )
    filtered = [c for c in cuts if 0.25 <= c <= max(0.25, end_dur - 0.25)]
    if not filtered:
        return []
    bounds = [0.0, *filtered, round(end_dur, 2)]
    segments: list[dict[str, Any]] = []
    ratios = (0.60, 0.45, 0.75, 0.30, 0.85)
    for idx in range(len(bounds) - 1):
        start = round(bounds[idx], 2)
        end = round(bounds[idx + 1], 2)
        span = max(0.05, end - start)
        chosen = round(start + span * ratios[0], 2)
        for ratio in ratios:
            cand = round(start + span * ratio, 2)
            in_black = any(
                (float(b["start"]) - 0.05) <= cand <= (float(b["end"]) + 0.05)
                for b in blacks
            )
            if not in_black:
                chosen = cand
                break
        max_seek = max(start, round(end_dur - 0.05, 2))
        chosen = min(chosen, max_seek)
        segments.append(
            {
                "scene": f"S{idx + 1:02d}",
                "start": start,
                "end": end,
                "sample_sec": chosen,
            }
        )
    return segments


def _parse_video_retina_stderr(
    stderr: str, duration_sec: float | None = None
) -> dict[str, Any]:
    """Parse FFmpeg scene-cut, blackdetect, freezedetect, and silencedetect logs."""
    raw_cuts = sorted(
        {
            round(float(m), 2)
            for m in re.findall(r"pts_time:([0-9]+(?:\.[0-9]+)?)", stderr)
        }
    )
    cuts = _debounce_cuts(raw_cuts)
    blacks = [
        {
            "start": round(float(s), 2),
            "end": round(float(e), 2),
            "duration": round(float(d), 2),
        }
        for s, e, d in re.findall(
            r"black_start:([0-9.]+)\s+black_end:([0-9.]+)\s+black_duration:([0-9.]+)",
            stderr,
        )
    ]
    freezes: list[dict[str, float | None]] = []
    cur_f: dict[str, float | None] | None = None
    for ln in stderr.splitlines():
        if m := re.search(r"freeze_start:\s*([0-9.]+)", ln):
            cur_f = {"start": round(float(m.group(1)), 2), "duration": None}
            freezes.append(cur_f)
        elif (m := re.search(r"freeze_duration:\s*([0-9.]+)", ln)) and cur_f:
            cur_f["duration"] = round(float(m.group(1)), 2)

    silences: list[dict[str, float | None]] = []
    cur_s: dict[str, float | None] | None = None
    for ln in stderr.splitlines():
        if m := re.search(r"silence_start:\s*([0-9.]+)", ln):
            cur_s = {"start": round(float(m.group(1)), 2), "duration": None}
            silences.append(cur_s)
        elif (m := re.search(r"silence_duration:\s*([0-9.]+)", ln)) and cur_s:
            cur_s["duration"] = round(float(m.group(1)), 2)

    segments = _build_scene_segments(cuts, duration_sec, blacks)
    scene_cut_count = len(cuts)
    scene_count = len(segments) if segments else (len(cuts) + 1 if cuts else 0)
    anomaly_count = len(blacks) + len(freezes) + len(silences)
    total = scene_cut_count + anomaly_count
    return {
        "retina_available": True,
        "scene_cuts_sec": cuts,
        "scene_cut_count": scene_cut_count,
        "scene_count": scene_count,
        "anomaly_count": anomaly_count,
        "scene_segments": segments,
        "black_intervals": blacks,
        "freeze_intervals": freezes,
        "silence_intervals": silences,
        "event_count": total,
    }


def analyze_video_retina(
    video_path: Path, duration_sec: float | None = None
) -> dict[str, Any]:
    """Run single-pass 0-VRAM FFmpeg retina for scenes, blacks, freezes, silence."""
    ffmpeg = shutil.which("ffmpeg")
    if not ffmpeg:
        return {"retina_available": False}
    vf = (
        "blackdetect=d=0.1:pix_th=0.1,"
        "freezedetect=n=-60dB:d=0.5,"
        "select='gt(scene,0.08)',showinfo"
    )
    base_cmd = [ffmpeg, "-v", "info", "-i", str(video_path), "-vf", vf]
    proc = subprocess.run(
        [*base_cmd, "-af", "silencedetect=n=-50dB:d=0.5", "-f", "null", "-"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=60,
        check=False,
    )
    if proc.returncode != 0:
        proc = subprocess.run(
            [*base_cmd, "-an", "-f", "null", "-"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=60,
            check=False,
        )
    if proc.returncode != 0:
        return {"retina_available": False}
    return _parse_video_retina_stderr(proc.stderr, duration_sec=duration_sec)


def _build_grounded_prompt(
    base_prompt: str,
    mode: str,
    retina: dict[str, Any],
    focus_info: dict[str, Any] | None,
    keyframes: list[dict[str, Any]] | None = None,
) -> str:
    """Anchor VLM prompt with measured objective Retina telemetry."""
    hints: list[str] = []
    if mode == "image" and retina.get("spatial_available"):
        g = retina["global"]
        hints.append(
            f"dominant={g['dominant_hex']}, luma={g['mean_luma']}, "
            f"contrast_std={g['contrast_std']}, busiest={retina['busiest_quadrant']}, "
            f"blank_quadrants={retina['blank_quadrants']}, flags={retina['flags']}"
        )
        if focus_info:
            hints.append(f"foveal_crop={focus_info['region']} ({focus_info['box']})")
    elif mode == "video" and retina.get("retina_available"):
        cuts = retina["scene_cuts_sec"]
        scene_count = retina.get("scene_count", len(cuts) + 1 if cuts else 0)
        cut_count = retina.get("scene_cut_count", len(cuts))
        anom_count = retina.get("anomaly_count", 0)
        hints.append(
            f"scene_count={scene_count}, scene_cut_count={cut_count}, "
            f"scene_cuts_sec={cuts[:20]}, anomaly_count={anom_count}, "
            f"black_intervals={retina['black_intervals']}, "
            f"freeze_intervals={retina['freeze_intervals']}, "
            f"silence_intervals={retina['silence_intervals']}"
        )
        if keyframes:
            kf_txt = ", ".join(
                f"{k['scene']}@{k['sample_sec']}s({k['start']}-{k['end']}s)"
                for k in keyframes
            )
            hints.append(f"sampled_scenes=[{kf_txt}]")
    if not hints:
        return base_prompt
    summary = "; ".join(hints)
    anchor = f"Measured Retina telemetry (ground truth - do not contradict): {summary}"
    return f"{anchor}\n\n{base_prompt}"


def _parse_grid(grid: str) -> tuple[int, int]:
    """Validate and parse `<cols>x<rows>` tile geometry."""
    m = re.fullmatch(r"([1-9]\d*)x([1-9]\d*)", grid.strip().lower())
    if not m:
        raise ValueError(f"Invalid grid {grid!r}; expected format like '4x3'")
    cols, rows = int(m.group(1)), int(m.group(2))
    if cols > 12 or rows > 12:
        raise ValueError(f"Grid {grid!r} exceeds maximum 12x12 tiles")
    return cols, rows


def _validate_endpoint(url: str) -> urllib.parse.ParseResult:
    """Validate HTTP/HTTPS endpoint URL."""
    parsed = urllib.parse.urlparse(url.strip())
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError(
            f"Invalid endpoint URL {url!r}; expected http:// or https:// URL"
        )
    return parsed


def _png_dimensions(data: bytes) -> tuple[int, int] | None:
    if len(data) < 24 or data[:8] != b"\x89PNG\r\n\x1a\n":
        return None
    if data[12:16] != b"IHDR":
        return None
    w, h = struct.unpack(">II", data[16:24])
    return int(w), int(h)


def _jpeg_dimensions(data: bytes) -> tuple[int, int] | None:
    if len(data) < 4 or data[:2] != b"\xff\xd8":
        return None
    idx = 2
    n = len(data)
    sof_markers = {
        0xC0, 0xC1, 0xC2, 0xC3, 0xC5, 0xC6, 0xC7,
        0xC9, 0xCA, 0xCB, 0xCD, 0xCE, 0xCF,
    }
    while idx + 4 <= n:
        if data[idx] != 0xFF:
            idx += 1
            continue
        while idx < n and data[idx] == 0xFF:
            idx += 1
        if idx >= n:
            break
        marker = data[idx]
        idx += 1
        if marker in (0xD8, 0xD9) or 0xD0 <= marker <= 0xD7:
            continue
        if idx + 2 > n:
            break
        seg_len = struct.unpack(">H", data[idx : idx + 2])[0]
        if seg_len < 2 or idx + seg_len > n:
            break
        if marker in sof_markers and idx + 7 <= n:
            h, w = struct.unpack(">HH", data[idx + 3 : idx + 7])
            return int(w), int(h)
        idx += seg_len
    return None


def _webp_dimensions(data: bytes) -> tuple[int, int] | None:
    if len(data) < 25 or data[:4] != b"RIFF" or data[8:12] != b"WEBP":
        return None
    chunk = data[12:16]
    if chunk == b"VP8 " and len(data) >= 30:
        w = struct.unpack("<H", data[26:28])[0] & 0x3FFF
        h = struct.unpack("<H", data[28:30])[0] & 0x3FFF
        return int(w), int(h)
    if chunk == b"VP8L" and len(data) >= 25:
        bits = struct.unpack("<I", data[21:25])[0]
        w = (bits & 0x3FFF) + 1
        h = ((bits >> 14) & 0x3FFF) + 1
        return int(w), int(h)
    if chunk == b"VP8X" and len(data) >= 30:
        w = int.from_bytes(data[24:27], "little") + 1
        h = int.from_bytes(data[27:30], "little") + 1
        return w, h
    return None


def _detect_mime(raw: bytes, ext: str) -> str:
    """Infer MIME type from header magic bytes, falling back to extension."""
    if raw.startswith(b"\x89PNG\r\n\x1a\n"):
        return "image/png"
    if raw.startswith(b"\xff\xd8\xff"):
        return "image/jpeg"
    if len(raw) >= 12 and raw[:4] == b"RIFF" and raw[8:12] == b"WEBP":
        return "image/webp"
    return _MIME_BY_EXT.get(ext, "application/octet-stream")


def inspect_image_metadata(path: Path) -> dict[str, Any]:
    """Read basic image dimensions and metadata using pure Python stdlib."""
    raw = path.read_bytes()
    ext = path.suffix.lower()
    mime = _detect_mime(raw, ext)
    dims: tuple[int, int] | None = None
    if mime == "image/png":
        dims = _png_dimensions(raw)
    elif mime == "image/jpeg":
        dims = _jpeg_dimensions(raw)
    elif mime == "image/webp":
        dims = _webp_dimensions(raw)
    meta: dict[str, Any] = {
        "format": mime.split("/", 1)[1],
        "size_bytes": len(raw),
        "mime_type": mime,
    }
    if dims is not None:
        w, h = dims
        meta["width"] = w
        meta["height"] = h
        meta["aspect_ratio"] = round(w / h, 4) if h else None
    return meta


def _probe_video_dimensions(video_path: Path) -> tuple[int, int] | None:
    ffprobe = shutil.which("ffprobe")
    if not ffprobe:
        return None
    proc = subprocess.run(
        [
            ffprobe,
            "-v",
            "error",
            "-select_streams",
            "v:0",
            "-show_entries",
            "stream=width,height",
            "-of",
            "csv=s=x:p=0",
            str(video_path),
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=20,
        check=False,
    )
    if proc.returncode != 0:
        return None
    for line in proc.stdout.splitlines():
        parts = line.strip().split("x")
        if len(parts) == 2:
            try:
                w, h = int(parts[0]), int(parts[1])
                if w > 0 and h > 0:
                    return w, h
            except ValueError:
                continue
    return None


def _find_system_font() -> str | None:
    """Return FFmpeg-escaped path to an OS system font for burned-in badges."""
    candidates = (
        Path("C:/Windows/Fonts/arial.ttf"),
        Path("C:/Windows/Fonts/segoeui.ttf"),
        Path("/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf"),
        Path("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf"),
        Path("/System/Library/Fonts/Helvetica.ttc"),
        Path("/Library/Fonts/Arial.ttf"),
    )
    for cand in candidates:
        if cand.is_file():
            return cand.as_posix().replace(":", "\\:")
    return None


def _build_scene_hd_sheets(
    video_path: Path,
    segments: list[dict[str, Any]],
    tmp_dir: Path,
    max_frames: int,
    max_dim: int,
    save_sheet: Path | None,
) -> tuple[list[Path], dict[str, Any]]:
    """Extract HD scene-anchored keyframes with timestamp badges in paired sheets."""
    ffmpeg = shutil.which("ffmpeg")
    if not ffmpeg or not segments:
        return [], {}
    if max_frames <= 0 or len(segments) <= max_frames:
        selected = list(segments)
    elif max_frames == 1:
        selected = [segments[0]]
    else:
        n = len(segments)
        indices = [round(i * (n - 1) / (max_frames - 1)) for i in range(max_frames)]
        selected = [segments[idx] for idx in indices]

    dims = _probe_video_dimensions(video_path)
    is_portrait = bool(dims and dims[1] > dims[0])
    eff_max = max_dim if max_dim > 0 else 1568
    if is_portrait:
        tile_w = min(640, max(320, eff_max // 2))
    else:
        tile_w = min(1280, eff_max)
        if dims and dims[0] > 0:
            est_pair_h = 2 * round(tile_w * dims[1] / dims[0])
            if est_pair_h > eff_max:
                tile_w = max(480, int(eff_max * dims[0] / (2 * dims[1])) & ~1)

    font = _find_system_font()
    frames_dir = tmp_dir / "kf"
    frames_dir.mkdir(parents=True, exist_ok=True)
    extracted: list[Path] = []
    keyframes: list[dict[str, Any]] = []
    for idx, seg in enumerate(selected, start=1):
        kf_path = frames_dir / f"kf_{idx:02d}.png"
        sample_s = float(seg["sample_sec"])
        label = (
            f"{seg['scene']} @{sample_s:.1f}s "
            f"({float(seg['start']):.1f}-{float(seg['end']):.1f}s)"
        )
        safe_label = label.replace(":", " ").replace("'", "")
        vf_base = f"scale={tile_w}:-2"
        vf_list = [vf_base]
        if font is not None:
            vf_list.append(
                f"drawtext=fontfile='{font}':text='{safe_label}':"
                "fontcolor=white:fontsize=26:box=1:boxcolor=black@0.82:"
                "boxborderw=6:x=12:y=12"
            )
        proc = subprocess.run(
            [
                ffmpeg,
                "-y",
                "-v",
                "error",
                "-ss",
                f"{sample_s:.2f}",
                "-i",
                str(video_path),
                "-frames:v",
                "1",
                "-vf",
                ",".join(vf_list),
                str(kf_path),
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=30,
            check=False,
        )
        if (proc.returncode != 0 or not kf_path.is_file()) and font is not None:
            subprocess.run(
                [
                    ffmpeg,
                    "-y",
                    "-v",
                    "error",
                    "-ss",
                    f"{sample_s:.2f}",
                    "-i",
                    str(video_path),
                    "-frames:v",
                    "1",
                    "-vf",
                    vf_base,
                    str(kf_path),
                ],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=30,
                check=False,
            )
        if kf_path.is_file():
            extracted.append(kf_path)
            keyframes.append(seg)

    if not extracted:
        return [], {}

    sheet_paths: list[Path] = []
    stack_filter = "hstack=inputs=2" if is_portrait else "vstack=inputs=2"
    for idx in range(0, len(extracted), 2):
        pair = extracted[idx : idx + 2]
        sheet_out = tmp_dir / f"sheet_{len(sheet_paths) + 1:02d}.jpg"
        if len(pair) == 2:
            cmd = [
                ffmpeg,
                "-y",
                "-v",
                "error",
                "-i",
                str(pair[0]),
                "-i",
                str(pair[1]),
                "-filter_complex",
                stack_filter,
                "-q:v",
                "3",
                str(sheet_out),
            ]
        else:
            cmd = [
                ffmpeg,
                "-y",
                "-v",
                "error",
                "-i",
                str(pair[0]),
                "-q:v",
                "3",
                str(sheet_out),
            ]
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=30,
            check=False,
        )
        if proc.returncode == 0 and sheet_out.is_file():
            sheet_paths.append(sheet_out)

    if not sheet_paths:
        return [], {}

    meta: dict[str, Any] = {
        "ffmpeg_available": True,
        "sheet_generated": True,
        "sampling_mode": "scene_anchored_hd",
        "sheets_count": len(sheet_paths),
        "keyframes": keyframes,
        "sheet_meta": inspect_image_metadata(sheet_paths[0]),
    }
    if save_sheet is not None:
        save_dest = save_sheet.resolve()
        save_dest.parent.mkdir(parents=True, exist_ok=True)
        n_kf = len(extracted)
        g_cols = max(1, math.ceil(math.sqrt(n_kf)))
        g_rows = max(1, math.ceil(n_kf / g_cols))
        save_cmd = [
            ffmpeg,
            "-y",
            "-v",
            "error",
            "-i",
            str(frames_dir / "kf_%02d.png"),
            "-frames:v",
            "1",
            "-vf",
            f"scale=640:-2,tile={g_cols}x{g_rows}",
        ]
        if save_dest.suffix.lower() in (".jpg", ".jpeg"):
            save_cmd.extend(["-q:v", "4"])
        save_cmd.append(str(save_dest))
        s_proc = subprocess.run(
            save_cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=60,
            check=False,
        )
        if s_proc.returncode == 0 and save_dest.is_file():
            meta["saved_sheet"] = str(save_sheet)
            meta["sheet_meta"] = inspect_image_metadata(save_dest)
    return sheet_paths, meta


def _probe_video_duration(video_path: Path) -> float | None:
    ffprobe = shutil.which("ffprobe")
    if not ffprobe:
        return None
    proc = subprocess.run(
        [
            ffprobe,
            "-v",
            "error",
            "-show_entries",
            "format=duration",
            "-of",
            "default=noprint_wrappers=1:nokey=1",
            str(video_path),
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=20,
        check=False,
    )
    if proc.returncode != 0:
        return None
    try:
        val = float(proc.stdout.strip())
    except ValueError:
        return None
    return val if val > 0.0 else None


def build_video_contact_sheet(
    video_path: Path,
    sheet_path: Path,
    grid: str = "4x3",
) -> dict[str, Any]:
    """Generate a single contact-sheet image (.jpg/.png) via FFmpeg (0 VRAM)."""
    cols, rows = _parse_grid(grid)
    ffmpeg = shutil.which("ffmpeg")
    if not ffmpeg:
        return {
            "ffmpeg_available": False,
            "size_bytes": video_path.stat().st_size,
            "grid": f"{cols}x{rows}",
        }
    duration = _probe_video_duration(video_path)
    total_tiles = cols * rows
    fps = (
        max(0.01, min(10.0, total_tiles / duration))
        if duration is not None
        else 1.0
    )
    vf = f"fps={fps:.4f},scale=320:-1,tile={cols}x{rows}"
    sheet_path.parent.mkdir(parents=True, exist_ok=True)
    cmd = [
        ffmpeg,
        "-y",
        "-v",
        "error",
        "-i",
        str(video_path),
        "-frames:v",
        "1",
        "-vf",
        vf,
    ]
    if sheet_path.suffix.lower() in (".jpg", ".jpeg"):
        cmd.extend(["-q:v", "4"])
    cmd.append(str(sheet_path))
    proc = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=60,
        check=False,
    )
    if proc.returncode != 0 or not sheet_path.is_file():
        return {
            "ffmpeg_available": True,
            "sheet_generated": False,
            "duration_sec": duration,
            "grid": f"{cols}x{rows}",
            "ffmpeg_error": proc.stderr.strip()[:240],
        }
    info: dict[str, Any] = {
        "ffmpeg_available": True,
        "sheet_generated": True,
        "duration_sec": duration,
        "grid": f"{cols}x{rows}",
        "sheet_meta": inspect_image_metadata(sheet_path),
    }
    return info


def _resolve_profile_config(
    profile: str,
    endpoint: str | None,
    model: str | None,
    api_key_env: str | None,
) -> tuple[str, str, str]:
    if profile not in VALID_PROFILES:
        raise ValueError(
            f"Unsupported profile {profile!r}; expected one of {VALID_PROFILES}"
        )
    if profile == "offline":
        return "", "", ""
    if profile == "ollama-cpu":
        url = endpoint or os.environ.get("RK_VLM_BASE_URL") or "http://127.0.0.1:11434/v1"
        mdl = model or os.environ.get("RK_VLM_MODEL") or "moondream"
    elif profile == "llamacpp-cpu":
        url = endpoint or os.environ.get("RK_VLM_BASE_URL") or "http://127.0.0.1:8080/v1"
        mdl = model or os.environ.get("RK_VLM_MODEL") or "smolvlm2-256m"
    else:  # cloud
        url = (
            endpoint
            or os.environ.get("RK_VLM_BASE_URL")
            or os.environ.get("RKB_BASE_URL")
            or ""
        )
        if not url:
            raise ValueError(
                "Cloud profile requires --endpoint or RK_VLM_BASE_URL / RKB_BASE_URL"
            )
        mdl = model or os.environ.get("RK_VLM_MODEL") or "deeprelay/glm-5.3-flash"
    _validate_endpoint(url)
    key = ""
    env_candidates: tuple[str | None, ...] = (
        (api_key_env, "RK_VLM_API_KEY", "RKB_API_KEY")
        if profile == "cloud"
        else (api_key_env,)
    )
    for env_name in env_candidates:
        if env_name and os.environ.get(env_name):
            key = os.environ[env_name]
            break
    return url.rstrip("/"), mdl, key


def _extract_message_meta(
    payload: dict[str, Any],
) -> tuple[str, str | None, bool]:
    """Return (text, finish_reason, used_reasoning_fallback) from VLM payload."""
    choices = payload.get("choices")
    if (
        not isinstance(choices, list)
        or not choices
        or not isinstance(choices[0], dict)
    ):
        return "", None, False
    choice0 = choices[0]
    raw_finish = choice0.get("finish_reason")
    finish_reason = str(raw_finish) if raw_finish is not None else None
    msg = choice0.get("message")
    if not isinstance(msg, dict):
        return "", finish_reason, False
    content = msg.get("content")
    if isinstance(content, str) and content.strip():
        return content.strip(), finish_reason, False
    if isinstance(content, list):
        parts = [
            str(blk.get("text", "")).strip()
            for blk in content
            if isinstance(blk, dict) and blk.get("type") == "text"
        ]
        joined = " ".join(p for p in parts if p).strip()
        if joined:
            return joined, finish_reason, False
    reasoning = msg.get("reasoning_content")
    if isinstance(reasoning, str) and reasoning.strip():
        return reasoning.strip(), finish_reason, True
    return "", finish_reason, False


def _extract_message_text(payload: dict[str, Any]) -> str:
    return _extract_message_meta(payload)[0]


def _scrub_secret(text: str, secret: str) -> str:
    if secret and secret in text:
        return text.replace(secret, "[REDACTED]")
    return text


def _merge_usage(usages: list[dict[str, Any]]) -> dict[str, int]:
    """Sum token usage dictionaries across batched VLM calls."""
    totals: dict[str, int] = {
        "prompt_tokens": 0,
        "completion_tokens": 0,
        "total_tokens": 0,
    }
    for item in usages:
        for key in tuple(totals):
            val = item.get(key)
            if isinstance(val, int):
                totals[key] += val
    return totals


def _prepare_vlm_image(
    image_path: Path, tmp_dir: Path, max_dim: int
) -> tuple[Path, dict[str, Any]]:
    """Downscale/compress large images at 0 VRAM via FFmpeg before VLM upload."""
    meta = inspect_image_metadata(image_path)
    orig_bytes = int(meta.get("size_bytes", 0))
    width = int(meta.get("width") or 0)
    height = int(meta.get("height") or 0)
    is_non_jpg = image_path.suffix.lower() not in (".jpg", ".jpeg")
    need_scale = max_dim > 0 and (
        width > max_dim
        or height > max_dim
        or (orig_bytes > 1_000_000 and is_non_jpg)
    )
    if need_scale and (ffmpeg := shutil.which("ffmpeg")):
        upload_path = tmp_dir / "upload.jpg"
        vf = (
            f"scale='min({max_dim},iw)':'min({max_dim},ih)'"
            ":force_original_aspect_ratio=decrease"
        )
        proc = subprocess.run(
            [
                ffmpeg,
                "-y",
                "-v",
                "error",
                "-i",
                str(image_path),
                "-vf",
                vf,
                "-q:v",
                "4",
                str(upload_path),
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=30,
            check=False,
        )
        if proc.returncode == 0 and upload_path.is_file():
            new_bytes = upload_path.stat().st_size
            if 0 < new_bytes < orig_bytes:
                return upload_path, {
                    "downscaled": True,
                    "upload_bytes": new_bytes,
                    "upload_meta": inspect_image_metadata(upload_path),
                }
    return image_path, {"downscaled": False, "upload_bytes": orig_bytes}


def _post_vision_chat(
    endpoint: str,
    model: str,
    api_key: str,
    image_path: Path | list[Path],
    prompt_text: str,
    timeout: int,
    max_tokens: int = 8192,
) -> tuple[str, dict[str, Any], int | None]:
    """Send one or more base64 images to an OpenAI-compatible VLM endpoint."""
    parsed = _validate_endpoint(endpoint)
    paths = [image_path] if isinstance(image_path, Path) else list(image_path)
    content: list[dict[str, Any]] = [{"type": "text", "text": prompt_text}]
    for img_p in paths:
        raw = img_p.read_bytes()
        mime = _detect_mime(raw, img_p.suffix.lower())
        b64 = base64.b64encode(raw).decode("ascii")
        content.append(
            {
                "type": "image_url",
                "image_url": {"url": f"data:{mime};base64,{b64}"},
            }
        )
    body = json.dumps(
        {
            "model": model,
            "messages": [{"role": "user", "content": content}],
            "temperature": 0,
            "max_tokens": max_tokens,
        }
    ).encode("utf-8")
    headers = {"Content-Type": "application/json"}
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"
    url = f"{endpoint}/chat/completions"
    req = urllib.request.Request(url, data=body, headers=headers)
    is_loopback = parsed.hostname in ("127.0.0.1", "localhost", "::1")
    opener = (
        urllib.request.build_opener(urllib.request.ProxyHandler({}))
        if is_loopback
        else urllib.request.build_opener()
    )
    try:
        with opener.open(req, timeout=timeout) as resp:
            status = getattr(resp, "status", 200)
            data = json.loads(resp.read().decode("utf-8", "replace"))
            return "ok", data, int(status)
    except urllib.error.HTTPError as err:
        detail = _scrub_secret(err.read().decode("utf-8", "replace")[:280], api_key)
        return "endpoint_error", {"error": f"HTTP {err.code}: {detail}"}, int(err.code)
    except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError) as err:
        return "endpoint_error", {"error": _scrub_secret(str(err)[:280], api_key)}, None


def analyze_media(
    mode: str,
    target: Path,
    profile: str = "offline",
    endpoint: str | None = None,
    model: str | None = None,
    api_key_env: str | None = None,
    prompt: str | None = None,
    grid: str = "4x3",
    save_sheet: Path | None = None,
    timeout: int = 60,
    max_dim: int = 1568,
    focus: str | None = None,
) -> dict[str, Any]:
    """Inspect image or video using 0-VRAM retina + optional VLM bridge."""
    if mode not in ("image", "video"):
        raise ValueError(f"Unsupported mode {mode!r}; expected 'image' or 'video'")
    if timeout <= 0:
        raise ValueError(f"Invalid timeout {timeout!r}; expected > 0")
    if max_dim < 0:
        raise ValueError(f"Invalid max_dim {max_dim!r}; expected >= 0")
    parsed_focus = _parse_focus(focus) if focus else None
    target_path = target.resolve()
    if not target_path.is_file():
        raise ValueError(f"Target file does not exist: {target}")
    ext = target_path.suffix.lower()
    allowed = IMAGE_EXTS if mode == "image" else VIDEO_EXTS
    if ext not in allowed:
        opts = sorted(allowed)
        raise ValueError(
            f"Unsupported extension {ext!r} for mode {mode!r}; expected {opts}"
        )

    url, resolved_model, api_key = _resolve_profile_config(
        profile, endpoint, model, api_key_env
    )
    cleaned_prompt = prompt.strip() if prompt else ""
    prompt_text = cleaned_prompt or _DEFAULT_PROMPTS[mode]

    result: dict[str, Any] = {
        "vram_required_mb": 0,
        "device_compatible": "universal_cpu_and_cloud",
        "profile": profile,
        "mode": mode,
        "target": str(target),
        "model": resolved_model or "stdlib-deterministic",
        "status": "offline_fallback",
        "media": {},
        "retina": {},
        "analysis": "",
    }

    with tempfile.TemporaryDirectory() as tmpdir:
        images_for_vlm: list[Path] = []
        focus_info: dict[str, Any] | None = None
        keyframes: list[dict[str, Any]] | None = None
        if mode == "image":
            meta = inspect_image_metadata(target_path)
            retina = analyze_image_retina(target_path)
            result["retina"] = retina
            working_img = target_path
            if parsed_focus is not None:
                region_name, box = parsed_focus
                if region_name == "auto":
                    region_name = str(retina.get("busiest_quadrant") or "center")
                    box = _FOCUS_BOXES[region_name]
                if box is not None:
                    cropped = _crop_focus_image(target_path, box, Path(tmpdir))
                    if cropped is not None:
                        working_img = cropped
                        focus_info = {
                            "region": region_name,
                            "box": [round(v, 4) for v in box],
                            "cropped_meta": inspect_image_metadata(cropped),
                        }
                        meta["focus_applied"] = focus_info
            if profile != "offline":
                prepared, up_info = _prepare_vlm_image(
                    working_img, Path(tmpdir), max_dim
                )
                meta.update(up_info)
                images_for_vlm = [prepared]
            result["media"] = meta
        else:
            cols, rows = _parse_grid(grid)
            duration = _probe_video_duration(target_path)
            retina = analyze_video_retina(target_path, duration_sec=duration)
            result["retina"] = retina
            segments = retina.get("scene_segments") or []
            if len(segments) >= 2 and shutil.which("ffmpeg"):
                hd_sheets, hd_meta = _build_scene_hd_sheets(
                    video_path=target_path,
                    segments=segments,
                    tmp_dir=Path(tmpdir),
                    max_frames=cols * rows,
                    max_dim=max_dim,
                    save_sheet=save_sheet,
                )
                if hd_sheets:
                    if duration is not None:
                        hd_meta["duration_sec"] = duration
                    hd_meta["grid"] = f"{cols}x{rows}"
                    result["media"] = hd_meta
                    keyframes = hd_meta.get("keyframes")
                    images_for_vlm = hd_sheets
            if not images_for_vlm:
                sheet_dest = (
                    save_sheet.resolve()
                    if save_sheet is not None
                    else Path(tmpdir) / "contact_sheet.jpg"
                )
                video_meta = build_video_contact_sheet(
                    target_path, sheet_dest, grid=grid
                )
                video_meta["sampling_mode"] = "uniform_grid"
                if save_sheet is not None and sheet_dest.is_file():
                    video_meta["saved_sheet"] = str(save_sheet)
                result["media"] = video_meta
                if video_meta.get("sheet_generated") and sheet_dest.is_file():
                    images_for_vlm = [sheet_dest]

        if profile == "offline":
            if mode == "image":
                w = result["media"].get("width")
                h = result["media"].get("height")
                dim_txt = f"{w}x{h}" if w and h else "unknown dimensions"
                extra = ""
                if result["retina"].get("spatial_available"):
                    g = result["retina"]["global"]
                    extra = (
                        f" | retina: dom={g['dominant_hex']}, "
                        f"contrast={g['contrast_std']}, "
                        f"busiest={result['retina']['busiest_quadrant']}, "
                        f"blank={len(result['retina']['blank_quadrants'])}/9"
                    )
                result["analysis"] = (
                    f"Offline image inspection OK ({dim_txt}, "
                    f"{result['media'].get('size_bytes', 0)} bytes, "
                    f"0 MB VRAM){extra}."
                )
            elif result["media"].get("sheet_generated"):
                v_extra = ""
                if result["retina"].get("retina_available"):
                    r = result["retina"]
                    cuts_n = r.get("scene_cut_count", len(r["scene_cuts_sec"]))
                    scenes_n = r.get("scene_count", 0)
                    v_extra = (
                        f" | retina: cuts={cuts_n} ({scenes_n} scenes), "
                        f"black={len(r['black_intervals'])}, "
                        f"freeze={len(r['freeze_intervals'])}, "
                        f"silence={len(r['silence_intervals'])}"
                    )
                result["analysis"] = (
                    f"Offline video contact sheet ready ({grid}, "
                    f"duration={result['media'].get('duration_sec')}s, "
                    f"0 MB VRAM){v_extra}."
                )
            else:
                sz = result["media"].get("size_bytes", 0)
                result["analysis"] = (
                    f"Offline video inspection: ffmpeg unavailable; {sz} bytes "
                    "verified (0 MB VRAM)."
                )
            return result

        if not images_for_vlm:
            result["status"] = "offline_fallback"
            result["fallback_hint"] = (
                "Install ffmpeg or switch to --mode image on pre-extracted frames."
            )
            result["analysis"] = "No frame extracted for VLM bridge; fell back cleanly."
            return result

        if mode == "video" and len(images_for_vlm) > 3:
            batches: list[tuple[list[Path], list[dict[str, Any]] | None]] = [
                (
                    images_for_vlm[i : i + 2],
                    keyframes[i * 2 : (i + 2) * 2] if keyframes else None,
                )
                for i in range(0, len(images_for_vlm), 2)
            ]
        else:
            batches = [(images_for_vlm, keyframes)]

        analyses: list[str] = []
        finish_reasons: list[str | None] = []
        used_reasonings: list[bool] = []
        usages: list[dict[str, Any]] = []
        call_status = "endpoint_error"
        http_status: int | None = None
        err_msg = ""

        idx = 0
        while idx < len(batches):
            b_imgs, b_kfs = batches[idx]
            grounded_prompt = _build_grounded_prompt(
                prompt_text, mode, result["retina"], focus_info, keyframes=b_kfs
            )
            call_status, payload, http_status = _post_vision_chat(
                endpoint=url,
                model=resolved_model,
                api_key=api_key,
                image_path=b_imgs,
                prompt_text=grounded_prompt,
                timeout=timeout,
            )
            if (
                idx == 0
                and mode == "video"
                and len(b_imgs) > 1
                and http_status == 400
            ):
                fb_sheet = Path(tmpdir) / "fallback_contact_sheet.jpg"
                fb_meta = build_video_contact_sheet(target_path, fb_sheet, grid=grid)
                if fb_meta.get("sheet_generated") and fb_sheet.is_file():
                    result["media"]["single_sheet_fallback"] = True
                    batches = [([fb_sheet], None)]
                    continue
            if call_status != "ok":
                err_msg = str(payload.get("error", "Unknown endpoint failure"))
                break
            txt, finish_reason, used_reasoning = _extract_message_meta(payload)
            if not txt:
                call_status = "endpoint_error"
                err_msg = "Empty choices[0].message.content from VLM endpoint"
                break
            analyses.append(txt)
            finish_reasons.append(finish_reason)
            used_reasonings.append(used_reasoning)
            if isinstance(payload.get("usage"), dict):
                usages.append(payload["usage"])
            idx += 1

        result["http_status"] = http_status
        if call_status == "ok" and analyses:
            if len(batches) > 1:
                result["media"]["batches_count"] = len(batches)
            result["status"] = "ok"
            result["finish_reason"] = (
                "stop"
                if all(fr == "stop" for fr in finish_reasons)
                else next((fr for fr in finish_reasons if fr != "stop"), None)
            )
            result["used_reasoning_fallback"] = any(used_reasonings)
            result["analysis"] = _scrub_secret("\n\n".join(analyses), api_key)
            if usages:
                result["usage"] = _merge_usage(usages) if len(usages) > 1 else usages[0]
            return result
        result["status"] = "endpoint_error"
        result["error"] = err_msg or "Unknown endpoint failure"

        result["recommended_cpu_models"] = _RECOMMENDED_CPU_MODELS
        result["fallback_hint"] = (
            "Use --profile cloud (e.g. glm-5.3-flash) or local CPU --profile "
            "ollama-cpu (moondream / smolvlm2, 0 MB VRAM) or rk_vision.py --mode web."
        )
        result["analysis"] = (
            f"Endpoint unavailable ({result['error']}); returned offline metadata."
        )
        return result


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="0-VRAM universal vision bridge for blind/weak LLM hosts."
    )
    parser.add_argument("--mode", choices=("image", "video"), required=True)
    parser.add_argument("--target", required=True, help="Image or video file path.")
    parser.add_argument(
        "--profile",
        choices=VALID_PROFILES,
        default="offline",
        help="Vision backend profile (default: offline, 0 MB VRAM).",
    )
    parser.add_argument("--endpoint", default=None, help="OpenAI-compatible base URL.")
    parser.add_argument("--model", default=None, help="VLM model identifier.")
    parser.add_argument(
        "--api-key-env",
        default=None,
        help="Environment variable holding API token (never printed).",
    )
    parser.add_argument("--prompt", default=None, help="Custom visual QA prompt.")
    parser.add_argument("--grid", default="4x3", help="Video contact sheet grid (WxH).")
    parser.add_argument(
        "--save-sheet",
        default=None,
        help="Optional output image path (.jpg/.png) to keep the video storyboard.",
    )
    parser.add_argument("--timeout", type=int, default=60, help="HTTP timeout (sec).")
    parser.add_argument(
        "--max-dim",
        type=int,
        default=1568,
        help="Max image dimension px before 0-VRAM FFmpeg downscale (0 disables).",
    )
    parser.add_argument(
        "--focus",
        default=None,
        help="Foveal crop region for images: auto, quadrant name, or x,y,w,h.",
    )
    parser.add_argument(
        "--brief",
        action="store_true",
        help="Emit concise single-line summary instead of indented JSON.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Force indented JSON output.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        out = analyze_media(
            mode=args.mode,
            target=Path(args.target),
            profile=args.profile,
            endpoint=args.endpoint,
            model=args.model,
            api_key_env=args.api_key_env,
            prompt=args.prompt,
            grid=args.grid,
            save_sheet=Path(args.save_sheet) if args.save_sheet else None,
            timeout=args.timeout,
            max_dim=args.max_dim,
            focus=args.focus,
        )
    except ValueError as exc:
        sys.stderr.write(f"vlm_vision_bridge error: {exc}\n")
        return 2

    if args.brief and not args.json:
        summary = (
            f"[{out['status']}] profile={out['profile']} model={out['model']} "
            f"vram={out['vram_required_mb']}MB | {out['analysis']}"
        )
        sys.stdout.write(summary.replace("\r\n", "\n") + "\n")
    else:
        sys.stdout.write(json.dumps(out, indent=2, ensure_ascii=False) + "\n")
    return 0 if out["status"] in ("ok", "offline_fallback") else 1


if __name__ == "__main__":
    raise SystemExit(main())
