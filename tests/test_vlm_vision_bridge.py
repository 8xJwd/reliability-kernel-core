"""Unit tests for the 0-VRAM universal vision bridge (scripts/vlm_vision_bridge.py)."""
from __future__ import annotations

import json
import shutil
import struct
import subprocess
import sys
import threading
import zlib
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any

import pytest

SCRIPTS_DIR = Path(__file__).resolve().parent.parent / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import vlm_vision_bridge as bridge  # type: ignore[import-not-found]  # noqa: E402


def _make_png(width: int, height: int) -> bytes:
    """Create a minimal valid RGBA PNG byte payload using stdlib zlib."""

    def chunk(tag: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(tag + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", crc)

    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    raw_row = b"\x00" + b"\xff\x00\x00" * width
    idat = zlib.compress(raw_row * height)
    return (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", ihdr)
        + chunk(b"IDAT", idat)
        + chunk(b"IEND", b"")
    )


def _make_minimal_jpeg(width: int, height: int) -> bytes:
    """Create a minimal JPEG header containing a valid SOF0 frame segment."""
    sof0_body = struct.pack(">BHHB", 8, height, width, 3) + b"\x01\x11\x00" * 3
    sof0 = b"\xff\xc0" + struct.pack(">H", len(sof0_body) + 2) + sof0_body
    return b"\xff\xd8" + sof0 + b"\xff\xd9"


class _MockVLMHandler(BaseHTTPRequestHandler):
    def log_message(self, *args: Any) -> None:
        pass

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(length).decode("utf-8"))
        model = str(body.get("model", ""))
        auth = self.headers.get("Authorization", "")
        srv: Any = self.server
        srv.seen_auth.append(auth)
        srv.seen_bodies.append(body)
        if model == "single-only-400":
            content = body["messages"][0]["content"]
            img_count = sum(
                1
                for blk in content
                if isinstance(blk, dict) and blk.get("type") == "image_url"
            )
            if img_count > 1:
                raw = json.dumps(
                    {"error": {"message": "only 1 image allowed"}}
                ).encode("utf-8")
                self.send_response(400)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
                return
        if model == "fail-402":
            err_msg = f"insufficient_balance for token {auth}"
            raw = json.dumps({"error": {"message": err_msg}}).encode("utf-8")
            self.send_response(402)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
            return
        payload: dict[str, Any]
        if model == "reasoning-only":
            payload = {
                "choices": [
                    {
                        "finish_reason": "length",
                        "message": {
                            "role": "assistant",
                            "content": "",
                            "reasoning_content": "Reasoned fallback layout summary.",
                        },
                    }
                ]
            }
        elif model == "blocks-vlm":
            payload = {
                "choices": [
                    {
                        "message": {
                            "role": "assistant",
                            "content": [
                                {"type": "text", "text": "Header visible."},
                                {"type": "text", "text": "No clipping detected."},
                            ],
                        }
                    }
                ],
                "usage": {"prompt_tokens": 42, "completion_tokens": 9},
            }
        else:
            payload = {
                "choices": [
                    {
                        "finish_reason": "stop",
                        "message": {
                            "role": "assistant",
                            "content": "Solid red PNG image with clear layout.",
                        },
                    }
                ],
                "usage": {"prompt_tokens": 30, "completion_tokens": 8},
            }
        data = json.dumps(payload).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


@pytest.fixture()
def mock_vlm_server() -> Any:
    srv: Any = HTTPServer(("127.0.0.1", 0), _MockVLMHandler)
    srv.seen_auth = []
    srv.seen_bodies = []
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        yield f"http://127.0.0.1:{srv.server_port}/v1", srv
    finally:
        srv.shutdown()
        srv.server_close()


def test_stdlib_dimensions_and_offline_profile(tmp_path: Path) -> None:
    png = tmp_path / "sample.png"
    png.write_bytes(_make_png(16, 12))
    jpg = tmp_path / "sample.jpg"
    jpg.write_bytes(_make_minimal_jpeg(32, 24))

    png_meta = bridge.inspect_image_metadata(png)
    jpg_meta = bridge.inspect_image_metadata(jpg)
    assert (png_meta["width"], png_meta["height"]) == (16, 12)
    assert (jpg_meta["width"], jpg_meta["height"]) == (32, 24)

    res = bridge.analyze_media(mode="image", target=png, profile="offline")
    assert res["vram_required_mb"] == 0
    assert res["device_compatible"] == "universal_cpu_and_cloud"
    assert res["status"] == "offline_fallback"
    assert "16x12" in res["analysis"]


def test_cloud_and_ollama_cpu_profiles_and_secret_scrub(
    mock_vlm_server: tuple[str, Any],
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    url, srv = mock_vlm_server
    img = tmp_path / "ui.png"
    img.write_bytes(_make_png(24, 18))
    secret_val = "secret_dummy_token_xyz_987"
    monkeypatch.setenv("TEST_VLM_SECRET", secret_val)
    monkeypatch.setenv("RKB_API_KEY", secret_val)

    res_cloud = bridge.analyze_media(
        mode="image",
        target=img,
        profile="cloud",
        endpoint=url,
        model="vision-ok",
        api_key_env="TEST_VLM_SECRET",
    )
    assert res_cloud["status"] == "ok"
    assert res_cloud["vram_required_mb"] == 0
    assert "Solid red" in res_cloud["analysis"]
    assert secret_val not in json.dumps(res_cloud)
    assert srv.seen_auth[-1] == f"Bearer {secret_val}"

    res_cpu = bridge.analyze_media(
        mode="image",
        target=img,
        profile="ollama-cpu",
        endpoint=url,
        model="blocks-vlm",
    )
    assert res_cpu["status"] == "ok"
    assert res_cpu["vram_required_mb"] == 0
    assert "No clipping detected." in res_cpu["analysis"]
    assert srv.seen_auth[-1] == ""  # RKB_API_KEY must NOT be sent to local CPU

    res_err = bridge.analyze_media(
        mode="image",
        target=img,
        profile="cloud",
        endpoint=url,
        model="fail-402",
        api_key_env="TEST_VLM_SECRET",
    )
    assert res_err["status"] == "endpoint_error"
    assert res_err["http_status"] == 402
    assert secret_val not in json.dumps(res_err)
    assert "moondream_0_5b_int4" in res_err["recommended_cpu_models"]


def test_validation_errors_and_video_contact_sheet(
    mock_vlm_server: tuple[str, Any],
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    url, _srv = mock_vlm_server
    img = tmp_path / "shot.png"
    img.write_bytes(_make_png(10, 10))
    with pytest.raises(ValueError, match="http://"):
        bridge.analyze_media(
            mode="image", target=img, profile="cloud", endpoint="file:///etc/passwd"
        )
    with pytest.raises(ValueError, match="does not exist"):
        bridge.analyze_media(mode="image", target=tmp_path / "missing.png")
    with pytest.raises(ValueError, match="Invalid grid"):
        bridge._parse_grid("bad-grid")

    clip = tmp_path / "demo.mp4"
    clip.write_bytes(b"fake-mp4-bytes")
    sheet_png = _make_png(40, 30)

    def _fake_which(name: str) -> str | None:
        return f"/usr/bin/{name}" if name in ("ffmpeg", "ffprobe") else None

    def _fake_run(
        cmd: list[str], **_kwargs: Any
    ) -> subprocess.CompletedProcess[Any]:
        exe = Path(cmd[0]).name
        if "ffprobe" in exe:
            return subprocess.CompletedProcess(cmd, 0, stdout="4.0\n", stderr="")
        if cmd[-1] == "-":
            if "rawvideo" in cmd:
                return subprocess.CompletedProcess(
                    cmd, 0, stdout=b"\x00" * (90 * 60 * 3), stderr=b""
                )
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
        Path(cmd[-1]).write_bytes(sheet_png)
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    monkeypatch.setattr(shutil, "which", _fake_which)
    monkeypatch.setattr(subprocess, "run", _fake_run)

    saved = tmp_path / "saved_sheet.png"
    res = bridge.analyze_media(
        mode="video",
        target=clip,
        profile="llamacpp-cpu",
        endpoint=url,
        model="smolvlm2-256m",
        grid="4x3",
        save_sheet=saved,
    )
    assert res["status"] == "ok"
    assert res["vram_required_mb"] == 0
    assert res["media"]["sheet_generated"] is True
    assert saved.is_file()
    assert res["media"]["saved_sheet"] == str(saved)


def test_webp_magic_mime_and_validation_guards(
    mock_vlm_server: tuple[str, Any], tmp_path: Path
) -> None:
    url, srv = mock_vlm_server
    vp8_payload = b"RIFF\x20\x00\x00\x00WEBPVP8 \x14\x00\x00\x00" + (b"\x00" * 6) + (
        struct.pack("<HH", 64, 48)
    )
    vp8_file = tmp_path / "a.webp"
    vp8_file.write_bytes(vp8_payload)
    assert bridge.inspect_image_metadata(vp8_file)["width"] == 64

    bits = (99 - 1) | ((77 - 1) << 14)
    vp8l_file = tmp_path / "b.webp"
    vp8l_file.write_bytes(
        b"RIFF\x20\x00\x00\x00WEBPVP8L\x08\x00\x00\x00\x2f" + struct.pack("<I", bits)
    )
    meta_l = bridge.inspect_image_metadata(vp8l_file)
    assert (meta_l["width"], meta_l["height"]) == (99, 77)

    vp8x_file = tmp_path / "c.webp"
    w_bytes = (120 - 1).to_bytes(3, "little")
    h_bytes = (80 - 1).to_bytes(3, "little")
    vp8x_file.write_bytes(
        b"RIFF\x20\x00\x00\x00WEBPVP8X\x0a\x00\x00\x00\x00\x00\x00\x00"
        + w_bytes
        + h_bytes
    )
    meta_x = bridge.inspect_image_metadata(vp8x_file)
    assert (meta_x["width"], meta_x["height"]) == (120, 80)

    corrupt = tmp_path / "bad.png"
    corrupt.write_bytes(b"not-a-valid-png")
    assert "width" not in bridge.inspect_image_metadata(corrupt)

    spoofed = tmp_path / "misnamed.jpg"
    spoofed.write_bytes(_make_png(14, 10))
    assert bridge.inspect_image_metadata(spoofed)["mime_type"] == "image/png"
    res = bridge.analyze_media(
        mode="image", target=spoofed, profile="cloud", endpoint=url, model="v"
    )
    assert res["status"] == "ok"
    data_url = srv.seen_bodies[-1]["messages"][0]["content"][1]["image_url"]["url"]
    assert data_url.startswith("data:image/png;base64,")

    bad_analyze: Any = bridge.analyze_media
    for bad_kw in (
        {"mode": "audio", "target": corrupt},
        {"mode": "image", "target": corrupt, "timeout": 0},
        {"mode": "image", "target": corrupt, "max_dim": -1},
    ):
        with pytest.raises(ValueError):
            bad_analyze(**bad_kw)
    bad_ext = tmp_path / "note.txt"
    bad_ext.write_text("hi", encoding="utf-8")
    with pytest.raises(ValueError, match="Unsupported extension"):
        bridge.analyze_media(mode="image", target=bad_ext)
    with pytest.raises(ValueError, match="exceeds maximum"):
        bridge._parse_grid("13x1")


def test_long_video_fps_downscale_reasoning_and_cli(
    mock_vlm_server: tuple[str, Any],
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    url, _srv = mock_vlm_server
    cmds: list[list[str]] = []
    small_jpg = _make_minimal_jpeg(800, 600)

    def _fake_which(name: str) -> str | None:
        return f"/usr/bin/{name}" if name in ("ffmpeg", "ffprobe") else None

    def _fake_run(
        cmd: list[str], **_kwargs: Any
    ) -> subprocess.CompletedProcess[Any]:
        cmds.append(cmd)
        if "ffprobe" in Path(cmd[0]).name:
            return subprocess.CompletedProcess(cmd, 0, stdout="120.0\n", stderr="")
        if cmd[-1] == "-":
            if "rawvideo" in cmd:
                return subprocess.CompletedProcess(
                    cmd, 0, stdout=b"\x10" * (90 * 60 * 3), stderr=b""
                )
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
        Path(cmd[-1]).write_bytes(small_jpg)
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    monkeypatch.setattr(shutil, "which", _fake_which)
    monkeypatch.setattr(subprocess, "run", _fake_run)

    clip = tmp_path / "long.mp4"
    clip.write_bytes(b"video-bytes")
    v_res = bridge.analyze_media(
        mode="video",
        target=clip,
        profile="cloud",
        endpoint=url,
        model="reasoning-only",
        grid="4x3",
    )
    assert v_res["status"] == "ok"
    assert "Reasoned fallback" in v_res["analysis"]
    ff_cmd = next(c for c in cmds if c[-1].endswith("contact_sheet.jpg"))
    assert "-q:v" in ff_cmd
    vf_arg = ff_cmd[ff_cmd.index("-vf") + 1]
    assert "fps=0.1000" in vf_arg

    huge = tmp_path / "huge.png"
    huge.write_bytes(_make_png(3040, 2378))
    img_res = bridge.analyze_media(
        mode="image",
        target=huge,
        profile="cloud",
        endpoint=url,
        model="ok",
        max_dim=1568,
    )
    assert img_res["status"] == "ok"
    assert img_res["media"]["downscaled"] is True
    assert img_res["media"]["upload_bytes"] < img_res["media"]["size_bytes"]

    assert bridge.main(["--mode", "image", "--target", str(huge), "--brief"]) == 0
    assert "vram=0MB" in capsys.readouterr().out
    assert (
        bridge.main(
            [
                "--mode",
                "image",
                "--target",
                str(huge),
                "--profile",
                "cloud",
                "--endpoint",
                url,
                "--model",
                "fail-402",
                "--json",
            ]
        )
        == 1
    )
    assert (
        bridge.main(["--mode", "image", "--target", str(tmp_path / "missing.png")]) == 2
    )

    monkeypatch.setattr(shutil, "which", lambda _n: None)
    off_v = bridge.analyze_media(
        mode="video", target=clip, profile="cloud", endpoint=url
    )
    assert off_v["status"] == "offline_fallback"
    assert off_v["media"]["ffmpeg_available"] is False

    bad_url = bridge.analyze_media(
        mode="image",
        target=huge,
        profile="cloud",
        endpoint="http://127.0.0.1:9/v1",
        timeout=1,
    )
    assert bad_url["status"] == "endpoint_error"


def test_real_spatial_retina_focus_and_video_event_retina(
    mock_vlm_server: tuple[str, Any],
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    url, srv = mock_vlm_server
    w, h = 90, 60
    buf = bytearray(w * h * 3)
    # Paint dark uniform background + high-contrast checkerboard in bottom-right
    for yy in range(40, 60):
        for xx in range(60, 90):
            val = 250 if (xx + yy) % 2 == 0 else 5
            off = (yy * w + xx) * 3
            buf[off] = val
            buf[off + 1] = val // 2
            buf[off + 2] = 0

    ret = bridge._compute_rgb_retina(bytes(buf), w, h)
    assert ret["spatial_available"] is True
    assert ret["busiest_quadrant"] == "bottom-right"
    assert "top-left" in ret["blank_quadrants"]
    assert "mostly_blank" in ret["flags"]
    assert ret["global"]["dominant_hex"].startswith("#")
    assert bridge._compute_rgb_retina(b"short")["spatial_available"] is False

    assert bridge._parse_focus("auto") == ("auto", None)
    assert bridge._parse_focus("top-right")[0] == "top-right"
    assert bridge._parse_focus("0.1,0.2,0.5,0.4")[0] == "custom"
    for bad_f in ("middle", "0.5,0.5,0.6,0.2", "0.1,0.2,abc,0.4", "1,2,3"):
        with pytest.raises(ValueError, match="Invalid focus"):
            bridge._parse_focus(bad_f)

    def _fake_which(name: str) -> str | None:
        return f"/usr/bin/{name}" if name in ("ffmpeg", "ffprobe") else None

    def _fake_run(
        cmd: list[str], **_kwargs: Any
    ) -> subprocess.CompletedProcess[Any]:
        if "ffprobe" in Path(cmd[0]).name:
            return subprocess.CompletedProcess(cmd, 0, stdout="36.0\n", stderr="")
        if cmd[-1] == "-":
            if "rawvideo" in cmd:
                return subprocess.CompletedProcess(
                    cmd, 0, stdout=bytes(buf), stderr=b""
                )
            if "-af" in cmd:
                return subprocess.CompletedProcess(
                    cmd, 1, stdout="", stderr="No audio stream"
                )
            stderr = (
                "pts_time:5.20\n"
                "black_start:10.0 black_end:10.5 black_duration:0.5\n"
                "lavfi.freezedetect.freeze_start: 12.25\n"
                "lavfi.freezedetect.freeze_duration: 1.50\n"
                "silence_start: 20.0\n"
                "silence_duration: 0.8\n"
            )
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr=stderr)
        Path(cmd[-1]).write_bytes(_make_png(40, 30))
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    monkeypatch.setattr(shutil, "which", _fake_which)
    monkeypatch.setattr(subprocess, "run", _fake_run)

    img = tmp_path / "screen.png"
    img.write_bytes(_make_png(100, 80))
    f_res = bridge.analyze_media(
        mode="image",
        target=img,
        profile="cloud",
        endpoint=url,
        model="ok",
        focus="auto",
    )
    assert f_res["status"] == "ok"
    assert f_res["retina"]["busiest_quadrant"] == "bottom-right"
    assert f_res["media"]["focus_applied"]["region"] == "bottom-right"
    sent_prompt = srv.seen_bodies[-1]["messages"][0]["content"][0]["text"]
    assert "Measured Retina telemetry" in sent_prompt
    assert "busiest=bottom-right" in sent_prompt

    clip = tmp_path / "mute.mp4"
    clip.write_bytes(b"mp4-no-audio")
    v_off = bridge.analyze_media(mode="video", target=clip, profile="offline")
    assert v_off["status"] == "offline_fallback"
    assert v_off["retina"]["retina_available"] is True
    assert v_off["retina"]["scene_cuts_sec"] == [5.2]
    assert v_off["retina"]["black_intervals"][0]["duration"] == 0.5
    assert v_off["retina"]["freeze_intervals"][0]["duration"] == 1.5
    assert v_off["retina"]["silence_intervals"][0]["duration"] == 0.8
    assert v_off["retina"]["event_count"] == 4


def test_debounce_and_black_aware_scene_segments() -> None:
    cuts = bridge._debounce_cuts([5.2, 5.22, 5.23, 8.6, 8.85, 12.0])
    assert cuts == [5.2, 8.6, 12.0]

    stderr = (
        "pts_time:5.20\npts_time:5.22\npts_time:5.23\n"
        "pts_time:35.00\npts_time:35.15\n"
        "black_start:0.00 black_end:4.00 black_duration:4.00\n"
        "black_start:35.00 black_end:35.17 black_duration:0.17\n"
    )
    parsed = bridge._parse_video_retina_stderr(stderr, duration_sec=38.0)
    assert parsed["scene_cuts_sec"] == [5.2, 35.0]
    assert parsed["scene_cut_count"] == 2
    assert parsed["scene_count"] == 3
    assert parsed["anomaly_count"] == 2
    segs = parsed["scene_segments"]
    assert [s["scene"] for s in segs] == ["S01", "S02", "S03"]
    # S01 [0.0, 5.2] has black [0.0, 4.0], skips 0.60/0.45/0.75/0.30 -> 0.85
    assert segs[0]["sample_sec"] == 4.42
    # S03 [35.0, 38.0] has black [35.0, 35.17], so 0.60 ratio = 36.8 avoids black
    assert segs[2]["sample_sec"] == 36.8


def test_multi_image_hd_sheets_fallback_and_meta(
    mock_vlm_server: tuple[str, Any],
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    url, srv = mock_vlm_server
    clip = tmp_path / "showcase.mp4"
    clip.write_bytes(b"mp4-hd-test")
    sample_png = _make_png(64, 36)

    def _fake_which(name: str) -> str | None:
        return f"/usr/bin/{name}" if name in ("ffmpeg", "ffprobe") else None

    def _fake_run(
        cmd: list[str], **_kwargs: Any
    ) -> subprocess.CompletedProcess[Any]:
        exe = Path(cmd[0]).name
        if "ffprobe" in exe:
            if "stream=width,height" in cmd:
                return subprocess.CompletedProcess(
                    cmd, 0, stdout="1920x810\n", stderr=""
                )
            return subprocess.CompletedProcess(cmd, 0, stdout="38.0\n", stderr="")
        if cmd[-1] == "-":
            stderr = "\n".join(
                f"pts_time:{t}" for t in ("5.20", "5.22", "12.00", "20.60", "35.00")
            )
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr=stderr)
        Path(cmd[-1]).write_bytes(sample_png)
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    monkeypatch.setattr(shutil, "which", _fake_which)
    monkeypatch.setattr(subprocess, "run", _fake_run)

    saved = tmp_path / "hd_saved.jpg"
    res = bridge.analyze_media(
        mode="video",
        target=clip,
        profile="cloud",
        endpoint=url,
        model="ok",
        save_sheet=saved,
    )
    assert res["status"] == "ok"
    assert res["finish_reason"] == "stop"
    assert res["used_reasoning_fallback"] is False
    assert res["media"]["sampling_mode"] == "scene_anchored_hd"
    assert res["media"]["sheets_count"] == 3  # 5 scenes packed 2+2+1
    assert saved.is_file()
    last_body = srv.seen_bodies[-1]
    assert last_body["max_tokens"] == 8192
    blocks = last_body["messages"][0]["content"]
    assert "sampled_scenes=[" in blocks[0]["text"]
    assert sum(1 for b in blocks if b.get("type") == "image_url") == 3

    # Server rejecting multi-image triggers automatic single-sheet HTTP 400 fallback
    fb_res = bridge.analyze_media(
        mode="video",
        target=clip,
        profile="cloud",
        endpoint=url,
        model="single-only-400",
    )
    assert fb_res["status"] == "ok"
    assert fb_res["media"]["single_sheet_fallback"] is True
    fb_blocks = srv.seen_bodies[-1]["messages"][0]["content"]
    assert sum(1 for b in fb_blocks if b.get("type") == "image_url") == 1

    # Reasoning-fallback flag tracks when content is empty and reasoning_content used
    r_res = bridge.analyze_media(
        mode="video",
        target=clip,
        profile="cloud",
        endpoint=url,
        model="reasoning-only",
    )
    assert r_res["status"] == "ok"
    assert r_res["finish_reason"] == "length"
    assert r_res["used_reasoning_fallback"] is True


def test_hd_video_batches_when_more_than_three_sheets(
    mock_vlm_server: tuple[str, Any],
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    url, srv = mock_vlm_server
    clip = tmp_path / "long_multi.mp4"
    clip.write_bytes(b"mp4-8scenes")
    sample_png = _make_png(64, 36)

    def _fake_which(name: str) -> str | None:
        return f"/usr/bin/{name}" if name in ("ffmpeg", "ffprobe") else None

    def _fake_run(
        cmd: list[str], **_kwargs: Any
    ) -> subprocess.CompletedProcess[Any]:
        exe = Path(cmd[0]).name
        if "ffprobe" in exe:
            if "stream=width,height" in cmd:
                return subprocess.CompletedProcess(
                    cmd, 0, stdout="1920x810\n", stderr=""
                )
            return subprocess.CompletedProcess(cmd, 0, stdout="38.0\n", stderr="")
        if cmd[-1] == "-":
            cuts = ("5.0", "10.0", "15.0", "20.0", "25.0", "30.0", "35.0")
            stderr = "\n".join(f"pts_time:{t}" for t in cuts)
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr=stderr)
        Path(cmd[-1]).write_bytes(sample_png)
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    monkeypatch.setattr(shutil, "which", _fake_which)
    monkeypatch.setattr(subprocess, "run", _fake_run)

    before_calls = len(srv.seen_bodies)
    res = bridge.analyze_media(
        mode="video",
        target=clip,
        profile="cloud",
        endpoint=url,
        model="ok",
    )
    assert res["status"] == "ok"
    assert res["finish_reason"] == "stop"
    assert res["used_reasoning_fallback"] is False
    # 8 scenes -> 4 sheets -> 2 batched VLM calls (2 sheets + 2 sheets)
    assert res["media"]["sheets_count"] == 4
    assert res["media"]["batches_count"] == 2
    assert len(srv.seen_bodies) - before_calls == 2
    assert res["usage"] == {
        "prompt_tokens": 60,
        "completion_tokens": 16,
        "total_tokens": 0,
    }
    first_prompt = srv.seen_bodies[-2]["messages"][0]["content"][0]["text"]
    second_prompt = srv.seen_bodies[-1]["messages"][0]["content"][0]["text"]
    assert "S01@" in first_prompt and "S05@" not in first_prompt
    assert "S05@" in second_prompt and "S08@" in second_prompt



