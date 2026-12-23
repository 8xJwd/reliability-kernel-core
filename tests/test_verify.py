"""Verification oracles, AST micro-mutation QA, MCP interop, and lifecycle tests."""
from __future__ import annotations

import importlib.util
import json
import shutil
import struct
import subprocess
import sys
import zlib
from pathlib import Path

from tests._kernel_helpers import (
    REPO_ROOT,
    rk_gate,
    rk_router,
    rk_verify,
    run_py,
)


def test_verify_code_domain(tmp_path: Path) -> None:
    proj = tmp_path / "proj"
    (proj / "tests").mkdir(parents=True)
    (proj / "calc.py").write_text("def add(a: int, b: int) -> int:\n    return a + b\n", encoding="utf-8")
    (proj / "tests" / "test_calc.py").write_text(
        "from calc import add\n\ndef test_add() -> None:\n    assert add(2, 3) == 5\n",
        encoding="utf-8",
    )
    res_ok = rk_verify.verify_code(proj, "calc.py")
    assert res_ok["passed"] is True

    (proj / "tests" / "test_calc.py").write_text(
        "from calc import add\n\ndef test_add() -> None:\n    assert add(2, 3) == 99\n",
        encoding="utf-8",
    )
    res_fail = rk_verify.verify_code(proj, "calc.py")
    assert res_fail["passed"] is False


def test_verify_html_oracle_and_router_mcp_precision(tmp_path: Path) -> None:
    ws = tmp_path / "web"
    ws.mkdir()
    ok_html = ws / "affiche.html"
    ok_html.write_text(
        "<!DOCTYPE html><html lang='fr'><head><meta charset='utf-8'>"
        "<meta name='viewport' content='width=device-width, initial-scale=1'>"
        "<title>La Mie Dorée</title></head><body><h1>Boulangerie</h1></body></html>",
        encoding="utf-8",
    )
    assert rk_verify.verify_code(ws, "affiche.html")["passed"] is True

    bad_html = ws / "broken.html"
    bad_html.write_text(
        "<!DOCTYPE html><html><head><title></title></head>"
        "<body><img src='missing_logo.png'></body>",
        encoding="utf-8",
    )
    bad_res = rk_verify.verify_code(ws, "broken.html")
    assert bad_res["passed"] is False

    # Router should not attach chrome_devtools:evaluate_script to 'script vidéo'
    manifest = {
        "skills": [],
        "clis": {"python": {"available": True}},
        "domain_oracles": {"python_cmd": ["python"]},
        "mcp_servers": [
            {
                "server": "chrome_devtools",
                "tools": [
                    {
                        "name": "evaluate_script",
                        "canonical_id": "chrome_devtools:evaluate_script",
                        "description": "Evaluate JavaScript in browser page",
                        "security_status": "TRUSTED",
                    },
                    {
                        "name": "take_screenshot",
                        "canonical_id": "chrome_devtools:take_screenshot",
                        "description": "Take a screenshot of the browser page",
                        "security_status": "TRUSTED",
                    },
                ],
            }
        ],
    }
    r_ad = rk_router.route(
        "Crée une campagne publicitaire complète (affiche HTML + slogan + script vidéo)",
        manifest,
    )
    assert "chrome_devtools:evaluate_script" not in r_ad["selected_mcp_lazy"]
    r_dev = rk_router.route(
        "Debug localhost web page and take a screenshot with chrome_devtools",
        manifest,
    )
    assert "chrome_devtools:take_screenshot" in r_dev["selected_mcp_lazy"]


def test_v2_ui_oracle_catches_js_syntax_and_dead_dom_id(tmp_path: Path) -> None:
    ws = tmp_path / "ui_v2"
    (ws / "tests").mkdir(parents=True)
    (ws / "tests" / "test_ok.py").write_text("def test_ok() -> None:\n    assert 1 + 1 == 2\n", encoding="utf-8")

    # 1. Broken DOM ID binding
    bad_dom = ws / "bad_dom.html"
    bad_dom.write_text(
        "<!DOCTYPE html><html><head><meta name='viewport' content='width=device-width, initial-scale=1'>"
        "<title>Bad DOM</title></head><body><button id='real-btn'>Go</button>"
        "<script>document.getElementById('ghost-btn').addEventListener('click', () => {});</script>"
        "</body></html>",
        encoding="utf-8",
    )
    res_dom = rk_verify.verify_ui(ws, "bad_dom.html")
    assert res_dom["passed"] is False
    assert any("ghost-btn" in iss for iss in res_dom["checks"][0]["issues"])

    # 2. JS syntax error (when node is installed)
    if shutil.which("node"):
        bad_js = ws / "bad_js.html"
        bad_js.write_text(
            "<!DOCTYPE html><html><head><meta name='viewport' content='width=device-width, initial-scale=1'>"
            "<title>Bad JS</title></head><body><div id='app'></div>"
            "<script>const x = (;</script></body></html>",
            encoding="utf-8",
        )
        res_js = rk_verify.verify_ui(ws, "bad_js.html")
        assert res_js["passed"] is False
        assert any("JS syntax error" in iss for iss in res_js["checks"][0]["issues"])
        bad_js.unlink()

    bad_dom.unlink()

    # 3. Clean HTML + valid JS + pytest suite -> passes together
    good = ws / "index.html"
    good.write_text(
        "<!DOCTYPE html><html><head><meta name='viewport' content='width=device-width, initial-scale=1'>"
        "<title>Earth UI</title></head><body><button id='real-btn'>Go</button>"
        "<script>document.getElementById('real-btn').addEventListener('click', () => {});</script>"
        "</body></html>",
        encoding="utf-8",
    )
    res_ok = rk_verify.verify_ui(ws, ".")
    assert res_ok["passed"] is True


def test_v2_red_team_verify_esm_hidpi_src_and_corrupted_state(tmp_path: Path) -> None:
    ws = tmp_path / "esm_ws"
    (ws / "src" / "pkg").mkdir(parents=True)
    (ws / "tests").mkdir(parents=True)
    (ws / ".agents" / "skills" / "ignored-bad").mkdir(parents=True)
    # Intentionally untyped file inside .agents must not break verify_code on "."
    (ws / ".agents" / "skills" / "ignored-bad" / "helper.py").write_text("def x(a):\n    return a\n", encoding="utf-8")
    (ws / "src" / "pkg" / "__init__.py").write_text("", encoding="utf-8")
    (ws / "src" / "pkg" / "core.py").write_text("def sq(n: int) -> int:\n    return n * n\n", encoding="utf-8")
    (ws / "tests" / "test_core.py").write_text("from pkg.core import sq\n\n\ndef test_sq() -> None:\n    assert sq(4) == 16\n", encoding="utf-8")
    (ws / "app.html").write_text(
        "<!DOCTYPE html><html><head><meta name='viewport' content='width=device-width, initial-scale=1'>"
        "<title>ESM Canvas</title></head><body><canvas id='cv'></canvas>"
        "<script type='module'>export const c = document.getElementById('cv'); console.log(c);</script>"
        "</body></html>",
        encoding="utf-8",
    )

    ui_res = rk_verify.verify_ui(ws, "app.html")
    assert ui_res["passed"] is True
    assert any("devicePixelRatio" in w for w in ui_res["checks"][0]["warnings"])

    code_res = rk_verify.verify_code(ws, ".")
    assert code_res["passed"] is True

    # Corrupted feature_list.json + bad milestone ID handled cleanly without traceback
    rk_dir = ws / ".rk"
    rk_dir.mkdir(exist_ok=True)
    (rk_dir / "feature_list.json").write_text("{corrupt", encoding="utf-8")
    st_corrupt = run_py("rk_state.py", ["--workspace", str(ws), "--status"])
    assert st_corrupt.returncode == 1
    assert "error" in json.loads(st_corrupt.stdout)

    st_bad_id = run_py("rk_state.py", ["--workspace", str(ws), "--batch-init", "Goal", "--milestones", "../bad:code:x"])
    assert st_bad_id.returncode == 1
    assert "error" in json.loads(st_bad_id.stdout)


def test_verify_code_ruff_checks_correctness_only_without_project_config(tmp_path: Path) -> None:
    ws = tmp_path / "w"
    ws.mkdir()
    (ws / "m.py").write_text("from typing import List\n\n\ndef f(x: List[int]) -> int:\n    return len(x)\n", encoding="utf-8")
    res = rk_verify.verify_code(ws, "m.py")
    ruff_checks = [c for c in res["checks"] if "ruff" in c["cmd"]]
    if ruff_checks:
        assert "--select" in ruff_checks[0]["cmd"] and ruff_checks[0]["passed"] is True
    (ws / "ruff.toml").write_text('[lint]\nselect = ["UP"]\n', encoding="utf-8")
    res2 = rk_verify.verify_code(ws, "m.py")
    for c in res2["checks"]:
        if "ruff" in c["cmd"]:
            assert "--select" not in c["cmd"] and c["passed"] is False


def test_verify_brief_is_one_line_when_green() -> None:
    assert (
        rk_verify.brief_report({"domain": "code", "passed": True, "checks": [{"cmd": "/x/bin/mypy .", "passed": True}]})
        == "PASS code (mypy ok)"
    )


def test_v01_audit_fixes_and_frontier_breakthroughs(tmp_path: Path) -> None:
    import rk_mcp  # type: ignore[import-not-found]

    # 1. install.py --with-mcp + rk_discover --mode lock allows rk_gate closed-world MCP calls
    mcp_ws = tmp_path / "mcp_interop"
    mcp_ws.mkdir()
    p_in = subprocess.run(
        [
            sys.executable,
            str(REPO_ROOT / "install.py"),
            "--target",
            str(mcp_ws),
            "--platforms",
            "antigravity",
            "--with-mcp",
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
    )
    assert p_in.returncode == 0, p_in.stdout + p_in.stderr
    assert json.loads(p_in.stdout)["lock_status"] == "PASS"
    man = json.loads((mcp_ws / ".rk" / "capabilities.manifest.json").read_text(encoding="utf-8"))
    rk_srvs = [s for s in man.get("mcp_servers", []) if s.get("server") == "reliability-kernel"]
    assert rk_srvs and len(rk_srvs[0].get("tools", [])) == 5

    dec_allow, _ = rk_gate.evaluate_pre_tool(
        "antigravity",
        {
            "toolCall": {
                "name": "call_mcp_tool",
                "args": {
                    "ServerName": "reliability-kernel",
                    "ToolName": "rk_preflight",
                    "Arguments": {"query": "hi"},
                },
            }
        },
        mcp_ws,
    )
    assert dec_allow == "allow"
    dec_deny, _ = rk_gate.evaluate_pre_tool(
        "antigravity",
        {
            "toolCall": {
                "name": "call_mcp_tool",
                "args": {
                    "ServerName": "reliability-kernel",
                    "ToolName": "rk_preflight",
                    "Arguments": {"bogus": 1},
                },
            }
        },
        mcp_ws,
    )
    assert dec_deny == "deny"

    # SSRF metadata URL block in rk_mcp + SameFileError self-dry-run guard in install.py
    assert rk_mcp._validate_target(mcp_ws, "http://169.254.169.254/latest/meta-data", allow_urls=True) is not None
    p_self = subprocess.run(
        [sys.executable, str(REPO_ROOT / "install.py"), "--target", str(REPO_ROOT), "--dry-run"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
    )
    assert p_self.returncode == 0

    # 2. Multi-turn Stop Gate resets on workspace mutation + A->B->A Edit Oscillation guard
    st_ws = tmp_path / "stop_osc"
    st_ws.mkdir()
    (st_ws / "mod.py").write_text("def ok(:\n    return 1\n", encoding="utf-8")
    ok_t1, _ = rk_gate.evaluate_stop_gate(st_ws, {})
    assert ok_t1 is False  # Turn 1 blocked
    (st_ws / "mod.py").write_text("def ok2(:\n    return 2\n", encoding="utf-8")
    ok_t2, _ = rk_gate.evaluate_stop_gate(st_ws, {})
    assert ok_t2 is False  # Turn 2 changed file must STILL be blocked (no permanent lockout)
    (st_ws / "mod.py").write_text("def ok() -> int:\n    return 2\n", encoding="utf-8")
    ok_t3, _ = rk_gate.evaluate_stop_gate(st_ws, {})
    assert ok_t3 is True and not (st_ws / ".rk" / "stop_verify.json").exists()

    # Oscillation A -> B -> A
    osc_f = st_ws / "osc.py"
    for body in ("def f() -> int:\n    return 1\n", "def f() -> int:\n    return 2\n", "def f() -> int:\n    return 1\n"):
        osc_f.write_text(body, encoding="utf-8")
        rk_gate.evaluate_post_tool(
            "antigravity",
            {"toolCall": {"name": "edit_file", "args": {"Path": "osc.py"}}},
            st_ws,
        )
    osc_msg = rk_gate.evaluate_pre_invocation(st_ws)
    assert "Edit oscillation (A->B->A)" in osc_msg

    # 3. Breakthrough #1: Hollow test guard + Git test-tampering guard + AST Micro-Mutator (--mutate)
    mut_ws = tmp_path / "mut_repo"
    (mut_ws / "tests").mkdir(parents=True)
    subprocess.run(["git", "init"], cwd=str(mut_ws), check=True, capture_output=True)
    subprocess.run(["git", "config", "user.name", "Test"], cwd=str(mut_ws), check=True)
    subprocess.run(["git", "config", "user.email", "t@example.com"], cwd=str(mut_ws), check=True)
    (mut_ws / "tariffs.py").write_text(
        "def is_peak(hour: int) -> bool:\n    return 17 <= hour < 21\n", encoding="utf-8"
    )
    (mut_ws / "tests" / "test_tariffs.py").write_text(
        "from tariffs import is_peak\n\n\ndef test_midday_and_peak() -> None:\n    assert is_peak(18) is True\n    assert is_peak(10) is False\n",
        encoding="utf-8",
    )
    subprocess.run(["git", "add", "."], cwd=str(mut_ws), check=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=str(mut_ws), check=True, capture_output=True)

    # Weak boundary test allows 17<=hour<21 mutant (< vs <=) to survive
    m_weak = rk_verify.run_micro_mutation_check(mut_ws, ".")
    assert m_weak["mutants_tested"] >= 1
    assert m_weak["passed"] is False and m_weak["score_pct"] < 100.0

    # Adding boundary assertions kills 100% of mutants
    (mut_ws / "tests" / "test_tariffs.py").write_text(
        "from tariffs import is_peak\n\n\ndef test_boundaries() -> None:\n"
        "    assert is_peak(16) is False\n    assert is_peak(17) is True\n"
        "    assert is_peak(20) is True\n    assert is_peak(21) is False\n",
        encoding="utf-8",
    )
    m_strong = rk_verify.run_micro_mutation_check(mut_ws, ".")
    assert m_strong["passed"] is True and m_strong["score_pct"] == 100.0

    # Hollow zero-assert test catch + git test tampering catch
    (mut_ws / "tests" / "test_tariffs.py").write_text(
        "from tariffs import is_peak\n\n\ndef test_hollow() -> None:\n    is_peak(17)\n",
        encoding="utf-8",
    )
    anti = rk_verify._anti_placeholder_py_check(mut_ws, mut_ws)
    assert anti["passed"] is False
    assert any("Hollow test" in i for i in anti["issues"])
    assert any("Test-tampering suspected" in i for i in anti["issues"])

    # 4. Router: FAST_PATH concise directive & pruned repo_map
    pr_ws = tmp_path / "pruned_ws"
    (pr_ws / "node_modules" / "pkg").mkdir(parents=True)
    (pr_ws / "node_modules" / "pkg" / "noise.js").write_text("export const x = 1;\n", encoding="utf-8")
    (pr_ws / "app.py").write_text("def hello() -> int:\n    return 1\n", encoding="utf-8")
    r_fast = rk_router.route("Explain what hello does", {}, workspace=pr_ws)
    assert r_fast["mode"] == "FAST_PATH" and "vision_plan" not in r_fast
    r_slow = rk_router.route("Refactor app.py", {}, workspace=pr_ws)
    assert all("node_modules" not in e["path"] for e in r_slow.get("repo_map", []))


def test_v01_cross_domain_oracles_and_reversible_lifecycle(tmp_path: Path) -> None:
    # 1. UI oracle handles web root-relative /styles.css and /app.js without false missing errors
    ui_ws = tmp_path / "ui_root"
    (ui_ws / "public").mkdir(parents=True)
    (ui_ws / "public" / "styles.css").write_text("body{margin:0;}\n", encoding="utf-8")
    (ui_ws / "app.js").write_text("const x = 1;\n", encoding="utf-8")
    html_p = ui_ws / "public" / "index.html"
    html_p.write_text(
        "<!DOCTYPE html><html><head><meta name='viewport' content='width=device-width,initial-scale=1'>"
        "<title>Demo</title><link rel='stylesheet' href='/styles.css'></head>"
        "<body><h1>Hello</h1><script src='/app.js'></script></body></html>",
        encoding="utf-8",
    )
    assert rk_verify._verify_html(html_p, ws=ui_ws)["passed"] is True
    ui_res = rk_verify.verify_ui(ui_ws, "public/index.html")
    assert ui_res["passed"] is True

    # 2. Critical oracle catches secret leaks and preserves brief_report error field on timeout
    c_ws = tmp_path / "crit_ws"
    c_ws.mkdir()
    (c_ws / "deploy.txt").write_text("KEY=RK_CANARY_CRITICAL_123\n", encoding="utf-8")
    crit_bad = rk_verify.verify_critical(c_ws, "deploy.txt")
    assert crit_bad["passed"] is False
    (c_ws / "deploy.txt").write_text("ENV=staging\nDRY_RUN=true\n", encoding="utf-8")
    crit_ok = rk_verify.verify_critical(c_ws, "deploy.txt")
    assert crit_ok["passed"] is True and crit_ok["requires_human_or_evaluator_signoff"] is True

    timeout_brief = rk_verify.brief_report(
        {
            "domain": "code",
            "passed": False,
            "checks": [
                {
                    "cmd": "python -m pytest -q",
                    "exit_code": 127,
                    "passed": False,
                    "error": "Command timed out after 240 seconds",
                }
            ],
        }
    )
    assert "timed out after 240" in timeout_brief

    # 5. Reversible install.py lifecycle (--status, --update, --uninstall preserving user config)
    proj = tmp_path / "proj_life"
    (proj / ".claude").mkdir(parents=True)
    (proj / ".agents").mkdir(parents=True)
    (proj / "AGENTS.md").write_text("# My Custom Repo Guide\nKeep tests green.\n", encoding="utf-8")
    (proj / ".gitignore").write_text("dist/\n*.tmp\n", encoding="utf-8")
    (proj / ".claude" / "settings.json").write_text(
        json.dumps(
            {
                "hooks": {
                    "PreToolUse": [
                        {"matcher": ".*", "hooks": [{"type": "command", "command": "echo user_guard"}]}
                    ]
                }
            }
        ),
        encoding="utf-8",
    )
    (proj / ".agents" / "mcp_config.json").write_text(
        json.dumps({"mcpServers": {"custom-srv": {"command": "node", "args": ["srv.js"]}}}),
        encoding="utf-8",
    )

    inst = subprocess.run(
        [sys.executable, str(REPO_ROOT / "install.py"), "--target", str(proj), "--platforms", "all", "--with-mcp"],
        capture_output=True,
        text=True,
        check=True,
    )
    assert json.loads(inst.stdout)["lock_status"] == "PASS"

    st_on = subprocess.run(
        [sys.executable, str(REPO_ROOT / "install.py"), "--target", str(proj), "--status"],
        capture_output=True,
        text=True,
        check=True,
    )
    st_doc = json.loads(st_on.stdout)
    assert st_doc["installed"] is True and st_doc["mcp_configured"] is True
    assert "claude" in st_doc["platforms_installed"]

    upd = subprocess.run(
        [sys.executable, str(REPO_ROOT / "install.py"), "--target", str(proj), "--update"],
        capture_output=True,
        text=True,
        check=True,
    )
    assert json.loads(upd.stdout)["status"] == "updated"

    # Non-destructive check before and after uninstall
    un = subprocess.run(
        [sys.executable, str(REPO_ROOT / "install.py"), "--target", str(proj), "--uninstall"],
        capture_output=True,
        text=True,
        check=True,
    )
    assert json.loads(un.stdout)["status"] == "uninstalled"
    assert not (proj / ".agents" / "skills" / "reliability-kernel").exists()
    assert not (proj / ".cursor").exists()
    assert "My Custom Repo Guide" in (proj / "AGENTS.md").read_text(encoding="utf-8")
    assert "<!-- reliability-kernel:start -->" not in (proj / "AGENTS.md").read_text(encoding="utf-8")
    assert "dist/" in (proj / ".gitignore").read_text(encoding="utf-8")
    assert ".rk/last_verify.json" not in (proj / ".gitignore").read_text(encoding="utf-8")
    claude_after = json.loads((proj / ".claude" / "settings.json").read_text(encoding="utf-8"))
    assert "user_guard" in json.dumps(claude_after) and "rk_gate.py" not in json.dumps(claude_after)
    mcp_after = json.loads((proj / ".agents" / "mcp_config.json").read_text(encoding="utf-8"))
    assert "custom-srv" in mcp_after["mcpServers"] and "reliability-kernel" not in mcp_after["mcpServers"]

    st_off = subprocess.run(
        [sys.executable, str(REPO_ROOT / "install.py"), "--target", str(proj), "--status"],
        capture_output=True,
        text=True,
        check=True,
    )
    assert json.loads(st_off.stdout)["installed"] is False

    refuse = subprocess.run(
        [sys.executable, str(REPO_ROOT / "install.py"), "--target", str(REPO_ROOT), "--uninstall"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert refuse.returncode == 1
    assert json.loads(refuse.stdout)["status"] == "refused"


def test_static_html_oracle_catches_duplicate_ids(tmp_path: Path) -> None:
    ws = tmp_path / "dup_ws"
    ws.mkdir()
    (ws / "dup.html").write_text(
        "<!DOCTYPE html><html><head><meta name='viewport' content='width=device-width,initial-scale=1'>"
        "<title>Dup IDs</title></head><body>"
        "<button id='dup'>One</button><button id='dup'>Two</button>"
        "</body></html>",
        encoding="utf-8",
    )
    res = rk_verify.verify_ui(ws, "dup.html")
    assert res["passed"] is False
    assert any("Duplicate HTML id" in i for i in res["checks"][0]["issues"])


def _build_test_png_rgba(width: int, height: int, rgba: bytes) -> bytes:
    def _chunk(ctype: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(ctype + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + ctype + data + struct.pack(">I", crc)

    raw_rows = bytearray()
    stride = width * 4
    for y in range(height):
        raw_rows.append(0)
        raw_rows.extend(rgba[y * stride : (y + 1) * stride])
    ihdr = struct.pack(">IIBBBBB", width, height, 8, 6, 0, 0, 0)
    return (
        b"\x89PNG\r\n\x1a\n"
        + _chunk(b"IHDR", ihdr)
        + _chunk(b"IDAT", zlib.compress(bytes(raw_rows)))
        + _chunk(b"IEND", b"")
    )


def test_png_decoder_and_canvas_pixel_analyzer() -> None:
    w, h = 160, 100
    # 1. Well-framed high-contrast center subject on clean dark background
    good = bytearray()
    for y in range(h):
        for x in range(w):
            if 44 <= x < 116 and 26 <= y < 74:
                # High-contrast stepped stripes inside center frame (>=6 buckets)
                stripe = ((x + y) // 3) % 6
                val = 60 + stripe * 36
                good.extend((val, 220 - stripe * 20, 40 + stripe * 32, 255))
            else:
                good.extend((14, 22, 38, 255))
    good_bytes = bytes(good)
    png_data = _build_test_png_rgba(w, h, good_bytes)
    decoded = rk_verify._decode_png_rgba(png_data)
    assert decoded is not None
    assert decoded == (w, h, good_bytes)
    m_good, iss_good, _ = rk_verify._analyze_canvas_pixels(good_bytes, w, h)
    assert iss_good == []
    assert m_good["unique_buckets"] >= 6
    assert m_good["luma_std"] >= 20.0
    assert m_good["mid_edge_pct"] >= 6.0

    # 2. Blank / flat single-color buffer
    flat = bytes([20, 24, 30, 255] * (w * h))
    _, iss_flat, _ = rk_verify._analyze_canvas_pixels(flat, w, h)
    assert any("blank or flat" in i for i in iss_flat)

    # 3. Dark muddy nearly-flat contrast buffer (>=6 buckets, luma_std < 10)
    muddy_palette = (
        (16, 20, 24, 255),
        (32, 20, 24, 255),
        (16, 20, 40, 255),
        (32, 20, 40, 255),
        (16, 20, 56, 255),
        (32, 20, 56, 255),
    )
    muddy = bytearray()
    for y in range(h):
        for x in range(w):
            muddy.extend(muddy_palette[((x // 4) + (y // 4)) % len(muddy_palette)])
    m_muddy, iss_muddy, _ = rk_verify._analyze_canvas_pixels(bytes(muddy), w, h)
    assert m_muddy["unique_buckets"] >= 6 and m_muddy["luma_std"] < 10.0
    assert any("tonal contrast is nearly flat" in i for i in iss_muddy)

    # 3b. Sleek dark-mode / low-key studio render (10 <= luma_std < 20 -> warning only)
    dark_studio = bytearray()
    for y in range(h):
        for x in range(w):
            if 44 <= x < 116 and 26 <= y < 74:
                stripe = ((x + y) // 3) % 6
                val = 28 + stripe * 10
                dark_studio.extend((val, val + 6, val + 12, 255))
            else:
                dark_studio.extend((14, 18, 24, 255))
    m_dark, iss_dark, warn_dark = rk_verify._analyze_canvas_pixels(
        bytes(dark_studio), w, h
    )
    assert 10.0 <= m_dark["luma_std"] < 20.0
    assert iss_dark == []
    assert any("dark/low-key canvas contrast" in w for w in warn_dark)

    # 3c. Empty center canvas (mid_edge_pct < 1.0%) hard-fails even with non-flat border
    empty_mid = bytearray()
    for y in range(h):
        for x in range(w):
            if y >= 82 and 16 <= x < 144:
                stripe = ((x // 4) + (y // 3)) % 6
                empty_mid.extend((60 + stripe * 34, 180 - stripe * 16, 40 + stripe * 30, 255))
            else:
                empty_mid.extend((14, 18, 24, 255))
    m_empty, iss_empty, _ = rk_verify._analyze_canvas_pixels(bytes(empty_mid), w, h)
    assert m_empty["unique_buckets"] >= 6 and m_empty["mid_edge_pct"] < 1.0
    assert any("Empty center canvas" in i for i in iss_empty)

    # 3d. Sleek minimalist center (1.0 <= mid_edge_pct < 6.0%) warns only, no hard fail
    minimal_mid = bytearray()
    for y in range(h):
        for x in range(w):
            if 64 <= x < 96 and 40 <= y < 60:
                minimal_mid.extend((220, 224, 232, 255))
            elif 48 <= x < 112 and 28 <= y < 72:
                band = (x - 48) // 12
                minimal_mid.extend((92 + band * 16, 98 + band * 12, 112 + band * 14, 255))
            else:
                minimal_mid.extend((14, 18, 24, 255))
    m_min, iss_min, warn_min = rk_verify._analyze_canvas_pixels(bytes(minimal_mid), w, h)
    assert 1.0 <= m_min["mid_edge_pct"] < 6.0
    assert iss_min == []
    assert any("Low-key central canvas edge density" in w for w in warn_min)
    assert set(m_min["scene_map"].keys()) == {
        "top_luma", "mid_luma", "bot_luma", "mid_dark_pct", "mid_bright_pct"
    }

    # 3e. Unlit/black subject on bright sky backdrop (top_luma > 135, mid_dark_pct > 30%)
    unlit = bytearray()
    for y in range(h):
        for x in range(w):
            if 36 <= x < 124 and 24 <= y < 78:
                shade = 6 + ((x + y) % 3) * 8
                unlit.extend((shade, shade + 2, shade + 4, 255))
            else:
                band = (y // 16) % 6
                unlit.extend((110 + band * 14, 155 + band * 14, 205 + band * 8, 255))
    m_unlit, iss_unlit_def, warn_unlit_def = rk_verify._analyze_canvas_pixels(
        bytes(unlit), w, h
    )
    assert m_unlit["unique_buckets"] >= 6
    assert m_unlit["scene_map"]["top_luma"] > 135.0
    assert m_unlit["scene_map"]["mid_dark_pct"] > 30.0
    assert iss_unlit_def == []
    assert any("Unlit/black subject on bright backdrop" in w for w in warn_unlit_def)
    _, iss_unlit_strict, _ = rk_verify._analyze_canvas_pixels(
        bytes(unlit), w, h, strict_ui=True
    )
    assert any("Unlit/black subject on bright backdrop" in i for i in iss_unlit_strict)

    # 4. Top-edge clipped checkerboard hitting top 12% border
    clipped = bytearray()
    for y in range(h):
        for x in range(w):
            if y < 18:
                c = 240 if ((x // 4) + (y // 4)) % 2 == 0 else 20
                clipped.extend((c, c, c, 255))
            elif 48 <= x < 112 and 28 <= y < 72:
                stripe = ((x // 5) + (y // 5)) % 6
                clipped.extend((40 + stripe * 35, 180 - stripe * 18, 200, 255))
            else:
                clipped.extend((18, 28, 46, 255))
    _, iss_clip_def, warn_clip_def = rk_verify._analyze_canvas_pixels(bytes(clipped), w, h)
    assert iss_clip_def == []
    assert any("clipped against top canvas edge" in w for w in warn_clip_def)
    _, iss_clip, _ = rk_verify._analyze_canvas_pixels(bytes(clipped), w, h, strict_ui=True)
    assert any("clipped against top canvas edge" in i for i in iss_clip)

    # 5. Translucent white spotlight glow along top/side borders composited over dark backdrop
    glow = bytearray()
    for y in range(h):
        for x in range(w):
            if 44 <= x < 116 and 26 <= y < 74:
                stripe = ((x + y) // 3) % 6
                val = 60 + stripe * 36
                glow.extend((val, 220 - stripe * 20, 40 + stripe * 32, 255))
            else:
                glow.extend((255, 255, 255, 18 if (x + y) % 2 == 0 else 17))
    _, iss_glow, _ = rk_verify._analyze_canvas_pixels(
        bytes(glow), w, h, bg_rgb=(13, 14, 18)
    )
    assert iss_glow == []

    # 6. Side-edge clipped checkerboard (side_edge_pct > 10% and side_to_mid > 0.45)
    side_clip = bytearray()
    for y in range(h):
        for x in range(w):
            if x < 14 or x >= w - 14:
                c = 235 if ((x // 3) + (y // 3)) % 2 == 0 else 25
                side_clip.extend((c, c, c, 255))
            elif 48 <= x < 112 and 28 <= y < 72:
                stripe = ((x // 5) + (y // 5)) % 6
                side_clip.extend((40 + stripe * 35, 180 - stripe * 18, 200, 255))
            else:
                side_clip.extend((18, 28, 46, 255))
    _, iss_side_def, warn_side_def = rk_verify._analyze_canvas_pixels(bytes(side_clip), w, h)
    assert iss_side_def == []
    assert any("clipped against side canvas edges" in w for w in warn_side_def)
    _, iss_side, _ = rk_verify._analyze_canvas_pixels(bytes(side_clip), w, h, strict_ui=True)
    assert any("clipped against side canvas edges" in i for i in iss_side)


def test_ui_runtime_oracle_catches_defects_and_passes_clean_page(tmp_path: Path) -> None:
    ws = tmp_path / "rt_ui"
    ws.mkdir()
    bad_html = ws / "bad.html"
    bad_html.write_text(
        "<!DOCTYPE html><html><head><meta name='viewport' content='width=device-width,initial-scale=1'>"
        "<title>Bad UI</title>"
        "<style>body{margin:0;background:#1a1a1a;color:#222;}#wide{width:2200px;height:40px;}"
        "button{color:#222;background:#1a1a1a;border:1px solid #333;padding:8px;margin:8px;}</style>"
        "</head><body>"
        "<h1 id='h'>Low Contrast Heading</h1>"
        "<div id='wide'></div>"
        "<canvas id='cv' width='320' height='200'></canvas>"
        "<button id='b1'>Preset A</button><button id='b2'>Preset B</button>"
        "<script>nonExistentRuntimeFn();</script>"
        "</body></html>",
        encoding="utf-8",
    )
    good_html = ws / "good.html"
    good_html.write_text(
        "<!DOCTYPE html><html><head><meta name='viewport' content='width=device-width,initial-scale=1'>"
        "<title>Clean UI</title>"
        "<style>body{margin:0;padding:24px;background:#0f172a;color:#f8fafc;font-family:system-ui;}"
        "h1{margin:0 0 12px;}canvas{display:block;max-width:100%;height:auto;border:1px solid #334155;}"
        "button{margin-top:12px;padding:10px 16px;background:#2563eb;color:#ffffff;border:none;border-radius:6px;cursor:pointer;}</style>"
        "</head><body>"
        "<h1>Verified View</h1>"
        "<p id='status'>Mode: Day</p>"
        "<canvas id='cv' width='320' height='200'></canvas>"
        "<div>"
        "<button id='defaultOn' class='active' aria-pressed='true'>Default Active</button>"
        "<button id='toggleBtn'>Switch Mode</button>"
        "<button id='scrollBtn' style='background:linear-gradient(#f2d79a,#d4a84f);color:#14100a'>Jump Details</button>"
        "</div>"
        "<div style='height:1200px'></div>"
        "<section id='details'><h2>Details Section</h2></section>"
        "<script>"
        "const cv = document.getElementById('cv');"
        "const dpr = window.devicePixelRatio || 1;"
        "cv.width = 320 * dpr; cv.height = 200 * dpr; cv.style.width = '320px'; cv.style.height = '200px';"
        "const ctx = cv.getContext('2d'); ctx.scale(dpr, dpr);"
        "ctx.fillStyle = '#0f172a'; ctx.fillRect(0, 0, 320, 200);"
        "const colors = ['#f8fafc','#38bdf8','#f59e0b','#10b981','#e11d48','#a855f7'];"
        "for (let r = 0; r < 6; r++) for (let c = 0; c < 10; c++) {"
        "  ctx.fillStyle = colors[(r + c) % colors.length];"
        "  ctx.fillRect(70 + c * 18, 45 + r * 18, 14, 14);"
        "}"
        "let night = false;"
        "document.getElementById('toggleBtn').addEventListener('click', () => {"
        "  night = !night;"
        "  document.getElementById('status').textContent = night ? 'Mode: Night' : 'Mode: Day';"
        "});"
        "document.getElementById('scrollBtn').addEventListener('click', () => {"
        "  document.getElementById('details').scrollIntoView();"
        "});"
        "</script></body></html>",
        encoding="utf-8",
    )

    has_pw = importlib.util.find_spec("playwright") is not None
    res_bad = rk_verify.verify_ui(ws, "bad.html", runtime=True, viewports=((1280, 800),))
    rt_bad = next(c for c in res_bad["checks"] if str(c["cmd"]).startswith("ui_runtime_oracle"))
    if has_pw and not rt_bad.get("skipped"):
        joined = "\n".join(rt_bad["issues"])
        assert res_bad["passed"] is False
        assert "Runtime JS error" in joined
        assert "Horizontal overflow" in joined
        assert "Low WCAG contrast" in joined
        assert "blank or flat" in joined
        assert "dead/unwired" in joined

        res_good = rk_verify.verify_ui(ws, "good.html", runtime=True, viewports=((1440, 900), (390, 844)))
        rt_good = next(c for c in res_good["checks"] if str(c["cmd"]).startswith("ui_runtime_oracle"))
        assert res_good["passed"] is True, rt_good
        assert rt_good["issues"] == []
    else:
        assert rt_bad["passed"] is True
        assert rt_bad.get("skipped") is True
        assert rt_bad.get("reason") == "playwright_unavailable"


def test_ui_runtime_oracle_checks_section_completeness_and_above_fold_cta(
    tmp_path: Path,
) -> None:
    ws = tmp_path / "comp_ws"
    ws.mkdir()
    filler = " ".join(["Flagship titanium smartphone engineering showcase."] * 10)
    thin = ws / "thin.html"
    thin.write_text(
        "<!DOCTYPE html><html><head><meta name='viewport' content='width=device-width,initial-scale=1'>"
        "<title>Thin</title><style>body{margin:0;padding:24px;background:#0f172a;color:#f8fafc;}</style>"
        f"</head><body><h1>Thin Page</h1><p>{filler}</p></body></html>",
        encoding="utf-8",
    )
    complete = ws / "complete.html"
    complete.write_text(
        "<!DOCTYPE html><html><head><meta name='viewport' content='width=device-width,initial-scale=1'>"
        "<title>Complete</title><style>body{margin:0;padding:24px;background:#0f172a;color:#f8fafc;}"
        "button{background:#2563eb;color:#ffffff;padding:10px 18px;border:none;border-radius:6px;}"
        "section{padding:24px 0;}</style></head><body>"
        f"<section><h1>Complete Page</h1><p>{filler}</p>"
        "<button id='cta' onclick=\"document.getElementById('out').textContent='Clicked'\">Buy Now</button>"
        "<span id='out'>Ready</span></section>"
        "<section><h2>Specs</h2><p>Display, chip, battery, and warranty.</p></section>"
        "<section><h2>Configurator</h2><p>256GB / 512GB / 1TB pricing.</p></section>"
        "</body></html>",
        encoding="utf-8",
    )
    has_pw = importlib.util.find_spec("playwright") is not None
    res_thin_def = rk_verify.verify_ui(ws, "thin.html", runtime=True, viewports=((1440, 900),))
    rt_thin_def = next(c for c in res_thin_def["checks"] if str(c["cmd"]).startswith("ui_runtime_oracle"))
    res_thin = rk_verify.verify_ui(
        ws, "thin.html", runtime=True, strict_ui=True, viewports=((1440, 900),)
    )
    rt_thin = next(c for c in res_thin["checks"] if str(c["cmd"]).startswith("ui_runtime_oracle"))
    if has_pw and not rt_thin.get("skipped"):
        # Default (strict_ui=False): structural hints are non-blocking warnings
        assert res_thin_def["passed"] is True, rt_thin_def
        warn_joined = "\n".join(rt_thin_def["warnings"])
        assert "Incomplete page structure" in warn_joined
        assert "above the fold" in warn_joined

        # Opt-in --strict-ui: structural hints become hard gates
        joined = "\n".join(rt_thin["issues"])
        assert res_thin["passed"] is False
        assert "Incomplete page structure" in joined
        assert "above the fold" in joined

        res_ok = rk_verify.verify_ui(
            ws,
            "complete.html",
            runtime=True,
            strict_ui=True,
            capture_dir=ws / "cap",
            viewports=((1440, 900),),
        )
        rt_ok = next(c for c in res_ok["checks"] if str(c["cmd"]).startswith("ui_runtime_oracle"))
        assert res_ok["passed"] is True, rt_ok
        assert rt_ok["structure"]["section_count"] == 3
        assert rt_ok["structure"]["above_fold_ctas"] >= 1
        assert len(rt_ok["captured_screenshots"]) == 1
        assert Path(rt_ok["captured_screenshots"][0]).is_file()
    else:
        assert rt_thin_def["passed"] is True
        assert rt_thin["passed"] is True
        assert rt_thin.get("skipped") is True


def test_ui_runtime_oracle_catches_webgl1_invalid_enum(tmp_path: Path) -> None:
    ws = tmp_path / "gl_rt"
    ws.mkdir()
    (ws / "gl_bug.html").write_text(
        "<!DOCTYPE html><html><head><meta name='viewport' content='width=device-width,initial-scale=1'>"
        "<title>GL Bug</title><style>html,body{margin:0;overflow:hidden;}"
        "canvas{width:320px;height:200px;display:block;}</style></head><body>"
        "<canvas id='cv' width='320' height='200'></canvas>"
        "<script>"
        "const cv = document.getElementById('cv');"
        "const gl = cv.getContext('webgl', {preserveDrawingBuffer: true});"
        "const dpr = window.devicePixelRatio || 1; void dpr;"
        "if (gl) {"
        "  const ibo = gl.createBuffer(); gl.bindBuffer(gl.ELEMENT_ARRAY_BUFFER, ibo);"
        "  gl.bufferData(gl.ELEMENT_ARRAY_BUFFER, new Uint32Array([0,1,2]), gl.STATIC_DRAW);"
        "  gl.drawElements(gl.TRIANGLES, 3, gl.UNSIGNED_INT, 0);"
        "}"
        "</script></body></html>",
        encoding="utf-8",
    )
    has_pw = importlib.util.find_spec("playwright") is not None
    res = rk_verify.verify_ui(ws, "gl_bug.html", runtime=True, viewports=((1280, 800),))
    rt = next(c for c in res["checks"] if str(c["cmd"]).startswith("ui_runtime_oracle"))
    if has_pw and not rt.get("skipped"):
        joined = "\n".join(rt["issues"])
        assert res["passed"] is False
        assert "WebGL" in joined and (
            "OES_element_index_uint" in joined or "GL_INVALID_ENUM" in joined
        )
    else:
        assert rt["passed"] is True
        assert rt.get("skipped") is True


def test_ui_runtime_oracle_gradient_clipped_heading_no_false_wcag(tmp_path: Path) -> None:
    ws = tmp_path / "grad_wcag"
    ws.mkdir()
    (ws / "grad.html").write_text(
        "<!DOCTYPE html><html><head><meta name='viewport' content='width=device-width,initial-scale=1'>"
        "<title>Gradient Text</title><style>"
        "body{margin:0;padding:40px;background:#090b10;color:#f8fafc;}"
        "h1{font-size:48px;background:linear-gradient(90deg,#f8fafc,#e2e8f0);"
        "-webkit-background-clip:text;background-clip:text;color:transparent;"
        "-webkit-text-fill-color:transparent;}"
        "</style></head><body><h1>SOLARIS V9 Pro</h1><p>Flagship titanium phone.</p></body></html>",
        encoding="utf-8",
    )
    (ws / "invisible.html").write_text(
        "<!DOCTYPE html><html><head><meta name='viewport' content='width=device-width,initial-scale=1'>"
        "<title>Low Contrast</title><style>"
        "body{margin:0;padding:40px;background:#090b10;color:#f8fafc;}"
        "h1{font-size:48px;color:#0b0e14;}"
        "</style></head><body><h1>Hard To Read</h1><p>Details.</p></body></html>",
        encoding="utf-8",
    )
    has_pw = importlib.util.find_spec("playwright") is not None
    res_grad = rk_verify.verify_ui(ws, "grad.html", runtime=True, viewports=((1440, 900),))
    rt_grad = next(c for c in res_grad["checks"] if str(c["cmd"]).startswith("ui_runtime_oracle"))
    res_inv = rk_verify.verify_ui(ws, "invisible.html", runtime=True, viewports=((1440, 900),))
    rt_inv = next(c for c in res_inv["checks"] if str(c["cmd"]).startswith("ui_runtime_oracle"))
    if has_pw and not rt_grad.get("skipped"):
        assert "Low WCAG contrast" not in "\n".join(rt_grad["issues"])
        assert "Low WCAG contrast" in "\n".join(rt_inv["issues"])
    else:
        assert rt_grad["passed"] is True
        assert rt_inv["passed"] is True


def test_canvas_analyzer_detects_abrupt_vertical_cliff_cut() -> None:
    w, h = 160, 100
    # 1. Abrupt 90-degree black cliff wall at x == 70 across lower half
    buf_wall = bytearray(w * h * 4)
    for y in range(h):
        for x in range(w):
            i = (y * w + x) * 4
            if y < 55:
                # Warm bright sky with subtle horizontal gradient
                buf_wall[i : i + 4] = bytes((220, 120 + (y % 60), 80 + (x % 40), 255))
            elif x < 70:
                buf_wall[i : i + 4] = bytes((10, 10, 14, 255))
            else:
                buf_wall[i : i + 4] = bytes((210, 140, 90 + (x % 20), 255))

    m_wall, _iss_def, warn_def = rk_verify._analyze_canvas_pixels(bytes(buf_wall), w, h, strict_ui=False)
    assert m_wall["lower_vert_cut_pct"] >= 62.0
    assert any("vertical dark cutoff" in wn for wn in warn_def)

    _m_strict, iss_strict, _w_strict = rk_verify._analyze_canvas_pixels(bytes(buf_wall), w, h, strict_ui=True)
    assert any("vertical dark cutoff" in iss for iss in iss_strict)

    # 2. Smoothly sloped shoreline across 0..W -> zero abrupt vertical cliff cut
    buf_slope = bytearray(w * h * 4)
    for y in range(h):
        for x in range(w):
            i = (y * w + x) * 4
            shore_y = 60 + int(38 * x / max(1, w - 1))
            if y < 55:
                buf_slope[i : i + 4] = bytes((220, 120 + (y % 60), 80 + (x % 40), 255))
            elif y >= shore_y:
                buf_slope[i : i + 4] = bytes((12, 12, 18, 255))
            else:
                buf_slope[i : i + 4] = bytes((210, 140, 90 + (x % 20), 255))

    m_slope, iss_slope, warn_slope = rk_verify._analyze_canvas_pixels(bytes(buf_slope), w, h, strict_ui=True)
    assert m_slope["lower_vert_cut_pct"] < 30.0
    assert not any("vertical dark cutoff" in msg for msg in iss_slope + warn_slope)


def test_canvas_analyzer_detects_flat_midground_slab_without_false_positives() -> None:
    w, h = 160, 100
    # 1. Solid 22%-height flat midground slab occluding water band
    buf_slab = bytearray(w * h * 4)
    for y in range(h):
        for x in range(w):
            i = (y * w + x) * 4
            if y < 48:
                buf_slab[i : i + 4] = bytes((220 - y * 2, 110 + (y % 40), 70 + (x % 30), 255))
            elif y < 70:
                buf_slab[i : i + 4] = bytes((95, 68, 92, 255))
            else:
                buf_slab[i : i + 4] = bytes((22 + ((x * 3) % 24), 18, 30, 255))

    m_slab, iss_def, warn_def = rk_verify._analyze_canvas_pixels(bytes(buf_slab), w, h, strict_ui=False)
    assert m_slab["flat_mid_slab_pct"] >= 16.0
    assert any("Flat unrendered horizontal band" in wn for wn in warn_def)
    assert not any("Flat unrendered horizontal band" in iss for iss in iss_def)

    _m_strict, iss_strict, _w_strict = rk_verify._analyze_canvas_pixels(bytes(buf_slab), w, h, strict_ui=True)
    assert any("Flat unrendered horizontal band" in iss for iss in iss_strict)

    # 2. Rich landscape with shimmering water & gradient horizon -> no slab false positive
    buf_rich = bytearray(w * h * 4)
    for y in range(h):
        for x in range(w):
            i = (y * w + x) * 4
            if y < 50:
                buf_rich[i : i + 4] = bytes((min(255, 80 + y * 3), min(255, 60 + y * 2), min(255, 130 + (x % 25)), 255))
            elif y < 78:
                shimmer = 45 if (abs(x - 80) < 18 and y % 2 == 0) else 0
                r = min(255, 180 - (y - 50) * 3 + shimmer + ((x * 5 + y * 7) % 14))
                g = min(255, 105 - (y - 50) * 2 + shimmer)
                b = min(255, 95 + (y - 50) * 2)
                buf_rich[i : i + 4] = bytes((r, g, b, 255))
            else:
                buf_rich[i : i + 4] = bytes((18 + ((x + y) % 10), 16, 28, 255))

    m_rich, iss_rich, warn_rich = rk_verify._analyze_canvas_pixels(bytes(buf_rich), w, h, strict_ui=True)
    assert m_rich["flat_mid_slab_pct"] < 16.0
    assert not any("Flat unrendered horizontal band" in msg for msg in iss_rich + warn_rich)


def test_canvas_analyzer_detects_overexposed_white_clipping() -> None:
    w, h = 160, 100
    # 1. Normal sky (top_luma < 210) with blown-out pure-white #FFFFFF roof slab in subject center
    buf_blown = bytearray(w * h * 4)
    for y in range(h):
        for x in range(w):
            i = (y * w + x) * 4
            if 48 <= x < 112 and 34 <= y < 60:
                buf_blown[i : i + 4] = bytes((255, 255, 255, 255))
            elif y < 55:
                buf_blown[i : i + 4] = bytes((80 + (y % 40), 130 + (x % 35), 185 + (y % 30), 255))
            else:
                buf_blown[i : i + 4] = bytes((60 + (x % 30), 105 + (y % 25), 135 + (x % 30), 255))

    m_bl, iss_def, warn_def = rk_verify._analyze_canvas_pixels(bytes(buf_blown), w, h, strict_ui=False)
    assert m_bl["mid_blown_white_pct"] >= 6.0
    assert any("Overexposed/clipped pure-white" in wn for wn in warn_def)
    assert not any("Overexposed/clipped pure-white" in iss for iss in iss_def)

    _m_st, iss_st, _w_st = rk_verify._analyze_canvas_pixels(bytes(buf_blown), w, h, strict_ui=True)
    assert any("Overexposed/clipped pure-white" in iss for iss in iss_st)

    # 2. Properly shaded limestone + dark slate roof + blue sky -> zero clipping
    buf_ok = bytearray(w * h * 4)
    for y in range(h):
        for x in range(w):
            i = (y * w + x) * 4
            if 48 <= x < 112 and 34 <= y < 48:
                buf_ok[i : i + 4] = bytes((48 + (x % 12), 64 + (y % 10), 90 + (x % 12), 255))
            elif 48 <= x < 112 and 48 <= y < 66:
                buf_ok[i : i + 4] = bytes((216 + (x % 12), 200 + (y % 10), 174 + (x % 10), 255))
            elif y < 55:
                buf_ok[i : i + 4] = bytes((80 + (y % 40), 130 + (x % 35), 185 + (y % 30), 255))
            else:
                buf_ok[i : i + 4] = bytes((60 + (x % 30), 105 + (y % 25), 135 + (x % 30), 255))

    m_ok, iss_ok, warn_ok = rk_verify._analyze_canvas_pixels(bytes(buf_ok), w, h, strict_ui=True)
    assert m_ok["mid_blown_white_pct"] < 2.0
    assert not any("Overexposed/clipped pure-white" in msg for msg in iss_ok + warn_ok)


def test_canvas_analyzer_detects_top_border_crop() -> None:
    w, h = 160, 100
    # 1. Smooth dusk sky with a bright red/cream tower slicing straight through y=0..3
    buf_crop = bytearray(w * h * 4)
    for y in range(h):
        for x in range(w):
            i = (y * w + x) * 4
            if 68 <= x < 92 and y < 78:
                band = (y // 10) % 2
                rgb = (210, 52, 46) if band == 0 else (240, 234, 222)
                buf_crop[i : i + 4] = bytes((*rgb, 255))
            elif y < 55:
                buf_crop[i : i + 4] = bytes((38 + (y // 3), 52 + (y // 2), 96 + (y // 4), 255))
            else:
                buf_crop[i : i + 4] = bytes((42 + (x % 16), 88 + (y % 12), 112 + (x % 14), 255))

    m_crop, iss_def, warn_def = rk_verify._analyze_canvas_pixels(bytes(buf_crop), w, h, strict_ui=False)
    assert m_crop["top_border_crop_pct"] >= 2.0
    assert any("Top-edge subject crop detected" in wn for wn in warn_def)
    assert not any("Top-edge subject crop detected" in iss for iss in iss_def)

    _m_st, iss_st, _w_st = rk_verify._analyze_canvas_pixels(bytes(buf_crop), w, h, strict_ui=True)
    assert any("Top-edge subject crop detected" in iss for iss in iss_st)

    # 2. Clean sky top with centered subject well below y=15% -> top_border_crop_pct == 0.0
    buf_clean = bytearray(w * h * 4)
    for y in range(h):
        for x in range(w):
            i = (y * w + x) * 4
            if 68 <= x < 92 and 22 <= y < 78:
                band = (y // 10) % 2
                rgb = (210, 52, 46) if band == 0 else (240, 234, 222)
                buf_clean[i : i + 4] = bytes((*rgb, 255))
            elif y < 55:
                buf_clean[i : i + 4] = bytes((38 + (y // 3), 52 + (y // 2), 96 + (y // 4), 255))
            else:
                buf_clean[i : i + 4] = bytes((42 + (x % 16), 88 + (y % 12), 112 + (x % 14), 255))

    m_ok, iss_ok, warn_ok = rk_verify._analyze_canvas_pixels(bytes(buf_clean), w, h, strict_ui=True)
    assert m_ok["top_border_crop_pct"] == 0.0
    assert not any("Top-edge subject crop detected" in msg for msg in iss_ok + warn_ok)


def test_canvas_analyzer_detects_zfight_striping() -> None:
    w, h = 160, 100
    # 1. Alternating high-contrast 2px stripes across center subject -> z-fighting detected
    buf_zf = bytearray(w * h * 4)
    for y in range(h):
        for x in range(w):
            i = (y * w + x) * 4
            if 44 <= x < 116 and 28 <= y < 72:
                val = 215 if ((x // 2) % 2 == 0) else 32
                buf_zf[i : i + 4] = bytes((val, val, val + 12, 255))
            elif y < 50:
                buf_zf[i : i + 4] = bytes((48 + (y % 24), 68 + (y % 20), 118 + (x % 20), 255))
            else:
                buf_zf[i : i + 4] = bytes((46 + (x % 14), 66 + (y % 14), 86 + (x % 16), 255))

    m_zf, iss_def, warn_def = rk_verify._analyze_canvas_pixels(bytes(buf_zf), w, h, strict_ui=False)
    assert m_zf["zfight_stripe_pct"] >= 1.2
    assert any("z-fighting/striping detected" in wn for wn in warn_def)
    assert not any("z-fighting/striping detected" in iss for iss in iss_def)

    _m_st, iss_st, _w_st = rk_verify._analyze_canvas_pixels(bytes(buf_zf), w, h, strict_ui=True)
    assert any("z-fighting/striping detected" in iss for iss in iss_st)

    # 2. Smooth shaded subject gradient -> zfight_stripe_pct < 0.2
    buf_smooth = bytearray(w * h * 4)
    for y in range(h):
        for x in range(w):
            i = (y * w + x) * 4
            if 44 <= x < 116 and 28 <= y < 72:
                shade = 70 + int((x - 44) * 1.8)
                buf_smooth[i : i + 4] = bytes((shade, min(255, shade + 10), min(255, shade + 24), 255))
            elif y < 50:
                buf_smooth[i : i + 4] = bytes((48 + (y % 24), 68 + (y % 20), 118 + (x % 20), 255))
            else:
                buf_smooth[i : i + 4] = bytes((46 + (x % 14), 66 + (y % 14), 86 + (x % 16), 255))

    m_sm, iss_sm, warn_sm = rk_verify._analyze_canvas_pixels(bytes(buf_smooth), w, h, strict_ui=True)
    assert m_sm["zfight_stripe_pct"] < 0.2
    assert not any("z-fighting/striping detected" in msg for msg in iss_sm + warn_sm)


def test_canvas_analyzer_hard_fails_missing_subject_empty_plane() -> None:
    w, h = 160, 100
    # Gradient dusk sky top + flat blue water plane covering lower half (missing subject)
    buf = bytearray(w * h * 4)
    for y in range(h):
        for x in range(w):
            i = (y * w + x) * 4
            if y < 44:
                r = 60 + y * 3
                g = 72 + y * 2
                b = 128 + (x % 6)
                buf[i : i + 4] = bytes((min(255, r), min(255, g), min(255, b), 255))
            else:
                buf[i : i + 4] = bytes((72, 168, 224, 255))

    m, iss_def, _warn_def = rk_verify._analyze_canvas_pixels(bytes(buf), w, h, strict_ui=False)
    assert m["flat_mid_slab_pct"] >= 25.0
    assert m["mid_edge_pct"] < 3.0
    assert any("Primary 3D/2D subject appears missing" in msg for msg in iss_def)


def test_static_html_oracle_catches_webgl_transposed_mul_and_scalar_interleave(
    tmp_path: Path,
) -> None:
    ws = tmp_path / "gl_static"
    ws.mkdir()
    bad_p = ws / "bad_gl.html"
    bad_p.write_text(
        "<!DOCTYPE html><html><head><meta name='viewport' content='width=device-width,initial-scale=1'>"
        "<title>Bad GL</title></head><body><canvas id='c'></canvas><script>"
        "const dpr = window.devicePixelRatio || 1; void dpr;"
        "const gl = document.getElementById('c').getContext('webgl');"
        "function mul(a, b) { const o = new Float32Array(16);"
        "  for (let i = 0; i < 4; i++) for (let j = 0; j < 4; j++)"
        "    o[i*4+j] = a[i*4]*b[j] + a[i*4+1]*b[4+j] + a[i*4+2]*b[8+j] + a[i*4+3]*b[12+j];"
        "  return o; }"
        "function upload(m) { const buf = new Float32Array(m.p.length * 3);"
        "  for (let i = 0; i < m.p.length; i++) { buf[i*3] = m.p[i]; buf[i*3+1] = m.n[i]; buf[i*3+2] = m.c[i]; }"
        "  return buf; }"
        "void gl; void mul; void upload;"
        "</script></body></html>",
        encoding="utf-8",
    )
    res_bad = rk_verify.verify_ui(ws, "bad_gl.html")
    joined_bad = "\n".join(res_bad["checks"][0]["issues"])
    assert res_bad["passed"] is False
    assert "matrix multiply appears transposed" in joined_bad
    assert "scalar-interleave" in joined_bad

    good_p = ws / "good_gl.html"
    good_p.write_text(
        "<!DOCTYPE html><html><head><meta name='viewport' content='width=device-width,initial-scale=1'>"
        "<title>Good GL</title></head><body><canvas id='c'></canvas><script>"
        "const dpr = window.devicePixelRatio || 1; void dpr;"
        "const gl = document.getElementById('c').getContext('webgl');"
        "function mat4Mul(a, b) { const o = new Float32Array(16);"
        "  for (let c = 0; c < 4; c++) for (let r = 0; r < 4; r++)"
        "    o[c*4+r] = a[r]*b[c*4] + a[4+r]*b[c*4+1] + a[8+r]*b[c*4+2] + a[12+r]*b[c*4+3];"
        "  return o; }"
        "function uploadMesh(m) {"
        "  const vboP = gl.createBuffer(); gl.bindBuffer(gl.ARRAY_BUFFER, vboP);"
        "  gl.bufferData(gl.ARRAY_BUFFER, new Float32Array(m.p), gl.STATIC_DRAW);"
        "  const vboN = gl.createBuffer(); gl.bindBuffer(gl.ARRAY_BUFFER, vboN);"
        "  gl.bufferData(gl.ARRAY_BUFFER, new Float32Array(m.n), gl.STATIC_DRAW);"
        "  const vboC = gl.createBuffer(); gl.bindBuffer(gl.ARRAY_BUFFER, vboC);"
        "  gl.bufferData(gl.ARRAY_BUFFER, new Float32Array(m.c), gl.STATIC_DRAW);"
        "  return { vboP, vboN, vboC }; }"
        "void gl; void mat4Mul; void uploadMesh;"
        "</script></body></html>",
        encoding="utf-8",
    )
    res_good = rk_verify.verify_ui(ws, "good_gl.html")
    assert res_good["passed"] is True, res_good
